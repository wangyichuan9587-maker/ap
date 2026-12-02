//! `ap-winjob` — Zero-race, zero-dependency native Win32 Job Object process-tree runner.
//!
//! Launches a child process with `CREATE_SUSPENDED`, attaches it to an unnamed Win32 Job Object
//! configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (no breakaway), and only then calls
//! `ResumeThread` — eliminating any spawn-to-assign race window. On timeout, parent crash, or
//! lingering background descendants after root exit, `TerminateJobObject` + `CloseHandle`
//! atomically reaps the entire process tree with zero orphan leaks.

#[cfg(windows)]
mod win_impl {
    use std::collections::BTreeMap;
    use std::env;
    use std::ffi::{c_void, OsStr};
    use std::io::{self, Write};
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use std::thread;
    use std::time::{Duration, Instant};

    const VERSION: &str = env!("CARGO_PKG_VERSION");

    type Handle = *mut c_void;
    type Bool = i32;

    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;

    const JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION: i32 = 1;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
    const JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION: i32 = 15;
    const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const JOB_OBJECT_CPU_RATE_CONTROL_ENABLE: u32 = 0x0000_0001;
    const JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP: u32 = 0x0000_0004;

    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const INFINITE: u32 = 0xFFFF_FFFF;

    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const TIMEOUT_EXIT_CODE: u32 = 124;

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicAccountingInformation {
        total_user_time: i64,
        total_kernel_time: i64,
        this_period_total_user_time: i64,
        this_period_total_kernel_time: i64,
        total_page_fault_count: u32,
        total_processes: u32,
        active_processes: u32,
        total_terminated_processes: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectCpuRateControlInformation {
        control_flags: u32,
        cpu_rate: u32,
    }

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: Bool,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: Handle,
        h_std_output: Handle,
        h_std_error: Handle,
    }

    impl Default for StartupInfoW {
        fn default() -> Self {
            Self {
                cb: size_of::<Self>() as u32,
                lp_reserved: null_mut(),
                lp_desktop: null_mut(),
                lp_title: null_mut(),
                dw_x: 0,
                dw_y: 0,
                dw_x_size: 0,
                dw_y_size: 0,
                dw_x_count_chars: 0,
                dw_y_count_chars: 0,
                dw_fill_attribute: 0,
                dw_flags: 0,
                w_show_window: 0,
                cb_reserved2: 0,
                lp_reserved2: null_mut(),
                h_std_input: null_mut(),
                h_std_output: null_mut(),
                h_std_error: null_mut(),
            }
        }
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: Handle,
        h_thread: Handle,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    impl Default for ProcessInformation {
        fn default() -> Self {
            Self {
                h_process: null_mut(),
                h_thread: null_mut(),
                dw_process_id: 0,
                dw_thread_id: 0,
            }
        }
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> Handle;
        fn SetInformationJobObject(
            h_job: Handle,
            info_class: i32,
            lp_info: *const c_void,
            cb_info_len: u32,
        ) -> Bool;
        fn QueryInformationJobObject(
            h_job: Handle,
            info_class: i32,
            lp_info: *mut c_void,
            cb_info_len: u32,
            lp_return_len: *mut u32,
        ) -> Bool;
        fn AssignProcessToJobObject(h_job: Handle, h_process: Handle) -> Bool;
        fn TerminateJobObject(h_job: Handle, u_exit_code: u32) -> Bool;
        fn CreateProcessW(
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *const c_void,
            lp_thread_attributes: *const c_void,
            b_inherit_handles: Bool,
            dw_creation_flags: u32,
            lp_environment: *const c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> Bool;
        fn ResumeThread(h_thread: Handle) -> u32;
        fn TerminateProcess(h_process: Handle, u_exit_code: u32) -> Bool;
        fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut u32) -> Bool;
        fn CreatePipe(
            h_read_pipe: *mut Handle,
            h_write_pipe: *mut Handle,
            lp_pipe_attributes: *const SecurityAttributes,
            n_size: u32,
        ) -> Bool;
        fn SetHandleInformation(h_object: Handle, dw_mask: u32, dw_flags: u32) -> Bool;
        fn ReadFile(
            h_file: Handle,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> Bool;
        fn GetStdHandle(n_std_handle: u32) -> Handle;
        fn CloseHandle(h_object: Handle) -> Bool;
        fn GetLastError() -> u32;
    }

    struct OwnedHandle(Handle);

    // Win32 kernel handles are process-global opaque pointers safe to transfer to reader threads.
    unsafe impl Send for OwnedHandle {}

    impl OwnedHandle {
        fn new(raw: Handle) -> Option<Self> {
            if raw.is_null() {
                None
            } else {
                Some(Self(raw))
            }
        }

        fn raw(&self) -> Handle {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
                self.0 = null_mut();
            }
        }
    }

    struct WinJob {
        handle: OwnedHandle,
    }

    struct JobStats {
        total_processes: u32,
        active_processes: u32,
        peak_job_memory_bytes: usize,
    }

    impl WinJob {
        fn create(memory_limit_mb: Option<u64>, cpu_rate_pct: Option<u32>) -> Result<Self, String> {
            let raw = unsafe { CreateJobObjectW(null(), null()) };
            let handle = OwnedHandle::new(raw)
                .ok_or_else(|| format!("CreateJobObjectW failed (win32={})", last_error()))?;
            let mut limits = JobObjectExtendedLimitInformation::default();
            limits.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if let Some(mb) = memory_limit_mb {
                let bytes = mb
                    .checked_mul(1024 * 1024)
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| format!("--memory-limit-mb {mb} overflows address space"))?;
                limits.basic_limit_information.limit_flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
                limits.job_memory_limit = bytes;
            }
            let ok = unsafe {
                SetInformationJobObject(
                    handle.raw(),
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    (&limits as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if ok == 0 {
                return Err(format!(
                    "SetInformationJobObject(ExtendedLimit) failed (win32={})",
                    last_error()
                ));
            }

            if let Some(pct) = cpu_rate_pct {
                let cpu_info = JobObjectCpuRateControlInformation {
                    control_flags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
                        | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                    cpu_rate: pct.saturating_mul(100),
                };
                let ok_cpu = unsafe {
                    SetInformationJobObject(
                        handle.raw(),
                        JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION,
                        (&cpu_info as *const JobObjectCpuRateControlInformation).cast::<c_void>(),
                        size_of::<JobObjectCpuRateControlInformation>() as u32,
                    )
                };
                if ok_cpu == 0 {
                    return Err(format!(
                        "SetInformationJobObject(CpuRateControl) failed (win32={})",
                        last_error()
                    ));
                }
            }

            Ok(Self { handle })
        }

        fn assign(&self, process_handle: Handle) -> Result<(), String> {
            let ok = unsafe { AssignProcessToJobObject(self.handle.raw(), process_handle) };
            if ok == 0 {
                return Err(format!(
                    "AssignProcessToJobObject failed (win32={})",
                    last_error()
                ));
            }
            Ok(())
        }

        fn query_accounting(&self) -> Result<JobObjectBasicAccountingInformation, String> {
            let mut acct = JobObjectBasicAccountingInformation::default();
            let ok = unsafe {
                QueryInformationJobObject(
                    self.handle.raw(),
                    JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
                    (&mut acct as *mut JobObjectBasicAccountingInformation).cast::<c_void>(),
                    size_of::<JobObjectBasicAccountingInformation>() as u32,
                    null_mut(),
                )
            };
            if ok == 0 {
                return Err(format!(
                    "QueryInformationJobObject(Accounting) failed (win32={})",
                    last_error()
                ));
            }
            Ok(acct)
        }

        fn active_processes(&self) -> Result<u32, String> {
            Ok(self.query_accounting()?.active_processes)
        }

        fn query_stats(&self) -> JobStats {
            let acct = self.query_accounting().unwrap_or_default();
            let mut ext = JobObjectExtendedLimitInformation::default();
            let ok_ext = unsafe {
                QueryInformationJobObject(
                    self.handle.raw(),
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    (&mut ext as *mut JobObjectExtendedLimitInformation).cast::<c_void>(),
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                    null_mut(),
                )
            };
            JobStats {
                total_processes: acct.total_processes,
                active_processes: acct.active_processes,
                peak_job_memory_bytes: if ok_ext != 0 {
                    ext.peak_job_memory_used
                } else {
                    0
                },
            }
        }

        fn terminate_and_wait(&self, exit_code: u32, max_wait: Duration) -> Result<u32, String> {
            let ok = unsafe { TerminateJobObject(self.handle.raw(), exit_code) };
            if ok == 0 {
                return Err(format!(
                    "TerminateJobObject failed (win32={})",
                    last_error()
                ));
            }
            let deadline = Instant::now() + max_wait;
            loop {
                let active = self.active_processes()?;
                if active == 0 {
                    return Ok(0);
                }
                if Instant::now() >= deadline {
                    return Ok(active);
                }
                thread::sleep(Duration::from_millis(2));
            }
        }
    }

    fn last_error() -> u32 {
        unsafe { GetLastError() }
    }

    fn to_wide_nul(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn create_inheritable_pipe() -> Result<(OwnedHandle, OwnedHandle), String> {
        let sa = SecurityAttributes {
            n_length: size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: null_mut(),
            b_inherit_handle: 1,
        };
        let mut read_h: Handle = null_mut();
        let mut write_h: Handle = null_mut();
        let ok = unsafe { CreatePipe(&mut read_h, &mut write_h, &sa, 0) };
        if ok == 0 {
            return Err(format!("CreatePipe failed (win32={})", last_error()));
        }
        let read_owned = OwnedHandle::new(read_h).ok_or("CreatePipe returned null read handle")?;
        let write_owned =
            OwnedHandle::new(write_h).ok_or("CreatePipe returned null write handle")?;
        let dis = unsafe { SetHandleInformation(read_owned.raw(), HANDLE_FLAG_INHERIT, 0) };
        if dis == 0 {
            return Err(format!(
                "SetHandleInformation failed (win32={})",
                last_error()
            ));
        }
        Ok((read_owned, write_owned))
    }

    fn spawn_pipe_reader(read_handle: OwnedHandle) -> thread::JoinHandle<Vec<u8>> {
        thread::spawn(move || {
            let mut out = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let mut n_read: u32 = 0;
                let ok = unsafe {
                    ReadFile(
                        read_handle.raw(),
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                        &mut n_read,
                        null_mut(),
                    )
                };
                if ok == 0 || n_read == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n_read as usize]);
            }
            out
        })
    }

    #[derive(Debug, PartialEq)]
    enum CliAction {
        Version,
        Help,
        Run(RunConfig),
    }

    #[derive(Debug, Clone, PartialEq)]
    struct RunConfig {
        timeout_ms: Option<u32>,
        memory_limit_mb: Option<u64>,
        cpu_rate_pct: Option<u32>,
        cwd: Option<PathBuf>,
        sanitize_env: bool,
        json: bool,
        command: String,
        args: Vec<String>,
    }

    fn parse_memory_limit_mb(raw: &str) -> Result<u64, String> {
        let mb: u64 = raw
            .parse()
            .map_err(|_| format!("invalid --memory-limit-mb value '{raw}'"))?;
        if mb == 0 {
            return Err("--memory-limit-mb must be >= 1".into());
        }
        Ok(mb)
    }

    fn parse_cpu_rate_pct(raw: &str) -> Result<u32, String> {
        let pct: u32 = raw
            .parse()
            .map_err(|_| format!("invalid --cpu-rate value '{raw}'"))?;
        if !(1..=100).contains(&pct) {
            return Err(format!("--cpu-rate must be between 1 and 100, got '{raw}'"));
        }
        Ok(pct)
    }

    fn parse_args<I>(iter: I) -> Result<CliAction, String>
    where
        I: IntoIterator<Item = String>,
    {
        let items: Vec<String> = iter.into_iter().collect();
        let mut timeout_ms: Option<u32> = None;
        let mut memory_limit_mb: Option<u64> = None;
        let mut cpu_rate_pct: Option<u32> = None;
        let mut cwd: Option<PathBuf> = None;
        let mut sanitize_env = false;
        let mut json = false;
        let mut cmd_parts: Vec<String> = Vec::new();

        let mut i = 0usize;
        while i < items.len() {
            let tok = &items[i];
            if tok == "--" {
                cmd_parts.extend(items[i + 1..].iter().cloned());
                break;
            }
            if !cmd_parts.is_empty() {
                cmd_parts.push(tok.clone());
                i += 1;
                continue;
            }
            match tok.as_str() {
                "--version" | "-V" => return Ok(CliAction::Version),
                "--help" | "-h" => return Ok(CliAction::Help),
                "--sanitize-env" => {
                    sanitize_env = true;
                    i += 1;
                }
                "--json" => {
                    json = true;
                    i += 1;
                }
                "--timeout" => {
                    let raw = items
                        .get(i + 1)
                        .ok_or_else(|| "missing value for --timeout".to_string())?;
                    let secs: f64 = raw
                        .parse()
                        .map_err(|_| format!("invalid --timeout value '{raw}'"))?;
                    if !secs.is_finite() || secs < 0.0 {
                        return Err(format!("--timeout must be >= 0, got '{raw}'"));
                    }
                    if secs > 0.0 {
                        let ms = (secs * 1000.0).round();
                        timeout_ms = Some(ms.min((u32::MAX - 1) as f64) as u32);
                    } else {
                        timeout_ms = None;
                    }
                    i += 2;
                }
                "--memory-limit-mb" => {
                    let raw = items
                        .get(i + 1)
                        .ok_or_else(|| "missing value for --memory-limit-mb".to_string())?;
                    memory_limit_mb = Some(parse_memory_limit_mb(raw)?);
                    i += 2;
                }
                "--cpu-rate" => {
                    let raw = items
                        .get(i + 1)
                        .ok_or_else(|| "missing value for --cpu-rate".to_string())?;
                    cpu_rate_pct = Some(parse_cpu_rate_pct(raw)?);
                    i += 2;
                }
                "--cwd" => {
                    let raw = items
                        .get(i + 1)
                        .ok_or_else(|| "missing value for --cwd".to_string())?;
                    cwd = Some(PathBuf::from(raw));
                    i += 2;
                }
                other if other.starts_with("--timeout=") => {
                    let raw = &other["--timeout=".len()..];
                    let secs: f64 = raw
                        .parse()
                        .map_err(|_| format!("invalid --timeout value '{raw}'"))?;
                    if !secs.is_finite() || secs < 0.0 {
                        return Err(format!("--timeout must be >= 0, got '{raw}'"));
                    }
                    timeout_ms = if secs > 0.0 {
                        Some((secs * 1000.0).round().min((u32::MAX - 1) as f64) as u32)
                    } else {
                        None
                    };
                    i += 1;
                }
                other if other.starts_with("--memory-limit-mb=") => {
                    memory_limit_mb =
                        Some(parse_memory_limit_mb(&other["--memory-limit-mb=".len()..])?);
                    i += 1;
                }
                other if other.starts_with("--cpu-rate=") => {
                    cpu_rate_pct = Some(parse_cpu_rate_pct(&other["--cpu-rate=".len()..])?);
                    i += 1;
                }
                other if other.starts_with("--cwd=") => {
                    cwd = Some(PathBuf::from(&other["--cwd=".len()..]));
                    i += 1;
                }
                other if other.starts_with('-') => {
                    return Err(format!(
                        "unknown option '{other}' (use '--' before child command flags)"
                    ));
                }
                _ => {
                    cmd_parts.push(tok.clone());
                    i += 1;
                }
            }
        }

        if cmd_parts.is_empty() {
            return Err(
                "missing command to execute (usage: ap-winjob [options] -- <cmd> [args...])".into(),
            );
        }
        let command = cmd_parts.remove(0);
        Ok(CliAction::Run(RunConfig {
            timeout_ms,
            memory_limit_mb,
            cpu_rate_pct,
            cwd,
            sanitize_env,
            json,
            command,
            args: cmd_parts,
        }))
    }

    /// Quote a single argument according to Microsoft `CommandLineToArgvW` rules.
    fn quote_windows_arg(arg: &str) -> String {
        if !arg.is_empty()
            && !arg
                .chars()
                .any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '"'))
        {
            return arg.to_string();
        }
        let mut out = String::with_capacity(arg.len() + 2);
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            } else {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
        out
    }

    fn build_windows_command_line(program: &str, args: &[String]) -> String {
        let mut parts = Vec::with_capacity(args.len() + 1);
        parts.push(quote_windows_arg(program));
        for a in args {
            parts.push(quote_windows_arg(a));
        }
        parts.join(" ")
    }

    fn resolve_executable(cmd: &str) -> PathBuf {
        let direct = Path::new(cmd);
        if direct.components().count() > 1 || direct.is_absolute() {
            if direct.is_file() {
                return direct.to_path_buf();
            }
            if direct.extension().is_none() {
                for ext in ["exe", "cmd", "bat", "com"] {
                    let cand = direct.with_extension(ext);
                    if cand.is_file() {
                        return cand;
                    }
                }
            }
            return direct.to_path_buf();
        }

        let pathext_raw = env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
        let exts: Vec<String> = pathext_raw
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let has_ext = direct.extension().is_some();

        if let Some(path_var) = env::var_os("PATH") {
            for dir in env::split_paths(&path_var) {
                if has_ext {
                    let cand = dir.join(cmd);
                    if cand.is_file() {
                        return cand;
                    }
                } else {
                    for ext in &exts {
                        let cand = dir.join(format!("{cmd}{ext}"));
                        if cand.is_file() {
                            return cand;
                        }
                    }
                }
            }
        }
        direct.to_path_buf()
    }

    fn is_batch_script(path: &Path) -> bool {
        path.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
    }

    /// Apply ephemeral child environment sanitization (never mutating the parent process environment).
    fn build_child_env_map(
        base: impl IntoIterator<Item = (String, String)>,
        sanitize: bool,
    ) -> BTreeMap<String, (String, String)> {
        let mut map: BTreeMap<String, (String, String)> = BTreeMap::new();
        for (k, v) in base {
            map.insert(k.to_ascii_uppercase(), (k, v));
        }

        if sanitize {
            map.remove("NODE_OPTIONS");
            map.remove("ELECTRON_RUN_AS_NODE");
            map.insert("PYTHONUTF8".into(), ("PYTHONUTF8".into(), "1".into()));
            map.insert(
                "PYTHONIOENCODING".into(),
                ("PYTHONIOENCODING".into(), "utf-8".into()),
            );

            let has_proxy = map
                .get("HTTP_PROXY")
                .is_some_and(|(_, v)| !v.trim().is_empty())
                || map
                    .get("HTTPS_PROXY")
                    .is_some_and(|(_, v)| !v.trim().is_empty());
            if has_proxy {
                let mut entries: Vec<String> = map
                    .get("NO_PROXY")
                    .map(|(_, v)| {
                        v.split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                for loop_host in ["127.0.0.1", "localhost", "::1"] {
                    if !entries.iter().any(|e| e.eq_ignore_ascii_case(loop_host)) {
                        entries.push(loop_host.into());
                    }
                }
                map.insert("NO_PROXY".into(), ("NO_PROXY".into(), entries.join(",")));
            }
        }
        map
    }

    fn encode_unicode_env_block(env_map: &BTreeMap<String, (String, String)>) -> Vec<u16> {
        let mut block: Vec<u16> = Vec::new();
        for (orig_k, v) in env_map.values() {
            block.extend(OsStr::new(orig_k).encode_wide());
            block.push('=' as u16);
            block.extend(OsStr::new(v).encode_wide());
            block.push(0);
        }
        block.push(0);
        block
    }

    #[derive(Debug)]
    struct RunOutcome {
        file_path: String,
        working_directory: String,
        root_pid: u32,
        exit_code: u32,
        timed_out: bool,
        reaped: bool,
        remaining_active: u32,
        total_processes: u32,
        peak_job_memory_mb: f64,
        memory_limit_mb: Option<u64>,
        cpu_rate_pct: Option<u32>,
        sanitized_env: bool,
        elapsed_ms: f64,
        reap_ms: f64,
        stdout: String,
        stderr: String,
    }

    fn round2(ms: f64) -> f64 {
        (ms * 100.0).round() / 100.0
    }

    fn run_in_job(cfg: &RunConfig) -> Result<RunOutcome, String> {
        let resolved_path = resolve_executable(&cfg.command);
        let resolved_str = resolved_path.to_string_lossy().into_owned();

        let cwd_path = match &cfg.cwd {
            Some(dir) => {
                if !dir.is_dir() {
                    return Err(format!(
                        "working directory does not exist: {}",
                        dir.display()
                    ));
                }
                dir.clone()
            }
            None => env::current_dir().map_err(|e| format!("failed to get cwd: {e}"))?,
        };
        let cwd_str = cwd_path.to_string_lossy().into_owned();
        let cwd_wide = to_wide_nul(cwd_path.as_os_str());

        let (app_name_wide, cmd_line_str) = if is_batch_script(&resolved_path) {
            let cmd_exe = resolve_executable("cmd.exe");
            let inner = build_windows_command_line(&resolved_str, &cfg.args);
            let full_cmd = format!(
                "{} /d /s /c \"{}\"",
                quote_windows_arg(&cmd_exe.to_string_lossy()),
                inner
            );
            (to_wide_nul(cmd_exe.as_os_str()), full_cmd)
        } else {
            let full_cmd = build_windows_command_line(&resolved_str, &cfg.args);
            let app_wide = if resolved_path.is_file() {
                to_wide_nul(resolved_path.as_os_str())
            } else {
                Vec::new()
            };
            (app_wide, full_cmd)
        };
        let mut cmd_wide = to_wide_nul(OsStr::new(&cmd_line_str));

        let env_map = build_child_env_map(env::vars(), cfg.sanitize_env);
        let env_block = encode_unicode_env_block(&env_map);

        let total_sw = Instant::now();
        let job = WinJob::create(cfg.memory_limit_mb, cfg.cpu_rate_pct)?;

        let mut si = StartupInfoW::default();
        let mut stdout_reader: Option<thread::JoinHandle<Vec<u8>>> = None;
        let mut stderr_reader: Option<thread::JoinHandle<Vec<u8>>> = None;
        let mut child_stdout_write: Option<OwnedHandle> = None;
        let mut child_stderr_write: Option<OwnedHandle> = None;

        let mut creation_flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
        if cfg.json {
            let (out_r, out_w) = create_inheritable_pipe()?;
            let (err_r, err_w) = create_inheritable_pipe()?;
            si.dw_flags = STARTF_USESTDHANDLES;
            si.h_std_input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            si.h_std_output = out_w.raw();
            si.h_std_error = err_w.raw();
            child_stdout_write = Some(out_w);
            child_stderr_write = Some(err_w);
            stdout_reader = Some(spawn_pipe_reader(out_r));
            stderr_reader = Some(spawn_pipe_reader(err_r));
            creation_flags |= CREATE_NO_WINDOW;
        }

        let mut pi = ProcessInformation::default();
        let app_ptr = if app_name_wide.is_empty() {
            null()
        } else {
            app_name_wide.as_ptr()
        };

        let started = unsafe {
            CreateProcessW(
                app_ptr,
                cmd_wide.as_mut_ptr(),
                null(),
                null(),
                1, // inherit handles
                creation_flags,
                env_block.as_ptr().cast::<c_void>(),
                cwd_wide.as_ptr(),
                &si,
                &mut pi,
            )
        };
        // Close parent's write ends immediately after CreateProcessW so readers observe EOF when children exit.
        drop(child_stdout_write);
        drop(child_stderr_write);

        if started == 0 {
            return Err(format!(
                "CreateProcessW('{}') failed (win32={})",
                resolved_str,
                last_error()
            ));
        }

        let proc_handle =
            OwnedHandle::new(pi.h_process).ok_or("CreateProcessW returned null process handle")?;
        let thread_handle =
            OwnedHandle::new(pi.h_thread).ok_or("CreateProcessW returned null thread handle")?;
        let root_pid = pi.dw_process_id;

        // ZERO-RACE ASSIGNMENT: child primary thread is suspended (0 instructions executed).
        if let Err(e) = job.assign(proc_handle.raw()) {
            unsafe {
                TerminateProcess(proc_handle.raw(), 1);
            }
            return Err(e);
        }

        let prev_suspend = unsafe { ResumeThread(thread_handle.raw()) };
        if prev_suspend == u32::MAX {
            unsafe {
                TerminateProcess(proc_handle.raw(), 1);
            }
            return Err(format!("ResumeThread failed (win32={})", last_error()));
        }
        drop(thread_handle);

        let wait_ms = cfg.timeout_ms.unwrap_or(INFINITE);
        let wait_res = unsafe { WaitForSingleObject(proc_handle.raw(), wait_ms) };

        let mut timed_out = false;
        let mut reaped = false;
        let mut remaining_active = 0u32;
        let mut reap_ms = 0.0f64;
        let exit_code: u32;

        if wait_res == WAIT_TIMEOUT {
            timed_out = true;
            reaped = true;
            exit_code = TIMEOUT_EXIT_CODE;
            let reap_sw = Instant::now();
            remaining_active = job.terminate_and_wait(TIMEOUT_EXIT_CODE, Duration::from_secs(3))?;
            reap_ms = round2(reap_sw.elapsed().as_secs_f64() * 1000.0);
        } else if wait_res == WAIT_OBJECT_0 {
            let mut raw_code: u32 = 0;
            let ok = unsafe { GetExitCodeProcess(proc_handle.raw(), &mut raw_code) };
            exit_code = if ok != 0 { raw_code } else { 1 };
            let active_left = job.active_processes().unwrap_or(0);
            if active_left > 0 {
                reaped = true;
                let reap_sw = Instant::now();
                remaining_active = job.terminate_and_wait(exit_code, Duration::from_secs(2))?;
                reap_ms = round2(reap_sw.elapsed().as_secs_f64() * 1000.0);
            }
        } else {
            let _ = job.terminate_and_wait(1, Duration::from_secs(2));
            return Err(format!(
                "WaitForSingleObject returned 0x{wait_res:08x} (win32={})",
                last_error()
            ));
        }

        // Capture lifetime job accounting + peak tree RAM strictly BEFORE closing job handle.
        let stats = job.query_stats();
        if stats.active_processes > remaining_active {
            remaining_active = stats.active_processes;
        }
        let peak_job_memory_mb = round2(stats.peak_job_memory_bytes as f64 / (1024.0 * 1024.0));

        drop(proc_handle);
        drop(job);

        let stdout_bytes = stdout_reader
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stderr_bytes = stderr_reader
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        Ok(RunOutcome {
            file_path: resolved_str,
            working_directory: cwd_str,
            root_pid,
            exit_code,
            timed_out,
            reaped,
            remaining_active,
            total_processes: stats.total_processes,
            peak_job_memory_mb,
            memory_limit_mb: cfg.memory_limit_mb,
            cpu_rate_pct: cfg.cpu_rate_pct,
            sanitized_env: cfg.sanitize_env,
            elapsed_ms: round2(total_sw.elapsed().as_secs_f64() * 1000.0),
            reap_ms,
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        })
    }

    fn json_opt_u64(v: Option<u64>) -> String {
        match v {
            Some(n) => n.to_string(),
            None => "null".into(),
        }
    }

    fn json_opt_u32(v: Option<u32>) -> String {
        match v {
            Some(n) => n.to_string(),
            None => "null".into(),
        }
    }

    fn json_escape(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{08}' => out.push_str("\\b"),
                '\u{0C}' => out.push_str("\\f"),
                c if (c as u32) < 0x20 => {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }

    fn format_outcome_json(o: &RunOutcome) -> String {
        let ok = !o.timed_out && o.exit_code == 0 && o.remaining_active == 0;
        format!(
            "{{\"ok\":{},\"file_path\":{},\"working_directory\":{},\"root_pid\":{},\"exit_code\":{},\"timed_out\":{},\"reaped\":{},\"remaining_active\":{},\"total_processes\":{},\"peak_job_memory_mb\":{:.2},\"memory_limit_mb\":{},\"cpu_rate_pct\":{},\"sanitized_env\":{},\"elapsed_ms\":{:.2},\"reap_ms\":{:.2},\"stdout\":{},\"stderr\":{}}}",
            ok,
            json_escape(&o.file_path),
            json_escape(&o.working_directory),
            o.root_pid,
            o.exit_code,
            o.timed_out,
            o.reaped,
            o.remaining_active,
            o.total_processes,
            o.peak_job_memory_mb,
            json_opt_u64(o.memory_limit_mb),
            json_opt_u32(o.cpu_rate_pct),
            o.sanitized_env,
            o.elapsed_ms,
            o.reap_ms,
            json_escape(&o.stdout),
            json_escape(&o.stderr),
        )
    }

    fn print_help() {
        println!(
            "ap-winjob {VERSION} — Zero-race Win32 Job Object resource-caged process-tree runner\n\
             \n\
             Usage:\n\
             \x20 ap-winjob [--timeout <sec>] [--memory-limit-mb <N>] [--cpu-rate <1..100>] [--cwd <dir>] [--sanitize-env] [--json] -- <cmd> [args...]\n\
             \x20 ap-winjob --version\n\
             \n\
             Options:\n\
             \x20 --timeout <sec>        Hard wall-clock timeout in seconds (0 = unlimited; exit 124 on timeout)\n\
             \x20 --memory-limit-mb <N>  Hard Win32 Job Object RAM ceiling across the entire process tree (MB)\n\
             \x20 --cpu-rate <1..100>    Hard Win32 Job Object CPU percentage cap (1..100%)\n\
             \x20 --cwd <dir>            Working directory for child process\n\
             \x20 --sanitize-env         Scrub NODE_OPTIONS/ELECTRON_RUN_AS_NODE, enforce PYTHONUTF8=1/UTF-8 & loopback NO_PROXY\n\
             \x20 --json                 Capture stdout/stderr and emit structured JSON summary with peak memory & process count\n\
             \x20 --version, -V          Print version and exit\n\
             \x20 --help, -h             Print this help message"
        );
    }

    pub(crate) fn run_main() {
        let action = match parse_args(env::args().skip(1)) {
            Ok(a) => a,
            Err(msg) => {
                let _ = writeln!(io::stderr(), "ap-winjob: {msg}");
                std::process::exit(2);
            }
        };

        match action {
            CliAction::Version => {
                println!("ap-winjob {VERSION}");
            }
            CliAction::Help => {
                print_help();
            }
            CliAction::Run(cfg) => match run_in_job(&cfg) {
                Ok(outcome) => {
                    if cfg.json {
                        println!("{}", format_outcome_json(&outcome));
                    }
                    std::process::exit(outcome.exit_code as i32);
                }
                Err(err) => {
                    if cfg.json {
                        println!(
                            "{{\"ok\":false,\"exit_code\":1,\"timed_out\":false,\"reaped\":false,\"remaining_active\":0,\"error\":{}}}",
                            json_escape(&err)
                        );
                    } else {
                        let _ = writeln!(io::stderr(), "ap-winjob: {err}");
                    }
                    std::process::exit(1);
                }
            },
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[cfg(target_pointer_width = "64")]
        #[test]
        fn test_win32_struct_sizes_x64() {
            assert_eq!(size_of::<JobObjectBasicLimitInformation>(), 64);
            assert_eq!(size_of::<IoCounters>(), 48);
            assert_eq!(size_of::<JobObjectExtendedLimitInformation>(), 144);
            assert_eq!(size_of::<JobObjectBasicAccountingInformation>(), 48);
            assert_eq!(size_of::<JobObjectCpuRateControlInformation>(), 8);
            assert_eq!(size_of::<StartupInfoW>(), 104);
        }

        #[test]
        fn test_parse_cli_args() {
            let act = parse_args(vec![
                "--timeout".into(),
                "2.5".into(),
                "--memory-limit-mb".into(),
                "512".into(),
                "--cpu-rate".into(),
                "25".into(),
                "--cwd".into(),
                ".".into(),
                "--sanitize-env".into(),
                "--json".into(),
                "--".into(),
                "cmd.exe".into(),
                "/c".into(),
                "--version".into(),
            ])
            .unwrap();
            assert_eq!(
                act,
                CliAction::Run(RunConfig {
                    timeout_ms: Some(2500),
                    memory_limit_mb: Some(512),
                    cpu_rate_pct: Some(25),
                    cwd: Some(PathBuf::from(".")),
                    sanitize_env: true,
                    json: true,
                    command: "cmd.exe".into(),
                    args: vec!["/c".into(), "--version".into()],
                })
            );
            assert_eq!(
                parse_args(vec!["--version".into()]).unwrap(),
                CliAction::Version
            );
            assert!(parse_args(vec![]).is_err());
            assert!(parse_args(vec![
                "--timeout".into(),
                "-1".into(),
                "--".into(),
                "cmd".into()
            ])
            .is_err());
            assert!(parse_args(vec![
                "--memory-limit-mb".into(),
                "0".into(),
                "--".into(),
                "cmd".into()
            ])
            .is_err());
            assert!(parse_args(vec![
                "--cpu-rate".into(),
                "0".into(),
                "--".into(),
                "cmd".into()
            ])
            .is_err());
            assert!(parse_args(vec![
                "--cpu-rate".into(),
                "101".into(),
                "--".into(),
                "cmd".into()
            ])
            .is_err());
            assert!(parse_args(vec!["--unknown".into(), "cmd".into()]).is_err());
        }

        #[test]
        fn test_windows_command_line_quoting() {
            assert_eq!(quote_windows_arg("simple"), "simple");
            assert_eq!(quote_windows_arg("with space"), "\"with space\"");
            assert_eq!(quote_windows_arg("a\"b"), "\"a\\\"b\"");
            assert_eq!(
                quote_windows_arg(r"C:\dir with space\"),
                "\"C:\\dir with space\\\\\""
            );
            assert_eq!(quote_windows_arg(""), "\"\"");
        }

        #[test]
        fn test_sanitize_child_env() {
            let base = vec![
                ("node_options".into(), "--inspect=9229".into()),
                ("ELECTRON_RUN_AS_NODE".into(), "1".into()),
                ("HTTP_PROXY".into(), "http://127.0.0.1:8080".into()),
                ("NO_PROXY".into(), "example.internal,localhost".into()),
                ("KEEP_ME".into(), "ok".into()),
            ];
            let san = build_child_env_map(base.clone(), true);
            assert!(!san.contains_key("NODE_OPTIONS"));
            assert!(!san.contains_key("ELECTRON_RUN_AS_NODE"));
            assert_eq!(san.get("PYTHONUTF8").unwrap().1, "1");
            assert_eq!(san.get("PYTHONIOENCODING").unwrap().1, "utf-8");
            assert_eq!(
                san.get("NO_PROXY").unwrap().1,
                "example.internal,localhost,127.0.0.1,::1"
            );
            assert_eq!(san.get("KEEP_ME").unwrap().1, "ok");

            // Without sanitize, vars remain untouched
            let raw = build_child_env_map(base, false);
            assert!(raw.contains_key("NODE_OPTIONS"));
            assert!(raw.contains_key("ELECTRON_RUN_AS_NODE"));
            assert!(!raw.contains_key("PYTHONUTF8"));
        }

        #[test]
        fn test_json_escape() {
            assert_eq!(json_escape("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
        }

        #[test]
        fn test_live_fast_command_and_sanitize_env() {
            let cfg = RunConfig {
                timeout_ms: Some(5000),
                memory_limit_mb: None,
                cpu_rate_pct: None,
                cwd: None,
                sanitize_env: true,
                json: true,
                command: "cmd.exe".into(),
                args: vec![
                    "/c".into(),
                    "echo PY8=%PYTHONUTF8% IO=%PYTHONIOENCODING% NODE=%NODE_OPTIONS% ELEC=%ELECTRON_RUN_AS_NODE%".into(),
                ],
            };
            let out = run_in_job(&cfg).expect("cmd.exe run_in_job failed");
            assert_eq!(out.exit_code, 0);
            assert!(!out.timed_out);
            assert_eq!(out.remaining_active, 0);
            assert!(out.total_processes >= 1);
            assert!(out.stdout.contains("PY8=1"), "stdout={}", out.stdout);
            assert!(out.stdout.contains("IO=utf-8"), "stdout={}", out.stdout);
            let j = format_outcome_json(&out);
            assert!(j.starts_with("{\"ok\":true,"));
            assert!(j.contains("\"remaining_active\":0"));
            assert!(j.contains("\"memory_limit_mb\":null"));
            assert!(j.contains("\"cpu_rate_pct\":null"));
        }

        #[test]
        fn test_live_memory_limit_and_cpu_rate_cage() {
            // Proves Windows kernel accepts BOTH JOB_OBJECT_LIMIT_JOB_MEMORY & JobObjectCpuRateControlInformation
            let cfg = RunConfig {
                timeout_ms: Some(5000),
                memory_limit_mb: Some(256),
                cpu_rate_pct: Some(25),
                cwd: None,
                sanitize_env: true,
                json: true,
                command: "cmd.exe".into(),
                args: vec!["/c".into(), "echo caged_ok".into()],
            };
            let out = run_in_job(&cfg).expect("memory+cpu caged run_in_job failed");
            assert_eq!(out.exit_code, 0);
            assert!(!out.timed_out);
            assert_eq!(out.remaining_active, 0);
            assert!(out.total_processes >= 1);
            assert!(out.peak_job_memory_mb >= 0.0);
            assert_eq!(out.memory_limit_mb, Some(256));
            assert_eq!(out.cpu_rate_pct, Some(25));
            assert!(out.stdout.contains("caged_ok"), "stdout={}", out.stdout);
            let j = format_outcome_json(&out);
            assert!(j.contains("\"memory_limit_mb\":256"), "json={j}");
            assert!(j.contains("\"cpu_rate_pct\":25"), "json={j}");
            assert!(j.contains("\"total_processes\":"), "json={j}");
            assert!(j.contains("\"peak_job_memory_mb\":"), "json={j}");
        }

        #[test]
        fn test_live_timeout_kills_nested_tree_zero_orphans() {
            // Spawn cmd.exe -> child ping.exe sleeping 30s; enforce 400ms hard timeout and verify atomic 0-orphan reap.
            let cfg = RunConfig {
                timeout_ms: Some(1200),
                memory_limit_mb: Some(256),
                cpu_rate_pct: Some(25),
                cwd: None,
                sanitize_env: true,
                json: true,
                command: "cmd.exe".into(),
                args: vec!["/c".into(), "ping -n 30 127.0.0.1 >nul".into()],
            };
            let out = run_in_job(&cfg).expect("timeout job test failed");
            assert!(out.timed_out, "expected timed_out=true");
            assert!(out.reaped, "expected reaped=true");
            assert_eq!(out.exit_code, TIMEOUT_EXIT_CODE);
            assert_eq!(out.remaining_active, 0, "must leave 0 active job processes");
            assert!(
                out.total_processes >= 2,
                "expected >=2 procs in tree, got {}",
                out.total_processes
            );
            assert!(
                out.reap_ms < 2000.0,
                "expected atomic reap <2000ms, got {}ms",
                out.reap_ms
            );
        }
    }
}

#[cfg(windows)]
fn main() {
    win_impl::run_main();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("ap-winjob requires Windows Win32 Job Objects.");
    std::process::exit(2);
}
