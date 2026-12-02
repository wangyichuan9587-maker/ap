# `ap-winjob` — Zero-Race Win32 Job Object Resource-Caged Runner

A zero-dependency Rust executable that supervises child process trees on Windows using native Win32 Job Objects (`kernel32` FFI only).

## Key Guarantees

- **Zero Spawn-to-Assign Race**: Launches the child with `CREATE_SUSPENDED`, attaches it to an unnamed Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (no breakaway), and only then calls `ResumeThread`.
- **Atomic Process-Tree Reaping**: On wall-clock timeout (`--timeout <sec>`), parent crash, or lingering background descendants after root exit, `TerminateJobObject` + `CloseHandle` reaps every child and grandchild cleanly (`remaining_active: 0`).
- **Kernel Resource Cage**:
  - `--memory-limit-mb <N>`: Hard Win32 `JOB_OBJECT_LIMIT_JOB_MEMORY` RAM ceiling across the entire process tree.
  - `--cpu-rate <1..100>`: Hard Win32 `JobObjectCpuRateControlInformation` CPU percentage cap (`ENABLE | HARD_CAP`).
- **Ephemeral Child Env Sanitization (`--sanitize-env`)**: Scrubs leaked Electron variables (`NODE_OPTIONS`, `ELECTRON_RUN_AS_NODE`), enforces `PYTHONUTF8=1` and `PYTHONIOENCODING=utf-8`, and ensures loopback `NO_PROXY` (`127.0.0.1,localhost,::1`) when an HTTP proxy is configured — strictly on the child environment block without mutating the parent shell.

## Usage

```text
ap-winjob [--timeout <sec>] [--memory-limit-mb <N>] [--cpu-rate <1..100>] [--cwd <dir>] [--sanitize-env] [--json] -- <cmd> [args...]
ap-winjob --version
```

### Example (`--json`)

```bash
ap-winjob --timeout 30 --memory-limit-mb 512 --cpu-rate 50 --sanitize-env --json -- cmd.exe /c echo ok
```

JSON fields returned: `ok`, `file_path`, `working_directory`, `root_pid`, `exit_code`, `timed_out`, `reaped`, `remaining_active`, `total_processes`, `peak_job_memory_mb`, `memory_limit_mb`, `cpu_rate_pct`, `sanitized_env`, `elapsed_ms`, `reap_ms`, `stdout`, `stderr`.

## Cross-OS Workspace Compatibility

On non-Windows targets, `ap-winjob` compiles cleanly with a lightweight platform stub returning exit code `2` so multi-OS Cargo workspaces pass `cargo clippy --workspace` and `cargo test --workspace` without target-specific exclusions.
