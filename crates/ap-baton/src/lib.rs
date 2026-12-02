pub mod coord;
pub mod frontier;
pub mod graph;
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FactEntry {
    pub text: String,
    #[serde(default)]
    pub r#ref: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ref_hash: String,
    pub at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DriftedFact {
    pub text: String,
    #[serde(default)]
    pub r#ref: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DriftReport {
    pub head_drifted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_head: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drifted_facts: Vec<DriftedFact>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeadEndEntry {
    pub text: String,
    #[serde(default)]
    pub reason: String,
    pub at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WorkspaceSnapshot {
    pub cwd: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dirty_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dirty_files: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recent_files: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatonState {
    #[serde(default)]
    pub goal: String,
    #[serde(default)]
    pub constraints: Vec<String>,
    #[serde(default)]
    pub facts: Vec<FactEntry>,
    #[serde(default)]
    pub deadends: Vec<DeadEndEntry>,
    #[serde(default)]
    pub next_step: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub workspace: WorkspaceSnapshot,
}

impl Default for BatonState {
    fn default() -> Self {
        Self {
            goal: String::new(),
            constraints: Vec::new(),
            facts: Vec::new(),
            deadends: Vec::new(),
            next_step: String::new(),
            updated_at: now_iso_utc(),
            workspace: WorkspaceSnapshot::default(),
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "baton",
    about = "Compaction-proof state & cross-agent handoff capsule (<500 tokens)"
)]
struct Cli {
    /// Resolve `.baton/` in the primary git repo root when invoked inside a linked git worktree
    #[arg(long, global = true)]
    shared_worktree: bool,
    #[command(subcommand)]
    subcmd: SubCmd,
}

#[derive(Subcommand, Debug)]
enum SubCmd {
    /// Set goal, constraints, or immediate next step
    Set {
        #[arg(long)]
        goal: Option<String>,
        #[arg(long = "constraint")]
        constraints: Vec<String>,
        #[arg(long = "next")]
        next_step: Option<String>,
        #[arg(long)]
        reset: bool,
    },
    /// Append a verified ground-truth fact
    Fact {
        text: String,
        #[arg(long = "ref", default_value = "")]
        reference: String,
    },
    /// Record a falsified approach so future turns never repeat it
    Deadend {
        text: String,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Snapshot workspace & write history (ideal for PreCompact/Stop hooks)
    Checkpoint {
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Emit compact <500-token handoff packet (auto-includes .baton/graph.json when present)
    Resume {
        #[arg(long)]
        with_graph: bool,
        #[arg(long, default_value_t = 480)]
        max_tokens: usize,
        #[arg(long)]
        json: bool,
    },
    /// Record an immutable, addressable EvidenceNode observation in .baton/graph.json
    Observe {
        summary: String,
        #[arg(long, default_value = "cmd")]
        kind: String,
        #[arg(long = "ref", default_value = "")]
        reference: String,
        #[arg(long)]
        exit_code: Option<i32>,
        #[arg(long, default_value = "")]
        owner: String,
        #[arg(long)]
        json: bool,
    },
    /// Create a revisioned Hypothesis ClaimNode (checks dead-end collisions against falsified paths)
    Hypothesis {
        statement: String,
        #[arg(long = "evidence")]
        evidence: Vec<String>,
        #[arg(long = "assumptions")]
        assumptions: Vec<String>,
        #[arg(long = "depends-on")]
        depends_on: Vec<String>,
        #[arg(long = "frontier", default_value = "")]
        frontier_id: String,
        #[arg(long)]
        confidence: Option<f32>,
        #[arg(long = "triggers")]
        triggers: Vec<String>,
        #[arg(long, default_value = "")]
        owner: String,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// Revise a ClaimNode status/evidence/rebuttals/constraints in .baton/graph.json
    Revise {
        id: String,
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        statement: Option<String>,
        #[arg(long = "add-evidence")]
        add_evidence: Vec<String>,
        #[arg(long = "add-rebuttal")]
        add_rebuttals: Vec<String>,
        #[arg(long = "add-assumption")]
        add_assumptions: Vec<String>,
        #[arg(long)]
        constraint: Option<String>,
        #[arg(long)]
        confidence: Option<f32>,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect .baton/graph.json investigation graph (optionally running transitive drift check)
    Graph {
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        check_drift: bool,
        #[arg(long, default_value_t = 450)]
        max_tokens: usize,
        #[arg(long)]
        json: bool,
    },
    /// Export verified facts and falsified paths from .baton/graph.json for recall promotion
    Promote {
        #[arg(long)]
        store: Option<String>,
        #[arg(long, default_value = "")]
        scope: String,
        #[arg(long, default_value = "verified,falsified")]
        only: String,
        #[arg(long)]
        json: bool,
    },
    /// Reset active baton capsule (archives prior snapshot)
    Clear,
    /// Atomically claim a shared multi-agent resource with TTL expiry (exit 2 if held by another agent)
    Claim {
        resource: String,
        #[arg(long)]
        owner: String,
        #[arg(long, default_value_t = 900)]
        ttl: u64,
        #[arg(long, default_value = "")]
        note: String,
        #[arg(long)]
        json: bool,
    },
    /// Release a claimed shared resource
    Release {
        resource: String,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// List active & expired multi-agent resource claims
    Claims {
        #[arg(long)]
        json: bool,
    },
    /// Sub-15ms hybrid BM25 + CJK bigram semantic near-duplicate finder across ledgers, markdown & JSON indexes
    Dedup {
        query: String,
        files: Vec<PathBuf>,
        #[arg(short = 'k', long, default_value_t = 8)]
        top_k: usize,
        #[arg(long)]
        json: bool,
    },
    /// Multi-session orthogonal exploration frontier tracker (seed/mark/next/status/sync-stopped)
    Frontier {
        #[command(subcommand)]
        action: FrontierCmd,
    },
}

#[derive(Subcommand, Debug)]
enum FrontierCmd {
    /// Seed frontier entries from `ap atlas surface --json` or a manual axis+target
    Seed {
        #[arg(long)]
        store: Option<String>,
        #[arg(long)]
        from_json: Option<String>,
        #[arg(long)]
        stdin: bool,
        #[arg(long)]
        axis: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        module: Option<String>,
        #[arg(long)]
        note: Option<String>,
        #[arg(long, default_value_t = 85)]
        score: u32,
        /// Repeatable glob/substring exclusion pattern(s) to drop noisy items
        #[arg(short = 'x', long = "exclude")]
        exclude: Vec<String>,
        /// Optional newline-delimited file of exclusion patterns (`#` comments ignored)
        #[arg(long = "exclude-file")]
        exclude_file: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Mark a frontier entry by id or target substring as unvisited|probed|stopped|confirmed|deferred
    Mark {
        query: String,
        #[arg(long)]
        status: String,
        #[arg(long, default_value = "")]
        reason: String,
        #[arg(long = "ref", default_value = "")]
        evidence_ref: String,
        #[arg(long)]
        store: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Pick Top-K unvisited items prioritizing unexplored axes first
    Next {
        #[arg(long)]
        store: Option<String>,
        #[arg(short = 'k', long, default_value_t = 5)]
        top_k: usize,
        #[arg(long = "exclude-axis")]
        exclude_axes: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Compact axis-by-axis frontier coverage status (<250 tokens)
    Status {
        #[arg(long)]
        store: Option<String>,
        #[arg(short = 'k', long, default_value_t = 5)]
        top_k: usize,
        #[arg(long)]
        json: bool,
    },
    /// Mark unvisited items matching existing stopped/ledger text files as stopped
    SyncStopped {
        #[arg(long)]
        store: Option<String>,
        #[arg(long = "text-file")]
        text_files: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Objective coverage matrix, shallow-stop audit, and false-exhaustion pressure score
    Coverage {
        #[arg(long)]
        store: Option<String>,
        #[arg(short = 'k', long, default_value_t = 5)]
        top_k: usize,
        #[arg(long)]
        json: bool,
    },
    /// Rank unvisited high-priority targets & shallow stops to challenge premature exhaustion
    Challenge {
        #[arg(long)]
        store: Option<String>,
        #[arg(short = 'k', long, default_value_t = 5)]
        top_k: usize,
        #[arg(long = "exclude-axis")]
        exclude_axes: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Auto-ingest JSON outputs from variants, binary --surface, or --routes [--diff]
    Ingest {
        #[arg(long)]
        store: Option<String>,
        #[arg(long)]
        from_file: Option<String>,
        #[arg(long)]
        stdin: bool,
        #[arg(long)]
        kind: Option<String>,
        /// Repeatable glob/substring exclusion pattern(s) to drop noisy items
        #[arg(short = 'x', long = "exclude")]
        exclude: Vec<String>,
        /// Optional newline-delimited file of exclusion patterns (`#` comments ignored)
        #[arg(long = "exclude-file")]
        exclude_file: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

pub(crate) fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.trim().chars().take(max_chars).collect()
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

pub fn now_iso_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn now_compact_stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_millis())
        .unwrap_or(0);
    let days = (secs as i64).div_euclid(86400);
    let rem = (secs as i64).rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    format!("{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}-{millis:03}")
}

/// Pure-Rust zero-spawn `.git` / `commondir` linked-worktree root resolver (<0.2ms).
/// Returns `Some(main_repo_root)` when `start` is inside a linked git worktree whose `.git` file
/// points to `<main>/.git/worktrees/<name>` containing a `commondir` file.
pub fn resolve_git_common_root(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if dot_git.is_dir() {
            return None;
        }
        if dot_git.is_file() {
            let raw = fs::read_to_string(&dot_git).ok()?;
            let first_line = raw.lines().next()?.trim();
            let gitdir_raw = first_line
                .strip_prefix("gitdir:")
                .or_else(|| first_line.strip_prefix("GITDIR:"))?
                .trim();
            if gitdir_raw.is_empty() {
                return None;
            }
            let gitdir_path = {
                let p = PathBuf::from(gitdir_raw);
                if p.is_absolute() {
                    p
                } else {
                    dir.join(p)
                }
            };
            let commondir_file = gitdir_path.join("commondir");
            if !commondir_file.is_file() {
                return None;
            }
            let common_raw = fs::read_to_string(&commondir_file).ok()?;
            let common_trim = common_raw.trim();
            if common_trim.is_empty() {
                return None;
            }
            let common_git_dir = {
                let p = PathBuf::from(common_trim);
                if p.is_absolute() {
                    p
                } else {
                    gitdir_path.join(p)
                }
            };
            if !common_git_dir.exists() {
                return None;
            }
            let canon_git_dir = fs::canonicalize(&common_git_dir).unwrap_or(common_git_dir);
            let main_root = canon_git_dir.parent()?.to_path_buf();
            if main_root.is_dir() {
                return Some(main_root);
            }
            return None;
        }
        cur = dir.parent();
    }
    None
}

fn env_shared_worktree_enabled() -> bool {
    std::env::var("AP_SHARED_WORKTREE")
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

pub fn baton_dir(cwd: &Path) -> PathBuf {
    baton_dir_with_opts(cwd, env_shared_worktree_enabled())
}

pub fn baton_dir_with_opts(cwd: &Path, shared_worktree: bool) -> PathBuf {
    let base = match std::env::var("BATON_HOME") {
        Ok(v) if !v.trim().is_empty() => PathBuf::from(v),
        _ => {
            let local = cwd.join(".baton");
            if local.exists() {
                local
            } else if let Some(main_root) = resolve_git_common_root(cwd) {
                let shared = main_root.join(".baton");
                if shared_worktree || shared.exists() {
                    shared
                } else {
                    local
                }
            } else {
                local
            }
        }
    };
    let _ = fs::create_dir_all(base.join("history"));
    let gi = base.join(".gitignore");
    if !gi.exists() {
        let _ = fs::write(&gi, "*\n");
    }
    base
}

pub fn load_state_strict(base: &Path) -> Result<BatonState, String> {
    let p = base.join("state.json");
    if !p.exists() {
        return Ok(BatonState::default());
    }
    let mut last_err = String::new();
    for attempt in 0..8u64 {
        match fs::read_to_string(&p) {
            Ok(s) => match serde_json::from_str::<BatonState>(&s) {
                Ok(parsed) => return Ok(parsed),
                Err(e) => {
                    last_err = format!("corrupt baton state {}: {e}", p.display());
                    if attempt < 2 {
                        std::thread::sleep(std::time::Duration::from_millis(6 + attempt * 5));
                        continue;
                    }
                    return Err(last_err);
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BatonState::default()),
            Err(e) => {
                last_err = format!("cannot read baton state {}: {e}", p.display());
                if attempt < 7 {
                    std::thread::sleep(std::time::Duration::from_millis(8 + attempt * 5));
                }
            }
        }
    }
    Err(last_err)
}

pub fn load_state(base: &Path) -> BatonState {
    load_state_strict(base).unwrap_or_default()
}

pub(crate) fn fnv1a64_file(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in &bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    Some(format!("{hash:016x}"))
}

fn is_line_spec_segment(seg: &str) -> bool {
    let mut saw_part = false;
    for part in seg.split('-') {
        let digits = part.strip_prefix('L').unwrap_or(part);
        if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        saw_part = true;
    }
    saw_part
}

pub fn extract_ref_path(reference: &str) -> Option<&str> {
    let mut s = reference.trim();
    if s.is_empty() || s.starts_with("http://") || s.starts_with("https://") {
        return None;
    }
    for _ in 0..2 {
        let Some((prefix, tail)) = s.rsplit_once(':') else {
            break;
        };
        if prefix.len() <= 1 || !is_line_spec_segment(tail) {
            break;
        }
        s = prefix;
    }
    let s = s.trim();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

pub(crate) fn resolve_ref_path(cwd: &Path, path_str: &str) -> PathBuf {
    let p = Path::new(path_str);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

pub fn probe_workspace(cwd: &Path) -> WorkspaceSnapshot {
    let mut snap = WorkspaceSnapshot {
        cwd: cwd.to_string_lossy().to_string(),
        ..Default::default()
    };
    if let Ok(out) = Command::new("git")
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .current_dir(cwd)
        .output()
    {
        if out.status.success() {
            let branch = String::from_utf8_lossy(&out.stdout).trim().to_string();
            snap.git_branch = Some(branch);
            if let Ok(head_out) = Command::new("git")
                .args(["rev-parse", "--short", "HEAD"])
                .current_dir(cwd)
                .output()
            {
                if head_out.status.success() {
                    let h = String::from_utf8_lossy(&head_out.stdout).trim().to_string();
                    if !h.is_empty() {
                        snap.git_head = Some(h);
                    }
                }
            }
            if let Ok(st_out) = Command::new("git")
                .args(["status", "--short"])
                .current_dir(cwd)
                .output()
            {
                let dirty: Vec<String> = String::from_utf8_lossy(&st_out.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(String::from)
                    .collect();
                snap.dirty_count = Some(dirty.len());
                snap.dirty_files = Some(dirty.into_iter().take(10).collect());
                return snap;
            }
        }
    }

    let mut files: Vec<(u64, String)> = Vec::new();
    if let Ok(rd) = fs::read_dir(cwd) {
        for entry in rd.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_file() && !name.starts_with('.') {
                let mtime = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                files.push((mtime, name));
            }
        }
    }
    files.sort_by_key(|a| std::cmp::Reverse(a.0));
    snap.recent_files = Some(files.into_iter().take(8).map(|(_, n)| n).collect());
    snap
}

pub fn verify_state_drift(
    state: &BatonState,
    cwd: &Path,
    live_ws: &WorkspaceSnapshot,
) -> DriftReport {
    let head_drifted = match (&state.workspace.git_head, &live_ws.git_head) {
        (Some(saved), Some(curr)) => !saved.is_empty() && !curr.is_empty() && saved != curr,
        _ => false,
    };
    let mut drifted_facts = Vec::new();
    for f in &state.facts {
        if f.ref_hash.is_empty() || f.r#ref.is_empty() {
            continue;
        }
        let Some(path_str) = extract_ref_path(&f.r#ref) else {
            continue;
        };
        let resolved = resolve_ref_path(cwd, path_str);
        if !resolved.exists() {
            drifted_facts.push(DriftedFact {
                text: f.text.clone(),
                r#ref: f.r#ref.clone(),
                reason: "deleted".to_string(),
            });
        } else if fnv1a64_file(&resolved).as_deref() != Some(f.ref_hash.as_str()) {
            drifted_facts.push(DriftedFact {
                text: f.text.clone(),
                r#ref: f.r#ref.clone(),
                reason: "modified".to_string(),
            });
        }
    }
    DriftReport {
        head_drifted,
        saved_head: state.workspace.git_head.clone(),
        current_head: live_ws.git_head.clone(),
        drifted_facts,
    }
}

pub fn render_markdown(state: &BatonState) -> String {
    render_markdown_with_drift(state, None)
}

pub fn render_markdown_with_drift(state: &BatonState, drift: Option<&DriftReport>) -> String {
    let mut lines = vec![format!("# BATON HANDOFF ({})", state.updated_at)];
    if let Some(dr) = drift {
        if dr.head_drifted || !dr.drifted_facts.is_empty() {
            let mut parts = Vec::new();
            if dr.head_drifted {
                parts.push(format!(
                    "HEAD moved {} -> {}",
                    dr.saved_head.as_deref().unwrap_or("?"),
                    dr.current_head.as_deref().unwrap_or("?")
                ));
            }
            if !dr.drifted_facts.is_empty() {
                parts.push(format!("{} fact(s) drifted", dr.drifted_facts.len()));
            }
            lines.push(format!("> [DRIFT WARNING] {}", parts.join("; ")));
        }
    }
    if !state.goal.is_empty() {
        lines.push(format!("**Goal**: {}", state.goal));
    }
    if !state.constraints.is_empty() {
        let start = state.constraints.len().saturating_sub(6);
        lines.push(format!(
            "**Constraints**: {}",
            state.constraints[start..].join(" | ")
        ));
    }
    if !state.next_step.is_empty() {
        lines.push(format!("**Next Immediate Step**: {}", state.next_step));
    }
    if let Some(branch) = &state.workspace.git_branch {
        let cnt = state.workspace.dirty_count.unwrap_or(0);
        let dirty_preview = state
            .workspace
            .dirty_files
            .as_ref()
            .filter(|d| !d.is_empty())
            .map(|d| {
                let take_n = d.len().min(5);
                format!(": {}", d[..take_n].join(", "))
            })
            .unwrap_or_default();
        lines.push(format!(
            "**Git**: `{branch}` ({cnt} modified{dirty_preview})"
        ));
    } else if let Some(recent) = &state.workspace.recent_files {
        if !recent.is_empty() {
            let take_n = recent.len().min(6);
            lines.push(format!("**Recent Files**: {}", recent[..take_n].join(", ")));
        }
    }

    if !state.facts.is_empty() {
        lines.push("\n## Verified Facts".to_string());
        let start = state.facts.len().saturating_sub(8);
        for f in &state.facts[start..] {
            let r = if f.r#ref.is_empty() {
                String::new()
            } else {
                format!(" (`{}`)", f.r#ref)
            };
            let drift_tag = drift
                .and_then(|dr| {
                    dr.drifted_facts
                        .iter()
                        .find(|df| df.text == f.text && df.r#ref == f.r#ref)
                })
                .map(|df| format!(" [DRIFTED: {}]", df.reason))
                .unwrap_or_default();
            lines.push(format!("- {}{r}{drift_tag}", f.text));
        }
    }

    if !state.deadends.is_empty() {
        lines.push("\n## Dead-Ends (DO NOT RETRY)".to_string());
        let start = state.deadends.len().saturating_sub(8);
        for d in &state.deadends[start..] {
            let why = if d.reason.is_empty() {
                String::new()
            } else {
                format!(" — {}", d.reason)
            };
            lines.push(format!("- [x] {}{why}", d.text));
        }
    }

    format!("{}\n", lines.join("\n").trim())
}

pub fn save_state(
    base: &Path,
    cwd: &Path,
    state: &mut BatonState,
    snapshot_history: bool,
) -> String {
    state.updated_at = now_iso_utc();
    state.workspace = probe_workspace(cwd);
    let state_path = base.join("state.json");
    let _lock = frontier::acquire_file_lock(&state_path).ok();
    if let Ok(js) = serde_json::to_string_pretty(state) {
        let _ = frontier::atomic_write_text(&state_path, &js);
        if snapshot_history {
            let hist_dir = base.join("history");
            let _ = fs::create_dir_all(&hist_dir);
            let _ = frontier::atomic_write_text(
                &hist_dir.join(format!("baton-{}.json", now_compact_stamp())),
                &js,
            );
            if let Ok(rd) = fs::read_dir(&hist_dir) {
                let mut snaps: Vec<PathBuf> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .map(|s| s.starts_with("baton-") && s.ends_with(".json"))
                            .unwrap_or(false)
                    })
                    .collect();
                snaps.sort();
                if snaps.len() > 20 {
                    for old in &snaps[..snaps.len() - 20] {
                        let _ = fs::remove_file(old);
                    }
                }
            }
        }
    }
    let md = render_markdown(state);
    let _ = frontier::atomic_write_text(&base.join("HANDOFF.md"), &md);
    md
}

pub fn run_cli(args: &[String]) -> i32 {
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return code;
        }
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let base = baton_dir_with_opts(&cwd, cli.shared_worktree || env_shared_worktree_enabled());

    match cli.subcmd {
        SubCmd::Clear => {
            let mut empty = BatonState::default();
            save_state(&base, &cwd, &mut empty, true);
            println!("[baton] active state cleared (previous snapshot archived).");
            0
        }
        SubCmd::Set {
            goal,
            constraints,
            next_step,
            reset,
        } => {
            let mut state = if reset {
                BatonState::default()
            } else {
                match load_state_strict(&base) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("[baton] {e} (use --reset to overwrite)");
                        return 1;
                    }
                }
            };
            if let Some(g) = goal {
                state.goal = truncate_chars(&g, 240);
            }
            for c in constraints {
                let clean = truncate_chars(&c, 160);
                if !clean.is_empty() && !state.constraints.contains(&clean) {
                    state.constraints.push(clean);
                }
            }
            if let Some(n) = next_step {
                state.next_step = truncate_chars(&n, 240);
            }
            let md = save_state(&base, &cwd, &mut state, false);
            let tok = md.len().div_ceil(4).max(1);
            println!("[baton] updated (~{tok} tokens)");
            0
        }
        SubCmd::Fact { text, reference } => {
            let mut state = match load_state_strict(&base) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[baton] {e}");
                    return 1;
                }
            };
            let clean_text = truncate_chars(&text, 220);
            let clean_ref = truncate_chars(&reference, 120);
            let ref_hash = extract_ref_path(&clean_ref)
                .and_then(|p| fnv1a64_file(&resolve_ref_path(&cwd, p)))
                .unwrap_or_default();
            if let Some(existing) = state.facts.iter_mut().find(|f| f.text == clean_text) {
                if !clean_ref.is_empty() {
                    existing.r#ref = clean_ref;
                    existing.ref_hash = ref_hash;
                    existing.at = now_iso_utc();
                }
            } else {
                state.facts.push(FactEntry {
                    text: clean_text,
                    r#ref: clean_ref,
                    ref_hash,
                    at: now_iso_utc(),
                });
                if state.facts.len() > 12 {
                    let drain_n = state.facts.len() - 12;
                    state.facts.drain(0..drain_n);
                }
            }
            let md = save_state(&base, &cwd, &mut state, false);
            let tok = md.len().div_ceil(4).max(1);
            println!(
                "[baton] recorded fact ({} active, ~{tok} tok)",
                state.facts.len()
            );
            0
        }
        SubCmd::Deadend { text, reason } => {
            let mut state = match load_state_strict(&base) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[baton] {e}");
                    return 1;
                }
            };
            let clean_text = truncate_chars(&text, 220);
            if !state.deadends.iter().any(|d| d.text == clean_text) {
                state.deadends.push(DeadEndEntry {
                    text: clean_text,
                    reason: truncate_chars(&reason, 160),
                    at: now_iso_utc(),
                });
                if state.deadends.len() > 12 {
                    let drain_n = state.deadends.len() - 12;
                    state.deadends.drain(0..drain_n);
                }
            }
            let md = save_state(&base, &cwd, &mut state, false);
            let tok = md.len().div_ceil(4).max(1);
            println!(
                "[baton] recorded dead-end ({} active, ~{tok} tok)",
                state.deadends.len()
            );
            0
        }
        SubCmd::Checkpoint { note } => {
            let mut state = match load_state_strict(&base) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[baton] {e}");
                    return 1;
                }
            };
            if !note.trim().is_empty() {
                state.next_step = truncate_chars(&note, 240);
            }
            let md = save_state(&base, &cwd, &mut state, true);
            let tok = md.len().div_ceil(4).max(1);
            println!("[baton] checkpoint saved (~{tok} tokens)");
            0
        }
        SubCmd::Resume {
            with_graph,
            max_tokens,
            json,
        } => {
            let mut state = match load_state_strict(&base) {
                Ok(s) => s,
                Err(e) => {
                    frontier::emit_err(json, &format!("[baton] {e}"));
                    return 1;
                }
            };
            let live_ws = probe_workspace(&cwd);
            let drift = verify_state_drift(&state, &cwd, &live_ws);
            state.workspace = live_ws;

            let load_graph = with_graph || graph::graph_exists(&base);
            let (graph_opt, graph_drift_opt) = if load_graph {
                match graph::load_graph_strict(&base) {
                    Ok(mut g) => {
                        let gdr = graph::verify_graph_drift(&mut g, &cwd);
                        if gdr.changed {
                            let _ = graph::save_graph(&base, &mut g);
                        }
                        (Some(g), Some(gdr))
                    }
                    Err(e) => {
                        frontier::emit_err(json, &format!("[baton] {e}"));
                        return 1;
                    }
                }
            } else {
                (None, None)
            };

            if json {
                let mut val = serde_json::to_value(&state)
                    .unwrap_or_else(|_| serde_json::Value::Object(serde_json::Map::new()));
                if let Some(obj) = val.as_object_mut() {
                    if let Ok(dv) = serde_json::to_value(&drift) {
                        obj.insert("drift".to_string(), dv);
                    }
                    if let Some(ref g) = graph_opt {
                        if let Ok(gv) = serde_json::to_value(g) {
                            obj.insert("graph".to_string(), gv);
                        }
                    }
                    if let Some(ref gdr) = graph_drift_opt {
                        if let Ok(gdv) = serde_json::to_value(gdr) {
                            obj.insert("graph_drift".to_string(), gdv);
                        }
                    }
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".to_string())
                );
            } else if graph_opt.is_some() {
                print!(
                    "{}",
                    graph::render_handoff_with_graph(
                        &state,
                        graph_opt.as_ref(),
                        Some(&drift),
                        graph_drift_opt.as_ref(),
                        max_tokens,
                    )
                );
            } else {
                print!("{}", render_markdown_with_drift(&state, Some(&drift)));
            }
            0
        }
        SubCmd::Observe {
            summary,
            kind,
            reference,
            exit_code,
            owner,
            json,
        } => graph::run_observe(
            &base, &cwd, &summary, &kind, &reference, exit_code, &owner, json,
        ),
        SubCmd::Hypothesis {
            statement,
            evidence,
            assumptions,
            depends_on,
            frontier_id,
            confidence,
            triggers,
            owner,
            force,
            json,
        } => graph::run_hypothesis(
            &base,
            &cwd,
            &statement,
            evidence,
            assumptions,
            depends_on,
            &frontier_id,
            confidence,
            triggers,
            &owner,
            force,
            json,
        ),
        SubCmd::Revise {
            id,
            status,
            statement,
            add_evidence,
            add_rebuttals,
            add_assumptions,
            constraint,
            confidence,
            reason,
            json,
        } => {
            let parsed_status = match status {
                Some(ref s) if !s.trim().is_empty() => match graph::ClaimStatus::parse(s) {
                    Ok(st) => Some(st),
                    Err(e) => {
                        frontier::emit_err(json, &format!("[baton revise] {e}"));
                        return 2;
                    }
                },
                _ => None,
            };
            graph::run_revise(
                &base,
                &id,
                graph::ReviseOpts {
                    status: parsed_status,
                    statement,
                    add_evidence,
                    add_rebuttals,
                    add_assumptions,
                    constraint,
                    confidence,
                    reason,
                },
                json,
            )
        }
        SubCmd::Graph {
            status,
            check_drift,
            max_tokens,
            json,
        } => graph::run_graph_view(
            &base,
            &cwd,
            status.as_deref(),
            check_drift,
            max_tokens,
            json,
        ),
        SubCmd::Promote {
            store: _,
            scope,
            only,
            json,
        } => graph::run_promote_export(&base, &only, &scope, json),
        SubCmd::Claim {
            resource,
            owner,
            ttl,
            note,
            json,
        } => coord::run_claim(&resource, &owner, ttl, &note, json),
        SubCmd::Release {
            resource,
            owner,
            force,
            json,
        } => coord::run_release(&resource, owner.as_deref(), force, json),
        SubCmd::Claims { json } => coord::run_claims_list(json),
        SubCmd::Dedup {
            query,
            files,
            top_k,
            json,
        } => coord::run_dedup(&query, &files, top_k, json),
        SubCmd::Frontier { action } => match action {
            FrontierCmd::Seed {
                store,
                from_json,
                stdin,
                axis,
                target,
                module,
                note,
                score,
                exclude,
                exclude_file,
                json,
            } => {
                let mut merged_excl = exclude;
                if let Some(ref ef) = exclude_file {
                    match frontier::load_exclude_file(Path::new(ef)) {
                        Ok(pats) => merged_excl.extend(pats),
                        Err(e) => {
                            frontier::emit_err(
                                json,
                                &format!("[baton frontier] cannot read --exclude-file `{ef}`: {e}"),
                            );
                            return 2;
                        }
                    }
                }
                frontier::run_frontier_seed(
                    &cwd,
                    &frontier::FrontierSeedOpts {
                        store: store.as_deref(),
                        from_json: from_json.as_deref(),
                        from_stdin: stdin,
                        axis: axis.as_deref(),
                        target: target.as_deref(),
                        module: module.as_deref(),
                        note: note.as_deref(),
                        score,
                        excludes: &merged_excl,
                        as_json: json,
                    },
                )
            }
            FrontierCmd::Mark {
                query,
                status,
                reason,
                evidence_ref,
                store,
                json,
            } => frontier::run_frontier_mark(
                &cwd,
                store.as_deref(),
                &query,
                &status,
                &reason,
                &evidence_ref,
                json,
            ),
            FrontierCmd::Next {
                store,
                top_k,
                exclude_axes,
                json,
            } => frontier::run_frontier_next(&cwd, store.as_deref(), top_k, &exclude_axes, json),
            FrontierCmd::Status { store, top_k, json } => {
                frontier::run_frontier_status(&cwd, store.as_deref(), top_k, json)
            }
            FrontierCmd::SyncStopped {
                store,
                text_files,
                json,
            } => frontier::run_frontier_sync_stopped(&cwd, store.as_deref(), &text_files, json),
            FrontierCmd::Coverage { store, top_k, json } => {
                frontier::run_frontier_coverage(&cwd, store.as_deref(), top_k, json)
            }
            FrontierCmd::Challenge {
                store,
                top_k,
                exclude_axes,
                json,
            } => {
                frontier::run_frontier_challenge(&cwd, store.as_deref(), top_k, &exclude_axes, json)
            }
            FrontierCmd::Ingest {
                store,
                from_file,
                stdin,
                kind,
                exclude,
                exclude_file,
                json,
            } => {
                let mut merged_excl = exclude;
                if let Some(ref ef) = exclude_file {
                    match frontier::load_exclude_file(Path::new(ef)) {
                        Ok(pats) => merged_excl.extend(pats),
                        Err(e) => {
                            frontier::emit_err(
                                json,
                                &format!("[baton frontier] cannot read --exclude-file `{ef}`: {e}"),
                            );
                            return 2;
                        }
                    }
                }
                frontier::run_frontier_ingest_with_excludes(
                    &cwd,
                    store.as_deref(),
                    from_file.as_deref(),
                    stdin,
                    kind.as_deref(),
                    &merged_excl,
                    json,
                )
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_ref_path_strips_line_ranges_without_breaking_windows_drive() {
        assert_eq!(extract_ref_path("src/app.rs:42"), Some("src/app.rs"));
        assert_eq!(extract_ref_path("src/app.rs:42:7"), Some("src/app.rs"));
        assert_eq!(extract_ref_path("src/app.rs:L10-L25"), Some("src/app.rs"));
        assert_eq!(
            extract_ref_path(r"C:\repo\src\app.rs:12"),
            Some(r"C:\repo\src\app.rs")
        );
        assert_eq!(extract_ref_path("https://example.com:8443/x"), None);
    }

    #[test]
    fn verify_state_drift_detects_modified_deleted_and_head_drift() {
        let dir = std::env::temp_dir().join(format!("ap_baton_drift_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fp = dir.join("config.rs");
        fs::write(&fp, "pub const TIMEOUT_MS: u64 = 3000;\n").unwrap();
        let h = fnv1a64_file(&fp).unwrap();

        let state = BatonState {
            goal: "verify drift".to_string(),
            facts: vec![FactEntry {
                text: "timeout is 3000ms".to_string(),
                r#ref: "config.rs:1".to_string(),
                ref_hash: h,
                at: now_iso_utc(),
            }],
            workspace: WorkspaceSnapshot {
                cwd: dir.to_string_lossy().to_string(),
                git_branch: Some("main".to_string()),
                git_head: Some("aaaa111".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let same_ws = WorkspaceSnapshot {
            git_head: Some("aaaa111".to_string()),
            ..Default::default()
        };
        let clean = verify_state_drift(&state, &dir, &same_ws);
        assert!(!clean.head_drifted);
        assert!(clean.drifted_facts.is_empty());

        fs::write(&fp, "pub const TIMEOUT_MS: u64 = 9000;\n").unwrap();
        let moved_ws = WorkspaceSnapshot {
            git_head: Some("bbbb222".to_string()),
            ..Default::default()
        };
        let drifted = verify_state_drift(&state, &dir, &moved_ws);
        assert!(drifted.head_drifted);
        assert_eq!(drifted.drifted_facts.len(), 1);
        assert_eq!(drifted.drifted_facts[0].reason, "modified");
        let md = render_markdown_with_drift(&state, Some(&drifted));
        assert!(md.contains("[DRIFT WARNING]"));
        assert!(md.contains("[DRIFTED: modified]"));

        fs::remove_file(&fp).unwrap();
        let deleted = verify_state_drift(&state, &dir, &moved_ws);
        assert_eq!(deleted.drifted_facts[0].reason, "deleted");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zero_spawn_git_worktree_commondir_resolves_shared_baton_dir() {
        let base = std::env::temp_dir().join(format!("ap_baton_wt_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let main_repo = base.join("main-repo");
        let wt_meta = main_repo.join(".git").join("worktrees").join("w1");
        let wt_dir = base.join("w1");
        let wt_nested = wt_dir.join("src").join("pkg");
        fs::create_dir_all(&wt_meta).unwrap();
        fs::create_dir_all(&wt_nested).unwrap();
        fs::write(wt_meta.join("commondir"), "../..\n").unwrap();
        fs::write(
            wt_dir.join(".git"),
            format!("gitdir: {}\n", wt_meta.to_string_lossy().replace('\\', "/")),
        )
        .unwrap();

        let resolved = resolve_git_common_root(&wt_nested).expect("must resolve linked worktree");
        assert_eq!(
            fs::canonicalize(&resolved).unwrap(),
            fs::canonicalize(&main_repo).unwrap()
        );
        assert!(resolve_git_common_root(&main_repo).is_none());

        // Automatically attaches when main repo already has `.baton/`
        fs::create_dir_all(main_repo.join(".baton")).unwrap();
        let auto_dir = baton_dir_with_opts(&wt_nested, false);
        assert_eq!(
            fs::canonicalize(&auto_dir).unwrap(),
            fs::canonicalize(main_repo.join(".baton")).unwrap()
        );

        // Local `.baton/` takes precedence if created directly in worktree
        fs::create_dir_all(wt_nested.join(".baton")).unwrap();
        let local_dir = baton_dir_with_opts(&wt_nested, true);
        assert_eq!(
            fs::canonicalize(&local_dir).unwrap(),
            fs::canonicalize(wt_nested.join(".baton")).unwrap()
        );

        let _ = fs::remove_dir_all(&base);
    }
}
