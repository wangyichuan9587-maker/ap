use crate::coord::tokenize_hybrid;
use crate::frontier::{acquire_file_lock, atomic_write_text, emit_err};
use crate::{
    extract_ref_path, fnv1a64_file, now_iso_utc, resolve_ref_path, truncate_chars, BatonState,
    DriftReport,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_EVIDENCE_NODES: usize = 64;
const MAX_CLAIM_NODES: usize = 48;
const MAX_ACTIVE_CONSTRAINTS: usize = 12;
const MAX_CLAIM_HISTORY: usize = 5;

fn default_confidence() -> f32 {
    0.5
}

fn default_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    FileSlice,
    CommandOutput,
    SieveArchive,
    RuntimeTrace,
    TestResult,
    Metric,
}

impl EvidenceKind {
    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "file" | "file_slice" | "slice" | "code" => Self::FileSlice,
            "cmd" | "command" | "command_output" | "shell" => Self::CommandOutput,
            "sieve" | "sieve_archive" | "archive" => Self::SieveArchive,
            "trace" | "runtime_trace" | "stack" | "log" => Self::RuntimeTrace,
            "test" | "test_result" | "repro" => Self::TestResult,
            "metric" | "bench" | "perf" => Self::Metric,
            _ => Self::CommandOutput,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FileSlice => "file_slice",
            Self::CommandOutput => "command_output",
            Self::SieveArchive => "sieve_archive",
            Self::RuntimeTrace => "runtime_trace",
            Self::TestResult => "test_result",
            Self::Metric => "metric",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceNode {
    pub id: String,
    pub kind: EvidenceKind,
    pub summary: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub r#ref: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ref_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClaimKind {
    Hypothesis,
    VerifiedFact,
    FalsifiedPath,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClaimStatus {
    Open,
    Testing,
    Verified,
    Falsified,
    Invalidated,
    Superseded,
}

impl ClaimStatus {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "testing" | "in_progress" => Ok(Self::Testing),
            "verified" | "confirmed" | "fact" => Ok(Self::Verified),
            "falsified" | "rejected" | "deadend" => Ok(Self::Falsified),
            "invalidated" | "stale" => Ok(Self::Invalidated),
            "superseded" => Ok(Self::Superseded),
            other => Err(format!(
                "invalid claim status `{other}`; expected open|testing|verified|falsified|invalidated|superseded"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Testing => "testing",
            Self::Verified => "verified",
            Self::Falsified => "falsified",
            Self::Invalidated => "invalidated",
            Self::Superseded => "superseded",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimRevision {
    pub revision: u32,
    pub status: ClaimStatus,
    pub note: String,
    pub at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimNode {
    pub id: String,
    pub revision: u32,
    pub kind: ClaimKind,
    pub status: ClaimStatus,
    pub statement: String,
    #[serde(default = "default_confidence")]
    pub confidence: f32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumptions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rebuttal_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub derived_constraints: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub triggers: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub frontier_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub invalidation_reason: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<ClaimRevision>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DerivedConstraint {
    pub id: String,
    pub text: String,
    pub source_claim_id: String,
    #[serde(default = "default_active")]
    pub active: bool,
    pub created_at: String,
}

fn default_active() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvestigationGraph {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub next_seq: u64,
    #[serde(default)]
    pub evidence: Vec<EvidenceNode>,
    #[serde(default)]
    pub claims: Vec<ClaimNode>,
    #[serde(default)]
    pub next_constraints: Vec<DerivedConstraint>,
}

impl Default for InvestigationGraph {
    fn default() -> Self {
        Self {
            schema_version: 1,
            updated_at: now_iso_utc(),
            next_seq: 0,
            evidence: Vec::new(),
            claims: Vec::new(),
            next_constraints: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadEndCollision {
    pub claim_id: String,
    pub statement: String,
    pub similarity: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rebuttal_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub derived_constraints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DriftedEvidence {
    pub evidence_id: String,
    pub r#ref: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InvalidatedClaimInfo {
    pub claim_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RecheckAdvisory {
    pub claim_id: String,
    pub evidence_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GraphDriftReport {
    pub changed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drifted_evidence: Vec<DriftedEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invalidated_claims: Vec<InvalidatedClaimInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recheck_advisories: Vec<RecheckAdvisory>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromotionRecord {
    pub claim_id: String,
    pub kind: String,
    pub triggers: String,
    pub rule: String,
    pub evidence_ref: String,
    pub derived_constraint: String,
    pub assumptions: String,
    pub scope: String,
}

#[derive(Debug, Default)]
pub struct ReviseOpts {
    pub status: Option<ClaimStatus>,
    pub statement: Option<String>,
    pub add_evidence: Vec<String>,
    pub add_rebuttals: Vec<String>,
    pub add_assumptions: Vec<String>,
    pub constraint: Option<String>,
    pub confidence: Option<f32>,
    pub reason: Option<String>,
}

pub fn graph_path(base: &Path) -> PathBuf {
    base.join("graph.json")
}

pub fn graph_exists(base: &Path) -> bool {
    graph_path(base).is_file()
}

pub fn load_graph_strict(base: &Path) -> Result<InvestigationGraph, String> {
    let p = graph_path(base);
    if !p.exists() {
        return Ok(InvestigationGraph::default());
    }
    let mut last_err = String::new();
    for attempt in 0..8u64 {
        match fs::read_to_string(&p) {
            Ok(s) => match serde_json::from_str::<InvestigationGraph>(&s) {
                Ok(parsed) => return Ok(parsed),
                Err(e) => {
                    last_err = format!("corrupt baton graph {}: {e}", p.display());
                    if attempt < 2 {
                        std::thread::sleep(std::time::Duration::from_millis(6 + attempt * 5));
                        continue;
                    }
                    return Err(last_err);
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(InvestigationGraph::default());
            }
            Err(e) => {
                last_err = format!("cannot read baton graph {}: {e}", p.display());
                if attempt < 7 {
                    std::thread::sleep(std::time::Duration::from_millis(8 + attempt * 5));
                }
            }
        }
    }
    Err(last_err)
}

pub fn save_graph(base: &Path, graph: &mut InvestigationGraph) -> Result<(), String> {
    let _ = fs::create_dir_all(base);
    let p = graph_path(base);
    let _lock = acquire_file_lock(&p)?;
    graph.schema_version = 1;
    graph.updated_at = now_iso_utc();
    let js = serde_json::to_string_pretty(graph).map_err(|e| e.to_string())?;
    atomic_write_text(&p, &js)
}

fn alloc_id(graph: &mut InvestigationGraph, prefix: &str) -> String {
    graph.next_seq = graph.next_seq.saturating_add(1);
    format!("{prefix}_{:03}", graph.next_seq)
}

fn parse_csv_items(raw: &[String], max_chars: usize) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw {
        for part in item.split(',') {
            let clean = truncate_chars(part, max_chars);
            if !clean.is_empty() && !out.contains(&clean) {
                out.push(clean);
            }
        }
    }
    out
}

fn prune_graph_caps(graph: &mut InvestigationGraph) {
    // Prune evidence only when exceeding MAX_EVIDENCE_NODES, evicting oldest unreferenced first.
    if graph.evidence.len() > MAX_EVIDENCE_NODES {
        let mut referenced: HashSet<String> = HashSet::new();
        for c in &graph.claims {
            for id in &c.evidence_ids {
                referenced.insert(id.clone());
            }
            for id in &c.rebuttal_ids {
                referenced.insert(id.clone());
            }
        }
        while graph.evidence.len() > MAX_EVIDENCE_NODES {
            if let Some(idx) = graph
                .evidence
                .iter()
                .position(|e| !referenced.contains(&e.id))
            {
                graph.evidence.remove(idx);
            } else {
                graph.evidence.remove(0);
            }
        }
    }

    // Prune claims prioritizing active/falsified over superseded.
    if graph.claims.len() > MAX_CLAIM_NODES {
        while graph.claims.len() > MAX_CLAIM_NODES {
            if let Some(idx) = graph
                .claims
                .iter()
                .position(|c| c.status == ClaimStatus::Superseded)
            {
                graph.claims.remove(idx);
            } else if let Some(idx) = graph
                .claims
                .iter()
                .position(|c| c.status == ClaimStatus::Invalidated)
            {
                graph.claims.remove(idx);
            } else {
                graph.claims.remove(0);
            }
        }
    }

    // Cap active constraints to MAX_ACTIVE_CONSTRAINTS.
    let active_count = graph.next_constraints.iter().filter(|c| c.active).count();
    if active_count > MAX_ACTIVE_CONSTRAINTS {
        let mut excess = active_count - MAX_ACTIVE_CONSTRAINTS;
        for c in &mut graph.next_constraints {
            if c.active && excess > 0 {
                c.active = false;
                excess -= 1;
            }
        }
    }
    if graph.next_constraints.len() > MAX_ACTIVE_CONSTRAINTS * 2 {
        let drain_n = graph.next_constraints.len() - MAX_ACTIVE_CONSTRAINTS * 2;
        graph.next_constraints.drain(0..drain_n);
    }
}

pub fn add_evidence(
    graph: &mut InvestigationGraph,
    cwd: &Path,
    summary: &str,
    kind: EvidenceKind,
    reference: &str,
    exit_code: Option<i32>,
    owner: &str,
) -> EvidenceNode {
    let clean_summary = truncate_chars(summary, 220);
    let clean_ref = truncate_chars(reference, 140);
    let ref_hash = if clean_ref.starts_with("sieve:") {
        String::new()
    } else {
        extract_ref_path(&clean_ref)
            .and_then(|p| fnv1a64_file(&resolve_ref_path(cwd, p)))
            .unwrap_or_default()
    };
    let node = EvidenceNode {
        id: alloc_id(graph, "ev"),
        kind,
        summary: clean_summary,
        r#ref: clean_ref,
        ref_hash,
        exit_code,
        owner: truncate_chars(owner, 64),
        created_at: now_iso_utc(),
    };
    graph.evidence.push(node.clone());
    prune_graph_caps(graph);
    node
}

fn token_set(text: &str) -> HashSet<String> {
    tokenize_hybrid(text).into_iter().collect()
}

pub fn find_deadend_collisions(
    graph: &InvestigationGraph,
    statement: &str,
    triggers: &[String],
) -> Vec<DeadEndCollision> {
    let q_toks = token_set(statement);
    let q_trigs: HashSet<String> = triggers
        .iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    let mut hits = Vec::new();
    for c in &graph.claims {
        if c.status != ClaimStatus::Falsified {
            continue;
        }
        let c_toks = token_set(&c.statement);
        let inter = q_toks.intersection(&c_toks).count();
        let union = q_toks.union(&c_toks).count().max(1);
        let jaccard = (inter as f64) / (union as f64);

        let shared_trig = !q_trigs.is_empty()
            && c.triggers
                .iter()
                .any(|t| q_trigs.contains(&t.trim().to_ascii_lowercase()));

        if jaccard >= 0.45 || (shared_trig && jaccard >= 0.25) {
            hits.push(DeadEndCollision {
                claim_id: c.id.clone(),
                statement: c.statement.clone(),
                similarity: (jaccard * 1000.0).round() / 1000.0,
                rebuttal_ids: c.rebuttal_ids.clone(),
                derived_constraints: c.derived_constraints.clone(),
            });
        }
    }
    hits.sort_by(|a, b| {
        b.similarity
            .partial_cmp(&a.similarity)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    hits
}

#[allow(clippy::too_many_arguments)]
pub fn add_hypothesis(
    graph: &mut InvestigationGraph,
    statement: &str,
    evidence_ids: Vec<String>,
    assumptions: Vec<String>,
    depends_on: Vec<String>,
    frontier_id: &str,
    confidence: Option<f32>,
    triggers: Vec<String>,
    owner: &str,
) -> (ClaimNode, Vec<DeadEndCollision>) {
    let clean_stmt = truncate_chars(statement, 220);
    let clean_trigs = parse_csv_items(&triggers, 80);
    let collisions = find_deadend_collisions(graph, &clean_stmt, &clean_trigs);

    let now = now_iso_utc();
    let conf = confidence
        .filter(|v| v.is_finite())
        .unwrap_or(0.5)
        .clamp(0.0, 1.0);
    let node = ClaimNode {
        id: alloc_id(graph, "h"),
        revision: 1,
        kind: ClaimKind::Hypothesis,
        status: ClaimStatus::Open,
        statement: clean_stmt,
        confidence: conf,
        assumptions: parse_csv_items(&assumptions, 120),
        evidence_ids: parse_csv_items(&evidence_ids, 32),
        rebuttal_ids: Vec::new(),
        depends_on: parse_csv_items(&depends_on, 32),
        derived_constraints: Vec::new(),
        triggers: clean_trigs,
        frontier_id: truncate_chars(frontier_id, 64),
        owner: truncate_chars(owner, 64),
        invalidation_reason: String::new(),
        updated_at: now.clone(),
        history: vec![ClaimRevision {
            revision: 1,
            status: ClaimStatus::Open,
            note: "created".to_string(),
            at: now,
        }],
    };
    graph.claims.push(node.clone());
    prune_graph_caps(graph);
    (node, collisions)
}

pub fn revise_claim(
    graph: &mut InvestigationGraph,
    claim_id: &str,
    opts: ReviseOpts,
) -> Result<ClaimNode, String> {
    let idx = graph
        .claims
        .iter()
        .position(|c| c.id == claim_id)
        .ok_or_else(|| format!("claim `{claim_id}` not found in .baton/graph.json"))?;

    let add_ev = parse_csv_items(&opts.add_evidence, 32);
    let add_reb = parse_csv_items(&opts.add_rebuttals, 32);
    let add_assump = parse_csv_items(&opts.add_assumptions, 120);

    // Pre-validate hard invariant: Verified requires >=1 evidence_id
    if opts.status == Some(ClaimStatus::Verified) {
        let existing_ev = !graph.claims[idx].evidence_ids.is_empty();
        if !existing_ev && add_ev.is_empty() {
            return Err(format!(
                "cannot mark `{claim_id}` as verified without evidence; attach at least one EvidenceNode via --add-evidence <ev_id>"
            ));
        }
    }

    let now = now_iso_utc();
    let new_constraint_text = opts
        .constraint
        .as_deref()
        .map(|s| truncate_chars(s, 180))
        .filter(|s| !s.is_empty());

    let claim_id_owned = graph.claims[idx].id.clone();

    {
        let c = &mut graph.claims[idx];
        for id in add_ev {
            if !c.evidence_ids.contains(&id) {
                c.evidence_ids.push(id);
            }
        }
        // Preserve rebuttal_ids permanently (append-only, never erased)
        for id in add_reb {
            if !c.rebuttal_ids.contains(&id) {
                c.rebuttal_ids.push(id);
            }
        }
        for a in add_assump {
            if !c.assumptions.contains(&a) {
                c.assumptions.push(a);
            }
        }
        if let Some(stmt) = opts.statement.filter(|s| !s.trim().is_empty()) {
            c.statement = truncate_chars(&stmt, 220);
        }
        if let Some(st) = opts.status {
            c.status = st.clone();
            match st {
                ClaimStatus::Verified => {
                    c.kind = ClaimKind::VerifiedFact;
                    c.invalidation_reason.clear();
                    if opts.confidence.is_none() {
                        c.confidence = 0.95;
                    }
                }
                ClaimStatus::Falsified => {
                    c.kind = ClaimKind::FalsifiedPath;
                    c.invalidation_reason.clear();
                    if opts.confidence.is_none() {
                        c.confidence = 0.0;
                    }
                }
                ClaimStatus::Open | ClaimStatus::Testing => {
                    c.invalidation_reason.clear();
                }
                ClaimStatus::Invalidated => {
                    if let Some(ref r) = opts.reason {
                        c.invalidation_reason = truncate_chars(r, 160);
                    }
                }
                ClaimStatus::Superseded => {}
            }
        }
        if let Some(conf) = opts.confidence.filter(|v| v.is_finite()) {
            c.confidence = conf.clamp(0.0, 1.0);
        }
        if let Some(ref ct) = new_constraint_text {
            if !c.derived_constraints.contains(ct) {
                c.derived_constraints.push(ct.clone());
            }
        }

        c.revision = c.revision.saturating_add(1);
        c.updated_at = now.clone();
        let note = opts
            .reason
            .as_deref()
            .map(|s| truncate_chars(s, 160))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("status -> {}", c.status.as_str()));
        c.history.push(ClaimRevision {
            revision: c.revision,
            status: c.status.clone(),
            note,
            at: now.clone(),
        });
        if c.history.len() > MAX_CLAIM_HISTORY {
            let drain_n = c.history.len() - MAX_CLAIM_HISTORY;
            c.history.drain(0..drain_n);
        }
    }

    if let Some(ct) = new_constraint_text {
        let already = graph
            .next_constraints
            .iter()
            .any(|dc| dc.active && dc.text == ct);
        if !already {
            let cid = alloc_id(graph, "c");
            graph.next_constraints.push(DerivedConstraint {
                id: cid,
                text: ct,
                source_claim_id: claim_id_owned,
                active: true,
                created_at: now,
            });
        }
    }

    let updated = graph.claims[idx].clone();
    prune_graph_caps(graph);
    Ok(updated)
}

/// Checks file-backed evidence hashes on disk and transitively invalidates dependent claims.
/// Hard invariant: drift marks Open/Testing/Verified claims as `Invalidated`, NEVER `Falsified`.
pub fn verify_graph_drift(graph: &mut InvestigationGraph, cwd: &Path) -> GraphDriftReport {
    let mut report = GraphDriftReport::default();
    let mut drifted_ev_map: HashMap<String, (String, String)> = HashMap::new();

    for ev in &graph.evidence {
        if ev.ref_hash.is_empty() || ev.r#ref.is_empty() || ev.r#ref.starts_with("sieve:") {
            continue;
        }
        let Some(path_str) = extract_ref_path(&ev.r#ref) else {
            continue;
        };
        let resolved = resolve_ref_path(cwd, path_str);
        let reason = if !resolved.exists() {
            Some("deleted")
        } else if fnv1a64_file(&resolved).as_deref() != Some(ev.ref_hash.as_str()) {
            Some("modified")
        } else {
            None
        };
        if let Some(r) = reason {
            drifted_ev_map.insert(ev.id.clone(), (ev.r#ref.clone(), r.to_string()));
            report.drifted_evidence.push(DriftedEvidence {
                evidence_id: ev.id.clone(),
                r#ref: ev.r#ref.clone(),
                reason: r.to_string(),
            });
        }
    }

    if drifted_ev_map.is_empty() {
        return report;
    }

    let now = now_iso_utc();
    let mut newly_invalidated: VecDeque<String> = VecDeque::new();
    let mut already_invalidated: HashSet<String> = graph
        .claims
        .iter()
        .filter(|c| c.status == ClaimStatus::Invalidated)
        .map(|c| c.id.clone())
        .collect();

    // Direct evidence drift pass
    for c in &mut graph.claims {
        let mut hit_ev: Option<(String, String, String)> = None;
        for eid in c.evidence_ids.iter().chain(c.rebuttal_ids.iter()) {
            if let Some((rf, why)) = drifted_ev_map.get(eid) {
                hit_ev = Some((eid.clone(), rf.clone(), why.clone()));
                break;
            }
        }
        let Some((eid, rf, why)) = hit_ev else {
            continue;
        };
        match c.status {
            ClaimStatus::Open | ClaimStatus::Testing | ClaimStatus::Verified => {
                let reason = format!("evidence {eid} {why}: {rf}");
                c.status = ClaimStatus::Invalidated;
                c.invalidation_reason = truncate_chars(&reason, 160);
                c.revision = c.revision.saturating_add(1);
                c.updated_at = now.clone();
                c.history.push(ClaimRevision {
                    revision: c.revision,
                    status: ClaimStatus::Invalidated,
                    note: c.invalidation_reason.clone(),
                    at: now.clone(),
                });
                if c.history.len() > MAX_CLAIM_HISTORY {
                    let drain_n = c.history.len() - MAX_CLAIM_HISTORY;
                    c.history.drain(0..drain_n);
                }
                report.changed = true;
                report.invalidated_claims.push(InvalidatedClaimInfo {
                    claim_id: c.id.clone(),
                    reason,
                });
                already_invalidated.insert(c.id.clone());
                newly_invalidated.push_back(c.id.clone());
            }
            ClaimStatus::Falsified => {
                // Code changed under a falsified path -> advisory only, do not auto-reopen
                report.recheck_advisories.push(RecheckAdvisory {
                    claim_id: c.id.clone(),
                    evidence_id: eid,
                    reason: format!("{why}: {rf}"),
                });
            }
            ClaimStatus::Invalidated | ClaimStatus::Superseded => {}
        }
    }

    // Also seed BFS with any pre-existing invalidated claims so newly added dependents catch up
    for id in &already_invalidated {
        if !newly_invalidated.contains(id) {
            newly_invalidated.push_back(id.clone());
        }
    }

    // Transitive BFS over depends_on
    while let Some(bad_dep) = newly_invalidated.pop_front() {
        for c in &mut graph.claims {
            if !matches!(
                c.status,
                ClaimStatus::Open | ClaimStatus::Testing | ClaimStatus::Verified
            ) {
                continue;
            }
            if c.depends_on.iter().any(|d| d == &bad_dep) {
                let reason = format!("dependency {bad_dep} invalidated");
                c.status = ClaimStatus::Invalidated;
                c.invalidation_reason = reason.clone();
                c.revision = c.revision.saturating_add(1);
                c.updated_at = now.clone();
                c.history.push(ClaimRevision {
                    revision: c.revision,
                    status: ClaimStatus::Invalidated,
                    note: reason.clone(),
                    at: now.clone(),
                });
                if c.history.len() > MAX_CLAIM_HISTORY {
                    let drain_n = c.history.len() - MAX_CLAIM_HISTORY;
                    c.history.drain(0..drain_n);
                }
                report.changed = true;
                report.invalidated_claims.push(InvalidatedClaimInfo {
                    claim_id: c.id.clone(),
                    reason,
                });
                if already_invalidated.insert(c.id.clone()) {
                    newly_invalidated.push_back(c.id.clone());
                }
            }
        }
    }

    report
}

fn find_ev_ref(graph: &InvestigationGraph, ids: &[String]) -> String {
    for id in ids {
        if let Some(ev) = graph.evidence.iter().find(|e| &e.id == id) {
            if !ev.r#ref.is_empty() {
                return ev.r#ref.clone();
            }
        }
    }
    String::new()
}

pub fn collect_promotion_records(
    graph: &InvestigationGraph,
    only_kinds: &[String],
    scope: &str,
) -> Vec<PromotionRecord> {
    let want_all = only_kinds.is_empty()
        || only_kinds
            .iter()
            .any(|k| k.eq_ignore_ascii_case("all") || k == "*");
    let want_verified = want_all
        || only_kinds.iter().any(|k| {
            k.eq_ignore_ascii_case("verified")
                || k.eq_ignore_ascii_case("fact")
                || k.eq_ignore_ascii_case("pattern")
        });
    let want_falsified = want_all
        || only_kinds.iter().any(|k| {
            k.eq_ignore_ascii_case("falsified")
                || k.eq_ignore_ascii_case("deadend")
                || k.eq_ignore_ascii_case("negative")
        });

    let mut out = Vec::new();
    for c in &graph.claims {
        let kind = match c.status {
            ClaimStatus::Verified if want_verified => "pattern",
            ClaimStatus::Falsified if want_falsified => "deadend",
            _ => continue,
        };
        let ev_ref = if c.status == ClaimStatus::Falsified {
            let r = find_ev_ref(graph, &c.rebuttal_ids);
            if r.is_empty() {
                find_ev_ref(graph, &c.evidence_ids)
            } else {
                r
            }
        } else {
            find_ev_ref(graph, &c.evidence_ids)
        };
        let derived_constraint = c.derived_constraints.join("; ");
        let assumptions = c.assumptions.join("; ");
        let triggers = if !c.triggers.is_empty() {
            c.triggers.join(",")
        } else if let Some(p) = extract_ref_path(&ev_ref) {
            p.to_string()
        } else {
            tokenize_hybrid(&c.statement)
                .into_iter()
                .take(5)
                .collect::<Vec<_>>()
                .join(",")
        };
        let rule = if c.status == ClaimStatus::Falsified && !derived_constraint.is_empty() {
            format!("DO NOT RETRY: {} -> {}", c.statement, derived_constraint)
        } else {
            c.statement.clone()
        };
        out.push(PromotionRecord {
            claim_id: c.id.clone(),
            kind: kind.to_string(),
            triggers,
            rule,
            evidence_ref: ev_ref,
            derived_constraint,
            assumptions,
            scope: scope.trim().to_string(),
        });
    }
    out
}

/// Render a strict token-budgeted (<500 tokens default) handoff combining BatonState and InvestigationGraph.
pub fn render_handoff_with_graph(
    state: &BatonState,
    graph: Option<&InvestigationGraph>,
    drift: Option<&DriftReport>,
    graph_drift: Option<&GraphDriftReport>,
    max_tokens: usize,
) -> String {
    let eff_tokens = max_tokens.clamp(120, 495);
    let max_chars = eff_tokens * 4;
    let mut lines: Vec<String> = Vec::new();

    lines.push(format!("# BATON HANDOFF ({})", state.updated_at));

    // Drift warnings
    let mut warn_parts = Vec::new();
    if let Some(dr) = drift {
        if dr.head_drifted {
            warn_parts.push(format!(
                "HEAD {}->{}",
                dr.saved_head.as_deref().unwrap_or("?"),
                dr.current_head.as_deref().unwrap_or("?")
            ));
        }
        if !dr.drifted_facts.is_empty() {
            warn_parts.push(format!("{} fact(s) drifted", dr.drifted_facts.len()));
        }
    }
    if let Some(gdr) = graph_drift {
        if !gdr.invalidated_claims.is_empty() {
            warn_parts.push(format!(
                "{} claim(s) invalidated",
                gdr.invalidated_claims.len()
            ));
        }
        if !gdr.recheck_advisories.is_empty() {
            warn_parts.push(format!(
                "{} falsified path(s) [RECHECK?]",
                gdr.recheck_advisories.len()
            ));
        }
    }
    if !warn_parts.is_empty() {
        lines.push(format!("> [DRIFT WARNING] {}", warn_parts.join("; ")));
    }

    if !state.goal.is_empty() {
        lines.push(format!("**Goal**: {}", truncate_chars(&state.goal, 180)));
    }
    if !state.constraints.is_empty() {
        let start = state.constraints.len().saturating_sub(4);
        lines.push(format!(
            "**Constraints**: {}",
            truncate_chars(&state.constraints[start..].join(" | "), 180)
        ));
    }
    if !state.next_step.is_empty() {
        lines.push(format!(
            "**Next Immediate Step**: {}",
            truncate_chars(&state.next_step, 160)
        ));
    }
    if let Some(branch) = &state.workspace.git_branch {
        let cnt = state.workspace.dirty_count.unwrap_or(0);
        lines.push(format!("**Git**: `{branch}` ({cnt} modified)"));
    }

    if let Some(g) = graph {
        // 1. Next Constraints (top 4 active)
        let active_constraints: Vec<&DerivedConstraint> =
            g.next_constraints.iter().filter(|c| c.active).collect();
        if !active_constraints.is_empty() {
            lines.push("## Next Constraints".to_string());
            let start = active_constraints.len().saturating_sub(4);
            for dc in &active_constraints[start..] {
                lines.push(format!(
                    "- [{}] {} (from {})",
                    dc.id,
                    truncate_chars(&dc.text, 110),
                    dc.source_claim_id
                ));
            }
        }

        // 2. Active Hypotheses (top 3 Testing/Open/Invalidated sorted by priority + confidence)
        let mut active_hyps: Vec<&ClaimNode> = g
            .claims
            .iter()
            .filter(|c| {
                matches!(
                    c.status,
                    ClaimStatus::Testing | ClaimStatus::Open | ClaimStatus::Invalidated
                )
            })
            .collect();
        active_hyps.sort_by(|a, b| {
            let prio = |s: &ClaimStatus| match s {
                ClaimStatus::Testing => 0,
                ClaimStatus::Open => 1,
                ClaimStatus::Invalidated => 2,
                _ => 3,
            };
            prio(&a.status).cmp(&prio(&b.status)).then_with(|| {
                b.confidence
                    .partial_cmp(&a.confidence)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
        });
        if !active_hyps.is_empty() {
            lines.push("## Active Hypotheses".to_string());
            for h in active_hyps.into_iter().take(3) {
                let ev_tag = if h.evidence_ids.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", h.evidence_ids.join(","))
                };
                let assump_tag = if h.assumptions.is_empty() {
                    String::new()
                } else {
                    format!(" (if: {})", truncate_chars(&h.assumptions.join("; "), 48))
                };
                let inv_tag = if h.status == ClaimStatus::Invalidated {
                    format!(
                        " [INVALIDATED: {}]",
                        truncate_chars(&h.invalidation_reason, 48)
                    )
                } else {
                    String::new()
                };
                lines.push(format!(
                    "- {} ({}, {:.2}): {}{ev_tag}{assump_tag}{inv_tag}",
                    h.id,
                    h.status.as_str(),
                    h.confidence,
                    truncate_chars(&h.statement, 100)
                ));
            }
        }

        // 3. Falsified Paths (DO NOT RETRY) (top 4)
        let falsified: Vec<&ClaimNode> = g
            .claims
            .iter()
            .filter(|c| c.status == ClaimStatus::Falsified)
            .collect();
        if !falsified.is_empty() || !state.deadends.is_empty() {
            lines.push("## Falsified Paths (DO NOT RETRY)".to_string());
            let f_start = falsified.len().saturating_sub(4);
            for f in &falsified[f_start..] {
                let reb = if f.rebuttal_ids.is_empty() {
                    String::new()
                } else {
                    format!(" [rebuttal:{}]", f.rebuttal_ids.join(","))
                };
                let recheck = graph_drift
                    .is_some_and(|gdr| gdr.recheck_advisories.iter().any(|a| a.claim_id == f.id));
                let rtag = if recheck { " [RECHECK?]" } else { "" };
                lines.push(format!(
                    "- [x] {}: {}{reb}{rtag}",
                    f.id,
                    truncate_chars(&f.statement, 95)
                ));
            }
            let remain = 4usize.saturating_sub(falsified.len().min(4));
            if remain > 0 && !state.deadends.is_empty() {
                let d_start = state.deadends.len().saturating_sub(remain);
                for d in &state.deadends[d_start..] {
                    lines.push(format!("- [x] {}", truncate_chars(&d.text, 95)));
                }
            }
        }

        // 4. Verified Facts (top 4)
        let verified: Vec<&ClaimNode> = g
            .claims
            .iter()
            .filter(|c| c.status == ClaimStatus::Verified)
            .collect();
        if !verified.is_empty() || !state.facts.is_empty() {
            lines.push("## Verified Facts".to_string());
            let v_start = verified.len().saturating_sub(4);
            for v in &verified[v_start..] {
                let rf = find_ev_ref(g, &v.evidence_ids);
                let rtag = if rf.is_empty() {
                    String::new()
                } else {
                    format!(" (`{rf}`)")
                };
                lines.push(format!(
                    "- {}: {}{rtag}",
                    v.id,
                    truncate_chars(&v.statement, 95)
                ));
            }
            let remain = 4usize.saturating_sub(verified.len().min(4));
            if remain > 0 && !state.facts.is_empty() {
                let s_start = state.facts.len().saturating_sub(remain);
                for f in &state.facts[s_start..] {
                    let rtag = if f.r#ref.is_empty() {
                        String::new()
                    } else {
                        format!(" (`{}`)", f.r#ref)
                    };
                    lines.push(format!("- {}{rtag}", truncate_chars(&f.text, 95)));
                }
            }
        }
    } else {
        return crate::render_markdown_with_drift(state, drift);
    }

    // Strict character budget enforcement (<= max_chars so estimated tokens <= max_tokens < 500)
    let mut out = String::new();
    for line in lines {
        let candidate_len = out.len() + line.len() + 1;
        if candidate_len > max_chars {
            if out.is_empty() {
                out.push_str(&truncate_chars(&line, max_chars.saturating_sub(1)));
                out.push('\n');
            }
            break;
        }
        out.push_str(&line);
        out.push('\n');
    }
    out
}

pub fn render_graph_compact(
    graph: &InvestigationGraph,
    status_filter: Option<&[ClaimStatus]>,
    max_tokens: usize,
) -> String {
    let max_chars = max_tokens.clamp(60, 1200) * 4;
    let mut lines = vec![format!(
        "# Investigation Graph (evidence={}, claims={}, active_constraints={})",
        graph.evidence.len(),
        graph.claims.len(),
        graph.next_constraints.iter().filter(|c| c.active).count()
    )];

    let active_dc: Vec<&DerivedConstraint> =
        graph.next_constraints.iter().filter(|c| c.active).collect();
    if !active_dc.is_empty() {
        lines.push("## Next Constraints".to_string());
        for dc in active_dc.iter().rev().take(4).rev() {
            lines.push(format!(
                "- [{}] {} (from {})",
                dc.id,
                truncate_chars(&dc.text, 110),
                dc.source_claim_id
            ));
        }
    }

    let claims: Vec<&ClaimNode> = graph
        .claims
        .iter()
        .filter(|c| {
            status_filter
                .map(|sf| sf.is_empty() || sf.contains(&c.status))
                .unwrap_or(true)
        })
        .collect();
    if !claims.is_empty() {
        lines.push("## Claims".to_string());
        for c in claims.iter().rev().take(12).rev() {
            let ev = if c.evidence_ids.is_empty() {
                String::new()
            } else {
                format!(" ev=[{}]", c.evidence_ids.join(","))
            };
            let reb = if c.rebuttal_ids.is_empty() {
                String::new()
            } else {
                format!(" reb=[{}]", c.rebuttal_ids.join(","))
            };
            let inv = if !c.invalidation_reason.is_empty() {
                format!(
                    " [INVALIDATED: {}]",
                    truncate_chars(&c.invalidation_reason, 50)
                )
            } else {
                String::new()
            };
            lines.push(format!(
                "- {} [{} r{} {:.2}]: {}{ev}{reb}{inv}",
                c.id,
                c.status.as_str(),
                c.revision,
                c.confidence,
                truncate_chars(&c.statement, 100)
            ));
        }
    }

    let mut out = String::new();
    for line in lines {
        if out.len() + line.len() + 1 > max_chars {
            break;
        }
        out.push_str(&line);
        out.push('\n');
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub fn run_observe(
    base: &Path,
    cwd: &Path,
    summary: &str,
    kind_raw: &str,
    reference: &str,
    exit_code: Option<i32>,
    owner: &str,
    as_json: bool,
) -> i32 {
    let mut graph = match load_graph_strict(base) {
        Ok(g) => g,
        Err(e) => {
            emit_err(as_json, &format!("[baton observe] {e}"));
            return 1;
        }
    };
    let ev = add_evidence(
        &mut graph,
        cwd,
        summary,
        EvidenceKind::parse_lossy(kind_raw),
        reference,
        exit_code,
        owner,
    );
    if let Err(e) = save_graph(base, &mut graph) {
        emit_err(as_json, &format!("[baton observe] save failed: {e}"));
        return 1;
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "evidence": ev,
                "total_evidence": graph.evidence.len(),
            }))
            .unwrap_or_default()
        );
    } else {
        let rtag = if ev.r#ref.is_empty() {
            String::new()
        } else {
            format!(" ref=`{}`", ev.r#ref)
        };
        println!(
            "[baton observe] {} ({}){rtag}: {}",
            ev.id,
            ev.kind.as_str(),
            ev.summary
        );
    }
    0
}

#[allow(clippy::too_many_arguments)]
pub fn run_hypothesis(
    base: &Path,
    cwd: &Path,
    statement: &str,
    evidence: Vec<String>,
    assumptions: Vec<String>,
    depends_on: Vec<String>,
    frontier_id: &str,
    confidence: Option<f32>,
    triggers: Vec<String>,
    owner: &str,
    force: bool,
    as_json: bool,
) -> i32 {
    let mut graph = match load_graph_strict(base) {
        Ok(g) => g,
        Err(e) => {
            emit_err(as_json, &format!("[baton hypothesis] {e}"));
            return 1;
        }
    };
    let clean_trigs = parse_csv_items(&triggers, 80);
    let collisions = find_deadend_collisions(&graph, statement, &clean_trigs);
    if !collisions.is_empty() && !force {
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": false,
                    "collision": true,
                    "warning": "DEAD-END COLLISION WARNING: near-duplicate falsified path exists; pass --force if assumptions changed",
                    "collisions": collisions,
                }))
                .unwrap_or_default()
            );
        } else {
            let top = &collisions[0];
            eprintln!(
                "[DEAD-END COLLISION WARNING] Similar falsified path {} (sim={:.2}): `{}`",
                top.claim_id, top.similarity, top.statement
            );
            if !top.derived_constraints.is_empty() {
                eprintln!(
                    "  Derived constraint(s): {}",
                    top.derived_constraints.join(" | ")
                );
            }
            eprintln!("  Re-run with --force and explicit --assumptions if conditions changed.");
        }
        return 2;
    }

    let (claim, _) = add_hypothesis(
        &mut graph,
        statement,
        evidence,
        assumptions,
        depends_on,
        frontier_id,
        confidence,
        triggers,
        owner,
    );
    if let Err(e) = save_graph(base, &mut graph) {
        emit_err(as_json, &format!("[baton hypothesis] save failed: {e}"));
        return 1;
    }
    // Keep HANDOFF.md synchronized when state.json exists
    if let Ok(state) = crate::load_state_strict(base) {
        let md = render_handoff_with_graph(&state, Some(&graph), None, None, 480);
        let _ = atomic_write_text(&base.join("HANDOFF.md"), &md);
    }
    let _ = cwd;

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "collision": !collisions.is_empty(),
                "collisions": collisions,
                "claim": claim,
            }))
            .unwrap_or_default()
        );
    } else {
        if !collisions.is_empty() {
            println!(
                "[DEAD-END COLLISION WARNING] Forced creation despite similar falsified path {}",
                collisions[0].claim_id
            );
        }
        println!(
            "[baton hypothesis] {} (open, conf={:.2}): {}",
            claim.id, claim.confidence, claim.statement
        );
    }
    0
}

pub fn run_revise(base: &Path, claim_id: &str, opts: ReviseOpts, as_json: bool) -> i32 {
    let mut graph = match load_graph_strict(base) {
        Ok(g) => g,
        Err(e) => {
            emit_err(as_json, &format!("[baton revise] {e}"));
            return 1;
        }
    };
    let updated = match revise_claim(&mut graph, claim_id, opts) {
        Ok(c) => c,
        Err(e) => {
            emit_err(as_json, &format!("[baton revise] {e}"));
            return 2;
        }
    };
    if let Err(e) = save_graph(base, &mut graph) {
        emit_err(as_json, &format!("[baton revise] save failed: {e}"));
        return 1;
    }
    if let Ok(state) = crate::load_state_strict(base) {
        let md = render_handoff_with_graph(&state, Some(&graph), None, None, 480);
        let _ = atomic_write_text(&base.join("HANDOFF.md"), &md);
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "claim": updated,
                "active_constraints": graph.next_constraints.iter().filter(|c| c.active).count(),
            }))
            .unwrap_or_default()
        );
    } else {
        println!(
            "[baton revise] {} r{} -> {} (conf={:.2}): {}",
            updated.id,
            updated.revision,
            updated.status.as_str(),
            updated.confidence,
            updated.statement
        );
    }
    0
}

pub fn run_graph_view(
    base: &Path,
    cwd: &Path,
    status_raw: Option<&str>,
    check_drift: bool,
    max_tokens: usize,
    as_json: bool,
) -> i32 {
    let mut graph = match load_graph_strict(base) {
        Ok(g) => g,
        Err(e) => {
            emit_err(as_json, &format!("[baton graph] {e}"));
            return 1;
        }
    };
    let mut status_filter: Vec<ClaimStatus> = Vec::new();
    if let Some(raw) = status_raw.filter(|s| !s.trim().is_empty()) {
        for part in raw.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            match ClaimStatus::parse(p) {
                Ok(st) => status_filter.push(st),
                Err(e) => {
                    emit_err(as_json, &format!("[baton graph] {e}"));
                    return 2;
                }
            }
        }
    }
    let drift_rep = if check_drift {
        let dr = verify_graph_drift(&mut graph, cwd);
        if dr.changed {
            let _ = save_graph(base, &mut graph);
        }
        Some(dr)
    } else {
        None
    };

    if as_json {
        let filtered_claims: Vec<&ClaimNode> = graph
            .claims
            .iter()
            .filter(|c| status_filter.is_empty() || status_filter.contains(&c.status))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "schema_version": graph.schema_version,
                "updated_at": graph.updated_at,
                "evidence_count": graph.evidence.len(),
                "claims": filtered_claims,
                "next_constraints": graph.next_constraints.iter().filter(|c| c.active).collect::<Vec<_>>(),
                "drift": drift_rep,
            }))
            .unwrap_or_default()
        );
    } else {
        let f_opt = (!status_filter.is_empty()).then_some(status_filter.as_slice());
        print!("{}", render_graph_compact(&graph, f_opt, max_tokens));
    }
    0
}

pub fn run_promote_export(base: &Path, only_raw: &str, scope: &str, as_json: bool) -> i32 {
    let graph = match load_graph_strict(base) {
        Ok(g) => g,
        Err(e) => {
            emit_err(as_json, &format!("[baton promote] {e}"));
            return 1;
        }
    };
    let only: Vec<String> = only_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let records = collect_promotion_records(&graph, &only, scope);
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "count": records.len(),
                "records": records,
            }))
            .unwrap_or_default()
        );
    } else {
        println!(
            "[baton promote] {} promotable record(s) ready (run `ap recall sync-baton` or `ap baton promote` via `ap` to ingest).",
            records.len()
        );
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("ap_baton_graph_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn graph_lifecycle_verified_requires_evidence_and_preserves_rebuttals() {
        let dir = tmp_dir("lifecycle");
        let base = dir.join(".baton");
        let mut g = InvestigationGraph::default();
        let ev1 = add_evidence(
            &mut g,
            &dir,
            "p99 latency hits 31s at 32/32 pool connections",
            EvidenceKind::SieveArchive,
            "sieve:4c18a2:L40-L58",
            None,
            "worker-1",
        );
        let (h1, col) = add_hypothesis(
            &mut g,
            "Connection leak in retry middleware on 429 response",
            vec![],
            vec!["retry_max=3".into()],
            vec![],
            "fr_01",
            Some(0.6),
            vec!["retry.rs".into(), "429".into()],
            "worker-1",
        );
        assert!(col.is_empty());

        // Verified without evidence MUST fail
        let err = revise_claim(
            &mut g,
            &h1.id,
            ReviseOpts {
                status: Some(ClaimStatus::Verified),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("without evidence"));

        // Attach rebuttal + falsify + emit derived constraint
        let ev2 = add_evidence(
            &mut g,
            &dir,
            "Stress test closes body on all 429 paths (0 leaked connections)",
            EvidenceKind::TestResult,
            "tests/retry_pool_test.rs:64",
            Some(0),
            "worker-1",
        );
        let revised = revise_claim(
            &mut g,
            &h1.id,
            ReviseOpts {
                status: Some(ClaimStatus::Falsified),
                add_evidence: vec![ev1.id.clone()],
                add_rebuttals: vec![ev2.id.clone()],
                constraint: Some(
                    "Do not chase retry middleware leak; inspect order_tx lock".into(),
                ),
                reason: Some("0 leaked connections under stress".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(revised.status, ClaimStatus::Falsified);
        assert_eq!(revised.kind, ClaimKind::FalsifiedPath);
        assert_eq!(revised.rebuttal_ids, vec![ev2.id.clone()]);
        assert_eq!(g.next_constraints.len(), 1);
        assert!(g.next_constraints[0].active);

        // Near-duplicate hypothesis collides with falsified claim
        let collisions = find_deadend_collisions(
            &g,
            "Connection leak in retry middleware handling 429 response",
            &["retry.rs".into()],
        );
        assert_eq!(collisions.len(), 1);
        assert_eq!(collisions[0].claim_id, h1.id);

        // Evidence remains intact in graph after falsification
        assert_eq!(g.evidence.len(), 2);

        // Save & reload roundtrip
        save_graph(&base, &mut g).unwrap();
        let loaded = load_graph_strict(&base).unwrap();
        assert_eq!(loaded.claims.len(), 1);
        assert_eq!(loaded.claims[0].rebuttal_ids, vec![ev2.id]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn transitive_drift_invalidates_dependents_without_falsifying() {
        let dir = tmp_dir("drift");
        let fp = dir.join("pool.rs");
        fs::write(&fp, "pub const MAX_CONNS: usize = 32;\n").unwrap();

        let mut g = InvestigationGraph::default();
        let ev1 = add_evidence(
            &mut g,
            &dir,
            "MAX_CONNS is 32",
            EvidenceKind::FileSlice,
            "pool.rs:1",
            None,
            "",
        );
        assert!(!ev1.ref_hash.is_empty());

        let (h1, _) = add_hypothesis(
            &mut g,
            "Pool exhaustion occurs at 32 connections",
            vec![ev1.id.clone()],
            vec![],
            vec![],
            "",
            None,
            vec![],
            "",
        );
        revise_claim(
            &mut g,
            &h1.id,
            ReviseOpts {
                status: Some(ClaimStatus::Verified),
                ..Default::default()
            },
        )
        .unwrap();

        // Dependent hypothesis h2 -> depends_on h1
        let (h2, _) = add_hypothesis(
            &mut g,
            "Raising pool size to 64 eliminates 504s",
            vec![],
            vec![],
            vec![h1.id.clone()],
            "",
            None,
            vec![],
            "",
        );

        // Falsified claim referencing same file emits recheck advisory, stays Falsified
        let (d1, _) = add_hypothesis(
            &mut g,
            "Default pool size is already 128",
            vec![ev1.id.clone()],
            vec![],
            vec![],
            "",
            None,
            vec![],
            "",
        );
        revise_claim(
            &mut g,
            &d1.id,
            ReviseOpts {
                status: Some(ClaimStatus::Falsified),
                add_rebuttals: vec![ev1.id.clone()],
                ..Default::default()
            },
        )
        .unwrap();

        // Mutate file on disk -> triggers drift
        fs::write(&fp, "pub const MAX_CONNS: usize = 64;\n").unwrap();
        let dr = verify_graph_drift(&mut g, &dir);
        assert!(dr.changed);
        assert_eq!(dr.drifted_evidence.len(), 1);
        assert_eq!(dr.invalidated_claims.len(), 2);
        assert_eq!(dr.recheck_advisories.len(), 1);
        assert_eq!(dr.recheck_advisories[0].claim_id, d1.id);

        let c_h1 = g.claims.iter().find(|c| c.id == h1.id).unwrap();
        let c_h2 = g.claims.iter().find(|c| c.id == h2.id).unwrap();
        let c_d1 = g.claims.iter().find(|c| c.id == d1.id).unwrap();
        assert_eq!(c_h1.status, ClaimStatus::Invalidated);
        assert_eq!(c_h2.status, ClaimStatus::Invalidated);
        assert_eq!(c_d1.status, ClaimStatus::Falsified);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handoff_projection_stays_strictly_under_500_tokens() {
        let dir = tmp_dir("budget");
        let mut state = BatonState {
            goal: "Fix sporadic 504 timeout on POST /v2/orders under high concurrency load".into(),
            constraints: vec![
                "No schema breaking changes".into(),
                "Keep p95 < 100ms".into(),
            ],
            next_step: "Inspect order_tx lock hold duration".into(),
            ..Default::default()
        };
        let mut g = InvestigationGraph::default();
        for i in 0..15 {
            let ev = add_evidence(
                &mut g,
                &dir,
                &format!("Observation #{i} detailing latency trace and pool metrics across worker threads"),
                EvidenceKind::RuntimeTrace,
                &format!("sieve:abc{i:03}:L1-L20"),
                None,
                "",
            );
            let (h, _) = add_hypothesis(
                &mut g,
                &format!("Hypothesis #{i} investigating lock contention and retry interaction in service layer"),
                vec![ev.id.clone()],
                vec![format!("assumption_{i}=true")],
                vec![],
                "",
                Some(0.7),
                vec![format!("mod_{i}.rs")],
                "",
            );
            if i < 5 {
                let _ = revise_claim(
                    &mut g,
                    &h.id,
                    ReviseOpts {
                        status: Some(ClaimStatus::Verified),
                        ..Default::default()
                    },
                );
            } else if i < 12 {
                let _ = revise_claim(
                    &mut g,
                    &h.id,
                    ReviseOpts {
                        status: Some(ClaimStatus::Falsified),
                        add_rebuttals: vec![ev.id],
                        constraint: Some(format!(
                            "Constraint #{i}: avoid blocking I/O inside transaction scope"
                        )),
                        ..Default::default()
                    },
                );
            }
        }
        state.updated_at = now_iso_utc();
        let md = render_handoff_with_graph(&state, Some(&g), None, None, 480);
        let tok_est = md.len().div_ceil(4);
        assert!(tok_est <= 480, "handoff exceeded 480 tokens: {tok_est}");
        assert!(md.contains("## Next Constraints"));
        assert!(md.contains("## Active Hypotheses"));
        assert!(md.contains("## Falsified Paths (DO NOT RETRY)"));
        let _ = fs::remove_dir_all(&dir);
    }
}
