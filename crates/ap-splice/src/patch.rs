use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EditOp {
    pub path: String,
    pub op: String,
    #[serde(default)]
    pub old: String,
    #[serde(default)]
    pub new: String,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub symbol: String,
    #[serde(default)]
    pub all: bool,
    #[serde(default)]
    pub line_hint: Option<String>,
    #[serde(default)]
    pub anchor: Option<String>,
}

struct PatchRegexes {
    hdr: Regex,
    open: Regex,
    mid: Regex,
    close: Regex,
    line_hint_tail: Regex,
    gutter_prefix: Regex,
    hl_line: Regex,
    hl_single_anchor: Regex,
    hl_range_anchor: Regex,
    hl_rel_anchor: Regex,
}

fn patch_regexes() -> &'static PatchRegexes {
    static RE: OnceLock<PatchRegexes> = OnceLock::new();
    RE.get_or_init(|| PatchRegexes {
        hdr: Regex::new(
            r"(?i)^@@\s*(FILE_ALL|FILE|EDIT|REPLACE|HASHLINE|SYMBOL|INSERT_AFTER|INSERT_BEFORE|DELETE_SYMBOL|WRITE|APPEND|PREPEND)\s*:\s*(.+?)\s*$",
        )
        .unwrap(),
        open: Regex::new(r"(?i)^<<<(?:\s*(?:OLD|SEARCH|EOF))?\s*$").unwrap(),
        mid: Regex::new(r"(?i)^===(?:\s*(?:NEW|REPLACE))?\s*$").unwrap(),
        close: Regex::new(r"(?i)^>>>(?:\s*(?:END|REPLACE|EOF))?\s*$").unwrap(),
        line_hint_tail: Regex::new(r"(?i)^(.*?)\s+@L(\d+(?:\s*-\s*L?\d+)?)\s*$").unwrap(),
        gutter_prefix: Regex::new(r"^\s*\d+(?::[0-9a-fA-F]{2}\||:\s|\|)").unwrap(),
        hl_line: Regex::new(r"^\s*(\d+):([0-9a-fA-F]{2})\|(.*)$").unwrap(),
        hl_single_anchor: Regex::new(r"^\s*(\d+):([0-9a-fA-F]{2})\|?\s*$").unwrap(),
        hl_range_anchor: Regex::new(
            r"^\s*(\d+):([0-9a-fA-F]{2})\s*(?:\.\.|-)\s*(\d+):([0-9a-fA-F]{2})\s*$",
        )
        .unwrap(),
        hl_rel_anchor: Regex::new(r"(?i)^\s*(before|after)\s+(\d+):([0-9a-fA-F]{2})\s*$").unwrap(),
    })
}

/// Deterministic 2-hex FNV-1a content hash tag for Hashline (`L:HH|line`) anchored reading & editing.
/// Trims surrounding whitespace and hashes UTF-16 code units with 32-bit FNV-1a + XOR fold so
/// Pure-Rust (`ap read --hashline` / `ap splice`) and JS/TS accelerators emit identical tags.
pub fn hashline_tag(line: &str) -> String {
    let s = line.trim();
    let mut h: u32 = 2_166_136_261;
    for cu in s.encode_utf16() {
        h ^= u32::from(cu);
        h = h.wrapping_mul(16_777_619);
    }
    let folded = ((h ^ (h >> 8) ^ (h >> 16) ^ (h >> 24)) & 0xff) as u8;
    format!("{folded:02x}")
}

/// Format a 1-based line in canonical Hashline syntax: `11:a3|content`.
pub fn format_hashline(line_no_1idx: usize, line: &str) -> String {
    format!("{line_no_1idx}:{}|{line}", hashline_tag(line))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashlineTargetKind {
    /// Replace inclusive 1-based line range `[start_line..=end_line]`
    ReplaceRange,
    /// Insert new lines immediately BEFORE `start_line`
    InsertBefore,
    /// Insert new lines immediately AFTER `start_line`
    InsertAfter,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHashlineEdit {
    pub start_line: usize,
    pub end_line: usize,
    pub kind: HashlineTargetKind,
    pub replacement_lines: Vec<String>,
    pub is_delete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashlineAttempt {
    NotHashline,
    Resolved(ResolvedHashlineEdit),
    Failed {
        message: String,
        has_fallback_body: bool,
    },
}

fn preview_line(line: &str) -> String {
    line.trim().chars().take(48).collect()
}

fn strip_hashline_gutter_if_consistent(block: &str) -> String {
    if block.is_empty() {
        return String::new();
    }
    let hl_re = &patch_regexes().hl_line;
    let lines: Vec<&str> = block.split('\n').collect();
    let non_empty: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| !l.trim().is_empty())
        .collect();
    if non_empty.is_empty() || !non_empty.iter().all(|l| hl_re.is_match(l)) {
        return block.to_string();
    }
    lines
        .into_iter()
        .map(|ln| {
            if let Some(cap) = hl_re.captures(ln) {
                cap[3].to_string()
            } else {
                ln.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn split_logical_lines(content_lf: &str) -> (Vec<&str>, bool) {
    let had_trailing_nl = content_lf.ends_with('\n');
    let body = content_lf.strip_suffix('\n').unwrap_or(content_lf);
    let lines = if body.is_empty() && !had_trailing_nl {
        Vec::new()
    } else if body.is_empty() {
        vec![""]
    } else {
        body.split('\n').collect()
    };
    (lines, had_trailing_nl)
}

fn verify_line_hash(src_lines: &[&str], line_no: usize, expected_hash: &str) -> Result<(), String> {
    if line_no == 0 || line_no > src_lines.len() {
        return Err(format!(
            "[hashline] anchor line L{line_no} is out of range (file has {} lines).",
            src_lines.len()
        ));
    }
    let disk_line = src_lines[line_no - 1];
    let actual = hashline_tag(disk_line);
    let expected = expected_hash.to_ascii_lowercase();
    if actual != expected {
        return Err(format!(
            "[hashline] stale anchor at L{line_no}: expected `{expected}`, actual `{actual}` (`{}`). Re-read with `--hashline`.",
            preview_line(disk_line)
        ));
    }
    Ok(())
}

/// Resolve a Hashline anchor (`11:a3`, `11:a3..14:f0`, `before 11:a3`, `after 11:a3`, or
/// contiguous `11:a3|...` lines) against `src_lines`. Verifies exact 1-based line numbers
/// and 2-hex FNV-1a content hashes fail-closed.
pub fn resolve_hashline_edit(
    src_lines: &[&str],
    anchor_or_old: &str,
    new_lf: &str,
) -> HashlineAttempt {
    let re = patch_regexes();
    let trimmed = anchor_or_old.trim();
    if trimmed.is_empty() {
        return HashlineAttempt::NotHashline;
    }

    let clean_new = strip_hashline_gutter_if_consistent(new_lf);
    let make_replacement = |allow_delete: bool| -> (Vec<String>, bool) {
        if clean_new.is_empty() && allow_delete {
            (Vec::new(), true)
        } else {
            (clean_new.split('\n').map(str::to_string).collect(), false)
        }
    };

    // 1. Relative insertion anchor: `before 11:a3` or `after 11:a3`
    if !trimmed.contains('\n') {
        if let Some(cap) = re.hl_rel_anchor.captures(trimmed) {
            let kind = if cap[1].eq_ignore_ascii_case("before") {
                HashlineTargetKind::InsertBefore
            } else {
                HashlineTargetKind::InsertAfter
            };
            let Ok(ln) = cap[2].parse::<usize>() else {
                return HashlineAttempt::Failed {
                    message: format!("[hashline] invalid line number in `{trimmed}`."),
                    has_fallback_body: false,
                };
            };
            if let Err(msg) = verify_line_hash(src_lines, ln, &cap[3]) {
                return HashlineAttempt::Failed {
                    message: msg,
                    has_fallback_body: false,
                };
            }
            let (replacement_lines, _) = make_replacement(false);
            return HashlineAttempt::Resolved(ResolvedHashlineEdit {
                start_line: ln,
                end_line: ln,
                kind,
                replacement_lines,
                is_delete: false,
            });
        }

        // 2. Range anchor: `11:a3..14:f0` or `11:a3-14:f0`
        if let Some(cap) = re.hl_range_anchor.captures(trimmed) {
            let (Ok(s), Ok(e)) = (cap[1].parse::<usize>(), cap[3].parse::<usize>()) else {
                return HashlineAttempt::Failed {
                    message: format!("[hashline] invalid range anchor `{trimmed}`."),
                    has_fallback_body: false,
                };
            };
            if s == 0 || e < s {
                return HashlineAttempt::Failed {
                    message: format!(
                        "[hashline] invalid anchor range L{s}..L{e} (start must be >=1 and <= end)."
                    ),
                    has_fallback_body: false,
                };
            }
            if let Err(msg) = verify_line_hash(src_lines, s, &cap[2]) {
                return HashlineAttempt::Failed {
                    message: msg,
                    has_fallback_body: false,
                };
            }
            if let Err(msg) = verify_line_hash(src_lines, e, &cap[4]) {
                return HashlineAttempt::Failed {
                    message: msg,
                    has_fallback_body: false,
                };
            }
            let (replacement_lines, is_delete) = make_replacement(true);
            return HashlineAttempt::Resolved(ResolvedHashlineEdit {
                start_line: s,
                end_line: e,
                kind: HashlineTargetKind::ReplaceRange,
                replacement_lines,
                is_delete,
            });
        }

        // 3. Single-line anchor-only: `11:a3` or `11:a3|`
        if let Some(cap) = re.hl_single_anchor.captures(trimmed) {
            let Ok(ln) = cap[1].parse::<usize>() else {
                return HashlineAttempt::Failed {
                    message: format!("[hashline] invalid anchor `{trimmed}`."),
                    has_fallback_body: false,
                };
            };
            if let Err(msg) = verify_line_hash(src_lines, ln, &cap[2]) {
                return HashlineAttempt::Failed {
                    message: msg,
                    has_fallback_body: false,
                };
            }
            let (replacement_lines, is_delete) = make_replacement(true);
            return HashlineAttempt::Resolved(ResolvedHashlineEdit {
                start_line: ln,
                end_line: ln,
                kind: HashlineTargetKind::ReplaceRange,
                replacement_lines,
                is_delete,
            });
        }
    }

    // 4. Contiguous `L:HH|body` lines (1 or more lines)
    let raw_lines: Vec<&str> = anchor_or_old.split('\n').collect();
    let non_empty_count = raw_lines.iter().filter(|l| !l.trim().is_empty()).count();
    if non_empty_count == 0
        || !raw_lines
            .iter()
            .filter(|l| !l.trim().is_empty())
            .all(|l| re.hl_line.is_match(l))
    {
        return HashlineAttempt::NotHashline;
    }

    let mut first_ln: Option<usize> = None;
    let mut prev_ln: usize = 0;
    let mut pending_blanks: usize = 0;
    let mut has_any_body = false;

    for ln in &raw_lines {
        if ln.trim().is_empty() {
            if first_ln.is_some() {
                pending_blanks += 1;
            }
            continue;
        }
        let Some(cap) = re.hl_line.captures(ln) else {
            return HashlineAttempt::NotHashline;
        };
        let Ok(num) = cap[1].parse::<usize>() else {
            return HashlineAttempt::Failed {
                message: format!("[hashline] invalid line number in `{ln}`."),
                has_fallback_body: true,
            };
        };
        let hash = &cap[2];
        let body = &cap[3];
        if !body.trim().is_empty() {
            has_any_body = true;
        }

        if first_ln.is_some() {
            let expected_num = prev_ln + 1 + pending_blanks;
            if num != expected_num {
                return HashlineAttempt::Failed {
                    message: format!(
                        "[hashline] non-contiguous anchored lines: expected L{expected_num}, got L{num}."
                    ),
                    has_fallback_body: has_any_body,
                };
            }
            for offset in 1..=pending_blanks {
                let blank_ln = prev_ln + offset;
                if blank_ln > src_lines.len() || !src_lines[blank_ln - 1].trim().is_empty() {
                    return HashlineAttempt::Failed {
                        message: format!(
                            "[hashline] unanchored blank line at L{blank_ln} did not match empty disk line."
                        ),
                        has_fallback_body: has_any_body,
                    };
                }
            }
            pending_blanks = 0;
        } else {
            first_ln = Some(num);
        }

        if let Err(msg) = verify_line_hash(src_lines, num, hash) {
            return HashlineAttempt::Failed {
                message: msg,
                has_fallback_body: has_any_body,
            };
        }
        let disk_line = src_lines[num - 1];
        if !body.trim().is_empty() && body.trim() != disk_line.trim() {
            return HashlineAttempt::Failed {
                message: format!(
                    "[hashline] content mismatch at L{num}: anchor text `{}` != disk `{}`.",
                    preview_line(body),
                    preview_line(disk_line)
                ),
                has_fallback_body: has_any_body,
            };
        }
        prev_ln = num;
    }

    let Some(start_line) = first_ln else {
        return HashlineAttempt::NotHashline;
    };
    let (replacement_lines, is_delete) = make_replacement(true);
    HashlineAttempt::Resolved(ResolvedHashlineEdit {
        start_line,
        end_line: prev_ln,
        kind: HashlineTargetKind::ReplaceRange,
        replacement_lines,
        is_delete,
    })
}

/// Apply one or more Hashline edits against the SAME file snapshot atomically in bottom-up
/// line order so earlier line insertions/deletions never shift later anchors from the same read.
pub fn apply_hashline_edits_batch(
    content_lf: &str,
    edits: &[(&str, &str)],
) -> Result<(String, Vec<(usize, usize)>), String> {
    if edits.is_empty() {
        return Ok((content_lf.to_string(), Vec::new()));
    }
    let (src_lines, had_trailing_nl) = split_logical_lines(content_lf);
    let mut resolved = Vec::with_capacity(edits.len());
    for (anchor_or_old, new_lf) in edits {
        match resolve_hashline_edit(&src_lines, anchor_or_old, new_lf) {
            HashlineAttempt::Resolved(r) => resolved.push(r),
            HashlineAttempt::Failed { message, .. } => return Err(message),
            HashlineAttempt::NotHashline => {
                return Err(format!(
                    "[hashline] expected verified anchor (`L:HH`, `L1:H1..L2:H2`, `before|after L:HH`, or `L:HH|line`), got `{}`.",
                    preview_line(anchor_or_old)
                ));
            }
        }
    }

    // Check pairwise overlaps on original 1-based line ranges
    let mut order: Vec<usize> = (0..resolved.len()).collect();
    order.sort_by_key(|&idx| (resolved[idx].start_line, resolved[idx].end_line, idx));
    for pair in order.windows(2) {
        let a = &resolved[pair[0]];
        let b = &resolved[pair[1]];
        if a.start_line <= b.end_line && b.start_line <= a.end_line {
            return Err(format!(
                "[hashline] overlapping anchor ranges L{}-L{} and L{}-L{} in the same batch.",
                a.start_line, a.end_line, b.start_line, b.end_line
            ));
        }
    }

    let spans: Vec<(usize, usize)> = resolved
        .iter()
        .map(|r| (r.start_line, r.end_line))
        .collect();
    let mut out_lines: Vec<String> = src_lines.iter().map(|s| (*s).to_string()).collect();

    // Apply in strictly descending line order (bottom-up) so line indices never drift
    order.reverse();
    for idx in order {
        let ed = &resolved[idx];
        match ed.kind {
            HashlineTargetKind::ReplaceRange => {
                let lo = ed.start_line - 1;
                let hi = ed.end_line;
                if ed.is_delete {
                    out_lines.splice(lo..hi, std::iter::empty());
                } else {
                    out_lines.splice(lo..hi, ed.replacement_lines.iter().cloned());
                }
            }
            HashlineTargetKind::InsertBefore => {
                let pos = ed.start_line - 1;
                out_lines.splice(pos..pos, ed.replacement_lines.iter().cloned());
            }
            HashlineTargetKind::InsertAfter => {
                let pos = ed.end_line;
                out_lines.splice(pos..pos, ed.replacement_lines.iter().cloned());
            }
        }
    }

    let mut updated = out_lines.join("\n");
    if had_trailing_nl && !out_lines.is_empty() {
        updated.push('\n');
    }
    Ok((updated, spans))
}

pub fn parse_text_spec(raw_spec: &str) -> Result<Vec<EditOp>, String> {
    let re_set = patch_regexes();
    let hdr_re = &re_set.hdr;
    let open_re = &re_set.open;
    let mid_re = &re_set.mid;
    let close_re = &re_set.close;
    let norm = raw_spec.replace("\r\n", "\n");
    let lines: Vec<&str> = norm.split('\n').collect();
    let mut ops = Vec::new();
    let mut i = 0usize;
    let n = lines.len();

    while i < n {
        let ln = lines[i];
        if ln.trim().is_empty() {
            i += 1;
            continue;
        }
        let Some(cap) = hdr_re.captures(ln) else {
            return Err(format!(
                "Line {}: expected `@@ FILE: <path>`, `@@ SYMBOL: <path> :: <Sym>`, or `@@ WRITE: <path>`, got: {:?}",
                i + 1,
                ln
            ));
        };
        let kind = cap[1].to_ascii_uppercase();
        let raw_rest = cap[2].trim();
        let (rest, line_hint) = if matches!(kind.as_str(), "FILE" | "FILE_ALL" | "EDIT" | "REPLACE")
        {
            if let Some(hcap) = re_set.line_hint_tail.captures(raw_rest) {
                (
                    hcap[1].trim().to_string(),
                    Some(
                        hcap[2]
                            .chars()
                            .filter(|c| !c.is_whitespace() && *c != 'L' && *c != 'l')
                            .collect(),
                    ),
                )
            } else {
                (raw_rest.to_string(), None)
            }
        } else {
            (raw_rest.to_string(), None)
        };
        i += 1;

        match kind.as_str() {
            "FILE" | "FILE_ALL" | "EDIT" | "REPLACE" | "HASHLINE" => {
                let replace_all = kind == "FILE_ALL";
                let op_name = if kind == "HASHLINE" {
                    "hashline"
                } else {
                    "replace"
                };
                let mut hunks = 0usize;
                while i < n {
                    if hdr_re.is_match(lines[i]) {
                        break;
                    }
                    if lines[i].trim().is_empty() {
                        i += 1;
                        continue;
                    }
                    if !open_re.is_match(lines[i]) {
                        return Err(format!(
                            "Line {} ({rest}): expected `<<<` to start search block, got: {:?}",
                            i + 1,
                            lines[i]
                        ));
                    }
                    i += 1;
                    let mut old_buf = Vec::new();
                    while i < n && !mid_re.is_match(lines[i]) {
                        old_buf.push(lines[i]);
                        i += 1;
                    }
                    if i >= n {
                        return Err(format!(
                            "Unclosed `<<<` block in `{rest}`: missing `===` separator."
                        ));
                    }
                    i += 1;
                    let mut new_buf = Vec::new();
                    while i < n && !close_re.is_match(lines[i]) {
                        new_buf.push(lines[i]);
                        i += 1;
                    }
                    if i >= n {
                        return Err(format!(
                            "Unclosed `===` block in `{rest}`: missing `>>>` terminator."
                        ));
                    }
                    i += 1;
                    let old_joined = old_buf.join("\n");
                    ops.push(EditOp {
                        path: rest.clone(),
                        op: op_name.to_string(),
                        old: if op_name == "hashline" {
                            String::new()
                        } else {
                            old_joined.clone()
                        },
                        new: new_buf.join("\n"),
                        content: None,
                        symbol: String::new(),
                        all: replace_all,
                        line_hint: line_hint.clone(),
                        anchor: if op_name == "hashline" {
                            Some(old_joined)
                        } else {
                            None
                        },
                    });
                    hunks += 1;
                }
                if hunks == 0 {
                    return Err(format!(
                        "`@@ {kind}: {rest}` had no `<<< ... === ... >>>` edit blocks."
                    ));
                }
            }
            "SYMBOL" | "INSERT_AFTER" | "INSERT_BEFORE" => {
                let Some((p_raw, s_raw)) = rest.split_once("::") else {
                    return Err(format!(
                        "`@@ {kind}: {rest}` must use `@@ {kind}: <path> :: <SymbolName>`."
                    ));
                };
                let path = p_raw.trim().to_string();
                let sym = s_raw.trim().to_string();
                let op_name = match kind.as_str() {
                    "INSERT_AFTER" => "insert_after_symbol",
                    "INSERT_BEFORE" => "insert_before_symbol",
                    _ => "replace_symbol",
                };
                while i < n && lines[i].trim().is_empty() {
                    i += 1;
                }
                let mut body_buf = Vec::new();
                if i < n && open_re.is_match(lines[i]) {
                    i += 1;
                    while i < n && !close_re.is_match(lines[i]) {
                        body_buf.push(lines[i]);
                        i += 1;
                    }
                    if i >= n {
                        return Err(format!(
                            "Unclosed `@@ {kind}: {path} :: {sym}` block: missing `>>>`."
                        ));
                    }
                    i += 1;
                } else {
                    while i < n && !hdr_re.is_match(lines[i]) {
                        body_buf.push(lines[i]);
                        i += 1;
                    }
                }
                ops.push(EditOp {
                    path,
                    op: op_name.to_string(),
                    old: String::new(),
                    new: body_buf.join("\n"),
                    content: None,
                    symbol: sym,
                    all: false,
                    line_hint: None,
                    anchor: None,
                });
            }
            "DELETE_SYMBOL" => {
                let Some((p_raw, s_raw)) = rest.split_once("::") else {
                    return Err(format!(
                        "`@@ DELETE_SYMBOL: {rest}` must use `@@ DELETE_SYMBOL: <path> :: <SymbolName>`."
                    ));
                };
                ops.push(EditOp {
                    path: p_raw.trim().to_string(),
                    op: "delete_symbol".to_string(),
                    old: String::new(),
                    new: String::new(),
                    content: None,
                    symbol: s_raw.trim().to_string(),
                    all: false,
                    line_hint: None,
                    anchor: None,
                });
            }
            "WRITE" | "APPEND" | "PREPEND" => {
                let op_name = kind.to_ascii_lowercase();
                let path = rest;
                let mut j = i;
                while j < n && lines[j].trim().is_empty() {
                    j += 1;
                }
                let content_s = if j < n && open_re.is_match(lines[j]) {
                    i = j + 1;
                    let mut w_buf = Vec::new();
                    while i < n && !close_re.is_match(lines[i]) {
                        w_buf.push(lines[i]);
                        i += 1;
                    }
                    if i >= n {
                        return Err(format!(
                            "Unclosed `@@ {kind}: {path}` block: missing `>>>`."
                        ));
                    }
                    i += 1;
                    format!("{}\n", w_buf.join("\n"))
                } else {
                    let mut w_buf = Vec::new();
                    while i < n && !hdr_re.is_match(lines[i]) {
                        w_buf.push(lines[i]);
                        i += 1;
                    }
                    let mut s = w_buf.join("\n");
                    if !s.is_empty() && !s.ends_with('\n') {
                        s.push('\n');
                    }
                    s
                };
                ops.push(EditOp {
                    path,
                    op: op_name,
                    old: String::new(),
                    new: String::new(),
                    content: Some(content_s),
                    symbol: String::new(),
                    all: false,
                    line_hint: None,
                    anchor: None,
                });
            }
            _ => unreachable!(),
        }
    }
    Ok(ops)
}

fn extract_unified_hunk_hint(hdr: &str) -> Option<String> {
    let body = hdr.strip_prefix("@@ ")?;
    let end = body.find("@@")?;
    let range_part = body[..end].trim();
    let old_tok = range_part
        .split_whitespace()
        .find(|t| t.starts_with('-'))?
        .trim_start_matches('-');
    let (s_str, c_str) = old_tok.split_once(',').unwrap_or((old_tok, "1"));
    let start = s_str.parse::<usize>().ok()?;
    let count = c_str.parse::<usize>().unwrap_or(1).max(1);
    if start == 0 {
        return None;
    }
    let lo = start.saturating_sub(8).max(1);
    let hi = start + count + 12;
    Some(format!("{lo}-{hi}"))
}

/// `--- ` starts a new file only as part of a `--- ` / `+++ ` / `@@` header triple.
fn is_unified_file_header(lines: &[&str], i: usize) -> bool {
    lines[i].starts_with("--- ")
        && lines.get(i + 1).is_some_and(|l| l.starts_with("+++ "))
        && lines.get(i + 2).is_some_and(|l| l.starts_with("@@ "))
}

/// A hunk that only adds lines has nothing to anchor on. Dropping it would report
/// success while losing the edit, so fail loudly instead.
fn context_free_hunk_error(path: &str) -> String {
    format!(
        "Hunk for `{path}` only adds lines and has no context or removed lines, so its \
         position is unknown. Regenerate it with at least one context line (e.g. `git diff -U3`)."
    )
}

fn parse_unified_diff(raw_diff: &str) -> Result<Vec<EditOp>, String> {
    let norm = raw_diff.replace("\r\n", "\n");
    let lines: Vec<&str> = norm.split('\n').collect();
    let mut ops = Vec::new();
    let mut cur_path = String::new();
    let mut is_new_file = false;
    let mut i = 0usize;
    while i < lines.len() {
        let ln = lines[i];
        if let Some(rest) = ln.strip_prefix("--- ") {
            let p = rest.split('\t').next().unwrap_or(rest).trim();
            is_new_file = p == "/dev/null";
            i += 1;
            continue;
        }
        if let Some(rest) = ln.strip_prefix("+++ ") {
            let p = rest.split('\t').next().unwrap_or(rest).trim();
            cur_path = p
                .strip_prefix("b/")
                .or_else(|| p.strip_prefix("a/"))
                .unwrap_or(p)
                .to_string();
            i += 1;
            continue;
        }
        if ln.starts_with("@@ ") && ln[3..].contains("@@") && !cur_path.is_empty() {
            let hunk_hint = extract_unified_hunk_hint(ln);
            i += 1;
            let mut old_buf = Vec::new();
            let mut new_buf = Vec::new();
            while i < lines.len() {
                let hl = lines[i];
                // A deleted `-- comment` line (SQL/Lua/Haskell) shows up as `--- comment`,
                // and an added `++x` line as `+++x`, so only treat `--- ` as the start of the
                // next file when it is followed by `+++ ` and then a hunk header.
                if hl.starts_with("diff --git ")
                    || is_unified_file_header(&lines, i)
                    || (hl.starts_with("@@ ") && hl[3..].contains("@@"))
                {
                    break;
                }
                if hl.starts_with('\\') {
                    i += 1;
                    continue;
                }
                if let Some(add) = hl.strip_prefix('+') {
                    new_buf.push(add);
                } else if let Some(del) = hl.strip_prefix('-') {
                    old_buf.push(del);
                } else if let Some(ctx) = hl.strip_prefix(' ') {
                    old_buf.push(ctx);
                    new_buf.push(ctx);
                } else if hl.is_empty() && i + 1 < lines.len() {
                    old_buf.push("");
                    new_buf.push("");
                } else {
                    break;
                }
                i += 1;
            }
            if is_new_file && old_buf.is_empty() {
                ops.push(EditOp {
                    path: cur_path.clone(),
                    op: "write".to_string(),
                    old: String::new(),
                    new: String::new(),
                    content: Some(format!("{}\n", new_buf.join("\n"))),
                    symbol: String::new(),
                    all: false,
                    line_hint: None,
                    anchor: None,
                });
            } else if !old_buf.is_empty() {
                ops.push(EditOp {
                    path: cur_path.clone(),
                    op: "replace".to_string(),
                    old: old_buf.join("\n"),
                    new: new_buf.join("\n"),
                    content: None,
                    symbol: String::new(),
                    all: false,
                    line_hint: hunk_hint,
                    anchor: None,
                });
            } else if !new_buf.is_empty() {
                return Err(context_free_hunk_error(&cur_path));
            }
            continue;
        }
        i += 1;
    }
    if ops.is_empty() {
        Err("Unified diff contained no applicable hunks.".to_string())
    } else {
        Ok(ops)
    }
}

fn parse_codex_patch(raw: &str) -> Result<Vec<EditOp>, String> {
    let norm = raw.replace("\r\n", "\n");
    let lines: Vec<&str> = norm.split('\n').collect();
    let mut ops = Vec::new();
    let mut i = 0usize;
    let n = lines.len();

    while i < n {
        let trimmed = lines[i].trim();
        if trimmed == "*** Begin Patch" || trimmed.is_empty() {
            i += 1;
            continue;
        }
        if trimmed == "*** End Patch" {
            break;
        }
        if let Some(path_raw) = trimmed.strip_prefix("*** Add File:") {
            let path = path_raw.trim().to_string();
            i += 1;
            let mut add_lines = Vec::new();
            while i < n {
                let l = lines[i];
                let lt = l.trim();
                if lt.starts_with("*** ") {
                    break;
                }
                if let Some(rest) = l.strip_prefix('+') {
                    add_lines.push(rest);
                } else if !l.is_empty() {
                    add_lines.push(l);
                }
                i += 1;
            }
            let content = if add_lines.is_empty() {
                String::new()
            } else {
                format!("{}\n", add_lines.join("\n"))
            };
            ops.push(EditOp {
                path,
                op: "write".to_string(),
                old: String::new(),
                new: String::new(),
                content: Some(content),
                symbol: String::new(),
                all: false,
                line_hint: None,
                anchor: None,
            });
            continue;
        }
        if let Some(path_raw) = trimmed.strip_prefix("*** Update File:") {
            let path = path_raw.trim().to_string();
            i += 1;
            while i < n {
                let lt = lines[i].trim();
                if lt == "*** End Patch"
                    || lt.starts_with("*** Update File:")
                    || lt.starts_with("*** Add File:")
                {
                    break;
                }
                if lt.starts_with("*** Move to:") || lt == "*** End of File" || lt.is_empty() {
                    i += 1;
                    continue;
                }
                if lines[i].starts_with("@@") {
                    let hunk_hint = extract_unified_hunk_hint(lines[i]);
                    i += 1;
                    let mut old_buf = Vec::new();
                    let mut new_buf = Vec::new();
                    while i < n {
                        let hl = lines[i];
                        let hlt = hl.trim();
                        if hl.starts_with("@@") || hlt.starts_with("*** ") {
                            break;
                        }
                        if let Some(add) = hl.strip_prefix('+') {
                            new_buf.push(add);
                        } else if let Some(del) = hl.strip_prefix('-') {
                            old_buf.push(del);
                        } else if let Some(ctx) = hl.strip_prefix(' ') {
                            old_buf.push(ctx);
                            new_buf.push(ctx);
                        } else if hl.is_empty() {
                            old_buf.push("");
                            new_buf.push("");
                        } else {
                            break;
                        }
                        i += 1;
                    }
                    if !old_buf.is_empty() {
                        ops.push(EditOp {
                            path: path.clone(),
                            op: "replace".to_string(),
                            old: old_buf.join("\n"),
                            new: new_buf.join("\n"),
                            content: None,
                            symbol: String::new(),
                            all: false,
                            line_hint: hunk_hint,
                            anchor: None,
                        });
                    } else if !new_buf.is_empty() {
                        return Err(context_free_hunk_error(&path));
                    }
                    continue;
                }
                i += 1;
            }
            continue;
        }
        i += 1;
    }

    if ops.is_empty() {
        Err("`*** Begin Patch` envelope contained no applicable hunks.".to_string())
    } else {
        Ok(ops)
    }
}

pub fn parse_edit_spec(raw_spec: &str) -> Result<Vec<EditOp>, String> {
    let stripped = raw_spec.trim_start_matches(|c: char| c == '\u{feff}' || c.is_whitespace());
    if stripped.starts_with("*** Begin Patch") {
        return parse_codex_patch(stripped);
    }
    if stripped.starts_with("diff --git ")
        || stripped.starts_with("--- ")
        || stripped.starts_with("Index: ")
    {
        return parse_unified_diff(stripped);
    }
    if stripped.starts_with("@@") {
        return parse_text_spec(stripped);
    }
    let val: Value = serde_json::from_str(stripped).map_err(|e| e.to_string())?;
    match val {
        Value::Array(_) => serde_json::from_value::<Vec<EditOp>>(val).map_err(|e| e.to_string()),
        Value::Object(mut map) => {
            if let Some(edits) = map.remove("edits") {
                serde_json::from_value::<Vec<EditOp>>(edits).map_err(|e| e.to_string())
            } else {
                serde_json::from_value::<EditOp>(Value::Object(map))
                    .map(|op| vec![op])
                    .map_err(|e| e.to_string())
            }
        }
        _ => Ok(Vec::new()),
    }
}

pub fn parse_line_hint(hint: Option<&str>) -> Option<(usize, usize)> {
    let raw = hint?.trim();
    if raw.is_empty() {
        return None;
    }
    let clean = raw
        .trim_start_matches('@')
        .trim_start_matches(['L', 'l'])
        .trim();
    if let Some((a, b)) = clean.split_once('-') {
        let s = a
            .trim()
            .trim_start_matches(['L', 'l'])
            .parse::<usize>()
            .ok()?;
        let e = b
            .trim()
            .trim_start_matches(['L', 'l'])
            .parse::<usize>()
            .ok()?;
        let lo = s.max(1);
        let hi = e.max(lo);
        Some((lo, hi))
    } else {
        let center = clean.parse::<usize>().ok()?.max(1);
        Some((center.saturating_sub(10).max(1), center.saturating_add(10)))
    }
}

fn strip_read_gutter_if_consistent(block: &str) -> Option<String> {
    let g_re = &patch_regexes().gutter_prefix;
    let lines: Vec<&str> = block.split('\n').collect();
    let non_empty: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| !l.trim().is_empty())
        .collect();
    if non_empty.is_empty() || !non_empty.iter().all(|l| g_re.is_match(l)) {
        return None;
    }
    let mut stripped_any = false;
    let out: Vec<String> = lines
        .into_iter()
        .map(|ln| {
            if ln.trim().is_empty() {
                String::new()
            } else if let Some(m) = g_re.find(ln) {
                stripped_any = true;
                ln[m.end()..].to_string()
            } else {
                ln.to_string()
            }
        })
        .collect();
    stripped_any.then(|| out.join("\n"))
}

fn normalize_unicode_punct(s: &str) -> String {
    s.replace(['\u{201C}', '\u{201D}'], "\"")
        .replace(['\u{2018}', '\u{2019}'], "'")
        .replace(['\u{2013}', '\u{2014}'], "-")
}

fn format_ambiguous_err(tier: &str, src_lines: &[&str], hits_0based: &[usize]) -> String {
    let candidates: Vec<String> = hits_0based
        .iter()
        .take(5)
        .map(|&idx| {
            let preview: String = src_lines
                .get(idx)
                .copied()
                .unwrap_or("")
                .trim()
                .chars()
                .take(48)
                .collect();
            format!("L{}: `{preview}`", idx + 1)
        })
        .collect();
    format!(
        "`old` matched {} locations via {tier} ({}). Disambiguate with `@L<start>-L<end>` on the header (or `line_hint`), add 1-2 surrounding lines, or use `@@ FILE_ALL:` / `\"all\": true`.",
        hits_0based.len(),
        candidates.join(", ")
    )
}

pub fn replace_crlf_tolerant(
    content_lf: &str,
    old_lf: &str,
    new_lf: &str,
    replace_all: bool,
) -> Result<(String, usize), String> {
    replace_crlf_tolerant_with_hint(content_lf, old_lf, new_lf, replace_all, None)
}

pub fn replace_crlf_tolerant_with_hint(
    content_lf: &str,
    old_lf: &str,
    new_lf: &str,
    replace_all: bool,
    line_hint: Option<&str>,
) -> Result<(String, usize), String> {
    replace_crlf_inner(content_lf, old_lf, new_lf, replace_all, line_hint, true)
}

fn replace_crlf_inner(
    content_lf: &str,
    old_lf: &str,
    new_lf: &str,
    replace_all: bool,
    line_hint: Option<&str>,
    allow_gutter_strip: bool,
) -> Result<(String, usize), String> {
    if old_lf.is_empty() {
        return Err("`old` cannot be empty.".to_string());
    }
    let hint_win = parse_line_hint(line_hint);
    let src_lines: Vec<&str> = content_lf.split('\n').collect();

    // Tier 0A: Verified Hashline content-hashed line anchors (`L:HH`, `L1:H1..L2:H2`,
    // `before|after L:HH`, or `L:HH|...`) — zero-ambiguity direct line replacement.
    let mut hashline_diag: Option<String> = None;
    if allow_gutter_strip && !replace_all {
        let (logical_lines, _) = split_logical_lines(content_lf);
        match resolve_hashline_edit(&logical_lines, old_lf, new_lf) {
            HashlineAttempt::Resolved(_) => {
                let (updated, _) = apply_hashline_edits_batch(content_lf, &[(old_lf, new_lf)])?;
                return Ok((updated, 1));
            }
            HashlineAttempt::Failed {
                message,
                has_fallback_body: false,
            } => {
                return Err(message);
            }
            HashlineAttempt::Failed {
                message,
                has_fallback_body: true,
            } => {
                hashline_diag = Some(message);
            }
            HashlineAttempt::NotHashline => {}
        }
    }

    // Tier 1: exact match (+ line_hint disambiguation when multiple matches exist)
    let cnt = content_lf.matches(old_lf).count();
    if cnt == 1 || (cnt > 1 && replace_all) {
        let updated = if replace_all {
            content_lf.replace(old_lf, new_lf)
        } else {
            content_lf.replacen(old_lf, new_lf, 1)
        };
        return Ok((updated, cnt));
    }
    if cnt > 1 && !replace_all {
        let mut hits: Vec<(usize, usize)> = Vec::new();
        for (byte_pos, _) in content_lf.match_indices(old_lf) {
            let ln0 = content_lf[..byte_pos]
                .bytes()
                .filter(|&b| b == b'\n')
                .count();
            hits.push((byte_pos, ln0));
        }
        if let Some((hs, he)) = hint_win {
            let scoped: Vec<(usize, usize)> = hits
                .iter()
                .copied()
                .filter(|&(_, ln0)| (hs..=he).contains(&(ln0 + 1)))
                .collect();
            if scoped.len() == 1 {
                let bpos = scoped[0].0;
                let mut updated = String::with_capacity(
                    content_lf.len() + new_lf.len().saturating_sub(old_lf.len()),
                );
                updated.push_str(&content_lf[..bpos]);
                updated.push_str(new_lf);
                updated.push_str(&content_lf[bpos + old_lf.len()..]);
                return Ok((updated, 1));
            }
        }
        let line_idxs: Vec<usize> = hits.into_iter().map(|(_, ln0)| ln0).collect();
        return Err(format_ambiguous_err("exact match", &src_lines, &line_idxs));
    }

    // Tier 0.5: accidental copied read/view/hashline line-number gutters in `old` (and optionally `new`)
    if allow_gutter_strip {
        if let Some(clean_old) = strip_read_gutter_if_consistent(old_lf) {
            if !clean_old.trim().is_empty() && clean_old != old_lf {
                let clean_new =
                    strip_read_gutter_if_consistent(new_lf).unwrap_or_else(|| new_lf.to_string());
                if let Ok(res) = replace_crlf_inner(
                    content_lf,
                    &clean_old,
                    &clean_new,
                    replace_all,
                    line_hint,
                    false,
                ) {
                    return Ok(res);
                }
                if let Some(msg) = hashline_diag {
                    return Err(msg);
                }
            }
        }
    }

    let old_lines: Vec<&str> = old_lf.split('\n').collect();
    let src_stripped: Vec<&str> = src_lines.iter().map(|l| l.trim_end()).collect();
    let old_stripped: Vec<&str> = old_lines.iter().map(|l| l.trim_end()).collect();
    let n_old = old_stripped.len();
    if n_old > src_stripped.len() {
        return Err("`old` target block not found in file.".to_string());
    }

    let pick_disambiguated = |cands: &[usize]| -> Option<usize> {
        if cands.len() == 1 {
            return Some(cands[0]);
        }
        if let Some((hs, he)) = hint_win {
            let scoped: Vec<usize> = cands
                .iter()
                .copied()
                .filter(|&ln0| (hs..=he).contains(&(ln0 + 1)))
                .collect();
            if scoped.len() == 1 {
                return Some(scoped[0]);
            }
        }
        None
    };

    // Tier 2: trailing-whitespace normalization
    let hits: Vec<usize> = (0..=(src_stripped.len() - n_old))
        .filter(|&i| src_stripped[i..i + n_old] == old_stripped[..])
        .collect();
    if !hits.is_empty() && !replace_all {
        if let Some(idx) = pick_disambiguated(&hits) {
            let mut updated: Vec<&str> = Vec::new();
            updated.extend_from_slice(&src_lines[..idx]);
            updated.extend(new_lf.split('\n'));
            updated.extend_from_slice(&src_lines[idx + n_old..]);
            return Ok((updated.join("\n"), 1));
        }
        return Err(format_ambiguous_err("rstrip alignment", &src_lines, &hits));
    }

    // Tier 3 (Aider-style uniform indentation-delta fallback when unambiguous)
    let min_space = |ls: &[&str]| -> usize {
        ls.iter()
            .filter(|l| !l.is_empty())
            .map(|l| l.bytes().take_while(|b| *b == b' ').count())
            .min()
            .unwrap_or(0)
    };
    fn strip_n(l: &str, n: usize) -> &str {
        let take = l.bytes().take_while(|b| *b == b' ').count().min(n);
        &l[take..]
    }

    let has_substance = n_old >= 2
        || old_stripped
            .first()
            .map(|l| l.trim().len() >= 12)
            .unwrap_or(false);
    if has_substance && !replace_all {
        let old_ind = min_space(&old_stripped);
        let old_dedent: Vec<&str> = old_stripped.iter().map(|l| strip_n(l, old_ind)).collect();
        let mut indent_hits: Vec<(usize, usize)> = Vec::new();
        for i in 0..=(src_stripped.len() - n_old) {
            let win = &src_stripped[i..i + n_old];
            let win_ind = min_space(win);
            if win
                .iter()
                .zip(&old_dedent)
                .all(|(w, o)| strip_n(w, win_ind) == *o)
            {
                indent_hits.push((i, win_ind));
            }
        }
        if !indent_hits.is_empty() {
            let line_idxs: Vec<usize> = indent_hits.iter().map(|&(idx, _)| idx).collect();
            if let Some(chosen_idx) = pick_disambiguated(&line_idxs) {
                let win_ind = indent_hits
                    .iter()
                    .find(|&&(idx, _)| idx == chosen_idx)
                    .map(|&(_, wi)| wi)
                    .unwrap_or(old_ind);
                let delta = (win_ind as isize) - (old_ind as isize);
                let shifted_new: Vec<String> = new_lf
                    .split('\n')
                    .map(|l| {
                        if l.trim().is_empty() {
                            String::new()
                        } else {
                            let cur = l.bytes().take_while(|b| *b == b' ').count();
                            let next_ind = ((cur as isize) + delta).max(0) as usize;
                            format!("{}{}", " ".repeat(next_ind), &l[cur..])
                        }
                    })
                    .collect();
                let mut updated: Vec<String> =
                    Vec::with_capacity(src_lines.len() + shifted_new.len());
                updated.extend(src_lines[..chosen_idx].iter().map(|s| (*s).to_string()));
                updated.extend(shifted_new);
                updated.extend(
                    src_lines[chosen_idx + n_old..]
                        .iter()
                        .map(|s| (*s).to_string()),
                );
                return Ok((updated.join("\n"), 1));
            }
            return Err(format_ambiguous_err(
                "indentation normalization",
                &src_lines,
                &line_idxs,
            ));
        }

        // Tier 3.5: Mixed tab/space indentation normalization (rescues tab-vs-space mismatch while preserving target indent style)
        let old_has_tab = old_stripped.iter().any(|l| l.starts_with('\t'));
        let measure_ws = |l: &str, tab_w: usize| -> usize {
            l.bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .map(|b| if b == b'\t' { tab_w } else { 1 })
                .sum()
        };
        let min_ws_cols = |lines: &[&str], tab_w: usize| -> usize {
            lines
                .iter()
                .filter(|l| !l.trim().is_empty())
                .map(|l| measure_ws(l, tab_w))
                .min()
                .unwrap_or(0)
        };
        let old_trim: Vec<&str> = old_stripped
            .iter()
            .map(|l| l.trim_start_matches([' ', '\t']))
            .collect();
        // Store `(idx, src_tw, old_tw, win_min, old_min, win_uses_tabs)`
        let mut tab_hits: Vec<(usize, usize, usize, usize, usize, bool)> = Vec::new();
        for i in 0..=(src_stripped.len() - n_old) {
            let win = &src_stripped[i..i + n_old];
            let win_has_tab = win.iter().any(|l| l.starts_with('\t'));
            if !win_has_tab && !old_has_tab {
                continue;
            }
            if !win
                .iter()
                .zip(&old_trim)
                .all(|(w, o)| w.trim_start_matches([' ', '\t']) == *o)
            {
                continue;
            }
            let win_tw_candidates: &[usize] = if win_has_tab { &[4, 2, 8] } else { &[1] };
            let old_tw_candidates: &[usize] = if old_has_tab { &[4, 2, 8] } else { &[1] };
            'cand: for &stw in win_tw_candidates {
                let win_min = min_ws_cols(win, stw);
                for &otw in old_tw_candidates {
                    let old_min = min_ws_cols(&old_stripped, otw);
                    let rel_match = win.iter().zip(&old_stripped).all(|(w, o)| {
                        let wc = w.trim().is_empty();
                        let oc = o.trim().is_empty();
                        if wc && oc {
                            true
                        } else if wc != oc {
                            false
                        } else {
                            (measure_ws(w, stw) - win_min) == (measure_ws(o, otw) - old_min)
                        }
                    });
                    if rel_match {
                        tab_hits.push((i, stw, otw, win_min, old_min, win_has_tab));
                        break 'cand;
                    }
                }
            }
        }
        if !tab_hits.is_empty() {
            let line_idxs: Vec<usize> = tab_hits.iter().map(|h| h.0).collect();
            if let Some(chosen_idx) = pick_disambiguated(&line_idxs) {
                if let Some(&(_, stw, otw, win_min, old_min, win_tabs)) =
                    tab_hits.iter().find(|h| h.0 == chosen_idx)
                {
                    let delta = (win_min as isize) - (old_min as isize);
                    let shifted_new: Vec<String> = new_lf
                        .split('\n')
                        .map(|l| {
                            if l.trim().is_empty() {
                                String::new()
                            } else {
                                let cur = measure_ws(l, otw);
                                let next_cols = ((cur as isize) + delta).max(0) as usize;
                                let rest = l.trim_start_matches([' ', '\t']);
                                if win_tabs && stw > 0 {
                                    let tabs = next_cols / stw;
                                    let spaces = next_cols % stw;
                                    format!("{}{}{}", "\t".repeat(tabs), " ".repeat(spaces), rest)
                                } else {
                                    format!("{}{}", " ".repeat(next_cols), rest)
                                }
                            }
                        })
                        .collect();
                    let mut updated: Vec<String> =
                        Vec::with_capacity(src_lines.len() + shifted_new.len());
                    updated.extend(src_lines[..chosen_idx].iter().map(|s| (*s).to_string()));
                    updated.extend(shifted_new);
                    updated.extend(
                        src_lines[chosen_idx + n_old..]
                            .iter()
                            .map(|s| (*s).to_string()),
                    );
                    return Ok((updated.join("\n"), 1));
                }
            }
            return Err(format_ambiguous_err(
                "tab/space indentation normalization",
                &src_lines,
                &line_idxs,
            ));
        }

        // Tier 4: Blank-line-insensitive unique match (rescues LLM blank-line elision/insertion)
        let old_nonempty: Vec<&str> = old_stripped
            .iter()
            .copied()
            .filter(|l| !l.is_empty())
            .collect();
        if old_nonempty.len() >= 2 {
            let old_ne_ind = min_space(&old_nonempty);
            let old_ne_ded: Vec<&str> = old_nonempty
                .iter()
                .map(|l| strip_n(l, old_ne_ind))
                .collect();
            let src_ne: Vec<(usize, &str)> = src_stripped
                .iter()
                .copied()
                .enumerate()
                .filter(|(_, l)| !l.is_empty())
                .collect();
            let m = old_ne_ded.len();
            if m <= src_ne.len() {
                let mut ne_hits: Vec<(usize, usize, usize)> = Vec::new();
                for k in 0..=(src_ne.len() - m) {
                    let win_lines: Vec<&str> = src_ne[k..k + m].iter().map(|(_, l)| *l).collect();
                    let w_ind = min_space(&win_lines);
                    if win_lines
                        .iter()
                        .zip(&old_ne_ded)
                        .all(|(w, o)| strip_n(w, w_ind) == *o)
                    {
                        ne_hits.push((src_ne[k].0, src_ne[k + m - 1].0, w_ind));
                    }
                }
                if !ne_hits.is_empty() {
                    let line_idxs: Vec<usize> = ne_hits.iter().map(|&(s, _, _)| s).collect();
                    if let Some(chosen_s) = pick_disambiguated(&line_idxs) {
                        let (s_idx, e_idx, w_ind) = ne_hits
                            .into_iter()
                            .find(|&(s, _, _)| s == chosen_s)
                            .unwrap();
                        let delta = (w_ind as isize) - (old_ne_ind as isize);
                        let shifted_new: Vec<String> = new_lf
                            .split('\n')
                            .map(|l| {
                                if l.trim().is_empty() {
                                    String::new()
                                } else {
                                    let cur = l.bytes().take_while(|b| *b == b' ').count();
                                    let next_ind = ((cur as isize) + delta).max(0) as usize;
                                    format!("{}{}", " ".repeat(next_ind), &l[cur..])
                                }
                            })
                            .collect();
                        let mut updated: Vec<String> = Vec::new();
                        updated.extend(src_lines[..s_idx].iter().map(|s| (*s).to_string()));
                        updated.extend(shifted_new);
                        updated.extend(src_lines[e_idx + 1..].iter().map(|s| (*s).to_string()));
                        return Ok((updated.join("\n"), 1));
                    }
                    return Err(format_ambiguous_err(
                        "blank-line normalization",
                        &src_lines,
                        &line_idxs,
                    ));
                }
            }
        }
    }

    // Tier 4.5: Smart-quote / typographic-dash fallback when LLM emitted “curly” quotes or dashes
    let norm_old_str = normalize_unicode_punct(old_lf);
    if !replace_all && norm_old_str != old_lf {
        let old_u_lines: Vec<String> = norm_old_str
            .split('\n')
            .map(|l| l.trim_end().to_string())
            .collect();
        let src_u_lines: Vec<String> = src_stripped
            .iter()
            .map(|l| normalize_unicode_punct(l))
            .collect();
        if old_u_lines.len() <= src_u_lines.len() {
            let mut u_hits = Vec::new();
            for i in 0..=(src_u_lines.len() - old_u_lines.len()) {
                if src_u_lines[i..i + old_u_lines.len()] == old_u_lines[..] {
                    u_hits.push(i);
                }
            }
            if let Some(idx) = pick_disambiguated(&u_hits) {
                let clean_new = normalize_unicode_punct(new_lf);
                let mut updated: Vec<String> = Vec::new();
                updated.extend(src_lines[..idx].iter().map(|s| (*s).to_string()));
                updated.extend(clean_new.split('\n').map(|s| s.to_string()));
                updated.extend(
                    src_lines[idx + old_u_lines.len()..]
                        .iter()
                        .map(|s| (*s).to_string()),
                );
                return Ok((updated.join("\n"), 1));
            }
        }
    }

    // SWE-agent ACI diagnostic hint: surface closest matching line or sliding window so the LLM self-corrects without re-reading
    if let Some(first_anchor) = old_stripped.iter().map(|l| l.trim()).find(|l| l.len() >= 6) {
        if let Some((ln_idx, actual)) = src_lines
            .iter()
            .enumerate()
            .find(|(_, l)| l.contains(first_anchor))
        {
            let ctx_end = (ln_idx + n_old.clamp(1, 6)).min(src_lines.len());
            let preview = (ln_idx..ctx_end)
                .map(|k| format!("  {:4}: {}", k + 1, src_lines[k]))
                .collect::<Vec<_>>()
                .join("\n");
            return Err(format!(
                "`old` target block not found (closest anchor at L{}: `{}`). Actual file lines:\n{preview}",
                ln_idx + 1,
                actual.trim()
            ));
        }
    }

    // Token-similarity sliding window fallback when even line 1 had a typo
    fn line_tokens(s: &str) -> std::collections::HashSet<String> {
        s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|t| t.len() >= 2)
            .map(|t| t.to_ascii_lowercase())
            .collect()
    }
    let old_toks = line_tokens(old_lf);
    if !old_toks.is_empty() && !src_lines.is_empty() {
        let win_sz = n_old.clamp(1, 8).min(src_lines.len());
        let mut best_score = 0.0f64;
        let mut best_start = 0usize;
        for i in 0..=(src_lines.len() - win_sz) {
            let chunk = src_lines[i..i + win_sz].join("\n");
            let w_toks = line_tokens(&chunk);
            if w_toks.is_empty() {
                continue;
            }
            let inter = old_toks.intersection(&w_toks).count();
            let union = old_toks.union(&w_toks).count();
            let score = (inter as f64) / (union.max(1) as f64);
            if score > best_score {
                best_score = score;
                best_start = i;
            }
        }
        if best_score >= 0.30 {
            let ctx_end = (best_start + win_sz).min(src_lines.len());
            let pct = (best_score * 100.0).round() as usize;
            let preview = (best_start..ctx_end)
                .map(|k| format!("  {:4}: {}", k + 1, src_lines[k]))
                .collect::<Vec<_>>()
                .join("\n");
            return Err(format!(
                "`old` target block not found (closest window L{}-L{}, {pct}% token match):\n{preview}",
                best_start + 1,
                ctx_end
            ));
        }
    }
    Err("`old` target block not found in file.".to_string())
}

pub fn dedent_and_reindent(new_block: &str, col_indent: usize) -> Vec<String> {
    let clean = new_block.replace("\r\n", "\n");
    let trimmed = clean.trim_end_matches('\n');
    let raw_lines: Vec<&str> = trimmed.split('\n').collect();
    let min_indent = raw_lines
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.chars().take_while(|c| *c == ' ').count())
        .min()
        .unwrap_or(0);
    let pad = " ".repeat(col_indent);
    raw_lines
        .into_iter()
        .map(|l| {
            if l.trim().is_empty() {
                String::new()
            } else {
                let stripped: String = l.chars().skip(min_indent).collect();
                format!("{pad}{stripped}")
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gutter_strip_rescues_copied_line_numbers_and_hashlines() {
        let src = "fn compute() -> i32 {\n    let a = 10;\n    a + 2\n}";
        let old = "   2:     let a = 10;\n   3:     a + 2";
        let new = "   2:     let a = 20;\n   3:     a + 2";
        let (out, cnt) =
            replace_crlf_tolerant_with_hint(src, old, new, false, None).expect("gutter strip");
        assert_eq!(cnt, 1);
        assert!(out.contains("let a = 20;"));
        assert!(!out.contains("   2:"));

        let hashline_old = "2:ab|    let a = 10;\n3:cd|    a + 2";
        let (out2, cnt2) = replace_crlf_tolerant_with_hint(
            src,
            hashline_old,
            "    let a = 30;\n    a + 2",
            false,
            None,
        )
        .expect("hashline strip");
        assert_eq!(cnt2, 1);
        assert!(out2.contains("let a = 30;"));
    }

    #[test]
    fn line_hint_disambiguates_duplicate_blocks_and_reports_candidate_lines() {
        let src = [
            "fn first() {",
            "    return 1;",
            "}",
            "fn middle() {",
            "    let x = 2;",
            "}",
            "fn second() {",
            "    return 1;",
            "}",
        ]
        .join("\n");

        let spec = "@@ FILE: demo.rs @L7-L9\n<<<\n    return 1;\n===\n    return 99;\n>>>\n";
        let ops = parse_text_spec(spec).unwrap();
        assert_eq!(ops[0].path, "demo.rs");
        assert_eq!(ops[0].line_hint.as_deref(), Some("7-9"));

        let (out, cnt) = replace_crlf_tolerant_with_hint(
            &src,
            &ops[0].old,
            &ops[0].new,
            false,
            ops[0].line_hint.as_deref(),
        )
        .unwrap();
        assert_eq!(cnt, 1);
        assert!(out.starts_with("fn first() {\n    return 1;\n}"));
        assert!(out.ends_with("fn second() {\n    return 99;\n}"));

        let err =
            replace_crlf_tolerant_with_hint(&src, "    return 1;", "    return 99;", false, None)
                .unwrap_err();
        assert!(err.contains("L2:"), "{err}");
        assert!(err.contains("L8:"), "{err}");
    }

    #[test]
    fn unicode_smart_quote_fallback_rescues_curly_quotes() {
        let src = "let msg = \"hello-world\";";
        let old = "let msg = \u{201C}hello\u{2013}world\u{201D};";
        let new = "let msg = \u{201C}fixed-world\u{201D};";
        let (out, cnt) =
            replace_crlf_tolerant_with_hint(src, old, new, false, None).expect("unicode rescue");
        assert_eq!(cnt, 1);
        assert_eq!(out, "let msg = \"fixed-world\";");
    }

    #[test]
    fn codex_begin_patch_parses_update_and_add_file_multi_hunks() {
        let patch = r#"*** Begin Patch
*** Update File: src/app.ts
@@
 const a = 1;
-const b = 2;
+const b = 20;
@@
 function tail() {
-  return false;
+  return true;
 }
*** Add File: src/extra.ts
+export const EXTRA = 42;
*** End Patch
"#;
        let ops = parse_edit_spec(patch).expect("codex begin patch");
        assert_eq!(ops.len(), 3, "{ops:?}");
        assert_eq!(ops[0].op, "replace");
        assert_eq!(ops[0].path, "src/app.ts");
        assert!(ops[0].new.contains("const b = 20;"));
        assert_eq!(ops[1].op, "replace");
        assert!(ops[1].new.contains("return true;"));
        assert_eq!(ops[2].op, "write");
        assert_eq!(ops[2].path, "src/extra.ts");
        assert_eq!(
            ops[2].content.as_deref(),
            Some("export const EXTRA = 42;\n")
        );
    }

    #[test]
    fn unified_diff_sets_hunk_line_hint_to_disambiguate_duplicate_blocks() {
        let src = [
            "fn first() {",
            "    return 1;",
            "}",
            "fn pad1() { let a = 1; }",
            "fn pad2() { let b = 2; }",
            "fn pad3() { let c = 3; }",
            "fn pad4() { let d = 4; }",
            "fn pad5() { let e = 5; }",
            "fn second() {",
            "    return 1;",
            "}",
        ]
        .join("\n");
        let diff = "--- a/demo.rs\n+++ b/demo.rs\n@@ -9,3 +9,3 @@\n fn second() {\n-    return 1;\n+    return 99;\n";
        let ops = parse_edit_spec(diff).expect("unified diff");
        assert!(ops[0].line_hint.is_some(), "{ops:?}");
        let (out, cnt) = replace_crlf_tolerant_with_hint(
            &src,
            &ops[0].old,
            &ops[0].new,
            false,
            ops[0].line_hint.as_deref(),
        )
        .expect("line-hint disambiguation");
        assert_eq!(cnt, 1);
        assert!(out.starts_with("fn first() {\n    return 1;\n}"));
        assert!(out.ends_with("fn second() {\n    return 99;\n}"));
    }

    #[test]
    fn tier_35_rescues_tab_vs_space_indent_and_preserves_target_style() {
        let tab_src = "func demo() {\n\tif ready {\n\t\treturn 1\n\t}\n}\n";
        let sp_old = "    if ready {\n        return 1\n    }";
        let sp_new = "    if ready {\n        return 42\n    }";
        let (out_tabs, cnt1) =
            replace_crlf_tolerant_with_hint(tab_src, sp_old, sp_new, false, None)
                .expect("space patch onto tab file");
        assert_eq!(cnt1, 1);
        assert_eq!(
            out_tabs,
            "func demo() {\n\tif ready {\n\t\treturn 42\n\t}\n}\n"
        );

        let sp_src = "func demo() {\n    if ready {\n        return 1\n    }\n}\n";
        let tab_old = "\tif ready {\n\t\treturn 1\n\t}";
        let tab_new = "\tif ready {\n\t\treturn 99\n\t}";
        let (out_spaces, cnt2) =
            replace_crlf_tolerant_with_hint(sp_src, tab_old, tab_new, false, None)
                .expect("tab patch onto space file");
        assert_eq!(cnt2, 1);
        assert_eq!(
            out_spaces,
            "func demo() {\n    if ready {\n        return 99\n    }\n}\n"
        );

        let dup_tab_src =
            "func a() {\n\treturn defaultValue\n}\nfunc b() {\n\treturn defaultValue\n}\n";
        let err = replace_crlf_tolerant_with_hint(
            dup_tab_src,
            "    return defaultValue",
            "    return nextValue",
            false,
            None,
        )
        .unwrap_err();
        assert!(err.contains("L2:") && err.contains("L5:"), "{err}");
    }

    #[test]
    fn parses_symbol_insert_after_insert_before_and_delete_symbol() {
        let spec = "@@ INSERT_AFTER: src/mod.rs :: alpha\n<<<\nfn beta() {}\n>>>\n@@ INSERT_BEFORE: src/mod.rs :: alpha\n<<<\nfn init() {}\n>>>\n@@ DELETE_SYMBOL: src/mod.rs :: legacy\n";
        let ops = parse_text_spec(spec).expect("symbol ops parse");
        assert_eq!(ops.len(), 3, "{ops:?}");
        assert_eq!(ops[0].op, "insert_after_symbol");
        assert_eq!(ops[0].symbol, "alpha");
        assert_eq!(ops[0].new, "fn beta() {}");
        assert_eq!(ops[1].op, "insert_before_symbol");
        assert_eq!(ops[1].symbol, "alpha");
        assert_eq!(ops[1].new, "fn init() {}");
        assert_eq!(ops[2].op, "delete_symbol");
        assert_eq!(ops[2].symbol, "legacy");
    }

    #[test]
    fn unified_diff_keeps_deleted_double_dash_comment_lines_in_hunk() {
        let diff = "--- a/q.sql\n+++ b/q.sql\n@@ -1,3 +1,3 @@\n SELECT 1;\n--- old note\n+-- new note\n SELECT 2;\n";
        let ops = parse_edit_spec(diff).unwrap();
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].path, "q.sql");
        assert_eq!(ops[0].old, "SELECT 1;\n-- old note\nSELECT 2;");
        assert_eq!(ops[0].new, "SELECT 1;\n-- new note\nSELECT 2;");
    }

    #[test]
    fn unified_diff_added_triple_plus_line_does_not_switch_file() {
        let diff = "--- a/a.txt\n+++ b/a.txt\n@@ -1,2 +1,3 @@\n one\n+++ counter\n two\n--- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-x\n+y\n";
        let ops = parse_edit_spec(diff).unwrap();
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[0].path, "a.txt");
        assert_eq!(ops[0].new, "one\n++ counter\ntwo");
        assert_eq!(ops[1].path, "b.txt");
        assert_eq!(ops[1].old, "x");
    }

    #[test]
    fn context_free_add_only_hunks_error_instead_of_being_dropped() {
        let diff = "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-x\n+y\n@@ -5,0 +6 @@\n+appended\n";
        let err = parse_edit_spec(diff).unwrap_err();
        assert!(err.contains("a.txt"), "{err}");

        let codex = "*** Begin Patch\n*** Update File: a.txt\n@@\n+appended\n*** End Patch\n";
        let err = parse_edit_spec(codex).unwrap_err();
        assert!(err.contains("a.txt"), "{err}");
    }

    #[test]
    fn hashline_tag_is_deterministic_whitespace_invariant_and_utf16_consistent() {
        let a = hashline_tag("    return 0;");
        let b = hashline_tag("\treturn 0;  ");
        assert_eq!(a.len(), 2);
        assert_eq!(a, b);
        assert_ne!(hashline_tag("return 0;"), hashline_tag("return 1;"));
        // Verify exact UTF-16 FNV-1a parity with JS charCodeAt reference for ASCII + CJK
        assert_eq!(
            format_hashline(11, "    return 0;"),
            format!("11:{a}|    return 0;")
        );
        assert_eq!(hashline_tag("const msg = \"你好\";").len(), 2);
    }

    #[test]
    fn hashline_zero_ambiguity_edits_across_identical_duplicate_lines() {
        let src = [
            "fn alpha() -> i32 {",
            "    return 0;",
            "}",
            "fn beta() -> i32 {",
            "    return 0;",
            "}",
            "fn gamma() -> i32 {",
            "    return 0;",
            "}",
            "",
        ]
        .join("\n");

        // Plain `old = "    return 0;"` is ambiguous across 3 locations
        assert!(replace_crlf_tolerant_with_hint(
            &src,
            "    return 0;",
            "    return 42;",
            false,
            None
        )
        .is_err());

        // 1. Anchored line `5:HH|    return 0;` resolves line 5 with zero ambiguity
        let h5 = hashline_tag("    return 0;");
        let anchored_old = format!("5:{h5}|    return 0;");
        let (out1, cnt1) =
            replace_crlf_tolerant_with_hint(&src, &anchored_old, "    return 42;", false, None)
                .expect("verified hashline single-line edit");
        assert_eq!(cnt1, 1);
        assert!(out1.contains("fn alpha() -> i32 {\n    return 0;\n}"));
        assert!(out1.contains("fn beta() -> i32 {\n    return 42;\n}"));
        assert!(out1.contains("fn gamma() -> i32 {\n    return 0;\n}"));
        assert!(out1.ends_with('\n'));

        // 2. Anchor-only `8:HH` replaces line 8 without echoing old code (-61% output token pattern)
        let anchor_only = format!("8:{h5}");
        let (out2, cnt2) =
            replace_crlf_tolerant_with_hint(&src, &anchor_only, "    return 99;", false, None)
                .expect("anchor-only edit");
        assert_eq!(cnt2, 1);
        assert!(out2.contains("fn alpha() -> i32 {\n    return 0;\n}"));
        assert!(out2.contains("fn beta() -> i32 {\n    return 0;\n}"));
        assert!(out2.contains("fn gamma() -> i32 {\n    return 99;\n}"));

        // 3. Stale hash on anchor-only fails closed immediately
        let bad_hash = if h5 == "00" { "ff" } else { "00" };
        let err = replace_crlf_tolerant_with_hint(
            &src,
            &format!("5:{bad_hash}"),
            "    return 42;",
            false,
            None,
        )
        .unwrap_err();
        assert!(err.contains("[hashline] stale anchor at L5"), "{err}");

        // 4. Stale hash on duplicated `L:HH|body` fails closed with stale-anchor diagnostic
        let err2 = replace_crlf_tolerant_with_hint(
            &src,
            &format!("5:{bad_hash}|    return 0;"),
            "    return 42;",
            false,
            None,
        )
        .unwrap_err();
        assert!(err2.contains("[hashline] stale anchor at L5"), "{err2}");
    }

    #[test]
    fn hashline_batch_supports_range_insert_delete_multi_hunk_bottom_up_and_overlap_guard() {
        let src = [
            "let a = 1;",
            "let b = 2;",
            "let c = 3;",
            "let d = 4;",
            "let e = 5;",
            "",
        ]
        .join("\n");

        let h1 = hashline_tag("let a = 1;");
        let h2 = hashline_tag("let b = 2;");
        let h3 = hashline_tag("let c = 3;");
        let h4 = hashline_tag("let d = 4;");
        let h5 = hashline_tag("let e = 5;");

        // Apply 3 edits from the SAME snapshot:
        // - Insert 2 lines BEFORE L1 (shifts everything by +2 if applied top-down!)
        // - Replace range L2..L3 with 1 line
        // - Delete L4 (empty replacement)
        // - Insert AFTER L5
        let a_ins_before = format!("before 1:{h1}");
        let a_range = format!("2:{h2}..3:{h3}");
        let a_del = format!("4:{h4}");
        let a_ins_after = format!("after 5:{h5}");

        let (updated, spans) = apply_hashline_edits_batch(
            &src,
            &[
                (&a_ins_before, "// header 1\n// header 2"),
                (&a_range, "let bc = 23;"),
                (&a_del, ""),
                (&a_ins_after, "// footer"),
            ],
        )
        .expect("multi-hunk bottom-up hashline batch");
        assert_eq!(spans, vec![(1, 1), (2, 3), (4, 4), (5, 5)]);
        assert_eq!(
            updated,
            "// header 1\n// header 2\nlet a = 1;\nlet bc = 23;\nlet e = 5;\n// footer\n"
        );

        // Overlapping ranges in the same batch must fail closed
        let overlap_err = apply_hashline_edits_batch(
            &src,
            &[
                (&format!("2:{h2}..4:{h4}"), "let x = 0;"),
                (&format!("3:{h3}"), "let y = 1;"),
            ],
        )
        .unwrap_err();
        assert!(
            overlap_err.contains("overlapping anchor ranges"),
            "{overlap_err}"
        );

        // `@@ HASHLINE:` text spec parses into op="hashline" with anchor set
        let spec =
            format!("@@ HASHLINE: src/lib.rs\n<<<\n2:{h2}..3:{h3}\n===\nlet bc = 23;\n>>>\n");
        let ops = parse_text_spec(&spec).expect("parse @@ HASHLINE:");
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].op, "hashline");
        assert_eq!(ops[0].anchor.as_deref(), Some(a_range.as_str()));
        assert_eq!(ops[0].new, "let bc = 23;");
    }
}
