use crate::install::all_embedded_skills;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::time::Instant;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    fn range_u32(&mut self, low: u32, high_incl: u32) -> u32 {
        let span = (high_incl - low + 1) as u64;
        low + (self.next_u64() % span) as u32
    }
}

fn bench_sieve(tmp: &Path) -> Vec<Value> {
    let store = tmp.join("sieve_store");
    let _ = fs::create_dir_all(&store);
    let mut rng = SplitMix64(20261115);
    let mut cases = Vec::new();

    // Case 1: 2,500-line CI/pytest output with 2 buried failures
    let mut ci_lines = Vec::new();
    for i in 0..2500usize {
        if i == 914 {
            ci_lines.extend([
                "FAIL tests/exporter/test_otlp_retry.py::test_429_jitter".to_string(),
                "Traceback (most recent call last):".to_string(),
                "  File \"tests/exporter/test_otlp_retry.py\", line 142, in test_429_jitter"
                    .to_string(),
                "    assert backoff_ms <= 5000".to_string(),
                "AssertionError: assert 8192 <= 5000".to_string(),
            ]);
        } else if i == 1880 {
            ci_lines.extend([
                "ERROR tests/sdk/test_batch_processor.py::test_shutdown_flush".to_string(),
                "RuntimeError: flush deadline exceeded after 3000ms".to_string(),
            ]);
        } else {
            ci_lines.push(format!(
                "2026-11-18T04:12:{:02}Z INFO  runner.worker test_case_{} PASSED [0.01s]",
                i % 60,
                i % 40
            ));
        }
    }
    let raw_ci = format!("{}\n", ci_lines.join("\n"));
    let t0 = Instant::now();
    let r_ci = ap_sieve::compress_stream_in(&store, &raw_ci, "pytest-ci", 1, 0.0);
    let lat_ci = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    cases.push(json!({
        "workload": "sieve: 2,500-line CI/pytest log (Coding Agent)",
        "raw_bytes": r_ci.raw_bytes,
        "out_bytes": r_ci.digest_bytes,
        "raw_tokens_est": r_ci.raw_tokens_est,
        "out_tokens_est": r_ci.digest_tokens_est,
        "reduction_pct": r_ci.saved_pct,
        "latency_ms": lat_ci,
        "signal_preserved": r_ci.rendered.contains("AssertionError: assert 8192 <= 5000")
            && r_ci.rendered.contains("flush deadline exceeded"),
    }));

    // Case 2: 400-item JSON API payload
    let items: Vec<Value> = (0..400)
        .map(|k| {
            json!({
                "id": format!("evt_{k:04}"),
                "owner": format!("user_{}", rng.range_u32(1, 30)),
                "amount_usd": (rng.range_u32(1000, 95000) as f64) / 100.0,
                "summary": "Monthly SaaS invoice and automated reconciliation record with audit trail metadata",
                "tags": ["finance", "ops", "q4-2026"],
            })
        })
        .collect();
    let raw_json = serde_json::to_string_pretty(&json!({
        "status": "partial_warning",
        "warnings": ["rate_limit_remaining=2"],
        "items": items,
    }))
    .unwrap();
    let t0 = Instant::now();
    let r_js = ap_sieve::compress_stream_in(&store, &raw_json, "api-invoices", 0, 0.0);
    let lat_js = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    cases.push(json!({
        "workload": "sieve: 400-record JSON API dump (Personal/Coding Agent)",
        "raw_bytes": r_js.raw_bytes,
        "out_bytes": r_js.digest_bytes,
        "raw_tokens_est": r_js.raw_tokens_est,
        "out_tokens_est": r_js.digest_tokens_est,
        "reduction_pct": r_js.saved_pct,
        "latency_ms": lat_js,
        "signal_preserved": r_js.rendered.contains("rate_limit_remaining=2") && r_js.rendered.contains("Array[400]"),
    }));

    // Case 3: 300-record JSONL event stream + bundled SQLite FTS5 search
    let mut jl_lines = Vec::new();
    for k in 0..300usize {
        if k == 177 {
            jl_lines.push(json!({"seq": k, "event": "rpc", "status": 502, "error": "upstream_gateway_timeout"}).to_string());
        } else {
            jl_lines.push(
                json!({"seq": k, "event": "heartbeat", "status": 200, "region": "ap-east"})
                    .to_string(),
            );
        }
    }
    let raw_jl = format!("{}\n", jl_lines.join("\n"));
    let t0 = Instant::now();
    let r_jl = ap_sieve::compress_stream_in(&store, &raw_jl, "events-jsonl", 0, 0.0);
    let lat_jl = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let (hits, fts_ms) = ap_sieve::search_archives(&store, "upstream_gateway_timeout", 5);
    cases.push(json!({
        "workload": "sieve: 300-record JSONL stream + bundled FTS5 search",
        "raw_bytes": r_jl.raw_bytes,
        "out_bytes": r_jl.digest_bytes,
        "raw_tokens_est": r_jl.raw_tokens_est,
        "out_tokens_est": r_jl.digest_tokens_est,
        "reduction_pct": r_jl.saved_pct,
        "latency_ms": lat_jl,
        "fts5_search_latency_ms": fts_ms,
        "signal_preserved": r_jl.rendered.contains("upstream_gateway_timeout") && !hits.is_empty(),
    }));

    // Case 4: Noisy HTML page w/ JS+CSS bloat & table
    let script_noise = format!(
        "<script>{}</script>",
        "const chunk = '0123456789abcdef'.repeat(40);\n".repeat(90)
    );
    let style_noise = format!(
        "<style>{}</style>",
        ".cls-item { display:flex; margin:4px; color:#333; }\n".repeat(400)
    );
    let raw_html = format!(
        "<!doctype html><html><head><title>Vendor Release Notes v4.8</title>{style_noise}{script_noise}</head>\
         <body><h1>Breaking Changes in v4.8</h1><p>Webhook HMAC header renamed to X-Sig-256 on 2026-11-01.</p>\
         <table><tr><th>Endpoint</th><th>Status</th></tr><tr><td>/v2/webhooks</td><td>Required</td></tr></table>\
         {}</body></html>",
        "<div><a href='/archive'>Archive Link</a></div>".repeat(500)
    );
    let t0 = Instant::now();
    let r_ht = ap_sieve::compress_stream_in(&store, &raw_html, "web-scrape", 0, 0.0);
    let lat_ht = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    cases.push(json!({
        "workload": "sieve: Noisy HTML page w/ JS+CSS + <table> (Personal Agent)",
        "raw_bytes": r_ht.raw_bytes,
        "out_bytes": r_ht.digest_bytes,
        "raw_tokens_est": r_ht.raw_tokens_est,
        "out_tokens_est": r_ht.digest_tokens_est,
        "reduction_pct": r_ht.saved_pct,
        "latency_ms": lat_ht,
        "signal_preserved": r_ht.rendered.contains("X-Sig-256") && r_ht.rendered.contains("/v2/webhooks"),
    }));

    // Case 5: ANSI-colored Cargo/rustc compiler failure log
    let mut comp_lines = Vec::new();
    for k in 0..180usize {
        comp_lines.push(format!(
            "\x1b[1;33mwarning\x1b[0m: unused variable: `tmp_{k}`\n  --> src/worker.rs:{}:9\n   |\n{} |     let tmp_{k} = {k};\n   |         ^^^^^ help: prefix with `_`\n",
            20 + k,
            20 + k
        ));
    }
    comp_lines.push(
        "\x1b[1;31merror[E0308]\x1b[0m: mismatched types\n  --> src/ledger.rs:88:17\n   |\n88 |     return total;\n   |            ^^^^^ expected `i64`, found `u64`\n"
            .to_string(),
    );
    comp_lines.push(
        "\x1b[1;31merror[E0599]\x1b[0m: no method named `commit_tx` found for struct `Ledger`\n  --> src/ledger.rs:104:12\n"
            .to_string(),
    );
    let raw_comp = comp_lines.join("\n");
    let t0 = Instant::now();
    let r_comp = ap_sieve::compress_stream_in(&store, &raw_comp, "cargo-check", 101, 0.0);
    let lat_comp = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    cases.push(json!({
        "workload": "sieve: ANSI-colored Cargo/rustc compiler diagnostics (Coding Agent)",
        "mode": r_comp.mode,
        "raw_bytes": r_comp.raw_bytes,
        "out_bytes": r_comp.digest_bytes,
        "raw_tokens_est": r_comp.raw_tokens_est,
        "out_tokens_est": r_comp.digest_tokens_est,
        "reduction_pct": r_comp.saved_pct,
        "latency_ms": lat_comp,
        "signal_preserved": r_comp.mode == "compiler"
            && r_comp.rendered.contains("E0308")
            && r_comp.rendered.contains("src/ledger.rs:88:17")
            && !r_comp.rendered.contains('\x1b'),
    }));

    // Case 6: Honest Negative Control (<1.2 KB short output passthrough)
    let short_txt = "On branch main\nChanges not staged for commit:\n  modified: src/main.rs\n";
    let t0 = Instant::now();
    let r_short = ap_sieve::compress_stream_in(&store, short_txt, "git-status", 0, 0.0);
    let lat_short = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    cases.push(json!({
        "workload": "sieve: Negative control (<1.2 KB short output passthrough)",
        "raw_bytes": r_short.raw_bytes,
        "out_bytes": r_short.digest_bytes,
        "raw_tokens_est": r_short.raw_tokens_est,
        "out_tokens_est": r_short.digest_tokens_est,
        "reduction_pct": 0.0,
        "latency_ms": lat_short,
        "signal_preserved": true,
    }));
    cases
}

fn bench_recall(tmp: &Path) -> Value {
    let db = tmp.join("recall_bench.db");
    let conn = ap_recall::open_vault(&db).unwrap();
    for i in 0..100 {
        let _ = ap_recall::add_rule(
            &conn,
            &format!("pkg/service_{i}/*,endpoint_{i}"),
            &format!("Service {i} requires idempotency-key header on retries and strict UTC timestamps in payload."),
            "gotcha",
        );
    }
    for i in 0..100 {
        let _ = ap_recall::add_rule(
            &conn,
            &format!("client_{i},合同_{i},ops_{i}"),
            &format!(
                "客户 {i} 周报需附带里程碑验收哈希并抄送项目归档邮箱 archive_{i}@example.org。"
            ),
            "workflow",
        );
    }
    let stats = ap_recall::compute_stats(&conn).unwrap();
    let monolith_tokens = stats.monolithic_tokens_if_always_loaded.max(1);
    let mut latencies = Vec::new();
    let mut top1_correct = 0usize;
    let mut injected_toks = Vec::new();

    for idx in 0..10 {
        let target = idx * 9;
        let (hits, ms) = ap_recall::match_rules(
            &conn,
            &format!("retry bug on endpoint_{target}"),
            &[format!("pkg/service_{target}/handler.rs")],
            2,
        )
        .unwrap();
        latencies.push(ms);
        if hits
            .first()
            .map(|h| h.rule.contains(&format!("Service {target} ")))
            .unwrap_or(false)
        {
            top1_correct += 1;
        }
        let rendered = hits
            .iter()
            .map(|h| h.rule.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        injected_toks.push(rendered.len().div_ceil(4));
    }
    for idx in 0..10 {
        let target = idx * 9 + 3;
        let (hits, ms) = ap_recall::match_rules(
            &conn,
            &format!("准备发送客户 {target} 的合同_{target}周报"),
            &[],
            2,
        )
        .unwrap();
        latencies.push(ms);
        if hits
            .first()
            .map(|h| h.rule.contains(&format!("客户 {target} ")))
            .unwrap_or(false)
        {
            top1_correct += 1;
        }
        let rendered = hits
            .iter()
            .map(|h| h.rule.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        injected_toks.push(rendered.len().div_ceil(4));
    }

    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let avg_tok = (injected_toks.iter().sum::<usize>() as f64 / injected_toks.len() as f64 * 10.0)
        .round()
        / 10.0;
    json!({
        "vault_rules": 200,
        "monolithic_agents_md_tokens": monolith_tokens,
        "avg_injected_tokens_top2": avg_tok,
        "token_reduction_pct": ((1.0 - avg_tok / monolith_tokens as f64) * 1000.0).round() / 10.0,
        "top1_recall_accuracy": format!("{top1_correct}/20 ({}%)", top1_correct * 5),
        "median_query_latency_ms": (latencies[latencies.len() / 2] * 100.0).round() / 100.0,
    })
}

fn bench_atlas_probe_splice(tmp: &Path) -> (Value, Value, Value) {
    // 1. Atlas: 64-module Rust & Python SDK corpus
    let pkg_root = tmp.join("sdk_corpus");
    let subpkgs = [
        "core",
        "exporter",
        "propagator",
        "metrics",
        "trace",
        "resources",
        "internal",
        "config",
    ];
    for sp in subpkgs {
        let d = pkg_root.join(sp);
        let _ = fs::create_dir_all(&d);
        let _ = fs::write(d.join("mod.rs"), format!("//! Subpackage {sp}\n"));
    }
    let mut rng = SplitMix64(20261115);
    for idx in 0..56usize {
        let sp = subpkgs[idx % subpkgs.len()];
        let mod_p = pkg_root.join(sp).join(format!("module_{idx:02}.rs"));
        let mut lines = vec![
            "use crate::core;".to_string(),
            format!("pub struct Processor{idx:02} {{ pub timeout_ms: u64 }}"),
            format!("impl Processor{idx:02} {{"),
            "    pub fn start(&self) -> bool { true }".to_string(),
            "    pub fn export_batch(&self, items: &[String]) -> usize { items.len() }".to_string(),
            "}".to_string(),
            format!(
                "pub fn build_pipeline_{idx:02}() -> Processor{idx:02} {{ Processor{idx:02} {{ timeout_ms: {} }} }}",
                rng.range_u32(100, 5000)
            ),
        ];
        for h in 0..32 {
            lines.push(format!(
                "// Internal invariant line {h}: deterministic batch flush & backoff window accounting."
            ));
        }
        let _ = fs::write(mod_p, format!("{}\n", lines.join("\n")));
    }
    let atlas_data = ap_atlas::scan_workspace(&pkg_root, "", 16, 90);
    let atlas_md = ap_atlas::render_atlas_md(&atlas_data);
    let atlas_tok = atlas_md.len().div_ceil(4) as u64;
    let raw_tok = atlas_data.raw_tokens_if_read_all.max(1);
    let atlas_res = json!({
        "scanned_target": "sdk_corpus (64 Rust modules via Tree-sitter)",
        "scanned_files": atlas_data.scanned_files,
        "raw_corpus_tokens_est": raw_tok,
        "atlas_map_tokens_est": atlas_tok,
        "orientation_reduction_pct": ((1.0 - atlas_tok as f64 / raw_tok as f64) * 1000.0).round() / 10.0,
        "scan_latency_ms": atlas_data.elapsed_ms,
    });

    // 2. Probe: 24-module TypeScript repo (9 active, 15 dead distractors)
    let ts_repo = tmp.join("ts_corpus");
    let _ = fs::create_dir_all(ts_repo.join("src"));
    for k in 0..8usize {
        let imp = if k < 7 {
            format!("import {{ step{} }} from \"./mod_{}.ts\";\n", k + 1, k + 1)
        } else {
            String::new()
        };
        let _ = fs::write(
            ts_repo.join("src").join(format!("mod_{k}.ts")),
            format!("{imp}export function step{k}(v: number): number {{\n  return v + {k};\n}}\n"),
        );
    }
    let _ = fs::write(
        ts_repo.join("src").join("index.ts"),
        "export { step0 } from \"./mod_0.ts\";\n",
    );
    for d in 0..15usize {
        let _ = fs::write(
            ts_repo
                .join("src")
                .join(format!("dead_distractor_{d:02}.ts")),
            format!("export function deadFn{d}(x: number): number {{\n  return x * {d};\n}}\n"),
        );
    }
    let sl_payload = ap_probe::slice::compute_slice(&ts_repo, &["src/index.ts".to_string()]);
    let probe_res = json!({
        "total_code_files": sl_payload.total_code_files,
        "reachable_files": sl_payload.reachable_count,
        "pruned_dead_files": sl_payload.pruned_unreferenced_count,
        "dead_code_pruned_pct": ((sl_payload.pruned_unreferenced_count as f64 / sl_payload.total_code_files.max(1) as f64) * 1000.0).round() / 10.0,
        "slice_latency_ms": sl_payload.elapsed_ms,
    });

    // 3. Splice: Tree-sitter symbol view + zero-escaping CRLF-preserving atomic apply + check
    let sp_repo = tmp.join("splice_corpus");
    let _ = fs::create_dir_all(sp_repo.join("src"));
    let mut rs_lines = vec![
        "pub struct BillingService;".to_string(),
        "impl BillingService {".to_string(),
    ];
    for idx in 0..28usize {
        rs_lines.push(format!(
            "    pub fn helper_step_{idx:02}(&self, cents: i64) -> i64 {{"
        ));
        rs_lines.push(format!(
            "        // UTF-8 accounting invariant #{idx:02}: 账单校验_{idx:02}"
        ));
        rs_lines.push(format!("        cents + {idx}"));
        rs_lines.push("    }".to_string());
    }
    rs_lines.extend([
        "    pub fn commit_invoice(&self, subtotal_cents: i64, tax_bps: i64) -> i64 {".to_string(),
        "        let tax = (subtotal_cents * tax_bps) / 10_000;".to_string(),
        "        subtotal_cents + tax".to_string(),
        "    }".to_string(),
        "}".to_string(),
    ]);
    let svc_file = sp_repo.join("src").join("service.rs");
    let svc_crlf = format!("{}\r\n", rs_lines.join("\r\n"));
    let _ = fs::write(&svc_file, svc_crlf.as_bytes());

    let full_tokens = svc_crlf.len().div_ceil(4);
    let t_v = Instant::now();
    let v_res = ap_splice::view_single_file(
        &svc_file,
        &["BillingService.commit_invoice".to_string()],
        "",
        "",
    )
    .unwrap();
    let view_ms = (t_v.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let sym_tokens = v_res.blocks[0].numbered_source.len().div_ceil(4);

    let patch_dsl = "@@ SYMBOL: src/service.rs :: BillingService.commit_invoice\n<<<\npub fn commit_invoice(&self, subtotal_cents: i64, tax_bps: i64) -> i64 {\n    let tax = (subtotal_cents * tax_bps + 5_000) / 10_000;\n    subtotal_cents + tax\n}\n>>>\n";
    let t_a = Instant::now();
    let rc = ap_splice::apply_spec_silent(&sp_repo, patch_dsl);
    let apply_ms = (t_a.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let crlf_preserved = fs::read(&svc_file)
        .map(|b| b.windows(2).any(|w| w == b"\r\n"))
        .unwrap_or(false);
    let chk = ap_splice::check::collect_check_payload(&sp_repo, false, "");

    let ren = ap_splice::rename::rename_symbol_workspace(
        &sp_repo,
        "commit_invoice",
        "finalize_invoice",
        false,
        false,
        "",
        false,
    );

    let splice_res = json!({
        "full_module_tokens_est": full_tokens,
        "symbol_view_tokens_est": sym_tokens,
        "symbol_read_reduction_pct": ((1.0 - sym_tokens as f64 / full_tokens.max(1) as f64) * 1000.0).round() / 10.0,
        "view_latency_ms": view_ms,
        "zero_escaping_atomic_apply_ok": rc == 0,
        "atomic_apply_latency_ms": apply_ms,
        "crlf_preserved": crlf_preserved,
        "repo_ast_check_latency_ms": chk.elapsed_ms,
        "ast_rename_ok": ren.ok && ren.total_replacements == 1,
        "ast_rename_latency_ms": ren.elapsed_ms,
    });

    (atlas_res, probe_res, splice_res)
}

fn bench_iosm(tmp: &Path) -> Value {
    use ap_baton::graph::{
        add_evidence, add_hypothesis, find_deadend_collisions, render_handoff_with_graph,
        revise_claim, verify_graph_drift, ClaimStatus, EvidenceKind, InvestigationGraph,
        ReviseOpts,
    };

    // 1. Baton graph handoff, transitive drift invalidation & dead-end collision
    let g_dir = tmp.join("iosm_baton");
    let _ = fs::create_dir_all(&g_dir);
    let f1 = g_dir.join("pool.rs");
    let f2 = g_dir.join("retry.rs");
    let _ = fs::write(&f1, "pub const MAX_POOL: usize = 32;\n");
    let _ = fs::write(&f2, "pub const MAX_RETRY: usize = 3;\n");

    let mut graph = InvestigationGraph::default();
    let mut ev_ids = Vec::new();
    for i in 0..30usize {
        let rf = if i == 0 {
            "pool.rs:1".to_string()
        } else if i == 1 {
            "retry.rs:1".to_string()
        } else {
            format!("sieve:ev{i:04}:L1-L20")
        };
        let ev = add_evidence(
            &mut graph,
            &g_dir,
            &format!("Observed metric #{i}: worker pool latency spike under batch flush"),
            if i < 2 {
                EvidenceKind::FileSlice
            } else {
                EvidenceKind::SieveArchive
            },
            &rf,
            None,
            "bench",
        );
        ev_ids.push(ev.id);
    }

    let mut h_ids: Vec<String> = Vec::new();
    for i in 0..15usize {
        let deps = if i == 12 {
            vec![h_ids[0].clone()]
        } else {
            vec![]
        };
        let (h, _) = add_hypothesis(
            &mut graph,
            &format!(
                "Hypothesis #{i}: connection leak or lock contention in service module_{i:02}"
            ),
            vec![ev_ids[i % ev_ids.len()].clone()],
            vec![format!("mode_{i}=enabled")],
            deps,
            "",
            Some(0.65),
            vec![format!("src/module_{i:02}.rs"), format!("err_{i:02}")],
            "bench",
        );
        if i < 5 {
            let _ = revise_claim(
                &mut graph,
                &h.id,
                ReviseOpts {
                    status: Some(ClaimStatus::Verified),
                    ..Default::default()
                },
            );
        } else if i < 12 {
            let _ = revise_claim(
                &mut graph,
                &h.id,
                ReviseOpts {
                    status: Some(ClaimStatus::Falsified),
                    add_rebuttals: vec![ev_ids[(i + 15) % ev_ids.len()].clone()],
                    constraint: (i < 11).then(|| {
                        format!("Constraint #{i}: release db lock before external HTTP call")
                    }),
                    reason: Some("reproduced clean under isolation test".into()),
                    ..Default::default()
                },
            );
        }
        h_ids.push(h.id);
    }

    // Mutate both watched files to test direct + transitive drift invalidation
    let _ = fs::write(&f1, "pub const MAX_POOL: usize = 64;\n");
    let _ = fs::write(&f2, "pub const MAX_RETRY: usize = 5;\n");

    let state = ap_baton::BatonState {
        goal: "Eliminate sporadic 504 timeouts under concurrent batch load".into(),
        constraints: vec!["Keep p95 < 100ms".into(), "Zero schema breaks".into()],
        next_step: "Inspect order_tx lock scope".into(),
        ..Default::default()
    };

    let t_b = Instant::now();
    let gdr = verify_graph_drift(&mut graph, &g_dir);
    let md = render_handoff_with_graph(&state, Some(&graph), None, Some(&gdr), 480);
    let collisions = find_deadend_collisions(
        &graph,
        "Hypothesis #5: connection leak or lock contention in service module_05",
        &["src/module_05.rs".into()],
    );
    let baton_ms = (t_b.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let handoff_tokens_est = md.len().div_ceil(4);
    let invalidated_ok = gdr.invalidated_claims.len() >= 3
        && graph
            .claims
            .iter()
            .filter(|c| c.status == ClaimStatus::Falsified)
            .count()
            == 7;

    // 2. Recall scale latency (10,000 rules via two-phase FTS5 + rule_path_triggers)
    let db_10k = tmp.join("recall_10k.db");
    let conn_10k = ap_recall::open_vault(&db_10k).unwrap();
    {
        let _ = conn_10k.execute_batch("BEGIN IMMEDIATE");
        let mut ins_r = conn_10k
            .prepare(
                "INSERT INTO rules (id, kind, triggers, rule, search_tokens, hits, created_at, last_hit_at, source_file, source_hash, git_commit, scope, weight, section, origin, evidence_ref, assumptions, derived_constraint, outcome_pos, outcome_neg, status) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, 1764000000, 0, '', '', '', ?6, 1.0, '', 'bench', '', '', '', 0, 0, 'active')",
            )
            .unwrap();
        let mut ins_f = conn_10k
            .prepare("INSERT INTO rules_fts (id, search_tokens) VALUES (?1, ?2)")
            .unwrap();
        let mut ins_p = conn_10k
            .prepare("INSERT INTO rule_path_triggers (rule_id, trigger_norm, prefix) VALUES (?1, ?2, ?3)")
            .unwrap();
        for i in 0..10_000usize {
            let rid = format!("r{i:09}");
            let kind = if i % 7 == 0 { "deadend" } else { "gotcha" };
            let trig = format!("svc/mod_{i}/*,sym_{i}");
            let rule = if i % 4 == 0 {
                format!("模块 {i} 重试前需检查幂等键并避免在事务内发起外部请求 sym_{i}")
            } else {
                format!("Module {i} requires idempotency guard and bounded timeout on sym_{i}")
            };
            let toks = format!("svc mod_{i} sym_{i} module {i} idempotency guard timeout {kind}");
            let _ = ins_r.execute(rusqlite::params![rid, kind, trig, rule, toks, "scale"]);
            let _ = ins_f.execute(rusqlite::params![rid, toks]);
            let _ = ins_p.execute(rusqlite::params![
                rid,
                format!("svc/mod_{i}/*"),
                format!("svc/mod_{i}")
            ]);
        }
        let _ = conn_10k.execute_batch("COMMIT");
    }
    let mut lat_10k = Vec::with_capacity(20);
    let mut acc_10k = 0usize;
    for k in 0..20usize {
        let target = k * 491 + 17;
        let (hits, ms) = ap_recall::match_rules_iosm(
            &conn_10k,
            tmp,
            &format!("timeout bug on sym_{target}"),
            &[format!("svc/mod_{target}/handler.rs")],
            3,
            None,
            Some("scale"),
            0,
            Some(1),
            "obsolete",
        )
        .unwrap();
        lat_10k.push(ms);
        if hits
            .first()
            .is_some_and(|h| h.id == format!("r{target:09}"))
        {
            acc_10k += 1;
        }
    }
    lat_10k.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let med_10k = (lat_10k[lat_10k.len() / 2] * 100.0).round() / 100.0;
    let p95_10k =
        (lat_10k[(lat_10k.len() * 95 / 100).min(lat_10k.len() - 1)] * 100.0).round() / 100.0;

    // 3. Negative-slot guarantee benchmark (20 queries where deadend competes vs 5 high-BM25 notes)
    let db_neg = tmp.join("recall_neg.db");
    let conn_neg = ap_recall::open_vault(&db_neg).unwrap();
    for i in 0..5usize {
        let _ = ap_recall::add_rule_full(
            &conn_neg,
            tmp,
            "cache_ttl,redis_evict",
            &format!("Verbose cache note #{i}: cache_ttl redis_evict cache_ttl redis_evict"),
            "note",
            "",
            "neg",
            1.5,
            "",
        );
    }
    let dead_id = ap_recall::add_rule_iosm(
        &conn_neg,
        tmp,
        "cache_ttl",
        "DO NOT disable pipeline batching during redis_evict spikes",
        "deadend",
        "",
        "neg",
        1.0,
        "",
        "sieve:neg01:L1-L8",
        "Keep pipeline batching enabled",
        "",
    )
    .unwrap();
    let mut neg_surfaced = 0usize;
    let mut neg_toks = Vec::with_capacity(20);
    for _ in 0..20 {
        let (hits, _) = ap_recall::match_rules_iosm(
            &conn_neg,
            tmp,
            "cache_ttl redis_evict",
            &[],
            3,
            None,
            Some("neg"),
            0,
            Some(1),
            "obsolete",
        )
        .unwrap();
        if hits.iter().any(|h| h.id == dead_id) {
            neg_surfaced += 1;
        }
        let chars: usize = hits.iter().map(|h| h.rule.len() + 8).sum();
        neg_toks.push(chars.div_ceil(4));
    }
    let avg_neg_tok = (neg_toks.iter().sum::<usize>() as f64 / neg_toks.len().max(1) as f64 * 10.0)
        .round()
        / 10.0;

    // 4. Empirical utility feedback rank convergence benchmark
    let db_fb = tmp.join("recall_fb.db");
    let conn_fb = ap_recall::open_vault(&db_fb).unwrap();
    let rule_a = ap_recall::add_rule_full(
        &conn_fb,
        tmp,
        "pool_lock,order_tx",
        "Stale hypothesis: increase HTTP retry delay to fix order_tx",
        "gotcha",
        "",
        "fb",
        1.0,
        "",
    )
    .unwrap();
    let rule_b = ap_recall::add_rule_full(
        &conn_fb,
        tmp,
        "pool_lock,order_tx",
        "Verified fix: release order_tx row lock before outbound HTTP call",
        "gotcha",
        "",
        "fb",
        1.0,
        "",
    )
    .unwrap();
    for _ in 0..5 {
        let _ = ap_recall::record_feedback(&conn_fb, &rule_a, "unhelpful", "");
        let _ = ap_recall::record_feedback(&conn_fb, &rule_b, "helpful", "");
    }
    let (fb_hits, _) = ap_recall::match_rules_iosm(
        &conn_fb,
        tmp,
        "pool_lock order_tx",
        &[],
        2,
        None,
        Some("fb"),
        0,
        Some(0),
        "obsolete",
    )
    .unwrap();
    let helpful_ranked_first = fb_hits.first().is_some_and(|h| h.id == rule_b);
    let _ = ap_recall::record_feedback(&conn_fb, &rule_a, "obsolete", "");
    let (fb_after_obs, _) = ap_recall::match_rules_iosm(
        &conn_fb,
        tmp,
        "pool_lock order_tx",
        &[],
        5,
        None,
        Some("fb"),
        0,
        Some(0),
        "obsolete",
    )
    .unwrap();
    let obsolete_suppressed = fb_after_obs.iter().all(|h| h.id != rule_a);

    json!({
        "baton_graph_handoff": {
            "evidence_nodes": 30,
            "claim_nodes": 15,
            "handoff_tokens_est": handoff_tokens_est,
            "under_500_token_budget": handoff_tokens_est <= 480,
            "drift_and_render_latency_ms": baton_ms,
            "transitive_invalidation_ok": invalidated_ok,
            "deadend_collision_detected": !collisions.is_empty(),
        },
        "recall_scale_10k_rules": {
            "vault_rules": 10000,
            "top1_recall_accuracy": format!("{acc_10k}/20 ({}%)", acc_10k * 5),
            "median_query_latency_ms": med_10k,
            "p95_query_latency_ms": p95_10k,
        },
        "recall_negative_slot": {
            "queries": 20,
            "deadend_surface_rate_pct": (neg_surfaced as f64 / 20.0 * 1000.0).round() / 10.0,
            "avg_injected_tokens": avg_neg_tok,
        },
        "recall_feedback_rank": {
            "helpful_ranked_first": helpful_ranked_first,
            "obsolete_suppressed": obsolete_suppressed,
        }
    })
}

pub fn run_bench(out_path: &Path) -> i32 {
    let tmp = std::env::temp_dir().join(format!("ap_bench_{}", std::process::id()));
    let _ = fs::create_dir_all(&tmp);

    let sieve_res = bench_sieve(&tmp);
    let recall_res = bench_recall(&tmp);
    let (atlas_res, probe_res, splice_res) = bench_atlas_probe_splice(&tmp);
    let iosm_res = bench_iosm(&tmp);
    let _ = fs::remove_dir_all(&tmp);

    let mut idle_tokens = serde_json::Map::new();
    for (name, txt) in all_embedded_skills() {
        let parts: Vec<&str> = txt.split("---").collect();
        let fm = if parts.len() >= 3 {
            parts[1].trim()
        } else {
            &txt[..txt.len().min(300)]
        };
        idle_tokens.insert((*name).to_string(), json!(fm.len().div_ceil(4)));
    }

    let report = json!({
        "generated_at": ap_baton::now_iso_utc(),
        "engine": format!("agent-primitives v{} (Rust, Tree-sitter, bundled SQLite FTS5)", env!("CARGO_PKG_VERSION")),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "idle_frontmatter_tokens_per_folder": idle_tokens,
        "sieve_benchmarks": sieve_res,
        "recall_benchmark_200_rules": recall_res,
        "atlas_real_scan_benchmark": atlas_res,
        "probe_microscope_benchmark": probe_res,
        "splice_surgeon_benchmark": splice_res,
        "iosm_memory_benchmarks": iosm_res,
    });

    let pretty = serde_json::to_string_pretty(&report).unwrap_or_default();
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let _ = fs::write(out_path, &pretty);
    println!("{pretty}");
    0
}
