# `ap-hook` — Engine-vs-Policy Loader & Validator (`schema_version: 1`)

A lightweight, cross-platform Rust crate and CLI enforcing strict separation between **generic public hook Engine logic** and **user-local runtime Policy** (`~/.config/agent-os/policy.json`, `$AGENT_OS_POLICY`, or `--policy <path>`).

## Key Guarantees

- **Zero Localisms in Code**: All workspace rosters, restricted path patterns, content indicators, extra sieve prefixes, and telemetry rotation budgets are loaded externally from JSON at runtime.
- **Fail-Open Runtime / Fail-Closed Validator**:
  - Runtime hook execution (`load_policy_from_path_fail_open`) falls back cleanly to safe in-memory defaults when a policy file is absent or malformed.
  - `--validate-policy [path]` performs strict schema validation (`schema_version: 1`, range checks) and returns exit code `0` on valid config or `2` on invalid/missing config.
- **Zero Sibling Dependencies**: Uses only `serde` and `serde_json` from the workspace lockfile.

## Usage

```bash
# Validate a policy file strictly (exit 0 = valid, exit 2 = invalid/missing)
ap-hook --validate-policy examples/policy.example.json

# Inspect effective compiled runtime policy (fail-open)
ap-hook --policy examples/policy.example.json --print-effective
```

See [`examples/policy.example.json`](../../examples/policy.example.json) for the canonical `schema_version: 1` reference policy template.
