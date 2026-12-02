//! `ap-hook` — Engine-vs-Policy CLI (`--policy <path>`, `--validate-policy [path]`, `--print-effective`).

use ap_hook::policy_loader::{
    load_policy_from_path_fail_open, resolve_policy_path, validate_policy_file,
};
use serde_json::json;
use std::env;
use std::io::{self, Write};
use std::path::PathBuf;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, PartialEq, Eq)]
enum HookAction {
    Version,
    Help,
    ValidatePolicy(Option<PathBuf>),
    PrintEffective(Option<PathBuf>),
}

fn parse_args<I>(iter: I) -> Result<HookAction, String>
where
    I: IntoIterator<Item = String>,
{
    let items: Vec<String> = iter.into_iter().collect();
    let mut policy_override: Option<PathBuf> = None;
    let mut validate_target: Option<Option<PathBuf>> = None;
    let mut print_effective = false;

    let mut i = 0usize;
    while i < items.len() {
        let tok = &items[i];
        match tok.as_str() {
            "--version" | "-V" => return Ok(HookAction::Version),
            "--help" | "-h" => return Ok(HookAction::Help),
            "--policy" => {
                let raw = items
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --policy".to_string())?;
                policy_override = Some(PathBuf::from(raw));
                i += 2;
            }
            other if other.starts_with("--policy=") => {
                policy_override = Some(PathBuf::from(&other["--policy=".len()..]));
                i += 1;
            }
            "--validate-policy" => {
                let next = items.get(i + 1).filter(|s| !s.starts_with('-'));
                if let Some(p) = next {
                    validate_target = Some(Some(PathBuf::from(p)));
                    i += 2;
                } else {
                    validate_target = Some(None);
                    i += 1;
                }
            }
            other if other.starts_with("--validate-policy=") => {
                let raw = &other["--validate-policy=".len()..];
                validate_target = Some(if raw.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(raw))
                });
                i += 1;
            }
            "--print-effective" => {
                print_effective = true;
                i += 1;
            }
            other => {
                return Err(format!("unknown argument '{other}' (try --help)"));
            }
        }
    }

    if let Some(opt_path) = validate_target {
        return Ok(HookAction::ValidatePolicy(opt_path.or(policy_override)));
    }
    if print_effective || policy_override.is_some() {
        return Ok(HookAction::PrintEffective(policy_override));
    }
    Ok(HookAction::Help)
}

fn print_help() {
    println!(
        "ap-hook {VERSION} — Engine-vs-Policy loader & validator (schema_version: 1)\n\
         \n\
         Usage:\n\
         \x20 ap-hook --validate-policy [path] [--policy <path>]\n\
         \x20 ap-hook --print-effective [--policy <path>]\n\
         \x20 ap-hook --version\n\
         \n\
         Resolution precedence:\n\
         \x20 1. --policy <path>\n\
         \x20 2. $AGENT_OS_POLICY\n\
         \x20 3. $XDG_CONFIG_HOME/agent-os/policy.json\n\
         \x20 4. ~/.config/agent-os/policy.json"
    );
}

fn main() {
    let action = match parse_args(env::args().skip(1)) {
        Ok(a) => a,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "ap-hook: {msg}");
            std::process::exit(2);
        }
    };

    match action {
        HookAction::Version => println!("ap-hook {VERSION}"),
        HookAction::Help => print_help(),
        HookAction::ValidatePolicy(cli_path) => {
            let Some(resolved) = resolve_policy_path(cli_path.as_deref()) else {
                println!(
                    "{}",
                    json!({
                        "ok": false,
                        "error": "could not resolve policy path (pass --validate-policy <path> or set AGENT_OS_POLICY)"
                    })
                );
                std::process::exit(2);
            };
            let (code, rep) = validate_policy_file(&resolved);
            println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            std::process::exit(code);
        }
        HookAction::PrintEffective(cli_path) => {
            let resolved = resolve_policy_path(cli_path.as_deref());
            let active = load_policy_from_path_fail_open(resolved.as_deref());
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "resolved_path": resolved.as_ref().map(|p| p.to_string_lossy().into_owned()),
                    "policy": active
                }))
                .unwrap_or_default()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_flags_cleanly() {
        assert_eq!(
            parse_args(vec!["--version".into()]).unwrap(),
            HookAction::Version
        );
        assert_eq!(
            parse_args(vec!["--validate-policy".into(), "demo.json".into()]).unwrap(),
            HookAction::ValidatePolicy(Some(PathBuf::from("demo.json")))
        );
        assert_eq!(
            parse_args(vec![
                "--policy".into(),
                "p.json".into(),
                "--validate-policy".into()
            ])
            .unwrap(),
            HookAction::ValidatePolicy(Some(PathBuf::from("p.json")))
        );
        assert_eq!(
            parse_args(vec!["--print-effective".into()]).unwrap(),
            HookAction::PrintEffective(None)
        );
        assert!(parse_args(vec!["--bogus".into()]).is_err());
    }
}
