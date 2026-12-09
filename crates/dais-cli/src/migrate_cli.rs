//! CLI handlers for `dais migrate plan | dry-run | apply | verify` (`V2-010`).

use std::env;
use std::path::{Path, PathBuf};

use dais_migrate::{
    apply_pqc_config, approve_plan, build_migration_plan, dry_run_plan, verify_pqc_config,
    MigrationPlan,
};
use dais_scan::pqc::scan_pqc_workspace;

const DEFAULT_PQC_CONFIG_REL: &str = ".dais/pqc-config.json";

/// Dispatches `dais migrate <subcommand> [options]`.
pub(crate) fn run_migrate(args: &[String]) -> Result<(), String> {
    let Some(subcommand) = args.first().map(String::as_str) else {
        return Err("usage: dais migrate <plan|dry-run|apply|verify> [OPTIONS]".to_string());
    };

    match subcommand {
        "plan" => {
            let path = parse_path_only(&args[1..])?;
            let plan = plan_workspace(&path, None)?;
            println!("{}", format_migration_plan(&path, &plan));
            Ok(())
        }
        "dry-run" => {
            let path = parse_path_only(&args[1..])?;
            let plan = plan_workspace(&path, None)?;
            println!("{}", dry_run_plan(&plan));
            Ok(())
        }
        "apply" => {
            let opts = parse_apply_args(&args[1..])?;
            let out_path = opts
                .out
                .unwrap_or_else(|| opts.path.join(DEFAULT_PQC_CONFIG_REL));
            let mut plan = plan_workspace(&opts.path, Some(&out_path))?;
            approve_plan(&mut plan, &opts.approver);
            apply_pqc_config(&mut plan, &out_path).map_err(|e| e.to_string())?;
            let sha = plan.applied_config_sha256.as_deref().unwrap_or("unknown");
            println!(
                "Applied DAIS v2 PQC config (plan_id={}, approver={}, out={}, sha256={}).",
                plan.plan_id,
                opts.approver,
                out_path.display(),
                sha
            );
            Ok(())
        }
        "verify" => {
            let opts = parse_verify_args(&args[1..])?;
            let config_path = opts
                .config
                .unwrap_or_else(|| opts.path.join(DEFAULT_PQC_CONFIG_REL));
            let plan = plan_workspace(&opts.path, Some(&config_path))?;
            let valid = verify_pqc_config(&plan, &config_path).map_err(|e| e.to_string())?;
            if valid {
                println!(
                    "Verified DAIS v2 PQC config at {} (plan_id={}).",
                    config_path.display(),
                    plan.plan_id
                );
                Ok(())
            } else {
                Err(format!(
                    "PQC config verification failed for {} (expected plan_id={})",
                    config_path.display(),
                    plan.plan_id
                ))
            }
        }
        other => Err(format!(
            "unknown migrate subcommand '{other}'; expected plan, dry-run, apply, or verify"
        )),
    }
}

fn plan_workspace(path: &Path, exclude_config: Option<&Path>) -> Result<MigrationPlan, String> {
    let mut findings = scan_pqc_workspace(path).map_err(|e| e.to_string())?;
    if let Some(excluded) = exclude_config {
        let excluded_canon = excluded.canonicalize().ok();
        findings.retain(|f| {
            if f.path == excluded {
                return false;
            }
            if let (Some(ref ec), Ok(fc)) = (&excluded_canon, f.path.canonicalize()) {
                return &fc != ec;
            }
            true
        });
    }
    Ok(build_migration_plan(&findings))
}

fn format_migration_plan(path: &Path, plan: &MigrationPlan) -> String {
    let mut lines = Vec::with_capacity(plan.steps.len() + 6);
    lines.push(format!(
        "PQC migration plan for {} (plan_id={}, status={}, steps={}):",
        path.display(),
        plan.plan_id,
        plan.status,
        plan.steps.len()
    ));
    if plan.steps.is_empty() {
        lines.push("  No quantum-vulnerable or weakened primitives found.".to_string());
    } else {
        for step in &plan.steps {
            lines.push(format!("  - [{}] {}", step.id, step.action));
        }
    }
    lines.push(format!(
        "Target policy: TLS {} ({}), receipts ({}), vault ({})",
        plan.tls.min_version, plan.tls.key_exchange, plan.receipts.signature_scheme, plan.vault.kem
    ));
    lines.join("\n")
}

fn parse_path_only(args: &[String]) -> Result<PathBuf, String> {
    let mut path = env::current_dir().map_err(|e| e.to_string())?;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--path" => {
                i += 1;
                path = PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--path requires a directory".to_string())?,
                );
            }
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }
    Ok(path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ApplyArgs {
    path: PathBuf,
    approver: String,
    out: Option<PathBuf>,
}

fn parse_apply_args(args: &[String]) -> Result<ApplyArgs, String> {
    let mut path = env::current_dir().map_err(|e| e.to_string())?;
    let mut approver: Option<String> = None;
    let mut out: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--path" => {
                i += 1;
                path = PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--path requires a directory".to_string())?,
                );
            }
            "--approve" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--approve requires an approver name".to_string())?;
                if val.trim().is_empty() {
                    return Err("--approve requires a non-empty approver name".to_string());
                }
                approver = Some(val.trim().to_string());
            }
            "--out" => {
                i += 1;
                out = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--out requires a file path".to_string())?,
                ));
            }
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let approver = approver.ok_or_else(|| {
        "missing required '--approve <approver>' flag for dais migrate apply".to_string()
    })?;

    Ok(ApplyArgs {
        path,
        approver,
        out,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifyArgs {
    path: PathBuf,
    config: Option<PathBuf>,
}

fn parse_verify_args(args: &[String]) -> Result<VerifyArgs, String> {
    let mut path = env::current_dir().map_err(|e| e.to_string())?;
    let mut config: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--path" => {
                i += 1;
                path = PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--path requires a directory".to_string())?,
                );
            }
            "--config" => {
                i += 1;
                config =
                    Some(PathBuf::from(args.get(i).ok_or_else(|| {
                        "--config requires a file path".to_string()
                    })?));
            }
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    Ok(VerifyArgs { path, config })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(name: &str) -> PathBuf {
        let mut dir = env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        dir.push(format!("dais-cli-migrate-test-{name}-{pid}-{nanos}"));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn migrate_plan_and_dry_run_do_not_write_files() {
        let dir = make_temp_dir("plan-dryrun");
        fs::write(dir.join("sig.rs"), "use ed25519_dalek::SigningKey;\n").expect("write sig.rs");

        run_migrate(&[
            "plan".to_string(),
            "--path".to_string(),
            dir.to_string_lossy().into_owned(),
        ])
        .expect("migrate plan succeeds");

        run_migrate(&[
            "dry-run".to_string(),
            "--path".to_string(),
            dir.to_string_lossy().into_owned(),
        ])
        .expect("migrate dry-run succeeds");

        assert!(!dir.join(DEFAULT_PQC_CONFIG_REL).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_apply_requires_approve_flag() {
        let err = parse_apply_args(&[]).expect_err("missing --approve must fail");
        assert!(err.contains("--approve"));

        let empty_err =
            parse_apply_args(&["--approve".into(), "  ".into()]).expect_err("blank approver");
        assert!(empty_err.contains("non-empty"));
    }

    #[test]
    fn migrate_apply_and_verify_end_to_end() {
        let dir = make_temp_dir("apply-verify");
        fs::write(
            dir.join("tls.rs"),
            "const CIPHER: &str = \"TLS_RSA_WITH_AES_128_GCM\";\n",
        )
        .expect("write tls.rs");
        let out_file = dir.join("out").join("pqc-v2.json");

        run_migrate(&[
            "apply".to_string(),
            "--path".to_string(),
            dir.to_string_lossy().into_owned(),
            "--approve".to_string(),
            "release-lead".to_string(),
            "--out".to_string(),
            out_file.to_string_lossy().into_owned(),
        ])
        .expect("migrate apply succeeds");

        assert!(out_file.exists());

        run_migrate(&[
            "verify".to_string(),
            "--path".to_string(),
            dir.to_string_lossy().into_owned(),
            "--config".to_string(),
            out_file.to_string_lossy().into_owned(),
        ])
        .expect("migrate verify succeeds");

        // Tamper with config and confirm verify fails.
        let mut raw: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&out_file).expect("read out_file"))
                .expect("parse json");
        raw["tls"]["allow_classical_fallback"] = serde_json::Value::Bool(true);
        fs::write(
            &out_file,
            serde_json::to_string_pretty(&raw).expect("serialize tampered"),
        )
        .expect("write tampered");

        let verify_err = run_migrate(&[
            "verify".to_string(),
            "--path".to_string(),
            dir.to_string_lossy().into_owned(),
            "--config".to_string(),
            out_file.to_string_lossy().into_owned(),
        ])
        .expect_err("tampered config must fail verify");
        assert!(verify_err.contains("verification failed"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_rejects_unknown_subcommand_and_flags() {
        assert!(run_migrate(&[]).is_err());
        assert!(run_migrate(&["rollback".into()]).is_err());
        assert!(parse_path_only(&["--bogus".into()]).is_err());
        assert!(parse_verify_args(&["--bogus".into()]).is_err());
    }
}
