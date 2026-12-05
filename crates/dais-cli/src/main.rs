//! DAIS CLI binary (`dais`).

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

use dais_approvals::resolve_request_in_dir;
use dais_proxy::restore_table_sql;
use dais_receipts::{parse_receipts_jsonl, parse_verifying_key, verify_chain};

fn print_help() {
    println!("dais 0.1.0 - Delete firewall and selective undo layer for AI agents on PostgreSQL");
    println!();
    println!("USAGE:");
    println!("    dais <COMMAND> [OPTIONS]");
    println!();
    println!("COMMANDS:");
    println!("    init           Initialize DAIS for a database and workspace");
    println!("    approve        Approve a held statement");
    println!("    reject         Reject a held statement");
    println!("    undo           Preview or apply selective undo");
    println!("    restore-table  Restore a soft-dropped table from dais_quarantine");
    println!("    history        Show recent agent sessions and changes");
    println!("    kill           Terminate agent sessions");
    println!("    lockdown       Toggle emergency lockdown");
    println!("    verify         Verify signed receipt chains offline");
    println!("    report         Generate summary report");
    println!("    hook           Run shell-command guard hook");
    println!();
    println!("OPTIONS:");
    println!("    -h, --help     Print help information");
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }

    match args[0].as_str() {
        "approve" => {
            if let Err(err) = run_approval_decision(&args[1..], true) {
                eprintln!("dais approve: {err}");
                process::exit(1);
            }
        }
        "reject" => {
            if let Err(err) = run_approval_decision(&args[1..], false) {
                eprintln!("dais reject: {err}");
                process::exit(1);
            }
        }
        "restore-table" => {
            if let Err(err) = run_restore_table(&args[1..]).await {
                eprintln!("dais restore-table: {err}");
                process::exit(1);
            }
        }
        "verify" => {
            if let Err(err) = run_verify(&args[1..]) {
                eprintln!("dais verify: {err}");
                process::exit(1);
            }
        }
        other => {
            eprintln!("dais: command '{other}' is not yet implemented");
            process::exit(1);
        }
    }
}

async fn run_restore_table(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err(
            "usage: dais restore-table <quarantined_name> [--schema <schema>] [--table <table>] [--dry-run]"
                .into(),
        );
    }

    let quarantined_name = &args[0];
    let mut target_schema: Option<String> = None;
    let mut target_table: Option<String> = None;
    let mut dry_run = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--schema" => {
                i += 1;
                target_schema = Some(
                    args.get(i)
                        .ok_or_else(|| "--schema requires a value".to_string())?
                        .clone(),
                );
            }
            "--table" => {
                i += 1;
                target_table = Some(
                    args.get(i)
                        .ok_or_else(|| "--table requires a value".to_string())?
                        .clone(),
                );
            }
            "--dry-run" => dry_run = true,
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let sql = restore_table_sql(
        quarantined_name,
        target_schema.as_deref(),
        target_table.as_deref(),
    )
    .map_err(|e| e.to_string())?;

    if dry_run {
        println!("{sql}");
        return Ok(());
    }

    let db_url = env::var("DAIS_DATABASE_URL")
        .or_else(|_| env::var("DATABASE_URL"))
        .map_err(|_| {
            "set DAIS_DATABASE_URL or DATABASE_URL to restore the table (or pass --dry-run)"
                .to_string()
        })?;

    let (client, conn) = tokio_postgres::connect(&db_url, tokio_postgres::NoTls)
        .await
        .map_err(|e| format!("failed to connect to PostgreSQL: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    client
        .batch_execute(&sql)
        .await
        .map_err(|e| format!("failed to restore table '{quarantined_name}': {e}"))?;

    println!("Restored '{quarantined_name}' successfully.");
    Ok(())
}

fn run_verify(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err(
            "usage: dais verify <receipts.jsonl> --pubkey <hex_or_b64_or_file> [--initial-prev <sha256:...>]"
                .into(),
        );
    }

    let path = &args[0];
    let mut pubkey_arg: Option<String> = None;
    let mut initial_prev: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--pubkey" => {
                i += 1;
                pubkey_arg = Some(
                    args.get(i)
                        .ok_or_else(|| {
                            "--pubkey requires a hex, base64, or file path value".to_string()
                        })?
                        .clone(),
                );
            }
            "--initial-prev" => {
                i += 1;
                initial_prev = Some(
                    args.get(i)
                        .ok_or_else(|| "--initial-prev requires a sha256:... value".to_string())?
                        .clone(),
                );
            }
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let pubkey_raw = match pubkey_arg {
        Some(arg) => {
            if fs::metadata(&arg).is_ok() {
                fs::read_to_string(&arg)
                    .map_err(|e| format!("failed to read pubkey file '{arg}': {e}"))?
            } else {
                arg
            }
        }
        None => env::var("DAIS_RECEIPT_PUBKEY").map_err(|_| {
            "pass --pubkey <hex_or_b64_or_file> or set DAIS_RECEIPT_PUBKEY".to_string()
        })?,
    };

    let vk = parse_verifying_key(&pubkey_raw).map_err(|e| e.to_string())?;
    let contents = fs::read_to_string(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
    let receipts = parse_receipts_jsonl(&contents).map_err(|e| e.to_string())?;
    let report = verify_chain(&receipts, |_| Some(vk), initial_prev.as_deref())
        .map_err(|e| e.to_string())?;

    println!(
        "Verified {} receipt(s). Head hash: {}",
        report.verified_count, report.head_hash
    );
    Ok(())
}

fn default_approval_queue_dir() -> PathBuf {
    if let Ok(dir) = env::var("DAIS_APPROVAL_DIR") {
        return PathBuf::from(dir);
    }
    if let Ok(home) = env::var("HOME") {
        return PathBuf::from(home).join(".dais").join("approvals");
    }
    PathBuf::from(".dais/approvals")
}

fn run_approval_decision(args: &[String], approve: bool) -> Result<(), String> {
    let verb = if approve { "approve" } else { "reject" };
    if args.is_empty() {
        return Err(format!(
            "usage: dais {verb} <approval_id> [--actor <name>] [--reason <text>] [--queue-dir <dir>]"
        ));
    }

    let id = &args[0];
    let mut actor = env::var("USER")
        .or_else(|_| env::var("USERNAME"))
        .unwrap_or_else(|_| "operator".to_string());
    let mut reason: Option<String> = None;
    let mut queue_dir: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--actor" | "--approver" => {
                i += 1;
                actor = args
                    .get(i)
                    .ok_or_else(|| format!("{} requires a value", args[i - 1]))?
                    .clone();
            }
            "--reason" => {
                i += 1;
                reason = Some(
                    args.get(i)
                        .ok_or_else(|| "--reason requires a value".to_string())?
                        .clone(),
                );
            }
            "--queue-dir" => {
                i += 1;
                queue_dir = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--queue-dir requires a path".to_string())?,
                ));
            }
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let dir = queue_dir.unwrap_or_else(default_approval_queue_dir);
    let updated = resolve_request_in_dir(&dir, id, approve, &actor, reason.as_deref())
        .map_err(|e| e.to_string())?;
    println!(
        "{} approval request '{}' (summary: {})",
        if approve { "Approved" } else { "Rejected" },
        updated.id,
        updated.summary
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_table_dry_run_builds_sql() {
        let sql = restore_table_sql("public__orders__1765000000", None, None).unwrap();
        assert!(sql.contains(
            "ALTER TABLE \"dais_quarantine\".\"public__orders__1765000000\" RENAME TO \"orders\";"
        ));
        assert!(sql.contains("ALTER TABLE \"dais_quarantine\".\"orders\" SET SCHEMA \"public\";"));
    }
}
