//! DAIS CLI binary (`dais`).

mod init;
mod migrate_cli;
mod pqc_cli;

use std::env;
use std::fs;
use std::io::Read as _;
use std::path::PathBuf;
use std::process;
use std::sync::Arc;

use dais_approvals::{resolve_request_in_dir, ApprovalQueue};
use dais_hooks::{
    antigravity_hook_template, check_shell_command, claude_code_hook_template,
    cursor_hook_template, format_antigravity_hook_response, format_claude_hook_response,
    format_cursor_hook_response, parse_antigravity_pre_tool_use, parse_claude_pre_tool_use,
    parse_cursor_before_shell, HookVerdict,
};
use dais_log::{
    format_history_from_receipts, format_weekly_report, parse_decision_log_jsonl,
    summarize_weekly_from_log, summarize_weekly_from_receipts,
};
use dais_mcp::{mcp_config_template, run_stdio_server, McpState};
use dais_proxy::{build_kill_backends_sql, restore_table_sql, ControlState};
use dais_receipts::{parse_receipts_jsonl, parse_verifying_key, verify_chain};
use dais_scan::{check_backup_health, scan_workspace, BackupProvider};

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
    println!("    scan           Scan workspace for credentials or PQC risks");
    println!("    cbom           Generate CycloneDX Cryptography Bill of Materials");
    println!("    risk           Assess Harvest-Now-Decrypt-Later (HNDL) risk");
    println!("    migrate        Plan, dry-run, apply, and verify PQC migrations");
    println!("    tls            Inspect remote TLS endpoints for hybrid PQC support");
    println!("    gateway        Run paired hybrid PQC TLS tunnel for legacy endpoints");
    println!("    dashboard      Serve the local DAIS Security Center web dashboard");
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
        "init" => {
            if let Err(err) = run_init(&args[1..]).await {
                eprintln!("dais init: {err}");
                process::exit(1);
            }
        }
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
        "kill" => {
            if let Err(err) = run_kill(&args[1..]).await {
                eprintln!("dais kill: {err}");
                process::exit(1);
            }
        }
        "lockdown" => {
            if let Err(err) = run_lockdown(&args[1..]) {
                eprintln!("dais lockdown: {err}");
                process::exit(1);
            }
        }
        "hook" => {
            if let Err(err) = run_hook(&args[1..]) {
                eprintln!("dais hook: {err}");
                process::exit(1);
            }
        }
        "mcp" => {
            if let Err(err) = run_mcp(&args[1..]).await {
                eprintln!("dais mcp: {err}");
                process::exit(1);
            }
        }
        "scan" => {
            if let Err(err) = run_scan(&args[1..]).await {
                eprintln!("dais scan: {err}");
                process::exit(1);
            }
        }
        "cbom" => {
            if let Err(err) = pqc_cli::run_cbom(&args[1..]) {
                eprintln!("dais cbom: {err}");
                process::exit(1);
            }
        }
        "risk" => {
            if let Err(err) = pqc_cli::run_risk(&args[1..]) {
                eprintln!("dais risk: {err}");
                process::exit(1);
            }
        }
        "migrate" => {
            if let Err(err) = migrate_cli::run_migrate(&args[1..]) {
                eprintln!("dais migrate: {err}");
                process::exit(1);
            }
        }
        "tls" => {
            if let Err(err) = run_tls(&args[1..]).await {
                eprintln!("dais tls: {err}");
                process::exit(1);
            }
        }
        "gateway" => {
            if let Err(err) = run_gateway(&args[1..]).await {
                eprintln!("dais gateway: {err}");
                process::exit(1);
            }
        }
        "dashboard" => {
            if let Err(err) = run_dashboard(&args[1..]).await {
                eprintln!("dais dashboard: {err}");
                process::exit(1);
            }
        }
        "history" => {
            if let Err(err) = run_history(&args[1..]) {
                eprintln!("dais history: {err}");
                process::exit(1);
            }
        }
        "report" => {
            if let Err(err) = run_report(&args[1..]) {
                eprintln!("dais report: {err}");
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

async fn run_tls(args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) != Some("inspect") || args.len() < 2 {
        return Err("usage: dais tls inspect <host[:port]> [--require-pqc]".to_string());
    }
    let target = &args[1];
    let require_pqc = args[2..].iter().any(|a| a == "--require-pqc");
    let (addr, host) = if target.contains(':') {
        let host = target.split(':').next().unwrap_or(target).to_string();
        (target.clone(), host)
    } else {
        (format!("{target}:443"), target.clone())
    };
    let report = dais_proxy::tls::inspect_tls_endpoint(&addr, &host)
        .await
        .map_err(|e| e.to_string())?;
    println!("Target:             {addr} (SNI: {host})");
    println!("Protocol:           {}", report.protocol_version);
    println!("Cipher Suite:       {}", report.cipher_suite);
    println!("Key Exchange Group: {}", report.key_exchange_group);
    println!("Hybrid PQC:         {}", report.is_hybrid_pqc);
    println!("Classical Fallback: {}", report.classical_fallback);
    if require_pqc && !report.is_hybrid_pqc {
        return Err(format!(
            "endpoint {addr} negotiated '{}' instead of hybrid PQC",
            report.key_exchange_group
        ));
    }
    Ok(())
}

async fn run_gateway(args: &[String]) -> Result<(), String> {
    let mut listen = "127.0.0.1:5440".to_string();
    let mut upstream = None;
    let mut host = None;
    let mut strict = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" if i + 1 < args.len() => {
                listen = args[i + 1].clone();
                i += 2;
            }
            "--upstream" if i + 1 < args.len() => {
                upstream = Some(args[i + 1].clone());
                i += 2;
            }
            "--host" if i + 1 < args.len() => {
                host = Some(args[i + 1].clone());
                i += 2;
            }
            "--strict" => {
                strict = true;
                i += 1;
            }
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    let upstream_addr = upstream.ok_or("missing required --upstream <host:port>")?;
    let upstream_host = host.unwrap_or_else(|| {
        upstream_addr
            .split(':')
            .next()
            .unwrap_or(&upstream_addr)
            .to_string()
    });
    let mode = if strict {
        dais_proxy::PqcTlsMode::Strict
    } else {
        dais_proxy::PqcTlsMode::Compatible
    };
    let gw = dais_gateway::PqcGateway::bind(dais_gateway::GatewayConfig {
        listen_addr: listen,
        upstream_addr,
        upstream_host,
        pqc_mode: mode,
    })
    .await
    .map_err(|e| e.to_string())?;
    let addr = gw.local_addr().map_err(|e| e.to_string())?;
    println!("DAIS PQC Gateway listening on {addr} (mode: {mode:?})");
    gw.run(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
    .map_err(|e| e.to_string())
}

async fn run_dashboard(args: &[String]) -> Result<(), String> {
    let mut bind = "127.0.0.1:8787".to_string();
    let mut path = std::path::PathBuf::from(".");
    let mut approvals_dir = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" if i + 1 < args.len() => {
                bind = args[i + 1].clone();
                i += 2;
            }
            "--path" if i + 1 < args.len() => {
                path = std::path::PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--approvals-dir" if i + 1 < args.len() => {
                approvals_dir = Some(std::path::PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    println!("DAIS Security Center serving at http://{bind}");
    dais_dashboard::serve_dashboard(&bind, path, approvals_dir, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
    .map_err(|e| e.to_string())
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

fn default_lockdown_file() -> PathBuf {
    if let Ok(path) = env::var("DAIS_LOCKDOWN_FILE") {
        return PathBuf::from(path);
    }
    if let Ok(home) = env::var("HOME") {
        return PathBuf::from(home).join(".dais").join("lockdown");
    }
    PathBuf::from(".dais/lockdown")
}

fn run_lockdown(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("usage: dais lockdown <on|off|status> [--state-file <path>]".into());
    }
    let action = args[0].as_str();
    let mut state_file: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--state-file" => {
                i += 1;
                state_file = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--state-file requires a path".to_string())?,
                ));
            }
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let path = state_file.unwrap_or_else(default_lockdown_file);
    let ctrl = ControlState::new(Some(path));
    match action {
        "on" => {
            ctrl.set_lockdown(true).map_err(|e| e.to_string())?;
            println!("Emergency lockdown ENABLED. All writes and DDL are now blocked.");
        }
        "off" => {
            ctrl.set_lockdown(false).map_err(|e| e.to_string())?;
            println!("Emergency lockdown DISABLED. Normal policy enforcement resumed.");
        }
        "status" => {
            let state = if ctrl.is_locked_down() { "ON" } else { "OFF" };
            println!("Emergency lockdown: {state}");
        }
        other => {
            return Err(format!(
                "unknown lockdown action '{other}'; expected on, off, or status"
            ))
        }
    }
    Ok(())
}

async fn run_kill(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("usage: dais kill <agent | --all> [--dry-run]".into());
    }

    let mut target_agent: Option<String> = None;
    let mut kill_all = false;
    let mut dry_run = false;

    for arg in args {
        match arg.as_str() {
            "--all" => kill_all = true,
            "--dry-run" => dry_run = true,
            flag if flag.starts_with("--") => return Err(format!("unknown option '{flag}'")),
            agent => target_agent = Some(agent.to_string()),
        }
    }

    if !kill_all && target_agent.is_none() {
        return Err("specify <agent> or --all".into());
    }

    let sql = build_kill_backends_sql(target_agent.as_deref(), kill_all);
    if dry_run {
        println!("{sql}");
        return Ok(());
    }

    let db_url = env::var("DAIS_DATABASE_URL")
        .or_else(|_| env::var("DATABASE_URL"))
        .map_err(|_| {
            "set DAIS_DATABASE_URL or DATABASE_URL to terminate agent sessions (or pass --dry-run)"
                .to_string()
        })?;

    let (client, conn) = tokio_postgres::connect(&db_url, tokio_postgres::NoTls)
        .await
        .map_err(|e| format!("failed to connect to PostgreSQL: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let rows = client
        .query(&sql, &[])
        .await
        .map_err(|e| format!("failed to terminate sessions: {e}"))?;
    println!("Terminated {} agent session(s).", rows.len());
    Ok(())
}

fn run_hook(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err(
            "usage: dais hook <check [--claude|--cursor|--antigravity] [<command...>] | template [--claude|--cursor|--antigravity]>"
                .into(),
        );
    }
    let lockdown_active = ControlState::new(Some(default_lockdown_file())).is_locked_down();

    match args[0].as_str() {
        "template" => {
            let tmpl = if args[1..].iter().any(|a| a == "--cursor") {
                cursor_hook_template()
            } else if args[1..].iter().any(|a| a == "--antigravity") {
                antigravity_hook_template()
            } else {
                claude_code_hook_template()
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&tmpl).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "check" => {
            let claude_mode = args[1..].iter().any(|a| a == "--claude");
            let cursor_mode = args[1..].iter().any(|a| a == "--cursor");
            let agy_mode = args[1..].iter().any(|a| a == "--antigravity");
            let cmd_parts: Vec<&str> = args[1..]
                .iter()
                .filter(|a| !matches!(a.as_str(), "--claude" | "--cursor" | "--antigravity"))
                .map(String::as_str)
                .collect();

            if (claude_mode || cursor_mode || agy_mode) && cmd_parts.is_empty() {
                let mut stdin_buf = String::new();
                std::io::stdin()
                    .read_to_string(&mut stdin_buf)
                    .map_err(|e| format!("failed to read stdin: {e}"))?;
                let out_json = if claude_mode {
                    let verdict =
                        match parse_claude_pre_tool_use(&stdin_buf).map_err(|e| e.to_string())? {
                            Some(cmd) => check_shell_command(&cmd, lockdown_active),
                            None => HookVerdict::Allow,
                        };
                    format_claude_hook_response(&verdict)
                } else if cursor_mode {
                    let verdict =
                        match parse_cursor_before_shell(&stdin_buf).map_err(|e| e.to_string())? {
                            Some(cmd) => check_shell_command(&cmd, lockdown_active),
                            None => HookVerdict::Allow,
                        };
                    format_cursor_hook_response(&verdict)
                } else {
                    let verdict = match parse_antigravity_pre_tool_use(&stdin_buf)
                        .map_err(|e| e.to_string())?
                    {
                        Some(cmd) => check_shell_command(&cmd, lockdown_active),
                        None => HookVerdict::Allow,
                    };
                    format_antigravity_hook_response(&verdict)
                };
                println!(
                    "{}",
                    serde_json::to_string(&out_json).map_err(|e| e.to_string())?
                );
                return Ok(());
            }

            let cmd = cmd_parts.join(" ");
            if cmd.is_empty() {
                return Err(
                    "dais hook check requires a command or --claude with stdin JSON".into(),
                );
            }
            let verdict = check_shell_command(&cmd, lockdown_active);
            match verdict {
                HookVerdict::Allow => {
                    println!("ALLOW");
                    Ok(())
                }
                HookVerdict::Hold { rule, reason } => {
                    eprintln!("HOLD [{rule}]: {reason}");
                    process::exit(2);
                }
                HookVerdict::Block { rule, reason } => {
                    eprintln!("BLOCK [{rule}]: {reason}");
                    process::exit(1);
                }
            }
        }
        other => Err(format!(
            "unknown hook subcommand '{other}'; expected check or template"
        )),
    }
}

async fn run_mcp(args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) == Some("template") {
        println!(
            "{}",
            serde_json::to_string_pretty(&mcp_config_template()).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let mut queue_dir: Option<PathBuf> = None;
    let mut receipts_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--queue-dir" => {
                i += 1;
                queue_dir = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--queue-dir requires a path".to_string())?,
                ));
            }
            "--receipts" => {
                i += 1;
                receipts_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--receipts requires a path".to_string())?,
                ));
            }
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let dir = queue_dir.unwrap_or_else(default_approval_queue_dir);
    let state = Arc::new(McpState {
        queue: Arc::new(ApprovalQueue::new(Some(dir.clone()))),
        queue_dir: Some(dir),
        policy_engine: None,
        env_name: env::var("DAIS_ENV").unwrap_or_else(|_| "production".to_string()),
        env_is_production: true,
        receipts_path,
    });
    run_stdio_server(state).await.map_err(|e| e.to_string())
}

async fn run_scan(args: &[String]) -> Result<(), String> {
    let mut path = env::current_dir().map_err(|e| e.to_string())?;
    let mut path_explicit = false;
    let mut backup_provider: Option<BackupProvider> = None;
    let mut pqc = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pqc" => {
                pqc = true;
            }
            "--path" => {
                i += 1;
                path = PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--path requires a directory".to_string())?,
                );
                path_explicit = true;
            }
            "--backups" => {
                i += 1;
                let p = args
                    .get(i)
                    .ok_or_else(|| "--backups requires neon|supabase|rds|local".to_string())?;
                backup_provider = Some(match p.as_str() {
                    "neon" => BackupProvider::Neon,
                    "supabase" => BackupProvider::Supabase,
                    "rds" => BackupProvider::Rds,
                    "local" => BackupProvider::LocalPostgres,
                    other => {
                        return Err(format!(
                        "unknown backup provider '{other}'; expected neon, supabase, rds, or local"
                    ))
                    }
                });
            }
            arg if pqc && !arg.starts_with('-') && !path_explicit => {
                path = PathBuf::from(arg);
                path_explicit = true;
            }
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    if pqc {
        return pqc_cli::run_pqc_scan(&path);
    }

    let findings = scan_workspace(&path).map_err(|e| e.to_string())?;
    if findings.is_empty() {
        println!("Credential scan: 0 direct DB URLs or cloud tokens found.");
    } else {
        println!("Credential scan: {} warning(s) found:", findings.len());
        for f in &findings {
            println!(
                "  - {}:{} [{:?}] {}",
                f.path.display(),
                f.line,
                f.kind,
                f.redacted_preview
            );
        }
    }

    if let Some(provider) = backup_provider {
        let (tok, pid) = match provider {
            BackupProvider::Neon => (
                env::var("NEON_API_KEY").ok(),
                env::var("NEON_PROJECT_ID").ok(),
            ),
            BackupProvider::Supabase => (
                env::var("SUPABASE_ACCESS_TOKEN").ok(),
                env::var("SUPABASE_PROJECT_REF").ok(),
            ),
            _ => (None, None),
        };
        let report = check_backup_health(provider, tok.as_deref(), pid.as_deref()).await;
        println!(
            "Backup health ({:?}): {:?} — {}",
            report.provider, report.status, report.details
        );
    }

    Ok(())
}

async fn run_init(args: &[String]) -> Result<(), String> {
    let mut project_dir = env::current_dir().map_err(|e| e.to_string())?;
    let mut project_name = project_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("dais-app")
        .to_string();
    let mut env_name = "production".to_string();
    let mut tables = vec!["*".to_string()];
    let mut install_triggers = false;
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                project_dir = PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--dir requires a path".to_string())?,
                );
            }
            "--project" => {
                i += 1;
                project_name = args
                    .get(i)
                    .ok_or_else(|| "--project requires a name".to_string())?
                    .clone();
            }
            "--env" => {
                i += 1;
                env_name = args
                    .get(i)
                    .ok_or_else(|| "--env requires a name".to_string())?
                    .clone();
            }
            "--tables" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--tables requires a comma-separated list".to_string())?;
                tables = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
            }
            "--install-triggers" => install_triggers = true,
            "--dry-run" => dry_run = true,
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let db_url = env::var("DAIS_DATABASE_URL")
        .or_else(|_| env::var("DATABASE_URL"))
        .ok();
    let res = init::execute_init(&init::InitOptions {
        project_dir,
        project_name,
        env_name,
        tables,
        db_url,
        install_triggers,
        configure_claude: true,
        configure_cursor: true,
        configure_antigravity: true,
        configure_mcp: true,
        dry_run,
    })
    .await?;

    println!("Detected database provider: {}", res.provider.label());
    println!("Mode: shadow (safe observation default)");
    for f in &res.files {
        println!(
            "  {} {}",
            if dry_run { "would write" } else { "wrote" },
            f.display()
        );
    }
    if !res.triggers_installed.is_empty() {
        println!(
            "Installed capture triggers on {} table(s).",
            res.triggers_installed.len()
        );
    }
    println!("Point your AI agent's DATABASE_URL to the DAIS proxy (e.g. 127.0.0.1:5435).");
    Ok(())
}

fn default_receipts_file() -> PathBuf {
    if let Ok(path) = env::var("DAIS_RECEIPTS_FILE") {
        return PathBuf::from(path);
    }
    if let Ok(home) = env::var("HOME") {
        return PathBuf::from(home).join(".dais").join("receipts.jsonl");
    }
    PathBuf::from(".dais/receipts.jsonl")
}

fn run_history(args: &[String]) -> Result<(), String> {
    let mut receipts_path: Option<PathBuf> = None;
    let mut limit: usize = 20;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--receipts" => {
                i += 1;
                receipts_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--receipts requires a path".to_string())?,
                ));
            }
            "--limit" => {
                i += 1;
                limit = args
                    .get(i)
                    .ok_or_else(|| "--limit requires a number".to_string())?
                    .parse()
                    .map_err(|e| format!("invalid --limit value: {e}"))?;
            }
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let path = receipts_path.unwrap_or_else(default_receipts_file);
    if !path.exists() {
        println!("No DAIS history found at {}.", path.display());
        return Ok(());
    }
    let contents = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let receipts = parse_receipts_jsonl(&contents).map_err(|e| e.to_string())?;
    println!("{}", format_history_from_receipts(&receipts, limit));
    Ok(())
}

fn run_report(args: &[String]) -> Result<(), String> {
    let mut receipts_path: Option<PathBuf> = None;
    let mut log_path: Option<PathBuf> = None;
    let mut _weekly = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--weekly" => _weekly = true,
            "--receipts" => {
                i += 1;
                receipts_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--receipts requires a path".to_string())?,
                ));
            }
            "--log" => {
                i += 1;
                log_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--log requires a path".to_string())?,
                ));
            }
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    if let Some(lp) = log_path {
        let contents = fs::read_to_string(&lp).map_err(|e| e.to_string())?;
        let entries = parse_decision_log_jsonl(&contents).map_err(|e| e.to_string())?;
        let report = summarize_weekly_from_log(&entries);
        println!("{}", format_weekly_report(&report));
        return Ok(());
    }

    let rp = receipts_path.unwrap_or_else(default_receipts_file);
    if !rp.exists() {
        println!(
            "{}",
            format_weekly_report(&dais_log::WeeklyReport::default())
        );
        return Ok(());
    }
    let contents = fs::read_to_string(&rp).map_err(|e| e.to_string())?;
    let receipts = parse_receipts_jsonl(&contents).map_err(|e| e.to_string())?;
    let report = summarize_weekly_from_receipts(&receipts);
    println!("{}", format_weekly_report(&report));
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
