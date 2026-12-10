//! CLI handlers for `dais proxy start` (`G01`).

use std::env;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dais_approvals::ApprovalQueue;
use dais_core::{ApprovalsConfig, DaisConfig, EnvironmentConfig, Mode, RulesConfig};
use dais_policy::PolicyEngine;
use dais_proxy::{ControlState, PolicySettings, PqcTlsMode, ProxyConfig, ProxyServer, SslMode};

use crate::{default_approval_queue_dir, default_lockdown_file};

const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:5435";
const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 300;

/// Parsed CLI options for `dais proxy start`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxyStartOptions {
    pub listen_addr: String,
    pub upstream_addr: String,
    pub upstream_host: String,
    pub policy_path: Option<PathBuf>,
    pub env_name: Option<String>,
    pub mode: Option<Mode>,
    pub ssl_mode: SslMode,
    pub pqc_mode: PqcTlsMode,
    pub queue_dir: Option<PathBuf>,
    pub lockdown_file: Option<PathBuf>,
    pub approval_timeout_secs: u64,
}

/// Prints help text for `dais proxy`.
pub(crate) fn print_proxy_help() {
    println!("dais proxy - Run the DAIS PostgreSQL delete-firewall proxy");
    println!();
    println!("USAGE:");
    println!("    dais proxy <SUBCOMMAND> [OPTIONS]");
    println!();
    println!("SUBCOMMANDS:");
    println!("    start          Start the PostgreSQL wire-protocol proxy");
    println!();
    println!("OPTIONS:");
    println!("    -h, --help     Print help information");
}

/// Prints help text for `dais proxy start`.
pub(crate) fn print_proxy_start_help() {
    println!("dais proxy start - Start the PostgreSQL wire-protocol proxy");
    println!();
    println!("USAGE:");
    println!("    dais proxy start --upstream <HOST:PORT> [OPTIONS]");
    println!();
    println!("OPTIONS:");
    println!(
        "    --listen <HOST:PORT>         Local listen address (default: {DEFAULT_LISTEN_ADDR})"
    );
    println!(
        "    --upstream <HOST:PORT>       Upstream PostgreSQL address (or set DAIS_UPSTREAM_ADDR)"
    );
    println!(
        "    --host <HOSTNAME>            Upstream TLS SNI hostname (defaults to upstream host)"
    );
    println!("    --policy <PATH>              Path to .dais.yaml policy configuration");
    println!(
        "    --env <NAME>                 Environment name from .dais.yaml (default: production)"
    );
    println!("    --mode <shadow|enforce>      Policy enforcement mode (overrides .dais.yaml)");
    println!("    --ssl-mode <MODE>            Upstream TLS mode: disable, prefer, require (default: prefer)");
    println!("    --pqc-mode <MODE>            PQC TLS mode: observe, compatible, strict (default: compatible)");
    println!("    --queue-dir <DIR>            Directory for pending approval requests");
    println!("    --lockdown-file <PATH>       Path to emergency lockdown marker file");
    println!("    --approval-timeout <SECS>    Held-statement approval timeout in seconds (default: {DEFAULT_APPROVAL_TIMEOUT_SECS})");
    println!("    -h, --help                   Print help information");
}

/// Dispatches `dais proxy <subcommand> [options]`.
pub(crate) async fn run_proxy(args: &[String]) -> Result<(), String> {
    let Some(subcommand) = args.first().map(String::as_str) else {
        print_proxy_help();
        return Ok(());
    };

    if matches!(subcommand, "-h" | "--help") {
        print_proxy_help();
        return Ok(());
    }

    match subcommand {
        "start" => {
            if args[1..].iter().any(|a| a == "-h" || a == "--help") {
                print_proxy_start_help();
                return Ok(());
            }
            let opts = parse_proxy_start_args(&args[1..])?;
            let (config, pqc_mode) = build_proxy_config(&opts)?;
            let policy_label = match &config.policy {
                Some(p) => format!("policy-enabled (env={})", p.env_name),
                None => "pass-through".to_string(),
            };
            let upstream = config.upstream_addr.clone();
            let ssl_mode = config.ssl_mode;

            let server = ProxyServer::bind_with_pqc(config, pqc_mode)
                .await
                .map_err(|e| format!("failed to bind proxy listener: {e}"))?;
            let local_addr = server
                .local_addr()
                .map_err(|e| format!("failed to read bound proxy address: {e}"))?;

            println!(
                "DAIS proxy listening on {local_addr} -> {upstream} (ssl: {ssl_mode:?}, pqc: {pqc_mode:?}, {policy_label})"
            );

            server
                .run(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
                .map_err(|e| format!("proxy server error: {e}"))
        }
        other => Err(format!(
            "unknown proxy subcommand '{other}'; expected 'start' (run 'dais proxy --help' for usage)"
        )),
    }
}

/// Parses CLI arguments for `dais proxy start`.
pub(crate) fn parse_proxy_start_args(args: &[String]) -> Result<ProxyStartOptions, String> {
    let mut listen_addr = DEFAULT_LISTEN_ADDR.to_string();
    let mut upstream_addr: Option<String> = env::var("DAIS_UPSTREAM_ADDR").ok();
    let mut upstream_host: Option<String> = None;
    let mut policy_path: Option<PathBuf> = None;
    let mut env_name: Option<String> = None;
    let mut mode: Option<Mode> = None;
    let mut ssl_mode = SslMode::Prefer;
    let mut pqc_mode = PqcTlsMode::Compatible;
    let mut queue_dir: Option<PathBuf> = None;
    let mut lockdown_file: Option<PathBuf> = None;
    let mut approval_timeout_secs = DEFAULT_APPROVAL_TIMEOUT_SECS;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => {
                i += 1;
                listen_addr = take_value(args, i, "--listen")?;
            }
            "--upstream" => {
                i += 1;
                upstream_addr = Some(take_value(args, i, "--upstream")?);
            }
            "--host" => {
                i += 1;
                upstream_host = Some(take_value(args, i, "--host")?);
            }
            "--policy" => {
                i += 1;
                policy_path = Some(PathBuf::from(take_value(args, i, "--policy")?));
            }
            "--env" => {
                i += 1;
                env_name = Some(take_value(args, i, "--env")?);
            }
            "--mode" => {
                i += 1;
                let raw = take_value(args, i, "--mode")?;
                mode = Some(parse_mode(&raw)?);
            }
            "--ssl-mode" => {
                i += 1;
                let raw = take_value(args, i, "--ssl-mode")?;
                ssl_mode = parse_ssl_mode(&raw)?;
            }
            "--pqc-mode" => {
                i += 1;
                let raw = take_value(args, i, "--pqc-mode")?;
                pqc_mode = parse_pqc_mode(&raw)?;
            }
            "--queue-dir" => {
                i += 1;
                queue_dir = Some(PathBuf::from(take_value(args, i, "--queue-dir")?));
            }
            "--lockdown-file" => {
                i += 1;
                lockdown_file = Some(PathBuf::from(take_value(args, i, "--lockdown-file")?));
            }
            "--approval-timeout" => {
                i += 1;
                let raw = take_value(args, i, "--approval-timeout")?;
                let secs: u64 = raw.parse().map_err(|e| {
                    format!("invalid --approval-timeout value '{raw}': {e}; expected a positive integer")
                })?;
                if secs == 0 {
                    return Err("--approval-timeout must be greater than 0".to_string());
                }
                approval_timeout_secs = secs;
            }
            other => {
                return Err(format!(
                    "unknown option '{other}'; run 'dais proxy start --help' for usage"
                ))
            }
        }
        i += 1;
    }

    let upstream_addr = upstream_addr
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            "missing required --upstream <host:port> (or set DAIS_UPSTREAM_ADDR)".to_string()
        })?;

    let upstream_host = upstream_host.unwrap_or_else(|| extract_host(&upstream_addr));

    Ok(ProxyStartOptions {
        listen_addr,
        upstream_addr,
        upstream_host,
        policy_path,
        env_name,
        mode,
        ssl_mode,
        pqc_mode,
        queue_dir,
        lockdown_file,
        approval_timeout_secs,
    })
}

/// Builds a [`ProxyConfig`] and [`PqcTlsMode`] from parsed [`ProxyStartOptions`].
pub(crate) fn build_proxy_config(
    opts: &ProxyStartOptions,
) -> Result<(ProxyConfig, PqcTlsMode), String> {
    let policy = match (&opts.policy_path, opts.mode) {
        (Some(path), mode_override) => {
            let (selected_env, mut env_cfg) =
                load_environment_config(path, opts.env_name.as_deref())?;
            if let Some(m) = mode_override {
                env_cfg.mode = m;
            }
            Some(Arc::new(build_policy_settings(
                &selected_env,
                &env_cfg,
                opts,
            )?))
        }
        (None, Some(mode)) => {
            let env_name = opts
                .env_name
                .clone()
                .or_else(|| env::var("DAIS_ENV").ok())
                .unwrap_or_else(|| "production".to_string());
            let env_cfg = default_environment_config(mode);
            Some(Arc::new(build_policy_settings(&env_name, &env_cfg, opts)?))
        }
        (None, None) => None,
    };

    let config = ProxyConfig {
        listen_addr: opts.listen_addr.clone(),
        upstream_addr: opts.upstream_addr.clone(),
        upstream_host: opts.upstream_host.clone(),
        ssl_mode: opts.ssl_mode,
        policy,
    };

    Ok((config, opts.pqc_mode))
}

fn build_policy_settings(
    env_name: &str,
    env_cfg: &EnvironmentConfig,
    opts: &ProxyStartOptions,
) -> Result<PolicySettings, String> {
    let engine = PolicyEngine::from_env_config(env_cfg)
        .map_err(|e| format!("failed to compile policy for environment '{env_name}': {e}"))?;

    let queue_dir = opts
        .queue_dir
        .clone()
        .unwrap_or_else(default_approval_queue_dir);
    let lockdown_file = opts
        .lockdown_file
        .clone()
        .unwrap_or_else(default_lockdown_file);

    Ok(PolicySettings {
        engine,
        env_name: env_name.to_string(),
        env_is_production: is_production_env_name(env_name),
        actor_id: "dais-proxy".to_string(),
        is_agent: false,
        agent_write_allowed: false,
        shadow_sink: None,
        session_tagging: true,
        receipt_shipper: None,
        approval_queue: Some(Arc::new(ApprovalQueue::new(Some(queue_dir)))),
        approval_timeout_secs: opts.approval_timeout_secs,
        control: Some(Arc::new(ControlState::new(Some(lockdown_file)))),
    })
}

fn load_environment_config(
    path: &Path,
    requested_env: Option<&str>,
) -> Result<(String, EnvironmentConfig), String> {
    let cfg = DaisConfig::from_file(path)
        .map_err(|e| format!("failed to load policy file '{}': {e}", path.display()))?;

    let env_key = if let Some(name) = requested_env {
        if !cfg.environments.contains_key(name) {
            let available: Vec<&str> = cfg.environments.keys().map(String::as_str).collect();
            return Err(format!(
                "environment '{name}' not found in '{}'; available: {}",
                path.display(),
                available.join(", ")
            ));
        }
        name.to_string()
    } else if let Ok(env_from_var) = env::var("DAIS_ENV") {
        if cfg.environments.contains_key(&env_from_var) {
            env_from_var
        } else {
            select_default_env(&cfg)?
        }
    } else {
        select_default_env(&cfg)?
    };

    let env_cfg = cfg
        .environments
        .get(&env_key)
        .cloned()
        .ok_or_else(|| format!("environment '{env_key}' missing from '{}'", path.display()))?;

    Ok((env_key, env_cfg))
}

fn select_default_env(cfg: &DaisConfig) -> Result<String, String> {
    if cfg.environments.contains_key("production") {
        return Ok("production".to_string());
    }
    if cfg.environments.contains_key("default") {
        return Ok("default".to_string());
    }
    cfg.environments
        .keys()
        .next()
        .cloned()
        .ok_or_else(|| "policy file contains no environments".to_string())
}

fn default_environment_config(mode: Mode) -> EnvironmentConfig {
    EnvironmentConfig {
        database_url_env: "DATABASE_URL_DIRECT".to_string(),
        mode,
        protected_tables: vec!["*".to_string()],
        rules: RulesConfig {
            block: vec![
                "truncate".to_string(),
                "delete_without_where".to_string(),
                "update_without_where".to_string(),
                "drop_database".to_string(),
            ],
            hold: vec![
                "drop_table".to_string(),
                "drop_column".to_string(),
                "mass_write".to_string(),
            ],
            mass_write_threshold_rows: 100,
            soft_drop_retention_days: 7,
        },
        agents_read_only_by_default: true,
        approvals: ApprovalsConfig::default(),
    }
}

fn is_production_env_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("production") || name.eq_ignore_ascii_case("prod")
}

fn take_value(args: &[String], idx: usize, flag: &str) -> Result<String, String> {
    args.get(idx)
        .cloned()
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn extract_host(addr: &str) -> String {
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host.to_string();
        }
    }
    addr.split(':')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(addr)
        .to_string()
}

fn parse_mode(raw: &str) -> Result<Mode, String> {
    match raw.to_ascii_lowercase().as_str() {
        "shadow" => Ok(Mode::Shadow),
        "enforce" => Ok(Mode::Enforce),
        _ => Err(format!(
            "invalid --mode '{raw}'; expected 'shadow' or 'enforce'"
        )),
    }
}

fn parse_ssl_mode(raw: &str) -> Result<SslMode, String> {
    match raw.to_ascii_lowercase().as_str() {
        "disable" => Ok(SslMode::Disable),
        "prefer" => Ok(SslMode::Prefer),
        "require" => Ok(SslMode::Require),
        _ => Err(format!(
            "invalid --ssl-mode '{raw}'; expected 'disable', 'prefer', or 'require'"
        )),
    }
}

fn parse_pqc_mode(raw: &str) -> Result<PqcTlsMode, String> {
    match raw.to_ascii_lowercase().as_str() {
        "observe" => Ok(PqcTlsMode::Observe),
        "compatible" => Ok(PqcTlsMode::Compatible),
        "strict" => Ok(PqcTlsMode::Strict),
        _ => Err(format!(
            "invalid --pqc-mode '{raw}'; expected 'observe', 'compatible', or 'strict'"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn temp_policy_file(contents: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("dais-proxy-cli-test-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join(".dais.yaml");
        fs::write(&file, contents).unwrap();
        file
    }

    #[test]
    fn parses_minimal_start_args_with_defaults() {
        let parsed = parse_proxy_start_args(&args(&["--upstream", "db.internal:5432"])).unwrap();
        assert_eq!(parsed.listen_addr, "127.0.0.1:5435");
        assert_eq!(parsed.upstream_addr, "db.internal:5432");
        assert_eq!(parsed.upstream_host, "db.internal");
        assert_eq!(parsed.policy_path, None);
        assert_eq!(parsed.env_name, None);
        assert_eq!(parsed.mode, None);
        assert_eq!(parsed.ssl_mode, SslMode::Prefer);
        assert_eq!(parsed.pqc_mode, PqcTlsMode::Compatible);
        assert_eq!(parsed.approval_timeout_secs, 300);
    }

    #[test]
    fn parses_all_start_flags() {
        let parsed = parse_proxy_start_args(&args(&[
            "--listen",
            "0.0.0.0:6432",
            "--upstream",
            "10.0.0.5:5432",
            "--host",
            "pg.prod.internal",
            "--policy",
            "/etc/dais/.dais.yaml",
            "--env",
            "staging",
            "--mode",
            "enforce",
            "--ssl-mode",
            "require",
            "--pqc-mode",
            "strict",
            "--queue-dir",
            "/tmp/dais-q",
            "--lockdown-file",
            "/tmp/dais-lock",
            "--approval-timeout",
            "120",
        ]))
        .unwrap();

        assert_eq!(parsed.listen_addr, "0.0.0.0:6432");
        assert_eq!(parsed.upstream_addr, "10.0.0.5:5432");
        assert_eq!(parsed.upstream_host, "pg.prod.internal");
        assert_eq!(
            parsed.policy_path,
            Some(PathBuf::from("/etc/dais/.dais.yaml"))
        );
        assert_eq!(parsed.env_name.as_deref(), Some("staging"));
        assert_eq!(parsed.mode, Some(Mode::Enforce));
        assert_eq!(parsed.ssl_mode, SslMode::Require);
        assert_eq!(parsed.pqc_mode, PqcTlsMode::Strict);
        assert_eq!(parsed.queue_dir, Some(PathBuf::from("/tmp/dais-q")));
        assert_eq!(parsed.lockdown_file, Some(PathBuf::from("/tmp/dais-lock")));
        assert_eq!(parsed.approval_timeout_secs, 120);
    }

    #[test]
    fn rejects_missing_upstream_and_invalid_flags() {
        let err = parse_proxy_start_args(&args(&["--listen", "127.0.0.1:5435"])).unwrap_err();
        assert!(err.contains("--upstream"));

        let err = parse_proxy_start_args(&args(&[
            "--upstream",
            "127.0.0.1:5432",
            "--mode",
            "invalid",
        ]))
        .unwrap_err();
        assert!(err.contains("invalid --mode"));

        let err = parse_proxy_start_args(&args(&[
            "--upstream",
            "127.0.0.1:5432",
            "--ssl-mode",
            "bogus",
        ]))
        .unwrap_err();
        assert!(err.contains("invalid --ssl-mode"));

        let err = parse_proxy_start_args(&args(&[
            "--upstream",
            "127.0.0.1:5432",
            "--pqc-mode",
            "bogus",
        ]))
        .unwrap_err();
        assert!(err.contains("invalid --pqc-mode"));

        let err = parse_proxy_start_args(&args(&[
            "--upstream",
            "127.0.0.1:5432",
            "--approval-timeout",
            "0",
        ]))
        .unwrap_err();
        assert!(err.contains("greater than 0"));

        let err =
            parse_proxy_start_args(&args(&["--upstream", "127.0.0.1:5432", "--unknown-flag"]))
                .unwrap_err();
        assert!(err.contains("unknown option"));
    }

    #[test]
    fn builds_passthrough_config_when_no_policy_or_mode() {
        let opts = parse_proxy_start_args(&args(&["--upstream", "127.0.0.1:5432"])).unwrap();
        let (cfg, pqc) = build_proxy_config(&opts).unwrap();
        assert!(cfg.policy.is_none());
        assert_eq!(pqc, PqcTlsMode::Compatible);
    }

    #[test]
    fn builds_policy_config_from_mode_without_file() {
        let opts = parse_proxy_start_args(&args(&[
            "--upstream",
            "127.0.0.1:5432",
            "--mode",
            "enforce",
        ]))
        .unwrap();
        let (cfg, _) = build_proxy_config(&opts).unwrap();
        let policy = cfg.policy.expect("policy settings should be built");
        assert_eq!(policy.env_name, "production");
        assert!(policy.env_is_production);
        assert!(policy.approval_queue.is_some());
        assert!(policy.control.is_some());
    }

    #[test]
    fn builds_policy_config_from_yaml_file_and_overrides_mode() {
        let yaml = crate::init::build_default_dais_yaml("demo", "staging", &[], 7);
        let path = temp_policy_file(&yaml);
        let path_str = path.to_string_lossy().to_string();

        let opts = parse_proxy_start_args(&args(&[
            "--upstream",
            "127.0.0.1:5432",
            "--policy",
            &path_str,
            "--env",
            "staging",
            "--mode",
            "enforce",
        ]))
        .unwrap();
        let (cfg, _) = build_proxy_config(&opts).unwrap();
        let policy = cfg.policy.expect("policy settings should be built");
        assert_eq!(policy.env_name, "staging");
        assert!(!policy.env_is_production);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[tokio::test]
    async fn run_proxy_handles_help_and_unknown_subcommand() {
        assert!(run_proxy(&args(&[])).await.is_ok());
        assert!(run_proxy(&args(&["--help"])).await.is_ok());
        assert!(run_proxy(&args(&["start", "--help"])).await.is_ok());

        let err = run_proxy(&args(&["stop"])).await.unwrap_err();
        assert!(err.contains("unknown proxy subcommand"));
    }

    #[tokio::test]
    async fn binds_proxy_server_from_cli_config() {
        let opts = parse_proxy_start_args(&args(&[
            "--listen",
            "127.0.0.1:0",
            "--upstream",
            "127.0.0.1:5432",
            "--mode",
            "shadow",
        ]))
        .unwrap();
        let (cfg, pqc) = build_proxy_config(&opts).unwrap();
        let server = ProxyServer::bind_with_pqc(cfg, pqc).await.unwrap();
        let addr = server.local_addr().unwrap();
        assert_ne!(addr.port(), 0);
    }
}
