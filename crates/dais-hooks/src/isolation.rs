//! Runtime isolation (`WP06`): sandbox profile validation and Docker argument rendering.
//!
//! Enforces fail-closed defaults for untrusted agent execution:
//! - Non-root UID/GID (`uid != 0 && gid != 0`)
//! - No `--privileged`, `--cap-drop=ALL`, `no-new-privileges`
//! - Read-only root filesystem with bounded `tmpfs`
//! - Deny-by-default network (`NetworkMode::None` or explicit `RestrictedEgress` allowlist;
//!   host networking is always rejected)
//! - Memory, CPU, and PID resource limits
//! - Blocked host sockets (Docker/containerd/podman/crio), DAIS vault paths, and
//!   host/control credential paths and environment variables

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned when validating a [`SandboxProfile`] or rendering sandbox arguments.
///
/// Error messages never include secret values or raw credential contents.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IsolationError {
    /// Sandbox user or group ID is root (`0`).
    #[error("root user/group is not allowed in sandbox (got uid={uid}, gid={gid}); set non-root uid and gid (e.g. 65534:65534)")]
    RootUserNotAllowed {
        /// Configured UID.
        uid: u32,
        /// Configured GID.
        gid: u32,
    },

    /// Privileged container mode was requested.
    #[error("privileged mode is not allowed in sandbox; set privileged=false")]
    PrivilegedModeNotAllowed,

    /// Privilege escalation (`no-new-privileges=false`) was requested.
    #[error("no_new_privileges must be enabled in sandbox; set no_new_privileges=true")]
    PrivilegeEscalationAllowed,

    /// Capabilities were not dropped.
    #[error("all Linux capabilities must be dropped in sandbox; set drop_all_capabilities=true")]
    CapabilitiesNotDropped,

    /// Host networking was requested.
    #[error("host network is not allowed in sandbox; use NetworkMode::None or NetworkMode::RestrictedEgress")]
    HostNetworkNotAllowed,

    /// Writable root filesystem was requested.
    #[error("writable rootfs is not allowed in sandbox; set read_only_rootfs=true and use bounded tmpfs or explicit mounts")]
    WritableRootfsNotAllowed,

    /// A resource limit is zero or invalid.
    #[error("invalid resource limit `{field}`: {reason}")]
    InvalidResourceLimit {
        /// Name of the invalid limit field.
        field: &'static str,
        /// Explanation of why the value is invalid and what to set instead.
        reason: String,
    },

    /// A mount touches a blocked host socket, vault path, or credential directory.
    #[error("blocked mount `{path}`: {reason}")]
    BlockedMount {
        /// Path that was rejected.
        path: String,
        /// Explanation of why the path is blocked.
        reason: String,
    },

    /// A mount path is malformed, relative, or contains traversal/delimiter characters.
    #[error("invalid mount path `{path}`: {reason}")]
    InvalidMountPath {
        /// Path that was rejected.
        path: String,
        /// Explanation of the syntax/path issue.
        reason: String,
    },

    /// An egress allowlist rule is malformed, overly broad, or contradicts `NetworkMode::None`.
    #[error("invalid egress rule `{entry}`: {reason}")]
    InvalidEgressEntry {
        /// Rule representation (host/CIDR).
        entry: String,
        /// Explanation of why the rule was rejected.
        reason: String,
    },

    /// An environment variable key is malformed or matches a blocked credential pattern.
    #[error("blocked or invalid environment variable `{name}`: {reason}")]
    BlockedEnvVar {
        /// Environment variable key name (value is never logged).
        name: String,
        /// Explanation of why the key was rejected.
        reason: String,
    },
}

/// Network isolation mode for a sandboxed runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    /// Complete network isolation (`--network=none`). Default.
    None,
    /// Restricted egress through a dedicated sandbox network with explicit allowlist rules.
    RestrictedEgress,
    /// Host networking (always rejected by [`validate_sandbox_profile`]).
    Host,
}

/// Transport protocol for an egress allowlist rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressProtocol {
    /// TCP traffic.
    Tcp,
    /// UDP traffic.
    Udp,
}

impl EgressProtocol {
    /// Lowercase protocol name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// A single deny-by-default egress allowlist entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRule {
    /// Exact hostname or IP/CIDR (wildcards like `*` or `0.0.0.0/0` are rejected).
    pub host_or_cidr: String,
    /// Optional destination port (must be non-zero if specified).
    pub port: Option<u16>,
    /// Transport protocol.
    pub protocol: EgressProtocol,
}

/// Access mode for a bind mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountAccess {
    /// Read-only bind mount.
    ReadOnly,
    /// Read-write bind mount.
    ReadWrite,
}

/// A host-to-container bind mount specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountSpec {
    /// Absolute host path.
    pub source: String,
    /// Absolute container target path.
    pub target: String,
    /// Read-only or read-write access.
    pub access: MountAccess,
}

/// A bounded `tmpfs` mount inside the read-only rootfs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TmpfsMount {
    /// Absolute container target path (e.g. `/tmp`).
    pub target: String,
    /// Maximum size in bytes (must be non-zero).
    pub size_bytes: u64,
    /// Mount with `noexec`.
    pub noexec: bool,
    /// Mount with `nosuid`.
    pub nosuid: bool,
    /// Mount with `nodev`.
    pub nodev: bool,
}

/// CPU, memory, and PID limits for a sandboxed container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Hard memory limit in bytes (minimum 4 MiB).
    pub memory_bytes: u64,
    /// Optional total memory+swap limit in bytes. If `None`, swap is disabled (`memory_swap = memory_bytes`).
    pub memory_swap_bytes: Option<u64>,
    /// CPU quota in millicores (`1000` = 1.0 CPU).
    pub cpu_millicores: u64,
    /// Maximum number of processes/threads (`--pids-limit`).
    pub pids_limit: u32,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            memory_bytes: 512 * 1024 * 1024,
            memory_swap_bytes: None,
            cpu_millicores: 1000,
            pids_limit: 128,
        }
    }
}

/// Fail-closed runtime isolation profile for untrusted agent execution (`WP06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxProfile {
    /// Non-root UID inside the container.
    pub uid: u32,
    /// Non-root GID inside the container.
    pub gid: u32,
    /// Must be `false`.
    pub privileged: bool,
    /// Must be `true` (`--security-opt=no-new-privileges:true`).
    pub no_new_privileges: bool,
    /// Must be `true` (`--cap-drop=ALL`).
    pub drop_all_capabilities: bool,
    /// Must be `true` (`--read-only`).
    pub read_only_rootfs: bool,
    /// Must be `false`.
    pub host_network: bool,
    /// Network isolation mode (`NetworkMode::None` by default).
    pub network_mode: NetworkMode,
    /// Deny-by-default egress allowlist (empty by default).
    pub egress_allowlist: Vec<EgressRule>,
    /// Explicit bind mounts (empty by default).
    pub mounts: Vec<MountSpec>,
    /// Bounded `tmpfs` mounts (defaults to `/tmp` with 64 MiB, `noexec,nosuid,nodev`).
    pub tmpfs_mounts: Vec<TmpfsMount>,
    /// Additional host path prefixes blocked from mounting (e.g. custom vault directory).
    pub blocked_host_paths: Vec<String>,
    /// CPU, memory, and PID limits.
    pub limits: ResourceLimits,
    /// Non-secret environment variables passed to the sandbox.
    pub env: BTreeMap<String, String>,
    /// Additional environment variable keys blocked from injection.
    pub blocked_env_keys: Vec<String>,
}

impl Default for SandboxProfile {
    fn default() -> Self {
        Self {
            uid: 65_534,
            gid: 65_534,
            privileged: false,
            no_new_privileges: true,
            drop_all_capabilities: true,
            read_only_rootfs: true,
            host_network: false,
            network_mode: NetworkMode::None,
            egress_allowlist: Vec::new(),
            mounts: Vec::new(),
            tmpfs_mounts: vec![TmpfsMount {
                target: "/tmp".to_string(),
                size_bytes: 64 * 1024 * 1024,
                noexec: true,
                nosuid: true,
                nodev: true,
            }],
            blocked_host_paths: Vec::new(),
            limits: ResourceLimits::default(),
            env: BTreeMap::new(),
            blocked_env_keys: Vec::new(),
        }
    }
}

const MIN_MEMORY_BYTES: u64 = 4 * 1024 * 1024;

const BLOCKED_SOCKET_PREFIXES: &[&str] = &[
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/var/run/containerd",
    "/run/containerd",
    "/var/run/crio",
    "/run/crio",
    "/var/run/podman",
    "/run/podman",
    "/var/run/libvirt",
    "/run/libvirt",
    "/var/run/dbus",
    "/run/dbus",
];

const BLOCKED_VAULT_AND_CONTROL_PREFIXES: &[&str] = &[
    "/var/lib/dais",
    "/etc/dais",
    "/run/dais",
    "/vault",
    "/root",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/proc",
    "/sys",
    "/dev",
];

const BLOCKED_CREDENTIAL_COMPONENTS: &[&str] = &[
    ".dais",
    "dais-vault",
    "dais_vault",
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".azure",
];

const BLOCKED_ENV_PREFIXES: &[&str] = &[
    "DAIS_VAULT_",
    "DAIS_CONTROL_",
    "DAIS_MASTER_",
    "DAIS_SIGNING_",
    "DAIS_ADMIN_",
    "AWS_SECRET_",
    "AWS_SESSION_",
    "AWS_ACCESS_KEY",
];

const BLOCKED_ENV_EXACT: &[&str] = &[
    "DATABASE_URL",
    "PGPASSWORD",
    "POSTGRES_PASSWORD",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
];

const BLOCKED_ENV_SUBSTRINGS: &[&str] = &[
    "_SECRET",
    "_TOKEN",
    "_PASSWORD",
    "_PRIVATE_KEY",
    "_CREDENTIAL",
    "_API_KEY",
];

/// Validates a [`SandboxProfile`] using fail-closed security checks (`WP06`).
///
/// Rejects root UID/GID, privileged mode, disabled `no_new_privileges` or capability drops,
/// host networking, writable rootfs, zero/invalid resource limits, overly broad egress rules,
/// mounts touching host sockets/vault/control credentials, and credential-like env vars.
///
/// # Errors
/// Returns [`IsolationError`] describing the first violated security invariant.
pub fn validate_sandbox_profile(profile: &SandboxProfile) -> Result<(), IsolationError> {
    if profile.uid == 0 || profile.gid == 0 {
        return Err(IsolationError::RootUserNotAllowed {
            uid: profile.uid,
            gid: profile.gid,
        });
    }
    if profile.privileged {
        return Err(IsolationError::PrivilegedModeNotAllowed);
    }
    if !profile.no_new_privileges {
        return Err(IsolationError::PrivilegeEscalationAllowed);
    }
    if !profile.drop_all_capabilities {
        return Err(IsolationError::CapabilitiesNotDropped);
    }
    if profile.host_network || profile.network_mode == NetworkMode::Host {
        return Err(IsolationError::HostNetworkNotAllowed);
    }
    if !profile.read_only_rootfs {
        return Err(IsolationError::WritableRootfsNotAllowed);
    }

    validate_resource_limits(&profile.limits)?;
    validate_egress(profile.network_mode, &profile.egress_allowlist)?;
    validate_mounts(profile)?;
    validate_env(&profile.env, &profile.blocked_env_keys)?;

    Ok(())
}

fn validate_resource_limits(limits: &ResourceLimits) -> Result<(), IsolationError> {
    if limits.memory_bytes < MIN_MEMORY_BYTES {
        return Err(IsolationError::InvalidResourceLimit {
            field: "memory_bytes",
            reason: format!(
                "must be at least {MIN_MEMORY_BYTES} bytes (4 MiB), got {}",
                limits.memory_bytes
            ),
        });
    }
    if let Some(swap) = limits.memory_swap_bytes {
        if swap < limits.memory_bytes {
            return Err(IsolationError::InvalidResourceLimit {
                field: "memory_swap_bytes",
                reason: "must be greater than or equal to memory_bytes (or None to disable swap)"
                    .to_string(),
            });
        }
    }
    if limits.cpu_millicores == 0 {
        return Err(IsolationError::InvalidResourceLimit {
            field: "cpu_millicores",
            reason: "must be greater than 0 (e.g. 1000 for 1.0 CPU)".to_string(),
        });
    }
    if limits.pids_limit == 0 {
        return Err(IsolationError::InvalidResourceLimit {
            field: "pids_limit",
            reason: "must be greater than 0 (e.g. 128)".to_string(),
        });
    }
    Ok(())
}

fn validate_egress(mode: NetworkMode, allowlist: &[EgressRule]) -> Result<(), IsolationError> {
    if mode == NetworkMode::None && !allowlist.is_empty() {
        return Err(IsolationError::InvalidEgressEntry {
            entry: allowlist[0].host_or_cidr.clone(),
            reason: "egress_allowlist must be empty when network_mode is None".to_string(),
        });
    }

    for rule in allowlist {
        let host = rule.host_or_cidr.trim();
        if host.is_empty() {
            return Err(IsolationError::InvalidEgressEntry {
                entry: rule.host_or_cidr.clone(),
                reason: "host_or_cidr must not be empty".to_string(),
            });
        }
        if host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == ',')
        {
            return Err(IsolationError::InvalidEgressEntry {
                entry: rule.host_or_cidr.clone(),
                reason: "host_or_cidr must not contain whitespace, control characters, or commas"
                    .to_string(),
            });
        }
        let lower = host.to_ascii_lowercase();
        if lower.contains('*') || matches!(lower.as_str(), "0.0.0.0" | "0.0.0.0/0" | "::" | "::/0")
        {
            return Err(IsolationError::InvalidEgressEntry {
                entry: rule.host_or_cidr.clone(),
                reason: "wildcard or unrestricted CIDR egress is forbidden".to_string(),
            });
        }
        if is_blocked_egress_target(&lower) {
            return Err(IsolationError::InvalidEgressEntry {
                entry: rule.host_or_cidr.clone(),
                reason: "loopback and cloud metadata endpoints are forbidden in egress allowlist"
                    .to_string(),
            });
        }
        if rule.port == Some(0) {
            return Err(IsolationError::InvalidEgressEntry {
                entry: rule.host_or_cidr.clone(),
                reason: "port must be 1..=65535 when specified".to_string(),
            });
        }
    }

    Ok(())
}

fn is_blocked_egress_target(lower: &str) -> bool {
    lower == "localhost"
        || lower == "::1"
        || lower.starts_with("127.")
        || lower == "169.254.169.254"
        || lower.starts_with("169.254.")
        || lower == "fd00:ec2::254"
        || lower == "metadata.google.internal"
}

fn validate_mounts(profile: &SandboxProfile) -> Result<(), IsolationError> {
    let custom_blocked: Vec<String> = profile
        .blocked_host_paths
        .iter()
        .filter_map(|p| normalize_abs_path(p).ok())
        .collect();

    for mount in &profile.mounts {
        let norm_src = normalize_abs_path(&mount.source)?;
        let norm_dst = normalize_abs_path(&mount.target)?;
        check_path_not_blocked(&norm_src, &custom_blocked)?;
        check_path_not_blocked(&norm_dst, &custom_blocked)?;
    }

    for tmpfs in &profile.tmpfs_mounts {
        let norm_dst = normalize_abs_path(&tmpfs.target)?;
        check_path_not_blocked(&norm_dst, &custom_blocked)?;
        if tmpfs.size_bytes == 0 {
            return Err(IsolationError::InvalidResourceLimit {
                field: "tmpfs.size_bytes",
                reason: format!("tmpfs `{norm_dst}` must have a non-zero size_bytes limit"),
            });
        }
    }

    Ok(())
}

fn normalize_abs_path(raw: &str) -> Result<String, IsolationError> {
    if raw.is_empty() {
        return Err(IsolationError::InvalidMountPath {
            path: raw.to_string(),
            reason: "path must not be empty".to_string(),
        });
    }
    if raw
        .chars()
        .any(|c| c == '\0' || c.is_control() || matches!(c, ',' | '=' | ':'))
    {
        return Err(IsolationError::InvalidMountPath {
            path: raw.to_string(),
            reason: "path contains forbidden control or delimiter characters (',', '=', ':')"
                .to_string(),
        });
    }
    let slash_normalized = raw.replace('\\', "/");
    if !slash_normalized.starts_with('/') {
        return Err(IsolationError::InvalidMountPath {
            path: raw.to_string(),
            reason: "path must be absolute (start with '/')".to_string(),
        });
    }

    let mut segments: Vec<&str> = Vec::new();
    for seg in slash_normalized.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                return Err(IsolationError::InvalidMountPath {
                    path: raw.to_string(),
                    reason: "path traversal ('..') is not allowed in mount paths".to_string(),
                });
            }
            s => segments.push(s),
        }
    }

    if segments.is_empty() {
        return Err(IsolationError::BlockedMount {
            path: "/".to_string(),
            reason: "mounting filesystem root '/' is forbidden".to_string(),
        });
    }

    Ok(format!("/{}", segments.join("/")))
}

fn check_path_not_blocked(
    norm_path: &str,
    custom_blocked: &[String],
) -> Result<(), IsolationError> {
    let lower = norm_path.to_ascii_lowercase();

    if lower.ends_with(".sock") || lower.ends_with(".socket") {
        return Err(IsolationError::BlockedMount {
            path: norm_path.to_string(),
            reason: "host Unix socket files cannot be mounted into sandbox".to_string(),
        });
    }

    for prefix in BLOCKED_SOCKET_PREFIXES {
        if path_matches_prefix(&lower, prefix) {
            return Err(IsolationError::BlockedMount {
                path: norm_path.to_string(),
                reason: format!("host runtime/control socket path `{prefix}` is blocked"),
            });
        }
    }

    for prefix in BLOCKED_VAULT_AND_CONTROL_PREFIXES {
        if path_matches_prefix(&lower, prefix) {
            return Err(IsolationError::BlockedMount {
                path: norm_path.to_string(),
                reason: format!("vault, control, or sensitive host path `{prefix}` is blocked"),
            });
        }
    }

    for component in lower.split('/').filter(|s| !s.is_empty()) {
        if BLOCKED_CREDENTIAL_COMPONENTS.contains(&component) {
            return Err(IsolationError::BlockedMount {
                path: norm_path.to_string(),
                reason: format!(
                    "credential or vault directory component `{component}` cannot be mounted"
                ),
            });
        }
    }

    if lower.contains("/.config/gcloud") {
        return Err(IsolationError::BlockedMount {
            path: norm_path.to_string(),
            reason: "cloud credential directory `.config/gcloud` cannot be mounted".to_string(),
        });
    }

    for custom in custom_blocked {
        let custom_lower = custom.to_ascii_lowercase();
        if path_matches_prefix(&lower, &custom_lower) {
            return Err(IsolationError::BlockedMount {
                path: norm_path.to_string(),
                reason: format!("matches configured blocked_host_paths entry `{custom}`"),
            });
        }
    }

    Ok(())
}

fn path_matches_prefix(lower_path: &str, lower_prefix: &str) -> bool {
    lower_path == lower_prefix
        || lower_path
            .strip_prefix(lower_prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn validate_env(
    env: &BTreeMap<String, String>,
    custom_blocked: &[String],
) -> Result<(), IsolationError> {
    let custom_upper: Vec<String> = custom_blocked
        .iter()
        .map(|k| k.trim().to_ascii_uppercase())
        .filter(|k| !k.is_empty())
        .collect();

    for (key, val) in env {
        if key.is_empty()
            || key
                .chars()
                .any(|c| c == '=' || c.is_whitespace() || c.is_control())
        {
            return Err(IsolationError::BlockedEnvVar {
                name: key.clone(),
                reason: "environment variable name must be non-empty without '=', whitespace, or control chars".to_string(),
            });
        }
        if val.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
            return Err(IsolationError::BlockedEnvVar {
                name: key.clone(),
                reason: "environment variable value must not contain NUL or newline characters"
                    .to_string(),
            });
        }

        let upper = key.to_ascii_uppercase();
        if BLOCKED_ENV_EXACT.contains(&upper.as_str())
            || BLOCKED_ENV_PREFIXES.iter().any(|p| upper.starts_with(p))
            || BLOCKED_ENV_SUBSTRINGS.iter().any(|s| upper.contains(s))
            || custom_upper.iter().any(|c| &upper == c)
        {
            return Err(IsolationError::BlockedEnvVar {
                name: key.clone(),
                reason: "control, vault, or secret credentials must not be injected into sandbox"
                    .to_string(),
            });
        }
    }

    Ok(())
}

/// Validates `profile` and renders Docker `run` sandbox CLI flags (`WP06`).
///
/// Fails closed: if [`validate_sandbox_profile`] returns an error, no arguments are produced.
///
/// # Errors
/// Returns [`IsolationError`] if `profile` violates any isolation invariant.
pub fn render_docker_sandbox_args(profile: &SandboxProfile) -> Result<Vec<String>, IsolationError> {
    validate_sandbox_profile(profile)?;

    let mut args = vec![
        "--rm".to_string(),
        "--init".to_string(),
        "--read-only".to_string(),
        "--user".to_string(),
        format!("{}:{}", profile.uid, profile.gid),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges:true".to_string(),
    ];

    match profile.network_mode {
        NetworkMode::None => args.push("--network=none".to_string()),
        NetworkMode::RestrictedEgress => {
            args.push("--network=dais-restricted".to_string());
            let allowlist_spec: Vec<String> = profile
                .egress_allowlist
                .iter()
                .map(|r| match r.port {
                    Some(p) => format!("{}:{}:{p}", r.protocol.as_str(), r.host_or_cidr),
                    None => format!("{}:{}", r.protocol.as_str(), r.host_or_cidr),
                })
                .collect();
            args.push(format!(
                "--label=dais.egress.allowlist={}",
                allowlist_spec.join(",")
            ));
        }
        NetworkMode::Host => {
            // Unreachable because validate_sandbox_profile rejects NetworkMode::Host.
            return Err(IsolationError::HostNetworkNotAllowed);
        }
    }

    let swap_bytes = profile
        .limits
        .memory_swap_bytes
        .unwrap_or(profile.limits.memory_bytes);
    args.push(format!("--memory={}", profile.limits.memory_bytes));
    args.push(format!("--memory-swap={swap_bytes}"));
    args.push(format!(
        "--cpus={}.{:03}",
        profile.limits.cpu_millicores / 1000,
        profile.limits.cpu_millicores % 1000
    ));
    args.push(format!("--pids-limit={}", profile.limits.pids_limit));

    for tmpfs in &profile.tmpfs_mounts {
        let target = normalize_abs_path(&tmpfs.target)?;
        let mut opts = vec!["rw".to_string()];
        if tmpfs.noexec {
            opts.push("noexec".to_string());
        }
        if tmpfs.nosuid {
            opts.push("nosuid".to_string());
        }
        if tmpfs.nodev {
            opts.push("nodev".to_string());
        }
        opts.push(format!("size={}", tmpfs.size_bytes));
        args.push("--tmpfs".to_string());
        args.push(format!("{target}:{}", opts.join(",")));
    }

    for mount in &profile.mounts {
        let src = normalize_abs_path(&mount.source)?;
        let dst = normalize_abs_path(&mount.target)?;
        let ro_suffix = match mount.access {
            MountAccess::ReadOnly => ",readonly",
            MountAccess::ReadWrite => "",
        };
        args.push("--mount".to_string());
        args.push(format!("type=bind,source={src},target={dst}{ro_suffix}"));
    }

    for (k, v) in &profile.env {
        args.push("--env".to_string());
        args.push(format!("{k}={v}"));
    }

    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_profile_is_strict_and_renders_expected_docker_args() {
        let profile = SandboxProfile::default();
        assert!(validate_sandbox_profile(&profile).is_ok());

        let args = render_docker_sandbox_args(&profile).unwrap();
        assert!(args.contains(&"--read-only".to_string()));
        assert!(args.contains(&"--cap-drop=ALL".to_string()));
        assert!(args.contains(&"--security-opt=no-new-privileges:true".to_string()));
        assert!(args.contains(&"--network=none".to_string()));
        assert!(args.contains(&"--user".to_string()));
        assert!(args.contains(&"65534:65534".to_string()));
        assert!(args.contains(&"--memory=536870912".to_string()));
        assert!(args.contains(&"--memory-swap=536870912".to_string()));
        assert!(args.contains(&"--cpus=1.000".to_string()));
        assert!(args.contains(&"--pids-limit=128".to_string()));
        assert!(args.contains(&"/tmp:rw,noexec,nosuid,nodev,size=67108864".to_string()));
    }

    #[test]
    fn fails_closed_on_root_uid_or_gid() {
        let p1 = SandboxProfile {
            uid: 0,
            ..Default::default()
        };
        assert!(matches!(
            validate_sandbox_profile(&p1),
            Err(IsolationError::RootUserNotAllowed { uid: 0, .. })
        ));
        assert!(render_docker_sandbox_args(&p1).is_err());

        let p2 = SandboxProfile {
            gid: 0,
            ..Default::default()
        };
        assert!(matches!(
            validate_sandbox_profile(&p2),
            Err(IsolationError::RootUserNotAllowed { gid: 0, .. })
        ));
    }

    #[test]
    fn fails_closed_on_privileged_capabilities_and_writable_rootfs() {
        let p = SandboxProfile {
            privileged: true,
            ..Default::default()
        };
        assert_eq!(
            validate_sandbox_profile(&p),
            Err(IsolationError::PrivilegedModeNotAllowed)
        );

        let p2 = SandboxProfile {
            no_new_privileges: false,
            ..Default::default()
        };
        assert_eq!(
            validate_sandbox_profile(&p2),
            Err(IsolationError::PrivilegeEscalationAllowed)
        );

        let p3 = SandboxProfile {
            drop_all_capabilities: false,
            ..Default::default()
        };
        assert_eq!(
            validate_sandbox_profile(&p3),
            Err(IsolationError::CapabilitiesNotDropped)
        );

        let p4 = SandboxProfile {
            read_only_rootfs: false,
            ..Default::default()
        };
        assert_eq!(
            validate_sandbox_profile(&p4),
            Err(IsolationError::WritableRootfsNotAllowed)
        );
    }

    #[test]
    fn fails_closed_on_host_network_and_bad_egress_rules() {
        let p1 = SandboxProfile {
            host_network: true,
            ..Default::default()
        };
        assert_eq!(
            validate_sandbox_profile(&p1),
            Err(IsolationError::HostNetworkNotAllowed)
        );

        let p2 = SandboxProfile {
            network_mode: NetworkMode::Host,
            ..Default::default()
        };
        assert_eq!(
            validate_sandbox_profile(&p2),
            Err(IsolationError::HostNetworkNotAllowed)
        );

        let mut p3 = SandboxProfile::default();
        p3.egress_allowlist.push(EgressRule {
            host_or_cidr: "api.github.com".to_string(),
            port: Some(443),
            protocol: EgressProtocol::Tcp,
        });
        assert!(matches!(
            validate_sandbox_profile(&p3),
            Err(IsolationError::InvalidEgressEntry { .. })
        ));

        for bad in [
            "*",
            "*.example.com",
            "0.0.0.0/0",
            "::/0",
            "127.0.0.1",
            "169.254.169.254",
            "localhost",
        ] {
            let p = SandboxProfile {
                network_mode: NetworkMode::RestrictedEgress,
                egress_allowlist: vec![EgressRule {
                    host_or_cidr: bad.to_string(),
                    port: Some(443),
                    protocol: EgressProtocol::Tcp,
                }],
                ..Default::default()
            };
            assert!(
                matches!(
                    validate_sandbox_profile(&p),
                    Err(IsolationError::InvalidEgressEntry { .. })
                ),
                "expected {bad} to be rejected"
            );
        }

        let valid_egress = SandboxProfile {
            network_mode: NetworkMode::RestrictedEgress,
            egress_allowlist: vec![EgressRule {
                host_or_cidr: "registry.npmjs.org".to_string(),
                port: Some(443),
                protocol: EgressProtocol::Tcp,
            }],
            ..Default::default()
        };
        let args = render_docker_sandbox_args(&valid_egress).unwrap();
        assert!(args.contains(&"--network=dais-restricted".to_string()));
        assert!(
            args.contains(&"--label=dais.egress.allowlist=tcp:registry.npmjs.org:443".to_string())
        );
    }

    #[test]
    fn blocks_host_sockets_vault_and_credential_mounts() {
        let blocked_paths = [
            "/var/run/docker.sock",
            "/run/docker.sock",
            "/run/containerd/containerd.sock",
            "/tmp/custom.sock",
            "/var/lib/dais/vault",
            "/home/user/.dais/keys",
            "/home/user/.ssh",
            "/home/user/.aws",
            "/root",
            "/etc/shadow",
            "/proc",
            "/workspace/../etc/passwd",
        ];

        for bad in blocked_paths {
            let mut p = SandboxProfile::default();
            p.mounts.push(MountSpec {
                source: bad.to_string(),
                target: "/mnt/test".to_string(),
                access: MountAccess::ReadOnly,
            });
            assert!(
                validate_sandbox_profile(&p).is_err(),
                "expected mount `{bad}` to be rejected"
            );
        }

        let mut custom = SandboxProfile::default();
        custom
            .blocked_host_paths
            .push("/srv/secret-vault".to_string());
        custom.mounts.push(MountSpec {
            source: "/srv/secret-vault/data".to_string(),
            target: "/workspace/data".to_string(),
            access: MountAccess::ReadOnly,
        });
        assert!(matches!(
            validate_sandbox_profile(&custom),
            Err(IsolationError::BlockedMount { .. })
        ));
    }

    #[test]
    fn allows_safe_workspace_mount_and_renders_mount_flag() {
        let mut p = SandboxProfile::default();
        p.mounts.push(MountSpec {
            source: "/srv/workspaces/repo-1".to_string(),
            target: "/workspace".to_string(),
            access: MountAccess::ReadOnly,
        });
        let args = render_docker_sandbox_args(&p).unwrap();
        assert!(args.contains(
            &"type=bind,source=/srv/workspaces/repo-1,target=/workspace,readonly".to_string()
        ));
    }

    #[test]
    fn blocks_control_and_secret_env_vars_without_leaking_values() {
        let mut p = SandboxProfile::default();
        p.env.insert(
            "DAIS_VAULT_KEY".to_string(),
            "super-secret-value".to_string(),
        );
        let err = validate_sandbox_profile(&p).unwrap_err();
        assert!(matches!(err, IsolationError::BlockedEnvVar { .. }));
        assert!(!err.to_string().contains("super-secret-value"));

        let mut p2 = SandboxProfile::default();
        p2.env.insert(
            "AWS_SECRET_ACCESS_KEY".to_string(),
            "fake-secret".to_string(),
        );
        assert!(matches!(
            validate_sandbox_profile(&p2),
            Err(IsolationError::BlockedEnvVar { .. })
        ));

        let mut p3 = SandboxProfile::default();
        p3.env.insert("RUST_LOG".to_string(), "info".to_string());
        let args = render_docker_sandbox_args(&p3).unwrap();
        assert!(args.contains(&"RUST_LOG=info".to_string()));
    }

    #[test]
    fn rejects_invalid_resource_limits() {
        let mut p = SandboxProfile::default();
        p.limits.memory_bytes = 0;
        assert!(matches!(
            validate_sandbox_profile(&p),
            Err(IsolationError::InvalidResourceLimit {
                field: "memory_bytes",
                ..
            })
        ));

        let mut p2 = SandboxProfile::default();
        p2.limits.cpu_millicores = 0;
        assert!(matches!(
            validate_sandbox_profile(&p2),
            Err(IsolationError::InvalidResourceLimit {
                field: "cpu_millicores",
                ..
            })
        ));

        let mut p3 = SandboxProfile::default();
        p3.limits.pids_limit = 0;
        assert!(matches!(
            validate_sandbox_profile(&p3),
            Err(IsolationError::InvalidResourceLimit {
                field: "pids_limit",
                ..
            })
        ));
    }
}
