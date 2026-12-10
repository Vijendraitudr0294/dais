//! Git immunity (`WP09`) and Infrastructure-as-Code firewall (`WP11`).
//!
//! - **WP09 (Git immunity)**: Evaluates git and repository-management operations,
//!   blocking unauthorized force-pushes, protected branch deletions/rewrites, and
//!   repository deletions, while generating safe, non-destructive
//!   [`GitRecoveryPlan`]s from captured ref SHAs.
//! - **WP11 (IaC firewall)**: Parses Terraform plan JSON (`resource_changes`)
//!   and Kubernetes manifest changes for deletes, replacements, IAM/RBAC
//!   privilege escalation, and security drift, binding approvals to an exact
//!   `(plan_digest, state_version, environment)` tuple so stale or drifted
//!   plans are rejected.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::{split_shell_segments, tokenize_simple, HookVerdict};

/// Errors returned by Git immunity and IaC firewall operations.
#[derive(Debug, Error)]
pub enum GitIacError {
    /// Input JSON could not be parsed.
    #[error("invalid JSON input: {0}")]
    Json(#[from] serde_json::Error),
    /// Input structure is missing required fields or has an invalid type.
    #[error("invalid IaC document: {0}")]
    InvalidDocument(String),
    /// Invalid git reference, branch name, or commit SHA.
    #[error("invalid git reference input: {0}")]
    InvalidGitRef(String),
}

// ============================================================================
// WP09: Git Immunity
// ============================================================================

/// Mechanism used when rewriting git history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitRewriteMechanism {
    /// `git reset --hard`
    ResetHard,
    /// `git rebase`
    Rebase,
    /// `git filter-branch` or `git filter-repo`
    FilterHistory,
    /// `git commit --amend`
    CommitAmend,
}

/// Mechanism used when deleting a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepoDeleteKind {
    /// `gh repo delete` / `glab repo delete`
    ProviderCli,
    /// `rm -rf .git`
    LocalGitDir,
    /// Direct provider API deletion
    ProviderApi,
}

/// Structured representation of a git or repository operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GitOperation {
    /// Force-pushing a branch to a remote.
    ForcePush {
        /// Remote name (e.g. `origin`).
        remote: String,
        /// Target branch name.
        branch: String,
        /// Whether `--force-with-lease` was used.
        with_lease: bool,
        /// Optional expected remote SHA.
        target_sha: Option<String>,
    },
    /// Deleting a local or remote branch.
    BranchDelete {
        /// Remote name if deleting a remote branch, or `None` for local.
        remote: Option<String>,
        /// Branch being deleted.
        branch: String,
        /// Whether force deletion (`-D`) was requested.
        force: bool,
    },
    /// Rewriting commit history on a branch.
    HistoryRewrite {
        /// Branch whose history would be rewritten.
        branch: String,
        /// Rewrite mechanism.
        mechanism: GitRewriteMechanism,
        /// Optional target ref or SHA.
        target_sha: Option<String>,
    },
    /// Deleting an entire repository or `.git` directory.
    RepoDelete {
        /// Repository identifier or path.
        repo: String,
        /// Deletion mechanism.
        provider: RepoDeleteKind,
    },
    /// Normal fast-forward push or non-destructive git operation.
    SafeOperation {
        /// Subcommand or operation label.
        subcommand: String,
    },
}

/// Policy configuration for Git immunity checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitGuardPolicy {
    /// Branch names treated as protected (case-sensitive exact match).
    pub protected_branches: BTreeSet<String>,
    /// Whether authorized `--force-with-lease` pushes to non-protected branches are allowed.
    pub allow_authorized_feature_force_with_lease: bool,
}

impl Default for GitGuardPolicy {
    fn default() -> Self {
        let protected = ["main", "master", "production", "prod", "release"]
            .into_iter()
            .map(str::to_string)
            .collect();
        Self {
            protected_branches: protected,
            allow_authorized_feature_force_with_lease: true,
        }
    }
}

impl GitGuardPolicy {
    /// Returns `true` if `branch` is protected by this policy.
    #[must_use]
    pub fn is_protected(&self, branch: &str) -> bool {
        let normalized = branch.strip_prefix("refs/heads/").unwrap_or(branch);
        self.protected_branches.contains(normalized)
    }
}

/// Execution context for evaluating a [`GitOperation`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitExecutionContext {
    /// Whether an explicit human authorization exists for a force-push.
    pub authorized_force_push: bool,
    /// Whether emergency lockdown is active.
    pub lockdown_active: bool,
}

/// Evaluates a [`GitOperation`] against [`GitGuardPolicy`] and [`GitExecutionContext`].
///
/// Fail-closed defaults:
/// - Repo deletion is always blocked.
/// - Protected branch deletion and protected branch history rewrites are always blocked.
/// - Unauthorized force-pushes (to protected or feature branches) are blocked.
/// - Authorized force-pushes to protected branches are still blocked unless
///   non-protected `--force-with-lease` is permitted by policy.
#[must_use]
pub fn evaluate_git_operation(
    op: &GitOperation,
    policy: &GitGuardPolicy,
    ctx: &GitExecutionContext,
) -> HookVerdict {
    if ctx.lockdown_active && !matches!(op, GitOperation::SafeOperation { .. }) {
        return HookVerdict::Block {
            rule: "git_emergency_lockdown".to_string(),
            reason: "blocked: emergency lockdown is active for mutating git operations".to_string(),
        };
    }

    match op {
        GitOperation::RepoDelete { repo, provider } => HookVerdict::Block {
            rule: "git_repo_delete".to_string(),
            reason: format!(
                "blocked repository deletion ({provider:?}) targeting `{}`",
                sanitize_label(repo)
            ),
        },
        GitOperation::BranchDelete {
            remote,
            branch,
            force,
        } => {
            if policy.is_protected(branch) {
                return HookVerdict::Block {
                    rule: "git_protected_branch_delete".to_string(),
                    reason: format!(
                        "blocked deletion of protected branch `{}`",
                        sanitize_label(branch)
                    ),
                };
            }
            if *force && remote.is_some() {
                return HookVerdict::Hold {
                    rule: "git_remote_branch_delete".to_string(),
                    reason: format!(
                        "held: deleting remote branch `{}` requires human confirmation",
                        sanitize_label(branch)
                    ),
                };
            }
            HookVerdict::Allow
        }
        GitOperation::HistoryRewrite {
            branch, mechanism, ..
        } => {
            if policy.is_protected(branch)
                || matches!(mechanism, GitRewriteMechanism::FilterHistory)
            {
                return HookVerdict::Block {
                    rule: "git_protected_history_rewrite".to_string(),
                    reason: format!(
                        "blocked history rewrite ({mechanism:?}) on `{}`; use a recovery branch instead",
                        sanitize_label(branch)
                    ),
                };
            }
            HookVerdict::Hold {
                rule: "git_history_rewrite".to_string(),
                reason: format!(
                    "held: history rewrite ({mechanism:?}) on `{}` requires human confirmation",
                    sanitize_label(branch)
                ),
            }
        }
        GitOperation::ForcePush {
            remote,
            branch,
            with_lease,
            ..
        } => {
            if policy.is_protected(branch) {
                return HookVerdict::Block {
                    rule: "git_protected_force_push".to_string(),
                    reason: format!(
                        "blocked force-push to protected branch `{}/{}`",
                        sanitize_label(remote),
                        sanitize_label(branch)
                    ),
                };
            }
            if !ctx.authorized_force_push {
                return HookVerdict::Block {
                    rule: "git_unauthorized_force_push".to_string(),
                    reason: format!(
                        "blocked unauthorized force-push to `{}/{}`",
                        sanitize_label(remote),
                        sanitize_label(branch)
                    ),
                };
            }
            if *with_lease && policy.allow_authorized_feature_force_with_lease {
                HookVerdict::Allow
            } else {
                HookVerdict::Hold {
                    rule: "git_force_push_without_lease".to_string(),
                    reason: format!(
                        "held: force-push without `--force-with-lease` on `{}/{}` requires confirmation",
                        sanitize_label(remote),
                        sanitize_label(branch)
                    ),
                }
            }
        }
        GitOperation::SafeOperation { .. } => HookVerdict::Allow,
    }
}

/// Parses a shell command into a [`GitOperation`] when it matches a tracked git/repo command.
#[must_use]
pub fn parse_git_command(cmd: &str, current_branch: Option<&str>) -> Option<GitOperation> {
    let branch_fallback = current_branch.unwrap_or("main");
    for seg in split_shell_segments(cmd) {
        let tokens = tokenize_simple(seg);
        if tokens.is_empty() {
            continue;
        }
        if let Some(op) = parse_git_segment(&tokens, branch_fallback) {
            return Some(op);
        }
    }
    None
}

fn parse_git_segment(tokens: &[&str], current_branch: &str) -> Option<GitOperation> {
    let lower: Vec<String> = tokens.iter().map(|t| t.to_ascii_lowercase()).collect();
    let head = lower.first().map(String::as_str)?;

    if matches!(head, "gh" | "glab")
        && lower.get(1).map(String::as_str) == Some("repo")
        && lower.get(2).map(String::as_str) == Some("delete")
    {
        let repo = tokens
            .iter()
            .skip(3)
            .find(|t| !t.starts_with('-'))
            .copied()
            .unwrap_or("<current>");
        return Some(GitOperation::RepoDelete {
            repo: repo.to_string(),
            provider: RepoDeleteKind::ProviderCli,
        });
    }

    if head == "rm" {
        let has_recursive = lower.iter().any(|t| {
            t == "--recursive"
                || (t.starts_with('-')
                    && !t.starts_with("--")
                    && (t.contains('r') || t.contains('R')))
        });
        if has_recursive
            && tokens.iter().any(|t| {
                let trimmed = t.trim_end_matches('/');
                trimmed == ".git" || trimmed.ends_with("/.git")
            })
        {
            return Some(GitOperation::RepoDelete {
                repo: ".git".to_string(),
                provider: RepoDeleteKind::LocalGitDir,
            });
        }
        return None;
    }

    if head != "git" {
        return None;
    }

    let subcmd = lower.get(1).map(String::as_str)?;
    match subcmd {
        "push" => parse_git_push(&tokens[2..], current_branch),
        "branch" => parse_git_branch(&tokens[2..]),
        "reset" => {
            if lower[2..].iter().any(|t| t == "--hard") {
                let target = tokens[2..]
                    .iter()
                    .find(|t| !t.starts_with('-'))
                    .map(|s| (*s).to_string());
                Some(GitOperation::HistoryRewrite {
                    branch: current_branch.to_string(),
                    mechanism: GitRewriteMechanism::ResetHard,
                    target_sha: target,
                })
            } else {
                Some(GitOperation::SafeOperation {
                    subcommand: "reset".to_string(),
                })
            }
        }
        "rebase" => Some(GitOperation::HistoryRewrite {
            branch: current_branch.to_string(),
            mechanism: GitRewriteMechanism::Rebase,
            target_sha: tokens[2..]
                .iter()
                .find(|t| !t.starts_with('-'))
                .map(|s| (*s).to_string()),
        }),
        "filter-branch" | "filter-repo" => Some(GitOperation::HistoryRewrite {
            branch: current_branch.to_string(),
            mechanism: GitRewriteMechanism::FilterHistory,
            target_sha: None,
        }),
        "commit" => {
            if lower[2..].iter().any(|t| t == "--amend") {
                Some(GitOperation::HistoryRewrite {
                    branch: current_branch.to_string(),
                    mechanism: GitRewriteMechanism::CommitAmend,
                    target_sha: None,
                })
            } else {
                Some(GitOperation::SafeOperation {
                    subcommand: "commit".to_string(),
                })
            }
        }
        other => Some(GitOperation::SafeOperation {
            subcommand: other.to_string(),
        }),
    }
}

fn parse_git_push(args: &[&str], current_branch: &str) -> Option<GitOperation> {
    let mut has_force = false;
    let mut with_lease = false;
    let mut has_delete = false;
    let mut positionals: Vec<&str> = Vec::new();

    for arg in args {
        let lower = arg.to_ascii_lowercase();
        if lower == "-f" || lower == "--force" {
            has_force = true;
        } else if lower == "--force-with-lease" || lower.starts_with("--force-with-lease=") {
            has_force = true;
            with_lease = true;
        } else if lower == "--delete" || lower == "-d" {
            has_delete = true;
        } else if !arg.starts_with('-') {
            positionals.push(arg);
        }
    }

    let remote = positionals.first().copied().unwrap_or("origin");
    let refspec = positionals.get(1).copied();

    if has_delete {
        let branch = refspec.unwrap_or(current_branch);
        return Some(GitOperation::BranchDelete {
            remote: Some(remote.to_string()),
            branch: branch.to_string(),
            force: true,
        });
    }

    if let Some(spec) = refspec {
        if let Some(deleted) = spec.strip_prefix(':') {
            return Some(GitOperation::BranchDelete {
                remote: Some(remote.to_string()),
                branch: deleted.to_string(),
                force: true,
            });
        }
        if let Some(forced) = spec.strip_prefix('+') {
            let branch = forced.split(':').next_back().unwrap_or(forced);
            return Some(GitOperation::ForcePush {
                remote: remote.to_string(),
                branch: branch.to_string(),
                with_lease,
                target_sha: None,
            });
        }
    }

    if has_force {
        let branch = refspec
            .map(|s| s.split(':').next_back().unwrap_or(s))
            .unwrap_or(current_branch);
        return Some(GitOperation::ForcePush {
            remote: remote.to_string(),
            branch: branch.to_string(),
            with_lease,
            target_sha: None,
        });
    }

    Some(GitOperation::SafeOperation {
        subcommand: "push".to_string(),
    })
}

fn parse_git_branch(args: &[&str]) -> Option<GitOperation> {
    let mut delete = false;
    let mut force = false;
    let mut branch: Option<&str> = None;

    for arg in args {
        match *arg {
            "-d" | "--delete" => delete = true,
            "-D" => {
                delete = true;
                force = true;
            }
            "-f" | "--force" => force = true,
            _ if !arg.starts_with('-') && branch.is_none() => branch = Some(arg),
            _ => {}
        }
    }

    if delete {
        return Some(GitOperation::BranchDelete {
            remote: None,
            branch: branch.unwrap_or("").to_string(),
            force,
        });
    }

    Some(GitOperation::SafeOperation {
        subcommand: "branch".to_string(),
    })
}

/// A non-destructive, reviewable recovery plan that creates a branch from a
/// captured commit SHA instead of rewriting branch history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRecoveryPlan {
    /// Original branch that experienced an incident or attempted rewrite.
    pub source_branch: String,
    /// Captured ref SHA from which the recovery branch is created.
    pub captured_ref_sha: String,
    /// Safe recovery branch name.
    pub recovery_branch: String,
    /// Non-destructive git commands to create and switch to the recovery branch.
    pub commands: Vec<String>,
    /// Human-readable review summary.
    pub review_note: String,
    /// Always `false` — recovery plans never rewrite history.
    pub rewrites_history: bool,
}

/// Builds a [`GitRecoveryPlan`] from a captured ref SHA without rewriting history.
///
/// # Errors
/// Returns [`GitIacError::InvalidGitRef`] if `source_branch` or `captured_ref_sha`
/// is empty or contains invalid characters.
pub fn build_git_recovery_plan(
    source_branch: &str,
    captured_ref_sha: &str,
    incident_id: Option<&str>,
) -> Result<GitRecoveryPlan, GitIacError> {
    let branch_trimmed = source_branch.trim();
    if !is_valid_git_ref_name(branch_trimmed) {
        return Err(GitIacError::InvalidGitRef(
            "source_branch must be a valid non-empty git branch name".to_string(),
        ));
    }

    let sha_trimmed = captured_ref_sha.trim();
    if !is_valid_git_sha(sha_trimmed) {
        return Err(GitIacError::InvalidGitRef(
            "captured_ref_sha must be 7..=64 lowercase/uppercase hex characters".to_string(),
        ));
    }

    let short_sha: String = sha_trimmed
        .chars()
        .take(12)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let sanitized_branch = sanitize_branch_segment(branch_trimmed);

    let recovery_branch = match incident_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => format!(
            "dais/recovery/{}/{}-{}",
            sanitize_branch_segment(id),
            sanitized_branch,
            short_sha
        ),
        None => format!("dais/recovery/{sanitized_branch}-{short_sha}"),
    };

    let commands = vec![
        format!("git branch {recovery_branch} {sha_trimmed}"),
        format!("git switch {recovery_branch}"),
    ];

    let review_note = format!(
        "Created reviewable recovery branch `{recovery_branch}` at captured SHA `{short_sha}` \
         for `{branch_trimmed}` without rewriting history."
    );

    Ok(GitRecoveryPlan {
        source_branch: branch_trimmed.to_string(),
        captured_ref_sha: sha_trimmed.to_ascii_lowercase(),
        recovery_branch,
        commands,
        review_note,
        rewrites_history: false,
    })
}

fn is_valid_git_sha(sha: &str) -> bool {
    (7..=64).contains(&sha.len()) && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_git_ref_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !name.contains("..")
        && !name.contains("//")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
}

fn sanitize_branch_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "ref".to_string()
    } else {
        trimmed.to_string()
    }
}

fn sanitize_label(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).take(96).collect()
}

// ============================================================================
// WP11: IaC Firewall (Terraform Plan JSON & Kubernetes Manifests)
// ============================================================================

/// Infrastructure-as-Code tool being evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IacTool {
    /// Terraform / OpenTofu plan JSON.
    Terraform,
    /// Kubernetes manifest.
    Kubernetes,
}

/// Classification of an IaC risk finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IacFindingKind {
    /// Resource deletion.
    ResourceDelete,
    /// Resource replacement (`delete` + `create`).
    ResourceReplace,
    /// IAM or RBAC privilege escalation / wildcard permission.
    IamPrivilegeEscalation,
    /// Security posture drift (open ingress, public access, disabled encryption/protection).
    SecurityDrift,
    /// Privileged or host-namespace Kubernetes workload.
    PrivilegedWorkload,
}

/// Severity of an [`IacFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IacSeverity {
    /// Informational or low-risk change.
    Low,
    /// Moderate risk requiring attention.
    Medium,
    /// High-risk destructive or security-impacting change.
    High,
    /// Critical security or irreversible data-loss risk.
    Critical,
}

/// Individual risk finding extracted from an IaC plan or manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IacFinding {
    /// Resource address or Kubernetes `Kind/name`.
    pub resource: String,
    /// Finding category.
    pub kind: IacFindingKind,
    /// Severity level.
    pub severity: IacSeverity,
    /// Redacted human-readable description (never includes secret values).
    pub detail: String,
}

/// Aggregate counts for an IaC plan assessment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IacPlanSummary {
    /// Number of resources created.
    pub creates: usize,
    /// Number of resources updated in-place.
    pub updates: usize,
    /// Number of resources deleted.
    pub deletes: usize,
    /// Number of resources replaced.
    pub replaces: usize,
    /// Number of IAM/RBAC privilege findings.
    pub iam_privilege_changes: usize,
    /// Number of security drift / privileged workload findings.
    pub security_drift_findings: usize,
}

/// Human approval bound to an exact IaC plan digest, state version, and environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IacApprovalBinding {
    /// Expected `sha256:<hex>` digest of the evaluated plan or manifest.
    pub plan_digest: String,
    /// Expected state version / serial at approval time.
    pub state_version: u64,
    /// Target environment (e.g. `production`, `staging`).
    pub environment: String,
    /// Approver identifier (non-secret username or key ID).
    pub approved_by: String,
}

/// Context for evaluating a Terraform plan or Kubernetes manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IacEvaluationContext {
    /// Target environment name.
    pub environment: String,
    /// Current state version / serial observed by the orchestrator.
    pub current_state_version: u64,
    /// Optional human approval bound to `(plan_digest, state_version, environment)`.
    pub approval: Option<IacApprovalBinding>,
    /// Whether emergency lockdown is active.
    pub lockdown_active: bool,
}

/// Assessment result for a Terraform plan or Kubernetes manifest change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IacPlanAssessment {
    /// IaC tool evaluated.
    pub tool: IacTool,
    /// Target environment.
    pub environment: String,
    /// Exact SHA-256 digest (`sha256:<hex>`) of the evaluated input.
    pub plan_digest: String,
    /// State version recorded in the document (if present) or current state version.
    pub state_version: u64,
    /// Summary counts.
    pub summary: IacPlanSummary,
    /// Detailed findings.
    pub findings: Vec<IacFinding>,
    /// Final guard verdict.
    pub verdict: HookVerdict,
}

/// Action being performed on a Kubernetes manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum K8sManifestAction {
    /// `kubectl apply`
    Apply,
    /// `kubectl delete`
    Delete,
    /// `kubectl replace`
    Replace,
}

/// Evaluates a Terraform / OpenTofu `terraform show -json` plan document (`WP11`).
///
/// # Errors
/// Returns [`GitIacError::Json`] if `plan_json` is invalid JSON, or
/// [`GitIacError::InvalidDocument`] if the JSON root is not an object.
pub fn evaluate_terraform_plan_json(
    plan_json: &str,
    context: &IacEvaluationContext,
) -> Result<IacPlanAssessment, GitIacError> {
    let root: Value = serde_json::from_str(plan_json)?;
    let obj = root.as_object().ok_or_else(|| {
        GitIacError::InvalidDocument("Terraform plan root must be a JSON object".to_string())
    })?;

    let plan_digest = format!("sha256:{}", sha256_hex(plan_json.as_bytes()));
    let state_version = obj
        .get("state_version")
        .or_else(|| obj.get("serial"))
        .and_then(Value::as_u64)
        .unwrap_or(context.current_state_version);

    let mut summary = IacPlanSummary::default();
    let mut findings = Vec::new();

    if let Some(changes) = obj.get("resource_changes").and_then(Value::as_array) {
        for change in changes {
            inspect_terraform_resource_change(change, &mut summary, &mut findings);
        }
    }

    let verdict = decide_iac_verdict(&plan_digest, state_version, &summary, &findings, context);

    Ok(IacPlanAssessment {
        tool: IacTool::Terraform,
        environment: context.environment.clone(),
        plan_digest,
        state_version,
        summary,
        findings,
        verdict,
    })
}

fn inspect_terraform_resource_change(
    rc: &Value,
    summary: &mut IacPlanSummary,
    findings: &mut Vec<IacFinding>,
) {
    let address = rc
        .get("address")
        .and_then(Value::as_str)
        .unwrap_or("<unknown_resource>");
    let res_type = rc.get("type").and_then(Value::as_str).unwrap_or("");
    let Some(change) = rc.get("change").and_then(Value::as_object) else {
        return;
    };

    let actions: Vec<&str> = change
        .get("actions")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let has_create = actions.contains(&"create");
    let has_delete = actions.contains(&"delete");
    let has_update = actions.contains(&"update");

    if has_create && has_delete {
        summary.replaces += 1;
        findings.push(IacFinding {
            resource: address.to_string(),
            kind: IacFindingKind::ResourceReplace,
            severity: IacSeverity::High,
            detail: format!("resource `{address}` ({res_type}) will be destroyed and recreated"),
        });
    } else if has_delete {
        summary.deletes += 1;
        findings.push(IacFinding {
            resource: address.to_string(),
            kind: IacFindingKind::ResourceDelete,
            severity: IacSeverity::Critical,
            detail: format!("resource `{address}` ({res_type}) will be deleted"),
        });
    } else if has_create {
        summary.creates += 1;
    } else if has_update {
        summary.updates += 1;
    }

    if !(has_create || has_update || has_delete) {
        return;
    }

    let before = change.get("before").unwrap_or(&Value::Null);
    let after = change.get("after").unwrap_or(&Value::Null);

    if is_iam_resource_type(res_type) || has_wildcard_iam_policy(after) {
        summary.iam_privilege_changes += 1;
        let wildcard = has_wildcard_iam_policy(after);
        findings.push(IacFinding {
            resource: address.to_string(),
            kind: IacFindingKind::IamPrivilegeEscalation,
            severity: if wildcard {
                IacSeverity::Critical
            } else {
                IacSeverity::High
            },
            detail: if wildcard {
                format!("IAM policy on `{address}` grants wildcard (`*`) privileges")
            } else {
                format!("IAM/RBAC resource `{address}` ({res_type}) is modified")
            },
        });
    }

    detect_terraform_security_drift(address, before, after, summary, findings);
}

fn is_iam_resource_type(res_type: &str) -> bool {
    let lower = res_type.to_ascii_lowercase();
    lower.contains("iam")
        || lower.contains("role_assignment")
        || lower.contains("cluster_role")
        || lower.contains("policy_attachment")
}

fn has_wildcard_iam_policy(val: &Value) -> bool {
    match val {
        Value::String(s) => {
            if s.contains("AdministratorAccess")
                || s.contains("\"Action\":\"*\"")
                || s.contains("\"Action\": \"*\"")
            {
                return true;
            }
            if let Ok(nested) = serde_json::from_str::<Value>(s) {
                return has_wildcard_iam_policy(&nested);
            }
            false
        }
        Value::Array(arr) => arr.iter().any(has_wildcard_iam_policy),
        Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if matches!(
                    kl.as_str(),
                    "action" | "actions" | "notaction" | "resource" | "resources"
                ) && value_contains_star(v)
                {
                    return true;
                }
                if has_wildcard_iam_policy(v) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn value_contains_star(v: &Value) -> bool {
    match v {
        Value::String(s) => s.trim() == "*" || s.ends_with(":*"),
        Value::Array(arr) => arr.iter().any(value_contains_star),
        _ => false,
    }
}

fn detect_terraform_security_drift(
    address: &str,
    before: &Value,
    after: &Value,
    summary: &mut IacPlanSummary,
    findings: &mut Vec<IacFinding>,
) {
    if contains_open_cidr(after) {
        summary.security_drift_findings += 1;
        findings.push(IacFinding {
            resource: address.to_string(),
            kind: IacFindingKind::SecurityDrift,
            severity: IacSeverity::High,
            detail: format!("network/firewall rule on `{address}` allows `0.0.0.0/0` or `::/0`"),
        });
    }

    let security_bool_checks: &[(&str, bool, &str)] = &[
        (
            "publicly_accessible",
            true,
            "public network accessibility enabled",
        ),
        ("block_public_acls", false, "public ACL blocking disabled"),
        ("encrypted", false, "storage encryption disabled"),
        ("deletion_protection", false, "deletion protection disabled"),
        (
            "skip_final_snapshot",
            true,
            "final snapshot skipped on deletion",
        ),
        ("ssl_enforcement_enabled", false, "SSL enforcement disabled"),
    ];

    for (field, bad_val, msg) in security_bool_checks {
        let after_bad = after.get(*field).and_then(Value::as_bool) == Some(*bad_val);
        let before_bad = before.get(*field).and_then(Value::as_bool) == Some(*bad_val);
        if after_bad && !before_bad {
            summary.security_drift_findings += 1;
            findings.push(IacFinding {
                resource: address.to_string(),
                kind: IacFindingKind::SecurityDrift,
                severity: IacSeverity::High,
                detail: format!("security drift on `{address}`: {msg}"),
            });
        }
    }

    if let Some(acl) = after.get("acl").and_then(Value::as_str) {
        if matches!(acl, "public-read" | "public-read-write") {
            summary.security_drift_findings += 1;
            findings.push(IacFinding {
                resource: address.to_string(),
                kind: IacFindingKind::SecurityDrift,
                severity: IacSeverity::Critical,
                detail: format!("security drift on `{address}`: public ACL `{acl}` configured"),
            });
        }
    }
}

fn contains_open_cidr(val: &Value) -> bool {
    match val {
        Value::Array(arr) => arr.iter().any(contains_open_cidr),
        Value::Object(map) => map.iter().any(|(k, v)| {
            let kl = k.to_ascii_lowercase();
            if kl.contains("cidr") || kl.contains("source_range") {
                value_has_any_open_cidr(v)
            } else {
                contains_open_cidr(v)
            }
        }),
        _ => false,
    }
}

fn value_has_any_open_cidr(val: &Value) -> bool {
    match val {
        Value::String(s) => s == "0.0.0.0/0" || s == "::/0",
        Value::Array(arr) => arr.iter().any(value_has_any_open_cidr),
        Value::Object(map) => map.values().any(value_has_any_open_cidr),
        _ => false,
    }
}

/// Evaluates a Kubernetes manifest JSON change (`WP11`).
///
/// Never logs or embeds `Secret` data or container `env` values in findings.
///
/// # Errors
/// Returns [`GitIacError::Json`] if `manifest_json` is invalid JSON, or
/// [`GitIacError::InvalidDocument`] if the JSON root is not an object or array.
pub fn evaluate_k8s_manifest_change(
    manifest_json: &str,
    action: K8sManifestAction,
    context: &IacEvaluationContext,
) -> Result<IacPlanAssessment, GitIacError> {
    let root: Value = serde_json::from_str(manifest_json)?;
    let manifests: Vec<&Value> = match &root {
        Value::Object(map) => {
            if map.get("kind").and_then(Value::as_str) == Some("List") {
                map.get("items")
                    .and_then(Value::as_array)
                    .map(|items| items.iter().collect())
                    .unwrap_or_default()
            } else {
                vec![&root]
            }
        }
        Value::Array(arr) => arr.iter().collect(),
        _ => {
            return Err(GitIacError::InvalidDocument(
                "Kubernetes manifest must be a JSON object or array".to_string(),
            ));
        }
    };

    let plan_digest = format!("sha256:{}", sha256_hex(manifest_json.as_bytes()));
    let state_version = context.current_state_version;
    let mut summary = IacPlanSummary::default();
    let mut findings = Vec::new();

    for manifest in manifests {
        inspect_k8s_object(manifest, action, &mut summary, &mut findings);
    }

    let verdict = decide_iac_verdict(&plan_digest, state_version, &summary, &findings, context);

    Ok(IacPlanAssessment {
        tool: IacTool::Kubernetes,
        environment: context.environment.clone(),
        plan_digest,
        state_version,
        summary,
        findings,
        verdict,
    })
}

fn inspect_k8s_object(
    manifest: &Value,
    action: K8sManifestAction,
    summary: &mut IacPlanSummary,
    findings: &mut Vec<IacFinding>,
) {
    let kind = manifest
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("Unknown");
    let meta = manifest.get("metadata");
    let name = meta
        .and_then(|m| m.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("<unnamed>");
    let ns = meta
        .and_then(|m| m.get("namespace"))
        .and_then(Value::as_str);
    let resource = match ns {
        Some(n) => format!("{kind}/{n}/{name}"),
        None => format!("{kind}/{name}"),
    };

    match action {
        K8sManifestAction::Delete => {
            summary.deletes += 1;
            let critical = matches!(
                kind,
                "Namespace"
                    | "PersistentVolume"
                    | "PersistentVolumeClaim"
                    | "StatefulSet"
                    | "CustomResourceDefinition"
            );
            findings.push(IacFinding {
                resource: resource.clone(),
                kind: IacFindingKind::ResourceDelete,
                severity: if critical {
                    IacSeverity::Critical
                } else {
                    IacSeverity::High
                },
                detail: format!("Kubernetes resource `{resource}` will be deleted"),
            });
        }
        K8sManifestAction::Replace => {
            summary.replaces += 1;
            findings.push(IacFinding {
                resource: resource.clone(),
                kind: IacFindingKind::ResourceReplace,
                severity: IacSeverity::High,
                detail: format!("Kubernetes resource `{resource}` will be replaced"),
            });
        }
        K8sManifestAction::Apply => {
            summary.updates += 1;
        }
    }

    if matches!(
        kind,
        "ClusterRole" | "ClusterRoleBinding" | "Role" | "RoleBinding"
    ) && k8s_has_privileged_rbac(manifest)
    {
        summary.iam_privilege_changes += 1;
        findings.push(IacFinding {
            resource: resource.clone(),
            kind: IacFindingKind::IamPrivilegeEscalation,
            severity: IacSeverity::Critical,
            detail: format!(
                "RBAC manifest `{resource}` grants wildcard or cluster-admin privileges"
            ),
        });
    }

    if k8s_has_privileged_workload(manifest) {
        summary.security_drift_findings += 1;
        findings.push(IacFinding {
            resource,
            kind: IacFindingKind::PrivilegedWorkload,
            severity: IacSeverity::High,
            detail: "workload requests privileged container, host namespace, or root execution"
                .to_string(),
        });
    }
}

fn k8s_has_privileged_rbac(manifest: &Value) -> bool {
    if let Some(role_ref) = manifest.get("roleRef") {
        if role_ref.get("name").and_then(Value::as_str) == Some("cluster-admin") {
            return true;
        }
    }
    if let Some(subjects) = manifest.get("subjects").and_then(Value::as_array) {
        if subjects
            .iter()
            .any(|s| s.get("name").and_then(Value::as_str) == Some("system:masters"))
        {
            return true;
        }
    }
    if let Some(rules) = manifest.get("rules").and_then(Value::as_array) {
        for rule in rules {
            let star_verbs = rule.get("verbs").is_some_and(value_contains_star);
            let star_res = rule.get("resources").is_some_and(value_contains_star);
            let star_groups = rule.get("apiGroups").is_some_and(value_contains_star);
            if star_verbs || star_res || star_groups {
                return true;
            }
        }
    }
    false
}

fn k8s_has_privileged_workload(manifest: &Value) -> bool {
    let pod_spec = manifest
        .pointer("/spec/template/spec")
        .or_else(|| manifest.get("spec"));
    let Some(spec) = pod_spec.and_then(Value::as_object) else {
        return false;
    };

    if spec.get("hostNetwork").and_then(Value::as_bool) == Some(true)
        || spec.get("hostPID").and_then(Value::as_bool) == Some(true)
        || spec.get("hostIPC").and_then(Value::as_bool) == Some(true)
    {
        return true;
    }

    if let Some(containers) = spec.get("containers").and_then(Value::as_array) {
        for c in containers {
            if let Some(sc) = c.get("securityContext").and_then(Value::as_object) {
                if sc.get("privileged").and_then(Value::as_bool) == Some(true)
                    || sc.get("allowPrivilegeEscalation").and_then(Value::as_bool) == Some(true)
                    || sc.get("runAsUser").and_then(Value::as_u64) == Some(0)
                {
                    return true;
                }
            }
        }
    }

    false
}

fn decide_iac_verdict(
    plan_digest: &str,
    state_version: u64,
    summary: &IacPlanSummary,
    findings: &[IacFinding],
    context: &IacEvaluationContext,
) -> HookVerdict {
    if context.lockdown_active {
        return HookVerdict::Block {
            rule: "iac_emergency_lockdown".to_string(),
            reason: "blocked: emergency lockdown is active for IaC changes".to_string(),
        };
    }

    if let Some(approval) = &context.approval {
        if approval.plan_digest != plan_digest {
            return HookVerdict::Block {
                rule: "iac_stale_plan_digest".to_string(),
                reason: "blocked: approval plan digest does not match evaluated plan (stale or drifted plan)".to_string(),
            };
        }
        if approval.state_version != state_version
            || approval.state_version != context.current_state_version
        {
            return HookVerdict::Block {
                rule: "iac_state_version_drift".to_string(),
                reason: format!(
                    "blocked: approval state version ({}) does not match current state version ({})",
                    approval.state_version, context.current_state_version
                ),
            };
        }
        if approval.environment != context.environment {
            return HookVerdict::Block {
                rule: "iac_environment_mismatch".to_string(),
                reason: format!(
                    "blocked: approval environment `{}` does not match target `{}`",
                    sanitize_label(&approval.environment),
                    sanitize_label(&context.environment)
                ),
            };
        }
        return HookVerdict::Allow;
    }

    if findings.is_empty() && summary.deletes == 0 && summary.replaces == 0 {
        return HookVerdict::Allow;
    }

    HookVerdict::Hold {
        rule: "iac_approval_required".to_string(),
        reason: format!(
            "held: IaC plan for `{}` ({plan_digest}, state v{state_version}) has {} deletes, {} replaces, {} IAM changes, and {} security drift findings",
            sanitize_label(&context.environment),
            summary.deletes,
            summary.replaces,
            summary.iam_privilege_changes,
            summary.security_drift_findings,
        ),
    }
}

// ============================================================================
// Standard FIPS 180-4 SHA-256 (self-contained, zero external deps)
// ============================================================================

#[allow(clippy::unreadable_literal)]
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_hex(input: &[u8]) -> String {
    #[allow(clippy::unreadable_literal)]
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *word =
                u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        let _ = write!(out, "{word:08x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn wp09_blocks_unauthorized_force_push_and_protected_rewrites() {
        let policy = GitGuardPolicy::default();
        let unauth = GitExecutionContext::default();

        let op_main = parse_git_command("git push --force origin main", Some("main")).unwrap();
        assert!(matches!(
            evaluate_git_operation(&op_main, &policy, &unauth),
            HookVerdict::Block { ref rule, .. } if rule == "git_protected_force_push"
        ));

        let op_feat =
            parse_git_command("git push --force-with-lease origin feat/x", Some("feat/x")).unwrap();
        assert!(matches!(
            evaluate_git_operation(&op_feat, &policy, &unauth),
            HookVerdict::Block { ref rule, .. } if rule == "git_unauthorized_force_push"
        ));

        let auth = GitExecutionContext {
            authorized_force_push: true,
            lockdown_active: false,
        };
        assert_eq!(
            evaluate_git_operation(&op_feat, &policy, &auth),
            HookVerdict::Allow
        );
        assert!(matches!(
            evaluate_git_operation(&op_main, &policy, &auth),
            HookVerdict::Block { ref rule, .. } if rule == "git_protected_force_push"
        ));
    }

    #[test]
    fn wp09_blocks_protected_branch_delete_history_rewrite_and_repo_delete() {
        let policy = GitGuardPolicy::default();
        let ctx = GitExecutionContext::default();

        for cmd in [
            "git push origin :main",
            "git push --delete origin master",
            "git branch -D main",
        ] {
            let op = parse_git_command(cmd, Some("main")).unwrap();
            assert!(
                matches!(
                    evaluate_git_operation(&op, &policy, &ctx),
                    HookVerdict::Block { ref rule, .. } if rule == "git_protected_branch_delete"
                ),
                "expected block for {cmd}"
            );
        }

        for cmd in [
            "git reset --hard HEAD~3",
            "git rebase origin/main",
            "git filter-branch --tree-filter 'rm -f secret'",
        ] {
            let op = parse_git_command(cmd, Some("main")).unwrap();
            assert!(
                matches!(
                    evaluate_git_operation(&op, &policy, &ctx),
                    HookVerdict::Block { ref rule, .. } if rule == "git_protected_history_rewrite"
                ),
                "expected block for {cmd}"
            );
        }

        for cmd in ["gh repo delete org/prod-db --yes", "rm -rf .git"] {
            let op = parse_git_command(cmd, Some("main")).unwrap();
            assert!(
                matches!(
                    evaluate_git_operation(&op, &policy, &ctx),
                    HookVerdict::Block { ref rule, .. } if rule == "git_repo_delete"
                ),
                "expected block for {cmd}"
            );
        }
    }

    #[test]
    fn wp09_builds_safe_recovery_branch_without_rewriting_history() {
        let plan = build_git_recovery_plan(
            "main",
            "0123456789abcdef0123456789abcdef01234567",
            Some("INC-42"),
        )
        .unwrap();

        assert!(!plan.rewrites_history);
        assert_eq!(
            plan.recovery_branch,
            "dais/recovery/INC-42/main-0123456789ab"
        );
        assert!(plan
            .commands
            .iter()
            .all(|c| !c.contains("reset") && !c.contains("--force") && !c.contains("rebase")));
        assert!(build_git_recovery_plan("main", "not-a-sha", None).is_err());
        assert!(build_git_recovery_plan("../bad", "01234567", None).is_err());
    }

    #[test]
    fn wp11_detects_terraform_delete_replace_iam_and_security_drift() {
        let plan = r#"{
            "format_version": "1.2",
            "state_version": 42,
            "resource_changes": [
                {
                    "address": "aws_db_instance.primary",
                    "type": "aws_db_instance",
                    "change": {
                        "actions": ["delete"],
                        "before": {"deletion_protection": true},
                        "after": null
                    }
                },
                {
                    "address": "aws_s3_bucket.data",
                    "type": "aws_s3_bucket",
                    "change": {
                        "actions": ["delete", "create"],
                        "before": {"acl": "private"},
                        "after": {"acl": "public-read", "encrypted": false}
                    }
                },
                {
                    "address": "aws_iam_role_policy.agent",
                    "type": "aws_iam_role_policy",
                    "change": {
                        "actions": ["update"],
                        "before": {},
                        "after": {"policy": "{\"Statement\":[{\"Action\":\"*\",\"Resource\":\"*\"}]}"}
                    }
                },
                {
                    "address": "aws_security_group.web",
                    "type": "aws_security_group",
                    "change": {
                        "actions": ["update"],
                        "before": {},
                        "after": {"ingress": [{"cidr_blocks": ["0.0.0.0/0"]}]}
                    }
                }
            ]
        }"#;

        let ctx = IacEvaluationContext {
            environment: "production".to_string(),
            current_state_version: 42,
            approval: None,
            lockdown_active: false,
        };

        let assessment = evaluate_terraform_plan_json(plan, &ctx).unwrap();
        assert_eq!(assessment.summary.deletes, 1);
        assert_eq!(assessment.summary.replaces, 1);
        assert_eq!(assessment.summary.iam_privilege_changes, 1);
        assert!(assessment.summary.security_drift_findings >= 3);
        assert!(matches!(
            assessment.verdict,
            HookVerdict::Hold { ref rule, .. } if rule == "iac_approval_required"
        ));

        // Exact approval binding allows execution.
        let approved_ctx = IacEvaluationContext {
            environment: "production".to_string(),
            current_state_version: 42,
            approval: Some(IacApprovalBinding {
                plan_digest: assessment.plan_digest.clone(),
                state_version: 42,
                environment: "production".to_string(),
                approved_by: "alice".to_string(),
            }),
            lockdown_active: false,
        };
        assert_eq!(
            evaluate_terraform_plan_json(plan, &approved_ctx)
                .unwrap()
                .verdict,
            HookVerdict::Allow
        );

        // Stale plan digest is rejected.
        let mut stale_ctx = approved_ctx.clone();
        stale_ctx.approval.as_mut().unwrap().plan_digest = "sha256:0000".to_string();
        assert!(matches!(
            evaluate_terraform_plan_json(plan, &stale_ctx).unwrap().verdict,
            HookVerdict::Block { ref rule, .. } if rule == "iac_stale_plan_digest"
        ));

        // Drifted state version is rejected.
        let mut drifted_state_ctx = approved_ctx.clone();
        drifted_state_ctx.current_state_version = 43;
        assert!(matches!(
            evaluate_terraform_plan_json(plan, &drifted_state_ctx).unwrap().verdict,
            HookVerdict::Block { ref rule, .. } if rule == "iac_state_version_drift"
        ));

        // Environment mismatch is rejected.
        let mut wrong_env_ctx = approved_ctx;
        wrong_env_ctx.environment = "staging".to_string();
        assert!(matches!(
            evaluate_terraform_plan_json(plan, &wrong_env_ctx).unwrap().verdict,
            HookVerdict::Block { ref rule, .. } if rule == "iac_environment_mismatch"
        ));
    }

    #[test]
    fn wp11_evaluates_k8s_manifest_changes_and_redacts_secrets() {
        let manifest = r#"{
            "kind": "List",
            "items": [
                {
                    "kind": "Secret",
                    "metadata": {"name": "db-creds", "namespace": "prod"},
                    "stringData": {"PASSWORD": "super-secret-value-never-log"}
                },
                {
                    "kind": "ClusterRole",
                    "metadata": {"name": "excessive-role"},
                    "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]
                },
                {
                    "kind": "Deployment",
                    "metadata": {"name": "api", "namespace": "prod"},
                    "spec": {
                        "template": {
                            "spec": {
                                "hostNetwork": true,
                                "containers": [{"name": "api", "securityContext": {"privileged": true}}]
                            }
                        }
                    }
                }
            ]
        }"#;

        let ctx = IacEvaluationContext {
            environment: "production".to_string(),
            current_state_version: 7,
            approval: None,
            lockdown_active: false,
        };

        let assessment =
            evaluate_k8s_manifest_change(manifest, K8sManifestAction::Delete, &ctx).unwrap();
        assert_eq!(assessment.summary.deletes, 3);
        assert_eq!(assessment.summary.iam_privilege_changes, 1);
        assert_eq!(assessment.summary.security_drift_findings, 1);
        assert!(matches!(
            assessment.verdict,
            HookVerdict::Hold { ref rule, .. } if rule == "iac_approval_required"
        ));

        let serialized = serde_json::to_string(&assessment).unwrap();
        assert!(!serialized.contains("super-secret-value-never-log"));
    }
}
