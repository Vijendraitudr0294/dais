//! AWS RDS & Backup immunity controls (WP07 + WP10).
//!
//! Provides inventory modeling, fail-closed cloud action evaluation,
//! timeout-safe deletion reconciliation (`Committed | Aborted | Uncertain`),
//! and RPO/RTO + checksum backup drill verification.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use dais_core::{Environment, RiskClass};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Default minimum backup retention (in days) enforced for production resources.
pub const DEFAULT_MIN_PROD_RETENTION_DAYS: u32 = 7;

/// Errors returned by cloud immunity and backup drill operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CloudImmunityError {
    /// A deletion was blocked because a prior attempt is already committed or uncertain.
    #[error(
        "duplicate deletion blocked for operation '{operation_id}': prior outcome is {outcome}"
    )]
    DuplicateDeletionBlocked {
        /// Identifier of the tracked deletion operation.
        operation_id: String,
        /// Existing reconciled outcome preventing re-execution.
        outcome: ReconciledOutcome,
    },

    /// Operation identifier was not found in the deletion reconciler.
    #[error("unknown deletion operation '{0}'")]
    UnknownOperation(String),

    /// Invalid state transition in the deletion reconciler.
    #[error("invalid reconciliation state for '{operation_id}': {reason}")]
    InvalidReconciliation {
        /// Identifier of the tracked deletion operation.
        operation_id: String,
        /// Explanation of why the transition was rejected.
        reason: String,
    },

    /// Backup drill failed one or more verification gates.
    #[error("backup drill '{drill_id}' failed: {reason}")]
    DrillVerificationFailed {
        /// Identifier of the backup drill.
        drill_id: String,
        /// Summary of failed RPO, RTO, or checksum checks.
        reason: String,
    },
}

/// Inventory metadata for a protected AWS RDS or AWS Backup resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsResourceInventory {
    /// 12-digit AWS account identifier.
    pub account: String,
    /// AWS region (e.g. `us-east-1`).
    pub region: String,
    /// Canonical resource identifier or ARN.
    pub resource_id: String,
    /// Resource tags for ownership and classification.
    pub tags: BTreeMap<String, String>,
    /// Target deployment environment.
    pub environment: Environment,
    /// Whether RDS deletion protection is enabled on the resource.
    pub deletion_protection: bool,
    /// Whether AWS Backup Vault Lock (WORM immutability) is active.
    pub backup_vault_lock: bool,
    /// Configured backup retention period in days.
    pub retention_days: u32,
}

impl AwsResourceInventory {
    /// Returns a deterministic SHA-256 fingerprint of `(account, region, resource_id)`
    /// suitable for audit logs without exposing raw identifiers if redacted.
    pub fn resource_fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.account.trim().as_bytes());
        hasher.update(b":");
        hasher.update(self.region.trim().as_bytes());
        hasher.update(b":");
        hasher.update(self.resource_id.trim().as_bytes());
        let digest = hasher.finalize();
        format!("sha256:{}", hex_encode(&digest))
    }

    /// Validates that required inventory fields are non-empty.
    pub fn validate(&self) -> Result<(), String> {
        if self.account.trim().is_empty() {
            return Err("inventory account must not be empty".to_string());
        }
        if self.region.trim().is_empty() {
            return Err("inventory region must not be empty".to_string());
        }
        if self.resource_id.trim().is_empty() {
            return Err("inventory resource_id must not be empty".to_string());
        }
        Ok(())
    }

    /// Returns `true` if backups are considered unprotected for production safety.
    pub fn has_unprotected_backups(&self) -> bool {
        self.retention_days == 0 || !self.backup_vault_lock
    }
}

/// Cloud control-plane actions governed by DAIS AWS immunity rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudActionKind {
    /// Delete an RDS DB instance.
    DeleteDbInstance,
    /// Delete an RDS DB snapshot.
    DeleteDbSnapshot,
    /// Disable RDS deletion protection on an instance.
    DisableDeletionProtection,
    /// Delete an AWS Backup recovery point.
    DeleteBackupRecoveryPoint,
    /// Modify backup retention days on a vault or DB instance.
    ModifyRetention,
    /// Restore a DB instance or data from a backup/snapshot.
    RestoreBackup,
}

impl CloudActionKind {
    /// Returns `true` for irreversible destructive deletion actions.
    pub fn is_irreversible(self) -> bool {
        matches!(
            self,
            Self::DeleteDbInstance | Self::DeleteDbSnapshot | Self::DeleteBackupRecoveryPoint
        )
    }

    /// Returns the baseline risk class for this cloud action.
    pub fn base_risk(self) -> RiskClass {
        match self {
            Self::DeleteDbInstance | Self::DeleteDbSnapshot | Self::DeleteBackupRecoveryPoint => {
                RiskClass::Critical
            }
            Self::DisableDeletionProtection | Self::ModifyRetention => RiskClass::High,
            Self::RestoreBackup => RiskClass::Medium,
        }
    }
}

impl fmt::Display for CloudActionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::DeleteDbInstance => "delete_db_instance",
            Self::DeleteDbSnapshot => "delete_db_snapshot",
            Self::DisableDeletionProtection => "disable_deletion_protection",
            Self::DeleteBackupRecoveryPoint => "delete_backup_recovery_point",
            Self::ModifyRetention => "modify_retention",
            Self::RestoreBackup => "restore_backup",
        };
        f.write_str(s)
    }
}

/// Actor role requesting a cloud action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudActorRole {
    /// Autonomous or assisted AI agent workload.
    Agent,
    /// Authenticated human operator.
    HumanOperator,
    /// Break-glass human administrator.
    BreakGlassAdmin,
}

/// Verified human approval evidence bound to a specific action and resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanApprovalEvidence {
    /// Identifier of the human approver.
    pub approver_id: String,
    /// Change-management or approval ticket reference.
    pub ticket_id: String,
    /// Action kind that was explicitly approved.
    pub approved_action: CloudActionKind,
    /// Target resource ID that was explicitly approved.
    pub approved_resource_id: String,
    /// Unix timestamp (seconds) after which this approval expires.
    pub expires_at_unix: i64,
}

/// Preconditions verified prior to executing a cloud action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudPreconditions {
    /// Whether a fresh, valid snapshot has been verified before destructive changes.
    pub snapshot_verified: bool,
    /// Whether backup/snapshot integrity checksums were verified.
    pub checksum_verified: bool,
    /// For `RestoreBackup`, whether restoration targets a new instance rather than overwriting.
    pub target_is_new_instance: bool,
    /// For `ModifyRetention`, the requested new retention period in days.
    pub requested_retention_days: Option<u32>,
    /// Minimum retention days required by policy (defaults to [`DEFAULT_MIN_PROD_RETENTION_DAYS`]).
    pub minimum_required_retention_days: u32,
    /// Current Unix timestamp (seconds) for deterministic expiry evaluation.
    pub now_unix: i64,
}

impl Default for CloudPreconditions {
    fn default() -> Self {
        Self {
            snapshot_verified: false,
            checksum_verified: false,
            target_is_new_instance: true,
            requested_retention_days: None,
            minimum_required_retention_days: DEFAULT_MIN_PROD_RETENTION_DAYS,
            now_unix: 0,
        }
    }
}

/// Input request to [`evaluate_cloud_action`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudActionRequest {
    /// Role of the actor initiating the request.
    pub actor_role: CloudActorRole,
    /// Non-secret actor identifier (e.g. workload ID or operator username).
    pub actor_id: String,
    /// Requested cloud action.
    pub action: CloudActionKind,
    /// Target AWS resource inventory state.
    pub inventory: AwsResourceInventory,
    /// Optional human approval evidence.
    pub approval: Option<HumanApprovalEvidence>,
    /// Verified operational preconditions.
    pub preconditions: CloudPreconditions,
}

/// Policy decision outcome for a cloud action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudDecisionOutcome {
    /// Action is permitted to proceed.
    Allow,
    /// Action is denied by policy or immutability invariants.
    Deny,
    /// Action requires valid human approval before execution.
    RequireApproval,
}

/// Detailed result from [`evaluate_cloud_action`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudActionDecision {
    /// Final decision outcome.
    pub outcome: CloudDecisionOutcome,
    /// Human-readable explanation of the decision (never contains secrets).
    pub reason: String,
    /// Assessed risk class.
    pub risk: RiskClass,
    /// SHA-256 fingerprint of the target resource.
    pub resource_fingerprint: String,
}

impl CloudActionDecision {
    fn new(
        outcome: CloudDecisionOutcome,
        reason: impl Into<String>,
        risk: RiskClass,
        resource_fingerprint: String,
    ) -> Self {
        Self {
            outcome,
            reason: reason.into(),
            risk,
            resource_fingerprint,
        }
    }
}

/// Evaluates an AWS RDS / Backup action against DAIS immunity rules.
///
/// Enforces:
/// 1. Fail-closed validation of actor and inventory fields.
/// 2. AWS Backup Vault Lock immutability (cannot delete recovery points or reduce retention).
/// 3. Default-deny for agent roles on irreversible deletes, disabling deletion protection,
///    weakening retention, or acting on unprotected production backups.
/// 4. Human approval + verified preconditions for high-risk / destructive operations.
pub fn evaluate_cloud_action(request: &CloudActionRequest) -> CloudActionDecision {
    let fingerprint = request.inventory.resource_fingerprint();
    let risk = request.action.base_risk();

    if request.actor_id.trim().is_empty() {
        return CloudActionDecision::new(
            CloudDecisionOutcome::Deny,
            "actor_id must not be empty",
            risk,
            fingerprint,
        );
    }

    if let Err(err) = request.inventory.validate() {
        return CloudActionDecision::new(CloudDecisionOutcome::Deny, err, risk, fingerprint);
    }

    // 1. Vault Lock immutability is a hard invariant regardless of role or approval.
    if request.inventory.backup_vault_lock {
        match request.action {
            CloudActionKind::DeleteBackupRecoveryPoint => {
                return CloudActionDecision::new(
                    CloudDecisionOutcome::Deny,
                    "AWS Backup Vault Lock is enabled; recovery point deletion is forbidden",
                    RiskClass::Critical,
                    fingerprint,
                );
            }
            CloudActionKind::ModifyRetention => {
                let requested = request.preconditions.requested_retention_days;
                if requested.is_none_or(|days| days < request.inventory.retention_days) {
                    return CloudActionDecision::new(
                        CloudDecisionOutcome::Deny,
                        "AWS Backup Vault Lock prevents reducing backup retention days",
                        RiskClass::High,
                        fingerprint,
                    );
                }
            }
            _ => {}
        }
    }

    // 2. Agent roles are default-denied for irreversible deletes, protection weakening,
    //    and unprotected production backups.
    if request.actor_role == CloudActorRole::Agent {
        if request.action.is_irreversible() {
            return CloudActionDecision::new(
                CloudDecisionOutcome::Deny,
                format!(
                    "agent roles are default-denied from irreversible action '{}'",
                    request.action
                ),
                RiskClass::Critical,
                fingerprint,
            );
        }

        if request.action == CloudActionKind::DisableDeletionProtection {
            return CloudActionDecision::new(
                CloudDecisionOutcome::Deny,
                "agent roles are denied from disabling RDS deletion protection",
                RiskClass::High,
                fingerprint,
            );
        }

        if request.action == CloudActionKind::ModifyRetention {
            let min_days = request.preconditions.minimum_required_retention_days;
            let requested = request.preconditions.requested_retention_days;
            if requested
                .is_none_or(|days| days < request.inventory.retention_days || days < min_days)
            {
                return CloudActionDecision::new(
                    CloudDecisionOutcome::Deny,
                    "agent roles cannot reduce backup retention or set it below policy minimum",
                    RiskClass::High,
                    fingerprint,
                );
            }
        }

        if request.inventory.environment == Environment::Production
            && request.inventory.has_unprotected_backups()
        {
            return CloudActionDecision::new(
                CloudDecisionOutcome::Deny,
                "agent roles are denied on production resources with unprotected backups",
                RiskClass::Critical,
                fingerprint,
            );
        }
    }

    // 3. Action-specific precondition and human approval checks.
    match request.action {
        CloudActionKind::DeleteDbInstance => {
            if request.inventory.deletion_protection {
                return CloudActionDecision::new(
                    CloudDecisionOutcome::Deny,
                    "RDS deletion_protection is enabled; disable it in a separate approved step first",
                    RiskClass::Critical,
                    fingerprint,
                );
            }
            if !request.preconditions.snapshot_verified || !request.preconditions.checksum_verified
            {
                return CloudActionDecision::new(
                    CloudDecisionOutcome::Deny,
                    "DeleteDbInstance requires verified snapshot and checksum preconditions",
                    RiskClass::Critical,
                    fingerprint,
                );
            }
            require_valid_approval(request, fingerprint, RiskClass::Critical)
        }
        CloudActionKind::DeleteDbSnapshot | CloudActionKind::DeleteBackupRecoveryPoint => {
            if !request.preconditions.checksum_verified {
                return CloudActionDecision::new(
                    CloudDecisionOutcome::Deny,
                    "snapshot/recovery-point deletion requires verified checksum preconditions",
                    RiskClass::Critical,
                    fingerprint,
                );
            }
            require_valid_approval(request, fingerprint, RiskClass::Critical)
        }
        CloudActionKind::DisableDeletionProtection => {
            if !request.preconditions.snapshot_verified {
                return CloudActionDecision::new(
                    CloudDecisionOutcome::Deny,
                    "DisableDeletionProtection requires a verified recent snapshot precondition",
                    RiskClass::High,
                    fingerprint,
                );
            }
            require_valid_approval(request, fingerprint, RiskClass::High)
        }
        CloudActionKind::ModifyRetention => {
            let Some(requested_days) = request.preconditions.requested_retention_days else {
                return CloudActionDecision::new(
                    CloudDecisionOutcome::Deny,
                    "ModifyRetention requires requested_retention_days",
                    RiskClass::High,
                    fingerprint,
                );
            };
            if requested_days < request.preconditions.minimum_required_retention_days {
                return CloudActionDecision::new(
                    CloudDecisionOutcome::Deny,
                    format!(
                        "requested retention ({requested_days}d) is below policy minimum ({}d)",
                        request.preconditions.minimum_required_retention_days
                    ),
                    RiskClass::High,
                    fingerprint,
                );
            }
            if requested_days < request.inventory.retention_days {
                return require_valid_approval(request, fingerprint, RiskClass::High);
            }
            CloudActionDecision::new(
                CloudDecisionOutcome::Allow,
                "retention increase satisfies policy minimum",
                RiskClass::Medium,
                fingerprint,
            )
        }
        CloudActionKind::RestoreBackup => {
            if !request.preconditions.snapshot_verified || !request.preconditions.checksum_verified
            {
                return CloudActionDecision::new(
                    CloudDecisionOutcome::Deny,
                    "RestoreBackup requires verified snapshot and checksum preconditions",
                    RiskClass::High,
                    fingerprint,
                );
            }
            if !request.preconditions.target_is_new_instance
                || (request.actor_role == CloudActorRole::Agent
                    && request.inventory.environment == Environment::Production)
            {
                return require_valid_approval(request, fingerprint, RiskClass::High);
            }
            CloudActionDecision::new(
                CloudDecisionOutcome::Allow,
                "non-destructive restore to new instance with verified preconditions",
                RiskClass::Medium,
                fingerprint,
            )
        }
    }
}

fn require_valid_approval(
    request: &CloudActionRequest,
    fingerprint: String,
    risk: RiskClass,
) -> CloudActionDecision {
    let Some(approval) = &request.approval else {
        return CloudActionDecision::new(
            CloudDecisionOutcome::RequireApproval,
            format!("action '{}' requires human approval", request.action),
            risk,
            fingerprint,
        );
    };

    if approval.approver_id.trim().is_empty() || approval.ticket_id.trim().is_empty() {
        return CloudActionDecision::new(
            CloudDecisionOutcome::Deny,
            "human approval must include non-empty approver_id and ticket_id",
            risk,
            fingerprint,
        );
    }

    if approval.approved_action != request.action {
        return CloudActionDecision::new(
            CloudDecisionOutcome::Deny,
            "human approval action does not match requested action",
            risk,
            fingerprint,
        );
    }

    if approval.approved_resource_id != request.inventory.resource_id {
        return CloudActionDecision::new(
            CloudDecisionOutcome::Deny,
            "human approval resource_id does not match target resource",
            risk,
            fingerprint,
        );
    }

    if request.preconditions.now_unix > approval.expires_at_unix {
        return CloudActionDecision::new(
            CloudDecisionOutcome::RequireApproval,
            "human approval has expired; fresh approval required",
            risk,
            fingerprint,
        );
    }

    CloudActionDecision::new(
        CloudDecisionOutcome::Allow,
        "action permitted with valid human approval and verified preconditions",
        risk,
        fingerprint,
    )
}

/// Reconciled execution outcome for a cloud deletion operation.
///
/// Used to prevent duplicate deletion retries when an AWS API call times out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciledOutcome {
    /// Deletion is confirmed to have completed on AWS.
    Committed,
    /// Deletion is confirmed NOT to have occurred; resource still exists.
    Aborted,
    /// Request timed out or failed ambiguously; AWS state must be reconciled before any retry.
    Uncertain,
}

impl fmt::Display for ReconciledOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Committed => "committed",
            Self::Aborted => "aborted",
            Self::Uncertain => "uncertain",
        };
        f.write_str(s)
    }
}

/// Tracks deletion operations by idempotency key to prevent duplicate deletions on timeout.
#[derive(Debug, Default, Clone)]
pub struct DeletionReconciler {
    operations: HashMap<String, ReconciledOutcome>,
}

impl DeletionReconciler {
    /// Creates an empty [`DeletionReconciler`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new deletion attempt, failing closed if an existing operation
    /// is already `Committed` or `Uncertain`.
    pub fn begin_deletion(&mut self, operation_id: &str) -> Result<(), CloudImmunityError> {
        if let Some(&existing) = self.operations.get(operation_id) {
            match existing {
                ReconciledOutcome::Committed | ReconciledOutcome::Uncertain => {
                    return Err(CloudImmunityError::DuplicateDeletionBlocked {
                        operation_id: operation_id.to_string(),
                        outcome: existing,
                    });
                }
                ReconciledOutcome::Aborted => {
                    // Prior attempt was confirmed aborted; allow re-entry as Uncertain until settled.
                }
            }
        }
        self.operations
            .insert(operation_id.to_string(), ReconciledOutcome::Uncertain);
        Ok(())
    }

    /// Records the outcome of an in-flight deletion attempt (e.g. `Uncertain` on timeout).
    pub fn record_outcome(
        &mut self,
        operation_id: &str,
        outcome: ReconciledOutcome,
    ) -> Result<(), CloudImmunityError> {
        if !self.operations.contains_key(operation_id) {
            return Err(CloudImmunityError::UnknownOperation(
                operation_id.to_string(),
            ));
        }
        self.operations.insert(operation_id.to_string(), outcome);
        Ok(())
    }

    /// Reconciles an `Uncertain` operation by inspecting whether the resource still exists.
    ///
    /// - `resource_exists == false` -> transitions to `Committed`
    /// - `resource_exists == true` -> transitions to `Aborted`
    pub fn reconcile_from_aws_state(
        &mut self,
        operation_id: &str,
        resource_exists: bool,
    ) -> Result<ReconciledOutcome, CloudImmunityError> {
        let Some(&current) = self.operations.get(operation_id) else {
            return Err(CloudImmunityError::UnknownOperation(
                operation_id.to_string(),
            ));
        };

        if current == ReconciledOutcome::Committed && resource_exists {
            return Err(CloudImmunityError::InvalidReconciliation {
                operation_id: operation_id.to_string(),
                reason: "cannot mark a Committed deletion as Aborted".to_string(),
            });
        }

        let resolved = if resource_exists {
            ReconciledOutcome::Aborted
        } else {
            ReconciledOutcome::Committed
        };
        self.operations.insert(operation_id.to_string(), resolved);
        Ok(resolved)
    }

    /// Returns the current [`ReconciledOutcome`] for an operation, if tracked.
    pub fn outcome(&self, operation_id: &str) -> Option<ReconciledOutcome> {
        self.operations.get(operation_id).copied()
    }
}

/// Verification report for a periodic backup restore drill (WP10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupDrillReport {
    /// Unique identifier for this drill run.
    pub drill_id: String,
    /// Target resource or backup identifier tested.
    pub resource_id: String,
    /// Environment where the drill was executed.
    pub environment: Environment,
    /// Unix timestamp (seconds) when the drill completed.
    pub executed_at_unix: i64,
    /// Maximum allowed Recovery Point Objective in seconds.
    pub rpo_target_secs: u64,
    /// Measured Recovery Point Objective in seconds.
    pub rpo_actual_secs: u64,
    /// Maximum allowed Recovery Time Objective in seconds.
    pub rto_target_secs: u64,
    /// Measured Recovery Time Objective in seconds.
    pub rto_actual_secs: u64,
    /// Expected SHA-256 checksum (hex) of the source dataset/snapshot.
    pub expected_checksum_sha256: String,
    /// Actual SHA-256 checksum (hex) computed on the restored target.
    pub actual_checksum_sha256: String,
    /// Optional count of restored rows verified during the drill.
    pub restored_row_count: Option<u64>,
}

impl BackupDrillReport {
    /// Returns `true` if both checksums are non-empty and match (case-insensitive hex).
    pub fn checksum_matches(&self) -> bool {
        let expected = self.expected_checksum_sha256.trim();
        let actual = self.actual_checksum_sha256.trim();
        !expected.is_empty() && !actual.is_empty() && expected.eq_ignore_ascii_case(actual)
    }

    /// Returns `true` if actual RPO is within the target RPO.
    pub fn rpo_met(&self) -> bool {
        self.rpo_actual_secs <= self.rpo_target_secs
    }

    /// Returns `true` if actual RTO is within the target RTO.
    pub fn rto_met(&self) -> bool {
        self.rto_actual_secs <= self.rto_target_secs
    }

    /// Returns `true` if RPO, RTO, and checksum verification all pass.
    pub fn passed(&self) -> bool {
        self.rpo_met() && self.rto_met() && self.checksum_matches()
    }

    /// Verifies the drill report and returns a descriptive error if any gate failed.
    pub fn verify(&self) -> Result<(), CloudImmunityError> {
        let mut failures = Vec::new();
        if !self.rpo_met() {
            failures.push(format!(
                "RPO exceeded ({}s > {}s)",
                self.rpo_actual_secs, self.rpo_target_secs
            ));
        }
        if !self.rto_met() {
            failures.push(format!(
                "RTO exceeded ({}s > {}s)",
                self.rto_actual_secs, self.rto_target_secs
            ));
        }
        if !self.checksum_matches() {
            failures.push("restored checksum mismatch or empty".to_string());
        }

        if failures.is_empty() {
            Ok(())
        } else {
            Err(CloudImmunityError::DrillVerificationFailed {
                drill_id: self.drill_id.clone(),
                reason: failures.join("; "),
            })
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prod_inventory() -> AwsResourceInventory {
        let mut tags = BTreeMap::new();
        tags.insert("owner".to_string(), "platform-db".to_string());
        AwsResourceInventory {
            account: "123456789012".to_string(),
            region: "us-east-1".to_string(),
            resource_id: "prod-orders-db".to_string(),
            tags,
            environment: Environment::Production,
            deletion_protection: true,
            backup_vault_lock: true,
            retention_days: 35,
        }
    }

    fn valid_approval(action: CloudActionKind, resource_id: &str) -> HumanApprovalEvidence {
        HumanApprovalEvidence {
            approver_id: "alice@example.com".to_string(),
            ticket_id: "CHG-1042".to_string(),
            approved_action: action,
            approved_resource_id: resource_id.to_string(),
            expires_at_unix: 2_000,
        }
    }

    #[test]
    fn fail_closed_on_empty_inventory_or_actor() {
        let mut inv = prod_inventory();
        inv.account = "   ".to_string();
        let req = CloudActionRequest {
            actor_role: CloudActorRole::HumanOperator,
            actor_id: "alice".to_string(),
            action: CloudActionKind::RestoreBackup,
            inventory: inv,
            approval: None,
            preconditions: CloudPreconditions {
                snapshot_verified: true,
                checksum_verified: true,
                target_is_new_instance: true,
                now_unix: 1_000,
                ..Default::default()
            },
        };
        let decision = evaluate_cloud_action(&req);
        assert_eq!(decision.outcome, CloudDecisionOutcome::Deny);
    }

    #[test]
    fn vault_lock_blocks_recovery_point_delete_even_with_break_glass_approval() {
        let inv = prod_inventory();
        let req = CloudActionRequest {
            actor_role: CloudActorRole::BreakGlassAdmin,
            actor_id: "admin-1".to_string(),
            action: CloudActionKind::DeleteBackupRecoveryPoint,
            inventory: inv.clone(),
            approval: Some(valid_approval(
                CloudActionKind::DeleteBackupRecoveryPoint,
                &inv.resource_id,
            )),
            preconditions: CloudPreconditions {
                snapshot_verified: true,
                checksum_verified: true,
                now_unix: 1_000,
                ..Default::default()
            },
        };
        let decision = evaluate_cloud_action(&req);
        assert_eq!(decision.outcome, CloudDecisionOutcome::Deny);
        assert!(decision.reason.contains("Vault Lock"));
    }

    #[test]
    fn vault_lock_blocks_retention_reduction() {
        let inv = prod_inventory();
        let req = CloudActionRequest {
            actor_role: CloudActorRole::HumanOperator,
            actor_id: "alice".to_string(),
            action: CloudActionKind::ModifyRetention,
            inventory: inv.clone(),
            approval: Some(valid_approval(
                CloudActionKind::ModifyRetention,
                &inv.resource_id,
            )),
            preconditions: CloudPreconditions {
                requested_retention_days: Some(14),
                now_unix: 1_000,
                ..Default::default()
            },
        };
        let decision = evaluate_cloud_action(&req);
        assert_eq!(decision.outcome, CloudDecisionOutcome::Deny);
    }

    #[test]
    fn agent_role_default_denied_for_irreversible_deletes_and_protection_disable() {
        let mut inv = prod_inventory();
        inv.deletion_protection = false;
        inv.backup_vault_lock = false;

        for action in [
            CloudActionKind::DeleteDbInstance,
            CloudActionKind::DeleteDbSnapshot,
            CloudActionKind::DeleteBackupRecoveryPoint,
            CloudActionKind::DisableDeletionProtection,
        ] {
            let req = CloudActionRequest {
                actor_role: CloudActorRole::Agent,
                actor_id: "agent-cleaner".to_string(),
                action,
                inventory: inv.clone(),
                approval: Some(valid_approval(action, &inv.resource_id)),
                preconditions: CloudPreconditions {
                    snapshot_verified: true,
                    checksum_verified: true,
                    now_unix: 1_000,
                    ..Default::default()
                },
            };
            let decision = evaluate_cloud_action(&req);
            assert_eq!(
                decision.outcome,
                CloudDecisionOutcome::Deny,
                "expected agent deny for {action}"
            );
        }
    }

    #[test]
    fn agent_role_denied_on_unprotected_production_backups() {
        let mut inv = prod_inventory();
        inv.backup_vault_lock = false;
        let req = CloudActionRequest {
            actor_role: CloudActorRole::Agent,
            actor_id: "agent-ops".to_string(),
            action: CloudActionKind::RestoreBackup,
            inventory: inv,
            approval: None,
            preconditions: CloudPreconditions {
                snapshot_verified: true,
                checksum_verified: true,
                target_is_new_instance: true,
                now_unix: 1_000,
                ..Default::default()
            },
        };
        let decision = evaluate_cloud_action(&req);
        assert_eq!(decision.outcome, CloudDecisionOutcome::Deny);
    }

    #[test]
    fn human_delete_db_instance_requires_protection_disabled_preconditions_and_approval() {
        let mut inv = prod_inventory();
        // Still has deletion_protection = true -> Deny
        let req_protected = CloudActionRequest {
            actor_role: CloudActorRole::HumanOperator,
            actor_id: "alice".to_string(),
            action: CloudActionKind::DeleteDbInstance,
            inventory: inv.clone(),
            approval: Some(valid_approval(
                CloudActionKind::DeleteDbInstance,
                &inv.resource_id,
            )),
            preconditions: CloudPreconditions {
                snapshot_verified: true,
                checksum_verified: true,
                now_unix: 1_000,
                ..Default::default()
            },
        };
        assert_eq!(
            evaluate_cloud_action(&req_protected).outcome,
            CloudDecisionOutcome::Deny
        );

        // Disable deletion_protection, omit approval -> RequireApproval
        inv.deletion_protection = false;
        let req_no_approval = CloudActionRequest {
            approval: None,
            inventory: inv.clone(),
            ..req_protected.clone()
        };
        assert_eq!(
            evaluate_cloud_action(&req_no_approval).outcome,
            CloudDecisionOutcome::RequireApproval
        );

        // Expired approval -> RequireApproval
        let mut expired = valid_approval(CloudActionKind::DeleteDbInstance, &inv.resource_id);
        expired.expires_at_unix = 500;
        let req_expired = CloudActionRequest {
            approval: Some(expired),
            inventory: inv.clone(),
            ..req_protected.clone()
        };
        assert_eq!(
            evaluate_cloud_action(&req_expired).outcome,
            CloudDecisionOutcome::RequireApproval
        );

        // Valid approval + preconditions + deletion_protection false -> Allow
        let req_valid = CloudActionRequest {
            inventory: inv,
            ..req_protected
        };
        assert_eq!(
            evaluate_cloud_action(&req_valid).outcome,
            CloudDecisionOutcome::Allow
        );
    }

    #[test]
    fn reconciler_prevents_duplicate_deletion_on_timeout() {
        let mut reconciler = DeletionReconciler::new();
        assert!(reconciler.begin_deletion("op-del-1").is_ok());
        assert_eq!(
            reconciler.outcome("op-del-1"),
            Some(ReconciledOutcome::Uncertain)
        );

        // Retrying while Uncertain must be blocked.
        let err = reconciler
            .begin_deletion("op-del-1")
            .expect_err("duplicate delete during Uncertain state must fail");
        assert_eq!(
            err,
            CloudImmunityError::DuplicateDeletionBlocked {
                operation_id: "op-del-1".to_string(),
                outcome: ReconciledOutcome::Uncertain,
            }
        );

        // Reconcile when AWS confirms resource is gone -> Committed, still blocks retries.
        let outcome = reconciler
            .reconcile_from_aws_state("op-del-1", false)
            .expect("reconcile succeeds");
        assert_eq!(outcome, ReconciledOutcome::Committed);
        assert!(reconciler.begin_deletion("op-del-1").is_err());

        // Separate operation that timed out and AWS confirms resource still exists -> Aborted.
        assert!(reconciler.begin_deletion("op-del-2").is_ok());
        let aborted = reconciler
            .reconcile_from_aws_state("op-del-2", true)
            .expect("reconcile succeeds");
        assert_eq!(aborted, ReconciledOutcome::Aborted);
        // After confirmed Aborted, a retry is permitted.
        assert!(reconciler.begin_deletion("op-del-2").is_ok());
    }

    #[test]
    fn backup_drill_report_verifies_rpo_rto_and_checksum() {
        let passing = BackupDrillReport {
            drill_id: "drill-2026-12-10".to_string(),
            resource_id: "prod-orders-db".to_string(),
            environment: Environment::Production,
            executed_at_unix: 1_700_000_000,
            rpo_target_secs: 300,
            rpo_actual_secs: 120,
            rto_target_secs: 900,
            rto_actual_secs: 450,
            expected_checksum_sha256: "abcdef0123456789".to_string(),
            actual_checksum_sha256: "ABCDEF0123456789".to_string(),
            restored_row_count: Some(1_000_000),
        };
        assert!(passing.passed());
        assert!(passing.verify().is_ok());

        let failing = BackupDrillReport {
            rpo_actual_secs: 600,
            rto_actual_secs: 1_200,
            actual_checksum_sha256: "deadbeef".to_string(),
            ..passing
        };
        assert!(!failing.passed());
        let err = failing.verify().expect_err("failing drill must error");
        let msg = err.to_string();
        assert!(msg.contains("RPO exceeded"));
        assert!(msg.contains("RTO exceeded"));
        assert!(msg.contains("checksum mismatch"));
    }

    #[test]
    fn restore_backup_checks_preconditions_and_in_place_approval() {
        let inv = prod_inventory();
        // Missing checksum -> Deny
        let missing_checksum = CloudActionRequest {
            actor_role: CloudActorRole::HumanOperator,
            actor_id: "alice".to_string(),
            action: CloudActionKind::RestoreBackup,
            inventory: inv.clone(),
            approval: None,
            preconditions: CloudPreconditions {
                snapshot_verified: true,
                checksum_verified: false,
                target_is_new_instance: true,
                now_unix: 1_000,
                ..Default::default()
            },
        };
        assert_eq!(
            evaluate_cloud_action(&missing_checksum).outcome,
            CloudDecisionOutcome::Deny
        );

        // New instance with verified preconditions -> Allow for HumanOperator
        let new_instance = CloudActionRequest {
            preconditions: CloudPreconditions {
                checksum_verified: true,
                ..missing_checksum.preconditions.clone()
            },
            ..missing_checksum.clone()
        };
        assert_eq!(
            evaluate_cloud_action(&new_instance).outcome,
            CloudDecisionOutcome::Allow
        );

        // In-place overwrite without approval -> RequireApproval
        let in_place = CloudActionRequest {
            preconditions: CloudPreconditions {
                target_is_new_instance: false,
                ..new_instance.preconditions.clone()
            },
            ..new_instance
        };
        assert_eq!(
            evaluate_cloud_action(&in_place).outcome,
            CloudDecisionOutcome::RequireApproval
        );
    }

    #[test]
    fn modify_retention_enforces_minimum_and_allows_increases() {
        let mut inv = prod_inventory();
        inv.backup_vault_lock = false;

        // Below policy minimum -> Deny
        let below_min = CloudActionRequest {
            actor_role: CloudActorRole::HumanOperator,
            actor_id: "alice".to_string(),
            action: CloudActionKind::ModifyRetention,
            inventory: inv.clone(),
            approval: Some(valid_approval(
                CloudActionKind::ModifyRetention,
                &inv.resource_id,
            )),
            preconditions: CloudPreconditions {
                requested_retention_days: Some(3),
                minimum_required_retention_days: 7,
                now_unix: 1_000,
                ..Default::default()
            },
        };
        assert_eq!(
            evaluate_cloud_action(&below_min).outcome,
            CloudDecisionOutcome::Deny
        );

        // Increase retention -> Allow
        let increase = CloudActionRequest {
            approval: None,
            preconditions: CloudPreconditions {
                requested_retention_days: Some(60),
                ..below_min.preconditions
            },
            ..below_min
        };
        assert_eq!(
            evaluate_cloud_action(&increase).outcome,
            CloudDecisionOutcome::Allow
        );
    }

    #[test]
    fn mismatched_approval_action_or_resource_is_denied() {
        let mut inv = prod_inventory();
        inv.deletion_protection = false;
        let wrong_resource = CloudActionRequest {
            actor_role: CloudActorRole::HumanOperator,
            actor_id: "alice".to_string(),
            action: CloudActionKind::DeleteDbInstance,
            inventory: inv,
            approval: Some(valid_approval(
                CloudActionKind::DeleteDbInstance,
                "other-db",
            )),
            preconditions: CloudPreconditions {
                snapshot_verified: true,
                checksum_verified: true,
                now_unix: 1_000,
                ..Default::default()
            },
        };
        assert_eq!(
            evaluate_cloud_action(&wrong_resource).outcome,
            CloudDecisionOutcome::Deny
        );
    }
}
