//! Universal selective recovery coordinator for DAIS (WP12).
//!
//! Provides a resource-agnostic, conflict-aware, dependency-ordered undo
//! coordinator across PostgreSQL rows, filesystem files, Git refs, versioned
//! objects, and cloud configurations.
//!
//! Core guarantees:
//! - Compares the live resource version against `expected_after_version` before
//!   applying any inverse change, preserving newer edits as [`RecoveryDecision::Conflict`].
//! - Detects already-restored resources (`current == before_version`) for
//!   idempotent repeated undo ([`RecoveryDecision::AlreadyRestored`]).
//! - Rejects [`ReversibilityClass::Irreversible`], capability-unsupported, and
//!   missing-backup (`before_version: None`) operations as [`RecoveryDecision::Unsupported`].
//! - Resolves dependency order deterministically via topological sort and rejects
//!   cycles or missing dependencies before mutating any resource.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Kind of external or local resource targeted by universal selective recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryResourceKind {
    /// A row in a PostgreSQL table.
    PostgresRow,
    /// A regular file inside a scoped workspace.
    FilesystemFile,
    /// A Git branch, tag, or symbolic reference.
    GitRef,
    /// A versioned object in S3-compatible or object storage.
    VersionedObject,
    /// A cloud infrastructure or IAM/service configuration resource.
    CloudConfig,
}

impl RecoveryResourceKind {
    /// Returns a stable lowercase identifier for this resource kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PostgresRow => "postgres_row",
            Self::FilesystemFile => "filesystem_file",
            Self::GitRef => "git_ref",
            Self::VersionedObject => "versioned_object",
            Self::CloudConfig => "cloud_config",
        }
    }
}

impl fmt::Display for RecoveryResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classification of how an operation can be reversed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReversibilityClass {
    /// Inverse operation restores the exact prior state.
    Exact,
    /// Inverse operation applies a semantic compensating action.
    Compensating,
    /// Primary state is restored, though secondary side effects may remain.
    Partial,
    /// Recoverable only by restoring a captured before-image/backup.
    RestoreOnly,
    /// Operation cannot be undone safely or at all.
    Irreversible,
}

impl ReversibilityClass {
    /// Returns `true` if this class permits recovery attempts.
    #[must_use]
    pub const fn is_recoverable(self) -> bool {
        !matches!(self, Self::Irreversible)
    }
}

/// Capability matrix describing which recovery modes a resource/record supports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityMatrix {
    /// Supports exact inverse recovery.
    pub exact: bool,
    /// Supports compensating-action recovery.
    pub compensating: bool,
    /// Supports partial recovery.
    pub partial: bool,
    /// Supports backup/before-image restoration.
    pub restore_only: bool,
    /// Whether a captured before-version/backup is strictly required.
    pub requires_backup: bool,
    /// Whether live version comparison against `expected_after_version` is supported.
    pub supports_version_check: bool,
    /// Whether idempotent detection (`current == before_version`) is supported.
    pub supports_idempotent_check: bool,
}

impl CapabilityMatrix {
    /// Returns the default capability matrix for a given [`RecoveryResourceKind`].
    #[must_use]
    pub const fn default_for(kind: RecoveryResourceKind) -> Self {
        match kind {
            RecoveryResourceKind::PostgresRow => Self {
                exact: true,
                compensating: true,
                partial: true,
                restore_only: true,
                requires_backup: true,
                supports_version_check: true,
                supports_idempotent_check: true,
            },
            RecoveryResourceKind::FilesystemFile => Self {
                exact: true,
                compensating: false,
                partial: true,
                restore_only: true,
                requires_backup: true,
                supports_version_check: true,
                supports_idempotent_check: true,
            },
            RecoveryResourceKind::GitRef => Self {
                exact: true,
                compensating: true,
                partial: false,
                restore_only: true,
                requires_backup: false,
                supports_version_check: true,
                supports_idempotent_check: true,
            },
            RecoveryResourceKind::VersionedObject => Self {
                exact: true,
                compensating: false,
                partial: false,
                restore_only: true,
                requires_backup: true,
                supports_version_check: true,
                supports_idempotent_check: true,
            },
            RecoveryResourceKind::CloudConfig => Self {
                exact: false,
                compensating: true,
                partial: true,
                restore_only: true,
                requires_backup: true,
                supports_version_check: true,
                supports_idempotent_check: true,
            },
        }
    }

    /// Returns `true` if the capability matrix allows the given [`ReversibilityClass`].
    #[must_use]
    pub const fn supports(&self, class: ReversibilityClass) -> bool {
        match class {
            ReversibilityClass::Exact => self.exact,
            ReversibilityClass::Compensating => self.compensating,
            ReversibilityClass::Partial => self.partial,
            ReversibilityClass::RestoreOnly => self.restore_only,
            ReversibilityClass::Irreversible => false,
        }
    }
}

/// Opaque version or content-digest marker for a resource state.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "state", content = "version", rename_all = "snake_case")]
pub enum VersionMarker {
    /// The resource did not exist at this point (e.g., before creation or after deletion).
    Absent,
    /// The resource existed at a specific version, ETag, commit OID, or checksum.
    Present(String),
}

/// Captured recovery metadata for a single resource mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRecord {
    /// Unique identifier for this recovery record.
    pub record_id: String,
    /// Kind of resource mutated.
    pub resource_kind: RecoveryResourceKind,
    /// Canonical resource identifier (e.g., `"public.users:42"`, `"src/lib.rs"`, `"refs/heads/main"`).
    pub resource_id: String,
    /// Reversibility classification of the recorded operation.
    pub reversibility: ReversibilityClass,
    /// Captured before-version/backup; `None` indicates no backup was captured.
    pub before_version: Option<VersionMarker>,
    /// Expected version immediately after the recorded operation completed.
    pub expected_after_version: VersionMarker,
    /// IDs of [`RecoveryRecord`]s that must be recovered *before* this record.
    pub dependencies: Vec<String>,
    /// Capability matrix governing how this record may be recovered.
    pub capability_matrix: CapabilityMatrix,
}

impl RecoveryRecord {
    /// Creates a new [`RecoveryRecord`] using the default [`CapabilityMatrix`] for `resource_kind`.
    #[must_use]
    pub fn new(
        record_id: impl Into<String>,
        resource_kind: RecoveryResourceKind,
        resource_id: impl Into<String>,
        reversibility: ReversibilityClass,
        before_version: Option<VersionMarker>,
        expected_after_version: VersionMarker,
    ) -> Self {
        Self {
            record_id: record_id.into(),
            resource_kind,
            resource_id: resource_id.into(),
            reversibility,
            before_version,
            expected_after_version,
            dependencies: Vec::new(),
            capability_matrix: CapabilityMatrix::default_for(resource_kind),
        }
    }

    /// Attaches dependency record IDs that must be recovered before this record.
    #[must_use]
    pub fn with_dependencies(mut self, dependencies: Vec<String>) -> Self {
        self.dependencies = dependencies;
        self
    }

    /// Overrides the capability matrix on this record.
    #[must_use]
    pub fn with_capability_matrix(mut self, capability_matrix: CapabilityMatrix) -> Self {
        self.capability_matrix = capability_matrix;
        self
    }
}

/// Outcome of attempting selective recovery for a single [`RecoveryRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum RecoveryDecision {
    /// The live resource matched `expected_after_version` and was restored to `before_version`.
    Restored {
        record_id: String,
        resource_kind: RecoveryResourceKind,
        resource_id: String,
        restored_version: VersionMarker,
    },
    /// A newer edit or external modification was detected; newer edits were preserved.
    Conflict {
        record_id: String,
        resource_kind: RecoveryResourceKind,
        resource_id: String,
        expected_after: VersionMarker,
        actual_current: VersionMarker,
    },
    /// The live resource already matches `before_version` (idempotent no-op).
    AlreadyRestored {
        record_id: String,
        resource_kind: RecoveryResourceKind,
        resource_id: String,
        current_version: VersionMarker,
    },
    /// Recovery cannot be performed (irreversible, missing backup, unsupported capability, or blocked dependency).
    Unsupported {
        record_id: String,
        resource_kind: RecoveryResourceKind,
        resource_id: String,
        reason: String,
    },
}

impl RecoveryDecision {
    /// Returns the `record_id` associated with this decision.
    #[must_use]
    pub fn record_id(&self) -> &str {
        match self {
            Self::Restored { record_id, .. }
            | Self::Conflict { record_id, .. }
            | Self::AlreadyRestored { record_id, .. }
            | Self::Unsupported { record_id, .. } => record_id,
        }
    }

    /// Returns `true` if the resource was actively restored.
    #[must_use]
    pub const fn is_restored(&self) -> bool {
        matches!(self, Self::Restored { .. })
    }

    /// Returns `true` if a newer edit caused a conflict.
    #[must_use]
    pub const fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict { .. })
    }

    /// Returns `true` if the resource was already in its before-state.
    #[must_use]
    pub const fn is_already_restored(&self) -> bool {
        matches!(self, Self::AlreadyRestored { .. })
    }

    /// Returns `true` if recovery was rejected as unsupported.
    #[must_use]
    pub const fn is_unsupported(&self) -> bool {
        matches!(self, Self::Unsupported { .. })
    }
}

/// Summary report for a dependency-ordered batch recovery run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryBatchReport {
    /// Decisions in the exact dependency-resolved execution order.
    pub decisions: Vec<RecoveryDecision>,
    /// Number of records actively restored.
    pub restored_count: usize,
    /// Number of records skipped due to newer edits.
    pub conflict_count: usize,
    /// Number of records already in their before-state.
    pub already_restored_count: usize,
    /// Number of records rejected as unsupported or blocked by dependencies.
    pub unsupported_count: usize,
}

/// Errors returned by [`UniversalRecoveryCoordinator`] when planning or executing recovery.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum UniversalRecoveryError {
    /// Two records in the same batch share a `record_id`.
    #[error("duplicate recovery record id '{record_id}'")]
    DuplicateRecordId { record_id: String },

    /// A record references a dependency that is not present in the batch.
    #[error("recovery record '{record_id}' depends on unknown record '{dependency_id}'")]
    MissingDependency {
        record_id: String,
        dependency_id: String,
    },

    /// A cycle exists in the recovery dependency graph.
    #[error("dependency cycle detected among recovery records: {cycle:?}")]
    DependencyCycle { cycle: Vec<String> },

    /// Backend failed while inspecting or restoring a resource.
    #[error("recovery backend error for {kind} '{resource_id}': {reason}")]
    Backend {
        kind: RecoveryResourceKind,
        resource_id: String,
        reason: String,
    },
}

/// Backend abstraction for inspecting live resource versions and applying inverse restores.
pub trait RecoveryBackend {
    /// Returns the current live [`VersionMarker`] of the target resource.
    fn current_version(
        &self,
        kind: RecoveryResourceKind,
        resource_id: &str,
    ) -> Result<VersionMarker, UniversalRecoveryError>;

    /// Applies the inverse change to restore the target resource to `target_version`.
    fn apply_restore(
        &mut self,
        record: &RecoveryRecord,
        target_version: &VersionMarker,
    ) -> Result<(), UniversalRecoveryError>;
}

/// In-memory [`RecoveryBackend`] for deterministic testing and simulation.
#[derive(Debug, Default, Clone)]
pub struct InMemoryRecoveryBackend {
    states: BTreeMap<(RecoveryResourceKind, String), VersionMarker>,
    restore_log: Vec<(RecoveryResourceKind, String, VersionMarker)>,
}

impl InMemoryRecoveryBackend {
    /// Creates an empty in-memory recovery backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the live version of a resource.
    pub fn set_version(
        &mut self,
        kind: RecoveryResourceKind,
        resource_id: impl Into<String>,
        version: VersionMarker,
    ) {
        self.states.insert((kind, resource_id.into()), version);
    }

    /// Returns the live version of a resource, defaulting to [`VersionMarker::Absent`].
    #[must_use]
    pub fn get_version(&self, kind: RecoveryResourceKind, resource_id: &str) -> VersionMarker {
        self.states
            .get(&(kind, resource_id.to_string()))
            .cloned()
            .unwrap_or(VersionMarker::Absent)
    }

    /// Returns the chronological log of inverse restore operations applied.
    #[must_use]
    pub fn restore_log(&self) -> &[(RecoveryResourceKind, String, VersionMarker)] {
        &self.restore_log
    }
}

impl RecoveryBackend for InMemoryRecoveryBackend {
    fn current_version(
        &self,
        kind: RecoveryResourceKind,
        resource_id: &str,
    ) -> Result<VersionMarker, UniversalRecoveryError> {
        Ok(self.get_version(kind, resource_id))
    }

    fn apply_restore(
        &mut self,
        record: &RecoveryRecord,
        target_version: &VersionMarker,
    ) -> Result<(), UniversalRecoveryError> {
        let key = (record.resource_kind, record.resource_id.clone());
        match target_version {
            VersionMarker::Absent => {
                self.states.remove(&key);
            }
            VersionMarker::Present(_) => {
                self.states.insert(key, target_version.clone());
            }
        }
        self.restore_log.push((
            record.resource_kind,
            record.resource_id.clone(),
            target_version.clone(),
        ));
        Ok(())
    }
}

/// Coordinator for universal, conflict-aware, dependency-ordered selective recovery.
#[derive(Debug)]
pub struct UniversalRecoveryCoordinator<B> {
    backend: B,
}

impl<B: RecoveryBackend> UniversalRecoveryCoordinator<B> {
    /// Creates a new coordinator backed by `backend`.
    #[must_use]
    pub const fn new(backend: B) -> Self {
        Self { backend }
    }

    /// Returns a shared reference to the underlying backend.
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns a mutable reference to the underlying backend.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Evaluates and, when safe, applies selective recovery for a single [`RecoveryRecord`].
    pub fn recover_one(
        &mut self,
        record: &RecoveryRecord,
    ) -> Result<RecoveryDecision, UniversalRecoveryError> {
        if !record.reversibility.is_recoverable() {
            return Ok(RecoveryDecision::Unsupported {
                record_id: record.record_id.clone(),
                resource_kind: record.resource_kind,
                resource_id: record.resource_id.clone(),
                reason: "operation is classified as irreversible".to_string(),
            });
        }

        if !record.capability_matrix.supports(record.reversibility) {
            return Ok(RecoveryDecision::Unsupported {
                record_id: record.record_id.clone(),
                resource_kind: record.resource_kind,
                resource_id: record.resource_id.clone(),
                reason: format!(
                    "capability matrix does not support {:?} recovery for {}",
                    record.reversibility, record.resource_kind
                ),
            });
        }

        let Some(before_version) = record.before_version.as_ref() else {
            return Ok(RecoveryDecision::Unsupported {
                record_id: record.record_id.clone(),
                resource_kind: record.resource_kind,
                resource_id: record.resource_id.clone(),
                reason: "missing before-version backup".to_string(),
            });
        };

        let current_version = self
            .backend
            .current_version(record.resource_kind, &record.resource_id)?;

        if record.capability_matrix.supports_idempotent_check && current_version == *before_version
        {
            return Ok(RecoveryDecision::AlreadyRestored {
                record_id: record.record_id.clone(),
                resource_kind: record.resource_kind,
                resource_id: record.resource_id.clone(),
                current_version,
            });
        }

        if record.capability_matrix.supports_version_check
            && current_version != record.expected_after_version
        {
            return Ok(RecoveryDecision::Conflict {
                record_id: record.record_id.clone(),
                resource_kind: record.resource_kind,
                resource_id: record.resource_id.clone(),
                expected_after: record.expected_after_version.clone(),
                actual_current: current_version,
            });
        }

        self.backend.apply_restore(record, before_version)?;

        Ok(RecoveryDecision::Restored {
            record_id: record.record_id.clone(),
            resource_kind: record.resource_kind,
            resource_id: record.resource_id.clone(),
            restored_version: before_version.clone(),
        })
    }

    /// Resolves dependencies across `records` and executes selective recovery in topological order.
    ///
    /// Dependencies are evaluated before dependents. If a dependency results in
    /// [`RecoveryDecision::Conflict`] or [`RecoveryDecision::Unsupported`], any record
    /// depending on it is rejected as [`RecoveryDecision::Unsupported`] without mutating
    /// the resource.
    pub fn recover_batch(
        &mut self,
        records: &[RecoveryRecord],
    ) -> Result<RecoveryBatchReport, UniversalRecoveryError> {
        let order = resolve_dependency_order(records)?;
        let mut decisions = Vec::with_capacity(order.len());
        let mut succeeded: HashMap<&str, bool> = HashMap::with_capacity(order.len());

        let mut restored_count = 0usize;
        let mut conflict_count = 0usize;
        let mut already_restored_count = 0usize;
        let mut unsupported_count = 0usize;

        for idx in order {
            let record = &records[idx];
            let blocked_dep = record
                .dependencies
                .iter()
                .find(|dep_id| !succeeded.get(dep_id.as_str()).copied().unwrap_or(false));

            let decision = if let Some(dep_id) = blocked_dep {
                RecoveryDecision::Unsupported {
                    record_id: record.record_id.clone(),
                    resource_kind: record.resource_kind,
                    resource_id: record.resource_id.clone(),
                    reason: format!("blocked by unrestored dependency '{dep_id}'"),
                }
            } else {
                self.recover_one(record)?
            };

            let dep_ok = decision.is_restored() || decision.is_already_restored();
            succeeded.insert(record.record_id.as_str(), dep_ok);

            match &decision {
                RecoveryDecision::Restored { .. } => restored_count += 1,
                RecoveryDecision::Conflict { .. } => conflict_count += 1,
                RecoveryDecision::AlreadyRestored { .. } => already_restored_count += 1,
                RecoveryDecision::Unsupported { .. } => unsupported_count += 1,
            }

            decisions.push(decision);
        }

        Ok(RecoveryBatchReport {
            decisions,
            restored_count,
            conflict_count,
            already_restored_count,
            unsupported_count,
        })
    }
}

/// Computes a deterministic topological ordering of `records` so every dependency
/// appears before the records that depend on it.
fn resolve_dependency_order(
    records: &[RecoveryRecord],
) -> Result<Vec<usize>, UniversalRecoveryError> {
    let mut id_to_idx: HashMap<&str, usize> = HashMap::with_capacity(records.len());
    for (idx, rec) in records.iter().enumerate() {
        if id_to_idx.insert(rec.record_id.as_str(), idx).is_some() {
            return Err(UniversalRecoveryError::DuplicateRecordId {
                record_id: rec.record_id.clone(),
            });
        }
    }

    let mut in_degree = vec![0usize; records.len()];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); records.len()];

    for (idx, rec) in records.iter().enumerate() {
        let mut seen_deps: BTreeSet<usize> = BTreeSet::new();
        for dep_id in &rec.dependencies {
            let Some(&dep_idx) = id_to_idx.get(dep_id.as_str()) else {
                return Err(UniversalRecoveryError::MissingDependency {
                    record_id: rec.record_id.clone(),
                    dependency_id: dep_id.clone(),
                });
            };
            if dep_idx == idx {
                return Err(UniversalRecoveryError::DependencyCycle {
                    cycle: vec![rec.record_id.clone()],
                });
            }
            if seen_deps.insert(dep_idx) {
                dependents[dep_idx].push(idx);
                in_degree[idx] += 1;
            }
        }
    }

    let mut ready: BTreeSet<usize> = BTreeSet::new();
    for (idx, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            ready.insert(idx);
        }
    }

    let mut order = Vec::with_capacity(records.len());
    while let Some(idx) = ready.pop_first() {
        order.push(idx);
        for &next_idx in &dependents[idx] {
            in_degree[next_idx] -= 1;
            if in_degree[next_idx] == 0 {
                ready.insert(next_idx);
            }
        }
    }

    if order.len() != records.len() {
        let mut cycle_ids: Vec<String> = Vec::new();
        let mut queue: VecDeque<usize> = VecDeque::new();
        for (idx, &deg) in in_degree.iter().enumerate() {
            if deg > 0 {
                queue.push_back(idx);
                cycle_ids.push(records[idx].record_id.clone());
            }
        }
        return Err(UniversalRecoveryError::DependencyCycle { cycle: cycle_ids });
    }

    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn present(v: &str) -> VersionMarker {
        VersionMarker::Present(v.to_string())
    }

    #[test]
    fn restores_matching_after_version_across_all_resource_kinds() {
        let kinds = [
            (RecoveryResourceKind::PostgresRow, ReversibilityClass::Exact),
            (
                RecoveryResourceKind::FilesystemFile,
                ReversibilityClass::Exact,
            ),
            (RecoveryResourceKind::GitRef, ReversibilityClass::Exact),
            (
                RecoveryResourceKind::VersionedObject,
                ReversibilityClass::Exact,
            ),
            (
                RecoveryResourceKind::CloudConfig,
                ReversibilityClass::Compensating,
            ),
        ];

        let mut backend = InMemoryRecoveryBackend::new();
        let mut records = Vec::new();

        for (i, (kind, class)) in kinds.iter().enumerate() {
            let id = format!("res-{i}");
            backend.set_version(*kind, &id, present("v2"));
            records.push(RecoveryRecord::new(
                format!("rec-{i}"),
                *kind,
                id,
                *class,
                Some(present("v1")),
                present("v2"),
            ));
        }

        let mut coordinator = UniversalRecoveryCoordinator::new(backend);
        let report = coordinator
            .recover_batch(&records)
            .expect("batch recovery should succeed");

        assert_eq!(report.restored_count, 5);
        assert_eq!(report.conflict_count, 0);
        assert_eq!(report.already_restored_count, 0);
        assert_eq!(report.unsupported_count, 0);

        for (i, (kind, _)) in kinds.iter().enumerate() {
            let id = format!("res-{i}");
            assert_eq!(coordinator.backend().get_version(*kind, &id), present("v1"));
        }
    }

    #[test]
    fn preserves_newer_edits_as_conflict() {
        let mut backend = InMemoryRecoveryBackend::new();
        backend.set_version(
            RecoveryResourceKind::FilesystemFile,
            "src/lib.rs",
            present("sha256:newer_edit"),
        );

        let record = RecoveryRecord::new(
            "rec-file",
            RecoveryResourceKind::FilesystemFile,
            "src/lib.rs",
            ReversibilityClass::Exact,
            Some(present("sha256:before")),
            present("sha256:expected_after"),
        );

        let mut coordinator = UniversalRecoveryCoordinator::new(backend);
        let decision = coordinator
            .recover_one(&record)
            .expect("recover_one should not error on conflict");

        assert_eq!(
            decision,
            RecoveryDecision::Conflict {
                record_id: "rec-file".to_string(),
                resource_kind: RecoveryResourceKind::FilesystemFile,
                resource_id: "src/lib.rs".to_string(),
                expected_after: present("sha256:expected_after"),
                actual_current: present("sha256:newer_edit"),
            }
        );
        // Newer edit must remain untouched.
        assert_eq!(
            coordinator
                .backend()
                .get_version(RecoveryResourceKind::FilesystemFile, "src/lib.rs"),
            present("sha256:newer_edit")
        );
        assert!(coordinator.backend().restore_log().is_empty());
    }

    #[test]
    fn repeated_undo_is_idempotent_with_already_restored() {
        let mut backend = InMemoryRecoveryBackend::new();
        backend.set_version(
            RecoveryResourceKind::GitRef,
            "refs/heads/main",
            present("oid-after"),
        );

        let record = RecoveryRecord::new(
            "rec-git",
            RecoveryResourceKind::GitRef,
            "refs/heads/main",
            ReversibilityClass::Exact,
            Some(present("oid-before")),
            present("oid-after"),
        );

        let mut coordinator = UniversalRecoveryCoordinator::new(backend);

        let first = coordinator.recover_one(&record).expect("first undo");
        assert!(first.is_restored());
        assert_eq!(coordinator.backend().restore_log().len(), 1);

        let second = coordinator.recover_one(&record).expect("second undo");
        assert_eq!(
            second,
            RecoveryDecision::AlreadyRestored {
                record_id: "rec-git".to_string(),
                resource_kind: RecoveryResourceKind::GitRef,
                resource_id: "refs/heads/main".to_string(),
                current_version: present("oid-before"),
            }
        );
        // Second call must not apply any additional restore.
        assert_eq!(coordinator.backend().restore_log().len(), 1);
    }

    #[test]
    fn create_and_delete_absent_markers_work_and_are_idempotent() {
        let mut backend = InMemoryRecoveryBackend::new();
        // Created file: Absent -> v1
        backend.set_version(
            RecoveryResourceKind::FilesystemFile,
            "created.txt",
            present("v1"),
        );
        // Deleted row: v1 -> Absent (so currently absent)
        let create_rec = RecoveryRecord::new(
            "rec-create",
            RecoveryResourceKind::FilesystemFile,
            "created.txt",
            ReversibilityClass::Exact,
            Some(VersionMarker::Absent),
            present("v1"),
        );
        let delete_rec = RecoveryRecord::new(
            "rec-delete",
            RecoveryResourceKind::PostgresRow,
            "public.orders:99",
            ReversibilityClass::Exact,
            Some(present("row-v1")),
            VersionMarker::Absent,
        );

        let mut coordinator = UniversalRecoveryCoordinator::new(backend);
        let first = coordinator
            .recover_batch(&[create_rec.clone(), delete_rec.clone()])
            .expect("first batch");
        assert_eq!(first.restored_count, 2);
        assert_eq!(
            coordinator
                .backend()
                .get_version(RecoveryResourceKind::FilesystemFile, "created.txt"),
            VersionMarker::Absent
        );
        assert_eq!(
            coordinator
                .backend()
                .get_version(RecoveryResourceKind::PostgresRow, "public.orders:99"),
            present("row-v1")
        );

        let second = coordinator
            .recover_batch(&[create_rec, delete_rec])
            .expect("second batch");
        assert_eq!(second.already_restored_count, 2);
        assert_eq!(second.restored_count, 0);
    }

    #[test]
    fn rejects_irreversible_missing_backup_and_unsupported_capability() {
        let mut backend = InMemoryRecoveryBackend::new();
        backend.set_version(
            RecoveryResourceKind::CloudConfig,
            "aws:iam/role/app",
            present("v2"),
        );
        backend.set_version(
            RecoveryResourceKind::VersionedObject,
            "s3://bucket/obj",
            present("etag-2"),
        );

        let irreversible = RecoveryRecord::new(
            "rec-irrev",
            RecoveryResourceKind::CloudConfig,
            "aws:iam/role/app",
            ReversibilityClass::Irreversible,
            Some(present("v1")),
            present("v2"),
        );

        let missing_backup = RecoveryRecord::new(
            "rec-nobackup",
            RecoveryResourceKind::VersionedObject,
            "s3://bucket/obj",
            ReversibilityClass::RestoreOnly,
            None,
            present("etag-2"),
        );

        // CloudConfig default capability matrix does not support Exact recovery.
        let unsupported_cap = RecoveryRecord::new(
            "rec-cap",
            RecoveryResourceKind::CloudConfig,
            "aws:iam/role/app",
            ReversibilityClass::Exact,
            Some(present("v1")),
            present("v2"),
        );

        let mut coordinator = UniversalRecoveryCoordinator::new(backend);
        let report = coordinator
            .recover_batch(&[irreversible, missing_backup, unsupported_cap])
            .expect("batch should return unsupported decisions");

        assert_eq!(report.unsupported_count, 3);
        assert_eq!(report.restored_count, 0);
        assert!(report
            .decisions
            .iter()
            .all(RecoveryDecision::is_unsupported));
        assert!(coordinator.backend().restore_log().is_empty());
    }

    #[test]
    fn dependency_ordered_recovery_executes_dependencies_first() {
        let mut backend = InMemoryRecoveryBackend::new();
        backend.set_version(
            RecoveryResourceKind::PostgresRow,
            "public.users:1",
            VersionMarker::Absent,
        );
        backend.set_version(
            RecoveryResourceKind::PostgresRow,
            "public.orders:10",
            VersionMarker::Absent,
        );

        // Child order is listed BEFORE parent user, but depends on parent user.
        let child = RecoveryRecord::new(
            "rec-child",
            RecoveryResourceKind::PostgresRow,
            "public.orders:10",
            ReversibilityClass::Exact,
            Some(present("order-v1")),
            VersionMarker::Absent,
        )
        .with_dependencies(vec!["rec-parent".to_string()]);

        let parent = RecoveryRecord::new(
            "rec-parent",
            RecoveryResourceKind::PostgresRow,
            "public.users:1",
            ReversibilityClass::Exact,
            Some(present("user-v1")),
            VersionMarker::Absent,
        );

        let mut coordinator = UniversalRecoveryCoordinator::new(backend);
        let report = coordinator
            .recover_batch(&[child, parent])
            .expect("dependency-ordered batch should succeed");

        assert_eq!(report.restored_count, 2);
        let order: Vec<&str> = report
            .decisions
            .iter()
            .map(RecoveryDecision::record_id)
            .collect();
        assert_eq!(order, vec!["rec-parent", "rec-child"]);
        assert_eq!(
            coordinator.backend().restore_log(),
            &[
                (
                    RecoveryResourceKind::PostgresRow,
                    "public.users:1".to_string(),
                    present("user-v1")
                ),
                (
                    RecoveryResourceKind::PostgresRow,
                    "public.orders:10".to_string(),
                    present("order-v1")
                ),
            ]
        );
    }

    #[test]
    fn dependency_conflict_blocks_dependent_record() {
        let mut backend = InMemoryRecoveryBackend::new();
        backend.set_version(
            RecoveryResourceKind::PostgresRow,
            "public.users:1",
            present("user-v3-newer"),
        );
        backend.set_version(
            RecoveryResourceKind::PostgresRow,
            "public.orders:10",
            present("order-v2"),
        );

        let parent = RecoveryRecord::new(
            "rec-parent",
            RecoveryResourceKind::PostgresRow,
            "public.users:1",
            ReversibilityClass::Exact,
            Some(present("user-v1")),
            present("user-v2"),
        );
        let child = RecoveryRecord::new(
            "rec-child",
            RecoveryResourceKind::PostgresRow,
            "public.orders:10",
            ReversibilityClass::Exact,
            Some(present("order-v1")),
            present("order-v2"),
        )
        .with_dependencies(vec!["rec-parent".to_string()]);

        let mut coordinator = UniversalRecoveryCoordinator::new(backend);
        let report = coordinator
            .recover_batch(&[parent, child])
            .expect("batch should complete");

        assert_eq!(report.conflict_count, 1);
        assert_eq!(report.unsupported_count, 1);
        assert!(report.decisions[0].is_conflict());
        assert!(report.decisions[1].is_unsupported());
        assert!(coordinator.backend().restore_log().is_empty());
    }

    #[test]
    fn detects_dependency_cycle_missing_dependency_and_duplicate_id() {
        let mut coordinator = UniversalRecoveryCoordinator::new(InMemoryRecoveryBackend::new());

        let a = RecoveryRecord::new(
            "a",
            RecoveryResourceKind::GitRef,
            "refs/heads/a",
            ReversibilityClass::Exact,
            Some(present("1")),
            present("2"),
        )
        .with_dependencies(vec!["b".to_string()]);
        let b = RecoveryRecord::new(
            "b",
            RecoveryResourceKind::GitRef,
            "refs/heads/b",
            ReversibilityClass::Exact,
            Some(present("1")),
            present("2"),
        )
        .with_dependencies(vec!["a".to_string()]);

        assert!(matches!(
            coordinator.recover_batch(&[a, b]),
            Err(UniversalRecoveryError::DependencyCycle { .. })
        ));

        let missing = RecoveryRecord::new(
            "x",
            RecoveryResourceKind::GitRef,
            "refs/heads/x",
            ReversibilityClass::Exact,
            Some(present("1")),
            present("2"),
        )
        .with_dependencies(vec!["does-not-exist".to_string()]);

        assert_eq!(
            coordinator.recover_batch(&[missing]),
            Err(UniversalRecoveryError::MissingDependency {
                record_id: "x".to_string(),
                dependency_id: "does-not-exist".to_string(),
            })
        );

        let dup1 = RecoveryRecord::new(
            "dup",
            RecoveryResourceKind::GitRef,
            "refs/heads/1",
            ReversibilityClass::Exact,
            Some(present("1")),
            present("2"),
        );
        let dup2 = RecoveryRecord::new(
            "dup",
            RecoveryResourceKind::GitRef,
            "refs/heads/2",
            ReversibilityClass::Exact,
            Some(present("1")),
            present("2"),
        );

        assert_eq!(
            coordinator.recover_batch(&[dup1, dup2]),
            Err(UniversalRecoveryError::DuplicateRecordId {
                record_id: "dup".to_string(),
            })
        );
    }
}
