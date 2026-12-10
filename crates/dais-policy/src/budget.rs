//! Cumulative blast-radius budgets for DAIS (`WP05`).
//!
//! Enforces thread-safe, idempotent budget reservations across five dimensions:
//! modified rows, files/resources, API calls, exported bytes, and duration.
//! Unknown or unbounded effects fail closed by default.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use thiserror::Error;

/// Dimension of a cumulative blast-radius budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BudgetDimension {
    /// Number of modified database rows.
    ModifiedRows,
    /// Number of modified or accessed files/resources.
    FilesResources,
    /// Number of external/tool API calls.
    ApiCalls,
    /// Number of exported bytes.
    ExportedBytes,
    /// Cumulative execution duration.
    Duration,
}

impl std::fmt::Display for BudgetDimension {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ModifiedRows => write!(f, "modified_rows"),
            Self::FilesResources => write!(f, "files_resources"),
            Self::ApiCalls => write!(f, "api_calls"),
            Self::ExportedBytes => write!(f, "exported_bytes"),
            Self::Duration => write!(f, "duration_ms"),
        }
    }
}

/// Configured upper bounds for a blast-radius budget scope.
///
/// Defaults to all zeros (fail closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BudgetLimits {
    /// Maximum cumulative modified rows.
    pub modified_rows: u64,
    /// Maximum cumulative files or resources touched.
    pub files_resources: u64,
    /// Maximum cumulative API calls.
    pub api_calls: u64,
    /// Maximum cumulative exported bytes.
    pub exported_bytes: u64,
    /// Maximum cumulative execution duration.
    pub duration: Duration,
}

impl BudgetLimits {
    /// Returns a zero-allowance [`BudgetLimits`] (fail closed).
    #[must_use]
    pub const fn zero() -> Self {
        Self {
            modified_rows: 0,
            files_resources: 0,
            api_calls: 0,
            exported_bytes: 0,
            duration: Duration::ZERO,
        }
    }
}

/// Recorded or estimated resource usage across all budget dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BudgetUsage {
    /// Modified database rows.
    pub modified_rows: u64,
    /// Files or resources touched.
    pub files_resources: u64,
    /// API calls made.
    pub api_calls: u64,
    /// Bytes exported.
    pub exported_bytes: u64,
    /// Execution duration.
    pub duration: Duration,
}

impl BudgetUsage {
    /// Returns zero usage across all dimensions.
    #[must_use]
    pub const fn zero() -> Self {
        Self {
            modified_rows: 0,
            files_resources: 0,
            api_calls: 0,
            exported_bytes: 0,
            duration: Duration::ZERO,
        }
    }

    fn checked_add(self, rhs: Self) -> Option<Self> {
        Some(Self {
            modified_rows: self.modified_rows.checked_add(rhs.modified_rows)?,
            files_resources: self.files_resources.checked_add(rhs.files_resources)?,
            api_calls: self.api_calls.checked_add(rhs.api_calls)?,
            exported_bytes: self.exported_bytes.checked_add(rhs.exported_bytes)?,
            duration: self.duration.checked_add(rhs.duration)?,
        })
    }

    fn saturating_add(self, rhs: Self) -> Self {
        Self {
            modified_rows: self.modified_rows.saturating_add(rhs.modified_rows),
            files_resources: self.files_resources.saturating_add(rhs.files_resources),
            api_calls: self.api_calls.saturating_add(rhs.api_calls),
            exported_bytes: self.exported_bytes.saturating_add(rhs.exported_bytes),
            duration: self.duration.saturating_add(rhs.duration),
        }
    }

    fn saturating_sub(self, rhs: Self) -> Self {
        Self {
            modified_rows: self.modified_rows.saturating_sub(rhs.modified_rows),
            files_resources: self.files_resources.saturating_sub(rhs.files_resources),
            api_calls: self.api_calls.saturating_sub(rhs.api_calls),
            exported_bytes: self.exported_bytes.saturating_sub(rhs.exported_bytes),
            duration: self.duration.saturating_sub(rhs.duration),
        }
    }
}

/// Estimated blast radius for a pending operation.
///
/// [`BudgetEstimate::Unknown`] and [`BudgetEstimate::Unbounded`] fail closed
/// on [`AtomicBudgetTracker::reserve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetEstimate {
    /// Known, bounded upper-bound estimate.
    Bounded(BudgetUsage),
    /// Effect size could not be determined (fails closed).
    Unknown,
    /// Effect size is unbounded (fails closed).
    Unbounded,
}

impl From<BudgetUsage> for BudgetEstimate {
    fn from(usage: BudgetUsage) -> Self {
        Self::Bounded(usage)
    }
}

/// Token representing an active budget reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    id: u64,
    scope_key: String,
    idempotency_key: String,
    estimated: BudgetUsage,
}

impl Reservation {
    /// Unique reservation identifier.
    #[must_use]
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// Scope key this reservation belongs to.
    #[must_use]
    pub fn scope_key(&self) -> &str {
        &self.scope_key
    }

    /// Idempotency key for this operation.
    #[must_use]
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    /// Estimated usage reserved by this token.
    #[must_use]
    pub const fn estimated(&self) -> BudgetUsage {
        self.estimated
    }
}

/// Point-in-time view of a scope's budget state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetSnapshot {
    /// Configured limits for the scope.
    pub limits: BudgetLimits,
    /// Usage already committed by completed operations.
    pub committed: BudgetUsage,
    /// Usage currently held by in-flight reservations.
    pub reserved: BudgetUsage,
    /// Remaining headroom (`limits - (committed + reserved)` saturating at zero).
    pub remaining: BudgetUsage,
}

/// Errors returned by [`AtomicBudgetTracker`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BudgetError {
    /// Empty scope or idempotency key.
    #[error("invalid budget input: {0}")]
    InvalidInput(String),

    /// Operation has an unknown effect size and fails closed.
    #[error("budget reservation denied: effect size is unknown")]
    UnknownEffect,

    /// Operation has an unbounded effect and fails closed.
    #[error("budget reservation denied: effect is unbounded")]
    UnboundedEffect,

    /// Reserving the requested usage would exceed the scope's limit.
    #[error(
        "budget exceeded for scope '{scope_key}' on {dimension}: limit={limit}, current={current}, requested={requested}"
    )]
    BudgetExceeded {
        /// Scope key that exceeded its budget.
        scope_key: String,
        /// Dimension that exceeded its limit.
        dimension: BudgetDimension,
        /// Configured limit for the dimension.
        limit: u64,
        /// Current committed + reserved usage.
        current: u64,
        /// Requested additional usage.
        requested: u64,
    },

    /// Integer overflow while summing usage.
    #[error("budget arithmetic overflow for scope '{scope_key}'")]
    ArithmeticOverflow {
        /// Scope key where overflow occurred.
        scope_key: String,
    },

    /// Same idempotency key reused with mismatched parameters.
    #[error("idempotency conflict for scope '{scope_key}' and key '{idempotency_key}'")]
    IdempotencyConflict {
        /// Scope key.
        scope_key: String,
        /// Conflicting idempotency key.
        idempotency_key: String,
    },

    /// Attempted to release or reuse a reservation that was already committed.
    #[error("reservation already committed for scope '{scope_key}' and key '{idempotency_key}'")]
    AlreadyCommitted {
        /// Scope key.
        scope_key: String,
        /// Idempotency key.
        idempotency_key: String,
    },

    /// Attempted to reserve or commit a reservation that was already released.
    #[error("reservation already released for scope '{scope_key}' and key '{idempotency_key}'")]
    AlreadyReleased {
        /// Scope key.
        scope_key: String,
        /// Idempotency key.
        idempotency_key: String,
    },

    /// Reservation token does not match any tracked reservation.
    #[error("invalid or unknown reservation token")]
    InvalidReservation,

    /// Internal mutex was poisoned (fails closed).
    #[error("budget tracker state lock poisoned")]
    LockPoisoned,
}

#[derive(Debug, Clone)]
enum EntryState {
    Reserved { estimated: BudgetUsage },
    Committed { actual: BudgetUsage },
    Released,
}

#[derive(Debug, Clone)]
struct ReservationEntry {
    id: u64,
    state: EntryState,
}

#[derive(Debug, Clone)]
struct ScopeState {
    limits: BudgetLimits,
    committed: BudgetUsage,
    reserved: BudgetUsage,
    entries: HashMap<String, ReservationEntry>,
}

impl ScopeState {
    fn new(limits: BudgetLimits) -> Self {
        Self {
            limits,
            committed: BudgetUsage::zero(),
            reserved: BudgetUsage::zero(),
            entries: HashMap::new(),
        }
    }

    fn snapshot(&self) -> BudgetSnapshot {
        let total = self.committed.saturating_add(self.reserved);
        let remaining = BudgetUsage {
            modified_rows: self
                .limits
                .modified_rows
                .saturating_sub(total.modified_rows),
            files_resources: self
                .limits
                .files_resources
                .saturating_sub(total.files_resources),
            api_calls: self.limits.api_calls.saturating_sub(total.api_calls),
            exported_bytes: self
                .limits
                .exported_bytes
                .saturating_sub(total.exported_bytes),
            duration: self.limits.duration.saturating_sub(total.duration),
        };
        BudgetSnapshot {
            limits: self.limits,
            committed: self.committed,
            reserved: self.reserved,
            remaining,
        }
    }
}

#[derive(Debug)]
struct TrackerState {
    default_limits: BudgetLimits,
    next_id: u64,
    scopes: HashMap<String, ScopeState>,
}

/// Thread-safe, atomic cumulative blast-radius budget tracker (`WP05`).
#[derive(Debug, Clone)]
pub struct AtomicBudgetTracker {
    state: Arc<Mutex<TrackerState>>,
}

impl AtomicBudgetTracker {
    /// Creates a new tracker using `default_limits` for any scope without explicit limits.
    #[must_use]
    pub fn new(default_limits: BudgetLimits) -> Self {
        Self {
            state: Arc::new(Mutex::new(TrackerState {
                default_limits,
                next_id: 1,
                scopes: HashMap::new(),
            })),
        }
    }

    /// Sets explicit [`BudgetLimits`] for `scope_key`.
    ///
    /// # Errors
    /// Returns [`BudgetError::InvalidInput`] if `scope_key` is empty, or
    /// [`BudgetError::LockPoisoned`] if the internal lock is poisoned.
    pub fn set_scope_limits(
        &self,
        scope_key: &str,
        limits: BudgetLimits,
    ) -> Result<(), BudgetError> {
        if scope_key.trim().is_empty() {
            return Err(BudgetError::InvalidInput(
                "scope_key must not be empty".to_string(),
            ));
        }

        let mut guard = self.state.lock().map_err(|_| BudgetError::LockPoisoned)?;
        let default_limits = guard.default_limits;
        let scope = guard
            .scopes
            .entry(scope_key.to_string())
            .or_insert_with(|| ScopeState::new(default_limits));
        scope.limits = limits;
        Ok(())
    }

    /// Atomically reserves budget for `(scope_key, idempotency_key)`.
    ///
    /// - Unknown or unbounded estimates fail closed.
    /// - Retrying with the same `(scope_key, idempotency_key)` and matching estimate
    ///   is idempotent and never double-counts or resets budget.
    ///
    /// # Errors
    /// Returns [`BudgetError`] if input is invalid, effect is unknown/unbounded,
    /// limits would be exceeded, or an idempotency conflict occurs.
    pub fn reserve(
        &self,
        scope_key: &str,
        idempotency_key: &str,
        estimate: BudgetEstimate,
    ) -> Result<Reservation, BudgetError> {
        if scope_key.trim().is_empty() {
            return Err(BudgetError::InvalidInput(
                "scope_key must not be empty".to_string(),
            ));
        }
        if idempotency_key.trim().is_empty() {
            return Err(BudgetError::InvalidInput(
                "idempotency_key must not be empty".to_string(),
            ));
        }

        let requested = match estimate {
            BudgetEstimate::Bounded(usage) => usage,
            BudgetEstimate::Unknown => return Err(BudgetError::UnknownEffect),
            BudgetEstimate::Unbounded => return Err(BudgetError::UnboundedEffect),
        };

        let mut guard = self.state.lock().map_err(|_| BudgetError::LockPoisoned)?;
        let default_limits = guard.default_limits;
        let next_id = guard.next_id;

        let scope = guard
            .scopes
            .entry(scope_key.to_string())
            .or_insert_with(|| ScopeState::new(default_limits));

        if let Some(existing) = scope.entries.get(idempotency_key) {
            return match existing.state {
                EntryState::Reserved { estimated } => {
                    if estimated == requested {
                        Ok(Reservation {
                            id: existing.id,
                            scope_key: scope_key.to_string(),
                            idempotency_key: idempotency_key.to_string(),
                            estimated,
                        })
                    } else {
                        Err(BudgetError::IdempotencyConflict {
                            scope_key: scope_key.to_string(),
                            idempotency_key: idempotency_key.to_string(),
                        })
                    }
                }
                EntryState::Committed { .. } => Ok(Reservation {
                    id: existing.id,
                    scope_key: scope_key.to_string(),
                    idempotency_key: idempotency_key.to_string(),
                    estimated: requested,
                }),
                EntryState::Released => Err(BudgetError::AlreadyReleased {
                    scope_key: scope_key.to_string(),
                    idempotency_key: idempotency_key.to_string(),
                }),
            };
        }

        let current = scope.committed.checked_add(scope.reserved).ok_or_else(|| {
            BudgetError::ArithmeticOverflow {
                scope_key: scope_key.to_string(),
            }
        })?;

        check_dimension(
            scope_key,
            BudgetDimension::ModifiedRows,
            scope.limits.modified_rows,
            current.modified_rows,
            requested.modified_rows,
        )?;
        check_dimension(
            scope_key,
            BudgetDimension::FilesResources,
            scope.limits.files_resources,
            current.files_resources,
            requested.files_resources,
        )?;
        check_dimension(
            scope_key,
            BudgetDimension::ApiCalls,
            scope.limits.api_calls,
            current.api_calls,
            requested.api_calls,
        )?;
        check_dimension(
            scope_key,
            BudgetDimension::ExportedBytes,
            scope.limits.exported_bytes,
            current.exported_bytes,
            requested.exported_bytes,
        )?;
        check_duration_dimension(
            scope_key,
            scope.limits.duration,
            current.duration,
            requested.duration,
        )?;

        let new_reserved = scope.reserved.checked_add(requested).ok_or_else(|| {
            BudgetError::ArithmeticOverflow {
                scope_key: scope_key.to_string(),
            }
        })?;
        scope.reserved = new_reserved;

        let id = next_id;
        scope.entries.insert(
            idempotency_key.to_string(),
            ReservationEntry {
                id,
                state: EntryState::Reserved {
                    estimated: requested,
                },
            },
        );
        guard.next_id = next_id.saturating_add(1);

        Ok(Reservation {
            id,
            scope_key: scope_key.to_string(),
            idempotency_key: idempotency_key.to_string(),
            estimated: requested,
        })
    }

    /// Commits a reservation, replacing the reserved estimate with `actual_usage`.
    ///
    /// Retrying `commit` with the same reservation and `actual_usage` is idempotent.
    ///
    /// # Errors
    /// Returns [`BudgetError`] if the reservation is unknown, already released,
    /// or committed with different actual usage.
    pub fn commit(
        &self,
        reservation: Reservation,
        actual_usage: BudgetUsage,
    ) -> Result<(), BudgetError> {
        let mut guard = self.state.lock().map_err(|_| BudgetError::LockPoisoned)?;
        let scope = guard
            .scopes
            .get_mut(&reservation.scope_key)
            .ok_or(BudgetError::InvalidReservation)?;

        let entry = scope
            .entries
            .get_mut(&reservation.idempotency_key)
            .ok_or(BudgetError::InvalidReservation)?;

        if entry.id != reservation.id {
            return Err(BudgetError::InvalidReservation);
        }

        match entry.state {
            EntryState::Reserved { estimated } => {
                let new_committed = scope.committed.checked_add(actual_usage).ok_or_else(|| {
                    BudgetError::ArithmeticOverflow {
                        scope_key: reservation.scope_key.clone(),
                    }
                })?;
                scope.reserved = scope.reserved.saturating_sub(estimated);
                scope.committed = new_committed;
                entry.state = EntryState::Committed {
                    actual: actual_usage,
                };
                Ok(())
            }
            EntryState::Committed { actual } => {
                if actual == actual_usage {
                    Ok(())
                } else {
                    Err(BudgetError::IdempotencyConflict {
                        scope_key: reservation.scope_key,
                        idempotency_key: reservation.idempotency_key,
                    })
                }
            }
            EntryState::Released => Err(BudgetError::AlreadyReleased {
                scope_key: reservation.scope_key,
                idempotency_key: reservation.idempotency_key,
            }),
        }
    }

    /// Releases an unused reservation, returning its estimated budget to the scope.
    ///
    /// Retrying `release` on an already-released reservation is idempotent.
    /// Releasing an already-committed reservation fails closed with [`BudgetError::AlreadyCommitted`].
    ///
    /// # Errors
    /// Returns [`BudgetError`] if the reservation is unknown or already committed.
    pub fn release(&self, reservation: Reservation) -> Result<(), BudgetError> {
        let mut guard = self.state.lock().map_err(|_| BudgetError::LockPoisoned)?;
        let scope = guard
            .scopes
            .get_mut(&reservation.scope_key)
            .ok_or(BudgetError::InvalidReservation)?;

        let entry = scope
            .entries
            .get_mut(&reservation.idempotency_key)
            .ok_or(BudgetError::InvalidReservation)?;

        if entry.id != reservation.id {
            return Err(BudgetError::InvalidReservation);
        }

        match entry.state {
            EntryState::Reserved { estimated } => {
                scope.reserved = scope.reserved.saturating_sub(estimated);
                entry.state = EntryState::Released;
                Ok(())
            }
            EntryState::Released => Ok(()),
            EntryState::Committed { .. } => Err(BudgetError::AlreadyCommitted {
                scope_key: reservation.scope_key,
                idempotency_key: reservation.idempotency_key,
            }),
        }
    }

    /// Returns a point-in-time [`BudgetSnapshot`] for `scope_key`.
    ///
    /// # Errors
    /// Returns [`BudgetError::InvalidInput`] if `scope_key` is empty, or
    /// [`BudgetError::LockPoisoned`] if the internal lock is poisoned.
    pub fn snapshot(&self, scope_key: &str) -> Result<BudgetSnapshot, BudgetError> {
        if scope_key.trim().is_empty() {
            return Err(BudgetError::InvalidInput(
                "scope_key must not be empty".to_string(),
            ));
        }

        let guard = self.state.lock().map_err(|_| BudgetError::LockPoisoned)?;
        if let Some(scope) = guard.scopes.get(scope_key) {
            Ok(scope.snapshot())
        } else {
            Ok(ScopeState::new(guard.default_limits).snapshot())
        }
    }
}

fn check_dimension(
    scope_key: &str,
    dimension: BudgetDimension,
    limit: u64,
    current: u64,
    requested: u64,
) -> Result<(), BudgetError> {
    let total = current
        .checked_add(requested)
        .ok_or_else(|| BudgetError::BudgetExceeded {
            scope_key: scope_key.to_string(),
            dimension,
            limit,
            current,
            requested,
        })?;
    if total > limit {
        return Err(BudgetError::BudgetExceeded {
            scope_key: scope_key.to_string(),
            dimension,
            limit,
            current,
            requested,
        });
    }
    Ok(())
}

fn check_duration_dimension(
    scope_key: &str,
    limit: Duration,
    current: Duration,
    requested: Duration,
) -> Result<(), BudgetError> {
    let limit_ms = duration_to_u64_ms(limit);
    let current_ms = duration_to_u64_ms(current);
    let requested_ms = duration_to_u64_ms(requested);

    let total = current
        .checked_add(requested)
        .ok_or_else(|| BudgetError::BudgetExceeded {
            scope_key: scope_key.to_string(),
            dimension: BudgetDimension::Duration,
            limit: limit_ms,
            current: current_ms,
            requested: requested_ms,
        })?;
    if total > limit {
        return Err(BudgetError::BudgetExceeded {
            scope_key: scope_key.to_string(),
            dimension: BudgetDimension::Duration,
            limit: limit_ms,
            current: current_ms,
            requested: requested_ms,
        });
    }
    Ok(())
}

fn duration_to_u64_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};
    use std::thread;

    use super::*;

    fn test_limits() -> BudgetLimits {
        BudgetLimits {
            modified_rows: 100,
            files_resources: 10,
            api_calls: 20,
            exported_bytes: 1024,
            duration: Duration::from_secs(60),
        }
    }

    #[test]
    fn reserve_commit_and_release_update_usage_accurately() {
        let tracker = AtomicBudgetTracker::new(test_limits());

        let r1 = tracker
            .reserve(
                "session-1",
                "op-1",
                BudgetUsage {
                    modified_rows: 40,
                    files_resources: 2,
                    api_calls: 3,
                    exported_bytes: 200,
                    duration: Duration::from_secs(5),
                }
                .into(),
            )
            .expect("first reservation succeeds");

        let snap = tracker.snapshot("session-1").expect("snapshot");
        assert_eq!(snap.reserved.modified_rows, 40);
        assert_eq!(snap.committed.modified_rows, 0);
        assert_eq!(snap.remaining.modified_rows, 60);

        // Commit with actual usage smaller than estimate.
        tracker
            .commit(
                r1,
                BudgetUsage {
                    modified_rows: 25,
                    files_resources: 1,
                    api_calls: 2,
                    exported_bytes: 128,
                    duration: Duration::from_secs(3),
                },
            )
            .expect("commit succeeds");

        let snap = tracker.snapshot("session-1").expect("snapshot");
        assert_eq!(snap.reserved.modified_rows, 0);
        assert_eq!(snap.committed.modified_rows, 25);
        assert_eq!(snap.remaining.modified_rows, 75);
        assert_eq!(snap.committed.exported_bytes, 128);
        assert_eq!(snap.committed.duration, Duration::from_secs(3));

        // Reserve and then release returns headroom.
        let r2 = tracker
            .reserve(
                "session-1",
                "op-2",
                BudgetUsage {
                    modified_rows: 50,
                    ..BudgetUsage::zero()
                }
                .into(),
            )
            .expect("second reservation succeeds");
        assert_eq!(
            tracker
                .snapshot("session-1")
                .expect("snap")
                .remaining
                .modified_rows,
            25
        );

        tracker.release(r2).expect("release succeeds");
        let snap = tracker.snapshot("session-1").expect("snap");
        assert_eq!(snap.reserved.modified_rows, 0);
        assert_eq!(snap.committed.modified_rows, 25);
        assert_eq!(snap.remaining.modified_rows, 75);
    }

    #[test]
    fn fails_closed_on_unknown_unbounded_and_zero_limits() {
        let tracker = AtomicBudgetTracker::new(test_limits());

        assert_eq!(
            tracker.reserve("s1", "k1", BudgetEstimate::Unknown),
            Err(BudgetError::UnknownEffect)
        );
        assert_eq!(
            tracker.reserve("s1", "k2", BudgetEstimate::Unbounded),
            Err(BudgetError::UnboundedEffect)
        );

        // Default zero limits fail closed on any non-zero usage.
        let zero_tracker = AtomicBudgetTracker::new(BudgetLimits::default());
        let err = zero_tracker
            .reserve(
                "s1",
                "k3",
                BudgetUsage {
                    api_calls: 1,
                    ..BudgetUsage::zero()
                }
                .into(),
            )
            .expect_err("zero limits must deny non-zero usage");
        assert!(matches!(
            err,
            BudgetError::BudgetExceeded {
                dimension: BudgetDimension::ApiCalls,
                ..
            }
        ));
    }

    #[test]
    fn fails_closed_on_invalid_keys_and_overflow() {
        let tracker = AtomicBudgetTracker::new(test_limits());
        assert!(matches!(
            tracker.reserve("", "k1", BudgetUsage::zero().into()),
            Err(BudgetError::InvalidInput(_))
        ));
        assert!(matches!(
            tracker.reserve("s1", "   ", BudgetUsage::zero().into()),
            Err(BudgetError::InvalidInput(_))
        ));

        let high_limit = AtomicBudgetTracker::new(BudgetLimits {
            modified_rows: u64::MAX,
            ..BudgetLimits::zero()
        });
        high_limit
            .reserve(
                "s1",
                "k1",
                BudgetUsage {
                    modified_rows: u64::MAX - 5,
                    ..BudgetUsage::zero()
                }
                .into(),
            )
            .expect("first large reservation succeeds");

        let err = high_limit
            .reserve(
                "s1",
                "k2",
                BudgetUsage {
                    modified_rows: 10,
                    ..BudgetUsage::zero()
                }
                .into(),
            )
            .expect_err("overflow must fail closed");
        assert!(matches!(err, BudgetError::BudgetExceeded { .. }));
    }

    #[test]
    fn idempotency_prevents_double_counting_and_budget_reset() {
        let tracker = AtomicBudgetTracker::new(test_limits());
        let est = BudgetUsage {
            modified_rows: 60,
            ..BudgetUsage::zero()
        };

        let r1 = tracker
            .reserve("s1", "idem-1", est.into())
            .expect("initial reserve");
        // Retry with same idempotency_key returns same reservation without double-counting.
        let r1_retry = tracker
            .reserve("s1", "idem-1", est.into())
            .expect("idempotent retry");
        assert_eq!(r1.id(), r1_retry.id());
        assert_eq!(
            tracker.snapshot("s1").expect("snap").reserved.modified_rows,
            60
        );

        // Retry with different estimate is rejected.
        let conflict = tracker.reserve(
            "s1",
            "idem-1",
            BudgetUsage {
                modified_rows: 10,
                ..BudgetUsage::zero()
            }
            .into(),
        );
        assert!(matches!(
            conflict,
            Err(BudgetError::IdempotencyConflict { .. })
        ));

        // Commit is idempotent for identical actual usage.
        let actual = BudgetUsage {
            modified_rows: 45,
            ..BudgetUsage::zero()
        };
        tracker.commit(r1.clone(), actual).expect("first commit");
        tracker
            .commit(r1.clone(), actual)
            .expect("idempotent commit retry");
        assert_eq!(
            tracker
                .snapshot("s1")
                .expect("snap")
                .committed
                .modified_rows,
            45
        );

        // Committing with different actual usage fails.
        assert!(matches!(
            tracker.commit(
                r1.clone(),
                BudgetUsage {
                    modified_rows: 1,
                    ..BudgetUsage::zero()
                }
            ),
            Err(BudgetError::IdempotencyConflict { .. })
        ));

        // Releasing after commit fails closed (cannot reset budget).
        assert!(matches!(
            tracker.release(r1),
            Err(BudgetError::AlreadyCommitted { .. })
        ));
        assert_eq!(
            tracker
                .snapshot("s1")
                .expect("snap")
                .committed
                .modified_rows,
            45
        );

        // Re-reserving a committed idempotency key does not double-count or reset.
        let _r1_after = tracker
            .reserve("s1", "idem-1", est.into())
            .expect("retry after commit");
        assert_eq!(
            tracker
                .snapshot("s1")
                .expect("snap")
                .committed
                .modified_rows,
            45
        );
        assert_eq!(
            tracker.snapshot("s1").expect("snap").reserved.modified_rows,
            0
        );
    }

    #[test]
    fn release_is_idempotent_and_prevents_reuse() {
        let tracker = AtomicBudgetTracker::new(test_limits());
        let est = BudgetUsage {
            files_resources: 4,
            ..BudgetUsage::zero()
        };

        let r = tracker.reserve("s1", "rel-1", est.into()).expect("reserve");
        tracker.release(r.clone()).expect("first release");
        tracker
            .release(r.clone())
            .expect("idempotent second release");

        assert_eq!(
            tracker
                .snapshot("s1")
                .expect("snap")
                .reserved
                .files_resources,
            0
        );

        assert!(matches!(
            tracker.commit(r, est),
            Err(BudgetError::AlreadyReleased { .. })
        ));
        assert!(matches!(
            tracker.reserve("s1", "rel-1", est.into()),
            Err(BudgetError::AlreadyReleased { .. })
        ));
    }

    #[test]
    fn enforces_every_dimension_independently_and_isolates_scopes() {
        let tracker = AtomicBudgetTracker::new(test_limits());

        // Exceed exported_bytes
        assert!(matches!(
            tracker.reserve(
                "scope-a",
                "k1",
                BudgetUsage {
                    exported_bytes: 1025,
                    ..BudgetUsage::zero()
                }
                .into(),
            ),
            Err(BudgetError::BudgetExceeded {
                dimension: BudgetDimension::ExportedBytes,
                ..
            })
        ));

        // Exceed duration
        assert!(matches!(
            tracker.reserve(
                "scope-a",
                "k2",
                BudgetUsage {
                    duration: Duration::from_secs(61),
                    ..BudgetUsage::zero()
                }
                .into(),
            ),
            Err(BudgetError::BudgetExceeded {
                dimension: BudgetDimension::Duration,
                ..
            })
        ));

        // Scope-b has independent limits and usage.
        tracker
            .set_scope_limits(
                "scope-b",
                BudgetLimits {
                    modified_rows: 10,
                    ..test_limits()
                },
            )
            .expect("set scope limits");

        tracker
            .reserve(
                "scope-b",
                "k1",
                BudgetUsage {
                    modified_rows: 10,
                    ..BudgetUsage::zero()
                }
                .into(),
            )
            .expect("scope-b uses its own limit");

        assert!(matches!(
            tracker.reserve(
                "scope-b",
                "k2",
                BudgetUsage {
                    modified_rows: 1,
                    ..BudgetUsage::zero()
                }
                .into(),
            ),
            Err(BudgetError::BudgetExceeded {
                dimension: BudgetDimension::ModifiedRows,
                ..
            })
        ));

        // scope-a is untouched.
        assert_eq!(
            tracker
                .snapshot("scope-a")
                .expect("snap")
                .remaining
                .modified_rows,
            100
        );
    }

    #[test]
    fn concurrent_reservations_never_exceed_budget() {
        let limits = BudgetLimits {
            modified_rows: 100,
            files_resources: 100,
            api_calls: 100,
            exported_bytes: 10_000,
            duration: Duration::from_secs(100),
        };
        let tracker = Arc::new(AtomicBudgetTracker::new(limits));
        let threads = 16;
        let barrier = Arc::new(Barrier::new(threads));

        let mut handles = Vec::with_capacity(threads);
        for i in 0..threads {
            let tracker = Arc::clone(&tracker);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                let res = tracker.reserve(
                    "shared-scope",
                    &format!("worker-{i}"),
                    BudgetUsage {
                        modified_rows: 10,
                        api_calls: 10,
                        ..BudgetUsage::zero()
                    }
                    .into(),
                );
                if let Ok(token) = res {
                    // Simulate work, then commit actual usage of 10 rows.
                    tracker
                        .commit(
                            token,
                            BudgetUsage {
                                modified_rows: 10,
                                api_calls: 10,
                                ..BudgetUsage::zero()
                            },
                        )
                        .expect("commit succeeds");
                    1_u64
                } else {
                    0_u64
                }
            }));
        }

        let mut succeeded = 0_u64;
        for h in handles {
            succeeded += h.join().expect("thread joined");
        }

        // At most 10 workers of 10 rows each can fit in a 100-row budget.
        assert_eq!(succeeded, 10);
        let snap = tracker.snapshot("shared-scope").expect("snapshot");
        assert_eq!(snap.committed.modified_rows, 100);
        assert_eq!(snap.reserved.modified_rows, 0);
        assert_eq!(snap.remaining.modified_rows, 0);
    }

    #[test]
    fn concurrent_idempotent_retries_never_double_count() {
        let tracker = Arc::new(AtomicBudgetTracker::new(test_limits()));
        let threads = 12;
        let barrier = Arc::new(Barrier::new(threads));
        let est = BudgetUsage {
            modified_rows: 30,
            api_calls: 5,
            ..BudgetUsage::zero()
        };

        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let tracker = Arc::clone(&tracker);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                tracker
                    .reserve("shared", "same-key", est.into())
                    .expect("idempotent reserve")
                    .id()
            }));
        }

        let mut ids = Vec::with_capacity(threads);
        for h in handles {
            ids.push(h.join().expect("thread joined"));
        }

        assert!(ids.windows(2).all(|w| w[0] == w[1]));
        let snap = tracker.snapshot("shared").expect("snapshot");
        assert_eq!(snap.reserved.modified_rows, 30);
        assert_eq!(snap.reserved.api_calls, 5);
    }
}
