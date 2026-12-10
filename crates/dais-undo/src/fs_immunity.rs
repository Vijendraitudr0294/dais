//! Filesystem immunity for DAIS (WP08): workspace scoping, before-image capture,
//! and conflict-aware atomic file restoration.
//!
//! Security invariants:
//! - All paths are validated against an explicit [`WorkspaceScope`] root.
//! - Path traversal (`..`), null bytes, and external symlink escapes (including
//!   dangling external symlinks and intermediate symlink directories) are rejected.
//! - Non-regular files (directories, FIFOs, sockets, devices) and files exceeding
//!   the configured size limit are rejected.
//! - File contents and secrets are never included in `Debug`, `Display`, or error
//!   messages; only digests, paths, and byte counts are surfaced.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Default maximum file size (16 MiB) allowed for before-image capture and restore.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors produced by filesystem immunity operations.
#[derive(Debug, Error)]
pub enum FsImmunityError {
    /// The workspace root does not exist, is not a directory, or cannot be canonicalized.
    #[error("invalid workspace root '{path}': {reason}")]
    InvalidWorkspaceRoot { path: String, reason: String },

    /// The workspace configuration is invalid (e.g., zero max file size).
    #[error("invalid workspace configuration: {0}")]
    InvalidConfig(String),

    /// The supplied path is empty, contains null bytes, or attempts directory traversal.
    #[error("path traversal or invalid path rejected for '{path}': {reason}")]
    PathTraversal { path: String, reason: String },

    /// A symlink along the path points outside the workspace scope.
    #[error("external symlink escape rejected for '{path}'")]
    SymlinkEscape { path: String },

    /// The resolved path falls outside the workspace scope.
    #[error("path '{path}' escapes workspace scope")]
    OutsideWorkspace { path: String },

    /// The target path is the workspace root itself rather than a file inside it.
    #[error("path '{path}' refers to the workspace root directory")]
    IsWorkspaceRoot { path: String },

    /// The target exists but is not a regular file.
    #[error("unsupported file type at '{path}' (expected regular file)")]
    UnsupportedFileType { path: String },

    /// The file exceeds the configured maximum size limit.
    #[error("file '{path}' size {size} bytes exceeds limit of {max_bytes} bytes")]
    FileTooLarge {
        path: String,
        size: u64,
        max_bytes: u64,
    },

    /// The target file does not exist when an existing file was required.
    #[error("file not found at '{path}'")]
    NotFound { path: String },

    /// The before-image record is malformed or inconsistent.
    #[error("invalid before-image for '{path}': {reason}")]
    InvalidBeforeImage { path: String, reason: String },

    /// Underlying I/O failure.
    #[error("filesystem I/O error at '{path}': {reason}")]
    Io { path: String, reason: String },
}

/// Explicitly bounded workspace root and policy limits for filesystem immunity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceScope {
    root: PathBuf,
    max_file_bytes: u64,
}

impl WorkspaceScope {
    /// Creates a new [`WorkspaceScope`] after canonicalizing `root` and verifying it is a directory.
    pub fn new(root: impl AsRef<Path>, max_file_bytes: u64) -> Result<Self, FsImmunityError> {
        if max_file_bytes == 0 {
            return Err(FsImmunityError::InvalidConfig(
                "max_file_bytes must be greater than zero".to_string(),
            ));
        }

        let raw_root = root.as_ref();
        let canonical_root =
            fs::canonicalize(raw_root).map_err(|err| FsImmunityError::InvalidWorkspaceRoot {
                path: raw_root.display().to_string(),
                reason: err.to_string(),
            })?;

        let meta =
            fs::metadata(&canonical_root).map_err(|err| FsImmunityError::InvalidWorkspaceRoot {
                path: canonical_root.display().to_string(),
                reason: err.to_string(),
            })?;

        if !meta.is_dir() {
            return Err(FsImmunityError::InvalidWorkspaceRoot {
                path: canonical_root.display().to_string(),
                reason: "workspace root must be a directory".to_string(),
            });
        }

        Ok(Self {
            root: canonical_root,
            max_file_bytes,
        })
    }

    /// Creates a new [`WorkspaceScope`] using [`DEFAULT_MAX_FILE_BYTES`].
    pub fn with_default_limit(root: impl AsRef<Path>) -> Result<Self, FsImmunityError> {
        Self::new(root, DEFAULT_MAX_FILE_BYTES)
    }

    /// Returns the canonicalized workspace root path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the maximum file size in bytes permitted by this scope.
    pub fn max_file_bytes(&self) -> u64 {
        self.max_file_bytes
    }
}

/// Captured file permissions, portable across platforms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePermissions {
    /// Whether the file is marked read-only.
    pub readonly: bool,
    /// Raw POSIX mode bits when captured on a Unix platform.
    pub unix_mode: Option<u32>,
}

/// Captured file metadata (no file contents).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadata {
    /// File length in bytes.
    pub size: u64,
    /// Last-modified timestamp seconds since Unix epoch, if available.
    pub modified_unix_secs: Option<u64>,
    /// Sub-second nanoseconds of last-modified timestamp, if available.
    pub modified_unix_nanos: Option<u32>,
    /// Captured file permissions.
    pub permissions: FilePermissions,
}

/// Captured before-image of a file within a [`WorkspaceScope`].
///
/// Custom [`fmt::Debug`] omits raw file bytes and logs only path, existence,
/// SHA-256 digest, metadata, and byte count.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileBeforeImage {
    /// Path relative to the workspace root.
    pub relative_path: PathBuf,
    /// Whether the file existed at capture time.
    pub existed: bool,
    /// Lowercase hex SHA-256 digest of the file contents when `existed == true`.
    pub sha256: Option<String>,
    /// File metadata and permissions when `existed == true`.
    pub metadata: Option<FileMetadata>,
    /// Captured raw bytes when `existed == true`.
    pub content: Option<Vec<u8>>,
    /// Unix timestamp (seconds) when the before-image was captured.
    pub captured_at_unix_secs: u64,
}

impl fmt::Debug for FileBeforeImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileBeforeImage")
            .field("relative_path", &self.relative_path)
            .field("existed", &self.existed)
            .field("sha256", &self.sha256)
            .field("metadata", &self.metadata)
            .field("content_len", &self.content.as_ref().map(Vec::len))
            .field("captured_at_unix_secs", &self.captured_at_unix_secs)
            .finish()
    }
}

/// Reason a restore was skipped due to a newer modification or unexpected state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictReason {
    /// The file on disk was modified after the agent's expected after-image.
    ModifiedAfterAgent,
    /// The file was expected to exist on disk, but is now missing.
    MissingOnDisk,
    /// The file was expected to be deleted, but was recreated on disk.
    RecreatedAfterDelete,
}

/// Result of [`restore_file_safe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestoreOutcome {
    /// The file was atomically restored to its before-image state.
    Restored {
        relative_path: PathBuf,
        restored_sha256: Option<String>,
    },
    /// The file on disk already matched the before-image state; no write performed.
    AlreadyRestored {
        relative_path: PathBuf,
        sha256: Option<String>,
    },
    /// Newer human modifications or unexpected state detected; file was preserved untouched.
    Conflict {
        relative_path: PathBuf,
        reason: ConflictReason,
        current_digest: Option<String>,
        expected_after_digest: Option<String>,
        before_digest: Option<String>,
    },
}

/// Validated canonical path inside a [`WorkspaceScope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedWorkspacePath {
    /// Canonical path inside `scope.root()`.
    pub canonical_path: PathBuf,
    /// Path relative to `scope.root()`.
    pub relative_path: PathBuf,
    /// Whether the target currently exists on disk.
    pub exists: bool,
}

/// Validates that `candidate` lies strictly within `scope`, has no path traversal,
/// does not escape via symlinks (including intermediate or dangling symlinks),
/// is a regular file (if it exists), and does not exceed `scope.max_file_bytes()`.
pub fn validate_workspace_path(
    scope: &WorkspaceScope,
    candidate: impl AsRef<Path>,
) -> Result<ValidatedWorkspacePath, FsImmunityError> {
    let raw = candidate.as_ref();
    let raw_str = raw.to_string_lossy();
    if raw_str.is_empty() {
        return Err(FsImmunityError::PathTraversal {
            path: String::new(),
            reason: "empty path".to_string(),
        });
    }
    if raw_str.contains('\0') {
        return Err(FsImmunityError::PathTraversal {
            path: raw_str.into_owned(),
            reason: "null byte in path".to_string(),
        });
    }

    // Reject explicit parent-directory traversal components in the input path.
    for comp in raw.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(FsImmunityError::PathTraversal {
                path: raw.display().to_string(),
                reason: "parent directory traversal ('..') is forbidden".to_string(),
            });
        }
    }

    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        scope.root.join(raw)
    };

    // Walk components from the workspace root down to detect any symlink escapes
    // (including intermediate symlinked directories and dangling symlinks).
    let canonical_target = resolve_within_scope(scope, &joined, raw)?;

    if canonical_target == scope.root {
        return Err(FsImmunityError::IsWorkspaceRoot {
            path: raw.display().to_string(),
        });
    }

    let relative_path = canonical_target
        .strip_prefix(&scope.root)
        .map(Path::to_path_buf)
        .map_err(|_| FsImmunityError::OutsideWorkspace {
            path: raw.display().to_string(),
        })?;

    match fs::symlink_metadata(&canonical_target) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(FsImmunityError::UnsupportedFileType {
                    path: relative_path.display().to_string(),
                });
            }
            if meta.len() > scope.max_file_bytes {
                return Err(FsImmunityError::FileTooLarge {
                    path: relative_path.display().to_string(),
                    size: meta.len(),
                    max_bytes: scope.max_file_bytes,
                });
            }
            Ok(ValidatedWorkspacePath {
                canonical_path: canonical_target,
                relative_path,
                exists: true,
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(ValidatedWorkspacePath {
            canonical_path: canonical_target,
            relative_path,
            exists: false,
        }),
        Err(err) => Err(FsImmunityError::Io {
            path: relative_path.display().to_string(),
            reason: err.to_string(),
        }),
    }
}

/// Captures a [`FileBeforeImage`] for an existing regular file within `scope`.
pub fn capture_before_image(
    scope: &WorkspaceScope,
    path: impl AsRef<Path>,
) -> Result<FileBeforeImage, FsImmunityError> {
    let validated = validate_workspace_path(scope, path.as_ref())?;
    if !validated.exists {
        return Err(FsImmunityError::NotFound {
            path: validated.relative_path.display().to_string(),
        });
    }

    let mut file = File::open(&validated.canonical_path).map_err(|err| FsImmunityError::Io {
        path: validated.relative_path.display().to_string(),
        reason: err.to_string(),
    })?;

    let meta = file.metadata().map_err(|err| FsImmunityError::Io {
        path: validated.relative_path.display().to_string(),
        reason: err.to_string(),
    })?;

    if !meta.is_file() {
        return Err(FsImmunityError::UnsupportedFileType {
            path: validated.relative_path.display().to_string(),
        });
    }
    if meta.len() > scope.max_file_bytes {
        return Err(FsImmunityError::FileTooLarge {
            path: validated.relative_path.display().to_string(),
            size: meta.len(),
            max_bytes: scope.max_file_bytes,
        });
    }

    // Read at most max_file_bytes + 1 to guard against concurrent growth (TOCTOU).
    let mut content = Vec::with_capacity(meta.len() as usize);
    (&mut file)
        .take(scope.max_file_bytes.saturating_add(1))
        .read_to_end(&mut content)
        .map_err(|err| FsImmunityError::Io {
            path: validated.relative_path.display().to_string(),
            reason: err.to_string(),
        })?;

    if (content.len() as u64) > scope.max_file_bytes {
        return Err(FsImmunityError::FileTooLarge {
            path: validated.relative_path.display().to_string(),
            size: content.len() as u64,
            max_bytes: scope.max_file_bytes,
        });
    }

    let digest = sha256_hex(&content);
    let file_metadata = extract_metadata(&meta, content.len() as u64);

    Ok(FileBeforeImage {
        relative_path: validated.relative_path,
        existed: true,
        sha256: Some(digest),
        metadata: Some(file_metadata),
        content: Some(content),
        captured_at_unix_secs: now_unix_secs(),
    })
}

/// Captures a [`FileBeforeImage`] representing a file that did not exist prior to an agent action.
pub fn capture_absent_before_image(
    scope: &WorkspaceScope,
    path: impl AsRef<Path>,
) -> Result<FileBeforeImage, FsImmunityError> {
    let validated = validate_workspace_path(scope, path.as_ref())?;
    if validated.exists {
        return capture_before_image(scope, &validated.relative_path);
    }

    Ok(FileBeforeImage {
        relative_path: validated.relative_path,
        existed: false,
        sha256: None,
        metadata: None,
        content: None,
        captured_at_unix_secs: now_unix_secs(),
    })
}

/// Restores a file from `before` atomically if and only if the current on-disk state
/// matches `expected_after_digest`.
///
/// If the file on disk has been modified since the agent's action (e.g., by a newer
/// human edit), the file is preserved untouched and [`RestoreOutcome::Conflict`] is returned.
pub fn restore_file_safe(
    scope: &WorkspaceScope,
    before: &FileBeforeImage,
    expected_after_digest: Option<&str>,
) -> Result<RestoreOutcome, FsImmunityError> {
    let validated = validate_workspace_path(scope, &before.relative_path)?;

    let current_digest = if validated.exists {
        let bytes = fs::read(&validated.canonical_path).map_err(|err| FsImmunityError::Io {
            path: validated.relative_path.display().to_string(),
            reason: err.to_string(),
        })?;
        Some(sha256_hex(&bytes))
    } else {
        None
    };

    if before.existed {
        let content =
            before
                .content
                .as_ref()
                .ok_or_else(|| FsImmunityError::InvalidBeforeImage {
                    path: before.relative_path.display().to_string(),
                    reason: "existed=true but content is missing".to_string(),
                })?;
        let before_digest =
            before
                .sha256
                .as_ref()
                .ok_or_else(|| FsImmunityError::InvalidBeforeImage {
                    path: before.relative_path.display().to_string(),
                    reason: "existed=true but sha256 is missing".to_string(),
                })?;
        let metadata =
            before
                .metadata
                .as_ref()
                .ok_or_else(|| FsImmunityError::InvalidBeforeImage {
                    path: before.relative_path.display().to_string(),
                    reason: "existed=true but metadata is missing".to_string(),
                })?;

        if (content.len() as u64) > scope.max_file_bytes {
            return Err(FsImmunityError::FileTooLarge {
                path: validated.relative_path.display().to_string(),
                size: content.len() as u64,
                max_bytes: scope.max_file_bytes,
            });
        }

        // Verify the before-image's own integrity before writing it back.
        let computed_before = sha256_hex(content);
        if &computed_before != before_digest {
            return Err(FsImmunityError::InvalidBeforeImage {
                path: before.relative_path.display().to_string(),
                reason: "before-image content digest mismatch".to_string(),
            });
        }

        match (expected_after_digest, current_digest.as_deref()) {
            (Some(expected), Some(current)) => {
                if current == expected {
                    atomic_write_with_permissions(
                        &validated.canonical_path,
                        &validated.relative_path,
                        content,
                        &metadata.permissions,
                    )?;
                    return Ok(RestoreOutcome::Restored {
                        relative_path: validated.relative_path,
                        restored_sha256: Some(before_digest.clone()),
                    });
                }
                if current == before_digest {
                    return Ok(RestoreOutcome::AlreadyRestored {
                        relative_path: validated.relative_path,
                        sha256: Some(before_digest.clone()),
                    });
                }
                Ok(RestoreOutcome::Conflict {
                    relative_path: validated.relative_path,
                    reason: ConflictReason::ModifiedAfterAgent,
                    current_digest: Some(current.to_string()),
                    expected_after_digest: Some(expected.to_string()),
                    before_digest: Some(before_digest.clone()),
                })
            }
            (Some(expected), None) => Ok(RestoreOutcome::Conflict {
                relative_path: validated.relative_path,
                reason: ConflictReason::MissingOnDisk,
                current_digest: None,
                expected_after_digest: Some(expected.to_string()),
                before_digest: Some(before_digest.clone()),
            }),
            (None, None) => {
                atomic_write_with_permissions(
                    &validated.canonical_path,
                    &validated.relative_path,
                    content,
                    &metadata.permissions,
                )?;
                Ok(RestoreOutcome::Restored {
                    relative_path: validated.relative_path,
                    restored_sha256: Some(before_digest.clone()),
                })
            }
            (None, Some(current)) => {
                if current == before_digest {
                    return Ok(RestoreOutcome::AlreadyRestored {
                        relative_path: validated.relative_path,
                        sha256: Some(before_digest.clone()),
                    });
                }
                Ok(RestoreOutcome::Conflict {
                    relative_path: validated.relative_path,
                    reason: ConflictReason::RecreatedAfterDelete,
                    current_digest: Some(current.to_string()),
                    expected_after_digest: None,
                    before_digest: Some(before_digest.clone()),
                })
            }
        }
    } else {
        // Before-image was absent (agent created the file).
        match (expected_after_digest, current_digest.as_deref()) {
            (Some(expected), Some(current)) => {
                if current == expected {
                    fs::remove_file(&validated.canonical_path).map_err(|err| {
                        FsImmunityError::Io {
                            path: validated.relative_path.display().to_string(),
                            reason: err.to_string(),
                        }
                    })?;
                    return Ok(RestoreOutcome::Restored {
                        relative_path: validated.relative_path,
                        restored_sha256: None,
                    });
                }
                Ok(RestoreOutcome::Conflict {
                    relative_path: validated.relative_path,
                    reason: ConflictReason::ModifiedAfterAgent,
                    current_digest: Some(current.to_string()),
                    expected_after_digest: Some(expected.to_string()),
                    before_digest: None,
                })
            }
            (_, None) => Ok(RestoreOutcome::AlreadyRestored {
                relative_path: validated.relative_path,
                sha256: None,
            }),
            (None, Some(current)) => Ok(RestoreOutcome::Conflict {
                relative_path: validated.relative_path,
                reason: ConflictReason::RecreatedAfterDelete,
                current_digest: Some(current.to_string()),
                expected_after_digest: None,
                before_digest: None,
            }),
        }
    }
}

/// Computes the lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use fmt::Write as _;
        // Writing to a String cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn resolve_within_scope(
    scope: &WorkspaceScope,
    joined: &Path,
    raw_for_err: &Path,
) -> Result<PathBuf, FsImmunityError> {
    // First check that the lexical path starts with scope.root (or canonicalize prefix).
    // On platforms where scope.root has a canonical prefix, `joined` constructed from
    // `scope.root.join(relative)` already starts with `scope.root`, whereas an absolute
    // `raw` path might not.
    let rel = if joined.starts_with(&scope.root) {
        joined
            .strip_prefix(&scope.root)
            .map(Path::to_path_buf)
            .map_err(|_| FsImmunityError::OutsideWorkspace {
                path: raw_for_err.display().to_string(),
            })?
    } else {
        // Attempt to canonicalize the nearest existing ancestor of `joined` to see if
        // it aliases inside `scope.root` (e.g. non-canonical root alias like /var -> /private/var).
        let (existing, rest) = split_existing_ancestor(joined).map_err(|err| match err {
            FsImmunityError::Io { .. } => FsImmunityError::OutsideWorkspace {
                path: raw_for_err.display().to_string(),
            },
            other => other,
        })?;
        let canon_existing =
            fs::canonicalize(&existing).map_err(|_| FsImmunityError::OutsideWorkspace {
                path: raw_for_err.display().to_string(),
            })?;
        if !canon_existing.starts_with(&scope.root) {
            return Err(FsImmunityError::OutsideWorkspace {
                path: raw_for_err.display().to_string(),
            });
        }
        let mut rebuilt = canon_existing;
        for c in rest {
            rebuilt.push(c);
        }
        rebuilt
            .strip_prefix(&scope.root)
            .map(Path::to_path_buf)
            .map_err(|_| FsImmunityError::OutsideWorkspace {
                path: raw_for_err.display().to_string(),
            })?
    };

    // Walk component-by-component from `scope.root` checking symlinks at each step.
    let mut cur = scope.root.clone();
    for comp in rel.components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(part) => cur.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(FsImmunityError::PathTraversal {
                    path: raw_for_err.display().to_string(),
                    reason: "invalid path component".to_string(),
                });
            }
        }

        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let resolved = resolve_symlink_target(&cur, raw_for_err)?;
                    if !resolved.starts_with(&scope.root) {
                        return Err(FsImmunityError::SymlinkEscape {
                            path: raw_for_err.display().to_string(),
                        });
                    }
                    cur = resolved;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Component does not exist yet; keep walking remaining components lexically.
            }
            Err(err) => {
                return Err(FsImmunityError::Io {
                    path: raw_for_err.display().to_string(),
                    reason: err.to_string(),
                });
            }
        }
    }

    if !cur.starts_with(&scope.root) {
        return Err(FsImmunityError::OutsideWorkspace {
            path: raw_for_err.display().to_string(),
        });
    }

    Ok(cur)
}

fn resolve_symlink_target(
    symlink_path: &Path,
    raw_for_err: &Path,
) -> Result<PathBuf, FsImmunityError> {
    // First try full canonicalize (works for non-dangling symlinks).
    match fs::canonicalize(symlink_path) {
        Ok(canon) => Ok(canon),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // Dangling symlink: read the link target and canonicalize its nearest existing ancestor.
            let target = fs::read_link(symlink_path).map_err(|e| FsImmunityError::Io {
                path: raw_for_err.display().to_string(),
                reason: e.to_string(),
            })?;
            let abs_target = if target.is_absolute() {
                target
            } else {
                symlink_path
                    .parent()
                    .map(|p| p.join(&target))
                    .unwrap_or(target)
            };
            let normalized = normalize_lexical(&abs_target);
            let (existing, rest) = split_existing_ancestor(&normalized)?;
            let mut canon = fs::canonicalize(&existing).map_err(|e| FsImmunityError::Io {
                path: raw_for_err.display().to_string(),
                reason: e.to_string(),
            })?;
            for part in rest {
                canon.push(part);
            }
            Ok(canon)
        }
        Err(err) => Err(FsImmunityError::Io {
            path: raw_for_err.display().to_string(),
            reason: err.to_string(),
        }),
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(_) | Component::RootDir | Component::Prefix(_) => {
                out.push(comp.as_os_str());
            }
        }
    }
    out
}

fn split_existing_ancestor(path: &Path) -> Result<(PathBuf, Vec<OsString>), FsImmunityError> {
    let mut cur = path.to_path_buf();
    let mut tail = Vec::new();
    while !cur.exists() {
        let name = cur
            .file_name()
            .map(std::ffi::OsStr::to_os_string)
            .ok_or_else(|| FsImmunityError::Io {
                path: path.display().to_string(),
                reason: "no existing ancestor directory".to_string(),
            })?;
        tail.push(name);
        if !cur.pop() {
            return Err(FsImmunityError::Io {
                path: path.display().to_string(),
                reason: "no existing ancestor directory".to_string(),
            });
        }
    }
    tail.reverse();
    Ok((cur, tail))
}

fn extract_metadata(meta: &fs::Metadata, size: u64) -> FileMetadata {
    let (modified_unix_secs, modified_unix_nanos) = match meta.modified() {
        Ok(mtime) => match mtime.duration_since(UNIX_EPOCH) {
            Ok(dur) => (Some(dur.as_secs()), Some(dur.subsec_nanos())),
            Err(_) => (None, None),
        },
        Err(_) => (None, None),
    };

    let perms = meta.permissions();
    #[cfg(unix)]
    let unix_mode = {
        use std::os::unix::fs::PermissionsExt as _;
        Some(perms.mode())
    };
    #[cfg(not(unix))]
    let unix_mode = None;

    FileMetadata {
        size,
        modified_unix_secs,
        modified_unix_nanos,
        permissions: FilePermissions {
            readonly: perms.readonly(),
            unix_mode,
        },
    }
}

fn atomic_write_with_permissions(
    target_path: &Path,
    relative_path: &Path,
    content: &[u8],
    permissions: &FilePermissions,
) -> Result<(), FsImmunityError> {
    let parent = target_path.parent().ok_or_else(|| FsImmunityError::Io {
        path: relative_path.display().to_string(),
        reason: "target path has no parent directory".to_string(),
    })?;

    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|err| FsImmunityError::Io {
            path: relative_path.display().to_string(),
            reason: err.to_string(),
        })?;
    }

    let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".dais-restore-{}-{seq}.tmp", std::process::id());
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        tmp_file.write_all(content)?;
        tmp_file.flush()?;
        tmp_file.sync_all()?;

        apply_permissions(&tmp_path, permissions)?;
        fs::rename(&tmp_path, target_path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(FsImmunityError::Io {
            path: relative_path.display().to_string(),
            reason: err.to_string(),
        });
    }

    #[cfg(unix)]
    if let Ok(dir_file) = File::open(parent) {
        let _ = dir_file.sync_all();
    }

    Ok(())
}

fn apply_permissions(path: &Path, permissions: &FilePermissions) -> std::io::Result<()> {
    #[cfg(unix)]
    if let Some(mode) = permissions.unix_mode {
        use std::os::unix::fs::PermissionsExt as _;
        return fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }

    let mut perms = fs::metadata(path)?.permissions();
    perms.set_readonly(permissions.readonly);
    fs::set_permissions(path, perms)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "dais-fs-immunity-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self { path: dir }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn workspace_scope_rejects_traversal_and_outside_paths() {
        let ws = TempDir::new("traversal");
        let outside = TempDir::new("outside");
        fs::write(outside.path.join("secret.txt"), b"top-secret").expect("write outside");
        fs::create_dir_all(ws.path.join("sub")).expect("create sub");
        fs::write(ws.path.join("sub/ok.txt"), b"hello").expect("write ok");

        let scope = WorkspaceScope::with_default_limit(&ws.path).expect("scope");

        assert!(matches!(
            validate_workspace_path(&scope, "../outside/secret.txt"),
            Err(FsImmunityError::PathTraversal { .. })
        ));
        assert!(matches!(
            validate_workspace_path(&scope, "sub/../../outside/secret.txt"),
            Err(FsImmunityError::PathTraversal { .. })
        ));
        assert!(matches!(
            validate_workspace_path(&scope, "sub\0evil.txt"),
            Err(FsImmunityError::PathTraversal { .. })
        ));
        assert!(matches!(
            validate_workspace_path(&scope, outside.path.join("secret.txt")),
            Err(FsImmunityError::OutsideWorkspace { .. })
        ));
        assert!(matches!(
            validate_workspace_path(&scope, &ws.path),
            Err(FsImmunityError::IsWorkspaceRoot { .. })
        ));

        let valid = validate_workspace_path(&scope, "sub/ok.txt").expect("valid path");
        assert!(valid.exists);
        assert_eq!(valid.relative_path, PathBuf::from("sub/ok.txt"));
    }

    #[cfg(unix)]
    #[test]
    fn workspace_scope_rejects_external_symlink_escapes() {
        use std::os::unix::fs::symlink;

        let ws = TempDir::new("symlink-ws");
        let outside = TempDir::new("symlink-out");
        let secret_file = outside.path.join("secret.txt");
        fs::write(&secret_file, b"classified").expect("write outside secret");

        // Direct symlink to external file.
        symlink(&secret_file, ws.path.join("escape_file.txt")).expect("symlink file");
        // Intermediate symlinked directory escaping workspace.
        symlink(&outside.path, ws.path.join("escape_dir")).expect("symlink dir");
        // Dangling symlink pointing outside workspace.
        symlink(
            outside.path.join("nonexistent.txt"),
            ws.path.join("dangling_escape.txt"),
        )
        .expect("dangling symlink");

        // Internal symlink inside workspace should be permitted.
        fs::write(ws.path.join("real.txt"), b"internal").expect("write real");
        symlink(ws.path.join("real.txt"), ws.path.join("internal_link.txt"))
            .expect("internal symlink");

        let scope = WorkspaceScope::with_default_limit(&ws.path).expect("scope");

        assert!(matches!(
            validate_workspace_path(&scope, "escape_file.txt"),
            Err(FsImmunityError::SymlinkEscape { .. })
        ));
        assert!(matches!(
            validate_workspace_path(&scope, "escape_dir/secret.txt"),
            Err(FsImmunityError::SymlinkEscape { .. })
        ));
        assert!(matches!(
            validate_workspace_path(&scope, "dangling_escape.txt"),
            Err(FsImmunityError::SymlinkEscape { .. })
        ));
        assert!(matches!(
            capture_before_image(&scope, "escape_file.txt"),
            Err(FsImmunityError::SymlinkEscape { .. })
        ));

        let internal = validate_workspace_path(&scope, "internal_link.txt").expect("internal ok");
        assert_eq!(internal.relative_path, PathBuf::from("real.txt"));
    }

    #[test]
    fn workspace_scope_enforces_max_size_and_file_type() {
        let ws = TempDir::new("maxsize");
        fs::create_dir_all(ws.path.join("dir")).expect("mkdir");
        fs::write(ws.path.join("small.txt"), b"12345").expect("write small");
        fs::write(ws.path.join("large.bin"), vec![b'x'; 64]).expect("write large");

        let scope = WorkspaceScope::new(&ws.path, 16).expect("scope");

        assert!(matches!(
            validate_workspace_path(&scope, "dir"),
            Err(FsImmunityError::UnsupportedFileType { .. })
        ));
        assert!(matches!(
            capture_before_image(&scope, "large.bin"),
            Err(FsImmunityError::FileTooLarge {
                size: 64,
                max_bytes: 16,
                ..
            })
        ));
        let ok = capture_before_image(&scope, "small.txt").expect("small ok");
        assert_eq!(ok.sha256.as_deref(), Some(sha256_hex(b"12345").as_str()));
    }

    #[test]
    fn capture_and_atomic_restore_preserves_content_and_permissions() {
        let ws = TempDir::new("restore");
        let file_path = ws.path.join("config.toml");
        let original = b"mode = \"strict\"\n";
        fs::write(&file_path, original).expect("write original");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&file_path, fs::Permissions::from_mode(0o640))
                .expect("set mode 0640");
        }

        let scope = WorkspaceScope::with_default_limit(&ws.path).expect("scope");
        let before = capture_before_image(&scope, "config.toml").expect("capture");
        assert!(before.existed);
        assert_eq!(
            before.sha256.as_deref(),
            Some(sha256_hex(original).as_str())
        );

        // Debug output must never leak file contents.
        let debug_str = format!("{before:?}");
        assert!(!debug_str.contains("strict"));

        // Simulate agent overwriting the file.
        let agent_bytes = b"mode = \"permissive\"\n";
        fs::write(&file_path, agent_bytes).expect("agent write");
        let after_digest = sha256_hex(agent_bytes);

        let outcome =
            restore_file_safe(&scope, &before, Some(&after_digest)).expect("restore succeeds");
        assert_eq!(
            outcome,
            RestoreOutcome::Restored {
                relative_path: PathBuf::from("config.toml"),
                restored_sha256: before.sha256.clone(),
            }
        );
        assert_eq!(fs::read(&file_path).expect("read restored"), original);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&file_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o640);
        }

        // Repeated restore is idempotent.
        let second = restore_file_safe(&scope, &before, Some(&after_digest)).expect("second");
        assert_eq!(
            second,
            RestoreOutcome::AlreadyRestored {
                relative_path: PathBuf::from("config.toml"),
                sha256: before.sha256.clone(),
            }
        );
    }

    #[test]
    fn restore_preserves_newer_human_edit_as_conflict() {
        let ws = TempDir::new("conflict");
        let file_path = ws.path.join("app.rs");
        let original = b"fn main() { println!(\"v1\"); }\n";
        fs::write(&file_path, original).expect("write original");

        let scope = WorkspaceScope::with_default_limit(&ws.path).expect("scope");
        let before = capture_before_image(&scope, "app.rs").expect("capture");

        // Agent modifies file.
        let agent_edit = b"fn main() { println!(\"agent\"); }\n";
        fs::write(&file_path, agent_edit).expect("agent write");
        let expected_after_digest = sha256_hex(agent_edit);

        // Human subsequently edits the same file.
        let human_edit = b"fn main() { println!(\"human_fix\"); }\n";
        fs::write(&file_path, human_edit).expect("human write");
        let human_digest = sha256_hex(human_edit);

        let outcome =
            restore_file_safe(&scope, &before, Some(&expected_after_digest)).expect("restore call");
        assert_eq!(
            outcome,
            RestoreOutcome::Conflict {
                relative_path: PathBuf::from("app.rs"),
                reason: ConflictReason::ModifiedAfterAgent,
                current_digest: Some(human_digest),
                expected_after_digest: Some(expected_after_digest),
                before_digest: before.sha256.clone(),
            }
        );

        // Newer human edit MUST be preserved intact on disk.
        assert_eq!(fs::read(&file_path).expect("read"), human_edit);
    }

    #[test]
    fn restore_handles_deleted_file_and_absent_before_image() {
        let ws = TempDir::new("delete-and-create");
        let scope = WorkspaceScope::with_default_limit(&ws.path).expect("scope");

        // 1. Agent deletes an existing file; restore brings it back.
        let doomed = ws.path.join("doomed.txt");
        fs::write(&doomed, b"important").expect("write doomed");
        let before_delete = capture_before_image(&scope, "doomed.txt").expect("capture");
        fs::remove_file(&doomed).expect("agent delete");

        let restored = restore_file_safe(&scope, &before_delete, None).expect("restore deleted");
        assert!(matches!(restored, RestoreOutcome::Restored { .. }));
        assert_eq!(fs::read(&doomed).expect("read"), b"important");

        // 2. Agent creates a brand new file; restore removes it if unmodified.
        let created = ws.path.join("created.txt");
        let before_create = capture_absent_before_image(&scope, "created.txt").expect("absent");
        assert!(!before_create.existed);

        let agent_created = b"generated by agent";
        fs::write(&created, agent_created).expect("create");
        let after_digest = sha256_hex(agent_created);

        let removed =
            restore_file_safe(&scope, &before_create, Some(&after_digest)).expect("undo create");
        assert_eq!(
            removed,
            RestoreOutcome::Restored {
                relative_path: PathBuf::from("created.txt"),
                restored_sha256: None,
            }
        );
        assert!(!created.exists());
    }
}
