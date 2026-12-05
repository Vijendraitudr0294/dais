//! Error types for DAIS.

use std::path::PathBuf;
use thiserror::Error;

/// Top-level error type returned by `dais-core` and downstream crates.
#[derive(Debug, Error)]
pub enum DaisError {
    /// Failed to read a configuration file from disk.
    #[error("could not read config file '{path}': {source}. Check that the file exists and is readable.")]
    ConfigIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Failed to parse `.dais.yaml`.
    #[error("invalid YAML in config: {0}. Fix the syntax in .dais.yaml and try again.")]
    ConfigParse(#[from] serde_yaml::Error),

    /// Configuration failed semantic validation.
    #[error("invalid config: {0}")]
    ConfigValidation(String),
}
