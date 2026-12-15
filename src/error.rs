use std::path::PathBuf;
use thiserror::Error;

/// Unified error type for `amg`.
#[derive(Debug, Error)]
#[allow(dead_code)]
pub enum AmgError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("unrecognized or unsupported image format: {0}")]
    UnsupportedFormat(PathBuf),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("{0}")]
    OutputDir(String),

    #[error("invalid image structure: {0}")]
    InvalidImage(String),

    #[error("compression error: {0}")]
    Compression(String),

    #[error("cpio archive error: {0}")]
    Cpio(String),

    #[error("AVB error: {0}")]
    Avb(String),

    #[error("device error: {0}")]
    Device(String),

    #[error("not implemented yet: {0}")]
    NotImplemented(&'static str),
}

pub type Result<T> = std::result::Result<T, AmgError>;
