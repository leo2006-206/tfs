use thiserror::Error;

pub type Result<T> = std::result::Result<T, TfsError>;

#[derive(Debug, Error)]
pub enum TfsError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("codec error ({codec}): {message}")]
    Codec { codec: String, message: String },

    #[error("unknown codec: {0}")]
    UnknownCodec(String),

    #[error("invalid archive format: {0}")]
    InvalidFormat(String),

    #[error("integrity check failed: {0}")]
    Integrity(String),

    #[error("entry not found: {0}")]
    NotFound(String),

    #[error("{0}")]
    AlreadyExists(String),

    #[error("query error: {0}")]
    Query(String),
}
