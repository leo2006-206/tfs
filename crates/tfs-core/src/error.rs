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

impl TfsError {
    /// Stable machine-readable error code for CLI `--json` errors and scripts.
    pub fn code(&self) -> &'static str {
        match self {
            Self::AlreadyExists(_) => "E_EXISTS",
            Self::Integrity(_) => "E_CORRUPT",
            Self::NotFound(_) => "E_NOT_FOUND",
            Self::UnknownCodec(_) | Self::Codec { .. } => "E_CODEC",
            Self::InvalidFormat(_) => "E_FORMAT",
            Self::Query(_) => "E_QUERY",
            Self::Io(e) => match e.kind() {
                std::io::ErrorKind::NotFound => "E_NOT_FOUND",
                std::io::ErrorKind::PermissionDenied => "E_PERMISSION",
                std::io::ErrorKind::AlreadyExists => "E_EXISTS",
                _ => "E_IO",
            },
        }
    }

    /// Optional concise recovery hint for humans and agents.
    pub fn hint(&self) -> Option<&'static str> {
        match self {
            Self::AlreadyExists(_) => Some("pass --force (-f) to overwrite existing files"),
            Self::Integrity(_) => {
                Some("run 'tfs verify <archive>' to inspect damaged blocks and affected entries")
            }
            Self::NotFound(_) => Some("run 'tfs ls <archive>' to list available member paths"),
            Self::UnknownCodec(_) => Some("run 'tfs codecs' to list registered compression codecs"),
            Self::Codec { .. } => None,
            Self::InvalidFormat(_) => {
                Some("check archive integrity with 'tfs verify <archive>' or inspect CLI flags with 'tfs help --json'")
            }
            Self::Query(_) => Some("run 'tfs schema <target>' to inspect column names and JSONL keys"),
            Self::Io(e) => match e.kind() {
                std::io::ErrorKind::NotFound => {
                    Some("check that the input file or archive path exists")
                }
                std::io::ErrorKind::PermissionDenied => {
                    Some("check file and directory permissions")
                }
                std::io::ErrorKind::AlreadyExists => {
                    Some("pass --force (-f) to overwrite existing files")
                }
                _ => None,
            },
        }
    }
}
