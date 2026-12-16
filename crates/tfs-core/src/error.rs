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

    /// Optional concise, context-aware recovery hint for humans and agents.
    pub fn hint(&self) -> Option<&'static str> {
        match self {
            Self::AlreadyExists(_) => Some("pass --force (-f) to overwrite existing files"),
            Self::Integrity(_) => {
                Some("run 'tfs verify <archive>' to inspect damaged blocks and affected entries")
            }
            Self::NotFound(_) => Some("run 'tfs ls <archive>' to list available member paths"),
            Self::UnknownCodec(_) => {
                Some("built-in codecs are: zstd, lz4, xz, store (run 'tfs codecs' for details)")
            }
            Self::Codec { codec, message } => {
                let low = message.to_ascii_lowercase();
                if low.contains("memory") || low.contains("memlimit") || low.contains("window") {
                    Some("increase --mem-budget (e.g. --mem-budget 256M) or reduce --jobs")
                } else if low.contains("level") {
                    match codec.as_str() {
                        "zstd" => Some(
                            "zstd accepts --level -131072..=22 (default 3); omit --level for default",
                        ),
                        "xz" => Some(
                            "xz accepts --level 0..=9 (default 6); omit --level for default",
                        ),
                        _ => Some("omit --level to use the codec default, or run 'tfs codecs'"),
                    }
                } else {
                    Some("run 'tfs codecs' to inspect registered compression codecs and options")
                }
            }
            Self::InvalidFormat(msg) => {
                if msg.contains("specify a member with") {
                    Some(
                        "run 'tfs ls <archive>' to list member paths, then target '<archive>:<path>'",
                    )
                } else if msg.contains("bad header magic")
                    || msg.contains("bad trailer magic")
                    || msg.contains("file too small to be a .tfs archive")
                {
                    Some(
                        "target is not a valid .tfs archive (pack raw files first with 'tfs pack <file>', or check corruption with 'tfs verify <archive>')",
                    )
                } else if msg.contains("is a directory") {
                    Some("pass a file path to --output (e.g. '-o archive.tfs')")
                } else if msg.contains("cannot overwrite input") {
                    Some("choose a different --output path (e.g. '-o archive.tfs')")
                } else if msg.contains("refusing to overwrite") || msg.contains("refusing to traverse")
                {
                    Some("choose a clean destination directory (-o <dir>) or remove the conflicting path")
                } else if msg.contains("jobs must be")
                    || msg.contains("mem_budget")
                    || msg.contains("byte size")
                {
                    Some("pass e.g. '--jobs 4 --mem-budget 256M' (minimum memory budget is 1M)")
                } else {
                    Some(
                        "check archive integrity with 'tfs verify <archive>' or inspect CLI flags with 'tfs help --json'",
                    )
                }
            }
            Self::Query(msg) => {
                if msg.contains("glob") {
                    Some("run 'tfs help globs' for glob filter examples (e.g. -g '*.csv')")
                } else if msg.contains("invalid regex") || msg.contains("invalid pattern") {
                    Some("pass -F (--fixed-strings) for literal substring matching, or fix regex syntax")
                } else if msg.contains("supports tabular CSV/TSV and JSONL") {
                    Some("use 'tfs grep', 'tfs head', 'tfs slice', or 'tfs cat' for non-tabular text/log files")
                } else if msg.contains("empty filter")
                    || msg.contains("unterminated")
                    || msg.contains("missing closing")
                    || msg.contains("expected ")
                    || msg.contains("unexpected ")
                {
                    Some("run 'tfs help query' for --where expression syntax and operators")
                } else {
                    Some("run 'tfs schema <target>' to inspect columns/keys, or 'tfs help query' for syntax")
                }
            }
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
