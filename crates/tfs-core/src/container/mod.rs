pub mod format;
pub mod reader;
pub mod writer;

pub use format::{
    BlockDesc, Catalog, ChunkDesc, DictDesc, EntryDesc, RoundtripMode, StreamRef, TransformKind,
    sha256_hex,
};
pub use reader::{format_verify_issues, Archive, VerifyIssue, VerifyReport};
pub use writer::{
    count_logical_lines, pack_paths, pack_paths_and_memory, MemoryInput, PackOptions, PackSummary,
};
