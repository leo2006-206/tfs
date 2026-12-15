pub mod format;
pub mod reader;
pub mod writer;

pub use format::{
    BlockDesc, Catalog, ChunkDesc, DictDesc, EntryDesc, RoundtripMode, StreamRef, TransformKind,
    sha256_hex,
};
pub use reader::{Archive, VerifyReport};
pub use writer::{count_logical_lines, pack_paths, PackOptions, PackSummary};
