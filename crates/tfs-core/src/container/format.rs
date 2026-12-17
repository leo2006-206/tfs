use serde::{Deserialize, Serialize};

use crate::codec::CodecOptions;
use crate::error::{Result, TfsError};
use crate::sniff::DetectedKind;

pub const HEADER_MAGIC: [u8; 4] = *b"TFS1";
pub const TRAILER_MAGIC: [u8; 4] = *b"1SFT";
pub const TFSC_MAGIC: [u8; 4] = *b"TFSC";
pub const TFSC_VERSION: u8 = 1;
pub const FORMAT_VERSION: u16 = 1;
pub const HEADER_LEN: usize = 16;
pub const TRAILER_LEN: usize = 32;

pub const FOOTER_CODEC_STORE: u8 = 0;
pub const FOOTER_CODEC_ZSTD: u8 = 1;
pub const FOOTER_CODEC_LZ4: u8 = 2;
pub const FOOTER_CODEC_XZ: u8 = 3;

pub fn footer_codec_id_from_tag(tag: u8) -> Result<&'static str> {
    match tag {
        FOOTER_CODEC_STORE => Ok("store"),
        FOOTER_CODEC_ZSTD => Ok("zstd"),
        FOOTER_CODEC_LZ4 => Ok("lz4"),
        FOOTER_CODEC_XZ => Ok("xz"),
        other => Err(TfsError::InvalidFormat(format!(
            "unknown footer codec tag: {other}"
        ))),
    }
}

pub fn footer_codec_tag_from_id(id: &str) -> u8 {
    match id {
        "store" => FOOTER_CODEC_STORE,
        "zstd" => FOOTER_CODEC_ZSTD,
        "lz4" => FOOTER_CODEC_LZ4,
        "xz" => FOOTER_CODEC_XZ,
        _ => FOOTER_CODEC_ZSTD,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoundtripMode {
    Strict,
    Semantic,
}

/// Cryptographic integrity granularity for the archive EOF catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityMode {
    /// Default (Layer A): Full 256-bit SHA-256 stored for every unique file.
    #[default]
    File,
    /// Opt-in (Layer B): Multi-file solid blocks store a 256-bit SHA-256 per block
    /// instead of per tiny file; single-file and multi-block files keep per-file SHA-256.
    Block,
}

impl IntegrityMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Block => "block",
        }
    }
}

/// Runtime integrity side-table decoded alongside `Catalog` from a `TFSC` or CBOR footer.
#[derive(Debug, Clone)]
pub struct CatalogIntegrity {
    pub mode: IntegrityMode,
    /// Uncompressed-payload 256-bit SHA-256 digests for multi-file solid blocks (`block_id -> sha256`).
    pub block_sha256: std::collections::HashMap<u32, [u8; 32]>,
    /// Per-entry flag: `true` if `entry.sha256` was omitted because the entry is covered by `block_sha256`.
    pub entry_sha256_omitted: Vec<bool>,
}

impl CatalogIntegrity {
    pub fn file_default(num_entries: usize) -> Self {
        Self {
            mode: IntegrityMode::File,
            block_sha256: std::collections::HashMap::new(),
            entry_sha256_omitted: vec![false; num_entries],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransformKind {
    Raw,
    Tabular,
    Jsonl,
    JsonTree,
    LogTemplate,
    FrontCode,
}

impl TransformKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Tabular => "tabular",
            Self::Jsonl => "jsonl",
            Self::JsonTree => "json_tree",
            Self::LogTemplate => "log_template",
            Self::FrontCode => "front_code",
        }
    }
}

/// Fixed 16-byte archive header at byte offset 0.
#[derive(Debug, Clone, Copy)]
pub struct ArchiveHeader {
    pub version: u16,
    pub flags: u16,
}

impl ArchiveHeader {
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..4].copy_from_slice(&HEADER_MAGIC);
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6..8].copy_from_slice(&self.flags.to_le_bytes());
        buf
    }

    pub fn from_bytes(buf: &[u8; HEADER_LEN]) -> Result<Self> {
        if buf[0..4] != HEADER_MAGIC {
            return Err(TfsError::InvalidFormat("bad header magic (expected TFS1)".into()));
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != FORMAT_VERSION {
            return Err(TfsError::InvalidFormat(format!(
                "unsupported format version {version} (expected {FORMAT_VERSION})"
            )));
        }
        let flags = u16::from_le_bytes([buf[6], buf[7]]);
        Ok(Self { version, flags })
    }
}

/// Fixed 32-byte archive trailer at EOF.
#[derive(Debug, Clone, Copy)]
pub struct ArchiveTrailer {
    pub footer_offset: u64,
    pub footer_comp_len: u64,
    pub footer_raw_len: u32,
    pub footer_crc32: u32,
    pub footer_codec_tag: u8,
}

impl ArchiveTrailer {
    pub fn to_bytes(&self) -> [u8; TRAILER_LEN] {
        let mut buf = [0u8; TRAILER_LEN];
        buf[0..8].copy_from_slice(&self.footer_offset.to_le_bytes());
        buf[8..16].copy_from_slice(&self.footer_comp_len.to_le_bytes());
        buf[16..20].copy_from_slice(&self.footer_raw_len.to_le_bytes());
        buf[20..24].copy_from_slice(&self.footer_crc32.to_le_bytes());
        buf[24] = self.footer_codec_tag;
        // [25..28] reserved flags
        buf[28..32].copy_from_slice(&TRAILER_MAGIC);
        buf
    }

    pub fn from_bytes(buf: &[u8; TRAILER_LEN]) -> Result<Self> {
        if buf[28..32] != TRAILER_MAGIC {
            return Err(TfsError::InvalidFormat("bad trailer magic (expected 1SFT)".into()));
        }
        Ok(Self {
            footer_offset: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            footer_comp_len: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
            footer_raw_len: u32::from_le_bytes(buf[16..20].try_into().unwrap()),
            footer_crc32: u32::from_le_bytes(buf[20..24].try_into().unwrap()),
            footer_codec_tag: buf[24],
        })
    }
}

/// Compact CBOR byte-string serialization for 32-byte SHA-256 digests.
mod serde_bytes32 {
    use serde::{de, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(val)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = [u8; 32];
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a 32-byte SHA-256 digest")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into()
                    .map_err(|_| E::invalid_length(v.len(), &"32 bytes"))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = [0u8; 32];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &"32 bytes"))?;
                }
                Ok(out)
            }
        }
        d.deserialize_bytes(Visitor)
    }
}

/// Optional byte-string helper for CBOR payloads.
mod serde_opt_bytes {
    use serde::{de, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match val {
            Some(b) => s.serialize_some(&BytesWrapper(b)),
            None => s.serialize_none(),
        }
    }

    struct BytesWrapper<'a>(&'a [u8]);
    impl serde::Serialize for BytesWrapper<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bytes(self.0)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        struct OptVisitor;
        impl<'de> de::Visitor<'de> for OptVisitor {
            type Value = Option<Vec<u8>>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("optional byte string")
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_some<D2: Deserializer<'de>>(self, d2: D2) -> Result<Self::Value, D2::Error> {
                struct BytesVisitor;
                impl<'de> de::Visitor<'de> for BytesVisitor {
                    type Value = Vec<u8>;
                    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                        f.write_str("byte string")
                    }
                    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                        Ok(v.to_vec())
                    }
                    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                        Ok(v)
                    }
                }
                d2.deserialize_byte_buf(BytesVisitor).map(Some)
            }
        }
        d.deserialize_option(OptVisitor)
    }
}

/// Trained dictionary descriptor in the Dictionary Section.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DictDesc {
    pub dict_id: u32,
    pub codec_id: String,
    pub offset: u64,
    pub len: u32,
    pub crc32: u32,
}

/// Physical compressed block descriptor in the Data Blocks Section.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockDesc {
    pub block_id: u32,
    pub offset: u64,
    pub comp_len: u64,
    pub raw_len: u64,
    pub codec_id: String,
    #[serde(default, skip_serializing_if = "is_default_opts")]
    pub codec_opts: CodecOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dict_id: Option<u32>,
    pub crc32: u32,
}

fn is_default_opts(opts: &CodecOptions) -> bool {
    opts.level.is_none() && opts.extra.is_empty()
}

/// Reference to a slice inside a physical compressed block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamRef {
    pub role: String,
    pub block_id: u32,
    pub offset_in_block: u64,
    pub len: u64,
}

/// Forward-compatible intra-chunk seek frame span (Roadmap TODO).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameSpan {
    pub raw_offset: u64,
    pub raw_len: u64,
    pub comp_offset: u64,
    pub comp_len: u64,
}

/// Forward-compatible column min/max zone map (Roadmap TODO).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnZoneMap {
    pub column: String,
    pub min_val: String,
    pub max_val: String,
    pub null_count: u64,
}

/// Logical chunk of an entry (supports line-range skipping and per-column streams).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkDesc {
    pub raw_offset: u64,
    pub raw_len: u64,
    pub line_start: u64,
    pub line_count: u64,
    pub transform: TransformKind,
    #[serde(default, with = "serde_opt_bytes", skip_serializing_if = "Option::is_none")]
    pub transform_meta: Option<Vec<u8>>,
    pub streams: Vec<StreamRef>,
    /// Reserved for Roadmap TODO: seekable intra-chunk frame offsets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seek_table: Option<Vec<FrameSpan>>,
    /// Reserved for Roadmap TODO: predicate pushdown zone maps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_maps: Option<Vec<ColumnZoneMap>>,
}

/// Metadata for a single file stored inside a `.tfs` archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryDesc {
    pub path: String,
    pub raw_size: u64,
    #[serde(with = "serde_bytes32")]
    pub sha256: [u8; 32],
    pub mtime_unix_s: i64,
    pub unix_mode: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_count: Option<u64>,
    pub kind: DetectedKind,
    pub roundtrip_mode: RoundtripMode,
    /// If present, this entry is an exact SHA-256 duplicate of `entries[idx]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_of: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunks: Vec<ChunkDesc>,
}

/// Top-level CBOR Catalog stored at the footer of a `.tfs` archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Catalog {
    pub format_version: u16,
    pub creator: String,
    pub created_unix_s: u64,
    pub default_codec: String,
    #[serde(default)]
    pub dicts: Vec<DictDesc>,
    #[serde(default)]
    pub blocks: Vec<BlockDesc>,
    #[serde(default)]
    pub entries: Vec<EntryDesc>,
    /// Reserved for Roadmap TODO: copy-on-write streaming append chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_footer_offset: Option<u64>,
}

pub fn sha256_hex(digest: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}
