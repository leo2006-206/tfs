use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::error::{Result, TfsError};

/// Opaque codec configuration persisted in `.tfs` block metadata.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CodecOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<i32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl CodecOptions {
    pub fn with_level(level: i32) -> Self {
        Self {
            level: Some(level),
            extra: BTreeMap::new(),
        }
    }
}

/// Pluggable Bytes-to-Bytes compression adapter (Zarr v3-inspired).
///
/// Any compressor can be plugged into `tfs` by implementing `id`, `compress`, and `decompress`.
/// Codecs supporting trained dictionaries (such as `zstd`) can additionally override the
/// `*_dict` methods; all other codecs inherit clean no-op defaults.
pub trait ByteCodec: Send + Sync {
    fn id(&self) -> &str;

    fn compress(&self, input: &[u8], opts: &CodecOptions) -> Result<Vec<u8>>;

    fn decompress(&self, input: &[u8], raw_len: usize) -> Result<Vec<u8>>;

    fn supports_dict(&self) -> bool {
        false
    }

    fn train_dict(&self, _samples: &[&[u8]], _max_dict_bytes: usize) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn compress_with_dict(
        &self,
        input: &[u8],
        _dict: &[u8],
        opts: &CodecOptions,
    ) -> Result<Vec<u8>> {
        self.compress(input, opts)
    }

    fn decompress_with_dict(
        &self,
        input: &[u8],
        _dict: &[u8],
        raw_len: usize,
    ) -> Result<Vec<u8>> {
        self.decompress(input, raw_len)
    }
}

/// Hard upper bound on any single decompressed physical block or footer (256 MiB).
pub const MAX_CODEC_DECOMP_BYTES: usize = 256 * 1024 * 1024;

/// Identity codec for incompressible payloads or raw storage.
pub struct StoreCodec;

impl ByteCodec for StoreCodec {
    fn id(&self) -> &str {
        "store"
    }

    fn compress(&self, input: &[u8], _opts: &CodecOptions) -> Result<Vec<u8>> {
        Ok(input.to_vec())
    }

    fn decompress(&self, input: &[u8], raw_len: usize) -> Result<Vec<u8>> {
        if input.len() != raw_len {
            return Err(TfsError::Integrity(format!(
                "store block length mismatch (expected {raw_len}, got {})",
                input.len()
            )));
        }
        Ok(input.to_vec())
    }
}

fn zstd_decompress_bounded(input: &[u8], dict: Option<&[u8]>, raw_len: usize) -> Result<Vec<u8>> {
    if raw_len > MAX_CODEC_DECOMP_BYTES {
        return Err(TfsError::InvalidFormat(format!(
            "declared raw_len {raw_len} exceeds safety limit {MAX_CODEC_DECOMP_BYTES}"
        )));
    }
    if raw_len == 0 {
        let mut dec = match dict {
            Some(d) => zstd::stream::read::Decoder::with_dictionary(input, d),
            None => zstd::stream::read::Decoder::with_buffer(input),
        }
        .map_err(|e| TfsError::Codec {
            codec: "zstd".into(),
            message: e.to_string(),
        })?;
        let mut probe = [0u8; 1];
        let n = dec.read(&mut probe).map_err(|e| TfsError::Codec {
            codec: "zstd".into(),
            message: e.to_string(),
        })?;
        if n != 0 {
            return Err(TfsError::Integrity(
                "zstd stream produced bytes despite raw_len == 0".into(),
            ));
        }
        return Ok(Vec::new());
    }
    // Use streaming bounded read when declared raw_len is disproportionately large relative to input
    let safe_bulk_cap = input.len().saturating_mul(256).max(4 * 1024 * 1024);
    if raw_len <= safe_bulk_cap {
        let res = match dict {
            Some(d) => {
                let mut dec =
                    zstd::bulk::Decompressor::with_dictionary(d).map_err(|e| TfsError::Codec {
                        codec: "zstd".into(),
                        message: e.to_string(),
                    })?;
                dec.decompress(input, raw_len)
            }
            None => zstd::bulk::decompress(input, raw_len),
        };
        return res.map_err(|e| TfsError::Codec {
            codec: "zstd".into(),
            message: e.to_string(),
        });
    }

    let dec = match dict {
        Some(d) => zstd::stream::read::Decoder::with_dictionary(input, d),
        None => zstd::stream::read::Decoder::with_buffer(input),
    }
    .map_err(|e| TfsError::Codec {
        codec: "zstd".into(),
        message: e.to_string(),
    })?;
    let mut out = Vec::with_capacity(input.len().saturating_mul(4).min(1024 * 1024));
    dec.take((raw_len as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| TfsError::Codec {
            codec: "zstd".into(),
            message: e.to_string(),
        })?;
    if out.len() > raw_len {
        return Err(TfsError::Integrity(format!(
            "zstd decompressed output exceeded declared raw_len {raw_len}"
        )));
    }
    Ok(out)
}

/// Default Zstandard codec with optional dictionary training support.
pub struct ZstdCodec;

impl ByteCodec for ZstdCodec {
    fn id(&self) -> &str {
        "zstd"
    }

    fn compress(&self, input: &[u8], opts: &CodecOptions) -> Result<Vec<u8>> {
        let level = opts.level.unwrap_or(3);
        if !(-131_072..=22).contains(&level) {
            return Err(TfsError::Codec {
                codec: self.id().to_string(),
                message: format!("zstd compression level must be in -131072..=22, got {level}"),
            });
        }
        zstd::bulk::compress(input, level).map_err(|e| TfsError::Codec {
            codec: self.id().to_string(),
            message: e.to_string(),
        })
    }

    fn decompress(&self, input: &[u8], raw_len: usize) -> Result<Vec<u8>> {
        zstd_decompress_bounded(input, None, raw_len)
    }

    fn supports_dict(&self) -> bool {
        true
    }

    fn train_dict(&self, samples: &[&[u8]], max_dict_bytes: usize) -> Result<Option<Vec<u8>>> {
        if samples.len() < 8 {
            return Ok(None);
        }
        let dict = zstd::dict::from_samples(samples, max_dict_bytes).map_err(|e| {
            TfsError::Codec {
                codec: self.id().to_string(),
                message: format!("dict training failed: {e}"),
            }
        })?;
        Ok(Some(dict))
    }

    fn compress_with_dict(
        &self,
        input: &[u8],
        dict: &[u8],
        opts: &CodecOptions,
    ) -> Result<Vec<u8>> {
        let level = opts.level.unwrap_or(3);
        if !(-131_072..=22).contains(&level) {
            return Err(TfsError::Codec {
                codec: self.id().to_string(),
                message: format!("zstd compression level must be in -131072..=22, got {level}"),
            });
        }
        let mut comp = zstd::bulk::Compressor::with_dictionary(level, dict).map_err(|e| {
            TfsError::Codec {
                codec: self.id().to_string(),
                message: e.to_string(),
            }
        })?;
        comp.compress(input).map_err(|e| TfsError::Codec {
            codec: self.id().to_string(),
            message: e.to_string(),
        })
    }

    fn decompress_with_dict(
        &self,
        input: &[u8],
        dict: &[u8],
        raw_len: usize,
    ) -> Result<Vec<u8>> {
        zstd_decompress_bounded(input, Some(dict), raw_len)
    }
}

/// Ultra-fast LZ4 codec adapter.
pub struct Lz4Codec;

impl ByteCodec for Lz4Codec {
    fn id(&self) -> &str {
        "lz4"
    }

    fn compress(&self, input: &[u8], _opts: &CodecOptions) -> Result<Vec<u8>> {
        Ok(lz4_flex::block::compress(input))
    }

    fn decompress(&self, input: &[u8], raw_len: usize) -> Result<Vec<u8>> {
        if raw_len > MAX_CODEC_DECOMP_BYTES {
            return Err(TfsError::InvalidFormat(format!(
                "declared raw_len {raw_len} exceeds safety limit {MAX_CODEC_DECOMP_BYTES}"
            )));
        }
        if raw_len == 0 {
            if !input.is_empty() {
                return Err(TfsError::Integrity("non-empty lz4 input for raw_len == 0".into()));
            }
            return Ok(Vec::new());
        }
        lz4_flex::block::decompress(input, raw_len).map_err(|e| TfsError::Codec {
            codec: self.id().to_string(),
            message: e.to_string(),
        })
    }
}

/// High-ratio archival XZ (LZMA2) codec adapter.
pub struct XzCodec;

impl ByteCodec for XzCodec {
    fn id(&self) -> &str {
        "xz"
    }

    fn compress(&self, input: &[u8], opts: &CodecOptions) -> Result<Vec<u8>> {
        let level = opts.level.unwrap_or(6);
        if !(0..=9).contains(&level) {
            return Err(TfsError::Codec {
                codec: self.id().to_string(),
                message: format!("xz compression level must be in 0..=9, got {level}"),
            });
        }
        let mut enc = xz2::write::XzEncoder::new(Vec::new(), level as u32);
        enc.write_all(input).map_err(|e| TfsError::Codec {
            codec: self.id().to_string(),
            message: e.to_string(),
        })?;
        enc.finish().map_err(|e| TfsError::Codec {
            codec: self.id().to_string(),
            message: e.to_string(),
        })
    }

    fn decompress(&self, input: &[u8], raw_len: usize) -> Result<Vec<u8>> {
        if raw_len > MAX_CODEC_DECOMP_BYTES {
            return Err(TfsError::InvalidFormat(format!(
                "declared raw_len {raw_len} exceeds safety limit {MAX_CODEC_DECOMP_BYTES}"
            )));
        }
        let dec = xz2::read::XzDecoder::new(input);
        let mut out = Vec::with_capacity(raw_len.min(1024 * 1024));
        dec.take((raw_len as u64).saturating_add(1))
            .read_to_end(&mut out)
            .map_err(|e| TfsError::Codec {
                codec: self.id().to_string(),
                message: e.to_string(),
            })?;
        if out.len() > raw_len {
            return Err(TfsError::Integrity(format!(
                "xz decompressed stream exceeded declared raw_len {raw_len}"
            )));
        }
        Ok(out)
    }
}

/// Built-in reserved codec IDs that cannot be overwritten or unregistered.
pub const BUILTIN_CODEC_IDS: [&str; 4] = ["store", "zstd", "lz4", "xz"];

/// Thread-safe runtime registry for built-in and user-supplied codecs.
#[derive(Default)]
pub struct CodecRegistry {
    codecs: RwLock<HashMap<String, Arc<dyn ByteCodec>>>,
}

impl CodecRegistry {
    pub fn is_builtin(id: &str) -> bool {
        BUILTIN_CODEC_IDS.contains(&id)
    }

    pub fn with_builtins() -> Self {
        let reg = Self::default();
        reg.register(Arc::new(StoreCodec));
        reg.register(Arc::new(ZstdCodec));
        reg.register(Arc::new(Lz4Codec));
        reg.register(Arc::new(XzCodec));
        reg
    }

    pub fn register(&self, codec: Arc<dyn ByteCodec>) {
        let mut guard = self.codecs.write().expect("codec registry poisoned");
        guard.insert(codec.id().to_string(), codec);
    }

    /// Register a custom codec while refusing to overwrite built-in reserved codecs (`H7`).
    pub fn register_custom(&self, codec: Arc<dyn ByteCodec>) -> Result<()> {
        let id = codec.id();
        if id.trim().is_empty() {
            return Err(TfsError::InvalidFormat("codec id cannot be empty".into()));
        }
        if Self::is_builtin(id) {
            return Err(TfsError::InvalidFormat(format!(
                "cannot overwrite built-in codec '{id}'"
            )));
        }
        let mut guard = self.codecs.write().expect("codec registry poisoned");
        guard.insert(id.to_string(), codec);
        Ok(())
    }

    /// Remove a previously registered custom codec (`M14`). Refuses built-in codecs.
    pub fn unregister(&self, id: &str) -> Result<bool> {
        if Self::is_builtin(id) {
            return Err(TfsError::InvalidFormat(format!(
                "cannot unregister built-in codec '{id}'"
            )));
        }
        let mut guard = self.codecs.write().expect("codec registry poisoned");
        Ok(guard.remove(id).is_some())
    }

    pub fn get(&self, id: &str) -> Result<Arc<dyn ByteCodec>> {
        let guard = self.codecs.read().expect("codec registry poisoned");
        guard
            .get(id)
            .cloned()
            .ok_or_else(|| TfsError::UnknownCodec(id.to_string()))
    }

    pub fn list_ids(&self) -> Vec<String> {
        let guard = self.codecs.read().expect("codec registry poisoned");
        let mut ids: Vec<_> = guard.keys().cloned().collect();
        ids.sort();
        ids
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_builtin_codecs() {
        let reg = CodecRegistry::with_builtins();
        let payload = b"hello world! ".repeat(200);
        for id in ["store", "zstd", "lz4", "xz"] {
            let codec = reg.get(id).unwrap();
            let comp = codec.compress(&payload, &CodecOptions::default()).unwrap();
            let decomp = codec.decompress(&comp, payload.len()).unwrap();
            assert_eq!(decomp, payload, "codec {id} roundtrip failed");
        }
    }

    #[test]
    fn custom_codec_registration() {
        struct ReverseCodec;
        impl ByteCodec for ReverseCodec {
            fn id(&self) -> &str {
                "custom:reverse"
            }
            fn compress(&self, input: &[u8], _opts: &CodecOptions) -> Result<Vec<u8>> {
                Ok(input.iter().rev().copied().collect())
            }
            fn decompress(&self, input: &[u8], _raw_len: usize) -> Result<Vec<u8>> {
                Ok(input.iter().rev().copied().collect())
            }
        }

        let reg = CodecRegistry::with_builtins();
        reg.register(Arc::new(ReverseCodec));
        let codec = reg.get("custom:reverse").unwrap();
        let sample = b"pluggable codec test";
        let comp = codec.compress(sample, &CodecOptions::default()).unwrap();
        assert_eq!(codec.decompress(&comp, sample.len()).unwrap(), sample);
    }
}
