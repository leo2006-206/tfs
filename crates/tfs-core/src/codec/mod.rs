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

/// Identity codec for incompressible payloads or raw storage.
pub struct StoreCodec;

impl ByteCodec for StoreCodec {
    fn id(&self) -> &str {
        "store"
    }

    fn compress(&self, input: &[u8], _opts: &CodecOptions) -> Result<Vec<u8>> {
        Ok(input.to_vec())
    }

    fn decompress(&self, input: &[u8], _raw_len: usize) -> Result<Vec<u8>> {
        Ok(input.to_vec())
    }
}

/// Default Zstandard codec with optional dictionary training support.
pub struct ZstdCodec;

impl ByteCodec for ZstdCodec {
    fn id(&self) -> &str {
        "zstd"
    }

    fn compress(&self, input: &[u8], opts: &CodecOptions) -> Result<Vec<u8>> {
        let level = opts.level.unwrap_or(3);
        zstd::bulk::compress(input, level).map_err(|e| TfsError::Codec {
            codec: self.id().to_string(),
            message: e.to_string(),
        })
    }

    fn decompress(&self, input: &[u8], raw_len: usize) -> Result<Vec<u8>> {
        if raw_len == 0 {
            return Ok(Vec::new());
        }
        zstd::bulk::decompress(input, raw_len).map_err(|e| TfsError::Codec {
            codec: self.id().to_string(),
            message: e.to_string(),
        })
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
        if raw_len == 0 {
            return Ok(Vec::new());
        }
        let mut dec = zstd::bulk::Decompressor::with_dictionary(dict).map_err(|e| {
            TfsError::Codec {
                codec: self.id().to_string(),
                message: e.to_string(),
            }
        })?;
        dec.decompress(input, raw_len).map_err(|e| TfsError::Codec {
            codec: self.id().to_string(),
            message: e.to_string(),
        })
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
        if raw_len == 0 {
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
        let level = opts.level.unwrap_or(6).clamp(0, 9) as u32;
        let mut enc = xz2::write::XzEncoder::new(Vec::new(), level);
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
        let mut dec = xz2::read::XzDecoder::new(input);
        let mut out = Vec::with_capacity(raw_len);
        dec.read_to_end(&mut out).map_err(|e| TfsError::Codec {
            codec: self.id().to_string(),
            message: e.to_string(),
        })?;
        Ok(out)
    }
}

/// Thread-safe runtime registry for built-in and user-supplied codecs.
#[derive(Default)]
pub struct CodecRegistry {
    codecs: RwLock<HashMap<String, Arc<dyn ByteCodec>>>,
}

impl CodecRegistry {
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
