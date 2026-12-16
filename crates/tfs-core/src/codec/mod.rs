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

/// Runtime resource limits applied to a single codec compress/decompress invocation.
///
/// Not persisted in `.tfs` archive metadata; used by `pack` / `unpack` when `--mem-budget` is set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CodecResourceLimits {
    /// Soft per-invocation memory budget in bytes (e.g., caps compressor window/dictionary
    /// size or enforces decoder memory limits). `None` uses codec defaults.
    pub max_mem_bytes: Option<u64>,
}

/// Minimum allowed user-configured memory budget (1 MiB).
pub const MIN_MEM_BUDGET_BYTES: u64 = 1024 * 1024;

/// Upper bound on user-requested worker threads to prevent accidental thread-explosion DoS.
pub fn max_allowed_jobs() -> usize {
    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    avail.saturating_mul(4).clamp(64, 256)
}

/// Validate an optional user-specified worker count (`1..=max_allowed_jobs()`).
pub fn validate_jobs(jobs: Option<usize>) -> Result<()> {
    if let Some(n) = jobs {
        if n == 0 {
            return Err(TfsError::InvalidFormat(
                "jobs must be >= 1 (omit --jobs to auto-detect CPU cores)".into(),
            ));
        }
        let max_j = max_allowed_jobs();
        if n > max_j {
            return Err(TfsError::InvalidFormat(format!(
                "jobs ({n}) exceeds maximum allowed ({max_j}); omit --jobs to auto-detect CPU cores"
            )));
        }
    }
    Ok(())
}

/// Parse a human-readable byte size string such as `"64M"`, `"512MiB"`, `"1.5G"`, or `"67108864"`.
///
/// Uses binary (1024-based) multipliers (`K`/`KB`/`KiB`, `M`/`MB`/`MiB`, `G`/`GB`/`GiB`, `T`/`TB`/`TiB`)
/// for consistency with `tfs` size reporting.
pub fn parse_byte_size(spec: &str) -> Result<u64> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(TfsError::InvalidFormat(
            "byte size cannot be empty (expected e.g. '64M', '512MiB', '2G', or integer bytes)"
                .into(),
        ));
    }
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    let (num_part, unit_part) = trimmed.split_at(split_idx);
    if num_part.is_empty() || num_part == "." {
        return Err(TfsError::InvalidFormat(format!(
            "invalid byte size '{spec}' (expected e.g. '64M', '512MiB', '2G', or integer bytes)"
        )));
    }
    let mult: u64 = match unit_part.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" | "tib" => 1024 * 1024 * 1024 * 1024,
        other => {
            return Err(TfsError::InvalidFormat(format!(
                "unknown byte size unit '{other}' in '{spec}' (use B, K/KiB, M/MiB, G/GiB, or T/TiB)"
            )));
        }
    };

    let bytes = if num_part.contains('.') {
        let val: f64 = num_part.parse().map_err(|_| {
            TfsError::InvalidFormat(format!(
                "invalid byte size '{spec}' (expected e.g. '64M', '1.5G', or integer bytes)"
            ))
        })?;
        if !val.is_finite() || val < 0.0 {
            return Err(TfsError::InvalidFormat(format!(
                "invalid byte size '{spec}' (must be a positive finite number)"
            )));
        }
        let scaled = val * (mult as f64);
        let rounded = scaled.round();
        // Note: `u64::MAX as f64` rounds up to 2^64, so `>=` rejects saturation at 2^64.
        if !rounded.is_finite() || rounded >= (u64::MAX as f64) {
            return Err(TfsError::InvalidFormat(format!(
                "byte size '{spec}' overflows 64-bit integer"
            )));
        }
        rounded as u64
    } else {
        let val: u64 = num_part.parse().map_err(|_| {
            TfsError::InvalidFormat(format!(
                "invalid byte size '{spec}' (expected e.g. '64M', '512MiB', '2G', or integer bytes)"
            ))
        })?;
        val.checked_mul(mult).ok_or_else(|| {
            TfsError::InvalidFormat(format!("byte size '{spec}' overflows 64-bit integer"))
        })?
    };

    if bytes == 0 {
        return Err(TfsError::InvalidFormat(format!(
            "byte size '{spec}' must be greater than 0"
        )));
    }
    Ok(bytes)
}

/// Pluggable Bytes-to-Bytes compression adapter (Zarr v3-inspired).
///
/// Any compressor can be plugged into `tfs` by implementing `id`, `compress`, and `decompress`.
/// Codecs supporting trained dictionaries (such as `zstd`) can additionally override the
/// `*_dict` methods; codecs supporting memory-bounded tuning can override the `*_with_limits`
/// methods. All other codecs inherit clean defaults.
pub trait ByteCodec: Send + Sync {
    fn id(&self) -> &str;

    fn compress(&self, input: &[u8], opts: &CodecOptions) -> Result<Vec<u8>>;

    fn decompress(&self, input: &[u8], raw_len: usize) -> Result<Vec<u8>>;

    /// Minimum comfortable encoder working-set overhead per worker thread (excluding input/output buffers).
    fn min_compress_mem_bytes(&self, _opts: &CodecOptions) -> u64 {
        4 * 1024 * 1024
    }

    /// Minimum comfortable decoder working-set overhead per worker thread.
    fn min_decompress_mem_bytes(&self) -> u64 {
        2 * 1024 * 1024
    }

    fn compress_with_limits(
        &self,
        input: &[u8],
        opts: &CodecOptions,
        _limits: CodecResourceLimits,
    ) -> Result<Vec<u8>> {
        self.compress(input, opts)
    }

    fn decompress_with_limits(
        &self,
        input: &[u8],
        raw_len: usize,
        _limits: CodecResourceLimits,
    ) -> Result<Vec<u8>> {
        self.decompress(input, raw_len)
    }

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

    fn compress_with_dict_and_limits(
        &self,
        input: &[u8],
        dict: &[u8],
        opts: &CodecOptions,
        _limits: CodecResourceLimits,
    ) -> Result<Vec<u8>> {
        self.compress_with_dict(input, dict, opts)
    }

    fn decompress_with_dict(
        &self,
        input: &[u8],
        _dict: &[u8],
        raw_len: usize,
    ) -> Result<Vec<u8>> {
        self.decompress(input, raw_len)
    }

    fn decompress_with_dict_and_limits(
        &self,
        input: &[u8],
        dict: &[u8],
        raw_len: usize,
        _limits: CodecResourceLimits,
    ) -> Result<Vec<u8>> {
        self.decompress_with_dict(input, dict, raw_len)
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

    fn min_compress_mem_bytes(&self, _opts: &CodecOptions) -> u64 {
        256 * 1024
    }

    fn min_decompress_mem_bytes(&self) -> u64 {
        256 * 1024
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

fn zstd_window_log_for_budget(max_mem: u64, is_compress: bool) -> u32 {
    if is_compress {
        // High zstd levels allocate roughly ~8x window size in match-finder tables + window.
        let window_bytes = (max_mem / 8).clamp(1024, 128 * 1024 * 1024);
        (63 - window_bytes.leading_zeros()).clamp(10, 27)
    } else {
        // Decoder window allocation is 2^window_log_max.
        let window_bytes = max_mem.clamp(1024, 1024 * 1024 * 1024);
        (63 - window_bytes.leading_zeros()).clamp(10, 30)
    }
}

/// Conservative upper bound on libzstd's default `windowLog` for `(level, input_len)` so
/// `--mem-budget` only lowers `windowLog` below the preset default and never inflates it.
fn zstd_default_window_log(level: i32, input_len: usize) -> u32 {
    let level_wlog: u32 = if level <= 1 {
        19
    } else if level == 2 {
        20
    } else if level <= 4 {
        21
    } else if level <= 15 {
        22
    } else if level <= 19 {
        23
    } else if level == 20 {
        25
    } else if level == 21 {
        26
    } else {
        27
    };
    let input_wlog: u32 = if input_len <= 1024 {
        10
    } else {
        let p2 = input_len.next_power_of_two();
        p2.trailing_zeros().clamp(10, 27)
    };
    level_wlog.min(input_wlog)
}

fn zstd_compress_with_limits_inner(
    input: &[u8],
    dict: Option<&[u8]>,
    opts: &CodecOptions,
    limits: CodecResourceLimits,
) -> Result<Vec<u8>> {
    let level = opts.level.unwrap_or(3);
    if !(-131_072..=22).contains(&level) {
        return Err(TfsError::Codec {
            codec: "zstd".into(),
            message: format!("zstd compression level must be in -131072..=22, got {level}"),
        });
    }
    let Some(max_mem) = limits.max_mem_bytes else {
        return match dict {
            None => zstd::bulk::compress(input, level).map_err(|e| TfsError::Codec {
                codec: "zstd".into(),
                message: e.to_string(),
            }),
            Some(d) => {
                let mut comp =
                    zstd::bulk::Compressor::with_dictionary(level, d).map_err(|e| TfsError::Codec {
                        codec: "zstd".into(),
                        message: e.to_string(),
                    })?;
                comp.compress(input).map_err(|e| TfsError::Codec {
                    codec: "zstd".into(),
                    message: e.to_string(),
                })
            }
        };
    };

    let default_wlog = zstd_default_window_log(level, input.len());
    let capped_wlog = zstd_window_log_for_budget(max_mem, true);
    let cap_tables = max_mem < 16 * 1024 * 1024 && level > 12;
    if capped_wlog >= default_wlog && !cap_tables {
        // Budget is already generous for this level & input size; preserve exact default preset behavior!
        return zstd_compress_with_limits_inner(input, dict, opts, CodecResourceLimits::default());
    }

    let mut comp = match dict {
        Some(d) => zstd::bulk::Compressor::with_dictionary(level, d),
        None => zstd::bulk::Compressor::new(level),
    }
    .map_err(|e| TfsError::Codec {
        codec: "zstd".into(),
        message: e.to_string(),
    })?;
    if capped_wlog < default_wlog {
        comp.window_log(capped_wlog).map_err(|e| TfsError::Codec {
            codec: "zstd".into(),
            message: e.to_string(),
        })?;
    }
    if cap_tables {
        let tbl_log = capped_wlog.min(default_wlog).min(18).max(10);
        let _ = comp.set_parameter(zstd::zstd_safe::CParameter::HashLog(tbl_log));
        let _ = comp.set_parameter(zstd::zstd_safe::CParameter::ChainLog(tbl_log));
    }
    comp.compress(input).map_err(|e| TfsError::Codec {
        codec: "zstd".into(),
        message: e.to_string(),
    })
}

fn zstd_decompress_bounded(
    input: &[u8],
    dict: Option<&[u8]>,
    raw_len: usize,
    max_mem_bytes: Option<u64>,
) -> Result<Vec<u8>> {
    if raw_len > MAX_CODEC_DECOMP_BYTES {
        return Err(TfsError::InvalidFormat(format!(
            "declared raw_len {raw_len} exceeds safety limit {MAX_CODEC_DECOMP_BYTES}"
        )));
    }
    let wlog_max = max_mem_bytes.map(|m| zstd_window_log_for_budget(m, false));

    if raw_len == 0 {
        let mut dec = match dict {
            Some(d) => zstd::stream::read::Decoder::with_dictionary(input, d),
            None => zstd::stream::read::Decoder::with_buffer(input),
        }
        .map_err(|e| TfsError::Codec {
            codec: "zstd".into(),
            message: e.to_string(),
        })?;
        if let Some(wl) = wlog_max {
            dec.window_log_max(wl).map_err(|e| TfsError::Codec {
                codec: "zstd".into(),
                message: e.to_string(),
            })?;
        }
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
    // Use streaming bounded read when memory limit is active (libzstd enforces `ZSTD_d_windowLogMax`
    // only in streaming `ZSTD_decompressStream`, not bulk `ZSTD_decompressDCtx`), or when declared
    // raw_len is disproportionately large relative to input.
    let safe_bulk_cap = input.len().saturating_mul(256).max(4 * 1024 * 1024);
    if wlog_max.is_none() && raw_len <= safe_bulk_cap {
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

    let mut dec = match dict {
        Some(d) => zstd::stream::read::Decoder::with_dictionary(input, d),
        None => zstd::stream::read::Decoder::with_buffer(input),
    }
    .map_err(|e| TfsError::Codec {
        codec: "zstd".into(),
        message: e.to_string(),
    })?;
    if let Some(wl) = wlog_max {
        dec.window_log_max(wl).map_err(|e| TfsError::Codec {
            codec: "zstd".into(),
            message: e.to_string(),
        })?;
    }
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

    fn min_compress_mem_bytes(&self, opts: &CodecOptions) -> u64 {
        let level = opts.level.unwrap_or(3);
        if level >= 16 {
            16 * 1024 * 1024
        } else if level >= 8 {
            8 * 1024 * 1024
        } else {
            2 * 1024 * 1024
        }
    }

    fn min_decompress_mem_bytes(&self) -> u64 {
        4 * 1024 * 1024
    }

    fn compress(&self, input: &[u8], opts: &CodecOptions) -> Result<Vec<u8>> {
        zstd_compress_with_limits_inner(input, None, opts, CodecResourceLimits::default())
    }

    fn compress_with_limits(
        &self,
        input: &[u8],
        opts: &CodecOptions,
        limits: CodecResourceLimits,
    ) -> Result<Vec<u8>> {
        zstd_compress_with_limits_inner(input, None, opts, limits)
    }

    fn decompress(&self, input: &[u8], raw_len: usize) -> Result<Vec<u8>> {
        zstd_decompress_bounded(input, None, raw_len, None)
    }

    fn decompress_with_limits(
        &self,
        input: &[u8],
        raw_len: usize,
        limits: CodecResourceLimits,
    ) -> Result<Vec<u8>> {
        zstd_decompress_bounded(input, None, raw_len, limits.max_mem_bytes)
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
        zstd_compress_with_limits_inner(input, Some(dict), opts, CodecResourceLimits::default())
    }

    fn compress_with_dict_and_limits(
        &self,
        input: &[u8],
        dict: &[u8],
        opts: &CodecOptions,
        limits: CodecResourceLimits,
    ) -> Result<Vec<u8>> {
        zstd_compress_with_limits_inner(input, Some(dict), opts, limits)
    }

    fn decompress_with_dict(
        &self,
        input: &[u8],
        dict: &[u8],
        raw_len: usize,
    ) -> Result<Vec<u8>> {
        zstd_decompress_bounded(input, Some(dict), raw_len, None)
    }

    fn decompress_with_dict_and_limits(
        &self,
        input: &[u8],
        dict: &[u8],
        raw_len: usize,
        limits: CodecResourceLimits,
    ) -> Result<Vec<u8>> {
        zstd_decompress_bounded(input, Some(dict), raw_len, limits.max_mem_bytes)
    }
}

/// Ultra-fast LZ4 codec adapter.
pub struct Lz4Codec;

impl ByteCodec for Lz4Codec {
    fn id(&self) -> &str {
        "lz4"
    }

    fn min_compress_mem_bytes(&self, _opts: &CodecOptions) -> u64 {
        512 * 1024
    }

    fn min_decompress_mem_bytes(&self) -> u64 {
        512 * 1024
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

/// Default liblzma LZMA2 dictionary sizes for presets 0..=9.
const XZ_PRESET_DICT_SIZES: [u32; 10] = [
    256 * 1024,       // 0 (~3 MiB enc)
    1024 * 1024,      // 1 (~9 MiB enc)
    2 * 1024 * 1024,  // 2 (~17 MiB enc)
    4 * 1024 * 1024,  // 3 (~32 MiB enc)
    4 * 1024 * 1024,  // 4 (~48 MiB enc)
    8 * 1024 * 1024,  // 5 (~94 MiB enc)
    8 * 1024 * 1024,  // 6 (~94 MiB enc)
    16 * 1024 * 1024, // 7 (~186 MiB enc)
    32 * 1024 * 1024, // 8 (~370 MiB enc)
    64 * 1024 * 1024, // 9 (~674 MiB enc)
];

fn xz_capped_dict_size(level: u32, max_mem: u64) -> u32 {
    let default_dict = XZ_PRESET_DICT_SIZES[level.min(9) as usize];
    // Approximate liblzma encoder working set: ~8x dict for fast HC4 (0..=3), ~12x dict for BT4 (4..=9)
    let (overhead, mult) = if level <= 3 {
        (2 * 1024 * 1024u64, 8u64)
    } else {
        (4 * 1024 * 1024u64, 12u64)
    };
    let budget_dict = max_mem.saturating_sub(overhead) / mult;
    let clamped = (budget_dict.min(default_dict as u64) as u32).clamp(64 * 1024, 64 * 1024 * 1024);
    // Round down to a clean power of two (optimal for LZMA2 match finders)
    let pow2 = 1u32 << (31 - clamped.leading_zeros());
    pow2.max(64 * 1024).min(default_dict)
}

/// High-ratio archival XZ (LZMA2) codec adapter.
pub struct XzCodec;

impl ByteCodec for XzCodec {
    fn id(&self) -> &str {
        "xz"
    }

    fn min_compress_mem_bytes(&self, opts: &CodecOptions) -> u64 {
        let level = opts.level.unwrap_or(6).clamp(0, 9) as u32;
        if level <= 2 {
            4 * 1024 * 1024
        } else if level <= 5 {
            8 * 1024 * 1024
        } else {
            16 * 1024 * 1024
        }
    }

    fn min_decompress_mem_bytes(&self) -> u64 {
        8 * 1024 * 1024
    }

    fn compress(&self, input: &[u8], opts: &CodecOptions) -> Result<Vec<u8>> {
        self.compress_with_limits(input, opts, CodecResourceLimits::default())
    }

    fn compress_with_limits(
        &self,
        input: &[u8],
        opts: &CodecOptions,
        limits: CodecResourceLimits,
    ) -> Result<Vec<u8>> {
        let level = opts.level.unwrap_or(6);
        if !(0..=9).contains(&level) {
            return Err(TfsError::Codec {
                codec: self.id().to_string(),
                message: format!("xz compression level must be in 0..=9, got {level}"),
            });
        }
        let level_u32 = level as u32;
        let mut enc = if let Some(max_mem) = limits.max_mem_bytes {
            let default_dict = XZ_PRESET_DICT_SIZES[level_u32 as usize];
            let capped_dict = xz_capped_dict_size(level_u32, max_mem);
            if capped_dict < default_dict {
                let mut lzma_opts = xz2::stream::LzmaOptions::new_preset(level_u32).map_err(|e| {
                    TfsError::Codec {
                        codec: self.id().to_string(),
                        message: e.to_string(),
                    }
                })?;
                lzma_opts.dict_size(capped_dict);
                let mut filters = xz2::stream::Filters::new();
                filters.lzma2(&lzma_opts);
                let stream = xz2::stream::Stream::new_stream_encoder(
                    &filters,
                    xz2::stream::Check::Crc64,
                )
                .map_err(|e| TfsError::Codec {
                    codec: self.id().to_string(),
                    message: e.to_string(),
                })?;
                xz2::write::XzEncoder::new_stream(Vec::new(), stream)
            } else {
                xz2::write::XzEncoder::new(Vec::new(), level_u32)
            }
        } else {
            xz2::write::XzEncoder::new(Vec::new(), level_u32)
        };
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
        self.decompress_with_limits(input, raw_len, CodecResourceLimits::default())
    }

    fn decompress_with_limits(
        &self,
        input: &[u8],
        raw_len: usize,
        limits: CodecResourceLimits,
    ) -> Result<Vec<u8>> {
        if raw_len > MAX_CODEC_DECOMP_BYTES {
            return Err(TfsError::InvalidFormat(format!(
                "declared raw_len {raw_len} exceeds safety limit {MAX_CODEC_DECOMP_BYTES}"
            )));
        }
        let dec = if let Some(max_mem) = limits.max_mem_bytes {
            let memlimit = max_mem.max(256 * 1024);
            let stream = xz2::stream::Stream::new_stream_decoder(memlimit, 0).map_err(|e| {
                TfsError::Codec {
                    codec: self.id().to_string(),
                    message: e.to_string(),
                }
            })?;
            xz2::read::XzDecoder::new_stream(input, stream)
        } else {
            xz2::read::XzDecoder::new(input)
        };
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

    #[test]
    fn parse_byte_size_variants() {
        assert_eq!(parse_byte_size("1024").unwrap(), 1024);
        assert_eq!(parse_byte_size("64K").unwrap(), 64 * 1024);
        assert_eq!(parse_byte_size("64KiB").unwrap(), 64 * 1024);
        assert_eq!(parse_byte_size("256m").unwrap(), 256 * 1024 * 1024);
        assert_eq!(parse_byte_size("256MB").unwrap(), 256 * 1024 * 1024);
        assert_eq!(parse_byte_size("1.5G").unwrap(), (1.5 * 1024.0 * 1024.0 * 1024.0) as u64);
        assert!(parse_byte_size("").is_err());
        assert!(parse_byte_size("0").is_err());
        assert!(parse_byte_size("-10M").is_err());
        assert!(parse_byte_size("10XB").is_err());
    }

    #[test]
    fn memory_limited_zstd_and_xz_roundtrip_and_decoder_memlimit() {
        let reg = CodecRegistry::with_builtins();
        let payload = b"structured telemetry log line 1234567890\n".repeat(4000);
        let tight = CodecResourceLimits {
            max_mem_bytes: Some(8 * 1024 * 1024),
        };
        for (id, level) in [("zstd", 15), ("xz", 9), ("lz4", 0), ("store", 0)] {
            let codec = reg.get(id).unwrap();
            let opts = CodecOptions::with_level(level);
            let comp = codec.compress_with_limits(&payload, &opts, tight).unwrap();
            let decomp = codec
                .decompress_with_limits(&comp, payload.len(), tight)
                .unwrap();
            assert_eq!(decomp, payload, "limited roundtrip failed for {id}");
        }

        // Verify xz decoder actively enforces memlimit against an unrestricted level-9 stream (64 MiB dict)
        let xz = reg.get("xz").unwrap();
        let comp_big = xz
            .compress(&payload, &CodecOptions::with_level(9))
            .unwrap();
        let tiny_limit = CodecResourceLimits {
            max_mem_bytes: Some(1024 * 1024),
        };
        let err = xz
            .decompress_with_limits(&comp_big, payload.len(), tiny_limit)
            .unwrap_err();
        assert!(
            matches!(err, TfsError::Codec { .. }),
            "expected xz memlimit codec error, got {err:?}"
        );
    }
}
