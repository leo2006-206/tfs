//! Scale-Amortized Stratified Sampling Guardrail (`S3c_amort_4pct_band`, `exp_004`)
//! extended to interact cleanly with ALL v2 transforms (`Tabular v2`, `Jsonl v2`, `JSHD`,
//! `LogTemplate`, `FrontCode`), plus an explicit `NaiveLineSlice` toggle for `JSHD`
//! to empirically demonstrate why tree-structured JSON requires post-transform stream sampling.

#![allow(dead_code)]

use tfs_core::codec::{ByteCodec, CodecOptions};
use tfs_core::sniff::DetectedKind;

pub const MIN_CHUNK_FOR_SAMPLING: usize = 256 * 1024; // Held-Out calibrated in exp_004!
pub const BAND_LOW: f64 = 0.92;
pub const BAND_HIGH: f64 = 1.03;
pub const GUARDRAIL_GAIN_RATIO: f64 = 0.98; // Require >= 2% total compressed size win

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleDecision {
    AcceptTransform,
    RejectRaw,
    EscalatedToFull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JshdSampleMode {
    Oracle,              // Full double compression (ground truth)
    NaiveLineSlice,      // Line-sliced sample fed into JSHD (predicted interference trap!)
    PostTransformSample, // Fast JSHD once, then stratified byte-slice comparison of raw vs jshd_out
}

/// Extract K=8 evenly-spaced line-aligned contiguous runs (preserving optional CSV header).
pub fn sample_stratified_lines(
    data: &[u8],
    include_header_line: bool,
    k_runs: usize,
    pct: usize,
    min_b: usize,
    max_b: usize,
) -> Option<Vec<u8>> {
    let target = (data.len() * pct / 100).clamp(min_b, max_b).min(data.len() / 2);
    let mut out = Vec::with_capacity(target + 8192);

    let body_start = if include_header_line {
        let nl = memchr::memchr(b'\n', &data[..data.len().min(16384)])?;
        out.extend_from_slice(&data[..nl + 1]);
        nl + 1
    } else {
        0
    };
    let body = &data[body_start..];
    if body.len() < 4096 {
        return None;
    }
    let stride = body.len() / k_runs;
    if stride < 1024 {
        return None;
    }
    let win_bytes = (target / k_runs).max(2048).min(stride);

    let mut total_lines = 0usize;
    for w in 0..k_runs {
        let zone_start = w * stride;
        let zone_end = if w + 1 == k_runs { body.len() } else { (w + 1) * stride };
        let start = if w == 0 {
            0
        } else {
            let lim = (zone_start + 16384).min(zone_end);
            match memchr::memchr(b'\n', &body[zone_start..lim]) {
                Some(rel) => zone_start + rel + 1,
                None => continue,
            }
        };
        if start >= zone_end {
            continue;
        }
        let target_end = (start + win_bytes).min(zone_end);
        let lim = (target_end + 16384).min(zone_end);
        let end = match memchr::memchr(b'\n', &body[target_end..lim]) {
            Some(rel) => target_end + rel + 1,
            None => match memchr::memrchr(b'\n', &body[start..target_end]) {
                Some(rel) => start + rel + 1,
                None => continue,
            },
        };
        if end > start {
            total_lines += memchr::memchr_iter(b'\n', &body[start..end]).count();
            out.extend_from_slice(&body[start..end]);
        }
    }
    if out.len() < 2048 || total_lines < 16 {
        return None;
    }
    Some(out)
}

/// Extract K=8 evenly-spaced byte slices from an already-encoded stream (used for `PostTransformSample` on `JSHD`).
pub fn sample_stratified_bytes(data: &[u8], k_runs: usize, target_total: usize) -> Vec<u8> {
    if data.len() <= target_total || data.len() < k_runs * 512 {
        return data.to_vec();
    }
    let win = (target_total / k_runs).max(512);
    let stride = data.len() / k_runs;
    let mut out = Vec::with_capacity(win * k_runs);
    for w in 0..k_runs {
        let s = w * stride;
        let e = (s + win).min(data.len());
        out.extend_from_slice(&data[s..e]);
    }
    out
}

/// Evaluate `S3c_amort_4pct_band` ratio on a transformed sample:
/// `s_ratio = (comp(sample_payload) + f * fixed_meta_bytes) / comp(sample_raw)`
/// where `f = sample_raw.len() / full_chunk_len`.
pub fn score_s3c_sample(
    full_len: usize,
    sample_raw: &[u8],
    sample_xform_payload: &[u8],
    sample_fixed_meta_bytes: usize,
    codec: &dyn ByteCodec,
    codec_opts: &CodecOptions,
) -> Result<(f64, SampleDecision), String> {
    let raw_c = codec
        .compress(sample_raw, codec_opts)
        .map_err(|e| e.to_string())?
        .len();
    if raw_c == 0 {
        return Ok((1.0, SampleDecision::RejectRaw));
    }
    let xf_c = codec
        .compress(sample_xform_payload, codec_opts)
        .map_err(|e| e.to_string())?
        .len();
    let f = (sample_raw.len() as f64) / (full_len.max(1) as f64);
    // Estimate compressed fixed metadata amortized by sampling fraction f
    let est_meta = (sample_fixed_meta_bytes as f64) * 0.65 * f;
    let s_ratio = ((xf_c as f64) + est_meta) / (raw_c as f64);
    let dec = if s_ratio <= BAND_LOW {
        SampleDecision::AcceptTransform
    } else if s_ratio >= BAND_HIGH {
        SampleDecision::RejectRaw
    } else {
        SampleDecision::EscalatedToFull
    };
    Ok((s_ratio, dec))
}

/// Evaluate `JSHD` post-transform stream sampling:
/// Given full `raw` and full `jshd_out` (already computed at ~200 MB/s),
/// sample proportional byte slices (`p = 4%` clamped to `[32 KB, 128 KB]` of `raw`,
/// and exact same fraction `p` of `jshd_out`!) so `comp(sample_jshd) / comp(sample_raw)`
/// preserves the exact global compression ratio without parsing broken JSON slices!
pub fn score_jshd_post_transform_sample(
    raw: &[u8],
    jshd_out: &[u8],
    codec: &dyn ByteCodec,
    codec_opts: &CodecOptions,
) -> Result<(f64, SampleDecision), String> {
    if raw.len() < MIN_CHUNK_FOR_SAMPLING {
        return Ok((1.0, SampleDecision::EscalatedToFull));
    }
    let raw_target = (raw.len() * 4 / 100).clamp(32 * 1024, 128 * 1024).min(raw.len() / 2);
    let frac = (raw_target as f64) / (raw.len() as f64);
    let jshd_target = ((jshd_out.len() as f64) * frac).round().max(4096.0) as usize;

    let s_raw = sample_stratified_bytes(raw, 8, raw_target);
    let s_jshd = sample_stratified_bytes(jshd_out, 8, jshd_target);

    let c_raw = codec
        .compress(&s_raw, codec_opts)
        .map_err(|e| e.to_string())?
        .len();
    if c_raw == 0 {
        return Ok((1.0, SampleDecision::RejectRaw));
    }
    let c_jshd = codec
        .compress(&s_jshd, codec_opts)
        .map_err(|e| e.to_string())?
        .len();

    // Correct for any slight difference in actual sampled fraction between raw and jshd
    let eff_raw_f = (s_raw.len() as f64) / (raw.len() as f64);
    let eff_jshd_f = (s_jshd.len() as f64) / (jshd_out.len().max(1) as f64);
    let est_full_raw = (c_raw as f64) / eff_raw_f;
    let est_full_jshd = (c_jshd as f64) / eff_jshd_f;
    let s_ratio = est_full_jshd / est_full_raw.max(1.0);

    let dec = if s_ratio <= BAND_LOW {
        SampleDecision::AcceptTransform
    } else if s_ratio >= BAND_HIGH {
        SampleDecision::RejectRaw
    } else {
        SampleDecision::EscalatedToFull
    };
    Ok((s_ratio, dec))
}

/// Returns `(pct, min_b, max_b)` parameters of `S3c_amort_4pct_band` per content kind.
pub fn s3c_params_for_kind(kind: DetectedKind) -> (usize, usize, usize) {
    match kind {
        DetectedKind::Log | DetectedKind::Jsonl => (4, 64 * 1024, 160 * 1024),
        _ => (2, 32 * 1024, 96 * 1024),
    }
}
