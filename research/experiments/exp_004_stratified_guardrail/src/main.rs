//! Isolated native Rust benchmark for `exp_004` (H1: BtrBlocks Contiguous-Run Stratified
//! Sampling Guardrail + Two-Stage Confidence Band + Backend Proxy Ablation).
//!
//! Calls production `tfs-core` read-only (`sniff_content`, `apply_transform`, `decode_transform`,
//! `CodecRegistry`) with exact 4 MB line-aligned chunking, exact `allow_split_blocks` parity,
//! full SHA-256 decode verification, and immutable `runs.jsonl` provenance logging.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tfs_core::transform::{apply_transform, decode_transform, EncodedTransform};
use tfs_core::{
    ByteCodec, CodecOptions, CodecRegistry, CodecResourceLimits, DetectedKind, RoundtripMode,
    TransformKind, TransformPolicy,
};

const CHUNK_SIZE: usize = 4 * 1024 * 1024;
const INDEPENDENT_STREAM_MIN_BYTES: usize = 16 * 1024;
const MIN_CHUNK_FOR_SAMPLING: usize = 96 * 1024;

#[derive(Debug, Deserialize)]
struct CorpusFile {
    root: String,
    datasets: Vec<CorpusItem>,
}

#[derive(Debug, Deserialize, Clone)]
struct CorpusItem {
    id: String,
    rel_path: String,
    niche: String,
    kind: String,
    split: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Strategy {
    S0Oracle,
    S1Prefix2Pct,
    S2Strat1Pct,
    S3Strat2PctBand,
    S4Strat2PctZ1Proxy,
    S3bAmort2PctBand,
    S3cAmort4PctBand,
}

impl Strategy {
    fn from_str(s: &str) -> Option<Self> {
        match s {
            "S0_oracle" => Some(Self::S0Oracle),
            "S1_prefix_2pct" => Some(Self::S1Prefix2Pct),
            "S2_strat_1pct" => Some(Self::S2Strat1Pct),
            "S3_strat_2pct_band" => Some(Self::S3Strat2PctBand),
            "S4_strat_2pct_z1proxy" => Some(Self::S4Strat2PctZ1Proxy),
            "S3b_amort_2pct_band" => Some(Self::S3bAmort2PctBand),
            "S3c_amort_4pct_band" => Some(Self::S3cAmort4PctBand),
            _ => None,
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::S0Oracle => "S0_oracle",
            Self::S1Prefix2Pct => "S1_prefix_2pct",
            Self::S2Strat1Pct => "S2_strat_1pct",
            Self::S3Strat2PctBand => "S3_strat_2pct_band",
            Self::S4Strat2PctZ1Proxy => "S4_strat_2pct_z1proxy",
            Self::S3bAmort2PctBand => "S3b_amort_2pct_band",
            Self::S3cAmort4PctBand => "S3c_amort_4pct_band",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CodecSpec {
    name: &'static str,
    id: &'static str,
    level: Option<i32>,
}

const CODECS: [CodecSpec; 4] = [
    CodecSpec {
        name: "store",
        id: "store",
        level: None,
    },
    CodecSpec {
        name: "lz4",
        id: "lz4",
        level: None,
    },
    CodecSpec {
        name: "zstd-3",
        id: "zstd",
        level: Some(3),
    },
    CodecSpec {
        name: "xz-6",
        id: "xz",
        level: Some(6),
    },
];

fn compress_with_fallback(
    codec: &dyn ByteCodec,
    raw: &[u8],
    opts: &CodecOptions,
) -> (Vec<u8>, bool) {
    let limits = CodecResourceLimits::default();
    if codec.id() == "store" {
        return (raw.to_vec(), false);
    }
    match codec.compress_with_limits(raw, opts, limits) {
        Ok(c) if c.len() < raw.len() => (c, true),
        _ => (raw.to_vec(), false),
    }
}

fn compress_transformed(
    tr: &EncodedTransform,
    chunk_raw_len: usize,
    split_min_bytes: usize,
    codec: &dyn ByteCodec,
    opts: &CodecOptions,
) -> usize {
    let allow_split = matches!(tr.kind, TransformKind::Tabular | TransformKind::Jsonl)
        && chunk_raw_len >= 256 * 1024;

    let mut total = tr.meta_cbor.len();
    let mut small_buf = Vec::new();

    for (_, sbytes) in &tr.streams {
        if allow_split && sbytes.len() >= split_min_bytes {
            let (comp, _) = compress_with_fallback(codec, sbytes, opts);
            total += comp.len();
        } else {
            small_buf.extend_from_slice(sbytes);
        }
    }
    if !small_buf.is_empty() {
        let (comp, _) = compress_with_fallback(codec, &small_buf, opts);
        total += comp.len();
    }
    total
}

fn compress_transformed_sample_amortized(
    tr: &EncodedTransform,
    sample_len: usize,
    full_chunk_len: usize,
    codec: &dyn ByteCodec,
    opts: &CodecOptions,
) -> usize {
    // 1. Compress all sample streams as ONE solid block to avoid micro-block header/cold-model inflation
    let total_stream_raw: usize = tr.streams.iter().map(|(_, s)| s.len()).sum();
    let mut solid = Vec::with_capacity(total_stream_raw);
    for (_, sbytes) in &tr.streams {
        solid.extend_from_slice(sbytes);
    }
    let (comp_streams, _) = compress_with_fallback(codec, &solid, opts);
    // 2. Amortize O(1) fixed metadata by sampling fraction f = sample_len / full_chunk_len
    //    (in tfs-core, meta_cbor is zstd-compressed in the EOF catalog and paid once per full chunk!)
    let amortized_meta = ((tr.meta_cbor.len() as f64) * (sample_len as f64)
        / (full_chunk_len.max(1) as f64))
        .round() as usize;
    comp_streams.len() + amortized_meta
}

fn verify_transform_roundtrip(tr: &EncodedTransform, orig: &[u8]) -> bool {
    let refs: Vec<(&str, &[u8])> = tr
        .streams
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    match decode_transform(tr.kind, Some(&tr.meta_cbor), &refs) {
        Ok(rec) => Sha256::digest(&rec) == Sha256::digest(orig),
        Err(_) => false,
    }
}

fn extract_tabular_header(first_chunk: &[u8]) -> Option<(u8, Vec<String>)> {
    let nl = memchr::memchr(b'\n', first_chunk)?;
    let mut line = &first_chunk[..nl];
    if line.ends_with(b"\r") {
        line = &line[..line.len() - 1];
    }
    let s = std::str::from_utf8(line).ok()?;
    let comma = s.bytes().filter(|&b| b == b',').count();
    let tab = s.bytes().filter(|&b| b == b'\t').count();
    let semi = s.bytes().filter(|&b| b == b';').count();
    let delim = if tab >= comma && tab >= semi && tab > 0 {
        b'\t'
    } else if comma >= semi && comma > 0 {
        b','
    } else if semi > 0 {
        b';'
    } else {
        return None;
    };
    let cols: Vec<String> = s
        .split(delim as char)
        .map(|c| c.trim_matches('"').to_string())
        .collect();
    if cols.len() >= 2 {
        Some((delim, cols))
    } else {
        None
    }
}

fn split_chunks(data: &[u8], kind: DetectedKind) -> Vec<(&[u8], Option<(u8, Vec<String>)>)> {
    let is_text = !matches!(kind, DetectedKind::Binary);
    let mut chunks = Vec::new();
    let mut multi_hdr: Option<(u8, Vec<String>)> = None;
    let mut pos = 0usize;
    let mut chunk_num = 0usize;
    while pos < data.len() {
        let mut end = (pos + CHUNK_SIZE).min(data.len());
        if is_text && end < data.len() && data[end - 1] != b'\n' {
            let search_end = (end + CHUNK_SIZE).min(data.len());
            if let Some(rel) = memchr::memchr(b'\n', &data[end..search_end]) {
                end = end + rel + 1;
            } else {
                end = search_end;
            }
        }
        let slice = &data[pos..end];
        if chunk_num == 0 && end < data.len() && kind == DetectedKind::Tabular {
            multi_hdr = extract_tabular_header(slice);
        }
        chunks.push((
            slice,
            if chunk_num > 0 {
                multi_hdr.clone()
            } else {
                None
            },
        ));
        pos = end;
        chunk_num += 1;
    }
    chunks
}

fn sample_prefix(data: &[u8], pct: usize, min_b: usize, max_b: usize) -> Option<Vec<u8>> {
    let target = (data.len() * pct / 100).clamp(min_b, max_b).min(data.len() / 2);
    let end_base = target.min(data.len());
    let search_end = (end_base + 16384).min(data.len());
    let end = if let Some(rel) = memchr::memchr(b'\n', &data[end_base..search_end]) {
        end_base + rel + 1
    } else {
        return None;
    };
    if end < 2048 || memchr::memchr_iter(b'\n', &data[..end]).count() < 16 {
        return None;
    }
    Some(data[..end].to_vec())
}

fn sample_stratified(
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
        let zone_end = if w + 1 == k_runs {
            body.len()
        } else {
            (w + 1) * stride
        };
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
            None => {
                // Take up to last newline inside [start..target_end]
                match memchr::memrchr(b'\n', &body[start..target_end]) {
                    Some(rel) => start + rel + 1,
                    None => continue,
                }
            }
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

#[derive(Debug, Serialize)]
struct ChunkTelemetry {
    dataset: String,
    niche: String,
    chunk_idx: usize,
    raw_bytes: usize,
    codec: String,
    strategy: String,
    chosen_transform: String,
    chosen_comp_bytes: usize,
    pack_ms: f64,
    sample_used: bool,
    sample_bytes: usize,
    sample_ratio: Option<f64>,
    escalated: bool,
    verified_ok: bool,
}

#[derive(Debug, Serialize)]
struct DatasetResult {
    dataset: String,
    niche: String,
    split: String,
    codec: String,
    strategy: String,
    raw_bytes: usize,
    comp_bytes: usize,
    ratio: f64,
    pack_ms: f64,
    pack_mb_s: f64,
    chunks_total: usize,
    chunks_sampled: usize,
    chunks_escalated: usize,
    chunks_transformed: usize,
    ok: bool,
}

fn eval_chunk(
    chunk: &[u8],
    kind: DetectedKind,
    known_hdr: Option<&(u8, Vec<String>)>,
    codec: &dyn ByteCodec,
    codec_opts: &CodecOptions,
    z1_codec: &dyn ByteCodec,
    strategy: Strategy,
) -> (TransformKind, usize, f64, bool, usize, Option<f64>, bool, bool) {
    let hdr_ref = known_hdr.map(|(d, cols)| (*d, cols.as_slice()));
    let t0 = Instant::now();

    // Fast path: non-transformable kinds or tiny chunks never need double compression
    let can_try = chunk.len() >= 2048
        && matches!(
            kind,
            DetectedKind::Tabular | DetectedKind::Jsonl | DetectedKind::Log | DetectedKind::Text
        );
    if !can_try {
        let (raw_c, _) = compress_with_fallback(codec, chunk, codec_opts);
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        return (TransformKind::Raw, raw_c.len(), ms, false, 0, None, false, true);
    }

    // Helper for exact oracle comparison (S0 or Escalation)
    let run_exact = |t_start: Instant| -> (TransformKind, usize, f64, bool) {
        let (raw_c, _) = compress_with_fallback(codec, chunk, codec_opts);
        let raw_len = raw_c.len();
        if let Ok(Some(tr)) = apply_transform(
            chunk,
            kind,
            RoundtripMode::Strict,
            TransformPolicy::Auto,
            hdr_ref,
        ) {
            let tr_bytes = compress_transformed(
                &tr,
                chunk.len(),
                INDEPENDENT_STREAM_MIN_BYTES,
                codec,
                codec_opts,
            );
            let ms = t_start.elapsed().as_secs_f64() * 1000.0;
            if tr_bytes * 100 <= raw_len * 98 {
                let ok = verify_transform_roundtrip(&tr, chunk);
                return (tr.kind, tr_bytes, ms, ok);
            }
            return (TransformKind::Raw, raw_len, ms, true);
        }
        let ms = t_start.elapsed().as_secs_f64() * 1000.0;
        (TransformKind::Raw, raw_len, ms, true)
    };

    if strategy == Strategy::S0Oracle || chunk.len() <= MIN_CHUNK_FOR_SAMPLING {
        let (tk, bytes, ms, ok) = run_exact(t0);
        return (tk, bytes, ms, false, 0, None, false, ok);
    }

    // Build sample
    let include_hdr = kind == DetectedKind::Tabular && known_hdr.is_none();
    let sample_opt = match strategy {
        Strategy::S1Prefix2Pct => sample_prefix(chunk, 2, 32 * 1024, 96 * 1024),
        Strategy::S2Strat1Pct => sample_stratified(chunk, include_hdr, 8, 1, 16 * 1024, 64 * 1024),
        Strategy::S3Strat2PctBand
        | Strategy::S4Strat2PctZ1Proxy
        | Strategy::S3bAmort2PctBand => {
            sample_stratified(chunk, include_hdr, 8, 2, 32 * 1024, 96 * 1024)
        }
        Strategy::S3cAmort4PctBand => {
            // For Log/Jsonl template discovery (`tpl_counts >= 16`), use 4% [64KB, 160KB];
            // for Tabular/Text, 2% [32KB, 96KB] is already plenty!
            if matches!(kind, DetectedKind::Log | DetectedKind::Jsonl) {
                sample_stratified(chunk, include_hdr, 8, 4, 64 * 1024, 160 * 1024)
            } else {
                sample_stratified(chunk, include_hdr, 8, 2, 32 * 1024, 96 * 1024)
            }
        }
        Strategy::S0Oracle => unreachable!(),
    };

    let Some(sample) = sample_opt else {
        let (tk, bytes, ms, ok) = run_exact(t0);
        return (tk, bytes, ms, false, 0, None, false, ok);
    };

    let sample_len = sample.len();
    let (trial_codec, trial_opts): (&dyn ByteCodec, CodecOptions) = match strategy {
        Strategy::S4Strat2PctZ1Proxy => (z1_codec, CodecOptions::with_level(1)),
        _ => (codec, codec_opts.clone()),
    };

    // Trial transform on sample first! If transform returns None, reject immediately without compressing sample!
    let sample_tr = match apply_transform(
        &sample,
        kind,
        RoundtripMode::Strict,
        TransformPolicy::Auto,
        hdr_ref,
    ) {
        Ok(Some(tr)) => tr,
        _ => {
            // Transform doesn't even apply to sample -> skip full transform, just compress raw!
            let (raw_c, _) = compress_with_fallback(codec, chunk, codec_opts);
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            return (
                TransformKind::Raw,
                raw_c.len(),
                ms,
                true,
                sample_len,
                Some(1.0),
                false,
                true,
            );
        }
    };

    let (sample_raw_c, _) = compress_with_fallback(trial_codec, &sample, &trial_opts);
    let sample_tr_bytes = match strategy {
        Strategy::S3bAmort2PctBand | Strategy::S3cAmort4PctBand => {
            compress_transformed_sample_amortized(
                &sample_tr,
                sample_len,
                chunk.len(),
                trial_codec,
                &trial_opts,
            )
        }
        _ => {
            // Scale split-block threshold proportionally to sample ratio so block framing matches full chunk
            let scaled_split = ((INDEPENDENT_STREAM_MIN_BYTES as u64 * sample_len as u64)
                / chunk.len() as u64)
                .max(256) as usize;
            compress_transformed(
                &sample_tr,
                chunk.len(), // use full chunk's allow_split decision
                scaled_split,
                trial_codec,
                &trial_opts,
            )
        }
    };
    let s_ratio = sample_tr_bytes as f64 / (sample_raw_c.len().max(1) as f64);

    let (accept_thr, reject_thr) = match strategy {
        Strategy::S1Prefix2Pct | Strategy::S2Strat1Pct => (0.98, 0.98),
        Strategy::S3Strat2PctBand
        | Strategy::S4Strat2PctZ1Proxy
        | Strategy::S3bAmort2PctBand
        | Strategy::S3cAmort4PctBand => (0.92, 1.03),
        Strategy::S0Oracle => unreachable!(),
    };

    if s_ratio <= accept_thr {
        // CONFIDENT ACCEPT: skip full raw compression completely!
        if let Ok(Some(tr)) = apply_transform(
            chunk,
            kind,
            RoundtripMode::Strict,
            TransformPolicy::Auto,
            hdr_ref,
        ) {
            let tr_bytes = compress_transformed(
                &tr,
                chunk.len(),
                INDEPENDENT_STREAM_MIN_BYTES,
                codec,
                codec_opts,
            );
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            let ok = verify_transform_roundtrip(&tr, chunk);
            return (
                tr.kind,
                tr_bytes,
                ms,
                true,
                sample_len,
                Some(s_ratio),
                false,
                ok,
            );
        }
        // Fallback if full chunk rejected transform (e.g., bad row late in chunk)
        let (raw_c, _) = compress_with_fallback(codec, chunk, codec_opts);
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        return (
            TransformKind::Raw,
            raw_c.len(),
            ms,
            true,
            sample_len,
            Some(s_ratio),
            false,
            true,
        );
    } else if s_ratio >= reject_thr {
        // CONFIDENT REJECT: skip full transform + transformed compression completely!
        let (raw_c, _) = compress_with_fallback(codec, chunk, codec_opts);
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        return (
            TransformKind::Raw,
            raw_c.len(),
            ms,
            true,
            sample_len,
            Some(s_ratio),
            false,
            true,
        );
    } else {
        // BORDERLINE ESCALATION: exact comparison
        let (tk, bytes, ms, ok) = run_exact(t0);
        return (tk, bytes, ms, true, sample_len, Some(s_ratio), true, ok);
    }
}

/// Generate 3 deterministic adversarial 4 MB non-stationary chunks to stress prefix vs stratified sampling.
fn generate_bimodal_stress() -> Vec<(String, DetectedKind, Vec<u8>)> {
    let mut out = Vec::new();
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    let mut next_u64 = || -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    // 1. bimodal_csv_then_noise: First 15% clean numeric CSV (tricks prefix-2% into ACCEPT!),
    //    remaining 85% noisy high-entropy ragged strings where raw wins or columnar struggles!
    {
        let mut buf = Vec::with_capacity(4 * 1024 * 1024);
        buf.extend_from_slice(b"id,ts,a,b,c,payload\n");
        for i in 0..8000u64 {
            let _ = writeln!(
                &mut buf,
                "{},{},{},{},{},clean_const_value",
                i,
                1700000000 + i * 10,
                100 + (i % 7),
                200 + (i % 5),
                300 + (i % 3)
            );
        }
        // Remaining ~3.5 MB: random pseudo-base62 unique rows per column
        let alpha = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut tok = [0u8; 40];
        while buf.len() < 4 * 1024 * 1024 {
            for c in 0..6 {
                if c > 0 {
                    buf.push(b',');
                }
                let len = if c == 5 { 36 } else { 12 };
                for k in 0..len {
                    tok[k] = alpha[(next_u64() as usize) % alpha.len()];
                }
                buf.extend_from_slice(&tok[..len]);
            }
            buf.push(b'\n');
        }
        out.push(("bimodal_csv_then_noise".into(), DetectedKind::Tabular, buf));
    }

    // 2. bimodal_prose_then_log: First 10% unstructured prose preamble (tricks prefix-2% into REJECT!),
    //    remaining 90% structured nginx-like logs (where LogTemplate crushes raw!).
    {
        let mut buf = Vec::with_capacity(4 * 1024 * 1024);
        let words = [
            "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
            "juliet", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo",
            "sierra", "tango", "uniform", "victor", "whiskey", "xray", "yankee", "zulu",
        ];
        while buf.len() < 360 * 1024 {
            for w in 0..14 {
                if w > 0 {
                    buf.push(b' ');
                }
                buf.extend_from_slice(words[(next_u64() as usize) % words.len()].as_bytes());
            }
            buf.push(b'\n');
        }
        let paths = ["/api/v1/users", "/api/v1/orders", "/api/v1/health", "/static/app.js"];
        let methods = ["GET", "POST", "PUT"];
        let mut i = 0u64;
        while buf.len() < 4 * 1024 * 1024 {
            let ip_d = (next_u64() % 250) + 1;
            let status = if i % 20 == 0 { 500 } else { 200 };
            let bytes = 500 + (next_u64() % 4000);
            let _ = writeln!(
                &mut buf,
                "10.0.1.{} - - [17/Dec/2026:00:{:02}:{:02} +0000] \"{} {} HTTP/1.1\" {} {} \"-\" \"Mozilla/5.0\"",
                ip_d,
                (i / 60) % 60,
                i % 60,
                methods[(i as usize) % methods.len()],
                paths[(i as usize) % paths.len()],
                status,
                bytes
            );
            i += 1;
        }
        out.push(("bimodal_prose_then_log".into(), DetectedKind::Log, buf));
    }

    // 3. bimodal_borderline_csv: Mixed short/variable string CSV near ~0.98x break-even
    {
        let mut buf = Vec::with_capacity(2 * 1024 * 1024);
        buf.extend_from_slice(b"code,name,addr,tag\n");
        let words = [
            "Systems", "Corp", "Tech", "Labs", "Global", "Micro", "Cloud", "Data", "Net", "Soft",
            "San", "Jose", "Tokyo", "Berlin", "London", "Paris", "Austin", "Seattle", "Boston",
        ];
        let mut i = 0u64;
        while buf.len() < 2 * 1024 * 1024 {
            let w1 = words[(next_u64() as usize) % words.len()];
            let w2 = words[(next_u64() as usize) % words.len()];
            let w3 = words[(next_u64() as usize) % words.len()];
            let w4 = words[(next_u64() as usize) % words.len()];
            let _ = writeln!(
                &mut buf,
                "{:06X},{} {} {},{} {} Street {},T{}",
                (next_u64() & 0xFFFFFF),
                w1,
                w2,
                i % 997,
                100 + (next_u64() % 9000),
                w3,
                w4,
                i % 17
            );
            i += 1;
        }
        out.push(("bimodal_borderline_csv".into(), DetectedKind::Tabular, buf));
    }

    out
}

fn require_prereg(exp_dir: &Path) {
    let plan = exp_dir.join("plan.md");
    let text = fs::read_to_string(&plan).expect("[PRE-REG GATE] Missing plan.md");
    for sec in [
        "## Problem Statement",
        "## Hypothesis",
        "## Why / Reasoning",
        "## Quantitative Expectations",
        "## Kill Criteria",
    ] {
        assert!(
            text.contains(sec),
            "[PRE-REG GATE] plan.md missing required section: {sec}"
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut split = "dev".to_string();
    let mut include_bimodal = false;
    let mut strategies: Vec<Strategy> = vec![
        Strategy::S0Oracle,
        Strategy::S1Prefix2Pct,
        Strategy::S2Strat1Pct,
        Strategy::S3Strat2PctBand,
        Strategy::S4Strat2PctZ1Proxy,
    ];
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--split" => {
                split = args[i + 1].clone();
                i += 2;
            }
            "--bimodal" => {
                include_bimodal = true;
                i += 1;
            }
            "--strategies" => {
                strategies.clear();
                i += 1;
                while i < args.len() && !args[i].starts_with("--") {
                    strategies.push(
                        Strategy::from_str(&args[i]).expect("unknown strategy"),
                    );
                    i += 1;
                }
            }
            other => panic!("Unknown arg: {other}"),
        }
    }

    let exp_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    require_prereg(&exp_dir);

    let corpus_path = exp_dir.join("../harness/corpus.json");
    let corpus: CorpusFile =
        serde_json::from_str(&fs::read_to_string(&corpus_path).expect("read corpus.json"))
            .expect("parse corpus.json");

    let registry = CodecRegistry::with_builtins();
    let z1_codec = registry.get("zstd").expect("zstd codec");

    let mut targets: Vec<(String, String, String, DetectedKind, Vec<u8>)> = Vec::new();
    for ds in &corpus.datasets {
        if ds.kind != "file" {
            continue;
        }
        if split != "all" && ds.split != split {
            continue;
        }
        let full = Path::new(&corpus.root).join(&ds.rel_path);
        let bytes = fs::read(&full).expect("read dataset");
        let sniff_len = bytes.len().min(65536);
        let kind = tfs_core::sniff_content(&bytes[..sniff_len], Some(&ds.rel_path));
        targets.push((ds.id.clone(), ds.niche.clone(), ds.split.clone(), kind, bytes));
    }

    if include_bimodal {
        for (id, kind, bytes) in generate_bimodal_stress() {
            targets.push((id, "bimodal_stress".into(), "dev".into(), kind, bytes));
        }
    }

    let runs_path = exp_dir.join("runs.jsonl");
    let mut all_chunks: Vec<ChunkTelemetry> = Vec::new();
    let mut all_ds_results: Vec<DatasetResult> = Vec::new();

    for &strat in &strategies {
        let mut strat_ds: Vec<DatasetResult> = Vec::new();
        for (ds_id, niche, ds_split, kind, bytes) in &targets {
            let chunks = split_chunks(bytes, *kind);
            for cspec in &CODECS {
                let codec = registry.get(cspec.id).expect("codec");
                let opts = match cspec.level {
                    Some(lv) => CodecOptions::with_level(lv),
                    None => CodecOptions::default(),
                };
                let mut total_comp = 0usize;
                let mut total_ms = 0.0f64;
                let mut n_sampled = 0usize;
                let mut n_esc = 0usize;
                let mut n_tr = 0usize;
                let mut all_ok = true;

                for (ci, (cslice, khdr)) in chunks.iter().enumerate() {
                    let (tk, cbytes, ms, sampled, sbytes, sratio, esc, ok) = eval_chunk(
                        cslice,
                        *kind,
                        khdr.as_ref(),
                        codec.as_ref(),
                        &opts,
                        z1_codec.as_ref(),
                        strat,
                    );
                    total_comp += cbytes;
                    total_ms += ms;
                    if sampled {
                        n_sampled += 1;
                    }
                    if esc {
                        n_esc += 1;
                    }
                    if tk != TransformKind::Raw {
                        n_tr += 1;
                    }
                    all_ok &= ok;

                    all_chunks.push(ChunkTelemetry {
                        dataset: ds_id.clone(),
                        niche: niche.clone(),
                        chunk_idx: ci,
                        raw_bytes: cslice.len(),
                        codec: cspec.name.into(),
                        strategy: strat.as_str().into(),
                        chosen_transform: format!("{tk:?}"),
                        chosen_comp_bytes: cbytes,
                        pack_ms: (ms * 100.0).round() / 100.0,
                        sample_used: sampled,
                        sample_bytes: sbytes,
                        sample_ratio: sratio.map(|x| (x * 10000.0).round() / 10000.0),
                        escalated: esc,
                        verified_ok: ok,
                    });
                }
                let mb = (bytes.len() as f64) / (1024.0 * 1024.0);
                let res = DatasetResult {
                    dataset: ds_id.clone(),
                    niche: niche.clone(),
                    split: ds_split.clone(),
                    codec: cspec.name.into(),
                    strategy: strat.as_str().into(),
                    raw_bytes: bytes.len(),
                    comp_bytes: total_comp,
                    ratio: ((bytes.len() as f64 / total_comp.max(1) as f64) * 10000.0).round()
                        / 10000.0,
                    pack_ms: (total_ms * 100.0).round() / 100.0,
                    pack_mb_s: ((mb / (total_ms / 1000.0).max(1e-6)) * 100.0).round() / 100.0,
                    chunks_total: chunks.len(),
                    chunks_sampled: n_sampled,
                    chunks_escalated: n_esc,
                    chunks_transformed: n_tr,
                    ok: all_ok,
                };
                assert!(res.ok, "SHA-256 verification failed on {ds_id}!");
                strat_ds.push(res);
            }
        }

        // Append strategy run record to runs.jsonl
        let record = serde_json::json!({
            "exp": "exp_004_stratified_guardrail",
            "split": split,
            "include_bimodal": include_bimodal,
            "strategy": strat.as_str(),
            "overall_ok": strat_ds.iter().all(|r| r.ok),
            "results": strat_ds,
        });
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&runs_path)
            .expect("open runs.jsonl");
        writeln!(f, "{}", serde_json::to_string(&record).unwrap()).expect("write runs.jsonl");
        all_ds_results.extend(strat_ds);
    }

    // Write detailed chunk telemetry snapshot for analysis
    let chunk_out = exp_dir.join(format!("chunks_{split}.json"));
    fs::write(&chunk_out, serde_json::to_string_pretty(&all_chunks).unwrap()).unwrap();

    // Print crisp summary comparing every strategy against S0_oracle (if present)
    let mut oracle_map: BTreeMap<(String, String), (usize, f64)> = BTreeMap::new();
    let mut oracle_chunk_tr: BTreeMap<(String, usize, String), String> = BTreeMap::new();
    for r in &all_ds_results {
        if r.strategy == "S0_oracle" {
            oracle_map.insert((r.dataset.clone(), r.codec.clone()), (r.comp_bytes, r.pack_ms));
        }
    }
    for c in &all_chunks {
        if c.strategy == "S0_oracle" {
            oracle_chunk_tr.insert(
                (c.dataset.clone(), c.chunk_idx, c.codec.clone()),
                c.chosen_transform.clone(),
            );
        }
    }

    println!("=== exp_004 Summary (split={split}, bimodal={include_bimodal}) ===");
    for &strat in &strategies {
        let sname = strat.as_str();
        println!("\n--- Strategy: {sname} ---");
        for cspec in &CODECS {
            let cname = cspec.name;
            let rows: Vec<&DatasetResult> = all_ds_results
                .iter()
                .filter(|r| r.strategy == sname && r.codec == cname)
                .collect();
            let struct_rows: Vec<&DatasetResult> = rows
                .iter()
                .copied()
                .filter(|r| {
                    matches!(
                        r.niche.as_str(),
                        "tabular_num" | "tabular_composite" | "logs" | "jsonl_events" | "prefix_text"
                    )
                })
                .collect();

            let tot_raw: usize = rows.iter().map(|r| r.raw_bytes).sum();
            let tot_comp: usize = rows.iter().map(|r| r.comp_bytes).sum();
            let tot_ms: f64 = rows.iter().map(|r| r.pack_ms).sum();

            let s_raw: usize = struct_rows.iter().map(|r| r.raw_bytes).sum();
            let s_comp: usize = struct_rows.iter().map(|r| r.comp_bytes).sum();
            let s_ms: f64 = struct_rows.iter().map(|r| r.pack_ms).sum();

            let o_tot_comp: usize = rows
                .iter()
                .filter_map(|r| oracle_map.get(&(r.dataset.clone(), r.codec.clone())).map(|x| x.0))
                .sum();
            let o_tot_ms: f64 = rows
                .iter()
                .filter_map(|r| oracle_map.get(&(r.dataset.clone(), r.codec.clone())).map(|x| x.1))
                .sum();
            let o_s_comp: usize = struct_rows
                .iter()
                .filter_map(|r| oracle_map.get(&(r.dataset.clone(), r.codec.clone())).map(|x| x.0))
                .sum();
            let o_s_ms: f64 = struct_rows
                .iter()
                .filter_map(|r| oracle_map.get(&(r.dataset.clone(), r.codec.clone())).map(|x| x.1))
                .sum();

            let c_rows: Vec<&ChunkTelemetry> = all_chunks
                .iter()
                .filter(|c| c.strategy == sname && c.codec == cname)
                .collect();
            let mut matched = 0usize;
            let mut total_c = 0usize;
            let mut esc_c = 0usize;
            for c in &c_rows {
                if let Some(ot) = oracle_chunk_tr.get(&(c.dataset.clone(), c.chunk_idx, c.codec.clone())) {
                    total_c += 1;
                    if ot == &c.chosen_transform {
                        matched += 1;
                    }
                    if c.escalated {
                        esc_c += 1;
                    }
                }
            }
            let acc = if total_c > 0 {
                100.0 * matched as f64 / total_c as f64
            } else {
                100.0
            };
            let size_diff_pct = if o_tot_comp > 0 {
                100.0 * (tot_comp as f64 - o_tot_comp as f64) / o_tot_comp as f64
            } else {
                0.0
            };
            let struct_size_pct = if o_s_comp > 0 {
                100.0 * (s_comp as f64 - o_s_comp as f64) / o_s_comp as f64
            } else {
                0.0
            };
            let all_speedup = if tot_ms > 0.0 && o_tot_ms > 0.0 {
                o_tot_ms / tot_ms
            } else {
                1.0
            };
            let struct_speedup = if s_ms > 0.0 && o_s_ms > 0.0 {
                o_s_ms / s_ms
            } else {
                1.0
            };
            println!(
                "  {cname:7} | ALL: ratio={:5.2}x ({:+5.2}%B) spd={:4.2}x ({:6.1} MB/s) | STRUCT: ratio={:5.2}x ({:+5.2}%B) spd={:4.2}x ({:6.1} MB/s) | acc={:5.1}% ({}/{}) esc={}",
                tot_raw as f64 / tot_comp.max(1) as f64,
                size_diff_pct,
                all_speedup,
                (tot_raw as f64 / 1048576.0) / (tot_ms / 1000.0).max(1e-6),
                s_raw as f64 / s_comp.max(1) as f64,
                struct_size_pct,
                struct_speedup,
                (s_raw as f64 / 1048576.0) / (s_ms / 1000.0).max(1e-6),
                acc,
                matched,
                total_c,
                esc_c,
            );
        }
    }
}
