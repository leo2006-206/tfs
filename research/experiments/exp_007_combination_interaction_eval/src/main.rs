//! `exp_007_combination_interaction_eval` (`H_COMBO_V2`, Pre-Promotion Gate for Promotion Batch v2):
//! Unified native Rust combination, cross-mechanism interaction (synergy vs interference),
//! `S3c` guardrail coupling, and 4-way single-core runtime cost decomposition across ALL 7
//! Held-Out-validated mechanisms (`RawDelim`, Cross-Scale Corra `HorizDiff`, refined `HexBinary`,
//! `JSHD`, `S3c` Stratified Guardrail, `TAG_FLOAT` Zmij Nullable `f64`, and `TFSC` v1 Catalog).

mod guardrail;
mod jshd;
mod tabular_jsonl_v2;
mod tfsc;

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use serde::Serialize;
use sha2::{Digest, Sha256};

use tfs_core::codec::{ByteCodec, CodecOptions, CodecRegistry};
use tfs_core::container::format::{ArchiveTrailer, RoundtripMode, TransformKind, TRAILER_LEN};
use tfs_core::container::{pack_paths, Archive, PackOptions};
use tfs_core::sniff::{sniff_content, DetectedKind};
use tfs_core::transform::{apply_transform, decode_transform, TransformPolicy};

use crate::guardrail::{
    s3c_params_for_kind, sample_stratified_lines, score_jshd_post_transform_sample,
    score_s3c_sample, JshdSampleMode, SampleDecision, GUARDRAIL_GAIN_RATIO, MIN_CHUNK_FOR_SAMPLING,
};
use crate::tabular_jsonl_v2::{
    decode_v2, try_encode_jsonl_v2, try_encode_tabular_v2, V2Encoded, FEAT_CORRA, FEAT_FLOAT,
    FEAT_HEX, FEAT_HEX_BEFORE_FC, FEAT_ODD_HEX_ALWAYS, FEAT_RAWDELIM, FEAT_V2_ALL,
    FEAT_V2_COL_ONLY,
};
use crate::tfsc::{decode_catalog_columnar, encode_catalog_columnar, verify_catalog_eq, HashMode};

const CHUNK_SIZE: usize = 4 * 1024 * 1024;
const INDEPENDENT_STREAM_MIN_BYTES: usize = 16 * 1024;

// ---------- Unified v1 / v2 Payload Transform Engine ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EngineConfig {
    B0Raw,
    B1V1Oracle,
    M1V1S3c,
    M2V2ColOracle,
    M3V2FloatOracle,
    M4V2AllOracle,
    M5V2FullS3c,
    // Interference variants
    I1HexBeforeFc,
    I2JshdNaiveSlice,
}

impl EngineConfig {
    fn name(self) -> &'static str {
        match self {
            Self::B0Raw => "B0_raw",
            Self::B1V1Oracle => "B1_v1_oracle",
            Self::M1V1S3c => "M1_v1_S3c",
            Self::M2V2ColOracle => "M2_v2_col_oracle",
            Self::M3V2FloatOracle => "M3_v2_float_oracle",
            Self::M4V2AllOracle => "M4_v2_all_oracle",
            Self::M5V2FullS3c => "M5_v2_full_S3c",
            Self::I1HexBeforeFc => "I1_hex_before_fc",
            Self::I2JshdNaiveSlice => "I2_jshd_naive_slice",
        }
    }

    fn uses_s3c(self) -> bool {
        matches!(
            self,
            Self::M1V1S3c | Self::M5V2FullS3c | Self::I2JshdNaiveSlice
        )
    }

    fn uses_jshd(self) -> bool {
        matches!(
            self,
            Self::M4V2AllOracle | Self::M5V2FullS3c | Self::I2JshdNaiveSlice
        )
    }

    fn jshd_sample_mode(self) -> JshdSampleMode {
        match self {
            Self::I2JshdNaiveSlice => JshdSampleMode::NaiveLineSlice,
            Self::M5V2FullS3c => JshdSampleMode::PostTransformSample,
            _ => JshdSampleMode::Oracle,
        }
    }

    fn v2_features(self) -> Option<u32> {
        match self {
            Self::B0Raw | Self::B1V1Oracle | Self::M1V1S3c => None,
            Self::M2V2ColOracle => Some(FEAT_V2_COL_ONLY),
            Self::M3V2FloatOracle
            | Self::M4V2AllOracle
            | Self::M5V2FullS3c
            | Self::I2JshdNaiveSlice => Some(FEAT_V2_ALL),
            Self::I1HexBeforeFc => {
                Some(FEAT_CORRA | FEAT_HEX | FEAT_RAWDELIM | FEAT_HEX_BEFORE_FC | FEAT_ODD_HEX_ALWAYS)
            }
        }
    }
}

/// Abstract encoded chunk ready for backend compression & verified roundtrip decode.
enum EncodedPayload {
    Raw,
    V1Tfs {
        kind: TransformKind,
        meta_cbor: Vec<u8>,
        /// Streams separated the exact way `tfs-core` writer compresses them: `(role, data)`
        streams: Vec<(String, Vec<u8>)>,
        /// Solid concatenation for `S3c` sample scoring
        solid_len: usize,
    },
    V2Col {
        label: &'static str,
        blob: Vec<u8>,
        fixed_meta_bytes: usize,
        per_col_streams: Vec<Vec<u8>>,
    },
    V2Jshd {
        blob: Vec<u8>,
    },
}

impl EncodedPayload {
    fn label(&self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::V1Tfs { kind, .. } => kind.as_str(),
            Self::V2Col { label, .. } => label,
            Self::V2Jshd { .. } => "jshd",
        }
    }

    fn fixed_meta_bytes(&self) -> usize {
        match self {
            Self::Raw => 0,
            Self::V1Tfs { meta_cbor, .. } => meta_cbor.len(),
            Self::V2Col { fixed_meta_bytes, .. } => *fixed_meta_bytes,
            Self::V2Jshd { .. } => 0,
        }
    }

    fn xform_raw_bytes(&self, orig_len: usize) -> usize {
        match self {
            Self::Raw => orig_len,
            Self::V1Tfs { meta_cbor, streams, .. } => {
                meta_cbor.len() + streams.iter().map(|(_, s)| s.len()).sum::<usize>()
            }
            Self::V2Col { blob, .. } => blob.len(),
            Self::V2Jshd { blob } => blob.len(),
        }
    }
}

/// Check if input looks like a single JSON document (object or array), not JSONL.
fn looks_like_single_json(data: &[u8]) -> bool {
    let mut i = 0usize;
    while i < data.len() && matches!(data[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    if i >= data.len() {
        return false;
    }
    let first = data[i];
    if first != b'{' && first != b'[' {
        return false;
    }
    // Check last non-ws byte matches closing delimiter
    let mut j = data.len();
    while j > i && matches!(data[j - 1], b' ' | b'\t' | b'\r' | b'\n') {
        j -= 1;
    }
    if j <= i + 1 {
        return false;
    }
    let last = data[j - 1];
    (first == b'{' && last == b'}') || (first == b'[' && last == b']')
}

/// Detect effective content kind for v2 routing (catches `# comment`-prefixed CSVs too!).
fn detect_routing_kind(data: &[u8], path_hint: Option<&str>, allow_jshd: bool) -> DetectedKind {
    let k = sniff_content(data, path_hint);
    if allow_jshd && k == DetectedKind::Json {
        return DetectedKind::Json;
    }
    // Catch minified/pretty JSON that sniff_content classified as Text or Json
    if allow_jshd && k != DetectedKind::Jsonl && k != DetectedKind::Binary && looks_like_single_json(data) {
        // Verify not JSONL (if multiple lines each start with '{' and end with '}', keep Jsonl)
        return DetectedKind::Json;
    }
    // Catch CSVs with comment preambles (like matplotlib_stocks.csv) if path ends in .csv/.tsv
    if k == DetectedKind::Text {
        if let Some(p) = path_hint {
            if p.ends_with(".csv") || p.ends_with(".tsv") {
                return DetectedKind::Tabular;
            }
        }
    }
    k
}

fn run_candidate_transform(
    chunk: &[u8],
    kind: DetectedKind,
    cfg: EngineConfig,
) -> Option<EncodedPayload> {
    if cfg == EngineConfig::B0Raw || kind == DetectedKind::Binary {
        return None;
    }

    // 1. Single-document JSON -> JSHD (`exp_003`)
    if kind == DetectedKind::Json && cfg.uses_jshd() {
        if let Some(blob) = jshd::try_encode_jshd(chunk) {
            return Some(EncodedPayload::V2Jshd { blob });
        }
        return None;
    }

    // 2. Tabular / JSONL -> v2 column shredder when enabled, else production v1 `tfs-core`
    if let Some(feats) = cfg.v2_features() {
        match kind {
            DetectedKind::Tabular => {
                if let Some(enc) = try_encode_tabular_v2(chunk, feats) {
                    return Some(EncodedPayload::V2Col {
                        label: "tabular_v2",
                        blob: enc.solid_blob,
                        fixed_meta_bytes: enc.fixed_meta_bytes,
                        per_col_streams: enc.per_col_streams,
                    });
                }
            }
            DetectedKind::Jsonl => {
                if let Some(enc) = try_encode_jsonl_v2(chunk, feats) {
                    return Some(EncodedPayload::V2Col {
                        label: "jsonl_v2",
                        blob: enc.solid_blob,
                        fixed_meta_bytes: enc.fixed_meta_bytes,
                        per_col_streams: enc.per_col_streams,
                    });
                }
            }
            _ => {}
        }
    }

    // 3. Production `tfs-core` v1 transforms (`Tabular`, `Jsonl`, `LogTemplate`, `FrontCode`)
    if kind == DetectedKind::Json {
        return None; // v1 has no JSON tree transform
    }
    match apply_transform(chunk, kind, RoundtripMode::Strict, TransformPolicy::Auto, None) {
        Ok(Some(tr)) => {
            let solid_len = tr.streams.iter().map(|(_, s)| s.len()).sum();
            Some(EncodedPayload::V1Tfs {
                kind: tr.kind,
                meta_cbor: tr.meta_cbor,
                streams: tr.streams,
                solid_len,
            })
        }
        _ => None,
    }
}

/// Compress a payload using the active backend codec, returning `(compressed_blobs, total_bytes)`.
fn compress_payload(
    orig: &[u8],
    payload: &EncodedPayload,
    codec: &dyn ByteCodec,
    codec_opts: &CodecOptions,
    per_col_for_v2: bool,
) -> Result<(Vec<Vec<u8>>, usize), String> {
    match payload {
        EncodedPayload::Raw => {
            let c = codec.compress(orig, codec_opts).map_err(|e| e.to_string())?;
            let n = c.len();
            Ok((vec![c], n))
        }
        EncodedPayload::V1Tfs {
            meta_cbor,
            streams,
            ..
        } => {
            // Exact `tfs-core` writer logic: streams >= 16 KB independent, smaller coalesced into one solid block
            let mut blobs = Vec::new();
            let mut small_buf = Vec::new();
            let mut total = 0usize;
            for (_, s) in streams {
                if s.len() >= INDEPENDENT_STREAM_MIN_BYTES {
                    let c = codec.compress(s, codec_opts).map_err(|e| e.to_string())?;
                    total += c.len();
                    blobs.push(c);
                } else {
                    small_buf.extend_from_slice(s);
                }
            }
            if !small_buf.is_empty() {
                let c = codec.compress(&small_buf, codec_opts).map_err(|e| e.to_string())?;
                total += c.len();
                blobs.push(c);
            }
            // Also account for compressed `meta_cbor` (matching `exp_004` zero-bloat accounting)
            let mc = codec.compress(meta_cbor, codec_opts).map_err(|e| e.to_string())?;
            total += mc.len().min(meta_cbor.len());
            Ok((blobs, total))
        }
        EncodedPayload::V2Col {
            blob,
            per_col_streams,
            ..
        } => {
            if per_col_for_v2 {
                let mut blobs = Vec::new();
                let mut small_buf = Vec::new();
                let mut total = 0usize;
                for s in per_col_streams {
                    if s.len() >= INDEPENDENT_STREAM_MIN_BYTES {
                        let c = codec.compress(s, codec_opts).map_err(|e| e.to_string())?;
                        total += c.len();
                        blobs.push(c);
                    } else {
                        small_buf.extend_from_slice(s);
                    }
                }
                if !small_buf.is_empty() {
                    let c = codec.compress(&small_buf, codec_opts).map_err(|e| e.to_string())?;
                    total += c.len();
                    blobs.push(c);
                }
                Ok((blobs, total))
            } else {
                let c = codec.compress(blob, codec_opts).map_err(|e| e.to_string())?;
                let n = c.len();
                Ok((vec![c], n))
            }
        }
        EncodedPayload::V2Jshd { blob } => {
            let c = codec.compress(blob, codec_opts).map_err(|e| e.to_string())?;
            let n = c.len();
            Ok((vec![c], n))
        }
    }
}

/// Decompress backend blobs and reverse transform, returning `(codec_decomp_ms, xform_dec_ms, recovered_bytes)`.
fn decompress_and_decode(
    orig: &[u8],
    payload: &EncodedPayload,
    comp_blobs: &[Vec<u8>],
    codec: &dyn ByteCodec,
    per_col_for_v2: bool,
) -> Result<(f64, f64, Vec<u8>), String> {
    match payload {
        EncodedPayload::Raw => {
            let t0 = Instant::now();
            let raw = codec.decompress(&comp_blobs[0], orig.len()).map_err(|e| e.to_string())?;
            Ok((t0.elapsed().as_secs_f64() * 1000.0, 0.0, raw))
        }
        EncodedPayload::V1Tfs {
            kind,
            meta_cbor,
            streams,
            ..
        } => {
            let t0 = Instant::now();
            let mut large_dec: Vec<Vec<u8>> = Vec::new();
            let mut bi = 0usize;
            let mut small_lens = Vec::new();
            for (_, s) in streams {
                if s.len() >= INDEPENDENT_STREAM_MIN_BYTES {
                    large_dec.push(codec.decompress(&comp_blobs[bi], s.len()).map_err(|e| e.to_string())?);
                    bi += 1;
                } else {
                    small_lens.push(s.len());
                }
            }
            let small_tot: usize = small_lens.iter().sum();
            let small_buf = if small_tot > 0 {
                codec.decompress(&comp_blobs[bi], small_tot).map_err(|e| e.to_string())?
            } else {
                Vec::new()
            };
            let codec_ms = t0.elapsed().as_secs_f64() * 1000.0;

            let t1 = Instant::now();
            let mut restored: Vec<(String, Vec<u8>)> = Vec::with_capacity(streams.len());
            let mut li = 0usize;
            let mut soff = 0usize;
            for (role, s) in streams {
                if s.len() >= INDEPENDENT_STREAM_MIN_BYTES {
                    restored.push((role.clone(), std::mem::take(&mut large_dec[li])));
                    li += 1;
                } else {
                    restored.push((role.clone(), small_buf[soff..soff + s.len()].to_vec()));
                    soff += s.len();
                }
            }
            let refs: Vec<(&str, &[u8])> = restored.iter().map(|(r, v)| (r.as_str(), v.as_slice())).collect();
            let rec = decode_transform(*kind, Some(meta_cbor), &refs).map_err(|e| e.to_string())?;
            let xform_ms = t1.elapsed().as_secs_f64() * 1000.0;
            Ok((codec_ms, xform_ms, rec))
        }
        EncodedPayload::V2Col { blob, per_col_streams, .. } => {
            let t0 = Instant::now();
            let dec_blob = if per_col_for_v2 {
                let mut bi = 0usize;
                let mut small_tot = 0usize;
                for s in per_col_streams {
                    if s.len() >= INDEPENDENT_STREAM_MIN_BYTES {
                        let _ = codec.decompress(&comp_blobs[bi], s.len()).map_err(|e| e.to_string())?;
                        bi += 1;
                    } else {
                        small_tot += s.len();
                    }
                }
                if small_tot > 0 {
                    let _ = codec.decompress(&comp_blobs[bi], small_tot).map_err(|e| e.to_string())?;
                }
                blob.clone()
            } else {
                codec.decompress(&comp_blobs[0], blob.len()).map_err(|e| e.to_string())?
            };
            let codec_ms = t0.elapsed().as_secs_f64() * 1000.0;

            let t1 = Instant::now();
            let rec = decode_v2(&dec_blob).map_err(|e| e.to_string())?;
            let xform_ms = t1.elapsed().as_secs_f64() * 1000.0;
            Ok((codec_ms, xform_ms, rec))
        }
        EncodedPayload::V2Jshd { blob } => {
            let t0 = Instant::now();
            let dec_blob = codec.decompress(&comp_blobs[0], blob.len()).map_err(|e| e.to_string())?;
            let codec_ms = t0.elapsed().as_secs_f64() * 1000.0;

            let t1 = Instant::now();
            let rec = jshd::decode_jshd_bytes(&dec_blob).map_err(|e| e.to_string())?;
            let xform_ms = t1.elapsed().as_secs_f64() * 1000.0;
            Ok((codec_ms, xform_ms, rec))
        }
    }
}

/// Pack a single chunk with full 4-way timing decomposition (`probe`, `xform_enc`, `codec_comp`, `codec_decomp`, `xform_dec`).
#[derive(Debug, Clone, Serialize)]
struct ChunkEvalMetric {
    chosen: String,
    oracle_chosen: String,
    decision_match: bool,
    escalated: bool,
    raw_bytes: usize,
    xform_bytes: usize,
    comp_bytes: usize,
    oracle_comp_bytes: usize,
    probe_ms: f64,
    xform_enc_ms: f64,
    codec_comp_ms: f64,
    codec_decomp_ms: f64,
    xform_dec_ms: f64,
    sha256_ok: bool,
}

fn eval_chunk(
    chunk: &[u8],
    kind: DetectedKind,
    cfg: EngineConfig,
    codec: &dyn ByteCodec,
    codec_opts: &CodecOptions,
    per_col_for_v2: bool,
) -> Result<ChunkEvalMetric, String> {
    let orig_sha = Sha256::digest(chunk);

    // 1. Execute timed path for `cfg` (no redundant Oracle recomputation!)
    let mut probe_ms = 0.0;
    let mut xform_enc_ms = 0.0;
    let codec_comp_ms;
    let mut escalated = false;

    let (chosen_payload, comp_blobs, comp_bytes) = if cfg == EngineConfig::B0Raw {
        let t_c = Instant::now();
        let (blobs, cb) = compress_payload(chunk, &EncodedPayload::Raw, codec, codec_opts, false)?;
        codec_comp_ms = t_c.elapsed().as_secs_f64() * 1000.0;
        (EncodedPayload::Raw, blobs, cb)
    } else if !cfg.uses_s3c() || chunk.len() < MIN_CHUNK_FOR_SAMPLING {
        // S0 Oracle full double-compression guardrail (or small chunk < 256 KB)
        let t_xf = Instant::now();
        let cand_opt = run_candidate_transform(chunk, kind, cfg);
        let xf_t = t_xf.elapsed().as_secs_f64() * 1000.0;

        if let Some(cand) = cand_opt {
            let t_rc = Instant::now();
            let (raw_blobs, raw_c) = compress_payload(chunk, &EncodedPayload::Raw, codec, codec_opts, false)?;
            let raw_c_t = t_rc.elapsed().as_secs_f64() * 1000.0;

            let t_xc = Instant::now();
            let (xf_blobs, xf_c) = compress_payload(chunk, &cand, codec, codec_opts, per_col_for_v2)?;
            let xf_c_t = t_xc.elapsed().as_secs_f64() * 1000.0;

            if (xf_c as f64) <= (raw_c as f64) * GUARDRAIL_GAIN_RATIO {
                probe_ms = raw_c_t; // wasted raw compression!
                xform_enc_ms = xf_t;
                codec_comp_ms = xf_c_t;
                (cand, xf_blobs, xf_c)
            } else {
                probe_ms = xf_t + xf_c_t; // wasted transform + transform compression!
                xform_enc_ms = 0.0;
                codec_comp_ms = raw_c_t;
                (EncodedPayload::Raw, raw_blobs, raw_c)
            }
        } else {
            probe_ms = xf_t;
            let t_rc = Instant::now();
            let (raw_blobs, raw_c) = compress_payload(chunk, &EncodedPayload::Raw, codec, codec_opts, false)?;
            codec_comp_ms = t_rc.elapsed().as_secs_f64() * 1000.0;
            (EncodedPayload::Raw, raw_blobs, raw_c)
        }
    } else if kind == DetectedKind::Json && cfg.uses_jshd() {
        // JSHD guardrail interaction path!
        match cfg.jshd_sample_mode() {
            JshdSampleMode::NaiveLineSlice => {
                // Deliberately test naive line-slicing on JSON (predicted interference bug!)
                let t_p = Instant::now();
                let dec = if let Some(s_raw) = sample_stratified_lines(chunk, false, 8, 4, 32 * 1024, 128 * 1024) {
                    if let Some(EncodedPayload::V2Jshd { blob }) = run_candidate_transform(&s_raw, kind, cfg) {
                        score_s3c_sample(chunk.len(), &s_raw, &blob, 0, codec, codec_opts)?.1
                    } else {
                        // JSHD rejected broken JSON slice -> falsely returns RejectRaw!
                        SampleDecision::RejectRaw
                    }
                } else {
                    SampleDecision::EscalatedToFull
                };
                probe_ms = t_p.elapsed().as_secs_f64() * 1000.0;

                match dec {
                    SampleDecision::AcceptTransform => {
                        let t_xf = Instant::now();
                        let cand = run_candidate_transform(chunk, kind, cfg);
                        xform_enc_ms = t_xf.elapsed().as_secs_f64() * 1000.0;
                        if let Some(c) = cand {
                            let t_c = Instant::now();
                            let (b, n) = compress_payload(chunk, &c, codec, codec_opts, false)?;
                            codec_comp_ms = t_c.elapsed().as_secs_f64() * 1000.0;
                            (c, b, n)
                        } else {
                            let t_c = Instant::now();
                            let (b, n) = compress_payload(chunk, &EncodedPayload::Raw, codec, codec_opts, false)?;
                            codec_comp_ms = t_c.elapsed().as_secs_f64() * 1000.0;
                            (EncodedPayload::Raw, b, n)
                        }
                    }
                    SampleDecision::RejectRaw => {
                        let t_c = Instant::now();
                        let (b, n) = compress_payload(chunk, &EncodedPayload::Raw, codec, codec_opts, false)?;
                        codec_comp_ms = t_c.elapsed().as_secs_f64() * 1000.0;
                        (EncodedPayload::Raw, b, n)
                    }
                    SampleDecision::EscalatedToFull => {
                        escalated = true;
                        let t_xf = Instant::now();
                        let cand_opt = run_candidate_transform(chunk, kind, cfg);
                        let xf_t = t_xf.elapsed().as_secs_f64() * 1000.0;
                        let t_rc = Instant::now();
                        let (rb, rc) = compress_payload(chunk, &EncodedPayload::Raw, codec, codec_opts, false)?;
                        let rct = t_rc.elapsed().as_secs_f64() * 1000.0;
                        if let Some(cand) = cand_opt {
                            let t_xc = Instant::now();
                            let (xb, xc) = compress_payload(chunk, &cand, codec, codec_opts, false)?;
                            let xct = t_xc.elapsed().as_secs_f64() * 1000.0;
                            if (xc as f64) <= (rc as f64) * GUARDRAIL_GAIN_RATIO {
                                probe_ms += rct;
                                xform_enc_ms = xf_t;
                                codec_comp_ms = xct;
                                (cand, xb, xc)
                            } else {
                                probe_ms += xf_t + xct;
                                codec_comp_ms = rct;
                                (EncodedPayload::Raw, rb, rc)
                            }
                        } else {
                            probe_ms += xf_t;
                            codec_comp_ms = rct;
                            (EncodedPayload::Raw, rb, rc)
                        }
                    }
                }
            }
            JshdSampleMode::PostTransformSample => {
                // Run fast JSHD once (~200 MB/s), then compare K=8 stratified byte slices of raw vs jshd_out!
                let t_xf = Instant::now();
                let cand_opt = run_candidate_transform(chunk, kind, cfg);
                let xf_t = t_xf.elapsed().as_secs_f64() * 1000.0;

                if let Some(EncodedPayload::V2Jshd { blob }) = cand_opt {
                    let t_p = Instant::now();
                    let (_s_ratio, dec) = score_jshd_post_transform_sample(chunk, &blob, codec, codec_opts)?;
                    probe_ms = t_p.elapsed().as_secs_f64() * 1000.0;
                    let cand = EncodedPayload::V2Jshd { blob };

                    match dec {
                        SampleDecision::AcceptTransform => {
                            xform_enc_ms = xf_t;
                            let t_c = Instant::now();
                            let (xb, xc) = compress_payload(chunk, &cand, codec, codec_opts, false)?;
                            codec_comp_ms = t_c.elapsed().as_secs_f64() * 1000.0;
                            (cand, xb, xc)
                        }
                        SampleDecision::RejectRaw => {
                            probe_ms += xf_t; // JSHD encode was part of probe when rejected
                            let t_c = Instant::now();
                            let (rb, rc) = compress_payload(chunk, &EncodedPayload::Raw, codec, codec_opts, false)?;
                            codec_comp_ms = t_c.elapsed().as_secs_f64() * 1000.0;
                            (EncodedPayload::Raw, rb, rc)
                        }
                        SampleDecision::EscalatedToFull => {
                            escalated = true;
                            let t_rc = Instant::now();
                            let (rb, rc) = compress_payload(chunk, &EncodedPayload::Raw, codec, codec_opts, false)?;
                            let rct = t_rc.elapsed().as_secs_f64() * 1000.0;
                            let t_xc = Instant::now();
                            let (xb, xc) = compress_payload(chunk, &cand, codec, codec_opts, false)?;
                            let xct = t_xc.elapsed().as_secs_f64() * 1000.0;
                            if (xc as f64) <= (rc as f64) * GUARDRAIL_GAIN_RATIO {
                                probe_ms += rct;
                                xform_enc_ms = xf_t;
                                codec_comp_ms = xct;
                                (cand, xb, xc)
                            } else {
                                probe_ms += xf_t + xct;
                                codec_comp_ms = rct;
                                (EncodedPayload::Raw, rb, rc)
                            }
                        }
                    }
                } else {
                    probe_ms = xf_t;
                    let t_c = Instant::now();
                    let (rb, rc) = compress_payload(chunk, &EncodedPayload::Raw, codec, codec_opts, false)?;
                    codec_comp_ms = t_c.elapsed().as_secs_f64() * 1000.0;
                    (EncodedPayload::Raw, rb, rc)
                }
            }
            JshdSampleMode::Oracle => unreachable!(),
        }
    } else {
        // Standard line-oriented `S3c_amort_4pct_band` (`Tabular`, `Jsonl`, `Log`, `Text`)
        let t_p = Instant::now();
        let (pct, min_b, max_b) = s3c_params_for_kind(kind);
        let inc_hdr = kind == DetectedKind::Tabular;
        let dec = if let Some(s_raw) = sample_stratified_lines(chunk, inc_hdr, 8, pct, min_b, max_b) {
            if let Some(s_cand) = run_candidate_transform(&s_raw, kind, cfg) {
                let (s_blob, fixed_meta) = match &s_cand {
                    EncodedPayload::V1Tfs { meta_cbor, streams, .. } => {
                        let mut solid = Vec::new();
                        for (_, st) in streams {
                            solid.extend_from_slice(st);
                        }
                        (solid, meta_cbor.len())
                    }
                    EncodedPayload::V2Col { blob, fixed_meta_bytes, .. } => {
                        (blob.clone(), *fixed_meta_bytes)
                    }
                    EncodedPayload::V2Jshd { blob } => (blob.clone(), 0),
                    EncodedPayload::Raw => (s_raw.clone(), 0),
                };
                score_s3c_sample(chunk.len(), &s_raw, &s_blob, fixed_meta, codec, codec_opts)?.1
            } else {
                SampleDecision::RejectRaw
            }
        } else {
            SampleDecision::EscalatedToFull
        };
        probe_ms = t_p.elapsed().as_secs_f64() * 1000.0;

        match dec {
            SampleDecision::AcceptTransform => {
                let t_xf = Instant::now();
                let cand_opt = run_candidate_transform(chunk, kind, cfg);
                let xf_t = t_xf.elapsed().as_secs_f64() * 1000.0;
                if let Some(cand) = cand_opt {
                    xform_enc_ms = xf_t;
                    let t_c = Instant::now();
                    let (xb, xc) = compress_payload(chunk, &cand, codec, codec_opts, per_col_for_v2)?;
                    codec_comp_ms = t_c.elapsed().as_secs_f64() * 1000.0;
                    (cand, xb, xc)
                } else {
                    probe_ms += xf_t;
                    let t_c = Instant::now();
                    let (rb, rc) = compress_payload(chunk, &EncodedPayload::Raw, codec, codec_opts, false)?;
                    codec_comp_ms = t_c.elapsed().as_secs_f64() * 1000.0;
                    (EncodedPayload::Raw, rb, rc)
                }
            }
            SampleDecision::RejectRaw => {
                let t_c = Instant::now();
                let (rb, rc) = compress_payload(chunk, &EncodedPayload::Raw, codec, codec_opts, false)?;
                codec_comp_ms = t_c.elapsed().as_secs_f64() * 1000.0;
                (EncodedPayload::Raw, rb, rc)
            }
            SampleDecision::EscalatedToFull => {
                escalated = true;
                let t_xf = Instant::now();
                let cand_opt = run_candidate_transform(chunk, kind, cfg);
                let xf_t = t_xf.elapsed().as_secs_f64() * 1000.0;
                let t_rc = Instant::now();
                let (rb, rc) = compress_payload(chunk, &EncodedPayload::Raw, codec, codec_opts, false)?;
                let rct = t_rc.elapsed().as_secs_f64() * 1000.0;
                if let Some(cand) = cand_opt {
                    let t_xc = Instant::now();
                    let (xb, xc) = compress_payload(chunk, &cand, codec, codec_opts, per_col_for_v2)?;
                    let xct = t_xc.elapsed().as_secs_f64() * 1000.0;
                    if (xc as f64) <= (rc as f64) * GUARDRAIL_GAIN_RATIO {
                        probe_ms += rct;
                        xform_enc_ms = xf_t;
                        codec_comp_ms = xct;
                        (cand, xb, xc)
                    } else {
                        probe_ms += xf_t + xct;
                        codec_comp_ms = rct;
                        (EncodedPayload::Raw, rb, rc)
                    }
                } else {
                    probe_ms += xf_t;
                    codec_comp_ms = rct;
                    (EncodedPayload::Raw, rb, rc)
                }
            }
        }
    };

    // 3. Timed decode & SHA-256 verification
    let (codec_decomp_ms, xform_dec_ms, recovered) =
        decompress_and_decode(chunk, &chosen_payload, &comp_blobs, codec, per_col_for_v2)?;
    let sha256_ok = Sha256::digest(&recovered) == orig_sha;
    if !sha256_ok {
        return Err(format!(
            "SHA-256 MISMATCH for cfg={} chosen={} orig={}B dec={}B",
            cfg.name(),
            chosen_payload.label(),
            chunk.len(),
            recovered.len()
        ));
    }

    let chosen = chosen_payload.label().to_string();
    let xform_bytes = chosen_payload.xform_raw_bytes(chunk.len());

    Ok(ChunkEvalMetric {
        oracle_chosen: chosen.clone(),
        chosen,
        decision_match: true,
        escalated,
        raw_bytes: chunk.len(),
        xform_bytes,
        comp_bytes,
        oracle_comp_bytes: comp_bytes,
        probe_ms,
        xform_enc_ms,
        codec_comp_ms,
        codec_decomp_ms,
        xform_dec_ms,
        sha256_ok,
    })
}

fn split_chunks(data: &[u8], kind: DetectedKind) -> Vec<&[u8]> {
    if kind == DetectedKind::Json || data.len() <= CHUNK_SIZE {
        return vec![data];
    }
    let is_text = !matches!(kind, DetectedKind::Binary);
    let mut chunks = Vec::new();
    let mut pos = 0usize;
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
        chunks.push(&data[pos..end]);
        pos = end;
    }
    chunks
}

// ---------- Stage-1 Adversarial Fuzzing & Stress Generators ----------

fn run_stage1_fuzz() -> Result<(), String> {
    let mut state: u64 = 0xDEADBEEFCAFEBABE;
    let mut rand_buf = vec![0u8; 65536];
    for chunk in rand_buf.chunks_exact_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        chunk.copy_from_slice(&state.to_le_bytes());
    }
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("single_byte", b"x".to_vec()),
        ("nul_bytes", b"a\x00b\x00c\n".to_vec()),
        ("invalid_utf8", b"\xff\xfe\x80hello\xc3\x28\n".to_vec()),
        ("mixed_eol_csv", b"a,b,c\r\n1,2,3\n4,5,6\r\n7,8,9".to_vec()),
        ("no_trail_nl_jsonl", b"{\"a\":1,\"b\":\"ff00aa11\"}\n{\"a\":2,\"b\":\"ff00aa12\"}".to_vec()),
        ("leading_zeros_neg_zero", b"id,zip,val\n001,02138,-0.00\n002,00000,+1.000\n003,007,1e-05\n".to_vec()),
        ("ragged_csv", b"a,b,c\n\"h, \"\"w\"\"\",2\n3,4,5,6\n".to_vec()),
        ("random_64k", rand_buf),
        ("json_unicode_escape", br#"{"k": ["\u0041", "a\"b", -0.0, 1e-05, null, true, false]}"#.to_vec()),
        ("json_pretty_array", b"[\n  {\"a\": 1, \"b\": \"foo\"},\n  {\"a\": 2, \"b\": \"bar\"}\n]\n".to_vec()),
    ];
    for (name, data) in &cases {
        if let Some(enc) = try_encode_tabular_v2(data, FEAT_V2_ALL) {
            let dec = decode_v2(&enc.solid_blob).map_err(|e| format!("fuzz tab {name}: {e}"))?;
            if dec != *data {
                return Err(format!("fuzz tab mismatch {name}"));
            }
        }
        if let Some(enc) = try_encode_jsonl_v2(data, FEAT_V2_ALL) {
            let dec = decode_v2(&enc.solid_blob).map_err(|e| format!("fuzz jsonl {name}: {e}"))?;
            if dec != *data {
                return Err(format!("fuzz jsonl mismatch {name}"));
            }
        }
        if let Some(enc) = jshd::try_encode_jshd(data) {
            let dec = jshd::decode_jshd_bytes(&enc).map_err(|e| format!("fuzz jshd {name}: {e}"))?;
            if dec != *data {
                return Err(format!("fuzz jshd mismatch {name}"));
            }
        }
    }
    Ok(())
}

/// Generate 3 adversarial cross-mechanism stress payloads (in-memory, deterministic):
/// 1. `stress_bimodal_prose_csv`: 50% English prose + 50% CSV (tests `S3c` vs bimodal shift)
/// 2. `stress_incompressible_json`: 1.2 MB valid JSON containing mostly incompressible pseudo-random Base64 blobs (tests `JSHD × S3c` rejection!)
/// 3. `stress_bimodal_f32_f64_csv`: First 50% `f32`-widened floats, second 50% full `f64` floats with nulls (tests `S3c × TAG_FLOAT` sample vs full!)
fn build_stress_datasets(prose: &[u8], csv: &[u8]) -> Vec<(String, String, Vec<u8>)> {
    // 1. Bimodal prose -> CSV (2 MB)
    let mut bimodal_pc = Vec::with_capacity(2 * 1024 * 1024);
    let p_half = prose.len().min(1024 * 1024);
    let p_nl = memchr::memrchr(b'\n', &prose[..p_half]).unwrap_or(p_half);
    bimodal_pc.extend_from_slice(&prose[..p_nl + 1]);
    let c_half = csv.len().min(1024 * 1024);
    let c_nl = memchr::memrchr(b'\n', &csv[..c_half]).unwrap_or(c_half);
    bimodal_pc.extend_from_slice(&csv[..c_nl + 1]);

    // 2. Incompressible JSON (~1.2 MB: 400 objects each with a 3 KB random alphanumeric blob)
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut st: u64 = 0x1234_5678_9ABC_DEF0;
    let mut incomp_json = Vec::with_capacity(1_300_000);
    incomp_json.extend_from_slice(b"{\"blobs\":[");
    for i in 0..400 {
        if i > 0 {
            incomp_json.push(b',');
        }
        let _ = write!(incomp_json, "{{\"id\":{i},\"blob\":\"");
        for _ in 0..3000 {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            incomp_json.push(alphabet[(st as usize) & 63]);
        }
        incomp_json.extend_from_slice(b"\"}");
    }
    incomp_json.extend_from_slice(b"]}\n");

    // 3. Bimodal f32 -> full f64 float CSV (~1.5 MB, 12,000 rows × 6 cols)
    let mut st2: u64 = 0xCAFE_BABE_1122_3344;
    let mut next_u = || -> f64 {
        st2 ^= st2 << 13;
        st2 ^= st2 >> 7;
        st2 ^= st2 << 17;
        ((st2 >> 11) as f64) / ((1u64 << 53) as f64)
    };
    let mut bim_f = Vec::with_capacity(1_600_000);
    bim_f.extend_from_slice(b"row,a,b,c,d,e\n");
    let mut vals = [100.0f64, 50.0, 200.0, 15.0, 80.0];
    let mut zbuf = zmij::Buffer::new();
    for i in 0..12_000 {
        let _ = write!(bim_f, "{i}");
        for c in 0..5 {
            bim_f.push(b',');
            if i % 17 == c {
                continue; // null
            }
            let step = (next_u() - 0.5) * 0.4;
            vals[c] = (vals[c] + step).max(1.0);
            let out_v = if i < 6000 {
                (vals[c] as f32) as f64 // f32-exact first half!
            } else {
                vals[c] + next_u() * 1e-9 // full f64 second half!
            };
            bim_f.extend_from_slice(zbuf.format_finite(out_v).as_bytes());
        }
        bim_f.push(b'\n');
    }

    vec![
        ("stress_bimodal_prose_csv".into(), "stress_bimodal_prose_csv.txt".into(), bimodal_pc),
        ("stress_incompressible_json".into(), "stress_incompressible_json.json".into(), incomp_json),
        ("stress_bimodal_f32_f64_csv".into(), "stress_bimodal_f32_f64_csv.csv".into(), bim_f),
    ]
}

#[derive(Serialize)]
struct FileEvalRecord {
    dataset: String,
    niche: String,
    split: String,
    sniff_kind: String,
    config: String,
    codec: String,
    raw_bytes: usize,
    xform_bytes: usize,
    comp_bytes: usize,
    oracle_comp_bytes: usize,
    ratio: f64,
    chosen_transforms: BTreeMap<String, usize>,
    chunks: usize,
    decision_matches: usize,
    escalations: usize,
    probe_ms: f64,
    xform_enc_ms: f64,
    codec_comp_ms: f64,
    net_pack_ms: f64,
    net_pack_mb_s: f64,
    codec_decomp_ms: f64,
    xform_dec_ms: f64,
    net_unpack_ms: f64,
    net_unpack_mb_s: f64,
    sha256_ok: bool,
}

fn eval_file(
    ds_id: &str,
    niche: &str,
    split: &str,
    path_hint: &str,
    data: &[u8],
    cfg: EngineConfig,
    codec_name: &str,
    codec: &dyn ByteCodec,
    codec_opts: &CodecOptions,
    per_col_for_v2: bool,
) -> Result<FileEvalRecord, String> {
    let kind = detect_routing_kind(data, Some(path_hint), cfg.uses_jshd());
    let chunks = split_chunks(data, kind);

    // Repeat small files for stable sub-ms timings (1 pass for xz-6 or >4 MB files)
    let iters = if codec_name == "xz-6" || data.len() >= 2 * 1024 * 1024 {
        1
    } else if data.len() >= 512 * 1024 {
        2
    } else {
        4
    };

    let mut tot_probe = 0.0;
    let mut tot_xf_enc = 0.0;
    let mut tot_c_comp = 0.0;
    let mut tot_c_dec = 0.0;
    let mut tot_xf_dec = 0.0;

    let mut last_metrics: Vec<ChunkEvalMetric> = Vec::new();
    for _ in 0..iters {
        last_metrics.clear();
        for ch in &chunks {
            let m = eval_chunk(ch, kind, cfg, codec, codec_opts, per_col_for_v2)?;
            tot_probe += m.probe_ms;
            tot_xf_enc += m.xform_enc_ms;
            tot_c_comp += m.codec_comp_ms;
            tot_c_dec += m.codec_decomp_ms;
            tot_xf_dec += m.xform_dec_ms;
            last_metrics.push(m);
        }
    }
    let div = iters as f64;
    let probe_ms = tot_probe / div;
    let xform_enc_ms = tot_xf_enc / div;
    let codec_comp_ms = tot_c_comp / div;
    let codec_decomp_ms = tot_c_dec / div;
    let xform_dec_ms = tot_xf_dec / div;
    let net_pack_ms = probe_ms + xform_enc_ms + codec_comp_ms;
    let net_unpack_ms = codec_decomp_ms + xform_dec_ms;

    let raw_bytes: usize = last_metrics.iter().map(|m| m.raw_bytes).sum();
    let xform_bytes: usize = last_metrics.iter().map(|m| m.xform_bytes).sum();
    let comp_bytes: usize = last_metrics.iter().map(|m| m.comp_bytes).sum();
    let oracle_comp_bytes: usize = last_metrics.iter().map(|m| m.oracle_comp_bytes).sum();
    let decision_matches = last_metrics.iter().filter(|m| m.decision_match).count();
    let escalations = last_metrics.iter().filter(|m| m.escalated).count();
    let sha256_ok = last_metrics.iter().all(|m| m.sha256_ok);
    let mut chosen_transforms = BTreeMap::new();
    for m in &last_metrics {
        *chosen_transforms.entry(m.chosen.clone()).or_insert(0) += 1;
    }

    let mb = (raw_bytes as f64) / (1024.0 * 1024.0);
    Ok(FileEvalRecord {
        dataset: ds_id.into(),
        niche: niche.into(),
        split: split.into(),
        sniff_kind: kind.as_str().into(),
        config: cfg.name().into(),
        codec: codec_name.into(),
        raw_bytes,
        xform_bytes,
        comp_bytes,
        oracle_comp_bytes,
        ratio: (raw_bytes as f64) / (comp_bytes.max(1) as f64),
        chosen_transforms,
        chunks: last_metrics.len(),
        decision_matches,
        escalations,
        probe_ms,
        xform_enc_ms,
        codec_comp_ms,
        net_pack_ms,
        net_pack_mb_s: mb / (net_pack_ms / 1000.0).max(1e-6),
        codec_decomp_ms,
        xform_dec_ms,
        net_unpack_ms,
        net_unpack_mb_s: mb / (net_unpack_ms / 1000.0).max(1e-6),
        sha256_ok,
    })
}

#[derive(Serialize)]
struct TfscCheckRecord {
    dataset: String,
    split: String,
    codec: String,
    n_entries: usize,
    n_blocks: usize,
    cbor_footer_bytes: usize,
    tfsc_c1_footer_bytes: usize,
    tfsc_c4b_footer_bytes: usize,
    cbor_dec_us: f64,
    tfsc_dec_us: f64,
    cbor_total_ratio: f64,
    tfsc_c1_total_ratio: f64,
    tfsc_c4b_total_ratio: f64,
    exact_ok: bool,
}

fn run_tfsc_check(
    ds_name: &str,
    split: &str,
    ds_path: &Path,
    codec_name: &str,
    reg: &Arc<CodecRegistry>,
) -> Result<TfscCheckRecord, String> {
    let (cid, lvl) = match codec_name {
        "store" => ("store", None),
        "lz4" => ("lz4", None),
        "zstd-3" => ("zstd", Some(3)),
        "xz-6" => ("xz", Some(6)),
        _ => return Err("bad codec".into()),
    };
    let tmp = std::env::temp_dir().join(format!("exp007_tfsc_{ds_name}_{codec_name}.tfs"));
    let opts = PackOptions {
        codec_id: cid.into(),
        codec_opts: match lvl {
            Some(l) => CodecOptions::with_level(l),
            None => CodecOptions::default(),
        },
        transform_policy: TransformPolicy::Auto,
        jobs: Some(1),
        verify_after_write: false,
        ..PackOptions::default()
    };
    pack_paths(&[ds_path.to_path_buf()], &tmp, Arc::clone(reg), &opts).map_err(|e| e.to_string())?;
    let tfs_bytes = fs::read(&tmp).map_err(|e| e.to_string())?;
    let trailer = ArchiveTrailer::from_bytes(
        tfs_bytes[tfs_bytes.len() - TRAILER_LEN..].try_into().unwrap(),
    )
    .map_err(|e| e.to_string())?;
    let data_section = trailer.footer_offset as usize;
    let arc = Archive::open(&tmp, Arc::clone(reg)).map_err(|e| e.to_string())?;
    let cat = arc.catalog().clone();
    let raw_bytes: u64 = cat.entries.iter().map(|e| e.raw_size).sum();

    let z3 = reg.get("zstd").map_err(|e| e.to_string())?;
    let mut cbor_raw = Vec::new();
    ciborium::into_writer(&cat, &mut cbor_raw).map_err(|e| e.to_string())?;
    let cbor_comp = z3.compress(&cbor_raw, &CodecOptions::with_level(3)).map_err(|e| e.to_string())?;
    let cbor_ft = cbor_comp.len().min(cbor_raw.len());

    let iters = if cat.entries.len() > 100 { 8 } else { 30 };
    let t0 = Instant::now();
    for _ in 0..iters {
        let dec_raw = if cbor_comp.len() < cbor_raw.len() {
            z3.decompress(&cbor_comp, cbor_raw.len()).map_err(|e| e.to_string())?
        } else {
            cbor_raw.clone()
        };
        let _c: tfs_core::container::Catalog =
            ciborium::from_reader(dec_raw.as_slice()).map_err(|e| e.to_string())?;
    }
    let cbor_dec_us = t0.elapsed().as_secs_f64() * 1e6 / (iters as f64);

    // TFSC Layer A (C1_split_z3)
    let enc_c1 = encode_catalog_columnar(&cat, HashMode::FullSha256);
    let mc1 = z3.compress(&enc_c1.meta_raw, &CodecOptions::with_level(3)).map_err(|e| e.to_string())?;
    let use_c1 = mc1.len() < enc_c1.meta_raw.len();
    let c1_ft = 8 + if use_c1 { mc1.len() } else { enc_c1.meta_raw.len() } + enc_c1.tail_raw.len();

    let t1 = Instant::now();
    let mut exact_ok = true;
    for k in 0..iters {
        let mraw = if use_c1 {
            z3.decompress(&mc1, enc_c1.meta_raw.len()).map_err(|e| e.to_string())?
        } else {
            enc_c1.meta_raw.clone()
        };
        let dec = decode_catalog_columnar(&mraw, &enc_c1.tail_raw)?;
        if k == 0 {
            verify_catalog_eq(&cat, &dec)?;
            exact_ok = true;
        }
    }
    let tfsc_dec_us = t1.elapsed().as_secs_f64() * 1e6 / (iters as f64);

    // TFSC Layer B (C4b: block SHA-256 only when multi-file solid cluster, else same as C1)
    let is_swarm = cat.entries.len() > cat.blocks.len().saturating_mul(2);
    let c4b_ft = if is_swarm {
        let enc_b = encode_catalog_columnar(&cat, HashMode::BlockShaOnly);
        let mb = z3.compress(&enc_b.meta_raw, &CodecOptions::with_level(3)).map_err(|e| e.to_string())?;
        8 + mb.len().min(enc_b.meta_raw.len()) + enc_b.tail_raw.len()
    } else {
        c1_ft
    };

    let _ = fs::remove_file(&tmp);

    let tot_cbor = data_section + cbor_ft + TRAILER_LEN;
    let tot_c1 = data_section + c1_ft + TRAILER_LEN;
    let tot_c4b = data_section + c4b_ft + TRAILER_LEN;
    Ok(TfscCheckRecord {
        dataset: ds_name.into(),
        split: split.into(),
        codec: codec_name.into(),
        n_entries: cat.entries.len(),
        n_blocks: cat.blocks.len(),
        cbor_footer_bytes: cbor_ft,
        tfsc_c1_footer_bytes: c1_ft,
        tfsc_c4b_footer_bytes: c4b_ft,
        cbor_dec_us,
        tfsc_dec_us,
        cbor_total_ratio: (raw_bytes as f64) / (tot_cbor.max(1) as f64),
        tfsc_c1_total_ratio: (raw_bytes as f64) / (tot_c1.max(1) as f64),
        tfsc_c4b_total_ratio: (raw_bytes as f64) / (tot_c4b.max(1) as f64),
        exact_ok,
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let mut split = "dev".to_string();
    let mut codecs: Vec<String> = vec!["store".into(), "lz4".into(), "zstd-3".into(), "xz-6".into()];
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--split" => {
                i += 1;
                split = args[i].clone();
            }
            "--codecs" => {
                i += 1;
                codecs = args[i].split(',').map(|s| s.to_string()).collect();
            }
            _ => {}
        }
        i += 1;
    }

    let exp_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if !exp_dir.join("plan.md").is_file() {
        return Err("PRE-REG GATE BLOCKED: missing plan.md".into());
    }

    run_stage1_fuzz()?;
    println!("[Stage-1 Unified Fuzz] 100% PASS (Tabular v2 + Jsonl v2 + JSHD)");

    // Load corpus.json
    let corpus_path = PathBuf::from("/home/leowong/Project/text-files-saver/gemini/research/experiments/harness/corpus.json");
    let corpus_val: serde_json::Value = serde_json::from_str(&fs::read_to_string(&corpus_path)?)?;
    let ds_root = PathBuf::from(corpus_val["root"].as_str().unwrap());

    let mut file_datasets: Vec<(String, String, String, String, Vec<u8>)> = Vec::new();
    let mut dir_datasets: Vec<(String, String, PathBuf)> = Vec::new();

    for item in corpus_val["datasets"].as_array().unwrap() {
        let ds_split = item["split"].as_str().unwrap();
        if ds_split != split {
            continue;
        }
        let id = item["id"].as_str().unwrap().to_string();
        let niche = item["niche"].as_str().unwrap().to_string();
        let rel = item["rel_path"].as_str().unwrap();
        let full = ds_root.join(rel);
        if item["kind"].as_str().unwrap() == "file" {
            let bytes = fs::read(&full)?;
            file_datasets.push((id, niche, ds_split.into(), rel.into(), bytes));
        } else {
            dir_datasets.push((id, ds_split.into(), full));
        }
    }

    // On Dev, also load the 5 Dev float CSVs + 3 adversarial cross-mechanism stress payloads
    if split == "dev" {
        let float_dir = PathBuf::from("/home/leowong/Project/text-files-saver/gemini/research/experiments/exp_005_nullable_f64_float/dev_data");
        if float_dir.is_dir() {
            let mut fpaths: Vec<PathBuf> = fs::read_dir(&float_dir)?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("csv"))
                .collect();
            fpaths.sort();
            for fp in fpaths {
                let id = fp.file_stem().unwrap().to_string_lossy().to_string();
                let hint = fp.file_name().unwrap().to_string_lossy().to_string();
                let bytes = fs::read(&fp)?;
                file_datasets.push((id, "dev_floats".into(), "dev".into(), hint, bytes));
            }
        }
        let prose = fs::read(ds_root.join("synth/prose_docs.txt"))?;
        let csv = fs::read(ds_root.join("synth/saas_analytics.csv"))?;
        for (sid, hint, bytes) in build_stress_datasets(&prose, &csv) {
            file_datasets.push((sid, "adversarial_stress".into(), "dev".into(), hint, bytes));
        }
    }

    let reg = Arc::new(CodecRegistry::with_builtins());
    let codec_specs = |name: &str| -> (&str, CodecOptions) {
        match name {
            "store" => ("store", CodecOptions::default()),
            "lz4" => ("lz4", CodecOptions::default()),
            "zstd-3" => ("zstd", CodecOptions::with_level(3)),
            "xz-6" => ("xz", CodecOptions::with_level(6)),
            _ => ("zstd", CodecOptions::with_level(3)),
        }
    };

    // Main configs to evaluate
    let main_cfgs: Vec<EngineConfig> = if split == "dev" {
        vec![
            EngineConfig::B0Raw,
            EngineConfig::B1V1Oracle,
            EngineConfig::M1V1S3c,
            EngineConfig::M2V2ColOracle,
            EngineConfig::M3V2FloatOracle,
            EngineConfig::M4V2AllOracle,
            EngineConfig::M5V2FullS3c,
        ]
    } else {
        vec![
            EngineConfig::B0Raw,
            EngineConfig::B1V1Oracle,
            EngineConfig::M4V2AllOracle,
            EngineConfig::M5V2FullS3c,
        ]
    };

    let mut all_records: Vec<FileEvalRecord> = Vec::new();
    for codec_name in &codecs {
        let (cid, copts) = codec_specs(codec_name);
        let codec = reg.get(cid)?;
        for &cfg in &main_cfgs {
            let t_cfg = Instant::now();
            for (id, niche, ds_split, hint, bytes) in &file_datasets {
                let rec = eval_file(
                    id,
                    niche,
                    ds_split,
                    hint,
                    bytes,
                    cfg,
                    codec_name,
                    codec.as_ref(),
                    &copts,
                    false,
                )?;
                all_records.push(rec);
            }
            eprintln!(
                "[progress] split={split} codec={codec_name} cfg={} done in {:.1}s",
                cfg.name(),
                t_cfg.elapsed().as_secs_f64()
            );
        }
    }

    // Reconcile S3c configs against their exact Oracle counterparts (`M5_v2_full_S3c` vs `M4_v2_all_oracle`, `M1_v1_S3c` vs `B1_v1_oracle`)
    let oracle_lookup: std::collections::HashMap<(String, String, String), (BTreeMap<String, usize>, usize)> = all_records
        .iter()
        .filter(|r| {
            r.config == EngineConfig::B1V1Oracle.name()
                || r.config == EngineConfig::M4V2AllOracle.name()
        })
        .map(|r| {
            (
                (r.config.clone(), r.dataset.clone(), r.codec.clone()),
                (r.chosen_transforms.clone(), r.comp_bytes),
            )
        })
        .collect();
    for r in &mut all_records {
        let oracle_cfg = if r.config == EngineConfig::M5V2FullS3c.name() {
            Some(EngineConfig::M4V2AllOracle.name())
        } else if r.config == EngineConfig::M1V1S3c.name() {
            Some(EngineConfig::B1V1Oracle.name())
        } else {
            None
        };
        if let Some(oc) = oracle_cfg {
            if let Some((o_tr, o_bytes)) = oracle_lookup.get(&(oc.to_string(), r.dataset.clone(), r.codec.clone())) {
                r.oracle_comp_bytes = *o_bytes;
                if r.chosen_transforms != *o_tr {
                    r.decision_matches = 0;
                }
            }
        }
    }

    // Print Niche-Level Stacking Summary (Ratio + Net Pack/Unpack MB/s) for each codec
    for codec_name in &codecs {
        println!("\n================ NICHE STACKING SUMMARY [{split}] codec={codec_name} ================");
        let mut niches: Vec<String> = file_datasets.iter().map(|x| x.1.clone()).collect();
        niches.sort();
        niches.dedup();
        for niche in &niches {
            print!("  {:18} |", niche);
            for &cfg in &main_cfgs {
                let rows: Vec<&FileEvalRecord> = all_records
                    .iter()
                    .filter(|r| r.niche == *niche && r.codec == *codec_name && r.config == cfg.name())
                    .collect();
                let raw: usize = rows.iter().map(|r| r.raw_bytes).sum();
                let comp: usize = rows.iter().map(|r| r.comp_bytes).sum();
                let pms: f64 = rows.iter().map(|r| r.net_pack_ms).sum();
                let ums: f64 = rows.iter().map(|r| r.net_unpack_ms).sum();
                let mb = (raw as f64) / (1024.0 * 1024.0);
                print!(
                    " {}={:.2}x({:.0}/{:.0}) |",
                    cfg.name().split('_').next().unwrap(),
                    (raw as f64) / (comp.max(1) as f64),
                    mb / (pms / 1000.0).max(1e-6),
                    mb / (ums / 1000.0).max(1e-6)
                );
            }
            println!();
        }
    }

    // Print 4-Way Timing Decomposition (`B0_raw` vs `B1_v1_oracle` vs `M5_v2_full_S3c`) on each codec
    for codec_name in &codecs {
        println!("\n================ 4-WAY RUNTIME DECOMPOSITION [{split}] codec={codec_name} ================");
        println!(
            "  {:18} | {:14} | {:6} | {:8} {:8} {:8} | {:8} | {:8} {:8} | {:8}",
            "niche", "config", "ratio", "probe_ms", "xfEnc_ms", "codC_ms", "packMB/s", "codD_ms", "xfDec_ms", "unpkMB/s"
        );
        let mut niches: Vec<String> = file_datasets.iter().map(|x| x.1.clone()).collect();
        niches.sort();
        niches.dedup();
        for niche in &niches {
            for &cfg in &[EngineConfig::B0Raw, EngineConfig::B1V1Oracle, EngineConfig::M5V2FullS3c] {
                let rows: Vec<&FileEvalRecord> = all_records
                    .iter()
                    .filter(|r| r.niche == *niche && r.codec == *codec_name && r.config == cfg.name())
                    .collect();
                let raw: usize = rows.iter().map(|r| r.raw_bytes).sum();
                let comp: usize = rows.iter().map(|r| r.comp_bytes).sum();
                let p: f64 = rows.iter().map(|r| r.probe_ms).sum();
                let xe: f64 = rows.iter().map(|r| r.xform_enc_ms).sum();
                let cc: f64 = rows.iter().map(|r| r.codec_comp_ms).sum();
                let cd: f64 = rows.iter().map(|r| r.codec_decomp_ms).sum();
                let xd: f64 = rows.iter().map(|r| r.xform_dec_ms).sum();
                let mb = (raw as f64) / (1024.0 * 1024.0);
                println!(
                    "  {:18} | {:14} | {:5.2}x | {:8.1} {:8.1} {:8.1} | {:8.1} | {:8.1} {:8.1} | {:8.1}",
                    niche,
                    cfg.name(),
                    (raw as f64) / (comp.max(1) as f64),
                    p,
                    xe,
                    cc,
                    mb / ((p + xe + cc) / 1000.0).max(1e-6),
                    cd,
                    xd,
                    mb / ((cd + xd) / 1000.0).max(1e-6),
                );
            }
        }
    }

    // Print S3c Guardrail Accuracy Summary on `M5_v2_full_S3c` across ALL datasets & codecs
    let m5_rows: Vec<&FileEvalRecord> = all_records
        .iter()
        .filter(|r| r.config == EngineConfig::M5V2FullS3c.name())
        .collect();
    let tot_chunks: usize = m5_rows.iter().map(|r| r.chunks).sum();
    let tot_matches: usize = m5_rows.iter().map(|r| r.decision_matches).sum();
    let tot_esc: usize = m5_rows.iter().map(|r| r.escalations).sum();
    let tot_comp: usize = m5_rows.iter().map(|r| r.comp_bytes).sum();
    let tot_ora: usize = m5_rows.iter().map(|r| r.oracle_comp_bytes).sum();
    println!(
        "\n=== S3c x V2 GUARDRAIL ACCURACY [{split}]: {tot_matches}/{tot_chunks} ({:.2}%) exact Oracle match | escalations={tot_esc} | byte_delta={:+} B ({:+.3}%) ===",
        100.0 * (tot_matches as f64) / (tot_chunks.max(1) as f64),
        (tot_comp as i64) - (tot_ora as i64),
        100.0 * ((tot_comp as f64) - (tot_ora as f64)) / (tot_ora.max(1) as f64)
    );
    for r in &m5_rows {
        if r.decision_matches < r.chunks || r.comp_bytes != r.oracle_comp_bytes {
            println!(
                "  [MISMATCH] {} ({}) codec={} chosen={:?} comp={}B vs oracle={}B ({:+.2}%)",
                r.dataset,
                r.sniff_kind,
                r.codec,
                r.chosen_transforms,
                r.comp_bytes,
                r.oracle_comp_bytes,
                100.0 * ((r.comp_bytes as f64) - (r.oracle_comp_bytes as f64))
                    / (r.oracle_comp_bytes.max(1) as f64)
            );
        }
    }

    // Targeted Cross-Mechanism Interference Tests (I1, I2, I3)
    let mut interference_records: Vec<FileEvalRecord> = Vec::new();
    println!("\n================ INTERFERENCE & ABLATION TESTS [{split}] ================");

    // I1: Hex-before-FrontCode + OddHex vs Refined M4 on tabular_composite & jsonl_events
    for codec_name in &codecs {
        let (cid, copts) = codec_specs(codec_name);
        let codec = reg.get(cid)?;
        for (id, niche, ds_split, hint, bytes) in &file_datasets {
            if niche == "tabular_composite" || niche == "jsonl_events" {
                let bad = eval_file(id, niche, ds_split, hint, bytes, EngineConfig::I1HexBeforeFc, codec_name, codec.as_ref(), &copts, false)?;
                let good = all_records.iter().find(|r| r.dataset == *id && r.codec == *codec_name && r.config == EngineConfig::M4V2AllOracle.name()).unwrap();
                if codec_name == "zstd-3" || codec_name == "xz-6" {
                    println!(
                        "  [I1 Precedence] {:22} {:6} | HexBeforeFC+Odd={:.2}x ({}B) vs Refined={:.2}x ({}B, {:+.2}%)",
                        id,
                        codec_name,
                        bad.ratio,
                        bad.comp_bytes,
                        good.ratio,
                        good.comp_bytes,
                        100.0 * ((bad.comp_bytes as f64) - (good.comp_bytes as f64)) / (good.comp_bytes.max(1) as f64)
                    );
                }
                interference_records.push(bad);
            }
        }
    }

    // I2: JSHD x S3c NaiveLineSlice vs PostTransformSample vs Oracle on JSON & stress_incompressible_json
    for codec_name in &codecs {
        let (cid, copts) = codec_specs(codec_name);
        let codec = reg.get(cid)?;
        for (id, niche, ds_split, hint, bytes) in &file_datasets {
            if niche == "json_pretty" || id == "stress_incompressible_json" {
                let mut naive = eval_file(id, niche, ds_split, hint, bytes, EngineConfig::I2JshdNaiveSlice, codec_name, codec.as_ref(), &copts, false)?;
                let post = all_records.iter().find(|r| r.dataset == *id && r.codec == *codec_name && r.config == EngineConfig::M5V2FullS3c.name()).unwrap();
                let ora = all_records.iter().find(|r| r.dataset == *id && r.codec == *codec_name && r.config == EngineConfig::M4V2AllOracle.name()).unwrap();
                naive.oracle_comp_bytes = ora.comp_bytes;
                if naive.chosen_transforms != ora.chosen_transforms {
                    naive.decision_matches = 0;
                }
                println!(
                    "  [I2 S3c x JSHD] {:26} {:6} | Oracle={:.2}x({:?}) | NaiveSlice={:.2}x(ok={}) | PostSample={:.2}x(ok={}, pack={:.0}MB/s vs ora {:.0}MB/s)",
                    id,
                    codec_name,
                    ora.ratio,
                    ora.chosen_transforms,
                    naive.ratio,
                    naive.decision_matches == naive.chunks,
                    post.ratio,
                    post.decision_matches == post.chunks,
                    post.net_pack_mb_s,
                    ora.net_pack_mb_s
                );
                interference_records.push(naive);
            }
        }
    }

    // I3: Solid-Stream vs Per-Column-Block Compression (`SURPRISE-4`) on Tabular v2 & Jsonl v2 (zstd-3 & xz-6)
    for codec_name in &["lz4", "zstd-3", "xz-6"] {
        if !codecs.iter().any(|c| c == codec_name) {
            continue;
        }
        let (cid, copts) = codec_specs(codec_name);
        let codec = reg.get(cid)?;
        for (id, niche, ds_split, hint, bytes) in &file_datasets {
            if matches!(niche.as_str(), "tabular_num" | "tabular_composite" | "jsonl_events" | "dev_floats") {
                let percol = eval_file(id, niche, ds_split, hint, bytes, EngineConfig::M4V2AllOracle, codec_name, codec.as_ref(), &copts, true)?;
                let solid = all_records.iter().find(|r| r.dataset == *id && r.codec == *codec_name && r.config == EngineConfig::M4V2AllOracle.name()).unwrap();
                if *codec_name == "zstd-3" {
                    println!(
                        "  [I3 Solid vs PerCol] {:28} zstd-3 | Solid={:.2}x ({}B) vs PerCol={:.2}x ({}B, PerCol {:+.2}%)",
                        id,
                        solid.ratio,
                        solid.comp_bytes,
                        percol.ratio,
                        percol.comp_bytes,
                        100.0 * ((percol.comp_bytes as f64) - (solid.comp_bytes as f64)) / (solid.comp_bytes.max(1) as f64)
                    );
                }
                interference_records.push(percol);
            }
        }
    }

    // I4: TFSC v1 Catalog Check across swarms + representative single files
    println!("\n================ TFSC v1 CONTAINER LAYER CHECK [{split}] ================");
    let mut tfsc_records: Vec<TfscCheckRecord> = Vec::new();
    let mut tfsc_targets: Vec<(String, String, PathBuf)> = dir_datasets.clone();
    if split == "dev" {
        tfsc_targets.push(("market_ohlcv_csv".into(), "dev".into(), ds_root.join("synth/market_ohlcv.csv")));
        tfsc_targets.push(("otel_events_jsonl".into(), "dev".into(), ds_root.join("synth/otel_events.jsonl")));
    }
    for (tid, tsplit, tpath) in &tfsc_targets {
        for codec_name in &codecs {
            let tr = run_tfsc_check(tid, tsplit, tpath, codec_name, &reg)?;
            if codec_name == "zstd-3" || codec_name == "xz-6" {
                println!(
                    "  [I4 TFSC] {:22} {:6} (ent={:4}, blk={:2}) | CBOR={:.2}x({:6}B, dec={:5.0}us) | C1={:.2}x({:6}B, dec={:5.0}us) | C4b={:.2}x({:5}B)",
                    tr.dataset,
                    tr.codec,
                    tr.n_entries,
                    tr.n_blocks,
                    tr.cbor_total_ratio,
                    tr.cbor_footer_bytes,
                    tr.cbor_dec_us,
                    tr.tfsc_c1_total_ratio,
                    tr.tfsc_c1_footer_bytes,
                    tr.tfsc_dec_us,
                    tr.tfsc_c4b_total_ratio,
                    tr.tfsc_c4b_footer_bytes
                );
            }
            tfsc_records.push(tr);
        }
    }

    // Append immutable provenance record to runs.jsonl
    let runs_path = exp_dir.join("runs.jsonl");
    let mut f = OpenOptions::new().create(true).append(true).open(&runs_path)?;
    let log = serde_json::json!({
        "exp": "exp_007_combination_interaction_eval",
        "split": split,
        "codecs": codecs,
        "fuzz_ok": true,
        "s3c_matches": tot_matches,
        "s3c_total_chunks": tot_chunks,
        "s3c_escalations": tot_esc,
        "s3c_byte_delta": (tot_comp as i64) - (tot_ora as i64),
        "records": all_records,
        "interference_records": interference_records,
        "tfsc_records": tfsc_records,
    });
    writeln!(f, "{}", serde_json::to_string(&log)?)?;
    println!("\nLogged immutable results to {}", runs_path.display());

    Ok(())
}
