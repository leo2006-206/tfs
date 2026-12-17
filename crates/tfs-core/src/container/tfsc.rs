//! Columnar Binary EOF Catalog (`TFSC` v1, `exp_006`).
//!
//! Splits structured metadata (front-coded paths, delta/RLE timestamps/modes/kinds,
//! deterministic solid-block cursor prediction, lossless `dedup_of` hash elision) from
//! incompressible cryptographic digests (CRC32 + SHA-256 tail), compressing only the
//! structured metadata with `zstd -3` (falling back to `store` if incompressible).
//!
//! Supports both:
//! - Layer A (`IntegrityMode::File`, default): 100% lossless full 256-bit SHA-256 per unique file.
//! - Layer B (`IntegrityMode::Block`, opt-in): 256-bit SHA-256 per multi-file solid block
//!   (leaving single-file & multi-block entries with per-file 256-bit SHA-256).

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::codec::{CodecOptions, CodecRegistry};
use crate::container::format::*;
use crate::error::{Result, TfsError};
use crate::sniff::DetectedKind;
use crate::transform::col_enc::{read_varint, write_varint, zigzag_decode, zigzag_encode};

const TFSC_ENVELOPE_HDR_LEN: usize = 14;
const MAX_TFSC_DICTS: usize = 65_536;
const MAX_TFSC_BLOCKS: usize = 16 * 1024 * 1024;
const MAX_TFSC_ENTRIES: usize = 16 * 1024 * 1024;
const MAX_TFSC_TOTAL_PATH_BYTES: usize = 256 * 1024 * 1024;

#[inline]
fn read_varint_usize(buf: &[u8], pos: &mut usize) -> Result<usize> {
    let v = read_varint(buf, pos)?;
    usize::try_from(v).map_err(|_| TfsError::InvalidFormat("tfsc varint exceeds usize".into()))
}

#[inline]
fn read_varint_u32(buf: &[u8], pos: &mut usize) -> Result<u32> {
    let v = read_varint(buf, pos)?;
    u32::try_from(v).map_err(|_| TfsError::InvalidFormat("tfsc varint exceeds u32".into()))
}

fn checked_slice<'a>(buf: &'a [u8], pos: usize, len: usize, msg: &str) -> Result<(&'a [u8], usize)> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| TfsError::InvalidFormat(format!("{msg} (range overflow)")))?;
    let sl = buf
        .get(pos..end)
        .ok_or_else(|| TfsError::InvalidFormat(msg.into()))?;
    Ok((sl, end))
}

fn try_alloc_vec<T>(cap: usize, what: &str) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(cap)
        .map_err(|_| TfsError::InvalidFormat(format!("tfsc allocation failed for {what}")))?;
    Ok(v)
}

#[inline]
fn write_bytes_lp(b: &[u8], out: &mut Vec<u8>) {
    write_varint(b.len() as u64, out);
    out.extend_from_slice(b);
}

#[inline]
fn read_bytes_lp<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let n = read_varint_usize(buf, pos)?;
    let (s, end) = checked_slice(buf, *pos, n, "truncated tfsc bytes_lp")?;
    *pos = end;
    Ok(s)
}

#[inline]
fn write_str(s: &str, out: &mut Vec<u8>) {
    write_bytes_lp(s.as_bytes(), out);
}

#[inline]
fn read_str(buf: &[u8], pos: &mut usize) -> Result<String> {
    let b = read_bytes_lp(buf, pos)?;
    String::from_utf8(b.to_vec())
        .map_err(|e| TfsError::InvalidFormat(format!("tfsc invalid utf8: {e}")))
}

fn write_rle_u64(vals: &[u64], out: &mut Vec<u8>) {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for &v in vals {
        if let Some(last) = runs.last_mut() {
            if last.0 == v {
                last.1 += 1;
                continue;
            }
        }
        runs.push((v, 1));
    }
    write_varint(runs.len() as u64, out);
    for (v, c) in runs {
        write_varint(v, out);
        write_varint(c, out);
    }
}

fn read_rle_u64(buf: &[u8], pos: &mut usize, expected_len: usize) -> Result<Vec<u64>> {
    let nruns = read_varint_usize(buf, pos)?;
    if nruns > expected_len || nruns > buf.len().saturating_sub(*pos) {
        return Err(TfsError::InvalidFormat("tfsc rle_u64 run count invalid".into()));
    }
    let mut out = try_alloc_vec(expected_len, "tfsc rle_u64")?;
    for _ in 0..nruns {
        let v = read_varint(buf, pos)?;
        let c = read_varint_usize(buf, pos)?;
        if c > expected_len.saturating_sub(out.len()) {
            return Err(TfsError::InvalidFormat("tfsc rle_u64 run sum overflow".into()));
        }
        out.resize(out.len() + c, v);
    }
    if out.len() != expected_len {
        return Err(TfsError::InvalidFormat(format!(
            "tfsc rle_u64 len mismatch (got {}, expected {expected_len})",
            out.len()
        )));
    }
    Ok(out)
}

fn write_rle_u8(vals: &[u8], out: &mut Vec<u8>) {
    let mut runs: Vec<(u8, u64)> = Vec::new();
    for &v in vals {
        if let Some(last) = runs.last_mut() {
            if last.0 == v {
                last.1 += 1;
                continue;
            }
        }
        runs.push((v, 1));
    }
    write_varint(runs.len() as u64, out);
    for (v, c) in runs {
        out.push(v);
        write_varint(c, out);
    }
}

fn read_rle_u8(buf: &[u8], pos: &mut usize, expected_len: usize) -> Result<Vec<u8>> {
    let nruns = read_varint_usize(buf, pos)?;
    if nruns > expected_len || nruns > buf.len().saturating_sub(*pos) {
        return Err(TfsError::InvalidFormat("tfsc rle_u8 run count invalid".into()));
    }
    let mut out = try_alloc_vec(expected_len, "tfsc rle_u8")?;
    for _ in 0..nruns {
        let &v = buf
            .get(*pos)
            .ok_or_else(|| TfsError::InvalidFormat("truncated tfsc rle_u8".into()))?;
        *pos += 1;
        let c = read_varint_usize(buf, pos)?;
        if c > expected_len.saturating_sub(out.len()) {
            return Err(TfsError::InvalidFormat("tfsc rle_u8 run sum overflow".into()));
        }
        out.resize(out.len() + c, v);
    }
    if out.len() != expected_len {
        return Err(TfsError::InvalidFormat("tfsc rle_u8 len mismatch".into()));
    }
    Ok(out)
}

fn write_u64_adaptive_rle(vals: &[u64], out: &mut Vec<u8>) {
    if vals.iter().all(|&v| v == 0) {
        out.push(0);
        return;
    }
    let mut runs = 1usize;
    for i in 1..vals.len() {
        if vals[i] != vals[i - 1] {
            runs += 1;
        }
    }
    if runs * 2 < vals.len() {
        out.push(1);
        write_rle_u64(vals, out);
    } else {
        out.push(2);
        for &v in vals {
            write_varint(v, out);
        }
    }
}

fn read_u64_adaptive_rle(buf: &[u8], pos: &mut usize, expected_len: usize) -> Result<Vec<u64>> {
    let &tag = buf
        .get(*pos)
        .ok_or_else(|| TfsError::InvalidFormat("truncated tfsc adaptive_rle tag".into()))?;
    *pos += 1;
    match tag {
        0 => {
            let mut out = try_alloc_vec(expected_len, "tfsc adaptive zero")?;
            out.resize(expected_len, 0u64);
            Ok(out)
        }
        1 => read_rle_u64(buf, pos, expected_len),
        2 => {
            if expected_len > buf.len().saturating_sub(*pos) {
                return Err(TfsError::InvalidFormat("truncated tfsc adaptive varints".into()));
            }
            let mut out = try_alloc_vec(expected_len, "tfsc adaptive varints")?;
            for _ in 0..expected_len {
                out.push(read_varint(buf, pos)?);
            }
            Ok(out)
        }
        o => Err(TfsError::InvalidFormat(format!(
            "unknown tfsc adaptive_rle tag {o}"
        ))),
    }
}

fn kind_to_u8(k: DetectedKind) -> u8 {
    match k {
        DetectedKind::Tabular => 0,
        DetectedKind::Jsonl => 1,
        DetectedKind::Json => 2,
        DetectedKind::Log => 3,
        DetectedKind::Toml => 4,
        DetectedKind::Yaml => 5,
        DetectedKind::Markdown => 6,
        DetectedKind::Text => 7,
        DetectedKind::Binary => 8,
    }
}

fn u8_to_kind(v: u8) -> Result<DetectedKind> {
    match v {
        0 => Ok(DetectedKind::Tabular),
        1 => Ok(DetectedKind::Jsonl),
        2 => Ok(DetectedKind::Json),
        3 => Ok(DetectedKind::Log),
        4 => Ok(DetectedKind::Toml),
        5 => Ok(DetectedKind::Yaml),
        6 => Ok(DetectedKind::Markdown),
        7 => Ok(DetectedKind::Text),
        8 => Ok(DetectedKind::Binary),
        o => Err(TfsError::InvalidFormat(format!(
            "unknown tfsc DetectedKind tag {o}"
        ))),
    }
}

fn transform_to_u8(t: TransformKind) -> u8 {
    match t {
        TransformKind::Raw => 0,
        TransformKind::Tabular => 1,
        TransformKind::Jsonl => 2,
        TransformKind::LogTemplate => 3,
        TransformKind::FrontCode => 4,
        TransformKind::JsonTree => 5,
    }
}

fn u8_to_transform(v: u8) -> Result<TransformKind> {
    match v {
        0 => Ok(TransformKind::Raw),
        1 => Ok(TransformKind::Tabular),
        2 => Ok(TransformKind::Jsonl),
        3 => Ok(TransformKind::LogTemplate),
        4 => Ok(TransformKind::FrontCode),
        5 => Ok(TransformKind::JsonTree),
        o => Err(TfsError::InvalidFormat(format!(
            "unknown tfsc TransformKind tag {o}"
        ))),
    }
}

#[inline]
fn path_basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

#[inline]
fn path_ext_bytes(path: &str) -> &[u8] {
    let base = path_basename(path).as_bytes();
    match base.iter().rposition(|&b| b == b'.') {
        Some(dot) if dot > 0 => &base[dot + 1..],
        _ => b"",
    }
}

#[inline]
fn cmp_ascii_ci(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    for (&x, &y) in a.iter().zip(b.iter()) {
        let ord = x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase());
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

/// Pre-extracted sort keys (exp_006 Branch 1 perf optimization: avoids repeated `rsplit`/`rposition` in comparator).
fn order_solid_indices(
    solid_entries: &[(usize, u32)],
    paths: &[&str],
    kinds: &[u8],
    cursor_mode: u8,
) -> Vec<usize> {
    match cursor_mode {
        0 => (0..solid_entries.len()).collect(),
        1 => {
            let mut keyed: Vec<(&str, &str, usize)> = solid_entries
                .iter()
                .enumerate()
                .map(|(si, &(ei, _))| {
                    let p = paths[ei];
                    (path_basename(p), p, si)
                })
                .collect();
            keyed.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
            keyed.into_iter().map(|(_, _, si)| si).collect()
        }
        2 => {
            let mut keyed: Vec<(u8, &[u8], &str, &str, usize)> = solid_entries
                .iter()
                .enumerate()
                .map(|(si, &(ei, _))| {
                    let p = paths[ei];
                    (kinds[ei], path_ext_bytes(p), path_basename(p), p, si)
                })
                .collect();
            keyed.sort_unstable_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| cmp_ascii_ci(a.1, b.1))
                    .then_with(|| a.2.cmp(b.2))
                    .then_with(|| a.3.cmp(b.3))
            });
            keyed.into_iter().map(|(_, _, _, _, si)| si).collect()
        }
        _ => (0..solid_entries.len()).collect(),
    }
}

fn is_simple_solid_chunk(entry: &EntryDesc) -> bool {
    if entry.chunks.len() != 1 {
        return false;
    }
    let c = &entry.chunks[0];
    c.raw_offset == 0
        && c.raw_len == entry.raw_size
        && c.line_start == 0
        && c.line_count == entry.line_count.unwrap_or(0)
        && c.transform == TransformKind::Raw
        && c.transform_meta.is_none()
        && c.seek_table.is_none()
        && c.zone_maps.is_none()
        && c.streams.len() == 1
        && c.streams[0].role == "raw"
        && c.streams[0].len == entry.raw_size
}

/// Encode `Catalog` into split `(meta_raw, tail_raw)` buffers.
pub fn encode_catalog_columnar(
    cat: &Catalog,
    integrity_mode: IntegrityMode,
    block_sha256: &HashMap<u32, [u8; 32]>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut m = Vec::with_capacity(64 + cat.entries.len() * 24);
    let mut tail = Vec::new();

    // Only keep block SHA-256 entries for valid block IDs when IntegrityMode::Block is active
    let sorted_block_shas: Vec<(u32, [u8; 32])> = if integrity_mode == IntegrityMode::Block {
        let mut v: Vec<(u32, [u8; 32])> = block_sha256
            .iter()
            .filter(|(&bid, _)| (bid as usize) < cat.blocks.len())
            .map(|(&bid, &h)| (bid, h))
            .collect();
        v.sort_unstable_by_key(|&(bid, _)| bid);
        v
    } else {
        Vec::new()
    };
    let bsha_set: HashSet<u32> = sorted_block_shas.iter().map(|&(bid, _)| bid).collect();

    // Header
    m.push(match integrity_mode {
        IntegrityMode::File => 0u8,
        IntegrityMode::Block => 1u8,
    });
    let mut hdr_flags = 0u8;
    if cat.prev_footer_offset.is_some() {
        hdr_flags |= 0x01;
    }
    if !cat.dicts.is_empty() {
        hdr_flags |= 0x02;
    }
    let contiguous_block_ids = cat
        .blocks
        .iter()
        .enumerate()
        .all(|(i, b)| b.block_id as usize == i);
    if contiguous_block_ids {
        hdr_flags |= 0x04;
    }
    if !sorted_block_shas.is_empty() {
        hdr_flags |= 0x08;
    }
    m.push(hdr_flags);
    write_varint(cat.format_version as u64, &mut m);
    write_str(&cat.creator, &mut m);
    write_varint(cat.created_unix_s, &mut m);
    write_str(&cat.default_codec, &mut m);
    if let Some(prev) = cat.prev_footer_offset {
        write_varint(prev, &mut m);
    }

    // 1. Dicts
    if !cat.dicts.is_empty() {
        write_varint(cat.dicts.len() as u64, &mut m);
        for d in &cat.dicts {
            write_varint(d.dict_id as u64, &mut m);
            write_str(&d.codec_id, &mut m);
            write_varint(d.offset, &mut m);
            write_varint(d.len as u64, &mut m);
            tail.extend_from_slice(&d.crc32.to_le_bytes());
        }
    }

    // 2. Blocks
    let nb = cat.blocks.len();
    write_varint(nb as u64, &mut m);
    if nb > 0 {
        if !contiguous_block_ids {
            for b in &cat.blocks {
                write_varint(b.block_id as u64, &mut m);
            }
        }
        let mut prev_end = 0u64;
        for b in &cat.blocks {
            let delta = (b.offset as i64).wrapping_sub(prev_end as i64);
            write_varint(zigzag_encode(delta), &mut m);
            prev_end = b.offset.wrapping_add(b.comp_len);
        }
        for b in &cat.blocks {
            write_varint(b.comp_len, &mut m);
        }
        for b in &cat.blocks {
            write_varint(b.raw_len, &mut m);
        }
        let mut extra_codecs: Vec<&str> = Vec::new();
        let mut codec_tags: Vec<u64> = Vec::with_capacity(nb);
        for b in &cat.blocks {
            if b.codec_id == cat.default_codec {
                codec_tags.push(0);
            } else {
                let idx = if let Some(p) = extra_codecs.iter().position(|&s| s == b.codec_id) {
                    p + 1
                } else {
                    extra_codecs.push(&b.codec_id);
                    extra_codecs.len()
                };
                codec_tags.push(idx as u64);
            }
        }
        write_varint(extra_codecs.len() as u64, &mut m);
        for s in extra_codecs {
            write_str(s, &mut m);
        }
        write_rle_u64(&codec_tags, &mut m);

        let mut bflags: Vec<u8> = Vec::with_capacity(nb);
        for b in &cat.blocks {
            let mut f = 0u8;
            if b.codec_opts.level.is_some() {
                f |= 0x01;
            }
            if !b.codec_opts.extra.is_empty() {
                f |= 0x02;
            }
            if b.dict_id.is_some() {
                f |= 0x04;
            }
            bflags.push(f);
        }
        write_rle_u8(&bflags, &mut m);
        for b in &cat.blocks {
            if let Some(lvl) = b.codec_opts.level {
                write_varint(zigzag_encode(lvl as i64), &mut m);
            }
        }
        for b in &cat.blocks {
            if !b.codec_opts.extra.is_empty() {
                let js = serde_json::to_vec(&b.codec_opts.extra).map_err(|e| {
                    TfsError::InvalidFormat(format!("tfsc codec extra encode failed: {e}"))
                })?;
                write_bytes_lp(&js, &mut m);
            }
        }
        for b in &cat.blocks {
            if let Some(did) = b.dict_id {
                write_varint(did as u64, &mut m);
            }
        }
        for b in &cat.blocks {
            tail.extend_from_slice(&b.crc32.to_le_bytes());
        }
        if !sorted_block_shas.is_empty() {
            write_varint(sorted_block_shas.len() as u64, &mut m);
            let mut prev_bid = 0u32;
            for &(bid, ref dig) in &sorted_block_shas {
                write_varint((bid - prev_bid) as u64, &mut m);
                prev_bid = bid;
                tail.extend_from_slice(dig);
            }
        }
    }

    // 3. Entries
    let ne = cat.entries.len();
    write_varint(ne as u64, &mut m);
    if ne == 0 {
        return Ok((m, tail));
    }

    // 3a. Paths (front-coded + optional \n-delimited suffix stream)
    let no_nl = !cat.entries.iter().any(|e| e.path.as_bytes().contains(&b'\n'));
    m.push(if no_nl { 1 } else { 0 });
    let mut lcps = Vec::with_capacity(ne);
    let mut slens = Vec::with_capacity(if no_nl { 0 } else { ne });
    let mut suffixes = Vec::with_capacity(ne * 12);
    let mut prev: &[u8] = b"";
    for e in &cat.entries {
        let pb = e.path.as_bytes();
        let lcp = prev.iter().zip(pb.iter()).take_while(|(a, b)| a == b).count();
        lcps.push(lcp as u64);
        let suf = &pb[lcp..];
        if no_nl {
            suffixes.extend_from_slice(suf);
            suffixes.push(b'\n');
        } else {
            slens.push(suf.len() as u64);
            suffixes.extend_from_slice(suf);
        }
        prev = pb;
    }
    for l in lcps {
        write_varint(l, &mut m);
    }
    if !no_nl {
        for sl in slens {
            write_varint(sl, &mut m);
        }
    }
    write_bytes_lp(&suffixes, &mut m);

    // 3b. raw_size
    for e in &cat.entries {
        write_varint(e.raw_size, &mut m);
    }

    // 3c. mtime_unix_s (ZigZag delta RLE)
    let mut mtime_deltas: Vec<u64> = Vec::with_capacity(ne);
    let mut prev_mt = 0i64;
    for (i, e) in cat.entries.iter().enumerate() {
        let d = if i == 0 {
            e.mtime_unix_s
        } else {
            e.mtime_unix_s.wrapping_sub(prev_mt)
        };
        prev_mt = e.mtime_unix_s;
        mtime_deltas.push(zigzag_encode(d));
    }
    write_rle_u64(&mtime_deltas, &mut m);

    // 3d. unix_mode (RLE)
    let modes: Vec<u64> = cat.entries.iter().map(|e| e.unix_mode as u64).collect();
    write_rle_u64(&modes, &mut m);

    // 3e. line_count
    let all_lc_none = cat.entries.iter().all(|e| e.line_count.is_none());
    m.push(if all_lc_none { 0 } else { 1 });
    if !all_lc_none {
        for e in &cat.entries {
            match e.line_count {
                None => write_varint(0, &mut m),
                Some(v) => write_varint(v.saturating_add(1), &mut m),
            }
        }
    }

    // 3f. kind + roundtrip_mode
    let kind_rt: Vec<u8> = cat
        .entries
        .iter()
        .map(|e| {
            let rt = match e.roundtrip_mode {
                RoundtripMode::Strict => 0u8,
                RoundtripMode::Semantic => 1u8,
            };
            (kind_to_u8(e.kind) << 1) | rt
        })
        .collect();
    write_rle_u8(&kind_rt, &mut m);

    // 3g. dedup_of (sparse delta-indexed + lossless hash elision flag)
    let mut dedup_entries: Vec<(usize, u32, bool)> = Vec::new();
    for (i, e) in cat.entries.iter().enumerate() {
        if let Some(t) = e.dedup_of {
            let matches_t = (t as usize) < i && cat.entries[t as usize].sha256 == e.sha256;
            dedup_entries.push((i, t, matches_t));
        }
    }
    write_varint(dedup_entries.len() as u64, &mut m);
    let mut prev_di = 0usize;
    for &(row, target, matches_t) in &dedup_entries {
        write_varint((row - prev_di) as u64, &mut m);
        prev_di = row;
        write_varint(target as u64, &mut m);
        m.push(if matches_t { 1 } else { 0 });
    }

    // 3h. Chunks (solid-block fast path with deterministic cursor prediction vs complex chunks)
    let mut chunk_modes: Vec<u8> = Vec::with_capacity(ne);
    let mut solid_entries: Vec<(usize, u32)> = Vec::new();
    let mut solid_bid_by_entry: Vec<Option<u32>> = vec![None; ne];
    let mut complex_entry_indices: Vec<usize> = Vec::new();

    for (i, e) in cat.entries.iter().enumerate() {
        if e.chunks.is_empty() {
            chunk_modes.push(0);
        } else if is_simple_solid_chunk(e) {
            chunk_modes.push(1);
            let bid = e.chunks[0].streams[0].block_id;
            solid_entries.push((i, bid));
            solid_bid_by_entry[i] = Some(bid);
        } else {
            chunk_modes.push(2);
            complex_entry_indices.push(i);
        }
    }
    write_rle_u8(&chunk_modes, &mut m);
    if !solid_entries.is_empty() {
        let solid_blk_ids: Vec<u64> = solid_entries.iter().map(|&(_, b)| b as u64).collect();
        write_rle_u64(&solid_blk_ids, &mut m);

        let path_refs: Vec<&str> = cat.entries.iter().map(|e| e.path.as_str()).collect();
        let kind_u8s: Vec<u8> = cat.entries.iter().map(|e| kind_to_u8(e.kind)).collect();

        let mut best_mode = 0u8;
        let mut best_deltas: Vec<u64> = Vec::new();
        let mut best_nonzero = usize::MAX;
        for cmode in 0u8..=2u8 {
            let order = order_solid_indices(&solid_entries, &path_refs, &kind_u8s, cmode);
            let mut blk_cursors: HashMap<u32, u64> = HashMap::new();
            let mut deltas = Vec::with_capacity(solid_entries.len());
            let mut nz = 0usize;
            for &si in &order {
                let (ei, bid) = solid_entries[si];
                let sr = &cat.entries[ei].chunks[0].streams[0];
                let cur = blk_cursors.entry(bid).or_insert(0);
                let delta = (sr.offset_in_block as i64).wrapping_sub(*cur as i64);
                if delta != 0 {
                    nz += 1;
                }
                deltas.push(zigzag_encode(delta));
                *cur = sr.offset_in_block.wrapping_add(sr.len);
            }
            if nz < best_nonzero {
                best_nonzero = nz;
                best_mode = cmode;
                best_deltas = deltas;
                if nz == 0 {
                    break;
                }
            }
        }
        m.push(best_mode);
        write_u64_adaptive_rle(&best_deltas, &mut m);
    }

    for &ei in &complex_entry_indices {
        let chunks = &cat.entries[ei].chunks;
        write_varint(chunks.len() as u64, &mut m);
        for c in chunks {
            let mut cf = 0u8;
            if c.transform_meta.is_some() {
                cf |= 0x01;
            }
            if c.seek_table.is_some() {
                cf |= 0x02;
            }
            if c.zone_maps.is_some() {
                cf |= 0x04;
            }
            m.push(cf);
            m.push(transform_to_u8(c.transform));
            write_varint(c.raw_offset, &mut m);
            write_varint(c.raw_len, &mut m);
            write_varint(c.line_start, &mut m);
            write_varint(c.line_count, &mut m);
            if let Some(tm) = &c.transform_meta {
                write_bytes_lp(tm, &mut m);
            }
            write_varint(c.streams.len() as u64, &mut m);
            for sr in &c.streams {
                write_str(&sr.role, &mut m);
                write_varint(sr.block_id as u64, &mut m);
                write_varint(sr.offset_in_block, &mut m);
                write_varint(sr.len, &mut m);
            }
            if let Some(st) = &c.seek_table {
                write_varint(st.len() as u64, &mut m);
                for fs in st {
                    write_varint(fs.raw_offset, &mut m);
                    write_varint(fs.raw_len, &mut m);
                    write_varint(fs.comp_offset, &mut m);
                    write_varint(fs.comp_len, &mut m);
                }
            }
            if let Some(zm) = &c.zone_maps {
                write_varint(zm.len() as u64, &mut m);
                for z in zm {
                    write_str(&z.column, &mut m);
                    write_str(&z.min_val, &mut m);
                    write_str(&z.max_val, &mut m);
                    write_varint(z.null_count, &mut m);
                }
            }
        }
    }

    // 4. Per-entry SHA-256 digests in uncompressed tail
    // Deterministically omit per-file SHA-256 for entries covered by a multi-file solid block's SHA-256
    // (and elide lossless dedup duplicates).
    let mut entry_omitted = vec![false; ne];
    if integrity_mode == IntegrityMode::Block && !bsha_set.is_empty() {
        for i in 0..ne {
            if cat.entries[i].dedup_of.is_none() {
                if let Some(bid) = solid_bid_by_entry[i] {
                    if bsha_set.contains(&bid) {
                        entry_omitted[i] = true;
                    }
                }
            }
        }
        for i in 0..ne {
            if let Some(t) = cat.entries[i].dedup_of {
                if (t as usize) < ne && entry_omitted[t as usize] {
                    entry_omitted[i] = true;
                }
            }
        }
    }

    let mut is_elided = vec![false; ne];
    for &(row, _, matches_t) in &dedup_entries {
        if matches_t {
            is_elided[row] = true;
        }
    }
    for (i, e) in cat.entries.iter().enumerate() {
        if !entry_omitted[i] && !is_elided[i] {
            tail.extend_from_slice(&e.sha256);
        }
    }

    Ok((m, tail))
}

/// Decode split `(meta_raw, tail_raw)` buffers back into `(Catalog, CatalogIntegrity)`.
pub fn decode_catalog_columnar(
    meta_raw: &[u8],
    tail_raw: &[u8],
) -> Result<(Catalog, CatalogIntegrity)> {
    let mut tpos = 0usize;
    if meta_raw.len() < 2 {
        return Err(TfsError::InvalidFormat("truncated tfsc metadata header".into()));
    }
    let integrity_mode = match meta_raw[0] {
        0 => IntegrityMode::File,
        1 => IntegrityMode::Block,
        other => {
            return Err(TfsError::InvalidFormat(format!(
                "unknown tfsc integrity_mode {other}"
            )));
        }
    };
    let hdr_flags = meta_raw[1];
    if (hdr_flags & !0x0f) != 0 {
        return Err(TfsError::InvalidFormat(format!(
            "unknown tfsc header flags {hdr_flags:#x}"
        )));
    }
    let mut pos = 2usize;

    let format_version = u16::try_from(read_varint(meta_raw, &mut pos)?)
        .map_err(|_| TfsError::InvalidFormat("tfsc format_version exceeds u16".into()))?;
    let creator = read_str(meta_raw, &mut pos)?;
    let created_unix_s = read_varint(meta_raw, &mut pos)?;
    let default_codec = read_str(meta_raw, &mut pos)?;
    let prev_footer_offset = if (hdr_flags & 0x01) != 0 {
        Some(read_varint(meta_raw, &mut pos)?)
    } else {
        None
    };

    // 1. Dicts
    let mut dicts = Vec::new();
    if (hdr_flags & 0x02) != 0 {
        let nd = read_varint_usize(meta_raw, &mut pos)?;
        if nd > MAX_TFSC_DICTS || nd > meta_raw.len().saturating_sub(pos) {
            return Err(TfsError::InvalidFormat("tfsc dict count invalid".into()));
        }
        dicts = try_alloc_vec(nd, "tfsc dicts")?;
        for _ in 0..nd {
            let dict_id = read_varint_u32(meta_raw, &mut pos)?;
            let codec_id = read_str(meta_raw, &mut pos)?;
            let offset = read_varint(meta_raw, &mut pos)?;
            let len = read_varint_u32(meta_raw, &mut pos)?;
            let (crc_sl, next_t) = checked_slice(tail_raw, tpos, 4, "tfsc dict crc tail oob")?;
            let crc32 = u32::from_le_bytes(crc_sl.try_into().unwrap());
            tpos = next_t;
            dicts.push(DictDesc {
                dict_id,
                codec_id,
                offset,
                len,
                crc32,
            });
        }
    }

    // 2. Blocks
    let nb = read_varint_usize(meta_raw, &mut pos)?;
    if nb > MAX_TFSC_BLOCKS || nb > meta_raw.len().saturating_sub(pos) {
        return Err(TfsError::InvalidFormat("tfsc block count invalid".into()));
    }
    let mut blocks = try_alloc_vec(nb, "tfsc blocks")?;
    let mut block_sha256: HashMap<u32, [u8; 32]> = HashMap::new();
    if nb > 0 {
        let contiguous_ids = (hdr_flags & 0x04) != 0;
        let mut ids = try_alloc_vec(nb, "tfsc block ids")?;
        if contiguous_ids {
            for i in 0..nb {
                ids.push(i as u32);
            }
        } else {
            for _ in 0..nb {
                ids.push(read_varint_u32(meta_raw, &mut pos)?);
            }
        }
        let mut off_deltas = try_alloc_vec(nb, "tfsc block off_deltas")?;
        for _ in 0..nb {
            off_deltas.push(zigzag_decode(read_varint(meta_raw, &mut pos)?));
        }
        let mut comp_lens = try_alloc_vec(nb, "tfsc block comp_lens")?;
        for _ in 0..nb {
            comp_lens.push(read_varint(meta_raw, &mut pos)?);
        }
        let mut raw_lens = try_alloc_vec(nb, "tfsc block raw_lens")?;
        for _ in 0..nb {
            raw_lens.push(read_varint(meta_raw, &mut pos)?);
        }
        let n_extra_c = read_varint_usize(meta_raw, &mut pos)?;
        if n_extra_c > meta_raw.len().saturating_sub(pos) {
            return Err(TfsError::InvalidFormat("tfsc extra_codecs count invalid".into()));
        }
        let mut extra_codecs = try_alloc_vec(n_extra_c, "tfsc extra_codecs")?;
        for _ in 0..n_extra_c {
            extra_codecs.push(read_str(meta_raw, &mut pos)?);
        }
        let codec_tags = read_rle_u64(meta_raw, &mut pos, nb)?;
        let bflags = read_rle_u8(meta_raw, &mut pos, nb)?;
        if bflags.iter().any(|&f| (f & !0x07) != 0) {
            return Err(TfsError::InvalidFormat("unknown tfsc block flags".into()));
        }

        let mut levels: Vec<Option<i32>> = try_alloc_vec(nb, "tfsc block levels")?;
        levels.resize(nb, None);
        for i in 0..nb {
            if (bflags[i] & 0x01) != 0 {
                let lvl = i32::try_from(zigzag_decode(read_varint(meta_raw, &mut pos)?))
                    .map_err(|_| TfsError::InvalidFormat("tfsc codec level out of i32".into()))?;
                levels[i] = Some(lvl);
            }
        }
        let mut extras: Vec<BTreeMap<String, serde_json::Value>> =
            try_alloc_vec(nb, "tfsc block extras")?;
        for _ in 0..nb {
            extras.push(BTreeMap::new());
        }
        for i in 0..nb {
            if (bflags[i] & 0x02) != 0 {
                let js = read_bytes_lp(meta_raw, &mut pos)?;
                extras[i] = serde_json::from_slice(js)
                    .map_err(|e| TfsError::InvalidFormat(format!("tfsc codec extra json: {e}")))?;
            }
        }
        let mut dict_ids: Vec<Option<u32>> = try_alloc_vec(nb, "tfsc block dict_ids")?;
        dict_ids.resize(nb, None);
        for i in 0..nb {
            if (bflags[i] & 0x04) != 0 {
                dict_ids[i] = Some(read_varint_u32(meta_raw, &mut pos)?);
            }
        }

        let mut prev_end = 0u64;
        for i in 0..nb {
            let off_i128 = (prev_end as i128) + (off_deltas[i] as i128);
            let offset = u64::try_from(off_i128).map_err(|_| {
                TfsError::InvalidFormat("tfsc block offset out of u64 bounds".into())
            })?;
            prev_end = offset.checked_add(comp_lens[i]).ok_or_else(|| {
                TfsError::InvalidFormat("tfsc block end offset overflow".into())
            })?;
            let codec_id = if codec_tags[i] == 0 {
                default_codec.clone()
            } else {
                let idx = usize::try_from(codec_tags[i] - 1)
                    .map_err(|_| TfsError::InvalidFormat("tfsc codec tag overflow".into()))?;
                extra_codecs
                    .get(idx)
                    .ok_or_else(|| TfsError::InvalidFormat("tfsc codec tag out of bounds".into()))?
                    .clone()
            };
            let (crc_sl, next_t) = checked_slice(tail_raw, tpos, 4, "tfsc block crc tail oob")?;
            let crc32 = u32::from_le_bytes(crc_sl.try_into().unwrap());
            tpos = next_t;
            blocks.push(BlockDesc {
                block_id: ids[i],
                offset,
                comp_len: comp_lens[i],
                raw_len: raw_lens[i],
                codec_id,
                codec_opts: CodecOptions {
                    level: levels[i],
                    extra: std::mem::take(&mut extras[i]),
                },
                dict_id: dict_ids[i],
                crc32,
            });
        }

        if (hdr_flags & 0x08) != 0 {
            if integrity_mode != IntegrityMode::Block {
                return Err(TfsError::InvalidFormat(
                    "tfsc block_sha256 flag set outside block integrity mode".into(),
                ));
            }
            let n_bsha = read_varint_usize(meta_raw, &mut pos)?;
            if n_bsha > nb || n_bsha > meta_raw.len().saturating_sub(pos) {
                return Err(TfsError::InvalidFormat("tfsc block_sha256 count invalid".into()));
            }
            let mut prev_bid = 0u32;
            for bi in 0..n_bsha {
                let d = read_varint_u32(meta_raw, &mut pos)?;
                if bi > 0 && d == 0 {
                    return Err(TfsError::InvalidFormat("tfsc duplicate block_sha256 id".into()));
                }
                prev_bid = prev_bid.checked_add(d).ok_or_else(|| {
                    TfsError::InvalidFormat("tfsc block_sha256 id overflow".into())
                })?;
                if (prev_bid as usize) >= nb {
                    return Err(TfsError::InvalidFormat(
                        "tfsc block_sha256 id out of bounds".into(),
                    ));
                }
                let (h_sl, next_t) = checked_slice(tail_raw, tpos, 32, "tfsc block sha256 tail oob")?;
                let mut h = [0u8; 32];
                h.copy_from_slice(h_sl);
                tpos = next_t;
                block_sha256.insert(prev_bid, h);
            }
        }
    } else if (hdr_flags & 0x08) != 0 {
        return Err(TfsError::InvalidFormat(
            "tfsc block_sha256 flag set with zero blocks".into(),
        ));
    }

    // 3. Entries
    let ne = read_varint_usize(meta_raw, &mut pos)?;
    if ne > MAX_TFSC_ENTRIES || ne > meta_raw.len().saturating_sub(pos) {
        return Err(TfsError::InvalidFormat("tfsc entry count invalid".into()));
    }
    if ne == 0 {
        if pos != meta_raw.len() || tpos != tail_raw.len() {
            return Err(TfsError::InvalidFormat("tfsc trailing unconsumed bytes".into()));
        }
        return Ok((
            Catalog {
                format_version,
                creator,
                created_unix_s,
                default_codec,
                dicts,
                blocks,
                entries: Vec::new(),
                prev_footer_offset,
            },
            CatalogIntegrity {
                mode: integrity_mode,
                block_sha256,
                entry_sha256_omitted: Vec::new(),
            },
        ));
    }

    // 3a. Paths
    let &no_nl_byte = meta_raw
        .get(pos)
        .ok_or_else(|| TfsError::InvalidFormat("truncated tfsc paths flag".into()))?;
    pos += 1;
    let no_nl = no_nl_byte != 0;
    if ne > meta_raw.len().saturating_sub(pos) {
        return Err(TfsError::InvalidFormat("truncated tfsc path lcps".into()));
    }
    let mut lcps = try_alloc_vec(ne, "tfsc path lcps")?;
    for _ in 0..ne {
        lcps.push(read_varint_usize(meta_raw, &mut pos)?);
    }
    let mut slens = Vec::new();
    if !no_nl {
        if ne > meta_raw.len().saturating_sub(pos) {
            return Err(TfsError::InvalidFormat("truncated tfsc path slens".into()));
        }
        slens = try_alloc_vec(ne, "tfsc path slens")?;
        for _ in 0..ne {
            slens.push(read_varint_usize(meta_raw, &mut pos)?);
        }
    }
    let suffixes = read_bytes_lp(meta_raw, &mut pos)?;
    let max_path_bytes = meta_raw
        .len()
        .saturating_mul(64)
        .max(16 * 1024 * 1024)
        .min(MAX_TFSC_TOTAL_PATH_BYTES);
    let mut paths: Vec<String> = try_alloc_vec(ne, "tfsc paths")?;
    let mut total_path_bytes = 0usize;
    let mut soff = 0usize;
    for i in 0..ne {
        let lcp = lcps[i];
        let prev_bytes: &[u8] = if i == 0 { &[] } else { paths[i - 1].as_bytes() };
        if lcp > prev_bytes.len() {
            return Err(TfsError::InvalidFormat("tfsc path lcp out of bounds".into()));
        }
        let suf = if no_nl {
            let nl = memchr::memchr(b'\n', &suffixes[soff..])
                .ok_or_else(|| TfsError::InvalidFormat("tfsc missing path newline".into()))?;
            let s = &suffixes[soff..soff + nl];
            soff += nl + 1;
            s
        } else {
            let sl = slens[i];
            let (s, next_s) = checked_slice(suffixes, soff, sl, "tfsc path suffix oob")?;
            soff = next_s;
            s
        };
        let full_len = lcp
            .checked_add(suf.len())
            .ok_or_else(|| TfsError::InvalidFormat("tfsc path length overflow".into()))?;
        total_path_bytes = total_path_bytes
            .checked_add(full_len)
            .ok_or_else(|| TfsError::InvalidFormat("tfsc total path bytes overflow".into()))?;
        if total_path_bytes > max_path_bytes {
            return Err(TfsError::InvalidFormat(
                "tfsc decoded path bytes exceed safety limit".into(),
            ));
        }
        let mut cur = try_alloc_vec(full_len, "tfsc path")?;
        cur.extend_from_slice(&prev_bytes[..lcp]);
        cur.extend_from_slice(suf);
        paths.push(
            String::from_utf8(cur)
                .map_err(|e| TfsError::InvalidFormat(format!("tfsc path utf8: {e}")))?,
        );
    }
    if soff != suffixes.len() {
        return Err(TfsError::InvalidFormat("tfsc trailing path suffix bytes".into()));
    }

    // 3b. raw_size
    if ne > meta_raw.len().saturating_sub(pos) {
        return Err(TfsError::InvalidFormat("truncated tfsc raw_sizes".into()));
    }
    let mut raw_sizes = try_alloc_vec(ne, "tfsc raw_sizes")?;
    for _ in 0..ne {
        raw_sizes.push(read_varint(meta_raw, &mut pos)?);
    }

    // 3c. mtime
    let mtime_deltas = read_rle_u64(meta_raw, &mut pos, ne)?;
    let mut mtimes = try_alloc_vec(ne, "tfsc mtimes")?;
    let mut prev_mt = 0i64;
    for (i, d) in mtime_deltas.into_iter().enumerate() {
        let z = zigzag_decode(d);
        let mt = if i == 0 { z } else { prev_mt.wrapping_add(z) };
        prev_mt = mt;
        mtimes.push(mt);
    }

    // 3d. unix_mode
    let modes = read_rle_u64(meta_raw, &mut pos, ne)?;

    // 3e. line_count
    let &has_lc_byte = meta_raw
        .get(pos)
        .ok_or_else(|| TfsError::InvalidFormat("truncated tfsc line_count flag".into()))?;
    pos += 1;
    let mut line_counts: Vec<Option<u64>> = try_alloc_vec(ne, "tfsc line_counts")?;
    line_counts.resize(ne, None);
    if has_lc_byte != 0 {
        if ne > meta_raw.len().saturating_sub(pos) {
            return Err(TfsError::InvalidFormat("truncated tfsc line_counts".into()));
        }
        for lc in &mut line_counts {
            let v = read_varint(meta_raw, &mut pos)?;
            if v > 0 {
                *lc = Some(v - 1);
            }
        }
    }

    // 3f. kind & roundtrip_mode
    let kind_rt = read_rle_u8(meta_raw, &mut pos, ne)?;

    // 3g. dedup_of
    let n_dedup = read_varint_usize(meta_raw, &mut pos)?;
    if n_dedup > ne || n_dedup > meta_raw.len().saturating_sub(pos) {
        return Err(TfsError::InvalidFormat("tfsc dedup count invalid".into()));
    }
    let mut dedup_of: Vec<Option<u32>> = try_alloc_vec(ne, "tfsc dedup_of")?;
    dedup_of.resize(ne, None);
    let mut elided_hash: Vec<bool> = try_alloc_vec(ne, "tfsc elided_hash")?;
    elided_hash.resize(ne, false);
    let mut prev_di = 0usize;
    for di in 0..n_dedup {
        let d = read_varint_usize(meta_raw, &mut pos)?;
        if di > 0 && d == 0 {
            return Err(TfsError::InvalidFormat("tfsc duplicate dedup row index".into()));
        }
        prev_di = prev_di
            .checked_add(d)
            .ok_or_else(|| TfsError::InvalidFormat("tfsc dedup index overflow".into()))?;
        if prev_di >= ne {
            return Err(TfsError::InvalidFormat("tfsc dedup row index out of bounds".into()));
        }
        let target = read_varint_u32(meta_raw, &mut pos)?;
        let &matches_b = meta_raw
            .get(pos)
            .ok_or_else(|| TfsError::InvalidFormat("truncated tfsc dedup match flag".into()))?;
        pos += 1;
        let matches_t = matches_b != 0;
        if matches_t && (target as usize) >= prev_di {
            return Err(TfsError::InvalidFormat(
                "tfsc elided hash target must precede dedup entry".into(),
            ));
        }
        dedup_of[prev_di] = Some(target);
        elided_hash[prev_di] = matches_t;
    }

    // 3h. chunks
    let chunk_modes = read_rle_u8(meta_raw, &mut pos, ne)?;
    let solid_entry_pos: Vec<usize> = chunk_modes
        .iter()
        .enumerate()
        .filter_map(|(i, &c)| if c == 1 { Some(i) } else { None })
        .collect();
    let n_solid = solid_entry_pos.len();
    let mut solid_reconstructed: HashMap<usize, (u32, u64)> = HashMap::with_capacity(n_solid);
    if n_solid > 0 {
        let blks = read_rle_u64(meta_raw, &mut pos, n_solid)?;
        let &cmode = meta_raw
            .get(pos)
            .ok_or_else(|| TfsError::InvalidFormat("truncated tfsc solid cursor mode".into()))?;
        pos += 1;
        if cmode > 2 {
            return Err(TfsError::InvalidFormat(format!(
                "unknown tfsc solid cursor mode {cmode}"
            )));
        }
        let offs = read_u64_adaptive_rle(meta_raw, &mut pos, n_solid)?;
        let mut solid_entries = try_alloc_vec(n_solid, "tfsc solid entries")?;
        for (k, &ei) in solid_entry_pos.iter().enumerate() {
            let bid = u32::try_from(blks[k])
                .map_err(|_| TfsError::InvalidFormat("tfsc solid block_id exceeds u32".into()))?;
            solid_entries.push((ei, bid));
        }
        let path_refs: Vec<&str> = paths.iter().map(|s| s.as_str()).collect();
        let kind_u8s: Vec<u8> = kind_rt.iter().map(|&kr| kr >> 1).collect();
        let order = order_solid_indices(&solid_entries, &path_refs, &kind_u8s, cmode);
        let mut blk_cursors: HashMap<u32, u64> = HashMap::new();
        for (k, &si) in order.iter().enumerate() {
            let (ei, bid) = solid_entries[si];
            let off_d = zigzag_decode(offs[k]);
            let cur = blk_cursors.entry(bid).or_insert(0);
            let off_i128 = (*cur as i128) + (off_d as i128);
            let off = u64::try_from(off_i128).map_err(|_| {
                TfsError::InvalidFormat("tfsc solid stream offset out of u64 bounds".into())
            })?;
            *cur = off.checked_add(raw_sizes[ei]).ok_or_else(|| {
                TfsError::InvalidFormat("tfsc solid stream end offset overflow".into())
            })?;
            solid_reconstructed.insert(ei, (bid, off));
        }
    }

    let mut entry_chunks: Vec<Vec<ChunkDesc>> = try_alloc_vec(ne, "tfsc entry_chunks")?;
    for i in 0..ne {
        match chunk_modes[i] {
            0 => entry_chunks.push(Vec::new()),
            1 => {
                let (bid, off) = *solid_reconstructed.get(&i).ok_or_else(|| {
                    TfsError::InvalidFormat("tfsc missing reconstructed solid chunk".into())
                })?;
                entry_chunks.push(vec![ChunkDesc {
                    raw_offset: 0,
                    raw_len: raw_sizes[i],
                    line_start: 0,
                    line_count: line_counts[i].unwrap_or(0),
                    transform: TransformKind::Raw,
                    transform_meta: None,
                    streams: vec![StreamRef {
                        role: "raw".to_string(),
                        block_id: bid,
                        offset_in_block: off,
                        len: raw_sizes[i],
                    }],
                    seek_table: None,
                    zone_maps: None,
                }]);
            }
            2 => {
                let nc = read_varint_usize(meta_raw, &mut pos)?;
                if nc > meta_raw.len().saturating_sub(pos) {
                    return Err(TfsError::InvalidFormat("tfsc chunk count invalid".into()));
                }
                let mut chunks = try_alloc_vec(nc, "tfsc chunks")?;
                for _ in 0..nc {
                    if pos + 2 > meta_raw.len() {
                        return Err(TfsError::InvalidFormat("truncated tfsc chunk header".into()));
                    }
                    let cf = meta_raw[pos];
                    if (cf & !0x07) != 0 {
                        return Err(TfsError::InvalidFormat(format!(
                            "unknown tfsc chunk flags {cf:#x}"
                        )));
                    }
                    let tf = u8_to_transform(meta_raw[pos + 1])?;
                    pos += 2;
                    let raw_offset = read_varint(meta_raw, &mut pos)?;
                    let raw_len = read_varint(meta_raw, &mut pos)?;
                    let line_start = read_varint(meta_raw, &mut pos)?;
                    let line_count = read_varint(meta_raw, &mut pos)?;
                    let transform_meta = if (cf & 0x01) != 0 {
                        Some(read_bytes_lp(meta_raw, &mut pos)?.to_vec())
                    } else {
                        None
                    };
                    let ns = read_varint_usize(meta_raw, &mut pos)?;
                    if ns > meta_raw.len().saturating_sub(pos) {
                        return Err(TfsError::InvalidFormat("tfsc stream count invalid".into()));
                    }
                    let mut streams = try_alloc_vec(ns, "tfsc streams")?;
                    for _ in 0..ns {
                        let role = read_str(meta_raw, &mut pos)?;
                        let block_id = read_varint_u32(meta_raw, &mut pos)?;
                        let offset_in_block = read_varint(meta_raw, &mut pos)?;
                        let len = read_varint(meta_raw, &mut pos)?;
                        streams.push(StreamRef {
                            role,
                            block_id,
                            offset_in_block,
                            len,
                        });
                    }
                    let seek_table = if (cf & 0x02) != 0 {
                        let nst = read_varint_usize(meta_raw, &mut pos)?;
                        if nst > meta_raw.len().saturating_sub(pos) {
                            return Err(TfsError::InvalidFormat(
                                "tfsc seek_table count invalid".into(),
                            ));
                        }
                        let mut st = try_alloc_vec(nst, "tfsc seek_table")?;
                        for _ in 0..nst {
                            st.push(FrameSpan {
                                raw_offset: read_varint(meta_raw, &mut pos)?,
                                raw_len: read_varint(meta_raw, &mut pos)?,
                                comp_offset: read_varint(meta_raw, &mut pos)?,
                                comp_len: read_varint(meta_raw, &mut pos)?,
                            });
                        }
                        Some(st)
                    } else {
                        None
                    };
                    let zone_maps = if (cf & 0x04) != 0 {
                        let nzm = read_varint_usize(meta_raw, &mut pos)?;
                        if nzm > meta_raw.len().saturating_sub(pos) {
                            return Err(TfsError::InvalidFormat(
                                "tfsc zone_maps count invalid".into(),
                            ));
                        }
                        let mut zm = try_alloc_vec(nzm, "tfsc zone_maps")?;
                        for _ in 0..nzm {
                            zm.push(ColumnZoneMap {
                                column: read_str(meta_raw, &mut pos)?,
                                min_val: read_str(meta_raw, &mut pos)?,
                                max_val: read_str(meta_raw, &mut pos)?,
                                null_count: read_varint(meta_raw, &mut pos)?,
                            });
                        }
                        Some(zm)
                    } else {
                        None
                    };
                    chunks.push(ChunkDesc {
                        raw_offset,
                        raw_len,
                        line_start,
                        line_count,
                        transform: tf,
                        transform_meta,
                        streams,
                        seek_table,
                        zone_maps,
                    });
                }
                entry_chunks.push(chunks);
            }
            o => {
                return Err(TfsError::InvalidFormat(format!(
                    "unknown tfsc chunk mode {o}"
                )));
            }
        }
    }

    if pos != meta_raw.len() {
        return Err(TfsError::InvalidFormat(
            "tfsc trailing unconsumed metadata bytes".into(),
        ));
    }

    // 4. Deterministically derive `entry_sha256_omitted` and reconstruct entries + digests
    let mut entry_sha256_omitted: Vec<bool> = try_alloc_vec(ne, "tfsc sha256 omitted")?;
    entry_sha256_omitted.resize(ne, false);
    if integrity_mode == IntegrityMode::Block && !block_sha256.is_empty() {
        for i in 0..ne {
            if dedup_of[i].is_none() && chunk_modes[i] == 1 {
                if let Some(&(bid, _)) = solid_reconstructed.get(&i) {
                    if block_sha256.contains_key(&bid) {
                        entry_sha256_omitted[i] = true;
                    }
                }
            }
        }
        for i in 0..ne {
            if let Some(t) = dedup_of[i] {
                if (t as usize) < ne && entry_sha256_omitted[t as usize] {
                    entry_sha256_omitted[i] = true;
                }
            }
        }
    }

    let mut entries: Vec<EntryDesc> = try_alloc_vec(ne, "tfsc entries")?;
    for i in 0..ne {
        let sha256 = if entry_sha256_omitted[i] {
            [0u8; 32]
        } else if elided_hash[i] {
            let t = dedup_of[i]
                .ok_or_else(|| TfsError::InvalidFormat("tfsc elided hash without dedup_of".into()))?
                as usize;
            entries
                .get(t)
                .ok_or_else(|| TfsError::InvalidFormat("tfsc elided hash target out of range".into()))?
                .sha256
        } else {
            let (h_sl, next_t) = checked_slice(tail_raw, tpos, 32, "tfsc entry sha256 tail oob")?;
            let mut h = [0u8; 32];
            h.copy_from_slice(h_sl);
            tpos = next_t;
            h
        };
        let kr = kind_rt[i];
        let unix_mode = u32::try_from(modes[i])
            .map_err(|_| TfsError::InvalidFormat("tfsc unix_mode exceeds u32".into()))?;
        entries.push(EntryDesc {
            path: std::mem::take(&mut paths[i]),
            raw_size: raw_sizes[i],
            sha256,
            mtime_unix_s: mtimes[i],
            unix_mode,
            line_count: line_counts[i],
            kind: u8_to_kind(kr >> 1)?,
            roundtrip_mode: if (kr & 1) == 0 {
                RoundtripMode::Strict
            } else {
                RoundtripMode::Semantic
            },
            dedup_of: dedup_of[i],
            chunks: std::mem::take(&mut entry_chunks[i]),
        });
    }

    if tpos != tail_raw.len() {
        return Err(TfsError::InvalidFormat(
            "tfsc trailing unconsumed tail bytes".into(),
        ));
    }

    Ok((
        Catalog {
            format_version,
            creator,
            created_unix_s,
            default_codec,
            dicts,
            blocks,
            entries,
            prev_footer_offset,
        },
        CatalogIntegrity {
            mode: integrity_mode,
            block_sha256,
            entry_sha256_omitted,
        },
    ))
}

/// Encode a complete self-framed `TFSC` v1 split footer (`zstd -3` meta + uncompressed digest tail).
pub fn encode_footer_envelope(
    cat: &Catalog,
    integrity_mode: IntegrityMode,
    block_sha256: &HashMap<u32, [u8; 32]>,
    registry: &CodecRegistry,
) -> Result<Vec<u8>> {
    let (meta_raw, tail_raw) = encode_catalog_columnar(cat, integrity_mode, block_sha256)?;
    let meta_raw_len = u32::try_from(meta_raw.len())
        .map_err(|_| TfsError::InvalidFormat("tfsc meta_raw exceeds 4 GiB".into()))?;

    let footer_codec = registry.get("zstd")?;
    let meta_comp = footer_codec.compress(&meta_raw, &CodecOptions::with_level(3))?;
    let (meta_bytes, meta_codec_tag) = if meta_comp.len() < meta_raw.len() {
        (meta_comp, FOOTER_CODEC_ZSTD)
    } else {
        (meta_raw, FOOTER_CODEC_STORE)
    };
    let meta_comp_len = u32::try_from(meta_bytes.len())
        .map_err(|_| TfsError::InvalidFormat("tfsc meta_comp exceeds 4 GiB".into()))?;

    let mut out = Vec::with_capacity(TFSC_ENVELOPE_HDR_LEN + meta_bytes.len() + tail_raw.len());
    out.extend_from_slice(&TFSC_MAGIC);
    out.push(TFSC_VERSION);
    out.push(meta_codec_tag);
    out.extend_from_slice(&meta_comp_len.to_le_bytes());
    out.extend_from_slice(&meta_raw_len.to_le_bytes());
    out.extend_from_slice(&meta_bytes);
    out.extend_from_slice(&tail_raw);
    Ok(out)
}

/// Decode a self-framed `TFSC` v1 split footer back into `(Catalog, CatalogIntegrity)`.
pub fn decode_footer_envelope(
    fbytes: &[u8],
    registry: &CodecRegistry,
    max_meta_raw_bytes: usize,
) -> Result<(Catalog, CatalogIntegrity)> {
    if fbytes.len() < TFSC_ENVELOPE_HDR_LEN || fbytes[0..4] != TFSC_MAGIC {
        return Err(TfsError::InvalidFormat("bad tfsc envelope header".into()));
    }
    let ver = fbytes[4];
    if ver != TFSC_VERSION {
        return Err(TfsError::InvalidFormat(format!(
            "unsupported tfsc version {ver} (expected {TFSC_VERSION})"
        )));
    }
    let meta_codec_tag = fbytes[5];
    let meta_comp_len = u32::from_le_bytes(fbytes[6..10].try_into().unwrap()) as usize;
    let meta_raw_len = u32::from_le_bytes(fbytes[10..14].try_into().unwrap()) as usize;
    if meta_raw_len > max_meta_raw_bytes {
        return Err(TfsError::InvalidFormat(
            "tfsc meta_raw_len exceeds safety limit".into(),
        ));
    }
    let (meta_comp_sl, tail_start) = checked_slice(
        fbytes,
        TFSC_ENVELOPE_HDR_LEN,
        meta_comp_len,
        "truncated tfsc compressed metadata",
    )?;
    let tail_raw = &fbytes[tail_start..];
    let codec_id = footer_codec_id_from_tag(meta_codec_tag)?;
    let codec = registry.get(codec_id)?;
    let meta_raw = codec.decompress(meta_comp_sl, meta_raw_len)?;
    if meta_raw.len() != meta_raw_len {
        return Err(TfsError::Integrity(format!(
            "tfsc meta_raw_len mismatch (expected {meta_raw_len}, got {})",
            meta_raw.len()
        )));
    }
    decode_catalog_columnar(&meta_raw, tail_raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tfsc_roundtrip_file_and_block_integrity_and_malformed_guards() {
        let reg = CodecRegistry::with_builtins();
        let cat = Catalog {
            format_version: FORMAT_VERSION,
            creator: "tfs-0.1.0".into(),
            created_unix_s: 1_700_000_000,
            default_codec: "zstd".into(),
            dicts: vec![DictDesc {
                dict_id: 0,
                codec_id: "zstd".into(),
                offset: 16,
                len: 1024,
                crc32: 0x11223344,
            }],
            blocks: vec![
                BlockDesc {
                    block_id: 0,
                    offset: 1040,
                    comp_len: 500,
                    raw_len: 1000,
                    codec_id: "zstd".into(),
                    codec_opts: CodecOptions::with_level(3),
                    dict_id: Some(0),
                    crc32: 0xaabbccdd,
                },
                BlockDesc {
                    block_id: 1,
                    offset: 1540,
                    comp_len: 200,
                    raw_len: 400,
                    codec_id: "store".into(),
                    codec_opts: CodecOptions::default(),
                    dict_id: None,
                    crc32: 0xdeadbeef,
                },
            ],
            entries: vec![
                EntryDesc {
                    path: "dir/a.txt".into(),
                    raw_size: 400,
                    sha256: [0x11; 32],
                    mtime_unix_s: 1_700_000_001,
                    unix_mode: 0o644,
                    line_count: Some(10),
                    kind: DetectedKind::Text,
                    roundtrip_mode: RoundtripMode::Strict,
                    dedup_of: None,
                    chunks: vec![ChunkDesc {
                        raw_offset: 0,
                        raw_len: 400,
                        line_start: 0,
                        line_count: 10,
                        transform: TransformKind::Raw,
                        transform_meta: None,
                        streams: vec![StreamRef {
                            role: "raw".into(),
                            block_id: 0,
                            offset_in_block: 0,
                            len: 400,
                        }],
                        seek_table: None,
                        zone_maps: None,
                    }],
                },
                EntryDesc {
                    path: "dir/b.txt".into(),
                    raw_size: 600,
                    sha256: [0x22; 32],
                    mtime_unix_s: 1_700_000_002,
                    unix_mode: 0o644,
                    line_count: Some(15),
                    kind: DetectedKind::Text,
                    roundtrip_mode: RoundtripMode::Strict,
                    dedup_of: None,
                    chunks: vec![ChunkDesc {
                        raw_offset: 0,
                        raw_len: 600,
                        line_start: 0,
                        line_count: 15,
                        transform: TransformKind::Raw,
                        transform_meta: None,
                        streams: vec![StreamRef {
                            role: "raw".into(),
                            block_id: 0,
                            offset_in_block: 400,
                            len: 600,
                        }],
                        seek_table: None,
                        zone_maps: None,
                    }],
                },
                EntryDesc {
                    path: "dir/dup_a.txt".into(),
                    raw_size: 400,
                    sha256: [0x11; 32],
                    mtime_unix_s: 1_700_000_003,
                    unix_mode: 0o644,
                    line_count: Some(10),
                    kind: DetectedKind::Text,
                    roundtrip_mode: RoundtripMode::Strict,
                    dedup_of: Some(0),
                    chunks: vec![],
                },
                EntryDesc {
                    path: "big.json".into(),
                    raw_size: 400,
                    sha256: [0x33; 32],
                    mtime_unix_s: 1_700_000_004,
                    unix_mode: 0o644,
                    line_count: Some(1),
                    kind: DetectedKind::Json,
                    roundtrip_mode: RoundtripMode::Strict,
                    dedup_of: None,
                    chunks: vec![ChunkDesc {
                        raw_offset: 0,
                        raw_len: 400,
                        line_start: 0,
                        line_count: 1,
                        transform: TransformKind::JsonTree,
                        transform_meta: None,
                        streams: vec![StreamRef {
                            role: "jshd".into(),
                            block_id: 1,
                            offset_in_block: 0,
                            len: 400,
                        }],
                        seek_table: None,
                        zone_maps: None,
                    }],
                },
            ],
            prev_footer_offset: None,
        };

        // 1. Layer A (IntegrityMode::File): exact CBOR parity!
        let env_file =
            encode_footer_envelope(&cat, IntegrityMode::File, &HashMap::new(), &reg).unwrap();
        let (dec_cat, dec_int) =
            decode_footer_envelope(&env_file, &reg, 64 * 1024 * 1024).unwrap();
        assert_eq!(dec_int.mode, IntegrityMode::File);
        assert!(dec_int.entry_sha256_omitted.iter().all(|&o| !o));
        let mut orig_cbor = Vec::new();
        let mut dec_cbor = Vec::new();
        ciborium::into_writer(&cat, &mut orig_cbor).unwrap();
        ciborium::into_writer(&dec_cat, &mut dec_cbor).unwrap();
        assert_eq!(orig_cbor, dec_cbor, "Layer A TFSC must be 100% CBOR-equivalent");

        // 2. Layer B (IntegrityMode::Block): solid block 0 gets block SHA-256; big.json keeps per-file SHA-256!
        let mut bshas = HashMap::new();
        bshas.insert(0u32, [0x99; 32]);
        let env_blk = encode_footer_envelope(&cat, IntegrityMode::Block, &bshas, &reg).unwrap();
        assert!(env_blk.len() < env_file.len());
        let (dec_cat_b, dec_int_b) =
            decode_footer_envelope(&env_blk, &reg, 64 * 1024 * 1024).unwrap();
        assert_eq!(dec_int_b.mode, IntegrityMode::Block);
        assert_eq!(dec_int_b.block_sha256.get(&0), Some(&[0x99; 32]));
        assert_eq!(dec_int_b.entry_sha256_omitted, vec![true, true, true, false]);
        assert_eq!(dec_cat_b.entries[3].sha256, [0x33; 32]);

        // 3. Truncated/malformed TFSC envelopes never panic
        for cut in 0..env_file.len() {
            assert!(decode_footer_envelope(&env_file[..cut], &reg, 64 * 1024 * 1024).is_err());
        }
        // Oversized meta_raw_len rejected before decompression
        let mut bad = env_file.clone();
        bad[10..14].copy_from_slice(&(u32::MAX).to_le_bytes());
        assert!(decode_footer_envelope(&bad, &reg, 64 * 1024 * 1024).is_err());
    }
}
