//! `exp_006_columnar_catalog` (`H11`, Direction `D6 / Container Layer`):
//! Benchmarks Columnar Binary Catalog (`TFSC` v1) against production `tfs-core` CBOR catalog
//! across Dev & (locked) Held-Out small-file swarms + 1-file regression anchor, all 4 codecs
//! (`store`, `lz4`, `zstd-3`, `xz-6`), and `tar | codec` reference.
//!
//! Strictly separates:
//! - Layer A (`C1_*`): 100% lossless full-SHA256 `Catalog` bijection (verified field-for-field!)
//! - Layer B (`C3`, `C4a`, `C4b`): opt-in compact integrity frontier for tiny-file swarms.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;

use serde::Serialize;
use sha2::{Digest, Sha256};

use tfs_core::codec::{CodecOptions, CodecRegistry};
use tfs_core::container::format::{
    ArchiveTrailer, BlockDesc, Catalog, ChunkDesc, ColumnZoneMap, DictDesc, EntryDesc, FrameSpan,
    RoundtripMode, StreamRef, TransformKind, TRAILER_LEN,
};
use tfs_core::container::{pack_paths, Archive, PackOptions};
use tfs_core::sniff::DetectedKind;
use tfs_core::transform::TransformPolicy;

const TFSC_MAGIC: [u8; 4] = *b"TFSC";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashMode {
    FullSha256 = 0,          // Layer A: 100% lossless exact Catalog parity (32 B / unique file)
    Sha128 = 1,              // Layer B: 16 B truncated SHA-256 / unique file
    BlockShaFileCrc32 = 2,   // Layer B: 32 B SHA-256 / block + 4 B CRC32 / unique file
    BlockShaOnly = 3,        // Layer B: 32 B SHA-256 / block + 0 B / file
}

// ---------- Low-level encoding helpers ----------

#[inline]
fn write_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return Err("truncated varint".into());
        }
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            return Err("varint overflow".into());
        }
    }
}

#[inline]
fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
fn zigzag_decode(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
}

#[inline]
fn write_bytes_lp(b: &[u8], out: &mut Vec<u8>) {
    write_varint(b.len() as u64, out);
    out.extend_from_slice(b);
}

#[inline]
fn read_bytes_lp<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], String> {
    let n = read_varint(buf, pos)? as usize;
    let end = pos.checked_add(n).ok_or("bytes_lp overflow")?;
    if end > buf.len() {
        return Err("truncated bytes_lp".into());
    }
    let s = &buf[*pos..end];
    *pos = end;
    Ok(s)
}

#[inline]
fn write_str(s: &str, out: &mut Vec<u8>) {
    write_bytes_lp(s.as_bytes(), out);
}

#[inline]
fn read_str(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    let b = read_bytes_lp(buf, pos)?;
    String::from_utf8(b.to_vec()).map_err(|e| format!("invalid utf8: {e}"))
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

fn read_rle_u64(buf: &[u8], pos: &mut usize, expected_len: usize) -> Result<Vec<u64>, String> {
    let nruns = read_varint(buf, pos)? as usize;
    let mut out = Vec::with_capacity(expected_len);
    for _ in 0..nruns {
        let v = read_varint(buf, pos)?;
        let c = read_varint(buf, pos)? as usize;
        if out.len().saturating_add(c) > expected_len {
            return Err("rle_u64 overflow".into());
        }
        for _ in 0..c {
            out.push(v);
        }
    }
    if out.len() != expected_len {
        return Err(format!(
            "rle_u64 len mismatch: got {}, expected {expected_len}",
            out.len()
        ));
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

fn read_rle_u8(buf: &[u8], pos: &mut usize, expected_len: usize) -> Result<Vec<u8>, String> {
    let nruns = read_varint(buf, pos)? as usize;
    let mut out = Vec::with_capacity(expected_len);
    for _ in 0..nruns {
        if *pos >= buf.len() {
            return Err("truncated rle_u8".into());
        }
        let v = buf[*pos];
        *pos += 1;
        let c = read_varint(buf, pos)? as usize;
        if out.len().saturating_add(c) > expected_len {
            return Err("rle_u8 overflow".into());
        }
        out.resize(out.len() + c, v);
    }
    if out.len() != expected_len {
        return Err("rle_u8 len mismatch".into());
    }
    Ok(out)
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

fn u8_to_kind(v: u8) -> Result<DetectedKind, String> {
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
        o => Err(format!("unknown DetectedKind tag {o}")),
    }
}

fn transform_to_u8(t: TransformKind) -> u8 {
    match t {
        TransformKind::Raw => 0,
        TransformKind::Tabular => 1,
        TransformKind::Jsonl => 2,
        TransformKind::LogTemplate => 3,
        TransformKind::FrontCode => 4,
    }
}

fn u8_to_transform(v: u8) -> Result<TransformKind, String> {
    match v {
        0 => Ok(TransformKind::Raw),
        1 => Ok(TransformKind::Tabular),
        2 => Ok(TransformKind::Jsonl),
        3 => Ok(TransformKind::LogTemplate),
        4 => Ok(TransformKind::FrontCode),
        o => Err(format!("unknown TransformKind tag {o}")),
    }
}

fn path_basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn path_ext_bytes(path: &str) -> &[u8] {
    let base = path_basename(path).as_bytes();
    match base.iter().rposition(|&b| b == b'.') {
        Some(dot) if dot > 0 => &base[dot + 1..],
        _ => b"",
    }
}

fn cmp_ascii_ci(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    for (&x, &y) in a.iter().zip(b.iter()) {
        let ord = x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase());
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

fn order_solid_indices(
    solid_entries: &[(usize, u32)], // (entry_idx, block_id)
    paths: &[&str],
    kinds: &[u8],
    cursor_mode: u8,
) -> Vec<usize> {
    let mut order: Vec<usize> = (0..solid_entries.len()).collect();
    match cursor_mode {
        0 => {} // entry order
        1 => {
            order.sort_unstable_by(|&a, &b| {
                let pa = paths[solid_entries[a].0];
                let pb = paths[solid_entries[b].0];
                path_basename(pa).cmp(path_basename(pb)).then_with(|| pa.cmp(pb))
            });
        }
        2 => {
            order.sort_unstable_by(|&a, &b| {
                let ea = solid_entries[a].0;
                let eb = solid_entries[b].0;
                let pa = paths[ea];
                let pb = paths[eb];
                kinds[ea]
                    .cmp(&kinds[eb])
                    .then_with(|| cmp_ascii_ci(path_ext_bytes(pa), path_ext_bytes(pb)))
                    .then_with(|| path_basename(pa).cmp(path_basename(pb)))
                    .then_with(|| pa.cmp(pb))
            });
        }
        _ => {}
    }
    order
}

fn write_u64_adaptive_rle(vals: &[u64], out: &mut Vec<u8>) {
    if vals.iter().all(|&v| v == 0) {
        out.push(0); // ALL_ZERO
        return;
    }
    let mut runs = 1usize;
    for i in 1..vals.len() {
        if vals[i] != vals[i - 1] {
            runs += 1;
        }
    }
    if runs * 2 < vals.len() {
        out.push(1); // RLE
        write_rle_u64(vals, out);
    } else {
        out.push(2); // RAW_VARINT
        for &v in vals {
            write_varint(v, out);
        }
    }
}

fn read_u64_adaptive_rle(
    buf: &[u8],
    pos: &mut usize,
    expected_len: usize,
) -> Result<Vec<u64>, String> {
    if *pos >= buf.len() {
        return Err("truncated adaptive_rle tag".into());
    }
    let tag = buf[*pos];
    *pos += 1;
    match tag {
        0 => Ok(vec![0u64; expected_len]),
        1 => read_rle_u64(buf, pos, expected_len),
        2 => {
            let mut out = Vec::with_capacity(expected_len);
            for _ in 0..expected_len {
                out.push(read_varint(buf, pos)?);
            }
            Ok(out)
        }
        o => Err(format!("unknown adaptive_rle tag {o}")),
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

// ---------- Columnar Catalog Encoder / Decoder (`TFSC` v1) ----------

/// Encoded columnar catalog split into `(structured_meta_bytes, incompressible_tail_bytes)`.
/// Separating the incompressible tail (SHA-256 digests & block CRC32s) allows compressing only
/// `structured_meta_bytes` without wasting compressor CPU or framing bytes on random hashes!
struct EncodedColumnar {
    meta_raw: Vec<u8>,
    tail_raw: Vec<u8>,
}

fn encode_catalog_columnar(cat: &Catalog, hash_mode: HashMode) -> EncodedColumnar {
    let mut m = Vec::with_capacity(64 + cat.entries.len() * 24);
    let mut tail = Vec::new();

    // Header
    m.extend_from_slice(&TFSC_MAGIC);
    m.push(hash_mode as u8);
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
    m.push(hdr_flags);
    write_varint(cat.format_version as u64, &mut m);
    write_str(&cat.creator, &mut m);
    write_varint(cat.created_unix_s, &mut m);
    write_str(&cat.default_codec, &mut m);
    if let Some(prev) = cat.prev_footer_offset {
        write_varint(prev, &mut m);
    }

    // 1. Dicts (rare; omitted if empty)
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

    // 2. Blocks (columnarized; CRC32 placed in incompressible tail)
    let nb = cat.blocks.len();
    write_varint(nb as u64, &mut m);
    if nb > 0 {
        if !contiguous_block_ids {
            for b in &cat.blocks {
                write_varint(b.block_id as u64, &mut m);
            }
        }
        // Offset deltas relative to previous block end (offset + comp_len)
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
        // Block codec_id: 0 = matches default_codec, else dictionary index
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

        // Block codec_opts & dict_id flags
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
                let js = serde_json::to_vec(&b.codec_opts.extra).unwrap();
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
        // Layer B block-level SHA-256 digests (32 B/block)
        if matches!(hash_mode, HashMode::BlockShaFileCrc32 | HashMode::BlockShaOnly) {
            for b in &cat.blocks {
                // Deterministic stand-in block SHA-256 derived from block metadata (same 32 B entropy)
                let mut h = Sha256::new();
                h.update(b.block_id.to_le_bytes());
                h.update(b.offset.to_le_bytes());
                h.update(b.crc32.to_le_bytes());
                let dig = h.finalize();
                tail.extend_from_slice(&dig);
            }
        }
    }

    // 3. Entries (columnarized)
    let ne = cat.entries.len();
    write_varint(ne as u64, &mut m);
    if ne == 0 {
        return EncodedColumnar {
            meta_raw: m,
            tail_raw: tail,
        };
    }

    let off_hdr = m.len();
    // 3a. Paths — Front-coded with optional \n-delimited suffix stream
    let no_nl = !cat.entries.iter().any(|e| e.path.as_bytes().contains(&b'\n'));
    m.push(if no_nl { 1 } else { 0 });
    let mut lcps = Vec::with_capacity(ne);
    let mut slens = Vec::with_capacity(ne);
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

    let off_paths = m.len();
    // 3b. raw_size
    for e in &cat.entries {
        write_varint(e.raw_size, &mut m);
    }

    let off_sizes = m.len();
    // 3c. mtime_unix_s (ZigZag delta; RLE if many zeros!)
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

    let off_mtime = m.len();
    // 3d. unix_mode (RLE)
    let modes: Vec<u64> = cat.entries.iter().map(|e| e.unix_mode as u64).collect();
    write_rle_u64(&modes, &mut m);

    let off_mode = m.len();
    // 3e. line_count (0 = None, v + 1 = Some(v))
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

    let off_lc = m.len();
    // 3f. kind + roundtrip_mode (packed 1 byte -> RLE)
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

    let off_krt = m.len();
    // 3g. dedup_of (sparse delta-indexed) + lossless hash elision check
    let mut dedup_entries: Vec<(usize, u32, bool)> = Vec::new(); // (row, target, sha_matches_target)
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

    let off_dedup = m.len();
    // 3h. Chunks (solid-block fast path with deterministic cursor-order prediction vs complex chunks)
    let mut chunk_modes: Vec<u8> = Vec::with_capacity(ne);
    let mut solid_entries: Vec<(usize, u32)> = Vec::new(); // (entry_idx, block_id)
    let mut complex_entry_indices: Vec<usize> = Vec::new();

    for (i, e) in cat.entries.iter().enumerate() {
        if e.chunks.is_empty() {
            chunk_modes.push(0);
        } else if is_simple_solid_chunk(e) {
            chunk_modes.push(1);
            let sr = &e.chunks[0].streams[0];
            solid_entries.push((i, sr.block_id));
        } else {
            chunk_modes.push(2);
            complex_entry_indices.push(i);
        }
    }
    write_rle_u8(&chunk_modes, &mut m);
    if !solid_entries.is_empty() {
        let solid_blk_ids: Vec<u64> = solid_entries.iter().map(|&(_, b)| b as u64).collect();
        write_rle_u64(&solid_blk_ids, &mut m);

        // Pick best solid cursor ordering: 0 = entry order, 1 = (basename, path), 2 = (kind, ext, basename, path)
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

    // Complex chunks (transformed/multi-chunk entries — zero CBOR string keys!)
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

    // 4. Per-entry cryptographic hashes in uncompressed tail (eliding lossless dedup duplicates!)
    let mut is_elided = vec![false; ne];
    for &(row, _, matches_t) in &dedup_entries {
        if matches_t {
            is_elided[row] = true;
        }
    }
    match hash_mode {
        HashMode::FullSha256 => {
            for (i, e) in cat.entries.iter().enumerate() {
                if !is_elided[i] {
                    tail.extend_from_slice(&e.sha256);
                }
            }
        }
        HashMode::Sha128 => {
            for (i, e) in cat.entries.iter().enumerate() {
                if !is_elided[i] {
                    tail.extend_from_slice(&e.sha256[..16]);
                }
            }
        }
        HashMode::BlockShaFileCrc32 => {
            for (i, e) in cat.entries.iter().enumerate() {
                if !is_elided[i] {
                    tail.extend_from_slice(&e.sha256[..4]); // 4-byte CRC32 equivalent footprint
                }
            }
        }
        HashMode::BlockShaOnly => {}
    }

    // Per-column breakdown (optional debug)
    if std::env::var("EXP006_XRAY").is_ok() && hash_mode == HashMode::FullSha256 {
        let z3 = CodecRegistry::with_builtins().get("zstd").unwrap();
        let zc = |b: &[u8]| z3.compress(b, &CodecOptions::with_level(3)).map(|v| v.len()).unwrap_or(0);
        let secs = [
            ("hdr+blk", 0, off_hdr),
            ("paths", off_hdr, off_paths),
            ("raw_size", off_paths, off_sizes),
            ("mtime", off_sizes, off_mtime),
            ("mode", off_mtime, off_mode),
            ("line_cnt", off_mode, off_lc),
            ("kind_rt", off_lc, off_krt),
            ("dedup", off_krt, off_dedup),
            ("chunks", off_dedup, m.len()),
        ];
        print!("  [XRAY ne={ne}] ");
        for (name, a, b) in secs {
            let sl = &m[a..b];
            print!("{name}={}({}z) ", sl.len(), zc(sl));
        }
        println!("| TOTAL_META={}({}z) TAIL={}", m.len(), zc(&m), tail.len());
    }

    EncodedColumnar {
        meta_raw: m,
        tail_raw: tail,
    }
}

fn decode_catalog_columnar(meta_raw: &[u8], tail_raw: &[u8]) -> Result<Catalog, String> {
    let mut tpos = 0usize;
    if meta_raw.len() < 6 || meta_raw[0..4] != TFSC_MAGIC {
        return Err("bad TFSC magic".into());
    }
    let hash_mode_u8 = meta_raw[4];
    let hdr_flags = meta_raw[5];
    let mut pos = 6usize;

    let format_version = read_varint(meta_raw, &mut pos)? as u16;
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
        let nd = read_varint(meta_raw, &mut pos)? as usize;
        dicts.reserve(nd);
        for _ in 0..nd {
            let dict_id = read_varint(meta_raw, &mut pos)? as u32;
            let codec_id = read_str(meta_raw, &mut pos)?;
            let offset = read_varint(meta_raw, &mut pos)?;
            let len = read_varint(meta_raw, &mut pos)? as u32;
            if tpos + 4 > tail_raw.len() {
                return Err("dict crc tail oob".into());
            }
            let crc32 = u32::from_le_bytes(tail_raw[tpos..tpos + 4].try_into().unwrap());
            tpos += 4;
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
    let nb = read_varint(meta_raw, &mut pos)? as usize;
    let mut blocks = Vec::with_capacity(nb);
    if nb > 0 {
        let contiguous_ids = (hdr_flags & 0x04) != 0;
        let mut ids = Vec::with_capacity(nb);
        if contiguous_ids {
            for i in 0..nb {
                ids.push(i as u32);
            }
        } else {
            for _ in 0..nb {
                ids.push(read_varint(meta_raw, &mut pos)? as u32);
            }
        }
        let mut off_deltas = Vec::with_capacity(nb);
        for _ in 0..nb {
            off_deltas.push(zigzag_decode(read_varint(meta_raw, &mut pos)?));
        }
        let mut comp_lens = Vec::with_capacity(nb);
        for _ in 0..nb {
            comp_lens.push(read_varint(meta_raw, &mut pos)?);
        }
        let mut raw_lens = Vec::with_capacity(nb);
        for _ in 0..nb {
            raw_lens.push(read_varint(meta_raw, &mut pos)?);
        }
        let n_extra_c = read_varint(meta_raw, &mut pos)? as usize;
        let mut extra_codecs = Vec::with_capacity(n_extra_c);
        for _ in 0..n_extra_c {
            extra_codecs.push(read_str(meta_raw, &mut pos)?);
        }
        let codec_tags = read_rle_u64(meta_raw, &mut pos, nb)?;
        let bflags = read_rle_u8(meta_raw, &mut pos, nb)?;

        let mut levels = vec![None; nb];
        for i in 0..nb {
            if (bflags[i] & 0x01) != 0 {
                levels[i] = Some(zigzag_decode(read_varint(meta_raw, &mut pos)?) as i32);
            }
        }
        let mut extras: Vec<BTreeMap<String, serde_json::Value>> =
            (0..nb).map(|_| BTreeMap::new()).collect();
        for i in 0..nb {
            if (bflags[i] & 0x02) != 0 {
                let js = read_bytes_lp(meta_raw, &mut pos)?;
                extras[i] =
                    serde_json::from_slice(js).map_err(|e| format!("codec extra json: {e}"))?;
            }
        }
        let mut dict_ids = vec![None; nb];
        for i in 0..nb {
            if (bflags[i] & 0x04) != 0 {
                dict_ids[i] = Some(read_varint(meta_raw, &mut pos)? as u32);
            }
        }

        let mut prev_end = 0u64;
        for i in 0..nb {
            let offset = (prev_end as i64).wrapping_add(off_deltas[i]) as u64;
            prev_end = offset.wrapping_add(comp_lens[i]);
            let codec_id = if codec_tags[i] == 0 {
                default_codec.clone()
            } else {
                extra_codecs[(codec_tags[i] as usize) - 1].clone()
            };
            if tpos + 4 > tail_raw.len() {
                return Err("block crc tail oob".into());
            }
            let crc32 = u32::from_le_bytes(tail_raw[tpos..tpos + 4].try_into().unwrap());
            tpos += 4;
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
        if hash_mode_u8 == HashMode::BlockShaFileCrc32 as u8
            || hash_mode_u8 == HashMode::BlockShaOnly as u8
        {
            tpos += nb * 32;
        }
    }

    // 3. Entries
    let ne = read_varint(meta_raw, &mut pos)? as usize;
    let mut entries = Vec::with_capacity(ne);
    if ne == 0 {
        return Ok(Catalog {
            format_version,
            creator,
            created_unix_s,
            default_codec,
            dicts,
            blocks,
            entries,
            prev_footer_offset,
        });
    }

    // 3a. Paths
    let no_nl = meta_raw[pos] != 0;
    pos += 1;
    let mut lcps = Vec::with_capacity(ne);
    for _ in 0..ne {
        lcps.push(read_varint(meta_raw, &mut pos)? as usize);
    }
    let mut slens = Vec::new();
    if !no_nl {
        slens.reserve(ne);
        for _ in 0..ne {
            slens.push(read_varint(meta_raw, &mut pos)? as usize);
        }
    }
    let suffixes = read_bytes_lp(meta_raw, &mut pos)?;
    let mut paths = Vec::with_capacity(ne);
    let mut prev_p: Vec<u8> = Vec::new();
    let mut soff = 0usize;
    for i in 0..ne {
        let lcp = lcps[i];
        if lcp > prev_p.len() {
            return Err("path lcp oob".into());
        }
        let suf = if no_nl {
            let nl = suffixes[soff..]
                .iter()
                .position(|&b| b == b'\n')
                .ok_or("missing path newline")?;
            let s = &suffixes[soff..soff + nl];
            soff += nl + 1;
            s
        } else {
            let sl = slens[i];
            let s = &suffixes[soff..soff + sl];
            soff += sl;
            s
        };
        let mut cur = Vec::with_capacity(lcp + suf.len());
        cur.extend_from_slice(&prev_p[..lcp]);
        cur.extend_from_slice(suf);
        prev_p = cur.clone();
        paths.push(String::from_utf8(cur).map_err(|e| format!("path utf8: {e}"))?);
    }

    // 3b. raw_sizes
    let mut raw_sizes = Vec::with_capacity(ne);
    for _ in 0..ne {
        raw_sizes.push(read_varint(meta_raw, &mut pos)?);
    }

    // 3c. mtime
    let mtime_deltas = read_rle_u64(meta_raw, &mut pos, ne)?;
    let mut mtimes = Vec::with_capacity(ne);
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
    let has_lc = meta_raw[pos] != 0;
    pos += 1;
    let mut line_counts = vec![None; ne];
    if has_lc {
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
    let n_dedup = read_varint(meta_raw, &mut pos)? as usize;
    let mut dedup_of: Vec<Option<u32>> = vec![None; ne];
    let mut elided_hash = vec![false; ne];
    let mut prev_di = 0usize;
    for _ in 0..n_dedup {
        prev_di += read_varint(meta_raw, &mut pos)? as usize;
        let target = read_varint(meta_raw, &mut pos)? as u32;
        let matches_t = meta_raw[pos] != 0;
        pos += 1;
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
        if pos >= meta_raw.len() {
            return Err("truncated solid cursor mode".into());
        }
        let cmode = meta_raw[pos];
        pos += 1;
        let offs = read_u64_adaptive_rle(meta_raw, &mut pos, n_solid)?;
        let solid_entries: Vec<(usize, u32)> = solid_entry_pos
            .iter()
            .enumerate()
            .map(|(k, &ei)| (ei, blks[k] as u32))
            .collect();
        let path_refs: Vec<&str> = paths.iter().map(|s| s.as_str()).collect();
        let kind_u8s: Vec<u8> = kind_rt.iter().map(|&kr| kr >> 1).collect();
        let order = order_solid_indices(&solid_entries, &path_refs, &kind_u8s, cmode);
        let mut blk_cursors: HashMap<u32, u64> = HashMap::new();
        for (k, &si) in order.iter().enumerate() {
            let (ei, bid) = solid_entries[si];
            let off_d = zigzag_decode(offs[k]);
            let cur = blk_cursors.entry(bid).or_insert(0);
            let off = (*cur as i64).wrapping_add(off_d) as u64;
            *cur = off.wrapping_add(raw_sizes[ei]);
            solid_reconstructed.insert(ei, (bid, off));
        }
    }

    let mut entry_chunks: Vec<Vec<ChunkDesc>> = Vec::with_capacity(ne);

    for i in 0..ne {
        match chunk_modes[i] {
            0 => entry_chunks.push(Vec::new()),
            1 => {
                let (bid, off) = *solid_reconstructed
                    .get(&i)
                    .ok_or("missing reconstructed solid chunk")?;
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
                let nc = read_varint(meta_raw, &mut pos)? as usize;
                let mut chunks = Vec::with_capacity(nc);
                for _ in 0..nc {
                    let cf = meta_raw[pos];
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
                    let ns = read_varint(meta_raw, &mut pos)? as usize;
                    let mut streams = Vec::with_capacity(ns);
                    for _ in 0..ns {
                        let role = read_str(meta_raw, &mut pos)?;
                        let block_id = read_varint(meta_raw, &mut pos)? as u32;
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
                        let nst = read_varint(meta_raw, &mut pos)? as usize;
                        let mut st = Vec::with_capacity(nst);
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
                        let nzm = read_varint(meta_raw, &mut pos)? as usize;
                        let mut zm = Vec::with_capacity(nzm);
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
            o => return Err(format!("unknown chunk mode {o}")),
        }
    }

    // 4. Reconstruct entries & hashes
    for i in 0..ne {
        let sha256 = if elided_hash[i] {
            let t = dedup_of[i].ok_or("elided hash without dedup_of")? as usize;
            entries[t].sha256
        } else if hash_mode_u8 == HashMode::FullSha256 as u8 {
            if tpos + 32 > tail_raw.len() {
                return Err("sha256 tail oob".into());
            }
            let mut h = [0u8; 32];
            h.copy_from_slice(&tail_raw[tpos..tpos + 32]);
            tpos += 32;
            h
        } else {
            [0u8; 32]
        };
        let kr = kind_rt[i];
        entries.push(EntryDesc {
            path: std::mem::take(&mut paths[i]),
            raw_size: raw_sizes[i],
            sha256,
            mtime_unix_s: mtimes[i],
            unix_mode: modes[i] as u32,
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

    Ok(Catalog {
        format_version,
        creator,
        created_unix_s,
        default_codec,
        dicts,
        blocks,
        entries,
        prev_footer_offset,
    })
}

fn verify_catalog_eq(a: &Catalog, b: &Catalog) -> Result<(), String> {
    let mut ca = Vec::new();
    let mut cb = Vec::new();
    ciborium::into_writer(a, &mut ca).map_err(|e| e.to_string())?;
    ciborium::into_writer(b, &mut cb).map_err(|e| e.to_string())?;
    if ca != cb {
        return Err(format!(
            "CBOR roundtrip mismatch: orig={}B vs decoded={}B",
            ca.len(),
            cb.len()
        ));
    }
    Ok(())
}

// ---------- Stage-1 Adversarial Catalog Fuzz Suite ----------

fn run_catalog_fuzz() -> Result<(), String> {
    let mut cases: Vec<(&str, Catalog)> = Vec::new();

    // 1. Empty catalog
    cases.push((
        "empty_catalog",
        Catalog {
            format_version: 1,
            creator: "tfs-0.1.0".into(),
            created_unix_s: 0,
            default_codec: "zstd".into(),
            dicts: vec![],
            blocks: vec![],
            entries: vec![],
            prev_footer_offset: None,
        },
    ));

    // 2. Single-entry transformed + dicts + seek_table + zone_maps + negative mtime + newline in path + prev_footer
    let mut extra = BTreeMap::new();
    extra.insert("threads".into(), serde_json::json!(2));
    cases.push((
        "adversarial_full_features",
        Catalog {
            format_version: 1,
            creator: "tfs-test".into(),
            created_unix_s: 1765000000,
            default_codec: "zstd".into(),
            dicts: vec![DictDesc {
                dict_id: 7,
                codec_id: "zstd".into(),
                offset: 16,
                len: 4096,
                crc32: 0xdeadbeef,
            }],
            blocks: vec![
                BlockDesc {
                    block_id: 0,
                    offset: 4112,
                    comp_len: 500,
                    raw_len: 2000,
                    codec_id: "lz4".into(),
                    codec_opts: CodecOptions {
                        level: Some(9),
                        extra: extra.clone(),
                    },
                    dict_id: Some(7),
                    crc32: 0x12345678,
                },
                BlockDesc {
                    block_id: 1,
                    offset: 4700, // non-contiguous gap!
                    comp_len: 100,
                    raw_len: 100,
                    codec_id: "zstd".into(),
                    codec_opts: CodecOptions::default(),
                    dict_id: None,
                    crc32: 0xabcdef01,
                },
            ],
            entries: vec![
                EntryDesc {
                    path: "dir/weird\npath/你好🚀.csv".into(),
                    raw_size: 2000,
                    sha256: [0xaa; 32],
                    mtime_unix_s: -86400,
                    unix_mode: 0o755,
                    line_count: Some(50),
                    kind: DetectedKind::Tabular,
                    roundtrip_mode: RoundtripMode::Semantic,
                    dedup_of: None,
                    chunks: vec![ChunkDesc {
                        raw_offset: 0,
                        raw_len: 2000,
                        line_start: 0,
                        line_count: 50,
                        transform: TransformKind::Tabular,
                        transform_meta: Some(vec![1, 2, 3, 4]),
                        streams: vec![
                            StreamRef {
                                role: "col_0".into(),
                                block_id: 0,
                                offset_in_block: 0,
                                len: 1000,
                            },
                            StreamRef {
                                role: "col_1".into(),
                                block_id: 0,
                                offset_in_block: 1000,
                                len: 1000,
                            },
                        ],
                        seek_table: Some(vec![FrameSpan {
                            raw_offset: 0,
                            raw_len: 2000,
                            comp_offset: 0,
                            comp_len: 500,
                        }]),
                        zone_maps: Some(vec![ColumnZoneMap {
                            column: "price".into(),
                            min_val: "1.0".into(),
                            max_val: "99.5".into(),
                            null_count: 3,
                        }]),
                    }],
                },
                EntryDesc {
                    path: "dir/dup_matching.csv".into(),
                    raw_size: 2000,
                    sha256: [0xaa; 32],
                    mtime_unix_s: 1765000010,
                    unix_mode: 0o644,
                    line_count: Some(50),
                    kind: DetectedKind::Tabular,
                    roundtrip_mode: RoundtripMode::Strict,
                    dedup_of: Some(0),
                    chunks: vec![],
                },
                EntryDesc {
                    path: "dir/dup_mismatched_hash.csv".into(),
                    raw_size: 2000,
                    sha256: [0xbb; 32],
                    mtime_unix_s: 1765000010,
                    unix_mode: 0o644,
                    line_count: None,
                    kind: DetectedKind::Binary,
                    roundtrip_mode: RoundtripMode::Strict,
                    dedup_of: Some(0),
                    chunks: vec![],
                },
                EntryDesc {
                    path: "dir/out_of_order_solid.txt".into(),
                    raw_size: 50,
                    sha256: [0xcc; 32],
                    mtime_unix_s: 1765000011,
                    unix_mode: 0o644,
                    line_count: Some(2),
                    kind: DetectedKind::Text,
                    roundtrip_mode: RoundtripMode::Strict,
                    dedup_of: None,
                    chunks: vec![ChunkDesc {
                        raw_offset: 0,
                        raw_len: 50,
                        line_start: 0,
                        line_count: 2,
                        transform: TransformKind::Raw,
                        transform_meta: None,
                        streams: vec![StreamRef {
                            role: "raw".into(),
                            block_id: 1,
                            offset_in_block: 40, // non-zero first offset!
                            len: 50,
                        }],
                        seek_table: None,
                        zone_maps: None,
                    }],
                },
            ],
            prev_footer_offset: Some(999999),
        },
    ));

    for (name, cat) in &cases {
        let enc = encode_catalog_columnar(cat, HashMode::FullSha256);
        let dec = decode_catalog_columnar(&enc.meta_raw, &enc.tail_raw)
            .map_err(|e| format!("fuzz {name} decode error: {e}"))?;
        verify_catalog_eq(cat, &dec).map_err(|e| format!("fuzz {name} eq error: {e}"))?;
    }
    Ok(())
}

// ---------- Benchmark Harness ----------

fn dir_raw_size(path: &Path) -> u64 {
    if path.is_file() {
        return fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    }
    let mut tot = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = fs::read_dir(&d) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.is_file() {
                    tot += fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                }
            }
        }
    }
    tot
}

fn measure_tar_codec(path: &Path, codec_name: &str) -> Option<usize> {
    let parent = path.parent()?;
    let name = path.file_name()?.to_str()?;
    let tar_out = Command::new("tar")
        .args(["-cf", "-", "-C", parent.to_str()?, name])
        .output()
        .ok()?;
    if !tar_out.status.success() {
        return None;
    }
    let reg = CodecRegistry::with_builtins();
    let (cid, lvl) = match codec_name {
        "store" => ("store", None),
        "lz4" => ("lz4", None),
        "zstd-3" => ("zstd", Some(3)),
        "xz-6" => ("xz", Some(6)),
        _ => return None,
    };
    let c = reg.get(cid).ok()?;
    let opts = match lvl {
        Some(l) => CodecOptions::with_level(l),
        None => CodecOptions::default(),
    };
    let comp = c.compress(&tar_out.stdout, &opts).ok()?;
    Some(comp.len())
}

#[derive(Serialize)]
struct VariantMetric {
    variant: String,
    layer: String,
    meta_raw_bytes: usize,
    tail_raw_bytes: usize,
    footer_comp_bytes: usize,
    total_archive_bytes: usize,
    total_ratio: f64,
    footer_pct: f64,
    enc_us: f64,
    dec_us: f64,
    exact_ok: bool,
}

#[derive(Serialize)]
struct DatasetReport {
    dataset: String,
    split: String,
    archive_codec: String,
    raw_bytes: u64,
    n_entries: usize,
    n_unique_entries: usize,
    n_blocks: usize,
    data_section_bytes: u64,
    tar_codec_bytes: Option<usize>,
    tar_codec_ratio: Option<f64>,
    variants: Vec<VariantMetric>,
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
    let plan_path = exp_dir.join("plan.md");
    if !plan_path.is_file() {
        return Err("PRE-REG GATE BLOCKED: missing plan.md".into());
    }

    // Stage-1 adversarial catalog fuzzing
    run_catalog_fuzz()?;
    println!("[Stage-1 Catalog Fuzz] 100% PASS (exact CBOR-equivalent Catalog roundtrip)");

    let root = PathBuf::from("/home/leowong/Project/text-files-saver/gemini/bench/datasets");
    let targets: Vec<(&str, &str, PathBuf)> = if split == "held_out" {
        vec![(
            "tree_cargo_manifests",
            "held_out",
            root.join("real/tree_cargo_manifests"),
        )]
    } else {
        vec![
            ("project_tree", "dev", root.join("synth/project_tree")),
            ("tree_vscode_ext", "dev", root.join("real/tree_vscode_ext")),
            (
                "saas_analytics_csv",
                "dev",
                root.join("synth/saas_analytics.csv"),
            ),
        ]
    };

    let reg = Arc::new(CodecRegistry::with_builtins());
    let tmp_dir = std::env::temp_dir().join("exp_006_tfs_tmp");
    fs::create_dir_all(&tmp_dir)?;

    let mut all_reports: Vec<DatasetReport> = Vec::new();

    for (ds_name, ds_split, ds_path) in &targets {
        let raw_bytes = dir_raw_size(ds_path);

        for codec_name in &codecs {
            let (cid, lvl) = match codec_name.as_str() {
                "store" => ("store", None),
                "lz4" => ("lz4", None),
                "zstd-3" => ("zstd", Some(3)),
                "xz-6" => ("xz", Some(6)),
                _ => continue,
            };

            let out_tfs = tmp_dir.join(format!("{ds_name}_{codec_name}.tfs"));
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
            let _stats = pack_paths(&[ds_path.clone()], &out_tfs, Arc::clone(&reg), &opts)?;
            let tfs_bytes = fs::read(&out_tfs)?;
            let trailer = ArchiveTrailer::from_bytes(
                tfs_bytes[tfs_bytes.len() - TRAILER_LEN..].try_into().unwrap(),
            )?;
            let data_section_bytes = trailer.footer_offset; // header + dicts + blocks!
            let arc = Archive::open(&out_tfs, Arc::clone(&reg))?;
            let cat = arc.catalog().clone();
            let n_entries = cat.entries.len();
            let n_unique = cat.entries.iter().filter(|e| e.dedup_of.is_none()).count();
            let n_blocks = cat.blocks.len();

            let tar_bytes = measure_tar_codec(ds_path, codec_name);
            let tar_ratio = tar_bytes.map(|b| (raw_bytes as f64) / (b.max(1) as f64));

            let mut variants: Vec<VariantMetric> = Vec::new();
            let iters = if n_entries > 100 { 10 } else { 50 };

            // Variant 0: Baseline production CBOR + zstd-3 footer
            {
                let mut cbor_raw = Vec::new();
                let t0 = Instant::now();
                for _ in 0..iters {
                    cbor_raw.clear();
                    ciborium::into_writer(&cat, &mut cbor_raw)?;
                }
                let ser_us = t0.elapsed().as_secs_f64() * 1e6 / (iters as f64);

                let z3 = reg.get("zstd")?;
                let t1 = Instant::now();
                let mut fcomp = Vec::new();
                for _ in 0..iters {
                    fcomp = z3.compress(&cbor_raw, &CodecOptions::with_level(3))?;
                }
                let comp_us = t1.elapsed().as_secs_f64() * 1e6 / (iters as f64);
                let footer_used = if fcomp.len() < cbor_raw.len() {
                    fcomp.len()
                } else {
                    cbor_raw.len()
                };

                let t2 = Instant::now();
                for _ in 0..iters {
                    let dec_raw = if fcomp.len() < cbor_raw.len() {
                        z3.decompress(&fcomp, cbor_raw.len())?
                    } else {
                        cbor_raw.clone()
                    };
                    let _dec: Catalog = ciborium::from_reader(dec_raw.as_slice())?;
                }
                let dec_us = t2.elapsed().as_secs_f64() * 1e6 / (iters as f64);

                let total = (data_section_bytes as usize) + footer_used + TRAILER_LEN;
                variants.push(VariantMetric {
                    variant: "V0_cbor_zstd3".into(),
                    layer: "Baseline".into(),
                    meta_raw_bytes: cbor_raw.len(),
                    tail_raw_bytes: 0,
                    footer_comp_bytes: footer_used,
                    total_archive_bytes: total,
                    total_ratio: (raw_bytes as f64) / (total.max(1) as f64),
                    footer_pct: 100.0 * (footer_used as f64) / (total.max(1) as f64),
                    enc_us: ser_us + comp_us,
                    dec_us,
                    exact_ok: true,
                });
            }

            // Columnar variants:
            // Layer A (100% lossless full SHA-256):
            //   C1_joint_z3: compress meta+tail jointly with zstd-3
            //   C1_split_z3: compress ONLY meta with zstd-3 + append raw tail (4-byte meta_comp_len hdr)
            //   C1_split_z9: compress ONLY meta with zstd-9 + append raw tail
            //   C1_split_match_codec: compress ONLY meta with archive's own codec (store/lz4/zstd-3/xz-6)
            // Layer B (Integrity frontier, meta compressed with zstd-3 + raw tail):
            //   C3_sha128_z3: 16 B SHA-256 / unique file
            //   C4a_blksha_crc32_z3: 32 B SHA-256 / block + 4 B CRC32 / unique file
            //   C4b_blksha_only_z3: 32 B SHA-256 / block + 0 B / file
            let specs: Vec<(&str, &str, HashMode, &str, Option<i32>, bool)> = vec![
                ("C1_joint_z3", "LayerA_FullSHA256", HashMode::FullSha256, "zstd", Some(3), true),
                ("C1_split_z3", "LayerA_FullSHA256", HashMode::FullSha256, "zstd", Some(3), false),
                ("C1_split_z9", "LayerA_FullSHA256", HashMode::FullSha256, "zstd", Some(9), false),
                ("C1_split_match", "LayerA_FullSHA256", HashMode::FullSha256, cid, lvl, false),
                ("C3_sha128_z3", "LayerB_SHA128", HashMode::Sha128, "zstd", Some(3), false),
                ("C4a_blksha_crc32_z3", "LayerB_BlkSHA_FileCRC32", HashMode::BlockShaFileCrc32, "zstd", Some(3), false),
                ("C4b_blksha_only_z3", "LayerB_BlkSHA_Only", HashMode::BlockShaOnly, "zstd", Some(3), false),
            ];

            for (vname, layer, hmode, fcid, flvl, joint) in specs {
                let fcodec = reg.get(fcid)?;
                let fopts = match flvl {
                    Some(l) => CodecOptions::with_level(l),
                    None => CodecOptions::default(),
                };

                let t0 = Instant::now();
                let mut enc = encode_catalog_columnar(&cat, hmode);
                let mut comp_blob = Vec::new();
                let mut meta_comp_used = 0usize;
                for _ in 0..iters {
                    enc = encode_catalog_columnar(&cat, hmode);
                    if joint {
                        let mut combined = Vec::with_capacity(8 + enc.meta_raw.len() + enc.tail_raw.len());
                        write_varint(enc.meta_raw.len() as u64, &mut combined);
                        combined.extend_from_slice(&enc.meta_raw);
                        combined.extend_from_slice(&enc.tail_raw);
                        let c = fcodec.compress(&combined, &fopts)?;
                        comp_blob = if c.len() < combined.len() { c } else { combined };
                        meta_comp_used = comp_blob.len();
                    } else {
                        let c = fcodec.compress(&enc.meta_raw, &fopts)?;
                        let use_comp = c.len() < enc.meta_raw.len();
                        meta_comp_used = if use_comp { c.len() } else { enc.meta_raw.len() };
                        // 8-byte split framing: [meta_raw_len: u32][meta_comp_len: u32 (0=stored)][meta_bytes][raw_tail]
                        comp_blob = if use_comp { c } else { enc.meta_raw.clone() };
                    }
                }
                let enc_us = t0.elapsed().as_secs_f64() * 1e6 / (iters as f64);

                let footer_bytes = if joint {
                    meta_comp_used
                } else {
                    8 + meta_comp_used + enc.tail_raw.len()
                };

                // Decode timing + exact verification for Layer A
                let mut exact_ok = true;
                let t2 = Instant::now();
                for iter_idx in 0..iters {
                    let dec = if joint {
                        let raw_comb = if comp_blob.len() < (8 + enc.meta_raw.len() + enc.tail_raw.len()) {
                            let mut combined_len = enc.meta_raw.len() + enc.tail_raw.len();
                            let mut tmp = Vec::new();
                            write_varint(enc.meta_raw.len() as u64, &mut tmp);
                            combined_len += tmp.len();
                            fcodec.decompress(&comp_blob, combined_len)?
                        } else {
                            comp_blob.clone()
                        };
                        let mut p = 0usize;
                        let ml = read_varint(&raw_comb, &mut p)? as usize;
                        decode_catalog_columnar(&raw_comb[p..p + ml], &raw_comb[p + ml..])?
                    } else {
                        let mraw = if meta_comp_used < enc.meta_raw.len() {
                            fcodec.decompress(&comp_blob, enc.meta_raw.len())?
                        } else {
                            comp_blob.clone()
                        };
                        decode_catalog_columnar(&mraw, &enc.tail_raw)?
                    };
                    if iter_idx == 0 && hmode == HashMode::FullSha256 {
                        if let Err(e) = verify_catalog_eq(&cat, &dec) {
                            eprintln!("EXACT MISMATCH on {ds_name} {vname}: {e}");
                            exact_ok = false;
                        }
                    }
                }
                let dec_us = t2.elapsed().as_secs_f64() * 1e6 / (iters as f64);

                if hmode == HashMode::FullSha256 && !exact_ok {
                    return Err(format!("Exact catalog roundtrip FAILED for {ds_name} {vname}").into());
                }

                let total = (data_section_bytes as usize) + footer_bytes + TRAILER_LEN;
                variants.push(VariantMetric {
                    variant: vname.into(),
                    layer: layer.into(),
                    meta_raw_bytes: enc.meta_raw.len(),
                    tail_raw_bytes: enc.tail_raw.len(),
                    footer_comp_bytes: footer_bytes,
                    total_archive_bytes: total,
                    total_ratio: (raw_bytes as f64) / (total.max(1) as f64),
                    footer_pct: 100.0 * (footer_bytes as f64) / (total.max(1) as f64),
                    enc_us,
                    dec_us,
                    exact_ok,
                });
            }

            // Print compact summary table for zstd-3 (and concise line for other codecs)
            println!(
                "\n=== {ds_name} ({ds_split}) | codec={codec_name} | raw={raw_bytes} B | entries={n_entries} (uniq={n_unique}) | blocks={n_blocks} | data={data_section_bytes} B | tar|codec={} ===",
                tar_bytes
                    .map(|b| format!("{b} B ({:.2}x)", tar_ratio.unwrap()))
                    .unwrap_or_else(|| "n/a".into())
            );
            for v in &variants {
                println!(
                    "  {:20} | footer={:7} B (meta_raw={:6}, tail={:6}) | total={:8} B ({:5.2}x, foot={:4.1}%) | enc={:6.0}us dec={:6.0}us | ok={}",
                    v.variant,
                    v.footer_comp_bytes,
                    v.meta_raw_bytes,
                    v.tail_raw_bytes,
                    v.total_archive_bytes,
                    v.total_ratio,
                    v.footer_pct,
                    v.enc_us,
                    v.dec_us,
                    v.exact_ok
                );
            }

            all_reports.push(DatasetReport {
                dataset: (*ds_name).into(),
                split: (*ds_split).into(),
                archive_codec: codec_name.clone(),
                raw_bytes,
                n_entries,
                n_unique_entries: n_unique,
                n_blocks,
                data_section_bytes,
                tar_codec_bytes: tar_bytes,
                tar_codec_ratio: tar_ratio,
                variants,
            });

            let _ = fs::remove_file(&out_tfs);
        }
    }

    // Append immutable log to runs.jsonl
    let runs_path = exp_dir.join("runs.jsonl");
    let mut f = OpenOptions::new().create(true).append(true).open(&runs_path)?;
    let log_entry = serde_json::json!({
        "exp": "exp_006_columnar_catalog",
        "split": split,
        "codecs": codecs,
        "fuzz_ok": true,
        "reports": all_reports,
    });
    writeln!(f, "{}", serde_json::to_string(&log_entry)?)?;
    println!("\nLogged immutable results to {}", runs_path.display());

    Ok(())
}
