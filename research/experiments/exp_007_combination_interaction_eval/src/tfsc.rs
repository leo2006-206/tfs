#![allow(dead_code)]
use std::collections::{BTreeMap, HashMap};
use sha2::{Digest, Sha256};
use tfs_core::codec::{CodecOptions, CodecRegistry};
use tfs_core::container::format::{
    BlockDesc, Catalog, ChunkDesc, ColumnZoneMap, DictDesc, EntryDesc, FrameSpan,
    RoundtripMode, StreamRef, TransformKind,
};
use tfs_core::sniff::DetectedKind;

const TFSC_MAGIC: [u8; 4] = *b"TFSC";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashMode {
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
pub struct EncodedColumnar {
    pub meta_raw: Vec<u8>,
    pub tail_raw: Vec<u8>,
}

pub fn encode_catalog_columnar(cat: &Catalog, hash_mode: HashMode) -> EncodedColumnar {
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

pub fn decode_catalog_columnar(meta_raw: &[u8], tail_raw: &[u8]) -> Result<Catalog, String> {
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

pub fn verify_catalog_eq(a: &Catalog, b: &Catalog) -> Result<(), String> {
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

