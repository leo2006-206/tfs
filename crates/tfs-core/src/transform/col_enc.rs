use std::collections::HashMap;

use crate::error::{Result, TfsError};

/// Physical per-column encoding tags (all strictly bijective on exact byte slices).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColEncTag {
    Raw = 0,
    Const = 1,
    Rle = 2,
    IntDelta = 3,
    IntRaw = 4,
    FixedDecDelta = 5,
    Dict = 6,
    FrontCode = 7,
}

impl ColEncTag {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Const),
            2 => Ok(Self::Rle),
            3 => Ok(Self::IntDelta),
            4 => Ok(Self::IntRaw),
            5 => Ok(Self::FixedDecDelta),
            6 => Ok(Self::Dict),
            7 => Ok(Self::FrontCode),
            other => Err(TfsError::InvalidFormat(format!(
                "unknown column encoding tag: {other}"
            ))),
        }
    }
}

#[inline]
pub fn write_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
pub fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return Err(TfsError::InvalidFormat("truncated varint".into()));
        }
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            return Err(TfsError::InvalidFormat("varint overflow".into()));
        }
    }
}

#[inline]
pub fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
pub fn zigzag_decode(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
}

/// Strictly bijective canonical base-10 integer parser (`"0"`, or optional `'-'` + `[1-9][0-9]*`).
/// Guarantees `val.to_string().as_bytes() == s`.
#[inline]
pub fn parse_canonical_i64(s: &[u8]) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    if s == b"0" {
        return Some(0);
    }
    let digits = if s[0] == b'-' {
        if s.len() < 2 || s[1] == b'0' {
            return None; // rejects "-", "-0", "-01"
        }
        &s[1..]
    } else {
        if s[0] == b'0' || s[0] == b'+' {
            return None; // rejects "00", "0123", "+5"
        }
        s
    };
    if digits.len() > 19 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    // SAFETY: digits are ASCII
    let text = std::str::from_utf8(s).ok()?;
    text.parse::<i64>().ok()
}

/// Strictly bijective fixed-scale decimal parser (exact `scale` fractional digits, no `-0.00`,
/// no leading zeros on integer part except single `0`, no `+`).
#[inline]
pub fn parse_canonical_fixed_dec(s: &[u8], expected_scale: u8) -> Option<i64> {
    if expected_scale == 0 || expected_scale > 9 || s.len() < (expected_scale as usize) + 2 {
        return None;
    }
    let dot_pos = s.len() - (expected_scale as usize) - 1;
    if s[dot_pos] != b'.' {
        return None;
    }
    let int_part = &s[..dot_pos];
    let frac_part = &s[dot_pos + 1..];
    if frac_part.len() != expected_scale as usize || !frac_part.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let neg = int_part.first() == Some(&b'-');
    let int_digits = if neg { &int_part[1..] } else { int_part };
    if int_digits.is_empty() {
        return None;
    }
    if int_digits.len() > 1 && int_digits[0] == b'0' {
        return None;
    }
    if !int_digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mult = 10i64.checked_pow(expected_scale as u32)?;
    let int_val: i64 = std::str::from_utf8(int_digits).ok()?.parse().ok()?;
    let frac_val: i64 = std::str::from_utf8(frac_part).ok()?.parse().ok()?;
    let mag = int_val.checked_mul(mult)?.checked_add(frac_val)?;
    if neg {
        if mag == 0 {
            return None; // Rejects "-0.00" so formatting is strictly bijective!
        }
        mag.checked_neg()
    } else {
        Some(mag)
    }
}

/// Format scaled `i64` back to exact canonical fixed-scale decimal bytes.
#[inline]
pub fn format_canonical_fixed_dec(v: i64, scale: u8, out: &mut Vec<u8>) {
    let mult = 10i64.pow(scale as u32);
    let abs_u: u64 = if v < 0 {
        out.push(b'-');
        v.unsigned_abs()
    } else {
        v as u64
    };
    let int_part = abs_u / (mult as u64);
    let frac_part = abs_u % (mult as u64);
    use std::io::Write;
    let _ = write!(out, "{int_part}.{:0width$}", frac_part, width = scale as usize);
}

fn detect_fixed_scale(s: &[u8]) -> Option<u8> {
    let dot = memchr::memchr(b'.', s)?;
    let frac_len = s.len().checked_sub(dot + 1)?;
    if frac_len == 0 || frac_len > 9 {
        return None;
    }
    let scale = frac_len as u8;
    parse_canonical_fixed_dec(s, scale)?;
    Some(scale)
}

/// Encode a column of `N` raw byte slices using sample-based BtrBlocks-style encoder selection.
/// Output format is self-describing (`[tag: u8][count: varint][payload...]`).
pub fn encode_column(values: &[&[u8]]) -> Vec<u8> {
    let n = values.len();
    if n == 0 {
        let mut out = Vec::with_capacity(2);
        out.push(ColEncTag::Raw as u8);
        write_varint(0, &mut out);
        return out;
    }

    // 1. Const check (fast O(N) scan with early exit)
    let first = values[0];
    if values.iter().all(|&v| v == first) {
        let mut out = Vec::with_capacity(16 + first.len());
        out.push(ColEncTag::Const as u8);
        write_varint(n as u64, &mut out);
        write_varint(first.len() as u64, &mut out);
        out.extend_from_slice(first);
        return out;
    }

    // Sample up to 1024 evenly spaced items for fast encoding selection
    let sample_n = n.min(1024);
    let step = (n / sample_n).max(1);

    // 2. Canonical integer check (IntDelta vs IntRaw)
    let mut sample_all_int = true;
    for i in (0..n).step_by(step).take(sample_n) {
        if parse_canonical_i64(values[i]).is_none() {
            sample_all_int = false;
            break;
        }
    }
    if sample_all_int {
        if let Some(encoded) = try_encode_ints(values) {
            return encoded;
        }
    }

    // 3. Canonical fixed-scale decimal check (FixedDecDelta)
    if let Some(scale) = detect_fixed_scale(first) {
        let mut sample_all_dec = true;
        for i in (0..n).step_by(step).take(sample_n) {
            if parse_canonical_fixed_dec(values[i], scale).is_none() {
                sample_all_dec = false;
                break;
            }
        }
        if sample_all_dec {
            if let Some(encoded) = try_encode_fixed_dec(values, scale) {
                return encoded;
            }
        }
    }

    // 4. RLE check (when consecutive duplicates collapse runs significantly)
    let mut runs = 1usize;
    for i in 1..n.min(2048) {
        if values[i] != values[i - 1] {
            runs += 1;
        }
    }
    if n >= 32 && runs * 4 < n.min(2048) {
        return encode_rle(values);
    }

    // 5. Dictionary check (low/medium cardinality strings)
    if n >= 16 {
        let mut sample_uniq = HashMap::<&[u8], ()>::new();
        let mut checked = 0usize;
        for i in (0..n).step_by(step).take(sample_n) {
            sample_uniq.insert(values[i], ());
            checked += 1;
        }
        if sample_uniq.len() * 10 <= checked * 4 {
            if let Some(encoded) = try_encode_dict(values) {
                return encoded;
            }
        }
    }

    // 6. Front-coding check (high consecutive shared prefix, e.g. ISO timestamps, sorted paths)
    if n >= 16 {
        let mut total_len = 0usize;
        let mut total_lcp = 0usize;
        let check = n.min(1024);
        for i in 1..check {
            total_len += values[i].len();
            total_lcp += lcp_len(values[i - 1], values[i]);
        }
        if total_len > 0 && total_lcp * 4 >= total_len && total_lcp >= (check - 1) * 3 {
            return encode_frontcode(values);
        }
    }

    // 7. Raw split-stream fallback ([lengths][concatenated_bytes])
    encode_raw_split(values)
}

fn try_encode_ints(values: &[&[u8]]) -> Option<Vec<u8>> {
    let mut nums = Vec::with_capacity(values.len());
    for &v in values {
        nums.push(parse_canonical_i64(v)?);
    }

    // Decide between IntDelta and IntRaw based on encoded varint byte size
    let mut delta_bytes = 0usize;
    let mut raw_bytes = 0usize;
    let mut prev = 0i64;
    for (i, &x) in nums.iter().enumerate() {
        let d = if i == 0 { x } else { x.wrapping_sub(prev) };
        prev = x;
        delta_bytes += varint_len(zigzag_encode(d));
        raw_bytes += varint_len(zigzag_encode(x));
    }

    let use_delta = delta_bytes <= raw_bytes;
    let mut out = Vec::with_capacity(16 + delta_bytes.min(raw_bytes));
    out.push(if use_delta {
        ColEncTag::IntDelta as u8
    } else {
        ColEncTag::IntRaw as u8
    });
    write_varint(nums.len() as u64, &mut out);
    let mut prev = 0i64;
    for (i, &x) in nums.iter().enumerate() {
        let val = if use_delta {
            let d = if i == 0 { x } else { x.wrapping_sub(prev) };
            prev = x;
            d
        } else {
            x
        };
        write_varint(zigzag_encode(val), &mut out);
    }
    Some(out)
}

fn try_encode_fixed_dec(values: &[&[u8]], scale: u8) -> Option<Vec<u8>> {
    let mut nums = Vec::with_capacity(values.len());
    for &v in values {
        nums.push(parse_canonical_fixed_dec(v, scale)?);
    }
    let mut out = Vec::with_capacity(16 + nums.len() * 2);
    out.push(ColEncTag::FixedDecDelta as u8);
    write_varint(nums.len() as u64, &mut out);
    out.push(scale);
    let mut prev = 0i64;
    for (i, &x) in nums.iter().enumerate() {
        let d = if i == 0 { x } else { x.wrapping_sub(prev) };
        prev = x;
        write_varint(zigzag_encode(d), &mut out);
    }
    Some(out)
}

fn encode_rle(values: &[&[u8]]) -> Vec<u8> {
    let mut run_vals: Vec<&[u8]> = Vec::new();
    let mut run_lens: Vec<u64> = Vec::new();
    let mut i = 0;
    while i < values.len() {
        let v = values[i];
        let mut cnt = 1u64;
        while i + (cnt as usize) < values.len() && values[i + (cnt as usize)] == v {
            cnt += 1;
        }
        run_vals.push(v);
        run_lens.push(cnt);
        i += cnt as usize;
    }

    let mut out = Vec::new();
    out.push(ColEncTag::Rle as u8);
    write_varint(values.len() as u64, &mut out);
    write_varint(run_vals.len() as u64, &mut out);
    for &rl in &run_lens {
        write_varint(rl, &mut out);
    }
    for &rv in &run_vals {
        write_varint(rv.len() as u64, &mut out);
    }
    for &rv in &run_vals {
        out.extend_from_slice(rv);
    }
    out
}

fn try_encode_dict(values: &[&[u8]]) -> Option<Vec<u8>> {
    let mut map: HashMap<&[u8], u32> = HashMap::new();
    let mut dict: Vec<&[u8]> = Vec::new();
    let mut ids: Vec<u32> = Vec::with_capacity(values.len());
    let max_dict = (values.len() / 2).clamp(16, 65_535);

    for &v in values {
        if let Some(&id) = map.get(v) {
            ids.push(id);
        } else {
            if dict.len() >= max_dict {
                return None;
            }
            let id = dict.len() as u32;
            map.insert(v, id);
            dict.push(v);
            ids.push(id);
        }
    }

    let mut out = Vec::with_capacity(32 + values.len() * 2);
    out.push(ColEncTag::Dict as u8);
    write_varint(values.len() as u64, &mut out);
    write_varint(dict.len() as u64, &mut out);
    // Split lengths + concatenated bytes for dictionary entries
    for &entry in &dict {
        write_varint(entry.len() as u64, &mut out);
    }
    for &entry in &dict {
        out.extend_from_slice(entry);
    }
    // Fixed-width u8 or u16 IDs compress super well under zstd/xz/lz4
    if dict.len() <= 256 {
        out.push(1); // id_width = 1
        for id in ids {
            out.push(id as u8);
        }
    } else {
        out.push(2); // id_width = 2 (u16 LE)
        for id in ids {
            out.extend_from_slice(&(id as u16).to_le_bytes());
        }
    }
    Some(out)
}

#[inline]
pub fn lcp_len(a: &[u8], b: &[u8]) -> usize {
    let max = a.len().min(b.len());
    let mut i = 0;
    while i < max && a[i] == b[i] {
        i += 1;
    }
    i
}

fn encode_frontcode(values: &[&[u8]]) -> Vec<u8> {
    let mut lcps = Vec::with_capacity(values.len());
    let mut slens = Vec::with_capacity(values.len());
    let mut suffixes = Vec::new();

    for (i, &v) in values.iter().enumerate() {
        let p = if i == 0 { 0 } else { lcp_len(values[i - 1], v) };
        let suf = &v[p..];
        lcps.push(p as u64);
        slens.push(suf.len() as u64);
        suffixes.extend_from_slice(suf);
    }

    let mut out = Vec::with_capacity(16 + values.len() * 2 + suffixes.len());
    out.push(ColEncTag::FrontCode as u8);
    write_varint(values.len() as u64, &mut out);
    for l in lcps {
        write_varint(l, &mut out);
    }
    for l in slens {
        write_varint(l, &mut out);
    }
    out.extend_from_slice(&suffixes);
    out
}

fn encode_raw_split(values: &[&[u8]]) -> Vec<u8> {
    let data_len: usize = values.iter().map(|v| v.len()).sum();
    let mut out = Vec::with_capacity(16 + values.len() + data_len);
    out.push(ColEncTag::Raw as u8);
    write_varint(values.len() as u64, &mut out);
    for &v in values {
        write_varint(v.len() as u64, &mut out);
    }
    for &v in values {
        out.extend_from_slice(v);
    }
    out
}

#[inline]
fn varint_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

/// Decoded column stored as one flat byte buffer + `(start, len)` spans for zero-allocation slicing.
#[derive(Debug, Clone)]
pub struct DecodedColumn {
    pub data: Vec<u8>,
    pub spans: Vec<(u32, u32)>,
}

impl DecodedColumn {
    #[inline]
    pub fn len(&self) -> usize {
        self.spans.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    #[inline]
    pub fn get(&self, idx: usize) -> &[u8] {
        let (s, l) = self.spans[idx];
        &self.data[s as usize..(s + l) as usize]
    }
}

/// Decode a self-describing column stream back to exact byte slices.
pub fn decode_column(buf: &[u8]) -> Result<DecodedColumn> {
    if buf.is_empty() {
        return Err(TfsError::InvalidFormat("empty column buffer".into()));
    }
    let tag = ColEncTag::from_u8(buf[0])?;
    let mut pos = 1usize;
    let n = read_varint(buf, &mut pos)? as usize;

    match tag {
        ColEncTag::Const => {
            let len = read_varint(buf, &mut pos)? as usize;
            if pos + len > buf.len() {
                return Err(TfsError::InvalidFormat("truncated const column".into()));
            }
            let data = buf[pos..pos + len].to_vec();
            let spans = vec![(0u32, len as u32); n];
            Ok(DecodedColumn { data, spans })
        }

        ColEncTag::Raw => {
            let mut lens = Vec::with_capacity(n);
            let mut total = 0usize;
            for _ in 0..n {
                let l = read_varint(buf, &mut pos)? as usize;
                lens.push(l);
                total += l;
            }
            if pos + total > buf.len() {
                return Err(TfsError::InvalidFormat("truncated raw column".into()));
            }
            let data = buf[pos..pos + total].to_vec();
            let mut spans = Vec::with_capacity(n);
            let mut off = 0u32;
            for l in lens {
                spans.push((off, l as u32));
                off += l as u32;
            }
            Ok(DecodedColumn { data, spans })
        }

        ColEncTag::Rle => {
            let n_runs = read_varint(buf, &mut pos)? as usize;
            let mut run_lens = Vec::with_capacity(n_runs);
            for _ in 0..n_runs {
                run_lens.push(read_varint(buf, &mut pos)? as usize);
            }
            let mut val_lens = Vec::with_capacity(n_runs);
            let mut total = 0usize;
            for _ in 0..n_runs {
                let l = read_varint(buf, &mut pos)? as usize;
                val_lens.push(l);
                total += l;
            }
            if pos + total > buf.len() {
                return Err(TfsError::InvalidFormat("truncated rle column".into()));
            }
            let data = buf[pos..pos + total].to_vec();
            let mut spans = Vec::with_capacity(n);
            let mut off = 0u32;
            for (rl, vl) in run_lens.into_iter().zip(val_lens) {
                for _ in 0..rl {
                    spans.push((off, vl as u32));
                }
                off += vl as u32;
            }
            Ok(DecodedColumn { data, spans })
        }

        ColEncTag::IntDelta | ColEncTag::IntRaw => {
            let is_delta = tag == ColEncTag::IntDelta;
            let mut data = Vec::with_capacity(n * 6);
            let mut spans = Vec::with_capacity(n);
            let mut prev = 0i64;
            use std::io::Write;
            for i in 0..n {
                let raw_v = zigzag_decode(read_varint(buf, &mut pos)?);
                let val = if is_delta && i > 0 {
                    prev.wrapping_add(raw_v)
                } else {
                    raw_v
                };
                prev = val;
                let s = data.len() as u32;
                let _ = write!(&mut data, "{val}");
                spans.push((s, data.len() as u32 - s));
            }
            Ok(DecodedColumn { data, spans })
        }

        ColEncTag::FixedDecDelta => {
            if pos >= buf.len() {
                return Err(TfsError::InvalidFormat("truncated decimal scale".into()));
            }
            let scale = buf[pos];
            pos += 1;
            let mut data = Vec::with_capacity(n * 8);
            let mut spans = Vec::with_capacity(n);
            let mut prev = 0i64;
            for i in 0..n {
                let d = zigzag_decode(read_varint(buf, &mut pos)?);
                let val = if i == 0 { d } else { prev.wrapping_add(d) };
                prev = val;
                let s = data.len() as u32;
                format_canonical_fixed_dec(val, scale, &mut data);
                spans.push((s, data.len() as u32 - s));
            }
            Ok(DecodedColumn { data, spans })
        }

        ColEncTag::Dict => {
            let dict_len = read_varint(buf, &mut pos)? as usize;
            let mut d_lens = Vec::with_capacity(dict_len);
            let mut d_total = 0usize;
            for _ in 0..dict_len {
                let l = read_varint(buf, &mut pos)? as usize;
                d_lens.push(l);
                d_total += l;
            }
            if pos + d_total + 1 > buf.len() {
                return Err(TfsError::InvalidFormat("truncated dict table".into()));
            }
            let data = buf[pos..pos + d_total].to_vec();
            pos += d_total;
            let mut dict_spans = Vec::with_capacity(dict_len);
            let mut off = 0u32;
            for l in d_lens {
                dict_spans.push((off, l as u32));
                off += l as u32;
            }

            let id_width = buf[pos];
            pos += 1;
            let mut spans = Vec::with_capacity(n);
            match id_width {
                1 => {
                    if pos + n > buf.len() {
                        return Err(TfsError::InvalidFormat("truncated u8 dict ids".into()));
                    }
                    for &b in &buf[pos..pos + n] {
                        let id = b as usize;
                        if id >= dict_spans.len() {
                            return Err(TfsError::InvalidFormat("dict id out of range".into()));
                        }
                        spans.push(dict_spans[id]);
                    }
                }
                2 => {
                    if pos + n * 2 > buf.len() {
                        return Err(TfsError::InvalidFormat("truncated u16 dict ids".into()));
                    }
                    for chunk in buf[pos..pos + n * 2].chunks_exact(2) {
                        let id = u16::from_le_bytes([chunk[0], chunk[1]]) as usize;
                        if id >= dict_spans.len() {
                            return Err(TfsError::InvalidFormat("dict id out of range".into()));
                        }
                        spans.push(dict_spans[id]);
                    }
                }
                w => {
                    return Err(TfsError::InvalidFormat(format!("invalid dict id width {w}")));
                }
            }
            Ok(DecodedColumn { data, spans })
        }

        ColEncTag::FrontCode => {
            let mut lcps = Vec::with_capacity(n);
            for _ in 0..n {
                lcps.push(read_varint(buf, &mut pos)? as usize);
            }
            let mut slens = Vec::with_capacity(n);
            let mut total_suf = 0usize;
            for _ in 0..n {
                let l = read_varint(buf, &mut pos)? as usize;
                slens.push(l);
                total_suf += l;
            }
            if pos + total_suf > buf.len() {
                return Err(TfsError::InvalidFormat("truncated frontcode suffixes".into()));
            }
            let mut data = Vec::with_capacity(total_suf * 2);
            let mut spans = Vec::with_capacity(n);
            let mut prev_start = 0usize;
            let mut prev_len = 0usize;
            for (lcp, slen) in lcps.into_iter().zip(slens) {
                if lcp > prev_len {
                    return Err(TfsError::InvalidFormat("frontcode lcp exceeds previous value".into()));
                }
                let s = data.len();
                // Copy prefix from previous reconstructed value
                for k in 0..lcp {
                    let b = data[prev_start + k];
                    data.push(b);
                }
                data.extend_from_slice(&buf[pos..pos + slen]);
                pos += slen;
                let total_l = lcp + slen;
                spans.push((s as u32, total_l as u32));
                prev_start = s;
                prev_len = total_l;
            }
            Ok(DecodedColumn { data, spans })
        }
    }
}

/// Sound O(1)/O(dict) substring check over an encoded column without decoding rows.
/// Returns `Ok(false)` ONLY when it is mathematically impossible for `needle` to appear
/// inside any cell of the column; returns `Ok(true)` if a match is possible.
pub fn column_may_contain_bytes(buf: &[u8], needle: &[u8]) -> Result<bool> {
    if needle.is_empty() {
        return Ok(true);
    }
    if buf.is_empty() {
        return Ok(false);
    }
    let tag = ColEncTag::from_u8(buf[0])?;
    let mut pos = 1usize;
    let n = read_varint(buf, &mut pos)? as usize;
    if n == 0 {
        return Ok(false);
    }

    match tag {
        ColEncTag::Const => {
            let len = read_varint(buf, &mut pos)? as usize;
            if pos + len > buf.len() {
                return Ok(true);
            }
            Ok(memchr::memmem::find(&buf[pos..pos + len], needle).is_some())
        }
        ColEncTag::IntDelta | ColEncTag::IntRaw => {
            // Canonical integers only contain ASCII digits and '-'
            if !needle.iter().all(|&b| b.is_ascii_digit() || b == b'-') {
                return Ok(false);
            }
            Ok(true)
        }
        ColEncTag::FixedDecDelta => {
            // Canonical fixed-scale decimals only contain ASCII digits, '-', and '.'
            if !needle
                .iter()
                .all(|&b| b.is_ascii_digit() || b == b'-' || b == b'.')
            {
                return Ok(false);
            }
            Ok(true)
        }
        ColEncTag::Dict => {
            let dict_len = read_varint(buf, &mut pos)? as usize;
            let mut d_total = 0usize;
            for _ in 0..dict_len {
                d_total += read_varint(buf, &mut pos)? as usize;
            }
            if pos + d_total > buf.len() {
                return Ok(true);
            }
            // Note: checking contiguous dict slab is sound (false positive across entry boundary
            // is harmless because full chunk scan still verifies exact line matches; zero false negatives!).
            Ok(memchr::memmem::find(&buf[pos..pos + d_total], needle).is_some())
        }
        ColEncTag::Raw => {
            let mut total = 0usize;
            for _ in 0..n {
                total += read_varint(buf, &mut pos)? as usize;
            }
            if pos + total > buf.len() {
                return Ok(true);
            }
            Ok(memchr::memmem::find(&buf[pos..pos + total], needle).is_some())
        }
        ColEncTag::Rle => {
            let n_runs = read_varint(buf, &mut pos)? as usize;
            for _ in 0..n_runs {
                let _ = read_varint(buf, &mut pos)?;
            }
            let mut total = 0usize;
            for _ in 0..n_runs {
                total += read_varint(buf, &mut pos)? as usize;
            }
            if pos + total > buf.len() {
                return Ok(true);
            }
            Ok(memchr::memmem::find(&buf[pos..pos + total], needle).is_some())
        }
        ColEncTag::FrontCode => {
            // Sound alphabet check: every byte in any reconstructed string MUST appear
            // somewhere in the concatenated suffixes slab. If any byte of `needle` is
            // absent from `suffixes`, a match is mathematically impossible!
            for _ in 0..n {
                let _ = read_varint(buf, &mut pos)?; // lcps
            }
            let mut total_suf = 0usize;
            for _ in 0..n {
                total_suf += read_varint(buf, &mut pos)? as usize; // slens
            }
            if pos + total_suf > buf.len() {
                return Ok(true);
            }
            let suf_slab = &buf[pos..pos + total_suf];
            for &b in needle {
                if memchr::memchr(b, suf_slab).is_none() {
                    return Ok(false);
                }
            }
            Ok(true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_roundtrip(vals: &[&[u8]], expected_tag: Option<ColEncTag>) {
        let enc = encode_column(vals);
        if let Some(tag) = expected_tag {
            assert_eq!(enc[0], tag as u8, "expected tag {:?}", tag);
        }
        let dec = decode_column(&enc).unwrap();
        assert_eq!(dec.len(), vals.len());
        for (i, &v) in vals.iter().enumerate() {
            assert_eq!(dec.get(i), v, "mismatch at index {i}");
        }
    }

    #[test]
    fn test_all_column_encoders() {
        // Const
        assert_roundtrip(&[b"200".as_slice(); 100], Some(ColEncTag::Const));
        // IntDelta
        let ints: Vec<String> = (1000..1200).map(|i| i.to_string()).collect();
        let int_refs: Vec<&[u8]> = ints.iter().map(|s| s.as_bytes()).collect();
        assert_roundtrip(&int_refs, Some(ColEncTag::IntDelta));
        // FixedDecDelta
        let decs: Vec<String> = (0..200).map(|i| format!("{:.2}", 100.0 + (i as f64) * 0.15)).collect();
        let dec_refs: Vec<&[u8]> = decs.iter().map(|s| s.as_bytes()).collect();
        assert_roundtrip(&dec_refs, Some(ColEncTag::FixedDecDelta));
        // Rejects -0.00 and leading zeros!
        assert_roundtrip(&[b"-0.00", b"0.00", b"+1.00", b"00123", b"1.000"], None);
        // Dict
        let cats: Vec<&[u8]> = (0..200).map(|i| [b"us-east-1".as_slice(), b"eu-west-1", b"ap-south-1"][i % 3]).collect();
        assert_roundtrip(&cats, Some(ColEncTag::Dict));
        // FrontCode
        let paths: Vec<String> = (0..100).map(|i| format!("/var/lib/service/module/item_{i:04}.json")).collect();
        let path_refs: Vec<&[u8]> = paths.iter().map(|s| s.as_bytes()).collect();
        assert_roundtrip(&path_refs, Some(ColEncTag::FrontCode));
        // Rle
        let mut rle_vals: Vec<&[u8]> = vec![b"alpha"; 40];
        rle_vals.extend(std::iter::repeat_n(b"beta".as_slice(), 40));
        assert_roundtrip(&rle_vals, Some(ColEncTag::Rle));
    }
}
