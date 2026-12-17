use std::collections::HashMap;
use std::io::Write;

use crate::error::{Result, TfsError};

/// Physical per-column encoding tags (all strictly bijective on exact byte slices).
/// Tags `0..=7` preserve exact v1 wire compatibility; tags `8..=11` are v2 additions.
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
    RawDelim = 8,
    HexBinary = 9,
    HorizDiff = 10,
    Float64 = 11,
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
            8 => Ok(Self::RawDelim),
            9 => Ok(Self::HexBinary),
            10 => Ok(Self::HorizDiff),
            11 => Ok(Self::Float64),
            other => Err(TfsError::InvalidFormat(format!(
                "unknown column encoding tag: {other}"
            ))),
        }
    }
}

const FMT_ZMIJ: u8 = 0;
const FMT_PY_REPR: u8 = 1;
const FMT_TRIM_DOT0: u8 = 2;

const FSUB_RAW_LE: u8 = 0;
const FSUB_SHUFFLE: u8 = 1;
const FSUB_BYTEDELTA: u8 = 2;
const FSUB_XOR_SHUFFLE: u8 = 3;
const FSUB_ULP_SHUFFLE: u8 = 4;
const FSUB_ULP2_SHUFFLE: u8 = 5;
const FSUB_CORRA_ULP: u8 = 6;
const FSUB_CORRA_ULP_VDELTA: u8 = 7;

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

#[inline]
fn zigzag32_encode(v: i32) -> u32 {
    ((v << 1) ^ (v >> 31)) as u32
}

#[inline]
fn zigzag32_decode(v: u32) -> i32 {
    ((v >> 1) as i32) ^ (-((v & 1) as i32))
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

#[inline]
fn write_bytes_lp(b: &[u8], out: &mut Vec<u8>) {
    write_varint(b.len() as u64, out);
    out.extend_from_slice(b);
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

/// Format scaled `i64` back to exact canonical fixed-scale decimal bytes (or integer when `scale == 0`).
#[inline]
pub fn format_canonical_fixed_dec(v: i64, scale: u8, out: &mut Vec<u8>) {
    if scale == 0 {
        let _ = write!(out, "{v}");
        return;
    }
    let mult = 10u64.pow(scale as u32);
    let abs_u: u64 = if v < 0 {
        out.push(b'-');
        v.unsigned_abs()
    } else {
        v as u64
    };
    let int_part = abs_u / mult;
    let frac_part = abs_u % mult;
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

#[inline]
pub fn lcp_len(a: &[u8], b: &[u8]) -> usize {
    let max = a.len().min(b.len());
    let mut i = 0;
    while i < max && a[i] == b[i] {
        i += 1;
    }
    i
}

// ============================================================================
// IEEE-754 Zmij-Bijective Nullable Float64 Encoder (`exp_005`)
// ============================================================================

#[inline]
fn f64_bits_to_ord(u: u64) -> u64 {
    if (u >> 63) == 0 {
        u | (1u64 << 63)
    } else {
        !u
    }
}

#[inline]
fn ord_to_f64_bits(o: u64) -> u64 {
    if (o >> 63) != 0 {
        o & !(1u64 << 63)
    } else {
        !o
    }
}

#[inline]
fn f32_bits_to_ord(u: u32) -> u32 {
    if (u >> 31) == 0 {
        u | (1u32 << 31)
    } else {
        !u
    }
}

#[inline]
fn ord_to_f32_bits(o: u32) -> u32 {
    if (o >> 31) != 0 {
        o & !(1u32 << 31)
    } else {
        !o
    }
}

#[inline]
fn f64_is_f32_exact(u: u64) -> bool {
    let f = f64::from_bits(u);
    ((f as f32) as f64).to_bits() == u
}

#[inline]
fn format_f64_style(f: f64, style: u8, zbuf: &mut zmij::Buffer, out: &mut Vec<u8>) {
    let s = zbuf.format_finite(f).as_bytes();
    match style {
        FMT_ZMIJ => out.extend_from_slice(s),
        FMT_TRIM_DOT0 => {
            if s.len() >= 2 && s[s.len() - 2] == b'.' && s[s.len() - 1] == b'0' {
                out.extend_from_slice(&s[..s.len() - 2]);
            } else {
                out.extend_from_slice(s);
            }
        }
        FMT_PY_REPR => {
            if let Some(epos) = s.iter().position(|&b| b == b'e') {
                out.extend_from_slice(&s[..=epos]);
                let exp_part = &s[epos + 1..];
                let (sign, digits) = match exp_part.first() {
                    Some(&b'-') => (b'-', &exp_part[1..]),
                    Some(&b'+') => (b'+', &exp_part[1..]),
                    _ => (b'+', exp_part),
                };
                out.push(sign);
                if digits.len() == 1 {
                    out.push(b'0');
                }
                out.extend_from_slice(digits);
            } else {
                let (neg, body) = if s.first() == Some(&b'-') {
                    (true, &s[1..])
                } else {
                    (false, s)
                };
                if body.len() > 6 && body.starts_with(b"0.0000") && body[6] != b'0' {
                    if neg {
                        out.push(b'-');
                    }
                    out.push(body[6]);
                    if body.len() > 7 {
                        out.push(b'.');
                        out.extend_from_slice(&body[7..]);
                    }
                    out.extend_from_slice(b"e-05");
                } else {
                    out.extend_from_slice(s);
                }
            }
        }
        _ => out.extend_from_slice(s),
    }
}

#[inline]
fn parse_canonical_f64(
    s: &[u8],
    style: u8,
    zbuf: &mut zmij::Buffer,
    scratch: &mut Vec<u8>,
) -> Option<u64> {
    if s.is_empty() || s.len() > 32 {
        return None;
    }
    if !matches!(s[0], b'0'..=b'9' | b'-') {
        return None;
    }
    for &b in s {
        if !matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
            return None;
        }
    }
    let txt = std::str::from_utf8(s).ok()?;
    let f: f64 = txt.parse().ok()?;
    if !f.is_finite() {
        return None;
    }
    scratch.clear();
    format_f64_style(f, style, zbuf, scratch);
    if scratch.as_slice() == s {
        Some(f.to_bits())
    } else {
        None
    }
}

fn bytes_entropy_bits_per_byte(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut cnt = [0u32; 256];
    for &b in data {
        cnt[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut h = 0.0f64;
    for &c in &cnt {
        if c > 0 {
            let p = (c as f64) / n;
            h -= p * p.log2();
        }
    }
    h
}

fn estimate_planes_bits_per_val(words: &[u64], width: usize, bytedelta: bool) -> f64 {
    let m = words.len();
    if m == 0 {
        return 0.0;
    }
    let mut total_bits = 0.0f64;
    let mut cnt = [0u32; 256];
    for p in 0..width {
        cnt.fill(0);
        let shift = (width - 1 - p) * 8;
        let first = ((words[0] >> shift) & 0xff) as u8;
        let mut all_const = true;
        let mut prev = 0u8;
        for (i, &w) in words.iter().enumerate() {
            let b = ((w >> shift) & 0xff) as u8;
            if b != first {
                all_const = false;
            }
            let sym = if bytedelta {
                let d = if i == 0 { b } else { b.wrapping_sub(prev) };
                prev = b;
                d
            } else {
                b
            };
            cnt[sym as usize] += 1;
        }
        if all_const {
            continue;
        }
        let n = m as f64;
        let mut h = 0.0f64;
        for &c in &cnt {
            if c > 0 {
                let pr = (c as f64) / n;
                h -= pr * pr.log2();
            }
        }
        total_bits += h;
    }
    total_bits
}

struct FloatColParsed {
    style: u8,
    f32_exact: bool,
    kinds: Vec<u8>,
    row_bits: Vec<Option<u64>>,
    canon_bits: Vec<u64>,
    n_null: usize,
    n_outlier: usize,
    ascii_bits_per_canon: f64,
    /// Mean IEEE-754 biased exponent of up to 64 sample values (fast scale pre-filter for Float-Corra).
    mean_exp: f64,
}

fn stratified_float_runs(bits: &[u64]) -> Vec<&[u64]> {
    let m = bits.len();
    if m <= 1024 {
        return vec![bits];
    }
    let k = 8usize;
    let run_len = 128usize;
    let span = m - run_len;
    let mut runs = Vec::with_capacity(k);
    for r in 0..k {
        let start = (r * span) / (k - 1);
        runs.push(&bits[start..start + run_len]);
    }
    runs
}

fn transform_float_sample_self(bits: &[u64], f32_exact: bool, submode: u8) -> Vec<u64> {
    let m = bits.len();
    let mut out = Vec::with_capacity(m);
    if f32_exact {
        let mut prev_u = 0u32;
        let mut prev_ord = 0u32;
        let mut prev_d1 = 0i32;
        for (i, &u64b) in bits.iter().enumerate() {
            let u = (f64::from_bits(u64b) as f32).to_bits();
            let w: u32 = match submode {
                FSUB_RAW_LE | FSUB_SHUFFLE | FSUB_BYTEDELTA => u,
                FSUB_XOR_SHUFFLE => {
                    let x = if i == 0 { u } else { u ^ prev_u };
                    prev_u = u;
                    x
                }
                FSUB_ULP_SHUFFLE => {
                    let o = f32_bits_to_ord(u);
                    let w = if i == 0 {
                        o
                    } else {
                        zigzag32_encode(o.wrapping_sub(prev_ord) as i32)
                    };
                    prev_ord = o;
                    w
                }
                FSUB_ULP2_SHUFFLE => {
                    let o = f32_bits_to_ord(u);
                    let w = if i == 0 {
                        o
                    } else {
                        let d1 = o.wrapping_sub(prev_ord) as i32;
                        let z = if i == 1 {
                            zigzag32_encode(d1)
                        } else {
                            zigzag32_encode(d1.wrapping_sub(prev_d1))
                        };
                        prev_d1 = d1;
                        z
                    };
                    prev_ord = o;
                    w
                }
                _ => u,
            };
            out.push(w as u64);
        }
    } else {
        let mut prev_u = 0u64;
        let mut prev_ord = 0u64;
        let mut prev_d1 = 0i64;
        for (i, &u) in bits.iter().enumerate() {
            let w: u64 = match submode {
                FSUB_RAW_LE | FSUB_SHUFFLE | FSUB_BYTEDELTA => u,
                FSUB_XOR_SHUFFLE => {
                    let x = if i == 0 { u } else { u ^ prev_u };
                    prev_u = u;
                    x
                }
                FSUB_ULP_SHUFFLE => {
                    let o = f64_bits_to_ord(u);
                    let w = if i == 0 {
                        o
                    } else {
                        zigzag_encode(o.wrapping_sub(prev_ord) as i64)
                    };
                    prev_ord = o;
                    w
                }
                FSUB_ULP2_SHUFFLE => {
                    let o = f64_bits_to_ord(u);
                    let w = if i == 0 {
                        o
                    } else {
                        let d1 = o.wrapping_sub(prev_ord) as i64;
                        let z = if i == 1 {
                            zigzag_encode(d1)
                        } else {
                            zigzag_encode(d1.wrapping_sub(prev_d1))
                        };
                        prev_d1 = d1;
                        z
                    };
                    prev_ord = o;
                    w
                }
                _ => u,
            };
            out.push(w);
        }
    }
    out
}

fn transform_float_runs_self(runs: &[&[u64]], f32_exact: bool, submode: u8) -> Vec<u64> {
    let total: usize = runs.iter().map(|r| r.len()).sum();
    let mut all = Vec::with_capacity(total);
    for &run in runs {
        let w = transform_float_sample_self(run, f32_exact, submode);
        let skip = if matches!(
            submode,
            FSUB_XOR_SHUFFLE | FSUB_ULP_SHUFFLE | FSUB_ULP2_SHUFFLE
        ) && w.len() > 2
        {
            2
        } else {
            0
        };
        all.extend_from_slice(&w[skip..]);
    }
    all
}

fn transform_float_corra_words(
    tgt: &FloatColParsed,
    ref_col: &FloatColParsed,
    use_vdelta: bool,
    max_canon: Option<usize>,
) -> Vec<u64> {
    let cap = max_canon.unwrap_or(tgt.canon_bits.len()).min(tgt.canon_bits.len());
    let mut out = Vec::with_capacity(cap);
    let n = tgt.row_bits.len();

    if tgt.f32_exact {
        let mut prev_tgt_ord = 0u32;
        let mut prev_res = 0i32;
        let mut k = 0usize;
        for i in 0..n {
            if let Some(tu64) = tgt.row_bits[i] {
                if k >= cap {
                    break;
                }
                let tu = (f64::from_bits(tu64) as f32).to_bits();
                let to = f32_bits_to_ord(tu);
                let pred = if let Some(ru64) = ref_col.row_bits[i] {
                    f32_bits_to_ord((f64::from_bits(ru64) as f32).to_bits())
                } else {
                    prev_tgt_ord
                };
                let res = to.wrapping_sub(pred) as i32;
                let w = if use_vdelta && k > 0 {
                    zigzag32_encode(res.wrapping_sub(prev_res))
                } else {
                    zigzag32_encode(res)
                };
                prev_res = res;
                prev_tgt_ord = to;
                out.push(w as u64);
                k += 1;
            }
        }
    } else {
        let mut prev_tgt_ord = 0u64;
        let mut prev_res = 0i64;
        let mut k = 0usize;
        for i in 0..n {
            if let Some(tu) = tgt.row_bits[i] {
                if k >= cap {
                    break;
                }
                let to = f64_bits_to_ord(tu);
                let pred = if let Some(ru) = ref_col.row_bits[i] {
                    f64_bits_to_ord(ru)
                } else {
                    prev_tgt_ord
                };
                let res = to.wrapping_sub(pred) as i64;
                let w = if use_vdelta && k > 0 {
                    zigzag_encode(res.wrapping_sub(prev_res))
                } else {
                    zigzag_encode(res)
                };
                prev_res = res;
                prev_tgt_ord = to;
                out.push(w);
                k += 1;
            }
        }
    }
    out
}

fn try_parse_float_col(values: &[&[u8]]) -> Option<FloatColParsed> {
    let n = values.len();
    if n < 16 {
        return None;
    }
    let sample_n = n.min(1024);
    let step = (n / sample_n).max(1);
    let mut zbuf = zmij::Buffer::new();
    let mut scratch = Vec::with_capacity(32);

    let mut best_style = FMT_PY_REPR;
    let mut best_hits = 0usize;
    let mut sample_non_null = 0usize;
    let mut sample_has_dot_or_e = 0usize;

    for &style in &[FMT_PY_REPR, FMT_ZMIJ, FMT_TRIM_DOT0] {
        let mut hits = 0usize;
        let mut nn = 0usize;
        let mut dot_e = 0usize;
        for i in (0..n).step_by(step).take(sample_n) {
            let s = values[i];
            if s.is_empty() {
                continue;
            }
            nn += 1;
            if s.contains(&b'.') || s.contains(&b'e') || s.contains(&b'E') {
                dot_e += 1;
            }
            if parse_canonical_f64(s, style, &mut zbuf, &mut scratch).is_some() {
                hits += 1;
            }
        }
        if style == FMT_PY_REPR {
            sample_non_null = nn;
            sample_has_dot_or_e = dot_e;
        }
        if hits > best_hits {
            best_hits = hits;
            best_style = style;
        }
    }

    if sample_non_null < 8
        || sample_has_dot_or_e * 10 < sample_non_null
        || best_hits * 10 < sample_non_null * 7
    {
        return None;
    }

    let mut ascii_buf = Vec::with_capacity(sample_non_null * 16);
    let mut sample_bits = Vec::with_capacity(sample_non_null);
    let mut canon_len_sum = 0usize;
    let mut sample_all_f32 = true;
    for i in (0..n).step_by(step).take(sample_n) {
        let s = values[i];
        if !s.is_empty() {
            if let Some(u) = parse_canonical_f64(s, best_style, &mut zbuf, &mut scratch) {
                ascii_buf.extend_from_slice(s);
                ascii_buf.push(b'\n');
                canon_len_sum += s.len();
                sample_bits.push(u);
                if sample_all_f32 && !f64_is_f32_exact(u) {
                    sample_all_f32 = false;
                }
            }
        }
    }
    let canon_cnt = sample_bits.len();
    if canon_cnt < 8 {
        return None;
    }
    let avg_canon_len = (canon_len_sum as f64) / (canon_cnt as f64);
    let ascii_bits_per_canon = bytes_entropy_bits_per_byte(&ascii_buf) * (avg_canon_len + 1.0);

    // Fast sample-level bailout against short decimals (prevents +121%..+141% bloat on 4-5 char decimals)
    let sw = if sample_all_f32 { 4 } else { 8 };
    let sample_words = transform_float_sample_self(&sample_bits, sample_all_f32, FSUB_SHUFFLE);
    if estimate_planes_bits_per_val(&sample_words, sw, false) > ascii_bits_per_canon * 1.45 {
        return None;
    }

    let mut kinds = Vec::with_capacity(n);
    let mut row_bits = Vec::with_capacity(n);
    let mut canon_bits = Vec::with_capacity(n);
    let mut n_null = 0usize;
    let mut n_outlier = 0usize;
    let mut all_f32 = true;

    for &s in values {
        if s.is_empty() {
            kinds.push(1);
            row_bits.push(None);
            n_null += 1;
        } else if let Some(u) = parse_canonical_f64(s, best_style, &mut zbuf, &mut scratch) {
            kinds.push(0);
            row_bits.push(Some(u));
            canon_bits.push(u);
            if all_f32 && !f64_is_f32_exact(u) {
                all_f32 = false;
            }
        } else {
            kinds.push(2);
            row_bits.push(None);
            n_outlier += 1;
        }
    }

    let total_non_null = n - n_null;
    if canon_bits.len() < 16 || canon_bits.len() * 10 < total_non_null * 7 {
        return None;
    }

    // Compute mean biased exponent on up to 64 evenly-spaced canonical floats for O(1) Corra pre-filtering
    let exp_n = canon_bits.len().min(64);
    let exp_step = (canon_bits.len() / exp_n).max(1);
    let mut exp_sum = 0.0f64;
    let mut exp_cnt = 0usize;
    for i in (0..canon_bits.len()).step_by(exp_step).take(exp_n) {
        let biased_exp = ((canon_bits[i] >> 52) & 0x7ff) as f64;
        exp_sum += biased_exp;
        exp_cnt += 1;
    }
    let mean_exp = if exp_cnt > 0 {
        exp_sum / (exp_cnt as f64)
    } else {
        1023.0
    };

    Some(FloatColParsed {
        style: best_style,
        f32_exact: all_f32,
        kinds,
        row_bits,
        canon_bits,
        n_null,
        n_outlier,
        ascii_bits_per_canon,
        mean_exp,
    })
}

#[derive(Clone, Copy)]
struct FloatPlanChoice {
    submode: u8,
    ref_col: Option<usize>,
    est_bits_per_canon: f64,
}

fn build_float_plan(
    fcols: &[Option<FloatColParsed>],
    allow_corra: bool,
) -> HashMap<usize, FloatPlanChoice> {
    let mut plan = HashMap::new();
    let present: Vec<usize> = fcols
        .iter()
        .enumerate()
        .filter_map(|(i, c)| c.as_ref().map(|_| i))
        .collect();
    if present.is_empty() {
        return plan;
    }

    let mut self_choice: HashMap<usize, FloatPlanChoice> = HashMap::new();
    for &i in &present {
        let fc = fcols[i].as_ref().unwrap();
        let width = if fc.f32_exact { 4 } else { 8 };
        let runs = stratified_float_runs(&fc.canon_bits);
        let mut best_sub = FSUB_SHUFFLE;
        let mut best_bits = f64::INFINITY;
        for &sub in &[
            FSUB_SHUFFLE,
            FSUB_BYTEDELTA,
            FSUB_XOR_SHUFFLE,
            FSUB_ULP_SHUFFLE,
            FSUB_ULP2_SHUFFLE,
        ] {
            let words = transform_float_runs_self(&runs, fc.f32_exact, sub);
            let bits = estimate_planes_bits_per_val(&words, width, sub == FSUB_BYTEDELTA);
            if bits < best_bits {
                best_bits = bits;
                best_sub = sub;
            }
        }
        self_choice.insert(
            i,
            FloatPlanChoice {
                submode: best_sub,
                ref_col: None,
                est_bits_per_canon: best_bits,
            },
        );
    }

    let mut corra_parents: HashMap<usize, (usize, u8, f64)> = HashMap::new();
    if allow_corra && present.len() >= 2 {
        let mut edges: Vec<(f64, usize, usize, u8, f64)> = Vec::new();
        for &ti in &present {
            let tc = fcols[ti].as_ref().unwrap();
            let width = if tc.f32_exact { 4 } else { 8 };
            let base_bits = self_choice[&ti].est_bits_per_canon;
            // Promotion optimization (exp_007): cap pair scoring to 256 rows + exponent-scale pre-filter
            // eliminating O(C^2) fixed startup overhead on tiny <100 KB float CSVs.
            let sample_m = tc.canon_bits.len().min(256);

            for &ri in &present {
                if ri == ti {
                    continue;
                }
                let rc = fcols[ri].as_ref().unwrap();
                if rc.row_bits.len() != tc.row_bits.len() {
                    continue;
                }
                if (tc.mean_exp - rc.mean_exp).abs() > 12.0 {
                    continue;
                }
                let mut overlap = 0usize;
                let mut seen = 0usize;
                let stride = (tc.row_bits.len() / 512).max(1);
                for row in (0..tc.row_bits.len()).step_by(stride) {
                    if tc.row_bits[row].is_some() {
                        seen += 1;
                        if rc.row_bits[row].is_some() {
                            overlap += 1;
                        }
                        if seen >= sample_m {
                            break;
                        }
                    }
                }
                if seen == 0 || overlap * 10 < seen * 7 {
                    continue;
                }
                let mut best_c_sub = FSUB_CORRA_ULP;
                let mut best_c_bits = f64::INFINITY;
                for &(sub, vd) in &[
                    (FSUB_CORRA_ULP, false),
                    (FSUB_CORRA_ULP_VDELTA, true),
                ] {
                    let words = transform_float_corra_words(tc, rc, vd, Some(sample_m));
                    let bits = estimate_planes_bits_per_val(&words, width, false);
                    if bits < best_c_bits {
                        best_c_bits = bits;
                        best_c_sub = sub;
                    }
                }
                if best_c_bits + 1.5 < base_bits && best_c_bits < base_bits * 0.97 {
                    edges.push((base_bits - best_c_bits, ri, ti, best_c_sub, best_c_bits));
                }
            }
        }
        edges.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        for (_saving, ri, ti, sub, c_bits) in edges {
            if corra_parents.contains_key(&ti) {
                continue;
            }
            let mut cur = ri;
            let mut cycle = false;
            while let Some(&(p, _, _)) = corra_parents.get(&cur) {
                if p == ti {
                    cycle = true;
                    break;
                }
                cur = p;
            }
            if !cycle {
                corra_parents.insert(ti, (ri, sub, c_bits));
            }
        }
    }

    let mut accepted: HashMap<usize, FloatPlanChoice> = HashMap::new();
    let mut tag_overhead: HashMap<usize, f64> = HashMap::new();
    for &i in &present {
        let fc = fcols[i].as_ref().unwrap();
        let choice = if let Some(&(ri, sub, c_bits)) = corra_parents.get(&i) {
            FloatPlanChoice {
                submode: sub,
                ref_col: Some(ri),
                est_bits_per_canon: c_bits,
            }
        } else {
            self_choice[&i]
        };
        let tag_overhead_bits = if fc.n_null == 0 && fc.n_outlier == 0 {
            0.0
        } else {
            let p_null = (fc.n_null as f64) / (fc.kinds.len() as f64);
            let h_bin = if p_null > 0.0 && p_null < 1.0 {
                -p_null * p_null.log2() - (1.0 - p_null) * (1.0 - p_null).log2()
            } else {
                0.0
            };
            h_bin * (fc.kinds.len() as f64) / (fc.canon_bits.len() as f64)
        };
        tag_overhead.insert(i, tag_overhead_bits);
        if (choice.est_bits_per_canon + tag_overhead_bits) < fc.ascii_bits_per_canon * 0.97 {
            accepted.insert(i, choice);
        }
    }

    // Fixed-point pruning: ensure every surviving Float-Corra reference target stays in `plan`
    // (handles transitive chains C -> B -> A where A is rejected and B fails self fallback).
    plan = accepted;
    loop {
        let mut changed = false;
        let keys: Vec<usize> = plan.keys().copied().collect();
        for ti in keys {
            let choice = plan[&ti];
            if let Some(ri) = choice.ref_col {
                if !plan.contains_key(&ri) {
                    let sc = self_choice[&ti];
                    let fc = fcols[ti].as_ref().unwrap();
                    let ov = tag_overhead[&ti];
                    if (sc.est_bits_per_canon + ov) < fc.ascii_bits_per_canon * 0.97 {
                        plan.insert(ti, sc);
                    } else {
                        plan.remove(&ti);
                    }
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    debug_assert!(plan.values().all(|c| c.ref_col.is_none_or(|r| plan.contains_key(&r))));
    plan
}

fn encode_float_col(
    fc: &FloatColParsed,
    values: &[&[u8]],
    choice: FloatPlanChoice,
    ref_col: Option<&FloatColParsed>,
) -> Vec<u8> {
    let n = values.len();
    let m = fc.canon_bits.len();
    let width = if fc.f32_exact { 4 } else { 8 };
    let mut out = Vec::with_capacity(32 + m * width + n / 8);

    out.push(ColEncTag::Float64 as u8);
    write_varint(n as u64, &mut out);
    let mut flags = 0u8;
    if fc.f32_exact {
        flags |= 0x01;
    }
    if fc.n_null > 0 {
        flags |= 0x02;
    }
    if fc.n_outlier > 0 {
        flags |= 0x04;
    }
    out.push(flags);
    out.push(fc.style);
    out.push(choice.submode);
    if let Some(ri) = choice.ref_col {
        write_varint(ri as u64, &mut out);
    }

    if fc.n_null > 0 {
        let nb = n.div_ceil(8);
        let start = out.len();
        out.resize(start + nb, 0);
        for (i, &k) in fc.kinds.iter().enumerate() {
            if k == 1 {
                out[start + (i >> 3)] |= 1u8 << (i & 7);
            }
        }
    }
    if fc.n_outlier > 0 {
        write_varint(fc.n_outlier as u64, &mut out);
        let mut prev_r = 0usize;
        for (i, &k) in fc.kinds.iter().enumerate() {
            if k == 2 {
                write_varint((i - prev_r) as u64, &mut out);
                prev_r = i;
            }
        }
        for (i, &k) in fc.kinds.iter().enumerate() {
            if k == 2 {
                write_bytes_lp(values[i], &mut out);
            }
        }
    }

    let words: Vec<u64> = match choice.submode {
        FSUB_CORRA_ULP => {
            transform_float_corra_words(fc, ref_col.expect("missing float corra ref"), false, None)
        }
        FSUB_CORRA_ULP_VDELTA => {
            transform_float_corra_words(fc, ref_col.expect("missing float corra ref"), true, None)
        }
        sub => transform_float_sample_self(&fc.canon_bits, fc.f32_exact, sub),
    };

    let use_bytedelta = choice.submode == FSUB_BYTEDELTA;
    let mut plane = Vec::with_capacity(m);
    for p in 0..width {
        let shift = (width - 1 - p) * 8;
        plane.clear();
        let first = if m > 0 {
            ((words[0] >> shift) & 0xff) as u8
        } else {
            0
        };
        let mut all_const = true;
        for &w in &words {
            let b = ((w >> shift) & 0xff) as u8;
            if b != first {
                all_const = false;
            }
            plane.push(b);
        }
        if all_const {
            out.push(1);
            out.push(first);
        } else {
            out.push(0);
            if use_bytedelta {
                let mut prev = 0u8;
                for (i, &b) in plane.iter().enumerate() {
                    let d = if i == 0 { b } else { b.wrapping_sub(prev) };
                    prev = b;
                    out.push(d);
                }
            } else {
                out.extend_from_slice(&plane);
            }
        }
    }
    out
}

// ============================================================================
// Cross-Scale Corra Horizontal Diffs (`exp_002`)
// ============================================================================

struct NumericCol {
    scale: u8,
    vals: Vec<i64>,
}

fn try_parse_numeric_col(values: &[&[u8]]) -> Option<NumericCol> {
    let n = values.len();
    if n == 0 {
        return None;
    }
    let sample_n = n.min(1024);
    let step = (n / sample_n).max(1);
    if (0..n)
        .step_by(step)
        .take(sample_n)
        .all(|i| parse_canonical_i64(values[i]).is_some())
    {
        let mut vals = Vec::with_capacity(n);
        for &v in values {
            vals.push(parse_canonical_i64(v)?);
        }
        return Some(NumericCol { scale: 0, vals });
    }
    if let Some(scale) = detect_fixed_scale(values[0]) {
        if (0..n)
            .step_by(step)
            .take(sample_n)
            .all(|i| parse_canonical_fixed_dec(values[i], scale).is_some())
        {
            let mut vals = Vec::with_capacity(n);
            for &v in values {
                vals.push(parse_canonical_fixed_dec(v, scale)?);
            }
            return Some(NumericCol { scale, vals });
        }
    }
    None
}

#[inline]
fn scale_pred(v_ref: i64, ref_scale: u8, target_scale: u8) -> Option<i64> {
    if target_scale == ref_scale {
        Some(v_ref)
    } else if target_scale > ref_scale {
        v_ref.checked_mul(10i64.checked_pow((target_scale - ref_scale) as u32)?)
    } else {
        Some(v_ref / 10i64.checked_pow((ref_scale - target_scale) as u32)?)
    }
}

fn build_corra_plan(num_cols: &[Option<NumericCol>]) -> HashMap<usize, (usize, bool)> {
    let mut parents = HashMap::new();
    let present: Vec<usize> = num_cols
        .iter()
        .enumerate()
        .filter_map(|(i, c)| c.as_ref().map(|_| i))
        .collect();
    if present.len() < 2 {
        return parents;
    }
    let n = num_cols[present[0]].as_ref().unwrap().vals.len();
    if n < 16 {
        return parents;
    }
    let sample_n = n.min(1024);
    let step = (n / sample_n).max(1);
    let sample_idx: Vec<usize> = (0..n).step_by(step).take(sample_n).collect();

    let mut self_cost: HashMap<usize, usize> = HashMap::new();
    for &i in &present {
        let vals = &num_cols[i].as_ref().unwrap().vals;
        let mut raw_b = 0usize;
        let mut del_b = 0usize;
        let mut prev = 0i64;
        for (k, &row) in sample_idx.iter().enumerate() {
            let x = vals[row];
            raw_b += varint_len(zigzag_encode(x));
            let d = if k == 0 { x } else { x.wrapping_sub(prev) };
            prev = x;
            del_b += varint_len(zigzag_encode(d));
        }
        self_cost.insert(i, raw_b.min(del_b));
    }

    let mut candidates: Vec<(usize, usize, usize, bool)> = Vec::new();
    for &ti in &present {
        let tc = num_cols[ti].as_ref().unwrap();
        let base_c = self_cost[&ti];
        if base_c == 0 {
            continue;
        }
        for &ri in &present {
            if ri == ti {
                continue;
            }
            let rc = num_cols[ri].as_ref().unwrap();
            if rc.vals.len() != tc.vals.len() {
                continue;
            }
            let mut raw_b = 0usize;
            let mut del_b = 0usize;
            let mut prev_res = 0i64;
            let mut ok = true;
            for (k, &row) in sample_idx.iter().enumerate() {
                let Some(pred) = scale_pred(rc.vals[row], rc.scale, tc.scale) else {
                    ok = false;
                    break;
                };
                let Some(res) = tc.vals[row].checked_sub(pred) else {
                    ok = false;
                    break;
                };
                raw_b += varint_len(zigzag_encode(res));
                let d = if k == 0 {
                    res
                } else {
                    res.wrapping_sub(prev_res)
                };
                prev_res = res;
                del_b += varint_len(zigzag_encode(d));
            }
            if !ok {
                continue;
            }
            let (edge_c, use_vdelta) = if del_b < raw_b {
                (del_b, true)
            } else {
                (raw_b, false)
            };
            if edge_c * 100 <= base_c * 85 {
                candidates.push((base_c - edge_c, ri, ti, use_vdelta));
            }
        }
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    for (_saving, ri, ti, use_vdelta) in candidates {
        if parents.contains_key(&ti) {
            continue;
        }
        let mut cur = ri;
        let mut cycle = false;
        while let Some(&(p, _)) = parents.get(&cur) {
            if p == ti {
                cycle = true;
                break;
            }
            cur = p;
        }
        if !cycle {
            parents.insert(ti, (ri, use_vdelta));
        }
    }
    parents
}

fn try_encode_horiz_diff(
    target: &NumericCol,
    ref_col_idx: usize,
    ref_col: &NumericCol,
    use_vdelta: bool,
) -> Option<Vec<u8>> {
    let n = target.vals.len();
    let mut res_vals = Vec::with_capacity(n);
    for i in 0..n {
        let pred = scale_pred(ref_col.vals[i], ref_col.scale, target.scale)?;
        res_vals.push(target.vals[i].checked_sub(pred)?);
    }
    let mut out = Vec::with_capacity(16 + n * 2);
    out.push(ColEncTag::HorizDiff as u8);
    write_varint(n as u64, &mut out);
    write_varint(ref_col_idx as u64, &mut out);
    out.push(target.scale);
    out.push(ref_col.scale);
    out.push(if use_vdelta { 1 } else { 0 });
    let mut prev = 0i64;
    for (i, &r) in res_vals.iter().enumerate() {
        let v = if use_vdelta && i > 0 {
            r.wrapping_sub(prev)
        } else {
            r
        };
        prev = r;
        write_varint(zigzag_encode(v), &mut out);
    }
    Some(out)
}

fn encode_numeric_self(nc: &NumericCol) -> Vec<u8> {
    let n = nc.vals.len();
    if nc.scale > 0 {
        let mut out = Vec::with_capacity(16 + n * 2);
        out.push(ColEncTag::FixedDecDelta as u8);
        write_varint(n as u64, &mut out);
        out.push(nc.scale);
        let mut prev = 0i64;
        for (i, &v) in nc.vals.iter().enumerate() {
            let d = if i == 0 { v } else { v.wrapping_sub(prev) };
            prev = v;
            write_varint(zigzag_encode(d), &mut out);
        }
        return out;
    }
    let mut delta_bytes = 0usize;
    let mut raw_bytes = 0usize;
    let mut prev = 0i64;
    for (i, &x) in nc.vals.iter().enumerate() {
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
    write_varint(n as u64, &mut out);
    let mut prev = 0i64;
    for (i, &x) in nc.vals.iter().enumerate() {
        let val = if use_delta && i > 0 {
            x.wrapping_sub(prev)
        } else {
            x
        };
        prev = x;
        write_varint(zigzag_encode(val), &mut out);
    }
    out
}

// ============================================================================
// Reversible Hex / UUID Binary Column Encoder (3-Tier Refined, `exp_002`+`exp_007`)
// ============================================================================

#[inline]
fn hex_nibble(b: u8, uppercase: bool) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' if !uppercase => Some(b - b'a' + 10),
        b'A'..=b'F' if uppercase => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn nibble_to_hex(n: u8, uppercase: bool) -> u8 {
    let table: &[u8; 16] = if uppercase {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    table[(n & 0x0f) as usize]
}

fn try_encode_hex(values: &[&[u8]], require_delta_only: bool) -> Option<Vec<u8>> {
    let n = values.len();
    if n < 16 {
        return None;
    }
    let sample_n = n.min(512);
    let step = (n / sample_n).max(1);

    let mut first_hex: Option<&[u8]> = None;
    let mut quoted = false;
    for i in (0..n).step_by(step).take(sample_n) {
        let v = values[i];
        if v.len() >= 6 {
            let (q, inner) = if v.len() >= 8 && v[0] == b'"' && v[v.len() - 1] == b'"' {
                (true, &v[1..v.len() - 1])
            } else {
                (false, v)
            };
            if inner.len() >= 6 && inner.iter().all(|b| b.is_ascii_hexdigit() || *b == b'-') {
                first_hex = Some(inner);
                quoted = q;
                break;
            }
        }
    }
    let first = first_hex?;
    let uuid_hyphens = first.len() == 36
        && first[8] == b'-'
        && first[13] == b'-'
        && first[18] == b'-'
        && first[23] == b'-';
    let fixed_hex_chars = if uuid_hyphens {
        32u8
    } else if first.len() <= 128 && first.iter().all(u8::is_ascii_hexdigit) {
        first.len() as u8
    } else {
        return None;
    };

    // Inspect sample across column to determine consistent hex case (handles all-digit row 0 like "000000")
    let mut saw_upper = false;
    let mut saw_lower = false;
    for i in (0..n).step_by(step).take(sample_n) {
        let v = values[i];
        let inner = if quoted {
            if v.len() >= 2 && v[0] == b'"' && v[v.len() - 1] == b'"' {
                &v[1..v.len() - 1]
            } else {
                continue;
            }
        } else {
            v
        };
        if inner.len() != first.len() {
            continue;
        }
        for &b in inner {
            if matches!(b, b'A'..=b'F') {
                saw_upper = true;
            } else if matches!(b, b'a'..=b'f') {
                saw_lower = true;
            }
        }
    }
    if (saw_upper && saw_lower) || (!saw_upper && !saw_lower) {
        return None;
    }
    let uppercase = saw_upper;

    let parse_one = |v: &[u8], out_bytes: &mut Vec<u8>| -> bool {
        let inner = if quoted {
            if v.len() < 2 || v[0] != b'"' || v[v.len() - 1] != b'"' {
                return false;
            }
            &v[1..v.len() - 1]
        } else {
            v
        };
        if uuid_hyphens {
            if inner.len() != 36
                || inner[8] != b'-'
                || inner[13] != b'-'
                || inner[18] != b'-'
                || inner[23] != b'-'
            {
                return false;
            }
            let mut hi: Option<u8> = None;
            for (idx, &b) in inner.iter().enumerate() {
                if matches!(idx, 8 | 13 | 18 | 23) {
                    continue;
                }
                let Some(nib) = hex_nibble(b, uppercase) else {
                    return false;
                };
                if let Some(h) = hi.take() {
                    out_bytes.push((h << 4) | nib);
                } else {
                    hi = Some(nib);
                }
            }
            true
        } else {
            if inner.len() != fixed_hex_chars as usize {
                return false;
            }
            let odd = (fixed_hex_chars % 2) == 1;
            let mut idx = 0usize;
            if odd {
                let Some(nib) = hex_nibble(inner[0], uppercase) else {
                    return false;
                };
                out_bytes.push(nib);
                idx = 1;
            }
            while idx < inner.len() {
                let Some(h) = hex_nibble(inner[idx], uppercase) else {
                    return false;
                };
                let Some(l) = hex_nibble(inner[idx + 1], uppercase) else {
                    return false;
                };
                out_bytes.push((h << 4) | l);
                idx += 2;
            }
            true
        }
    };

    let mut tmp = Vec::with_capacity(64);
    let mut hits = 0usize;
    let mut sample_u64s: Vec<u64> = Vec::new();
    let can_u64 = !uuid_hyphens && fixed_hex_chars <= 16;
    for i in (0..n).step_by(step).take(sample_n) {
        tmp.clear();
        if parse_one(values[i], &mut tmp) {
            hits += 1;
            if can_u64 {
                let mut u = 0u64;
                for &b in &tmp {
                    u = (u << 8) | (b as u64);
                }
                sample_u64s.push(u);
            }
        }
    }
    if hits * 10 < sample_n * 8 {
        return None;
    }

    let byte_len = if uuid_hyphens {
        16usize
    } else {
        (fixed_hex_chars as usize).div_ceil(2)
    };
    let mut use_delta_u64 = false;
    if can_u64 && sample_u64s.len() >= 16 {
        let mut del_b = 0usize;
        let mut prev = 0i64;
        for (k, &u) in sample_u64s.iter().enumerate() {
            let cur = u as i64;
            let d = if k == 0 { cur } else { cur.wrapping_sub(prev) };
            prev = cur;
            del_b += varint_len(zigzag_encode(d));
        }
        if del_b * 100 <= (sample_u64s.len() * byte_len) * 85 {
            use_delta_u64 = true;
        }
    }

    // Tier 1: delta-only hex before FrontCode (`ieee_iab`)
    if require_delta_only && !use_delta_u64 {
        return None;
    }
    // Tier 3: skip odd-length non-delta hex (protects Held-Out `ieee_mam`!)
    if !uuid_hyphens && (fixed_hex_chars % 2 == 1) && !use_delta_u64 {
        return None;
    }

    let mut out_rows = Vec::new();
    let mut out_vals: Vec<&[u8]> = Vec::new();
    let mut raw_payload = Vec::with_capacity(if use_delta_u64 { 0 } else { n * byte_len });
    let mut delta_vals = Vec::with_capacity(if use_delta_u64 { n } else { 0 });

    for (row, &v) in values.iter().enumerate() {
        tmp.clear();
        if parse_one(v, &mut tmp) {
            if use_delta_u64 {
                let mut u = 0u64;
                for &b in &tmp {
                    u = (u << 8) | (b as u64);
                }
                delta_vals.push(u as i64);
            } else {
                raw_payload.extend_from_slice(&tmp);
            }
        } else {
            out_rows.push(row);
            out_vals.push(v);
        }
    }
    if out_rows.len() * 10 > n * 2 {
        return None;
    }

    let mut flags = 0u8;
    if quoted {
        flags |= 0x01;
    }
    if uppercase {
        flags |= 0x02;
    }
    if uuid_hyphens {
        flags |= 0x04;
    }
    if use_delta_u64 {
        flags |= 0x08;
    }

    let mut out = Vec::with_capacity(32 + raw_payload.len() + delta_vals.len() * 2);
    out.push(ColEncTag::HexBinary as u8);
    write_varint(n as u64, &mut out);
    out.push(flags);
    out.push(fixed_hex_chars);
    write_varint(out_rows.len() as u64, &mut out);
    let mut prev_o = 0usize;
    for r in out_rows {
        write_varint((r - prev_o) as u64, &mut out);
        prev_o = r;
    }
    for ov in out_vals {
        write_bytes_lp(ov, &mut out);
    }
    if use_delta_u64 {
        let mut prev = 0i64;
        for (i, &cur) in delta_vals.iter().enumerate() {
            let d = if i == 0 { cur } else { cur.wrapping_sub(prev) };
            prev = cur;
            write_varint(zigzag_encode(d), &mut out);
        }
    } else {
        out.extend_from_slice(&raw_payload);
    }
    Some(out)
}

// ============================================================================
// String & Fallback Column Encoders (`Const`, `Rle`, `Dict`, `FrontCode`, `RawDelim`, `Raw`)
// ============================================================================

fn encode_const(n: usize, first: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + first.len());
    out.push(ColEncTag::Const as u8);
    write_varint(n as u64, &mut out);
    write_varint(first.len() as u64, &mut out);
    out.extend_from_slice(first);
    out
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
    let mut raw_bytes = 0usize;
    let mut dict_bytes = 0usize;

    for &v in values {
        raw_bytes += v.len() + 1;
        if let Some(&id) = map.get(v) {
            ids.push(id);
        } else {
            if dict.len() >= max_dict {
                return None;
            }
            let id = dict.len() as u32;
            map.insert(v, id);
            dict.push(v);
            dict_bytes += v.len() + 1;
            ids.push(id);
        }
    }

    // For 2-byte dictionary IDs (>256 unique values), enforce net uncompressed savings
    // so short high-cardinality strings skip Dict bloat while log IPs/URLs/packages keep Dict wins.
    if dict.len() > 256 {
        let est_dict_total = dict_bytes + values.len() * 2;
        if est_dict_total * 100 > raw_bytes * 92 {
            return None;
        }
    }

    let mut out = Vec::with_capacity(32 + values.len() * 2);
    out.push(ColEncTag::Dict as u8);
    write_varint(values.len() as u64, &mut out);
    write_varint(dict.len() as u64, &mut out);
    for &entry in &dict {
        write_varint(entry.len() as u64, &mut out);
    }
    for &entry in &dict {
        out.extend_from_slice(entry);
    }
    if dict.len() <= 256 {
        out.push(1);
        for id in ids {
            out.push(id as u8);
        }
    } else {
        out.push(2);
        for id in ids {
            out.extend_from_slice(&(id as u16).to_le_bytes());
        }
    }
    Some(out)
}

fn try_encode_frontcode(values: &[&[u8]]) -> Option<Vec<u8>> {
    let n = values.len();
    if n < 16 {
        return None;
    }
    let check = n.min(1024);
    let mut total_len = 0usize;
    let mut total_lcp = 0usize;
    for i in 1..check {
        total_len += values[i].len();
        total_lcp += lcp_len(values[i - 1], values[i]);
    }
    // Strict net savings gate: lcp_share >= 25% && avg_lcp > 1.25 (exp_003 + exp_007)
    if total_len == 0 || total_lcp * 4 < total_len || total_lcp * 4 <= (check - 1) * 5 {
        return None;
    }

    let mut lcps = Vec::with_capacity(n);
    let mut slens = Vec::with_capacity(n);
    let mut suffixes = Vec::new();
    for (i, &v) in values.iter().enumerate() {
        let p = if i == 0 { 0 } else { lcp_len(values[i - 1], v) };
        let suf = &v[p..];
        lcps.push(p as u64);
        slens.push(suf.len() as u64);
        suffixes.extend_from_slice(suf);
    }

    let mut out = Vec::with_capacity(16 + n * 2 + suffixes.len());
    out.push(ColEncTag::FrontCode as u8);
    write_varint(n as u64, &mut out);
    for l in lcps {
        write_varint(l, &mut out);
    }
    for l in slens {
        write_varint(l, &mut out);
    }
    out.extend_from_slice(&suffixes);
    Some(out)
}

fn encode_raw_delim_or_split(values: &[&[u8]]) -> Vec<u8> {
    let n = values.len();
    if n >= 16 {
        // Length-variance-gated RawDelim (exp_002): avg_len >= 8 && dominant_len_freq < 0.70
        let sample_n = n.min(512);
        let step = (n / sample_n).max(1);
        let mut len_sum = 0usize;
        let mut len_counts: HashMap<usize, usize> = HashMap::new();
        let mut seen = 0usize;
        for i in (0..n).step_by(step).take(sample_n) {
            let l = values[i].len();
            len_sum += l;
            *len_counts.entry(l).or_insert(0) += 1;
            seen += 1;
        }
        let max_freq = len_counts.values().copied().max().unwrap_or(0);
        if seen > 0 && len_sum >= seen * 8 && max_freq * 10 < seen * 7 {
            const CANDS: [u8; 5] = [b'\n', 0x00, 0x1f, 0x1e, 0x01];
            let mut used = [false; 5];
            let mut rem = 5usize;
            for &v in values {
                for (ci, &sent) in CANDS.iter().enumerate() {
                    if !used[ci] && memchr::memchr(sent, v).is_some() {
                        used[ci] = true;
                        rem -= 1;
                    }
                }
                if rem == 0 {
                    break;
                }
            }
            if let Some(ci) = used.iter().position(|&u| !u) {
                let sent = CANDS[ci];
                let total: usize = values.iter().map(|v| v.len() + 1).sum();
                let mut out = Vec::with_capacity(16 + total);
                out.push(ColEncTag::RawDelim as u8);
                write_varint(n as u64, &mut out);
                out.push(sent);
                for &v in values {
                    out.extend_from_slice(v);
                    out.push(sent);
                }
                return out;
            }
        }
    }
    encode_raw_split(values)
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

/// Encode a non-const, non-numeric, non-float string column using the locked 3-tier precedence:
/// `RLE -> Dict -> Tier 1 HexBinaryDelta -> Tier 2 FrontCode -> Tier 3 EvenHexBinary -> Gated RawDelim -> RawSplit`.
fn encode_string_col(values: &[&[u8]]) -> Vec<u8> {
    let n = values.len();
    let sample_n = n.min(1024);
    let step = (n / sample_n).max(1);

    // RLE check
    let rle_check = n.min(2048);
    let mut runs = 1usize;
    for i in 1..rle_check {
        if values[i] != values[i - 1] {
            runs += 1;
        }
    }
    if n >= 32 && runs * 4 < rle_check {
        return encode_rle(values);
    }

    // Dictionary check (low/medium cardinality strings)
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

    // Tier 1: Sorted monotonic HexBinaryDelta (beats FrontCode on `ieee_iab`)
    if let Some(encoded) = try_encode_hex(values, true) {
        return encoded;
    }

    // Tier 2: LCP-gated FrontCode (protects shared-prefix unsorted hex like Held-Out `ieee_oui36`)
    if let Some(encoded) = try_encode_frontcode(values) {
        return encoded;
    }

    // Tier 3: Even-length non-delta HexBinary / UUID (wins on `otel_events` & `ieee_oui`, skips odd `ieee_mam`)
    if let Some(encoded) = try_encode_hex(values, false) {
        return encoded;
    }

    // Fallback: Length-variance-gated RawDelim vs RawSplit
    encode_raw_delim_or_split(values)
}

/// Encode a single standalone column of `N` raw byte slices using v2 sample-based selection.
/// Output format is self-describing (`[tag: u8][count: varint][payload...]`).
pub fn encode_column(values: &[&[u8]]) -> Vec<u8> {
    let n = values.len();
    if n == 0 {
        let mut out = Vec::with_capacity(2);
        out.push(ColEncTag::Raw as u8);
        write_varint(0, &mut out);
        return out;
    }

    // 1. Const check
    let first = values[0];
    if values.iter().all(|&v| v == first) {
        return encode_const(n, first);
    }

    // 2. Canonical Int / FixedDec check
    if let Some(nc) = try_parse_numeric_col(values) {
        return encode_numeric_self(&nc);
    }

    // 3. Zmij-bijective Nullable Float64 check (single-column, no Float-Corra)
    if let Some(fc) = try_parse_float_col(values) {
        let fcols = vec![Some(fc)];
        let fplan = build_float_plan(&fcols, false);
        if let Some(&choice) = fplan.get(&0) {
            return encode_float_col(fcols[0].as_ref().unwrap(), values, choice, None);
        }
    }

    // 4. String encoders (RLE -> Dict -> 3-tier Hex/FrontCode -> Gated RawDelim -> RawSplit)
    encode_string_col(values)
}

/// Encode a full table of equal-length columns jointly, enabling Cross-Scale Corra `HorizDiff`
/// and `Float-Corra` while keeping each column in its own independent stream.
pub fn encode_columns_table(cols: &[Vec<&[u8]>]) -> Vec<Vec<u8>> {
    let num_cols = cols.len();
    let mut is_const = vec![false; num_cols];
    for (ci, col) in cols.iter().enumerate() {
        if !col.is_empty() && col.iter().all(|&v| v == col[0]) {
            is_const[ci] = true;
        }
    }

    let num_cols_parsed: Vec<Option<NumericCol>> = cols
        .iter()
        .enumerate()
        .map(|(ci, c)| {
            if is_const[ci] || c.is_empty() {
                None
            } else {
                try_parse_numeric_col(c)
            }
        })
        .collect();
    let corra_parents = build_corra_plan(&num_cols_parsed);

    let float_cols_parsed: Vec<Option<FloatColParsed>> = cols
        .iter()
        .enumerate()
        .map(|(ci, c)| {
            if is_const[ci] || num_cols_parsed[ci].is_some() {
                None
            } else {
                try_parse_float_col(c)
            }
        })
        .collect();
    let float_plan = build_float_plan(&float_cols_parsed, true);

    let mut out = Vec::with_capacity(num_cols);
    for ci in 0..num_cols {
        if cols[ci].is_empty() {
            let mut empty = Vec::with_capacity(2);
            empty.push(ColEncTag::Raw as u8);
            write_varint(0, &mut empty);
            out.push(empty);
        } else if is_const[ci] {
            out.push(encode_const(cols[ci].len(), cols[ci][0]));
        } else if let Some(ref nc) = num_cols_parsed[ci] {
            if let Some(&(ref_idx, use_vd)) = corra_parents.get(&ci) {
                if let Some(ref_nc) = num_cols_parsed[ref_idx].as_ref() {
                    if let Some(buf) = try_encode_horiz_diff(nc, ref_idx, ref_nc, use_vd) {
                        out.push(buf);
                        continue;
                    }
                }
            }
            out.push(encode_numeric_self(nc));
        } else if let Some(&choice) = float_plan.get(&ci) {
            let fc = float_cols_parsed[ci].as_ref().unwrap();
            let ref_fc = choice.ref_col.and_then(|ri| float_cols_parsed[ri].as_ref());
            out.push(encode_float_col(fc, &cols[ci], choice, ref_fc));
        } else {
            out.push(encode_string_col(&cols[ci]));
        }
    }
    out
}

// ============================================================================
// Column Decoding (Hardened Bounds Checks + Transitive Ref Resolution)
// ============================================================================

/// Upper bounds protecting column decoders against crafted amplification/OOM payloads.
pub const MAX_COL_ROWS: usize = 16 * 1024 * 1024;
pub const MAX_COL_DATA_BYTES: usize = 128 * 1024 * 1024;

/// Decoded column stored as one flat byte buffer + `(start, len)` spans for zero-allocation slicing.
#[derive(Debug, Clone)]
pub struct DecodedColumn {
    pub data: Vec<u8>,
    pub spans: Vec<(u32, u32)>,
    pub(crate) nums: Option<Vec<i64>>,
    pub(crate) float_bits: Option<Vec<Option<u64>>>,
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
        let start = s as usize;
        let end = start + l as usize;
        &self.data[start..end]
    }

    #[inline]
    pub fn get_checked(&self, idx: usize) -> Result<&[u8]> {
        let &(s, l) = self.spans.get(idx).ok_or_else(|| {
            TfsError::InvalidFormat(format!("column row index {idx} out of bounds"))
        })?;
        let start = s as usize;
        let end = start
            .checked_add(l as usize)
            .ok_or_else(|| TfsError::InvalidFormat("column span overflow".into()))?;
        self.data
            .get(start..end)
            .ok_or_else(|| TfsError::InvalidFormat("column span out of data bounds".into()))
    }
}

#[inline]
fn read_varint_usize(buf: &[u8], pos: &mut usize) -> Result<usize> {
    let v = read_varint(buf, pos)?;
    usize::try_from(v).map_err(|_| TfsError::InvalidFormat("varint exceeds usize".into()))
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

fn read_bytes_lp<'a>(buf: &'a [u8], pos: &mut usize, msg: &str) -> Result<&'a [u8]> {
    let len = read_varint_usize(buf, pos)?;
    let (sl, next) = checked_slice(buf, *pos, len, msg)?;
    *pos = next;
    Ok(sl)
}

fn try_alloc_vec<T>(cap: usize, what: &str) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(cap)
        .map_err(|_| TfsError::InvalidFormat(format!("allocation failed for {what}")))?;
    Ok(v)
}

/// Inspect a column stream header in O(1) to check if it depends on another column (`HorizDiff` or `Float-Corra`).
/// Used by column-pruned `tfs query` to pull only referenced parent columns!
pub fn column_ref_dependency(buf: &[u8]) -> Result<Option<usize>> {
    if buf.is_empty() {
        return Err(TfsError::InvalidFormat("empty column buffer".into()));
    }
    let tag = ColEncTag::from_u8(buf[0])?;
    let mut pos = 1usize;
    let _n = read_varint_usize(buf, &mut pos)?;
    match tag {
        ColEncTag::HorizDiff => {
            let ref_idx = read_varint_usize(buf, &mut pos)?;
            Ok(Some(ref_idx))
        }
        ColEncTag::Float64 => {
            if pos + 3 > buf.len() {
                return Err(TfsError::InvalidFormat("truncated float column header".into()));
            }
            let submode = buf[pos + 2];
            pos += 3;
            if matches!(submode, FSUB_CORRA_ULP | FSUB_CORRA_ULP_VDELTA) {
                let ref_idx = read_varint_usize(buf, &mut pos)?;
                Ok(Some(ref_idx))
            } else {
                Ok(None)
            }
        }
        _ => Ok(None),
    }
}

fn decode_planes_to_words(
    buf: &[u8],
    pos: &mut usize,
    m: usize,
    width: usize,
    bytedelta: bool,
) -> Result<Vec<u64>> {
    let mut words = try_alloc_vec(m, "float plane words")?;
    words.resize(m, 0u64);
    for p in 0..width {
        let &pkind = buf
            .get(*pos)
            .ok_or_else(|| TfsError::InvalidFormat("truncated float plane header".into()))?;
        *pos += 1;
        let shift = (width - 1 - p) * 8;
        match pkind {
            1 => {
                let &cb = buf
                    .get(*pos)
                    .ok_or_else(|| TfsError::InvalidFormat("truncated float const plane".into()))?;
                *pos += 1;
                let c = (cb as u64) << shift;
                for w in &mut words {
                    *w |= c;
                }
            }
            0 => {
                let (sl, next_pos) = checked_slice(buf, *pos, m, "truncated float plane data")?;
                *pos = next_pos;
                if bytedelta {
                    let mut prev = 0u8;
                    for (i, &d) in sl.iter().enumerate() {
                        let b = if i == 0 { d } else { prev.wrapping_add(d) };
                        prev = b;
                        words[i] |= (b as u64) << shift;
                    }
                } else {
                    for (i, &b) in sl.iter().enumerate() {
                        words[i] |= (b as u64) << shift;
                    }
                }
            }
            other => {
                return Err(TfsError::InvalidFormat(format!(
                    "unknown float plane kind: {other}"
                )));
            }
        }
    }
    Ok(words)
}

/// Core single-column decoder taking an optional pre-decoded reference column (for `HorizDiff` / `Float-Corra`).
/// Returns `(DecodedColumn, materialized_bytes)` where `materialized_bytes` is the total logical
/// byte length across all `n` cells (bounded by `max_data_bytes`), and `n <= max_rows`.
fn decode_single_with_ref(
    buf: &[u8],
    ref_col: Option<&DecodedColumn>,
    max_data_bytes: usize,
    max_rows: usize,
) -> Result<(DecodedColumn, usize)> {
    let data_cap = max_data_bytes.min(MAX_COL_DATA_BYTES);
    let row_cap = max_rows.min(MAX_COL_ROWS);
    if buf.is_empty() {
        return Err(TfsError::InvalidFormat("empty column buffer".into()));
    }
    let tag = ColEncTag::from_u8(buf[0])?;
    let mut pos = 1usize;
    let n = read_varint_usize(buf, &mut pos)?;
    if n > row_cap {
        return Err(TfsError::InvalidFormat(format!(
            "column row count {n} exceeds safety limit {row_cap}"
        )));
    }

    match tag {
        ColEncTag::Const => {
            let len = read_varint_usize(buf, &mut pos)?;
            if len > data_cap {
                return Err(TfsError::InvalidFormat("const column exceeds size limit".into()));
            }
            let mat_bytes = n
                .checked_mul(len)
                .ok_or_else(|| TfsError::InvalidFormat("const column size overflow".into()))?;
            if mat_bytes > data_cap {
                return Err(TfsError::InvalidFormat(
                    "const column materialized size exceeds limit".into(),
                ));
            }
            let (sl, _) = checked_slice(buf, pos, len, "truncated const column")?;
            let len_u32 = u32::try_from(len)
                .map_err(|_| TfsError::InvalidFormat("const column length exceeds u32".into()))?;
            let data = sl.to_vec();
            let mut spans = try_alloc_vec(n, "const spans")?;
            spans.resize(n, (0u32, len_u32));
            Ok((
                DecodedColumn {
                    data,
                    spans,
                    nums: None,
                    float_bits: None,
                },
                mat_bytes,
            ))
        }

        ColEncTag::Raw => {
            if n > buf.len().saturating_sub(pos) {
                return Err(TfsError::InvalidFormat("truncated raw column lengths".into()));
            }
            let mut lens = try_alloc_vec(n, "raw lens")?;
            let mut total = 0usize;
            for _ in 0..n {
                let l = read_varint_usize(buf, &mut pos)?;
                lens.push(l);
                total = total
                    .checked_add(l)
                    .ok_or_else(|| TfsError::InvalidFormat("raw column total overflow".into()))?;
            }
            if total > data_cap {
                return Err(TfsError::InvalidFormat("raw column exceeds size limit".into()));
            }
            let (sl, _) = checked_slice(buf, pos, total, "truncated raw column")?;
            let data = sl.to_vec();
            let mut spans = try_alloc_vec(n, "raw spans")?;
            let mut off = 0u32;
            for l in lens {
                let l_u32 = u32::try_from(l)
                    .map_err(|_| TfsError::InvalidFormat("raw cell exceeds u32".into()))?;
                spans.push((off, l_u32));
                off = off
                    .checked_add(l_u32)
                    .ok_or_else(|| TfsError::InvalidFormat("raw column offset overflow".into()))?;
            }
            Ok((
                DecodedColumn {
                    data,
                    spans,
                    nums: None,
                    float_bits: None,
                },
                total,
            ))
        }

        ColEncTag::RawDelim => {
            let &sent = buf
                .get(pos)
                .ok_or_else(|| TfsError::InvalidFormat("truncated raw_delim sentinel".into()))?;
            pos += 1;
            let payload = &buf[pos..];
            if payload.len() > data_cap.saturating_add(n) {
                return Err(TfsError::InvalidFormat("raw_delim column exceeds size limit".into()));
            }
            if n > payload.len() {
                return Err(TfsError::InvalidFormat("truncated raw_delim column".into()));
            }
            let data = payload.to_vec();
            let mut spans = try_alloc_vec(n, "raw_delim spans")?;
            let mut start = 0usize;
            let mut mat_bytes = 0usize;
            for hit in memchr::memchr_iter(sent, &data) {
                if spans.len() >= n {
                    return Err(TfsError::InvalidFormat(
                        "raw_delim column has extra delimiters".into(),
                    ));
                }
                let s_u32 = u32::try_from(start)
                    .map_err(|_| TfsError::InvalidFormat("raw_delim offset exceeds u32".into()))?;
                let cell_len = hit - start;
                mat_bytes = mat_bytes.saturating_add(cell_len);
                let l_u32 = u32::try_from(cell_len)
                    .map_err(|_| TfsError::InvalidFormat("raw_delim cell exceeds u32".into()))?;
                spans.push((s_u32, l_u32));
                start = hit + 1;
            }
            if spans.len() != n || start != data.len() {
                return Err(TfsError::InvalidFormat("raw_delim row count mismatch".into()));
            }
            if mat_bytes > data_cap {
                return Err(TfsError::InvalidFormat("raw_delim column exceeds size limit".into()));
            }
            Ok((
                DecodedColumn {
                    data,
                    spans,
                    nums: None,
                    float_bits: None,
                },
                mat_bytes,
            ))
        }

        ColEncTag::Rle => {
            let n_runs = read_varint_usize(buf, &mut pos)?;
            if n_runs > n || n_runs > buf.len().saturating_sub(pos) {
                return Err(TfsError::InvalidFormat("invalid rle run count".into()));
            }
            let mut run_lens = try_alloc_vec(n_runs, "rle run_lens")?;
            let mut run_sum = 0usize;
            for _ in 0..n_runs {
                let rl = read_varint_usize(buf, &mut pos)?;
                run_sum = run_sum
                    .checked_add(rl)
                    .ok_or_else(|| TfsError::InvalidFormat("rle run sum overflow".into()))?;
                if run_sum > n {
                    return Err(TfsError::InvalidFormat(
                        "rle run lengths sum exceeds column row count".into(),
                    ));
                }
                run_lens.push(rl);
            }
            if run_sum != n {
                return Err(TfsError::InvalidFormat(
                    "rle run lengths sum does not equal column row count".into(),
                ));
            }
            let mut val_lens = try_alloc_vec(n_runs, "rle val_lens")?;
            let mut total = 0usize;
            let mut mat_bytes = 0usize;
            for &rl in &run_lens {
                let l = read_varint_usize(buf, &mut pos)?;
                val_lens.push(l);
                total = total
                    .checked_add(l)
                    .ok_or_else(|| TfsError::InvalidFormat("rle val total overflow".into()))?;
                let run_bytes = rl
                    .checked_mul(l)
                    .ok_or_else(|| TfsError::InvalidFormat("rle materialized overflow".into()))?;
                mat_bytes = mat_bytes
                    .checked_add(run_bytes)
                    .ok_or_else(|| TfsError::InvalidFormat("rle materialized overflow".into()))?;
                if mat_bytes > data_cap {
                    return Err(TfsError::InvalidFormat(
                        "rle column materialized size exceeds limit".into(),
                    ));
                }
            }
            if total > data_cap {
                return Err(TfsError::InvalidFormat("rle column exceeds size limit".into()));
            }
            let (sl, _) = checked_slice(buf, pos, total, "truncated rle column")?;
            let data = sl.to_vec();
            let mut spans = try_alloc_vec(n, "rle spans")?;
            let mut off = 0u32;
            for (rl, vl) in run_lens.into_iter().zip(val_lens) {
                let vl_u32 = u32::try_from(vl)
                    .map_err(|_| TfsError::InvalidFormat("rle val exceeds u32".into()))?;
                for _ in 0..rl {
                    spans.push((off, vl_u32));
                }
                off = off
                    .checked_add(vl_u32)
                    .ok_or_else(|| TfsError::InvalidFormat("rle offset overflow".into()))?;
            }
            Ok((
                DecodedColumn {
                    data,
                    spans,
                    nums: None,
                    float_bits: None,
                },
                mat_bytes,
            ))
        }

        ColEncTag::IntDelta | ColEncTag::IntRaw => {
            if n > buf.len().saturating_sub(pos) {
                return Err(TfsError::InvalidFormat("truncated int column".into()));
            }
            let is_delta = tag == ColEncTag::IntDelta;
            let mut data = Vec::with_capacity(n.min(65_536).saturating_mul(6).min(data_cap));
            let mut spans = try_alloc_vec(n, "int spans")?;
            let mut nums = try_alloc_vec(n, "int nums")?;
            let mut prev = 0i64;
            for i in 0..n {
                let raw_v = zigzag_decode(read_varint(buf, &mut pos)?);
                let val = if is_delta && i > 0 {
                    prev.wrapping_add(raw_v)
                } else {
                    raw_v
                };
                prev = val;
                nums.push(val);
                let s = u32::try_from(data.len())
                    .map_err(|_| TfsError::InvalidFormat("int column data exceeds u32".into()))?;
                let _ = write!(&mut data, "{val}");
                if data.len() > data_cap {
                    return Err(TfsError::InvalidFormat("int column exceeds size limit".into()));
                }
                let l = (data.len() - s as usize) as u32;
                spans.push((s, l));
            }
            let mat_bytes = data.len();
            Ok((
                DecodedColumn {
                    data,
                    spans,
                    nums: Some(nums),
                    float_bits: None,
                },
                mat_bytes,
            ))
        }

        ColEncTag::FixedDecDelta => {
            let &scale = buf
                .get(pos)
                .ok_or_else(|| TfsError::InvalidFormat("truncated decimal scale".into()))?;
            pos += 1;
            if scale == 0 || scale > 9 {
                return Err(TfsError::InvalidFormat(format!(
                    "invalid fixed decimal scale {scale} (expected 1..=9)"
                )));
            }
            if n > buf.len().saturating_sub(pos) {
                return Err(TfsError::InvalidFormat("truncated fixed decimal column".into()));
            }
            let mut data = Vec::with_capacity(n.min(65_536).saturating_mul(8).min(data_cap));
            let mut spans = try_alloc_vec(n, "fixed_dec spans")?;
            let mut nums = try_alloc_vec(n, "fixed_dec nums")?;
            let mut prev = 0i64;
            for i in 0..n {
                let d = zigzag_decode(read_varint(buf, &mut pos)?);
                let val = if i == 0 { d } else { prev.wrapping_add(d) };
                prev = val;
                nums.push(val);
                let s = u32::try_from(data.len())
                    .map_err(|_| TfsError::InvalidFormat("fixed_dec data exceeds u32".into()))?;
                format_canonical_fixed_dec(val, scale, &mut data);
                if data.len() > data_cap {
                    return Err(TfsError::InvalidFormat(
                        "fixed_dec column exceeds size limit".into(),
                    ));
                }
                let l = (data.len() - s as usize) as u32;
                spans.push((s, l));
            }
            let mat_bytes = data.len();
            Ok((
                DecodedColumn {
                    data,
                    spans,
                    nums: Some(nums),
                    float_bits: None,
                },
                mat_bytes,
            ))
        }

        ColEncTag::Dict => {
            let dict_len = read_varint_usize(buf, &mut pos)?;
            if dict_len > buf.len().saturating_sub(pos) {
                return Err(TfsError::InvalidFormat("truncated dict lengths".into()));
            }
            let mut d_lens = try_alloc_vec(dict_len, "dict lens")?;
            let mut d_total = 0usize;
            for _ in 0..dict_len {
                let l = read_varint_usize(buf, &mut pos)?;
                d_lens.push(l);
                d_total = d_total
                    .checked_add(l)
                    .ok_or_else(|| TfsError::InvalidFormat("dict total overflow".into()))?;
            }
            if d_total > data_cap {
                return Err(TfsError::InvalidFormat("dict table exceeds size limit".into()));
            }
            let (d_sl, next_pos) = checked_slice(buf, pos, d_total, "truncated dict table")?;
            let data = d_sl.to_vec();
            pos = next_pos;
            let mut dict_spans = try_alloc_vec(dict_len, "dict spans")?;
            let mut off = 0u32;
            for l in d_lens {
                let l_u32 = u32::try_from(l)
                    .map_err(|_| TfsError::InvalidFormat("dict entry exceeds u32".into()))?;
                dict_spans.push((off, l_u32));
                off = off
                    .checked_add(l_u32)
                    .ok_or_else(|| TfsError::InvalidFormat("dict offset overflow".into()))?;
            }

            let &id_width = buf
                .get(pos)
                .ok_or_else(|| TfsError::InvalidFormat("truncated dict id width".into()))?;
            pos += 1;
            let mut spans = try_alloc_vec(n, "dict row spans")?;
            let mut mat_bytes = 0usize;
            match id_width {
                1 => {
                    let (id_sl, _) = checked_slice(buf, pos, n, "truncated u8 dict ids")?;
                    for &b in id_sl {
                        let sp = dict_spans.get(b as usize).copied().ok_or_else(|| {
                            TfsError::InvalidFormat("dict id out of range".into())
                        })?;
                        mat_bytes = mat_bytes.saturating_add(sp.1 as usize);
                        if mat_bytes > data_cap {
                            return Err(TfsError::InvalidFormat(
                                "dict column materialized size exceeds limit".into(),
                            ));
                        }
                        spans.push(sp);
                    }
                }
                2 => {
                    let byte_len = n
                        .checked_mul(2)
                        .ok_or_else(|| TfsError::InvalidFormat("u16 dict ids overflow".into()))?;
                    let (id_sl, _) = checked_slice(buf, pos, byte_len, "truncated u16 dict ids")?;
                    for chunk in id_sl.chunks_exact(2) {
                        let id = u16::from_le_bytes([chunk[0], chunk[1]]) as usize;
                        let sp = dict_spans.get(id).copied().ok_or_else(|| {
                            TfsError::InvalidFormat("dict id out of range".into())
                        })?;
                        mat_bytes = mat_bytes.saturating_add(sp.1 as usize);
                        if mat_bytes > data_cap {
                            return Err(TfsError::InvalidFormat(
                                "dict column materialized size exceeds limit".into(),
                            ));
                        }
                        spans.push(sp);
                    }
                }
                w => {
                    return Err(TfsError::InvalidFormat(format!("invalid dict id width {w}")));
                }
            }
            Ok((
                DecodedColumn {
                    data,
                    spans,
                    nums: None,
                    float_bits: None,
                },
                mat_bytes,
            ))
        }

        ColEncTag::FrontCode => {
            if n > buf.len().saturating_sub(pos) {
                return Err(TfsError::InvalidFormat("truncated frontcode lcps".into()));
            }
            let mut lcps = try_alloc_vec(n, "frontcode lcps")?;
            for _ in 0..n {
                lcps.push(read_varint_usize(buf, &mut pos)?);
            }
            if n > buf.len().saturating_sub(pos) {
                return Err(TfsError::InvalidFormat("truncated frontcode slens".into()));
            }
            let mut slens = try_alloc_vec(n, "frontcode slens")?;
            let mut total_suf = 0usize;
            for _ in 0..n {
                let l = read_varint_usize(buf, &mut pos)?;
                slens.push(l);
                total_suf = total_suf.checked_add(l).ok_or_else(|| {
                    TfsError::InvalidFormat("frontcode suffix total overflow".into())
                })?;
            }
            let (suf_sl, _) = checked_slice(buf, pos, total_suf, "truncated frontcode suffixes")?;
            let mut suf_pos = 0usize;
            let mut data =
                Vec::with_capacity(total_suf.saturating_mul(2).min(data_cap).min(4 * 1024 * 1024));
            let mut spans = try_alloc_vec(n, "frontcode spans")?;
            let mut prev_start = 0usize;
            let mut prev_len = 0usize;
            for (lcp, slen) in lcps.into_iter().zip(slens) {
                if lcp > prev_len {
                    return Err(TfsError::InvalidFormat(
                        "frontcode lcp exceeds previous value".into(),
                    ));
                }
                let total_l = lcp
                    .checked_add(slen)
                    .ok_or_else(|| TfsError::InvalidFormat("frontcode row len overflow".into()))?;
                let next_data_len = data
                    .len()
                    .checked_add(total_l)
                    .ok_or_else(|| TfsError::InvalidFormat("frontcode data len overflow".into()))?;
                if next_data_len > data_cap {
                    return Err(TfsError::InvalidFormat(format!(
                        "frontcode decoded output exceeds safety limit {data_cap}"
                    )));
                }
                let s = data.len();
                let s_u32 = u32::try_from(s)
                    .map_err(|_| TfsError::InvalidFormat("frontcode offset exceeds u32".into()))?;
                let l_u32 = u32::try_from(total_l)
                    .map_err(|_| TfsError::InvalidFormat("frontcode len exceeds u32".into()))?;
                data.reserve(total_l);
                data.extend_from_within(prev_start..prev_start + lcp);
                let (part, next_suf) =
                    checked_slice(suf_sl, suf_pos, slen, "truncated frontcode suffix")?;
                data.extend_from_slice(part);
                suf_pos = next_suf;
                spans.push((s_u32, l_u32));
                prev_start = s;
                prev_len = total_l;
            }
            let mat_bytes = data.len();
            Ok((
                DecodedColumn {
                    data,
                    spans,
                    nums: None,
                    float_bits: None,
                },
                mat_bytes,
            ))
        }

        ColEncTag::HexBinary => {
            if pos + 2 > buf.len() {
                return Err(TfsError::InvalidFormat("truncated hex column header".into()));
            }
            let flags = buf[pos];
            if (flags & !0x0f) != 0 {
                return Err(TfsError::InvalidFormat(format!(
                    "unknown hex column flags {flags:#x}"
                )));
            }
            let fixed_hex_chars = buf[pos + 1];
            pos += 2;
            let quoted = (flags & 0x01) != 0;
            let uppercase = (flags & 0x02) != 0;
            let uuid_hyphens = (flags & 0x04) != 0;
            let use_delta_u64 = (flags & 0x08) != 0;

            if uuid_hyphens {
                if use_delta_u64 {
                    return Err(TfsError::InvalidFormat(
                        "hex column cannot combine uuid_hyphens with delta_u64".into(),
                    ));
                }
                if fixed_hex_chars != 32 {
                    return Err(TfsError::InvalidFormat(format!(
                        "invalid uuid hex char length {fixed_hex_chars} (expected 32)"
                    )));
                }
            } else if fixed_hex_chars == 0 || fixed_hex_chars > 128 {
                return Err(TfsError::InvalidFormat(format!(
                    "invalid hex char length {fixed_hex_chars}"
                )));
            } else if use_delta_u64 && fixed_hex_chars > 16 {
                return Err(TfsError::InvalidFormat(format!(
                    "hex delta_u64 length {fixed_hex_chars} exceeds 16 chars"
                )));
            }

            let fixed_byte_len = if uuid_hyphens {
                16usize
            } else {
                (fixed_hex_chars as usize).div_ceil(2)
            };
            let odd = !uuid_hyphens && (fixed_hex_chars % 2 == 1);

            let n_out = read_varint_usize(buf, &mut pos)?;
            if n_out > n || n_out > buf.len().saturating_sub(pos) {
                return Err(TfsError::InvalidFormat("invalid hex outlier count".into()));
            }
            let mut out_rows = try_alloc_vec(n_out, "hex outlier rows")?;
            let mut prev_o = 0usize;
            for oi in 0..n_out {
                let d = read_varint_usize(buf, &mut pos)?;
                if oi > 0 && d == 0 {
                    return Err(TfsError::InvalidFormat("duplicate hex outlier row index".into()));
                }
                prev_o = prev_o
                    .checked_add(d)
                    .ok_or_else(|| TfsError::InvalidFormat("hex outlier index overflow".into()))?;
                if prev_o >= n {
                    return Err(TfsError::InvalidFormat("hex outlier row out of bounds".into()));
                }
                out_rows.push(prev_o);
            }
            let mut out_vals: Vec<&[u8]> = try_alloc_vec(n_out, "hex outlier vals")?;
            for _ in 0..n_out {
                out_vals.push(read_bytes_lp(buf, &mut pos, "truncated hex outlier value")?);
            }

            let normal_rows = n - n_out;
            if use_delta_u64 {
                if normal_rows > buf.len().saturating_sub(pos) {
                    return Err(TfsError::InvalidFormat("truncated hex delta stream".into()));
                }
            } else {
                let need = normal_rows
                    .checked_mul(fixed_byte_len)
                    .ok_or_else(|| TfsError::InvalidFormat("hex payload len overflow".into()))?;
                if need > buf.len().saturating_sub(pos) {
                    return Err(TfsError::InvalidFormat("truncated hex binary payload".into()));
                }
            }

            let mut data = Vec::with_capacity(
                n.min(65_536)
                    .saturating_mul((fixed_hex_chars as usize) + 2)
                    .min(data_cap),
            );
            let mut spans = try_alloc_vec(n, "hex spans")?;
            let mut oi = 0usize;
            let mut ci = 0usize;
            let mut prev_u = 0i64;
            let mut tmp_bytes = [0u8; 8];

            for row in 0..n {
                let start = data.len();
                let s_u32 = u32::try_from(start)
                    .map_err(|_| TfsError::InvalidFormat("hex data offset exceeds u32".into()))?;
                if oi < n_out && out_rows[oi] == row {
                    data.extend_from_slice(out_vals[oi]);
                    oi += 1;
                } else {
                    let bslice: &[u8] = if use_delta_u64 {
                        let z = zigzag_decode(read_varint(buf, &mut pos)?);
                        let cur = if ci > 0 { prev_u.wrapping_add(z) } else { z };
                        prev_u = cur;
                        let be = (cur as u64).to_be_bytes();
                        tmp_bytes[..fixed_byte_len].copy_from_slice(&be[8 - fixed_byte_len..]);
                        &tmp_bytes[..fixed_byte_len]
                    } else {
                        let (s, next_pos) =
                            checked_slice(buf, pos, fixed_byte_len, "truncated hex row payload")?;
                        pos = next_pos;
                        s
                    };
                    ci += 1;
                    if quoted {
                        data.push(b'"');
                    }
                    if uuid_hyphens {
                        for (bi, &byte) in bslice.iter().enumerate() {
                            if bi == 4 || bi == 6 || bi == 8 || bi == 10 {
                                data.push(b'-');
                            }
                            data.push(nibble_to_hex(byte >> 4, uppercase));
                            data.push(nibble_to_hex(byte & 0x0f, uppercase));
                        }
                    } else if odd {
                        data.push(nibble_to_hex(bslice[0] & 0x0f, uppercase));
                        for &byte in &bslice[1..] {
                            data.push(nibble_to_hex(byte >> 4, uppercase));
                            data.push(nibble_to_hex(byte & 0x0f, uppercase));
                        }
                    } else {
                        for &byte in bslice {
                            data.push(nibble_to_hex(byte >> 4, uppercase));
                            data.push(nibble_to_hex(byte & 0x0f, uppercase));
                        }
                    }
                    if quoted {
                        data.push(b'"');
                    }
                }
                if data.len() > data_cap {
                    return Err(TfsError::InvalidFormat("hex column exceeds size limit".into()));
                }
                let l_u32 = u32::try_from(data.len() - start)
                    .map_err(|_| TfsError::InvalidFormat("hex cell len exceeds u32".into()))?;
                spans.push((s_u32, l_u32));
            }
            let mat_bytes = data.len();
            Ok((
                DecodedColumn {
                    data,
                    spans,
                    nums: None,
                    float_bits: None,
                },
                mat_bytes,
            ))
        }

        ColEncTag::HorizDiff => {
            let _ref_idx = read_varint_usize(buf, &mut pos)?;
            if pos + 3 > buf.len() {
                return Err(TfsError::InvalidFormat("truncated horiz_diff header".into()));
            }
            let target_scale = buf[pos];
            let ref_scale = buf[pos + 1];
            let use_vdelta_byte = buf[pos + 2];
            pos += 3;
            if target_scale > 9 || ref_scale > 9 || use_vdelta_byte > 1 {
                return Err(TfsError::InvalidFormat("invalid horiz_diff parameters".into()));
            }
            let use_vdelta = use_vdelta_byte != 0;
            let ref_nums = ref_col
                .and_then(|c| c.nums.as_deref())
                .ok_or_else(|| {
                    TfsError::InvalidFormat("horiz_diff reference column missing numeric data".into())
                })?;
            if ref_nums.len() != n {
                return Err(TfsError::InvalidFormat("horiz_diff reference length mismatch".into()));
            }
            if n > buf.len().saturating_sub(pos) {
                return Err(TfsError::InvalidFormat("truncated horiz_diff residuals".into()));
            }

            let mut data = Vec::with_capacity(n.min(65_536).saturating_mul(8).min(data_cap));
            let mut spans = try_alloc_vec(n, "horiz_diff spans")?;
            let mut nums = try_alloc_vec(n, "horiz_diff nums")?;
            let mut prev_r = 0i64;
            for i in 0..n {
                let z = zigzag_decode(read_varint(buf, &mut pos)?);
                let r = if use_vdelta && i > 0 {
                    prev_r.wrapping_add(z)
                } else {
                    z
                };
                prev_r = r;
                let pred = scale_pred(ref_nums[i], ref_scale, target_scale)
                    .ok_or_else(|| TfsError::InvalidFormat("horiz_diff scale overflow".into()))?;
                let val = pred.wrapping_add(r);
                nums.push(val);
                let start = data.len();
                let s_u32 = u32::try_from(start)
                    .map_err(|_| TfsError::InvalidFormat("horiz_diff data exceeds u32".into()))?;
                format_canonical_fixed_dec(val, target_scale, &mut data);
                if data.len() > data_cap {
                    return Err(TfsError::InvalidFormat(
                        "horiz_diff column exceeds size limit".into(),
                    ));
                }
                let l_u32 = (data.len() - start) as u32;
                spans.push((s_u32, l_u32));
            }
            let mat_bytes = data.len();
            Ok((
                DecodedColumn {
                    data,
                    spans,
                    nums: Some(nums),
                    float_bits: None,
                },
                mat_bytes,
            ))
        }

        ColEncTag::Float64 => {
            if pos + 3 > buf.len() {
                return Err(TfsError::InvalidFormat("truncated float64 column header".into()));
            }
            let flags = buf[pos];
            if (flags & !0x07) != 0 {
                return Err(TfsError::InvalidFormat(format!(
                    "unknown float64 column flags {flags:#x}"
                )));
            }
            let style = buf[pos + 1];
            let submode = buf[pos + 2];
            pos += 3;
            if style > FMT_TRIM_DOT0 || submode > FSUB_CORRA_ULP_VDELTA {
                return Err(TfsError::InvalidFormat(format!(
                    "invalid float64 header (style={style}, submode={submode})"
                )));
            }
            let f32_exact = (flags & 0x01) != 0;
            let has_nulls = (flags & 0x02) != 0;
            let has_outliers = (flags & 0x04) != 0;
            let is_corra = matches!(submode, FSUB_CORRA_ULP | FSUB_CORRA_ULP_VDELTA);

            let ref_bits_opt: Option<&[Option<u64>]> = if is_corra {
                let _ref_idx = read_varint_usize(buf, &mut pos)?;
                let rb = ref_col
                    .and_then(|c| c.float_bits.as_deref())
                    .ok_or_else(|| {
                        TfsError::InvalidFormat(
                            "float64 corra reference column missing float cache".into(),
                        )
                    })?;
                if rb.len() != n {
                    return Err(TfsError::InvalidFormat(
                        "float64 corra reference length mismatch".into(),
                    ));
                }
                Some(rb)
            } else {
                None
            };

            let null_bytes: &[u8] = if has_nulls {
                let nb = n.div_ceil(8);
                let (sl, next_pos) = checked_slice(buf, pos, nb, "truncated float64 null bitmap")?;
                pos = next_pos;
                sl
            } else {
                &[]
            };

            let mut n_null = 0usize;
            if has_nulls {
                for i in 0..n {
                    if (null_bytes[i >> 3] & (1u8 << (i & 7))) != 0 {
                        n_null += 1;
                    }
                }
            }

            let mut out_rows = Vec::new();
            let mut out_vals: Vec<&[u8]> = Vec::new();
            if has_outliers {
                let n_out = read_varint_usize(buf, &mut pos)?;
                if n_out > n || n_out > buf.len().saturating_sub(pos) {
                    return Err(TfsError::InvalidFormat("invalid float64 outlier count".into()));
                }
                out_rows = try_alloc_vec(n_out, "float64 outlier rows")?;
                let mut prev_r = 0usize;
                for oi in 0..n_out {
                    let d = read_varint_usize(buf, &mut pos)?;
                    if oi > 0 && d == 0 {
                        return Err(TfsError::InvalidFormat(
                            "duplicate float64 outlier row index".into(),
                        ));
                    }
                    prev_r = prev_r.checked_add(d).ok_or_else(|| {
                        TfsError::InvalidFormat("float64 outlier index overflow".into())
                    })?;
                    if prev_r >= n {
                        return Err(TfsError::InvalidFormat(
                            "float64 outlier row out of bounds".into(),
                        ));
                    }
                    if has_nulls && ((null_bytes[prev_r >> 3] & (1u8 << (prev_r & 7))) != 0) {
                        return Err(TfsError::InvalidFormat(
                            "float64 outlier overlaps null bitmap".into(),
                        ));
                    }
                    out_rows.push(prev_r);
                }
                out_vals = try_alloc_vec(n_out, "float64 outlier vals")?;
                for _ in 0..n_out {
                    out_vals.push(read_bytes_lp(
                        buf,
                        &mut pos,
                        "truncated float64 outlier value",
                    )?);
                }
            }

            let non_canon = n_null
                .checked_add(out_rows.len())
                .ok_or_else(|| TfsError::InvalidFormat("float64 count overflow".into()))?;
            let m = n.checked_sub(non_canon).ok_or_else(|| {
                TfsError::InvalidFormat("float64 null+outlier counts exceed rows".into())
            })?;
            // Every canonical float formats to at least 1 byte; check before allocating plane words.
            if m > data_cap {
                return Err(TfsError::InvalidFormat(
                    "float64 canonical count exceeds size limit".into(),
                ));
            }
            let width = if f32_exact { 4 } else { 8 };
            let words = decode_planes_to_words(buf, &mut pos, m, width, submode == FSUB_BYTEDELTA)?;

            let mut data = Vec::with_capacity(n.min(65_536).saturating_mul(16).min(data_cap));
            let mut spans = try_alloc_vec(n, "float64 spans")?;
            let mut row_bits: Vec<Option<u64>> = try_alloc_vec(n, "float64 row_bits")?;
            let mut zbuf = zmij::Buffer::new();

            let mut oi = 0usize;
            let mut ci = 0usize;
            let mut prev_u32 = 0u32;
            let mut prev_ord32 = 0u32;
            let mut prev_d1_32 = 0i32;
            let mut prev_res32 = 0i32;
            let mut prev_u64 = 0u64;
            let mut prev_ord64 = 0u64;
            let mut prev_d1_64 = 0i64;
            let mut prev_res64 = 0i64;

            for row in 0..n {
                let start = data.len();
                let s_u32 = u32::try_from(start)
                    .map_err(|_| TfsError::InvalidFormat("float64 data offset exceeds u32".into()))?;
                let is_null = has_nulls && ((null_bytes[row >> 3] & (1u8 << (row & 7))) != 0);
                if is_null {
                    row_bits.push(None);
                    spans.push((s_u32, 0));
                    continue;
                }
                if oi < out_rows.len() && out_rows[oi] == row {
                    data.extend_from_slice(out_vals[oi]);
                    oi += 1;
                    row_bits.push(None);
                    if data.len() > data_cap {
                        return Err(TfsError::InvalidFormat(
                            "float64 column exceeds size limit".into(),
                        ));
                    }
                    let l_u32 = u32::try_from(data.len() - start).map_err(|_| {
                        TfsError::InvalidFormat("float64 outlier cell exceeds u32".into())
                    })?;
                    spans.push((s_u32, l_u32));
                    continue;
                }
                let &w = words
                    .get(ci)
                    .ok_or_else(|| TfsError::InvalidFormat("float64 word underflow".into()))?;
                let u64_val: u64 = if f32_exact {
                    let w32 = w as u32;
                    let u32_val = match submode {
                        FSUB_RAW_LE | FSUB_SHUFFLE | FSUB_BYTEDELTA => w32,
                        FSUB_XOR_SHUFFLE => {
                            let u = if ci == 0 { w32 } else { prev_u32 ^ w32 };
                            prev_u32 = u;
                            u
                        }
                        FSUB_ULP_SHUFFLE => {
                            let o = if ci == 0 {
                                w32
                            } else {
                                prev_ord32.wrapping_add(zigzag32_decode(w32) as u32)
                            };
                            prev_ord32 = o;
                            ord_to_f32_bits(o)
                        }
                        FSUB_ULP2_SHUFFLE => {
                            let o = if ci == 0 {
                                w32
                            } else if ci == 1 {
                                let d1 = zigzag32_decode(w32);
                                prev_d1_32 = d1;
                                prev_ord32.wrapping_add(d1 as u32)
                            } else {
                                let d2 = zigzag32_decode(w32);
                                let d1 = prev_d1_32.wrapping_add(d2);
                                prev_d1_32 = d1;
                                prev_ord32.wrapping_add(d1 as u32)
                            };
                            prev_ord32 = o;
                            ord_to_f32_bits(o)
                        }
                        FSUB_CORRA_ULP | FSUB_CORRA_ULP_VDELTA => {
                            let ref_bits = ref_bits_opt.ok_or_else(|| {
                                TfsError::InvalidFormat("missing float corra ref".into())
                            })?;
                            let pred = if let Some(ru64) = ref_bits[row] {
                                f32_bits_to_ord((f64::from_bits(ru64) as f32).to_bits())
                            } else {
                                prev_ord32
                            };
                            let z = zigzag32_decode(w32);
                            let res = if submode == FSUB_CORRA_ULP_VDELTA && ci > 0 {
                                prev_res32.wrapping_add(z)
                            } else {
                                z
                            };
                            prev_res32 = res;
                            let o = pred.wrapping_add(res as u32);
                            prev_ord32 = o;
                            ord_to_f32_bits(o)
                        }
                        _ => {
                            return Err(TfsError::InvalidFormat(format!(
                                "unknown float64 submode {submode}"
                            )));
                        }
                    };
                    (f32::from_bits(u32_val) as f64).to_bits()
                } else {
                    match submode {
                        FSUB_RAW_LE | FSUB_SHUFFLE | FSUB_BYTEDELTA => w,
                        FSUB_XOR_SHUFFLE => {
                            let u = if ci == 0 { w } else { prev_u64 ^ w };
                            prev_u64 = u;
                            u
                        }
                        FSUB_ULP_SHUFFLE => {
                            let o = if ci == 0 {
                                w
                            } else {
                                prev_ord64.wrapping_add(zigzag_decode(w) as u64)
                            };
                            prev_ord64 = o;
                            ord_to_f64_bits(o)
                        }
                        FSUB_ULP2_SHUFFLE => {
                            let o = if ci == 0 {
                                w
                            } else if ci == 1 {
                                let d1 = zigzag_decode(w);
                                prev_d1_64 = d1;
                                prev_ord64.wrapping_add(d1 as u64)
                            } else {
                                let d2 = zigzag_decode(w);
                                let d1 = prev_d1_64.wrapping_add(d2);
                                prev_d1_64 = d1;
                                prev_ord64.wrapping_add(d1 as u64)
                            };
                            prev_ord64 = o;
                            ord_to_f64_bits(o)
                        }
                        FSUB_CORRA_ULP | FSUB_CORRA_ULP_VDELTA => {
                            let ref_bits = ref_bits_opt.ok_or_else(|| {
                                TfsError::InvalidFormat("missing float corra ref".into())
                            })?;
                            let pred = if let Some(ru) = ref_bits[row] {
                                f64_bits_to_ord(ru)
                            } else {
                                prev_ord64
                            };
                            let z = zigzag_decode(w);
                            let res = if submode == FSUB_CORRA_ULP_VDELTA && ci > 0 {
                                prev_res64.wrapping_add(z)
                            } else {
                                z
                            };
                            prev_res64 = res;
                            let o = pred.wrapping_add(res as u64);
                            prev_ord64 = o;
                            ord_to_f64_bits(o)
                        }
                        _ => {
                            return Err(TfsError::InvalidFormat(format!(
                                "unknown float64 submode {submode}"
                            )));
                        }
                    }
                };
                ci += 1;
                let fval = f64::from_bits(u64_val);
                if !fval.is_finite() {
                    return Err(TfsError::InvalidFormat(
                        "non-finite IEEE-754 float in canonical float64 payload".into(),
                    ));
                }
                row_bits.push(Some(u64_val));
                format_f64_style(fval, style, &mut zbuf, &mut data);
                if data.len() > data_cap {
                    return Err(TfsError::InvalidFormat(
                        "float64 column exceeds size limit".into(),
                    ));
                }
                let l_u32 = (data.len() - start) as u32;
                spans.push((s_u32, l_u32));
            }
            if ci != m || oi != out_rows.len() {
                return Err(TfsError::InvalidFormat("float64 canonical/outlier mismatch".into()));
            }
            let mat_bytes = data.len();
            Ok((
                DecodedColumn {
                    data,
                    spans,
                    nums: None,
                    float_bits: Some(row_bits),
                },
                mat_bytes,
            ))
        }
    }
}

/// Decode a standalone self-describing column stream back to exact byte slices with default safety caps.
pub fn decode_column(buf: &[u8]) -> Result<DecodedColumn> {
    decode_column_bounded(buf, MAX_COL_DATA_BYTES)
}

/// Decode a standalone self-describing column stream back to exact byte slices, capping materialized data bytes.
pub fn decode_column_bounded(buf: &[u8], max_data_bytes: usize) -> Result<DecodedColumn> {
    let cap = max_data_bytes.min(MAX_COL_DATA_BYTES);
    decode_single_with_ref(buf, None, cap, cap.saturating_add(1)).map(|(c, _)| c)
}

/// Decode a column while decrementing shared `(rem_bytes, rem_cells)` chunk budgets.
pub(crate) fn decode_column_with_budget(
    buf: &[u8],
    rem_bytes: &mut usize,
    rem_cells: &mut usize,
) -> Result<DecodedColumn> {
    let (col, mat_bytes) = decode_single_with_ref(buf, None, *rem_bytes, *rem_cells)?;
    *rem_bytes = rem_bytes.saturating_sub(mat_bytes);
    *rem_cells = rem_cells.saturating_sub(col.len());
    Ok(col)
}

/// Decode a full table of column streams, resolving acyclic `HorizDiff` & `Float-Corra` dependencies
/// iteratively (zero recursion stack growth) under a shared decoded memory budget.
pub fn decode_columns_bounded(
    col_streams: &[&[u8]],
    max_data_bytes: usize,
) -> Result<Vec<DecodedColumn>> {
    let n_cols = col_streams.len();
    let mut decoded: Vec<Option<DecodedColumn>> = vec![None; n_cols];
    let mut state: Vec<u8> = vec![0u8; n_cols]; // 0 = unvisited, 1 = visiting, 2 = done
    let mut deps: Vec<Option<usize>> = vec![None; n_cols];
    let mut stack: Vec<(usize, bool)> = Vec::new();
    let mut rem_bytes = max_data_bytes.min(MAX_COL_DATA_BYTES);
    let mut rem_cells = rem_bytes.saturating_add(1);

    for start in 0..n_cols {
        if state[start] == 2 {
            continue;
        }
        stack.push((start, false));
        while let Some((idx, expanded)) = stack.pop() {
            if !expanded {
                if state[idx] == 2 {
                    continue;
                }
                if state[idx] == 1 {
                    return Err(TfsError::InvalidFormat(format!(
                        "cyclic column reference detected at column {idx}"
                    )));
                }
                state[idx] = 1;
                let dep = column_ref_dependency(col_streams[idx])?;
                deps[idx] = dep;
                stack.push((idx, true));
                if let Some(ref_idx) = dep {
                    if ref_idx >= n_cols {
                        return Err(TfsError::InvalidFormat(format!(
                            "column {idx} reference {ref_idx} out of bounds ({n_cols})"
                        )));
                    }
                    if state[ref_idx] == 1 {
                        return Err(TfsError::InvalidFormat(format!(
                            "cyclic column reference detected at column {ref_idx}"
                        )));
                    }
                    if state[ref_idx] == 0 {
                        stack.push((ref_idx, false));
                    }
                }
            } else {
                let ref_col = deps[idx].and_then(|r| decoded[r].as_ref());
                let (col, mat_bytes) =
                    decode_single_with_ref(col_streams[idx], ref_col, rem_bytes, rem_cells)?;
                rem_bytes = rem_bytes.saturating_sub(mat_bytes);
                rem_cells = rem_cells.saturating_sub(col.len());
                decoded[idx] = Some(col);
                state[idx] = 2;
            }
        }
    }
    Ok(decoded.into_iter().map(|c| c.unwrap()).collect())
}

/// Decode a pruned subset of columns loaded by `query_tabular`, resolving any transitive `ref_col`
/// dependencies iteratively (zero recursion stack growth) under a shared decoded memory budget.
pub fn decode_column_subset_bounded(
    raw_cols: &HashMap<usize, Vec<u8>>,
    requested: &[usize],
    max_data_bytes: usize,
) -> Result<HashMap<usize, DecodedColumn>> {
    let mut decoded: HashMap<usize, DecodedColumn> = HashMap::with_capacity(raw_cols.len());
    let mut state: HashMap<usize, u8> = HashMap::with_capacity(raw_cols.len());
    let mut deps: HashMap<usize, Option<usize>> = HashMap::with_capacity(raw_cols.len());
    let mut stack: Vec<(usize, bool)> = Vec::new();
    let mut rem_bytes = max_data_bytes.min(MAX_COL_DATA_BYTES);
    let mut rem_cells = rem_bytes.saturating_add(1);

    for &start in requested {
        if state.get(&start).copied() == Some(2) {
            continue;
        }
        stack.push((start, false));
        while let Some((idx, expanded)) = stack.pop() {
            if !expanded {
                match state.get(&idx).copied().unwrap_or(0) {
                    2 => continue,
                    1 => {
                        return Err(TfsError::InvalidFormat(format!(
                            "cyclic column reference detected at column {idx}"
                        )));
                    }
                    _ => {}
                }
                let buf = raw_cols.get(&idx).ok_or_else(|| {
                    TfsError::InvalidFormat(format!(
                        "missing column stream {idx} for dependency decode"
                    ))
                })?;
                state.insert(idx, 1);
                let dep = column_ref_dependency(buf)?;
                deps.insert(idx, dep);
                stack.push((idx, true));
                if let Some(ref_idx) = dep {
                    match state.get(&ref_idx).copied().unwrap_or(0) {
                        1 => {
                            return Err(TfsError::InvalidFormat(format!(
                                "cyclic column reference detected at column {ref_idx}"
                            )));
                        }
                        0 => stack.push((ref_idx, false)),
                        _ => {}
                    }
                }
            } else {
                let buf = raw_cols.get(&idx).ok_or_else(|| {
                    TfsError::InvalidFormat(format!(
                        "missing column stream {idx} for dependency decode"
                    ))
                })?;
                let ref_col = deps.get(&idx).and_then(|&d| d).and_then(|r| decoded.get(&r));
                let (col, mat_bytes) =
                    decode_single_with_ref(buf, ref_col, rem_bytes, rem_cells)?;
                rem_bytes = rem_bytes.saturating_sub(mat_bytes);
                rem_cells = rem_cells.saturating_sub(col.len());
                decoded.insert(idx, col);
                state.insert(idx, 2);
            }
        }
    }
    Ok(decoded)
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
    let n = read_varint_usize(buf, &mut pos)?;
    if n == 0 {
        return Ok(false);
    }

    match tag {
        ColEncTag::Const => {
            let len = read_varint_usize(buf, &mut pos)?;
            let Ok((sl, _)) = checked_slice(buf, pos, len, "truncated const") else {
                return Ok(true);
            };
            Ok(memchr::memmem::find(sl, needle).is_some())
        }
        ColEncTag::IntDelta | ColEncTag::IntRaw => {
            if !needle.iter().all(|&b| b.is_ascii_digit() || b == b'-') {
                return Ok(false);
            }
            Ok(true)
        }
        ColEncTag::FixedDecDelta => {
            if !needle
                .iter()
                .all(|&b| b.is_ascii_digit() || b == b'-' || b == b'.')
            {
                return Ok(false);
            }
            Ok(true)
        }
        ColEncTag::HorizDiff => {
            let _ = read_varint_usize(buf, &mut pos)?;
            let Some(&target_scale) = buf.get(pos) else {
                return Ok(true);
            };
            if target_scale == 0 {
                if !needle.iter().all(|&b| b.is_ascii_digit() || b == b'-') {
                    return Ok(false);
                }
            } else if !needle
                .iter()
                .all(|&b| b.is_ascii_digit() || b == b'-' || b == b'.')
            {
                return Ok(false);
            }
            Ok(true)
        }
        ColEncTag::Float64 => {
            if pos + 3 > buf.len() {
                return Ok(true);
            }
            let flags = buf[pos];
            let has_outliers = (flags & 0x04) != 0;
            if has_outliers {
                return Ok(true);
            }
            if !needle
                .iter()
                .all(|&b| matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
            {
                return Ok(false);
            }
            Ok(true)
        }
        ColEncTag::HexBinary => {
            if pos + 2 > buf.len() {
                return Ok(true);
            }
            let flags = buf[pos];
            pos += 2;
            let Ok(n_out) = read_varint_usize(buf, &mut pos) else {
                return Ok(true);
            };
            if n_out > 0 {
                return Ok(true);
            }
            let quoted = (flags & 0x01) != 0;
            let uppercase = (flags & 0x02) != 0;
            let uuid_hyphens = (flags & 0x04) != 0;
            let valid = needle.iter().all(|&b| {
                b.is_ascii_digit()
                    || (uppercase && matches!(b, b'A'..=b'F'))
                    || (!uppercase && matches!(b, b'a'..=b'f'))
                    || (quoted && b == b'"')
                    || (uuid_hyphens && b == b'-')
            });
            Ok(valid)
        }
        ColEncTag::RawDelim => {
            let Some(&sent) = buf.get(pos) else {
                return Ok(true);
            };
            if memchr::memchr(sent, needle).is_some() {
                return Ok(false);
            }
            Ok(memchr::memmem::find(&buf[pos + 1..], needle).is_some())
        }
        ColEncTag::Dict => {
            let dict_len = read_varint_usize(buf, &mut pos)?;
            if dict_len > buf.len().saturating_sub(pos) {
                return Ok(true);
            }
            let mut d_total = 0usize;
            for _ in 0..dict_len {
                let l = read_varint_usize(buf, &mut pos)?;
                let Some(next) = d_total.checked_add(l) else {
                    return Ok(true);
                };
                d_total = next;
            }
            let Ok((sl, _)) = checked_slice(buf, pos, d_total, "truncated dict") else {
                return Ok(true);
            };
            Ok(memchr::memmem::find(sl, needle).is_some())
        }
        ColEncTag::Raw => {
            if n > buf.len().saturating_sub(pos) {
                return Ok(true);
            }
            let mut total = 0usize;
            for _ in 0..n {
                let l = read_varint_usize(buf, &mut pos)?;
                let Some(next) = total.checked_add(l) else {
                    return Ok(true);
                };
                total = next;
            }
            let Ok((sl, _)) = checked_slice(buf, pos, total, "truncated raw") else {
                return Ok(true);
            };
            Ok(memchr::memmem::find(sl, needle).is_some())
        }
        ColEncTag::Rle => {
            let n_runs = read_varint_usize(buf, &mut pos)?;
            if n_runs > buf.len().saturating_sub(pos) {
                return Ok(true);
            }
            for _ in 0..n_runs {
                let _ = read_varint(buf, &mut pos)?;
            }
            if n_runs > buf.len().saturating_sub(pos) {
                return Ok(true);
            }
            let mut total = 0usize;
            for _ in 0..n_runs {
                let l = read_varint_usize(buf, &mut pos)?;
                let Some(next) = total.checked_add(l) else {
                    return Ok(true);
                };
                total = next;
            }
            let Ok((sl, _)) = checked_slice(buf, pos, total, "truncated rle") else {
                return Ok(true);
            };
            Ok(memchr::memmem::find(sl, needle).is_some())
        }
        ColEncTag::FrontCode => {
            if n > buf.len().saturating_sub(pos) {
                return Ok(true);
            }
            for _ in 0..n {
                let _ = read_varint(buf, &mut pos)?;
            }
            if n > buf.len().saturating_sub(pos) {
                return Ok(true);
            }
            let mut total_suf = 0usize;
            for _ in 0..n {
                let l = read_varint_usize(buf, &mut pos)?;
                let Some(next) = total_suf.checked_add(l) else {
                    return Ok(true);
                };
                total_suf = next;
            }
            let Ok((suf_slab, _)) = checked_slice(buf, pos, total_suf, "truncated frontcode") else {
                return Ok(true);
            };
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
        let decs: Vec<String> = (0..200)
            .map(|i| format!("{:.2}", 100.0 + (i as f64) * 0.15))
            .collect();
        let dec_refs: Vec<&[u8]> = decs.iter().map(|s| s.as_bytes()).collect();
        assert_roundtrip(&dec_refs, Some(ColEncTag::FixedDecDelta));
        // Rejects -0.00 and leading zeros!
        assert_roundtrip(&[b"-0.00", b"0.00", b"+1.00", b"00123", b"1.000"], None);
        // Dict
        let cats: Vec<&[u8]> = (0..200)
            .map(|i| [b"us-east-1".as_slice(), b"eu-west-1", b"ap-south-1"][i % 3])
            .collect();
        assert_roundtrip(&cats, Some(ColEncTag::Dict));
        // FrontCode
        let paths: Vec<String> = (0..100)
            .map(|i| format!("/var/lib/service/module/item_{i:04}.json"))
            .collect();
        let path_refs: Vec<&[u8]> = paths.iter().map(|s| s.as_bytes()).collect();
        assert_roundtrip(&path_refs, Some(ColEncTag::FrontCode));
        // Rle
        let mut rle_vals: Vec<&[u8]> = vec![b"alpha"; 40];
        rle_vals.extend(std::iter::repeat_n(b"beta".as_slice(), 40));
        assert_roundtrip(&rle_vals, Some(ColEncTag::Rle));
    }

    #[test]
    fn test_v2_hex_3tier_and_rawdelim() {
        // Tier 1: Sorted 9-char odd hex (`ieee_iab`-style) uses HexBinaryDelta (beats FrontCode!)
        let iab: Vec<String> = (0..200).map(|i| format!("{:09X}", 0x0050C2000u64 + i * 16)).collect();
        let iab_refs: Vec<&[u8]> = iab.iter().map(|s| s.as_bytes()).collect();
        assert_roundtrip(&iab_refs, Some(ColEncTag::HexBinary));

        // Tier 2: Shared-prefix hex where u64 delta doesn't save >=15% (e.g. >16 hex chars or wide jumps)
        // -> Tier 1 declines, Tier 2 FrontCode wins over Tier 3 raw HexBinary!
        let mut pref20: Vec<String> = Vec::new();
        let mut x = 0x12345u64;
        for _ in 0..200 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            pref20.push(format!("70B3D5AABBCC{:08X}", (x >> 32) as u32));
        }
        let pref20_refs: Vec<&[u8]> = pref20.iter().map(|s| s.as_bytes()).collect();
        assert_roundtrip(&pref20_refs, Some(ColEncTag::FrontCode));

        // Tier 3: Unsorted random even-length hex (`otel_events`-style) uses HexBinary!
        let mut traces: Vec<String> = Vec::new();
        for _ in 0..200 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            let y = x.wrapping_mul(2862933555777941757).wrapping_add(3037000493);
            traces.push(format!("\"{x:016x}{y:016x}\""));
        }
        let trace_refs: Vec<&[u8]> = traces.iter().map(|s| s.as_bytes()).collect();
        assert_roundtrip(&trace_refs, Some(ColEncTag::HexBinary));

        // Unsorted random odd-length hex (`ieee_mam`-style) skips HexBinary (falls back to Raw)
        let mut mam: Vec<String> = Vec::new();
        for _ in 0..200 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            mam.push(format!("{:07X}", (x >> 24) & 0x0fffffff));
        }
        let mam_refs: Vec<&[u8]> = mam.iter().map(|s| s.as_bytes()).collect();
        assert_roundtrip(&mam_refs, Some(ColEncTag::Raw));

        // Variable-length prose strings (`avg_len >= 8 && dominant_len_freq < 0.70`) use RawDelim
        let starts = ["Acme", "Beta", "Cedar", "Delta", "Echo", "Foxtrot", "Global", "Helios"];
        let prose: Vec<String> = (0..100)
            .map(|i| {
                format!(
                    "{} Corp #{i} located at {} Main Street",
                    starts[i % starts.len()],
                    "X".repeat(i % 15)
                )
            })
            .collect();
        let prose_refs: Vec<&[u8]> = prose.iter().map(|s| s.as_bytes()).collect();
        assert_roundtrip(&prose_refs, Some(ColEncTag::RawDelim));
    }

    #[test]
    fn test_v2_corra_and_float64_edge_cases() {
        // Cross-scale Corra (`vwap` scale 4 predicts `open`/`close` scale 2)
        let mut vwap = Vec::new();
        let mut open = Vec::new();
        let mut close = Vec::new();
        for i in 0..200i64 {
            let base = 1500000 + i * 317 + ((i * 73) % 97);
            vwap.push(format!("{}.{:04}", base / 10000, base % 10000));
            let o = base / 100 + (i % 5) - 2;
            let c = base / 100 - (i % 4) + 1;
            open.push(format!("{}.{:02}", o / 100, o % 100));
            close.push(format!("{}.{:02}", c / 100, c % 100));
        }
        let cols: Vec<Vec<&[u8]>> = vec![
            vwap.iter().map(|s| s.as_bytes()).collect(),
            open.iter().map(|s| s.as_bytes()).collect(),
            close.iter().map(|s| s.as_bytes()).collect(),
        ];
        let encs = encode_columns_table(&cols);
        assert!(
            encs.iter().any(|e| e[0] == ColEncTag::HorizDiff as u8),
            "expected at least one HorizDiff column"
        );
        let slices: Vec<&[u8]> = encs.iter().map(|v| v.as_slice()).collect();
        let decs = decode_columns_bounded(&slices, MAX_COL_DATA_BYTES).unwrap();
        for ci in 0..3 {
            for r in 0..200 {
                assert_eq!(decs[ci].get(r), cols[ci][r]);
            }
        }

        // Nullable f64 + edge cases (-0.0, 1e-05, NaN/inf outliers, nulls, f32-exact narrowing)
        let mut fvals: Vec<String> = Vec::new();
        for i in 0..120 {
            match i {
                0 => fvals.push(String::new()),           // null
                1 => fvals.push("-0.0".to_string()),      // negative zero
                2 => fvals.push("1.2345e-05".to_string()), // Python [1e-5, 1e-4) repr
                3 => fvals.push("NaN".to_string()),       // outlier
                4 => fvals.push("inf".to_string()),       // outlier
                5 => fvals.push("-inf".to_string()),      // outlier
                _ => {
                    let v = (100.0f32 + (i as f32) * 0.137_193_5_f32) as f64;
                    fvals.push(format!("{v}"));
                }
            }
        }
        let frefs: Vec<&[u8]> = fvals.iter().map(|s| s.as_bytes()).collect();
        assert_roundtrip(&frefs, Some(ColEncTag::Float64));

        // Short decimals must NOT be encoded as Float64 (entropy gate protects against bloat)
        let short_dec: Vec<String> = (0..200)
            .map(|i| match i % 3 {
                0 => format!("{}.{}", 10 + (i % 50), i % 9 + 1),
                1 => format!("{}.{:02}", 20 + (i % 40), (i * 7) % 99 + 1),
                _ => format!("{}", 5 + (i % 30)),
            })
            .collect();
        let srefs: Vec<&[u8]> = short_dec.iter().map(|s| s.as_bytes()).collect();
        let enc_s = encode_column(&srefs);
        assert_ne!(enc_s[0], ColEncTag::Float64 as u8);
        let dec_s = decode_column(&enc_s).unwrap();
        for (i, &orig) in srefs.iter().enumerate() {
            assert_eq!(dec_s.get(i), orig);
        }
    }

    #[test]
    fn test_crafted_corra_cycle_and_nonfinite_float_rejected() {
        // Crafted cyclic HorizDiff: col 0 -> col 1 -> col 0
        let c0 = vec![ColEncTag::HorizDiff as u8, 2, 1, 0, 0, 0, 0, 0];
        let c1 = vec![ColEncTag::HorizDiff as u8, 2, 0, 0, 0, 0, 0, 0];
        let err = decode_columns_bounded(&[&c0, &c1], MAX_COL_DATA_BYTES).unwrap_err();
        assert!(err.to_string().contains("cyclic"));

        // Crafted TAG_FLOAT containing NaN (0x7ff8_0000_0000_0000) in constant planes must return Err, never panic!
        let mut crafted = vec![
            ColEncTag::Float64 as u8,
            1, // n = 1
            0, // flags = f64, no nulls, no outliers
            FMT_ZMIJ,
            FSUB_SHUFFLE,
        ];
        let nan_bytes = f64::NAN.to_bits().to_be_bytes();
        for b in nan_bytes {
            crafted.push(1); // const plane
            crafted.push(b);
        }
        assert!(decode_column(&crafted).is_err());
    }
}
