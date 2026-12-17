//! Unified `Tabular v2` + `Jsonl v2` column-shredding engine for `exp_007` combining:
//! - `FEAT_CORRA` (`exp_002`): Cross-Scale Corra `HorizDiff`
//! - `FEAT_HEX` (`exp_002`): Refined `HexBinary` / `HexBinaryDelta`
//! - `FEAT_RAWDELIM` (`exp_002`): Length-variance-gated `RawDelim`
//! - `FEAT_FLOAT` (`exp_005`): Zmij-bijective `NullableFloat64` (`TAG_FLOAT`) + `f32`-narrow + `ByteShuffle`/`ULP1`/`ULP2`/`Float-Corra` + entropy gate
//! - `FEAT_HEX_BEFORE_FC`: Interference test toggle (reproduces `exp_002` `ieee_oui36` bug!)
//! - `FEAT_ODD_HEX_ALWAYS`: Interference test toggle (reproduces `exp_002` `ieee_mam` bug!)
//!
//! Also exposes `per_col_streams` alongside `solid_blob` so `exp_007` can measure
//! solid-stream vs. per-column-block compression (`SURPRISE-4`) on identical encodings.

#![allow(dead_code)]

use std::collections::HashMap;
use std::io::Write;

pub const FEAT_CORRA: u32 = 1 << 0;
pub const FEAT_HEX: u32 = 1 << 1;
pub const FEAT_RAWDELIM: u32 = 1 << 2;
pub const FEAT_FLOAT: u32 = 1 << 3;
pub const FEAT_HEX_BEFORE_FC: u32 = 1 << 4;
pub const FEAT_ODD_HEX_ALWAYS: u32 = 1 << 5;

pub const FEAT_V2_COL_ONLY: u32 = FEAT_CORRA | FEAT_HEX | FEAT_RAWDELIM;
pub const FEAT_V2_ALL: u32 = FEAT_CORRA | FEAT_HEX | FEAT_RAWDELIM | FEAT_FLOAT;

const ENVELOPE_RAW: u8 = 0;
const ENVELOPE_TABULAR: u8 = 1;
const ENVELOPE_JSONL: u8 = 2;

const TAG_RAW_SPLIT: u8 = 0;
const TAG_CONST: u8 = 1;
const TAG_RLE: u8 = 2;
const TAG_INT_DELTA: u8 = 3;
const TAG_INT_RAW: u8 = 4;
const TAG_FIXED_DEC_DELTA: u8 = 5;
const TAG_DICT: u8 = 6;
const TAG_FRONT_CODE: u8 = 7;
const TAG_RAW_DELIM: u8 = 8;
const TAG_HEX_BINARY: u8 = 9;
const TAG_HORIZ_DIFF: u8 = 10;
const TAG_FLOAT: u8 = 11;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V2Kind {
    Raw,
    TabularV2,
    JsonlV2,
}

pub struct V2Encoded {
    pub kind: V2Kind,
    pub solid_blob: Vec<u8>,
    pub fixed_meta_bytes: usize,
    pub per_col_streams: Vec<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Eol {
    None = 0,
    Lf = 1,
    CrLf = 2,
}

impl Eol {
    fn from_u8(v: u8) -> Result<Self, &'static str> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::Lf),
            2 => Ok(Self::CrLf),
            _ => Err("bad eol"),
        }
    }
    fn bytes(self) -> &'static [u8] {
        match self {
            Self::None => b"",
            Self::Lf => b"\n",
            Self::CrLf => b"\r\n",
        }
    }
}

#[inline]
fn write_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, &'static str> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return Err("truncated varint");
        }
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            return Err("varint overflow");
        }
    }
}

#[inline]
fn write_bytes_lp(b: &[u8], out: &mut Vec<u8>) {
    write_varint(b.len() as u64, out);
    out.extend_from_slice(b);
}

#[inline]
fn read_bytes_lp<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], &'static str> {
    let n = read_varint(buf, pos)? as usize;
    let end = pos.checked_add(n).ok_or("overflow")?;
    if end > buf.len() {
        return Err("truncated bytes");
    }
    let s = &buf[*pos..end];
    *pos = end;
    Ok(s)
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

// ---------- IEEE-754 Float Helpers (`exp_005`) ----------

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

    // Fast sample-level bailout against short decimals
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

    Some(FloatColParsed {
        style: best_style,
        f32_exact: all_f32,
        kinds,
        row_bits,
        canon_bits,
        n_null,
        n_outlier,
        ascii_bits_per_canon,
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
            let sample_m = tc.canon_bits.len().min(1024);

            for &ri in &present {
                if ri == ti {
                    continue;
                }
                let rc = fcols[ri].as_ref().unwrap();
                if rc.row_bits.len() != tc.row_bits.len() {
                    continue;
                }
                let mut overlap = 0usize;
                let mut seen = 0usize;
                let stride = (tc.row_bits.len() / 2048).max(1);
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
        if (choice.est_bits_per_canon + tag_overhead_bits) < fc.ascii_bits_per_canon * 0.97 {
            accepted.insert(i, choice);
        }
    }

    for (&ti, choice) in &accepted {
        if let Some(ri) = choice.ref_col {
            if accepted.contains_key(&ri) {
                plan.insert(ti, *choice);
            } else {
                let sc = self_choice[&ti];
                if sc.est_bits_per_canon < fcols[ti].as_ref().unwrap().ascii_bits_per_canon * 0.97 {
                    plan.insert(ti, sc);
                }
            }
        } else {
            plan.insert(ti, *choice);
        }
    }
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

    out.push(TAG_FLOAT);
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
        let nb = (n + 7) / 8;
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
            transform_float_corra_words(fc, ref_col.expect("missing corra ref"), false, None)
        }
        FSUB_CORRA_ULP_VDELTA => {
            transform_float_corra_words(fc, ref_col.expect("missing corra ref"), true, None)
        }
        sub => transform_float_sample_self(&fc.canon_bits, fc.f32_exact, sub),
    };

    let use_bytedelta = choice.submode == FSUB_BYTEDELTA;
    let mut plane = Vec::with_capacity(m);
    for p in 0..width {
        let shift = (width - 1 - p) * 8;
        plane.clear();
        let first = if m > 0 { ((words[0] >> shift) & 0xff) as u8 } else { 0 };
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

// ---------- Int / FixedDec / Corra / Hex / FrontCode / RawDelim ----------

#[inline]
fn parse_canonical_i64(s: &[u8]) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    if s == b"0" {
        return Some(0);
    }
    let digits = if s[0] == b'-' {
        if s.len() < 2 || s[1] == b'0' {
            return None;
        }
        &s[1..]
    } else {
        if s[0] == b'0' || s[0] == b'+' {
            return None;
        }
        s
    };
    if digits.len() > 19 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse::<i64>().ok()
}

#[inline]
fn parse_canonical_fixed_dec(s: &[u8], expected_scale: u8) -> Option<i64> {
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
    if int_digits.is_empty() || (int_digits.len() > 1 && int_digits[0] == b'0') {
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
            return None;
        }
        mag.checked_neg()
    } else {
        Some(mag)
    }
}

#[inline]
fn format_canonical_fixed_dec(v: i64, scale: u8, out: &mut Vec<u8>) {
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
    let dot = s.iter().position(|&b| b == b'.')?;
    let frac_len = s.len().checked_sub(dot + 1)?;
    if frac_len == 0 || frac_len > 9 {
        return None;
    }
    let scale = frac_len as u8;
    parse_canonical_fixed_dec(s, scale)?;
    Some(scale)
}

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

#[derive(Clone)]
struct NumericCol {
    scale: u8,
    vals: Vec<i64>,
}

fn try_parse_numeric_col(values: &[&[u8]]) -> Option<NumericCol> {
    let n = values.len();
    if n == 0 {
        return None;
    }
    let sample_n = n.min(512);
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
                let d = if k == 0 { res } else { res.wrapping_sub(prev_res) };
                prev_res = res;
                del_b += varint_len(zigzag_encode(d));
            }
            if !ok {
                continue;
            }
            let (edge_c, use_vdelta) = if del_b < raw_b { (del_b, true) } else { (raw_b, false) };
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
    out.push(TAG_HORIZ_DIFF);
    write_varint(n as u64, &mut out);
    write_varint(ref_col_idx as u64, &mut out);
    out.push(target.scale);
    out.push(ref_col.scale);
    out.push(if use_vdelta { 1 } else { 0 });
    let mut prev = 0i64;
    for (i, &r) in res_vals.iter().enumerate() {
        let v = if use_vdelta && i > 0 { r.wrapping_sub(prev) } else { r };
        prev = r;
        write_varint(zigzag_encode(v), &mut out);
    }
    Some(out)
}

fn encode_numeric_self(nc: &NumericCol) -> Vec<u8> {
    let n = nc.vals.len();
    if nc.scale > 0 {
        let mut out = Vec::with_capacity(16 + n * 2);
        out.push(TAG_FIXED_DEC_DELTA);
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
    let sample_n = n.min(512);
    let mut raw_b = 0usize;
    let mut del_b = 0usize;
    let mut prev = 0i64;
    for i in 0..sample_n {
        let v = nc.vals[i];
        raw_b += varint_len(zigzag_encode(v));
        let d = if i == 0 { v } else { v.wrapping_sub(prev) };
        prev = v;
        del_b += varint_len(zigzag_encode(d));
    }
    let use_delta = del_b < raw_b;
    let mut out = Vec::with_capacity(16 + n * 2);
    out.push(if use_delta { TAG_INT_DELTA } else { TAG_INT_RAW });
    write_varint(n as u64, &mut out);
    let mut prev = 0i64;
    for (i, &v) in nc.vals.iter().enumerate() {
        let val = if use_delta && i > 0 { v.wrapping_sub(prev) } else { v };
        prev = v;
        write_varint(zigzag_encode(val), &mut out);
    }
    out
}

fn try_encode_frontcode(values: &[&[u8]]) -> Option<Vec<u8>> {
    let n = values.len();
    if n < 16 {
        return None;
    }
    let sample_n = n.min(512);
    let mut total_lcp = 0usize;
    let mut total_bytes = 0usize;
    for i in 1..sample_n {
        let a = values[i - 1];
        let b = values[i];
        total_bytes += b.len();
        total_lcp += a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count();
    }
    if total_bytes == 0 {
        return None;
    }
    let avg_lcp = (total_lcp as f64) / ((sample_n - 1) as f64);
    if total_lcp * 4 < total_bytes || avg_lcp <= 1.25 {
        return None;
    }
    let mut lcps = Vec::with_capacity(n);
    let mut slens = Vec::with_capacity(n);
    let mut suffixes = Vec::new();
    let mut prev: &[u8] = b"";
    for &v in values {
        let lcp = prev.iter().zip(v.iter()).take_while(|(x, y)| x == y).count();
        lcps.push(lcp as u64);
        let suf = &v[lcp..];
        slens.push(suf.len() as u64);
        suffixes.extend_from_slice(suf);
        prev = v;
    }
    let mut out = Vec::with_capacity(16 + n * 2 + suffixes.len());
    out.push(TAG_FRONT_CODE);
    write_varint(n as u64, &mut out);
    for l in lcps {
        write_varint(l, &mut out);
    }
    for sl in slens {
        write_varint(sl, &mut out);
    }
    out.extend_from_slice(&suffixes);
    Some(out)
}

fn try_encode_hex(values: &[&[u8]], allow_odd_nondelta: bool, require_delta_only: bool) -> Option<Vec<u8>> {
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
    let uppercase = first.iter().any(|b| matches!(b, b'A'..=b'F'));
    let lowercase = first.iter().any(|b| matches!(b, b'a'..=b'f'));
    if uppercase && lowercase {
        return None;
    }
    let fixed_hex_chars = if uuid_hyphens {
        32u8
    } else if first.len() <= 128 && first.iter().all(u8::is_ascii_hexdigit) {
        first.len() as u8
    } else {
        return None;
    };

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

    let mut tmp = Vec::with_capacity(32);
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
        ((fixed_hex_chars as usize) + 1) / 2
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

    if require_delta_only && !use_delta_u64 {
        return None;
    }
    if !allow_odd_nondelta && !uuid_hyphens && (fixed_hex_chars % 2 == 1) && !use_delta_u64 {
        return None;
    }

    let mut out_rows = Vec::new();
    let mut out_vals: Vec<&[u8]> = Vec::new();
    let mut raw_payload = Vec::with_capacity(n * byte_len);
    let mut delta_vals = Vec::new();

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
    out.push(TAG_HEX_BINARY);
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

fn encode_raw_col(values: &[&[u8]], enable_rawdelim: bool) -> Vec<u8> {
    let n = values.len();
    if enable_rawdelim && n >= 16 {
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
            for &sent in &[b'\n', 0u8, 0x1fu8, 0x1eu8, 0x01u8] {
                if !values.iter().any(|v| v.contains(&sent)) {
                    let total: usize = values.iter().map(|v| v.len() + 1).sum();
                    let mut out = Vec::with_capacity(16 + total);
                    out.push(TAG_RAW_DELIM);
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
    }
    let total: usize = values.iter().map(|v| v.len()).sum();
    let mut out = Vec::with_capacity(16 + n * 2 + total);
    out.push(TAG_RAW_SPLIT);
    write_varint(n as u64, &mut out);
    for &v in values {
        write_varint(v.len() as u64, &mut out);
    }
    for &v in values {
        out.extend_from_slice(v);
    }
    out
}

fn encode_string_col(values: &[&[u8]], features: u32) -> Vec<u8> {
    let n = values.len();
    if n == 0 {
        let mut out = Vec::new();
        out.push(TAG_RAW_SPLIT);
        write_varint(0, &mut out);
        return out;
    }

    let first = values[0];
    if values.iter().all(|&v| v == first) {
        let mut out = Vec::with_capacity(16 + first.len());
        out.push(TAG_CONST);
        write_varint(n as u64, &mut out);
        write_bytes_lp(first, &mut out);
        return out;
    }

    let mut runs = 1usize;
    for i in 1..n {
        if values[i] != values[i - 1] {
            runs += 1;
        }
    }
    if runs * 4 <= n {
        let mut rlens = Vec::with_capacity(runs);
        let mut vlens = Vec::with_capacity(runs);
        let mut data = Vec::new();
        let mut cur = values[0];
        let mut rlen = 1u64;
        for &v in &values[1..] {
            if v == cur {
                rlen += 1;
            } else {
                rlens.push(rlen);
                vlens.push(cur.len() as u64);
                data.extend_from_slice(cur);
                cur = v;
                rlen = 1;
            }
        }
        rlens.push(rlen);
        vlens.push(cur.len() as u64);
        data.extend_from_slice(cur);

        let mut out = Vec::with_capacity(16 + runs * 4 + data.len());
        out.push(TAG_RLE);
        write_varint(n as u64, &mut out);
        write_varint(runs as u64, &mut out);
        for r in rlens {
            write_varint(r, &mut out);
        }
        for vl in vlens {
            write_varint(vl, &mut out);
        }
        out.extend_from_slice(&data);
        return out;
    }

    let max_dict = (n / 4).min(4096);
    if max_dict >= 2 {
        let mut map: HashMap<&[u8], u32> = HashMap::new();
        let mut dict_vals: Vec<&[u8]> = Vec::new();
        let mut ids = Vec::with_capacity(n);
        let mut ok = true;
        for &v in values {
            if let Some(&id) = map.get(v) {
                ids.push(id);
            } else if dict_vals.len() < max_dict {
                let id = dict_vals.len() as u32;
                map.insert(v, id);
                dict_vals.push(v);
                ids.push(id);
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            let mut out = Vec::with_capacity(32 + n * 2);
            out.push(TAG_DICT);
            write_varint(n as u64, &mut out);
            write_varint(dict_vals.len() as u64, &mut out);
            for &dv in &dict_vals {
                write_varint(dv.len() as u64, &mut out);
            }
            for &dv in &dict_vals {
                out.extend_from_slice(dv);
            }
            for id in ids {
                write_varint(id as u64, &mut out);
            }
            return out;
        }
    }

    let enable_hex = (features & FEAT_HEX) != 0;
    let hex_before_fc = (features & FEAT_HEX_BEFORE_FC) != 0;
    let odd_hex_always = (features & FEAT_ODD_HEX_ALWAYS) != 0;

    if enable_hex && hex_before_fc {
        if let Some(hx) = try_encode_hex(values, odd_hex_always, false) {
            return hx;
        }
    }

    // 3-Tier Refined Precedence:
    // Tier 1: Sorted monotonic HexBinaryDelta (beats FrontCode on ieee_iab)
    if enable_hex && !hex_before_fc {
        if let Some(hx) = try_encode_hex(values, false, true) {
            return hx;
        }
    }

    // Tier 2: FrontCode (beats unsorted shared-prefix hex like ieee_oui36)
    if let Some(fc) = try_encode_frontcode(values) {
        return fc;
    }

    // Tier 3: Non-delta even-length HexBinary (wins on random hex like otel_events & ieee_oui)
    if enable_hex && !hex_before_fc {
        if let Some(hx) = try_encode_hex(values, odd_hex_always, false) {
            return hx;
        }
    }

    encode_raw_col(values, (features & FEAT_RAWDELIM) != 0)
}

fn encode_column_single(values: &[&[u8]], features: u32) -> Vec<u8> {
    if values.is_empty() {
        let mut out = Vec::new();
        out.push(TAG_RAW_SPLIT);
        write_varint(0, &mut out);
        return out;
    }
    if let Some(nc) = try_parse_numeric_col(values) {
        return encode_numeric_self(&nc);
    }
    if (features & FEAT_FLOAT) != 0 {
        if let Some(fc) = try_parse_float_col(values) {
            let fcols = vec![Some(fc)];
            let fplan = build_float_plan(&fcols, false);
            if let Some(&choice) = fplan.get(&0) {
                return encode_float_col(fcols[0].as_ref().unwrap(), values, choice, None);
            }
        }
    }
    encode_string_col(values, features)
}

// ---------- Tabular & JSONL Encoders ----------

fn split_lines_lossless(data: &[u8]) -> (Vec<&[u8]>, Vec<Eol>) {
    let mut lines = Vec::new();
    let mut eols = Vec::new();
    let mut start = 0usize;
    let n = data.len();
    for nl in memchr::memchr_iter(b'\n', data) {
        if nl > start && data[nl - 1] == b'\r' {
            lines.push(&data[start..nl - 1]);
            eols.push(Eol::CrLf);
        } else {
            lines.push(&data[start..nl]);
            eols.push(Eol::Lf);
        }
        start = nl + 1;
    }
    if start < n {
        lines.push(&data[start..n]);
        eols.push(Eol::None);
    }
    (lines, eols)
}

fn split_csv_line<'a>(line: &'a [u8], delim: u8) -> Vec<&'a [u8]> {
    let mut fields = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    for (i, &b) in line.iter().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == delim && !in_quotes {
            fields.push(&line[start..i]);
            start = i + 1;
        }
    }
    fields.push(&line[start..]);
    fields
}

fn detect_delim(lines: &[&[u8]]) -> Option<(u8, usize)> {
    if lines.len() < 4 {
        return None;
    }
    let sample_n = lines.len().min(64);
    let mut best: Option<(u8, usize, usize)> = None;
    for &delim in &[b',', b'\t', b';', b'|'] {
        let mut counts: HashMap<usize, usize> = HashMap::new();
        for &l in &lines[..sample_n] {
            if l.is_empty() {
                continue;
            }
            let c = split_csv_line(l, delim).len();
            if c >= 2 {
                *counts.entry(c).or_insert(0) += 1;
            }
        }
        if let Some((&mode_cols, &freq)) = counts.iter().max_by_key(|(_, &f)| f) {
            if freq * 10 >= sample_n * 7 {
                if best.is_none() || freq > best.unwrap().2 {
                    best = Some((delim, mode_cols, freq));
                }
            }
        }
    }
    best.map(|(d, c, _)| (d, c))
}

pub fn try_encode_tabular_v2(input: &[u8], features: u32) -> Option<V2Encoded> {
    if input.len() < 64 || memchr::memchr(0, &input[..input.len().min(4096)]).is_some() {
        return None;
    }
    let (lines, eols) = split_lines_lossless(input);
    let (delim, expected_cols) = detect_delim(&lines)?;
    let header_line = lines[0];
    let header_eol = eols[0];
    let data_lines = &lines[1..];
    let data_eols = &eols[1..];
    let n_rows = data_lines.len();
    if n_rows < 4 {
        return None;
    }

    let mut cols: Vec<Vec<&[u8]>> = (0..expected_cols).map(|_| Vec::with_capacity(n_rows)).collect();
    let mut ragged_rows = Vec::new();
    let mut ragged_lines = Vec::new();
    for (r, &line) in data_lines.iter().enumerate() {
        let fields = split_csv_line(line, delim);
        if fields.len() == expected_cols {
            for (c, f) in fields.into_iter().enumerate() {
                cols[c].push(f);
            }
        } else {
            ragged_rows.push(r);
            ragged_lines.push(line);
        }
    }
    if ragged_rows.len() * 4 > n_rows || cols[0].len() < 4 {
        return None;
    }

    let num_cols: Vec<Option<NumericCol>> = cols.iter().map(|c| try_parse_numeric_col(c)).collect();
    let corra_parents = if (features & FEAT_CORRA) != 0 {
        build_corra_plan(&num_cols)
    } else {
        HashMap::new()
    };

    let enable_float = (features & FEAT_FLOAT) != 0;
    let float_cols: Vec<Option<FloatColParsed>> = if enable_float {
        cols.iter()
            .enumerate()
            .map(|(ci, c)| {
                if num_cols[ci].is_some() {
                    None
                } else {
                    try_parse_float_col(c)
                }
            })
            .collect()
    } else {
        (0..expected_cols).map(|_| None).collect()
    };
    let float_plan = if enable_float {
        build_float_plan(&float_cols, (features & FEAT_CORRA) != 0)
    } else {
        HashMap::new()
    };

    let mut encoded_cols: Vec<Vec<u8>> = Vec::with_capacity(expected_cols);
    for ci in 0..expected_cols {
        if let Some(nc) = &num_cols[ci] {
            if let Some(&(ref_idx, use_vd)) = corra_parents.get(&ci) {
                if let Some(buf) = try_encode_horiz_diff(
                    nc,
                    ref_idx,
                    num_cols[ref_idx].as_ref().unwrap(),
                    use_vd,
                ) {
                    encoded_cols.push(buf);
                    continue;
                }
            }
            encoded_cols.push(encode_numeric_self(nc));
        } else if let Some(&choice) = float_plan.get(&ci) {
            let fc = float_cols[ci].as_ref().unwrap();
            let ref_fc = choice.ref_col.and_then(|ri| float_cols[ri].as_ref());
            encoded_cols.push(encode_float_col(fc, &cols[ci], choice, ref_fc));
        } else {
            encoded_cols.push(encode_string_col(&cols[ci], features));
        }
    }

    let mut hdr = Vec::with_capacity(128 + header_line.len());
    hdr.push(ENVELOPE_TABULAR);
    hdr.push(delim);
    write_varint(expected_cols as u64, &mut hdr);
    write_varint(n_rows as u64, &mut hdr);
    hdr.push(header_eol as u8);
    write_bytes_lp(header_line, &mut hdr);

    let mut eol_runs: Vec<(u8, u64)> = Vec::new();
    for &e in data_eols {
        let code = e as u8;
        if let Some(last) = eol_runs.last_mut() {
            if last.0 == code {
                last.1 += 1;
                continue;
            }
        }
        eol_runs.push((code, 1));
    }
    write_varint(eol_runs.len() as u64, &mut hdr);
    for (e, len) in eol_runs {
        hdr.push(e);
        write_varint(len, &mut hdr);
    }

    write_varint(ragged_rows.len() as u64, &mut hdr);
    let mut prev_rr = 0usize;
    for &r in &ragged_rows {
        write_varint((r - prev_rr) as u64, &mut hdr);
        prev_rr = r;
    }
    for rl in ragged_lines {
        write_bytes_lp(rl, &mut hdr);
    }
    let fixed_meta_bytes = hdr.len();

    let mut solid_blob = Vec::with_capacity(hdr.len() + encoded_cols.iter().map(|c| c.len() + 4).sum::<usize>());
    solid_blob.extend_from_slice(&hdr);
    for cb in &encoded_cols {
        write_bytes_lp(cb, &mut solid_blob);
    }

    let mut per_col_streams = Vec::with_capacity(1 + encoded_cols.len());
    per_col_streams.push(hdr);
    per_col_streams.extend(encoded_cols);

    Some(V2Encoded {
        kind: V2Kind::TabularV2,
        solid_blob,
        fixed_meta_bytes,
        per_col_streams,
    })
}

fn skip_json_value(buf: &[u8], mut i: usize, limit: usize) -> Option<usize> {
    if i >= limit {
        return None;
    }
    match buf[i] {
        b'"' => {
            i += 1;
            while i < limit {
                if buf[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if buf[i] == b'"' {
                    return Some(i + 1);
                }
                i += 1;
            }
            None
        }
        b'{' | b'[' => {
            let mut depth = 0i32;
            let mut in_str = false;
            while i < limit {
                let b = buf[i];
                if in_str {
                    if b == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b == b'"' {
                        in_str = false;
                    }
                    i += 1;
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth -= 1;
                            if depth == 0 {
                                return Some(i + 1);
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                }
            }
            None
        }
        _ => {
            let start = i;
            while i < limit && buf[i] != b',' && buf[i] != b'}' && buf[i] != b' ' && buf[i] != b'\t' {
                i += 1;
            }
            if i > start { Some(i) } else { None }
        }
    }
}

fn scan_json_object(line: &[u8]) -> Option<(u8, Vec<(&[u8], &[u8])>)> {
    let n = line.len();
    if n < 2 || line[0] != b'{' || line[n - 1] != b'}' {
        return None;
    }
    if n == 2 {
        return Some((0, Vec::new()));
    }
    let mut i = 1usize;
    let mut style: Option<u8> = None;
    let mut pairs = Vec::new();
    loop {
        if i >= n - 1 || line[i] != b'"' {
            return None;
        }
        let k_start = i + 1;
        i += 1;
        while i < n - 1 {
            if line[i] == b'\\' {
                i += 2;
                continue;
            }
            if line[i] == b'"' {
                break;
            }
            i += 1;
        }
        if i >= n - 1 || line[i] != b'"' {
            return None;
        }
        let key_raw = &line[k_start..i];
        if key_raw.contains(&b'\\') {
            return None;
        }
        i += 1;
        if i >= n - 1 || line[i] != b':' {
            return None;
        }
        i += 1;
        let cur_style = if i < n - 1 && line[i] == b' ' {
            i += 1;
            1u8
        } else {
            0u8
        };
        if let Some(prev) = style {
            if prev != cur_style {
                return None;
            }
        } else {
            style = Some(cur_style);
        }
        let v_start = i;
        let v_end = skip_json_value(line, i, n - 1)?;
        pairs.push((key_raw, &line[v_start..v_end]));
        if pairs.len() > 256 {
            return None;
        }
        i = v_end;
        if i == n - 1 {
            break;
        }
        if line[i] != b',' {
            return None;
        }
        i += 1;
        if style.unwrap() == 1 {
            if i >= n - 1 || line[i] != b' ' {
                return None;
            }
            i += 1;
        } else if i < n - 1 && line[i] == b' ' {
            return None;
        }
    }
    for a in 0..pairs.len() {
        for b in (a + 1)..pairs.len() {
            if pairs[a].0 == pairs[b].0 {
                return None;
            }
        }
    }
    Some((style.unwrap_or(0), pairs))
}

pub fn try_encode_jsonl_v2(data: &[u8], features: u32) -> Option<V2Encoded> {
    if data.len() < 16 || memchr::memchr(0, &data[..data.len().min(4096)]).is_some() {
        return None;
    }
    let (lines, eols) = split_lines_lossless(data);
    if lines.len() < 2 {
        return None;
    }
    let check = lines.len().min(32);
    let matched = lines[..check]
        .iter()
        .filter(|&&ln| scan_json_object(ln).is_some())
        .count();
    if matched * 10 < check * 6 {
        return None;
    }

    let mut key_map: HashMap<&[u8], u32> = HashMap::new();
    let mut key_names: Vec<&[u8]> = Vec::new();
    let mut key_cols: Vec<Vec<&[u8]>> = Vec::new();
    let mut schema_map: HashMap<(u8, Vec<u32>), u32> = HashMap::new();
    let mut schemas: Vec<(u8, Vec<u32>)> = Vec::new();
    let mut schema_ids: Vec<u32> = Vec::with_capacity(lines.len());
    let mut fallback_lines: Vec<&[u8]> = Vec::new();

    let lf_cnt = eols.iter().filter(|&&e| e == Eol::Lf).count();
    let crlf_cnt = eols.iter().filter(|&&e| e == Eol::CrLf).count();
    let default_eol = if crlf_cnt > lf_cnt { Eol::CrLf } else { Eol::Lf };
    let mut non_default_eols: Vec<(usize, Eol)> = Vec::new();

    for (li, (&ln, &e)) in lines.iter().zip(eols.iter()).enumerate() {
        if e != default_eol {
            non_default_eols.push((li, e));
        }
        if let Some((style, pairs)) = scan_json_object(ln) {
            let mut kids = Vec::with_capacity(pairs.len());
            for (k, v) in pairs {
                let kid = if let Some(&id) = key_map.get(k) {
                    id
                } else {
                    if key_names.len() >= 1024 {
                        return None;
                    }
                    let id = key_names.len() as u32;
                    key_map.insert(k, id);
                    key_names.push(k);
                    key_cols.push(Vec::new());
                    id
                };
                kids.push(kid);
                key_cols[kid as usize].push(v);
            }
            let sig = (style, kids);
            let sid = if let Some(&id) = schema_map.get(&sig) {
                id
            } else {
                let id = (schemas.len() as u32) + 1;
                schema_map.insert(sig.clone(), id);
                schemas.push(sig);
                id
            };
            schema_ids.push(sid);
        } else {
            schema_ids.push(0);
            fallback_lines.push(ln);
        }
    }

    let mut hdr = Vec::with_capacity(256);
    hdr.push(ENVELOPE_JSONL);
    hdr.push(default_eol as u8);
    write_varint(lines.len() as u64, &mut hdr);
    write_varint(key_names.len() as u64, &mut hdr);
    for &kn in &key_names {
        write_bytes_lp(kn, &mut hdr);
    }
    write_varint(schemas.len() as u64, &mut hdr);
    for (style, kids) in &schemas {
        hdr.push(*style);
        write_varint(kids.len() as u64, &mut hdr);
        for &kid in kids {
            write_varint(kid as u64, &mut hdr);
        }
    }
    let fixed_meta_bytes = hdr.len();

    write_varint(non_default_eols.len() as u64, &mut hdr);
    let mut prev_e = 0usize;
    for &(li, e) in &non_default_eols {
        write_varint((li - prev_e) as u64, &mut hdr);
        prev_e = li;
        hdr.push(e as u8);
    }

    let mut sid_buf = Vec::with_capacity(schema_ids.len());
    for &sid in &schema_ids {
        write_varint(sid as u64, &mut sid_buf);
    }
    let fb_enc = encode_column_single(&fallback_lines, features);
    let mut enc_cols = Vec::with_capacity(key_cols.len());
    for col in &key_cols {
        enc_cols.push(encode_column_single(col, features));
    }

    let mut solid_blob = Vec::with_capacity(data.len() / 2 + 128);
    solid_blob.extend_from_slice(&hdr);
    write_bytes_lp(&sid_buf, &mut solid_blob);
    write_bytes_lp(&fb_enc, &mut solid_blob);
    for c in &enc_cols {
        write_bytes_lp(c, &mut solid_blob);
    }

    let mut per_col_streams = Vec::with_capacity(3 + enc_cols.len());
    per_col_streams.push(hdr);
    per_col_streams.push(sid_buf);
    if !fb_enc.is_empty() {
        per_col_streams.push(fb_enc);
    }
    per_col_streams.extend(enc_cols);

    Some(V2Encoded {
        kind: V2Kind::JsonlV2,
        solid_blob,
        fixed_meta_bytes,
        per_col_streams,
    })
}

// ---------- Unified Decoder ----------

struct DecodedCol {
    data: Vec<u8>,
    spans: Vec<(u32, u32)>,
    nums: Option<Vec<i64>>,
    float_bits: Option<Vec<Option<u64>>>,
}

impl DecodedCol {
    #[inline]
    fn get(&self, idx: usize) -> &[u8] {
        let (o, l) = self.spans[idx];
        let s = o as usize;
        &self.data[s..s + (l as usize)]
    }
}

fn decode_planes_to_words(
    buf: &[u8],
    pos: &mut usize,
    m: usize,
    width: usize,
    bytedelta: bool,
) -> Result<Vec<u64>, &'static str> {
    let mut words = vec![0u64; m];
    for p in 0..width {
        if *pos >= buf.len() {
            return Err("float plane hdr oob");
        }
        let pkind = buf[*pos];
        *pos += 1;
        let shift = (width - 1 - p) * 8;
        if pkind == 1 {
            if *pos >= buf.len() {
                return Err("float const plane oob");
            }
            let c = (buf[*pos] as u64) << shift;
            *pos += 1;
            for w in &mut words {
                *w |= c;
            }
        } else if pkind == 0 {
            if *pos + m > buf.len() {
                return Err("float plane data oob");
            }
            let sl = &buf[*pos..*pos + m];
            *pos += m;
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
        } else {
            return Err("unknown plane kind");
        }
    }
    Ok(words)
}

fn decode_col_one(
    idx: usize,
    col_bufs: &[&[u8]],
    decoded: &mut [Option<DecodedCol>],
    visiting: &mut [bool],
) -> Result<(), &'static str> {
    if decoded[idx].is_some() {
        return Ok(());
    }
    if visiting[idx] {
        return Err("cyclic column ref");
    }
    visiting[idx] = true;

    let buf = col_bufs[idx];
    if buf.is_empty() {
        return Err("empty col");
    }
    let tag = buf[0];
    let mut pos = 1usize;
    let n = read_varint(buf, &mut pos)? as usize;

    let col = match tag {
        TAG_RAW_SPLIT => {
            let mut lens = Vec::with_capacity(n);
            for _ in 0..n {
                lens.push(read_varint(buf, &mut pos)? as usize);
            }
            let data = buf[pos..].to_vec();
            let mut spans = Vec::with_capacity(n);
            let mut off = 0usize;
            for l in lens {
                if off + l > data.len() {
                    return Err("raw split oob");
                }
                spans.push((off as u32, l as u32));
                off += l;
            }
            DecodedCol { data, spans, nums: None, float_bits: None }
        }
        TAG_RAW_DELIM => {
            if pos >= buf.len() {
                return Err("raw delim missing sentinel");
            }
            let sent = buf[pos];
            pos += 1;
            let data = buf[pos..].to_vec();
            let mut spans = Vec::with_capacity(n);
            let mut start = 0usize;
            for (i, &b) in data.iter().enumerate() {
                if b == sent {
                    spans.push((start as u32, (i - start) as u32));
                    start = i + 1;
                }
            }
            if spans.len() != n {
                return Err("raw delim count mismatch");
            }
            DecodedCol { data, spans, nums: None, float_bits: None }
        }
        TAG_CONST => {
            let val = read_bytes_lp(buf, &mut pos)?;
            let data = val.to_vec();
            let spans = vec![(0u32, data.len() as u32); n];
            DecodedCol { data, spans, nums: None, float_bits: None }
        }
        TAG_RLE => {
            let nr = read_varint(buf, &mut pos)? as usize;
            let mut rlens = Vec::with_capacity(nr);
            for _ in 0..nr {
                rlens.push(read_varint(buf, &mut pos)? as usize);
            }
            let mut vlens = Vec::with_capacity(nr);
            for _ in 0..nr {
                vlens.push(read_varint(buf, &mut pos)? as usize);
            }
            let data = buf[pos..].to_vec();
            let mut spans = Vec::with_capacity(n);
            let mut off = 0usize;
            for (rl, vl) in rlens.into_iter().zip(vlens.into_iter()) {
                if off + vl > data.len() {
                    return Err("rle oob");
                }
                for _ in 0..rl {
                    spans.push((off as u32, vl as u32));
                }
                off += vl;
            }
            DecodedCol { data, spans, nums: None, float_bits: None }
        }
        TAG_INT_DELTA | TAG_INT_RAW => {
            let is_delta = tag == TAG_INT_DELTA;
            let mut data = Vec::with_capacity(n * 6);
            let mut spans = Vec::with_capacity(n);
            let mut nums = Vec::with_capacity(n);
            let mut prev = 0i64;
            for i in 0..n {
                let z = zigzag_decode(read_varint(buf, &mut pos)?);
                let v = if is_delta && i > 0 { prev.wrapping_add(z) } else { z };
                prev = v;
                nums.push(v);
                let s = data.len();
                let _ = write!(data, "{v}");
                spans.push((s as u32, (data.len() - s) as u32));
            }
            DecodedCol { data, spans, nums: Some(nums), float_bits: None }
        }
        TAG_FIXED_DEC_DELTA => {
            if pos >= buf.len() {
                return Err("fixed dec missing scale");
            }
            let scale = buf[pos];
            pos += 1;
            let mut data = Vec::with_capacity(n * 8);
            let mut spans = Vec::with_capacity(n);
            let mut nums = Vec::with_capacity(n);
            let mut prev = 0i64;
            for i in 0..n {
                let z = zigzag_decode(read_varint(buf, &mut pos)?);
                let v = if i > 0 { prev.wrapping_add(z) } else { z };
                prev = v;
                nums.push(v);
                let s = data.len();
                format_canonical_fixed_dec(v, scale, &mut data);
                spans.push((s as u32, (data.len() - s) as u32));
            }
            DecodedCol { data, spans, nums: Some(nums), float_bits: None }
        }
        TAG_DICT => {
            let dlen = read_varint(buf, &mut pos)? as usize;
            let mut vlens = Vec::with_capacity(dlen);
            for _ in 0..dlen {
                vlens.push(read_varint(buf, &mut pos)? as usize);
            }
            let total_dbytes: usize = vlens.iter().sum();
            if pos + total_dbytes > buf.len() {
                return Err("dict oob");
            }
            let data = buf[pos..pos + total_dbytes].to_vec();
            pos += total_dbytes;
            let mut dspans = Vec::with_capacity(dlen);
            let mut off = 0usize;
            for vl in vlens {
                dspans.push((off as u32, vl as u32));
                off += vl;
            }
            let mut spans = Vec::with_capacity(n);
            for _ in 0..n {
                let id = read_varint(buf, &mut pos)? as usize;
                spans.push(*dspans.get(id).ok_or("dict id oob")?);
            }
            DecodedCol { data, spans, nums: None, float_bits: None }
        }
        TAG_FRONT_CODE => {
            let mut lcps = Vec::with_capacity(n);
            for _ in 0..n {
                lcps.push(read_varint(buf, &mut pos)? as usize);
            }
            let mut slens = Vec::with_capacity(n);
            for _ in 0..n {
                slens.push(read_varint(buf, &mut pos)? as usize);
            }
            let mut data = Vec::new();
            let mut spans = Vec::with_capacity(n);
            let mut prev: Vec<u8> = Vec::new();
            for i in 0..n {
                let lcp = lcps[i];
                let sl = slens[i];
                if pos + sl > buf.len() || lcp > prev.len() {
                    return Err("frontcode oob");
                }
                let start = data.len();
                data.extend_from_slice(&prev[..lcp]);
                data.extend_from_slice(&buf[pos..pos + sl]);
                pos += sl;
                let len = data.len() - start;
                prev.clear();
                prev.extend_from_slice(&data[start..start + len]);
                spans.push((start as u32, len as u32));
            }
            DecodedCol { data, spans, nums: None, float_bits: None }
        }
        TAG_HEX_BINARY => {
            if pos + 2 > buf.len() {
                return Err("hex hdr truncated");
            }
            let flags = buf[pos];
            let fixed_hex_chars = buf[pos + 1];
            pos += 2;
            let quoted = (flags & 0x01) != 0;
            let uppercase = (flags & 0x02) != 0;
            let uuid_hyphens = (flags & 0x04) != 0;
            let use_delta_u64 = (flags & 0x08) != 0;

            let n_out = read_varint(buf, &mut pos)? as usize;
            let mut out_rows = Vec::with_capacity(n_out);
            let mut prev_o = 0usize;
            for _ in 0..n_out {
                prev_o += read_varint(buf, &mut pos)? as usize;
                out_rows.push(prev_o);
            }
            let mut out_vals: Vec<&[u8]> = Vec::with_capacity(n_out);
            for _ in 0..n_out {
                out_vals.push(read_bytes_lp(buf, &mut pos)?);
            }
            let fixed_byte_len = if uuid_hyphens {
                16usize
            } else {
                ((fixed_hex_chars as usize) + 1) / 2
            };
            let odd = !uuid_hyphens && fixed_hex_chars > 0 && (fixed_hex_chars % 2 == 1);

            let mut data = Vec::with_capacity(n * 16);
            let mut spans = Vec::with_capacity(n);
            let mut oi = 0usize;
            let mut ci = 0usize;
            let mut prev_u = 0i64;
            let mut tmp_bytes = [0u8; 8];
            for row in 0..n {
                let start = data.len();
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
                        if pos + fixed_byte_len > buf.len() {
                            return Err("hex payload oob");
                        }
                        let s = &buf[pos..pos + fixed_byte_len];
                        pos += fixed_byte_len;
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
                spans.push((start as u32, (data.len() - start) as u32));
            }
            DecodedCol { data, spans, nums: None, float_bits: None }
        }
        TAG_HORIZ_DIFF => {
            let ref_idx = read_varint(buf, &mut pos)? as usize;
            if pos + 3 > buf.len() || ref_idx >= col_bufs.len() {
                return Err("horiz diff hdr invalid");
            }
            let target_scale = buf[pos];
            let ref_scale = buf[pos + 1];
            let use_vdelta = buf[pos + 2] != 0;
            pos += 3;
            decode_col_one(ref_idx, col_bufs, decoded, visiting)?;
            let ref_nums = decoded[ref_idx]
                .as_ref()
                .and_then(|c| c.nums.as_ref())
                .ok_or("horiz diff ref missing numeric cache")?;
            if ref_nums.len() != n {
                return Err("horiz diff len mismatch");
            }
            let mut data = Vec::with_capacity(n * 8);
            let mut spans = Vec::with_capacity(n);
            let mut nums = Vec::with_capacity(n);
            let mut prev_r = 0i64;
            for i in 0..n {
                let z = zigzag_decode(read_varint(buf, &mut pos)?);
                let r = if use_vdelta && i > 0 { prev_r.wrapping_add(z) } else { z };
                prev_r = r;
                let pred = scale_pred(ref_nums[i], ref_scale, target_scale)
                    .ok_or("horiz diff scale overflow")?;
                let val = pred.wrapping_add(r);
                nums.push(val);
                let start = data.len();
                format_canonical_fixed_dec(val, target_scale, &mut data);
                spans.push((start as u32, (data.len() - start) as u32));
            }
            DecodedCol { data, spans, nums: Some(nums), float_bits: None }
        }
        TAG_FLOAT => {
            if pos + 3 > buf.len() {
                return Err("float hdr truncated");
            }
            let flags = buf[pos];
            let style = buf[pos + 1];
            let submode = buf[pos + 2];
            pos += 3;
            let f32_exact = (flags & 0x01) != 0;
            let has_nulls = (flags & 0x02) != 0;
            let has_outliers = (flags & 0x04) != 0;
            let is_corra = matches!(submode, FSUB_CORRA_ULP | FSUB_CORRA_ULP_VDELTA);
            let ref_idx = if is_corra {
                let r = read_varint(buf, &mut pos)? as usize;
                if r >= col_bufs.len() {
                    return Err("float corra ref oob");
                }
                decode_col_one(r, col_bufs, decoded, visiting)?;
                Some(r)
            } else {
                None
            };
            let null_bytes: &[u8] = if has_nulls {
                let nb = (n + 7) / 8;
                if pos + nb > buf.len() {
                    return Err("float null bitmap oob");
                }
                let s = &buf[pos..pos + nb];
                pos += nb;
                s
            } else {
                &[]
            };
            let mut out_rows = Vec::new();
            let mut out_vals: Vec<&[u8]> = Vec::new();
            if has_outliers {
                let n_out = read_varint(buf, &mut pos)? as usize;
                out_rows.reserve(n_out);
                let mut prev_r = 0usize;
                for _ in 0..n_out {
                    prev_r += read_varint(buf, &mut pos)? as usize;
                    out_rows.push(prev_r);
                }
                out_vals.reserve(n_out);
                for _ in 0..n_out {
                    out_vals.push(read_bytes_lp(buf, &mut pos)?);
                }
            }
            let mut n_null = 0usize;
            if has_nulls {
                for i in 0..n {
                    if (null_bytes[i >> 3] & (1u8 << (i & 7))) != 0 {
                        n_null += 1;
                    }
                }
            }
            let m = n
                .checked_sub(n_null + out_rows.len())
                .ok_or("float counts exceed n")?;
            let width = if f32_exact { 4 } else { 8 };
            let words = decode_planes_to_words(buf, &mut pos, m, width, submode == FSUB_BYTEDELTA)?;
            let ref_bits_opt: Option<&[Option<u64>]> = if let Some(ri) = ref_idx {
                Some(
                    decoded[ri]
                        .as_ref()
                        .and_then(|c| c.float_bits.as_deref())
                        .ok_or("float corra ref missing float cache")?,
                )
            } else {
                None
            };

            let mut data = Vec::with_capacity(n * 16);
            let mut spans = Vec::with_capacity(n);
            let mut row_bits: Vec<Option<u64>> = Vec::with_capacity(n);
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
                let is_null = has_nulls && ((null_bytes[row >> 3] & (1u8 << (row & 7))) != 0);
                if is_null {
                    row_bits.push(None);
                    spans.push((start as u32, 0));
                    continue;
                }
                if oi < out_rows.len() && out_rows[oi] == row {
                    data.extend_from_slice(out_vals[oi]);
                    oi += 1;
                    row_bits.push(None);
                    spans.push((start as u32, (data.len() - start) as u32));
                    continue;
                }
                let w = words[ci];
                let u64_val: u64 = if f32_exact {
                    let w32 = w as u32;
                    let u32_val = match submode {
                        FSUB_SHUFFLE | FSUB_BYTEDELTA => w32,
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
                            let ref_bits = ref_bits_opt.ok_or("missing ref")?;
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
                        _ => return Err("unknown float submode"),
                    };
                    (f32::from_bits(u32_val) as f64).to_bits()
                } else {
                    match submode {
                        FSUB_SHUFFLE | FSUB_BYTEDELTA => w,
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
                            let ref_bits = ref_bits_opt.ok_or("missing ref")?;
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
                        _ => return Err("unknown float submode"),
                    }
                };
                ci += 1;
                row_bits.push(Some(u64_val));
                format_f64_style(f64::from_bits(u64_val), style, &mut zbuf, &mut data);
                spans.push((start as u32, (data.len() - start) as u32));
            }
            DecodedCol { data, spans, nums: None, float_bits: Some(row_bits) }
        }
        _ => return Err("unknown col tag"),
    };

    visiting[idx] = false;
    decoded[idx] = Some(col);
    Ok(())
}

fn decode_columns_all(col_bufs: &[&[u8]]) -> Result<Vec<DecodedCol>, &'static str> {
    let nc = col_bufs.len();
    let mut decoded: Vec<Option<DecodedCol>> = (0..nc).map(|_| None).collect();
    let mut visiting = vec![false; nc];
    for i in 0..nc {
        decode_col_one(i, col_bufs, &mut decoded, &mut visiting)?;
    }
    Ok(decoded.into_iter().map(|c| c.unwrap()).collect())
}

pub fn decode_v2(input: &[u8]) -> Result<Vec<u8>, &'static str> {
    if input.is_empty() {
        return Err("empty v2 payload");
    }
    match input[0] {
        ENVELOPE_RAW => Ok(input[1..].to_vec()),
        ENVELOPE_TABULAR => {
            let mut pos = 1usize;
            if pos >= input.len() {
                return Err("truncated tabular hdr");
            }
            let delim = input[pos];
            pos += 1;
            let n_cols = read_varint(input, &mut pos)? as usize;
            let n_rows = read_varint(input, &mut pos)? as usize;
            if pos >= input.len() {
                return Err("truncated hdr eol");
            }
            let hdr_eol = Eol::from_u8(input[pos])?;
            pos += 1;
            let hdr_line = read_bytes_lp(input, &mut pos)?;

            let n_eol_runs = read_varint(input, &mut pos)? as usize;
            let mut eols = Vec::with_capacity(n_rows);
            for _ in 0..n_eol_runs {
                if pos >= input.len() {
                    return Err("truncated eol run");
                }
                let code = Eol::from_u8(input[pos])?;
                pos += 1;
                let cnt = read_varint(input, &mut pos)? as usize;
                for _ in 0..cnt {
                    eols.push(code);
                }
            }
            if eols.len() != n_rows {
                return Err("eol count mismatch");
            }

            let n_rag = read_varint(input, &mut pos)? as usize;
            let mut rag_rows = Vec::with_capacity(n_rag);
            let mut prev_r = 0usize;
            for _ in 0..n_rag {
                prev_r += read_varint(input, &mut pos)? as usize;
                rag_rows.push(prev_r);
            }
            let mut rag_lines = Vec::with_capacity(n_rag);
            for _ in 0..n_rag {
                rag_lines.push(read_bytes_lp(input, &mut pos)?);
            }

            let mut col_bufs = Vec::with_capacity(n_cols);
            for _ in 0..n_cols {
                col_bufs.push(read_bytes_lp(input, &mut pos)?);
            }
            let cols = decode_columns_all(&col_bufs)?;

            let mut out = Vec::with_capacity(input.len() * 2);
            out.extend_from_slice(hdr_line);
            out.extend_from_slice(hdr_eol.bytes());
            let mut ri = 0usize;
            let mut good_row = 0usize;
            for r in 0..n_rows {
                if ri < n_rag && rag_rows[ri] == r {
                    out.extend_from_slice(rag_lines[ri]);
                    ri += 1;
                } else {
                    for ci in 0..n_cols {
                        if ci > 0 {
                            out.push(delim);
                        }
                        out.extend_from_slice(cols[ci].get(good_row));
                    }
                    good_row += 1;
                }
                out.extend_from_slice(eols[r].bytes());
            }
            Ok(out)
        }
        ENVELOPE_JSONL => {
            let mut pos = 1usize;
            if pos >= input.len() {
                return Err("jsonl hdr truncated");
            }
            let default_eol = Eol::from_u8(input[pos])?;
            pos += 1;
            let num_lines = read_varint(input, &mut pos)? as usize;
            let n_keys = read_varint(input, &mut pos)? as usize;
            let mut key_names = Vec::with_capacity(n_keys);
            for _ in 0..n_keys {
                key_names.push(read_bytes_lp(input, &mut pos)?);
            }
            let n_schemas = read_varint(input, &mut pos)? as usize;
            let mut schemas = Vec::with_capacity(n_schemas);
            for _ in 0..n_schemas {
                if pos >= input.len() {
                    return Err("schema truncated");
                }
                let style = input[pos];
                pos += 1;
                let nk = read_varint(input, &mut pos)? as usize;
                let mut kids = Vec::with_capacity(nk);
                for _ in 0..nk {
                    kids.push(read_varint(input, &mut pos)? as usize);
                }
                schemas.push((style, kids));
            }
            let n_eols = read_varint(input, &mut pos)? as usize;
            let mut eol_ov: HashMap<usize, Eol> = HashMap::with_capacity(n_eols);
            let mut prev_e = 0usize;
            for _ in 0..n_eols {
                prev_e += read_varint(input, &mut pos)? as usize;
                if pos >= input.len() {
                    return Err("jsonl eol truncated");
                }
                eol_ov.insert(prev_e, Eol::from_u8(input[pos])?);
                pos += 1;
            }
            let sid_buf = read_bytes_lp(input, &mut pos)?;
            let mut spos = 0usize;
            let mut schema_ids = Vec::with_capacity(num_lines);
            for _ in 0..num_lines {
                schema_ids.push(read_varint(sid_buf, &mut spos)? as usize);
            }
            let fb_buf = read_bytes_lp(input, &mut pos)?;
            let fb_col = decode_columns_all(&[fb_buf])?.pop().unwrap();
            let mut key_col_bufs = Vec::with_capacity(n_keys);
            for _ in 0..n_keys {
                key_col_bufs.push(read_bytes_lp(input, &mut pos)?);
            }
            let key_cols = decode_columns_all(&key_col_bufs)?;
            let mut cursors = vec![0usize; n_keys];
            let mut fb_cur = 0usize;

            let mut out = Vec::with_capacity(num_lines * 64);
            for (li, &sid) in schema_ids.iter().enumerate() {
                if sid == 0 {
                    out.extend_from_slice(fb_col.get(fb_cur));
                    fb_cur += 1;
                } else {
                    let (style, kids) = schemas.get(sid - 1).ok_or("bad schema id")?;
                    let kv_sep: &[u8] = if *style == 1 { b": " } else { b":" };
                    let item_sep: &[u8] = if *style == 1 { b", " } else { b"," };
                    out.push(b'{');
                    for (idx, &kid) in kids.iter().enumerate() {
                        if idx > 0 {
                            out.extend_from_slice(item_sep);
                        }
                        out.push(b'"');
                        out.extend_from_slice(key_names[kid]);
                        out.push(b'"');
                        out.extend_from_slice(kv_sep);
                        let c = cursors[kid];
                        out.extend_from_slice(key_cols[kid].get(c));
                        cursors[kid] = c + 1;
                    }
                    out.push(b'}');
                }
                let eol = eol_ov.get(&li).copied().unwrap_or(default_eol);
                out.extend_from_slice(eol.bytes());
            }
            Ok(out)
        }
        _ => Err("unknown v2 envelope"),
    }
}
