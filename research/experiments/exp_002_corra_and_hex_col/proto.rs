//! Self-contained native Rust (`rustc -O --crate-type cdylib`) prototype for `exp_002`.
//! Ablates three reversible, strictly bijective column-level mechanisms on top of a
//! `tfs`-equivalent Tabular + JSONL baseline:
//!   - bit 0 (FEAT_CORRA):    Cross-Scale Corra horizontal cross-column diffs
//!   - bit 1 (FEAT_HEX):      Reversible Hex/UUID binary (+ delta for <=16-nibble hex)
//!   - bit 2 (FEAT_RAWDELIM): Sentinel-delimited raw string column (no length array)

use std::collections::HashMap;
use std::io::Write;
use std::slice;

const FEAT_CORRA: u32 = 1 << 0;
const FEAT_HEX: u32 = 1 << 1;
const FEAT_RAWDELIM: u32 = 1 << 2;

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

// ---------- FFI ABI for Python ctypes ----------

#[repr(C)]
pub struct BufOut {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
    pub ok: i32,
}

#[no_mangle]
pub unsafe extern "C" fn exp002_encode(data: *const u8, len: usize, features: u32) -> BufOut {
    let input = if len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(data, len)
    };
    let mut out = encode_bytes(input, features);
    let ptr = out.as_mut_ptr();
    let out_len = out.len();
    let cap = out.capacity();
    std::mem::forget(out);
    BufOut {
        ptr,
        len: out_len,
        cap,
        ok: 1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn exp002_decode(data: *const u8, len: usize) -> BufOut {
    let input = if len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(data, len)
    };
    match decode_bytes(input) {
        Ok(mut out) => {
            let ptr = out.as_mut_ptr();
            let out_len = out.len();
            let cap = out.capacity();
            std::mem::forget(out);
            BufOut {
                ptr,
                len: out_len,
                cap,
                ok: 1,
            }
        }
        Err(_) => BufOut {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
            ok: 0,
        },
    }
}

#[no_mangle]
pub unsafe extern "C" fn exp002_free(ptr: *mut u8, len: usize, cap: usize) {
    if !ptr.is_null() {
        let _ = Vec::from_raw_parts(ptr, len, cap);
    }
}

// ---------- Low-level varint / zigzag / canonical numeric helpers ----------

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
fn varint_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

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
    let _ = write!(
        out,
        "{int_part}.{:0width$}",
        frac_part,
        width = scale as usize
    );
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

// ---------- Column Encoders (base + RawDelim + HexBinary + Corra HorizDiff) ----------

#[derive(Clone)]
struct NumericCol {
    scale: u8, // 0 = i64 int, 1..=9 = fixed decimal
    vals: Vec<i64>,
}

fn try_parse_numeric_col(values: &[&[u8]]) -> Option<NumericCol> {
    let n = values.len();
    if n == 0 {
        return None;
    }
    let sample_n = n.min(512);
    let step = (n / sample_n).max(1);

    // Try canonical i64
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

    // Try canonical fixed decimal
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
        let diff = (target_scale - ref_scale) as u32;
        let mult = 10i64.checked_pow(diff)?;
        v_ref.checked_mul(mult)
    } else {
        let diff = (ref_scale - target_scale) as u32;
        let div = 10i64.checked_pow(diff)?;
        Some(v_ref / div)
    }
}

struct CorraPlan {
    /// target_col -> (ref_col, use_vdelta_on_residual)
    parents: HashMap<usize, (usize, bool)>,
}

fn build_corra_plan(num_cols: &[Option<NumericCol>]) -> CorraPlan {
    let mut parents = HashMap::new();
    let present: Vec<usize> = num_cols
        .iter()
        .enumerate()
        .filter_map(|(i, c)| c.as_ref().map(|_| i))
        .collect();
    if present.len() < 2 {
        return CorraPlan { parents };
    }
    let n = num_cols[present[0]].as_ref().unwrap().vals.len();
    if n < 16 {
        return CorraPlan { parents };
    }

    let sample_n = n.min(1024);
    let step = (n / sample_n).max(1);
    let sample_idx: Vec<usize> = (0..n).step_by(step).take(sample_n).collect();

    // Compute each numeric column's self varint cost on sample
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

    // Score all directed pairs (ref -> target), including cross-scale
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
            let (edge_c, use_vdelta) = if del_b < raw_b {
                (del_b, true)
            } else {
                (raw_b, false)
            };
            // Require >= 15% varint byte reduction on sample
            if edge_c * 100 <= base_c * 85 {
                let saving = base_c - edge_c;
                candidates.push((saving, ri, ti, use_vdelta));
            }
        }
    }

    // Greedily pick highest-saving acyclic directed forest
    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    for (_saving, ri, ti, use_vdelta) in candidates {
        if parents.contains_key(&ti) {
            continue;
        }
        // Check cycle: walk up from ri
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

    CorraPlan { parents }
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
        let res = target.vals[i].checked_sub(pred)?;
        res_vals.push(res);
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
        let v = if use_vdelta {
            let d = if i == 0 { r } else { r.wrapping_sub(prev) };
            prev = r;
            d
        } else {
            r
        };
        write_varint(zigzag_encode(v), &mut out);
    }
    Some(out)
}

#[derive(Clone, Copy)]
struct HexSpec {
    quoted: bool,
    uppercase: bool,
    uuid_hyphens: bool,
    fixed_hex_chars: u8, // 0 = variable even-length; 4..=64 = fixed hex char count (even or odd!)
}

fn check_canonical_hex(raw: &[u8], spec: HexSpec) -> Option<Vec<u8>> {
    let s = if spec.quoted {
        if raw.len() < 2 || raw[0] != b'"' || raw[raw.len() - 1] != b'"' {
            return None;
        }
        &raw[1..raw.len() - 1]
    } else {
        raw
    };

    if spec.uuid_hyphens {
        if s.len() != 36
            || s[8] != b'-'
            || s[13] != b'-'
            || s[18] != b'-'
            || s[23] != b'-'
        {
            return None;
        }
        let mut out = Vec::with_capacity(16);
        let mut hi: Option<u8> = None;
        for (idx, &b) in s.iter().enumerate() {
            if idx == 8 || idx == 13 || idx == 18 || idx == 23 {
                continue;
            }
            let nib = hex_nibble(b, spec.uppercase)?;
            if let Some(h) = hi {
                out.push((h << 4) | nib);
                hi = None;
            } else {
                hi = Some(nib);
            }
        }
        return Some(out);
    }

    if spec.fixed_hex_chars > 0 {
        if s.len() != spec.fixed_hex_chars as usize {
            return None;
        }
    } else if s.len() < 4 || s.len() % 2 != 0 {
        return None;
    }

    let odd = s.len() % 2 == 1;
    let mut out = Vec::with_capacity((s.len() + 1) / 2);
    let mut i = 0;
    if odd {
        let nib = hex_nibble(s[0], spec.uppercase)?;
        out.push(nib);
        i = 1;
    }
    while i < s.len() {
        let h = hex_nibble(s[i], spec.uppercase)?;
        let l = hex_nibble(s[i + 1], spec.uppercase)?;
        out.push((h << 4) | l);
        i += 2;
    }
    Some(out)
}

fn try_encode_hex_binary(values: &[&[u8]]) -> Option<Vec<u8>> {
    let n = values.len();
    if n < 16 {
        return None;
    }
    let sample_n = n.min(512);
    let step = (n / sample_n).max(1);

    // Inspect sample for dominant quote/case/uuid/length signature
    let mut quoted_cnt = 0usize;
    let mut lower_af = 0usize;
    let mut upper_af = 0usize;
    let mut uuid_cnt = 0usize;
    let mut len_counts: HashMap<usize, usize> = HashMap::new();
    let mut checked = 0usize;

    for i in (0..n).step_by(step).take(sample_n) {
        let raw = values[i];
        checked += 1;
        let is_q = raw.len() >= 2 && raw[0] == b'"' && raw[raw.len() - 1] == b'"';
        if is_q {
            quoted_cnt += 1;
        }
        let s = if is_q { &raw[1..raw.len() - 1] } else { raw };
        if s.len() == 36 && s[8] == b'-' && s[13] == b'-' && s[18] == b'-' && s[23] == b'-' {
            uuid_cnt += 1;
        }
        for &b in s {
            if (b'a'..=b'f').contains(&b) {
                lower_af += 1;
            } else if (b'A'..=b'F').contains(&b) {
                upper_af += 1;
            }
        }
        *len_counts.entry(s.len()).or_insert(0) += 1;
    }

    let quoted = quoted_cnt * 10 >= checked * 9;
    let uuid_hyphens = uuid_cnt * 10 >= checked * 9;
    // Must see actual hex letters a-f / A-F so we don't grab pure decimal strings (like zip codes "02138")
    if lower_af == 0 && upper_af == 0 {
        return None;
    }
    let uppercase = upper_af > lower_af;

    let fixed_hex_chars = if uuid_hyphens {
        32u8
    } else {
        let (&best_len, &best_cnt) = len_counts.iter().max_by_key(|&(_, &c)| c)?;
        if best_cnt * 10 >= checked * 9 && (4..=64).contains(&best_len) {
            best_len as u8
        } else {
            0u8
        }
    };

    let spec = HexSpec {
        quoted,
        uppercase,
        uuid_hyphens,
        fixed_hex_chars,
    };

    // Verify >= 90% sample match before full pass
    let sample_ok = (0..n)
        .step_by(step)
        .take(sample_n)
        .filter(|&i| check_canonical_hex(values[i], spec).is_some())
        .count();
    if sample_ok * 10 < checked * 9 {
        return None;
    }

    // Full encode with exact outlier lane (abort if outliers > 10%)
    let max_outliers = (n / 10).max(2);
    let mut outlier_rows: Vec<usize> = Vec::new();
    let mut outlier_vals: Vec<&[u8]> = Vec::new();
    let mut bin_rows: Vec<Vec<u8>> = Vec::with_capacity(n);

    for (i, &raw) in values.iter().enumerate() {
        if let Some(bytes) = check_canonical_hex(raw, spec) {
            bin_rows.push(bytes);
        } else {
            outlier_rows.push(i);
            outlier_vals.push(raw);
            if outlier_rows.len() > max_outliers {
                return None;
            }
        }
    }

    let can_delta_u64 = !uuid_hyphens && fixed_hex_chars > 0 && fixed_hex_chars <= 16;
    let mut use_delta_u64 = false;
    let mut u64_vals: Vec<u64> = Vec::new();

    if can_delta_u64 && !bin_rows.is_empty() {
        let byte_len = ((fixed_hex_chars as usize) + 1) / 2;
        u64_vals.reserve(bin_rows.len());
        let mut raw_total = bin_rows.len() * byte_len;
        let mut delta_total = 0usize;
        let mut prev = 0i64;
        for (k, b) in bin_rows.iter().enumerate() {
            let mut v = 0u64;
            for &x in b {
                v = (v << 8) | (x as u64);
            }
            u64_vals.push(v);
            let cur = v as i64;
            let d = if k == 0 { cur } else { cur.wrapping_sub(prev) };
            prev = cur;
            delta_total += varint_len(zigzag_encode(d));
        }
        // Only delta-encode when deltas actually shrink byte size (sorted/semi-sorted hex prefixes)
        if delta_total * 100 <= raw_total * 92 {
            use_delta_u64 = true;
        }
        let _ = &mut raw_total;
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
    if fixed_hex_chars == 0 {
        flags |= 0x10;
    }

    let mut out = Vec::with_capacity(32 + n * 4);
    out.push(TAG_HEX_BINARY);
    write_varint(n as u64, &mut out);
    out.push(flags);
    out.push(fixed_hex_chars);

    // Outlier lane
    write_varint(outlier_rows.len() as u64, &mut out);
    let mut prev_o = 0usize;
    for &r in &outlier_rows {
        write_varint((r - prev_o) as u64, &mut out);
        prev_o = r;
    }
    for &ov in &outlier_vals {
        write_bytes_lp(ov, &mut out);
    }

    // Main canonical binary payload
    if use_delta_u64 {
        let mut prev = 0i64;
        for (k, &v) in u64_vals.iter().enumerate() {
            let cur = v as i64;
            let d = if k == 0 { cur } else { cur.wrapping_sub(prev) };
            prev = cur;
            write_varint(zigzag_encode(d), &mut out);
        }
    } else if fixed_hex_chars == 0 {
        for b in &bin_rows {
            write_varint(b.len() as u64, &mut out);
        }
        for b in &bin_rows {
            out.extend_from_slice(b);
        }
    } else {
        for b in &bin_rows {
            out.extend_from_slice(b);
        }
    }

    Some(out)
}

fn lcp_len(a: &[u8], b: &[u8]) -> usize {
    let max = a.len().min(b.len());
    let mut i = 0;
    while i < max && a[i] == b[i] {
        i += 1;
    }
    i
}

fn encode_raw_split(values: &[&[u8]]) -> Vec<u8> {
    let data_len: usize = values.iter().map(|v| v.len()).sum();
    let mut out = Vec::with_capacity(16 + values.len() + data_len);
    out.push(TAG_RAW_SPLIT);
    write_varint(values.len() as u64, &mut out);
    for &v in values {
        write_varint(v.len() as u64, &mut out);
    }
    for &v in values {
        out.extend_from_slice(v);
    }
    out
}

fn encode_raw_delim_or_split(values: &[&[u8]]) -> Vec<u8> {
    let n = values.len();
    if n < 16 {
        return encode_raw_split(values);
    }
    // Length-variance gate (from exp_002 mid-run diagnosis):
    // On fixed/near-fixed length or very short columns (e.g., 5-char zip codes / padded IDs),
    // RawSplit's length array collapses via RLE/FSE to near-zero bytes without inserting
    // delimiter noise. Only activate RawDelim for genuinely variable-length text columns.
    let sample_n = n.min(1024);
    let step = (n / sample_n).max(1);
    let mut len_counts: HashMap<usize, usize> = HashMap::new();
    let mut sum_len = 0usize;
    let mut checked = 0usize;
    for i in (0..n).step_by(step).take(sample_n) {
        let l = values[i].len();
        sum_len += l;
        *len_counts.entry(l).or_insert(0) += 1;
        checked += 1;
    }
    let max_freq = len_counts.values().copied().max().unwrap_or(0);
    if sum_len < checked * 8 || max_freq * 10 >= checked * 7 {
        return encode_raw_split(values);
    }

    // Single pass to check which of [\n, \0, 0x1f, 0x1e] appear anywhere in values
    let mut mask = 0u8; // bit 0: \n, bit 1: \0, bit 2: 0x1f, bit 3: 0x1e
    let mut data_len = 0usize;
    for &v in values {
        data_len += v.len();
        if mask != 0x0f {
            for &b in v {
                match b {
                    b'\n' => mask |= 1,
                    0 => mask |= 2,
                    0x1f => mask |= 4,
                    0x1e => mask |= 8,
                    _ => {}
                }
            }
        }
    }
    let delim = if mask & 1 == 0 {
        Some(b'\n')
    } else if mask & 2 == 0 {
        Some(0u8)
    } else if mask & 4 == 0 {
        Some(0x1fu8)
    } else if mask & 8 == 0 {
        Some(0x1eu8)
    } else {
        None
    };

    if let Some(d) = delim {
        let mut out = Vec::with_capacity(16 + data_len + n);
        out.push(TAG_RAW_DELIM);
        write_varint(n as u64, &mut out);
        out.push(d);
        for (i, &v) in values.iter().enumerate() {
            if i > 0 {
                out.push(d);
            }
            out.extend_from_slice(v);
        }
        out
    } else {
        encode_raw_split(values)
    }
}

fn encode_column_single(values: &[&[u8]], features: u32) -> Vec<u8> {
    let n = values.len();
    if n == 0 {
        return encode_raw_split(values);
    }

    // 1. Const
    let first = values[0];
    if values.iter().all(|&v| v == first) {
        let mut out = Vec::with_capacity(16 + first.len());
        out.push(TAG_CONST);
        write_varint(n as u64, &mut out);
        write_bytes_lp(first, &mut out);
        return out;
    }

    let sample_n = n.min(1024);
    let step = (n / sample_n).max(1);

    // 2. Canonical i64 / FixedDec
    if let Some(nc) = try_parse_numeric_col(values) {
        return encode_numeric_self(&nc);
    }

    // 3. RLE
    let mut runs = 1usize;
    for i in 1..n.min(2048) {
        if values[i] != values[i - 1] {
            runs += 1;
        }
    }
    if n >= 32 && runs * 4 < n.min(2048) {
        return encode_rle(values);
    }

    // 4. Dictionary (low/medium cardinality)
    if n >= 16 {
        let mut sample_uniq = HashMap::<&[u8], ()>::new();
        let mut checked = 0usize;
        for i in (0..n).step_by(step).take(sample_n) {
            sample_uniq.insert(values[i], ());
            checked += 1;
        }
        if sample_uniq.len() * 10 <= checked * 4 {
            if let Some(enc) = try_encode_dict(values) {
                return enc;
            }
        }
    }

    // 5. Reversible Hex / UUID Binary (H10) — tried on high-cardinality strings before FrontCode/Raw
    if (features & FEAT_HEX) != 0 {
        if let Some(enc) = try_encode_hex_binary(values) {
            return enc;
        }
    }

    // 6. FrontCode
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

    // 7. RawDelim vs RawSplit
    if (features & FEAT_RAWDELIM) != 0 {
        encode_raw_delim_or_split(values)
    } else {
        encode_raw_split(values)
    }
}

fn encode_numeric_self(nc: &NumericCol) -> Vec<u8> {
    let n = nc.vals.len();
    if nc.scale == 0 {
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
        out.push(if use_delta { TAG_INT_DELTA } else { TAG_INT_RAW });
        write_varint(n as u64, &mut out);
        let mut prev = 0i64;
        for (i, &x) in nc.vals.iter().enumerate() {
            let val = if use_delta {
                let d = if i == 0 { x } else { x.wrapping_sub(prev) };
                prev = x;
                d
            } else {
                x
            };
            write_varint(zigzag_encode(val), &mut out);
        }
        out
    } else {
        let mut out = Vec::with_capacity(16 + n * 2);
        out.push(TAG_FIXED_DEC_DELTA);
        write_varint(n as u64, &mut out);
        out.push(nc.scale);
        let mut prev = 0i64;
        for (i, &x) in nc.vals.iter().enumerate() {
            let d = if i == 0 { x } else { x.wrapping_sub(prev) };
            prev = x;
            write_varint(zigzag_encode(d), &mut out);
        }
        out
    }
}

fn encode_rle(values: &[&[u8]]) -> Vec<u8> {
    let mut run_vals = Vec::new();
    let mut run_lens = Vec::new();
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
    out.push(TAG_RLE);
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
    let mut out = Vec::with_capacity(16 + ids.len() * 2);
    out.push(TAG_DICT);
    write_varint(values.len() as u64, &mut out);
    write_varint(dict.len() as u64, &mut out);
    for &dv in &dict {
        write_varint(dv.len() as u64, &mut out);
    }
    for &dv in &dict {
        out.extend_from_slice(dv);
    }
    for id in ids {
        write_varint(id as u64, &mut out);
    }
    Some(out)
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
    out.push(TAG_FRONT_CODE);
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

// ---------- Column Decoder (supports topological HorizDiff decoding) ----------

struct DecodedCol {
    data: Vec<u8>,
    spans: Vec<(u32, u32)>,
    nums: Option<Vec<i64>>, // cached when numeric so HorizDiff dependents skip ASCII re-parsing
}

impl DecodedCol {
    #[inline]
    fn get(&self, idx: usize) -> &[u8] {
        let (s, l) = self.spans[idx];
        &self.data[s as usize..(s + l) as usize]
    }
}

fn decode_columns_all(col_bufs: &[&[u8]]) -> Result<Vec<DecodedCol>, &'static str> {
    let m = col_bufs.len();
    let mut decoded: Vec<Option<DecodedCol>> = (0..m).map(|_| None).collect();
    let mut visiting = vec![false; m];

    fn decode_one(
        idx: usize,
        col_bufs: &[&[u8]],
        decoded: &mut [Option<DecodedCol>],
        visiting: &mut [bool],
    ) -> Result<(), &'static str> {
        if decoded[idx].is_some() {
            return Ok(());
        }
        if visiting[idx] {
            return Err("cyclic horiz_diff reference");
        }
        visiting[idx] = true;
        let buf = col_bufs[idx];
        if buf.is_empty() {
            return Err("empty col buf");
        }
        let tag = buf[0];
        let mut pos = 1usize;
        let n = read_varint(buf, &mut pos)? as usize;

        let res = match tag {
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
                DecodedCol {
                    data,
                    spans,
                    nums: None,
                }
            }
            TAG_RAW_DELIM => {
                if pos >= buf.len() {
                    return Err("raw delim missing sentinel");
                }
                let d = buf[pos];
                pos += 1;
                let data = buf[pos..].to_vec();
                let mut spans = Vec::with_capacity(n);
                let mut start = 0usize;
                for (i, &b) in data.iter().enumerate() {
                    if b == d {
                        spans.push((start as u32, (i - start) as u32));
                        start = i + 1;
                    }
                }
                if n > 0 {
                    spans.push((start as u32, (data.len() - start) as u32));
                }
                if spans.len() != n {
                    return Err("raw delim row count mismatch");
                }
                DecodedCol {
                    data,
                    spans,
                    nums: None,
                }
            }
            TAG_CONST => {
                let val = read_bytes_lp(buf, &mut pos)?;
                let data = val.to_vec();
                let spans = vec![(0u32, data.len() as u32); n];
                DecodedCol {
                    data,
                    spans,
                    nums: None,
                }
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
                DecodedCol {
                    data,
                    spans,
                    nums: None,
                }
            }
            TAG_INT_DELTA | TAG_INT_RAW => {
                let is_delta = tag == TAG_INT_DELTA;
                let mut data = Vec::with_capacity(n * 6);
                let mut spans = Vec::with_capacity(n);
                let mut nums = Vec::with_capacity(n);
                let mut prev = 0i64;
                for i in 0..n {
                    let z = zigzag_decode(read_varint(buf, &mut pos)?);
                    let v = if is_delta && i > 0 {
                        prev.wrapping_add(z)
                    } else {
                        z
                    };
                    prev = v;
                    nums.push(v);
                    let s = data.len();
                    let _ = write!(data, "{v}");
                    spans.push((s as u32, (data.len() - s) as u32));
                }
                DecodedCol {
                    data,
                    spans,
                    nums: Some(nums),
                }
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
                DecodedCol {
                    data,
                    spans,
                    nums: Some(nums),
                }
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
                DecodedCol {
                    data,
                    spans,
                    nums: None,
                }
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
                DecodedCol {
                    data,
                    spans,
                    nums: None,
                }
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
                let var_len = (flags & 0x10) != 0;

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

                let n_canon = n.checked_sub(n_out).ok_or("hex outlier count > n")?;
                let mut var_blens = Vec::new();
                if var_len {
                    var_blens.reserve(n_canon);
                    for _ in 0..n_canon {
                        var_blens.push(read_varint(buf, &mut pos)? as usize);
                    }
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
                            let u = cur as u64;
                            let be = u.to_be_bytes();
                            tmp_bytes[..fixed_byte_len]
                                .copy_from_slice(&be[8 - fixed_byte_len..]);
                            &tmp_bytes[..fixed_byte_len]
                        } else {
                            let bl = if var_len { var_blens[ci] } else { fixed_byte_len };
                            if pos + bl > buf.len() {
                                return Err("hex payload oob");
                            }
                            let s = &buf[pos..pos + bl];
                            pos += bl;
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
                DecodedCol {
                    data,
                    spans,
                    nums: None,
                }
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

                // Ensure ref column is decoded first
                decode_one(ref_idx, col_bufs, decoded, visiting)?;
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
                    let r = if use_vdelta && i > 0 {
                        prev_r.wrapping_add(z)
                    } else {
                        z
                    };
                    prev_r = r;
                    let pred = scale_pred(ref_nums[i], ref_scale, target_scale)
                        .ok_or("horiz diff scale overflow")?;
                    let v = pred.checked_add(r).ok_or("horiz diff add overflow")?;
                    nums.push(v);
                    let start = data.len();
                    format_canonical_fixed_dec(v, target_scale, &mut data);
                    spans.push((start as u32, (data.len() - start) as u32));
                }
                DecodedCol {
                    data,
                    spans,
                    nums: Some(nums),
                }
            }
            _ => return Err("unknown col tag"),
        };

        visiting[idx] = false;
        decoded[idx] = Some(res);
        Ok(())
    }

    for i in 0..m {
        decode_one(i, col_bufs, &mut decoded, &mut visiting)?;
    }
    Ok(decoded.into_iter().map(|x| x.unwrap()).collect())
}

// ---------- Tabular (CSV/TSV) Codec ----------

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

struct ParsedRow<'a> {
    fields: Vec<&'a [u8]>,
    raw_line: &'a [u8],
    eol: Eol,
}

fn parse_csv_rows<'a>(data: &'a [u8], delim: u8, max_rows: usize) -> Option<Vec<ParsedRow<'a>>> {
    let mut rows = Vec::new();
    let mut i = 0usize;
    let n = data.len();
    'outer: while i < n && rows.len() < max_rows {
        let row_start = i;
        let mut fields = Vec::new();
        let mut field_start = i;
        let mut in_quotes = false;
        while i < n {
            let b = data[i];
            if in_quotes {
                if b == b'"' {
                    if i + 1 < n && data[i + 1] == b'"' {
                        i += 2;
                        continue;
                    } else {
                        in_quotes = false;
                    }
                }
                i += 1;
            } else if b == b'"' && i == field_start {
                in_quotes = true;
                i += 1;
            } else if b == delim {
                fields.push(&data[field_start..i]);
                i += 1;
                field_start = i;
            } else if b == b'\n' {
                fields.push(&data[field_start..i]);
                let raw_line = &data[row_start..i];
                i += 1;
                rows.push(ParsedRow {
                    fields,
                    raw_line,
                    eol: Eol::Lf,
                });
                continue 'outer;
            } else if b == b'\r' && i + 1 < n && data[i + 1] == b'\n' {
                fields.push(&data[field_start..i]);
                let raw_line = &data[row_start..i];
                i += 2;
                rows.push(ParsedRow {
                    fields,
                    raw_line,
                    eol: Eol::CrLf,
                });
                continue 'outer;
            } else {
                i += 1;
            }
        }
        if in_quotes {
            return None;
        }
        fields.push(&data[field_start..n]);
        rows.push(ParsedRow {
            fields,
            raw_line: &data[row_start..n],
            eol: Eol::None,
        });
    }
    Some(rows)
}

fn strip_comment_preamble(data: &[u8]) -> (&[u8], &[u8]) {
    let mut pos = 0;
    while pos < data.len() && data[pos] == b'#' {
        if let Some(rel) = data[pos..].iter().position(|&b| b == b'\n') {
            pos += rel + 1;
        } else {
            pos = data.len();
            break;
        }
    }
    (&data[..pos], &data[pos..])
}

fn detect_csv_delim(body: &[u8]) -> Option<u8> {
    for delim in *b",\t" {
        if let Some(rows) = parse_csv_rows(body, delim, 64) {
            if rows.len() >= 3 && rows[0].fields.len() >= 2 {
                let c0 = rows[0].fields.len();
                let matching = rows[1..].iter().filter(|r| r.fields.len() == c0).count();
                if matching * 10 >= (rows.len() - 1) * 8 {
                    return Some(delim);
                }
            }
        }
    }
    None
}

fn try_encode_tabular(data: &[u8], features: u32) -> Option<Vec<u8>> {
    let (preamble, body) = strip_comment_preamble(data);
    let delim = detect_csv_delim(body)?;
    let rows = parse_csv_rows(body, delim, usize::MAX)?;
    if rows.len() < 3 {
        return None;
    }
    let ncols = rows[0].fields.len();
    if ncols < 2 {
        return None;
    }

    // Separate header row from data rows (exact tfs-core behavior)
    let header_raw = rows[0].raw_line;
    let header_eol = rows[0].eol;
    let data_rows = &rows[1..];
    let num_rows = data_rows.len();

    let mut lf_cnt = 0usize;
    let mut crlf_cnt = 0usize;
    for r in data_rows {
        match r.eol {
            Eol::Lf => lf_cnt += 1,
            Eol::CrLf => crlf_cnt += 1,
            Eol::None => {}
        }
    }
    let default_eol = if crlf_cnt > lf_cnt {
        Eol::CrLf
    } else {
        Eol::Lf
    };

    let mut non_default_eols: Vec<(usize, Eol)> = Vec::new();
    let mut ragged_rows: Vec<(usize, &[u8])> = Vec::new();
    let mut cols: Vec<Vec<&[u8]>> = (0..ncols).map(|_| Vec::with_capacity(num_rows)).collect();

    for (ri, r) in data_rows.iter().enumerate() {
        if r.eol != default_eol {
            non_default_eols.push((ri, r.eol));
        }
        if r.fields.len() == ncols {
            for c in 0..ncols {
                cols[c].push(r.fields[c]);
            }
        } else {
            ragged_rows.push((ri, r.raw_line));
        }
    }
    if ragged_rows.len() * 10 > num_rows * 2 {
        return None;
    }

    // Optional Corra horizontal correlation plan (H2)
    let mut encoded_cols: Vec<Vec<u8>> = Vec::with_capacity(ncols);
    if (features & FEAT_CORRA) != 0 {
        let num_cols: Vec<Option<NumericCol>> =
            cols.iter().map(|col| try_parse_numeric_col(col)).collect();
        let plan = build_corra_plan(&num_cols);
        for c in 0..ncols {
            if let Some(&(ref_c, use_vdelta)) = plan.parents.get(&c) {
                if let (Some(tc), Some(rc)) = (&num_cols[c], &num_cols[ref_c]) {
                    if let Some(enc) = try_encode_horiz_diff(tc, ref_c, rc, use_vdelta) {
                        encoded_cols.push(enc);
                        continue;
                    }
                }
            }
            if let Some(nc) = &num_cols[c] {
                // Check Const first before Int/FixedDec (preserves tfs Const win!)
                let first = cols[c][0];
                if cols[c].iter().all(|&v| v == first) {
                    encoded_cols.push(encode_column_single(&cols[c], features));
                } else {
                    encoded_cols.push(encode_numeric_self(nc));
                }
            } else {
                encoded_cols.push(encode_column_single(&cols[c], features));
            }
        }
    } else {
        for col in &cols {
            encoded_cols.push(encode_column_single(col, features));
        }
    }

    let mut out = Vec::with_capacity(data.len() / 2 + 128);
    out.push(ENVELOPE_TABULAR);
    out.push(delim);
    out.push(header_eol as u8);
    out.push(default_eol as u8);
    write_varint(ncols as u64, &mut out);
    write_varint(num_rows as u64, &mut out);
    write_bytes_lp(preamble, &mut out);
    write_bytes_lp(header_raw, &mut out);

    write_varint(non_default_eols.len() as u64, &mut out);
    let mut prev_e = 0usize;
    for &(ri, e) in &non_default_eols {
        write_varint((ri - prev_e) as u64, &mut out);
        prev_e = ri;
        out.push(e as u8);
    }

    write_varint(ragged_rows.len() as u64, &mut out);
    let mut prev_r = 0usize;
    for &(ri, raw) in &ragged_rows {
        write_varint((ri - prev_r) as u64, &mut out);
        prev_r = ri;
        write_bytes_lp(raw, &mut out);
    }

    for ec in &encoded_cols {
        write_bytes_lp(ec, &mut out);
    }
    Some(out)
}

fn decode_tabular(buf: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut pos = 1usize;
    if pos + 3 > buf.len() {
        return Err("tabular hdr truncated");
    }
    let delim = buf[pos];
    let header_eol = Eol::from_u8(buf[pos + 1])?;
    let default_eol = Eol::from_u8(buf[pos + 2])?;
    pos += 3;
    let ncols = read_varint(buf, &mut pos)? as usize;
    let num_rows = read_varint(buf, &mut pos)? as usize;
    let preamble = read_bytes_lp(buf, &mut pos)?;
    let header_raw = read_bytes_lp(buf, &mut pos)?;

    let n_eols = read_varint(buf, &mut pos)? as usize;
    let mut eol_ov: HashMap<usize, Eol> = HashMap::with_capacity(n_eols);
    let mut prev_e = 0usize;
    for _ in 0..n_eols {
        prev_e += read_varint(buf, &mut pos)? as usize;
        if pos >= buf.len() {
            return Err("eol ov truncated");
        }
        eol_ov.insert(prev_e, Eol::from_u8(buf[pos])?);
        pos += 1;
    }

    let n_rag = read_varint(buf, &mut pos)? as usize;
    let mut rag_ov: HashMap<usize, &[u8]> = HashMap::with_capacity(n_rag);
    let mut prev_r = 0usize;
    for _ in 0..n_rag {
        prev_r += read_varint(buf, &mut pos)? as usize;
        rag_ov.insert(prev_r, read_bytes_lp(buf, &mut pos)?);
    }

    let mut col_bufs = Vec::with_capacity(ncols);
    for _ in 0..ncols {
        col_bufs.push(read_bytes_lp(buf, &mut pos)?);
    }
    let decoded = decode_columns_all(&col_bufs)?;

    let mut out = Vec::with_capacity(preamble.len() + header_raw.len() + num_rows * 32);
    out.extend_from_slice(preamble);
    out.extend_from_slice(header_raw);
    out.extend_from_slice(header_eol.bytes());

    let mut valid_idx = 0usize;
    for r in 0..num_rows {
        if let Some(&raw) = rag_ov.get(&r) {
            out.extend_from_slice(raw);
        } else {
            for c in 0..ncols {
                if c > 0 {
                    out.push(delim);
                }
                out.extend_from_slice(decoded[c].get(valid_idx));
            }
            valid_idx += 1;
        }
        let eol = eol_ov.get(&r).copied().unwrap_or(default_eol);
        out.extend_from_slice(eol.bytes());
    }
    Ok(out)
}

// ---------- JSONL Codec (exact tfs-core schema-shape shredder) ----------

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
            while i < limit && buf[i] != b',' && buf[i] != b'}' && buf[i] != b' ' && buf[i] != b'\t'
            {
                i += 1;
            }
            if i > start {
                Some(i)
            } else {
                None
            }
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

fn try_encode_jsonl(data: &[u8], features: u32) -> Option<Vec<u8>> {
    // Split lines preserving exact EOL
    let mut lines: Vec<(&[u8], Eol)> = Vec::new();
    let mut pos = 0usize;
    let n = data.len();
    while pos < n {
        if let Some(rel) = data[pos..].iter().position(|&b| b == b'\n') {
            let nl = pos + rel;
            if nl > pos && data[nl - 1] == b'\r' {
                lines.push((&data[pos..nl - 1], Eol::CrLf));
            } else {
                lines.push((&data[pos..nl], Eol::Lf));
            }
            pos = nl + 1;
        } else {
            lines.push((&data[pos..n], Eol::None));
            break;
        }
    }
    if lines.len() < 2 {
        return None;
    }

    // Quick sample check on first 32 lines
    let check = lines.len().min(32);
    let matched = lines[..check]
        .iter()
        .filter(|&&(ln, _)| scan_json_object(ln).is_some())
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

    let mut lf_cnt = 0usize;
    let mut crlf_cnt = 0usize;
    for &(_, e) in &lines {
        match e {
            Eol::Lf => lf_cnt += 1,
            Eol::CrLf => crlf_cnt += 1,
            Eol::None => {}
        }
    }
    let default_eol = if crlf_cnt > lf_cnt {
        Eol::CrLf
    } else {
        Eol::Lf
    };
    let mut non_default_eols: Vec<(usize, Eol)> = Vec::new();

    for (li, &(ln, e)) in lines.iter().enumerate() {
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
                        // Too many distinct keys; bail cleanly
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

    let mut out = Vec::with_capacity(data.len() / 2 + 128);
    out.push(ENVELOPE_JSONL);
    out.push(default_eol as u8);
    write_varint(lines.len() as u64, &mut out);

    // Key names
    write_varint(key_names.len() as u64, &mut out);
    for &kn in &key_names {
        write_bytes_lp(kn, &mut out);
    }

    // Schemas
    write_varint(schemas.len() as u64, &mut out);
    for (style, kids) in &schemas {
        out.push(*style);
        write_varint(kids.len() as u64, &mut out);
        for &kid in kids {
            write_varint(kid as u64, &mut out);
        }
    }

    // Non-default EOLs
    write_varint(non_default_eols.len() as u64, &mut out);
    let mut prev_e = 0usize;
    for &(li, e) in &non_default_eols {
        write_varint((li - prev_e) as u64, &mut out);
        prev_e = li;
        out.push(e as u8);
    }

    // Schema IDs (varint stream)
    let mut sid_buf = Vec::with_capacity(schema_ids.len());
    for &sid in &schema_ids {
        write_varint(sid as u64, &mut sid_buf);
    }
    write_bytes_lp(&sid_buf, &mut out);

    // Fallback lines column
    let fb_enc = encode_column_single(&fallback_lines, features);
    write_bytes_lp(&fb_enc, &mut out);

    // Per-key value columns (note: different keys can have different counts, so Corra only applies among equal-length numeric keys if desired; single-column encoders include HexBinary + RawDelim!)
    for col in &key_cols {
        let enc = encode_column_single(col, features);
        write_bytes_lp(&enc, &mut out);
    }
    Some(out)
}

fn decode_jsonl(buf: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut pos = 1usize;
    if pos >= buf.len() {
        return Err("jsonl hdr truncated");
    }
    let default_eol = Eol::from_u8(buf[pos])?;
    pos += 1;
    let num_lines = read_varint(buf, &mut pos)? as usize;

    let n_keys = read_varint(buf, &mut pos)? as usize;
    let mut key_names = Vec::with_capacity(n_keys);
    for _ in 0..n_keys {
        key_names.push(read_bytes_lp(buf, &mut pos)?);
    }

    let n_schemas = read_varint(buf, &mut pos)? as usize;
    let mut schemas = Vec::with_capacity(n_schemas);
    for _ in 0..n_schemas {
        if pos >= buf.len() {
            return Err("schema truncated");
        }
        let style = buf[pos];
        pos += 1;
        let nk = read_varint(buf, &mut pos)? as usize;
        let mut kids = Vec::with_capacity(nk);
        for _ in 0..nk {
            kids.push(read_varint(buf, &mut pos)? as usize);
        }
        schemas.push((style, kids));
    }

    let n_eols = read_varint(buf, &mut pos)? as usize;
    let mut eol_ov: HashMap<usize, Eol> = HashMap::with_capacity(n_eols);
    let mut prev_e = 0usize;
    for _ in 0..n_eols {
        prev_e += read_varint(buf, &mut pos)? as usize;
        if pos >= buf.len() {
            return Err("jsonl eol truncated");
        }
        eol_ov.insert(prev_e, Eol::from_u8(buf[pos])?);
        pos += 1;
    }

    let sid_buf = read_bytes_lp(buf, &mut pos)?;
    let mut spos = 0usize;
    let mut schema_ids = Vec::with_capacity(num_lines);
    for _ in 0..num_lines {
        schema_ids.push(read_varint(sid_buf, &mut spos)? as usize);
    }

    let fb_buf = read_bytes_lp(buf, &mut pos)?;
    let fb_col = decode_columns_all(&[fb_buf])?.pop().unwrap();

    let mut key_col_bufs = Vec::with_capacity(n_keys);
    for _ in 0..n_keys {
        key_col_bufs.push(read_bytes_lp(buf, &mut pos)?);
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

// ---------- Top-Level Dispatch ----------

fn encode_bytes(data: &[u8], features: u32) -> Vec<u8> {
    // Quick binary gate on prefix
    let prefix = &data[..data.len().min(4096)];
    if data.len() >= 16 && !prefix.contains(&0) {
        // Check JSONL first (lines starting with '{')
        if prefix.first() == Some(&b'{') {
            if let Some(enc) = try_encode_jsonl(data, features) {
                return enc;
            }
        }
        // Check Tabular CSV/TSV
        if let Some(enc) = try_encode_tabular(data, features) {
            return enc;
        }
    }
    let mut out = Vec::with_capacity(1 + data.len());
    out.push(ENVELOPE_RAW);
    out.extend_from_slice(data);
    out
}

fn decode_bytes(buf: &[u8]) -> Result<Vec<u8>, &'static str> {
    if buf.is_empty() {
        return Err("empty encoded buffer");
    }
    match buf[0] {
        ENVELOPE_RAW => Ok(buf[1..].to_vec()),
        ENVELOPE_TABULAR => decode_tabular(buf),
        ENVELOPE_JSONL => decode_jsonl(buf),
        _ => Err("unknown envelope tag"),
    }
}
