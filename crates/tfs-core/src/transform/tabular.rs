use serde::{Deserialize, Serialize};

use crate::container::RoundtripMode;
use crate::error::{Result, TfsError};
use crate::transform::col_enc::encode_column;
use crate::transform::EncodedTransform;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Eol {
    None = 0,
    Lf = 1,
    CrLf = 2,
}

impl Eol {
    pub fn bytes(&self) -> &'static [u8] {
        match self {
            Self::None => b"",
            Self::Lf => b"\n",
            Self::CrLf => b"\r\n",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TabularMeta {
    pub delimiter: u8,
    pub col_names: Vec<String>,
    pub has_header: bool,
    pub num_rows: usize,
    pub default_eol: Eol,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preamble: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub non_default_eols: Vec<(usize, Eol)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ragged_rows: Vec<(usize, Vec<u8>)>,
    #[serde(default)]
    pub semantic: bool,
    /// Exact raw header line bytes (excluding EOL), stored outside column streams so
    /// column-name strings never block numeric/fixed-decimal/const column encoders on chunk 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_row: Option<Vec<u8>>,
}

pub(crate) struct ParsedRow<'a> {
    pub(crate) fields: Vec<&'a [u8]>,
    pub(crate) raw_line: &'a [u8],
    pub(crate) eol: Eol,
}

/// Strict RFC-4180-aware byte-slice parser that preserves quotes verbatim and supports
/// embedded newlines inside quoted fields. Returns `None` if a quote is left unclosed at EOF.
pub(crate) fn parse_csv_rows(data: &[u8], delim: u8) -> Option<Vec<ParsedRow<'_>>> {
    parse_csv_rows_limit(data, delim, usize::MAX)
}

/// Parse at most `max_rows` complete RFC-4180 rows from `data`.
fn parse_csv_rows_limit(data: &[u8], delim: u8, max_rows: usize) -> Option<Vec<ParsedRow<'_>>> {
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
            // Unclosed quote (e.g. chunk boundary split inside a quoted multiline cell)
            return None;
        }

        // Handle final row with no trailing newline
        fields.push(&data[field_start..n]);
        rows.push(ParsedRow {
            fields,
            raw_line: &data[row_start..n],
            eol: Eol::None,
        });
    }

    Some(rows)
}

fn detect_delimiter(data: &[u8]) -> Option<u8> {
    // Inspect up to 64 lines to choose ',' vs '\t' (matches <=20% ragged tolerance)
    let mut lines = Vec::new();
    let mut pos = 0;
    while pos < data.len() && lines.len() < 64 {
        let end = memchr::memchr(b'\n', &data[pos..])
            .map(|r| pos + r)
            .unwrap_or(data.len());
        let mut ln = &data[pos..end];
        if ln.ends_with(b"\r") {
            ln = &ln[..ln.len() - 1];
        }
        if !ln.is_empty() {
            lines.push(ln);
        }
        pos = if end < data.len() { end + 1 } else { data.len() };
    }
    if lines.len() < 3 {
        return None;
    }

    for delim in *b",\t" {
        let c0 = count_unquoted(lines[0], delim);
        if c0 == 0 {
            continue;
        }
        let matching = lines[1..]
            .iter()
            .filter(|l| count_unquoted(l, delim) == c0)
            .count();
        if matching * 10 >= (lines.len() - 1) * 8 {
            return Some(delim);
        }
    }
    // RFC-4180 quote-aware fallback for CSVs with multiline quoted fields
    for delim in *b",\t" {
        if let Some(rows) = parse_csv_rows_limit(data, delim, 32) {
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

fn count_unquoted(line: &[u8], delim: u8) -> usize {
    let mut in_q = false;
    let mut cnt = 0;
    for &b in line {
        if b == b'"' {
            in_q = !in_q;
        } else if b == delim && !in_q {
            cnt += 1;
        }
    }
    cnt
}

pub(crate) fn strip_comment_preamble(data: &[u8]) -> (&[u8], &[u8]) {
    let mut pos = 0usize;
    while pos < data.len() && data[pos] == b'#' {
        if let Some(rel) = memchr::memchr(b'\n', &data[pos..]) {
            pos += rel + 1;
        } else {
            pos = data.len();
            break;
        }
    }
    (&data[..pos], &data[pos..])
}

/// Unquote a single RFC-4180 CSV header cell (`"a""b"` -> `a"b`).
pub(crate) fn unquote_csv_header(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        if inner.contains("\"\"") {
            return inner.replace("\"\"", "\"");
        }
        return inner.to_string();
    }
    s.into_owned()
}

/// Lightweight CSV/TSV header extractor for multi-chunk header propagation (`H11`).
/// Skips `#` comment preamble and parses only the first complete RFC-4180 header row
/// (plus up to 63 sample rows for delimiter disambiguation), with no 64 KB byte cap
/// and no 4-row minimum requirement.
pub fn extract_tabular_header(data: &[u8]) -> Option<(u8, Vec<String>)> {
    let (_preamble, body) = strip_comment_preamble(data);
    if body.is_empty() {
        return None;
    }

    let mut best: Option<(u8, Vec<String>, usize, usize)> = None;
    for delim in *b",\t" {
        let Some(rows) = parse_csv_rows_limit(body, delim, 64) else {
            continue;
        };
        if rows.is_empty() {
            continue;
        }
        let header_cols = rows[0].fields.len();
        if header_cols < 2 {
            continue;
        }
        let data_rows = rows.len() - 1;
        let matching = rows[1..]
            .iter()
            .filter(|r| r.fields.len() == header_cols)
            .count();
        // If there are data rows, require at least 50% to match header width (or all if 1 row).
        if data_rows > 0 && matching * 2 < data_rows {
            continue;
        }
        let names: Vec<String> = rows[0]
            .fields
            .iter()
            .map(|f| unquote_csv_header(f))
            .collect();
        let better = match &best {
            None => true,
            Some((_, _, best_match, best_cols)) => {
                (matching, header_cols) > (*best_match, *best_cols)
            }
        };
        if better {
            best = Some((delim, names, matching, header_cols));
        }
    }

    best.map(|(d, names, _, _)| (d, names))
}

/// Parse a float/decimal cell into `(scaled_value, frac_digits)` if it is a clean ASCII decimal
/// with at most `max_scale` fractional digits (accepts optional `+`/`-`, optional `.`).
fn parse_decimal_scaled(cell: &[u8], target_scale: u8) -> Option<i64> {
    if cell.is_empty() || cell.first() == Some(&b'"') {
        return None;
    }
    let (neg, rest) = match cell[0] {
        b'-' => (true, &cell[1..]),
        b'+' => (false, &cell[1..]),
        _ => (false, cell),
    };
    if rest.is_empty() {
        return None;
    }
    let (int_part, frac_part) = match memchr::memchr(b'.', rest) {
        Some(dot) => (&rest[..dot], &rest[dot + 1..]),
        None => (rest, &[][..]),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    if !int_part.iter().all(u8::is_ascii_digit) || !frac_part.iter().all(u8::is_ascii_digit) {
        return None;
    }
    // Trim insignificant trailing zeros in frac_part before checking target_scale
    let mut sig_frac = frac_part;
    while sig_frac.last() == Some(&b'0') {
        sig_frac = &sig_frac[..sig_frac.len() - 1];
    }
    if sig_frac.len() > target_scale as usize {
        return None;
    }
    let int_val: i64 = if int_part.is_empty() {
        0
    } else {
        std::str::from_utf8(int_part).ok()?.parse().ok()?
    };
    let mult = 10i64.checked_pow(target_scale as u32)?;
    let mut frac_val: i64 = 0;
    for &b in sig_frac {
        frac_val = frac_val.checked_mul(10)?.checked_add((b - b'0') as i64)?;
    }
    for _ in sig_frac.len()..(target_scale as usize) {
        frac_val = frac_val.checked_mul(10)?;
    }
    let mag = int_val.checked_mul(mult)?.checked_add(frac_val)?;
    if neg && mag != 0 {
        mag.checked_neg()
    } else {
        Some(mag)
    }
}

/// Normalize a single cell in `--semantic` mode (for non-fixed-scale columns).
fn semantic_normalize_cell(cell: &[u8]) -> Option<Vec<u8>> {
    if cell.is_empty() || cell.first() == Some(&b'"') {
        return None;
    }
    if memchr::memchr(b'.', cell).is_some()
        && cell
            .iter()
            .all(|&b| b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'+')
    {
        if let Ok(s) = std::str::from_utf8(cell) {
            if let Ok(v) = s.parse::<f64>() {
                if v.is_finite() {
                    let norm = if v == 0.0 {
                        "0".to_string()
                    } else {
                        format!("{v}")
                    };
                    if norm.as_bytes() != cell {
                        return Some(norm.into_bytes());
                    }
                }
            }
        }
    }
    None
}

/// Apply `--semantic` normalization to one data column while preserving (or harmonizing)
/// fixed-scale decimal columns so `FixedDecDelta` stays active instead of regressing.
fn semantic_normalize_column(
    col: &[&[u8]],
    owned_store: &mut Vec<Vec<u8>>,
) -> Vec<Option<usize>> {
    let n = col.len();
    let mut overrides: Vec<Option<usize>> = vec![None; n];
    if n == 0 {
        return overrides;
    }

    // Probe up to 256 evenly spaced cells to see if this is a fixed-decimal column
    let sample_n = n.min(256);
    let step = (n / sample_n).max(1);
    let mut saw_dot = false;
    let mut max_sig_scale = 0u8;
    let mut max_raw_scale = 0u8;
    let mut all_dec_candidate = true;

    for i in (0..n).step_by(step).take(sample_n) {
        let cell = col[i];
        if cell.is_empty() || cell.first() == Some(&b'"') {
            all_dec_candidate = false;
            break;
        }
        let rest = match cell[0] {
            b'-' | b'+' => &cell[1..],
            _ => cell,
        };
        if rest.is_empty() {
            all_dec_candidate = false;
            break;
        }
        if let Some(dot) = memchr::memchr(b'.', rest) {
            saw_dot = true;
            let int_p = &rest[..dot];
            let frac_p = &rest[dot + 1..];
            if !int_p.iter().all(u8::is_ascii_digit)
                || !frac_p.iter().all(u8::is_ascii_digit)
                || frac_p.len() > 9
            {
                all_dec_candidate = false;
                break;
            }
            max_raw_scale = max_raw_scale.max(frac_p.len() as u8);
            let mut sig = frac_p;
            while sig.last() == Some(&b'0') {
                sig = &sig[..sig.len() - 1];
            }
            max_sig_scale = max_sig_scale.max(sig.len() as u8);
        } else if !rest.iter().all(u8::is_ascii_digit) {
            all_dec_candidate = false;
            break;
        }
    }

    // If it's a fixed-scale decimal column, normalize to uniform scale `target_scale`
    // (preserving existing scale if uniform, or harmonizing to `max_sig_scale` if <= 6)
    if all_dec_candidate && saw_dot && max_sig_scale > 0 && max_raw_scale <= 9 {
        let target_scale = max_sig_scale.max(if max_raw_scale <= 6 { max_raw_scale } else { max_sig_scale });
        let mut parsed_all = Vec::with_capacity(n);
        let mut ok = true;
        for &cell in col {
            if let Some(v) = parse_decimal_scaled(cell, target_scale) {
                parsed_all.push(v);
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            let mut tmp = Vec::with_capacity(32);
            for (i, (&cell, v)) in col.iter().zip(parsed_all.into_iter()).enumerate() {
                tmp.clear();
                crate::transform::col_enc::format_canonical_fixed_dec(v, target_scale, &mut tmp);
                if tmp.as_slice() != cell {
                    let idx = owned_store.len();
                    owned_store.push(tmp.clone());
                    overrides[i] = Some(idx);
                }
            }
            return overrides;
        }
    }

    // Fallback: cell-wise float normalization (for non-fixed-scale or mixed columns)
    for (i, &cell) in col.iter().enumerate() {
        if let Some(norm) = semantic_normalize_cell(cell) {
            let idx = owned_store.len();
            owned_store.push(norm);
            overrides[i] = Some(idx);
        }
    }
    overrides
}

/// Encode a CSV/TSV chunk into columnar streams.
/// `known_header`: pass `Some((delim, col_names))` for continuation chunks (chunks 1..K of a large CSV).
pub fn encode_tabular(
    data: &[u8],
    mode: RoundtripMode,
    known_header: Option<(u8, &[String])>,
) -> Result<Option<EncodedTransform>> {
    let (preamble, body) = if known_header.is_none() {
        strip_comment_preamble(data)
    } else {
        (&[][..], data)
    };

    let delim = match known_header {
        Some((d, _)) => d,
        None => match detect_delimiter(body) {
            Some(d) => d,
            None => return Ok(None),
        },
    };

    let min_rows = if known_header.is_some() { 1 } else { 4 };
    let rows = match parse_csv_rows(body, delim) {
        Some(r) if r.len() >= min_rows => r,
        _ => return Ok(None),
    };

    let (has_header, col_names, data_start_row) = match known_header {
        Some((_, names)) => (false, names.to_vec(), 0usize),
        None => {
            let names: Vec<String> = rows[0]
                .fields
                .iter()
                .map(|f| unquote_csv_header(f))
                .collect();
            if names.len() < 2 {
                return Ok(None);
            }
            (true, names, 0usize)
        }
    };

    let num_cols = col_names.len();
    let num_rows = rows.len() - data_start_row;

    // Determine dominant EOL
    let mut lf_cnt = 0usize;
    let mut crlf_cnt = 0usize;
    for r in &rows[data_start_row..] {
        match r.eol {
            Eol::Lf => lf_cnt += 1,
            Eol::CrLf => crlf_cnt += 1,
            Eol::None => {}
        }
    }
    let default_eol = if mode == RoundtripMode::Semantic {
        Eol::Lf
    } else if crlf_cnt > lf_cnt {
        Eol::CrLf
    } else {
        Eol::Lf
    };

    let mut non_default_eols = Vec::new();
    let mut ragged_rows = Vec::new();
    let header_row = if has_header {
        Some(rows[0].raw_line.to_vec())
    } else {
        None
    };
    let mut cols: Vec<Vec<&[u8]>> = vec![Vec::with_capacity(num_rows); num_cols];

    for (rel_idx, row) in rows[data_start_row..].iter().enumerate() {
        if mode == RoundtripMode::Strict && row.eol != default_eol {
            non_default_eols.push((rel_idx, row.eol));
        }
        if has_header && rel_idx == 0 {
            // Header row is stored verbatim in `TabularMeta::header_row` instead of column streams.
            continue;
        }
        if row.fields.len() != num_cols {
            ragged_rows.push((rel_idx, row.raw_line.to_vec()));
            continue;
        }
        for (c, &cell) in row.fields.iter().enumerate() {
            cols[c].push(cell);
        }
    }

    // Abort if too many ragged rows (>20%)
    if ragged_rows.len() * 5 > num_rows {
        return Ok(None);
    }

    // In `--semantic` mode, normalize per-column while preserving fixed-decimal scale
    let mut owned_sem_cells: Vec<Vec<u8>> = Vec::new();
    let mut sem_overrides: Vec<Vec<Option<usize>>> = Vec::new();
    if mode == RoundtripMode::Semantic {
        sem_overrides.reserve(num_cols);
        for col in &cols {
            sem_overrides.push(semantic_normalize_column(col, &mut owned_sem_cells));
        }
        for (c, ovs) in sem_overrides.into_iter().enumerate() {
            for (r_in_c, opt_idx) in ovs.into_iter().enumerate() {
                if let Some(oidx) = opt_idx {
                    cols[c][r_in_c] = owned_sem_cells[oidx].as_slice();
                }
            }
        }
    }

    // Encode each column independently (enables Milestone 4 column pruning!)
    let mut streams = Vec::with_capacity(num_cols);
    for (c, col_vals) in cols.iter().enumerate() {
        let enc = encode_column(col_vals);
        streams.push((format!("col:{c}"), enc));
    }

    let meta = TabularMeta {
        delimiter: delim,
        col_names,
        has_header,
        num_rows,
        default_eol,
        preamble: preamble.to_vec(),
        non_default_eols,
        ragged_rows,
        semantic: mode == RoundtripMode::Semantic,
        header_row,
    };

    let mut meta_cbor = Vec::new();
    ciborium::into_writer(&meta, &mut meta_cbor)
        .map_err(|e| TfsError::InvalidFormat(format!("tabular meta encode failed: {e}")))?;

    Ok(Some(EncodedTransform {
        kind: crate::container::TransformKind::Tabular,
        meta_cbor,
        streams,
    }))
}

/// Reconstruct exact original CSV/TSV chunk bytes from `TabularMeta` + encoded column streams.
pub fn decode_tabular(meta_cbor: &[u8], col_streams: &[&[u8]]) -> Result<Vec<u8>> {
    decode_tabular_bounded(meta_cbor, col_streams, crate::transform::col_enc::MAX_COL_DATA_BYTES)
}

/// Reconstruct CSV/TSV chunk bytes with a strict decoded-output byte cap.
pub fn decode_tabular_bounded(
    meta_cbor: &[u8],
    col_streams: &[&[u8]],
    max_out_bytes: usize,
) -> Result<Vec<u8>> {
    let meta: TabularMeta = ciborium::from_reader(meta_cbor)
        .map_err(|e| TfsError::InvalidFormat(format!("tabular meta decode failed: {e}")))?;

    let num_cols = meta.col_names.len();
    if num_cols == 0 {
        return Err(TfsError::InvalidFormat("tabular chunk has 0 columns".into()));
    }
    if col_streams.len() != num_cols {
        return Err(TfsError::InvalidFormat(format!(
            "tabular stream count mismatch (expected {num_cols}, got {})",
            col_streams.len()
        )));
    }

    let mut decoded_cols = Vec::with_capacity(num_cols);
    for buf in col_streams {
        decoded_cols.push(crate::transform::col_enc::decode_column_bounded(
            buf,
            max_out_bytes,
        )?);
    }

    let col_rows = decoded_cols[0].len();
    for (ci, col) in decoded_cols.iter().enumerate() {
        if col.len() != col_rows {
            return Err(TfsError::InvalidFormat(format!(
                "tabular column {ci} length {} != column 0 length {col_rows}",
                col.len()
            )));
        }
    }
    let header_extra = usize::from(meta.header_row.is_some());
    let expected_total_rows = col_rows
        .checked_add(meta.ragged_rows.len())
        .and_then(|v| v.checked_add(header_extra))
        .ok_or_else(|| TfsError::InvalidFormat("tabular row count overflow".into()))?;
    if meta.num_rows != expected_total_rows {
        return Err(TfsError::InvalidFormat(format!(
            "tabular num_rows ({}) does not match decoded rows ({expected_total_rows})",
            meta.num_rows
        )));
    }

    let est_cap = meta
        .num_rows
        .saturating_mul(64)
        .saturating_add(meta.preamble.len())
        .min(max_out_bytes)
        .min(4 * 1024 * 1024);
    let mut out = Vec::with_capacity(est_cap);
    if meta.preamble.len() > max_out_bytes {
        return Err(TfsError::InvalidFormat("tabular preamble exceeds output limit".into()));
    }
    out.extend_from_slice(&meta.preamble);

    let mut ragged_pos = 0usize;
    let mut eol_pos = 0usize;
    let mut normal_row_idx = 0usize;

    for row_idx in 0..meta.num_rows {
        let eol = if eol_pos < meta.non_default_eols.len() && meta.non_default_eols[eol_pos].0 == row_idx {
            let e = meta.non_default_eols[eol_pos].1;
            eol_pos += 1;
            e
        } else {
            meta.default_eol
        };

        if row_idx == 0 {
            if let Some(ref hdr) = meta.header_row {
                out.extend_from_slice(hdr);
                out.extend_from_slice(eol.bytes());
                if out.len() > max_out_bytes {
                    return Err(TfsError::InvalidFormat("tabular output exceeds safety limit".into()));
                }
                continue;
            }
        }

        if ragged_pos < meta.ragged_rows.len() && meta.ragged_rows[ragged_pos].0 == row_idx {
            out.extend_from_slice(&meta.ragged_rows[ragged_pos].1);
            ragged_pos += 1;
        } else {
            for (c, col) in decoded_cols.iter().enumerate() {
                if c > 0 {
                    out.push(meta.delimiter);
                }
                let cell = col.get_checked(normal_row_idx)?;
                out.extend_from_slice(cell);
            }
            normal_row_idx += 1;
        }
        out.extend_from_slice(eol.bytes());
        if out.len() > max_out_bytes {
            return Err(TfsError::InvalidFormat("tabular output exceeds safety limit".into()));
        }
    }

    Ok(out)
}

/// Helper for writer to extract `(delimiter, col_names)` from chunk 0's `TabularMeta`.
pub fn parse_tabular_meta(meta_cbor: &[u8]) -> Result<TabularMeta> {
    ciborium::from_reader(meta_cbor)
        .map_err(|e| TfsError::InvalidFormat(format!("tabular meta decode failed: {e}")))
}
