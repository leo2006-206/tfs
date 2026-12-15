use serde::{Deserialize, Serialize};

use crate::container::RoundtripMode;
use crate::error::{Result, TfsError};
use crate::transform::col_enc::{decode_column, encode_column};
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
}

struct ParsedRow<'a> {
    fields: Vec<&'a [u8]>,
    raw_line: &'a [u8],
    eol: Eol,
}

/// Strict RFC-4180-aware byte-slice parser that preserves quotes verbatim and supports
/// embedded newlines inside quoted fields. Returns `None` if a quote is left unclosed at EOF.
fn parse_csv_rows(data: &[u8], delim: u8) -> Option<Vec<ParsedRow<'_>>> {
    let mut rows = Vec::new();
    let mut i = 0usize;
    let n = data.len();

    'outer: while i < n {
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
    // Inspect first 16 lines to choose ',' vs '\t'
    let mut lines = Vec::new();
    let mut pos = 0;
    while pos < data.len() && lines.len() < 16 {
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

fn strip_comment_preamble(data: &[u8]) -> (&[u8], &[u8]) {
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

/// Normalize a field in `--semantic` mode (trim insignificant decimal zeros, normalize `-0.00` -> `0`).
fn semantic_normalize_cell(cell: &[u8]) -> Option<Vec<u8>> {
    if cell.is_empty() || cell.first() == Some(&b'"') {
        return None;
    }
    // Check if float-like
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
                        // Trim trailing zeros while preserving exact IEEE754 value
                        let raw = format!("{v}");
                        raw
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

    let rows = match parse_csv_rows(body, delim) {
        Some(r) if r.len() >= 4 => r,
        _ => return Ok(None),
    };

    let (has_header, col_names, data_start_row) = match known_header {
        Some((_, names)) => (false, names.to_vec(), 0usize),
        None => {
            let names: Vec<String> = rows[0]
                .fields
                .iter()
                .map(|f| {
                    let s = String::from_utf8_lossy(f).into_owned();
                    s.trim_matches('"').to_string()
                })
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
    let mut cols: Vec<Vec<&[u8]>> = vec![Vec::with_capacity(num_rows); num_cols];
    let mut owned_sem_cells: Vec<Vec<u8>> = Vec::new();
    let mut sem_positions: Vec<(usize, usize, usize)> = Vec::new(); // (col, row_in_col, owned_idx)

    for (rel_idx, row) in rows[data_start_row..].iter().enumerate() {
        if mode == RoundtripMode::Strict && row.eol != default_eol {
            non_default_eols.push((rel_idx, row.eol));
        }
        if row.fields.len() != num_cols {
            ragged_rows.push((rel_idx, row.raw_line.to_vec()));
            continue;
        }
        let is_header_row = has_header && rel_idx == 0;
        for (c, &cell) in row.fields.iter().enumerate() {
            if mode == RoundtripMode::Semantic && !is_header_row {
                if let Some(norm) = semantic_normalize_cell(cell) {
                    let oidx = owned_sem_cells.len();
                    owned_sem_cells.push(norm);
                    let r_in_c = cols[c].len();
                    cols[c].push(b""); // placeholder replaced below
                    sem_positions.push((c, r_in_c, oidx));
                    continue;
                }
            }
            cols[c].push(cell);
        }
    }

    // Abort if too many ragged rows (>20%)
    if ragged_rows.len() * 5 > num_rows {
        return Ok(None);
    }

    // Patch semantic normalized slice references
    for (c, r_in_c, oidx) in sem_positions {
        cols[c][r_in_c] = owned_sem_cells[oidx].as_slice();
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
    let meta: TabularMeta = ciborium::from_reader(meta_cbor)
        .map_err(|e| TfsError::InvalidFormat(format!("tabular meta decode failed: {e}")))?;

    let num_cols = meta.col_names.len();
    if col_streams.len() != num_cols {
        return Err(TfsError::InvalidFormat(format!(
            "tabular stream count mismatch (expected {num_cols}, got {})",
            col_streams.len()
        )));
    }

    let mut decoded_cols = Vec::with_capacity(num_cols);
    for buf in col_streams {
        decoded_cols.push(decode_column(buf)?);
    }

    let mut out = Vec::with_capacity(meta.preamble.len() + meta.num_rows * 64);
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

        if ragged_pos < meta.ragged_rows.len() && meta.ragged_rows[ragged_pos].0 == row_idx {
            out.extend_from_slice(&meta.ragged_rows[ragged_pos].1);
            ragged_pos += 1;
        } else {
            for (c, col) in decoded_cols.iter().enumerate() {
                if c > 0 {
                    out.push(meta.delimiter);
                }
                if normal_row_idx >= col.len() {
                    return Err(TfsError::InvalidFormat("tabular column shorter than row count".into()));
                }
                out.extend_from_slice(col.get(normal_row_idx));
            }
            normal_row_idx += 1;
        }
        out.extend_from_slice(eol.bytes());
    }

    Ok(out)
}

/// Helper for writer to extract `(delimiter, col_names)` from chunk 0's `TabularMeta`.
pub fn parse_tabular_meta(meta_cbor: &[u8]) -> Result<TabularMeta> {
    ciborium::from_reader(meta_cbor)
        .map_err(|e| TfsError::InvalidFormat(format!("tabular meta decode failed: {e}")))
}
