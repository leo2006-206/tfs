use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::error::{Result, TfsError};
use crate::transform::col_enc::{encode_column, read_varint, write_varint};
use crate::transform::tabular::Eol;
use crate::transform::EncodedTransform;

/// CLP-inspired log template: alternating static byte spans around `n_slots = spans.len() - 1`
/// variable slots. Reconstructing a line is strictly: `spans[0] + v[0] + spans[1] + v[1] + ... + spans[k]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LogTemplateDef {
    pub spans: Vec<Vec<u8>>,
    /// Maps each slot `0..n_slots` to a global variable stream index (`var:<idx>`).
    pub slot_streams: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogTemplateMeta {
    pub templates: Vec<LogTemplateDef>,
    pub num_lines: usize,
    pub num_var_streams: usize,
    pub default_eol: Eol,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub non_default_eols: Vec<(usize, Eol)>,
}

#[inline]
fn is_delim(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'=' | b'[' | b']' | b'(' | b')' | b'"' | b'\'' | b',' | b';'
    )
}

/// CLP-inspired general-purpose heuristic: a token is dynamic (variable) if it contains
/// at least one ASCII digit, or path/qualified separators (`:`, `/`, `@`).
/// Pure prose words (`status`, `installed`, `GET`, `INFO`, `Traceback`) remain static logtype text.
#[inline]
fn is_variable_token(tok: &[u8]) -> bool {
    tok.iter()
        .any(|&b| b.is_ascii_digit() || b == b':' || b == b'/' || b == b'@')
}

/// Tokenize a single log line into `(static_spans, variable_slices)` such that interleaving them
/// reproduces `line` byte-for-byte identically.
fn tokenize_log_line(line: &[u8]) -> (Vec<Vec<u8>>, Vec<&[u8]>) {
    let mut spans: Vec<Vec<u8>> = Vec::new();
    let mut vars: Vec<&[u8]> = Vec::new();
    let mut cur_static = Vec::new();

    let n = line.len();
    let mut i = 0usize;
    while i < n {
        if is_delim(line[i]) {
            cur_static.push(line[i]);
            i += 1;
            continue;
        }
        let start = i;
        while i < n && !is_delim(line[i]) {
            i += 1;
        }
        let tok = &line[start..i];
        if is_variable_token(tok) {
            // Sub-split simple `int/int` progress counters (e.g. `15/249`) so numerator & denominator
            // become independent IntDelta / Const columns!
            if let Some(slash) = memchr::memchr(b'/', tok) {
                let left = &tok[..slash];
                let right = &tok[slash + 1..];
                if !left.is_empty()
                    && !right.is_empty()
                    && left.iter().all(u8::is_ascii_digit)
                    && right.iter().all(u8::is_ascii_digit)
                {
                    spans.push(std::mem::take(&mut cur_static));
                    vars.push(left);
                    cur_static.push(b'/');
                    spans.push(std::mem::take(&mut cur_static));
                    vars.push(right);
                    continue;
                }
            }
            spans.push(std::mem::take(&mut cur_static));
            vars.push(tok);
        } else {
            cur_static.extend_from_slice(tok);
        }
    }
    spans.push(cur_static);
    (spans, vars)
}

fn split_lines_with_eol(data: &[u8]) -> Vec<(&[u8], Eol)> {
    let mut lines = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        match memchr::memchr(b'\n', &data[pos..]) {
            Some(rel) => {
                let end = pos + rel;
                if end > pos && data[end - 1] == b'\r' {
                    lines.push((&data[pos..end - 1], Eol::CrLf));
                } else {
                    lines.push((&data[pos..end], Eol::Lf));
                }
                pos = end + 1;
            }
            None => {
                lines.push((&data[pos..], Eol::None));
                break;
            }
        }
    }
    lines
}

const MAX_DEDICATED_VAR_STREAMS: usize = 64;

/// Encode a log chunk via CLP-style template dictionary + per-slot variable streams.
pub fn encode_log_template(data: &[u8]) -> Result<Option<EncodedTransform>> {
    let lines = split_lines_with_eol(data);
    if lines.len() < 16 {
        return Ok(None);
    }

    let mut lf_cnt = 0usize;
    let mut crlf_cnt = 0usize;
    for (_, eol) in &lines {
        match eol {
            Eol::Lf => lf_cnt += 1,
            Eol::CrLf => crlf_cnt += 1,
            Eol::None => {}
        }
    }
    let default_eol = if crlf_cnt > lf_cnt { Eol::CrLf } else { Eol::Lf };

    let mut tpl_map: HashMap<Vec<Vec<u8>>, u32> = HashMap::new();
    let mut tpl_spans: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut tpl_counts: Vec<usize> = Vec::new();
    let mut line_tpls: Vec<u32> = Vec::with_capacity(lines.len());
    let mut line_vars: Vec<Vec<&[u8]>> = Vec::with_capacity(lines.len());
    let mut non_default_eols = Vec::new();

    // Quick abort if template explosion occurs (e.g. prose or random text)
    let max_templates = (lines.len() / 4).clamp(32, 4096);

    for (idx, &(line, eol)) in lines.iter().enumerate() {
        if eol != default_eol {
            non_default_eols.push((idx, eol));
        }
        let (spans, vars) = tokenize_log_line(line);
        let tid = match tpl_map.get(&spans) {
            Some(&id) => {
                tpl_counts[id as usize] += 1;
                id
            }
            None => {
                if tpl_spans.len() >= max_templates {
                    return Ok(None);
                }
                let id = tpl_spans.len() as u32;
                tpl_map.insert(spans.clone(), id);
                tpl_spans.push(spans);
                tpl_counts.push(1);
                id
            }
        };
        line_tpls.push(tid);
        line_vars.push(vars);
    }

    // Require genuine template repetition (avg >= 4 lines per template)
    if tpl_spans.len() * 4 > lines.len() {
        return Ok(None);
    }

    // Assign dedicated type-pure variable streams to the most frequent templates
    // (capped at MAX_DEDICATED_VAR_STREAMS; overflow shares stream 0 "shared_vars")
    let mut order: Vec<usize> = (0..tpl_spans.len()).collect();
    order.sort_by(|&a, &b| tpl_counts[b].cmp(&tpl_counts[a]));

    let mut next_stream_id = 1u32; // stream 0 is the shared overflow variable stream
    let mut tpl_slot_streams: Vec<Vec<u32>> = vec![Vec::new(); tpl_spans.len()];
    for tid in order {
        let n_slots = tpl_spans[tid].len().saturating_sub(1);
        if tpl_counts[tid] >= 16 && (next_stream_id as usize) + n_slots <= MAX_DEDICATED_VAR_STREAMS {
            let mut sids = Vec::with_capacity(n_slots);
            for _ in 0..n_slots {
                sids.push(next_stream_id);
                next_stream_id += 1;
            }
            tpl_slot_streams[tid] = sids;
        } else {
            tpl_slot_streams[tid] = vec![0u32; n_slots];
        }
    }

    let num_var_streams = next_stream_id as usize;
    let mut var_cols: Vec<Vec<&[u8]>> = vec![Vec::new(); num_var_streams];
    for (tid, vars) in line_tpls.iter().zip(line_vars.iter()) {
        let sids = &tpl_slot_streams[*tid as usize];
        for (&sid, &v) in sids.iter().zip(vars.iter()) {
            var_cols[sid as usize].push(v);
        }
    }

    let mut streams = Vec::with_capacity(num_var_streams + 1);
    // Encode template_ids compactly (varint stream — or if <=256 templates, u8 bytes!)
    let mut tid_buf = Vec::with_capacity(lines.len() + 8);
    write_varint(line_tpls.len() as u64, &mut tid_buf);
    if tpl_spans.len() <= 256 {
        tid_buf.push(1);
        for &t in &line_tpls {
            tid_buf.push(t as u8);
        }
    } else {
        tid_buf.push(2);
        for &t in &line_tpls {
            write_varint(t as u64, &mut tid_buf);
        }
    }
    streams.push(("tpl_ids".to_string(), tid_buf));

    for (sid, col) in var_cols.iter().enumerate() {
        streams.push((format!("var:{sid}"), encode_column(col)));
    }

    let templates = tpl_spans
        .into_iter()
        .zip(tpl_slot_streams)
        .map(|(spans, slot_streams)| LogTemplateDef {
            spans,
            slot_streams,
        })
        .collect();

    let meta = LogTemplateMeta {
        templates,
        num_lines: lines.len(),
        num_var_streams,
        default_eol,
        non_default_eols,
    };

    let mut meta_cbor = Vec::new();
    ciborium::into_writer(&meta, &mut meta_cbor)
        .map_err(|e| TfsError::InvalidFormat(format!("log_template meta encode failed: {e}")))?;

    Ok(Some(EncodedTransform {
        kind: crate::container::TransformKind::LogTemplate,
        meta_cbor,
        streams,
    }))
}

pub fn decode_log_template(meta_cbor: &[u8], streams: &[(&str, &[u8])]) -> Result<Vec<u8>> {
    decode_log_template_bounded(meta_cbor, streams, crate::transform::col_enc::MAX_COL_DATA_BYTES)
}

pub fn decode_log_template_bounded(
    meta_cbor: &[u8],
    streams: &[(&str, &[u8])],
    max_out_bytes: usize,
) -> Result<Vec<u8>> {
    let meta: LogTemplateMeta = ciborium::from_reader(meta_cbor)
        .map_err(|e| TfsError::InvalidFormat(format!("log_template meta decode failed: {e}")))?;

    if meta.num_var_streams > 1_048_576 {
        return Err(TfsError::InvalidFormat("log_template num_var_streams exceeds limit".into()));
    }

    let mut tpl_ids = Vec::new();
    let mut var_cols: Vec<Option<crate::transform::col_enc::DecodedColumn>> =
        vec![None; meta.num_var_streams];

    let mut rem_bytes = max_out_bytes.min(crate::transform::col_enc::MAX_COL_DATA_BYTES);
    let mut rem_cells = rem_bytes.saturating_add(1);
    for (role, buf) in streams {
        if *role == "tpl_ids" {
            let mut pos = 0usize;
            let n_u64 = read_varint(buf, &mut pos)?;
            let n = usize::try_from(n_u64)
                .map_err(|_| TfsError::InvalidFormat("tpl_ids length exceeds usize".into()))?;
            let &width = buf
                .get(pos)
                .ok_or_else(|| TfsError::InvalidFormat("truncated tpl_ids".into()))?;
            pos += 1;
            if n > buf.len().saturating_sub(pos) || n > crate::transform::col_enc::MAX_COL_ROWS {
                return Err(TfsError::InvalidFormat("truncated or oversized tpl_ids".into()));
            }
            tpl_ids = Vec::new();
            tpl_ids
                .try_reserve_exact(n)
                .map_err(|_| TfsError::InvalidFormat("tpl_ids allocation failed".into()))?;
            match width {
                1 => {
                    let end = pos
                        .checked_add(n)
                        .ok_or_else(|| TfsError::InvalidFormat("tpl_ids range overflow".into()))?;
                    let sl = buf
                        .get(pos..end)
                        .ok_or_else(|| TfsError::InvalidFormat("truncated u8 tpl_ids".into()))?;
                    for &b in sl {
                        tpl_ids.push(b as u32);
                    }
                }
                2 => {
                    for _ in 0..n {
                        let v = read_varint(buf, &mut pos)?;
                        let v32 = u32::try_from(v).map_err(|_| {
                            TfsError::InvalidFormat("tpl_id exceeds u32".into())
                        })?;
                        tpl_ids.push(v32);
                    }
                }
                w => return Err(TfsError::InvalidFormat(format!("bad tpl_ids width {w}"))),
            }
        } else if let Some(rest) = role.strip_prefix("var:") {
            let sid: usize = rest
                .parse()
                .map_err(|_| TfsError::InvalidFormat(format!("bad var stream role: {role}")))?;
            if sid < var_cols.len() {
                var_cols[sid] = Some(crate::transform::col_enc::decode_column_with_budget(
                    buf,
                    &mut rem_bytes,
                    &mut rem_cells,
                )?);
            }
        }
    }

    if tpl_ids.len() != meta.num_lines {
        return Err(TfsError::InvalidFormat("log_template line count mismatch".into()));
    }

    let mut cursors = vec![0usize; meta.num_var_streams];
    let mut eol_pos = 0usize;
    let est_cap = meta
        .num_lines
        .saturating_mul(80)
        .min(max_out_bytes)
        .min(4 * 1024 * 1024);
    let mut out = Vec::with_capacity(est_cap);

    for (line_idx, &tid) in tpl_ids.iter().enumerate() {
        let eol = if eol_pos < meta.non_default_eols.len() && meta.non_default_eols[eol_pos].0 == line_idx {
            let e = meta.non_default_eols[eol_pos].1;
            eol_pos += 1;
            e
        } else {
            meta.default_eol
        };

        let tpl = meta
            .templates
            .get(tid as usize)
            .ok_or_else(|| TfsError::InvalidFormat(format!("invalid template_id {tid}")))?;
        if tpl.spans.len() < tpl.slot_streams.len() {
            return Err(TfsError::InvalidFormat("log_template spans shorter than slots".into()));
        }

        for (slot_i, &sid) in tpl.slot_streams.iter().enumerate() {
            out.extend_from_slice(&tpl.spans[slot_i]);
            let sid_idx = sid as usize;
            let col = var_cols
                .get(sid_idx)
                .and_then(|c| c.as_ref())
                .ok_or_else(|| TfsError::InvalidFormat(format!("missing var:{sid}")))?;
            let cur = *cursors
                .get(sid_idx)
                .ok_or_else(|| TfsError::InvalidFormat(format!("invalid var:{sid}")))?;
            out.extend_from_slice(col.get_checked(cur)?);
            cursors[sid_idx] = cur + 1;
        }
        if tpl.spans.len() > tpl.slot_streams.len() {
            out.extend_from_slice(&tpl.spans[tpl.slot_streams.len()]);
        }
        out.extend_from_slice(eol.bytes());
        if out.len() > max_out_bytes {
            return Err(TfsError::InvalidFormat("log_template output exceeds safety limit".into()));
        }
    }

    Ok(out)
}
