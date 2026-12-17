use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::container::RoundtripMode;
use crate::error::{Result, TfsError};
use crate::transform::col_enc::{encode_column, read_varint, write_varint};
use crate::transform::tabular::Eol;
use crate::transform::EncodedTransform;

/// JSON object separator style preserved in strict mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum JsonStyle {
    /// `{"k":v,"k2":v2}`
    Compact = 0,
    /// `{"k": v, "k2": v2}` (Python `json.dumps` default)
    Spaced = 1,
}

impl JsonStyle {
    fn kv_sep(&self) -> &'static [u8] {
        match self {
            Self::Compact => b":",
            Self::Spaced => b": ",
        }
    }
    fn item_sep(&self) -> &'static [u8] {
        match self {
            Self::Compact => b",",
            Self::Spaced => b", ",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonSchemaDef {
    pub key_ids: Vec<u32>,
    pub style: JsonStyle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonlMeta {
    pub key_names: Vec<String>,
    /// `schemas[0]` corresponds to `schema_id = 1`; `schema_id = 0` means verbatim fallback line.
    pub schemas: Vec<JsonSchemaDef>,
    pub num_lines: usize,
    pub has_fallback: bool,
    pub default_eol: Eol,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub non_default_eols: Vec<(usize, Eol)>,
    #[serde(default)]
    pub semantic: bool,
}

/// Zero-copy strict scanner for a single-line JSON object `{ "k": v, ... }`.
/// Returns `Some((style, Vec<(raw_key_bytes_without_quotes, raw_value_bytes)>))` if the line
/// strictly matches `Compact` or `Spaced` formatting with unique keys; otherwise `None` (fallback).
fn scan_json_object(line: &[u8]) -> Option<(JsonStyle, Vec<(&[u8], &[u8])>)> {
    let n = line.len();
    if n < 2 || line[0] != b'{' || line[n - 1] != b'}' {
        return None;
    }
    if n == 2 {
        return Some((JsonStyle::Compact, Vec::new()));
    }

    let mut i = 1usize;
    let mut style: Option<JsonStyle> = None;
    let mut pairs = Vec::new();

    loop {
        if i >= n - 1 || line[i] != b'"' {
            return None;
        }
        // Scan JSON key string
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
        // M15: Route lines with JSON-escaped keys (e.g. `\"`, `\uXXXX`) to the verbatim fallback
        // lane so `key_names` never exposes raw escape sequences while keeping strict roundtrip exact.
        if memchr::memchr(b'\\', key_raw).is_some() {
            return None;
        }
        i += 1; // past closing '"'

        // Expect ":" or ": "
        if i >= n - 1 || line[i] != b':' {
            return None;
        }
        i += 1;
        let cur_style = if i < n - 1 && line[i] == b' ' {
            i += 1;
            JsonStyle::Spaced
        } else {
            JsonStyle::Compact
        };
        if let Some(prev) = style {
            if prev != cur_style {
                return None;
            }
        } else {
            style = Some(cur_style);
        }

        // Scan raw JSON value (string, object, array, number, bool, null)
        if i >= n - 1 {
            return None;
        }
        let v_start = i;
        let v_end = skip_json_value(line, i, n - 1)?;
        let val_raw = &line[v_start..v_end];
        pairs.push((key_raw, val_raw));
        if pairs.len() > 256 {
            // Exceeds per-chunk key cap; bail early before O(K^2) duplicate-key check (H14)
            return None;
        }
        i = v_end;

        if i == n - 1 {
            // Reached closing '}'
            break;
        }
        // Expect "," or ", " matching style
        if line[i] != b',' {
            return None;
        }
        i += 1;
        match style.unwrap() {
            JsonStyle::Spaced => {
                if i >= n - 1 || line[i] != b' ' {
                    return None;
                }
                i += 1;
            }
            JsonStyle::Compact => {
                if i < n - 1 && line[i] == b' ' {
                    return None;
                }
            }
        }
    }

    // Reject duplicate keys within the same object so key columns stay 1-to-1 per line
    if pairs.len() > 1 {
        for a in 0..pairs.len() {
            for b in (a + 1)..pairs.len() {
                if pairs[a].0 == pairs[b].0 {
                    return None;
                }
            }
        }
    }

    Some((style.unwrap_or(JsonStyle::Compact), pairs))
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
            // Primitive: number, true, false, null -> scan until ',' or '}'
            let start = i;
            while i < limit && buf[i] != b',' && buf[i] != b'}' {
                if buf[i].is_ascii_whitespace() {
                    return None;
                }
                i += 1;
            }
            if i == start {
                None
            } else {
                Some(i)
            }
        }
    }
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

fn encode_u32_stream(vals: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vals.len() + 8);
    write_varint(vals.len() as u64, &mut out);
    for &v in vals {
        write_varint(v as u64, &mut out);
    }
    out
}

fn decode_u32_stream(buf: &[u8]) -> Result<Vec<u32>> {
    let mut pos = 0usize;
    let n_u64 = read_varint(buf, &mut pos)?;
    let n = usize::try_from(n_u64)
        .map_err(|_| TfsError::InvalidFormat("u32 stream length exceeds usize".into()))?;
    if n > buf.len().saturating_sub(pos) || n > crate::transform::col_enc::MAX_COL_ROWS {
        return Err(TfsError::InvalidFormat("truncated or oversized u32 stream".into()));
    }
    let mut out = Vec::new();
    out.try_reserve_exact(n)
        .map_err(|_| TfsError::InvalidFormat("u32 stream allocation failed".into()))?;
    for _ in 0..n {
        let v = read_varint(buf, &mut pos)?;
        let v32 = u32::try_from(v)
            .map_err(|_| TfsError::InvalidFormat("u32 stream element exceeds u32".into()))?;
        out.push(v32);
    }
    Ok(out)
}

/// Encode a JSONL chunk via schema-ID + per-key columnar shredding.
pub fn encode_jsonl(data: &[u8], mode: RoundtripMode) -> Result<Option<EncodedTransform>> {
    // In semantic mode, normalize each line to sorted-key compact JSON first
    let normalized_buf: Vec<u8>;
    let work_data: &[u8] = if mode == RoundtripMode::Semantic {
        let mut buf = Vec::with_capacity(data.len());
        for (line, _) in split_lines_with_eol(data) {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(line) {
                if let Ok(s) = serde_json::to_vec(&val) {
                    buf.extend_from_slice(&s);
                    buf.push(b'\n');
                    continue;
                }
            }
            buf.extend_from_slice(line);
            buf.push(b'\n');
        }
        normalized_buf = buf;
        &normalized_buf
    } else {
        data
    };

    let lines = split_lines_with_eol(work_data);
    if lines.len() < 8 {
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

    let mut key_map: HashMap<&[u8], u32> = HashMap::new();
    let mut key_names: Vec<String> = Vec::new();
    let mut key_cols: Vec<Vec<&[u8]>> = Vec::new();

    let mut schema_map: HashMap<(Vec<u32>, JsonStyle), u32> = HashMap::new();
    let mut schemas: Vec<JsonSchemaDef> = Vec::new();
    let mut schema_ids: Vec<u32> = Vec::with_capacity(lines.len());
    let mut fallback_lines: Vec<&[u8]> = Vec::new();
    let mut non_default_eols: Vec<(usize, Eol)> = Vec::new();

    for (idx, &(line, eol)) in lines.iter().enumerate() {
        if eol != default_eol {
            non_default_eols.push((idx, eol));
        }
        if let Some((style, pairs)) = scan_json_object(line) {
            // Validate UTF-8 for all keys BEFORE mutating key_map/key_cols (C5)
            if pairs.iter().any(|&(k_raw, _)| std::str::from_utf8(k_raw).is_err()) {
                schema_ids.push(0);
                fallback_lines.push(line);
                continue;
            }
            let mut k_ids = Vec::with_capacity(pairs.len());
            for &(k_raw, v_raw) in &pairs {
                let kid = match key_map.get(k_raw) {
                    Some(&id) => id,
                    None => {
                        let id = key_names.len() as u32;
                        let k_str = std::str::from_utf8(k_raw).unwrap().to_string();
                        key_map.insert(k_raw, id);
                        key_names.push(k_str);
                        key_cols.push(Vec::new());
                        id
                    }
                };
                k_ids.push(kid);
                key_cols[kid as usize].push(v_raw);
            }
            let sid = match schema_map.get(&(k_ids.clone(), style)) {
                Some(&id) => id,
                None => {
                    let id = (schemas.len() + 1) as u32;
                    schema_map.insert((k_ids.clone(), style), id);
                    schemas.push(JsonSchemaDef {
                        key_ids: k_ids,
                        style,
                    });
                    id
                }
            };
            schema_ids.push(sid);
        } else {
            schema_ids.push(0);
            fallback_lines.push(line);
        }
    }

    // Guardrails: require mostly structured objects and reasonable key/schema cardinality
    if fallback_lines.len() * 10 > lines.len() * 3 {
        return Ok(None);
    }
    if schemas.len() > (lines.len() / 3).max(64) || key_names.len() > 256 {
        return Ok(None);
    }

    let mut streams = Vec::with_capacity(key_cols.len() + 2);
    streams.push(("schema_ids".to_string(), encode_u32_stream(&schema_ids)));
    let has_fallback = !fallback_lines.is_empty();
    if has_fallback {
        streams.push(("fallback".to_string(), encode_column(&fallback_lines)));
    }
    for (k_idx, vals) in key_cols.iter().enumerate() {
        streams.push((format!("key:{k_idx}"), encode_column(vals)));
    }

    let meta = JsonlMeta {
        key_names,
        schemas,
        num_lines: lines.len(),
        has_fallback,
        default_eol,
        non_default_eols,
        semantic: mode == RoundtripMode::Semantic,
    };

    let mut meta_cbor = Vec::new();
    ciborium::into_writer(&meta, &mut meta_cbor)
        .map_err(|e| TfsError::InvalidFormat(format!("jsonl meta encode failed: {e}")))?;

    Ok(Some(EncodedTransform {
        kind: crate::container::TransformKind::Jsonl,
        meta_cbor,
        streams,
    }))
}

pub fn decode_jsonl(meta_cbor: &[u8], streams: &[(&str, &[u8])]) -> Result<Vec<u8>> {
    decode_jsonl_bounded(meta_cbor, streams, crate::transform::col_enc::MAX_COL_DATA_BYTES)
}

pub fn decode_jsonl_bounded(
    meta_cbor: &[u8],
    streams: &[(&str, &[u8])],
    max_out_bytes: usize,
) -> Result<Vec<u8>> {
    let meta: JsonlMeta = ciborium::from_reader(meta_cbor)
        .map_err(|e| TfsError::InvalidFormat(format!("jsonl meta decode failed: {e}")))?;

    let mut schema_ids = Vec::new();
    let mut fallback = None;
    let mut key_cols: Vec<Option<crate::transform::col_enc::DecodedColumn>> =
        vec![None; meta.key_names.len()];

    let mut rem_bytes = max_out_bytes.min(crate::transform::col_enc::MAX_COL_DATA_BYTES);
    let mut rem_cells = rem_bytes.saturating_add(1);
    for (role, buf) in streams {
        if *role == "schema_ids" {
            schema_ids = decode_u32_stream(buf)?;
        } else if *role == "fallback" {
            fallback = Some(crate::transform::col_enc::decode_column_with_budget(
                buf,
                &mut rem_bytes,
                &mut rem_cells,
            )?);
        } else if let Some(rest) = role.strip_prefix("key:") {
            let idx: usize = rest
                .parse()
                .map_err(|_| TfsError::InvalidFormat(format!("bad jsonl stream role: {role}")))?;
            if idx < key_cols.len() {
                key_cols[idx] = Some(crate::transform::col_enc::decode_column_with_budget(
                    buf,
                    &mut rem_bytes,
                    &mut rem_cells,
                )?);
            }
        }
    }

    if schema_ids.len() != meta.num_lines {
        return Err(TfsError::InvalidFormat("jsonl schema_ids length mismatch".into()));
    }

    let mut key_cursors = vec![0usize; meta.key_names.len()];
    let mut fb_cursor = 0usize;
    let mut eol_pos = 0usize;
    let est_cap = meta
        .num_lines
        .saturating_mul(128)
        .min(max_out_bytes)
        .min(4 * 1024 * 1024);
    let mut out = Vec::with_capacity(est_cap);

    for (line_idx, &sid) in schema_ids.iter().enumerate() {
        let eol = if eol_pos < meta.non_default_eols.len() && meta.non_default_eols[eol_pos].0 == line_idx {
            let e = meta.non_default_eols[eol_pos].1;
            eol_pos += 1;
            e
        } else {
            meta.default_eol
        };

        if sid == 0 {
            let fb = fallback
                .as_ref()
                .ok_or_else(|| TfsError::InvalidFormat("missing jsonl fallback stream".into()))?;
            out.extend_from_slice(fb.get_checked(fb_cursor)?);
            fb_cursor += 1;
        } else {
            let sdef = meta
                .schemas
                .get((sid - 1) as usize)
                .ok_or_else(|| TfsError::InvalidFormat(format!("invalid schema_id {sid}")))?;
            let kv_sep = sdef.style.kv_sep();
            let item_sep = sdef.style.item_sep();
            out.push(b'{');
            for (pos, &kid) in sdef.key_ids.iter().enumerate() {
                if pos > 0 {
                    out.extend_from_slice(item_sep);
                }
                let k_idx = kid as usize;
                let key_name = meta
                    .key_names
                    .get(k_idx)
                    .ok_or_else(|| TfsError::InvalidFormat(format!("invalid jsonl key_id {kid}")))?;
                out.push(b'"');
                out.extend_from_slice(key_name.as_bytes());
                out.push(b'"');
                out.extend_from_slice(kv_sep);
                let col = key_cols
                    .get(k_idx)
                    .and_then(|c| c.as_ref())
                    .ok_or_else(|| TfsError::InvalidFormat(format!("missing jsonl key:{k_idx}")))?;
                let cur = *key_cursors
                    .get(k_idx)
                    .ok_or_else(|| TfsError::InvalidFormat(format!("invalid jsonl key:{k_idx}")))?;
                out.extend_from_slice(col.get_checked(cur)?);
                key_cursors[k_idx] = cur + 1;
            }
            out.push(b'}');
        }
        out.extend_from_slice(eol.bytes());
        if out.len() > max_out_bytes {
            return Err(TfsError::InvalidFormat("jsonl output exceeds safety limit".into()));
        }
    }

    Ok(out)
}

pub fn parse_jsonl_meta(meta_cbor: &[u8]) -> Result<JsonlMeta> {
    ciborium::from_reader(meta_cbor)
        .map_err(|e| TfsError::InvalidFormat(format!("jsonl meta decode failed: {e}")))
}
