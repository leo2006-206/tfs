use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::Serialize;

use crate::container::{Archive, ChunkDesc, TransformKind};
use crate::error::{Result, TfsError};
use crate::query::expr::{split_field_path, Expr, FieldVal};
use crate::query::schema::{parse_csv_line_simple, sniff_raw_csv_header};
use crate::sniff::DetectedKind;
use crate::transform::col_enc::{
    column_ref_dependency, decode_column, decode_column_subset_bounded, read_varint, DecodedColumn,
    MAX_COL_DATA_BYTES,
};
use crate::transform::jsonl::parse_jsonl_meta;
use crate::transform::tabular::{parse_csv_rows, parse_tabular_meta, strip_comment_preamble};

#[derive(Debug, Clone, Default)]
pub struct QueryOptions {
    pub select: Vec<String>,
    pub where_expr: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct QueryStats {
    pub rows_scanned: usize,
    pub rows_matched: usize,
    pub blocks_read: usize,
    pub blocks_total: usize,
    pub column_pruned: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<serde_json::Value>>,
    pub stats: QueryStats,
}

/// Execute a structured projection + filter query on a CSV/TSV or JSONL archive entry.
/// When stored in `Tabular` or `Jsonl` transformed layout, ONLY referenced columns/keys
/// are read and decompressed (true column/field I/O pruning!).
pub fn query_entry(arc: &Archive, entry_idx: usize, opts: &QueryOptions) -> Result<QueryResult> {
    let entry = &arc.entries()[entry_idx];
    let chunks = arc.entry_chunks(entry_idx)?;
    if chunks.is_empty() {
        return Ok(QueryResult {
            columns: opts.select.clone(),
            rows: Vec::new(),
            stats: QueryStats {
                rows_scanned: 0,
                rows_matched: 0,
                blocks_read: 0,
                blocks_total: 0,
                column_pruned: false,
            },
        });
    }

    let filter = match &opts.where_expr {
        Some(w) if !w.trim().is_empty() => Some(Expr::parse(w)?),
        _ => None,
    };

    let mut total_block_ids = HashSet::new();
    for c in chunks {
        for s in &c.streams {
            total_block_ids.insert(s.block_id);
        }
    }

    // H12: Dispatch on actual chunk transform before falling back to sniffed entry.kind.
    if chunks.iter().any(|c| c.transform == TransformKind::Tabular) {
        return query_tabular(arc, chunks, opts, filter.as_ref(), total_block_ids.len());
    }
    if chunks.iter().any(|c| c.transform == TransformKind::Jsonl) {
        return query_jsonl(arc, chunks, opts, filter.as_ref(), total_block_ids.len());
    }

    match entry.kind {
        DetectedKind::Tabular => query_tabular(arc, chunks, opts, filter.as_ref(), total_block_ids.len()),
        DetectedKind::Jsonl => query_jsonl(arc, chunks, opts, filter.as_ref(), total_block_ids.len()),
        other => Err(TfsError::Query(format!(
            "'{}' has kind '{}' (query supports tabular CSV/TSV and JSONL)",
            entry.path,
            other.as_str()
        ))),
    }
}

/// Convenience helper for Python bindings (`tfs-py`): returns ordered `(col_name, values)` pairs
/// preserving requested column order and deduplicating repeated column names (`H6`).
pub fn read_columns_ordered(
    arc: &Archive,
    entry_idx: usize,
    opts: &QueryOptions,
) -> Result<(Vec<(String, Vec<serde_json::Value>)>, QueryStats)> {
    let dedup_opts = if opts.select.is_empty() {
        opts.clone()
    } else {
        let mut seen = HashSet::new();
        let mut select = Vec::with_capacity(opts.select.len());
        for col in &opts.select {
            if seen.insert(col.clone()) {
                select.push(col.clone());
            }
        }
        QueryOptions {
            select,
            where_expr: opts.where_expr.clone(),
            limit: opts.limit,
        }
    };

    let res = query_entry(arc, entry_idx, &dedup_opts)?;
    let mut col_names: Vec<String> = Vec::new();
    let mut col_vecs: Vec<Vec<serde_json::Value>> = Vec::new();
    let mut col_pos: Vec<Option<usize>> = Vec::with_capacity(res.columns.len());
    let mut seen_out: HashSet<&str> = HashSet::new();

    for col in &res.columns {
        if seen_out.insert(col.as_str()) {
            col_pos.push(Some(col_vecs.len()));
            col_names.push(col.clone());
            col_vecs.push(Vec::with_capacity(res.rows.len()));
        } else {
            col_pos.push(None);
        }
    }

    for row in res.rows {
        for (slot, val) in col_pos.iter().zip(row.into_iter()) {
            if let Some(idx) = slot {
                col_vecs[*idx].push(val);
            }
        }
    }

    let ordered = col_names.into_iter().zip(col_vecs.into_iter()).collect();
    Ok((ordered, res.stats))
}

/// Convenience helper returning a `BTreeMap<col, list[value]>` with deduplicated columns (`H6`).
pub fn read_columns(
    arc: &Archive,
    entry_idx: usize,
    opts: &QueryOptions,
) -> Result<(BTreeMap<String, Vec<serde_json::Value>>, QueryStats)> {
    let (ordered, stats) = read_columns_ordered(arc, entry_idx, opts)?;
    let map = ordered.into_iter().collect();
    Ok((map, stats))
}

/// Coerce an unquoted numeric CSV cell to a JSON integer/float while preserving leading-zero
/// identifiers (e.g. `"02138"`, `"00123"`) and non-finite values as strings (Q3 / `H4`).
fn try_parse_csv_number(s: &str) -> Option<serde_json::Number> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let body = if bytes[0] == b'-' {
        &bytes[1..]
    } else {
        bytes
    };
    if body.is_empty() || !body[0].is_ascii_digit() {
        return None;
    }
    // Preserve leading-zero strings like "02138", "00123", "-01" while allowing "0", "0.5", "0e1"
    if body[0] == b'0' && body.len() > 1 && body[1].is_ascii_digit() {
        return None;
    }
    if body.iter().all(u8::is_ascii_digit) {
        if let Ok(i) = s.parse::<i64>() {
            return Some(serde_json::Number::from(i));
        }
        if let Ok(u) = s.parse::<u64>() {
            return Some(serde_json::Number::from(u));
        }
        // Integer larger than u64::MAX: preserve exact digits as string
        return None;
    }
    if body
        .iter()
        .all(|&b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
    {
        if let Ok(f) = s.parse::<f64>() {
            if f.is_finite() {
                return serde_json::Number::from_f64(f);
            }
        }
    }
    None
}

fn csv_cell_to_json(raw: &str) -> serde_json::Value {
    if raw.is_empty() {
        return serde_json::Value::Null;
    }
    let is_quoted = raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"');
    match FieldVal::from_csv_cell(raw) {
        FieldVal::Null => serde_json::Value::Null,
        FieldVal::Str(s) => {
            if !is_quoted {
                if let Some(num) = try_parse_csv_number(s) {
                    return serde_json::Value::Number(num);
                }
            }
            serde_json::Value::String(s.to_string())
        }
        FieldVal::OwnedStr(s) => serde_json::Value::String(s),
        FieldVal::Bool(b) => serde_json::Value::Bool(b),
        FieldVal::Int(i) => serde_json::json!(i),
        FieldVal::Num(n) => serde_json::json!(n),
    }
}

fn query_tabular(
    arc: &Archive,
    chunks: &[ChunkDesc],
    opts: &QueryOptions,
    filter: Option<&Expr>,
    blocks_total: usize,
) -> Result<QueryResult> {
    let limit = opts.limit.unwrap_or(usize::MAX);
    let mut rows_out: Vec<Vec<serde_json::Value>> = Vec::new();
    let mut out_cols: Option<Vec<String>> = None;
    let mut rows_scanned = 0usize;
    let mut blocks_read_set: HashSet<u32> = HashSet::new();
    let mut any_pruned = false;

    // Remember CSV header across raw multi-chunk files
    let mut raw_header_cache: Option<(u8, Vec<String>)> = None;

    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        if rows_out.len() >= limit {
            break;
        }

        if chunk.transform == TransformKind::Tabular {
            let meta_bytes = chunk
                .transform_meta
                .as_deref()
                .ok_or_else(|| TfsError::InvalidFormat("tabular chunk missing meta".into()))?;
            let meta = parse_tabular_meta(meta_bytes)?;
            if meta.col_names.is_empty() {
                return Err(TfsError::InvalidFormat("tabular chunk has 0 columns".into()));
            }
            if meta.num_rows > crate::transform::col_enc::MAX_COL_ROWS {
                return Err(TfsError::InvalidFormat(
                    "tabular chunk num_rows exceeds safety limit".into(),
                ));
            }
            // H3: Populate raw_header_cache from Tabular chunks so any subsequent Raw chunk
            // knows the CSV delimiter and column headers without eating its first data row.
            if raw_header_cache.is_none() {
                raw_header_cache = Some((meta.delimiter, meta.col_names.clone()));
            }

            // H10: Keep first occurrence for named lookups; index directly when unprojected.
            let mut col_map: HashMap<&str, usize> = HashMap::with_capacity(meta.col_names.len());
            for (i, n) in meta.col_names.iter().enumerate() {
                col_map.entry(n.as_str()).or_insert(i);
            }

            let select_cols: Vec<String> = if opts.select.is_empty() {
                out_cols.clone().unwrap_or_else(|| meta.col_names.clone())
            } else {
                opts.select.clone()
            };
            if out_cols.is_none() {
                out_cols = Some(select_cols.clone());
            }

            let mut select_indices: Vec<Option<usize>> = Vec::with_capacity(select_cols.len());
            let mut needed: BTreeSet<usize> = BTreeSet::new();
            if opts.select.is_empty() && select_cols == meta.col_names {
                for idx in 0..meta.col_names.len() {
                    select_indices.push(Some(idx));
                    needed.insert(idx);
                }
            } else {
                for name in &select_cols {
                    if let Some(&idx) = col_map.get(name.as_str()) {
                        select_indices.push(Some(idx));
                        needed.insert(idx);
                    } else {
                        select_indices.push(None);
                    }
                }
            }
            if let Some(expr) = filter {
                let mut roots = BTreeSet::new();
                expr.referenced_roots(&mut roots);
                for r in roots {
                    if let Some(&idx) = col_map.get(r.as_str()) {
                        needed.insert(idx);
                    }
                }
            }

            // Index `col:<idx>` streams once in O(C) to avoid O(C^2) linear scans on wide tables.
            let mut col_stream_map: HashMap<usize, &crate::container::StreamRef> =
                HashMap::with_capacity(chunk.streams.len());
            for s in &chunk.streams {
                if let Some(rest) = s.role.strip_prefix("col:") {
                    if let Ok(idx) = rest.parse::<usize>() {
                        col_stream_map.insert(idx, s);
                    }
                }
            }

            // Read ONLY needed columns + any transitive `ref_col` dependencies (HorizDiff / Float-Corra)!
            let mut raw_cols: HashMap<usize, Vec<u8>> = HashMap::with_capacity(needed.len());
            let mut pending: Vec<usize> = needed.iter().copied().collect();
            while let Some(c_idx) = pending.pop() {
                if raw_cols.contains_key(&c_idx) {
                    continue;
                }
                if c_idx >= meta.col_names.len() {
                    return Err(TfsError::InvalidFormat(format!(
                        "column dependency index {c_idx} out of bounds ({})",
                        meta.col_names.len()
                    )));
                }
                let sref = col_stream_map
                    .get(&c_idx)
                    .copied()
                    .ok_or_else(|| TfsError::InvalidFormat(format!("missing stream col:{c_idx}")))?;
                blocks_read_set.insert(sref.block_id);
                let raw_col = arc.read_stream_bytes(sref)?;
                if let Some(ref_idx) = column_ref_dependency(&raw_col)? {
                    if !raw_cols.contains_key(&ref_idx) {
                        pending.push(ref_idx);
                    }
                }
                raw_cols.insert(c_idx, raw_col);
            }
            if raw_cols.len() < meta.col_names.len() {
                any_pruned = true;
            }
            let requested: Vec<usize> = needed.iter().copied().collect();
            let chunk_cap = (chunk.raw_len as usize)
                .saturating_mul(2)
                .saturating_add(64 * 1024)
                .min(MAX_COL_DATA_BYTES);
            let decoded = decode_column_subset_bounded(&raw_cols, &requested, chunk_cap)?;

            let ragged_set: HashSet<usize> = meta.ragged_rows.iter().map(|(r, _)| *r).collect();
            let mut normal_idx = 0usize;

            for row_idx in 0..meta.num_rows {
                if rows_out.len() >= limit {
                    break;
                }
                if ragged_set.contains(&row_idx) {
                    continue;
                }
                if meta.has_header && row_idx == 0 {
                    if meta.header_row.is_none() {
                        normal_idx += 1;
                    }
                    continue;
                }

                rows_scanned += 1;
                let matches = match filter {
                    None => true,
                    Some(expr) => expr.eval(&|path| {
                        let col_name = path.first()?;
                        let &c_idx = col_map.get(col_name.as_str())?;
                        let col = decoded.get(&c_idx)?;
                        let bytes = col.get_checked(normal_idx).ok()?;
                        let s = std::str::from_utf8(bytes).ok()?;
                        Some(FieldVal::from_csv_cell(s))
                    }),
                };

                if matches {
                    let mut row_vals = Vec::with_capacity(select_indices.len());
                    for opt_idx in &select_indices {
                        match opt_idx {
                            Some(c_idx) => {
                                let col = decoded.get(c_idx).ok_or_else(|| {
                                    TfsError::InvalidFormat(format!("missing decoded col {c_idx}"))
                                })?;
                                let bytes = col.get_checked(normal_idx)?;
                                let s = String::from_utf8_lossy(bytes);
                                row_vals.push(csv_cell_to_json(&s));
                            }
                            None => row_vals.push(serde_json::Value::Null),
                        }
                    }
                    rows_out.push(row_vals);
                }
                normal_idx += 1;
            }
        } else {
            // Raw CSV fallback (H3: RFC-4180 parser + header propagation from prior Tabular/Raw chunks)
            for s in &chunk.streams {
                blocks_read_set.insert(s.block_id);
            }
            let raw = arc.read_chunk_bytes(chunk)?;
            let (delim, col_names) = match &raw_header_cache {
                Some(h) => h.clone(),
                None => {
                    let h = sniff_raw_csv_header(&raw[..raw.len().min(64 * 1024)])?;
                    raw_header_cache = Some(h.clone());
                    h
                }
            };

            let mut col_map: HashMap<&str, usize> = HashMap::with_capacity(col_names.len());
            for (i, n) in col_names.iter().enumerate() {
                col_map.entry(n.as_str()).or_insert(i);
            }
            let select_cols: Vec<String> = if opts.select.is_empty() {
                out_cols.clone().unwrap_or_else(|| col_names.clone())
            } else {
                opts.select.clone()
            };
            if out_cols.is_none() {
                out_cols = Some(select_cols.clone());
            }
            let select_indices: Vec<Option<usize>> =
                if opts.select.is_empty() && select_cols == col_names {
                    (0..col_names.len()).map(Some).collect()
                } else {
                    select_cols
                        .iter()
                        .map(|n| col_map.get(n.as_str()).copied())
                        .collect()
                };

            let body = if chunk_idx == 0 {
                strip_comment_preamble(&raw).1
            } else {
                raw.as_slice()
            };

            let mut skipped_header = chunk_idx > 0;
            let mut process_fields = |fields: &[&[u8]]| -> bool {
                if rows_out.len() >= limit {
                    return true;
                }
                rows_scanned += 1;
                let matches = match filter {
                    None => true,
                    Some(expr) => expr.eval(&|path| {
                        let col_name = path.first()?;
                        let &c_idx = col_map.get(col_name.as_str())?;
                        let bytes = fields.get(c_idx)?;
                        let s = std::str::from_utf8(bytes).ok()?;
                        Some(FieldVal::from_csv_cell(s))
                    }),
                };
                if matches {
                    let mut row_vals = Vec::with_capacity(select_indices.len());
                    for opt_idx in &select_indices {
                        match opt_idx.and_then(|i| fields.get(i)) {
                            Some(b) => {
                                let s = String::from_utf8_lossy(b);
                                row_vals.push(csv_cell_to_json(&s));
                            }
                            None => row_vals.push(serde_json::Value::Null),
                        }
                    }
                    rows_out.push(row_vals);
                }
                rows_out.len() >= limit
            };

            if let Some(parsed_rows) = parse_csv_rows(body, delim) {
                for row in parsed_rows {
                    if row.raw_line.is_empty() {
                        continue;
                    }
                    if !skipped_header {
                        skipped_header = true;
                        continue;
                    }
                    if process_fields(&row.fields) {
                        break;
                    }
                }
            } else {
                for line in body.split(|&b| b == b'\n') {
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    if line.is_empty() || (!skipped_header && line.starts_with(b"#")) {
                        continue;
                    }
                    if !skipped_header {
                        skipped_header = true;
                        continue;
                    }
                    let fields = parse_csv_line_simple(line, delim);
                    if process_fields(&fields) {
                        break;
                    }
                }
            }
        }
    }

    let rows_matched = rows_out.len();
    Ok(QueryResult {
        columns: out_cols.unwrap_or_else(|| opts.select.clone()),
        rows: rows_out,
        stats: QueryStats {
            rows_scanned,
            rows_matched,
            blocks_read: blocks_read_set.len(),
            blocks_total,
            column_pruned: any_pruned && blocks_read_set.len() < blocks_total,
        },
    })
}

/// Resolve a dotted path inside a `serde_json::Value` (checks exact dotted keys like `"http.status"`
/// before descending into nested objects).
fn resolve_json_path<'a>(val: &'a serde_json::Value, segs: &[String]) -> Option<&'a serde_json::Value> {
    if segs.is_empty() {
        return Some(val);
    }
    let obj = val.as_object()?;
    if segs.len() > 1 {
        let joined = segs.join(".");
        if let Some(found) = obj.get(&joined) {
            return Some(found);
        }
    }
    if let Some(child) = obj.get(&segs[0]) {
        if let Some(found) = resolve_json_path(child, &segs[1..]) {
            return Some(found);
        }
    }
    None
}

/// Resolve a field path against a JSONL chunk's top-level `key_map`, checking exact full key name
/// before dot-splitting into nested sub-paths (`H9`).
fn resolve_jsonl_top_key<'a>(
    key_map: &HashMap<&str, usize>,
    path: &'a [String],
) -> Option<(usize, &'a [String])> {
    if path.is_empty() {
        return None;
    }
    if path.len() == 1 {
        return key_map.get(path[0].as_str()).map(|&idx| (idx, &[][..]));
    }
    let full = path.join(".");
    if let Some(&idx) = key_map.get(full.as_str()) {
        return Some((idx, &[][..]));
    }
    key_map.get(path[0].as_str()).map(|&idx| (idx, &path[1..]))
}

/// Fast-path evaluation of a raw JSON value slice (avoids full JSON parser on simple primitives!).
fn eval_raw_json_slice<'a>(raw: &'a [u8], rest: &[String]) -> Option<FieldVal<'a>> {
    if rest.is_empty() {
        if raw == b"null" {
            return Some(FieldVal::Null);
        }
        if raw == b"true" {
            return Some(FieldVal::Bool(true));
        }
        if raw == b"false" {
            return Some(FieldVal::Bool(false));
        }
        // Fast unquoted string when no backslash escapes are present
        if raw.len() >= 2 && raw[0] == b'"' && raw[raw.len() - 1] == b'"' {
            let inner = &raw[1..raw.len() - 1];
            if memchr::memchr(b'\\', inner).is_none() {
                return std::str::from_utf8(inner).ok().map(FieldVal::Str);
            }
        }
        // Fast numeric primitive (preserve exact i64 precision for integers > 2^53)
        if !raw.is_empty() && (raw[0].is_ascii_digit() || raw[0] == b'-') {
            if let Ok(s) = std::str::from_utf8(raw) {
                if let Ok(i) = s.parse::<i64>() {
                    return Some(FieldVal::Int(i));
                }
                if let Ok(n) = s.parse::<f64>() {
                    return Some(FieldVal::Num(n));
                }
            }
        }
        // General JSON fallback (escaped strings, arrays, objects)
        let v: serde_json::Value = serde_json::from_slice(raw).ok()?;
        return Some(match v {
            serde_json::Value::Null => FieldVal::Null,
            serde_json::Value::Bool(b) => FieldVal::Bool(b),
            serde_json::Value::Number(n) => FieldVal::Num(n.as_f64().unwrap_or(f64::NAN)),
            serde_json::Value::String(s) => FieldVal::OwnedStr(s),
            other => FieldVal::OwnedStr(other.to_string()),
        });
    }

    // Dotted sub-path inside a nested JSON object
    let v: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let target = resolve_json_path(&v, rest)?;
    Some(match target {
        serde_json::Value::Null => FieldVal::Null,
        serde_json::Value::Bool(b) => FieldVal::Bool(*b),
        serde_json::Value::Number(n) => FieldVal::Num(n.as_f64().unwrap_or(f64::NAN)),
        serde_json::Value::String(s) => FieldVal::OwnedStr(s.clone()),
        other => FieldVal::OwnedStr(other.to_string()),
    })
}

fn extract_json_val(raw: &[u8], rest: &[String]) -> serde_json::Value {
    let v: serde_json::Value = match serde_json::from_slice(raw) {
        Ok(val) => val,
        Err(_) => return serde_json::Value::String(String::from_utf8_lossy(raw).into_owned()),
    };
    if rest.is_empty() {
        v
    } else {
        resolve_json_path(&v, rest)
            .cloned()
            .unwrap_or(serde_json::Value::Null)
    }
}

fn decode_u32_varints(buf: &[u8]) -> Result<Vec<u32>> {
    let mut pos = 0usize;
    let n_u64 = read_varint(buf, &mut pos)?;
    let n = usize::try_from(n_u64)
        .map_err(|_| TfsError::InvalidFormat("u32 varint count exceeds usize".into()))?;
    if n > buf.len().saturating_sub(pos) || n > crate::transform::col_enc::MAX_COL_ROWS {
        return Err(TfsError::InvalidFormat("truncated or oversized schema_ids".into()));
    }
    let mut out = Vec::new();
    out.try_reserve_exact(n)
        .map_err(|_| TfsError::InvalidFormat("schema_ids allocation failed".into()))?;
    for _ in 0..n {
        let v = read_varint(buf, &mut pos)?;
        let v32 = u32::try_from(v)
            .map_err(|_| TfsError::InvalidFormat("schema_id exceeds u32".into()))?;
        out.push(v32);
    }
    Ok(out)
}

fn query_jsonl(
    arc: &Archive,
    chunks: &[ChunkDesc],
    opts: &QueryOptions,
    filter: Option<&Expr>,
    blocks_total: usize,
) -> Result<QueryResult> {
    let limit = opts.limit.unwrap_or(usize::MAX);
    let mut rows_out: Vec<Vec<serde_json::Value>> = Vec::new();
    let mut rows_scanned = 0usize;
    let mut blocks_read_set: HashSet<u32> = HashSet::new();
    let mut any_pruned = false;

    // H2: Build a unified column schema across all Jsonl chunks upfront (zero extra block I/O)
    // when select is empty, and never overwrite out_cols in later chunks.
    let mut out_cols: Vec<String> = if opts.select.is_empty() {
        let mut unified = Vec::new();
        let mut seen = HashSet::new();
        for c in chunks {
            if c.transform == TransformKind::Jsonl {
                if let Some(mb) = c.transform_meta.as_deref() {
                    if let Ok(m) = parse_jsonl_meta(mb) {
                        for k in m.key_names {
                            if seen.insert(k.clone()) {
                                unified.push(k);
                            }
                        }
                    }
                }
            }
        }
        unified
    } else {
        opts.select.clone()
    };
    let mut out_cols_set: HashSet<String> = out_cols.iter().cloned().collect();

    let mut filter_paths: Vec<Vec<String>> = Vec::new();
    if let Some(expr) = filter {
        expr.referenced_paths(&mut filter_paths);
    }

    for chunk in chunks {
        if rows_out.len() >= limit {
            break;
        }

        if chunk.transform == TransformKind::Jsonl {
            let meta_bytes = chunk
                .transform_meta
                .as_deref()
                .ok_or_else(|| TfsError::InvalidFormat("jsonl chunk missing meta".into()))?;
            let meta = parse_jsonl_meta(meta_bytes)?;
            let key_map: HashMap<&str, usize> = meta
                .key_names
                .iter()
                .enumerate()
                .map(|(i, k)| (k.as_str(), i))
                .collect();

            // H9: For each selected column, check exact top-level key_map entry BEFORE dot-splitting.
            let select_specs: Vec<(Option<(usize, Vec<String>)>, Vec<String>)> = out_cols
                .iter()
                .map(|col_name| {
                    let fb_path = if opts.select.is_empty() {
                        vec![col_name.clone()]
                    } else {
                        split_field_path(col_name)
                    };
                    let top_spec = if let Some(&k_idx) = key_map.get(col_name.as_str()) {
                        Some((k_idx, Vec::new()))
                    } else {
                        resolve_jsonl_top_key(&key_map, &fb_path)
                            .map(|(k_idx, rest)| (k_idx, rest.to_vec()))
                    };
                    (top_spec, fb_path)
                })
                .collect();

            let mut needed_keys: BTreeSet<usize> = BTreeSet::new();
            for (top_spec, _) in &select_specs {
                if let Some((k_idx, _)) = top_spec {
                    needed_keys.insert(*k_idx);
                }
            }
            for fp in &filter_paths {
                if let Some((k_idx, _)) = resolve_jsonl_top_key(&key_map, fp) {
                    needed_keys.insert(k_idx);
                }
            }

            if needed_keys.len() < meta.key_names.len() {
                any_pruned = true;
            }

            // Read ONLY schema_ids + optional fallback + needed key columns!
            let sid_ref = chunk
                .streams
                .iter()
                .find(|s| s.role == "schema_ids")
                .ok_or_else(|| TfsError::InvalidFormat("jsonl missing schema_ids".into()))?;
            blocks_read_set.insert(sid_ref.block_id);
            let schema_ids = decode_u32_varints(&arc.read_stream_bytes(sid_ref)?)?;

            let fallback_col = if meta.has_fallback {
                let fb_ref = chunk
                    .streams
                    .iter()
                    .find(|s| s.role == "fallback")
                    .ok_or_else(|| TfsError::InvalidFormat("jsonl missing fallback".into()))?;
                blocks_read_set.insert(fb_ref.block_id);
                Some(decode_column(&arc.read_stream_bytes(fb_ref)?)?)
            } else {
                None
            };

            let mut decoded_keys: HashMap<usize, DecodedColumn> =
                HashMap::with_capacity(needed_keys.len());
            for &k_idx in &needed_keys {
                let role = format!("key:{k_idx}");
                let sref = chunk
                    .streams
                    .iter()
                    .find(|s| s.role == role)
                    .ok_or_else(|| TfsError::InvalidFormat(format!("jsonl missing {role}")))?;
                blocks_read_set.insert(sref.block_id);
                decoded_keys.insert(k_idx, decode_column(&arc.read_stream_bytes(sref)?)?);
            }

            // Precompute which needed keys appear in each schema (fast tight loop!)
            let schema_needed_keys: Vec<Vec<usize>> = meta
                .schemas
                .iter()
                .map(|sdef| {
                    sdef.key_ids
                        .iter()
                        .map(|&id| id as usize)
                        .filter(|k| needed_keys.contains(k))
                        .collect()
                })
                .collect();

            let mut key_cursors: Vec<usize> = vec![0usize; meta.key_names.len()];
            let mut fb_cursor = 0usize;
            // Reusable row-local map from key_idx -> cell_idx in decoded_keys[key_idx]
            let mut row_present: Vec<Option<usize>> = vec![None; meta.key_names.len()];

            for &sid in &schema_ids {
                if rows_out.len() >= limit {
                    break;
                }
                rows_scanned += 1;

                if sid == 0 {
                    // Verbatim fallback line
                    if let Some(ref fb) = fallback_col {
                        let line_bytes = fb.get_checked(fb_cursor)?;
                        fb_cursor += 1;
                        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(line_bytes) {
                            let matches = match filter {
                                None => true,
                                Some(expr) => expr.eval(&|path| {
                                    resolve_json_path(&val, path).map(FieldVal::from_json)
                                }),
                            };
                            if matches {
                                let row_vals = select_specs
                                    .iter()
                                    .map(|(_, sp)| {
                                        resolve_json_path(&val, sp)
                                            .cloned()
                                            .unwrap_or(serde_json::Value::Null)
                                    })
                                    .collect();
                                rows_out.push(row_vals);
                            }
                        }
                    }
                    continue;
                }

                let present_list = schema_needed_keys
                    .get((sid - 1) as usize)
                    .ok_or_else(|| TfsError::InvalidFormat(format!("invalid jsonl schema_id {sid}")))?;
                for &k_idx in present_list {
                    if let Some(c_slot) = key_cursors.get_mut(k_idx) {
                        let c = *c_slot;
                        row_present[k_idx] = Some(c);
                        *c_slot = c + 1;
                    }
                }

                let matches = match filter {
                    None => true,
                    Some(expr) => expr.eval(&|path| {
                        let (k_idx, rest) = resolve_jsonl_top_key(&key_map, path)?;
                        let cell_idx = *row_present.get(k_idx)?;
                        let cell_idx = cell_idx?;
                        let raw = decoded_keys.get(&k_idx)?.get_checked(cell_idx).ok()?;
                        eval_raw_json_slice(raw, rest)
                    }),
                };

                if matches {
                    let mut row_vals = Vec::with_capacity(select_specs.len());
                    for (top_spec, _) in &select_specs {
                        let v = match top_spec {
                            Some((k_idx, rest)) => match row_present.get(*k_idx).copied().flatten() {
                                Some(cell_idx) => {
                                    let col = decoded_keys.get(k_idx).ok_or_else(|| {
                                        TfsError::InvalidFormat(format!("missing decoded key {k_idx}"))
                                    })?;
                                    let raw = col.get_checked(cell_idx)?;
                                    extract_json_val(raw, rest)
                                }
                                None => serde_json::Value::Null,
                            },
                            None => serde_json::Value::Null,
                        };
                        row_vals.push(v);
                    }
                    rows_out.push(row_vals);
                }

                // Clear only keys touched on this row (O(present_list.len()))
                for &k_idx in present_list {
                    row_present[k_idx] = None;
                }
            }
        } else {
            // Raw JSONL fallback (H2: project into unified out_cols without overwriting existing columns)
            for s in &chunk.streams {
                blocks_read_set.insert(s.block_id);
            }
            let raw = arc.read_chunk_bytes(chunk)?;
            let mut select_paths: Vec<Vec<String>> = if opts.select.is_empty() {
                out_cols.iter().map(|c| vec![c.clone()]).collect()
            } else {
                out_cols.iter().map(|s| split_field_path(s)).collect()
            };

            for line in raw.split(|&b| b == b'\n') {
                if rows_out.len() >= limit {
                    break;
                }
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                if line.is_empty() {
                    continue;
                }
                let val: serde_json::Value = match serde_json::from_slice(line) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                rows_scanned += 1;

                let matches = match filter {
                    None => true,
                    Some(expr) => expr.eval(&|path| {
                        resolve_json_path(&val, path).map(FieldVal::from_json)
                    }),
                };
                if matches {
                    if opts.select.is_empty() {
                        if let Some(obj) = val.as_object() {
                            let mut added = 0usize;
                            for k in obj.keys() {
                                if out_cols_set.insert(k.clone()) {
                                    out_cols.push(k.clone());
                                    select_paths.push(vec![k.clone()]);
                                    added += 1;
                                }
                            }
                            if added > 0 {
                                for prev_row in &mut rows_out {
                                    prev_row.resize(out_cols.len(), serde_json::Value::Null);
                                }
                            }
                        }
                    }

                    let row_vals = select_paths
                        .iter()
                        .map(|sp| {
                            resolve_json_path(&val, sp)
                                .cloned()
                                .unwrap_or(serde_json::Value::Null)
                        })
                        .collect();
                    rows_out.push(row_vals);
                }
            }
        }
    }

    let rows_matched = rows_out.len();
    Ok(QueryResult {
        columns: out_cols,
        rows: rows_out,
        stats: QueryStats {
            rows_scanned,
            rows_matched,
            blocks_read: blocks_read_set.len(),
            blocks_total,
            column_pruned: any_pruned && blocks_read_set.len() < blocks_total,
        },
    })
}
