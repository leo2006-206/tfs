use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::Serialize;

use crate::container::{Archive, ChunkDesc, TransformKind};
use crate::error::{Result, TfsError};
use crate::query::expr::{split_field_path, Expr, FieldVal};
use crate::query::schema::{parse_csv_line_simple, sniff_raw_csv_header};
use crate::sniff::DetectedKind;
use crate::transform::col_enc::{decode_column, read_varint, DecodedColumn};
use crate::transform::jsonl::parse_jsonl_meta;
use crate::transform::tabular::parse_tabular_meta;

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

/// Convenience helper for Python bindings (`tfs-py`): returns a columnar `dict[col, list[value]]`.
pub fn read_columns(
    arc: &Archive,
    entry_idx: usize,
    opts: &QueryOptions,
) -> Result<(BTreeMap<String, Vec<serde_json::Value>>, QueryStats)> {
    let res = query_entry(arc, entry_idx, opts)?;
    let mut map: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    for col in &res.columns {
        map.insert(col.clone(), Vec::with_capacity(res.rows.len()));
    }
    for row in res.rows {
        for (col_name, val) in res.columns.iter().zip(row.into_iter()) {
            if let Some(v) = map.get_mut(col_name) {
                v.push(val);
            }
        }
    }
    Ok((map, res.stats))
}

fn csv_cell_to_json(raw: &str) -> serde_json::Value {
    match FieldVal::from_csv_cell(raw) {
        FieldVal::Null => serde_json::Value::Null,
        FieldVal::Str(s) => serde_json::Value::String(s.to_string()),
        FieldVal::OwnedStr(s) => serde_json::Value::String(s),
        FieldVal::Bool(b) => serde_json::Value::Bool(b),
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
            let col_map: HashMap<&str, usize> = meta
                .col_names
                .iter()
                .enumerate()
                .map(|(i, n)| (n.as_str(), i))
                .collect();

            let select_cols: Vec<String> = if opts.select.is_empty() {
                meta.col_names.clone()
            } else {
                opts.select.clone()
            };
            if out_cols.is_none() {
                out_cols = Some(select_cols.clone());
            }

            let mut select_indices: Vec<Option<usize>> = Vec::with_capacity(select_cols.len());
            let mut needed: BTreeSet<usize> = BTreeSet::new();
            for name in &select_cols {
                if let Some(&idx) = col_map.get(name.as_str()) {
                    select_indices.push(Some(idx));
                    needed.insert(idx);
                } else {
                    select_indices.push(None);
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

            if needed.len() < meta.col_names.len() {
                any_pruned = true;
            }

            // Read & decode ONLY the needed columns!
            let mut decoded: HashMap<usize, DecodedColumn> = HashMap::with_capacity(needed.len());
            for &c_idx in &needed {
                let role = format!("col:{c_idx}");
                let sref = chunk
                    .streams
                    .iter()
                    .find(|s| s.role == role)
                    .ok_or_else(|| TfsError::InvalidFormat(format!("missing stream {role}")))?;
                blocks_read_set.insert(sref.block_id);
                let raw_col = arc.read_stream_bytes(sref)?;
                decoded.insert(c_idx, decode_column(&raw_col)?);
            }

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
            // Raw CSV fallback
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

            let col_map: HashMap<&str, usize> = col_names
                .iter()
                .enumerate()
                .map(|(i, n)| (n.as_str(), i))
                .collect();
            let select_cols: Vec<String> = if opts.select.is_empty() {
                col_names.clone()
            } else {
                opts.select.clone()
            };
            if out_cols.is_none() {
                out_cols = Some(select_cols.clone());
            }
            let select_indices: Vec<Option<usize>> = select_cols
                .iter()
                .map(|n| col_map.get(n.as_str()).copied())
                .collect();

            let mut skipped_header = chunk_idx > 0;
            for line in raw.split(|&b| b == b'\n') {
                if rows_out.len() >= limit {
                    break;
                }
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                if line.is_empty() || (!skipped_header && line.starts_with(b"#")) {
                    continue;
                }
                if !skipped_header {
                    skipped_header = true;
                    continue;
                }
                let fields = parse_csv_line_simple(line, delim);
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
            column_pruned: any_pruned,
        },
    })
}

/// Resolve a dotted path inside a `serde_json::Value` (supports keys containing dots like `"http.status"`!).
fn resolve_json_path<'a>(val: &'a serde_json::Value, segs: &[String]) -> Option<&'a serde_json::Value> {
    if segs.is_empty() {
        return Some(val);
    }
    let obj = val.as_object()?;
    if let Some(child) = obj.get(&segs[0]) {
        if let Some(found) = resolve_json_path(child, &segs[1..]) {
            return Some(found);
        }
    }
    if segs.len() > 1 {
        let joined = segs.join(".");
        if let Some(found) = obj.get(&joined) {
            return Some(found);
        }
    }
    None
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
        // Fast numeric primitive
        if !raw.is_empty() && (raw[0].is_ascii_digit() || raw[0] == b'-') {
            if let Ok(s) = std::str::from_utf8(raw) {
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
    let mut out_cols: Option<Vec<String>> = None;
    let mut rows_scanned = 0usize;
    let mut blocks_read_set: HashSet<u32> = HashSet::new();
    let mut any_pruned = false;

    let mut filter_roots = BTreeSet::new();
    if let Some(expr) = filter {
        expr.referenced_roots(&mut filter_roots);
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

            let select_cols: Vec<String> = if opts.select.is_empty() {
                meta.key_names.clone()
            } else {
                opts.select.clone()
            };
            if out_cols.is_none() {
                out_cols = Some(select_cols.clone());
            }

            let select_paths: Vec<Vec<String>> =
                select_cols.iter().map(|s| split_field_path(s)).collect();

            let mut needed_keys: BTreeSet<usize> = BTreeSet::new();
            for sp in &select_paths {
                if let Some(root) = sp.first() {
                    if let Some(&k_idx) = key_map.get(root.as_str()) {
                        needed_keys.insert(k_idx);
                    }
                }
            }
            for r in &filter_roots {
                if let Some(&k_idx) = key_map.get(r.as_str()) {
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
                        let root = path.first()?;
                        let &k_idx = key_map.get(root.as_str())?;
                        let cell_idx = *row_present.get(k_idx)?;
                        let cell_idx = cell_idx?;
                        let raw = decoded_keys.get(&k_idx)?.get_checked(cell_idx).ok()?;
                        eval_raw_json_slice(raw, &path[1..])
                    }),
                };

                if matches {
                    let mut row_vals = Vec::with_capacity(select_paths.len());
                    for sp in &select_paths {
                        let v = match sp.first().and_then(|r| key_map.get(r.as_str())) {
                            Some(&k_idx) => match row_present.get(k_idx).copied().flatten() {
                                Some(cell_idx) => {
                                    let col = decoded_keys.get(&k_idx).ok_or_else(|| {
                                        TfsError::InvalidFormat(format!("missing decoded key {k_idx}"))
                                    })?;
                                    let raw = col.get_checked(cell_idx)?;
                                    extract_json_val(raw, &sp[1..])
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
            // Raw JSONL fallback
            for s in &chunk.streams {
                blocks_read_set.insert(s.block_id);
            }
            let raw = arc.read_chunk_bytes(chunk)?;
            let mut select_paths: Option<Vec<Vec<String>>> = if opts.select.is_empty() {
                None
            } else {
                out_cols = Some(opts.select.clone());
                Some(opts.select.iter().map(|s| split_field_path(s)).collect())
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

                if select_paths.is_none() {
                    if let Some(obj) = val.as_object() {
                        let cols: Vec<String> = obj.keys().cloned().collect();
                        out_cols = Some(cols.clone());
                        select_paths = Some(cols.iter().map(|c| vec![c.clone()]).collect());
                    }
                }

                let matches = match filter {
                    None => true,
                    Some(expr) => expr.eval(&|path| {
                        resolve_json_path(&val, path).map(FieldVal::from_json)
                    }),
                };
                if matches {
                    if let Some(ref spaths) = select_paths {
                        let row_vals = spaths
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
            column_pruned: any_pruned,
        },
    })
}
