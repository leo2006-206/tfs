use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::container::{Archive, TransformKind};
use crate::error::{Result, TfsError};
use crate::sniff::DetectedKind;
use crate::transform::jsonl::parse_jsonl_meta;
use crate::transform::tabular::{parse_tabular_meta, strip_comment_preamble, unquote_csv_header};

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum EntrySchema {
    Tabular {
        path: String,
        delimiter: String,
        columns: Vec<String>,
        row_count: Option<u64>,
        transform: String,
        from_metadata_only: bool,
    },
    Jsonl {
        path: String,
        keys: Vec<String>,
        schema_shapes: Vec<Vec<String>>,
        line_count: Option<u64>,
        transform: String,
        from_metadata_only: bool,
    },
}

/// Inspect the schema (CSV/TSV columns or JSONL keys & shapes) of an archive entry.
/// Uses O(1) catalog metadata without decompressing any blocks whenever the entry was
/// stored with `Tabular` or `Jsonl` transforms, and falls back to sniffing chunk 0 for `Raw` entries.
pub fn inspect_schema(arc: &Archive, entry_idx: usize) -> Result<EntrySchema> {
    let entry = &arc.entries()[entry_idx];
    let chunks = arc.entry_chunks(entry_idx)?;
    if chunks.is_empty() {
        return Err(TfsError::Query(format!(
            "'{}' is empty; no schema available",
            entry.path
        )));
    }

    let first_tabular = chunks.iter().find(|c| c.transform == TransformKind::Tabular);
    let first_jsonl = chunks.iter().find(|c| c.transform == TransformKind::Jsonl);

    if let Some(tab_chunk) = first_tabular {
        let meta_bytes = tab_chunk
            .transform_meta
            .as_deref()
            .ok_or_else(|| TfsError::InvalidFormat("tabular chunk missing meta".into()))?;
        let meta = parse_tabular_meta(meta_bytes)?;
        let mut total_rows = 0u64;
        for (ci, c) in chunks.iter().enumerate() {
            if c.transform == TransformKind::Tabular {
                if let Some(mb) = c.transform_meta.as_deref() {
                    if let Ok(m) = parse_tabular_meta(mb) {
                        // M15: Exclude header and ragged rows to match queryable row count
                        let queryable = m
                            .num_rows
                            .saturating_sub(usize::from(m.has_header))
                            .saturating_sub(m.ragged_rows.len());
                        total_rows += queryable as u64;
                    }
                }
            } else {
                // Mixed Tabular + Raw continuation chunk: include its rows in total count
                let mut raw_rows = c.line_count;
                if ci == 0 {
                    raw_rows = raw_rows.saturating_sub(1);
                }
                total_rows += raw_rows;
            }
        }
        return Ok(EntrySchema::Tabular {
            path: entry.path.clone(),
            delimiter: if meta.delimiter == b'\t' {
                "\\t".to_string()
            } else {
                (meta.delimiter as char).to_string()
            },
            columns: meta.col_names,
            row_count: Some(total_rows),
            transform: "tabular".to_string(),
            from_metadata_only: true,
        });
    }

    if first_jsonl.is_some() {
        let mut key_set = BTreeSet::new();
        let mut shape_set: BTreeMap<Vec<String>, ()> = BTreeMap::new();
        let mut metadata_only = true;
        for c in chunks {
            if c.transform == TransformKind::Jsonl {
                if let Some(mb) = c.transform_meta.as_deref() {
                    if let Ok(m) = parse_jsonl_meta(mb) {
                        for k in &m.key_names {
                            key_set.insert(k.clone());
                        }
                        for s in &m.schemas {
                            let shape: Vec<String> = s
                                .key_ids
                                .iter()
                                .filter_map(|&id| m.key_names.get(id as usize).cloned())
                                .collect();
                            shape_set.insert(shape, ());
                        }
                    }
                }
            } else {
                // M15: Include keys/shapes from mixed Raw continuation chunks too
                metadata_only = false;
                if let Ok(raw) = arc.read_chunk_bytes(c) {
                    let sample = &raw[..raw.len().min(64 * 1024)];
                    for line in String::from_utf8_lossy(sample).lines().take(200) {
                        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str(line) {
                            let mut shape = Vec::with_capacity(map.len());
                            for k in map.keys() {
                                key_set.insert(k.clone());
                                shape.push(k.clone());
                            }
                            shape_set.insert(shape, ());
                        }
                    }
                }
            }
        }
        return Ok(EntrySchema::Jsonl {
            path: entry.path.clone(),
            keys: key_set.into_iter().collect(),
            schema_shapes: shape_set.into_keys().collect(),
            line_count: entry.line_count,
            transform: "jsonl".to_string(),
            from_metadata_only: metadata_only,
        });
    }

    let first = &chunks[0];
    match first.transform {
        _ => {
            // Fallback: inspect first chunk bytes for raw-stored CSV/TSV or JSONL
            let raw = arc.read_chunk_bytes(first)?;
            let sample = &raw[..raw.len().min(64 * 1024)];
            match entry.kind {
                DetectedKind::Tabular => {
                    let (delim, cols) = sniff_raw_csv_header(sample)?;
                    // M15: Subtract comment preamble lines + header line from raw CSV row_count
                    let (preamble, _) = strip_comment_preamble(&raw);
                    let preamble_lines = crate::container::count_logical_lines(preamble);
                    Ok(EntrySchema::Tabular {
                        path: entry.path.clone(),
                        delimiter: if delim == b'\t' {
                            "\\t".to_string()
                        } else {
                            (delim as char).to_string()
                        },
                        columns: cols,
                        row_count: entry
                            .line_count
                            .map(|l| l.saturating_sub(preamble_lines).saturating_sub(1)),
                        transform: first.transform.as_str().to_string(),
                        from_metadata_only: false,
                    })
                }
                DetectedKind::Jsonl => {
                    let mut key_set = BTreeSet::new();
                    let mut shape_set: BTreeMap<Vec<String>, ()> = BTreeMap::new();
                    for line in String::from_utf8_lossy(sample).lines().take(200) {
                        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str(line) {
                            let mut shape = Vec::with_capacity(map.len());
                            for k in map.keys() {
                                key_set.insert(k.clone());
                                shape.push(k.clone());
                            }
                            shape_set.insert(shape, ());
                        }
                    }
                    Ok(EntrySchema::Jsonl {
                        path: entry.path.clone(),
                        keys: key_set.into_iter().collect(),
                        schema_shapes: shape_set.into_keys().collect(),
                        line_count: entry.line_count,
                        transform: first.transform.as_str().to_string(),
                        from_metadata_only: false,
                    })
                }
                other => Err(TfsError::Query(format!(
                    "'{}' has kind '{}' (schema inspection supports tabular CSV/TSV and JSONL)",
                    entry.path,
                    other.as_str()
                ))),
            }
        }
    }
}

pub(crate) fn sniff_raw_csv_header(sample: &[u8]) -> Result<(u8, Vec<String>)> {
    let text = String::from_utf8_lossy(sample);
    let header_line = text
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or_else(|| TfsError::Query("no CSV header line found".into()))?;
    let comma_cnt = header_line.matches(',').count();
    let tab_cnt = header_line.matches('\t').count();
    let delim = if tab_cnt > comma_cnt { b'\t' } else { b',' };
    let cols = parse_csv_line_simple(header_line.as_bytes(), delim)
        .into_iter()
        .map(unquote_csv_header)
        .collect();
    Ok((delim, cols))
}

pub(crate) fn parse_csv_line_simple(line: &[u8], delim: u8) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_q = false;
    let mut i = 0usize;
    while i < line.len() {
        let b = line[i];
        if in_q {
            if b == b'"' {
                if i + 1 < line.len() && line[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_q = false;
            }
        } else if b == b'"' && i == start {
            in_q = true;
        } else if b == delim {
            out.push(&line[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    out.push(&line[start..]);
    out
}
