pub mod col_enc;
pub mod frontcode;
pub mod json_tree;
pub mod jsonl;
pub mod log_template;
pub mod tabular;

use crate::container::{RoundtripMode, TransformKind};
use crate::error::{Result, TfsError};
use crate::sniff::DetectedKind;

/// User-selectable transform policy on `tfs pack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransformPolicy {
    Auto,
    Raw,
    Tabular,
    Jsonl,
    JsonTree,
    LogTemplate,
    FrontCode,
}

/// Output of running a reversible structural transform on a logical chunk.
#[derive(Debug, Clone)]
pub struct EncodedTransform {
    pub kind: TransformKind,
    pub meta_cbor: Vec<u8>,
    pub streams: Vec<(String, Vec<u8>)>,
}

/// Attempt to apply the requested or auto-selected structural transform to `data`.
pub fn apply_transform(
    data: &[u8],
    detected: DetectedKind,
    mode: RoundtripMode,
    policy: TransformPolicy,
    known_tabular_header: Option<(u8, &[String])>,
) -> Result<Option<EncodedTransform>> {
    match policy {
        TransformPolicy::Raw => Ok(None),
        TransformPolicy::Tabular => tabular::encode_tabular(data, mode, known_tabular_header),
        TransformPolicy::Jsonl => jsonl::encode_jsonl(data, mode),
        TransformPolicy::JsonTree => json_tree::encode_json_tree(data, mode),
        TransformPolicy::LogTemplate => log_template::encode_log_template(data),
        TransformPolicy::FrontCode => frontcode::encode_frontcode(data, true),
        TransformPolicy::Auto => match detected {
            DetectedKind::Tabular => tabular::encode_tabular(data, mode, known_tabular_header),
            DetectedKind::Jsonl => jsonl::encode_jsonl(data, mode),
            DetectedKind::Json => json_tree::encode_json_tree(data, mode),
            DetectedKind::Log => {
                if let Some(t) = log_template::encode_log_template(data)? {
                    return Ok(Some(t));
                }
                frontcode::encode_frontcode(data, false)
            }
            DetectedKind::Text => {
                if let Some(t) = frontcode::encode_frontcode(data, false)? {
                    return Ok(Some(t));
                }
                log_template::encode_log_template(data)
            }
            _ => Ok(None),
        },
    }
}

/// Reconstruct the raw chunk bytes from any `TransformKind` + CBOR metadata + named streams.
pub fn decode_transform(
    kind: TransformKind,
    meta_cbor: Option<&[u8]>,
    streams: &[(&str, &[u8])],
) -> Result<Vec<u8>> {
    decode_transform_bounded(kind, meta_cbor, streams, col_enc::MAX_COL_DATA_BYTES)
}

/// Reconstruct the raw chunk bytes with a hard decoded-output byte cap against amplification bombs.
pub fn decode_transform_bounded(
    kind: TransformKind,
    meta_cbor: Option<&[u8]>,
    streams: &[(&str, &[u8])],
    max_out_bytes: usize,
) -> Result<Vec<u8>> {
    match kind {
        TransformKind::Raw => streams
            .first()
            .map(|(_, b)| b.to_vec())
            .ok_or_else(|| TfsError::InvalidFormat("raw chunk missing stream".into())),
        TransformKind::Tabular => {
            let meta = meta_cbor
                .ok_or_else(|| TfsError::InvalidFormat("tabular chunk missing meta".into()))?;
            let mut cols: Vec<Option<&[u8]>> = vec![None; streams.len()];
            for &(role, buf) in streams {
                if let Some(rest) = role.strip_prefix("col:") {
                    let idx: usize = rest.parse().map_err(|_| {
                        TfsError::InvalidFormat(format!("bad tabular stream role: {role}"))
                    })?;
                    if idx < cols.len() {
                        cols[idx] = Some(buf);
                    }
                }
            }
            let col_slices: Vec<&[u8]> = cols
                .into_iter()
                .map(|opt| {
                    opt.ok_or_else(|| {
                        TfsError::InvalidFormat("missing tabular column stream".into())
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            tabular::decode_tabular_bounded(meta, &col_slices, max_out_bytes)
        }
        TransformKind::Jsonl => {
            let meta = meta_cbor
                .ok_or_else(|| TfsError::InvalidFormat("jsonl chunk missing meta".into()))?;
            jsonl::decode_jsonl_bounded(meta, streams, max_out_bytes)
        }
        TransformKind::JsonTree => {
            let jshd_buf = streams
                .iter()
                .find(|(r, _)| *r == "jshd")
                .map(|(_, b)| *b)
                .ok_or_else(|| TfsError::InvalidFormat("json_tree chunk missing jshd stream".into()))?;
            json_tree::decode_json_tree_bounded(jshd_buf, max_out_bytes)
        }
        TransformKind::LogTemplate => {
            let meta = meta_cbor
                .ok_or_else(|| TfsError::InvalidFormat("log_template chunk missing meta".into()))?;
            log_template::decode_log_template_bounded(meta, streams, max_out_bytes)
        }
        TransformKind::FrontCode => {
            let meta = meta_cbor
                .ok_or_else(|| TfsError::InvalidFormat("frontcode chunk missing meta".into()))?;
            let line_buf = streams
                .iter()
                .find(|(r, _)| *r == "lines")
                .map(|(_, b)| *b)
                .ok_or_else(|| TfsError::InvalidFormat("frontcode missing lines stream".into()))?;
            frontcode::decode_frontcode_bounded(meta, line_buf, max_out_bytes)
        }
    }
}
