use serde::{Deserialize, Serialize};

use crate::error::{Result, TfsError};
use crate::transform::col_enc::{lcp_len, write_varint, ColEncTag};
use crate::transform::tabular::Eol;
use crate::transform::EncodedTransform;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrontCodeMeta {
    pub num_lines: usize,
    pub default_eol: Eol,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub non_default_eols: Vec<(usize, Eol)>,
}

/// Strictly byte-exact line-level front-coding for sorted wordlists, path lists, symbol dumps,
/// and prefix-heavy coordinate files.
pub fn encode_frontcode(data: &[u8], force: bool) -> Result<Option<EncodedTransform>> {
    let mut lines: Vec<(&[u8], Eol)> = Vec::new();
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

    if lines.len() < 32 {
        return Ok(None);
    }

    if !force {
        let check = lines.len().min(1024);
        let mut total_len = 0usize;
        let mut total_lcp = 0usize;
        for i in 1..check {
            total_len += lines[i].0.len();
            total_lcp += lcp_len(lines[i - 1].0, lines[i].0);
        }
        // Trigger when avg LCP >= 2.5 bytes AND >= 20% of avg line length
        if total_len == 0 || total_lcp * 5 < total_len || total_lcp * 2 < (check - 1) * 5 {
            return Ok(None);
        }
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

    let mut non_default_eols = Vec::new();
    let mut lcps = Vec::with_capacity(lines.len());
    let mut slens = Vec::with_capacity(lines.len());
    let mut suffixes = Vec::with_capacity(data.len() / 2);

    for (i, &(ln, eol)) in lines.iter().enumerate() {
        if eol != default_eol {
            non_default_eols.push((i, eol));
        }
        let p = if i == 0 { 0 } else { lcp_len(lines[i - 1].0, ln) };
        let suf = &ln[p..];
        lcps.push(p as u64);
        slens.push(suf.len() as u64);
        suffixes.extend_from_slice(suf);
    }

    // Encode using ColEncTag::FrontCode wire format for reuse with col_enc::decode_column
    let mut stream = Vec::with_capacity(16 + lines.len() * 2 + suffixes.len());
    stream.push(ColEncTag::FrontCode as u8);
    write_varint(lines.len() as u64, &mut stream);
    for l in lcps {
        write_varint(l, &mut stream);
    }
    for l in slens {
        write_varint(l, &mut stream);
    }
    stream.extend_from_slice(&suffixes);

    let meta = FrontCodeMeta {
        num_lines: lines.len(),
        default_eol,
        non_default_eols,
    };
    let mut meta_cbor = Vec::new();
    ciborium::into_writer(&meta, &mut meta_cbor)
        .map_err(|e| TfsError::InvalidFormat(format!("frontcode meta encode failed: {e}")))?;

    Ok(Some(EncodedTransform {
        kind: crate::container::TransformKind::FrontCode,
        meta_cbor,
        streams: vec![("lines".to_string(), stream)],
    }))
}

pub fn decode_frontcode(meta_cbor: &[u8], stream: &[u8]) -> Result<Vec<u8>> {
    decode_frontcode_bounded(meta_cbor, stream, crate::transform::col_enc::MAX_COL_DATA_BYTES)
}

pub fn decode_frontcode_bounded(
    meta_cbor: &[u8],
    stream: &[u8],
    max_out_bytes: usize,
) -> Result<Vec<u8>> {
    let meta: FrontCodeMeta = ciborium::from_reader(meta_cbor)
        .map_err(|e| TfsError::InvalidFormat(format!("frontcode meta decode failed: {e}")))?;
    let col = crate::transform::col_enc::decode_column_bounded(stream, max_out_bytes)?;
    if col.len() != meta.num_lines {
        return Err(TfsError::InvalidFormat("frontcode line count mismatch".into()));
    }
    let est_cap = col
        .data
        .len()
        .saturating_add(meta.num_lines.saturating_mul(2))
        .min(max_out_bytes)
        .min(4 * 1024 * 1024);
    let mut out = Vec::with_capacity(est_cap);
    let mut eol_pos = 0usize;
    for i in 0..meta.num_lines {
        let eol = if eol_pos < meta.non_default_eols.len() && meta.non_default_eols[eol_pos].0 == i {
            let e = meta.non_default_eols[eol_pos].1;
            eol_pos += 1;
            e
        } else {
            meta.default_eol
        };
        out.extend_from_slice(col.get_checked(i)?);
        out.extend_from_slice(eol.bytes());
        if out.len() > max_out_bytes {
            return Err(TfsError::InvalidFormat("frontcode output exceeds safety limit".into()));
        }
    }
    Ok(out)
}
