use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rayon::prelude::*;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::codec::{ByteCodec, CodecOptions, CodecRegistry};
use crate::container::format::*;
use crate::error::{Result, TfsError};
use crate::sniff::{sniff_content, DetectedKind};
use crate::transform::{apply_transform, tabular::extract_tabular_header, TransformPolicy};

const INDEPENDENT_STREAM_MIN_BYTES: usize = 16 * 1024;

/// Configuration options for packing a `.tfs` archive.
#[derive(Debug, Clone)]
pub struct PackOptions {
    pub codec_id: String,
    pub codec_opts: CodecOptions,
    pub mode: RoundtripMode,
    pub transform_policy: TransformPolicy,
    pub prefer_queryable: bool,
    pub small_file_threshold: usize,
    pub solid_block_size: usize,
    pub large_chunk_size: usize,
    pub enable_dict: bool,
    pub verify_after_write: bool,
}

impl Default for PackOptions {
    fn default() -> Self {
        Self {
            codec_id: "zstd".to_string(),
            codec_opts: CodecOptions::with_level(3),
            mode: RoundtripMode::Strict,
            transform_policy: TransformPolicy::Auto,
            prefer_queryable: false,
            small_file_threshold: 64 * 1024,
            solid_block_size: 2 * 1024 * 1024,
            large_chunk_size: 4 * 1024 * 1024,
            enable_dict: true,
            verify_after_write: false,
        }
    }
}

/// Summary returned after packing an archive.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PackSummary {
    pub output_path: String,
    pub entries: usize,
    pub dedup_entries: usize,
    pub blocks: usize,
    pub dicts: usize,
    pub raw_bytes: u64,
    pub archive_bytes: u64,
    pub ratio: f64,
}

/// An in-memory input payload (e.g. stdin) to include in a `.tfs` archive.
#[derive(Debug, Clone)]
pub struct MemoryInput {
    pub archive_path: String,
    pub data: Vec<u8>,
    pub mtime_unix_s: i64,
    pub unix_mode: u32,
}

enum EntrySource {
    File(PathBuf),
    Memory(Vec<u8>),
}

struct InputItem {
    archive_path: String,
    source: EntrySource,
    raw_size: u64,
    mtime_unix_s: i64,
    unix_mode: u32,
}

struct PreparedEntry {
    archive_path: String,
    source: EntrySource,
    raw_size: u64,
    sha256: [u8; 32],
    mtime_unix_s: i64,
    unix_mode: u32,
    line_count: Option<u64>,
    kind: DetectedKind,
    dedup_of: Option<u32>,
    /// Retained in-memory for small files to avoid reading them twice from disk.
    cached_bytes: Option<Vec<u8>>,
}

struct PendingSlice {
    entry_idx: usize,
    raw_offset: u64,
    raw_len: u64,
    line_start: u64,
    line_count: u64,
    offset_in_block: u64,
}

struct SolidBlockJob {
    slices: Vec<PendingSlice>,
    raw_data: Vec<u8>,
    dict_id: Option<u32>,
}

struct LargeChunkJob {
    entry_idx: usize,
    raw_offset: u64,
    raw_len: u64,
    line_start: u64,
    line_count: u64,
    kind: DetectedKind,
    raw_data: Vec<u8>,
    known_tabular_header: Option<(u8, Vec<String>)>,
}

struct CompressedBlockPayload {
    comp_data: Vec<u8>,
    raw_len: u64,
    codec_id: String,
    codec_opts: CodecOptions,
    dict_id: Option<u32>,
    crc32: u32,
}

struct FinishedSolidBlock {
    block: CompressedBlockPayload,
    slices: Vec<PendingSlice>,
}

struct FinishedLargeChunk {
    entry_idx: usize,
    raw_offset: u64,
    raw_len: u64,
    line_start: u64,
    line_count: u64,
    transform: TransformKind,
    transform_meta: Option<Vec<u8>>,
    /// Blocks owned by this chunk (indices in `stream_refs` are local `0..blocks.len()`)
    blocks: Vec<CompressedBlockPayload>,
    stream_refs: Vec<(String, usize, u64, u64)>, // (role, local_block_idx, offset_in_block, len)
}

/// Count logical lines in `bytes` (0 for empty, counts `\n` + 1 if last byte != `\n`).
pub fn count_logical_lines(bytes: &[u8]) -> u64 {
    if bytes.is_empty() {
        return 0;
    }
    let nl = memchr::memchr_iter(b'\n', bytes).count() as u64;
    if bytes.last() == Some(&b'\n') {
        nl
    } else {
        nl + 1
    }
}

/// Best-effort canonicalization that also works when `path` does not exist yet
/// by canonicalizing the nearest existing ancestor and re-appending remaining components.
fn resolve_canonical_path(path: &Path) -> Option<PathBuf> {
    if let Ok(c) = fs::canonicalize(path) {
        return Some(c);
    }
    let mut tail = Vec::new();
    let mut cur = path;
    loop {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        } else {
            return None;
        }
        cur = match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let Ok(mut base) = fs::canonicalize(cur) {
            for seg in tail.into_iter().rev() {
                base.push(seg);
            }
            return Some(base);
        }
        if cur == Path::new(".") || cur == Path::new("/") {
            return None;
        }
    }
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

fn create_sibling_tempfile(output: &Path) -> Result<(PathBuf, File)> {
    let parent = match output.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let stem = output
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archive.tfs");
    let pid = std::process::id();
    for attempt in 0u32..64 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_name = format!(".{stem}.tfs.tmp.{pid}.{nanos}.{attempt}");
        let tmp_path = parent.join(tmp_name);
        match OpenOptions::new().write(true).create_new(true).open(&tmp_path) {
            Ok(file) => return Ok((tmp_path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(TfsError::Io(e)),
        }
    }
    Err(TfsError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "failed to create unique temporary archive file",
    )))
}

fn validate_memory_archive_path(raw: &str) -> Result<String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(TfsError::InvalidFormat(format!(
            "invalid archive member name: '{raw}'"
        )));
    }
    let mut parts = Vec::new();
    for c in Path::new(raw).components() {
        match c {
            std::path::Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    TfsError::InvalidFormat(format!("non-UTF-8 archive member name: '{raw}'"))
                })?;
                parts.push(s);
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(TfsError::InvalidFormat(format!(
                    "unsafe archive member name rejected: '{raw}'"
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(TfsError::InvalidFormat(format!(
            "invalid archive member name (no path components): '{raw}'"
        )));
    }
    Ok(parts.join("/"))
}

fn extract_normal_utf8_components(path: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for c in path.components() {
        if let std::path::Component::Normal(seg) = c {
            let s = seg.to_str().ok_or_else(|| {
                TfsError::InvalidFormat(format!(
                    "non-UTF-8 path component is not supported: {}",
                    path.display()
                ))
            })?;
            out.push(s.to_string());
        }
    }
    Ok(out)
}

/// Compute collision-free directory prefixes for multi-input `pack` (`U9`),
/// resolving `.` / `..` cleanly and disambiguating colliding basenames (e.g. `d1/sub` + `d2/sub`)
/// using the shortest distinct parent suffix.
fn compute_dir_prefixes(
    inputs: &[PathBuf],
    metas: &[fs::Metadata],
    reserved_top_names: &std::collections::HashSet<String>,
) -> Result<Vec<Option<String>>> {
    let mut prefixes: Vec<Option<String>> = vec![None; inputs.len()];
    let mut dir_indices = Vec::new();
    let mut dir_chains: HashMap<usize, (Vec<String>, Vec<String>)> = HashMap::new();

    for (idx, (input, meta)) in inputs.iter().zip(metas.iter()).enumerate() {
        if !meta.is_dir() {
            continue;
        }
        dir_indices.push(idx);
        let canon = fs::canonicalize(input)?;
        let canon_comps = extract_normal_utf8_components(&canon)?;
        let rel_comps = if input.file_name().is_some() {
            extract_normal_utf8_components(input)?
        } else {
            Vec::new()
        };
        let primary = if !rel_comps.is_empty() {
            rel_comps
        } else if !canon_comps.is_empty() {
            canon_comps.clone()
        } else {
            vec!["root".to_string()]
        };
        dir_chains.insert(idx, (primary, canon_comps));
    }

    if dir_indices.is_empty() {
        return Ok(prefixes);
    }

    let suffix_at = |idx: usize, depth: usize| -> String {
        let (primary, canon) = &dir_chains[&idx];
        let src = if depth <= primary.len() {
            primary
        } else if !canon.is_empty() {
            canon
        } else {
            primary
        };
        let take = depth.min(src.len()).max(1);
        src[src.len() - take..].join("/")
    };

    let max_depth_of = |idx: usize| -> usize {
        let (primary, canon) = &dir_chains[&idx];
        primary.len().max(canon.len()).max(1)
    };

    let mut depths: HashMap<usize, usize> = dir_indices.iter().map(|&i| (i, 1usize)).collect();
    let max_iters = dir_indices.iter().map(|&i| max_depth_of(i)).max().unwrap_or(1) + 2;

    for _ in 0..max_iters {
        let mut counts: HashMap<String, Vec<usize>> = HashMap::new();
        for &idx in &dir_indices {
            let p = suffix_at(idx, depths[&idx]);
            counts.entry(p).or_default().push(idx);
        }
        let mut changed = false;
        for (pref, group) in &counts {
            let collides_reserved = reserved_top_names.contains(pref);
            if group.len() > 1 || collides_reserved {
                for &idx in group {
                    let cur_d = depths[&idx];
                    if cur_d < max_depth_of(idx) {
                        depths.insert(idx, cur_d + 1);
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Final pass: if any directories still share an identical prefix (e.g. same dir passed twice),
    // append deterministic numeric suffixes `_2`, `_3`, ...
    let mut used: std::collections::HashSet<String> = reserved_top_names.clone();
    for &idx in &dir_indices {
        let base = suffix_at(idx, depths[&idx]);
        let chosen = if !used.contains(&base) {
            base
        } else {
            let mut n = 2usize;
            loop {
                let cand = format!("{base}_{n}");
                if !used.contains(&cand) {
                    break cand;
                }
                n += 1;
            }
        };
        used.insert(chosen.clone());
        prefixes[idx] = Some(chosen);
    }

    Ok(prefixes)
}

fn collect_inputs(
    inputs: &[PathBuf],
    memory_inputs: &[MemoryInput],
    output_canon: Option<&Path>,
) -> Result<Vec<InputItem>> {
    let multi = inputs.len() + memory_inputs.len() > 1;
    let mut items = Vec::new();
    let mut seen_paths = HashMap::<String, ()>::new();

    let mut metas = Vec::with_capacity(inputs.len());
    let mut reserved_top_names = std::collections::HashSet::<String>::new();

    for mem in memory_inputs {
        let norm = validate_memory_archive_path(&mem.archive_path)?;
        if let Some(first_seg) = norm.split('/').next() {
            reserved_top_names.insert(first_seg.to_string());
        }
        if seen_paths.insert(norm.clone(), ()).is_some() {
            return Err(TfsError::InvalidFormat(format!(
                "duplicate archive path: {norm}"
            )));
        }
        items.push(InputItem {
            archive_path: norm,
            raw_size: mem.data.len() as u64,
            source: EntrySource::Memory(mem.data.clone()),
            mtime_unix_s: mem.mtime_unix_s,
            unix_mode: mem.unix_mode & 0o0777,
        });
    }

    for input in inputs {
        let meta = fs::metadata(input)?;
        if meta.is_file() {
            let name = input
                .file_name()
                .ok_or_else(|| {
                    TfsError::InvalidFormat(format!("invalid file path: {}", input.display()))
                })?
                .to_str()
                .ok_or_else(|| {
                    TfsError::InvalidFormat(format!(
                        "non-UTF-8 file path is not supported: {}",
                        input.display()
                    ))
                })?
                .to_string();
            reserved_top_names.insert(name);
        }
        metas.push(meta);
    }

    let dir_prefixes = if multi {
        compute_dir_prefixes(inputs, &metas, &reserved_top_names)?
    } else {
        vec![None; inputs.len()]
    };

    for (idx, (input, meta)) in inputs.iter().zip(metas.iter()).enumerate() {
        let input_canon = fs::canonicalize(input).ok();
        if let (Some(out_c), Some(in_c)) = (output_canon, input_canon.as_deref()) {
            if out_c == in_c {
                return Err(TfsError::InvalidFormat(format!(
                    "output path '{}' cannot overwrite input '{}'",
                    out_c.display(),
                    input.display()
                )));
            }
        }
        if meta.is_file() {
            let name = input
                .file_name()
                .ok_or_else(|| {
                    TfsError::InvalidFormat(format!("invalid file path: {}", input.display()))
                })?
                .to_str()
                .ok_or_else(|| {
                    TfsError::InvalidFormat(format!(
                        "non-UTF-8 file path is not supported: {}",
                        input.display()
                    ))
                })?
                .to_string();
            if seen_paths.insert(name.clone(), ()).is_some() {
                return Err(TfsError::InvalidFormat(format!(
                    "duplicate archive path: {name}"
                )));
            }
            items.push(InputItem {
                archive_path: name,
                source: EntrySource::File(input.clone()),
                raw_size: meta.len(),
                mtime_unix_s: extract_mtime(meta),
                unix_mode: extract_mode(meta),
            });
        } else if meta.is_dir() {
            let dir_prefix = dir_prefixes[idx].as_deref();

            let mut dir_files = Vec::new();
            for dent in WalkDir::new(input).follow_links(false) {
                let dent = dent.map_err(|e| TfsError::Io(std::io::Error::other(e.to_string())))?;
                if !dent.file_type().is_file() {
                    continue;
                }
                // H8: Exclude the output archive if it resides inside an input directory.
                if let Some(out_c) = output_canon {
                    if fs::canonicalize(dent.path()).ok().as_deref() == Some(out_c) {
                        continue;
                    }
                }
                let rel = dent
                    .path()
                    .strip_prefix(input)
                    .map_err(|e| TfsError::InvalidFormat(e.to_string()))?;
                let rel_norm = normalize_rel_path(rel)?;
                let archive_path = match dir_prefix {
                    Some(pref) if !pref.is_empty() => format!("{pref}/{rel_norm}"),
                    _ => rel_norm,
                };
                let fmeta = dent
                    .metadata()
                    .map_err(|e| TfsError::Io(std::io::Error::other(e.to_string())))?;
                dir_files.push(InputItem {
                    archive_path,
                    source: EntrySource::File(dent.into_path()),
                    raw_size: fmeta.len(),
                    mtime_unix_s: extract_mtime(&fmeta),
                    unix_mode: extract_mode(&fmeta),
                });
            }
            dir_files.sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
            for item in dir_files {
                if seen_paths.insert(item.archive_path.clone(), ()).is_some() {
                    return Err(TfsError::InvalidFormat(format!(
                        "duplicate archive path: {}",
                        item.archive_path
                    )));
                }
                items.push(item);
            }
        } else {
            return Err(TfsError::InvalidFormat(format!(
                "unsupported input (not file or directory): {}",
                input.display()
            )));
        }
    }

    Ok(items)
}

fn normalize_rel_path(rel: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for c in rel.components() {
        let s = c.as_os_str().to_str().ok_or_else(|| {
            TfsError::InvalidFormat(format!(
                "non-UTF-8 path component is not supported: {}",
                rel.display()
            ))
        })?;
        parts.push(s);
    }
    Ok(parts.join("/"))
}

/// Re-read an uncached source entry while verifying size & SHA-256 against the Step 1 snapshot (`M8`).
fn read_verified_source(entry: &PreparedEntry) -> Result<Vec<u8>> {
    match &entry.source {
        EntrySource::Memory(buf) => Ok(buf.clone()),
        EntrySource::File(source_path) => {
            let data = fs::read(source_path)?;
            if data.len() as u64 != entry.raw_size {
                return Err(TfsError::Io(std::io::Error::other(format!(
                    "source file '{}' changed size during pack (was {} B, now {} B)",
                    source_path.display(),
                    entry.raw_size,
                    data.len()
                ))));
            }
            let mut hasher = Sha256::new();
            hasher.update(&data);
            let got: [u8; 32] = hasher.finalize().into();
            if got != entry.sha256 {
                return Err(TfsError::Io(std::io::Error::other(format!(
                    "source file '{}' was modified concurrently during pack",
                    source_path.display()
                ))));
            }
            Ok(data)
        }
    }
}

fn extract_mtime(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(unix)]
fn extract_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o0777
}

#[cfg(not(unix))]
fn extract_mode(_meta: &fs::Metadata) -> u32 {
    0o644
}

fn ext_lower(path: &str) -> String {
    let fname = path.rsplit('/').next().unwrap_or(path);
    fname
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn compress_with_store_fallback(
    codec: &dyn ByteCodec,
    raw: &[u8],
    dict: Option<(u32, &[u8])>,
    opts: &CodecOptions,
) -> Result<CompressedBlockPayload> {
    let comp = match dict {
        Some((_, d)) => codec.compress_with_dict(raw, d, opts)?,
        None => codec.compress(raw, opts)?,
    };
    let (final_data, final_codec_id, final_opts, final_dict) = if comp.len() < raw.len() {
        (
            comp,
            codec.id().to_string(),
            opts.clone(),
            dict.map(|(id, _)| id),
        )
    } else {
        (
            raw.to_vec(),
            "store".to_string(),
            CodecOptions::default(),
            None,
        )
    };
    let crc32 = crc32fast::hash(&final_data);
    Ok(CompressedBlockPayload {
        comp_data: final_data,
        raw_len: raw.len() as u64,
        codec_id: final_codec_id,
        codec_opts: final_opts,
        dict_id: final_dict,
        crc32,
    })
}

/// Process a single large/standalone chunk: try reversible transform + adaptive guardrail against raw.
fn process_large_chunk(
    job: LargeChunkJob,
    codec: &dyn ByteCodec,
    opts: &PackOptions,
) -> Result<FinishedLargeChunk> {
    let raw_blk = compress_with_store_fallback(codec, &job.raw_data, None, &opts.codec_opts)?;
    let raw_comp_len = raw_blk.comp_data.len();

    let known_hdr_ref = job
        .known_tabular_header
        .as_ref()
        .map(|(d, cols)| (*d, cols.as_slice()));

    let forced_transform =
        !matches!(opts.transform_policy, TransformPolicy::Auto | TransformPolicy::Raw);
    if opts.transform_policy != TransformPolicy::Raw
        && (forced_transform || job.raw_data.len() >= 2048)
    {
        if let Some(tr) = apply_transform(
            &job.raw_data,
            job.kind,
            opts.mode,
            opts.transform_policy,
            known_hdr_ref,
        )? {
            // Pack streams smartly:
            // - Streams >= 16 KB in Tabular/Jsonl get independent Blocks (column/field I/O pruning!)
            // - Smaller streams (or LogTemplate/FrontCode) share a single packed Block (zero framing waste!)
            let allow_split_blocks = matches!(tr.kind, TransformKind::Tabular | TransformKind::Jsonl)
                && job.raw_data.len() >= 256 * 1024;

            let mut blocks: Vec<CompressedBlockPayload> = Vec::new();
            let mut stream_refs: Vec<(String, usize, u64, u64)> = Vec::new();
            let mut small_buf = Vec::new();
            let mut small_pending: Vec<(String, u64, u64)> = Vec::new();

            for (role, sbytes) in tr.streams {
                if allow_split_blocks && sbytes.len() >= INDEPENDENT_STREAM_MIN_BYTES {
                    let b_idx = blocks.len();
                    let blk = compress_with_store_fallback(codec, &sbytes, None, &opts.codec_opts)?;
                    stream_refs.push((role, b_idx, 0, sbytes.len() as u64));
                    blocks.push(blk);
                } else {
                    let off = small_buf.len() as u64;
                    let len = sbytes.len() as u64;
                    small_buf.extend_from_slice(&sbytes);
                    small_pending.push((role, off, len));
                }
            }

            if !small_pending.is_empty() {
                let b_idx = blocks.len();
                let blk = compress_with_store_fallback(codec, &small_buf, None, &opts.codec_opts)?;
                blocks.push(blk);
                for (role, off, len) in small_pending {
                    stream_refs.push((role, b_idx, off, len));
                }
            }

            let tr_total_bytes: usize =
                blocks.iter().map(|b| b.comp_data.len()).sum::<usize>() + tr.meta_cbor.len();

            let forced = opts.transform_policy != TransformPolicy::Auto;
            let semantic_req = opts.mode == RoundtripMode::Semantic;
            let queryable_keep = opts.prefer_queryable
                && matches!(tr.kind, TransformKind::Tabular | TransformKind::Jsonl);
            let beats_raw = tr_total_bytes * 100 <= raw_comp_len * 98;

            if forced || semantic_req || queryable_keep || beats_raw {
                return Ok(FinishedLargeChunk {
                    entry_idx: job.entry_idx,
                    raw_offset: job.raw_offset,
                    raw_len: job.raw_len,
                    line_start: job.line_start,
                    line_count: job.line_count,
                    transform: tr.kind,
                    transform_meta: Some(tr.meta_cbor),
                    blocks,
                    stream_refs,
                });
            }
        }
    }

    // Fallback to Raw
    Ok(FinishedLargeChunk {
        entry_idx: job.entry_idx,
        raw_offset: job.raw_offset,
        raw_len: job.raw_len,
        line_start: job.line_start,
        line_count: job.line_count,
        transform: TransformKind::Raw,
        transform_meta: None,
        blocks: vec![raw_blk],
        stream_refs: vec![("raw".to_string(), 0, 0, job.raw_len)],
    })
}

/// Pack one or more files / directories into a unified `.tfs` archive.
pub fn pack_paths(
    inputs: &[PathBuf],
    output: &Path,
    registry: Arc<CodecRegistry>,
    opts: &PackOptions,
) -> Result<PackSummary> {
    pack_paths_and_memory(inputs, &[], output, registry, opts)
}

/// Pack filesystem paths and/or in-memory payloads (e.g. stdin) into a unified `.tfs` archive.
pub fn pack_paths_and_memory(
    inputs: &[PathBuf],
    memory_inputs: &[MemoryInput],
    output: &Path,
    registry: Arc<CodecRegistry>,
    opts: &PackOptions,
) -> Result<PackSummary> {
    let codec = registry.get(&opts.codec_id)?;
    if output.is_dir() {
        return Err(TfsError::InvalidFormat(format!(
            "output path '{}' is a directory",
            output.display()
        )));
    }
    let output_canon = resolve_canonical_path(output);
    let items = collect_inputs(inputs, memory_inputs, output_canon.as_deref())?;
    let single_file_archive = items.len() == 1;
    let cache_limit = opts.small_file_threshold;

    // Step 1: Parallel single-pass scan (retain bytes in-memory for small files)
    let scanned: Vec<Result<(InputItem, [u8; 32], DetectedKind, Option<u64>, Option<Vec<u8>>)>> =
        items
            .into_par_iter()
            .map(|mut item| {
                let (data, is_mem) = match &item.source {
                    EntrySource::File(p) => (fs::read(p)?, false),
                    EntrySource::Memory(b) => (b.clone(), true),
                };
                item.raw_size = data.len() as u64;
                let mut hasher = Sha256::new();
                hasher.update(&data);
                let sha256: [u8; 32] = hasher.finalize().into();
                let kind = sniff_content(&data, Some(&item.archive_path));
                let line_count = if kind.is_text() {
                    Some(count_logical_lines(&data))
                } else {
                    None
                };
                let cached = if !is_mem && data.len() <= cache_limit {
                    Some(data)
                } else {
                    None
                };
                Ok((item, sha256, kind, line_count, cached))
            })
            .collect();

    // Step 2: Deduplicate exact SHA-256 matches
    let mut prepared = Vec::with_capacity(scanned.len());
    let mut sha_first = HashMap::<[u8; 32], u32>::new();
    let mut dedup_entries = 0usize;
    let mut total_raw_bytes = 0u64;

    for res in scanned {
        let (item, sha256, kind, line_count, cached_bytes) = res?;
        total_raw_bytes += item.raw_size;
        let idx = prepared.len() as u32;
        let dedup_of = if item.raw_size > 0 {
            if let Some(&first_idx) = sha_first.get(&sha256) {
                dedup_entries += 1;
                Some(first_idx)
            } else {
                sha_first.insert(sha256, idx);
                None
            }
        } else {
            None
        };
        prepared.push(PreparedEntry {
            archive_path: item.archive_path,
            source: item.source,
            raw_size: item.raw_size,
            sha256,
            mtime_unix_s: item.mtime_unix_s,
            unix_mode: item.unix_mode,
            line_count,
            kind,
            dedup_of,
            cached_bytes: if dedup_of.is_some() { None } else { cached_bytes },
        });
    }

    // Step 3: Partition unique non-empty files into small solid clusters vs transformable/chunked files.
    // Note: Single-file archives always go through the transform planner so even small standalone
    // CSVs/logs benefit from reversible transforms!
    let mut small_clusters: BTreeMap<(DetectedKind, String), Vec<usize>> = BTreeMap::new();
    let mut large_indices: Vec<usize> = Vec::new();

    for (idx, entry) in prepared.iter().enumerate() {
        if entry.dedup_of.is_some() || entry.raw_size == 0 {
            continue;
        }
        if !single_file_archive && entry.raw_size as usize <= opts.small_file_threshold {
            let key = (entry.kind, ext_lower(&entry.archive_path));
            small_clusters.entry(key).or_default().push(idx);
        } else {
            large_indices.push(idx);
        }
    }

    // Step 4: Split large / standalone files into line-aligned chunks and run transform planner in parallel
    let mut large_jobs: Vec<LargeChunkJob> = Vec::new();
    for idx in large_indices {
        let data = match prepared[idx].cached_bytes.take() {
            Some(b) => b,
            None => read_verified_source(&prepared[idx])?,
        };
        let kind = prepared[idx].kind;
        let is_text = kind.is_text();
        let target = opts.large_chunk_size.max(64 * 1024);

        // If multi-chunk Tabular, sniff chunk 0's header once so chunks 1..K share column names!
        let mut multi_chunk_tab_hdr: Option<(u8, Vec<String>)> = None;
        let mut pos = 0usize;
        let mut line_cursor = 0u64;
        let mut chunk_num = 0usize;

        while pos < data.len() {
            let mut end = (pos + target).min(data.len());
            if is_text && end < data.len() {
                if let Some(nl_rel) = memchr::memchr(b'\n', &data[end..]) {
                    end = end + nl_rel + 1;
                } else {
                    end = data.len();
                }
            }
            let slice = &data[pos..end];
            let lc = if is_text {
                count_logical_lines(slice)
            } else {
                0
            };

            let tabular_active = opts.transform_policy == TransformPolicy::Tabular
                || (opts.transform_policy == TransformPolicy::Auto && kind == DetectedKind::Tabular);
            if chunk_num == 0 && end < data.len() && tabular_active {
                multi_chunk_tab_hdr = extract_tabular_header(slice);
            }

            large_jobs.push(LargeChunkJob {
                entry_idx: idx,
                raw_offset: pos as u64,
                raw_len: slice.len() as u64,
                line_start: line_cursor,
                line_count: lc,
                kind,
                raw_data: slice.to_vec(),
                known_tabular_header: if chunk_num > 0 {
                    multi_chunk_tab_hdr.clone()
                } else {
                    None
                },
            });
            line_cursor += lc;
            pos = end;
            chunk_num += 1;
        }
    }

    let codec_arc = Arc::clone(&codec);
    let codec_opts = opts.codec_opts.clone();

    let finished_large_res: Vec<Result<FinishedLargeChunk>> = large_jobs
        .into_par_iter()
        .map(|job| process_large_chunk(job, &*codec_arc, opts))
        .collect();
    let mut finished_large: Vec<FinishedLargeChunk> =
        finished_large_res.into_iter().collect::<Result<Vec<_>>>()?;

    // Step 4b: Post-transform solid coalescing for multi-file bundles.
    // Medium single-chunk files (up to solid_block_size / 2, e.g. 1 MB) that fell back to Raw
    // (such as verbose agent transcripts, JS/JSON bundles, or markdown trees) are coalesced
    // into `(kind, ext)` bounded solid blocks so cross-file redundancy & dicts are preserved!
    if !single_file_archive {
        let coalesce_limit = (opts.solid_block_size / 2).max(opts.small_file_threshold) as u64;
        let mut entry_chunk_counts: HashMap<usize, usize> = HashMap::new();
        for item in &finished_large {
            *entry_chunk_counts.entry(item.entry_idx).or_insert(0) += 1;
        }

        let mut candidate_groups: BTreeMap<(DetectedKind, String), Vec<usize>> = BTreeMap::new();
        for item in &finished_large {
            if item.transform == TransformKind::Raw
                && item.raw_len <= coalesce_limit
                && entry_chunk_counts.get(&item.entry_idx).copied() == Some(1)
            {
                let e = &prepared[item.entry_idx];
                let key = (e.kind, ext_lower(&e.archive_path));
                candidate_groups.entry(key).or_default().push(item.entry_idx);
            }
        }

        let mut coalesced_entries: std::collections::HashSet<usize> =
            std::collections::HashSet::new();
        for (key, cands) in candidate_groups {
            let existing = small_clusters.get(&key).map_or(0, Vec::len);
            if existing + cands.len() >= 2 {
                for idx in &cands {
                    coalesced_entries.insert(*idx);
                }
                small_clusters.entry(key).or_default().extend(cands);
            }
        }
        if !coalesced_entries.is_empty() {
            finished_large.retain(|item| !coalesced_entries.contains(&item.entry_idx));
        }
    }

    let mut dict_blobs: Vec<(u32, String, Vec<u8>)> = Vec::new();
    let mut solid_jobs: Vec<SolidBlockJob> = Vec::new();

    // Step 5: Build bounded solid blocks per small/coalesced cluster (+ optional trained dict)
    for ((_kind, _ext), mut indices) in small_clusters {
        indices.sort_by(|&a, &b| {
            let pa = &prepared[a].archive_path;
            let pb = &prepared[b].archive_path;
            basename(pa).cmp(basename(pb)).then_with(|| pa.cmp(pb))
        });

        let mut cluster_jobs: Vec<SolidBlockJob> = Vec::new();
        let mut cur_buf = Vec::new();
        let mut cur_slices = Vec::new();
        let mut sample_bufs: Vec<Vec<u8>> = Vec::new();

        for idx in indices {
            let data = match prepared[idx].cached_bytes.take() {
                Some(b) => b,
                None => read_verified_source(&prepared[idx])?,
            };
            if !cur_buf.is_empty() && cur_buf.len() + data.len() > opts.solid_block_size {
                cluster_jobs.push(SolidBlockJob {
                    slices: std::mem::take(&mut cur_slices),
                    raw_data: std::mem::take(&mut cur_buf),
                    dict_id: None,
                });
            }
            if opts.enable_dict
                && codec.supports_dict()
                && sample_bufs.len() < 96
                && data.len() >= 128
            {
                sample_bufs.push(data[..data.len().min(8192)].to_vec());
            }
            let off = cur_buf.len() as u64;
            let lc = prepared[idx].line_count.unwrap_or(0);
            cur_buf.extend_from_slice(&data);
            cur_slices.push(PendingSlice {
                entry_idx: idx,
                raw_offset: 0,
                raw_len: data.len() as u64,
                line_start: 0,
                line_count: lc,
                offset_in_block: off,
            });
        }
        if !cur_buf.is_empty() {
            cluster_jobs.push(SolidBlockJob {
                slices: cur_slices,
                raw_data: cur_buf,
                dict_id: None,
            });
        }

        if opts.enable_dict
            && codec.supports_dict()
            && cluster_jobs.len() >= 4
            && sample_bufs.len() >= 16
        {
            let sample_refs: Vec<&[u8]> = sample_bufs.iter().map(|v| v.as_slice()).collect();
            if let Ok(Some(dict)) = codec.train_dict(&sample_refs, 64 * 1024) {
                let probe_n = cluster_jobs.len().min(4);
                let mut plain_sz = 0usize;
                let mut dict_sz = 0usize;
                for j in &cluster_jobs[..probe_n] {
                    if let Ok(c) = codec.compress(&j.raw_data, &opts.codec_opts) {
                        plain_sz += c.len();
                    }
                    if let Ok(c) = codec.compress_with_dict(&j.raw_data, &dict, &opts.codec_opts) {
                        dict_sz += c.len();
                    }
                }
                let est_savings =
                    (plain_sz.saturating_sub(dict_sz)) * cluster_jobs.len() / probe_n;
                if est_savings > dict.len() + 1024 {
                    let did = dict_blobs.len() as u32;
                    dict_blobs.push((did, codec.id().to_string(), dict));
                    for j in &mut cluster_jobs {
                        j.dict_id = Some(did);
                    }
                }
            }
        }

        solid_jobs.extend(cluster_jobs);
    }

    // Step 6: Compress solid blocks in parallel!
    let dict_lookup: HashMap<u32, &[u8]> = dict_blobs
        .iter()
        .map(|(id, _, blob)| (*id, blob.as_slice()))
        .collect();

    let finished_solid: Vec<Result<FinishedSolidBlock>> = solid_jobs
        .into_par_iter()
        .map(|job| {
            let dict = job.dict_id.map(|id| (id, dict_lookup[&id]));
            let block = compress_with_store_fallback(&*codec_arc, &job.raw_data, dict, &codec_opts)?;
            Ok(FinishedSolidBlock {
                block,
                slices: job.slices,
            })
        })
        .collect();

    // Step 7: Write Header -> Dicts -> Blocks -> Compressed CBOR Footer -> Trailer
    // H8: Write via sibling tempfile, optionally verify, then atomically rename into place.
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let (temp_path, file) = create_sibling_tempfile(output)?;
    let mut temp_guard = TempFileGuard::new(temp_path.clone());
    let mut w = BufWriter::with_capacity(256 * 1024, file);
    let mut offset = 0u64;

    let header = ArchiveHeader {
        version: FORMAT_VERSION,
        flags: 0,
    };
    w.write_all(&header.to_bytes())?;
    offset += HEADER_LEN as u64;

    let mut dict_descs = Vec::with_capacity(dict_blobs.len());
    for (dict_id, codec_id, blob) in dict_blobs {
        let crc32 = crc32fast::hash(&blob);
        w.write_all(&blob)?;
        dict_descs.push(DictDesc {
            dict_id,
            codec_id,
            offset,
            len: blob.len() as u32,
            crc32,
        });
        offset += blob.len() as u64;
    }

    let mut entry_chunks: Vec<Vec<ChunkDesc>> = vec![Vec::new(); prepared.len()];
    let mut block_descs: Vec<BlockDesc> = Vec::new();

    for res in finished_solid {
        let item = res?;
        let block_id = block_descs.len() as u32;
        let comp_len = item.block.comp_data.len() as u64;
        w.write_all(&item.block.comp_data)?;
        block_descs.push(BlockDesc {
            block_id,
            offset,
            comp_len,
            raw_len: item.block.raw_len,
            codec_id: item.block.codec_id,
            codec_opts: item.block.codec_opts,
            dict_id: item.block.dict_id,
            crc32: item.block.crc32,
        });
        offset += comp_len;

        for s in item.slices {
            entry_chunks[s.entry_idx].push(ChunkDesc {
                raw_offset: s.raw_offset,
                raw_len: s.raw_len,
                line_start: s.line_start,
                line_count: s.line_count,
                transform: TransformKind::Raw,
                transform_meta: None,
                streams: vec![StreamRef {
                    role: "raw".to_string(),
                    block_id,
                    offset_in_block: s.offset_in_block,
                    len: s.raw_len,
                }],
                seek_table: None,
                zone_maps: None,
            });
        }
    }

    for item in finished_large {
        let base_block_id = block_descs.len() as u32;
        for blk in item.blocks {
            let block_id = block_descs.len() as u32;
            let comp_len = blk.comp_data.len() as u64;
            w.write_all(&blk.comp_data)?;
            block_descs.push(BlockDesc {
                block_id,
                offset,
                comp_len,
                raw_len: blk.raw_len,
                codec_id: blk.codec_id,
                codec_opts: blk.codec_opts,
                dict_id: blk.dict_id,
                crc32: blk.crc32,
            });
            offset += comp_len;
        }

        let streams = item
            .stream_refs
            .into_iter()
            .map(|(role, local_idx, off, len)| StreamRef {
                role,
                block_id: base_block_id + local_idx as u32,
                offset_in_block: off,
                len,
            })
            .collect();

        entry_chunks[item.entry_idx].push(ChunkDesc {
            raw_offset: item.raw_offset,
            raw_len: item.raw_len,
            line_start: item.line_start,
            line_count: item.line_count,
            transform: item.transform,
            transform_meta: item.transform_meta,
            streams,
            seek_table: None,
            zone_maps: None,
        });
    }

    let mut entries = Vec::with_capacity(prepared.len());
    for (idx, p) in prepared.into_iter().enumerate() {
        let mut chunks = std::mem::take(&mut entry_chunks[idx]);
        chunks.sort_by_key(|c| c.raw_offset);
        entries.push(EntryDesc {
            path: p.archive_path,
            raw_size: p.raw_size,
            sha256: p.sha256,
            mtime_unix_s: p.mtime_unix_s,
            unix_mode: p.unix_mode,
            line_count: p.line_count,
            kind: p.kind,
            roundtrip_mode: opts.mode,
            dedup_of: p.dedup_of,
            chunks,
        });
    }

    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let catalog = Catalog {
        format_version: FORMAT_VERSION,
        creator: format!("tfs-{}", env!("CARGO_PKG_VERSION")),
        created_unix_s: now_s,
        default_codec: opts.codec_id.clone(),
        dicts: dict_descs,
        blocks: block_descs,
        entries,
        prev_footer_offset: None,
    };

    let mut cbor_raw = Vec::new();
    ciborium::into_writer(&catalog, &mut cbor_raw)
        .map_err(|e| TfsError::InvalidFormat(format!("catalog CBOR encode failed: {e}")))?;

    let footer_codec = registry.get("zstd")?;
    let footer_comp = footer_codec.compress(&cbor_raw, &CodecOptions::with_level(3))?;
    let (footer_bytes, footer_codec_tag) = if footer_comp.len() < cbor_raw.len() {
        (footer_comp, footer_codec_tag_from_id("zstd"))
    } else {
        (cbor_raw.clone(), FOOTER_CODEC_STORE)
    };

    let footer_offset = offset;
    let footer_crc32 = crc32fast::hash(&footer_bytes);
    w.write_all(&footer_bytes)?;
    offset += footer_bytes.len() as u64;

    let trailer = ArchiveTrailer {
        footer_offset,
        footer_comp_len: footer_bytes.len() as u64,
        footer_raw_len: cbor_raw.len() as u32,
        footer_crc32,
        footer_codec_tag,
    };
    w.write_all(&trailer.to_bytes())?;
    offset += TRAILER_LEN as u64;
    w.flush()?;
    drop(w);

    if opts.verify_after_write {
        let arc = crate::container::Archive::open(&temp_path, Arc::clone(&registry))?;
        arc.verify()?;
    }

    fs::rename(&temp_path, output)?;
    temp_guard.disarm();

    let ratio = if offset > 0 {
        total_raw_bytes as f64 / offset as f64
    } else {
        0.0
    };

    Ok(PackSummary {
        output_path: output.display().to_string(),
        entries: catalog.entries.len(),
        dedup_entries,
        blocks: catalog.blocks.len(),
        dicts: catalog.dicts.len(),
        raw_bytes: total_raw_bytes,
        archive_bytes: offset,
        ratio,
    })
}
