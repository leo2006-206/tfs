use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rayon::prelude::*;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::codec::{
    validate_jobs, ByteCodec, CodecOptions, CodecRegistry, CodecResourceLimits,
    MIN_MEM_BUDGET_BYTES,
};
use crate::container::format::*;
use crate::error::{Result, TfsError};
use crate::sniff::{sniff_content, DetectedKind};
use crate::transform::{apply_transform, tabular::extract_tabular_header, TransformPolicy};

const INDEPENDENT_STREAM_MIN_BYTES: usize = 16 * 1024;
const MIN_CHUNK_FOR_SAMPLING: usize = 256 * 1024;
const S3C_BAND_LOW: f64 = 0.92;
const S3C_BAND_HIGH: f64 = 1.03;

/// Configuration options for packing a `.tfs` archive.
#[derive(Debug, Clone)]
pub struct PackOptions {
    pub codec_id: String,
    pub codec_opts: CodecOptions,
    pub mode: RoundtripMode,
    pub integrity_mode: IntegrityMode,
    pub transform_policy: TransformPolicy,
    pub prefer_queryable: bool,
    pub small_file_threshold: usize,
    pub solid_block_size: usize,
    pub large_chunk_size: usize,
    pub enable_dict: bool,
    pub verify_after_write: bool,
    /// Maximum worker threads (`None` = auto-detect available CPU cores).
    pub jobs: Option<usize>,
    /// Soft total memory budget in bytes (`None` = default bounded streaming).
    pub mem_budget_bytes: Option<u64>,
}

impl Default for PackOptions {
    fn default() -> Self {
        Self {
            codec_id: "zstd".to_string(),
            codec_opts: CodecOptions::with_level(3),
            mode: RoundtripMode::Strict,
            integrity_mode: IntegrityMode::File,
            transform_policy: TransformPolicy::Auto,
            prefer_queryable: false,
            small_file_threshold: 64 * 1024,
            solid_block_size: 2 * 1024 * 1024,
            large_chunk_size: 4 * 1024 * 1024,
            enable_dict: true,
            verify_after_write: false,
            jobs: None,
            mem_budget_bytes: None,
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
    raw_sha256: Option<[u8; 32]>,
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
        let meta = fs::metadata(input).map_err(|e| {
            TfsError::Io(std::io::Error::new(
                e.kind(),
                format!("{}: {e}", input.display()),
            ))
        })?;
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

#[derive(Debug, Clone, Copy)]
struct PackResourcePlan {
    effective_jobs: usize,
    effective_chunk_size: usize,
    effective_solid_block_size: usize,
    max_in_flight_chunks: usize,
    max_cached_small_bytes: usize,
    codec_limits: CodecResourceLimits,
}

impl PackResourcePlan {
    fn build(codec: &dyn ByteCodec, opts: &PackOptions) -> Result<Self> {
        validate_jobs(opts.jobs)?;
        if let Some(budget) = opts.mem_budget_bytes {
            if budget < MIN_MEM_BUDGET_BYTES {
                return Err(TfsError::InvalidFormat(format!(
                    "mem_budget ({budget} B) is too small; minimum is 1 MiB ({MIN_MEM_BUDGET_BYTES} B)"
                )));
            }
        }

        let avail_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let req_jobs = opts.jobs.unwrap_or(avail_cores).max(1);

        let Some(budget) = opts.mem_budget_bytes else {
            return Ok(Self {
                effective_jobs: req_jobs,
                effective_chunk_size: opts.large_chunk_size.max(64 * 1024),
                effective_solid_block_size: opts.solid_block_size.max(64 * 1024),
                max_in_flight_chunks: (req_jobs.saturating_mul(2)).clamp(1, 32),
                max_cached_small_bytes: 64 * 1024 * 1024,
                codec_limits: CodecResourceLimits::default(),
            });
        };

        let reserve = (budget / 5).min(8 * 1024 * 1024);
        let usable = budget.saturating_sub(reserve).max(MIN_MEM_BUDGET_BYTES);
        let max_unit = usize::try_from(usable / 4)
            .unwrap_or(usize::MAX)
            .max(64 * 1024);
        let effective_chunk_size = opts.large_chunk_size.min(max_unit).max(64 * 1024);
        let effective_solid_block_size = opts.solid_block_size.min(max_unit).max(64 * 1024);

        let min_codec_mem = codec.min_compress_mem_bytes(&opts.codec_opts);
        let per_worker_min = (effective_chunk_size as u64)
            .saturating_mul(3)
            .saturating_add(min_codec_mem);
        let max_workers_by_mem = (usable / per_worker_min.max(1)).max(1) as usize;
        let effective_jobs = req_jobs.min(max_workers_by_mem).max(1);

        let per_worker_budget = usable / (effective_jobs as u64);
        let codec_max_mem = per_worker_budget
            .saturating_sub((effective_chunk_size as u64).saturating_mul(2))
            .max(MIN_MEM_BUDGET_BYTES);
        let max_cached_small_bytes = usize::try_from(usable / 4)
            .unwrap_or(32 * 1024 * 1024)
            .min(32 * 1024 * 1024);

        Ok(Self {
            effective_jobs,
            effective_chunk_size,
            effective_solid_block_size,
            max_in_flight_chunks: effective_jobs.max(1),
            max_cached_small_bytes,
            codec_limits: CodecResourceLimits {
                max_mem_bytes: Some(codec_max_mem),
            },
        })
    }
}

fn compress_with_store_fallback(
    codec: &dyn ByteCodec,
    raw: &[u8],
    dict: Option<(u32, &[u8])>,
    opts: &CodecOptions,
    limits: CodecResourceLimits,
) -> Result<CompressedBlockPayload> {
    let comp = match dict {
        Some((_, d)) => codec.compress_with_dict_and_limits(raw, d, opts, limits)?,
        None => codec.compress_with_limits(raw, opts, limits)?,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SampleDecision {
    AcceptTransform,
    RejectRaw,
    EscalatedToFull,
}

fn s3c_params_for_kind(kind: DetectedKind) -> (usize, usize, usize) {
    match kind {
        DetectedKind::Log | DetectedKind::Jsonl => (4, 64 * 1024, 160 * 1024),
        _ => (2, 32 * 1024, 96 * 1024),
    }
}

/// Extract `K = 8` evenly spaced line-aligned contiguous runs (preserving optional `#` comment
/// preamble + CSV header line on chunk 0 for Tabular files).
fn sample_stratified_lines(
    data: &[u8],
    include_header_line: bool,
    k_runs: usize,
    pct: usize,
    min_b: usize,
    max_b: usize,
) -> Option<Vec<u8>> {
    let target = (data.len() * pct / 100)
        .clamp(min_b, max_b)
        .min(data.len() / 2);
    let mut out = Vec::with_capacity(target + 8192);

    let body_start = if include_header_line {
        let mut p = 0usize;
        let lim = data.len().min(32 * 1024);
        // Preserve leading `#` comment lines if present (e.g. Stocks.csv), plus the header row
        while p < lim && data[p] == b'#' {
            let rel = memchr::memchr(b'\n', &data[p..lim])?;
            p += rel + 1;
        }
        let rel = memchr::memchr(b'\n', &data[p..lim])?;
        let hdr_end = p + rel + 1;
        out.extend_from_slice(&data[..hdr_end]);
        hdr_end
    } else {
        0
    };
    let body = &data[body_start..];
    if body.len() < 4096 {
        return None;
    }
    let stride = body.len() / k_runs;
    if stride < 1024 {
        return None;
    }
    let win_bytes = (target / k_runs).max(2048).min(stride);

    let mut total_lines = 0usize;
    for w in 0..k_runs {
        let zone_start = w * stride;
        let zone_end = if w + 1 == k_runs {
            body.len()
        } else {
            (w + 1) * stride
        };
        let start = if w == 0 {
            0
        } else {
            let lim = (zone_start + 16384).min(zone_end);
            match memchr::memchr(b'\n', &body[zone_start..lim]) {
                Some(rel) => zone_start + rel + 1,
                None => continue,
            }
        };
        if start >= zone_end {
            continue;
        }
        let target_end = (start + win_bytes).min(zone_end);
        let lim = (target_end + 16384).min(zone_end);
        let end = match memchr::memchr(b'\n', &body[target_end..lim]) {
            Some(rel) => target_end + rel + 1,
            None => match memchr::memrchr(b'\n', &body[start..target_end]) {
                Some(rel) => start + rel + 1,
                None => continue,
            },
        };
        if end > start {
            total_lines += memchr::memchr_iter(b'\n', &body[start..end]).count();
            out.extend_from_slice(&body[start..end]);
        }
    }
    if out.len() < 2048 || total_lines < 16 {
        return None;
    }
    Some(out)
}

/// Extract `K` evenly-spaced proportional byte slices from an already-encoded stream
/// (used for `PostTransformSample` on `JSHD` JSON trees so RFC 8259 braces are never broken).
fn sample_stratified_bytes(data: &[u8], k_runs: usize, target_total: usize) -> Vec<u8> {
    if data.len() <= target_total || data.len() < k_runs * 512 {
        return data.to_vec();
    }
    let win = (target_total / k_runs).max(512);
    let stride = data.len() / k_runs;
    let mut out = Vec::with_capacity(win * k_runs);
    for w in 0..k_runs {
        let s = w * stride;
        let e = (s + win).min(data.len());
        out.extend_from_slice(&data[s..e]);
    }
    out
}

#[inline]
fn compress_sample_len(
    codec: &dyn ByteCodec,
    sample: &[u8],
    opts: &CodecOptions,
    limits: CodecResourceLimits,
) -> Result<usize> {
    if codec.id() == "store" {
        return Ok(sample.len());
    }
    let comp = codec.compress_with_limits(sample, opts, limits)?;
    Ok(comp.len().min(sample.len()))
}

fn score_s3c_line_sample(
    full_len: usize,
    sample_raw: &[u8],
    sample_xform_payload: &[u8],
    sample_fixed_meta_bytes: usize,
    codec: &dyn ByteCodec,
    codec_opts: &CodecOptions,
    limits: CodecResourceLimits,
) -> Result<SampleDecision> {
    let raw_c = compress_sample_len(codec, sample_raw, codec_opts, limits)?;
    if raw_c == 0 {
        return Ok(SampleDecision::RejectRaw);
    }
    let xf_c = compress_sample_len(codec, sample_xform_payload, codec_opts, limits)?;
    let f = (sample_raw.len() as f64) / (full_len.max(1) as f64);
    let est_meta = (sample_fixed_meta_bytes as f64) * 0.65 * f;
    let s_ratio = ((xf_c as f64) + est_meta) / (raw_c as f64);
    Ok(if s_ratio <= S3C_BAND_LOW {
        SampleDecision::AcceptTransform
    } else if s_ratio >= S3C_BAND_HIGH {
        SampleDecision::RejectRaw
    } else {
        SampleDecision::EscalatedToFull
    })
}

fn score_jshd_post_transform_sample(
    raw: &[u8],
    jshd_out: &[u8],
    codec: &dyn ByteCodec,
    codec_opts: &CodecOptions,
    limits: CodecResourceLimits,
) -> Result<SampleDecision> {
    if raw.len() < MIN_CHUNK_FOR_SAMPLING {
        return Ok(SampleDecision::EscalatedToFull);
    }
    let raw_target = (raw.len() * 4 / 100)
        .clamp(32 * 1024, 128 * 1024)
        .min(raw.len() / 2);
    let frac = (raw_target as f64) / (raw.len() as f64);
    let jshd_target = ((jshd_out.len() as f64) * frac).round().max(4096.0) as usize;

    let s_raw = sample_stratified_bytes(raw, 8, raw_target);
    let s_jshd = sample_stratified_bytes(jshd_out, 8, jshd_target);

    let c_raw = compress_sample_len(codec, &s_raw, codec_opts, limits)?;
    if c_raw == 0 {
        return Ok(SampleDecision::RejectRaw);
    }
    let c_jshd = compress_sample_len(codec, &s_jshd, codec_opts, limits)?;

    let eff_raw_f = (s_raw.len() as f64) / (raw.len() as f64);
    let eff_jshd_f = (s_jshd.len() as f64) / (jshd_out.len().max(1) as f64);
    let est_full_raw = (c_raw as f64) / eff_raw_f;
    let est_full_jshd = (c_jshd as f64) / eff_jshd_f;
    let s_ratio = est_full_jshd / est_full_raw.max(1.0);

    Ok(if s_ratio <= S3C_BAND_LOW {
        SampleDecision::AcceptTransform
    } else if s_ratio >= S3C_BAND_HIGH {
        SampleDecision::RejectRaw
    } else {
        SampleDecision::EscalatedToFull
    })
}

/// Compress transformed streams into physical blocks, isolating `>= 16 KiB` Tabular/Jsonl streams
/// into independent blocks for column/field I/O pruning while coalescing tiny streams.
fn pack_transform_streams(
    tr: crate::transform::EncodedTransform,
    raw_chunk_len: usize,
    codec: &dyn ByteCodec,
    opts: &PackOptions,
    limits: CodecResourceLimits,
) -> Result<(
    TransformKind,
    Option<Vec<u8>>,
    Vec<CompressedBlockPayload>,
    Vec<(String, usize, u64, u64)>,
    usize,
)> {
    let allow_split_blocks = matches!(tr.kind, TransformKind::Tabular | TransformKind::Jsonl)
        && raw_chunk_len >= 256 * 1024;

    let mut blocks: Vec<CompressedBlockPayload> = Vec::new();
    let mut stream_refs: Vec<(String, usize, u64, u64)> = Vec::new();
    let mut small_buf = Vec::new();
    let mut small_pending: Vec<(String, u64, u64)> = Vec::new();

    for (role, sbytes) in tr.streams {
        if allow_split_blocks && sbytes.len() >= INDEPENDENT_STREAM_MIN_BYTES {
            let b_idx = blocks.len();
            let blk = compress_with_store_fallback(codec, &sbytes, None, &opts.codec_opts, limits)?;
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
        let blk = compress_with_store_fallback(codec, &small_buf, None, &opts.codec_opts, limits)?;
        blocks.push(blk);
        for (role, off, len) in small_pending {
            stream_refs.push((role, b_idx, off, len));
        }
    }

    let meta_len = tr.meta_cbor.len();
    let total_bytes: usize = blocks.iter().map(|b| b.comp_data.len()).sum::<usize>() + meta_len;
    let transform_meta = if tr.meta_cbor.is_empty() {
        None
    } else {
        Some(tr.meta_cbor)
    };
    Ok((tr.kind, transform_meta, blocks, stream_refs, total_bytes))
}

fn finish_raw_chunk(
    job: LargeChunkJob,
    raw_blk: CompressedBlockPayload,
) -> FinishedLargeChunk {
    FinishedLargeChunk {
        entry_idx: job.entry_idx,
        raw_offset: job.raw_offset,
        raw_len: job.raw_len,
        line_start: job.line_start,
        line_count: job.line_count,
        transform: TransformKind::Raw,
        transform_meta: None,
        blocks: vec![raw_blk],
        stream_refs: vec![("raw".to_string(), 0, 0, job.raw_len)],
    }
}

/// Process a single large/standalone chunk using the Dual-Path `S3c` Stratified Sampling Guardrail:
/// - Line formats (`Tabular`, `Jsonl`, `Log`, `Text`): `K = 8` line-aligned runs + $f$-amortized meta.
/// - Single-document JSON (`JsonTree`/`JSHD`): fast `JSHD` once + `PostTransformSample` byte slices.
/// - Borderline `[0.92, 1.03]` or `< 256 KiB` chunks escalate to exact full Oracle comparison.
fn process_large_chunk(
    job: LargeChunkJob,
    codec: &dyn ByteCodec,
    opts: &PackOptions,
    limits: CodecResourceLimits,
) -> Result<FinishedLargeChunk> {
    let forced_transform =
        !matches!(opts.transform_policy, TransformPolicy::Auto | TransformPolicy::Raw);
    let auto_supported_kind = matches!(
        job.kind,
        DetectedKind::Tabular
            | DetectedKind::Jsonl
            | DetectedKind::Json
            | DetectedKind::Log
            | DetectedKind::Text
    );

    // 1. Raw-only fast path (skip all transforms & sampling)
    if opts.transform_policy == TransformPolicy::Raw
        || (!forced_transform && (!auto_supported_kind || job.raw_data.len() < 2048))
    {
        let raw_blk =
            compress_with_store_fallback(codec, &job.raw_data, None, &opts.codec_opts, limits)?;
        return Ok(finish_raw_chunk(job, raw_blk));
    }

    let known_hdr_ref = job
        .known_tabular_header
        .as_ref()
        .map(|(d, cols)| (*d, cols.as_slice()));

    // 2. Unconditional-keep policies (forced transform, semantic mode, or prefer_queryable)
    let always_keep = forced_transform
        || opts.mode == RoundtripMode::Semantic
        || (opts.prefer_queryable && matches!(job.kind, DetectedKind::Tabular | DetectedKind::Jsonl));
    if always_keep {
        if let Some(tr) = apply_transform(
            &job.raw_data,
            job.kind,
            opts.mode,
            opts.transform_policy,
            known_hdr_ref,
        )? {
            let (kind, transform_meta, blocks, stream_refs, _) =
                pack_transform_streams(tr, job.raw_data.len(), codec, opts, limits)?;
            return Ok(FinishedLargeChunk {
                entry_idx: job.entry_idx,
                raw_offset: job.raw_offset,
                raw_len: job.raw_len,
                line_start: job.line_start,
                line_count: job.line_count,
                transform: kind,
                transform_meta,
                blocks,
                stream_refs,
            });
        }
        let raw_blk =
            compress_with_store_fallback(codec, &job.raw_data, None, &opts.codec_opts, limits)?;
        return Ok(finish_raw_chunk(job, raw_blk));
    }

    // 3. Dual-Path S3c Stratified Sampling Guardrail for Auto chunks >= 256 KiB
    let mut precomputed_tr: Option<crate::transform::EncodedTransform> = None;
    if job.raw_data.len() >= MIN_CHUNK_FOR_SAMPLING {
        if job.kind == DetectedKind::Json {
            // Path A (`JSHD`): never line-slice; run fast JSHD once, then PostTransformSample!
            let Some(tr) = apply_transform(
                &job.raw_data,
                job.kind,
                opts.mode,
                opts.transform_policy,
                known_hdr_ref,
            )?
            else {
                let raw_blk = compress_with_store_fallback(
                    codec,
                    &job.raw_data,
                    None,
                    &opts.codec_opts,
                    limits,
                )?;
                return Ok(finish_raw_chunk(job, raw_blk));
            };
            let jshd_slice = tr.streams.first().map(|(_, b)| b.as_slice()).unwrap_or(&[]);
            match score_jshd_post_transform_sample(
                &job.raw_data,
                jshd_slice,
                codec,
                &opts.codec_opts,
                limits,
            )? {
                SampleDecision::AcceptTransform => {
                    let (kind, transform_meta, blocks, stream_refs, _) =
                        pack_transform_streams(tr, job.raw_data.len(), codec, opts, limits)?;
                    return Ok(FinishedLargeChunk {
                        entry_idx: job.entry_idx,
                        raw_offset: job.raw_offset,
                        raw_len: job.raw_len,
                        line_start: job.line_start,
                        line_count: job.line_count,
                        transform: kind,
                        transform_meta,
                        blocks,
                        stream_refs,
                    });
                }
                SampleDecision::RejectRaw => {
                    drop(tr);
                    let raw_blk = compress_with_store_fallback(
                        codec,
                        &job.raw_data,
                        None,
                        &opts.codec_opts,
                        limits,
                    )?;
                    return Ok(finish_raw_chunk(job, raw_blk));
                }
                SampleDecision::EscalatedToFull => {
                    precomputed_tr = Some(tr);
                }
            }
        } else {
            // Path B (Line-oriented Tabular / Jsonl / Log / Text): K = 8 stratified line runs
            let (pct, min_b, max_b) = s3c_params_for_kind(job.kind);
            let include_header =
                job.kind == DetectedKind::Tabular && job.known_tabular_header.is_none();
            if let Some(sample_raw) =
                sample_stratified_lines(&job.raw_data, include_header, 8, pct, min_b, max_b)
            {
                match apply_transform(
                    &sample_raw,
                    job.kind,
                    opts.mode,
                    opts.transform_policy,
                    known_hdr_ref,
                )? {
                    None => {
                        // Guard against quoted multiline CSV sliced mid-quote in sample
                        let may_be_multiline_csv = job.kind == DetectedKind::Tabular
                            && memchr::memchr(b'"', &sample_raw).is_some();
                        if !may_be_multiline_csv {
                            let raw_blk = compress_with_store_fallback(
                                codec,
                                &job.raw_data,
                                None,
                                &opts.codec_opts,
                                limits,
                            )?;
                            return Ok(finish_raw_chunk(job, raw_blk));
                        }
                    }
                    Some(s_tr) => {
                        let total_stream_len: usize =
                            s_tr.streams.iter().map(|(_, b)| b.len()).sum();
                        let mut sample_payload = Vec::with_capacity(total_stream_len);
                        for (_, b) in &s_tr.streams {
                            sample_payload.extend_from_slice(b);
                        }
                        let dec = score_s3c_line_sample(
                            job.raw_data.len(),
                            &sample_raw,
                            &sample_payload,
                            s_tr.meta_cbor.len(),
                            codec,
                            &opts.codec_opts,
                            limits,
                        )?;
                        match dec {
                            SampleDecision::AcceptTransform => {
                                if let Some(tr) = apply_transform(
                                    &job.raw_data,
                                    job.kind,
                                    opts.mode,
                                    opts.transform_policy,
                                    known_hdr_ref,
                                )? {
                                    let (kind, transform_meta, blocks, stream_refs, _) =
                                        pack_transform_streams(
                                            tr,
                                            job.raw_data.len(),
                                            codec,
                                            opts,
                                            limits,
                                        )?;
                                    return Ok(FinishedLargeChunk {
                                        entry_idx: job.entry_idx,
                                        raw_offset: job.raw_offset,
                                        raw_len: job.raw_len,
                                        line_start: job.line_start,
                                        line_count: job.line_count,
                                        transform: kind,
                                        transform_meta,
                                        blocks,
                                        stream_refs,
                                    });
                                }
                                let raw_blk = compress_with_store_fallback(
                                    codec,
                                    &job.raw_data,
                                    None,
                                    &opts.codec_opts,
                                    limits,
                                )?;
                                return Ok(finish_raw_chunk(job, raw_blk));
                            }
                            SampleDecision::RejectRaw => {
                                let raw_blk = compress_with_store_fallback(
                                    codec,
                                    &job.raw_data,
                                    None,
                                    &opts.codec_opts,
                                    limits,
                                )?;
                                return Ok(finish_raw_chunk(job, raw_blk));
                            }
                            SampleDecision::EscalatedToFull => {}
                        }
                    }
                }
            }
        }
    }

    // 4. Exact Full Oracle Comparison (< 256 KiB chunks or borderline [0.92, 1.03] escalations)
    let raw_blk =
        compress_with_store_fallback(codec, &job.raw_data, None, &opts.codec_opts, limits)?;
    let raw_comp_len = raw_blk.comp_data.len();

    let tr_opt = match precomputed_tr {
        Some(tr) => Some(tr),
        None => apply_transform(
            &job.raw_data,
            job.kind,
            opts.mode,
            opts.transform_policy,
            known_hdr_ref,
        )?,
    };
    if let Some(tr) = tr_opt {
        let (kind, transform_meta, blocks, stream_refs, tr_total_bytes) =
            pack_transform_streams(tr, job.raw_data.len(), codec, opts, limits)?;
        let beats_raw = tr_total_bytes * 100 <= raw_comp_len * 98;
        if beats_raw {
            return Ok(FinishedLargeChunk {
                entry_idx: job.entry_idx,
                raw_offset: job.raw_offset,
                raw_len: job.raw_len,
                line_start: job.line_start,
                line_count: job.line_count,
                transform: kind,
                transform_meta,
                blocks,
                stream_refs,
            });
        }
    }

    Ok(finish_raw_chunk(job, raw_blk))
}

fn write_solid_block_to_writer<W: Write>(
    w: &mut W,
    offset: &mut u64,
    block_descs: &mut Vec<BlockDesc>,
    entry_chunks: &mut [Vec<ChunkDesc>],
    block_sha256: &mut HashMap<u32, [u8; 32]>,
    item: FinishedSolidBlock,
) -> Result<()> {
    let block_id = block_descs.len() as u32;
    let comp_len = item.block.comp_data.len() as u64;
    w.write_all(&item.block.comp_data)?;
    block_descs.push(BlockDesc {
        block_id,
        offset: *offset,
        comp_len,
        raw_len: item.block.raw_len,
        codec_id: item.block.codec_id,
        codec_opts: item.block.codec_opts,
        dict_id: item.block.dict_id,
        crc32: item.block.crc32,
    });
    if let Some(sha) = item.raw_sha256 {
        block_sha256.insert(block_id, sha);
    }
    *offset += comp_len;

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
    Ok(())
}

fn write_large_chunk_to_writer<W: Write>(
    w: &mut W,
    offset: &mut u64,
    block_descs: &mut Vec<BlockDesc>,
    entry_chunks: &mut [Vec<ChunkDesc>],
    item: FinishedLargeChunk,
) -> Result<()> {
    let base_block_id = block_descs.len() as u32;
    for blk in item.blocks {
        let block_id = block_descs.len() as u32;
        let comp_len = blk.comp_data.len() as u64;
        w.write_all(&blk.comp_data)?;
        block_descs.push(BlockDesc {
            block_id,
            offset: *offset,
            comp_len,
            raw_len: blk.raw_len,
            codec_id: blk.codec_id,
            codec_opts: blk.codec_opts,
            dict_id: blk.dict_id,
            crc32: blk.crc32,
        });
        *offset += comp_len;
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
    Ok(())
}

fn scan_item_streaming(
    mut item: InputItem,
    cache_limit: usize,
    max_cached_small_bytes: usize,
    cached_total: &AtomicUsize,
) -> Result<(InputItem, [u8; 32], DetectedKind, Option<u64>, Option<Vec<u8>>)> {
    match &item.source {
        EntrySource::Memory(data) => {
            item.raw_size = data.len() as u64;
            let mut hasher = Sha256::new();
            hasher.update(data);
            let sha256: [u8; 32] = hasher.finalize().into();
            let kind = sniff_content(data, Some(&item.archive_path));
            let line_count = if kind.is_text() {
                Some(count_logical_lines(data))
            } else {
                None
            };
            Ok((item, sha256, kind, line_count, None))
        }
        EntrySource::File(p) => {
            let can_cache = item.raw_size <= cache_limit as u64
                && cached_total.load(Ordering::Relaxed).saturating_add(item.raw_size as usize)
                    <= max_cached_small_bytes;
            if can_cache {
                let data = fs::read(p)?;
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
                let cached = if data.len() <= cache_limit {
                    let prev = cached_total.fetch_add(data.len(), Ordering::Relaxed);
                    if prev.saturating_add(data.len()) <= max_cached_small_bytes {
                        Some(data)
                    } else {
                        cached_total.fetch_sub(data.len(), Ordering::Relaxed);
                        None
                    }
                } else {
                    None
                };
                Ok((item, sha256, kind, line_count, cached))
            } else {
                // Streaming O(64 KiB) scan for large files or when small-file cache is full
                let mut f = File::open(p)?;
                let mut buf = [0u8; 64 * 1024];
                let mut sample = Vec::with_capacity(64 * 1024);
                let mut hasher = Sha256::new();
                let mut total_len = 0u64;
                let mut newlines = 0u64;
                let mut last_byte: Option<u8> = None;
                loop {
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    let chunk = &buf[..n];
                    hasher.update(chunk);
                    total_len += n as u64;
                    newlines += memchr::memchr_iter(b'\n', chunk).count() as u64;
                    last_byte = Some(chunk[n - 1]);
                    if sample.len() < 64 * 1024 {
                        let need = (64 * 1024 - sample.len()).min(n);
                        sample.extend_from_slice(&chunk[..need]);
                    }
                }
                item.raw_size = total_len;
                let sha256: [u8; 32] = hasher.finalize().into();
                let kind = sniff_content(&sample, Some(&item.archive_path));
                let line_count = if kind.is_text() {
                    let lc = if total_len == 0 {
                        0
                    } else if last_byte == Some(b'\n') {
                        newlines
                    } else {
                        newlines + 1
                    };
                    Some(lc)
                } else {
                    None
                };
                Ok((item, sha256, kind, line_count, None))
            }
        }
    }
}

fn read_prefix_sample(entry: &PreparedEntry, max_len: usize) -> Option<Vec<u8>> {
    if let Some(ref b) = entry.cached_bytes {
        return Some(b[..b.len().min(max_len)].to_vec());
    }
    match &entry.source {
        EntrySource::Memory(b) => Some(b[..b.len().min(max_len)].to_vec()),
        EntrySource::File(p) => {
            let mut f = File::open(p).ok()?;
            let want = usize::try_from(entry.raw_size)
                .unwrap_or(max_len)
                .min(max_len);
            let mut buf = vec![0u8; want];
            let mut filled = 0usize;
            while filled < buf.len() {
                let n = f.read(&mut buf[filled..]).ok()?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            buf.truncate(filled);
            Some(buf)
        }
    }
}

/// Stream a single large/standalone entry into line-aligned chunks, compressing in bounded parallel
/// batches on `pool` and writing compressed blocks immediately to `w` so peak RAM stays bounded.
#[allow(clippy::too_many_arguments)]
fn stream_large_entry_and_write<W: Write>(
    entry_idx: usize,
    entry: &mut PreparedEntry,
    pool: &rayon::ThreadPool,
    codec: &Arc<dyn ByteCodec>,
    opts: &PackOptions,
    plan: PackResourcePlan,
    w: &mut W,
    offset: &mut u64,
    block_descs: &mut Vec<BlockDesc>,
    entry_chunks: &mut [Vec<ChunkDesc>],
) -> Result<()> {
    let kind = entry.kind;
    let is_text = kind.is_text();
    let target = plan.effective_chunk_size;
    let tabular_active = opts.transform_policy == TransformPolicy::Tabular
        || (opts.transform_policy == TransformPolicy::Auto && kind == DetectedKind::Tabular);

    let flush_batch = |batch: &mut Vec<LargeChunkJob>,
                       w: &mut W,
                       offset: &mut u64,
                       block_descs: &mut Vec<BlockDesc>,
                       entry_chunks: &mut [Vec<ChunkDesc>]|
     -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let jobs = std::mem::take(batch);
        let results: Vec<Result<FinishedLargeChunk>> = pool.install(|| {
            jobs.into_par_iter()
                .map(|job| process_large_chunk(job, &**codec, opts, plan.codec_limits))
                .collect()
        });
        for res in results {
            write_large_chunk_to_writer(w, offset, block_descs, entry_chunks, res?)?;
        }
        Ok(())
    };

    // Fast path for in-memory or already-cached buffers
    let mem_data: Option<Vec<u8>> = if let Some(b) = entry.cached_bytes.take() {
        Some(b)
    } else if let EntrySource::Memory(ref b) = entry.source {
        Some(b.clone())
    } else {
        None
    };

    let max_line_ext = if opts.mem_budget_bytes.is_some() {
        (target / 2).clamp(64 * 1024, 4 * 1024 * 1024).min(target)
    } else {
        target.min(4 * 1024 * 1024)
    };
    let mut has_unaligned_chunk = false;

    if let Some(data) = mem_data {
        let mut multi_chunk_tab_hdr: Option<(u8, Vec<String>)> = None;
        let mut pos = 0usize;
        let mut line_cursor = 0u64;
        let mut chunk_num = 0usize;
        let mut batch: Vec<LargeChunkJob> = Vec::with_capacity(plan.max_in_flight_chunks);

        while pos < data.len() {
            let mut end = (pos + target).min(data.len());
            if is_text && end < data.len() && data[end - 1] != b'\n' {
                let search_end = (end + max_line_ext).min(data.len());
                if let Some(nl_rel) = memchr::memchr(b'\n', &data[end..search_end]) {
                    end = end + nl_rel + 1;
                } else {
                    end = search_end;
                }
            }
            let slice = &data[pos..end];
            if is_text && end < data.len() && slice.last() != Some(&b'\n') {
                has_unaligned_chunk = true;
            }
            let lc = if is_text && !has_unaligned_chunk {
                count_logical_lines(slice)
            } else {
                0
            };
            if chunk_num == 0 && end < data.len() && tabular_active {
                multi_chunk_tab_hdr = extract_tabular_header(slice);
            }
            batch.push(LargeChunkJob {
                entry_idx,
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
            if batch.len() >= plan.max_in_flight_chunks {
                flush_batch(&mut batch, w, offset, block_descs, entry_chunks)?;
            }
        }
        flush_batch(&mut batch, w, offset, block_descs, entry_chunks)?;
        if has_unaligned_chunk {
            entry.line_count = None;
            for c in &mut entry_chunks[entry_idx] {
                c.line_start = 0;
                c.line_count = 0;
            }
        }
        return Ok(());
    }

    // Streaming disk path: read chunk-by-chunk with incremental SHA-256 verification (M8)
    let EntrySource::File(ref source_path) = entry.source else {
        unreachable!();
    };
    let mut reader = BufReader::with_capacity(256 * 1024, File::open(source_path)?);
    let mut hasher = Sha256::new();
    let mut total_read = 0u64;
    let mut raw_offset = 0u64;
    let mut line_cursor = 0u64;
    let mut chunk_num = 0usize;
    let mut multi_chunk_tab_hdr: Option<(u8, Vec<String>)> = None;
    let mut batch: Vec<LargeChunkJob> = Vec::with_capacity(plan.max_in_flight_chunks);

    loop {
        let rem_cap = usize::try_from(entry.raw_size.saturating_sub(total_read))
            .unwrap_or(target)
            .min(target);
        let mut chunk_buf = Vec::with_capacity(rem_cap);
        // Read up to `target` bytes
        let mut to_read = target;
        while to_read > 0 {
            let mut tmp = [0u8; 64 * 1024];
            let want = to_read.min(tmp.len());
            let n = reader.read(&mut tmp[..want])?;
            if n == 0 {
                break;
            }
            chunk_buf.extend_from_slice(&tmp[..n]);
            to_read -= n;
        }
        if chunk_buf.is_empty() {
            break;
        }

        // Align text chunks to newline boundary (bounded so pathological no-newline files respect --mem-budget)
        if is_text && chunk_buf.last() != Some(&b'\n') {
            let mut ext = 0usize;
            while ext < max_line_ext {
                let avail = std::io::BufRead::fill_buf(&mut reader)?;
                if avail.is_empty() {
                    break;
                }
                let search_len = avail.len().min(max_line_ext - ext);
                if let Some(nl_pos) = memchr::memchr(b'\n', &avail[..search_len]) {
                    let take = nl_pos + 1;
                    chunk_buf.extend_from_slice(&avail[..take]);
                    std::io::BufRead::consume(&mut reader, take);
                    break;
                } else {
                    chunk_buf.extend_from_slice(&avail[..search_len]);
                    std::io::BufRead::consume(&mut reader, search_len);
                    ext += search_len;
                }
            }
        }

        hasher.update(&chunk_buf);
        total_read += chunk_buf.len() as u64;
        let has_more = !std::io::BufRead::fill_buf(&mut reader)?.is_empty();
        if is_text && has_more && chunk_buf.last() != Some(&b'\n') {
            has_unaligned_chunk = true;
        }

        let lc = if is_text && !has_unaligned_chunk {
            count_logical_lines(&chunk_buf)
        } else {
            0
        };
        if chunk_num == 0 && has_more && tabular_active {
            multi_chunk_tab_hdr = extract_tabular_header(&chunk_buf);
        }

        let raw_len = chunk_buf.len() as u64;
        batch.push(LargeChunkJob {
            entry_idx,
            raw_offset,
            raw_len,
            line_start: line_cursor,
            line_count: lc,
            kind,
            raw_data: chunk_buf,
            known_tabular_header: if chunk_num > 0 {
                multi_chunk_tab_hdr.clone()
            } else {
                None
            },
        });
        raw_offset += raw_len;
        line_cursor += lc;
        chunk_num += 1;

        if batch.len() >= plan.max_in_flight_chunks {
            flush_batch(&mut batch, w, offset, block_descs, entry_chunks)?;
        }
    }

    if total_read != entry.raw_size {
        return Err(TfsError::Io(std::io::Error::other(format!(
            "source file '{}' changed size during pack (was {} B, now {} B)",
            source_path.display(),
            entry.raw_size,
            total_read
        ))));
    }
    let got: [u8; 32] = hasher.finalize().into();
    if got != entry.sha256 {
        return Err(TfsError::Io(std::io::Error::other(format!(
            "source file '{}' was modified concurrently during pack",
            source_path.display()
        ))));
    }

    flush_batch(&mut batch, w, offset, block_descs, entry_chunks)?;
    if has_unaligned_chunk {
        entry.line_count = None;
        for c in &mut entry_chunks[entry_idx] {
            c.line_start = 0;
            c.line_count = 0;
        }
    }
    Ok(())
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
    let plan = PackResourcePlan::build(&*codec, opts)?;
    if output.is_dir() {
        return Err(TfsError::InvalidFormat(format!(
            "output path '{}' is a directory",
            output.display()
        )));
    }
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(plan.effective_jobs)
        .build()
        .map_err(|e| TfsError::Io(std::io::Error::other(format!("worker pool init failed: {e}"))))?;

    let output_canon = resolve_canonical_path(output);
    let items = collect_inputs(inputs, memory_inputs, output_canon.as_deref())?;
    let single_file_archive = items.len() == 1;
    let cache_limit = opts.small_file_threshold;
    let cached_total = AtomicUsize::new(0);

    // Step 1: Parallel single-pass streaming scan (bounded small-file cache; 64 KiB stream for large files)
    let scanned: Vec<Result<(InputItem, [u8; 32], DetectedKind, Option<u64>, Option<Vec<u8>>)>> =
        pool.install(|| {
            items
                .into_par_iter()
                .map(|item| {
                    scan_item_streaming(item, cache_limit, plan.max_cached_small_bytes, &cached_total)
                })
                .collect()
        });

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
    let mut medium_prelim: Vec<usize> = Vec::new();
    let mut stream_large_indices: Vec<usize> = Vec::new();
    let coalesce_limit =
        (plan.effective_solid_block_size / 2).max(opts.small_file_threshold) as u64;

    for (idx, entry) in prepared.iter().enumerate() {
        if entry.dedup_of.is_some() || entry.raw_size == 0 {
            continue;
        }
        if !single_file_archive && entry.raw_size <= opts.small_file_threshold as u64 {
            let key = (entry.kind, ext_lower(&entry.archive_path));
            small_clusters.entry(key).or_default().push(idx);
        } else if !single_file_archive
            && entry.raw_size <= coalesce_limit
            && entry.raw_size <= plan.effective_chunk_size as u64
        {
            medium_prelim.push(idx);
        } else {
            stream_large_indices.push(idx);
        }
    }

    // M8: Pre-count `(kind, ext)` frequencies so lone medium candidates that can never coalesce
    // into a >=2 group bypass Step 4a and stream directly once in Step 6.
    let mut medium_candidates: Vec<usize> = Vec::new();
    if !medium_prelim.is_empty() {
        let mut group_counts: HashMap<(DetectedKind, String), usize> = HashMap::new();
        for (k, v) in &small_clusters {
            *group_counts.entry(k.clone()).or_insert(0) += v.len();
        }
        for &idx in &medium_prelim {
            let e = &prepared[idx];
            let key = (e.kind, ext_lower(&e.archive_path));
            *group_counts.entry(key).or_insert(0) += 1;
        }
        for idx in medium_prelim {
            let e = &prepared[idx];
            let key = (e.kind, ext_lower(&e.archive_path));
            if group_counts.get(&key).copied().unwrap_or(0) >= 2 {
                medium_candidates.push(idx);
            } else {
                stream_large_indices.push(idx);
            }
        }
    }

    // Open sibling tempfile & write Header upfront so compressed blocks stream straight to disk!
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

    let mut dict_descs: Vec<DictDesc> = Vec::new();
    let mut block_descs: Vec<BlockDesc> = Vec::new();
    let mut block_sha256: HashMap<u32, [u8; 32]> = HashMap::new();
    let mut entry_chunks: Vec<Vec<ChunkDesc>> = vec![Vec::new(); prepared.len()];

    let codec_arc = Arc::clone(&codec);
    let codec_opts = opts.codec_opts.clone();

    // Step 4a: Medium single-chunk candidates in multi-file bundles (bounded batches).
    // - Multi-file medium JSON groups under Auto+Strict coalesce JSHD streams into shared solid blocks
    //   and compare `solid(JSHD)` vs `solid(Raw)` so cross-file LZ77 sharing is never broken!
    // - Other transformed entries write immediately to disk; Raw fallbacks coalesce into small_clusters
    //   if their (kind, ext) group has >= 2 files!
    if !medium_candidates.is_empty() {
        let mut raw_medium_groups: BTreeMap<(DetectedKind, String), Vec<usize>> = BTreeMap::new();
        let mut medium_json_by_ext: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut other_medium: Vec<usize> = Vec::new();
        let coalesce_json_auto =
            opts.transform_policy == TransformPolicy::Auto && opts.mode == RoundtripMode::Strict;
        for idx in medium_candidates {
            if coalesce_json_auto && prepared[idx].kind == DetectedKind::Json {
                let ext = ext_lower(&prepared[idx].archive_path);
                medium_json_by_ext.entry(ext).or_default().push(idx);
            } else {
                other_medium.push(idx);
            }
        }

        for (ext, mut j_indices) in medium_json_by_ext {
            if j_indices.len() < 2 {
                other_medium.extend(j_indices);
                continue;
            }
            j_indices.sort_by(|&a, &b| {
                let pa = &prepared[a].archive_path;
                let pb = &prepared[b].archive_path;
                basename(pa).cmp(basename(pb)).then_with(|| pa.cmp(pb))
            });

            let mut groups: Vec<Vec<usize>> = Vec::new();
            let mut cur_grp: Vec<usize> = Vec::new();
            let mut cur_bytes = 0usize;
            for idx in j_indices {
                let sz = prepared[idx].raw_size as usize;
                if !cur_grp.is_empty() && cur_bytes + sz > plan.effective_solid_block_size {
                    groups.push(std::mem::take(&mut cur_grp));
                    cur_bytes = 0;
                }
                cur_grp.push(idx);
                cur_bytes += sz;
            }
            if !cur_grp.is_empty() {
                groups.push(cur_grp);
            }

            for grp in groups {
                if grp.len() < 2 {
                    if small_clusters.contains_key(&(DetectedKind::Json, ext.clone())) {
                        other_medium.extend(grp);
                    } else {
                        stream_large_indices.extend(grp);
                    }
                    continue;
                }
                let mut raw_solid = Vec::new();
                let mut jshd_solid = Vec::new();
                let mut raw_slices: Vec<(usize, u64, u64, u64)> = Vec::with_capacity(grp.len());
                let mut slices: Vec<(usize, u64, u64, TransformKind, &'static str, u64, u64)> =
                    Vec::with_capacity(grp.len());
                let mut any_jshd = false;
                for &idx in &grp {
                    let data = match prepared[idx].cached_bytes.take() {
                        Some(b) => b,
                        None => read_verified_source(&prepared[idx])?,
                    };
                    let raw_len = data.len() as u64;
                    let lc = prepared[idx].line_count.unwrap_or(0);
                    let r_off = raw_solid.len() as u64;
                    raw_solid.extend_from_slice(&data);
                    raw_slices.push((idx, raw_len, lc, r_off));
                    let j_off = jshd_solid.len() as u64;
                    if let Some(tr) =
                        crate::transform::json_tree::encode_json_tree(&data, opts.mode)?
                    {
                        if let Some((_, sbytes)) = tr.streams.into_iter().next() {
                            let slen = sbytes.len() as u64;
                            jshd_solid.extend_from_slice(&sbytes);
                            slices.push((
                                idx,
                                raw_len,
                                lc,
                                TransformKind::JsonTree,
                                "jshd",
                                j_off,
                                slen,
                            ));
                            any_jshd = true;
                            continue;
                        }
                    }
                    jshd_solid.extend_from_slice(&data);
                    slices.push((idx, raw_len, lc, TransformKind::Raw, "raw", j_off, raw_len));
                }

                if !any_jshd {
                    raw_medium_groups
                        .entry((DetectedKind::Json, ext.clone()))
                        .or_default()
                        .extend(grp);
                    continue;
                }

                let raw_solid_sha: Option<[u8; 32]> =
                    if opts.integrity_mode == IntegrityMode::Block && grp.len() >= 2 {
                        Some(Sha256::digest(&raw_solid).into())
                    } else {
                        None
                    };

                // Under --mem-budget or -j 1, compress sequentially and drop each uncompressed buffer
                // immediately to avoid holding both buffers + two codec working sets concurrently.
                let (jshd_blk, raw_blk) =
                    if opts.mem_budget_bytes.is_some() || plan.effective_jobs <= 1 {
                        let jb = compress_with_store_fallback(
                            &*codec_arc,
                            &jshd_solid,
                            None,
                            &codec_opts,
                            plan.codec_limits,
                        )?;
                        drop(jshd_solid);
                        let rb = compress_with_store_fallback(
                            &*codec_arc,
                            &raw_solid,
                            None,
                            &codec_opts,
                            plan.codec_limits,
                        )?;
                        drop(raw_solid);
                        (jb, rb)
                    } else {
                        let (jshd_res, raw_res) = pool.install(|| {
                            rayon::join(
                                || {
                                    compress_with_store_fallback(
                                        &*codec_arc,
                                        &jshd_solid,
                                        None,
                                        &codec_opts,
                                        plan.codec_limits,
                                    )
                                },
                                || {
                                    compress_with_store_fallback(
                                        &*codec_arc,
                                        &raw_solid,
                                        None,
                                        &codec_opts,
                                        plan.codec_limits,
                                    )
                                },
                            )
                        });
                        drop(jshd_solid);
                        drop(raw_solid);
                        (jshd_res?, raw_res?)
                    };

                if jshd_blk.comp_data.len() * 100 <= raw_blk.comp_data.len() * 98 {
                    let block_id = block_descs.len() as u32;
                    let comp_len = jshd_blk.comp_data.len() as u64;
                    w.write_all(&jshd_blk.comp_data)?;
                    block_descs.push(BlockDesc {
                        block_id,
                        offset,
                        comp_len,
                        raw_len: jshd_blk.raw_len,
                        codec_id: jshd_blk.codec_id,
                        codec_opts: jshd_blk.codec_opts,
                        dict_id: jshd_blk.dict_id,
                        crc32: jshd_blk.crc32,
                    });
                    offset += comp_len;
                    for (idx, raw_len, lc, tr_kind, role, off_in_blk, slen) in slices {
                        entry_chunks[idx].push(ChunkDesc {
                            raw_offset: 0,
                            raw_len,
                            line_start: 0,
                            line_count: lc,
                            transform: tr_kind,
                            transform_meta: None,
                            streams: vec![StreamRef {
                                role: role.to_string(),
                                block_id,
                                offset_in_block: off_in_blk,
                                len: slen,
                            }],
                            seek_table: None,
                            zone_maps: None,
                        });
                    }
                } else {
                    // Emit already-compressed `raw_blk` directly instead of re-reading and
                    // re-compressing the group in Step 4c.
                    let block_id = block_descs.len() as u32;
                    let comp_len = raw_blk.comp_data.len() as u64;
                    w.write_all(&raw_blk.comp_data)?;
                    block_descs.push(BlockDesc {
                        block_id,
                        offset,
                        comp_len,
                        raw_len: raw_blk.raw_len,
                        codec_id: raw_blk.codec_id,
                        codec_opts: raw_blk.codec_opts,
                        dict_id: raw_blk.dict_id,
                        crc32: raw_blk.crc32,
                    });
                    if let Some(sha) = raw_solid_sha {
                        block_sha256.insert(block_id, sha);
                    }
                    offset += comp_len;
                    for (idx, raw_len, lc, off_in_blk) in raw_slices {
                        entry_chunks[idx].push(ChunkDesc {
                            raw_offset: 0,
                            raw_len,
                            line_start: 0,
                            line_count: lc,
                            transform: TransformKind::Raw,
                            transform_meta: None,
                            streams: vec![StreamRef {
                                role: "raw".to_string(),
                                block_id,
                                offset_in_block: off_in_blk,
                                len: raw_len,
                            }],
                            seek_table: None,
                            zone_maps: None,
                        });
                    }
                }
            }
        }

        for chunk_indices in other_medium.chunks(plan.max_in_flight_chunks) {
            let mut batch = Vec::with_capacity(chunk_indices.len());
            for &idx in chunk_indices {
                let data = match prepared[idx].cached_bytes.take() {
                    Some(b) => b,
                    None => read_verified_source(&prepared[idx])?,
                };
                let lc = prepared[idx].line_count.unwrap_or(0);
                batch.push(LargeChunkJob {
                    entry_idx: idx,
                    raw_offset: 0,
                    raw_len: data.len() as u64,
                    line_start: 0,
                    line_count: lc,
                    kind: prepared[idx].kind,
                    raw_data: data,
                    known_tabular_header: None,
                });
            }
            let finished_res: Vec<Result<FinishedLargeChunk>> = pool.install(|| {
                batch
                    .into_par_iter()
                    .map(|job| process_large_chunk(job, &*codec_arc, opts, plan.codec_limits))
                    .collect()
            });
            for res in finished_res {
                let item = res?;
                if item.transform == TransformKind::Raw {
                    let e = &prepared[item.entry_idx];
                    let key = (e.kind, ext_lower(&e.archive_path));
                    raw_medium_groups.entry(key).or_default().push(item.entry_idx);
                    // Drop item's compressed buffer immediately; it will be coalesced or streamed below
                } else {
                    write_large_chunk_to_writer(
                        &mut w,
                        &mut offset,
                        &mut block_descs,
                        &mut entry_chunks,
                        item,
                    )?;
                }
            }
        }
        for (key, cands) in raw_medium_groups {
            let existing = small_clusters.get(&key).map_or(0, Vec::len);
            if existing + cands.len() >= 2 {
                small_clusters.entry(key).or_default().extend(cands);
            } else {
                stream_large_indices.extend(cands);
            }
        }
    }

    // Step 5: Stream bounded solid blocks per small/coalesced cluster (+ optional trained dict)
    for ((_kind, _ext), mut indices) in small_clusters {
        indices.sort_by(|&a, &b| {
            let pa = &prepared[a].archive_path;
            let pb = &prepared[b].archive_path;
            basename(pa).cmp(basename(pb)).then_with(|| pa.cmp(pb))
        });

        let cluster_total_bytes: u64 = indices.iter().map(|&i| prepared[i].raw_size).sum();
        let may_train_dict = opts.enable_dict
            && codec.supports_dict()
            && cluster_total_bytes >= (plan.effective_solid_block_size as u64).saturating_mul(3);

        let mut sample_bufs: Vec<Vec<u8>> = Vec::new();
        if may_train_dict {
            for &idx in &indices {
                if sample_bufs.len() >= 96 {
                    break;
                }
                if prepared[idx].raw_size >= 128 {
                    if let Some(s) = read_prefix_sample(&prepared[idx], 8192) {
                        if s.len() >= 128 {
                            sample_bufs.push(s);
                        }
                    }
                }
            }
        }

        let mut active_dict: Option<(u32, Vec<u8>)> = None;
        let mut dict_decided = !may_train_dict || sample_bufs.len() < 16;
        let mut pending_solid: Vec<SolidBlockJob> = Vec::new();
        let mut cur_buf = Vec::new();
        let mut cur_slices = Vec::new();

        let flush_solid_batch = |batch: &mut Vec<SolidBlockJob>,
                                 dict_opt: Option<&(u32, Vec<u8>)>,
                                 w: &mut BufWriter<File>,
                                 offset: &mut u64,
                                 block_descs: &mut Vec<BlockDesc>,
                                 entry_chunks: &mut [Vec<ChunkDesc>],
                                 block_sha256: &mut HashMap<u32, [u8; 32]>|
         -> Result<()> {
            if batch.is_empty() {
                return Ok(());
            }
            let jobs = std::mem::take(batch);
            let want_block_sha = opts.integrity_mode == IntegrityMode::Block;
            let finished: Vec<Result<FinishedSolidBlock>> = pool.install(|| {
                jobs.into_par_iter()
                    .map(|job| {
                        let dict_ref =
                            dict_opt.map(|(id, blob)| (*id, blob.as_slice()));
                        let raw_sha256 = if want_block_sha && job.slices.len() > 1 {
                            let mut hasher = Sha256::new();
                            hasher.update(&job.raw_data);
                            Some(hasher.finalize().into())
                        } else {
                            None
                        };
                        let block = compress_with_store_fallback(
                            &*codec_arc,
                            &job.raw_data,
                            dict_ref,
                            &codec_opts,
                            plan.codec_limits,
                        )?;
                        Ok(FinishedSolidBlock {
                            block,
                            slices: job.slices,
                            raw_sha256,
                        })
                    })
                    .collect()
            });
            for res in finished {
                write_solid_block_to_writer(
                    w,
                    offset,
                    block_descs,
                    entry_chunks,
                    block_sha256,
                    res?,
                )?;
            }
            Ok(())
        };

        let flush_threshold = plan.max_in_flight_chunks.max(1);
        let est_total_blocks: u64 = cluster_total_bytes
            .div_ceil(plan.effective_solid_block_size as u64)
            .max(4);

        for idx in indices {
            let data = match prepared[idx].cached_bytes.take() {
                Some(b) => b,
                None => read_verified_source(&prepared[idx])?,
            };
            if !cur_buf.is_empty()
                && cur_buf.len() + data.len() > plan.effective_solid_block_size
            {
                pending_solid.push(SolidBlockJob {
                    slices: std::mem::take(&mut cur_slices),
                    raw_data: std::mem::take(&mut cur_buf),
                });

                if !dict_decided && pending_solid.len() >= 4 {
                    dict_decided = true;
                    let sample_refs: Vec<&[u8]> =
                        sample_bufs.iter().map(|v| v.as_slice()).collect();
                    if let Ok(Some(dict)) = codec.train_dict(&sample_refs, 64 * 1024) {
                        let probe_n = pending_solid.len().min(4);
                        let mut plain_sz = 0u64;
                        let mut dict_sz = 0u64;
                        let mut probe_ok = true;
                        for j in &pending_solid[..probe_n] {
                            match (
                                codec.compress_with_limits(
                                    &j.raw_data,
                                    &opts.codec_opts,
                                    plan.codec_limits,
                                ),
                                codec.compress_with_dict_and_limits(
                                    &j.raw_data,
                                    &dict,
                                    &opts.codec_opts,
                                    plan.codec_limits,
                                ),
                            ) {
                                (Ok(cp), Ok(cd)) => {
                                    plain_sz = plain_sz.saturating_add(cp.len() as u64);
                                    dict_sz = dict_sz.saturating_add(cd.len() as u64);
                                }
                                _ => {
                                    probe_ok = false;
                                    break;
                                }
                            }
                        }
                        if probe_ok {
                            let est_savings = plain_sz
                                .saturating_sub(dict_sz)
                                .saturating_mul(est_total_blocks)
                                / (probe_n as u64);
                            if est_savings > (dict.len() as u64).saturating_add(1024) {
                                let did = dict_descs.len() as u32;
                                let crc32 = crc32fast::hash(&dict);
                                w.write_all(&dict)?;
                                dict_descs.push(DictDesc {
                                    dict_id: did,
                                    codec_id: codec.id().to_string(),
                                    offset,
                                    len: dict.len() as u32,
                                    crc32,
                                });
                                offset += dict.len() as u64;
                                active_dict = Some((did, dict));
                            }
                        }
                    }
                    sample_bufs.clear();
                    sample_bufs.shrink_to_fit();
                }

                if dict_decided && pending_solid.len() >= flush_threshold {
                    flush_solid_batch(
                        &mut pending_solid,
                        active_dict.as_ref(),
                        &mut w,
                        &mut offset,
                        &mut block_descs,
                        &mut entry_chunks,
                        &mut block_sha256,
                    )?;
                }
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
            pending_solid.push(SolidBlockJob {
                slices: cur_slices,
                raw_data: cur_buf,
            });
        }
        // Final dict check if the cluster produced exactly 4 blocks on the final push
        if !dict_decided && pending_solid.len() >= 4 && sample_bufs.len() >= 16 {
            let sample_refs: Vec<&[u8]> = sample_bufs.iter().map(|v| v.as_slice()).collect();
            if let Ok(Some(dict)) = codec.train_dict(&sample_refs, 64 * 1024) {
                let probe_n = pending_solid.len().min(4);
                let mut plain_sz = 0u64;
                let mut dict_sz = 0u64;
                let mut probe_ok = true;
                for j in &pending_solid[..probe_n] {
                    match (
                        codec.compress_with_limits(
                            &j.raw_data,
                            &opts.codec_opts,
                            plan.codec_limits,
                        ),
                        codec.compress_with_dict_and_limits(
                            &j.raw_data,
                            &dict,
                            &opts.codec_opts,
                            plan.codec_limits,
                        ),
                    ) {
                        (Ok(cp), Ok(cd)) => {
                            plain_sz = plain_sz.saturating_add(cp.len() as u64);
                            dict_sz = dict_sz.saturating_add(cd.len() as u64);
                        }
                        _ => {
                            probe_ok = false;
                            break;
                        }
                    }
                }
                if probe_ok {
                    let est_savings = plain_sz
                        .saturating_sub(dict_sz)
                        .saturating_mul(pending_solid.len() as u64)
                        / (probe_n as u64);
                    if est_savings > (dict.len() as u64).saturating_add(1024) {
                        let did = dict_descs.len() as u32;
                        let crc32 = crc32fast::hash(&dict);
                        w.write_all(&dict)?;
                        dict_descs.push(DictDesc {
                            dict_id: did,
                            codec_id: codec.id().to_string(),
                            offset,
                            len: dict.len() as u32,
                            crc32,
                        });
                        offset += dict.len() as u64;
                        active_dict = Some((did, dict));
                    }
                }
            }
        }
        flush_solid_batch(
            &mut pending_solid,
            active_dict.as_ref(),
            &mut w,
            &mut offset,
            &mut block_descs,
            &mut entry_chunks,
            &mut block_sha256,
        )?;
    }

    // Step 6: Stream large / standalone files directly from disk into bounded parallel batches
    for idx in stream_large_indices {
        stream_large_entry_and_write(
            idx,
            &mut prepared[idx],
            &pool,
            &codec_arc,
            opts,
            plan,
            &mut w,
            &mut offset,
            &mut block_descs,
            &mut entry_chunks,
        )?;
    }

    // Step 7: Write Columnar Split TFSC Footer -> Trailer -> optional verify -> atomic rename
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

    let effective_integrity_mode =
        if opts.integrity_mode == IntegrityMode::Block && block_sha256.is_empty() {
            IntegrityMode::File
        } else {
            opts.integrity_mode
        };

    let footer_bytes = crate::container::tfsc::encode_footer_envelope(
        &catalog,
        effective_integrity_mode,
        &block_sha256,
        &registry,
    )?;

    let footer_offset = offset;
    let footer_crc32 = crc32fast::hash(&footer_bytes);
    w.write_all(&footer_bytes)?;
    offset += footer_bytes.len() as u64;

    let footer_raw_len = u32::try_from(footer_bytes.len())
        .map_err(|_| TfsError::InvalidFormat("catalog TFSC exceeds 4 GiB trailer limit".into()))?;
    let trailer = ArchiveTrailer {
        footer_offset,
        footer_comp_len: footer_bytes.len() as u64,
        footer_raw_len,
        footer_crc32,
        footer_codec_tag: FOOTER_CODEC_STORE,
    };
    w.write_all(&trailer.to_bytes())?;
    offset += TRAILER_LEN as u64;
    w.flush()?;
    drop(w);

    if opts.verify_after_write {
        let arc = crate::container::Archive::open(&temp_path, Arc::clone(&registry))?;
        if let Some(budget) = opts.mem_budget_bytes {
            let cache_cap = if budget < 8 * 1024 * 1024 {
                0usize
            } else {
                usize::try_from(budget / 4)
                    .unwrap_or(64 * 1024 * 1024)
                    .min(64 * 1024 * 1024)
            };
            let _ = arc.set_block_cache_max_bytes(cache_cap);
        }
        arc.verify_with_options(Some(plan.effective_jobs), plan.codec_limits)?;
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
