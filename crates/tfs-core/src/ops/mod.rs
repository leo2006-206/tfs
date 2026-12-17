use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use globset::{Glob, GlobSet, GlobSetBuilder};
use memchr::memmem;
use rayon::prelude::*;
use regex::RegexBuilder;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::codec::{validate_jobs, CodecResourceLimits, MIN_MEM_BUDGET_BYTES};

use crate::container::{
    sha256_hex, Archive, ChunkDesc, EntryDesc, IntegrityMode, RoundtripMode, TransformKind,
};
use crate::error::{Result, TfsError};
use crate::sniff::DetectedKind;
use crate::transform::col_enc::{column_may_contain_bytes, decode_column, read_varint, DecodedColumn};
use crate::transform::log_template::LogTemplateMeta;
use crate::transform::tabular::parse_tabular_meta;

#[derive(Debug, Clone, Serialize)]
pub struct ArchiveInfo {
    pub path: String,
    pub format_version: u16,
    pub creator: String,
    pub created_unix_s: u64,
    pub default_codec: String,
    pub integrity_mode: IntegrityMode,
    pub entries: usize,
    pub dedup_entries: usize,
    pub blocks: usize,
    pub dicts: usize,
    pub raw_bytes: u64,
    pub archive_bytes: u64,
    pub ratio: f64,
    pub by_kind: BTreeMap<String, KindSummary>,
    pub by_codec: BTreeMap<String, CodecSummary>,
    pub by_transform: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct KindSummary {
    pub files: usize,
    pub raw_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CodecSummary {
    pub blocks: usize,
    pub raw_bytes: u64,
    pub comp_bytes: u64,
}

pub fn archive_info(arc: &Archive) -> ArchiveInfo {
    let cat = arc.catalog();
    let mut raw_bytes = 0u64;
    let mut dedup_entries = 0usize;
    let mut by_kind: BTreeMap<String, KindSummary> = BTreeMap::new();
    let mut by_transform: BTreeMap<String, usize> = BTreeMap::new();

    for e in &cat.entries {
        raw_bytes += e.raw_size;
        if e.dedup_of.is_some() {
            dedup_entries += 1;
        }
        let ks = by_kind.entry(e.kind.as_str().to_string()).or_default();
        ks.files += 1;
        ks.raw_bytes += e.raw_size;
        for c in &e.chunks {
            *by_transform.entry(c.transform.as_str().to_string()).or_insert(0) += 1;
        }
    }

    let mut by_codec: BTreeMap<String, CodecSummary> = BTreeMap::new();
    for b in &cat.blocks {
        let cs = by_codec.entry(b.codec_id.clone()).or_default();
        cs.blocks += 1;
        cs.raw_bytes += b.raw_len;
        cs.comp_bytes += b.comp_len;
    }

    let archive_bytes = arc.archive_size();
    let ratio = if archive_bytes > 0 {
        raw_bytes as f64 / archive_bytes as f64
    } else {
        0.0
    };

    ArchiveInfo {
        path: arc.path().display().to_string(),
        format_version: cat.format_version,
        creator: cat.creator.clone(),
        created_unix_s: cat.created_unix_s,
        default_codec: cat.default_codec.clone(),
        integrity_mode: arc.integrity_mode(),
        entries: cat.entries.len(),
        dedup_entries,
        blocks: cat.blocks.len(),
        dicts: cat.dicts.len(),
        raw_bytes,
        archive_bytes,
        ratio,
        by_kind,
        by_codec,
        by_transform,
    }
}

#[derive(Debug, Clone, Default)]
pub struct FindFilter {
    pub globs: Vec<String>,
    pub kind: Option<DetectedKind>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    pub min_lines: Option<u64>,
    pub max_lines: Option<u64>,
}

fn build_globset(patterns: &[String]) -> Result<Option<GlobSet>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let g = Glob::new(pat)
            .map_err(|e| TfsError::Query(format!("invalid glob '{pat}': {e}")))?;
        builder.add(g);
    }
    builder
        .build()
        .map(Some)
        .map_err(|e| TfsError::Query(format!("globset build failed: {e}")))
}

#[derive(Debug, Clone, Serialize)]
pub struct EntrySummary {
    pub index: usize,
    pub path: String,
    pub raw_size: u64,
    pub line_count: Option<u64>,
    pub kind: DetectedKind,
    pub roundtrip_mode: RoundtripMode,
    pub dedup: bool,
    pub sha256: Option<String>,
}

impl EntrySummary {
    /// Build an `EntrySummary` from a standalone `EntryDesc`.
    ///
    /// Prefer [`EntrySummary::from_archive`] so entries under `--integrity block`
    /// accurately report `sha256: None` instead of zeroed placeholder hashes.
    #[deprecated(
        note = "use EntrySummary::from_archive to preserve nullable sha256 under --integrity block"
    )]
    pub fn from_entry(index: usize, e: &EntryDesc) -> Self {
        Self {
            index,
            path: e.path.clone(),
            raw_size: e.raw_size,
            line_count: e.line_count,
            kind: e.kind,
            roundtrip_mode: e.roundtrip_mode,
            dedup: e.dedup_of.is_some(),
            sha256: Some(sha256_hex(&e.sha256)),
        }
    }

    pub fn from_archive(arc: &Archive, index: usize) -> Self {
        let e = &arc.entries()[index];
        Self {
            index,
            path: e.path.clone(),
            raw_size: e.raw_size,
            line_count: e.line_count,
            kind: e.kind,
            roundtrip_mode: e.roundtrip_mode,
            dedup: e.dedup_of.is_some(),
            sha256: if arc.entry_has_sha256(index) {
                Some(sha256_hex(&e.sha256))
            } else {
                None
            },
        }
    }
}

pub fn find_entries(arc: &Archive, filter: &FindFilter) -> Result<Vec<EntrySummary>> {
    let gs = build_globset(&filter.globs)?;
    let mut out = Vec::new();
    for (idx, e) in arc.entries().iter().enumerate() {
        if let Some(ref set) = gs {
            let fname = e.path.rsplit('/').next().unwrap_or(&e.path);
            if !set.is_match(&e.path) && !set.is_match(fname) {
                continue;
            }
        }
        if let Some(k) = filter.kind {
            if e.kind != k {
                continue;
            }
        }
        if let Some(min_sz) = filter.min_size {
            if e.raw_size < min_sz {
                continue;
            }
        }
        if let Some(max_sz) = filter.max_size {
            if e.raw_size > max_sz {
                continue;
            }
        }
        if let Some(min_l) = filter.min_lines {
            match e.line_count {
                Some(lc) if lc >= min_l => {}
                _ => continue,
            }
        }
        if let Some(max_l) = filter.max_lines {
            match e.line_count {
                Some(lc) if lc <= max_l => {}
                _ => continue,
            }
        }
        out.push(EntrySummary::from_archive(arc, idx));
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct UnpackSummary {
    pub files_extracted: usize,
    pub bytes_extracted: u64,
    pub dest_dir: String,
}

fn sanitize_dest_path(dest: &Path, member_path: &str) -> Result<PathBuf> {
    if member_path.is_empty() || member_path.contains('\0') {
        return Err(TfsError::InvalidFormat(format!(
            "unsafe archive path rejected: {member_path}"
        )));
    }
    let mut out = dest.to_path_buf();
    let mut normal_count = 0usize;
    for comp in Path::new(member_path).components() {
        match comp {
            Component::Normal(p) => {
                out.push(p);
                normal_count += 1;
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(TfsError::InvalidFormat(format!(
                    "unsafe archive path rejected: {member_path}"
                )));
            }
        }
    }
    if normal_count == 0 {
        return Err(TfsError::InvalidFormat(format!(
            "unsafe archive path rejected (no file component): {member_path}"
        )));
    }
    Ok(out)
}

/// Safely create parent directories inside `dest_dir` without traversing any symlinks (C1).
fn ensure_safe_parent_dirs(dest_dir: &Path, canon_dest: &Path, target: &Path) -> Result<()> {
    let rel = target.strip_prefix(dest_dir).map_err(|_| {
        TfsError::InvalidFormat(format!("target escapes destination: {}", target.display()))
    })?;
    let mut cur = dest_dir.to_path_buf();
    if let Some(rel_parent) = rel.parent() {
        for comp in rel_parent.components() {
            let Component::Normal(seg) = comp else {
                return Err(TfsError::InvalidFormat(format!(
                    "unsafe parent component in {}",
                    target.display()
                )));
            };
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(md) => {
                    if md.file_type().is_symlink() {
                        return Err(TfsError::InvalidFormat(format!(
                            "refusing to traverse symlink directory during unpack: {}",
                            cur.display()
                        )));
                    }
                    if !md.is_dir() {
                        return Err(TfsError::InvalidFormat(format!(
                            "parent path exists and is not a directory: {}",
                            cur.display()
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&cur)?;
                }
                Err(e) => return Err(TfsError::Io(e)),
            }
        }
    }
    let canon_parent = fs::canonicalize(&cur)?;
    if !canon_parent.starts_with(canon_dest) {
        return Err(TfsError::InvalidFormat(format!(
            "unpack destination escapes target directory: {}",
            target.display()
        )));
    }
    Ok(())
}

/// Configuration options for unpacking a `.tfs` archive.
#[derive(Debug, Clone)]
pub struct UnpackOptions {
    pub globs: Vec<String>,
    pub verify_sha256: bool,
    pub force: bool,
    /// Maximum worker threads (`None` = auto-detect available CPU cores).
    pub jobs: Option<usize>,
    /// Soft total memory budget in bytes (`None` = default 64 MiB cache & unbounded codec decoder).
    pub mem_budget_bytes: Option<u64>,
}

impl Default for UnpackOptions {
    fn default() -> Self {
        Self {
            globs: Vec::new(),
            verify_sha256: true,
            force: false,
            jobs: None,
            mem_budget_bytes: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct UnpackResourcePlan {
    effective_jobs: usize,
    cache_max_bytes: Option<usize>,
    codec_limits: CodecResourceLimits,
}

impl UnpackResourcePlan {
    fn build(arc: &Archive, opts: &UnpackOptions) -> Result<Self> {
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
                cache_max_bytes: None,
                codec_limits: CodecResourceLimits::default(),
            });
        };

        let reserve = (budget / 5).min(8 * 1024 * 1024);
        let usable = budget.saturating_sub(reserve).max(MIN_MEM_BUDGET_BYTES);
        let cache_bytes = if budget < 8 * 1024 * 1024 {
            0usize
        } else {
            usize::try_from(usable / 4)
                .unwrap_or(64 * 1024 * 1024)
                .min(64 * 1024 * 1024)
        };
        let worker_pool_budget = usable.saturating_sub(cache_bytes as u64).max(MIN_MEM_BUDGET_BYTES);

        // Estimate per-worker decompression footprint from catalog block sizes & codecs
        let max_blk_raw = arc
            .catalog()
            .blocks
            .iter()
            .map(|b| b.raw_len)
            .max()
            .unwrap_or(256 * 1024)
            .clamp(64 * 1024, 16 * 1024 * 1024);
        let max_codec_min = arc
            .catalog()
            .blocks
            .iter()
            .filter_map(|b| arc.registry().get(&b.codec_id).ok())
            .map(|c| c.min_decompress_mem_bytes())
            .max()
            .unwrap_or(2 * 1024 * 1024);
        let per_worker_min = max_blk_raw.saturating_mul(2).saturating_add(max_codec_min);
        let max_workers_by_mem = (worker_pool_budget / per_worker_min.max(1)).max(1) as usize;
        let effective_jobs = req_jobs.min(max_workers_by_mem).max(1);
        let per_worker_decoder_limit = (worker_pool_budget / effective_jobs as u64).max(256 * 1024);

        Ok(Self {
            effective_jobs,
            cache_max_bytes: Some(cache_bytes),
            codec_limits: CodecResourceLimits {
                max_mem_bytes: Some(per_worker_decoder_limit),
            },
        })
    }
}

fn check_unpack_target_safety(target: &Path, force: bool) -> Result<bool> {
    match fs::symlink_metadata(target) {
        Ok(md) if md.file_type().is_symlink() => Err(TfsError::InvalidFormat(format!(
            "refusing to overwrite symlink during unpack: {}",
            target.display()
        ))),
        Ok(md) if md.is_dir() => Err(TfsError::InvalidFormat(format!(
            "refusing to overwrite directory with file: {}",
            target.display()
        ))),
        Ok(_) if !force => Err(TfsError::AlreadyExists(format!(
            "destination file '{}' already exists",
            target.display()
        ))),
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(TfsError::Io(e)),
    }
}

struct UnpackTempGuard {
    path: Option<PathBuf>,
}

impl UnpackTempGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for UnpackTempGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

static UNPACK_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn create_unpack_sibling_tempfile(target: &Path) -> Result<(PathBuf, File)> {
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let stem = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("entry");
    let pid = std::process::id();
    for attempt in 0u32..64 {
        let seq = UNPACK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = parent.join(format!(".{stem}.tfs_unpack.{pid}.{nanos}.{seq}.{attempt}"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(TfsError::Io(e)),
        }
    }
    Err(TfsError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "failed to create unique temporary unpack file",
    )))
}

fn commit_staged_unpack_file(tmp_path: &Path, target: &Path, force: bool) -> Result<()> {
    // Re-verify symlink / directory / overwrite safety right before publishing
    check_unpack_target_safety(target, force)?;
    if force {
        fs::rename(tmp_path, target)?;
        Ok(())
    } else {
        // Atomic non-clobbering publish via hard_link + unlink when supported
        match fs::hard_link(tmp_path, target) {
            Ok(()) => {
                let _ = fs::remove_file(tmp_path);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(
                TfsError::AlreadyExists(format!("destination file '{}' already exists", target.display())),
            ),
            Err(_) => {
                check_unpack_target_safety(target, false)?;
                fs::rename(tmp_path, target)?;
                Ok(())
            }
        }
    }
}

fn extract_entry_streaming(
    arc: &Archive,
    entry_idx: usize,
    target: &Path,
    verify_sha256: bool,
    force: bool,
    codec_limits: CodecResourceLimits,
    chunk_pool: Option<&rayon::ThreadPool>,
    chunk_batch_size: usize,
) -> Result<u64> {
    let entry = &arc.entries()[entry_idx];
    let chunks = arc.entry_chunks(entry_idx)?;

    // Fast path for empty or single-chunk entries: decode & verify in RAM before writing
    if chunks.len() <= 1 {
        let data = if let Some(chunk) = chunks.first() {
            arc.read_chunk_bytes_with_limits(chunk, codec_limits)?
        } else {
            Vec::new()
        };
        if verify_sha256 && entry.roundtrip_mode == RoundtripMode::Strict {
            if arc.entry_has_sha256(entry_idx) {
                let mut hasher = Sha256::new();
                hasher.update(&data);
                let got: [u8; 32] = hasher.finalize().into();
                if got != entry.sha256 {
                    return Err(TfsError::Integrity(format!(
                        "{}: SHA-256 mismatch during unpack",
                        entry.path
                    )));
                }
            } else {
                let covered = matches!(
                    chunks,
                    [c] if c.transform == TransformKind::Raw
                        && matches!(
                            c.streams.as_slice(),
                            [s] if arc.block_sha256(s.block_id).is_some() && s.len == entry.raw_size
                        )
                );
                if !covered || data.len() as u64 != entry.raw_size {
                    return Err(TfsError::Integrity(format!(
                        "{}: block-level integrity slice check failed during unpack",
                        entry.path
                    )));
                }
            }
        }
        let (tmp_path, mut tmp_file) = create_unpack_sibling_tempfile(target)?;
        let mut guard = UnpackTempGuard::new(tmp_path.clone());
        tmp_file.write_all(&data)?;
        tmp_file.flush()?;
        drop(tmp_file);
        #[cfg(unix)]
        if entry.unix_mode != 0 {
            use std::os::unix::fs::PermissionsExt;
            let safe_mode = entry.unix_mode & 0o0777;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(safe_mode));
        }
        commit_staged_unpack_file(&tmp_path, target, force)?;
        guard.disarm();
        return Ok(data.len() as u64);
    }

    // Multi-chunk streaming path: stage into a sibling tempfile, verify SHA-256, then atomically publish
    let (tmp_path, file) = create_unpack_sibling_tempfile(target)?;
    let mut guard = UnpackTempGuard::new(tmp_path.clone());
    let mut writer = BufWriter::with_capacity(256 * 1024, file);
    let mut hasher = Sha256::new();
    let mut total_written = 0u64;

    if let Some(pool) = chunk_pool {
        let batch_n = chunk_batch_size.max(1);
        for batch in chunks.chunks(batch_n) {
            let decoded: Vec<Result<Vec<u8>>> = pool.install(|| {
                batch
                    .par_iter()
                    .map(|c| arc.read_chunk_bytes_with_limits(c, codec_limits))
                    .collect()
            });
            for res in decoded {
                let bytes = res?;
                if verify_sha256 && entry.roundtrip_mode == RoundtripMode::Strict {
                    hasher.update(&bytes);
                }
                writer.write_all(&bytes)?;
                total_written += bytes.len() as u64;
            }
        }
    } else {
        for chunk in chunks {
            let bytes = arc.read_chunk_bytes_with_limits(chunk, codec_limits)?;
            if verify_sha256 && entry.roundtrip_mode == RoundtripMode::Strict {
                hasher.update(&bytes);
            }
            writer.write_all(&bytes)?;
            total_written += bytes.len() as u64;
        }
    }
    writer.flush()?;
    drop(writer);

    if verify_sha256 && entry.roundtrip_mode == RoundtripMode::Strict {
        if !arc.entry_has_sha256(entry_idx) {
            return Err(TfsError::Integrity(format!(
                "{}: multi-chunk entry missing per-file SHA-256",
                entry.path
            )));
        }
        let got: [u8; 32] = hasher.finalize().into();
        if got != entry.sha256 {
            return Err(TfsError::Integrity(format!(
                "{}: SHA-256 mismatch during unpack",
                entry.path
            )));
        }
    }

    #[cfg(unix)]
    if entry.unix_mode != 0 {
        use std::os::unix::fs::PermissionsExt;
        let safe_mode = entry.unix_mode & 0o0777;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(safe_mode));
    }

    commit_staged_unpack_file(&tmp_path, target, force)?;
    guard.disarm();
    Ok(total_written)
}

/// Extract all or glob-filtered entries from `arc` into `dest_dir`, refusing to overwrite existing files.
pub fn unpack_archive(
    arc: &Archive,
    dest_dir: &Path,
    globs: &[String],
    verify_sha256: bool,
) -> Result<UnpackSummary> {
    unpack_archive_with_options(arc, dest_dir, globs, verify_sha256, false)
}

/// Extract all or glob-filtered entries from `arc` into `dest_dir`, with explicit overwrite control (`force`).
pub fn unpack_archive_with_options(
    arc: &Archive,
    dest_dir: &Path,
    globs: &[String],
    verify_sha256: bool,
    force: bool,
) -> Result<UnpackSummary> {
    unpack_archive_configured(
        arc,
        dest_dir,
        &UnpackOptions {
            globs: globs.to_vec(),
            verify_sha256,
            force,
            jobs: None,
            mem_budget_bytes: None,
        },
    )
}

struct CacheCapGuard<'a> {
    arc: &'a Archive,
    prev: Option<usize>,
}

impl<'a> CacheCapGuard<'a> {
    fn apply(arc: &'a Archive, new_cap: Option<usize>) -> Self {
        let prev = new_cap.map(|cap| arc.set_block_cache_max_bytes(cap));
        Self { arc, prev }
    }
}

impl Drop for CacheCapGuard<'_> {
    fn drop(&mut self) {
        if let Some(prev) = self.prev.take() {
            let _ = self.arc.set_block_cache_max_bytes(prev);
        }
    }
}

/// Extract all or glob-filtered entries from `arc` into `dest_dir` with full concurrency and memory controls.
pub fn unpack_archive_configured(
    arc: &Archive,
    dest_dir: &Path,
    opts: &UnpackOptions,
) -> Result<UnpackSummary> {
    let plan = UnpackResourcePlan::build(arc, opts)?;
    let _cache_guard = CacheCapGuard::apply(arc, plan.cache_max_bytes);

    let matches = find_entries(
        arc,
        &FindFilter {
            globs: opts.globs.clone(),
            ..Default::default()
        },
    )?;

    if matches.is_empty() && !opts.globs.is_empty() {
        return Ok(UnpackSummary {
            files_extracted: 0,
            bytes_extracted: 0,
            dest_dir: dest_dir.display().to_string(),
        });
    }

    fs::create_dir_all(dest_dir)?;
    let canon_dest = fs::canonicalize(dest_dir)?;

    // Sequential safety pre-flight: validate paths, create parent dirs safely, and check overwrites
    struct PlannedExtraction {
        entry_idx: usize,
        target: PathBuf,
        first_block_id: u32,
    }
    let mut planned = Vec::with_capacity(matches.len());
    let mut seen_targets = std::collections::HashSet::with_capacity(matches.len());
    for m in matches {
        let entry = &arc.entries()[m.index];
        let target = sanitize_dest_path(dest_dir, &entry.path)?;
        if !seen_targets.insert(target.clone()) {
            return Err(TfsError::InvalidFormat(format!(
                "archive contains colliding extraction path: {}",
                target.display()
            )));
        }
        ensure_safe_parent_dirs(dest_dir, &canon_dest, &target)?;
        let _ = check_unpack_target_safety(&target, opts.force)?;
        let first_block_id = arc
            .entry_chunks(m.index)
            .ok()
            .and_then(|cs| cs.first())
            .and_then(|c| c.streams.first())
            .map(|s| s.block_id)
            .unwrap_or(u32::MAX);
        planned.push(PlannedExtraction {
            entry_idx: m.index,
            target,
            first_block_id,
        });
    }

    let mut files_extracted = 0usize;
    let mut bytes_extracted = 0u64;

    if plan.effective_jobs > 1 && planned.len() > 1 {
        // Group entries by backing block_id for block-cache locality during parallel unpack
        planned.sort_by_key(|p| (p.first_block_id, p.entry_idx));
        let threads = plan.effective_jobs.min(planned.len()).max(1);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .map_err(|e| {
                TfsError::Io(std::io::Error::other(format!(
                    "worker pool init failed: {e}"
                )))
            })?;
        let results: Vec<Result<u64>> = pool.install(|| {
            planned
                .par_iter()
                .map(|p| {
                    extract_entry_streaming(
                        arc,
                        p.entry_idx,
                        &p.target,
                        opts.verify_sha256,
                        opts.force,
                        plan.codec_limits,
                        None,
                        1,
                    )
                })
                .collect()
        });
        for r in results {
            bytes_extracted += r?;
            files_extracted += 1;
        }
    } else if plan.effective_jobs > 1 && planned.len() == 1 {
        let p = &planned[0];
        let chunk_cnt = arc.entry_chunks(p.entry_idx)?.len();
        let threads = plan.effective_jobs.min(chunk_cnt).max(1);
        let pool = if threads > 1 {
            Some(
                rayon::ThreadPoolBuilder::new()
                    .num_threads(threads)
                    .build()
                    .map_err(|e| {
                        TfsError::Io(std::io::Error::other(format!(
                            "worker pool init failed: {e}"
                        )))
                    })?,
            )
        } else {
            None
        };
        bytes_extracted += extract_entry_streaming(
            arc,
            p.entry_idx,
            &p.target,
            opts.verify_sha256,
            opts.force,
            plan.codec_limits,
            pool.as_ref(),
            plan.effective_jobs,
        )?;
        files_extracted = 1;
    } else {
        for p in &planned {
            bytes_extracted += extract_entry_streaming(
                arc,
                p.entry_idx,
                &p.target,
                opts.verify_sha256,
                opts.force,
                plan.codec_limits,
                None,
                1,
            )?;
            files_extracted += 1;
        }
    }

    Ok(UnpackSummary {
        files_extracted,
        bytes_extracted,
        dest_dir: dest_dir.display().to_string(),
    })
}

/// Extract a single archive entry directly to a caller-chosen file path (`U8`),
/// refusing symlinks/directories, enforcing `--force` overwrite protection, and verifying SHA-256.
pub fn unpack_entry_to_file(
    arc: &Archive,
    entry_idx: usize,
    dest_file: &Path,
    verify_sha256: bool,
    force: bool,
) -> Result<UnpackSummary> {
    unpack_entry_to_file_configured(
        arc,
        entry_idx,
        dest_file,
        &UnpackOptions {
            globs: Vec::new(),
            verify_sha256,
            force,
            jobs: None,
            mem_budget_bytes: None,
        },
    )
}

/// Extract a single archive entry directly to `dest_file` with full concurrency and memory controls.
pub fn unpack_entry_to_file_configured(
    arc: &Archive,
    entry_idx: usize,
    dest_file: &Path,
    opts: &UnpackOptions,
) -> Result<UnpackSummary> {
    let _entry = arc.entries().get(entry_idx).ok_or_else(|| {
        TfsError::InvalidFormat(format!("invalid entry index {entry_idx} during unpack"))
    })?;
    if dest_file.as_os_str().is_empty() {
        return Err(TfsError::InvalidFormat(
            "destination file path cannot be empty".to_string(),
        ));
    }

    let plan = UnpackResourcePlan::build(arc, opts)?;
    let _cache_guard = CacheCapGuard::apply(arc, plan.cache_max_bytes);

    let _ = check_unpack_target_safety(dest_file, opts.force)?;

    if let Some(parent) = dest_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let chunk_cnt = arc.entry_chunks(entry_idx)?.len();
    let threads = plan.effective_jobs.min(chunk_cnt).max(1);
    let pool = if threads > 1 {
        Some(
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .map_err(|e| {
                    TfsError::Io(std::io::Error::other(format!(
                        "worker pool init failed: {e}"
                    )))
                })?,
        )
    } else {
        None
    };

    let written = extract_entry_streaming(
        arc,
        entry_idx,
        dest_file,
        opts.verify_sha256,
        opts.force,
        plan.codec_limits,
        pool.as_ref(),
        plan.effective_jobs,
    )?;

    Ok(UnpackSummary {
        files_extracted: 1,
        bytes_extracted: written,
        dest_dir: dest_file.display().to_string(),
    })
}

/// Write an entry's raw bytes directly to `writer` (chunk-by-chunk, bounded optionally by `max_bytes`).
/// For text entries, truncation backs up to a valid UTF-8 character boundary.
pub fn cat_entry<W: Write>(
    arc: &Archive,
    entry_idx: usize,
    mut writer: W,
    max_bytes: Option<usize>,
) -> Result<u64> {
    let is_text = arc
        .entries()
        .get(entry_idx)
        .map(|e| e.kind.is_text())
        .unwrap_or(false);
    let chunks = arc.entry_chunks(entry_idx)?;
    let mut written = 0u64;
    for chunk in chunks {
        let data = arc.read_chunk_bytes(chunk)?;
        if let Some(cap) = max_bytes {
            let rem = cap.saturating_sub(written as usize);
            if rem == 0 {
                break;
            }
            let mut take = data.len().min(rem);
            if is_text && take < data.len() {
                // Back up to UTF-8 codepoint boundary so bounded text output never splits a char
                while take > 0 && (data[take] & 0b1100_0000) == 0b1000_0000 {
                    take -= 1;
                }
            }
            writer.write_all(&data[..take])?;
            written += take as u64;
            if take < data.len() {
                break;
            }
        } else {
            writer.write_all(&data)?;
            written += data.len() as u64;
        }
    }
    Ok(written)
}

/// Extract 1-based inclusive line range `[start_line..=end_line]` from an entry,
/// skipping any chunks that do not intersect the requested range!
pub fn slice_lines(
    arc: &Archive,
    entry_idx: usize,
    start_1based: u64,
    end_1based: Option<u64>,
) -> Result<Vec<(u64, String)>> {
    let start0 = start_1based.saturating_sub(1);
    let end0_excl = end_1based.unwrap_or(u64::MAX);
    if start0 >= end0_excl {
        return Ok(Vec::new());
    }

    let entry = &arc.entries()[entry_idx];
    let chunks = arc.entry_chunks(entry_idx)?;
    let mut out = Vec::new();

    // M1: Binary/legacy entries may have `line_count == None` (and chunk `line_count == 0`).
    // Fall back to sequential byte scan so `head`/`tail`/`slice` work consistently on all entries.
    if entry.line_count.is_none() {
        let bytes = arc.read_entry_bytes(entry_idx)?;
        let mut cur_line = 0u64;
        let mut pos = 0usize;
        while pos < bytes.len() && cur_line < end0_excl {
            let line_end = match memchr::memchr(b'\n', &bytes[pos..]) {
                Some(rel) => pos + rel,
                None => bytes.len(),
            };
            if cur_line >= start0 {
                let mut slice = &bytes[pos..line_end];
                if slice.ends_with(b"\r") {
                    slice = &slice[..slice.len() - 1];
                }
                out.push((cur_line + 1, String::from_utf8_lossy(slice).into_owned()));
            }
            cur_line += 1;
            pos = if line_end < bytes.len() {
                line_end + 1
            } else {
                bytes.len()
            };
        }
        return Ok(out);
    }

    for chunk in chunks {
        let c_start = chunk.line_start;
        let c_end = chunk.line_start + chunk.line_count;
        if c_end <= start0 {
            continue;
        }
        if c_start >= end0_excl {
            break;
        }

        let bytes = arc.read_chunk_bytes(chunk)?;
        let mut cur_line = c_start;
        let mut pos = 0usize;
        while pos < bytes.len() && cur_line < end0_excl {
            let line_end = match memchr::memchr(b'\n', &bytes[pos..]) {
                Some(rel) => pos + rel,
                None => bytes.len(),
            };
            if cur_line >= start0 {
                let mut slice = &bytes[pos..line_end];
                if slice.ends_with(b"\r") {
                    slice = &slice[..slice.len() - 1];
                }
                out.push((cur_line + 1, String::from_utf8_lossy(slice).into_owned()));
            }
            cur_line += 1;
            pos = if line_end < bytes.len() {
                line_end + 1
            } else {
                bytes.len()
            };
        }
    }

    Ok(out)
}

pub fn head_lines(arc: &Archive, entry_idx: usize, n: u64) -> Result<Vec<(u64, String)>> {
    if n == 0 {
        return Ok(Vec::new());
    }
    slice_lines(arc, entry_idx, 1, Some(n))
}

pub fn tail_lines(arc: &Archive, entry_idx: usize, n: u64) -> Result<Vec<(u64, String)>> {
    if n == 0 {
        return Ok(Vec::new());
    }
    let entry = &arc.entries()[entry_idx];
    let total = match entry.line_count {
        Some(lc) => lc,
        None => {
            // Fallback for binary or legacy entries without cached line_count
            let bytes = arc.read_entry_bytes(entry_idx)?;
            crate::container::count_logical_lines(&bytes)
        }
    };
    let start = total.saturating_sub(n) + 1;
    slice_lines(arc, entry_idx, start, Some(total))
}

#[derive(Debug, Clone, Serialize)]
pub struct WcStat {
    pub path: String,
    pub lines: u64,
    pub words: Option<u64>,
    pub bytes: u64,
}

/// Compute line, byte, and (optionally) word counts. When `count_words == false`,
/// text entries resolve in O(1) directly from the catalog without decompressing blocks!
pub fn wc_entries(arc: &Archive, indices: &[usize], count_words: bool) -> Result<Vec<WcStat>> {
    let stats: Vec<Result<WcStat>> = indices
        .par_iter()
        .map(|&idx| {
            let entry = &arc.entries()[idx];
            if !count_words {
                let lines = match entry.line_count {
                    Some(lc) => lc,
                    None => {
                        let b = arc.read_entry_bytes(idx)?;
                        crate::container::count_logical_lines(&b)
                    }
                };
                return Ok(WcStat {
                    path: entry.path.clone(),
                    lines,
                    words: None,
                    bytes: entry.raw_size,
                });
            }

            let chunks = arc.entry_chunks(idx)?;
            let mut words = 0u64;
            let mut newlines = 0u64;
            let mut total_bytes = 0usize;
            let mut last_byte: Option<u8> = None;
            let mut in_word = false;
            for chunk in chunks {
                let b = arc.read_chunk_bytes(chunk)?;
                total_bytes += b.len();
                if let Some(&lb) = b.last() {
                    last_byte = Some(lb);
                }
                newlines += memchr::memchr_iter(b'\n', &b).count() as u64;
                for &ch in &b {
                    let ws = ch.is_ascii_whitespace();
                    if !ws && !in_word {
                        words += 1;
                    }
                    in_word = !ws;
                }
            }
            // M1: Match `wc --fast` logical line count consistently for both text & binary entries.
            let lines = match entry.line_count {
                Some(lc) => lc,
                None => {
                    if total_bytes == 0 {
                        0
                    } else if last_byte == Some(b'\n') {
                        newlines
                    } else {
                        newlines + 1
                    }
                }
            };
            Ok(WcStat {
                path: entry.path.clone(),
                lines,
                words: Some(words),
                bytes: entry.raw_size,
            })
        })
        .collect();
    stats.into_iter().collect()
}

#[derive(Debug, Clone, Default)]
pub struct GrepOptions {
    pub pattern: String,
    pub fixed_string: bool,
    pub ignore_case: bool,
    pub context: usize,
    pub before_context: Option<usize>,
    pub after_context: Option<usize>,
    pub invert_match: bool,
    pub files_with_matches: bool,
    pub max_matches: Option<usize>,
    pub globs: Vec<String>,
    pub member: Option<String>,
}

impl GrepOptions {
    pub fn effective_before_context(&self) -> usize {
        self.before_context.unwrap_or(self.context)
    }

    pub fn effective_after_context(&self) -> usize {
        self.after_context.unwrap_or(self.context)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GrepMatch {
    pub path: String,
    pub line_number: u64,
    pub text: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub before: Vec<(u64, String)>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub after: Vec<(u64, String)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GrepReport {
    pub matches: Vec<GrepMatch>,
    pub matched_files: Vec<String>,
    pub truncated: bool,
}

enum Matcher {
    Regex(regex::Regex),
    FixedExact {
        needle: Vec<u8>,
        finder: memmem::Finder<'static>,
    },
}

impl Matcher {
    fn build(pattern: &str, fixed: bool, ignore_case: bool) -> Result<Self> {
        if fixed {
            if ignore_case {
                // M11: Use regex with full Unicode case-folding on escaped literal pattern.
                let escaped = regex::escape(pattern);
                let re = RegexBuilder::new(&escaped)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| TfsError::Query(format!("invalid pattern '{pattern}': {e}")))?;
                Ok(Self::Regex(re))
            } else {
                let needle = pattern.as_bytes().to_vec();
                let finder = memmem::Finder::new(&needle).into_owned();
                Ok(Self::FixedExact { needle, finder })
            }
        } else {
            let re = RegexBuilder::new(pattern)
                .case_insensitive(ignore_case)
                .build()
                .map_err(|e| TfsError::Query(format!("invalid regex '{pattern}': {e}")))?;
            Ok(Self::Regex(re))
        }
    }

    fn is_match_bytes(&self, line: &[u8]) -> bool {
        match self {
            Self::FixedExact { finder, .. } => finder.find(line).is_some(),
            Self::Regex(re) => {
                let s = String::from_utf8_lossy(line);
                re.is_match(&s)
            }
        }
    }
}

/// Sound dictionary/type pre-filter for case-sensitive literal `grep -F` on transformed chunks.
/// Returns `Ok(false)` ONLY when it is mathematically impossible for `needle` to appear anywhere
/// in the reconstructed chunk, allowing us to skip row/line reconstruction completely.
fn chunk_may_contain_literal(arc: &Archive, chunk: &ChunkDesc, needle: &[u8]) -> Result<bool> {
    if needle.is_empty() || memchr::memchr(b'\n', needle).is_some() || memchr::memchr(b'\r', needle).is_some() {
        return Ok(true);
    }

    match chunk.transform {
        TransformKind::Tabular => {
            let Some(meta_bytes) = chunk.transform_meta.as_deref() else {
                return Ok(true);
            };
            let meta = parse_tabular_meta(meta_bytes)?;
            // If needle contains the delimiter, a match could span across two cells -> be conservative
            if memchr::memchr(meta.delimiter, needle).is_some() {
                return Ok(true);
            }
            if memmem::find(&meta.preamble, needle).is_some() {
                return Ok(true);
            }
            if let Some(ref hdr) = meta.header_row {
                if memmem::find(hdr, needle).is_some() {
                    return Ok(true);
                }
            }
            for (_, raw_row) in &meta.ragged_rows {
                if memmem::find(raw_row, needle).is_some() {
                    return Ok(true);
                }
            }
            for sref in &chunk.streams {
                let sbytes = arc.read_stream_bytes(sref)?;
                if column_may_contain_bytes(&sbytes, needle)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        TransformKind::LogTemplate => {
            // Only apply when needle contains no tokenizer delimiter or '/' (cannot span static+var boundary)
            if needle.iter().any(|&b| {
                matches!(
                    b,
                    b' ' | b'\t' | b'=' | b'[' | b']' | b'(' | b')' | b'"' | b'\'' | b',' | b';' | b'/'
                )
            }) {
                return Ok(true);
            }
            let Some(meta_bytes) = chunk.transform_meta.as_deref() else {
                return Ok(true);
            };
            let meta: LogTemplateMeta = ciborium::from_reader(meta_bytes)
                .map_err(|e| TfsError::InvalidFormat(format!("log_template meta decode: {e}")))?;
            // 1. Check static logtype spans in RAM (zero block decompression!)
            for tpl in &meta.templates {
                for span in &tpl.spans {
                    if memmem::find(span, needle).is_some() {
                        return Ok(true);
                    }
                }
            }
            // 2. Check variable streams via dictionary/type pruning
            for sref in &chunk.streams {
                if sref.role.starts_with("var:") {
                    let sbytes = arc.read_stream_bytes(sref)?;
                    if column_may_contain_bytes(&sbytes, needle)? {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        }
        _ => Ok(true),
    }
}

/// CLP-style row-level template pruning for `LogTemplate` chunks on case-sensitive literal `grep -F`.
/// When `needle` cannot appear in any variable stream, only decodes the variable columns used by
/// matching templates and materializes ONLY matching lines (skipping ~95%+ of non-matching lines!).
/// Returns `Ok(Some(matches))` when handled directly, or `Ok(None)` to fall back to full chunk scan.
fn try_grep_log_template_direct(
    arc: &Archive,
    chunk: &ChunkDesc,
    entry_path: &str,
    needle: &[u8],
    finder: &memmem::Finder<'_>,
    cap: usize,
    files_with_matches: bool,
) -> Result<Option<Vec<GrepMatch>>> {
    if cap == 0 {
        return Ok(Some(Vec::new()));
    }
    if chunk.transform != TransformKind::LogTemplate {
        return Ok(None);
    }
    if needle.is_empty()
        || needle.iter().any(|&b| {
            matches!(
                b,
                b'\n' | b'\r' | b' ' | b'\t' | b'=' | b'[' | b']' | b'(' | b')' | b'"' | b'\'' | b',' | b';' | b'/'
            )
        })
    {
        return Ok(None);
    }
    let Some(meta_bytes) = chunk.transform_meta.as_deref() else {
        return Ok(None);
    };
    let meta: LogTemplateMeta = ciborium::from_reader(meta_bytes)
        .map_err(|e| TfsError::InvalidFormat(format!("log_template meta decode: {e}")))?;

    // 1. Check static spans in RAM (zero block reads!)
    let static_hit: Vec<bool> = meta
        .templates
        .iter()
        .map(|tpl| tpl.spans.iter().any(|sp| finder.find(sp).is_some()))
        .collect();

    // 2. Check whether ANY variable stream could contain `needle`
    let mut var_stream_refs: HashMap<usize, &crate::container::StreamRef> = HashMap::new();
    for sref in &chunk.streams {
        if let Some(rest) = sref.role.strip_prefix("var:") {
            if let Ok(sid) = rest.parse::<usize>() {
                let sbytes = arc.read_stream_bytes(sref)?;
                if column_may_contain_bytes(&sbytes, needle)? {
                    // A variable column could match -> fall back to full buffer scan for simplicity & soundness
                    return Ok(None);
                }
                var_stream_refs.insert(sid, sref);
            }
        }
    }

    // No variable stream can contain `needle`!
    if !static_hit.iter().any(|&h| h) {
        return Ok(Some(Vec::new()));
    }

    // Decode ONLY `tpl_ids` and ONLY variable streams referenced by matching templates!
    let tid_ref = chunk
        .streams
        .iter()
        .find(|s| s.role == "tpl_ids")
        .ok_or_else(|| TfsError::InvalidFormat("log_template missing tpl_ids".into()))?;
    let tid_bytes = arc.read_stream_bytes(tid_ref)?;
    let mut pos = 0usize;
    let n_u64 = read_varint(&tid_bytes, &mut pos)?;
    let n = usize::try_from(n_u64)
        .map_err(|_| TfsError::InvalidFormat("tpl_ids length exceeds usize".into()))?;
    let &width = tid_bytes
        .get(pos)
        .ok_or_else(|| TfsError::InvalidFormat("truncated tpl_ids".into()))?;
    pos += 1;
    if n > tid_bytes.len().saturating_sub(pos) || n > crate::transform::col_enc::MAX_COL_ROWS {
        return Err(TfsError::InvalidFormat("truncated or oversized tpl_ids".into()));
    }
    let mut tpl_ids = Vec::new();
    tpl_ids
        .try_reserve_exact(n)
        .map_err(|_| TfsError::InvalidFormat("tpl_ids allocation failed".into()))?;
    match width {
        1 => {
            let end = pos
                .checked_add(n)
                .ok_or_else(|| TfsError::InvalidFormat("tpl_ids range overflow".into()))?;
            let sl = tid_bytes
                .get(pos..end)
                .ok_or_else(|| TfsError::InvalidFormat("truncated u8 tpl_ids".into()))?;
            for &b in sl {
                tpl_ids.push(b as u32);
            }
        }
        2 => {
            for _ in 0..n {
                let v = read_varint(&tid_bytes, &mut pos)?;
                let v32 = u32::try_from(v)
                    .map_err(|_| TfsError::InvalidFormat("tpl_id exceeds u32".into()))?;
                tpl_ids.push(v32);
            }
        }
        w => return Err(TfsError::InvalidFormat(format!("bad tpl_ids width {w}"))),
    }

    if files_with_matches {
        for &tid in &tpl_ids {
            let hit = *static_hit
                .get(tid as usize)
                .ok_or_else(|| TfsError::InvalidFormat(format!("invalid template_id {tid}")))?;
            if hit {
                return Ok(Some(vec![GrepMatch {
                    path: entry_path.to_string(),
                    line_number: chunk.line_start + 1,
                    text: String::new(),
                    before: Vec::new(),
                    after: Vec::new(),
                }]));
            }
        }
        return Ok(Some(Vec::new()));
    }

    let mut needed_sids: BTreeSet<usize> = BTreeSet::new();
    for (tid, &hit) in static_hit.iter().enumerate() {
        if hit {
            if let Some(tpl) = meta.templates.get(tid) {
                for &sid in &tpl.slot_streams {
                    needed_sids.insert(sid as usize);
                }
            }
        }
    }

    let mut decoded_vars: HashMap<usize, DecodedColumn> = HashMap::with_capacity(needed_sids.len());
    for &sid in &needed_sids {
        if let Some(sref) = var_stream_refs.get(&sid) {
            let sbytes = arc.read_stream_bytes(sref)?;
            decoded_vars.insert(sid, decode_column(&sbytes)?);
        }
    }

    if meta.num_var_streams > 1_048_576 {
        return Err(TfsError::InvalidFormat("log_template num_var_streams exceeds limit".into()));
    }
    let mut cursors = vec![0usize; meta.num_var_streams];
    let mut out = Vec::new();
    let mut line_buf = Vec::with_capacity(256);

    for (line_idx, &tid) in tpl_ids.iter().enumerate() {
        let t = tid as usize;
        let tpl = meta
            .templates
            .get(t)
            .ok_or_else(|| TfsError::InvalidFormat(format!("invalid template_id {tid}")))?;
        let is_hit = *static_hit
            .get(t)
            .ok_or_else(|| TfsError::InvalidFormat(format!("invalid template_id {tid}")))?;
        if is_hit {
            if tpl.spans.len() < tpl.slot_streams.len() {
                return Err(TfsError::InvalidFormat("log_template spans shorter than slots".into()));
            }
            line_buf.clear();
            for (slot_i, &sid_u32) in tpl.slot_streams.iter().enumerate() {
                let sid = sid_u32 as usize;
                line_buf.extend_from_slice(&tpl.spans[slot_i]);
                let cur = *cursors
                    .get(sid)
                    .ok_or_else(|| TfsError::InvalidFormat(format!("invalid var:{sid}")))?;
                if let Some(col) = decoded_vars.get(&sid) {
                    line_buf.extend_from_slice(col.get_checked(cur)?);
                }
                cursors[sid] = cur + 1;
            }
            if tpl.spans.len() > tpl.slot_streams.len() {
                line_buf.extend_from_slice(&tpl.spans[tpl.slot_streams.len()]);
            }
            out.push(GrepMatch {
                path: entry_path.to_string(),
                line_number: chunk.line_start + line_idx as u64 + 1,
                text: String::from_utf8_lossy(&line_buf).into_owned(),
                before: Vec::new(),
                after: Vec::new(),
            });
            if out.len() >= cap {
                break;
            }
        } else {
            // Advance cursors ONLY for streams shared with matching templates
            for &sid_u32 in &tpl.slot_streams {
                let sid = sid_u32 as usize;
                if needed_sids.contains(&sid) {
                    if let Some(slot) = cursors.get_mut(sid) {
                        *slot += 1;
                    }
                }
            }
        }
    }

    Ok(Some(out))
}

/// Whole-buffer jump-to-hit scan using a prebuilt SIMD `memmem::Finder`.
fn grep_bytes_fixed_fast(
    bytes: &[u8],
    finder: &memmem::Finder<'_>,
    base_line_start: u64,
    entry_path: &str,
    cap: usize,
    files_with_matches: bool,
    out: &mut Vec<GrepMatch>,
) {
    let mut scan_from = 0usize;
    let mut counted_up_to = 0usize;
    let mut current_line_no = base_line_start + 1;

    while scan_from < bytes.len() && out.len() < cap {
        let Some(rel) = finder.find(&bytes[scan_from..]) else {
            break;
        };
        let hit_pos = scan_from + rel;
        let line_start = match memchr::memrchr(b'\n', &bytes[..hit_pos]) {
            Some(nl) => nl + 1,
            None => 0,
        };
        let line_end = match memchr::memchr(b'\n', &bytes[hit_pos..]) {
            Some(nl_rel) => hit_pos + nl_rel,
            None => bytes.len(),
        };
        current_line_no +=
            memchr::memchr_iter(b'\n', &bytes[counted_up_to..line_start]).count() as u64;
        counted_up_to = line_start;

        let mut line = &bytes[line_start..line_end];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        out.push(GrepMatch {
            path: entry_path.to_string(),
            line_number: current_line_no,
            text: String::from_utf8_lossy(line).into_owned(),
            before: Vec::new(),
            after: Vec::new(),
        });
        if files_with_matches {
            return;
        }
        scan_from = if line_end < bytes.len() {
            line_end + 1
        } else {
            bytes.len()
        };
    }
}

fn grep_single_chunk(
    arc: &Archive,
    chunk: &ChunkDesc,
    entry_path: &str,
    matcher: &Matcher,
    opts: &GrepOptions,
    cap: usize,
) -> Result<Vec<GrepMatch>> {
    let before_ctx = opts.effective_before_context();
    let after_ctx = opts.effective_after_context();
    let has_context = before_ctx > 0 || after_ctx > 0;

    if !opts.invert_match {
        if let Matcher::FixedExact {
            ref needle,
            ref finder,
        } = matcher
        {
            // Fast path 1: CLP-style row-level template pruning on LogTemplate chunks (when context == 0)
            if !has_context {
                if let Some(direct) = try_grep_log_template_direct(
                    arc,
                    chunk,
                    entry_path,
                    needle,
                    finder,
                    cap,
                    opts.files_with_matches,
                )? {
                    return Ok(direct);
                }
            }
            // Fast path 2: Sound dictionary/type/alphabet chunk skip
            if !chunk_may_contain_literal(arc, chunk, needle)? {
                return Ok(Vec::new());
            }
        }
    }

    let bytes = arc.read_chunk_bytes(chunk)?;
    let mut chunk_matches = Vec::new();

    // Fast path 3: Whole-buffer jump-to-hit SIMD scan for literal FixedExact (context == 0, non-inverted)
    if !opts.invert_match {
        if let Matcher::FixedExact {
            ref needle,
            ref finder,
        } = matcher
        {
            if !has_context
                && memchr::memchr(b'\n', needle).is_none()
                && memchr::memchr(b'\r', needle).is_none()
            {
                grep_bytes_fixed_fast(
                    &bytes,
                    finder,
                    chunk.line_start,
                    entry_path,
                    cap,
                    opts.files_with_matches,
                    &mut chunk_matches,
                );
                return Ok(chunk_matches);
            }
            if finder.find(&bytes).is_none() {
                return Ok(chunk_matches);
            }
        }
    }

    if !has_context {
        let mut line_no = chunk.line_start + 1;
        let mut pos = 0usize;
        while pos < bytes.len() && chunk_matches.len() < cap {
            let end = match memchr::memchr(b'\n', &bytes[pos..]) {
                Some(rel) => pos + rel,
                None => bytes.len(),
            };
            let mut line = &bytes[pos..end];
            if line.ends_with(b"\r") {
                line = &line[..line.len() - 1];
            }
            if matcher.is_match_bytes(line) != opts.invert_match {
                chunk_matches.push(GrepMatch {
                    path: entry_path.to_string(),
                    line_number: line_no,
                    text: String::from_utf8_lossy(line).into_owned(),
                    before: Vec::new(),
                    after: Vec::new(),
                });
                if opts.files_with_matches {
                    return Ok(chunk_matches);
                }
            }
            line_no += 1;
            pos = if end < bytes.len() { end + 1 } else { bytes.len() };
        }
    } else {
        let mut lines: Vec<&[u8]> = Vec::new();
        let mut pos = 0usize;
        while pos < bytes.len() {
            let end = match memchr::memchr(b'\n', &bytes[pos..]) {
                Some(rel) => pos + rel,
                None => bytes.len(),
            };
            let mut line = &bytes[pos..end];
            if line.ends_with(b"\r") {
                line = &line[..line.len() - 1];
            }
            lines.push(line);
            pos = if end < bytes.len() { end + 1 } else { bytes.len() };
        }

        for (i, line) in lines.iter().enumerate() {
            if chunk_matches.len() >= cap {
                break;
            }
            if matcher.is_match_bytes(line) != opts.invert_match {
                let b_start = i.saturating_sub(before_ctx);
                let a_end = (i + 1 + after_ctx).min(lines.len());
                let before = (b_start..i)
                    .map(|j| {
                        (
                            chunk.line_start + j as u64 + 1,
                            String::from_utf8_lossy(lines[j]).into_owned(),
                        )
                    })
                    .collect();
                let after = ((i + 1)..a_end)
                    .map(|j| {
                        (
                            chunk.line_start + j as u64 + 1,
                            String::from_utf8_lossy(lines[j]).into_owned(),
                        )
                    })
                    .collect();
                chunk_matches.push(GrepMatch {
                    path: entry_path.to_string(),
                    line_number: chunk.line_start + i as u64 + 1,
                    text: String::from_utf8_lossy(line).into_owned(),
                    before,
                    after,
                });
                if opts.files_with_matches {
                    return Ok(chunk_matches);
                }
            }
        }
    }

    Ok(chunk_matches)
}

/// Fill in `before`/`after` context lines that cross chunk boundaries (`M3`).
fn fill_cross_chunk_context(
    arc: &Archive,
    entry_idx: usize,
    chunk: &ChunkDesc,
    before_ctx: usize,
    after_ctx: usize,
    total_lines: u64,
    matches: &mut [GrepMatch],
) -> Result<()> {
    if (before_ctx == 0 && after_ctx == 0) || matches.is_empty() {
        return Ok(());
    }
    let chunk_first_1 = chunk.line_start + 1;
    let chunk_last_1 = chunk.line_start + chunk.line_count;

    for m in matches.iter_mut() {
        if before_ctx > 0 {
            let want_before_start = m.line_number.saturating_sub(before_ctx as u64).max(1);
            if want_before_start < chunk_first_1 && chunk.line_start > 0 {
                let mut prefix =
                    slice_lines(arc, entry_idx, want_before_start, Some(chunk.line_start))?;
                prefix.extend(std::mem::take(&mut m.before));
                m.before = prefix;
            }
        }
        if after_ctx > 0 {
            let want_after_end = m.line_number.saturating_add(after_ctx as u64).min(total_lines);
            if want_after_end > chunk_last_1 {
                let suffix = slice_lines(arc, entry_idx, chunk_last_1 + 1, Some(want_after_end))?;
                m.after.extend(suffix);
            }
        }
    }
    Ok(())
}

/// Fallback whole-entry grep for entries with unaligned chunks (`entry.line_count.is_none()`).
fn grep_unaligned_bytes(
    bytes: &[u8],
    entry_path: &str,
    matcher: &Matcher,
    opts: &GrepOptions,
    cap: usize,
) -> Vec<GrepMatch> {
    let before_ctx = opts.effective_before_context();
    let after_ctx = opts.effective_after_context();
    let has_context = before_ctx > 0 || after_ctx > 0;
    let mut out = Vec::new();
    if !has_context && !opts.invert_match {
        if let Matcher::FixedExact { ref finder, .. } = matcher {
            grep_bytes_fixed_fast(
                bytes,
                finder,
                0,
                entry_path,
                cap,
                opts.files_with_matches,
                &mut out,
            );
            return out;
        }
    }
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let end = match memchr::memchr(b'\n', &bytes[pos..]) {
            Some(rel) => pos + rel,
            None => bytes.len(),
        };
        let mut s = &bytes[pos..end];
        if s.ends_with(b"\r") {
            s = &s[..s.len() - 1];
        }
        lines.push(s);
        pos = if end < bytes.len() { end + 1 } else { bytes.len() };
    }
    for (i, &line) in lines.iter().enumerate() {
        if out.len() >= cap {
            break;
        }
        if matcher.is_match_bytes(line) != opts.invert_match {
            let b_start = i.saturating_sub(before_ctx);
            let a_end = (i + 1 + after_ctx).min(lines.len());
            let before = (b_start..i)
                .map(|j| (j as u64 + 1, String::from_utf8_lossy(lines[j]).into_owned()))
                .collect();
            let after = ((i + 1)..a_end)
                .map(|j| (j as u64 + 1, String::from_utf8_lossy(lines[j]).into_owned()))
                .collect();
            out.push(GrepMatch {
                path: entry_path.to_string(),
                line_number: i as u64 + 1,
                text: String::from_utf8_lossy(line).into_owned(),
                before,
                after,
            });
            if opts.files_with_matches {
                break;
            }
        }
    }
    out
}

/// Parallel grep across matching archive members and multi-chunk files (skips binary entries).
pub fn grep_archive(arc: &Archive, opts: &GrepOptions) -> Result<GrepReport> {
    let matcher = Matcher::build(&opts.pattern, opts.fixed_string, opts.ignore_case)?;

    let target_indices: Vec<usize> = if let Some(ref m) = opts.member {
        let (idx, entry) = arc.resolve_single_entry(Some(m))?;
        // M13: Treat binary entries consistently with archive-wide grep.
        if entry.kind.is_text() {
            vec![idx]
        } else {
            Vec::new()
        }
    } else {
        find_entries(
            arc,
            &FindFilter {
                globs: opts.globs.clone(),
                ..Default::default()
            },
        )?
        .into_iter()
        .filter(|e| e.kind.is_text())
        .map(|e| e.index)
        .collect()
    };

    // M12: `--max-matches 0` returns immediately with 0 matches without scanning chunks.
    if opts.max_matches == Some(0) {
        return Ok(GrepReport {
            matches: Vec::new(),
            matched_files: Vec::new(),
            truncated: false,
        });
    }

    let global_cap = opts.max_matches.unwrap_or(usize::MAX);
    // M2: Probe up to `cap + 1` matches so we know accurately when results were truncated.
    let probe_cap = if opts.files_with_matches {
        1
    } else {
        global_cap.saturating_add(1)
    };

    let before_ctx = opts.effective_before_context();
    let after_ctx = opts.effective_after_context();
    let has_context = before_ctx > 0 || after_ctx > 0;

    let per_file: Vec<Result<(String, Vec<GrepMatch>)>> = if target_indices.len() == 1 {
        // Parallelize across chunks of a single large file!
        let idx = target_indices[0];
        let entry = &arc.entries()[idx];
        let chunks = arc.entry_chunks(idx)?;
        if entry.line_count.is_none() && chunks.len() > 1 {
            let bytes = arc.read_entry_bytes(idx)?;
            let matches = grep_unaligned_bytes(&bytes, &entry.path, &matcher, opts, probe_cap);
            vec![Ok((entry.path.clone(), matches))]
        } else {
            let total_lines = entry.line_count.unwrap_or_else(|| {
                chunks
                    .last()
                    .map(|c| c.line_start + c.line_count)
                    .unwrap_or(0)
            });
            let chunk_res: Vec<Result<Vec<GrepMatch>>> = chunks
                .par_iter()
                .map(|chunk| {
                    let mut cm = grep_single_chunk(arc, chunk, &entry.path, &matcher, opts, probe_cap)?;
                    if has_context && chunks.len() > 1 && !opts.files_with_matches {
                        fill_cross_chunk_context(
                            arc,
                            idx,
                            chunk,
                            before_ctx,
                            after_ctx,
                            total_lines,
                            &mut cm,
                        )?;
                    }
                    Ok(cm)
                })
                .collect();
            let mut combined = Vec::new();
            for r in chunk_res {
                for m in r? {
                    if combined.len() >= probe_cap {
                        break;
                    }
                    combined.push(m);
                }
                if combined.len() >= probe_cap || (opts.files_with_matches && !combined.is_empty()) {
                    break;
                }
            }
            vec![Ok((entry.path.clone(), combined))]
        }
    } else {
        target_indices
            .into_par_iter()
            .map(|idx| {
                let entry = &arc.entries()[idx];
                let chunks = arc.entry_chunks(idx)?;
                if entry.line_count.is_none() && chunks.len() > 1 {
                    let bytes = arc.read_entry_bytes(idx)?;
                    let file_matches =
                        grep_unaligned_bytes(&bytes, &entry.path, &matcher, opts, probe_cap);
                    return Ok((entry.path.clone(), file_matches));
                }
                let total_lines = entry.line_count.unwrap_or_else(|| {
                    chunks
                        .last()
                        .map(|c| c.line_start + c.line_count)
                        .unwrap_or(0)
                });
                let mut file_matches = Vec::new();
                for chunk in chunks {
                    if file_matches.len() >= probe_cap {
                        break;
                    }
                    let rem = probe_cap.saturating_sub(file_matches.len());
                    let mut cm = grep_single_chunk(arc, chunk, &entry.path, &matcher, opts, rem)?;
                    if has_context && chunks.len() > 1 && !opts.files_with_matches {
                        fill_cross_chunk_context(
                            arc,
                            idx,
                            chunk,
                            before_ctx,
                            after_ctx,
                            total_lines,
                            &mut cm,
                        )?;
                    }
                    file_matches.extend(cm);
                    if opts.files_with_matches && !file_matches.is_empty() {
                        break;
                    }
                }
                Ok((entry.path.clone(), file_matches))
            })
            .collect()
    };

    let mut matches = Vec::new();
    let mut matched_files = Vec::new();
    let mut truncated = false;

    for res in per_file {
        let (path, fm) = res?;
        if fm.is_empty() {
            continue;
        }
        if opts.files_with_matches {
            // M12: Respect `--max-matches` in `-l` mode as well and report truncation accurately.
            if matched_files.len() >= global_cap {
                truncated = true;
                break;
            }
            matched_files.push(path);
            continue;
        }
        let mut added_from_file = false;
        for m in fm {
            if matches.len() >= global_cap {
                truncated = true;
                break;
            }
            matches.push(m);
            added_from_file = true;
        }
        if added_from_file {
            matched_files.push(path);
        }
        if truncated {
            break;
        }
    }

    Ok(GrepReport {
        matches,
        matched_files,
        truncated,
    })
}
