use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::codec::{max_allowed_jobs, CodecRegistry, CodecResourceLimits};
use crate::container::format::*;
use crate::error::{Result, TfsError};

const DEFAULT_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_FOOTER_COMP_BYTES: u64 = 128 * 1024 * 1024;
const MAX_FOOTER_RAW_BYTES: usize = 256 * 1024 * 1024;
const MAX_DICT_BYTES: u32 = 32 * 1024 * 1024;
const MAX_BLOCK_COMP_BYTES: u64 = 256 * 1024 * 1024;
const MAX_BLOCK_RAW_BYTES: u64 = 256 * 1024 * 1024;

struct BlockCache {
    max_bytes: usize,
    cur_bytes: usize,
    order: VecDeque<u32>,
    map: HashMap<u32, Arc<Vec<u8>>>,
}

impl BlockCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            cur_bytes: 0,
            order: VecDeque::new(),
            map: HashMap::new(),
        }
    }

    fn get(&self, block_id: u32) -> Option<Arc<Vec<u8>>> {
        self.map.get(&block_id).cloned()
    }

    fn set_max_bytes(&mut self, max_bytes: usize) {
        self.max_bytes = max_bytes;
        while self.cur_bytes > self.max_bytes {
            if let Some(oldest) = self.order.pop_front() {
                if let Some(removed) = self.map.remove(&oldest) {
                    self.cur_bytes = self.cur_bytes.saturating_sub(removed.len());
                }
            } else {
                break;
            }
        }
    }

    fn insert(&mut self, block_id: u32, data: Arc<Vec<u8>>) {
        if self.map.contains_key(&block_id) {
            return;
        }
        let sz = data.len();
        if sz > self.max_bytes {
            return;
        }
        while self.cur_bytes + sz > self.max_bytes {
            if let Some(oldest) = self.order.pop_front() {
                if let Some(removed) = self.map.remove(&oldest) {
                    self.cur_bytes = self.cur_bytes.saturating_sub(removed.len());
                }
            } else {
                break;
            }
        }
        self.cur_bytes += sz;
        self.order.push_back(block_id);
        self.map.insert(block_id, data);
    }
}

/// Read-only handle to a `.tfs` v1 archive with O(1) catalog load and bounded block cache.
pub struct Archive {
    path: PathBuf,
    #[cfg(unix)]
    file: File,
    #[cfg(not(unix))]
    file: Mutex<File>,
    archive_size: u64,
    catalog: Catalog,
    integrity: CatalogIntegrity,
    path_index: HashMap<String, usize>,
    registry: Arc<CodecRegistry>,
    dicts_cache: RwLock<HashMap<u32, Arc<Vec<u8>>>>,
    block_cache: Mutex<BlockCache>,
}

impl Archive {
    pub fn open(path: impl AsRef<Path>, registry: Arc<CodecRegistry>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut f = File::open(&path).map_err(|e| {
            TfsError::Io(std::io::Error::new(
                e.kind(),
                format!("{}: {e}", path.display()),
            ))
        })?;
        let archive_size = f.metadata()?.len();
        if archive_size < (HEADER_LEN + TRAILER_LEN) as u64 {
            return Err(TfsError::InvalidFormat(format!(
                "'{}': file too small to be a .tfs archive ({archive_size} B)",
                path.display()
            )));
        }

        let mut hbuf = [0u8; HEADER_LEN];
        f.read_exact(&mut hbuf)?;
        let _header = ArchiveHeader::from_bytes(&hbuf)?;

        f.seek(SeekFrom::End(-(TRAILER_LEN as i64)))?;
        let mut tbuf = [0u8; TRAILER_LEN];
        f.read_exact(&mut tbuf)?;
        let trailer = ArchiveTrailer::from_bytes(&tbuf)?;

        let footer_end = trailer
            .footer_offset
            .checked_add(trailer.footer_comp_len)
            .and_then(|v| v.checked_add(TRAILER_LEN as u64))
            .ok_or_else(|| TfsError::InvalidFormat("footer range arithmetic overflow".into()))?;
        if trailer.footer_offset < HEADER_LEN as u64
            || footer_end > archive_size
            || trailer.footer_comp_len > MAX_FOOTER_COMP_BYTES
            || (trailer.footer_raw_len as usize) > MAX_FOOTER_RAW_BYTES
        {
            return Err(TfsError::InvalidFormat(
                "footer range exceeds archive size or safety limits".into(),
            ));
        }

        let footer_comp_len = usize::try_from(trailer.footer_comp_len)
            .map_err(|_| TfsError::InvalidFormat("footer_comp_len exceeds usize".into()))?;
        f.seek(SeekFrom::Start(trailer.footer_offset))?;
        let mut fbytes = Vec::new();
        fbytes
            .try_reserve_exact(footer_comp_len)
            .map_err(|_| TfsError::InvalidFormat("footer buffer allocation failed".into()))?;
        fbytes.resize(footer_comp_len, 0);
        f.read_exact(&mut fbytes)?;

        let crc = crc32fast::hash(&fbytes);
        if crc != trailer.footer_crc32 {
            return Err(TfsError::Integrity(format!(
                "footer CRC32 mismatch (expected {:#x}, got {:#x})",
                trailer.footer_crc32, crc
            )));
        }

        let (catalog, integrity) = if trailer.footer_codec_tag == FOOTER_CODEC_STORE
            && fbytes.starts_with(&TFSC_MAGIC)
        {
            if fbytes.len() != trailer.footer_raw_len as usize {
                return Err(TfsError::Integrity(format!(
                    "footer raw_len mismatch (expected {}, got {})",
                    trailer.footer_raw_len,
                    fbytes.len()
                )));
            }
            crate::container::tfsc::decode_footer_envelope(
                &fbytes,
                &registry,
                MAX_FOOTER_RAW_BYTES,
            )?
        } else {
            let footer_codec_id = footer_codec_id_from_tag(trailer.footer_codec_tag)?;
            let footer_codec = registry.get(footer_codec_id)?;
            let cbor_raw = footer_codec.decompress(&fbytes, trailer.footer_raw_len as usize)?;
            if cbor_raw.len() != trailer.footer_raw_len as usize {
                return Err(TfsError::Integrity(format!(
                    "footer raw_len mismatch (expected {}, got {})",
                    trailer.footer_raw_len,
                    cbor_raw.len()
                )));
            }
            let catalog: Catalog = ciborium::from_reader(cbor_raw.as_slice()).map_err(|e| {
                TfsError::InvalidFormat(format!("catalog CBOR decode failed: {e}"))
            })?;
            let integrity = CatalogIntegrity::file_default(catalog.entries.len());
            (catalog, integrity)
        };

        if catalog.format_version != FORMAT_VERSION {
            return Err(TfsError::InvalidFormat(format!(
                "unsupported catalog format_version {} (expected {FORMAT_VERSION})",
                catalog.format_version
            )));
        }

        for (idx, blk) in catalog.blocks.iter().enumerate() {
            if blk.block_id as usize != idx {
                return Err(TfsError::InvalidFormat(format!(
                    "block_id mismatch at index {idx}: got {}",
                    blk.block_id
                )));
            }
        }

        let mut path_index = HashMap::with_capacity(catalog.entries.len());
        for (i, e) in catalog.entries.iter().enumerate() {
            if path_index.insert(e.path.clone(), i).is_some() {
                return Err(TfsError::InvalidFormat(format!(
                    "duplicate entry path in catalog: {}",
                    e.path
                )));
            }
            if let Some(target) = e.dedup_of {
                let tidx = target as usize;
                if tidx == i || tidx >= catalog.entries.len() {
                    return Err(TfsError::InvalidFormat(format!(
                        "invalid dedup_of target {target} for entry {i} ('{}')",
                        e.path
                    )));
                }
                if catalog.entries[tidx].dedup_of.is_some() {
                    return Err(TfsError::InvalidFormat(format!(
                        "chained dedup_of target {target} for entry {i} ('{}')",
                        e.path
                    )));
                }
            }
        }

        Ok(Self {
            path,
            #[cfg(unix)]
            file: f,
            #[cfg(not(unix))]
            file: Mutex::new(f),
            archive_size,
            catalog,
            integrity,
            path_index,
            registry,
            dicts_cache: RwLock::new(HashMap::new()),
            block_cache: Mutex::new(BlockCache::new(DEFAULT_CACHE_MAX_BYTES)),
        })
    }

    #[cfg(unix)]
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        use std::os::unix::fs::FileExt;
        self.file.read_exact_at(buf, offset)?;
        Ok(())
    }

    #[cfg(not(unix))]
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let mut f = self.file.lock().unwrap();
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(buf)?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn archive_size(&self) -> u64 {
        self.archive_size
    }

    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    pub fn integrity_mode(&self) -> IntegrityMode {
        self.integrity.mode
    }

    pub fn entry_has_sha256(&self, idx: usize) -> bool {
        !self
            .integrity
            .entry_sha256_omitted
            .get(idx)
            .copied()
            .unwrap_or(false)
    }

    pub fn block_sha256(&self, block_id: u32) -> Option<&[u8; 32]> {
        self.integrity.block_sha256.get(&block_id)
    }

    pub fn registry(&self) -> &Arc<CodecRegistry> {
        &self.registry
    }

    /// Update the maximum in-memory decompressed block cache capacity (evicting oldest blocks if needed)
    /// and return the previous capacity.
    pub fn set_block_cache_max_bytes(&self, max_bytes: usize) -> usize {
        let mut cache = self.block_cache.lock().unwrap();
        let prev = cache.max_bytes;
        cache.set_max_bytes(max_bytes);
        prev
    }

    pub fn entries(&self) -> &[EntryDesc] {
        &self.catalog.entries
    }

    pub fn find_entry(&self, member: &str) -> Option<(usize, &EntryDesc)> {
        let normalized = member.trim_start_matches("./");
        let &idx = self.path_index.get(normalized)?;
        Some((idx, &self.catalog.entries[idx]))
    }

    /// Resolve an optional member path: if `None` and the archive has exactly 1 entry, select it.
    pub fn resolve_single_entry(&self, member: Option<&str>) -> Result<(usize, &EntryDesc)> {
        let arc_name = self.path.display();
        match member {
            Some(m) => {
                if let Some(found) = self.find_entry(m) {
                    return Ok(found);
                }
                let norm = m.trim_start_matches("./");
                let needle_low = norm.to_ascii_lowercase();
                let mut suggestions: Vec<&str> = Vec::new();
                // Prefer exact basename matches first
                for e in &self.catalog.entries {
                    let base = e.path.rsplit('/').next().unwrap_or(&e.path);
                    if base.eq_ignore_ascii_case(norm) && suggestions.len() < 3 {
                        suggestions.push(e.path.as_str());
                    }
                }
                if suggestions.is_empty() {
                    for e in &self.catalog.entries {
                        if e.path.to_ascii_lowercase().contains(&needle_low)
                            && suggestions.len() < 3
                        {
                            suggestions.push(e.path.as_str());
                        }
                    }
                }
                if !suggestions.is_empty() {
                    Err(TfsError::NotFound(format!(
                        "'{m}' in '{arc_name}' (did you mean: {}?)",
                        suggestions.join(", ")
                    )))
                } else if self.catalog.entries.len() <= 3 && !self.catalog.entries.is_empty() {
                    let avail: Vec<&str> = self
                        .catalog
                        .entries
                        .iter()
                        .map(|e| e.path.as_str())
                        .collect();
                    Err(TfsError::NotFound(format!(
                        "'{m}' in '{arc_name}' (available: {})",
                        avail.join(", ")
                    )))
                } else {
                    Err(TfsError::NotFound(format!(
                        "'{m}' in '{arc_name}' (archive has {} entries)",
                        self.catalog.entries.len()
                    )))
                }
            }
            None => match self.catalog.entries.len() {
                0 => Err(TfsError::NotFound(format!("archive '{arc_name}' is empty"))),
                1 => Ok((0, &self.catalog.entries[0])),
                n => {
                    let sample: Vec<&str> = self
                        .catalog
                        .entries
                        .iter()
                        .take(3)
                        .map(|e| e.path.as_str())
                        .collect();
                    let suffix = if n > 3 { ", ..." } else { "" };
                    Err(TfsError::InvalidFormat(format!(
                        "archive '{arc_name}' contains {n} entries (e.g. {}{suffix}); specify a member with `{arc_name}:<path>`",
                        sample.join(", ")
                    )))
                }
            },
        }
    }

    /// Return the chunk list for `entry_idx`, transparently following `dedup_of`.
    pub fn entry_chunks(&self, entry_idx: usize) -> Result<&[ChunkDesc]> {
        let entry = self
            .catalog
            .entries
            .get(entry_idx)
            .ok_or_else(|| TfsError::NotFound(format!("entry index {entry_idx}")))?;
        let target_idx = entry.dedup_of.map(|i| i as usize).unwrap_or(entry_idx);
        let target = self
            .catalog
            .entries
            .get(target_idx)
            .ok_or_else(|| TfsError::InvalidFormat(format!("dedup_of out of range: {target_idx}")))?;
        Ok(&target.chunks)
    }

    fn load_dict(&self, dict_id: u32) -> Result<Arc<Vec<u8>>> {
        if let Some(d) = self.dicts_cache.read().unwrap().get(&dict_id).cloned() {
            return Ok(d);
        }
        let desc = self
            .catalog
            .dicts
            .iter()
            .find(|d| d.dict_id == dict_id)
            .ok_or_else(|| TfsError::InvalidFormat(format!("missing dict_id {dict_id}")))?;
        let dict_end = desc
            .offset
            .checked_add(desc.len as u64)
            .ok_or_else(|| TfsError::InvalidFormat("dict range overflow".into()))?;
        if desc.offset < HEADER_LEN as u64 || dict_end > self.archive_size || desc.len > MAX_DICT_BYTES {
            return Err(TfsError::InvalidFormat(format!(
                "dict {dict_id} range exceeds archive bounds or safety limit"
            )));
        }
        let mut buf = Vec::new();
        buf.try_reserve_exact(desc.len as usize)
            .map_err(|_| TfsError::InvalidFormat("dict allocation failed".into()))?;
        buf.resize(desc.len as usize, 0);
        self.read_exact_at(desc.offset, &mut buf)?;
        let crc = crc32fast::hash(&buf);
        if crc != desc.crc32 {
            return Err(TfsError::Integrity(format!(
                "dict {dict_id} CRC32 mismatch (expected {:#x}, got {:#x})",
                desc.crc32, crc
            )));
        }
        let arc = Arc::new(buf);
        self.dicts_cache.write().unwrap().insert(dict_id, Arc::clone(&arc));
        Ok(arc)
    }

    /// Read and decompress physical block `block_id` (using cache + CRC32 verification).
    pub fn read_block(&self, block_id: u32) -> Result<Arc<Vec<u8>>> {
        self.read_block_with_limits(block_id, CodecResourceLimits::default())
    }

    /// Read and decompress physical block `block_id` while applying optional codec memory limits.
    pub fn read_block_with_limits(
        &self,
        block_id: u32,
        limits: CodecResourceLimits,
    ) -> Result<Arc<Vec<u8>>> {
        if let Some(hit) = self.block_cache.lock().unwrap().get(block_id) {
            return Ok(hit);
        }

        let desc = self
            .catalog
            .blocks
            .get(block_id as usize)
            .ok_or_else(|| TfsError::InvalidFormat(format!("missing block_id {block_id}")))?;

        let blk_end = desc
            .offset
            .checked_add(desc.comp_len)
            .ok_or_else(|| TfsError::InvalidFormat("block range overflow".into()))?;
        if desc.offset < HEADER_LEN as u64
            || blk_end > self.archive_size
            || desc.comp_len > MAX_BLOCK_COMP_BYTES
            || desc.raw_len > MAX_BLOCK_RAW_BYTES
        {
            return Err(TfsError::InvalidFormat(format!(
                "block {block_id} exceeds archive bounds or safety limits"
            )));
        }

        let comp_len = usize::try_from(desc.comp_len)
            .map_err(|_| TfsError::InvalidFormat("block comp_len exceeds usize".into()))?;
        let raw_len = usize::try_from(desc.raw_len)
            .map_err(|_| TfsError::InvalidFormat("block raw_len exceeds usize".into()))?;

        let mut comp = Vec::new();
        comp.try_reserve_exact(comp_len)
            .map_err(|_| TfsError::InvalidFormat("block buffer allocation failed".into()))?;
        comp.resize(comp_len, 0);
        self.read_exact_at(desc.offset, &mut comp)?;

        let crc = crc32fast::hash(&comp);
        if crc != desc.crc32 {
            return Err(TfsError::Integrity(format!(
                "block {block_id} CRC32 mismatch (expected {:#x}, got {:#x})",
                desc.crc32, crc
            )));
        }

        let codec = self.registry.get(&desc.codec_id)?;
        let raw = match desc.dict_id {
            Some(did) => {
                let dict = self.load_dict(did)?;
                codec.decompress_with_dict_and_limits(&comp, &dict, raw_len, limits)?
            }
            None => codec.decompress_with_limits(&comp, raw_len, limits)?,
        };

        if raw.len() as u64 != desc.raw_len {
            return Err(TfsError::Integrity(format!(
                "block {block_id} raw_len mismatch (expected {}, got {})",
                desc.raw_len,
                raw.len()
            )));
        }

        if let Some(expected_sha) = self.integrity.block_sha256.get(&block_id) {
            let mut hasher = Sha256::new();
            hasher.update(&raw);
            let got: [u8; 32] = hasher.finalize().into();
            if &got != expected_sha {
                return Err(TfsError::Integrity(format!(
                    "block {block_id} SHA-256 mismatch (expected {}, got {})",
                    sha256_hex(expected_sha),
                    sha256_hex(&got)
                )));
            }
        }

        let arc = Arc::new(raw);
        self.block_cache.lock().unwrap().insert(block_id, Arc::clone(&arc));
        Ok(arc)
    }

    /// Read a single named stream slice from a chunk without decoding other streams (column pruning!).
    pub fn read_stream_bytes(&self, sref: &StreamRef) -> Result<Vec<u8>> {
        self.read_stream_bytes_with_limits(sref, CodecResourceLimits::default())
    }

    /// Read a single named stream slice while applying optional codec memory limits.
    pub fn read_stream_bytes_with_limits(
        &self,
        sref: &StreamRef,
        limits: CodecResourceLimits,
    ) -> Result<Vec<u8>> {
        let blk = self.read_block_with_limits(sref.block_id, limits)?;
        let start = usize::try_from(sref.offset_in_block)
            .map_err(|_| TfsError::InvalidFormat("stream offset exceeds usize".into()))?;
        let len = usize::try_from(sref.len)
            .map_err(|_| TfsError::InvalidFormat("stream len exceeds usize".into()))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| TfsError::InvalidFormat("stream slice range overflow".into()))?;
        let slice = blk
            .get(start..end)
            .ok_or_else(|| TfsError::InvalidFormat("stream slice out of block bounds".into()))?;
        Ok(slice.to_vec())
    }

    /// Reconstruct the raw uncompressed bytes of a single chunk.
    pub fn read_chunk_bytes(&self, chunk: &ChunkDesc) -> Result<Vec<u8>> {
        self.read_chunk_bytes_with_limits(chunk, CodecResourceLimits::default())
    }

    /// Reconstruct the raw uncompressed bytes of a single chunk while applying optional codec memory limits.
    pub fn read_chunk_bytes_with_limits(
        &self,
        chunk: &ChunkDesc,
        limits: CodecResourceLimits,
    ) -> Result<Vec<u8>> {
        if chunk.transform == TransformKind::Raw {
            let sref = chunk
                .streams
                .first()
                .ok_or_else(|| TfsError::InvalidFormat("raw chunk has no stream".into()))?;
            return self.read_stream_bytes_with_limits(sref, limits);
        }

        let mut loaded: Vec<(String, Vec<u8>)> = Vec::with_capacity(chunk.streams.len());
        for sref in &chunk.streams {
            loaded.push((
                sref.role.clone(),
                self.read_stream_bytes_with_limits(sref, limits)?,
            ));
        }
        let refs: Vec<(&str, &[u8])> = loaded
            .iter()
            .map(|(r, b)| (r.as_str(), b.as_slice()))
            .collect();
        let max_out = (chunk.raw_len as usize)
            .saturating_mul(2)
            .saturating_add(64 * 1024)
            .min(MAX_BLOCK_RAW_BYTES as usize);
        crate::transform::decode_transform_bounded(
            chunk.transform,
            chunk.transform_meta.as_deref(),
            &refs,
            max_out,
        )
    }

    /// Reconstruct the full raw uncompressed bytes of an entry.
    pub fn read_entry_bytes(&self, entry_idx: usize) -> Result<Vec<u8>> {
        let entry = self
            .catalog
            .entries
            .get(entry_idx)
            .ok_or_else(|| TfsError::NotFound(format!("entry index {entry_idx}")))?;
        let chunks = self.entry_chunks(entry_idx)?;
        let cap = usize::try_from(entry.raw_size)
            .unwrap_or(0)
            .min(16 * 1024 * 1024);
        let mut out = Vec::with_capacity(cap);
        for chunk in chunks {
            let bytes = self.read_chunk_bytes(chunk)?;
            out.extend_from_slice(&bytes);
        }
        Ok(out)
    }

    /// Find all archive entry paths (including `dedup_of` aliases) that depend on `block_id`.
    pub fn entries_affected_by_block(&self, block_id: u32) -> Vec<String> {
        let mut primary_hit = std::collections::HashSet::<usize>::new();
        for (idx, entry) in self.catalog.entries.iter().enumerate() {
            if entry.dedup_of.is_none()
                && entry
                    .chunks
                    .iter()
                    .any(|c| c.streams.iter().any(|s| s.block_id == block_id))
            {
                primary_hit.insert(idx);
            }
        }
        let mut out = Vec::new();
        for (idx, entry) in self.catalog.entries.iter().enumerate() {
            let hit = match entry.dedup_of {
                Some(t) => primary_hit.contains(&(t as usize)),
                None => primary_hit.contains(&idx),
            };
            if hit {
                out.push(entry.path.clone());
            }
        }
        out
    }

    /// Find all archive entry paths that depend on `dict_id`.
    pub fn entries_affected_by_dict(&self, dict_id: u32) -> Vec<String> {
        let mut bad_blocks = std::collections::HashSet::<u32>::new();
        for blk in &self.catalog.blocks {
            if blk.dict_id == Some(dict_id) {
                bad_blocks.insert(blk.block_id);
            }
        }
        let mut primary_hit = std::collections::HashSet::<usize>::new();
        for (idx, entry) in self.catalog.entries.iter().enumerate() {
            if entry.dedup_of.is_none()
                && entry
                    .chunks
                    .iter()
                    .any(|c| c.streams.iter().any(|s| bad_blocks.contains(&s.block_id)))
            {
                primary_hit.insert(idx);
            }
        }
        let mut out = Vec::new();
        for (idx, entry) in self.catalog.entries.iter().enumerate() {
            let hit = match entry.dedup_of {
                Some(t) => primary_hit.contains(&(t as usize)),
                None => primary_hit.contains(&idx),
            };
            if hit {
                out.push(entry.path.clone());
            }
        }
        out
    }

    /// Verify every dictionary CRC32, every block CRC32, and every entry's SHA-256 digest,
    /// collecting detailed diagnostic issues (block/dict IDs, archive byte offsets, and affected entry paths).
    pub fn verify_detailed(&self) -> VerifyReport {
        self.verify_detailed_with_options(None, CodecResourceLimits::default())
    }

    /// Verify archive integrity with bounded worker threads, streaming chunk SHA-256 hashing,
    /// and optional per-codec memory limits.
    pub fn verify_detailed_with_options(
        &self,
        jobs: Option<usize>,
        limits: CodecResourceLimits,
    ) -> VerifyReport {
        let mut issues: Vec<VerifyIssue> = Vec::new();
        let mut bad_blocks = std::collections::HashSet::<u32>::new();

        // 0. Explicitly verify all dictionaries (even if unreferenced by blocks)
        for dict in &self.catalog.dicts {
            if let Err(e) = self.load_dict(dict.dict_id) {
                let affected = self.entries_affected_by_dict(dict.dict_id);
                for blk in &self.catalog.blocks {
                    if blk.dict_id == Some(dict.dict_id) {
                        bad_blocks.insert(blk.block_id);
                    }
                }
                let msg = match e {
                    TfsError::Integrity(m) => m,
                    other => other.to_string(),
                };
                issues.push(VerifyIssue {
                    kind: "dict".to_string(),
                    id: Some(dict.dict_id),
                    offset: Some(dict.offset),
                    len: Some(dict.len as u64),
                    message: msg,
                    affected_entries: affected,
                });
            }
        }

        let verify_pool: Option<rayon::ThreadPool> = jobs.and_then(|n| {
            let max_work = self.catalog.blocks.len().max(self.catalog.entries.len());
            let threads = n.clamp(1, max_allowed_jobs()).min(max_work.max(1));
            if threads <= 1 {
                None
            } else {
                rayon::ThreadPoolBuilder::new().num_threads(threads).build().ok()
            }
        });
        let force_seq = jobs == Some(1);

        // 1. Verify all physical blocks can be read, pass CRC32, and decompress cleanly
        let bad_blocks_ref = &bad_blocks;
        let check_block = |bid: u32| -> Option<(u32, VerifyIssue)> {
            if bad_blocks_ref.contains(&bid) {
                return None;
            }
            match self.read_block_with_limits(bid, limits) {
                Ok(_) => None,
                Err(e) => {
                    let desc = &self.catalog.blocks[bid as usize];
                    let msg = match e {
                        TfsError::Integrity(m) => m,
                        other => other.to_string(),
                    };
                    Some((
                        bid,
                        VerifyIssue {
                            kind: "block".to_string(),
                            id: Some(bid),
                            offset: Some(desc.offset),
                            len: Some(desc.comp_len),
                            message: msg,
                            affected_entries: self.entries_affected_by_block(bid),
                        },
                    ))
                }
            }
        };
        let block_checks: Vec<Option<(u32, VerifyIssue)>> = if force_seq {
            (0..self.catalog.blocks.len() as u32)
                .map(check_block)
                .collect()
        } else if let Some(ref pool) = verify_pool {
            pool.install(|| {
                (0..self.catalog.blocks.len() as u32)
                    .into_par_iter()
                    .map(check_block)
                    .collect()
            })
        } else {
            (0..self.catalog.blocks.len() as u32)
                .into_par_iter()
                .map(check_block)
                .collect()
        };
        for item in block_checks.into_iter().flatten() {
            bad_blocks.insert(item.0);
            issues.push(item.1);
        }

        // 2. Verify SHA-256 of every strict entry (streaming chunk-by-chunk!) and integrity of dedup_of pointers
        let check_entry = |idx: usize| -> Option<VerifyIssue> {
            let entry = &self.catalog.entries[idx];
            if let Some(target_u32) = entry.dedup_of {
                let tidx = target_u32 as usize;
                if tidx == idx {
                    return Some(VerifyIssue {
                        kind: "entry".to_string(),
                        id: Some(idx as u32),
                        offset: None,
                        len: Some(entry.raw_size),
                        message: format!("{}: self-referential dedup_of", entry.path),
                        affected_entries: vec![entry.path.clone()],
                    });
                }
                let Some(target) = self.catalog.entries.get(tidx) else {
                    return Some(VerifyIssue {
                        kind: "entry".to_string(),
                        id: Some(idx as u32),
                        offset: None,
                        len: Some(entry.raw_size),
                        message: format!("{}: dedup_of target {tidx} out of range", entry.path),
                        affected_entries: vec![entry.path.clone()],
                    });
                };
                if target.dedup_of.is_some() {
                    return Some(VerifyIssue {
                        kind: "entry".to_string(),
                        id: Some(idx as u32),
                        offset: None,
                        len: Some(entry.raw_size),
                        message: format!("{}: chained dedup_of target {tidx}", entry.path),
                        affected_entries: vec![entry.path.clone()],
                    });
                }
                let sha_mismatch = if self.entry_has_sha256(idx) != self.entry_has_sha256(tidx) {
                    true
                } else if self.entry_has_sha256(idx) {
                    entry.sha256 != target.sha256
                } else {
                    false
                };
                if entry.roundtrip_mode == RoundtripMode::Strict
                    && (entry.raw_size != target.raw_size || sha_mismatch)
                {
                    return Some(VerifyIssue {
                        kind: "entry".to_string(),
                        id: Some(idx as u32),
                        offset: None,
                        len: Some(entry.raw_size),
                        message: format!(
                            "{}: dedup_of metadata mismatch against '{}'",
                            entry.path, target.path
                        ),
                        affected_entries: vec![entry.path.clone()],
                    });
                }
                // Only skip re-hashing when the target itself was verified with Strict fidelity
                // (or this alias is Semantic and doesn't require strict SHA-256 verification).
                if entry.roundtrip_mode != RoundtripMode::Strict
                    || target.roundtrip_mode == RoundtripMode::Strict
                {
                    return None;
                }
            }

            let chunks = match self.entry_chunks(idx) {
                Ok(c) => c,
                Err(e) => {
                    return Some(VerifyIssue {
                        kind: "entry".to_string(),
                        id: Some(idx as u32),
                        offset: None,
                        len: Some(entry.raw_size),
                        message: format!("{}: {e}", entry.path),
                        affected_entries: vec![entry.path.clone()],
                    });
                }
            };

            // Skip entries whose backing block already failed above (already listed in affected_entries)
            if chunks
                .iter()
                .any(|c| c.streams.iter().any(|s| bad_blocks.contains(&s.block_id)))
            {
                return None;
            }

            if !self.entry_has_sha256(idx) {
                let ok_slice = if let [c] = chunks {
                    if c.transform == TransformKind::Raw {
                        if let [sref] = c.streams.as_slice() {
                            self.integrity.block_sha256.contains_key(&sref.block_id)
                                && sref.len == entry.raw_size
                                && self
                                    .catalog
                                    .blocks
                                    .get(sref.block_id as usize)
                                    .is_some_and(|b| {
                                        sref.offset_in_block
                                            .checked_add(sref.len)
                                            .is_some_and(|end| end <= b.raw_len)
                                    })
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !ok_slice {
                    return Some(VerifyIssue {
                        kind: "entry".to_string(),
                        id: Some(idx as u32),
                        offset: None,
                        len: Some(entry.raw_size),
                        message: format!(
                            "{}: omitted per-file SHA-256 without valid block-level SHA-256 slice coverage",
                            entry.path
                        ),
                        affected_entries: vec![entry.path.clone()],
                    });
                }
                return None;
            }

            let mut hasher = Sha256::new();
            let mut total_bytes = 0u64;
            for chunk in chunks {
                match self.read_chunk_bytes_with_limits(chunk, limits) {
                    Ok(bytes) => {
                        total_bytes += bytes.len() as u64;
                        if entry.roundtrip_mode == RoundtripMode::Strict {
                            hasher.update(&bytes);
                        }
                    }
                    Err(e) => {
                        return Some(VerifyIssue {
                            kind: "entry".to_string(),
                            id: Some(idx as u32),
                            offset: None,
                            len: Some(entry.raw_size),
                            message: format!("{}: {e}", entry.path),
                            affected_entries: vec![entry.path.clone()],
                        });
                    }
                }
            }

            if entry.roundtrip_mode == RoundtripMode::Strict {
                if total_bytes != entry.raw_size {
                    return Some(VerifyIssue {
                        kind: "entry".to_string(),
                        id: Some(idx as u32),
                        offset: None,
                        len: Some(entry.raw_size),
                        message: format!(
                            "{}: size mismatch (expected {}, got {})",
                            entry.path, entry.raw_size, total_bytes
                        ),
                        affected_entries: vec![entry.path.clone()],
                    });
                }
                let got: [u8; 32] = hasher.finalize().into();
                if got != entry.sha256 {
                    return Some(VerifyIssue {
                        kind: "entry".to_string(),
                        id: Some(idx as u32),
                        offset: None,
                        len: Some(entry.raw_size),
                        message: format!(
                            "{}: SHA-256 mismatch (expected {}, got {})",
                            entry.path,
                            sha256_hex(&entry.sha256),
                            sha256_hex(&got)
                        ),
                        affected_entries: vec![entry.path.clone()],
                    });
                }
            }
            None
        };

        let entry_checks: Vec<Option<VerifyIssue>> = if force_seq {
            (0..self.catalog.entries.len()).map(check_entry).collect()
        } else if let Some(ref pool) = verify_pool {
            pool.install(|| {
                (0..self.catalog.entries.len())
                    .into_par_iter()
                    .map(check_entry)
                    .collect()
            })
        } else {
            (0..self.catalog.entries.len())
                .into_par_iter()
                .map(check_entry)
                .collect()
        };
        for issue in entry_checks.into_iter().flatten() {
            issues.push(issue);
        }

        let ok = issues.is_empty();
        VerifyReport {
            entries_checked: self.catalog.entries.len(),
            blocks_checked: self.catalog.blocks.len(),
            dicts_checked: self.catalog.dicts.len(),
            ok,
            issues,
        }
    }

    /// Verify archive integrity with optional `jobs` and `mem_budget_bytes` (restoring the archive's
    /// block cache capacity afterwards).
    pub fn verify_detailed_with_budget(
        &self,
        jobs: Option<usize>,
        mem_budget_bytes: Option<u64>,
    ) -> Result<VerifyReport> {
        crate::codec::validate_jobs(jobs)?;
        if let Some(budget) = mem_budget_bytes {
            if budget < crate::codec::MIN_MEM_BUDGET_BYTES {
                return Err(TfsError::InvalidFormat(format!(
                    "mem_budget ({budget} B) is too small; minimum is 1 MiB ({} B)",
                    crate::codec::MIN_MEM_BUDGET_BYTES
                )));
            }
        }
        let Some(budget) = mem_budget_bytes else {
            return Ok(self.verify_detailed_with_options(jobs, CodecResourceLimits::default()));
        };

        let avail_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let req_jobs = jobs.unwrap_or(avail_cores).max(1);
        let reserve = (budget / 5).min(8 * 1024 * 1024);
        let usable = budget
            .saturating_sub(reserve)
            .max(crate::codec::MIN_MEM_BUDGET_BYTES);
        let cache_cap = if budget < 8 * 1024 * 1024 {
            0usize
        } else {
            usize::try_from(usable / 4)
                .unwrap_or(64 * 1024 * 1024)
                .min(64 * 1024 * 1024)
        };
        let worker_budget = usable
            .saturating_sub(cache_cap as u64)
            .max(crate::codec::MIN_MEM_BUDGET_BYTES);
        let max_blk_raw = self
            .catalog
            .blocks
            .iter()
            .map(|b| b.raw_len)
            .max()
            .unwrap_or(256 * 1024)
            .clamp(64 * 1024, 16 * 1024 * 1024);
        let per_worker_min = max_blk_raw.saturating_mul(2).saturating_add(4 * 1024 * 1024);
        let max_workers = (worker_budget / per_worker_min.max(1)).max(1) as usize;
        let effective_jobs = req_jobs.min(max_workers).max(1);
        let per_worker_limit = (worker_budget / effective_jobs as u64).max(256 * 1024);

        let prev_cache = self.set_block_cache_max_bytes(cache_cap);
        let rep = self.verify_detailed_with_options(
            Some(effective_jobs),
            CodecResourceLimits {
                max_mem_bytes: Some(per_worker_limit),
            },
        );
        let _ = self.set_block_cache_max_bytes(prev_cache);
        Ok(rep)
    }

    /// Verify every dictionary CRC32, every block CRC32, and every entry's SHA-256 digest.
    pub fn verify(&self) -> Result<VerifyReport> {
        self.verify_with_options(None, CodecResourceLimits::default())
    }

    /// Verify archive integrity with explicit worker count and per-codec memory limits.
    pub fn verify_with_options(
        &self,
        jobs: Option<usize>,
        limits: CodecResourceLimits,
    ) -> Result<VerifyReport> {
        let rep = self.verify_detailed_with_options(jobs, limits);
        if rep.ok {
            Ok(rep)
        } else {
            Err(TfsError::Integrity(format_verify_issues(&rep.issues)))
        }
    }
}

fn format_affected_entries(entries: &[String]) -> String {
    if entries.is_empty() {
        return String::new();
    }
    const SHOW: usize = 5;
    if entries.len() <= SHOW {
        format!("; affected: {}", entries.join(", "))
    } else {
        format!(
            "; affected: {} (+{} more)",
            entries[..SHOW].join(", "),
            entries.len() - SHOW
        )
    }
}

pub fn format_verify_issues(issues: &[VerifyIssue]) -> String {
    issues
        .iter()
        .map(|iss| {
            let loc = match (iss.offset, iss.len) {
                (Some(off), Some(len)) => format!(" [offset {off}..{}]", off.saturating_add(len)),
                (Some(off), None) => format!(" [offset {off}]"),
                _ => String::new(),
            };
            let aff = format_affected_entries(&iss.affected_entries);
            format!("{}{loc}{aff}", iss.message)
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VerifyIssue {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub len: Option<u64>,
    pub message: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub affected_entries: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VerifyReport {
    pub entries_checked: usize,
    pub blocks_checked: usize,
    pub dicts_checked: usize,
    pub ok: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<VerifyIssue>,
}
