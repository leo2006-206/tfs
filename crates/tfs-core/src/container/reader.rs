use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::codec::CodecRegistry;
use crate::container::format::*;
use crate::error::{Result, TfsError};

const DEFAULT_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;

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
    archive_size: u64,
    catalog: Catalog,
    path_index: HashMap<String, usize>,
    registry: Arc<CodecRegistry>,
    dicts_cache: RwLock<HashMap<u32, Arc<Vec<u8>>>>,
    block_cache: Mutex<BlockCache>,
}

impl Archive {
    pub fn open(path: impl AsRef<Path>, registry: Arc<CodecRegistry>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut f = File::open(&path)?;
        let archive_size = f.metadata()?.len();
        if archive_size < (HEADER_LEN + TRAILER_LEN) as u64 {
            return Err(TfsError::InvalidFormat("file too small to be a .tfs archive".into()));
        }

        let mut hbuf = [0u8; HEADER_LEN];
        f.read_exact(&mut hbuf)?;
        let _header = ArchiveHeader::from_bytes(&hbuf)?;

        f.seek(SeekFrom::End(-(TRAILER_LEN as i64)))?;
        let mut tbuf = [0u8; TRAILER_LEN];
        f.read_exact(&mut tbuf)?;
        let trailer = ArchiveTrailer::from_bytes(&tbuf)?;

        if trailer.footer_offset + trailer.footer_comp_len + TRAILER_LEN as u64 > archive_size {
            return Err(TfsError::InvalidFormat("footer range exceeds archive size".into()));
        }

        f.seek(SeekFrom::Start(trailer.footer_offset))?;
        let mut fbytes = vec![0u8; trailer.footer_comp_len as usize];
        f.read_exact(&mut fbytes)?;

        let crc = crc32fast::hash(&fbytes);
        if crc != trailer.footer_crc32 {
            return Err(TfsError::Integrity(format!(
                "footer CRC32 mismatch (expected {:#x}, got {:#x})",
                trailer.footer_crc32, crc
            )));
        }

        let footer_codec_id = footer_codec_id_from_tag(trailer.footer_codec_tag)?;
        let footer_codec = registry.get(footer_codec_id)?;
        let cbor_raw = footer_codec.decompress(&fbytes, trailer.footer_raw_len as usize)?;
        let catalog: Catalog = ciborium::from_reader(cbor_raw.as_slice())
            .map_err(|e| TfsError::InvalidFormat(format!("catalog CBOR decode failed: {e}")))?;

        let path_index = catalog
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| (e.path.clone(), i))
            .collect();

        Ok(Self {
            path,
            archive_size,
            catalog,
            path_index,
            registry,
            dicts_cache: RwLock::new(HashMap::new()),
            block_cache: Mutex::new(BlockCache::new(DEFAULT_CACHE_MAX_BYTES)),
        })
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
        match member {
            Some(m) => self
                .find_entry(m)
                .ok_or_else(|| TfsError::NotFound(m.to_string())),
            None => match self.catalog.entries.len() {
                0 => Err(TfsError::NotFound("archive is empty".into())),
                1 => Ok((0, &self.catalog.entries[0])),
                n => Err(TfsError::InvalidFormat(format!(
                    "archive contains {n} entries; specify a member with `<archive>:<path>`"
                ))),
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
        Ok(&self.catalog.entries[target_idx].chunks)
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
        let mut f = File::open(&self.path)?;
        f.seek(SeekFrom::Start(desc.offset))?;
        let mut buf = vec![0u8; desc.len as usize];
        f.read_exact(&mut buf)?;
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
        if let Some(hit) = self.block_cache.lock().unwrap().get(block_id) {
            return Ok(hit);
        }

        let desc = self
            .catalog
            .blocks
            .get(block_id as usize)
            .ok_or_else(|| TfsError::InvalidFormat(format!("missing block_id {block_id}")))?;

        let mut f = File::open(&self.path)?;
        f.seek(SeekFrom::Start(desc.offset))?;
        let mut comp = vec![0u8; desc.comp_len as usize];
        f.read_exact(&mut comp)?;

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
                codec.decompress_with_dict(&comp, &dict, desc.raw_len as usize)?
            }
            None => codec.decompress(&comp, desc.raw_len as usize)?,
        };

        if raw.len() as u64 != desc.raw_len {
            return Err(TfsError::Integrity(format!(
                "block {block_id} raw_len mismatch (expected {}, got {})",
                desc.raw_len,
                raw.len()
            )));
        }

        let arc = Arc::new(raw);
        self.block_cache.lock().unwrap().insert(block_id, Arc::clone(&arc));
        Ok(arc)
    }

    /// Read a single named stream slice from a chunk without decoding other streams (column pruning!).
    pub fn read_stream_bytes(&self, sref: &StreamRef) -> Result<Vec<u8>> {
        let blk = self.read_block(sref.block_id)?;
        let start = sref.offset_in_block as usize;
        let end = start + sref.len as usize;
        if end > blk.len() {
            return Err(TfsError::InvalidFormat("stream slice out of block bounds".into()));
        }
        Ok(blk[start..end].to_vec())
    }

    /// Reconstruct the raw uncompressed bytes of a single chunk.
    pub fn read_chunk_bytes(&self, chunk: &ChunkDesc) -> Result<Vec<u8>> {
        if chunk.transform == TransformKind::Raw {
            let sref = chunk
                .streams
                .first()
                .ok_or_else(|| TfsError::InvalidFormat("raw chunk has no stream".into()))?;
            return self.read_stream_bytes(sref);
        }

        let mut loaded: Vec<(String, Vec<u8>)> = Vec::with_capacity(chunk.streams.len());
        for sref in &chunk.streams {
            loaded.push((sref.role.clone(), self.read_stream_bytes(sref)?));
        }
        let refs: Vec<(&str, &[u8])> = loaded
            .iter()
            .map(|(r, b)| (r.as_str(), b.as_slice()))
            .collect();
        crate::transform::decode_transform(chunk.transform, chunk.transform_meta.as_deref(), &refs)
    }

    /// Reconstruct the full raw uncompressed bytes of an entry.
    pub fn read_entry_bytes(&self, entry_idx: usize) -> Result<Vec<u8>> {
        let entry = &self.catalog.entries[entry_idx];
        let chunks = self.entry_chunks(entry_idx)?;
        let mut out = Vec::with_capacity(entry.raw_size as usize);
        for chunk in chunks {
            let bytes = self.read_chunk_bytes(chunk)?;
            out.extend_from_slice(&bytes);
        }
        Ok(out)
    }

    /// Verify every block CRC32 and every entry's SHA-256 digest in parallel.
    pub fn verify(&self) -> Result<VerifyReport> {
        // 1. Verify all physical blocks can be read, pass CRC32, and decompress cleanly
        let block_results: Vec<Result<()>> = (0..self.catalog.blocks.len() as u32)
            .into_par_iter()
            .map(|bid| {
                self.read_block(bid)?;
                Ok(())
            })
            .collect();
        for r in block_results {
            r?;
        }

        // 2. Verify SHA-256 of every strict entry (skipping exact dedup duplicates only after primary passes)
        let entry_results: Vec<Result<()>> = (0..self.catalog.entries.len())
            .into_par_iter()
            .map(|idx| {
                let entry = &self.catalog.entries[idx];
                if entry.dedup_of.is_some() {
                    return Ok(());
                }
                let bytes = self.read_entry_bytes(idx)?;
                if entry.roundtrip_mode == RoundtripMode::Strict {
                    if bytes.len() as u64 != entry.raw_size {
                        return Err(TfsError::Integrity(format!(
                            "{}: size mismatch (expected {}, got {})",
                            entry.path,
                            entry.raw_size,
                            bytes.len()
                        )));
                    }
                    let mut hasher = Sha256::new();
                    hasher.update(&bytes);
                    let got: [u8; 32] = hasher.finalize().into();
                    if got != entry.sha256 {
                        return Err(TfsError::Integrity(format!(
                            "{}: SHA-256 mismatch (expected {}, got {})",
                            entry.path,
                            sha256_hex(&entry.sha256),
                            sha256_hex(&got)
                        )));
                    }
                }
                Ok(())
            })
            .collect();
        for r in entry_results {
            r?;
        }

        Ok(VerifyReport {
            entries_checked: self.catalog.entries.len(),
            blocks_checked: self.catalog.blocks.len(),
            dicts_checked: self.catalog.dicts.len(),
            ok: true,
        })
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VerifyReport {
    pub entries_checked: usize,
    pub blocks_checked: usize,
    pub dicts_checked: usize,
    pub ok: bool,
}
