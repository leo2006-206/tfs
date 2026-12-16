# Session Handoff — `tfs` v1 (`tfs-g0.1` Updated: Streaming Resource Controls, CLI UX Redesign, `help python`, Round-2 Audit 20/20)

**Workspace:** `/home/leowong/Project/text-files-saver/gemini` (git-initialized; do NOT touch sibling `../claude/`).
**Git State:** Clean working tree on `main` (streaming resource controls, CLI UX redesign / `tfs help python`, Round-2 20/20 audit fixes, updated `README.md`/`docs/STATUS.md`/`docs/ARCHITECTURE.md`, and re-verified Tier A benchmarks committed).
**Installed CLI Binary:** `~/.local/bin/tfs-g0.1` (release build from current `main`, matching `gemini/target/release/tfs`).
**Staged Python Extension:** `gemini/python/tfs.abi3.so` (release build from current `main` `crates/tfs-py`).
**Neutral Exchange Directory:** `/home/leowong/Project/text-files-saver/shared/` (`claude-tfs/`, `datasets/`, `results/`).

---

## 1. Current State Summary

- **Milestones 1–6:** Complete, benchmarked (Tier A + Tier B), and documented.
- **Round 1 Adversarial Audit (`docs/AUDIT_ISSUES.md`):** **48 / 48 resolved** (`9/9` Critical, `14/14` High, `15/15` Medium, `10/10` Low/UX & Docs).
- **Streaming Bounded-RAM Packing & Cross-Codec Resource Controls (completed former Roadmap TODO #1):**
  - Added `-j, --jobs <N>` (alias `--threads`) and `--mem-budget <SIZE>` (alias `--max-mem`, e.g. `64M`, `512MiB`, `1.5G`, min `1M`) to `tfs pack`, `tfs unpack`, and `tfs verify`, plus `jobs=` and `mem_budget=` in Python (`tfs.pack`, `tfs.unpack`, `tfs.verify`, `Archive.verify`).
  - **Cross-codec memory controls (`crates/tfs-core/src/codec/mod.rs`):** Added `CodecResourceLimits`, `parse_byte_size`, `validate_jobs` / `max_allowed_jobs`, and `ByteCodec::*_with_limits` hooks:
    - `xz`: caps LZMA2 `dict_size` on compress under tight budgets and enforces liblzma `Stream::new_stream_decoder(memlimit, 0)` on decompress.
    - `zstd`: lowers `window_log` (and high-level `HashLog`/`ChainLog`) strictly below preset defaults when constrained (never inflates under generous budgets), and routes memory-limited decompression through streaming `zstd::stream::read::Decoder` so `window_log_max` is actively enforced.
    - `lz4`, `store`, and custom codecs: accounted for via per-codec memory overhead estimates and bounded concurrency.
  - **Streaming bounded-RAM `pack` (`crates/tfs-core/src/container/writer.rs`):** 64 KiB streaming Step 1 hashing/sniffing, capped small-file cache with atomic rollback, streaming tempfile writer compressing chunks & solid blocks in bounded parallel batches via a scoped Rayon pool, pre-counted `(kind, ext)` coalescing (avoiding double-compression of lone medium files), and bounded `max_line_ext` with exact unaligned-line fallback.
  - **Atomic streaming & parallel `unpack` (`crates/tfs-core/src/ops/mod.rs`, `reader.rs`):** Chunk-by-chunk streaming into sibling tempfiles (`create_new(true)` + RAII `UnpackTempGuard`) with incremental SHA-256 verification and atomic publish (`hard_link`+unlink / `rename`), parallel multi-file (block-locality sorted) and multi-chunk extraction, and RAII `CacheCapGuard` restoring `Archive` block-cache capacity.
- **User- & Agent-Centered CLI Message Redesign + `tfs help python` (`crates/tfs-cli/src/main.rs`, `error.rs`, `reader.rs`):**
  - Added `tfs help python` (case-insensitive; aliases `py`, `tfs-py`, `python-api`) with live-verified snippets for `tfs.open`, `arc.read_columns` (pandas/polars zero-extraction workflow), bundle members, JSONL queries, resource flags, and custom codecs.
  - Surfaced `tfs help python` in top-level `tfs --help`, `tfs help --json` (`help_topics`, structured `python_api` block, plus flag `aliases`), and `schema`/`query`/`unpack` `--help`.
  - Context-aware `TfsError::hint()` across `InvalidFormat`, `Codec`, `UnknownCodec`, `Query`, and CLI `E_INVALID_ARGS`; basename/substring member suggestions (`did you mean: ...?`); sample paths on missing `:member`; path-annotated I/O errors without duplication; enriched `tfs codecs` (levels, defaults, profiles); non-fatal stderr notices for unknown `--select` columns (after `--where` validation), unmatched `-g` globs (without creating empty dirs), 0-file packs, and tiny `--max-bytes` JSON truncation; fixed pluralization, self-referential `verify` hint, and stripped indentation across all `help <topic>` guides.
- **Round 2 Independent Adversarial Audit (`/leo-adversarial-audit-tdd`, Phase 0–2):**
  - **20 / 20 resolved** (`1/1` Critical `C1`, `3/3` High `H1`–`H3`, `9/9` Medium `M1`–`M9`, `7/7` Low/UX `L1`–`L7`) with red-first automated regression tests (`r2_*`).
- **Test Suite & Benchmarks:** **87 / 87 automated tests 100% GREEN** (`75` Rust + `12` Python) with **zero compiler warnings** across `tfs-core`, `tfs-cli`, and `tfs-py`; Tier A benchmarks (`bench_m3.py`, `bench_m4.py`) re-verified with zero ratio regression and faster pack times.
- **5-Arm Blind Sandbox Eval (from `7d1c13d`):** Exported to `../shared/results/20261215_072808_full_gemini-4-neon-low/` and deterministic datasets at `../shared/datasets/` (`MANIFEST.md`, `SHA256SUMS`).

---

## 2. Key Modules Touched in Latest Release Commit (`gemini/`)

- `crates/tfs-core/src/codec/mod.rs` — `CodecResourceLimits`, `parse_byte_size`, `max_allowed_jobs`/`validate_jobs`, `zstd`/`xz`/`lz4`/`store` memory-limited encode/decode.
- `crates/tfs-core/src/container/writer.rs` — `PackResourcePlan`, streaming Step 1/4a/5/6 bounded-RAM packing, `max_line_ext` + unaligned-line tracking, safe dict probe & integer casts.
- `crates/tfs-core/src/container/reader.rs` — `set_block_cache_max_bytes` returning previous cap, `*_with_limits` reads, `verify_detailed_with_options`/`verify_detailed_with_budget`, member suggestions, path-annotated `open` errors.
- `crates/tfs-core/src/ops/mod.rs` — `UnpackOptions`, `UnpackResourcePlan`, atomic sibling-tempfile `extract_entry_streaming`, parallel unpack, RAII `CacheCapGuard`, unaligned-chunk `grep` fallback, zero-match glob early return.
- `crates/tfs-core/src/error.rs` & `lib.rs` — context-aware `hint()` rules and re-exports.
- `crates/tfs-cli/src/main.rs` — `-j/--jobs` & `--mem-budget` on `pack`/`unpack`/`verify`, `tfs help python` + discovery cues, flag `aliases` in `help --json`, redesigned messages/hints/warnings, enriched `codecs`.
- `crates/tfs-py/src/lib.rs` — `jobs=` and `mem_budget=` on `pack`, `unpack`, `verify`, `Archive.verify` with strict `PyBool`/`u64` validation.
- `crates/tfs-cli/tests/audit_cli.rs`, `crates/tfs-core/tests/audit_regressions.rs`, `python/tests/test_tfs.py`, `python/tests/test_audit_regressions.py` — full coverage for resource flags, CLI messages, `help python`, and Round-2 `r2_*` audit regressions.

---

## 3. Quick Verification Commands

```bash
# Installed CLI smoke check
tfs-g0.1 --version
tfs-g0.1 codecs
tfs-g0.1 help python
tfs-g0.1 help --json | head -n 30

# Full Rust test suite (75/75 GREEN, 0 warnings)
cargo test --offline --manifest-path /home/leowong/Project/text-files-saver/gemini/Cargo.toml

# Rebuild/stage Python extension (`python/tfs.abi3.so`) & run Python suite (12/12 GREEN)
cargo build --release --offline --manifest-path /home/leowong/Project/text-files-saver/gemini/crates/tfs-py/Cargo.toml
cp /home/leowong/Project/text-files-saver/gemini/crates/tfs-py/target/release/libtfs.so /home/leowong/Project/text-files-saver/gemini/python/tfs.abi3.so
PYTHONPATH=/home/leowong/Project/text-files-saver/gemini/python python3 -m unittest discover -s /home/leowong/Project/text-files-saver/gemini/python/tests -v

# Re-install updated binary after future edits
cargo build --release --offline --manifest-path /home/leowong/Project/text-files-saver/gemini/Cargo.toml
install -m 0755 /home/leowong/Project/text-files-saver/gemini/target/release/tfs ~/.local/bin/tfs-g0.1
```

---

## 4. Practical Usage Notes for `tfs-g0.1` Today

- **Resource-bounded packing/unpacking/verifying:** Use `-j <N>` (`--threads`) and `--mem-budget <SIZE>` (`--max-mem`, e.g. `256M`, `1G`) on `pack`, `unpack`, and `verify` — especially useful for multi-GB datasets or high-ratio `--codec xz --level 6..9` archives.
- **Safe deletion workflow:** Always pass `--verify` before deleting originals (`tfs-g0.1 pack ./run_dir -o run_dir.tfs -j 4 --mem-budget 512M --verify && rm -rf ./run_dir`).
- **Python analytics without extraction:** Run `tfs-g0.1 help python` for copy-pasteable `import tfs` examples (`arc.read_columns(...)`, `arc.query(...)`).
- **Known v1 scope limits:**
  - **Not a POSIX backup tool:** Skips symlinks, empty dirs, hardlinks, xattrs, ACLs, and `uid`/`gid`; rejects non-UTF-8 paths.

---

## 5. Prioritized Next Steps / Post-v1 Roadmap TODOs

1. **Intra-Chunk `seek_table` & Column `zone_maps`**
   - Populate the reserved `ChunkDesc::seek_table` and `ChunkDesc::zone_maps` fields for sub-chunk random access and predicate pushdown skipping across 4 MB chunks.
2. **Multi-Archive `grep` / `ls` & Optional Crash-Safe Streaming Append (`prev_footer_offset`)**
   - Support `tfs grep pat *.tfs` / `tfs ls *.tfs` first (simple, high-value); add copy-on-write EOF append later if rolling single-archive buckets are needed.
3. **Zero-Copy Arrow / DuckDB Integration in `tfs-py` & Fuzzy Column Suggestions on `E_QUERY`**
   - Add PyCapsule Arrow export in `tfs-py` and fuzzy "did you mean?" column suggestions on `--where` unknown-column queries.
