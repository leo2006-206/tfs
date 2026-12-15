# Project Status — `tfs` (Text Files Saver)

**Status:** All Milestones 1–6 and the full Adversarial Security, Bug & UX Audit Remediation (**48 / 48 issues resolved**, **72 / 72 automated tests passing** with zero warnings) are **complete, benchmarked, tested, and documented**.

## Completed Milestones
- **M1:** Prior-art research (`docs/RESEARCH.md`), Architecture spec (`docs/ARCHITECTURE.md`), Rust workspace + pluggable `ByteCodec` (`store`/`zstd`/`lz4`/`xz`/custom), 61.1 MB Tier A benchmark suite + baselines.
- **M2:** Unified `.tfs` v1 container (16B `TFS1` header, Dict section, IEEE CRC32 blocks, zstd-CBOR EOF catalog, 32B `1SFT` trailer, SHA-256 dedup, clustering + adaptive dict training, 4 MB line-aligned chunks) & shell ops (`pack`, `unpack`, `verify`, `info`, `ls`/`find`, `cat`, `head`, `tail`, `slice`, `wc`, `grep`, `codecs`).
- **M3:** Four general-purpose reversible transforms (`Tabular`, `Jsonl`, `LogTemplate`, `FrontCode`) in strict byte-exact & opt-in `--mode semantic` modes with adaptive ≥2% raw-fallback guardrail (`bench/results/milestone3_tier_a.md`).
- **M4:** Structured Query Engine (`tfs schema` O(1) metadata-only, column/field-pruned `tfs query`), CLP-style row-level template pruning + prebuilt SIMD `grep`, clean `BrokenPipe` handling, and `tfs cat` piping guidance (`bench/results/milestone4_tier_a.md`).
- **M5:** PyO3 (`abi3-py310`) Python bindings (`crates/tfs-py`, `pyproject.toml`, `python/build_ext.sh`, `python/tests/test_tfs.py`, `python/examples/analytics_demo.py`), custom Python `register_codec`/`unregister_codec`, GIL-releasing ops, and ordered columnar `read_columns`.
- **M6:** Read-only Tier B real-world evaluation (`bench/bench_tier_b.py`, `bench/results/milestone6_tier_b.md`) across simulation CSVs up to 1.25 GB, 1,000-file CSV swarms, site logs, event JSONLs, polyomino coordinate dumps, and real AI agent transcripts; post-Tier-B tuning (separated `TabularMeta::header_row`, scale-preserving `--mode semantic` fixed decimals, post-transform solid coalescing for medium `raw` bundle files); final `README.md` and Post-v1 Roadmap TODOs.
- **Post-M6 Adversarial Security, Bug & UX Audit (`docs/AUDIT_ISSUES.md` — 48 / 48 Resolved):**
  - **Phase 1 (Critical `C1`–`C9`, `H13`–`H14`):** Symlink-safe `O_NOFOLLOW` unpack with overwrite protection (`--force`), masked Unix mode bits (`& 0o0777`), bounded allocations & decompression bomb caps (`xz`/`RLE`/`FrontCode`/trailer `u64` checked arithmetic), bounds-checked decoders, `--where` recursion depth limit, `verify` hardening (version, `dedup_of`, `dicts`), and O(K) JSONL key-count guard.
  - **Phase 2 (High `H1`–`H12`, `M7`, `M14`):** UTF-8 `--where` escapes, multi-chunk JSONL/CSV query & schema consistency, wide-row CSV header propagation, duplicate header safety, dotted JSONL key & backtick `--where` support, atomic tempfile pack with self-overwrite/output-in-dir guards, `tfs-py` API ergonomics & README quickstart parity + numeric CSV coercion.
  - **Phase 3 (Medium `M1`–`M15` + UX/Docs `U1`–`U10`):** Standard `grep` exit codes (`0`/`1`/`2`) + `-A`/`-B`/`-c`/`-v` + deduplicated `-C` context, UTF-8/JSON-safe `--max-bytes`, uniform `-g/--glob`, merged `ls`/`find`, canonical transform names, dynamic width-aligned CLI tables, `query` table cell sanitization + escaped-comma `--select` + `--count`, stdin packing (`tfs pack -`), single-member unpack (`tfs unpack a.tfs:m -o file`), multi-archive `verify`/`info`, `slice -L`, uniform top-level `--json` objects, multi-dir basename collision & `.` disambiguation, and synced `docs/ARCHITECTURE.md`.
  - **Phase 4 (Final Verification):** **62 / 62 Rust tests + 10 / 10 Python tests (72 / 72 total) 100% GREEN**, zero compiler warnings across release CLI & Python extension, and re-verified Tier A benchmarks (`bench/bench_m3.py`, `bench/bench_m4.py`) with zero ratio or latency regressions.

## Post-v1 Roadmap TODOs
1. **Streaming bounded-RAM packing (`writer.rs`):** Stream chunks and compressed blocks directly to the output file (with a configurable memory budget) instead of buffering all large chunks/blocks in RAM before Step 7, enabling multi-10 GB archives safely.
2. Intra-chunk `seek_table` + per-chunk column `zone_maps` (min/max predicate pushdown).
3. Crash-safe streaming append via copy-on-write EOF catalog updates (`prev_footer_offset`).
4. Zero-copy Arrow / DuckDB helpers in `tfs-py`.
