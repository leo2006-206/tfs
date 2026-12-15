# Project Status — `tfs` (Text Files Saver)

**Status:** All Milestones 1–6 **complete, benchmarked, tested, and documented**.

## Completed Milestones
- **M1:** Prior-art research (`docs/RESEARCH.md`), Architecture spec (`docs/ARCHITECTURE.md`), Rust workspace + pluggable `ByteCodec` (`store`/`zstd`/`lz4`/`xz`/custom), 61.1 MB Tier A benchmark suite + baselines.
- **M2:** Unified `.tfs` v1 container (16B `TFS1` header, Dict section, CRC32 blocks, zstd-CBOR EOF catalog, 32B `1SFT` trailer, SHA-256 dedup, clustering + adaptive dict training, 4 MB line-aligned chunks) & shell ops (`pack`, `unpack`, `verify`, `info`, `ls`, `find`, `cat`, `head`, `tail`, `slice`, `wc`, `grep`, `codecs`).
- **M3:** Four general-purpose reversible transforms (`Tabular`, `Jsonl`, `LogTemplate`, `FrontCode`) in strict byte-exact & opt-in `--semantic` modes with adaptive ≥2% raw-fallback guardrail (`bench/results/milestone3_tier_a.md`).
- **M4:** Structured Query Engine (`tfs schema` O(1) metadata-only, column/field-pruned `tfs query`), CLP-style row-level template pruning + prebuilt SIMD `grep`, clean `BrokenPipe` handling, and `tfs cat` piping guidance (`bench/results/milestone4_tier_a.md`).
- **M5:** PyO3 (`abi3-py310`) Python bindings (`crates/tfs-py`, `pyproject.toml`, `python/build_ext.sh`, `python/tests/test_tfs.py`, `python/examples/analytics_demo.py`), custom Python `register_codec`, GIL-releasing ops, and columnar `read_columns`.
- **M6:** Read-only Tier B real-world evaluation (`bench/bench_tier_b.py`, `bench/results/milestone6_tier_b.md`) across simulation CSVs up to 1.25 GB, 1,000-file CSV swarms, site logs, event JSONLs, polyomino coordinate dumps, and real AI agent transcripts; post-Tier-B tuning (separated `TabularMeta::header_row`, scale-preserving `--semantic` fixed decimals, post-transform solid coalescing for medium `raw` bundle files); regression tests (20 Rust tests + 3 Python tests passing); final `README.md` and Post-v1 Roadmap TODOs.

## Post-v1 Roadmap TODOs
1. Intra-chunk `seek_table` + per-chunk column `zone_maps` (min/max predicate pushdown).
2. Crash-safe streaming append via copy-on-write EOF catalog updates (`prev_footer_offset`).
3. Zero-copy Arrow / DuckDB helpers in `tfs-py`.
