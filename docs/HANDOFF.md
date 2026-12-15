# Session Handoff — `tfs` (Text Files Saver)

**Workspace:** `/home/leowong/Project/text-files-saver/gemini` (git-initialized; do not touch sibling `../claude/`).
**Current State:** Milestones 1–5 are **complete, tested, and committed**. Milestone 6 (Tier B real-world evaluation + final polish/README) is next.

---

## 1. Quick Verification Commands (Run First in Next Session)
```bash
# 1. Rust unit + integration tests (18 tests, runs offline in ~1.5s)
cargo test --offline --manifest-path /home/leowong/Project/text-files-saver/gemini/Cargo.toml

# 2. Build release CLI binary (`target/release/tfs`)
cargo build --release --offline --manifest-path /home/leowong/Project/text-files-saver/gemini/Cargo.toml

# 3. Rebuild/stage Python extension (`python/tfs.abi3.so`) & run Python tests (3 tests, ~0.1s)
bash /home/leowong/Project/text-files-saver/gemini/python/build_ext.sh
PYTHONPATH=/home/leowong/Project/text-files-saver/gemini/python python3 -m unittest discover -s /home/leowong/Project/text-files-saver/gemini/python/tests -v
```
*(Note: Tier A datasets in `bench/datasets/` are gitignored; if missing, regenerate in ~2s via `python3 bench/collect_local.py && python3 bench/synthesize.py`.)*

---

## 2. What Is Built & Verified

| Milestone | Scope | Key Files | Status |
|---|---|---|---|
| **M1** | Prior-art research, architecture spec, Rust workspace, pluggable `ByteCodec` (`store`/`zstd`/`lz4`/`xz`/custom), 61.1 MB Tier A benchmark suite + baselines | `docs/RESEARCH.md`, `docs/ARCHITECTURE.md`, `crates/tfs-core/src/codec/mod.rs`, `bench/{collect_local,synthesize,run_bench}.py` | Done |
| **M2** | Unified `.tfs` v1 container (16B `TFS1` header, Dict section, CRC32 blocks, zstd-CBOR EOF catalog, 32B `1SFT` trailer, SHA-256 exact dedup, `(kind, ext)` small-file clustering + adaptive dict training, 4 MB line-aligned chunks) & shell ops (`pack`/`unpack`/`verify`/`info`/`ls`/`find`/`cat`/`head`/`tail`/`slice`/`wc`/`grep`/`codecs`) | `crates/tfs-core/src/container/`, `crates/tfs-core/src/sniff/mod.rs`, `crates/tfs-core/src/ops/mod.rs`, `crates/tfs-cli/src/main.rs` | Done |
| **M3** | Format-aware reversible transforms (`Tabular`, `Jsonl`, `LogTemplate`, `FrontCode`) in strict byte-exact (SHA-256 verified) & opt-in `--semantic` modes + shared BtrBlocks-style column encoders (`Const`, `Rle`, `IntDelta`/`IntRaw`, `FixedDecDelta`, `Dict`, `FrontCode`, split `Raw`) + ≥2% adaptive raw-fallback guardrail | `crates/tfs-core/src/transform/`, `crates/tfs-core/tests/transforms_roundtrip.rs`, `bench/results/milestone3_tier_a.md` | Done |
| **M4** | Structured Query Engine (`tfs schema` O(1) metadata-only, column/field-pruned `tfs query --select --where`, columnar `read_columns`), CLP-style row-level template pruning + prebuilt SIMD `memmem::Finder` + parallel chunk `grep`, clean `BrokenPipe` exit, `tfs cat` piping guidance | `crates/tfs-core/src/query/`, `crates/tfs-core/tests/query_ops.rs`, `bench/results/milestone4_tier_a.md` | Done |
| **M5** | PyO3 (`abi3-py310`) Python bindings: `pack`, `unpack`, `verify`, `open` (`Archive` context manager), `list_codecs`, `register_codec` (custom Python compressors verified with `zlib`/`bz2`), GIL-releasing ops & columnar `read_columns` | `crates/tfs-py/`, `pyproject.toml`, `python/build_ext.sh`, `python/tests/test_tfs.py`, `python/examples/analytics_demo.py` | Done |

---

## 3. Key Architectural & Benchmark Takeaways
- **Ratio & Speed (Tier A, `tfs strict` zstd-3 vs baselines):**
  - `synth/nginx_access.log`: **14.64x** (70ms) vs `zstd-3` 8.07x / `zstd-19` 12.40x (5,196ms) / `xz-6` 12.40x (3,276ms).
  - `synth/saas_analytics.csv`: **8.24x** (68ms) vs `zstd-3` 4.04x / `xz-6` 6.17x (3,574ms).
  - `synth/agent_transcripts.jsonl`: **71.70x** (13ms) vs `zstd-3` 33.26x / `zstd-19` 49.99x.
  - `real/logs/dpkg.log`: **15.53x** (`zstd-3`) / **21.29x** (`xz-6`) vs raw `zstd-3` 12.51x / `xz-6` 16.17x.
  - `real/text/american_english_wordlist.txt`: **5.79x** (16ms) vs `xz-6` 4.80x (149ms).
  - Adaptive guardrail confirmed: `prose_docs.txt` (4.30x) and `random_blob.bin` (1.00x `store`) have zero regression.
- **Query Speed (Tier A):**
  - `tfs schema`: **1.3–1.9 ms** (O(1) metadata-only).
  - `tfs query` (column/field-pruned): **2.3×–2.8× faster** than `zstd -dc | awk` on CSVs, **9×–13× faster** than `zstd -dc | python` on JSONL (skipping `content`/`thinking` blocks).
- **Grep vs `tfs cat | <tool>` Philosophy (Agreed with User):**
  - Keep `tfs grep` lean for multi-file bundles, agent `--json` queries, and rare/absent literal searches.
  - Recommend `tfs cat <target> | rg/awk/jq/...` (like `zstd -dc | ...`) for complex single-file Unix pipelines. `BrokenPipe` is handled cleanly (exit 0, silent stderr).

---

## 4. Next Session: Milestone 6 Checklist
1. **Tier B Real-World Benchmark (Read-Only! Do NOT modify any user files):**
   - Requires `BypassSandbox: true` ONLY for the read-only benchmark script reading sampled slices from `~/SCC/Project/ThirdYearProject` and `~/Project/rsi`:
     - Small-CSV swarm sample (e.g., 500–2,000 CSVs from `ThirdYearProject/sim/stat/` — test bundle mode with dedup + clustering + dictionary training vs `per-file zstd -3` and `tar | zstd -3`!).
     - Large simulation CSV (`aco_none_1.csv` 1.17 GB or a 115 MB `*_none_1.csv` + `seq_a1.2.csv` 519 MB — measure ratio, pack/unpack throughput, and column-pruned `tfs query --select req_idx,latency_ms,site --where "site == 'om1'"` vs `zstd -dc | awk`!).
     - Simulation site log (`*_site_om1.log` ~2.8 MB, 132k `frame N/M` lines — test `log_template` compression ratio!).
     - Simulation events JSONL (`*.events.jsonl` ~4 MB) and real agent transcripts (`transcript_full.jsonl`, Claude UUID `.jsonl` from `Project/rsi/meter/ai-history/`).
     - Coordinate `.txt` dump (`s14.txt` 64 MB / `s14x.txt` 91 MB — test `front_code`!).
   - Write `bench/bench_tier_b.py` (never commit real user data; save aggregate metrics table to `bench/results/milestone6_tier_b.md`).
2. **Tuning & Edge-Case Polish (Based on Tier B Findings):**
   - Check if `--semantic` mode on fixed-decimal CSVs (`market_ohlcv.csv` / `saas_analytics.csv`) should preserve fixed scale (currently trimming `142.30` -> `142.3` breaks `FixedDecDelta`).
   - Check dictionary training threshold & small-file clustering performance on 2,000+ homogeneous small CSVs (verify whether small CSVs in a bundle benefit from columnar transform OR clustered solid + zstd dict — measure both!).
3. **Final `README.md` & Clean Roadmap TODOs:**
   - Write user-facing `README.md` (install/build CLI & Python extension, CLI cookbook, piping with `tfs cat`, Python API & custom codec example, Tier A + Tier B benchmark summary).
   - Document Post-v1 Roadmap TODOs cleanly (matching reserved CBOR catalog fields):
     - **TODO 1:** Intra-chunk `seek_table` + column `zone_maps` (min/max predicate pushdown).
     - **TODO 2:** Crash-safe **streaming append** via copy-on-write EOF catalog updates (`prev_footer_offset`).
     - **TODO 3:** Zero-copy Arrow/DuckDB helpers in `tfs-py`.
