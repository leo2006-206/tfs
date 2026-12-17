# Session Handoff 0005 — Pre-Promotion Gate PASSED (`exp_007`) → Next Step: Promotion Batch v2 into `tfs-core`

- **Handoff Label:** `0005` (Series: `HANDOFF_0001.md` → `HANDOFF_0002.md` → `HANDOFF_0003.md` → `HANDOFF_0004.md` → `HANDOFF_0005.md` → next session writes `HANDOFF_0006.md` and syncs `docs/HANDOFF.md`)
- **Timestamp:** `2026-12-17T13:02Z`
- **Workspace:** `/home/leowong/Project/text-files-saver/gemini/` (strict boundary: **do NOT touch sibling `../claude/`**)
- **Git State:**
  - `HEAD` on `main`: `828b5ad` (`research: add exp_005 (H12 nullable f64), exp_006 (H11 TFSC catalog), memory updates, and handoff 0004`).
  - Prior housekeeping commit: `af0de57` (`exp_001`–`exp_004` + SOTA study + governance harness).
  - Production `crates/` and `python/` remain **100% clean & untouched** (`87 / 87` automated tests verified GREEN: `75` Rust + `12` Python).
  - Uncommitted research additions ready to commit at the start of the next session (before touching `crates/`): `research/experiments/exp_007_combination_interaction_eval/`, updated `research/memory/*`, `docs/handoffs/HANDOFF_0005.md`, and `docs/HANDOFF.md`.
- **Installed Binaries:** `~/.local/bin/tfs-g0.1` matches `gemini/target/release/tfs`.

---

## 1. Next-Session Cold-Start Reading Order

Read these compact hot-memory files **before** editing `crates/`:
1. `research/experiments/exp_007_combination_interaction_eval/notebook.md` — Full 7-mechanism interaction matrix, 4-way single-core runtime cost decomposition, and the **5 locked Promotion Batch v2 rules**.
2. `research/memory/FINDINGS.md` — Confirmed wins (`exp_001`–`exp_007`), **pruned traps (`EMPIRICAL-DEAD-END-1..11`)**, and calibrated surprises (`SURPRISE-1..10`).
3. `research/memory/PARETO_BOARD.md` — Live 4-codec (`store`, `lz4`, `zstd-3`, `xz-6`) Dev + Held-Out frontier to validate against after promotion.
4. `research/memory/DISCUSSIONS.md` — Director–User alignment and decision history.

---

## 2. Summary of Completed Research Ready for Promotion (7 Held-Out-Validated Breakthroughs)

All 7 mechanisms passed Stage-1 adversarial fuzzing, 100% SHA-256 verification, and unified combination testing in `exp_007` (**`152 / 152` `100.00%` `S3c × v2` Oracle accuracy, `+0 B` ratio loss** across 24 Dev files + 2 Dev swarms + all 9 blind Held-Out datasets × 4 codecs):

1. **Gated `RawDelim` (`exp_002`):** Sentinel-delimited raw string column strictly gated on `avg_len >= 8 && dominant_len_freq < 0.70` (zero fixed-length regression).
2. **Cross-Scale Corra `HorizDiff` (`exp_002`):** Acyclic horizontal diff forest (`target - ref * 10^d` / `target - ref / 10^d`) on integer & fixed-decimal columns (`market_ohlcv.csv` `-38.6%` z3).
3. **3-Tier Refined `HexBinary` / `HexBinaryDelta` (`exp_002` + `exp_007` `I1`):** Strict 3-tier order: **Tier 1 `HexBinaryDelta` (`use_delta_u64`) → Tier 2 `FrontCode` (`lcp_share >= 25% && avg_lcp > 1.25`) → Tier 3 Even-length non-delta `HexBinary`** (wins on `ieee_iab`, `otel_events`, `ieee_oui` while protecting Held-Out `ieee_mam` & `ieee_oui36`).
4. **Zmij-Bijective Nullable `f64` Float Encoder `TAG_FLOAT` (`exp_005`):** Zero-sidecar `zmij 1.0.23` canonical roundtrip (`FMT_PY_REPR` w/ `[1e-5, 1e-4)` normalization, `FMT_ZMIJ`, `FMT_TRIM_DOT0`), bit-packed null bitmap, verbatim outlier lane, lossless `f32`-exact narrowing, 8-run stratified 0-order Shannon entropy selector over `{SHUFFLE, BYTEDELTA, XOR, ULP1, ULP2, CORRA_ULP}`, and short-decimal entropy gate (`Held-Out matplotlib_stocks.csv`: `2.74x → 6.51x` z3, `2.99x → 6.74x` xz6). *(Note: `zmij = "1.0.23"` is already in `gemini/Cargo.lock` via `serde_json` — zero new downloads needed!)*
5. **Unified JSON Tree Shredder `JSHD` (`exp_003`):** Single zero-unescaping RFC 8259 shredder handling both pretty-printed arrays and minified dynamic-key maps (`Dev iso_639_3 15.20x`, `Dev vscode 11.20x`, `Held-Out nvidia_gpus 35.08x z3 / 43.24x xz6`, `Held-Out iso_3166_2 11.35x z3`).
6. **Dual-Path Scale-Amortized Stratified Guardrail `S3c` (`exp_004` + `exp_007` `I2`):** `MIN_CHUNK_FOR_SAMPLING = 256 KB`, `[0.92, 1.03]` confidence band, active backend always (never `zstd-1` proxy); `K = 8` line-aligned runs (`2% [32–96 KB]` Tabular/Text, `4% [64–160 KB]` Log/Jsonl) + $f$-amortized `meta_cbor` for line formats, and **`PostTransformSample`** (`K = 8` proportional byte slices of `raw` vs `jshd_out`) for single-document `JSHD` JSON (fixing naive line-slicing's pretty-JSON failure). Cuts total Dev `xz-6` pack from `16.4 s` raw / `20.6 s` v1 to **`6.3 s` (`2.6×` faster than raw `xz-6`!)** and beats v1 `zstd-3` pack `1.11×–2.21×`.
7. **Columnar Binary EOF Catalog `TFSC` v1 (`exp_006` + `exp_007` `I4`):** Layer A (`C1_split_z3`, 100% lossless full 256-bit per-file SHA-256 + lossless `dedup_of` hash elision + `(kind, ext, basename, path)` solid-cursor prediction + split `zstd-3` meta + raw hash/CRC32 tail) cuts non-hash catalog overhead `-65%..-79%` and speeds `tfs ls` decode `1.5×–3.4×` across both swarms and 1-file archives.

---

## 3. Next Step: Promotion Batch v2 Execution Plan (Phased & Red-First)

**Step 0 — Commit `exp_007` First (Clean Separation Before Production Edits):**
- Commit `research/experiments/exp_007_combination_interaction_eval/`, `research/memory/*`, `docs/handoffs/HANDOFF_0005.md`, and `docs/HANDOFF.md` to `main` so research provenance is cleanly separated from production `crates/` promotion commits.

**Phase 1 — Column Encoders (`crates/tfs-core/src/transform/col_enc.rs`, `tabular.rs`, `jsonl.rs`, `Cargo.toml`):**
- Add `zmij = "1"` to workspace `Cargo.toml` and `crates/tfs-core/Cargo.toml` (already cached in `Cargo.lock` — verify offline build).
- Extend `ColEncTag` with `RawDelim = 8`, `HexBinary = 9`, `HorizDiff = 10`, `Float64 = 11` (preserve all existing tags `0..=7` for full backward compatibility!).
- Implement the **3-tier precedence rule** (`Const → RLE → Dict → Int/FixedDec+Corra → TAG_FLOAT+FloatCorra → HexBinaryDelta → FrontCode (lcp>=25% && avg>1.25) → EvenHexBinary → Gated RawDelim → RawSplit`).
- **Promotion perf optimization from `exp_007`:** Cap `Float-Corra` pair scoring to `256` rows + pre-filter pairs by mean `ord` scale distance to eliminate the `1.5 ms` $O(C^2)$ startup cost on tiny `<100 KB` CSVs.
- **Keep per-column `>= 16 KB` independent blocks** (`exp_007` `I3` proved per-column beats solid on `saas`, `ohlcv`, `torture`, `otel`, `ieee_mam`, `ieee_oui36` once Corra/RawDelim/Hex are enabled) — **and update `crates/tfs-core/src/query/`** so `read_columns` / `query_entry` automatically resolves `HorizDiff` & `FloatCorra` `ref_col` dependencies when pruning columns!
- **Reference prototypes:** `research/experiments/exp_007_combination_interaction_eval/src/tabular_jsonl_v2.rs`.

**Phase 2 — Single-Document JSON Transform `JSHD` (`crates/tfs-core/src/transform/json_tree.rs`, `transform/mod.rs`, `sniff/mod.rs`, `format.rs`, `tfs-cli`, `tfs-py`):**
- Add `TransformKind::JsonTree` (wire name `"json_tree"` / CLI `--transform json`).
- Ensure `sniff_content` reliably classifies both pretty-printed (`iso_639-3.json`, `iso_3166-2.json`) and minified 1-line single-document JSON (`vscode_telemetry_core.json`, `nvidia_supported_gpus.json`) as `DetectedKind::Json`, without misclassifying JSONL (`DetectedKind::Jsonl`).
- Port `v3_full_fc25` from `research/experiments/exp_007_combination_interaction_eval/src/jshd.rs` into `crates/tfs-core/src/transform/json_tree.rs` with hardened bounds/overflow checks (no panics on crafted/truncated payloads!).

**Phase 3 — Dual-Path `S3c` Guardrail (`crates/tfs-core/src/container/writer.rs`):**
- Replace full-chunk double compression with `S3c_amort_4pct_band` (`MIN_CHUNK_FOR_SAMPLING = 256 KB`, `[0.92, 1.03]` confidence band, active backend codec always):
  - Line formats (`Tabular`, `Jsonl`, `LogTemplate`, `FrontCode`): `K = 8` line-aligned runs (`2% [32–96 KB]` Tabular/Text, `4% [64–160 KB]` Log/Jsonl, preserve CSV header on chunk 0) + $f$-amortized `meta_cbor` + solid sample compression.
  - `JsonTree` (`JSHD`): never line-slice; run fast `JSHD` once, then run **`PostTransformSample`** (`K = 8` proportional byte slices of `raw` vs `jshd_out`).
- **Reference prototype:** `research/experiments/exp_007_combination_interaction_eval/src/guardrail.rs`.

**Phase 4 — `TFSC` v1 Columnar EOF Catalog (`crates/tfs-core/src/container/format.rs`, `writer.rs`, `reader.rs`, optional `tfsc.rs`):**
- Write **`TFSC` v1 Layer A (`C1_split_z3`)** by default (full 256-bit SHA-256 per unique file, lossless `dedup_of` hash elision, `(kind, ext, basename, path)` zero-alloc solid-cursor prediction, split `zstd-3` meta + uncompressed raw SHA-256/CRC32 tail).
- **Strict Backward Compatibility:** In `reader.rs`, sniff footer magic (`b"TFSC"` vs CBOR) so existing v1 CBOR `.tfs` archives continue opening and verifying seamlessly! Keep all existing trailer bounds/CRC32/OOM guards (`MAX_FOOTER_COMP_BYTES`, `MAX_FOOTER_RAW_BYTES`, checked arithmetic).
- *(Optional CLI decision if desired: expose `--integrity block` for Layer B `C4b` scoped strictly to multi-file solid blocks, keeping full per-file SHA-256 as the default.)*
- **Reference prototype:** `research/experiments/exp_007_combination_interaction_eval/src/tfsc.rs`.

**Phase 5 — Red-First Tests, Security/Fuzz Audit, Benchmarks & Rebuild:**
- Write unit + integration + adversarial tests covering:
  - 3-tier `HexBinaryDelta → FrontCode → EvenHexBinary` (`ieee_iab`, `ieee_mam`, `ieee_oui36`, `otel`)
  - `TAG_FLOAT` edge cases (`-0.0`, `NaN`, `±inf`, subnormals, `1e-05`, `f32`-narrowing, short-decimal gate, `Float-Corra` cyclic-ref rejection)
  - Column-pruned `tfs query` on `HorizDiff` and `Float-Corra` columns (automatically pulling `ref_col`!)
  - `JSHD` pretty + minified + Unicode escape + hostile incompressible JSON + truncated/crafted malformed payload rejection
  - `S3c` dual-path guardrail accuracy & bimodal stress
  - `TFSC` v1 roundtrip + backward-compatible v1 CBOR archive read + crafted/corrupt `TFSC` bounds checks
  - Python bindings (`crates/tfs-py` + `python/tests/`) rebuilt and verified
- Run full test suites (`cargo test --offline`, Python `unittest`), run `harness/runner.py --mode tfs-auto` on both `dev` and `held_out` across all 4 codecs to verify production `tfs` matches/exceeds the `exp_007` frontier, and rebuild & install `~/.local/bin/tfs-g0.1`.

---

## 4. Quick Verification Commands

```bash
# 1. Verify current production baseline (75 Rust + 12 Python tests GREEN)
cargo test --offline --manifest-path /home/leowong/Project/text-files-saver/gemini/Cargo.toml
PYTHONPATH=/home/leowong/Project/text-files-saver/gemini/python python3 -m unittest discover -s /home/leowong/Project/text-files-saver/gemini/python/tests -v

# 2. Re-verify exp_007 blind Held-Out reference numbers (~1.5s)
cargo run --release --offline --manifest-path /home/leowong/Project/text-files-saver/gemini/research/experiments/exp_007_combination_interaction_eval/Cargo.toml -- --split held_out
```
