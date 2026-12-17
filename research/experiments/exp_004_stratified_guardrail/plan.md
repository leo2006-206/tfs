# exp_004 — BtrBlocks Contiguous-Run Stratified Sampling Guardrail & Backend-Aware Cost Calibration

- **exp_id:** `exp_004_stratified_guardrail`
- **direction:** `D5` (1%–2% Stratified Sampling Cost Models & Backend-Aware Coupling)
- **hypothesis_id:** `H1` (BtrBlocks-Style Contiguous-Run Stratified Guardrail + Two-Stage Confidence Band + Codec Proxy Ablation)
- **mode:** `Pivot` (orthogonal direction `D5` following `exp_002` `D4+D2` and `exp_003` `D3+D1`)
- **split:** `dev` (all 16 single-file Dev datasets + 3 synthetic bimodal stress chunks across 4 codecs) first; `held_out` (all 8 single-file Held-Out datasets × 4 codecs = 32 pairs) ONLY after Dev passes Kill Criteria
- **date:** `2026-12-17`

## Problem Statement
`exp_001` exposed a severe systemic throughput bottleneck in `tfs-auto` (`crates/tfs-core/src/container/writer.rs::process_large_chunk`): for every chunk `>= 2 KB`, `tfs-auto` **unconditionally compresses the entire 4 MB raw chunk with the target codec** AND transforms + compresses the entire 4 MB transformed chunk, discarding one full compression pass on 100% of structured chunks. This double-compression guardrail imposes a **1.7×–2.5× single-core pack throughput tax** under `zstd-3` (`logs`: `198 → 79 MB/s`, `tabular_num`: `123 → 59 MB/s`, `jsonl_events`: `181 → 106 MB/s`) and an even heavier **~2× wall-clock tax** under `xz-6`, where full raw LZMA compression dominates total pack time.

Additionally, both `exp_002` (odd-length hex hurting `zstd`/`xz` while winning `store`/`lz4`) and `exp_003` (prose dedup/`FrontCode` winning `store`/`lz4` while hurting `zstd`/`xz`) demonstrated sharp **backend asymmetry**, raising a key architectural question: must the guardrail sample be trial-compressed with the **active target backend**, or can a cheap universal `zstd-1` proxy predict decisions across all 4 backends?

## Hypothesis
Replacing `tfs-auto`'s full-chunk double-compression guardrail (`S0_oracle`) with a **Two-Stage Contiguous-Run Stratified Sampling Guardrail (`S3_strat_2pct_band`)**—which extracts `K = 8` evenly-spaced line-aligned contiguous runs totaling ~2% of the chunk (`clamp(32 KB, 96 KB)`, preserving CSV headers on chunk 0), trial-transforms and trial-compresses with the **active target codec**, and applies a confidence band:
- `sample_tr / sample_raw <= 0.92` → **Confident Accept** (skip full raw compression completely!)
- `sample_tr / sample_raw >= 1.03` → **Confident Reject** (skip full transform + transformed compression completely!)
- `0.92 < sample_tr / sample_raw < 1.03` → **Borderline Escalation** (fall back to exact full comparison!)

evaluated directly against the exact production `tfs-core` transforms (`Tabular`, `Jsonl`, `LogTemplate`, `FrontCode`) and codecs (`store`, `lz4`, `zstd-3`, `xz-6`) via a 5-way ablation:
- `S0_oracle`: Full double-compression guardrail (exact current `tfs-auto`).
- `S1_prefix_2pct`: Naive prefix-only 2% sample, hard `<= 0.98` cutoff (control for non-stationary/bimodal shifts).
- `S2_strat_1pct`: Pure 1% (`clamp(16 KB, 64 KB)`) 8-run stratified sample, hard `<= 0.98` cutoff (no confidence band).
- `S3_strat_2pct_band`: 2% (`clamp(32 KB, 96 KB)`) 8-run stratified sample + Two-Stage Confidence Band `[0.92, 1.03]`.
- `S4_strat_2pct_z1proxy`: 2% 8-run stratified sample + `[0.92, 1.03]` band using a **`zstd-1` proxy** regardless of active backend (`store`, `lz4`, `zstd-3`, `xz-6`).

will recover **+30%–55% faster `zstd-3` pack** and **+60%–100% faster `xz-6` pack** on structured workloads while preserving **≥97% decision accuracy** and **≤0.3% aggregate ratio difference** vs `S0_oracle`, zero regressions on prose/binary, and far greater robustness than `S1_prefix_2pct` on non-stationary bimodal chunks—while demonstrating whether `S4`'s `zstd-1` proxy fails on `store`/`lz4` backend asymmetries.

## Why / Reasoning
- **Why contiguous line-aligned runs work for `tfs` transforms:** All four production `tfs` transforms rely on *local consecutive-row structure* (vertical `IntDelta`/`FixedDecDelta`, `RLE` runs, `FrontCode` prefix runs, `LogTemplate` timestamp deltas) AND *global column statistics* (`Dict` cardinality, template count). Random byte sampling destroys line structure and deltas; a single prefix slice (`S1`) is blind to mid-file schema/entropy transitions (e.g., preamble prose followed by logs, or clean CSV followed by noisy rows). Taking `K = 8` evenly-spaced contiguous line-aligned windows (~4–12 KB each) preserves both local vertical deltas inside each window and global stationarity across the 4 MB chunk.
- **Why a Two-Stage Confidence Band (`[0.92, 1.03]`) is essential (Sample Bias Physics):** A 2% sample (~64–80 KB) has two competing finite-sample biases relative to a 4 MB chunk: (a) fixed metadata/template/header overhead is amortized over 50× fewer bytes (negative transform bias), while (b) `Dict` cardinality looks smaller on 2% of rows and LZ77 has shorter history (positive transform bias). On decisive wins (ratio `< 0.80`, e.g., `saas_analytics`, `nginx_access`, `otel_events`, `wordlist`) or decisive losses (`> 1.05`, e.g., prose/binary), a ±3–5% finite-sample bias NEVER flips the sign. On razor-thin borderline chunks (`0.95–1.01`, e.g., `ieee_oui.csv`, `Xorg.0.log`), a single hard `0.98` cutoff (`S2`) can misclassify and lose 1%–5% compression ratio; escalating ONLY the `[0.92, 1.03]` band eliminates borderline errors at near-zero average cost.
- **Why active-backend sampling (`S3`) should beat a fixed `zstd-1` proxy (`S4`) AND still be fast on `xz-6`:** Even `xz-6` on a 64–80 KB sample takes only ~6–10 ms vs ~400–600 ms on a 4 MB chunk (~1.5%–2.5% cost!), yet directly captures exact codec-specific interactions (`store` has no entropy coder so `RLE`/`Dict`/syntax removal wins dramatically even when `zstd-1` barely wins; `xz-6` has a 64 MB LZMA dictionary that narrows transform margins on composite strings).
- **Predicted codec-speedup asymmetry:** Skipping full raw compression saves the *raw codec's* share of total pack time: huge on `xz-6` (raw `xz` is ~50%–65% of total time → ~1.7×–2.1× speedup!), strong on `zstd-3` (raw `zstd` is ~30%–45% of total time → ~1.3×–1.6× speedup!), modest on `lz4` (raw `lz4` is ~10%–20% of total time vs Rust transform CPU), and small on `store` (skipping transform only on rejects).

## Quantitative Expectations
*(Pre-registered BEFORE writing or running `exp_004` code — measured on all 16 Dev single-file datasets + 3 bimodal stress chunks across `store`, `lz4`, `zstd-3`, `xz-6`):*
1. **Throughput Recovery (`S3_strat_2pct_band` vs `S0_oracle` on structured Dev datasets `tabular_num` + `logs` + `jsonl_events`):**
   - `xz-6`: **+60%–100% faster** (`1.60×–2.00×` speedup; cutting pack wall-time nearly in half!).
   - `zstd-3`: **+30%–55% faster** (`1.30×–1.55×` speedup).
   - `lz4`: **+10%–35% faster** (`1.10×–1.35×` speedup).
   - `store`: **+0%–15% faster** (negligible raw copy cost; gains mainly when skipping wasted transform on rejects).
2. **Decision Accuracy & Ratio Preservation (`S3_strat_2pct_band` vs `S0_oracle`):**
   - **≥97% chunk decision accuracy** across all Dev chunk×codec decisions.
   - **≤0.3% aggregate ratio loss** (and `0.0%` regression on `prose_docs_txt` / `random_blob_bin`).
   - Escalation rate `<20%` of structured chunks (concentrated strictly on truly borderline chunks like `ieee_oui` / `Xorg.0`).
3. **Adversarial Bimodal Stress (`S1_prefix_2pct` vs `S3_strat_2pct_band`):**
   - `S1_prefix_2pct` will misclassify **≥2 of 3** adversarial bimodal chunks (causing >5% size regression or missed wins), whereas `S3_strat_2pct_band` will classify **3 / 3** accurately!
4. **Proxy Ablation (`S4_strat_2pct_z1proxy` vs `S3_strat_2pct_band`):**
   - `S4` will show **measurable mispredictions on `store` and/or `lz4`** (e.g., `ieee_oui` or `torture_edge` or `Xorg.0` where `store`/`lz4` win cleanly while `zstd-1` rejects or vice versa), validating target-codec sampling (`S3`) as strictly more accurate at <3% extra cost on `xz-6`.

## Kill Criteria
- **Exactness Hard Gate:** Any decoded chunk SHA-256 mismatch vs original raw chunk is an immediate block.
- **Ratio Preservation Gate:** `S3_strat_2pct_band` is **FALSIFIED** if it loses **>1.0%** aggregate compressed size vs `S0_oracle` on any Dev niche × codec, OR has **<93%** chunk decision accuracy on Dev.
- **Speedup Gate:** `S3_strat_2pct_band` is **FALSIFIED** if single-core pack speedup on structured Dev workloads (`tabular_num` + `logs` + `jsonl_events`) is **<25%** on `zstd-3` OR **<45%** on `xz-6`.
- **Held-Out Gate:** Run `--split held_out` (all 8 Held-Out single-file datasets × 4 codecs = 32 pairs) **ONLY** after Dev meets all Kill Criteria.
