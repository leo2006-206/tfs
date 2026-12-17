# Research Directions & Falsifiable Hypothesis Backlog

**Status:** Phase 1 SOTA Complete (2026-12-16) — Ready for Phase 2 Hypothesis Selection & Controlled Prototyping
**Evidence Base:** [SOTA_REPORT.md](../sota_study/SOTA_REPORT.md) + 6 persisted track source files in `../sota_study/sources/`
**Rule of Judgment:** Every hypothesis below has an explicit **success criterion**, **kill/failure criterion**, and **mandatory byte-exactness gate** (`decode(encode(x)) == x`, SHA-256 verified) evaluated across `lz4`, `zstd -3`, `xz -6`, and `store`. Negative results are logged as permanent findings.

---

## Expanded Map of 8 Research Directions

| # | Direction | Origin | Core Thesis | Priority |
|---|---|---|---|---|
| **D1** | **Sub-ms Multi-Tier Format Detection & Sub-File Segmentation** | User Guess #1 (Expanded) | Detect non-JSONL JSON/XML/YAML/Diffs/Code + mid-file format/entropy shifts & embedded Base64/Hex/JSON in <1 ms via a 3-tier deterministic cascade (no per-file ML on hot path). | High |
| **D2** | **Sub-Token, Parser-Free Numeric & Composite String Decomposition** | User Guess #2 (Expanded) | Replace brittle whole-line/whole-cell models with **Denum**-style numeric isolation, **LogFold** delimiter skeletons, **PIDS** composite CSV splitting, and lossless lexer token splitting. | **Very High** |
| **D3** | **Bounded Semi-Structured Shredding + Recursive Peeling (JSON & Agent Transcripts)** | User Guess #2 (Expanded) | Extend JSONL shredding to pretty-printed JSON and heterogeneous AI agent transcripts via ClickHouse/Variant hot-paths + exact formatting sidecars + embedded code/prose lanes. | **Very High** |
| **D4** | **Horizontal Cross-Column Correlation & Parametric Numeric Models** | **New (Director)** | Exploit intra-row cross-column correlations (**Corra** horizontal diffs / soft FDs) + **LeCo** piecewise linear trends + **ALP/Pco**-inspired modes + `bytedelta` with zero row reordering. | **Very High** |
| **D5** | **1% Stratified Sampling Cost Models & Backend-Aware Coupling** | **New (Director)** | Replace full double-compression guardrails with **BtrBlocks 1% contiguous-run sampling** (~1.2% time cost) + codec-specific profiles (`lz4` vs `zstd` vs `xz` vs `store`, plus Zstd Sequence Producer study). | **Very High** |
| **D6** | **Cross-File Similarity Ordering & Small-File Swarm Clustering** | **New (Director)** | Replace `(kind, ext)` ordering in solid blocks with **Odess CDS / Nilsimsa similarity ordering** (DwarFS-style) to close the gap vs `tar \| zstd` on small-file swarms & JSONL history bundles. | High |
| **D7** | **Reversible Chunked Row Reordering with Run-Compressed Permutations** | **New (Director)** | Stable-bucket rows by template/schema/key inside bounded chunks ($N \le 65{,}536$), compressing the $k$-run inverse permutation via run-aware/Elias-Fano coding only when net savings exceed permutation cost. | Medium |
| **D8** | **Composable Typed Transform DAG + Automated Evolutionary Discovery Loop** | **New (Director / Long-Term Goal)** | Refactor preprocessors into composable typed micro-transforms (online lightweight OpenZL paradigm) and build a held-out Pareto evolutionary harness (**ShinkaEvolve/OpenEvolve**-style) to discover novel transforms & cost models automatically. | High (Foundational) |

---

## Initial Falsifiable Hypotheses (Candidate Phase 2 Experiments)

### H1 (D5 — Fast Guardrail & Backend Calibration): 1% Stratified Contiguous-Run Trial Probing
- **Hypothesis:** Replacing `tfs`'s full-chunk double-compression guardrail with a **BtrBlocks-style 1% contiguous-run sample** (e.g., 8–10 contiguous 4–8 KB slices per 4 MB chunk) trial-compressed with the active backend (or fast `zstd -1`/`lz4` proxy) will recover **+25%–50% pack throughput** on large files (`aco_none_1.csv`, `seq_a1.2.csv`, `s14.txt`) while staying within **≤1.5%** of full-guardrail compression ratio and keeping **0** raw-prose/binary regressions.
- **Kill / Negative Result Criterion:** If sampling mispredicts on >5% of chunks or loses >2% average ratio on Tier A/B mixed corpora, document why and test hybrid 2-stage sampling (fast stats + larger sample on borderline chunks).

### H2 (D4 — Horizontal Cross-Column Decorrelation): Corra-Style Lightweight Intra-Row Diffs
- **Hypothesis:** Adding a fast 1%-sampled horizontal correlation detector inside `Tabular` (testing column pairs for integer/fixed-decimal differences `col_B - col_A` such as OHLC `high-open`, `low-open`, `close-open`, or `end_ts - start_ts`, plus high-purity functional dependencies `col_A -> col_B` with exception lane) will improve `market_ohlcv.csv` and `aco_none_1.csv` compression ratios by **≥10%–25%** under `zstd -3` and `xz -6` at **<10% pack-time overhead**, with zero row permutation overhead.
- **Kill / Negative Result Criterion:** If `zstd -3` / `xz -6` already captures cross-column correlations nearly as well after vertical delta coding (net gain <3%), log the negative result and test specifically on unsorted/random-order tables where vertical deltas fail.

### H3 (D2 — Universal Sub-Token / Parser-Free Preprocessing): Denum + LogFold Hybrid Transform
- **Hypothesis:** A parser-free **Numeric Isolation + Delimiter-Skeleton Sub-Token** transform (inspired by Denum + LogFold + PIDS, with exact leading-zero/format sidecar bits) will unlock strict byte-exact compression wins (**≥10%–25% better than raw `zstd -3`**) on datasets where current `tfs` falls back to `raw` (`Xorg.0.log`, `ieee_oui.csv`, `s14x.txt`) at **≥100 MB/s** in Rust, while outperforming rigid full-line `log_template` on multi-line/messy logs.
- **Kill / Negative Result Criterion:** If exact surface-form sidecars (whitespace/delimiters/leading zeros) consume more bytes than numeric delta savings on `ieee_oui.csv` or `Xorg.0.log`, measure the exact bit budget breakdown to identify which token classes pay off.

### H4 (D3 + D1 — Semi-Structured Generalization): Pretty-Printed JSON & Agent Transcript Peeling
- **Hypothesis:** Extending format detection + shredding to handle (a) pretty-printed multi-line JSON objects/arrays (`vscode_telemetry_core.json`, `iso_639-3.json`) with RLE indentation/skeleton sidecars, and (b) heterogeneous nested AI agent JSONL transcripts (`claude_session.jsonl`, `agy_transcript_full.jsonl`) via ClickHouse-style bounded hot paths + recursive splitting of embedded code/JSON/Base64 strings will achieve **≥15%–35% smaller archives than raw `zstd -3`** where `tfs` currently falls back to `raw`.
- **Kill / Negative Result Criterion:** If natural prose inside `claude_session.jsonl` dominates >70% of compressed bytes so envelope shredding gains <5%, measure byte share per field class (envelope vs tool JSON vs code vs prose) to direct effort toward prose/code transforms (static BPE/lexer) or cross-file similarity clustering instead.

### H5 (D6 — Cross-File Swarm Ordering): Odess CDS / Nilsimsa Similarity Sorting in Solid Blocks
- **Hypothesis:** Ordering files inside `tfs` solid blocks by lightweight **Gear-hash Content-Defined Sampling (Odess) or Nilsimsa similarity signatures** instead of `(kind, ext)` + path order will close most or all of the gap against `tar | zstd -3` on `synth/project_tree/` (currently `3.70x` vs `5.88x`) and `rsi_ai_history` (currently `6.59x` vs `10.92x`) while keeping O(1) random-access `tfs ls` and bounded 2–4 MB block granularity.
- **Kill / Negative Result Criterion:** If block-size splitting (2 MB cap) rather than file ordering is the primary cause of the gap vs monolithic `tar | zstd`, isolate ordering vs block-size vs dict-training in an ablation matrix.

### H6 (D4 — Parametric Numeric Modeling): LeCo Piecewise Linear Residual vs. Delta+ByteDelta
- **Hypothesis:** Replacing or augmenting `IntDelta`/`FixedDecDelta` with **LeCo**-style segmented linear trend residuals (plus `Blosc2`-style `byte-shuffle + bytedelta` on binary numeric lanes) will outperform 1st-order delta + `zstd -3` on smooth scientific/time-series/coordinate streams (`seq_a1.2.csv`, `aco_none_1.csv`, `s14.txt`) by **≥5%–15%** without degrading decode speed.
- **Kill / Negative Result Criterion:** If 1st/2nd-order byte-aligned delta + `zstd` FSE already matches LeCo within <2% (since `zstd` compresses constant deltas nearly as well as linear slopes), record where LeCo wins only on `store`/`lz4` vs `zstd`/`xz`.

### H7 (D7 — Reversible Bucketed Row Reordering): Break-Even Ablation on Unsorted Logs & CSVs
- **Hypothesis:** Stable bucketing of rows by template/low-cardinality key inside 64K-row chunks with run-compressed inverse permutations will yield net **≥15%–30% total size reduction** (including permutation vector) on unsorted logs/coords/CSVs (`s14x.txt`, shuffled `saas_analytics.csv`, mixed logs) while automatically abstaining on already-sorted or short-line files via the break-even estimator.
- **Kill / Negative Result Criterion:** If permutation overhead consistently outweighs clustering gains once `zstd` uses its native sliding window, establish the exact empirical break-even curve `(bytes_per_row, bucket_count k, row_count N)`.

### H8 (D8 — Autonomous Discovery Loop Prototype): Held-Out Multi-Corpus Pareto Harness
- **Hypothesis:** Wrapping a composable Rust/Python micro-transform sandbox inside a **ShinkaEvolve/OpenEvolve-style** evolutionary loop—enforcing hard Stage-1 byte-exactness + fuzzing, multi-codec Pareto fitness (`lz4`, `zstd`, `xz`), and a strict train vs. held-out dataset split (Tier A + synthetic + held-out real files)—can autonomously discover non-obvious transform combinations or cost-model heuristics that beat our hand-crafted `tfs` v1 baseline on held-out corpora without overfitting.
- **Kill / Negative Result Criterion:** If evolved candidates overfit training corpora (gain >5% on train, <0% on held-out), diagnose overfitting mechanisms and tighten corpus diversity / complexity penalties.

---

## Explicitly Deprioritized Dead Ends (from SOTA Evidence)
- **Online neural / LLM lossless text compressors** (`LLMZip`, `FineZip`, `NNCP`, `TRACE`, `DZip`): 4–7 orders of magnitude below CLI CPU throughput; serial arithmetic decode.
- **Heavy relational ML models** (`Squish` ~0.23 MB/s, `DeepSqueeze` ~0.59 MB/s): 200×–400× below >100 MB/s budget.
- **Naive byte/bit-plane shuffling on variable-length UTF-8 or Base64 text**: breaks character boundaries and increases entropy.
- **Unaligned sub-byte bit-packing directly upstream of `lz4`/`zstd`**: defeats byte-aligned LZ77 match-finders (only valid for `store` or standalone codecs).
- **Per-file neural content detection (`Magika` ~5 ms/file) on the hot streaming path**: viable only as an optional tie-breaker for large ambiguous files, never for 1,000-file swarms or streaming chunks.


---

## Post-`exp_001` Backlog Updates (Evidence-Anchored Re-Ranking & New Hypotheses)

Based on `exp_001` Residual Byte-Budget X-Ray (`xray_dev.json` + `runs.jsonl`):
- **Promoted to Top Priority:** `H2` (expanded to cross-scale Corra: **-59.2%/col** measured on OHLC!), `H1` (1% stratified guardrail: confirmed 1.7x–2.5x pack-speed tax!), and new **`H10`** (Reversible Hex/UUID Column Encoder: **45% / 275 KB** of compressed `otel_events.jsonl`!).
- **Revised / Pivoted:** `H3` pivoted away from length-pooled Denum & 4-lane lexer (both empirically killed in `exp_001`) toward **left-context-keyed numeric bucketing + leading-timestamp extraction**; `H5` deprioritized for `project_tree/` (payload is already 9.11x!) and superseded by **`H11`** (Columnar Catalog Compression) for tiny-file swarms (still valid to test `H5` later on multi-MB JSONL history swarms like `rsi_ai_history`).

### H9 `[Pivot]` (D3 + D1): Two-Regime Pretty-Printed JSON Shredder (Uniform Array + Map-Key Wildcard)
- **Hypothesis:** A reversible pretty-JSON preprocessor that distinguishes (a) uniform arrays of objects (`iso_639-3.json`, `iso_3166-2.json`: path shredding + RLE indentation sidecar + `FrontCode` on sorted string leaves) from (b) nested dynamic-key maps (`vscode_telemetry_core.json`, `nvidia_supported_gpus.json`: **suffix-key / map-wildcard shredding** collapsing `events.*.*.comment` into ~10 leaf columns + a separate front-coded map-keys stream) will cut `json_pretty` `zstd-3` size by **≥20%–35%** on uniform arrays and **≥10%–20%** on dynamic maps while remaining 100% byte-exact.
- **Kill Criterion:** If exact whitespace/indentation + key-order sidecars erase gains on dynamic maps (net <5% on `vscode_telemetry_core.json`), restrict pretty-JSON shredding to uniform arrays + high-whitespace (`>20%`) documents.

### H10 `[Exploit]` (D2): Reversible Hex / UUID Binary Column Encoder (in `Tabular` & `Jsonl`)
- **Hypothesis:** Adding a `HexBinary` (and `HexBinaryDelta` for sorted hex prefixes like MACs) column encoder inside `col_enc` (storing raw decoded bytes + a 1-bit/RLE case-flag + exact outlier lane for non-canonical rows) will cut `otel_events.jsonl` by **≥20%–28%** on top of `tfs-auto` (`10.29x → ~13.0x–14.0x` on `zstd-3`) and unlock strict `Tabular` wins on `ieee_oui.csv` (`+10%`) and Held-Out `ieee_mam.csv` / `ieee_oui36.csv`, at **<5% CPU overhead**.
- **Kill Criterion:** If total gain on `otel_events.jsonl` is <12% or on `ieee_oui.csv` is <5% under `zstd-3`, log exact byte accounting and diagnose why.

### H11 `[Wildcard]` (D6 / Container Layer): Columnar Catalog Compression for Tiny-File Swarms
- **Hypothesis:** Replacing row-oriented CBOR map-per-entry catalog serialization with a **columnar catalog layout** (front-coded sorted paths, integer enum tags, delta block/slice offsets, RLE mode/mtime/kind runs) will reclaim ~25–30 KB of structural catalog bloat on `project_tree.tfs` (`3.70x → ~4.4x+` with zero change to SHA-256 guarantees), and pairing it with an optional block-level Merkle integrity mode (instead of 32-byte per-file raw hashes for <4 KB solid-block members) would push `project_tree.tfs` to **~7.5x–8.5x**, beating `tar | zstd` (`5.88x`) while preserving O(1) `tfs ls` and full integrity!
- **Kill Criterion:** If columnar catalog encoding saves <15 KB on `project_tree.tfs` (or slows `tfs ls` above 10 ms), keep CBOR and investigate catalog zstd level / integer-key CBOR instead.


---

## Post-`exp_002` Backlog Updates (2026-12-16)
- **`H2` (Cross-Scale Corra) & `RawDelim`:** **VALIDATED (`exp_002`)** — ready for future `tfs-core` promotion batch.
- **`H10` (`HexBinary`):** **VALIDATED WITH REFINEMENT (`exp_002`)** — move `FrontCode` ahead of non-delta `HexBinary` and restrict odd-length non-delta hex to `store`/`lz4` (do not waste a dedicated turn; fold into promotion or next `col_enc` pass).
- **Scheduling Rule (Max-2-Exploit Quota):** Next experiment (`exp_003`) MUST pivot to an **orthogonal direction** — top candidates: **`H9`** (Two-Regime Pretty-JSON Shredder with Map-Key Wildcard) or **`H1`** (1% Stratified Guardrail) or **`H12`** below.

### H12 `[Pivot]` (D4 + D2): Ryu-Bijective Nullable `f64` Float + `ByteShuffle`/`Delta` Column Encoder
- **Origin:** Directly motivated by `exp_002` Held-Out diagnosis of `matplotlib_stocks.csv` (15–17-digit variable-precision IEEE-754 floats + `,,,,` nulls currently stuck at `2.70x`).
- **Hypothesis:** Parsing string columns into IEEE-754 `f64` where `ryu_shortest_string(f) == raw_bytes` (zero formatting sidecar bits for canonical Python/pandas/JSON floats + compact null/outlier bitmap & verbatim lane), then applying `Blosc2`-style **`byte-shuffle + bytedelta`** (or XOR-delta) on the 8-byte float planes, will compress scientific/finance float CSVs (`matplotlib_stocks.csv` and new Dev float benchmark) by **≥20%–40%** over `zstd-3` / `lz4` while unlocking horizontal Corra diffs on arbitrary variable-precision floats!
- **Kill Criterion:** If Ryu-canonical check rejects >30% of real float cells (creating large outlier overhead) OR `byte-shuffle + bytedelta` gains <8% over raw `zstd-3`, log exact canonical-match rates and pivot to `ALPrd` front-bit splitting.


---

## Post-`exp_003` Backlog Updates (2026-12-17)
- **`H9` (`JSHD` Unified Shape-Collapsed & Map-Key Wildcard JSON Tree Shredder):** **VALIDATED (`exp_003`)** — unconditional win across all 4 codecs on BOTH Dev (`iso_639-3` `15.09x`, `vscode` `11.15x` z3) and blind Held-Out (`nvidia_gpus` `33.80x`, `iso_3166-2` `11.25x` z3) at `177–241 MB/s` Rust encode. Ready for the `tfs-core` promotion batch alongside `exp_002` wins (`RawDelim`, Cross-Scale Corra `HorizDiff`, refined `HexBinary`).
- **Top Orthogonal Candidates for `exp_004`:**
  1. **`H1` (`D5` — BtrBlocks 1% Contiguous-Run Stratified Sampling Guardrail + Backend-Aware Decision Model):** Attacks the global `1.7×–2.5×` single-core pack-speed tax across ALL structured niches (`logs`, `tabular`, `jsonl`, `json_pretty`) AND provides the principled backend-aware selector needed for codec-asymmetric encoders (`exp_002` odd-length hex on `store`/`lz4` only; `exp_003` prose dedup on `store`/`lz4` vs `zstd`/`xz`).
  2. **`H12` (`D4+D2` — Ryu-Bijective Nullable `f64` Float + `ByteShuffle`/`ByteDelta`):** Attacks variable-precision scientific/finance floats with nulls (`matplotlib_stocks.csv` stuck at `2.70x`).
  3. **`H11` (`D6` — Columnar EOF Catalog Compression for Tiny-File Swarms):** Attacks `project_tree.tfs`'s `107.8 KB` (59.4%) catalog footer overhead.


---

## Post-`exp_004` Backlog Updates (2026-12-17)
- **`H1` (`S3c_amort_4pct_band` Scale-Amortized Stratified Sampling Guardrail):** **VALIDATED (`exp_004`)** — `132/132` (`100.0%`) exact Oracle decision accuracy and `+0.00%B` zero ratio loss across Dev + Bimodal + Blind Held-Out × all 4 codecs, recovering **`4.47×` structured `xz-6` speedup (`9.98×` `tabular_num`, `6.11×` `logs`, `5.83×` `jsonl_events`)** and **`1.28×–1.78×` `zstd-3` speedup**. Ready for `tfs-core` promotion (with `MIN_CHUNK_FOR_SAMPLING = 256 KB`).
- **Promotion Readiness Milestone:** Five Held-Out-verified breakthroughs (`RawDelim`, Cross-Scale Corra `HorizDiff`, refined `HexBinary`, `JSHD` JSON Tree Shredder, and `S3c` Scale-Amortized Stratified Guardrail) are now ready to integrate into `crates/tfs-core/` (v2 research promotion batch) — OR precede promotion with one more orthogonal experiment (`H12` Ryu-Bijective Nullable `f64` Float + `ByteShuffle`/`ByteDelta` on `D4+D2`, or `H11` Columnar EOF Catalog Compression on `D6`).


---

## Post-`exp_005` & `exp_006` Backlog Updates (2026-12-17)
- **`H12` (`TAG_FLOAT` Zmij-Bijective Nullable `f64` + `f32`-Narrow + `ByteShuffle`/`ULP1`/`ULP2`/`Float-Corra` + Entropy Gate):** **VALIDATED (`exp_005`)** — blind Held-Out `matplotlib_stocks.csv` jumped `2.71x → 6.26x` (`-56.7%`) on `zstd-3`, `2.97x → 6.48x` (`-54.2%`) on `xz-6`, `1.62x → 5.89x` (`-72.5%`) on `lz4`, `1.04x → 3.88x` (`-73.2%`) on `store` at `105–158 MB/s` Rust encode, `0.0%` regression on short/fixed decimals.
- **`H11` (`TFSC` v1 Columnar Binary EOF Catalog `C1_split_z3` Layer A + `C4a`/`C4b` Layer B):** **VALIDATED (`exp_006`)** — 100% lossless full-SHA256 Layer A cut non-hash catalog metadata `-65%..-79%` and sped up decode `1.5×–3.4×` across Dev (`project_tree` `3.70x→4.32x` z3, `tree_vscode_ext` `7.71x→7.77x` beating `tar|zstd`, 1-file `saas_analytics` `-36.4%` vs CBOR) and blind Held-Out (`tree_cargo_manifests` `11.65x→12.13x` z3, `-35.5%` footer, `2.1×` faster decode); opt-in Layer B (`C4b` block-SHA256 scoped to multi-file solid blocks) reached `8.32x` on `project_tree` and `12.79x` on `tree_cargo_manifests`.
- **New Evidence-Anchored Follow-Up Hypothesis (`H13`, `D2+D4`):** **Nullable Variable-Scale Decimal Column Encoder** (`[mantissa_i64_delta][scale_0..4_byte][null_bitmap]`) targeting short variable-precision decimals (`dev_short_var_decimals.csv`: `"12.3"`, `"23.27"`, `"0.5"`, `""`) where binary IEEE-754 `f64` provably cannot win (`EMPIRICAL-DEAD-END-10`).
- **Top Strategic Priority Now:** **Promotion Batch v2 into `crates/tfs-core/`** integrating all **7 Held-Out-verified breakthroughs** (`RawDelim`, Cross-Scale Corra `HorizDiff`, refined `HexBinary`, `JSHD` JSON Tree Shredder, `S3c` Stratified Guardrail, `TAG_FLOAT` Zmij Nullable `f64`, and `TFSC` v1 Columnar Catalog Layer A + optional `--integrity block`), followed by launching **`H8` (`D8` Autonomous Research-Agent Loop)** against the v2 baseline!

---

## Post-Promotion Batch v2 Status Update (`tfs-g0.2`, Commit `ad6c9bc`, 2026-12-17)
- **SHIPPED IN PRODUCTION (`crates/tfs-core`, `tfs-cli`, `tfs-py`, `~/.local/bin/tfs-g0.2`):**
  - `H1` (`S3c` Dual-Path Stratified Guardrail + Solid-Block `JSHD` Coalescing) — **SHIPPED**
  - `H2` (Cross-Scale Corra `HorizDiff` + Gated `RawDelim` + Corra-aware column-pruned `tfs query`) — **SHIPPED**
  - `H9` (`JSHD` Unified JSON Tree Shredder `--transform json`) — **SHIPPED**
  - `H10` (3-Tier Refined `HexBinary` / `HexBinaryDelta`) — **SHIPPED**
  - `H11` (`TFSC` v1 Columnar Binary EOF Catalog + opt-in `--integrity block` + legacy CBOR compatibility) — **SHIPPED**
  - `H12` (`TAG_FLOAT` `zmij`-Bijective Nullable `f64` + `f32`-Narrow + `Float-Corra` + Entropy Gate) — **SHIPPED**
- **Active Next Hypotheses (Post-Adversarial Audit on v0.2 Baseline — v0.3 Roadmap Approved `2026-12-17T23:10Z`):**

---

## v0.3 Research Roadmap (Approved `2026-12-17T23:10Z`, Post-Audit `d640104`)

### New Orthogonal Direction `D9` — Stream-Typed Specialized Backend Dispatch
- **Origin:** Post-v0.2 residual ceiling analysis + User–Director strategy session (`2026-12-17`).
- **Core Thesis:** Rather than replacing `zstd`/`xz` with a monolithic LZ77 compressor (poor ROI), exploit `tfs`'s existing shredded typed columns + per-block `BlockDesc::codec_id` to dispatch homogeneous streams to specialized, fast 2016–2025 backends (**numeric binning+tANS** for numbers, **Order-1 rANS** for Markov ID/categorical streams, **fast `BWT+MTF/RLE+rANS`** for prose/code/messy logs, **`zstd`** for LZ77-heavy strings).

### Pre-`exp_008` Prerequisite — 2016–2026 Specialized Backend & Classic Codec SOTA Addendum
- Write `sota_study/sources/07_specialized_backends_2016_2026.md` covering `pcodec` (`pco`), `htscodecs` Order-1 rANS (Bonfield `2016–2022`), `libsais` BWT (`2021`) + `libbsc` (`BWT+QLFC`) / `Kanzi`, `Brotli` (`2016`) static dict + 2nd-order context modeling / WRT, `Sprintz` (`2018`), `White-Box Compression` (`CIDR 2020`), `TurboPFor` (`2016–2023`), `PIDS` (`VLDB 2020`), and `LogReducer`/`LogGrep` (`2021/2023`).

### Priority 1 (`exp_008`) — `H14` `[Wildcard / Pivot]` (`D9`): Stream-Typed Specialized Backend (`tfs-native` Hybrid Codecs)
- **Hypothesis:** Pairing `tfs` v0.2's shredded typed streams with three fast per-stream backends — (a) `pco`-style numeric quantile-binning + tANS on `IntDelta`/`FixedDecDelta`/`HorizDiff`/`Float64`, (b) `htscodecs`-style Order-1 rANS on `Dict` IDs / `tpl_ids` / `schema_ids` / `JSHD` `op_stream` / `FrontCode` LCPs, and (c) `S3c`-gated fast `BWT` (`libsais`/SA-IS) + `MTF/RLE` + `rANS` on prose, source code, JSON comments (`vscode` `68.5%` residual), `ieee_oui` addresses, and messy logs (`Xorg.0.log`) — will beat `tfs-g0.2 (zstd-3)` by **≥15%** across `tabular_num`, `prose_docs`, and `json_pretty` comments at **≥50 MB/s single-core pack** and **≥150 MB/s decode** (100% SHA-256 verified, zero regression via guardrail).
- **Kill / Negative Result Criterion:** If any of the 3 backend primitives gains `<5%` over `zstd-3` or drops below `40 MB/s` pack / `120 MB/s` decode on Dev + Held-Out, prune that individual primitive and keep only Pareto-strict winners.

### Priority 2 (`exp_009`) — `H15` `[Exploit / Pivot]` (`D3`): Forest-`JSHD` for Heterogeneous Nested JSONL & AI Agent Transcripts
- **Hypothesis:** Generalizing v0.2's `JSHD` (`json_tree.rs`) into a multi-document chunk-level JSONL forest shredder (with exact EOL sidecar and recursive embedded-JSON-in-string peeling) will achieve **≥20% smaller archives than raw `zstd-3`** on heterogeneous real AI agent JSONL transcripts (`claude_session.jsonl`, `agy_transcript_full.jsonl`) at **≥100 MB/s** encode, where flat `Jsonl` currently falls back to `raw`.
- **Kill / Negative Result Criterion:** If natural prose inside agent transcripts dominates so heavily that structural forest-shredding gains `<5%` before `BWT`/`Brotli` prose coding, document exact byte shares and pair directly with `H14`'s prose backend.

### Priority 3 (`exp_010`) — `H13 + H16` `[Exploit]` (`D4+D2`): Tabular v3 (Nullable Variable-Scale Decimals + Categorical Soft-FD Corra + 2nd-Order/Linear Numeric Predictors)
- **Hypothesis:** Adding (a) nullable variable-scale decimal encoding (`[mantissa_i64_delta][scale_0..4][null_bitmap]`, `H13`), (b) categorical soft functional-dependency Corra (`col_A -> col_B` lookup + exception lane, e.g. `city -> zip`, `site -> cluster`), and (c) 2nd-order delta / `Sprintz FIRE` / `LeCo`-lite piecewise linear predictors will yield **≥15%** on `dev_short_var_decimals.csv` and **≥5%–15%** extra savings on real multi-column simulation/business CSVs at `<10%` pack-time overhead.
- **Kill / Negative Result Criterion:** Prune any sub-mode gaining `<3%` over v0.2 `zstd-3` (and measure interaction with `H14`'s `pco` backend).

### Priority 4 (`exp_011`) — `H3 + H17` `[Pivot]` (`D2`): PIDS Composite String Splitting & Left-Context Messy-Log Sub-Token Transform
- **Hypothesis:** Combining `PIDS` (VLDB '20) unsupervised delimiter-skeleton sub-column splitting (ISO-8601 timestamps, URLs, IP:port, `k=v` strings) with left-context-keyed numeric isolation (avoiding `exp_001`'s global length-pooling trap) will beat `tfs-g0.2 (zstd-3)` by **≥10%** on `Xorg.0.log`, `apt_history.log`, and composite-string CSVs at **≥80 MB/s**.
- **Kill / Negative Result Criterion:** If surface-form/delimiter sidecars erase gains (`<5%` net on `Xorg.0.log` and `apt_history.log`), log exact bit breakdown and delegate messy logs to `H14`'s `BWT+rANS` backend.

### Priority 5 — Systems & Meta-Discovery (`zone_maps` + `seek_table` + `H8`)
- Populate reserved `ChunkDesc::zone_maps` (per-chunk column min/max) and `seek_table` for 10× faster filtered queries on 100 MB–1 GB+ archives, then launch **`H8` (`D8` Autonomous Research-Agent Loop)** over the expanded transform + typed-backend primitive space.
- *(Note for v0.3 container evolution: bump `FORMAT_VERSION = 2` or allocate `FOOTER_CODEC_TFSC = 4` when introducing new v0.3 wire features while preserving read support for v1 CBOR and v1 TFSC so older readers fail with a clean version error.)*
