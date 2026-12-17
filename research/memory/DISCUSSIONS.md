# Director–User Discussion & Decision Log

> Timestamped provenance of strategic discussions, user hypotheses, governance decisions, and scope adjustments between the User and Research Director, starting from the launch of the reversible format-aware preprocessing research project. Every future agent or autonomous loop should read this alongside `FINDINGS.md` and `PARETO_BOARD.md`.

---

## [2026-12-16T21:53Z – 22:15Z] Conceptual Alignment: Reversible Preprocessing Mechanics & Backend-Agnostic Trade-Offs
- **Topic:** Discussed what `tfs` does in its reversible preprocessing layer, standard literature terminology (reversible preprocessors/decorrelation filters, format/structure-aware compression, cascaded lightweight encodings, schema shredding, template extraction), ratio-vs-speed mechanics, and backend-agnostic effectiveness.
- **Key Takeaway Agreed:** Structural/mathematical transforms (syntax stripping, column transposition, arithmetic/prefix decorrelation) improve compression across *all* backends, whereas unaligned bit-packing before byte-oriented LZ77 (`lz4`/`zstd`) or over-fragmenting tiny streams before `xz` can backfire—making byte-friendly intermediate encodings plus black-box/sampled backend feedback essential.

## [2026-12-16T22:16Z – 22:25Z] Project Charter & Phase 1 SOTA Kickoff
- **User Direction & Operating Model:**
  - Launched research project to discover novel/better **reversible format-aware compression preprocessing** algorithms, ultimately building toward an **autonomous research-agent loop** (starting collaboratively first).
  - Designated the flagship reasoning model (Gemini 4 Neon) as **primary Research Director and Judge** with high autonomy inside `/home/leowong/Project/text-files-saver/gemini/` (strict boundary: never touch sibling `../claude/`).
  - User preference: concise executive summaries in chat; full technical reports persisted in `gemini/research/` for the Director and future agents.
  - Research ethos: **open-minded, novel, honest about failures** ("fail is ok, findings are good, no matter success or failure").
  - Worker tier: delegate searching/reading to cheap model tier (**Gemini 4 Hydrogen / `flash`**) and require every worker to persist raw reading notes and verified source ledgers on disk.
  - Adapted methodology from user's Claude Code `deep-research` skill.
- **User's Two Initial Guesses:** (1) Smarter format detection; (2) Better transformation algorithms—explicitly challenging the Director to uncover additional orthogonal directions.
- **Director Outcome (Phase 1 Completed `2026-12-16T22:45Z`):** 6 parallel Hydrogen researchers logged 220+ verified sources; Director synthesized [SOTA_REPORT.md](../sota_study/SOTA_REPORT.md) and expanded the search space from 2 to **8 orthogonal directions (`D1`–`D8`)** plus pruned dead ends (`LLMZip`/`FineZip`, `Squish`/`DeepSqueeze`, naive UTF-8 shuffle, unaligned bit-packing before LZ77, hot-path neural sniffing).

## [2026-12-16T22:55Z – 23:08Z] Research Memory & Anti-Tunnel-Vision Governance Design
- **User Suggestions (from prior `Project/rsi` polyomino research-agent loop experience):**
  1. **Incremental Research Memory & Pre-Registered Lab Notebook:** Write hypothesis, problem statement, and expectations *before* experiments, and record incremental thoughts/results/reflections *during* and *after* execution (countering agents' habit of only summarizing retroactively at the end).
  2. **Forced Exploration / Anti-Tunnel-Vision:** Force explicit generation of new directions/angles alongside small continuation tweaks to prevent linear plan fixation.
- **Director Critique & Adopted Design:**
  - Enforced pre-registration mechanically in `harness/runner.py` (`plan.md` gate) + automatic immutable `runs.jsonl` logging on every run (including failures).
  - Separated cold provenance (`exp_NNN/notebook.md`, `runs.jsonl`) from compact hot memory (`memory/FINDINGS.md`, `EVENTS.jsonl`, `PARETO_BOARD.md`).
  - Added **Evidence-Anchored 3-Branch Post-Mortem** (`[Exploit]`, `[Pivot]`, `[Wildcard]`), **Max-2-Exploit Quota**, **Dev vs. Held-Out Split**, **Stage-1 Adversarial Byte-Exactness Fuzzing**, and **Residual Byte-Budget X-Rays**.
- **User Approval (`2026-12-16T23:08Z`):** Approved full setup and execution of `exp_001` (Baseline Pareto Anchor + Dev Residual X-Ray).

## [2026-12-16T23:16Z – 23:29Z] `exp_001` Review, Discussion Provenance, Mandatory "Why" Standard & `exp_002` Launch
- **Diagnostic Highlights Reviewed:** `exp_001` established the 4-codec baseline across 27 datasets (`store`, `lz4`, `zstd-3`, `xz-6`), revealed **-59.2%/col Corra OHLC savings**, **45% ASCII hex `trace_id`/`span_id` in `otel_events.jsonl`**, and overturned the swarm-ordering hypothesis (`project_tree.tfs` data is already `9.11x`; `59.4%` / `107.8 KB` is EOF CBOR catalog footer!), while empirically killing naive length-pooled Denum, 4-lane log lexer, naive CSV tail-token split, and full-path JSON shredding on dynamic maps.
- **Two User Governance Additions Approved & Adopted:**
  1. **Persist Director–User Discussion Log (`memory/DISCUSSIONS.md`):** Maintain timestamped logs of all strategic human–Director discussions starting from the project kickoff prompt.
  2. **Mandatory `Why / Reasoning` Section Everywhere:** Enforce **Hypothesis → Why / Reasoning → Results → Conclusion** across `experiment_protocol.md`, `runner.py` pre-registration gate (`## Why / Reasoning`), experiment notebooks, and executive summaries.
- **Authorized Next Step:** Launch **`exp_002`** (`H2` Cross-Scale Corra Horizontal Diffs + `H10` Reversible Hex/UUID Binary Column Encoder) end-to-end under the updated protocol.

## [2026-12-16T23:56Z] Session Wrap-Up & Sequential Handoff Convention (`0001`, `0002`, ...)
- **Context Checkpoint:** Session reached ~80% context after completing `tfs` v1 housekeeping, Phase 1 SOTA (220+ sources), governance/memory/harness setup, `exp_001`, and `exp_002` (Dev + locked Held-Out).
- **User Convention Adopted:** Number session handoffs sequentially with zero-padded 4-digit labels (`0001`, `0002`, `0003`, ...) under `docs/handoffs/HANDOFF_NNNN.md`, keeping `docs/HANDOFF.md` synced to the latest handoff.
- **Handoffs Written:** Archived prior handoff as `docs/handoffs/HANDOFF_0001.md`, wrote `docs/handoffs/HANDOFF_0002.md`, and mirrored it to `docs/HANDOFF.md`. Next session starts cold from `HANDOFF_0002.md` + hot memory files (`DISCUSSIONS.md`, `FINDINGS.md`, `PARETO_BOARD.md`, `experiment_protocol.md`, `backlog.md`) and launches orthogonal `exp_003`.

## [2026-12-17T00:01Z – 00:30Z] Autonomous Director Session: Orthogonal Pivots `exp_003` (`H9` `JSHD`) & `exp_004` (`H1` Stratified Guardrail)
- **User Delegation:** Instructed Director to read `HANDOFF_0002.md` and autonomously decide and execute next steps.
- **Director Execution (Strictly Following Max-2-Exploit Quota & 4-Phase Protocol):**
  1. **`exp_003` (`H9`, `D3+D1`, `[Pivot]` — Unified Shape-Collapsed & Map-Key Wildcard JSON Tree Shredder `JSHD`):**
     - Unified both uniform pretty-printed arrays and minified dynamic-key maps into a single zero-unescaping RFC 8259 Rust `cdylib` (`FormatStyle` + frequent Object-Shape opcodes + per-depth `dyn_keys` + `(ctx_key, in_arr)` columnar routing + `OP_ARR_STR`/`OP_ARR_NUM` + `const_len` `FrontCode`).
     - Caught and fixed `FrontCode` misfiring on English prose at Mid-Run Checkpoint (`lcp_share >= 25% && avg_lcp > 1.25`).
     - Won unconditionally on Dev (`iso_639-3`: `15.09x` `-40.3%` z3; `vscode` minified: `11.15x` `-12.3%` z3, overturning `exp_001`'s `-712%` failure!) AND generalized even stronger on blind Held-Out (`nvidia_gpus` minified: **`33.80x` `-38.3%` z3, `9.21x` store, `22.67x` lz4, `41.32x` xz-6**; `iso_3166-2`: `11.25x` `-30.1%` z3) at `177–241 MB/s` Rust encode.
  2. **`exp_004` (`H1`, `D5`, `[Pivot]` — BtrBlocks Scale-Amortized Stratified Sampling Guardrail & Backend Proxy Ablation):**
     - Tested 5 strategies directly against production `tfs-core` read-only across 16 Dev files + 3 adversarial bimodal chunks + 8 blind Held-Out files × 4 codecs.
     - Caught two critical Run #1 failure modes at Mid-Run Checkpoint (unamortized $O(1)$ `meta_cbor` + micro-block framing inflation, and `LogTemplate` `tpl_counts >= 16` collapse under 2% samples) and confirmed `S4`'s `zstd-1` proxy exploded `store` `+96.9%` / `lz4` `+19.0%`.
     - Fixed with `S3c_amort_4pct_band` (solid sample + $f$-amortized `meta_cbor` + 4% `Log`/`Jsonl` stratified runs + `[0.92, 1.03]` band), achieving **`132/132` (`100.0%`) exact Oracle accuracy**, **`+0.00%B` loss**, **`4.47×` structured `xz-6` speedup (`9.98×` `tabular_num`, `6.11×` `logs`, `5.83×` `jsonl_events`)**, and **`1.28×–1.78×` `zstd-3` speedup** across Dev + Bimodal + Blind Held-Out!
- **Next Recommended Decision:** With **5 Held-Out-verified mechanisms ready across `D1`–`D5`**, either (a) run `exp_005` (`H12` Ryu-Bijective Nullable `f64` Floats OR `H11` Columnar Catalog Compression), OR (b) execute **Promotion Batch v2** integrating all 5 validated wins into `crates/tfs-core/` with red-first tests and full Tier A/B verification.

## [2026-12-17T11:49Z – 12:20Z] Housekeeping Commit + Option 2 Orthogonal Breakthroughs `exp_005` (`H12` Nullable `f64`) & `exp_006` (`H11` Columnar Catalog)
- **User Instruction:** "Housekeeping first, then continue on options 2".
- **Housekeeping Completed:** Committed the clean research foundation (`research/`, `docs/handoffs/HANDOFF_0001..0003.md`, `docs/HANDOFF.md`, `.gitignore`) to `main` at `af0de57` while keeping production `crates/` and `python/` untouched (`87/87` tests green).
- **Option 2 Execution (Both `H12` and `H11` Validated on Dev + Blind Held-Out):**
  1. **`exp_005` (`H12`, `D4+D2`, `[Pivot]` — Zmij-Bijective Nullable `f64` Float Column Encoder `TAG_FLOAT`):**
     - Built a 5-file deterministic Dev float suite (`dev_stocks_f64_nulls`, `dev_stocks_f32promo_nulls`, `dev_scientific_sensors`, `dev_ml_gaussian_uncorr`, plus short-decimal anti-trap `dev_short_var_decimals`) keeping Held-Out `matplotlib_stocks.csv` completely isolated.
     - Empirically proved both the short-decimal trap (`+121%..+141%` bloat without entropy gate → `0.00%` regression with our 0-order per-plane Shannon entropy gate) and the `f32`-exact ZigZag sign-flip trap (`5.87x → 7.30x` when narrowed to 4-plane `f32`), plus caught `zmij`'s `<1e-5` vs Python `<1e-4` scientific-notation threshold at Mid-Run Checkpoint.
     - **Blind Held-Out `matplotlib_stocks.csv`:** jumped on the very first run from `2.71x →` **`6.26x` (`-56.7%`) on `zstd-3`**, `2.97x →` **`6.48x` (`-54.2%`) on `xz-6`**, `1.62x →` **`5.89x` (`-72.5%`) on `lz4`**, and `1.04x →` **`3.88x` (`-73.2%`) on `store`** (`105–158 MB/s` Rust encode, `0.0%` regression on Held-Out `ieee_mam`/`ieee_oui36`).
  2. **`exp_006` (`H11`, `D6 / Container Layer`, `[Wildcard]` — Columnar Binary EOF Catalog `TFSC` v1):**
     - Benchmarked directly against production `tfs-core` read-only across Dev (`project_tree/`, `tree_vscode_ext/`, 1-file `saas_analytics_csv`) and blind Held-Out (`tree_cargo_manifests/`) × 4 codecs + `tar | codec`.
     - Mid-Run X-Ray exposed `chunks` (`3,500 B` z3) as the #2 structural cost due to `writer.rs` solid-block `(kind, ext, basename, path)` sorting vs `path`-ordered `entries`; adding 1-byte `solid_cursor_mode` collapsed `chunks` by `-96.1%` (`3,500 B → 138 B`).
     - **Layer A (`C1_split_z3`, 100% lossless full 256-bit per-file SHA-256):** cut non-hash metadata `-65%..-79%` and sped up decode `1.5×–3.4×` across every archive (`project_tree` `3.70x→4.32x` z3 / `5.34x` xz6; `tree_vscode_ext` `7.71x→7.77x` beating `tar|zstd`; 1-file `saas_analytics` `-36.4%` smaller than CBOR; **blind Held-Out `tree_cargo_manifests`** `11.65x→12.13x` z3 / `13.75x` xz6, `2.1×` faster decode).
     - **Layer B (`C4a` / `C4b`, opt-in block-level SHA-256 for multi-file solid blocks):** pushed `project_tree` to **`8.32x` z3 / `13.17x` xz6** and Held-Out `tree_cargo_manifests` to **`12.79x` z3**, beating `tar | zstd` across all 3 swarms.
- **Next Recommended Milestone:** We now have **7 orthogonal Held-Out-validated breakthroughs spanning `D1`–`D6`** ready for **Promotion Batch v2 into `crates/tfs-core/`** (Option 1), followed by launching the **Autonomous Research-Agent Loop (`H8`, `D8`)** on top of the v2 engine.

## [2026-12-17T12:23Z – 12:48Z] Commit (`828b5ad`) + Pre-Promotion 7-Mechanism Combination, Interaction & Runtime Cost Audit (`exp_007`)
- **User Guidance (refined via `/leo-prompt-refine`):** Commit `exp_005`/`exp_006`/`HANDOFF_0004`, then before promoting into `crates/tfs-core/`, design and run a unified combination evaluation (`exp_007`) mapping which mechanism targets which data, measuring synergy vs. interference across all 7 breakthroughs, and decomposing single-core runtime cost (transform encode/decode vs. guardrail probe vs. backend codec compress/decompress vs. net pack/unpack).
- **Commit Completed:** `828b5ad` on `main` (production `crates/` and `python/` untouched).
- **Pre-Promotion Gate Outcome (`exp_007` — PASSED with Zero Blockers, 5 Rules Locked):**
  - Unified native Rust benchmark across all 24 Dev files (16 corpus + 5 Dev floats + 3 adversarial stress files) + 2 Dev swarms + all 9 blind Held-Out datasets × 4 codecs (`store`, `lz4`, `zstd-3`, `xz-6`, single-core `-j 1`, 100% SHA-256 verified).
  - **`S3c × v2` Accuracy:** **`152 / 152` (`100.00%`)** exact Oracle match, **`+0 B` (`+0.000%`)** loss!
  - **Three Real Interactions Caught Before Touching `tfs-core`:**
    1. `I2` (`S3c × JSHD`): Naive line-slicing broke `JSHD` on pretty JSON (`iso_639_3`, Held-Out `iso_3166_2` failed `4/4` codecs); fixed to `100%` via `PostTransformSample` (`3.3×–4.8×` faster `xz-6`!).
    2. `I1` (Column Precedence): Resolved `ieee_iab` vs `ieee_mam`/`ieee_oui36` via 3-tier `HexBinaryDelta → FrontCode → EvenHexBinary`.
    3. `I3` (Stream Layout): Proved per-column `>=16 KB` blocks beat solid streams once Corra/RawDelim/Hex are active — keeping column-pruned `tfs query` intact with zero ratio penalty!
  - **Runtime Cost Answer:** Backend compression runs **`6×–23×` faster** on transformed streams, making total Dev `xz-6` pack **`2.6×` faster than RAW `xz-6`** (`6.3 s` vs `16.4 s` raw / `20.6 s` v1) and `xz-6` unpack `1.13×–1.74×` faster than raw `xz-6`; `zstd-3` net pack beats `v1` by `1.11×–2.21×` (`120–311 MB/s`, `670 MB/s` prose rejection); on `store`/`lz4`, transform encode (`120–350 MB/s`) and decode (`350–1,500 MB/s`) trade raw memcpy speed for `2×–9.3×` smaller output.
- **Ready Now:** Execute **Promotion Batch v2 into `crates/tfs-core/`** following the 5-rule integration blueprint in `exp_007/notebook.md`.

## [2026-12-17T13:05Z – 13:45Z] Promotion Batch v2 Shipped into Production (`crates/tfs-core`, `tfs-cli`, `tfs-py`) + Opt-In `--integrity block` (`tfs-g0.2`)
- **User Decision:** After clarifying `--integrity block` (Layer B block-level 256-bit SHA-256 scoped strictly to multi-file solid blocks, keeping per-file 256-bit SHA-256 as the default and on all single-file / multi-block entries), User approved: *"also expose opt-in --integrity block, and you are good to go"*, and requested installing the new release binary side-by-side as **`~/.local/bin/tfs-g0.2`** (preserving `tfs-g0.1` for comparison).
- **Clean Research Commit First:** Committed `exp_007`, memory updates, and `HANDOFF_0005.md` to `main` at `eca661f` before touching production crates.
- **Production Promotion Completed (Phases 1–5) + Two Production Benchmark Catches Fixed:**
  1. **Phase 1 (`col_enc.rs`, `tabular.rs`, `query/engine.rs`):** Promoted `RawDelim` (`8`), `HexBinary`/`HexBinaryDelta` (`9`), Cross-Scale Corra `HorizDiff` (`10`), `zmij`-bijective nullable `Float64` + `Float-Corra` (`11`, `mean_exp` pre-filter + 256-row pair cap), 3-tier `HexBinaryDelta → FrontCode → EvenHexBinary`, and transitive `column_ref_dependency` pulling for column-pruned `tfs query`.
  2. **Phase 2 (`json_tree.rs`, `sniff/mod.rs`, `transform/mod.rs`):** Promoted hardened `JSHD` (`TransformKind::JsonTree`, `--transform json` / Python `"json"`), upgraded >64 KiB minified/pretty JSON sniffing via `serde_json::Error::is_eof()`.
  3. **Phase 3 (`writer.rs`):** Promoted Dual-Path `S3c` stratified sampling guardrail (`>= 256 KiB`, `[0.92, 1.03]` band, active codec, `K = 8` line runs + `PostTransformSample` for `JsonTree`).
  4. **Phase 4 (`format.rs`, `tfsc.rs`, `writer.rs`, `reader.rs`, `ops/mod.rs`, `tfs-cli`, `tfs-py`):** Promoted self-framed `TFSC` v1 columnar EOF catalog (backward-compatible CBOR sniffing in `reader.rs`) and opt-in `--integrity <file|block>` / Python `integrity="file"|"block"` with deterministic scoped Layer B verification (`block_sha256` checked inside `read_block_with_limits` on every read/verify/unpack).
  5. **Two Real Production Regressions Caught & Turned into New Records on Full 27-Dataset × 4-Codec Benchmark:**
     - **Catch #1 (`logs` `14.45x → 13.51x`):** Copying `exp_003`/`exp_007`'s `<= 25%` / `<= 4096` dict cap into `col_enc.rs` evicted high-cardinality log IP/URL/package columns (`> 4096` unique values) from `Dict`. Replacing the hard 4096 cap with an exact uncompressed net-byte gate (`est_dict_total <= 92% raw` for 2-byte IDs, up to `65,535` entries) restored Dev `logs` to `14.45x` / `17.42x xz-6` and pushed Held-Out `logs` to a new record **`11.21x` z3 / `13.93x` xz-6**.
     - **Catch #2 (`tree_vscode_ext` `7.77x → 7.41x`):** Step 4a wrote 34 medium (>64 KiB) `.json` TextMate grammars as 34 isolated `json_tree` blocks, breaking cross-file LZ77 sharing across near-duplicate C++/TS/JS grammars. Adding **solid-block `JSHD` coalescing** (`solid(JSHD)` vs `solid(Raw)` in Step 4a) turned the regression into a massive new record: `tree_vscode_ext` jumped from `7.77x` to **`8.51x`** z3 (full SHA-256!) / **`8.62x`** (`--integrity block`) and `10.59x` / `10.76x` xz-6 (`small_file_swarm` Dev agg `7.95x` z3!).
- **Verification:** `86/86` Rust tests + `13/13` Python tests green; `120/120` Dev + Held-Out + `--integrity block` benchmark runs 100% SHA-256 verified (`overall_ok=True`); `~/.local/bin/tfs-g0.2` and `python/tfs.abi3.so` rebuilt and verified; committed cleanly to `main` at `ad6c9bc`.
- **Next Step Initiated (`2026-12-17T14:57Z`):** Prepared a targeted `/leo-adversarial-audit-tdd` audit prompt for an independent cold security/correctness/UX review of `tfs` v0.2 (by Claude Opus) covering the new wire decoders (`col_enc` tags 8–11, `json_tree`, `tfsc`), `--integrity block` soundness, `S3c` / solid-`JSHD` memory limits, legacy `tfs-g0.1` compatibility, and CLI/Python/docs parity.

## [2026-12-17T18:54Z – 19:20Z] Cold Adversarial Audit & Hardening of `tfs` v0.2 (`0.2.0`)
- **Audit Scope & User Decision:** Executed `/leo-adversarial-audit-tdd` across `tfs` v0.2 (`ad6c9bc`). User explicitly confirmed backward compatibility with `tfs-g0.1` is not required (will repack existing archives), though `tfs-g0.2` retains legacy CBOR read support cleanly.
- **Outcome (`17 / 17` Issues Fixed via Red-First TDD in 3 Batches: `b7903a1`, `9344eab`, `d640104`):**
  - Fixed 5 Critical (`C1` Float-Corra transitive chain corruption, `C2` 100k-deep `HorizDiff` stack overflow + `O(C^2)` `query_tabular` stream lookup DoS, `C3` `TFSC` front-code path amplification OOM, `C4` `JSHD` `COL_CONST`/`COL_RLE` budget bypass, `C5` `col_enc` `Float64`/`Const`/`Rle`/`Dict` budget bypass), 5 High (`H1`–`H3` `verify`/`unpack` block-integrity & `dedup_of` checks, `H4` >64 KiB `.jsonl`/`.ndjson` sniffing, `H5` `README.md` broken `tfs help inspect` & v0.2 docs), 5 Medium (`M1` version `0.2.0`, `M2`/`M3` strict wire flags/offsets/trailing bytes, `M4` Step 4a medium-JSON `--mem-budget` peak RAM & `raw_blk` reuse, `M5` Python `globs=` + `bool`-as-`int`), and 2 Low/UX (`L1`/`L2`).
  - Rebuilt and installed `tfs 0.2.0` (`~/.local/bin/tfs-g0.2`, `python/tfs.abi3.so`): `102/102` Rust tests + `14/14` Python tests green, 0 compiler warnings.

## [2026-12-17T22:53Z – 23:10Z] Production 3,243-Archive Migration Review & v0.3 Research Direction Alignment
- **Field Migration Validation:** User upgraded `3,243` real archives (`30.71 GB → 24.27 GB`, **6.4 GB saved**, `sim/fig/scaleup/testbed` `−22.8%`, `0` failures, `43/43` independent `summary.json` SHA-256 matches, 10 h single-column query `0.34 s → 0.06 s` **5.7× faster**). Evaluated `v0.1`-reading-`v0.2` CBOR error catch: acceptable as-is for v0.2 (no repack needed; Drive/Windows v0.1 backups remain readable by `v0.2`), and logged note to bump `FORMAT_VERSION = 2` (or `FOOTER_CODEC_TFSC = 4`) on future v0.3 wire changes while retaining v1 read support.
- **User Prompt on Next Research Frontier:** Asked whether to expand literature back from `2024–2026` to **`2016–2026`**, develop **new transformation algorithms**, or build a **specific backend compressor**.
- **Director Analysis & Approved v0.3 Roadmap (`D9` + Priorities 1–5):**
  - Diagnosed the 4 remaining walls after v0.2: (1) numeric entropy mismatch (`zstd` LZ77 + varint/byte-planes vs native numeric binning+tANS), (2) prose/source-code `0%` ceiling ahead of Order-0 `zstd`, (3) Order-1 Markov symbol streams (`Dict` IDs, `tpl_ids`, `schema_ids`, `op_stream`), and (4) heterogeneous nested JSONL / messy logs.
  - **Key Strategic Decision:** Do NOT build a monolithic LZ77 `zstd` replacement; instead **build a Stream-Typed Specialized Backend (`D9`) inside `tfs`'s existing per-block `BlockDesc::codec_id` layer** (numeric `pco`-style binning+tANS, `htscodecs`-style Order-1 rANS, `S3c`-gated fast `libsais` `BWT+MTF/RLE+rANS` for prose/code/messy logs, keeping `zstd` for LZ77 strings).
  - **Approved Next Steps (User: *"the bottom line look good, it will be the next steps"*):**
    1. Focused **2016–2026 Specialized Backend & Classic Codec SOTA Addendum** (`sota_study/sources/07_specialized_backends_2016_2026.md`).
    2. **`exp_008` (`H14`, `D9`):** Stream-Typed Specialized Backend prototype & 4-codec Pareto benchmark vs `tfs-g0.2 (zstd-3 / xz-6)`.
    3. Queue: **`exp_009`** (Forest-`JSHD` for nested agent JSONL), **`exp_010`** (Tabular v3: `H13` variable decimals + Categorical Soft-FD Corra + 2nd-order/FIRE/LeCo predictors), **`exp_011`** (PIDS composite strings + left-context messy logs), followed by `zone_maps`/`seek_table` + **`H8` Autonomous Research Loop**.
