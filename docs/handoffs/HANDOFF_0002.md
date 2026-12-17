# Session Handoff 0002 — Reversible Format-Aware Preprocessing Research Launch, Governance Memory & `exp_001`–`exp_002`

- **Handoff Label:** `0002` (Series: `docs/handoffs/HANDOFF_0001.md` → `HANDOFF_0002.md` → next session writes `HANDOFF_0003.md` and syncs `docs/HANDOFF.md`)
- **Timestamp:** `2026-12-16T23:56Z`
- **Workspace:** `/home/leowong/Project/text-files-saver/gemini/` (strict boundary: **do NOT touch sibling `../claude/`**)
- **Git State:**
  - `HEAD` on `main`: `a695b63` (`5caac4c` code/tests + `a695b63` docs/Tier-A benchmarks; production `crates/` and `python/` are **100% clean & untouched**).
  - Untracked working additions: `research/` (full SOTA study, governance/memory system, harness, `exp_001`, `exp_002` including compiled `libexp002.so`) and `docs/handoffs/` (`HANDOFF_0001.md`, `HANDOFF_0002.md`), plus modified `docs/HANDOFF.md`. *(Note: add `*.so` or `/research/**/*.so` to `.gitignore` before committing `research/` so `libexp002.so` isn't tracked.)*
- **Installed Binaries & Test Suite:** `~/.local/bin/tfs-g0.1` matches `gemini/target/release/tfs`; `87 / 87` automated tests (`75` Rust + `12` Python) verified GREEN with zero warnings.

---

## 1. Next-Session Research Director Cold-Start Reading Order

Read these compact hot-memory files **before** proposing or running any experiment (they replace scrolling old transcripts):
1. `research/memory/DISCUSSIONS.md` — Timestamped Director–User strategic alignment, operating ethos, and governance rules.
2. `research/memory/FINDINGS.md` — Curated confirmed wins, **confirmed dead ends / pruned traps**, and calibrated surprises.
3. `research/memory/PARETO_BOARD.md` — Live MAP-Elites 4-codec (`store`, `lz4`, `zstd-3`, `xz-6`) niche scoreboard (`Dev` + locked `Held-Out`).
4. `research/protocol/experiment_protocol.md` — Mandatory 4-phase experiment lifecycle (`Pre-Reg` → `Checkpoint` → `Post-Mortem` → `Memory Promotion`), mandatory `## Why / Reasoning` rule, **Max-2-Exploit Quota**, and **Evidence-Anchored 3-Branch Rule**.
5. `research/hypotheses/backlog.md` — Living prioritized hypothesis queue (`H1`–`H12`, directions `D1`–`D8`).
6. *(On demand)* `research/sota_study/SOTA_REPORT.md` and `research/sota_study/sources/01_*.md`–`06_*.md` (220+ verified primary sources).

---

## 2. Role, Ethos & User Preferences (Active Directives)

1. **Autonomy & Judge Role:** You act as primary **Research Director & Judge** inside `gemini/` toward an eventual autonomous research-agent loop. The user reviews concise executive summaries and offers occasional strategic direction/hypotheses; keep full technical reports persisted on disk.
2. **Mandatory `Why / Reasoning` Standard:** Every experiment plan, post-mortem, and chat summary must follow **Hypothesis → Why / Reasoning → Results → Conclusion**.
3. **Incremental Provenance & Discussion Logging:** Log `[Mid-Run Checkpoint]` entries *before* modifying code, never edit `runs.jsonl`, and append strategic Director–User exchanges to `research/memory/DISCUSSIONS.md`.
4. **Honesty on Failures & Cheap Worker Tier:** Negative results and falsified hypotheses are first-class findings. Delegate bulk literature search/reading to **Gemini 4 Hydrogen (`Model="flash"`)** and require every worker to persist verified source ledgers.
5. **Sequential Handoff Numbering:** Label future handoffs as `0003`, `0004`, ... saved to `docs/handoffs/HANDOFF_NNNN.md` and mirrored to `docs/HANDOFF.md`.

---

## 3. Completed Work This Session

### 3.1 Housekeeping (`tfs` v1 Committed Cleanly)
- Verified `87 / 87` tests (`75` Rust + `12` Python), re-ran Tier A benchmarks (`bench_m3.py`, `bench_m4.py`) confirming zero compression-ratio regression and faster pack times, updated `README.md`, `docs/STATUS.md`, `docs/ARCHITECTURE.md`, and `docs/HANDOFF.md`, and committed cleanly as `5caac4c` + `a695b63`.

### 3.2 Phase 1 SOTA Deep-Research Study (`research/sota_study/`)
- Adapted the user's Claude Code `deep-research` skill into `research/protocol/researcher_guide.md`.
- Ran 6 parallel Hydrogen (`flash`) researchers covering format detection (`Magika`, `DuckDB`, `CleverCSV`, `BinSift`), unified frameworks (`OpenZL` 2025–2026, `Blosc2`/`Zarr v3`, `XWRT`/`Preflate`), columnar/semi-structured (`BtrBlocks`, `Vortex`, `ALP`, `FSST`, `Pcodec`, `PIDS`, `Parquet Variant`, `ClickHouse JSON`), logs/grammars/reordering (`Denum`, `LogFold`, `LogNexus`, `LogCrisp`, `LogShrink`, `BigRePair`, `Lemire/Barbay-Navarro`), learned/automated discovery (`LeCo`, `ZipNN`, `FineZip`/`LLMZip`, `AlphaEvolve`/`OpenEvolve`/`ShinkaEvolve`), and backend/correlations (`Zstd Sequence Producer`, `BtrBlocks` 1% sampling, `Corra`, `Blitzcrank`, `FastCDC`, `Odess`, `DwarFS`).
- Persisted **220+ verified primary sources** across `sota_study/sources/01..06.md`, synthesized `SOTA_REPORT.md`, and expanded the user's 2 initial guesses into **8 orthogonal directions (`D1`–`D8`)**.

### 3.3 Research Memory, Governance & Multi-Codec Harness (`research/experiments/harness/`)
- Built `harness/corpus.json` (27 local datasets across 8 niches split cleanly into **18 Dev + 9 Held-Out**, real datasets in both splits).
- Built `harness/runner.py`: mechanically blocks execution unless `plan.md` exists with all 5 required sections (including `## Why / Reasoning`), runs a 12-case **Stage-1 Adversarial Byte-Exactness Fuzz Suite** on plugins, evaluates `store`/`lz4`/`zstd-3`/`xz-6` with SHA-256 verification, and auto-appends every run to immutable `runs.jsonl`.
- Built `harness/xray.py`: Dev-only Residual Byte-Budget X-Ray diagnostic ("Follow the Remaining Bytes").

### 3.4 `exp_001` — Baseline Multi-Codec Anchor & Residual Byte-Budget X-Ray (`DIAGNOSTIC_COMPLETE`)
- Anchored `tfs-raw` vs `tfs-auto` across all 27 datasets × 4 codecs (216 SHA-256 verified runs) in `PARETO_BOARD.md`.
- **Key Surprises & Killed Assumptions:**
  - `project_tree/` (`3.70x` vs `tar|zstd` `5.88x`) is **NOT** file ordering: `tfs` data blocks are already **`73.8 KB` (`9.11x`)**, while the **EOF CBOR catalog footer is `107.8 KB` (59.4% of archive!)** (`75.1 KB` per-file SHA-256 digests + `32.7 KB` CBOR overhead) → killed `SimHash` detour and created wildcard **`H11` (Columnar Catalog Compression)**.
  - Empirically killed naive length-pooled Denum (`-37.4%` `dpkg`, `-26.0%` `nginx`), naive 4-lane log lexer (`-28.8%` to `-110.6%`), naive CSV tail-token split (`-46 KB`), and naive full-path JSON shredding on dynamic maps (`vscode_telemetry_core.json`: 23,929 paths → `-712.2%` separate) → created **`H9` (Two-Regime Pretty-JSON + Map-Key Wildcard Shredder)**.
  - Confirmed 1.7×–2.5× single-core `tfs-auto` pack-speed tax from full-chunk double-compression guardrails → strongly motivates **`H1` (1% Stratified Sampling)**.

### 3.5 `exp_002` — Cross-Scale Corra, Reversible Hex/UUID & Gated `RawDelim` (`CONFIRMED WITH NUANCE`)
- Built isolated native Rust `-O` `cdylib` (`research/experiments/exp_002_corra_and_hex_col/proto.rs` + `plugin.py`), passed Stage-1 12-case fuzzing and 100% SHA-256 verification on Dev + locked Held-Out at **188–423 MB/s encode / 288–1,200 MB/s decode** single-core Rust.
- **Confirmed Wins:**
  - **Cross-Scale Corra (`H2`):** Auto-selected `vwap` (scale=4) as root for all 4 scale=2 OHLC columns in `market_ohlcv.csv`, slashing `zstd-3` **`4.67x → 6.44x` (`-27.5%` vs `base`, `-38.6%` vs `tfs-auto` `3.95x`)**, `lz4` **`3.54x → 5.63x` (`-37.1%`)**, `store` **`3.17x → 4.74x` (`-33.1%`)**, and `xz-6` **`5.56x → 6.81x` (`-18.5%`, +23% faster `xz`)**.
  - **Length-Variance-Gated `RawDelim`:** After catching a `-12.6%` Run #1 regression on fixed-length `torture_edge_cases.csv` at Mid-Run Checkpoint and adding the length-variance gate (`avg_len >= 8` & `dominant_len_freq < 0.70`), won **unconditionally across Dev AND Held-Out** on all 4 codecs (`ieee_oui` `-20 KB`, `agent_transcripts` `+5.6%`, Held-Out `ieee_mam` `+4.0%`, Held-Out `ieee_oui36` `+4.8%`, `torture_edge` `0.0%` delta).
  - **Reversible `HexBinary` / `HexBinaryDelta` (`H10`):** Cut `otel_events.jsonl` by **`-33.5%` (`store`)**, **`-35.8%` (`lz4`: `6.26x → 9.75x`)**, **`-7.0%` (`zstd-3`: `10.35x → 11.13x`)**, and **`-5.0%` (`xz-6`, +31%/+49% faster `xz`)**; cut 9-char sorted `ieee_iab` MAC column by **`-55.4%`**.
- **Critical Held-Out Catches (Logged in `FINDINGS.md`):**
  - Unsorted odd-length 7-char hex (`ieee_mam.csv`) regressed `zstd-3`/`xz-6` by `-1.5%` (4 wasted bits/row + 16→256 FSE alphabet widening), and raw `HexBinary` before `FrontCode` overrode shared-prefix `ieee_oui36.csv` (`70B3D5...`). Rule for promotion: run `FrontCode` before non-delta `HexBinary` and restrict odd-length non-delta hex to `store`/`lz4`.
  - Variable-precision nullable floats (`matplotlib_stocks.csv`, 14–17 digits + `,,,,` nulls) bypassed `FixedDec` → created **`H12` (Ryu-Bijective Nullable `f64` + `ByteShuffle`/`Delta`)**.

---

## 4. Quick Verification Commands

```bash
# 1. Verify production tfs-core/CLI/Python tests remain 100% green (75 Rust + 12 Python)
cargo test --offline --manifest-path /home/leowong/Project/text-files-saver/gemini/Cargo.toml
PYTHONPATH=/home/leowong/Project/text-files-saver/gemini/python python3 -m unittest discover -s /home/leowong/Project/text-files-saver/gemini/python/tests -v

# 2. Rebuild exp_002 native Rust prototype (if needed) & verify Stage-1 fuzz + quick run
rustc -O --crate-type cdylib /home/leowong/Project/text-files-saver/gemini/research/experiments/exp_002_corra_and_hex_col/proto.rs \
  -o /home/leowong/Project/text-files-saver/gemini/research/experiments/exp_002_corra_and_hex_col/libexp002.so

# 3. Inspect research timeline & git state
cat /home/leowong/Project/text-files-saver/gemini/research/memory/EVENTS.jsonl
git -C /home/leowong/Project/text-files-saver/gemini status --short
```

---

## 5. Numbered Next-Step Priorities (`1, 2, 3, ...`)

Per our **Max-2-Exploit Quota** (`exp_002` was `[Exploit]` on `D4+D2`), **`exp_003` MUST pivot to an orthogonal direction**:

1. **Run `exp_003` — Orthogonal Pivot (`H9` Two-Regime Pretty-JSON Shredder OR `H1` 1% Stratified Guardrail):**
   - **Option 1A (`H9`, `D3+D1`):** Prototype uniform-array JSON shredding (`iso_639-3.json` + RLE indentation + `FrontCode`) paired with novel **Map-Key Wildcard / Suffix-Path Shredding** (`vscode_telemetry_core.json`, collapsing 23,929 dynamic-key paths into ~10 leaf columns + front-coded map-keys stream) with strict byte-exactness; Held-Out confirmation on `iso_3166-2.json` & `nvidia_supported_gpus.json`.
   - **Option 1B (`H1`, `D5`):** Prototype **BtrBlocks 1% Contiguous-Run Stratified Sampling** to replace full-chunk double-compression guardrails (targeting `1.7×–2.5×` single-core pack speedup across all niches + testing backend-aware codec selection across `lz4` vs `zstd-3` vs `xz-6`).
2. **Run `exp_004` — Pivot (`H12` Ryu-Bijective Nullable `f64` Float + `ByteShuffle`/`ByteDelta`, `D4+D2`) or Wildcard (`H11` Columnar Catalog Compression, `D6`):**
   - `H12` attacks variable-precision scientific/finance floats with nulls (`matplotlib_stocks.csv` + new Dev float benchmark) and unlocks Corra diffs on float tables.
   - `H11` attacks the `107.8 KB` (59.4%) EOF catalog footer on tiny-file swarms (`project_tree/`).
3. **Promotion Batch into `tfs-core` (After 2–3 More Validated Wins):**
   - Promote validated, Held-Out-confirmed mechanisms (`RawDelim`, Cross-Scale Corra `HorizDiff`, refined prefix/odd-gated `HexBinary`, plus winners from `exp_003`–`exp_004`) into `crates/tfs-core/` with red-first unit/audit tests and full Tier A/B regression check.
4. **Autonomous Research-Agent Loop (`H8`, `D8`):**
   - Wrap the composable Rust micro-transform `cdylib` + `harness/runner.py` pre-reg/fuzz/Pareto/Held-Out gate into a bounded evolutionary/agent discovery loop (`ShinkaEvolve`/`OpenEvolve`-inspired) with automatic `DISCUSSIONS.md`/`EVENTS.jsonl`/`FINDINGS.md` updates.
5. **Housekeeping (Optional Early Next Session):**
   - Add `/research/**/*.so` to `gemini/.gitignore` and commit the `research/` foundation + `docs/handoffs/` snapshot cleanly to `main`.
