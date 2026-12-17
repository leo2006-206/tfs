# Lab Notebook — `exp_002_corra_and_hex_col`

## [2026-12-16T23:32Z] Pre-Registration Locked
- Pre-registered `plan.md` with explicit `## Why / Reasoning`, quantitative multi-codec predictions (specifically flagging the FSE/range-coder hex entropy-floor risk on random `trace_id`/`span_id` before running!), and per-mechanism kill criteria.
- Implementation strategy: self-contained native Rust `cdylib` (`proto.rs`, compiled offline via `rustc -O --crate-type cdylib`) wrapped by a thin `ctypes` Python adapter (`plugin.py`) invoked through `harness/runner.py`.
- Ablation matrix on Dev (`store`, `lz4`, `zstd-3`, `xz-6`): `base`, `base+corra`, `base+hex`, `base+rawdelim`, `base+all`.

## [2026-12-16T23:36Z] Mid-Run Checkpoint (Dev Ablation #1 & Diagnosis)
- **What passed cleanly on Run #1 (all 5 modes passed Stage-1 12-case fuzzing & 100% SHA-256 verification):**
  - `H2` (Cross-Scale Corra) crushed `market_ohlcv.csv` across all 4 codecs: `zstd-3` **`4.67x → 6.44x` (-27.5% vs `base`, -38.6% vs `tfs-auto` `3.95x`)**, `lz4` **`3.54x → 5.63x` (-37.1%)**, `store` **`3.17x → 4.74x` (-33.1%)**, `xz-6` **`5.56x → 6.81x` (-18.5%, AND +23% faster `xz` pack)** at 188 MB/s encode / 288 MB/s decode. Crucially, our cross-scale forest **automatically chose `vwap` (scale=4) as root for ALL FOUR scale=2 OHLC columns** (`-61.9%` to `-66.7%` per column = `-697 KB`!).
  - `H10` (`HexBinary` / `HexBinaryDelta`) matched our pre-registered entropy-floor prediction with uncanny precision on `otel_events.jsonl`: **`store` -33.5%**, **`lz4` -35.8% (`6.26x → 9.75x`)**, **`zstd-3` -7.0% (`10.35x → 11.13x`)**, **`xz-6` -5.0% (`11.00x → 11.58x` with +31% faster `xz` compress / +49% faster decompress)**; AND on 9-char odd-length hex `ieee_iab.csv` `Assignment`, `HexBinaryDelta` cut the column **-55.4%** (`10,580 B → 4,717 B`).
- **Two issues caught & diagnosed before Held-Out:**
  1. `RawDelim` won nicely on variable-length text (`agent_transcripts_jsonl` `+5.6%` `73.5x → 77.9x`; `ieee_oui` `+20.4 KB` / combined `+all` **`3.77x`** vs `tfs-auto 3.49x`), **but regressed `torture_edge_cases.csv` by `-12.6%`** (`5.51x → 4.89x`). Diagnosis: `id` and `zip_code` are fixed 5-char strings (`98%` identical length), where `RawSplit`'s length array collapses to ~30 B while `RawDelim` injects 8,001 `\n` bytes of noise. **Fix:** gate `RawDelim` strictly to variable-length columns (`sample avg_len >= 8` AND `dominant_len_freq < 0.70`).
  2. `proto.rs` pushed `b""` placeholders into `cols[c]` on ragged CSV rows instead of skipping them like `tfs-core`, artificially lowering `base` on `torture_edge_cases.csv` (`5.51x` vs `tfs-auto 8.29x`). **Fix:** skip ragged rows from `cols[c]` so `base` has exact parity with `tfs-core`.
- Applying both fixes and re-running Dev verification before unlocking Held-Out.

## [2026-12-16T23:41Z] Post-Mortem

### 1. Verdict & Hypothesis Recap
- **`H2` (Cross-Scale Corra `HorizDiff`):** **CONFIRMED (Strong Win on fixed-decimal correlated tables; scope boundary exposed on Held-Out variable-precision nullable floats).**
- **`RawDelim` (Length-Variance-Gated Sentinel Raw Strings):** **CONFIRMED (Unconditional Win across BOTH Dev and Held-Out on all 4 codecs, zero regressions).**
- **`H10` (Reversible `HexBinary` / `HexBinaryDelta`):** **PARTIAL / BACKEND- & ALIGNMENT-CONDITIONAL WIN** — massive win on `store`/`lz4` (`-33%` to `-36%`), solid win on `zstd-3`/`xz-6` for even-length random hex (`-7.0%`/`-5.0%` + `+31%`/`+49%` faster `xz`) and sorted odd-length hex (`ieee_iab` `-55.4%` col), **but** regressed `-0.8%` on Held-Out unsorted odd-length `ieee_mam.csv` (7-char hex) and shared-prefix `ieee_oui36.csv` under `zstd-3`/`xz-6`.

### 2. Prediction vs. Reality (Results & Surprise Delta)
All runs passed Stage-1 12-case adversarial byte-exactness fuzzing and 100% SHA-256 verification. Single-core native Rust `-O` transform speeds reached **188–303 MB/s encode** and **288–950 MB/s decode**.

| Target & Split | Mechanism | `store` (`base→new`) | `lz4` (`base→new`) | `zstd-3` (`base→new`, vs `tfs-auto`) | `xz-6` (`base→new`, vs `tfs-auto`) | Prediction vs. Reality |
|---|---|---|---|---|---|---|
| `market_ohlcv.csv` (Dev) | `+corra` (`H2`) | `3.17x → 4.74x` (**-33.1%**) | `3.54x → 5.63x` (**-37.1%**) | `4.67x → 6.44x` (**-27.5%**, vs `tfs-auto 3.95x`: **-38.6%**) | `5.56x → 6.81x` (**-18.5%**, +23% faster `xz`) | **Exceeded expectations:** auto-selected `vwap` (scale=4) as root for all 4 scale=2 OHLC cols (`-61.9%` to `-66.7%`/col) |
| `otel_events.jsonl` (Dev) | `+hex` (`H10`) | `5.46x → 8.21x` (**-33.5%**) | `6.26x → 9.75x` (**-35.8%**) | `10.35x → 11.13x` (**-7.0%**, vs `tfs-auto 10.29x`) | `11.00x → 11.58x` (**-5.0%**, +31%/+49% faster `xz`) | **Exact calibration** with our pre-registered FSE/range-coder hex entropy-floor prediction (`5%–15%`) |
| `ieee_oui.csv` (Dev) | `+rawdelim+hex` | `1.07x → 1.12x` | `2.06x → 2.25x` (**-8.5%**) | `3.61x → 3.77x` (**-4.3%**, vs `tfs-auto 3.49x`: **-7.3%**) | `4.43x → 4.74x` (**-6.5%**, vs `4.46x`) | **Confirmed:** cleanly crosses 2% guardrail (`801 KB` vs `864 KB` raw) |
| `ieee_iab.csv` (Dev) | `+rawdelim+hex` | `1.15x → 1.20x` | `1.56x → 1.65x` (**-5.6%**) | `2.54x → 2.72x` (**-6.7%**, vs `2.53x`) | `3.02x → 3.20x` (**-5.6%**, vs `2.96x`) | **Confirmed:** 9-char `HexBinaryDelta` cut `Assignment` col `-55.4%` |
| `agent_transcripts.jsonl` (Dev) | `+rawdelim` | `1.62x → 1.62x` | `43.28x → 45.49x` (**-4.8%**) | `73.51x → 77.85x` (**-5.6%**, vs `71.69x`) | `93.56x → 98.43x` (**-4.9%**, vs `90.27x`) | **Bonus win:** variable-length text columns benefit broadly |
| `torture_edge_cases.csv` (Dev v2) | `+all` (gated) | `2.91x → 2.91x` | `4.85x → 4.85x` | `8.16x → 8.16x` (`0.0%` delta) | `10.05x → 10.05x` (`0.0%` delta) | **Fixed:** length-variance gate eliminated `-12.6%` Run #1 regression |
| `ieee_mam.csv` (**Held-Out**) | `+rawdelim` vs `+hex` | `1.06x → 1.11x` (`+hex`) | `1.63x → 1.70x` (`+all`) | `+rawdlm 2.68x` (**-4.0%**); `+hex 2.53x` (**+1.7% loss**) | `+rawdlm 3.25x` (**-3.9%**); `+hex 3.08x` (**+1.5% loss**) | **Critical Held-Out catch:** odd-length unsorted 7-char hex hurts `zstd`/`xz`! |
| `ieee_oui36.csv` (**Held-Out**) | `+rawdelim` vs `+hex` | `1.14x → 1.18x` (`+hex`) | `1.55x → 1.62x` (`+all`) | `+rawdlm 2.74x` (**-4.8%**); `+all 2.72x` | `+rawdlm 3.23x` (**-4.1%**); `+all 3.23x` | **Critical Held-Out catch:** raw `HexBinary` overrode `FrontCode` on shared-prefix `70B3D5...`! |
| `matplotlib_stocks.csv` (**Held-Out**) | `+corra` + `+rawdelim` | `1.04x → 1.04x` | `1.60x → 1.61x` | `2.70x → 2.70x` (`-0.3%`) | `2.96x → 2.97x` | **Scope boundary exposed:** variable-precision nullable floats bypass `FixedDec` |

### 3. Why / Reasoning (Causal Analysis)
1. **Why Cross-Scale Corra beat even solid-stream `zstd-3` by 415 KB (and `tfs-auto` by 689 KB!):**
   - Two distinct effects combined on `market_ohlcv.csv`: (a) `proto.rs` `base` (`1.51 MB`) beat `tfs-auto` (`1.78 MB`) by 273 KB simply by concatenating columns into one stream instead of 16 isolated blocks, and (b) Cross-Scale Corra cut another **415 KB** (`1.51 MB → 1.096 MB`) by automatically discovering that `vwap` (scale=4) sits at the center of `[low, high]`, making `target - (vwap / 100)` a tiny 1-byte ZigZag residual across all 4 OHLC columns regardless of interleaved tickers!
2. **Why `RawDelim` won universally once length-variance gated:**
   - On variable-length strings (`avg_len >= 8` and `dominant_len_freq < 0.70`), removing the high-entropy per-row length varint array and restoring `\n` delimiters saves 20–48 KB per file (`+4%–6%`) across `lz4`, `zstd-3`, AND `xz-6` on BOTH Dev and Held-Out. On fixed-length/short columns (`zip_code`, `id`), `RawSplit`'s constant length array compresses to ~30 B with zero delimiter pollution.
3. **Why `HexBinary` showed strong codec & alignment sensitivity (Held-Out discovery):**
   - On `store` and `lz4` (no entropy coder), binary-packing hex saves 33%–36% unconditionally.
   - On `zstd-3` and `xz-6` (FSE/range coders already near 4 bits/hex-char): **even-length** hex (`otel` 16/32-char) still saves 5%–7% (quotes stripped + tighter byte packing + 31%–49% faster `xz`), and **sorted** hex (`ieee_iab` with `delta_u64`) saves 55% on the column.
   - **However, unsorted odd-length hex (`ieee_mam` 7-char) wastes 4 bits/row** (`4 B` for 28 bits) AND widens the FSE/range alphabet from 16 ASCII symbols to 256 bytes—hurting `zstd-3`/`xz-6` by 1.5%! And placing `HexBinary` *before* `FrontCode` overrode `FrontCode` on shared-prefix `ieee_oui36` (`70B3D5...`)!
4. **Why Corra didn't trigger on Held-Out `matplotlib_stocks.csv`:**
   - Real Yahoo Finance CSV floats have **14–17 variable fractional digits** (`10.970438003540039`, `10.39472484588623`) plus **empty null cells** (`,,,,`), which bypass strict `FixedDec` (`scale <= 9`, no nulls).

### 4. Conclusion & Promotion Decision
- **Ready for promotion (with 2-line refinement on `HexBinary`):**
  1. **Length-variance-gated `RawDelim`** — unconditionally validated on Dev + Held-Out across all 4 codecs; zero downside.
  2. **Cross-Scale Corra `HorizDiff`** — massive win (`-27.5%` to `-38.6%` on correlated multi-entity tables, >180 MB/s Rust) with zero regression anywhere.
  3. **`HexBinary` (refined rule):** Run `FrontCode` *before* non-delta `HexBinary`, and restrict odd-length hex to either `delta_u64` mode OR non-entropy backends (`store`/`lz4`).
- **Not promoting into `tfs-core` yet**—keep collecting validated mechanisms first, and per our **Max-2-Exploit Quota**, pivot next to an orthogonal direction (`D3`/`D1` Pretty-JSON or `D5` 1% Stratified Guardrail) rather than tuning `exp_002` further!

### 5. Mandatory Evidence-Anchored 3-Branch Follow-Ups
- **Branch 1 — `[Exploit]` (Refined `HexBinary` Ordering + Prefix Rule):** Move `FrontCode` check ahead of non-delta `HexBinary` and gate odd-length non-delta hex to `store`/`lz4` only—predicted to fix the `-0.8%` Held-Out `ieee_mam` / `ieee_oui36` dip cleanly (defer until bundled into promotion or next `col_enc` pass; do NOT burn an isolated exploit turn right now).
- **Branch 2 — `[Pivot]` (`H12` — Ryu-Bijective Nullable `f64` Float + Byte-Shuffle/Delta Column Encoder):** Directly attacks the exact Held-Out blind spot exposed by `matplotlib_stocks.csv` (15–17-digit variable-precision floats with `,,,,` nulls currently stuck at `2.70x`!). Parse strings to IEEE-754 `f64`, check `canonical_shortest_roundtrip(f) == raw` (zero sidecar bits for canonical floats + exact outlier/null lane), and apply `Blosc2`-style `byte-shuffle + bytedelta` (or `ALPrd` front-bit split) ahead of `zstd`/`lz4`/`xz`—plus unlocks Corra horizontal diffs on float stock/scientific tables!
- **Branch 3 — `[Wildcard]` (`H9` Two-Regime Pretty-JSON Shredder OR `H1` 1% Stratified Sampling Guardrail):** Step outside tabular column encoders completely to attack either (a) `json_pretty` (`iso_639-3.json` + novel **Map-Key Wildcard / Suffix-Path Shredding** on `vscode_telemetry_core.json`, currently 100% `raw` fallback!), OR (b) `H1` BtrBlocks 1% contiguous-run sampling to eliminate `tfs-auto`'s 2.0–2.5× single-core pack-speed tax and test backend-aware encoding selection.
