# exp_002 — Cross-Scale Corra Horizontal Diffs, Reversible Hex/UUID Encoding & Delimiter-Separated Raw Columns

- **exp_id:** `exp_002_corra_and_hex_col`
- **direction:** `D4` (Horizontal Cross-Column Correlation) + `D2` (Sub-Token / Binary Column Encodings)
- **hypothesis_id:** `H2` + `H10` (+ isolated `RawDelim` ablation discovered during `col_enc.rs` inspection)
- **mode:** `Exploit` (building directly on `exp_001` X-Ray high-ceiling signals)
- **split:** `dev` first (all ablations + tuning); `held_out` ONLY if Dev passes Kill Criteria and Stage-1 fuzzing
- **date:** `2026-12-16`

## Problem Statement
`exp_001`'s Residual Byte-Budget X-Ray and inspection of `tfs-core`'s `col_enc.rs` exposed three concrete, large compressed-byte leaks inside structured CSV and JSONL columns:
1. **Intra-row numerical correlation ignored (`market_ohlcv.csv`):** Independent vertical `FixedDecDelta` leaves `open`, `high`, `low`, `close` at ~272.8 KB each and `vwap` at 381.5 KB (under `zstd-3`) because interleaved tickers destroy row-to-row smoothness.
2. **ASCII Hex/UUID 2× byte inflation (`otel_events.jsonl`, `ieee_oui.csv`):** `otel_events.jsonl` spends **275 KB (45% of its compressed bytes)** on ASCII hex `trace_id`/`span_id`; `ieee_oui.csv` spends **111.2 KB** on 6-char hex MAC `Assignment`.
3. **Separate varint length-array overhead on high-cardinality `Raw` string columns (`ieee_oui.csv`):** `encode_raw_split` emits an explicit length varint per row (~48 KB overhead on `ieee_oui.csv`) and removes cell delimiters, causing `tfs-auto` to miss its 2% guardrail (`850.5 KB` vs `864.4 KB`) and fall back to `raw`.

## Hypothesis
Adding three strictly bijective, O(N) column-level encoders inside a native Rust (`-O`) prototype—evaluated both individually (clean ablations) and combined—will substantially beat both our `base` columnar baseline and `tfs-auto` v1 across all four codecs (`store`, `lz4`, `zstd-3`, `xz-6`) at >100 MB/s Rust transform throughput with 100% SHA-256 byte-exactness:
1. **`H2` (Cross-Scale Corra `HorizDiff`):** Detecting correlated numeric/fixed-decimal column pairs `(ref -> target)` via fast 1,024-row varint-byte sampling—including **cross-scale** scaling (`target - ref * 10^(s_t - s_r)` or `target - ref / 10^(s_r - s_t)`)—and building a cycle-free maximum-savings forest will compress `market_ohlcv.csv` far beyond independent vertical deltas.
2. **`H10` (Reversible `HexBinary` / `HexBinaryDelta`):** Decoding canonical quoted or unquoted even-length Hex and 36-char UUID strings to raw binary bytes (preserving quote, case, UUID-hyphen flags, and exact outlier rows; delta-coding sorted ≤8-byte hex prefixes) will sharply compress `otel_events.jsonl` and `ieee_oui.csv`.
3. **`RawDelim` (Sentinel-Delimited Raw String Column):** Replacing `[lengths][concat]` with `[sentinel_byte][v0, s, v1, s, ...]` whenever an unused 1-byte sentinel (`\n`, `\x00`, `\x1f`, `\x1e`) exists eliminates length-array entropy and restores LZ77 record boundaries, pushing `ieee_oui.csv` cleanly past the guardrail.

## Why / Reasoning
- **Why Cross-Scale Corra works across all backends:** In multi-entity tables (`market_ohlcv.csv` has 10 interleaved tickers), vertical difference `close[r] - close[r-1]` jumps between e.g. `$150` (AAPL) and `$900` (NVDA), producing large 2–3 byte varints. Horizontal intra-row difference `close[r] - open[r]` or `vwap[r] - close[r]*100` cancels the entity baseline completely, collapsing residuals to 1-byte ZigZag varints with tightly skewed distributions that shrink under `store`, `lz4`, `zstd-3`, AND `xz-6` with zero row reordering.
- **Why `HexBinary` beats even strong entropy coders (`zstd`, `xz`):** An arbitrary 32-char lowercase hex string has 4 bits/char of entropy (`16 bytes` information in `32 ASCII bytes`). While FSE/range coding can approach `~4 bits/char` on *isolated* uniform hex, it cannot merge consecutive nibbles into native bytes for LZ77/delta matching, wastes quotes/hyphens, and cannot perform arithmetic delta coding on sorted MAC hex prefixes. Binary decoding halves raw bytes immediately for `store`/`lz4` (massive gain) and unlocks binary delta coding (`ieee_oui`) and cleaner byte distributions for `zstd`/`xz`. *Prediction risk:* on truly uniform random hex (`trace_id`/`span_id`), `zstd`'s FSE and `xz`'s range coder ALREADY compress `[0-9a-f]` close to 4 bits/char (`~16–18 B` per 32-char hex), so `HexBinary`'s gain on random hex under `zstd-3`/`xz-6` could be **smaller** than raw `2:1` intuition (perhaps ~8%–18% rather than 50%!), while being massive (~40%–50%) on `store` and `lz4`! Testing this honestly across all 4 codecs will measure the exact entropy-coding vs byte-packing gap!
- **Why `RawDelim` beats `RawSplit` on `zstd`/`xz`/`lz4`:** Variable-length cell lengths have ~3–5 bits/row of unpredictable entropy that `RawSplit` pays explicitly *in addition* to the text bytes; an in-band `\n` delimiter costs only ~1–2 bits inside LZ77/FSE because frequent suffixes like `"US\n"` or `"Inc.\n"` absorb the delimiter into existing string matches.
- **Why standalone Rust `cdylib` + Python `runner.py` plugin:** Keeps production `tfs-core` untouched while measuring real `-O` Rust CPU throughput and enforcing Stage-1 12-case adversarial byte-exactness fuzzing + immutable `runs.jsonl` provenance.

## Quantitative Expectations
*(Pre-registered BEFORE writing or running prototype code — evaluated on Dev split against `base` and `exp_001` `tfs-auto`):*
1. **`market_ohlcv.csv` (`base+corra` vs `base`):**
   - `zstd-3`: **≥30% smaller compressed file** (`~3.95x → ≥5.5x`, expecting ~550–670 KB saved across `open`/`high`/`low`/`close`/`vwap`).
   - `lz4`: **≥25% smaller** (`~3.55x → ≥4.8x`); `xz-6`: **≥25% smaller** (`~4.84x → ≥6.2x`); `store`: **≥20% smaller**.
2. **`otel_events.jsonl` (`base+hex` vs `base`):**
   - `store` & `lz4`: **≥20%–35% smaller** (direct 2:1 binary shrink of `trace_id`/`span_id` + quote removal).
   - `zstd-3` & `xz-6`: **expect modest 5%–15% total-file gain** (honestly accounting for FSE/range coding already nearing 4 bits/char on uniform random hex; if >15%, positive surprise; if <3%, confirms FSE already hits the hex entropy floor!).
3. **`ieee_oui.csv` (`base+rawdelim+hex` vs `tfs-auto` `3.49x` raw fallback):**
   - `zstd-3`: **≥8%–12% smaller than raw** (`3.49x → ≥3.80x–3.95x`), cleanly crossing the 2% guardrail!
   - `base+rawdelim` alone should reclaim **~40–50 KB** vs `base` (`RawSplit`).
4. **Guardrail & Speed:**
   - Zero regression (`≤0.5%` delta) on `saas_analytics.csv`, `torture_edge_cases.csv`, `prose_docs.txt`, `random_blob.bin`.
   - Native Rust prototype transform+encode throughput **≥150 MB/s** single-core on `market_ohlcv.csv` and `otel_events.jsonl`.

## Kill Criteria
- **Stage-1 Hard Gate:** Any failure on the 12-case adversarial fuzz suite or any SHA-256 mismatch is an immediate block until fixed.
- **Per-mechanism kill rules (on Dev `zstd-3` + `lz4`):**
  - `H2` (Cross-Scale Corra): **FALSIFIED** if total compressed size reduction on `market_ohlcv.csv` under `zstd-3` is **<10%** or Rust transform speed drops below **100 MB/s**.
  - `H10` (`HexBinary`): **FALSIFIED** for `zstd-3`/`xz-6` if it fails to save **≥3%** on `otel_events.jsonl` AND fails to save **≥15%** on `ieee_oui.csv`'s `Assignment` column (still record `store`/`lz4` results honestly!).
  - `RawDelim`: **FALSIFIED** if it saves **<20 KB** on `ieee_oui.csv` vs `RawSplit` or regresses `saas_analytics.csv` / `agent_transcripts.jsonl` by **>1%**.
- **Held-Out Gate:** Run `--split held_out` (`matplotlib_stocks.csv`, `ieee_mam.csv`, `ieee_oui36.csv`) **ONLY** for mechanisms that pass Dev kill criteria.
