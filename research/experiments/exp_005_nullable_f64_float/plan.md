# Experiment Plan — `exp_005_nullable_f64_float`

- **exp_id:** `exp_005_nullable_f64_float`
- **direction:** `D4 + D2` (Parametric / Bijective Numeric Modeling + Sub-Token Column Decomposition)
- **hypothesis_id:** `H12`
- **mode:** `Pivot` (orthogonal to `exp_003` JSON Tree Shredder and `exp_004` Stratified Guardrail)
- **split:** `dev` (new diverse Dev float suite + existing Dev tabular CSVs; Held-Out `matplotlib_stocks.csv` and Held-Out tabular suite strictly locked until Dev passes Stage-1 fuzzing and kill criteria)
- **date:** `2026-12-17`

---

## Problem Statement

`exp_002` exposed a major scope boundary in `tfs`'s tabular numeric encoders (`IntDelta`, `FixedDecDelta`, and `Corra HorizDiff`): real-world scientific, finance, and ML CSVs frequently contain **variable-precision IEEE-754 floating-point strings** (14–17 decimal digits such as Python/pandas `repr(f)` outputs or `f32`-widened-to-`f64` dumps) mixed with **empty null cells** (`,,,,`) or non-canonical formatting outliers (`NaN`, trailing zeros). Because `FixedDecDelta` requires uniform fractional scale (`scale <= 9`) and zero nulls, these columns fall all the way back to raw ASCII string encoding (`RawSplit`/`RawDelim`) — leaving Held-Out `matplotlib_stocks.csv` stuck at `1.04x` (`store`), `1.61x` (`lz4`), `2.70x` (`zstd-3`), and `2.97x` (`xz-6`) and completely blocking horizontal cross-column Corra decorrelation.

---

## Hypothesis

Adding a strictly bijective, **Zmij/Ryu-canonical `NullableFloat64` column encoder** (converting canonical IEEE-754 decimal strings into exact binary `f64`—or lossless `f32` when 100% of canonical cells are `f32`-exact—with a compact null bitmap and verbatim outlier lane for 100% byte-exactness), combined with:
1. **8-plane (or 4-plane) `ByteShuffle`** with constant-plane stripping (`B7..B0`),
2. **Vertical IEEE-754 monotonic ULP-delta (`ord(u[i]) - ord(u[i-1])`, ZigZag-encoded)** vs. XOR-delta, and
3. **Horizontal Float-Corra (`ord(tgt[i]) - ord(ref[i])`, plus optional vertical delta of the horizontal diff)** across correlated nullable float columns,
4. **Short-decimal cost gating** (preventing binary `f64` from firing on short decimal strings like `"12.3"` where 4 ASCII bytes expand into 8 high-entropy binary mantissa bytes),

will compress variable-precision scientific and financial float CSVs with nulls by **≥25%–55% over `base` (`RawDelim`)** across `store`, `lz4`, `zstd-3`, and `xz-6` at **≥80 MB/s single-core native Rust encode/decode**, while preserving **0.00% regression** on fixed-decimal/integer/short-decimal CSVs (`saas_analytics`, `market_ohlcv`, `torture_edge_cases`, `dev_short_var_decimals`).

---

## Why / Reasoning

1. **Zero-sidecar canonical roundtrip (`zmij` + Python/trim styles):** Shortest-roundtrip IEEE-754 decimal formatters (`zmij` / Ryu / Dragonbox / Python `dtoa`) are mathematically injective on finite `f64` values. By verifying `format_canon(f, style) == raw_bytes` during encode and routing mismatches/nulls to compact bit-exact side lanes, every canonical float needs **0 formatting sidecar bits** while guaranteeing strict byte-exactness by construction.
2. **Why `ByteShuffle` + `f32`-exact narrowing crushes ASCII floats:**
   - A 16-digit ASCII float consumes `17–19 B` raw (`~58–62 bits` under `zstd`/`xz`, `~17–18 B` under `lz4`). Binary `f64` halves raw size immediately (`8 B`), and transposing bytes into planes `[B7..B0]` isolates shared sign/exponent bytes (`B7, B6`) so LZ77/FSE collapses them to `<1 B/row`.
   - When real datasets originate from 32-bit float pipelines (`pandas`/`NumPy`/`HDF5`/`Yahoo Finance`), `(f as f32) as f64` has **29 trailing zero mantissa bits**. Detecting `f32`-exactness narrows values cleanly to 4-byte `f32` (`4 B` raw, avoiding ZigZag sign-flip pollution of trailing zero bits on negative deltas!), yielding **4×+ reduction** before even entropy coding.
3. **Why IEEE-754 monotonic `ord(u)` ULP-delta beats XOR and unlocks bit-exact Float-Corra:**
   - Floating-point subtraction `b - a` is NOT bit-exact (`a + (b - a)` can differ by 1 ULP). Bitwise XOR (`b ^ a`) IS bit-exact, but breaks catastrophically across power-of-2 boundaries (`63.99` → `64.01` flips all 53 bits).
   - Mapping `f64` bits to monotonic sortable integers (`ord(u) = if sign==0 { u | (1<<63) } else { !u }`) makes `ord(b) - ord(a)` **100% bit-exact**, continuous across power-of-2 boundaries, AND piecewise-logarithmic (`ord(k * x) - ord(x) ≈ log2(k) * 2^52`), so both additive spreads (`high - low`) and multiplicative ratios (`adj_close ≈ k * close`) collapse cleanly!
   - ZigZag-encoding `ord` deltas maps small `+` and `-` deltas near `0`, keeping all high byte planes (`B7, B6, B5...`) zero-filled for `ByteShuffle`.
4. **Why a short-decimal cost gate is essential (expected failure mode without it):**
   - Short decimals like `"12.3"` or `"9.81"` are only 4–5 ASCII bytes (`~16–20 bits` under `zstd`), whereas their binary `f64` representation (`0x402899999999999a`) has 53 pseudorandom binary mantissa bits (`~6.5 B` incompressible under `zstd`/`xz`)! Therefore binary `f64` must be gated by string length / active-mantissa cost (and complemented by nullable `FixedDec` / short-decimal fallback) so it never regresses short variable-precision decimals.
5. **Expected codec interaction:**
   - On uncorrelated i.i.d. `N(0,1)` 16-digit floats, binary `f64` + `ByteShuffle` should deliver huge wins on `store`/`lz4` (`~2.1×–2.3×`), and modest gains (`~5%–15%`) on `zstd-3`/`xz-6` (because ASCII digits already approach `16 * 3.32 ≈ 53 bits` under FSE/LZMA2, leaving mainly exponent + syntax savings).
   - On smooth time-series, `f32`-promoted, or horizontally correlated floats (`open/high/low/close/adj_close`, sensor streams), `ord` ULP-delta + `FloatCorra` + `ByteShuffle` should deliver **large gains across ALL 4 codecs (`store`, `lz4`, `zstd-3`, `xz-6`)**.

---

## Quantitative Expectations

Evaluated on 5 new Dev float benchmarks + 5 existing Dev tabular CSVs (`store`, `lz4`, `zstd-3`, `xz-6`, single-core `-j 1`):

| Dataset (Dev) | Expected `store` gain vs `base` | Expected `lz4` gain vs `base` | Expected `zstd-3` gain vs `base` | Expected `xz-6` gain vs `base` |
|---|---|---|---|---|
| `dev_stocks_f64_nulls.csv` (correlated 16-digit OHLC+Adj + nulls) | **-45% to -60%** | **-45% to -60%** | **-25% to -45%** | **-20% to -40%** |
| `dev_stocks_f32promo_nulls.csv` (`f32`-widened OHLC + nulls) | **-65% to -80%** | **-65% to -80%** | **-45% to -65%** | **-40% to -60%** |
| `dev_scientific_sensors.csv` (smooth 16-digit telemetry + nulls + sci-not) | **-45% to -60%** | **-50% to -65%** | **-30% to -50%** | **-25% to -45%** |
| `dev_ml_gaussian_uncorr.csv` (i.i.d. `N(0,1)` 16-digit + outliers) | **-45% to -55%** | **-40% to -55%** | **-5% to -15%** | **-3% to -12%** |
| `dev_short_var_decimals.csv` (short `12.3`, `12.34`, nulls — trap test) | **0% (or small win)** | **0% (no regression)** | **0% (≤0.5% tolerance)** | **0% (≤0.5% tolerance)** |
| Existing Dev tabular (`saas`, `ohlcv`, `torture`, `ieee_oui`, `ieee_iab`) | **0.0% regression** | **0.0% regression** | **0.0% regression** | **0.0% regression** |
| Single-core Rust speed (`libexp005.so`) | **≥80 MB/s encode, ≥120 MB/s decode** | — | — | — |

---

## Kill Criteria

Declare `FALSIFIED` (and pivot to `ALPrd` decimal/binary hybrid or front-bit splitting) if ANY of the following holds after Dev ablation:
1. Canonical shortest-roundtrip match rate falls below **70%** on standard Python/pandas-formatted float columns (making outlier overhead dominant), OR
2. Best `NullableFloat64` mode achieves **<15% `zstd-3` byte reduction** on `dev_stocks_f64_nulls.csv` AND `dev_scientific_sensors.csv`, OR
3. Any Stage-1 adversarial fuzz case or SHA-256 verification fails, OR
4. Short-decimal trap (`dev_short_var_decimals.csv`) or existing Dev tabular CSVs regress by **>1.0%** on `zstd-3`/`xz-6` after cost gating, OR
5. Single-core Rust encode throughput falls below **50 MB/s**.
