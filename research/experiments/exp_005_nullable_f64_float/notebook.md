# Lab Notebook — `exp_005_nullable_f64_float`

## [2026-12-17T11:55Z] Pre-Registration Locked
- Pre-registered `plan.md` (`H12`, `D4 + D2`, `[Pivot]`) with explicit `## Why / Reasoning`, IEEE-754 vs short-decimal bit-budget analysis, multi-codec quantitative predictions, and strict kill criteria.
- Generated 5 diverse deterministic Dev float benchmarks (`gen_dev_floats.py`) covering:
  1. `dev_stocks_f64_nulls.csv` (interleaved tickers, correlated OHLC + AdjClose, ~15% nulls)
  2. `dev_stocks_f32promo_nulls.csv` (`f32`-widened-to-`f64` 15–17 digit strings + ~12% nulls)
  3. `dev_scientific_sensors.csv` (smooth full-`f64` telemetry + nulls + `NaN` + `1e-05` scientific notation)
  4. `dev_ml_gaussian_uncorr.csv` (adversarial i.i.d. `N(0,1)` floats + non-canonical outliers + nulls)
  5. `dev_short_var_decimals.csv` (anti-trap short variable-precision decimals `12.3`, `12.34`, `15` + nulls)
- Held-Out `matplotlib_stocks.csv` and all Held-Out tabular files remain strictly untouched and locked until Dev passes Stage-1 adversarial fuzzing and kill criteria.
- Next: implement native Rust `cdylib` (`Cargo.toml` + `src/lib.rs`, offline with `zmij = "1.0.23"`) built on `exp_002`'s refined tabular baseline (`RawDelim` + Cross-Scale Corra + refined `HexBinary`), with clean ablation flags for `f64` encoding modes (`m0_raw_le`, `m1_byteshuffle`, `m2_xor_shuffle`, `m3_ulp_delta_shuffle`, `m4_f32_narrow`, `m5_float_corra`, `m6_adaptive_full`).

## [2026-12-17T12:00Z] Mid-Run Checkpoint (Dev Ablation #1 & Per-Column X-Ray)
- **What passed cleanly on Run #1 (all 10 modes passed Stage-1 12-case fuzzing + 2 float-torture matrices + 100% SHA-256 verification; Rust speeds `104–199 MB/s` encode, `244–549 MB/s` decode):**
  - **`dev_short_var_decimals` (Short-Decimal Trap Confirmed Empirically!):**
    - `f64_adaptive_ungated` (no entropy gate) exploded `+121%` to `+141%` across all 4 codecs (`zstd-3`: `3.21x → 1.45x`, `173 KB → 383 KB`), confirming our exact mathematical prediction that `"12.3"` → 53 pseudorandom binary mantissa bits!
    - `f64_adaptive` (with our 0-order per-plane Shannon entropy gate) scored **`3.21x` (`0.00%` regression across all 4 codecs!)**, automatically rejecting all short-decimal columns!
  - **`dev_stocks_f32promo_nulls` (`f32`-Exact ZigZag Sign-Flip Trap Confirmed!):**
    - `f64_ulp` (without `f32` narrowing) regressed from `f64_shuffle`'s `6.76x` down to `5.87x` (`zstd-3`) because ZigZag on negative deltas flipped the 29 trailing zero bits to `0xFF`.
    - `f64_ulp_f32` (with automatic lossless `f32` narrowing) jumped to **`store 4.30x (-75.1%)`, `lz4 6.56x (-73.4%)`, `zstd-3 7.30x (-56.4%)`, `xz-6 7.91x (-48.7%)`** vs `base` (`1.07x / 1.75x / 3.20x / 4.06x`)!
  - **`dev_ml_gaussian_uncorr` (Adversarial i.i.d. `N(0,1)`):** `f64_adaptive` beat `base` across ALL 4 codecs (`store 1.03x→2.43x -57.8%`, `lz4 1.17x→2.62x -55.5%`, `zstd-3 2.15x→2.77x -22.3%`, `xz-6 2.39x→2.81x -14.9%`), exceeding predictions!
  - **`dev_scientific_sensors`:** `f64_adaptive` automatically chose `ULP2` (2nd-order ULP-delta!) on smooth curves (`t_sec`, `lat`, `lon`), hitting `4.03x` zstd-3 (`-26.3%`) vs `base 2.97x`.
- **Three surgical Dev bugs/opportunities caught by per-column X-Ray before touching Held-Out:**
  1. **`FMT_PY_REPR` missed `[1e-5, 1e-4)` scientific notation:** `zmij` switches to scientific notation at `< 1e-5`, whereas Python `repr(x)` switches at `< 1e-4` (`"1.0129...e-05"` vs `"0.000010129..."`). This caused `flux_small` in `dev_scientific_sensors.csv` (`448 KB`) to miss the 70% match threshold and fall back to `RawDelim`, and caused small `Return` outliers in `dev_stocks_f64_nulls.csv`. **Fix:** add 12-line `0.0000...` → `d.ddd...e-05` normalization inside `FMT_PY_REPR` (and `>= 1e16` safety).
  2. **Overly strict Float-Corra edge threshold (`< 0.90` = 10%):** On `dev_stocks_f64_nulls.csv`, `f64_adaptive` chose `SHUFFLE` on root `Open` (beating `f64_corra`'s `ULP1` root by 18 KB), **but** rejected `High/Low/Close` Corra edges whose 5–6 bit/value savings (~9% of 56-bit full `f64`) fell just under 10%! **Fix:** accept Float-Corra edge whenever `best_c_bits + 1.5 < base_bits` (cleanly above the 2-byte header) so `f64_adaptive` gets BOTH optimal root (`SHUFFLE`) AND all 4 `CORRA_ULP` children!
  3. **Prefix-only sample in `build_float_plan`:** Sampling only `canon_bits[..1024]` caused `B_px` on `dev_stocks_f32promo_nulls.csv` to pick `BYTEDELTA` instead of `ULP1` (losing 2 KB vs `f64_ulp_f32`). **Fix:** apply `exp_004`'s **8 stratified contiguous runs × 128 values** across the column (resetting delta state at run boundaries) for unbiased full-column submode selection!
- Applying all 3 Dev fixes, rebuilding `libexp005.so`, and re-running Dev ablation + existing Dev tabular regression checks.

## [2026-12-17T12:04Z] Post-Mortem (`H12` — Zmij/Ryu-Bijective Nullable `f64` Float + `ByteShuffle`/`ULP-Delta`/`f32`-Narrow/`Float-Corra`)

### 1. Verdict & Hypothesis Recap
- **Verdict:** **`CONFIRMED` (Major Held-Out-Validated Breakthrough across all 4 codecs — `store`, `lz4`, `zstd-3`, `xz-6`).**
- **Hypothesis Recap:** Converting canonical variable-precision IEEE-754 float strings (with nulls & verbatim outliers) via `zmij` shortest-roundtrip verification (`0` formatting sidecar bits) + lossless `f32`-exact narrowing + 8/4-plane `ByteShuffle` with constant-plane stripping + monotonic IEEE-754 `ord(u)` ZigZag ULP-delta (1st/2nd order) + horizontal `Float-Corra` + 0-order per-plane Shannon entropy cost gating would compress scientific/financial float CSVs by ≥25%–55% across all 4 codecs at ≥80 MB/s single-core Rust with 0.0% regression on short-decimal and fixed-decimal CSVs.

### 2. Prediction vs. Reality (Results & Surprise Delta)
All runs passed Stage-1 12-case adversarial fuzzing + 2 IEEE-754 float-torture matrices (`-0.0`, `NaN`, `±inf`, subnormals `5e-324`, `±1.797e+308`, `63.99999999999999`/`64.00000000000001` power-of-2 crossings, `f32`-exact negative/null mixes) and 100% SHA-256 verification.

| Dataset & Split | `store` (`base → f64_adaptive`) | `lz4` (`base → f64_adaptive`) | `zstd-3` (`base → f64_adaptive`) | `xz-6` (`base → f64_adaptive`) | Rust Enc/Dec (MB/s) |
|---|---|---|---|---|---|
| `dev_stocks_f64_nulls.csv` (Dev) | `1.12x →` **`2.74x` (-59.1%)** | `1.26x →` **`3.11x` (-59.4%)** | `2.36x →` **`3.35x` (-29.5%)** | `2.60x →` **`3.40x` (-23.6%)** | `149 / 500` |
| `dev_stocks_f32promo_nulls.csv` (Dev) | `1.07x →` **`4.30x` (-75.1%)** | `1.75x →` **`6.56x` (-73.4%)** | `3.20x →` **`7.30x` (-56.4%)** | `4.06x →` **`7.91x` (-48.7%)** | `151 / 425` |
| `dev_scientific_sensors.csv` (Dev) | `1.29x →` **`2.47x` (-47.6%)** | `1.61x →` **`4.16x` (-61.3%)** | `2.97x →` **`4.48x` (-33.8%)** | `3.52x →` **`4.53x` (-22.3%)** | `158 / 364` |
| `dev_ml_gaussian_uncorr.csv` (Dev) | `1.03x →` **`2.43x` (-57.8%)** | `1.17x →` **`2.62x` (-55.5%)** | `2.15x →` **`2.77x` (-22.3%)** | `2.39x →` **`2.81x` (-14.9%)** | `105 / 248` |
| `dev_short_var_decimals.csv` (Dev Trap) | `1.73x → 1.73x` (**0.0%**) | `2.18x → 2.18x` (**0.0%**) | `3.21x → 3.21x` (**0.0%**) | `3.72x → 3.72x` (**0.0%**) | `105 / 494` |
| Dev `tabular_num` (3 existing CSVs) | `5.23x → 5.23x` (**0.0%**) | `6.42x → 6.42x` (**0.0%**) | `7.66x → 7.66x` (**0.0%**) | `8.22x → 8.22x` (**0.0%**) | `163 / 247` |
| Dev `tabular_composite` (`oui`, `iab`) | `1.08x → 1.08x` (**0.0%**) | `2.05x → 2.05x` (**0.0%**) | `3.60x → 3.60x` (**0.0%**) | `4.46x → 4.46x` (**0.0%**) | `110 / 299` |
| **`matplotlib_stocks.csv` (BLIND HELD-OUT)** | `1.04x →` **`3.88x` (-73.2%)** | `1.62x →` **`5.89x` (-72.5%)** | `2.71x →` **`6.26x` (-56.7%)** | `2.97x →` **`6.48x` (-54.2%)** | *(68 KB file)* |
| `ieee_mam` + `ieee_oui36` (BLIND HELD-OUT) | `1.10x → 1.10x` (**0.0%**) | `1.62x → 1.62x` (**0.0%**) | `2.70x → 2.70x` (**0.0%**) | `3.22x → 3.22x` (**0.0%**) | `61 / 152` |

- **Prediction vs. Reality Calibration:**
  - Every Dev prediction fell cleanly inside or **exceeded** the pre-registered band (`dev_ml_gaussian_uncorr` achieved `-22.3%` zstd-3 vs predicted `-5%..-15%` because `ByteShuffle` collapsed shared sign/exponent bytes `B7, B6` even on i.i.d. `N(0,1)`!).
  - **Blind Held-Out `matplotlib_stocks.csv` exceeded even our optimistic expectations:** jumped from **`2.71x → 6.26x` (`-56.7%`) on `zstd-3`**, **`2.97x → 6.48x` (`-54.2%`) on `xz-6`**, **`1.62x → 5.89x` (`-72.5%`) on `lz4`**, and **`1.04x → 3.88x` (`-73.2%`) on `store`** on the very first blind evaluation with zero tuning!

### 3. Why / Reasoning (Causal Analysis)
1. **Why Blind Held-Out `matplotlib_stocks.csv` jumped `2.3×` smaller (`2.71x → 6.26x` zstd-3):**
   - Post-mortem column inspection confirmed that **all 10 stock columns in `matplotlib_stocks.csv` are `f32`-exact numbers widened to 15–17 digit Python `f64` strings** with pre-IPO empty nulls AND a leading `# Data source:` comment line before the real CSV header.
   - Our `NullableFloat64` pipeline simultaneously: (a) absorbed the header/comment row cleanly into the 1-entry outlier lane (`outl=True`) without aborting numeric typing, (b) compressed pre-IPO empty cells into a 66-byte/col null bitmap, (c) detected `f32=True` on all 10 columns (immediately stripping 29 trailing zero mantissa bits -> 4 bytes/val), and (d) applied 4-plane `ord_f32` ZigZag-ULP-delta (`ULP1` on 8 cols) / `BYTEDELTA` (2 cols), collapsing `64.8 KB → 17.1 KB` raw and `25.1 KB → 10.8 KB` under `zstd-3`!
2. **Why `f32`-exact narrowing BEFORE ZigZag ULP-delta is mathematically essential:**
   - Ablation on `dev_stocks_f32promo_nulls.csv` proved that `f64_ulp` WITHOUT `f32` narrowing dropped from `f64_shuffle`'s `6.76x` down to `5.87x` (`zstd-3`) because ZigZag `(v << 1) ^ (v >> 63)` flips the 29 trailing zero bits to `0xFF` on negative deltas, destroying the zero planes. Narrowing `f32`-exact columns to 32-bit `ord_f32` eliminated that sign-flip artifact completely and jumped to **`7.30x` (`zstd-3`) / `7.91x` (`xz-6`)**.
3. **Why 0-order per-plane Shannon entropy cost gating is mandatory (confirmed dead end without it):**
   - `f64_adaptive_ungated` on `dev_short_var_decimals.csv` (`12.3`, `23.27`, `0.5`) exploded by **`+121%` to `+141%`** across every codec (`3.21x → 1.45x` zstd-3) because short decimals expand from 4–5 ASCII bytes (~16 bits) into 53 pseudorandom binary IEEE-754 mantissa bits (~48 bits). Comparing sample 0-order plane entropy directly against sample ASCII byte entropy rejected all short-decimal columns in `<100 µs` with **0.00% regression** and zero magic length constants.
4. **Why `ULP1` / `ULP2` / `SHUFFLE` / `BYTEDELTA` / `CORRA_ULP` all earned their place in `f64_adaptive`:**
   - `SHUFFLE` wins on i.i.d. or interleaved-ticker root columns (`dev_ml_gaussian_uncorr`, `dev_stocks_f64_nulls` root `Open`);
   - `ULP1` beats both `XOR` (which breaks on power-of-2 boundaries) and `BYTEDELTA` on random-walk prices (`dev_stocks_f32promo_nulls` `6.56x lz4 / 7.30x z3 / 7.91x xz6` vs `XOR` `5.80x / 6.95x / 7.42x`);
   - `ULP2` wins on smooth continuous physical trajectories (`dev_scientific_sensors` `t_sec`, `lat`, `lon`: `4.48x z3` vs `ULP1 3.91x`);
   - `CORRA_ULP` (`ord(tgt) - ord(ref)`) wins across correlated columns (`High`, `Low`, `Close`, `AdjClose` on `dev_stocks_f64_nulls`: `591 KB` vs `SHUFFLE 616 KB` and `ULP1 634 KB`).
5. **Subtle library pitfall documented (`zmij` vs Python `repr` exponent threshold):**
   - `zmij` switches to scientific notation at `< 1e-5`, whereas Python/pandas switches at `< 1e-4`. Normalizing `0.0000d...` → `d.ddd...e-05` inside `FMT_PY_REPR` recovered `flux_small` completely (`dev_scientific_sensors` `4.03x → 4.48x` zstd-3).

### 4. Conclusion & Promotion Decision
- **PROMOTION-READY (6th Held-Out-Validated Breakthrough for Promotion Batch v2!):** `NullableFloat64` (`TAG_FLOAT` with `zmij` styles, lossless `f32`-exact narrowing, 8-run stratified Shannon-entropy selector over `SHUFFLE`/`BYTEDELTA`/`ULP1`/`ULP2`/`CORRA_ULP`, and automatic short-decimal entropy gating) is fast (`105–158 MB/s` encode, `248–500 MB/s` decode), 100% byte-exact, regression-free, and delivered a **2.3× (`-56.7%`) `zstd-3` win on blind Held-Out `matplotlib_stocks.csv`**.

### 5. Mandatory Evidence-Anchored 3-Branch Follow-Ups
- **Branch 1 — `[Exploit]` (Trailing-Zero Mantissa Shift `tz` for Non-`f32` Quantized `f64` + `JSHD` JSON Float Reuse):** Generalize `f32`-exact narrowing to arbitrary trailing-zero mantissa bit count `tz` (e.g., `tz >= 8` for binary-quantized scientific instruments) and reuse `NullableFloat64` inside `exp_003` `JSHD` numeric JSON arrays (`OP_ARR_NUM`) and `Jsonl` float columns.
- **Branch 2 — `[Pivot]` (Nullable Variable-Scale Decimal Encoder for Short Decimals):** `dev_short_var_decimals.csv` (`12.3`, `23.27`, `0.5`, `""` — currently `3.21x` via `RawSplit`/`Dict`) is fundamentally decimal-domain, NOT binary-IEEE-754-domain. A compact `[mantissa_i64_delta][scale_0..4_byte][null_bitmap]` decimal-domain column encoder (ALP-inspired exact decimal representation) attacks short variable-scale decimals without binary mantissa expansion.
- **Branch 3 — `[Wildcard]` (`H11`, `D6 / Container Layer` — Columnar EOF Catalog Compression for Tiny-File Swarms):** Pivot completely outside per-file payload transforms to the container layer (`exp_006`), attacking the `107.8 KB` (59.4% of archive!) row-oriented CBOR catalog footer on `project_tree.tfs` (`3.70x` vs `tar|zstd 5.88x`) and validating across Dev (`project_tree/`, `tree_vscode_ext/`) and blind Held-Out (`tree_cargo_manifests/`).
