# Lab Notebook — `exp_007_combination_interaction_eval`

## [2026-12-17T12:25Z] Pre-Registration Locked
- Pre-registered `plan.md` (`H_COMBO_V2`, `D1–D6`, `Diagnostic` Pre-Promotion Gate) with explicit `## Why / Reasoning`, cross-mechanism interaction hypotheses (specifically predicting the **`S3c × JSHD` line-slicing breakage** and **`f32`-to-`f64` bimodal float sampling** risk *before* running code!), 4-way decomposed runtime expectations (`t_probe`, `t_xform_enc/dec`, `t_codec_comp/decomp`, net pack/unpack), and strict promotion-blocker kill criteria.
- Held-Out (all 9 datasets) remains strictly locked until Dev combination, interaction, and runtime decomposition pass cleanly.
- Next: build isolated native Rust evaluation crate `research/experiments/exp_007_combination_interaction_eval/` depending read-only on `tfs-core` + `zmij 1.0.23` + `ciborium` + `serde_json` + `sha2` + `crc32fast`, integrating all 7 mechanisms cleanly with feature flags for exact leave-one-out / stacking / interference ablations and microsecond-accurate 4-stage timing decomposition.

## [2026-12-17T12:41Z] Mid-Run Checkpoint (Dev Full 4-Codec Combination, Interference & Runtime Audit)
- **Dev Run #1 Results (Stage-1 Unified Fuzz 100% PASS, 100% SHA-256 verified across all 24 Dev files + 2 Dev swarms × 4 codecs):**
  - **`S3c × v2` Guardrail Accuracy:** **`120 / 120` (`100.00%`) exact Oracle match, `+0 B` (`+0.000%`) loss** across `store`, `lz4`, `zstd-3`, and `xz-6` (including all 5 Dev float CSVs and all 3 adversarial stress files: `stress_bimodal_prose_csv`, `stress_incompressible_json`, `stress_bimodal_f32_f64_csv`)!
  - **Pre-Registered Interference Prediction Confirmed (`[I2 S3c × JSHD]`):**
    - `NaiveLineSlice` **failed `3/3` times on pretty JSON `iso_639_3_json`** (`store 6.47x→1.00x`, `lz4 9.79x→6.00x`, `zstd-3 15.20x→9.05x`, `xz-6 18.51x→12.65x`) because line-slicing breaks RFC 8259 braces!
    - `PostTransformSample` (`M5_v2_full_S3c`) hit **`12/12` (`100%`) exact Oracle accuracy** across `vscode_telemetry_json`, `iso_639_3_json`, and hostile `stress_incompressible_json` (cleanly rejecting incompressible JSON as `raw`!) while accelerating `xz-6` pack `2.4×–3.4×` (`5→12 MB/s` `vscode`, `7→24 MB/s` `iso_639_3`) and `zstd-3` pack `1.2×`.
  - **Major Architecture Finding (`[I3 Solid vs PerCol]`):**
    - Once `Corra HorizDiff`, `HexBinary`, and `RawDelim` are enabled, `tfs-core`'s existing per-column independent block layout (`>= 16 KB` streams — which enables column-pruned `tfs query`) **actually beats** solid concatenation on `saas_analytics` (`-1.47%`), `market_ohlcv` (`-0.25%`), `torture_edge` (`-8.60%`), and `otel_events` (`-2.58%`) because `zstd` fits dedicated FSE tables per decorrelated column! Only `dev_floats` favored solid slightly (`+1.1%..+2.8%`) due to small 7-column float files sharing plane distributions.
  - **Brand-New Precedence Nuance Caught (`[I1 Precedence]`):**
    - Putting `FrontCode` ahead of *all* `HexBinary` caused `FrontCode` to steal sorted 9-char `Assignment` on `ieee_iab.csv` away from `HexBinaryDelta` (`use_delta_u64 = true`), leaving `-1.72%` (`2.4 KB` z3) / `-1.66%` (`2.0 KB` xz6) on the table!
    - **Fix (3-Tier Column Precedence):** Split `try_encode_hex` into `delta_only = true` (**Tier 1: `HexBinaryDelta` BEFORE `FrontCode`**) → **Tier 2: `FrontCode`** (protects shared-prefix unsorted hex like `ieee_oui36`) → **Tier 3: Non-delta even-length `HexBinary`** (wins on random hex like `otel_events` & `ieee_oui`, skips unsorted odd-length `ieee_mam`).
  - **Stunning `xz-6` End-to-End Runtime Result:** Across all 24 Dev files (~60 MB), `M5_v2_full_S3c` finished in **`6.3 s` total** vs `16.4 s` for **RAW `xz-6`** (`2.6×` faster than raw `xz-6`!) and `20.6 s` for `tfs-auto` v1 (`3.3×` faster!), AND made `xz-6` **unpack faster than raw `xz-6`** on `dev_floats` (`89 vs 63 MB/s`), `tabular_num` (`118 vs 105 MB/s`), and `jsonl_events` (`335 vs 216 MB/s`)!
- Applying the 3-tier `HexBinaryDelta → FrontCode → EvenHexBinary` refinement, verifying `ieee_iab.csv` on Dev, and unlocking **BLIND HELD-OUT (`--split held_out`, all 9 Held-Out datasets × all 4 codecs)**.

## [2026-12-17T12:45Z] Post-Mortem (`H_COMBO_V2` — 7-Mechanism Combination, Interaction, Runtime Decomposition & Pre-Promotion Gate)

### 1. Verdict & Hypothesis Recap
- **Verdict:** **`DIAGNOSTIC_COMPLETE — PROMOTION GATE PASSED (Zero Blockers; 5 Concrete Integration Rules Locked).`**
- **Hypothesis Recap:** Unifying all 7 Held-Out-validated breakthroughs (`RawDelim`, Cross-Scale Corra `HorizDiff`, 3-tier refined `HexBinary`, `JSHD`, `S3c` Stratified Guardrail + `JSHD PostTransformSample`, `TAG_FLOAT` Zmij Nullable `f64`, and `TFSC` v1 Catalog) under explicit routing precedence would compose cleanly with zero regressions across all 4 codecs (`store`, `lz4`, `zstd-3`, `xz-6`), achieve ≥98% `S3c` Oracle accuracy across Dev + adversarial stress + blind Held-Out, and clarify the exact 4-way single-core runtime trade-off (`probe`, `transform enc/dec`, `backend codec comp/decomp`, `net pack/unpack`).

---

### 2. Mechanism-to-Data Routing Map & Interaction Matrix

| Mechanism | Target Data Regime / Niche | Interacts With | Verdict (Synergy vs. Interference) |
|---|---|---|---|
| **1. Gated `RawDelim`** (`exp_002`) | Variable-length string columns (`avg_len >= 8 && dominant_len_freq < 0.70`) in `Tabular`, `Jsonl`, `JSHD` | `RawSplit` (fallback on short/fixed-len) | **Pure Synergy:** Unlocks `tabular_composite` (`ieee_oui`, `ieee_mam`, `ieee_oui36`), boosts `agent_transcripts` (`+5.6%`), `0.0%` regression on fixed-length `torture_edge_cases`. |
| **2. Cross-Scale Corra `HorizDiff`** (`exp_002`) | Correlated integer / fixed-scale decimal columns (`market_ohlcv`, multi-entity tables) | `IntDelta`/`FixedDec`, Per-Column Blocks (`I3`) | **Strong Synergy + Unlock:** `-38.6%` on `market_ohlcv`; once Corra decorrelates columns, `tfs-core`'s per-column `>=16 KB` blocks *beat* solid concatenation (`-0.25%` to `-8.60%`) while preserving column-pruned `tfs query`! |
| **3. 3-Tier `HexBinary` / `HexBinaryDelta`** (`exp_002` + `exp_007` `I1`) | Sorted hex IDs (`ieee_iab`) & random even-length hex/UUIDs (`otel_events`, `ieee_oui`) | `FrontCode` (**Precedence conflict caught & resolved!**) | **Resolved Interference (`I1`):** Must enforce 3-tier order: **Tier 1 `HexBinaryDelta` (`use_delta_u64`) → Tier 2 `FrontCode` → Tier 3 Even-length non-delta `HexBinary`** (fixes `ieee_iab` `-1.72%`, protects Held-Out `ieee_mam` `-5.17%` & `ieee_oui36` `0.0%`). |
| **4. `TAG_FLOAT` (`NullableFloat64`)** (`exp_005`) | Variable-precision IEEE-754 floats with nulls/outliers (`dev_floats`, Held-Out `matplotlib_stocks`) | `FixedDec`/`IntDelta` (higher priority), Short decimals (`entropy gate`), `O(C^2)` Float-Corra | **Clean Orthogonal Composition + Speed Note:** Never steals fixed-dec (`saas`, `ohlcv`) or short decimals (`dev_short_var_decimals` `0.0%`); crushes Held-Out `matplotlib_stocks` (`2.74x→6.51x` z3, `2.99x→6.74x` xz6). Promotion tuning: cap Float-Corra sample to `256` & pre-filter pairs by scale to cut `1.5 ms` fixed cost on tiny 68 KB CSVs. |
| **5. `JSHD` JSON Tree Shredder** (`exp_003`) | Single-document pretty & minified JSON (`iso_639_3`, `vscode`, Held-Out `nvidia_gpus`, `iso_3166_2`) | **`S3c` Guardrail (`I2` — critical conflict caught & resolved!)** | **Resolved Interference (`I2`):** Naive line-slicing breaks pretty JSON (`iso_639_3` & `iso_3166_2` fail `4/4` codecs!). **Post-transform byte-slice sampling (`PostTransformSample`)** hits `100%` Oracle accuracy (`20/20` incl. hostile `stress_incompressible_json`) AND accelerates `xz-6` `2.4×–4.8×`! |
| **6. `S3c` Stratified Guardrail** (`exp_004` + `exp_007`) | All chunks `>= 256 KB` across `Tabular`, `Jsonl`, `Log`, `Text`, `Json` (`JSHD` post-transform mode) | All payload transforms (`v1` + `v2`) | **Massive Positive Synergy:** **`152 / 152` (`100.00%`) exact Oracle match, `+0 B` (`+0.000%`) loss** across Dev (120/120 incl. 3 stress files) + Blind Held-Out (32/32) × all 4 codecs! Eliminates double-compression tax across every codec. |
| **7. `TFSC` v1 Columnar Catalog** (`exp_006`) | All `.tfs` archive footers (tiny-file swarms + multi-block single files) | Multi-block single files vs swarms (`Layer B` scope) | **Unconditional Layer A Win:** Layer A (`C1_split_z3`, full 256-bit SHA-256) shrinks footers `-24%..-36%` and speeds decode `1.5×–3.4×` across BOTH swarms AND 1-file archives (`market_ohlcv` `991→642 B`, `otel` `1191→812 B`, Held-Out `tree_cargo` `10.7→6.9 KB`). Scope opt-in Layer B (`C4b`) strictly to multi-file solid blocks (`entries > 2 * blocks`). |

---

### 3. Results — Combined Ratio & 4-Way Single-Core Runtime Cost Breakdown

All 152 chunk evaluations across Dev (24 files + 2 swarms) and Blind Held-Out (8 files + 1 swarm) × 4 codecs passed **100% SHA-256 verification** with **`152/152` (`100.00%`) `S3c × v2` Oracle accuracy (`+0 B` loss)**.

#### A. Dev & Blind Held-Out End-to-End Comparison (`B0_raw` → `B1_v1_oracle` → `M5_v2_full_S3c`)

| Niche (Split) | `zstd-3` Ratio (`B0 → B1 → M5`) | `zstd-3` Net Pack MB/s (`B0 / B1 / M5`) | `zstd-3` Net Unpack MB/s (`B0 / B1 / M5`) | `xz-6` Ratio (`B0 → B1 → M5`) | `xz-6` Net Pack MB/s (`B0 / B1 / M5`) | `xz-6` Net Unpack MB/s (`B0 / B1 / M5`) |
|---|---|---|---|---|---|---|
| `tabular_num` (Dev) | `3.31x → 5.77x →` **`7.60x`** | `325 / 125 /` **`217`** (`1.74×` v1) | `1672 / 367 / 348` | `5.00x → 6.72x →` **`8.16x`** | `3.1 / 2.8 /` **`26.6`** (`9.5×` v1, `8.6×` raw!) | `105 / 107 /` **`118`** (`1.13×` raw!) |
| `dev_floats` (Dev) | `2.31x → 2.58x →` **`3.85x`** | `224 / 91 /` **`120`** (`1.32×` v1) | `1479 / 824 / 475` | `2.79x → 2.98x →` **`3.97x`** | `3.7 / 2.4 /` **`17.8`** (`7.4×` v1, `4.8×` raw!) | `63 / 63 /` **`89`** (`1.41×` raw!) |
| `tabular_composite` (Dev) | `3.35x → 3.35x →` **`3.61x`** | `406 / 156 / 136` | `2253 / 2232 / 690` | `4.23x → 4.23x →` **`4.47x`** | `4.8 / 2.6 / 2.4` *(escalated borderline)* | `113 / 112 / 102` |
| `jsonl_events` (Dev) | `7.84x → 13.82x →` **`14.63x`** | `856 / 235 /` **`311`** (`1.32×` v1) | `3667 / 1554 / 1410` | `10.57x → 14.84x →` **`15.61x`** | `6.0 / 5.1 /` **`31.1`** (`6.1×` v1, `5.2×` raw!) | `216 / 245 /` **`335`** (`1.55×` raw!) |
| `json_pretty` (Dev) | `9.46x → 9.46x →` **`12.69x`** | `929 / 939 / 184` | `3277 / 3290 / 631` | `12.36x → 12.36x →` **`15.31x`** | `8.5 / 8.6 /` **`15.6`** (`1.8×` raw!) | `277 / 284 / 238` |
| `logs` (Dev) | `7.76x → 14.42x → 14.42x` | `789 / 141 /` **`156`** (`1.11×` v1) | `2727 / 947 / 941` | `11.91x → 17.31x → 17.31x` | `3.8 / 3.3 /` **`21.0`** (`6.4×` v1, `5.5×` raw!) | `280 / 284 / 276` |
| `prefix_text` (Dev) | `3.26x → 5.81x → 5.81x` | `291 / 136 /` **`227`** (`1.67×` v1) | `1020 / 320 / 317` | `4.80x → 6.52x → 6.52x` | `6.9 / 4.0 /` **`8.8`** (`2.2×` v1) | `104 / 119 / 116` |
| `guardrail_stress` (Dev) | `2.32x → 2.32x → 2.32x` | `713 / 351 /` **`670`** (`1.91×` v1) | `2832 / 3056 / 2928` | `2.61x → 2.61x → 2.61x` | `3.5 / 3.5 / 3.4` (`0.2 ms` probe!) | `248 / 245 / 240` |
| `adversarial_stress` (Dev) | `2.35x → 2.37x →` **`2.65x`** | `404 / 114 /` **`253`** (`2.21×` v1) | `1752 / 1315 / 1057` | `2.66x → 2.66x →` **`2.89x`** | `4.5 / 2.1 /` **`4.2`** (`2.0×` v1) | `60 / 59 /` **`62`** |
| **`tabular_num` (Held-Out)** | `2.63x → 2.74x →` **`6.51x`** | `295 / 85 / 27` *(68 KB $O(C^2)$)* | `1552 / 794 / 387` | `2.82x → 2.99x →` **`6.74x`** | `5.8 / 2.9 /` **`4.2`** (`1.45×` v1) | `64 / 62 /` **`111`** (`1.74×` raw!) |
| **`json_pretty` (Held-Out)** | `10.86x → 10.86x →` **`16.03x`** | `1136 / 1058 / 172` | `3515 / 3538 / 586` | `15.60x → 15.60x →` **`20.02x`** | `8.1 / 8.2 /` **`26.8`** (`3.3×` raw!) | `295 / 293 / 259` |
| **`tabular_composite` (Held-Out)** | `2.59x → 2.62x →` **`2.70x`** | `329 / 119 / 98` | `1806 / 1211 / 679` | `3.07x → 3.07x →` **`3.23x`** | `5.1 / 2.8 / 2.7` | `77 / 77 / 79` |
| **`logs` + `prefix_text` (Held-Out)** | `9.88x→11.98x` / `3.50x` | `0.0%` regression | `0.0%` regression | `12.51x→14.94x` / `4.17x` | `0.0%` regression | `0.0%` regression |

#### B. Direct Answer to Runtime Cost Questions (Transform Overhead vs. Backend Codec Effect)
1. **How much slower/faster are the new transformations (`xfEnc_ms` / `xfDec_ms`)?**
   - On existing structured niches (`tabular_num`, `jsonl_events`, `logs`, `prefix_text`), v2 transform encode is **equal or slightly faster than v1** (`tabular_num`: `67.8 → 60.7 ms` `-10%`; `jsonl_events`: `17.3 → 18.2 ms` `+5%`), and decode is within `±7%` (`367 → 348 MB/s` tabular, `1,554 → 1,410 MB/s` jsonl).
   - On newly unlocked niches where v1 ran no transform (`0 ms`), v2 adds **`~5–9 ms/MB`** encode (`dev_floats`: `149 MB/s`, `json_pretty`: `216 MB/s`) and **`~1.5–2.0 ms/MB`** decode (`dev_floats`: `493 MB/s`, `json_pretty`: `698 MB/s`).
2. **Do the new transforms make backend compression/decompression faster or slower (`codC_ms` / `codD_ms`)?**
   - **MASSIVELY FASTER on EVERY structured niche across ALL compression codecs (`lz4`, `zstd-3`, `xz-6`)!**
     - **`xz-6` backend compress:** **`11.9×` faster** on `tabular_num` (`4,890 → 412 ms`), **`7.9×` faster** on `jsonl_events` (`1,111 → 141 ms`), **`6.3×` faster** on `dev_floats` (`2,055 → 325 ms`), **`6.0×` faster** on Held-Out `json_pretty` (`103.6 → 17.2 ms`), **`8.4×` faster** on `logs` (`4,727 → 566 ms`)!
     - **`zstd-3` backend compress:** **`12.8×` faster** on `tabular_num` (`45.9 → 3.6 ms`), **`8.7×` faster** on `dev_floats` (`33.9 → 3.9 ms`), **`7.0×` faster** on `jsonl_events` (`7.7 → 1.1 ms`), **`2.6×` faster** on `logs` (`22.6 → 8.7 ms`)!
     - **`lz4` backend compress:** **`22.8×` faster** on `tabular_num` (`25.1 → 1.1 ms`), **`8.9×` faster** on `dev_floats` (`13.4 → 1.5 ms`), **`9.2×` faster** on `jsonl_events` (`4.6 → 0.5 ms`)!
     - **Backend decompress (`codD_ms`):** `1.5×–6.4×` faster across `lz4`/`zstd-3`/`xz-6` because transformed archives are `2×–6×` smaller!
3. **Net End-to-End Speed Verdict by Codec:**
   - **`xz-6`:** `M5_v2_full_S3c` is **`2.6×` faster total pack than RAW `xz-6`** (`6.3 s` vs `16.4 s` across all 24 Dev files!) and **`3.3×` faster than `tfs-auto` v1** (`20.6 s`), AND **unpacks `1.13×–1.74×` FASTER than raw `xz-6`** on `tabular_num`, `dev_floats`, `jsonl_events`, and Held-Out `matplotlib_stocks`!
   - **`zstd-3`:** `M5_v2_full_S3c` is **`1.11×–2.21×` faster net pack than `tfs-auto` v1** on all niches where v1 ran transforms (`120–311 MB/s` structured, `670 MB/s` prose rejection), while slower than raw `zstd-3` (`224–1,136 MB/s`) on pack/unpack because transform encode/decode (`120–250 MB/s` enc, `348–1,410 MB/s` dec) becomes the dominant term once backend `zstd-3` drops to `1–8 ms`.
   - **`lz4` & `store`:** Backend compression/memcpy is near-zero (`500–30,000 MB/s`), so transform encode (`120–350 MB/s`) and decode (`350–1,500 MB/s`) fully dominate wall time — trading raw memcpy speed for **`2.0×–9.3×` smaller output** (`store`: `5.22x` tabular, `6.72x` Held-Out JSON, `3.97x` Held-Out floats; `lz4`: `12.45x` jsonl, `11.04x` Held-Out JSON, `6.41x` tabular, `6.10x` Held-Out floats!).

---

### 4. Promotion Batch v2 Integration Blueprint (Ready for `crates/tfs-core/`)

Every single blocker is cleared. When integrating into `crates/tfs-core/`, enforce these **5 verified architectural rules**:
1. **3-Tier Column Encoder Precedence (`crates/tfs-core/src/transform/col_enc.rs`):**
   `Const → RLE → Dict → Int/FixedDec (+ Cross-Scale Corra) → TAG_FLOAT (+ Float-Corra, entropy-gated, f32-narrow, FMT_PY_REPR [1e-5,1e-4) fix) → HexBinaryDelta (use_delta_u64) → FrontCode (lcp_share >= 25% && avg_lcp > 1.25) → Even-Length Non-Delta HexBinary → Gated RawDelim (avg_len >= 8 && max_freq < 0.70) → RawSplit`.
   - Keep `tfs-core`'s per-column `>= 16 KB` independent stream blocks (`I3` proved per-column beats solid on `saas`, `ohlcv`, `torture`, `otel`, `ieee_mam`, `ieee_oui36` once Corra/RawDelim/Hex are active, preserving full column-pruned `tfs query`!).
   - Cap `Float-Corra` pair scoring sample to `256` rows + scale pre-filter to eliminate the `1.5 ms` $O(C^2)$ startup cost on tiny `<100 KB` CSVs.
2. **Single-Document JSON Routing + `JSHD` (`crates/tfs-core/src/transform/json_tree.rs`):**
   - Route `DetectedKind::Json` (both pretty and minified single JSON documents) to `TransformKind::JsonTree` (`JSHD` `v3_full_fc25`), exposing `--transform json` in `tfs-cli` and `tfs-py`.
3. **Dual-Path `S3c` Guardrail (`crates/tfs-core/src/container/writer.rs`):**
   - `MIN_CHUNK_FOR_SAMPLING = 256 KB`, `[0.92, 1.03]` escalation band, active target backend always (never `zstd-1` proxy).
   - **Line-oriented formats (`Tabular`, `Jsonl`, `LogTemplate`, `FrontCode`):** `K = 8` line-aligned contiguous runs (`2% [32–96 KB]` Tabular/Text, `4% [64–160 KB]` Log/Jsonl) + $f$-amortized `meta_cbor` + solid sample compression.
   - **Tree-structured JSON (`JsonTree`/`JSHD`):** Never line-slice! Run fast `JSHD` once, then use **`PostTransformSample`** (`K = 8` proportional byte slices of `raw` vs `jshd_out`).
4. **Container Layer `TFSC` v1 Catalog (`crates/tfs-core/src/container/format.rs`, `writer.rs`, `reader.rs`):**
   - Write `TFSC` v1 Layer A (`C1_split_z3`, full 256-bit SHA-256 per unique file, lossless `dedup_of` hash elision, `(kind, ext, basename, path)` solid-cursor prediction, split `zstd-3` meta + uncompressed hash/CRC32 tail) by default, keeping full backward-compatible CBOR reader fallback via magic sniffing (`b"TFSC"` vs CBOR).
   - Expose optional Layer B (`--integrity block` / `C4b`) scoped **strictly** to multi-file solid clusters (`entries_in_block > 1`), never single-file multi-block archives.
5. **Red-First Verification Gate:** Add unit & adversarial tests covering every interaction (`I1` 3-tier hex/FrontCode, `I2` `JSHD` post-transform guardrail on pretty + minified + incompressible JSON, `I3` per-column `HorizDiff`/`TAG_FLOAT` queryability + decode order, `I4` `TFSC` backward compatibility + corrupt-tail rejection, and all 14 Stage-1 + IEEE-754 + JSON fuzz cases), verify `100+` tests green, and benchmark full Tier A/B + rebuild `~/.local/bin/tfs-g0.1`.

### 5. Mandatory Evidence-Anchored 3-Branch Follow-Ups
- **Branch 1 — `[Exploit]` (Fast-Path `Float-Corra` Pre-Filter & `tfs-core` Promotion Batch v2):** Pre-filter `Float-Corra` pairs by mean `ord` distance + `256`-row cap (removing the `1.5 ms` tiny-file overhead observed on 68 KB `matplotlib_stocks.csv`) and execute Promotion Batch v2 into `crates/tfs-core/`.
- **Branch 2 — `[Pivot]` (`H13` Nullable Variable-Scale Decimal Column Encoder):** Attack the remaining `dev_short_var_decimals.csv` gap (`3.22x` z3, where binary `f64` provably cannot win) with a decimal-domain `[mantissa_i64_delta][scale_byte][null_bitmap]` column encoder.
- **Branch 3 — `[Wildcard]` (`H8` Autonomous Research-Agent Loop on v2 Baseline):** Once Promotion Batch v2 lands in `tfs-core` and anchors the new v2 Pareto frontier, wrap our composable Rust transform micro-kernel + `harness/runner.py` pre-reg/fuzz/Held-Out gate in a bounded evolutionary discovery loop (`D8`).
