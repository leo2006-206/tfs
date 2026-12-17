# Experiment Plan — `exp_007_combination_interaction_eval`

- **exp_id:** `exp_007_combination_interaction_eval`
- **direction:** `D1–D6` (Cross-Layer System Integration, Interaction & Runtime Cost Audit)
- **hypothesis_id:** `H_COMBO_V2` (Pre-Promotion Gate for Promotion Batch v2)
- **mode:** `Diagnostic` (Combination, Synergy vs. Interference, and 4-Way Runtime Cost Decomposition)
- **split:** `dev` (all 16 Dev single files + 5 Dev float CSVs + 3 adversarial cross-mechanism stress payloads + 2 Dev swarms; blind Held-Out 9 datasets locked until Dev interaction analysis & any Dev-diagnosed fixes complete)
- **date:** `2026-12-17`

---

## Problem Statement

Across `exp_002`–`exp_006`, we independently validated **7 Held-Out breakthroughs** spanning `D1`–`D6`:
1. Length-variance-gated **`RawDelim`** (`exp_002`, `D2`)
2. Cross-Scale **Corra `HorizDiff`** (`exp_002`, `D4`)
3. Refined **`HexBinary` / `HexBinaryDelta`** (`exp_002`, `D2`)
4. Unified Shape-Collapsed & Map-Key Wildcard JSON Tree Shredder **`JSHD`** (`exp_003`, `D3+D1`)
5. Scale-Amortized Stratified Sampling Guardrail **`S3c`** (`exp_004`, `D5`)
6. Zmij-Bijective Nullable `f64` Float Column Encoder **`TAG_FLOAT`** (`exp_005`, `D4+D2`)
7. Columnar Binary EOF Catalog **`TFSC` v1** (`exp_006`, `D6`)

However, each mechanism was evaluated in isolation or against a partial stack. Before modifying production `crates/tfs-core/`, we lack end-to-end empirical measurements of:
1. **Cross-mechanism routing & precedence boundaries** (whether any mechanism steals columns/files from a stronger mechanism or causes interference/regression when combined),
2. **Guardrail coupling (`S3c × v2 transforms`)** — specifically whether line-based `S3c` breaks on single-document JSON (`JSHD`) or mispredicts `TAG_FLOAT`/`Corra`/`HexBinary`/`RawDelim` chunks, and
3. **Decomposed single-core runtime costs** — separating transform encode/decode latency, guardrail probing cost, backend codec compress/decompress time across `store`, `lz4`, `zstd-3`, and `xz-6`, and net end-to-end pack/unpack throughput.

---

## Hypothesis

When unified under explicit routing precedence (`Const → RLE → Dict → Int/FixedDec+Corra → TAG_FLOAT+FloatCorra → FrontCode → Refined HexBinary → Gated RawDelim → RawSplit`; `JSHD` routed strictly to single-document JSON with transform-then-sample guardrail; `S3c` line-stratified probing for line-oriented formats; `TFSC` v1 Layer A at the container layer):
1. **Positive/Orthogonal Composition:** Every niche either improves strictly or stays within `≤0.2%` of the best single-mechanism frontier, with zero cross-mechanism regressions across all 4 codecs (`store`, `lz4`, `zstd-3`, `xz-6`) and 100% SHA-256 identity.
2. **Guardrail Coupling (`S3c × v2`):**
   - Line-stratified `S3c` (`K = 8` runs, `2%` Tabular/Text, `4%` Log/Jsonl, $f$-amortized metadata, `[0.92, 1.03]` band, `MIN_CHUNK_FOR_SAMPLING = 256 KB`) retains **≥98% exact Oracle accuracy** and **≤0.3% ratio loss** when paired with `Tabular v2` (`RawDelim` + `Corra` + `HexBinary` + `TAG_FLOAT`) and `Jsonl v2`.
   - Naive line-slicing of pretty/minified JSON **fails** `JSHD`'s RFC 8259 parser (predicted interference trap!), whereas **post-transform stream sampling** (running fast ~200 MB/s `JSHD` once, then comparing `K = 8` stratified samples of `raw` vs `jshd_out` under the active backend) preserves **≥98% accuracy** and recovers the full `xz-6`/`zstd-3` raw-compression savings.
3. **Asymmetric Runtime Trade-Off Across Backends:**
   - **Transform encode cost** adds measurable CPU (~`5–12 ms/MB`, i.e., `80–200 MB/s` vs `raw` `∞ MB/s`, slightly slower than `tfs` v1 on float/JSON columns where `zmij` / `JSHD` parsing runs).
   - **Backend compression time** becomes **dramatically faster** on heavy codecs (`xz-6`: **`2×–5×` faster** backend + **`4×–10×`** total pack speedup with `S3c`; `zstd-3`: **`1.2×–2.2×` faster** backend on transformed streams, yielding **net positive pack speedup** over `tfs-auto` v1), while on ultra-fast codecs (`store` and `lz4`), transform encode/decode dominates wall time (`store` unpack drops from ~GB/s memcpy to `250–600 MB/s` transform decode, whereas `lz4` achieves massive ratio gains at moderate throughput cost).

---

## Why / Reasoning

1. **Why naive `S3c × JSHD` would break if integrated blindly:** Line-slicing a pretty-printed JSON tree (`iso_639-3.json`) cuts across `{...}` object boundaries, producing invalid JSON that `JSHD` rejects, causing `S3c` to falsely fall back to `RAW` (`-30%..-40%` lost ratio!). Meanwhile, minified JSON (`vscode_telemetry_core.json`, `nvidia_supported_gpus.json`) has no newlines to slice. Running fast `JSHD` once (~200 MB/s) and sampling `K = 8` slices of `raw` vs `jshd_out` avoids wasted raw `xz-6`/`zstd-3` compression without breaking JSON syntax.
2. **Why `Tabular v2` solid-stream vs. per-column block layout matters for Promotion Batch v2:** `tfs-core` v1 packs streams `>= 16 KB` as independent physical blocks (for column-pruned `tfs query`), which cost `273 KB` (`3.95x` vs `4.67x`) on `market_ohlcv.csv` (`SURPRISE-4`). Measuring both layouts side-by-side quantifies the exact ratio vs. query-pruning trade-off across all tabular files (`--prefer-queryable` vs default archival density).
3. **Why decomposing timing into 4 stages (`t_probe`, `t_xform_enc`, `t_codec_comp`, `t_codec_decomp + t_xform_dec`) is essential:** Aggregated pack MB/s hides whether a slowdown comes from expensive parsing (`zmij`/`JSON`), double-compression guardrails, or codec entropy expansion. Decomposing per-stage latency across `store`, `lz4`, `zstd-3`, and `xz-6` reveals exact bottlenecks (e.g., if `TAG_FLOAT` sample probing slows non-float columns, or if `HexBinary` speeds up `xz-6` by reducing input bytes 2:1!).
4. **Why adversarial cross-mechanism stress tests are required:** Standard Dev files rarely expose bimodal shifts (prose→CSV, `f32`→`f64` mid-file float widening, incompressible random JSON payload). Including 3 adversarial stress files verifies that neither `S3c` nor `JSHD` nor `TAG_FLOAT` misfires under hostile inputs.

---

## Quantitative Expectations

Evaluated in native Rust (`-j 1`, warm in-memory timing) across Dev (16 corpus files + 5 float CSVs + 3 stress files + 2 swarms) × 4 codecs (`store`, `lz4`, `zstd-3`, `xz-6`):

| Evaluation Axis | Pre-Registered Expectation |
|---|---|
| **Combined Ratio (`M5_v2_full_S3c` vs `B1_v1_oracle`)** | Strictly beats or matches `B1_v1_oracle` on every niche (`tabular_num` +25–39%, `tabular_composite` +4–8%, `jsonl_events` +5–8% z3 / +35% lz4, `json_pretty` +12–40% z3, `dev_floats` +22–56% z3, `small_file_swarm` +4–17% via `TFSC` Layer A); `0.00%` regression on `logs`, `prefix_text`, `guardrail_stress`. |
| **Synergy / Interference Check** | Zero destructive interference under unified precedence; `S3c` naive line-slicing on JSON confirmed broken (`<50%` accuracy), fixed to `≥98%` by post-transform stream sampling (`JSHD_S3c`). |
| **`S3c × v2` Guardrail Accuracy** | `≥98%` exact Oracle match and `≤0.3%` aggregate byte loss across all Dev + Stress + Held-Out chunks × 4 codecs. |
| **Decomposed Runtime: Transform Cost** | `v2` transform encode `80–250 MB/s`, decode `200–750 MB/s`; overhead vs `v1` `<30%` on existing tabular/jsonl/log niches, `~105–240 MB/s` on newly unlocked float/JSON files. |
| **Decomposed Runtime: Backend Codec Speed** | `xz-6` backend compress **`1.8×–5.0×` faster** on transformed vs raw streams (`M5` net pack **`3×–9×` faster** than `B1_v1_oracle`); `zstd-3` backend compress **`1.1×–2.0×` faster** (`M5` net pack **`1.2×–1.8×` faster** than `B1_v1_oracle`); `lz4` & `store` net pack/unpack slower than raw memcpy (`100–350 MB/s`) in exchange for `2×–6×` smaller output. |

---

## Kill Criteria

Flag a **PROMOTION BLOCKER** (must resolve before modifying `crates/tfs-core/`) if ANY of the following occurs:
1. Any byte-exactness / SHA-256 mismatch across Stage-1 fuzzing or any Dev/Stress/Held-Out file, OR
2. Combined `M5_v2_full_S3c` regresses by **>0.5%** vs `B1_v1_oracle` (or vs best individual mechanism) on ANY niche × codec cell, OR
3. `S3c × v2` guardrail accuracy drops below **95%** or causes **>1.0%** byte loss on any Dev, Stress, or Held-Out dataset, OR
4. Any new mechanism causes **>2× net pack slowdown** on `zstd-3` or **>2× net unpack slowdown** on non-targeted niches (prose/logs/binary).
