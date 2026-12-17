# Session Handoff 0004 — Housekeeping Commit (`af0de57`) + Option 2 Breakthroughs `exp_005` (`H12` Zmij Nullable `f64`) & `exp_006` (`H11` Columnar Catalog `TFSC` v1)

- **Handoff Label:** `0004` (Series: `HANDOFF_0001.md` → `HANDOFF_0002.md` → `HANDOFF_0003.md` → `HANDOFF_0004.md` → next session writes `HANDOFF_0005.md` and syncs `docs/HANDOFF.md`)
- **Timestamp:** `2026-12-17T12:20Z`
- **Workspace:** `/home/leowong/Project/text-files-saver/gemini/` (strict boundary: **do NOT touch sibling `../claude/`**)
- **Git State:**
  - `HEAD` on `main`: `af0de57` (`research: commit SOTA study, governance harness, exp_001-exp_004, and handoffs 0001-0003`).
  - Production `crates/` and `python/` remain **100% clean & untouched**.
  - Working additions ready to commit: `research/experiments/exp_005_nullable_f64_float/`, `research/experiments/exp_006_columnar_catalog/`, updated hot memory (`research/memory/*`, `research/hypotheses/backlog.md`), `.gitignore` (added `/research/**/dev_data/`), `docs/handoffs/HANDOFF_0004.md`, and `docs/HANDOFF.md`.
- **Installed Binaries & Test Suite:** `~/.local/bin/tfs-g0.1` matches `gemini/target/release/tfs`; **`87 / 87` automated tests (`75` Rust + `12` Python) verified GREEN**.

---

## 1. Next-Session Research Director Cold-Start Reading Order

Read these compact hot-memory files **before** proposing or running any experiment or integration:
1. `research/memory/DISCUSSIONS.md` — Director–User strategic alignment, operating ethos, and session milestones.
2. `research/memory/FINDINGS.md` — Curated confirmed wins (`exp_001`–`exp_006`), **confirmed dead ends / pruned traps (`EMPIRICAL-DEAD-END-1..10`)**, and calibrated surprises (`SURPRISE-1..9`).
3. `research/memory/PARETO_BOARD.md` — Live MAP-Elites 4-codec (`store`, `lz4`, `zstd-3`, `xz-6`) niche scoreboard (`Dev` + locked `Held-Out`).
4. `research/protocol/experiment_protocol.md` — Mandatory 4-phase lifecycle (`Pre-Reg` → `Checkpoint` → `Post-Mortem` → `Memory Promotion`), mandatory `## Why / Reasoning`, **Max-2-Exploit Quota**, and **Evidence-Anchored 3-Branch Rule**.
5. `research/hypotheses/backlog.md` — Living prioritized hypothesis queue (`H1`–`H13`, directions `D1`–`D8`).

---

## 2. Completed Work This Session

### 2.1 Housekeeping Commit (`af0de57`)
- Committed the clean `research/` foundation (`SOTA_REPORT.md`, 6 source track files, governance protocol, `harness/`, `exp_001`–`exp_004`), `docs/handoffs/HANDOFF_0001..0003.md`, `docs/HANDOFF.md`, and `.gitignore` cleanly to `main` (`1.5 MB` total tracked, binaries/targets properly ignored).

### 2.2 `exp_005` — `H12` Zmij-Bijective Nullable `f64` Float Column Encoder (`TAG_FLOAT`, `D4+D2`, `[Pivot]` → `CONFIRMED`)
- **Setup & Isolation:** Built a 5-file deterministic Dev float suite (`dev_stocks_f64_nulls`, `dev_stocks_f32promo_nulls`, `dev_scientific_sensors`, `dev_ml_gaussian_uncorr`, and short-decimal anti-trap `dev_short_var_decimals` via `gen_dev_floats.py`), keeping Held-Out `matplotlib_stocks.csv` completely locked until final confirmation. Implemented native Rust `cdylib` (`exp_005_nullable_f64_float/`, offline `zmij 1.0.23`) over `exp_002`'s refined tabular baseline.
- **Mechanism (`f64_adaptive`):**
  1. Zero-sidecar canonical roundtrip via `zmij` (`FMT_PY_REPR` incl. `[1e-5, 1e-4)` normalization, `FMT_ZMIJ`, `FMT_TRIM_DOT0`) + bit-packed null bitmap + verbatim outlier lane (100% byte-exact by construction).
  2. Automatic lossless `f32`-exact narrowing (4-plane) when `((f as f32) as f64).to_bits() == u`.
  3. 8-run stratified 0-order per-plane Shannon-entropy selector over `{SHUFFLE, BYTEDELTA, XOR, ULP1, ULP2, CORRA_ULP}` (using monotonic IEEE-754 bit mapping `ord(u)` ZigZag ULP-deltas and horizontal `ord(tgt) - ord(ref)` Float-Corra) + constant-plane stripping.
  4. Information-theoretic short-decimal entropy gate with fast sample-level early bailout.
- **Mid-Run Diagnostic Catches (Proven Empirically):**
  - **Short-Decimal Trap (`EMPIRICAL-DEAD-END-10`):** Ungated binary `f64` exploded `dev_short_var_decimals.csv` by `+121%..+141%` (`z3 3.21x→1.45x`); our 0-order entropy gate achieved **`0.00%` regression** at `105 MB/s`.
  - **`f32`-Exact ZigZag Sign-Flip Trap:** 64-bit ZigZag ULP-delta without `f32` narrowing corrupted the 29 zero mantissa bits to `0xFF` on negative deltas (`z3 5.87x` vs `7.30x` narrowed).
  - **`zmij` vs Python `repr` Threshold:** `zmij` switches to scientific notation at `<1e-5` vs Python `<1e-4`; normalizing `0.0000d...` → `d.ddd...e-05` in `FMT_PY_REPR` recovered `flux_small` (`dev_scientific_sensors` `z3 4.03x→4.48x`).
- **Confirmed Results (Stage-1 12-case + 2 IEEE-754 torture matrices + 100% SHA-256 verified; `105–158 MB/s` Rust encode / `248–500 MB/s` decode; `0.00%` regression on all Dev & Held-Out non-float CSVs):**
  - **Blind Held-Out `matplotlib_stocks.csv`:** `store 1.04x→3.88x (-73.2%)`, `lz4 1.62x→5.89x (-72.5%)`, **`zstd-3 2.71x→6.26x (-56.7%)`**, **`xz-6 2.97x→6.48x (-54.2%)`** (all 10 stock cols auto-detected `f32=True`, `# Data source:` comment absorbed cleanly as 1 outlier!).
  - **Dev float suite:** `dev_stocks_f32promo_nulls` (`z3 3.20x→7.30x -56.4%`, `xz6 4.06x→7.91x -48.7%`), `dev_scientific_sensors` (`z3 2.97x→4.48x -33.8%` via `ULP2`), `dev_stocks_f64_nulls` (`z3 2.36x→3.35x -29.5%` via `SHUFFLE` + `CORRA_ULP`), `dev_ml_gaussian_uncorr` (`z3 2.15x→2.77x -22.3%`, `store 1.03x→2.43x -57.8%`).

### 2.3 `exp_006` — `H11` Columnar Binary EOF Catalog (`TFSC` v1, `D6 / Container Layer`, `[Wildcard]` → `CONFIRMED`)
- **Setup:** Standalone Rust crate (`exp_006_columnar_catalog/`) calling production `tfs-core` read-only across Dev (`project_tree/`, `tree_vscode_ext/`, 1-file `saas_analytics_csv`) and blind Held-Out (`tree_cargo_manifests/`) × 4 codecs + `tar | codec`, strictly separating **Layer A** (`C1_split_z3`: 100% lossless full 256-bit SHA-256 `Catalog` bijection) from **Layer B** (`C3`/`C4a`/`C4b`: opt-in integrity frontier).
- **Mid-Run Diagnostic Catch (`SURPRISE-9`):** Column X-Ray showed `chunks` consuming `3,500 B` (`9,764 B` raw) on `project_tree/` because `writer.rs` packs solid blocks in `(kind, ext, basename, path)` order while storing `entries` in `path` order. Adding 1-byte `solid_cursor_mode` collapsed `chunks` by **`-96.1%` (`3,500 B → 138 B` z3)**! Also exposed that per-block SHA-256 inflates 1-file multi-block archives (`saas_analytics`, 22 blocks: `704 B` vs `32 B`), so any opt-in block integrity mode must scope strictly to multi-file solid blocks.
- **Confirmed Results (Stage-1 adversarial catalog fuzz + 100% CBOR-equivalent exact `Catalog` roundtrip verified):**
  - **Layer A (`C1_split_z3`, 100% lossless full 256-bit per-file SHA-256):**
    - Cuts non-hash structural metadata **`-65%` to `-79%`** and decodes **`1.5×–3.4×` faster** than CBOR everywhere:
    - Dev `project_tree/` (2,500 files): footer `107.8 KB → 81.9 KB (-25.9 KB)`, `zstd-3 3.70x→4.32x`, `xz-6 4.43x→5.34x`, decode `2,178 → 1,218 µs` (`1.8×` faster).
    - Dev `tree_vscode_ext/` (441 files): footer `26.0 KB → 17.9 KB (-31.2%)`, **`zstd-3 7.71x→7.77x` (beating `tar|zstd 7.76x` even with full 256-bit SHA-256!)**, decode `431 → 288 µs`.
    - Dev 1-file `saas_analytics_csv`: footer **`1,238 B → 787 B (-36.4% smaller than CBOR!)`**, decode `17 → 5 µs` (`3.4×` faster).
    - **Blind Held-Out `tree_cargo_manifests/` (254 files, 152 uniq):** footer `10.7 KB → 6.9 KB (-35.5%)`, `lz4 8.00x→8.22x`, `zstd-3 11.65x→12.13x`, `xz-6 13.13x→13.75x`, decode `189 → 90 µs` (`2.1×` faster).
  - **Layer B (`C4a` block-SHA256+CRC32 / `C4b` block-SHA256-only, opt-in for multi-file solid blocks):**
    - Dev `project_tree/`: **`zstd-3 7.45x (C4a) / 8.32x (C4b)`** (vs `tar|zstd 5.88x`), **`xz-6 11.12x / 13.17x`** (vs `tar|xz 9.27x`).
    - **Blind Held-Out `tree_cargo_manifests/`:** **`zstd-3 12.70x (C4a) / 12.79x (C4b)`** (beating `tar|zstd 12.18x`!).

---

## 3. Quick Verification Commands

```bash
# 1. Verify production tfs-core/CLI/Python tests remain 100% green (75 Rust + 12 Python)
cargo test --offline --manifest-path /home/leowong/Project/text-files-saver/gemini/Cargo.toml
PYTHONPATH=/home/leowong/Project/text-files-saver/gemini/python python3 -m unittest discover -s /home/leowong/Project/text-files-saver/gemini/python/tests -v

# 2. Re-run exp_005 blind Held-Out check (matplotlib_stocks + ieee_mam + ieee_oui36)
EXP005_MODE=f64_adaptive python3 /home/leowong/Project/text-files-saver/gemini/research/experiments/harness/runner.py \
  --exp exp_005_nullable_f64_float --mode plugin \
  --plugin /home/leowong/Project/text-files-saver/gemini/research/experiments/exp_005_nullable_f64_float/plugin.py \
  --split held_out --datasets matplotlib_stocks_csv ieee_mam_csv ieee_oui36_csv --tag verify

# 3. Re-run exp_006 blind Held-Out check (tree_cargo_manifests)
cargo run --release --offline --manifest-path /home/leowong/Project/text-files-saver/gemini/research/experiments/exp_006_columnar_catalog/Cargo.toml -- --split held_out
```

---

## 4. Numbered Next-Step Priorities (`1, 2, 3, ...`)

We now have **7 Held-Out-validated, promotion-ready breakthroughs spanning `D1`–`D6`** (`RawDelim`, Cross-Scale Corra `HorizDiff`, refined `HexBinary`, `JSHD` JSON Tree Shredder, `S3c` Stratified Guardrail, `TAG_FLOAT` Zmij Nullable `f64`, and `TFSC` v1 Columnar Catalog):

1. **Option 1 — Promotion Batch v2 into `tfs-core` (Strongly Recommended Milestone):**
   - Integrate all 7 validated mechanisms cleanly into `crates/tfs-core/` (+ `tfs-cli` & `tfs-py` for `JsonTree`/`JSHD`, `TFSC` v1 catalog with backward-compatible CBOR reader fallback, and optional `--integrity block` for multi-file solid blocks), incorporating every Held-Out refinement (`FrontCode`-first before even-length `HexBinary`, `lcp_share >= 25% && avg_lcp > 1.25`, `MIN_CHUNK_FOR_SAMPLING = 256 KB`, `FMT_PY_REPR` `[1e-5, 1e-4)` normalization, short-decimal entropy gate, cached `(kind, ext, basename, path)` zero-alloc cursor replay), add red-first unit/adversarial tests, run full Tier A/B benchmarks, and rebuild `~/.local/bin/tfs-g0.1`.
2. **Option 2 — Launch Autonomous Research-Agent Loop (`H8`, `D8`):**
   - Wrap our composable Rust micro-transform `cdylib` + `harness/runner.py` pre-reg/fuzz/Pareto/Held-Out gate into a bounded evolutionary/agent discovery loop (`ShinkaEvolve`/`OpenEvolve`-inspired) — ideally right after Promotion Batch v2 anchors the new baseline!
3. **Option 3 — One More Targeted Research Experiment (`H13` Nullable Variable-Scale Decimal or `Xorg.0.log` Context-Keyed Numeric Split):**
   - `H13` (`D2+D4`): `[mantissa_i64_delta][scale_0..4_byte][null_bitmap]` for short variable-scale decimals (`dev_short_var_decimals.csv`, where binary `f64` provably cannot win).
4. **Housekeeping (Anytime):**
   - Commit `exp_005_nullable_f64_float/`, `exp_006_columnar_catalog/`, updated `research/memory/*`, `research/hypotheses/backlog.md`, `.gitignore`, `docs/handoffs/HANDOFF_0004.md`, and `docs/HANDOFF.md` to `main`.
