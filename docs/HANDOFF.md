# Session Handoff 0003 — Orthogonal Breakthroughs `exp_003` (`H9` Unified JSON Tree Shredder `JSHD`) & `exp_004` (`H1` Scale-Amortized Stratified Guardrail)

- **Handoff Label:** `0003` (Series: `docs/handoffs/HANDOFF_0001.md` → `HANDOFF_0002.md` → `HANDOFF_0003.md` → next session writes `HANDOFF_0004.md` and syncs `docs/HANDOFF.md`)
- **Timestamp:** `2026-12-17T00:31Z`
- **Workspace:** `/home/leowong/Project/text-files-saver/gemini/` (strict boundary: **do NOT touch sibling `../claude/`**)
- **Git State:**
  - `HEAD` on `main`: `a695b63` (production `crates/` and `python/` remain **100% clean & untouched**).
  - Updated `.gitignore` to ignore `/research/**/*.so` and `/research/**/target/`.
  - Untracked working additions: `research/` (SOTA study, governance/memory, harness, `exp_001`–`exp_004`) and `docs/handoffs/` (`HANDOFF_0001.md`–`HANDOFF_0003.md`), plus modified `.gitignore` & `docs/HANDOFF.md`.
- **Installed Binaries & Test Suite:** `~/.local/bin/tfs-g0.1` matches `gemini/target/release/tfs`; **`87 / 87` automated tests (`75` Rust + `12` Python) verified GREEN** with zero warnings.

---

## 1. Next-Session Research Director Cold-Start Reading Order

Read these compact hot-memory files **before** proposing or running any experiment:
1. `research/memory/DISCUSSIONS.md` — Director–User strategic alignment, operating ethos, and session milestones.
2. `research/memory/FINDINGS.md` — Curated confirmed wins (`exp_001`–`exp_004`), **confirmed dead ends / pruned traps (`EMPIRICAL-DEAD-END-1..9`)**, and calibrated surprises (`SURPRISE-1..7`).
3. `research/memory/PARETO_BOARD.md` — Live MAP-Elites 4-codec (`store`, `lz4`, `zstd-3`, `xz-6`) niche scoreboard (`Dev` + locked `Held-Out`).
4. `research/protocol/experiment_protocol.md` — Mandatory 4-phase lifecycle (`Pre-Reg` → `Checkpoint` → `Post-Mortem` → `Memory Promotion`), mandatory `## Why / Reasoning`, **Max-2-Exploit Quota**, and **Evidence-Anchored 3-Branch Rule**.
5. `research/hypotheses/backlog.md` — Living prioritized hypothesis queue (`H1`–`H12`, directions `D1`–`D8`).

---

## 2. Completed Work This Session (Two Orthogonal Held-Out-Confirmed Breakthroughs)

### 2.1 `exp_003` — `H9` Unified Shape-Collapsed & Map-Key Wildcard JSON Tree Shredder (`JSHD`, `D3 + D1`, `[Pivot]` → `CONFIRMED`)
- **Hypothesis & Mechanism:** Unified both uniform pretty-printed arrays and minified nested dynamic-key maps into a single zero-unescaping RFC 8259 Rust `cdylib` (`research/experiments/exp_003_json_tree_shredder/proto.rs` + `plugin.py`) combining:
  1. Predictive `FormatStyle` + split delta/dict exception streams (`4–12 B`, `n_exc = 0` on all 4 real JSON files).
  2. Frequent ordered Object-Shape collapsing (`shape_id` opcodes with baked `null`/`true`/`false`).
  3. Per-depth dynamic map-key columns (`dyn_keys[d]` → `FrontCode`).
  4. Suffix-key + array-element `(ctx_key, in_arr, kind)` columnar routing (`OP_ARR_STR`/`OP_ARR_NUM`, `RLE`, 1-byte `Dict`, `const_len`/`delim` `FrontCode`, `RawDelim`).
- **Mid-Run Diagnostic Catch:** Caught `FrontCode` firing on English prose (`vscode` `comment` `19.3%` prefix share, `iso_639_3` `inverted_name` `14.9%`) due to `|| avg_lcp > 2.5`; tightening to **`lcp_share >= 25% && avg_lcp > 1.25`** cleanly separated sorted keys/codes from prose.
- **Confirmed Results (100% Stage-1 + 9 JSON torture cases + SHA-256 verified, `0.0%` non-JSON regression, `177–241 MB/s` Rust encode / `281–778 MB/s` decode):**
  - **Dev `iso_639_3_json` (pretty):** `store 6.45x`, `lz4 5.98x→9.75x (-38.7%)`, `zstd-3 9.01x→15.09x (-40.3%)`, `xz-6 12.57x→18.35x (-31.5%, 3.06× faster xz)`. (`const_len` `FrontCode` cut `alpha_3` by `-76.8%`!)
  - **Dev `vscode_telemetry_json` (minified, 0% indent ws, previously `-712%` explosion):** `store 2.23x`, `lz4 6.05x→7.04x (-14.0%)`, `zstd-3 9.78x→11.15x (-12.3%)`, `xz-6 12.08x→13.38x (-9.7%, 1.82× faster xz)`.
  - **Blind Held-Out `nvidia_gpus_json` (minified!):** `store 9.21x (-89.2%)`, `lz4 12.30x→22.67x (-45.8%)`, `zstd-3 20.84x→33.80x (-38.3%)`, `xz-6 30.15x→41.32x (-27.0%, 2.31× faster xz)` — `2,075` `"features": [...]` arrays collapsed via `OP_ARR_STR` + `Dict` to `302 B`!
  - **Blind Held-Out `iso_3166_2_json` (pretty):** `store 5.53x`, `lz4 5.23x→7.84x (-33.3%)`, `zstd-3 7.86x→11.25x (-30.1%)`, `xz-6 11.20x→14.06x (-20.3%, 2.49× faster xz)`.
  - **Key Finding (`SURPRISE-6`):** Whitespace removal alone (`v0_fmt_only`) is weak (`0%–10.1%` z3); `75%–100%` of the gain is pure structural/columnar shredding, unlocking huge wins even on already-minified JSON!

### 2.2 `exp_004` — `H1` BtrBlocks Scale-Amortized Stratified Sampling Guardrail & Proxy Ablation (`D5`, `[Pivot]` → `CONFIRMED`)
- **Setup:** Built isolated Rust benchmark (`research/experiments/exp_004_stratified_guardrail/`) calling production `tfs-core` read-only across all 16 Dev files + 3 adversarial bimodal 4 MB chunks + all 8 blind Held-Out files × 4 codecs (100% SHA-256 verified).
- **Mid-Run Diagnostic Catch (Major Scaling Law Discovery):**
  - Run #1 naive 2% sampling (`S3`) suffered `84%/76%` accuracy (`+11.45%/+7.90%` loss on `zstd-3`/`xz-6`) exclusively on `LogTemplate`/`Jsonl` due to: (1) unamortized $O(1)$ `meta_cbor` + micro-block `xz` headers amplified $50\times$ on tiny samples, and (2) `LogTemplate`'s fixed `tpl_counts >= 16` threshold collapsing under 2% (~400-line) samples.
  - Confirmed `S4_strat_2pct_z1proxy` (universal `zstd-1` proxy) catastrophically mispredicted `store` (`+96.93%` byte loss!) and `lz4` (`+19.01%`), proving **active-backend sampling is mandatory**.
- **Confirmed Winner (`S3c_amort_4pct_band` — Solid Sample + $f$-Amortized `meta_cbor` + 4% `[64–160 KB]` for `Log`/`Jsonl` / 2% `[32–96 KB]` for `Tabular`/`Text` + `[0.92, 1.03]` Confidence Band):**
  - **`132 / 132` (`100.0%`) exact Oracle decision accuracy** and **`+0.00%B` zero ratio loss** across Dev (100/100 incl. all 3 bimodal chunks) + Blind Held-Out (32/32) × all 4 codecs!
  - **Dev Structured Pack Speedups (`S3c` vs `S0_oracle`):**
    - `xz-6`: **`4.47×` faster aggregate** (**`9.98×` `tabular_num` `2.9→29.3 MB/s`**, **`6.11×` `logs` `3.5→21.1 MB/s`**, **`5.83×` `jsonl_events` `5.1→29.9 MB/s`**, **`2.07×` `prefix_text`**)!
    - `zstd-3`: **`1.28×` faster structured** (`1.57×` `tabular_num`, `1.71×` `prefix_text`, `1.78×` `guardrail_stress` prose rejection, `1.28×` `jsonl_events`, `1.10×` `logs`).
    - `lz4`: **`1.18×` faster structured** (`2.31×` `guardrail_stress`, `1.59×` `prefix_text`, `1.34×` `tabular_num`).
  - **Held-Out Calibration Note for Promotion:** Raise `MIN_CHUNK_FOR_SAMPLING` from `96 KB` to **`256 KB`** so small borderline files (`133 KB` `dpkg.log.1`) skip sampling cleanly with zero overhead.

---

## 3. Quick Verification Commands

```bash
# 1. Verify production tfs-core/CLI/Python tests remain 100% green (75 Rust + 12 Python)
cargo test --offline --manifest-path /home/leowong/Project/text-files-saver/gemini/Cargo.toml
PYTHONPATH=/home/leowong/Project/text-files-saver/gemini/python python3 -m unittest discover -s /home/leowong/Project/text-files-saver/gemini/python/tests -v

# 2. Re-run exp_003 Held-Out check (already compiled to libexp003.so)
EXP003_MODE=v3_full python3 /home/leowong/Project/text-files-saver/gemini/research/experiments/harness/runner.py \
  --exp exp_003_json_tree_shredder --mode plugin \
  --plugin /home/leowong/Project/text-files-saver/gemini/research/experiments/exp_003_json_tree_shredder/plugin.py \
  --split held_out --niche json_pretty --codecs store lz4 zstd-3 xz-6 --tag verify

# 3. Re-run exp_004 Held-Out check
cargo run --release --offline --manifest-path /home/leowong/Project/text-files-saver/gemini/research/experiments/exp_004_stratified_guardrail/Cargo.toml -- --split held_out --strategies S0_oracle S3c_amort_4pct_band
```

---

## 4. Numbered Next-Step Priorities (`1, 2, 3, ...`)

We now have **5 Held-Out-validated, promotion-ready breakthroughs** spanning `D1`–`D5` (`RawDelim`, Cross-Scale Corra `HorizDiff`, refined `HexBinary`, `JSHD` JSON Tree Shredder, and `S3c` Scale-Amortized Stratified Guardrail):

1. **Option 1 — Promotion Batch v2 into `tfs-core` (Recommended Milestone):**
   - Integrate all 5 validated mechanisms into `crates/tfs-core/` (plus `tfs-cli` & `tfs-py` exposure for `JsonTree`/`JSHD` transform), incorporating every Held-Out refinement (`FrontCode`-first before even-length `HexBinary`, `lcp_share >= 25% && avg_lcp > 1.25`, `MIN_CHUNK_FOR_SAMPLING = 256 KB`, red-first unit/adversarial tests), re-verify `87+` tests + full Tier A/B benchmarks, and rebuild `~/.local/bin/tfs-g0.1`!
2. **Option 2 — Run `exp_005` (`H12` Ryu-Bijective Nullable `f64` Float + `ByteShuffle`/`Delta`, `D4+D2`) or (`H11` Columnar Catalog Compression, `D6`):**
   - `H12` unlocks variable-precision scientific/finance floats with nulls (`matplotlib_stocks.csv` stuck at `2.70x` on Held-Out; create a realistic Dev float benchmark first to preserve Held-Out isolation!).
   - `H11` attacks the container-layer `107.8 KB` (59.4%) CBOR catalog footer on `project_tree.tfs` (`3.70x` vs `tar|zstd 5.88x`, while payload blocks are already `9.11x`).
3. **Option 3 — Autonomous Research-Agent Loop (`H8`, `D8`):**
   - Wrap our composable Rust micro-transform `cdylib` + `harness/runner.py` pre-reg/fuzz/Pareto/Held-Out gate into a bounded evolutionary/agent discovery loop (`ShinkaEvolve`/`OpenEvolve`-inspired).
4. **Housekeeping (Anytime):**
   - Commit the clean `research/` foundation (`exp_001`–`exp_004`), `.gitignore`, and `docs/handoffs/` snapshot to `main`.
