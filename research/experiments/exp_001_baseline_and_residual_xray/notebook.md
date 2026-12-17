# Lab Notebook — `exp_001_baseline_and_residual_xray`

## [2026-12-16T23:12Z] Pre-Registration Locked
- Pre-registered `plan.md` before executing any baseline or X-ray run.
- Proceeding to: (1) verify pre-reg gate blocks an unregistered dummy exp, (2) run `tfs-raw` and `tfs-auto` across `store`, `lz4`, `zstd-3`, `xz-6` (`--jobs 1`) on `dev` and `held_out` to anchor `PARETO_BOARD.md`, and (3) run `xray.py` strictly on `dev` datasets.

## [2026-12-16T23:14Z] Mid-Run Checkpoint (X-Ray Anomaly Check)
- `xray_dev.json` revealed a striking anomaly on `project_tree/` (2,500 files): all 5 file orderings (`path`, `ext_size`, `simhash_*`) compressed to **74.9–77.2 KB (~8.9x)** in raw `zstd -3`, yet `tfs` produced **181.7 KB (3.70x)**.
- Before closing `exp_001`, ran a targeted archive-anatomy inspection of `project_tree.tfs` trailer offsets (`f_off`, `f_clen`).
- **Root cause found:** Data blocks are only **73,794 B (9.11x — already beating `tar|zstd` 111.7 KB!)** while the compressed EOF CBOR catalog footer alone is **107,821 B (59.4% of the archive)**—driven by 2,347 incompressible 32-byte SHA-256 hashes (~75.1 KB) plus ~32.7 KB of repeated CBOR map keys and unsorted path metadata.

## [2026-12-16T23:16Z] Post-Mortem

### 1. Verdict
`DIAGNOSTIC_COMPLETE` — All 27 datasets × 4 codecs × 2 modes (`216` pack/unpack/SHA-256 runs) passed 100% byte-exact verification and were auto-logged to `runs.jsonl`; Dev X-Ray (`xray_dev.json`) sharply separated high-payoff mechanisms from low-ceiling/broken assumptions.

### 2. Prediction vs. Reality (Surprise Delta)
| Probe | Pre-Registered Prediction | Measured Reality (`zstd-3`) | Surprise Delta |
|---|---|---|---|
| **Corra horizontal diffs (`market_ohlcv.csv`)** | ≥25%–45% per-column reduction | **-59.2% per column** (`272.8 KB → 111.2 KB` × 3 cols = **~483 KB saved**, ~27% off total archive!), *before* even testing cross-scale `vwap - close*100` (`381 KB`) | **Huge positive surprise (+2× prediction)** |
| **Swarm ordering (`project_tree/`)** | SimHash ordering beats `(ext, size)` by ≥15%–35% and explains `3.70x` vs `5.88x` | SimHash **-0.9% to -2.4% worse** than path/ext ordering; payload is ALREADY **73.8 KB (9.11x)**; **107.8 KB (59.4%) is EOF catalog footer**! | **Massive paradigm-shifting negative surprise** |
| **Composite CSV (`ieee_oui.csv`)** | Hex + tail-token split beats raw ≥15% | Column split alone **-7.3%** (`865.7 → 802.2 KB`); Hex binary+delta on `Assignment` **-21.6%** (`111.2 → 87.2 KB`, combined ~10.1%); tail-token split on Name/Address **HURT (-46 KB)** | **Mixed: Hex & columnar win; naive token-splitting KILLED** |
| **Denum & 4-lane lexer on logs** | Denum ≥10% across logs incl. `Xorg.0.log` | `app_structured.log` **+24.4%**; `Xorg.0.log` only **+2.4%**; `dpkg.log` **-37.4%** & `nginx_access.log` **-26.0%**; 4-lane lexer **-28.8% to -110.6%** on 3/4 logs | **Major negative surprise: global length-pooling destroys positional correlation** |
| **Pretty JSON (`iso_639-3.json`, `vscode_telemetry_core.json`)** | `iso_639-3` ≥15%, `vscode_telemetry` ≥5% | `iso_639-3.json` **+25.5%** (8 paths, 40% whitespace); `vscode_telemetry_core.json` **-712.2% separate / -2.7% coalesced** (23,929 dynamic-key paths with `count=1`!) | **Split discovery: uniform arrays win big; dynamic-key maps need wildcard/suffix shredding** |
| **Hex IDs in `otel_events.jsonl`** | *(Not predicted upfront)* | `trace_id` (`181 KB`) + `span_id` (`95 KB`) = **275 KB (45% of compressed file!)** are raw ASCII hex | **Unpredicted goldmine!** |
| **`tfs-auto` pack speed tax (`zstd-3`, 1T)** | 1.5x–2.5x slower than `tfs-raw` | Confirmed: `logs` `198 → 79 MB/s` (2.5x), `tabular_num` `123 → 59 MB/s` (2.1x), `jsonl_events` `181 → 106 MB/s` (1.7x) | **Calibrated match** |

### 3. Root-Cause Explanations
- **Why Corra crushed `market_ohlcv.csv`:** Vertical deltas across rows mix 10 interleaved tickers (`AAPL`, `NVDA`, ...) and price jumps, whereas intra-row `open - high`, `low - close`, `high - close` always stay tiny (~0.1%–2% spread) regardless of row order!
- **Why global length-pooled Denum failed on `nginx_access.log` and `dpkg.log`:** Pooling every 2-digit number (day, hour, minute, second, IP octet, HTTP code) into one stream destroys monotonic/correlated trends (making delta coding *worse* than raw: `1,155 KB` vs `960 KB`!) while paying `280 KB` in per-number length metadata.
- **Why `vscode_telemetry_core.json` exploded under full-path shredding:** It is a nested map keyed by unique telemetry event names (`events.<event>.<prop>.comment`). Full root-to-leaf paths yield 23,929 single-entry streams—whereas wildcarding map keys by leaf key suffix (`*.comment`, `*.classification`, `*.purpose`) collapses 23,929 paths into ~10 columns!
- **Why `project_tree.tfs` trailed `tar | zstd`:** 75 KB of per-file 32-byte SHA-256 digests (irreducible random entropy) + 33 KB of row-oriented CBOR map keys/paths inside the EOF footer dwarfed the 73.8 KB data payload.

### 4. Mandatory Evidence-Anchored 3-Branch Follow-Ups
- **Branch 1 — `[Exploit]` (Cross-Scale Corra + Reversible Hex/UUID Column Encoder, `H2` + `H10`):** Immediately prototype and evaluate (a) cross-scale Corra horizontal diffs (`open/high/low/close/vwap`) in `Tabular`, and (b) a reversible Hex/UUID binary column encoder (`2:1` raw shrink + case-flag sidecar + optional delta) targeting `otel_events.jsonl` (`trace_id`/`span_id`: 275 KB!) and `ieee_oui.csv` (`Assignment`: 111 KB).
- **Branch 2 — `[Pivot]` (Map-Key Wildcard JSON Shredding + Context-Keyed Numeric Isolation, `H9` + refined `H3`):** Abandon naive full-path JSON shredding on dynamic maps and naive length-pooled Denum on logs; pivot to (a) **suffix-key / map-wildcard JSON shredding** for pretty JSON maps (`vscode_telemetry_core.json`) + uniform array shredding (`iso_639-3.json`), and (b) **left-context-keyed** (preceding delimiter/keyword) numeric bucketing + leading-timestamp extraction on heterogeneous logs (`Xorg.0.log`).
- **Branch 3 — `[Wildcard]` (Columnar Catalog Metadata Compression + 1% Stratified Guardrail, `H11` + `H1`):** Attack two non-transform bottlenecks exposed by `exp_001`: (a) apply our own columnar preprocessing (front-coded paths, delta offsets, integer enum tags, optional compact 64-bit/128-bit or block-Merkle integrity mode for tiny-file swarms) to the `.tfs` EOF catalog itself (directly targeting the 108 KB footer on `project_tree/`), and (b) replace full-chunk double-compression guardrails with **BtrBlocks 1% contiguous-run trial sampling** to recover the 2.0–2.5× single-core pack-speed tax.
