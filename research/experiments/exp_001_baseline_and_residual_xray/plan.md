# exp_001 — Baseline Multi-Codec Pareto Anchor & Residual Byte-Budget X-Ray

- **exp_id:** `exp_001_baseline_and_residual_xray`
- **direction:** `D1-D8` (Cross-cutting diagnostic anchor)
- **hypothesis_id:** `diagnostic_anchor`
- **mode:** `Diagnostic`
- **split:** `all` for `tfs` v1 baseline anchor (locks Held-Out baseline untouched); `dev` ONLY for Residual Byte-Budget X-Ray (`xray.py`)
- **date:** `2026-12-16`

## Problem Statement
Before prototyping novel preprocessing algorithms in Phase 2, we lack (1) a standardized 4-codec (`store`, `lz4`, `zstd-3`, `xz-6`) single-core Pareto baseline across all 8 corpus niches (`Dev` and `Held-Out`), and (2) an empirical byte-level decomposition showing *where remaining compressed bytes actually live* in our current weak spots (`market_ohlcv.csv`, `ieee_oui.csv`, `Xorg.0.log`, pretty-printed JSON, and small-file swarms). Without a residual X-ray, algorithm selection risks optimizing minor byte contributors instead of the dominant bottlenecks.

## Hypothesis
1. **Multi-codec asymmetry:** Current `tfs-auto` delivers its largest relative compression-ratio multiplier over `tfs-raw` on weak/fast codecs (`store`, `lz4`) and smaller multipliers on `xz-6`, while paying a significant single-core pack-speed tax (~1.5x–2.5x vs `tfs-raw` on `zstd-3`) due to full-chunk double-compression guardrail checks.
2. **Dominant residual bottlenecks (Dev X-Ray):**
   - In `market_ohlcv.csv`, Corra-style horizontal diffs (`high-open`, `low-open`, `close-open`) will cut those columns by ≥25% vs vertical delta under `zstd-3`.
   - In `ieee_oui.csv`, composite-string decomposition (hex MAC binary/delta + tail-token address splitting) will beat raw column `zstd-3` by ≥15% overall.
   - In `Xorg.0.log`, parser-free Denum numeric isolation will beat raw `zstd-3` by ≥10% (whereas current `log_template` falls back to `raw`).
   - In pretty-printed JSON (`vscode_telemetry_core.json`, `iso_639-3.json`), path-shredding + skeleton separation will beat raw `zstd-3` by ≥15% on homogeneous `iso_639-3.json` and ≥5% on `vscode_telemetry_core.json`.
   - In `project_tree/` (2,500 tiny files), SimHash content-similarity ordering + solid blocking will reveal whether the `3.70x` vs `5.88x` (`tar|zstd`) gap is driven primarily by file ordering, block boundaries, or per-entry archive catalog overhead.

## Quantitative Expectations
- `tfs-auto` vs `tfs-raw` (`zstd-3`, Dev): `tabular_num` ~1.7x–2.0x smaller; `logs` ~1.6x–1.9x smaller; `jsonl_events` ~1.8x–2.0x smaller; `tabular_composite` & `json_pretty` & `guardrail_stress` ~1.00x (`raw` fallback).
- `tfs-auto` pack throughput (`zstd-3`, 1 thread): 1.5x–2.5x slower than `tfs-raw`.
- X-Ray probes (`zstd-3` savings vs raw): Corra OHLC cols ≥25%; Denum on `Xorg.0.log` ≥10%; JSON path-shredding on `iso_639-3.json` ≥15%; SimHash ordering on `project_tree/` ≥15% over `(ext, size)` ordering.

## Kill Criteria
This is a diagnostic anchor experiment (cannot "fail" conceptually); however, any individual hypothesis probe in `xray.py` showing **<3% residual byte reduction** (before even paying exact surface-form sidecar costs) will be flagged immediately as **LOW-CEILING / DEPRIORITIZE** in `FINDINGS.md` so we do not waste Phase 2 engineering time building transforms with insufficient theoretical headroom.
