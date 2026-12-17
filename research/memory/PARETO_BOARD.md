# Live Multi-Codec Pareto Board (MAP-Elites Niche Tracker)

> Tracks best-known **strict byte-exact** aggregate ratio (total archive bytes incl. metadata) and single-core (`-j 1`) `pack/unpack` MB/s across every dataset niche × codec (`store`, `lz4`, `zstd-3`, `xz-6`), separated by **Dev** vs **Held-Out** splits.
> **Latest update:** **Promotion Batch v2 (`tfs-g0.2`, `2026-12-17`)** — All 7 research breakthroughs (`exp_002`–`exp_007`) promoted into production `crates/` (`tfs-core`, `tfs-cli`, `tfs-py`) plus production solid-block `JSHD` coalescing (`tree_vscode_ext` **`8.51x`** full SHA-256 / **`8.62x`** `--integrity block`) and exact-cost `Dict` gating (`logs` Held-Out **`11.21x`**). **Bold** marks production v2 leaders beating v1 `tfs-auto`.

---

## Dev Split — Baseline (`tfs-auto` v1 → **Production v2 `tfs-g0.2`**) Per Niche × Codec

| Niche | Dev Datasets | `store` (v1 → **v2**) | `lz4` (v1 → **v2**) | `zstd-3` (v1 → **v2**, pack/unpack MB/s) | `xz-6` (v1 → **v2**) | Dominant Residual Bottleneck |
|---|---|---|---|---|---|---|
| `tabular_num` | `saas_analytics`, `market_ohlcv`, `torture_edge` | `4.25x` → **`5.32x`** | `4.96x` → **`6.48x`** | `5.77x` → **`7.72x`** (`76 / 216 MB/s`) | `6.72x` → **`8.23x`** (`23 MB/s`) | `saas` `9.29x`, `ohlcv` `6.43x`, `torture` `8.35x` (beats `exp_002`); remaining: short variable decimals |
| `tabular_composite` | `ieee_oui`, `ieee_iab` | `1.08x` → **`1.13x`** | `1.98x` → **`2.16x`** | `3.35x` → **`3.64x`** (`59 / 208 MB/s`) | `4.22x` → **`4.48x`** | `ieee_oui` `3.80x`, `ieee_iab` `2.74x`; remaining bytes are high-cardinality org/address prose |
| `logs` | `nginx_access`, `app_structured`, `dpkg`, `Xorg.0` | `6.13x` → **`6.13x`** | `9.84x` → **`9.84x`** | `14.45x` → **`14.45x`** (`83 / 384 MB/s`) | `17.41x` → **`17.42x`** (`17 MB/s`) | Exact-cost `Dict` gating preserved `nginx` `14.65x` + `S3c` crushed `xz-6` tax; `Xorg.0` still `raw` (`5.49x`) |
| `jsonl_events` | `otel_events`, `agent_transcripts` | `3.21x` → **`3.73x`** | `8.40x` → **`12.72x`** | `13.78x` → **`14.95x`** (`99 / 366 MB/s`) | `14.80x` → **`15.60x`** (`26 MB/s`) | `otel` `11.18x`, `agent_transcripts` `76.70x`; remaining: `otel` random hex entropy floor |
| `json_pretty` | `vscode_telemetry_core`, `iso_639-3` | `1.00x` → **`3.15x`** | `6.02x` → **`8.05x`** | `9.42x` → **`12.65x`** (`58 / 151 MB/s`) | `12.29x` → **`15.26x`** (`12 MB/s`) | `iso_639-3` `15.14x`, `vscode` `11.17x` (beats `exp_003`!); remaining: `vscode` `comment` prose (`68.5%`) |
| `prefix_text` | `american_english_wordlist` | `2.20x` → **`2.20x`** | `3.51x` → **`3.51x`** | `5.79x` → **`5.80x`** (`53 / 101 MB/s`) | `6.50x` → **`6.51x`** | Strong ratio + `TFSC` footer savings + fast `S3c` guardrail |
| `guardrail_stress` | `prose_docs`, `random_blob` | `1.00x` → **`1.00x`** | `1.81x` → **`1.81x`** | `2.32x` → **`2.32x`** (`145 / 294 MB/s`) | `2.61x` → **`2.61x`** | Clean `0.00%` regression + fast prose/random rejection |
| `small_file_swarm` | `project_tree/`, `tree_vscode_ext/` | `1.03x` → **`1.31x`** | `4.36x` → **`4.88x`** (`5.12x` blk) | `7.14x` → **`7.95x`** (`8.62x` `vscode` blk; **`8.32x`** `proj` blk) | `9.14x` → **`9.87x`** (`10.76x` `vscode` blk; **`13.17x`** `proj` blk) | Solid-block `JSHD` coalescing pushed `tree_vscode_ext` to **`8.51x`** full SHA-256 (`8.62x` `--integrity block`, beating `tar\|zstd 7.76x` by `+9.7%`!); `project_tree` `4.32x` file / **`8.32x`** block |

---

## Held-Out Split — Verified Production v2 (`tfs-g0.2`) Frontier (Never Tuned Against)

| Niche | Held-Out Datasets | `store` (v1 → **v2**) | `lz4` (v1 → **v2**) | `zstd-3` (v1 → **v2**) | `xz-6` (v1 → **v2**) |
|---|---|---|---|---|---|
| `tabular_num` | `matplotlib_stocks.csv` | `1.04x` → **`3.88x`** | `1.59x` → **`5.86x`** | `2.68x` → **`6.24x`** | `2.93x` → **`6.46x`** |
| `tabular_composite` | `ieee_mam.csv`, `ieee_oui36.csv` | `1.09x` → **`1.12x`** | `1.59x` → **`1.64x`** | `2.62x` → **`2.74x`** | `3.06x` → **`3.20x`** |
| `logs` | `dpkg.log.1`, `apt_history.log` | `2.31x` → **`2.33x`** | `7.91x` → **`7.96x`** | `11.06x` → **`11.21x`** | `13.55x` → **`13.93x`** |
| `json_pretty` | `nvidia_supported_gpus.json`, `iso_3166-2.json` | `1.00x` → **`6.70x`** | `6.95x` → **`10.98x`** | `10.75x` → **`15.91x`** (`nvidia` **`34.41x`**) | `15.36x` → **`19.83x`** |
| `prefix_text` | `mime.types.txt` | `0.99x` → **`1.00x`** | `2.32x` → **`2.33x`** | `3.43x` → **`3.47x`** | `4.08x` → **`4.13x`** |
| `small_file_swarm` | `tree_cargo_manifests/` | `2.22x` → **`2.24x`** (`2.26x` blk) | `8.00x` → **`8.22x`** (**`8.51x`** blk) | `11.65x` → **`12.13x`** (**`12.79x`** blk) | `13.13x` → **`13.75x`** (**`14.59x`** blk) |
