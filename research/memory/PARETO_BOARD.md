# Live Multi-Codec Pareto Board (MAP-Elites Niche Tracker)

> Tracks best-known **strict byte-exact** aggregate ratio (total archive bytes incl. metadata) and single-core (`-j 1`) `pack/unpack` MB/s across every dataset niche × codec (`store`, `lz4`, `zstd-3`, `xz-6`), separated by **Dev** vs **Held-Out** splits.
> **Latest update:** `exp_004_stratified_guardrail` (`2026-12-17`, scale-amortized stratified sampling guardrail on production `tfs-core` + `exp_003` `JSHD` + `exp_002` Corra/`HexBinary`/`RawDelim`; **bold** marks new Pareto leaders beating `tfs-auto` v1).

---

## Dev Split — Baseline (`tfs-raw` → `tfs-auto`) & Best Known Per Niche × Codec

| Niche | Dev Datasets | `store` (Best) | `lz4` (Best) | `zstd-3` (Best, pack MB/s) | `xz-6` (Best) | Dominant Residual Bottleneck |
|---|---|---|---|---|---|---|
| `tabular_num` | `saas_analytics`, `market_ohlcv`, `torture_edge` | `4.25x` → **`5.26x`** (`exp_002`) | `4.96x` → **`6.44x`** (`exp_002`, `1.34×` spd `exp_004`) | `5.77x` → **`7.67x`** (`191 MB/s` `exp_004` `1.57×`, `exp_002`) | `6.72x` → **`8.23x`** (`exp_002`, **`9.98×` `xz` spd `exp_004`**) | `market_ohlcv` `6.44x` + `10×` faster `xz`! Remaining: Held-Out nullable floats (`H12`) |
| `tabular_composite` | `ieee_oui`, `ieee_iab` | `1.08x` → **`1.13x`** (`exp_002`) | `1.98x` → **`2.16x`** (`exp_002`) | `3.35x` → **`3.61x`** (`150 MB/s`, `exp_002`) | `4.22x` → **`4.50x`** (`exp_002`) | `RawDelim` + `HexBinary` broke raw fallback; remaining bytes are high-cardinality org/address prose |
| `logs` | `nginx_access`, `app_structured`, `dpkg`, `Xorg.0` | `6.13x` (`exp_001`) | `9.84x` (`exp_001`, `1.07×` spd `exp_004`) | `14.45x` (**`165 MB/s` `exp_004`**, `exp_001`) | `17.41x` (**`6.11×` `xz` spd `exp_004`**, `exp_001`) | `xz` guardrail tax crushed (`3.5→21.1 MB/s`); remaining: `Xorg.0` still `raw` (`5.38x`) |
| `jsonl_events` | `otel_events`, `agent_transcripts` | `3.21x` → **`3.73x`** (`exp_002`) | `8.40x` → **`12.69x`** (`exp_002`, `1.22×` spd `exp_004`) | `13.78x` → **`14.91x`** (**`313 MB/s` `exp_004`**, `exp_002`) | `14.80x` → **`15.66x`** (`exp_002`, **`5.83×` `xz` spd `exp_004`**) | `HexBinary` + `RawDelim` + `5.8×` faster `xz`; remaining: `otel` random hex entropy floor |
| `json_pretty` | `vscode_telemetry_core`, `iso_639-3` | `1.00x` → **`3.14x`** (`exp_003`) | `6.02x` → **`8.03x`** (`exp_003`) | `9.42x` → **`12.62x`** (`92 MB/s`, `exp_003`) | `12.29x` → **`15.22x`** (`exp_003`, `2.2×` faster `xz`) | `iso_639-3` `15.09x`, `vscode` `11.15x`! Remaining: `vscode` `comment` prose (`68.5%` of file) |
| `prefix_text` | `american_english_wordlist` | `2.20x` (`exp_001`) | `3.51x` (`exp_001`, **`1.59×` spd `exp_004`**) | `5.79x` (**`236 MB/s` `1.71×` `exp_004`**, `exp_001`) | `6.50x` (**`2.07×` `xz` spd `exp_004`**, `exp_001`) | Strong ratio + guardrail speed tax eliminated |
| `guardrail_stress` | `prose_docs`, `random_blob` | `1.00x` (`exp_001`) | `1.81x` (**`2.31×` spd `exp_004`**) | `2.32x` (**`679 MB/s` `1.78×` `exp_004`**) | `2.61x` (`exp_001`) | Clean `0.00%` regression + fast prose rejection |
| `small_file_swarm` | `project_tree/`, `tree_vscode_ext/` | `1.03x` (`exp_001`) | `4.36x` (`exp_001`) | `7.14x` (`32 MB/s`, `exp_001`) | `9.14x` (`exp_001`) | `project_tree` payload is `9.11x`, EOF catalog footer is `107.8 KB` (59.4%!) → **`H11`** |

---

## Held-Out Split — Verified Baseline & Confirmed Prototype Frontier (Never Tuned Against)

| Niche | Held-Out Datasets | `store` (Base → Best) | `lz4` (Base → Best) | `zstd-3` (Base → Best) | `xz-6` (Base → Best) |
|---|---|---|---|---|---|
| `tabular_num` | `matplotlib_stocks.csv` | `1.04x → 1.04x` | `1.59x → 1.61x` (`exp_002`) | `2.68x → 2.70x` (`exp_002`) | `2.93x → 2.97x` (`exp_002`) |
| `tabular_composite` | `ieee_mam.csv`, `ieee_oui36.csv` | `1.09x →` **`1.15x`** (`exp_002`) | `1.59x →` **`1.66x`** (`exp_002`) | `2.62x →` **`2.71x`** (`exp_002 +rawdelim`) | `3.06x →` **`3.24x`** (`exp_002 +rawdelim`) |
| `logs` | `dpkg.log.1`, `apt_history.log` | `2.31x` | `7.91x` | `11.06x` | `13.55x` |
| `json_pretty` | `nvidia_supported_gpus.json`, `iso_3166-2.json` | `1.00x →` **`6.68x`** (`exp_003`) | `6.95x →` **`10.93x`** (`exp_003`) | `10.75x →` **`15.79x`** (`exp_003`) | `15.36x →` **`19.65x`** (`exp_003`, `2.5×` faster `xz`) |
| `prefix_text` | `mime.types.txt` | `0.99x` | `2.32x` | `3.43x` | `4.08x` |
| `small_file_swarm` | `tree_cargo_manifests/` | `2.22x` | `8.00x` | `11.65x` | `13.13x` |
