# Milestone 3 Benchmark — Format-Aware Reversible Transforms (Tier A)

## 1. Single Files (Compression Ratio, Transform Used & Wall-Clock Pack Time)

| Dataset | Raw | zstd -3 | zstd -19 | xz -6 | **tfs strict (zstd-3)** | **tfs strict (xz-6)** | Transform | Verify |
|---|---:|---:|---:|---:|---:|---:|---|---|
| `synth/nginx_access.log` | 11.27 MB | 1.40 MB (8.07x, 34ms) | 930.8 KB (12.40x, 5346ms) | 931.3 KB (12.40x, 3329ms) | **788.4 KB (14.64x, 109ms)** | **651.6 KB (17.72x, 1493ms)** | `log_template` | PASS |
| `synth/app_structured.log` | 6.20 MB | 888.7 KB (7.14x, 19ms) | 603.7 KB (10.51x, 2550ms) | 558.5 KB (11.36x, 1975ms) | **444.3 KB (14.28x, 56ms)** | **373.2 KB (17.00x, 1653ms)** | `log_template` | PASS |
| `synth/saas_analytics.csv` | 7.94 MB | 1.97 MB (4.04x, 37ms) | 1.47 MB (5.41x, 4112ms) | 1.29 MB (6.17x, 3462ms) | **875.6 KB (9.29x, 76ms)** | **823.6 KB (9.87x, 1882ms)** | `tabular` | PASS |
| `synth/market_ohlcv.csv` | 6.73 MB | 2.50 MB (2.70x, 37ms) | 1.81 MB (3.71x, 2627ms) | 1.63 MB (4.14x, 2815ms) | **1.70 MB (3.95x, 81ms)** | **1.39 MB (4.84x, 1943ms)** | `tabular` | PASS |
| `synth/torture_edge_cases.csv` | 259.6 KB | 64.4 KB (4.03x, 4ms) | 51.8 KB (5.01x, 141ms) | 46.5 KB (5.58x, 73ms) | **31.3 KB (8.29x, 10ms)** | **28.5 KB (9.12x, 103ms)** | `tabular` | PASS |
| `synth/otel_events.jsonl` | 4.66 MB | 807.7 KB (5.91x, 16ms) | 591.0 KB (8.07x, 1654ms) | 596.2 KB (8.00x, 1026ms) | **463.4 KB (10.29x, 48ms)** | **435.3 KB (10.96x, 1095ms)** | `jsonl` | PASS |
| `synth/agent_transcripts.jsonl` | 1.95 MB | 60.2 KB (33.26x, 6ms) | 40.0 KB (49.99x, 497ms) | 43.3 KB (46.20x, 122ms) | **27.9 KB (71.69x, 18ms)** | **22.2 KB (90.27x, 262ms)** | `jsonl` | PASS |
| `synth/prose_docs.txt` | 2.86 MB | 681.3 KB (4.30x, 15ms) | 492.4 KB (5.95x, 1016ms) | 492.5 KB (5.95x, 1031ms) | **681.3 KB (4.30x, 25ms)** | **492.9 KB (5.95x, 1183ms)** | `raw` | PASS |
| `synth/random_blob.bin` | 1.00 MB | 1.00 MB (1.00x, 5ms) | 1.00 MB (1.00x, 73ms) | 1.00 MB (1.00x, 162ms) | **1.00 MB (1.00x, 11ms)** | **1.00 MB (1.00x, 163ms)** | `raw` | PASS |
| `real/csv/ieee_oui.csv` | 2.88 MB | 845.4 KB (3.49x, 18ms) | 682.2 KB (4.32x, 830ms) | 660.0 KB (4.47x, 699ms) | **844.1 KB (3.49x, 36ms)** | **660.4 KB (4.46x, 1397ms)** | `raw` | PASS |
| `real/csv/matplotlib_stocks.csv` | 66.3 KB | 25.2 KB (2.63x, 3ms) | 23.7 KB (2.80x, 22ms) | 23.5 KB (2.82x, 16ms) | **24.7 KB (2.68x, 8ms)** | **22.7 KB (2.93x, 46ms)** | `tabular` | PASS |
| `real/logs/dpkg.log` | 286.3 KB | 22.9 KB (12.51x, 3ms) | 16.7 KB (17.18x, 109ms) | 17.7 KB (16.17x, 40ms) | **18.4 KB (15.53x, 11ms)** | **13.4 KB (21.29x, 76ms)** | `log_template` | PASS |
| `real/logs/Xorg.0.log` | 59.4 KB | 10.6 KB (5.58x, 2ms) | 9.3 KB (6.40x, 23ms) | 8.7 KB (6.80x, 16ms) | **11.0 KB (5.38x, 6ms)** | **9.1 KB (6.51x, 24ms)** | `raw` | PASS |
| `real/json/vscode_telemetry_core.json` | 1.04 MB | 108.2 KB (9.81x, 6ms) | 85.9 KB (12.36x, 262ms) | 87.4 KB (12.14x, 115ms) | **108.4 KB (9.78x, 9ms)** | **87.8 KB (12.08x, 155ms)** | `raw` | PASS |
| `real/json/iso_639-3.json` | 854.3 KB | 94.7 KB (9.02x, 5ms) | 69.7 KB (12.25x, 260ms) | 67.6 KB (12.65x, 97ms) | **94.8 KB (9.01x, 7ms)** | **68.0 KB (12.57x, 121ms)** | `raw` | PASS |
| `real/text/american_english_wordlist.txt` | 962.0 KB | 294.7 KB (3.26x, 9ms) | 218.0 KB (4.41x, 137ms) | 200.5 KB (4.80x, 152ms) | **166.1 KB (5.79x, 19ms)** | **148.0 KB (6.50x, 291ms)** | `front_code` | PASS |

## 2. Opt-In `--semantic` Mode Comparison (zstd -3)

| Dataset | Raw | zstd -3 | tfs strict (zstd-3) | **tfs --semantic (zstd-3)** |
|---|---:|---:|---:|---:|
| `synth/saas_analytics.csv` | 7.94 MB | 1.97 MB (4.04x) | 875.6 KB (9.29x) | **875.6 KB (9.29x)** |
| `synth/market_ohlcv.csv` | 6.73 MB | 2.50 MB (2.70x) | 1.70 MB (3.95x) | **1.70 MB (3.95x)** |
| `synth/torture_edge_cases.csv` | 259.6 KB | 64.4 KB (4.03x) | 31.3 KB (8.29x) | **31.5 KB (8.24x)** |
| `real/csv/matplotlib_stocks.csv` | 66.3 KB | 25.2 KB (2.63x) | 24.7 KB (2.68x) | **24.8 KB (2.68x)** |
| `synth/otel_events.jsonl` | 4.66 MB | 807.7 KB (5.91x) | 463.4 KB (10.29x) | **464.0 KB (10.28x)** |
| `synth/agent_transcripts.jsonl` | 1.95 MB | 60.2 KB (33.26x) | 27.9 KB (71.69x) | **28.0 KB (71.59x)** |

## 3. Nested Small-File Trees — Fair Size & Wall-Clock Pack/Query Comparison

| Dataset | Files | Raw | Per-file zstd -3 | `tar \| zstd -3` | `tar \| xz -6` | **tfs (zstd-3)** | **tfs (lz4)** | **tfs (xz-6)** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `synth/project_tree/` | 2,500 | 656.6 KB | 354.5 KB (1.85x, 233ms) | 111.7 KB (5.88x, 174ms) | 70.8 KB (9.27x, 328ms) | **177.4 KB (3.70x, 159ms)** | 228.5 KB (2.87x, 152ms) | 148.3 KB (4.43x, 278ms) |
| `real/tree_vscode_ext/` | 441 | 8.09 MB | 1.27 MB (6.38x, 54ms) | 1.05 MB (7.70x, 53ms) | 761.3 KB (10.88x, 1215ms) | **1.05 MB (7.71x, 124ms)** | 1.78 MB (4.55x, 57ms) | 829.4 KB (9.99x, 652ms) |
| `real/tree_cargo_manifests/` | 254 | 1.06 MB | 445.2 KB (2.45x, 28ms) | 89.5 KB (12.18x, 19ms) | 72.6 KB (15.02x, 134ms) | **93.6 KB (11.65x, 21ms)** | 136.4 KB (8.00x, 18ms) | 83.0 KB (13.13x, 59ms) |

## 4. Direct Inspection & Search Latency (`tar --zstd` vs `tfs`)

| Bundle | `tar --zstd -tf` | **`tfs ls`** | `tar --zstd -xOf \| grep` | **`tfs grep -F`** |
|---|---:|---:|---:|---:|
| `synth/project_tree/` | 10.6 ms | **9.1 ms** | 9.4 ms | **10.2 ms** |
| `real/tree_vscode_ext/` | 12.4 ms | **3.1 ms** | 12.8 ms | **16.1 ms** |
| `real/tree_cargo_manifests/` | 5.3 ms | **2.3 ms** | 6.0 ms | **6.2 ms** |
