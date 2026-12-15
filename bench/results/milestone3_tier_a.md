# Milestone 3 Benchmark — Format-Aware Reversible Transforms (Tier A)

## 1. Single Files (Compression Ratio, Transform Used & Wall-Clock Pack Time)

| Dataset | Raw | zstd -3 | zstd -19 | xz -6 | **tfs strict (zstd-3)** | **tfs strict (xz-6)** | Transform | Verify |
|---|---:|---:|---:|---:|---:|---:|---|---|
| `synth/nginx_access.log` | 11.27 MB | 1.40 MB (8.07x, 27ms) | 930.8 KB (12.40x, 5196ms) | 931.3 KB (12.40x, 3276ms) | **788.4 KB (14.64x, 70ms)** | **651.6 KB (17.72x, 1454ms)** | `log_template` | PASS |
| `synth/app_structured.log` | 6.20 MB | 888.7 KB (7.14x, 20ms) | 603.7 KB (10.51x, 2509ms) | 558.5 KB (11.36x, 1952ms) | **444.4 KB (14.28x, 54ms)** | **373.2 KB (17.00x, 1617ms)** | `log_template` | PASS |
| `synth/saas_analytics.csv` | 7.94 MB | 1.97 MB (4.04x, 46ms) | 1.47 MB (5.41x, 5229ms) | 1.29 MB (6.17x, 3574ms) | **987.0 KB (8.24x, 68ms)** | **854.6 KB (9.52x, 2090ms)** | `tabular` | PASS |
| `synth/market_ohlcv.csv` | 6.73 MB | 2.50 MB (2.70x, 37ms) | 1.81 MB (3.71x, 2606ms) | 1.63 MB (4.14x, 2845ms) | **1.83 MB (3.69x, 82ms)** | **1.30 MB (5.18x, 2431ms)** | `tabular` | PASS |
| `synth/torture_edge_cases.csv` | 259.6 KB | 64.4 KB (4.03x, 5ms) | 51.8 KB (5.01x, 137ms) | 46.5 KB (5.58x, 71ms) | **44.2 KB (5.88x, 10ms)** | **31.1 KB (8.33x, 104ms)** | `tabular` | PASS |
| `synth/otel_events.jsonl` | 4.66 MB | 807.7 KB (5.91x, 16ms) | 591.0 KB (8.07x, 1615ms) | 596.2 KB (8.00x, 1002ms) | **463.4 KB (10.29x, 41ms)** | **435.3 KB (10.96x, 1128ms)** | `jsonl` | PASS |
| `synth/agent_transcripts.jsonl` | 1.95 MB | 60.2 KB (33.26x, 5ms) | 40.0 KB (49.99x, 494ms) | 43.3 KB (46.20x, 113ms) | **27.9 KB (71.70x, 13ms)** | **22.2 KB (90.28x, 259ms)** | `jsonl` | PASS |
| `synth/prose_docs.txt` | 2.86 MB | 681.3 KB (4.30x, 11ms) | 492.4 KB (5.95x, 1023ms) | 492.5 KB (5.95x, 1029ms) | **681.3 KB (4.30x, 29ms)** | **492.9 KB (5.95x, 1159ms)** | `raw` | PASS |
| `synth/random_blob.bin` | 1.00 MB | 1.00 MB (1.00x, 5ms) | 1.00 MB (1.00x, 68ms) | 1.00 MB (1.00x, 162ms) | **1.00 MB (1.00x, 7ms)** | **1.00 MB (1.00x, 149ms)** | `raw` | PASS |
| `real/csv/ieee_oui.csv` | 2.88 MB | 845.4 KB (3.49x, 18ms) | 682.2 KB (4.32x, 895ms) | 660.0 KB (4.47x, 689ms) | **844.1 KB (3.49x, 34ms)** | **660.4 KB (4.46x, 1368ms)** | `raw` | PASS |
| `real/csv/matplotlib_stocks.csv` | 66.3 KB | 25.2 KB (2.63x, 3ms) | 23.7 KB (2.80x, 17ms) | 23.5 KB (2.82x, 15ms) | **24.8 KB (2.68x, 7ms)** | **22.6 KB (2.93x, 28ms)** | `tabular` | PASS |
| `real/logs/dpkg.log` | 286.3 KB | 22.9 KB (12.51x, 3ms) | 16.7 KB (17.18x, 100ms) | 17.7 KB (16.17x, 39ms) | **18.4 KB (15.53x, 11ms)** | **13.4 KB (21.29x, 74ms)** | `log_template` | PASS |
| `real/logs/Xorg.0.log` | 59.4 KB | 10.6 KB (5.58x, 3ms) | 9.3 KB (6.40x, 21ms) | 8.7 KB (6.80x, 14ms) | **11.0 KB (5.38x, 6ms)** | **9.1 KB (6.51x, 18ms)** | `raw` | PASS |
| `real/json/vscode_telemetry_core.json` | 1.04 MB | 108.2 KB (9.81x, 5ms) | 85.9 KB (12.36x, 259ms) | 87.4 KB (12.14x, 115ms) | **108.4 KB (9.78x, 10ms)** | **87.8 KB (12.08x, 149ms)** | `raw` | PASS |
| `real/json/iso_639-3.json` | 854.3 KB | 94.7 KB (9.02x, 6ms) | 69.7 KB (12.25x, 234ms) | 67.6 KB (12.65x, 102ms) | **94.8 KB (9.01x, 9ms)** | **68.0 KB (12.57x, 117ms)** | `raw` | PASS |
| `real/text/american_english_wordlist.txt` | 962.0 KB | 294.7 KB (3.26x, 8ms) | 218.0 KB (4.41x, 138ms) | 200.5 KB (4.80x, 149ms) | **166.1 KB (5.79x, 16ms)** | **148.0 KB (6.50x, 278ms)** | `front_code` | PASS |

## 2. Opt-In `--semantic` Mode Comparison (zstd -3)

| Dataset | Raw | zstd -3 | tfs strict (zstd-3) | **tfs --semantic (zstd-3)** |
|---|---:|---:|---:|---:|
| `synth/saas_analytics.csv` | 7.94 MB | 1.97 MB (4.04x) | 987.0 KB (8.24x) | **1.00 MB (7.93x)** |
| `synth/market_ohlcv.csv` | 6.73 MB | 2.50 MB (2.70x) | 1.83 MB (3.69x) | **1.94 MB (3.47x)** |
| `synth/torture_edge_cases.csv` | 259.6 KB | 64.4 KB (4.03x) | 44.2 KB (5.88x) | **43.7 KB (5.94x)** |
| `real/csv/matplotlib_stocks.csv` | 66.3 KB | 25.2 KB (2.63x) | 24.8 KB (2.68x) | **24.8 KB (2.68x)** |
| `synth/otel_events.jsonl` | 4.66 MB | 807.7 KB (5.91x) | 463.4 KB (10.29x) | **464.0 KB (10.28x)** |
| `synth/agent_transcripts.jsonl` | 1.95 MB | 60.2 KB (33.26x) | 27.9 KB (71.70x) | **28.0 KB (71.59x)** |

## 3. Nested Small-File Trees — Fair Size & Wall-Clock Pack/Query Comparison

| Dataset | Files | Raw | Per-file zstd -3 | `tar \| zstd -3` | `tar \| xz -6` | **tfs (zstd-3)** | **tfs (lz4)** | **tfs (xz-6)** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `synth/project_tree/` | 2,500 | 656.6 KB | 354.5 KB (1.85x, 246ms) | 111.7 KB (5.88x, 153ms) | 70.8 KB (9.27x, 320ms) | **177.4 KB (3.70x, 167ms)** | 228.5 KB (2.87x, 173ms) | 148.3 KB (4.43x, 280ms) |
| `real/tree_vscode_ext/` | 441 | 8.09 MB | 1.27 MB (6.38x, 52ms) | 1.05 MB (7.70x, 54ms) | 761.3 KB (10.88x, 1306ms) | **1.16 MB (7.00x, 55ms)** | 1.79 MB (4.51x, 55ms) | 959.7 KB (8.63x, 584ms) |
| `real/tree_cargo_manifests/` | 254 | 1.06 MB | 445.2 KB (2.45x, 29ms) | 89.5 KB (12.18x, 19ms) | 72.6 KB (15.02x, 122ms) | **93.6 KB (11.65x, 21ms)** | 136.4 KB (8.00x, 23ms) | 83.0 KB (13.13x, 59ms) |

## 4. Direct Inspection & Search Latency (`tar --zstd` vs `tfs`)

| Bundle | `tar --zstd -tf` | **`tfs ls`** | `tar --zstd -xOf \| grep` | **`tfs grep -F`** |
|---|---:|---:|---:|---:|
| `synth/project_tree/` | 10.1 ms | **9.3 ms** | 10.5 ms | **10.4 ms** |
| `real/tree_vscode_ext/` | 12.1 ms | **3.4 ms** | 12.7 ms | **18.5 ms** |
| `real/tree_cargo_manifests/` | 5.3 ms | **2.5 ms** | 5.3 ms | **5.1 ms** |
