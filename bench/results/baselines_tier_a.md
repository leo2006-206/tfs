# Tier A Baseline Benchmarks (zstd / xz / tar+zstd)

## Single Files

| Dataset | Raw | zstd -3 (ratio / MB/s) | zstd -19 (ratio) | xz -6 (ratio) |
|---|---:|---:|---:|---:|
| `synth/nginx_access.log` | 11.27 MB | 1.40 MB (8.07x, 399 MB/s) | 930.8 KB (12.40x) | 931.3 KB (12.39x) |
| `synth/app_structured.log` | 6.20 MB | 888.7 KB (7.14x, 356 MB/s) | 603.7 KB (10.51x) | 558.5 KB (11.36x) |
| `synth/saas_analytics.csv` | 7.94 MB | 1.97 MB (4.04x, 226 MB/s) | 1.47 MB (5.41x) | 1.29 MB (6.17x) |
| `synth/market_ohlcv.csv` | 6.73 MB | 2.50 MB (2.70x, 167 MB/s) | 1.81 MB (3.71x) | 1.63 MB (4.14x) |
| `synth/torture_edge_cases.csv` | 259.6 KB | 64.4 KB (4.03x, 74 MB/s) | 51.8 KB (5.01x) | 46.5 KB (5.58x) |
| `synth/otel_events.jsonl` | 4.66 MB | 807.7 KB (5.91x, 271 MB/s) | 591.0 KB (8.07x) | 596.2 KB (8.00x) |
| `synth/agent_transcripts.jsonl` | 1.95 MB | 60.2 KB (33.27x, 366 MB/s) | 40.0 KB (49.99x) | 43.3 KB (46.20x) |
| `synth/prose_docs.txt` | 2.86 MB | 681.3 KB (4.30x, 210 MB/s) | 492.4 KB (5.95x) | 492.5 KB (5.95x) |
| `synth/random_blob.bin` | 1.00 MB | 1.00 MB (1.00x, 185 MB/s) | 1.00 MB (1.00x) | 1.00 MB (1.00x) |
| `real/csv/ieee_oui.csv` | 2.88 MB | 845.4 KB (3.49x, 161 MB/s) | 682.2 KB (4.32x) | 660.0 KB (4.47x) |
| `real/csv/matplotlib_stocks.csv` | 66.3 KB | 25.2 KB (2.63x, 21 MB/s) | 23.7 KB (2.80x) | 23.5 KB (2.82x) |
| `real/logs/dpkg.log` | 286.3 KB | 22.9 KB (12.51x, 93 MB/s) | 16.7 KB (17.18x) | 17.7 KB (16.17x) |
| `real/logs/Xorg.0.log` | 59.4 KB | 10.6 KB (5.58x, 22 MB/s) | 9.3 KB (6.40x) | 8.7 KB (6.80x) |
| `real/json/vscode_telemetry_core.json` | 1.04 MB | 108.2 KB (9.81x, 190 MB/s) | 85.9 KB (12.36x) | 87.4 KB (12.14x) |
| `real/json/iso_639-3.json` | 854.3 KB | 94.7 KB (9.02x, 158 MB/s) | 69.7 KB (12.25x) | 67.6 KB (12.65x) |
| `real/text/american_english_wordlist.txt` | 962.0 KB | 294.7 KB (3.26x, 91 MB/s) | 218.0 KB (4.41x) | 200.5 KB (4.80x) |

## Nested Small-File Trees

| Dataset | Files | Raw | Per-file zstd -3 | tar+zstd -3 | tar+zstd -19 | tar+xz -6 |
|---|---:|---:|---:|---:|---:|---:|
| `synth/project_tree/` | 2,500 | 656.6 KB | 354.5 KB (1.85x) | 111.7 KB (5.88x) | 76.6 KB (8.57x) | 70.8 KB (9.27x) |
| `real/tree_vscode_ext/` | 441 | 8.09 MB | 1.27 MB (6.38x) | 1.05 MB (7.70x) | 774.7 KB (10.69x) | 761.3 KB (10.88x) |
| `real/tree_cargo_manifests/` | 254 | 1.06 MB | 445.2 KB (2.45x) | 89.5 KB (12.18x) | 75.0 KB (14.54x) | 72.6 KB (15.02x) |
