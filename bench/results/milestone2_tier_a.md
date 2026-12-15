# Milestone 2 Benchmark — Unified `.tfs` Container (Raw Codec Layer)

## 1. Nested Small-File Trees (Dedup + Similarity Clustering + Bounded Blocks)

| Dataset | Files | Raw | Per-file zstd-3 | tar+zstd-3 | **tfs (zstd-3)** | **tfs (lz4)** | **tfs (xz-6)** | SHA-256 Verify |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `synth/project_tree/` | 2,500 | 656.6 KB | 354.5 KB (1.85x) | 111.7 KB (5.88x) | **177.4 KB (3.70x, 305ms)** | 228.5 KB (2.87x, 267ms) | 148.3 KB (4.43x) | PASS (9ms) |
| `real/tree_vscode_ext/` | 441 | 8.09 MB | 1.27 MB (6.38x) | 1.05 MB (7.70x) | **1.11 MB (7.27x, 58ms)** | 1.78 MB (4.53x, 56ms) | 899.9 KB (9.20x) | PASS (10ms) |
| `real/tree_cargo_manifests/` | 254 | 1.06 MB | 445.2 KB (2.45x) | 89.5 KB (12.18x) | **93.6 KB (11.65x, 24ms)** | 136.4 KB (8.00x, 22ms) | 83.0 KB (13.13x) | PASS (5ms) |

## 2. Single-File Chunked Operations & Strict Verification

| Dataset | Raw | zstd-3 | **tfs (zstd-3)** | `head -n 20` | `tail -n 20` | `slice` (mid) | `grep -F` | Verify |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `synth/nginx_access.log` | 11.27 MB | 1.40 MB (8.07x) | **1.40 MB (8.07x)** | 7.4ms | 6.1ms | 8.0ms | 9.7ms | PASS |
| `synth/saas_analytics.csv` | 7.94 MB | 1.97 MB (4.04x) | **1.96 MB (4.06x)** | 7.1ms | 7.5ms | 7.4ms | 12.1ms | PASS |
| `synth/torture_edge_cases.csv` | 259.6 KB | 64.4 KB (4.03x) | **64.7 KB (4.01x)** | 2.1ms | 2.0ms | 2.1ms | 4.0ms | PASS |
| `real/csv/ieee_oui.csv` | 2.88 MB | 845.4 KB (3.49x) | **844.1 KB (3.49x)** | 4.4ms | 7.8ms | 6.7ms | 7.9ms | PASS |
| `synth/random_blob.bin` | 1.00 MB | 1.00 MB (1.00x) | **1.00 MB (1.00x, store fallback)** | - | - | - | - | PASS |

## 3. Direct Bundle CLI Latency (No Extraction)

| Bundle | `tfs ls` | `tfs info --json` | `tfs grep -F version -m 20` |
|---|---:|---:|---:|
| `synth/project_tree/` | 6.9 ms | 5.7 ms | 11.4 ms (20 hits) |
| `real/tree_vscode_ext/` | 2.2 ms | 1.6 ms | 14.2 ms (20 hits) |
| `real/tree_cargo_manifests/` | 1.8 ms | 1.9 ms | 5.4 ms (20 hits) |
