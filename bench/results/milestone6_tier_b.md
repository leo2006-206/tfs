# Milestone 6 Benchmark — Tier B Real-World Corpora (Read-Only Evaluation)

> All tests run read-only against real-world files from `ThirdYearProject` and `Project/rsi`. Every `.tfs` archive is verified for strict byte-exact SHA-256 fidelity via `tfs verify`.

## 1. Real-World Logs & JSONL Transcripts (Full Codec Comparison)

| Dataset | Raw | zstd -3 | zstd -19 | xz -6 | **tfs strict (zstd-3)** | **tfs strict (xz-6)** | Transform | Verify |
|---|---:|---:|---:|---:|---:|---:|---|---|
| `sim_site_om1.log (132k frame lines)` | 2.81 MB | 137.9 KB (20.86x, 8ms) | 88.1 KB (32.65x, 540ms) | 92.9 KB (30.95x, 352ms) | **67.8 KB (42.43x, 27ms)** | **53.5 KB (53.73x, 654ms)** | `log_template` | PASS |
| `sim_events.jsonl (heterogeneous sim events)` | 4.07 MB | 801.8 KB (5.20x, 21ms) | 539.3 KB (7.72x, 2.05s) | 531.1 KB (7.84x, 1.25s) | **472.6 KB (8.81x, 40ms)** | **407.0 KB (10.23x, 1.70s)** | `jsonl` | PASS |
| `claude_session.jsonl (real Claude transcript)` | 2.35 MB | 413.1 KB (5.83x, 9ms) | 385.6 KB (6.25x, 313ms) | 377.1 KB (6.39x, 255ms) | **413.5 KB (5.82x, 26ms)** | **377.5 KB (6.38x, 631ms)** | `raw` | PASS |
| `agy_transcript_full.jsonl (real AGY transcript)` | 1.73 MB | 271.3 KB (6.52x, 10ms) | 210.5 KB (8.40x, 347ms) | 200.5 KB (8.82x, 278ms) | **271.1 KB (6.52x, 16ms)** | **200.9 KB (8.80x, 642ms)** | `raw` | PASS |

## 2. Large Real-World CSVs & Coordinate Dumps (67 MB – 1.25 GB)

| Dataset | Raw | zstd -3 (pack / unpack) | **tfs strict zstd-3 (pack / unpack)** | tfs strict lz4 | Transform | Verify |
|---|---:|---:|---:|---:|---|---|
| `s14.txt (sorted polyomino coords)` | 63.87 MB | 4.72 MB (13.54x; 757 MB/s / 1375 MB/s) | **4.57 MB (13.98x; 407 MB/s / 731 MB/s)** | 9.09 MB (7.03x, 405 MB/s) | `front_code,raw` | PASS |
| `s14x.txt (unsorted polyomino coords)` | 90.98 MB | 30.62 MB (2.97x; 230 MB/s / 932 MB/s) | **25.72 MB (3.54x; 154 MB/s / 111 MB/s)** | 32.50 MB (2.80x, 154 MB/s) | `log_template` | PASS |
| `aco_none_1.csv (1h sim, 32 cols)` | 115.00 MB | 25.11 MB (4.58x; 317 MB/s / 1111 MB/s) | **15.81 MB (7.27x; 314 MB/s / 386 MB/s)** | 19.94 MB (5.77x, 313 MB/s) | `tabular` | PASS |
| `seq_a1.2.csv (10h request seq)` | 519.44 MB | 56.34 MB (9.22x; 666 MB/s / 1745 MB/s) | **18.07 MB (28.74x; 475 MB/s / 1425 MB/s)** | 27.83 MB (18.67x, 461 MB/s) | `tabular` | PASS |
| `aco_none_1.csv (10h sim, 32 cols)` | 1.17 GB | 254.05 MB (4.70x; 336 MB/s / 1148 MB/s) | **159.19 MB (7.50x; 371 MB/s / 486 MB/s)** | 200.71 MB (5.94x, 399 MB/s) | `tabular` | PASS |

## 3. Structured Queries & O(1) Schema Inspection on Real-World Data

| Dataset & Query | `tfs schema` | `zstd -dc \| awk/py` | **`tfs query`** | Speedup | Blocks Read | Matched |
|---|---:|---:|---:|---:|---:|---:|
| aco_none_1.csv (120.6 MB): select 3/32 cols, `site == 'rs100'` | **2.4 ms** | 179ms | **36ms** | **4.93x** | 87/607 (pruned=True) | 682 |
| aco_none_1.csv (1.25 GB): select 3/32 cols, `site == 'rs100' and latency_ms > 5000` | **9.1 ms** | 1.82s | **404ms** | **4.52x** | 896/6215 (pruned=True) | 2901 |
| sim_events.jsonl (4.27 MB): select 4 cols, `ev == 'select' and cost_s > 6.0` | **1.4 ms** | 57ms | **5ms** | **11.31x** | 3/16 (pruned=True) | 1410 |

## 4. Real-World Small-File Swarms (Bundle Mode vs Per-File `zstd` & `tar | zstd`)

| Bundle | Files | Raw | Per-file zstd -3 | `tar \| zstd -3` | **tfs (zstd-3)** | tfs (lz4) | Dedup / Dicts | `tfs ls` |
|---|---:|---:|---:|---:|---:|---:|---|---:|
| `sim_stat_csv_swarm (1,000 CSVs)` | 1000 | 68.13 MB | 17.13 MB (3.98x, 1.65s) | 12.49 MB (5.46x, 192ms) | **7.14 MB (9.54x, 147ms)** | 10.67 MB (6.38x, 76ms) | 0 dedup, 0 dicts, {'raw': 300, 'tabular': 310} | **6.3 ms** |
| `rsi_ai_history (100 JSONLs)` | 100 | 15.32 MB | 3.42 MB (4.48x, 216ms) | 1.40 MB (10.92x, 29ms) | **2.32 MB (6.59x, 104ms)** | 5.46 MB (2.80x, 41ms) | 0 dedup, 0 dicts, {'raw': 93} | **1.4 ms** |
