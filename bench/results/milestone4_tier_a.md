# Milestone 4 Benchmark — Structured Query Engine & Dictionary-Pruned Search (Tier A)

## 1. Schema Inspection (`tfs schema` — O(1) Metadata-Only)

| Dataset | Format | Columns / Keys | Metadata-Only | Latency (best of 3) |
|---|---|---:|---|---:|
| `saas_analytics.csv` | `tabular` | 11 | `True` | **1.3 ms** |
| `market_ohlcv.csv` | `tabular` | 8 | `True` | **1.4 ms** |
| `otel_events.jsonl` | `jsonl` | 16 | `True` | **1.3 ms** |
| `agent_transcripts.jsonl` | `jsonl` | 12 | `True` | **1.3 ms** |

## 2. Structured Queries (`tfs query` vs `zstd -dc | awk/python`)

| Dataset & Query | `zstd -dc \| awk/py` | **`tfs query`** | Speedup | Blocks Read | Matched |
|---|---:|---:|---:|---:|---:|
| CSV: select 3 cols, filter status==500 & latency>1500 | 22.6 ms | **10.0 ms** | **2.27x** | 8/22 (pruned=True) | 157 |
| CSV: select 3 cols, filter ticker=='NVDA' & close>400 | 22.0 ms | **14.7 ms** | **1.50x** | 6/16 (pruned=True) | 0 |
| JSONL: select 3 cols + dotted attrs.http.status, filter duration>40000 | 64.7 ms | **6.1 ms** | **10.56x** | 6/12 (pruned=True) | 1118 |
| JSONL: select metadata only (skip content/thinking!), filter tokens>850 | 26.1 ms | **3.0 ms** | **8.65x** | 1/4 (pruned=True) | 170 |

## 3. Literal Search Latency (`zstd -dc | grep -F` vs `tfs grep -F`)

| Dataset & Needle | `zstd -dc \| grep -F` | **`tfs grep -F`** | Matches |
|---|---:|---:|---:|
| `nginx_access.log` (`NONEXISTENT_TOKEN_XYZ (absent — dict/template prune!)`) | 9.8 ms | **5.6 ms** | 0 |
| `app_structured.log` (`NONEXISTENT_TOKEN_XYZ (absent — dict/template prune!)`) | 9.5 ms | **5.2 ms** | 0 |
| `saas_analytics.csv` (`NONEXISTENT_TOKEN_XYZ (absent — dict/type prune!)`) | 9.9 ms | **4.0 ms** | 0 |
| `app_structured.log` (`ConnectionResetError`) | 7.4 ms | **11.6 ms** | 2535 |
