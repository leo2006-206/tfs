#!/usr/bin/env python3
"""Milestone 4 benchmark: compare `tfs schema`, column-pruned `tfs query`, and dictionary-pruned
`tfs grep` against `zstd -dc | awk/python/grep` on Tier A datasets."""

import json
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TFS = ROOT / "target" / "release" / "tfs"
DATA_DIR = ROOT / "bench" / "datasets"
RESULTS_DIR = ROOT / "bench" / "results"


def run_timed(cmd, shell=False, repeat=3, ok_codes=(0,)) -> tuple[float, subprocess.CompletedProcess]:
    best = float("inf")
    last = None
    for _ in range(repeat):
        t0 = time.perf_counter()
        cp = subprocess.run(cmd, capture_output=True, text=True, shell=shell)
        if cp.returncode not in ok_codes:
            raise subprocess.CalledProcessError(cp.returncode, cmd, output=cp.stdout, stderr=cp.stderr)
        dt = (time.perf_counter() - t0) * 1000.0
        if dt < best:
            best = dt
            last = cp
    return best, last


def main():
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    lines = ["# Milestone 4 Benchmark — Structured Query Engine & Dictionary-Pruned Search (Tier A)\n"]

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        # Pack test archives (tfs strict zstd-3 vs plain zstd -3)
        datasets = {
            "saas_csv": DATA_DIR / "synth" / "saas_analytics.csv",
            "ohlcv_csv": DATA_DIR / "synth" / "market_ohlcv.csv",
            "otel_jsonl": DATA_DIR / "synth" / "otel_events.jsonl",
            "agent_jsonl": DATA_DIR / "synth" / "agent_transcripts.jsonl",
            "nginx_log": DATA_DIR / "synth" / "nginx_access.log",
            "app_log": DATA_DIR / "synth" / "app_structured.log",
        }
        tfs_paths = {}
        zst_paths = {}
        for k, src in datasets.items():
            tp = tmp / f"{k}.tfs"
            zp = tmp / f"{k}.zst"
            subprocess.run([str(TFS), "pack", str(src), "-o", str(tp)], check=True, capture_output=True)
            subprocess.run(["zstd", "-q", "-3", "-f", str(src), "-o", str(zp)], check=True)
            tfs_paths[k] = tp
            zst_paths[k] = zp

        # 1. Schema inspection latency
        lines.append("## 1. Schema Inspection (`tfs schema` — O(1) Metadata-Only)\n")
        lines.append("| Dataset | Format | Columns / Keys | Metadata-Only | Latency (best of 3) |")
        lines.append("|---|---|---:|---|---:|")
        for k in ["saas_csv", "ohlcv_csv", "otel_jsonl", "agent_jsonl"]:
            ms, cp = run_timed([str(TFS), "schema", str(tfs_paths[k]), "--json"])
            sc = json.loads(cp.stdout)
            cnt = len(sc.get("columns", sc.get("keys", [])))
            lines.append(
                f"| `{datasets[k].name}` | `{sc['format']}` | {cnt} | `{sc['from_metadata_only']}` | **{ms:.1f} ms** |"
            )

        # 2. Structured Queries: `tfs query` vs `zstd -dc | awk/python`
        lines.append("\n## 2. Structured Queries (`tfs query` vs `zstd -dc | awk/python`)\n")
        lines.append("| Dataset & Query | `zstd -dc \\| awk/py` | **`tfs query`** | Speedup | Blocks Read | Matched |")
        lines.append("|---|---:|---:|---:|---:|---:|")

        queries = [
            (
                "saas_csv",
                "CSV: select 3 cols, filter status==500 & latency>1500",
                ["--select", "event_id,org_id,latency_ms", "--where", "status_code == 500 and latency_ms > 1500", "--format", "jsonl"],
                f"zstd -dc '{zst_paths['saas_csv']}' | awk -F, 'NR>1 && $9==500 && $7>1500 {{print $1,$3,$7}}'",
            ),
            (
                "ohlcv_csv",
                "CSV: select 3 cols, filter ticker=='NVDA' & close>400",
                ["--select", "ts_epoch,ticker,close", "--where", "ticker == 'NVDA' and close > 400", "--format", "jsonl"],
                f"zstd -dc '{zst_paths['ohlcv_csv']}' | awk -F, 'NR>1 && $2==\"NVDA\" && $6>400 {{print $1,$2,$6}}'",
            ),
            (
                "otel_jsonl",
                "JSONL: select 3 cols + dotted attrs.http.status, filter duration>40000",
                ["--select", "service,op,duration_us,attrs.http.status", "--where", "kind == 'span' and duration_us > 40000 and attrs.http.status == 200", "--format", "jsonl"],
                f"zstd -dc '{zst_paths['otel_jsonl']}' | python3 -c 'import sys,json\nfor l in sys.stdin:\n o=json.loads(l)\n if o.get(\"kind\")==\"span\" and o.get(\"duration_us\",0)>40000 and o.get(\"attrs\",{{}}).get(\"http.status\")==200:\n  print(o[\"service\"],o[\"op\"],o[\"duration_us\"])'",
            ),
            (
                "agent_jsonl",
                "JSONL: select metadata only (skip content/thinking!), filter tokens>850",
                ["--select", "session_id,step_index,model,output_tokens", "--where", "type == 'PLANNER_RESPONSE' and output_tokens > 850", "--format", "jsonl"],
                f"zstd -dc '{zst_paths['agent_jsonl']}' | python3 -c 'import sys,json\nfor l in sys.stdin:\n o=json.loads(l)\n if o.get(\"type\")==\"PLANNER_RESPONSE\" and o.get(\"output_tokens\",0)>850:\n  print(o[\"session_id\"],o[\"step_index\"],o[\"model\"],o[\"output_tokens\"])'",
            ),
        ]

        for k, desc, qargs, base_cmd in queries:
            base_ms, _ = run_timed(base_cmd, shell=True)
            tfs_ms, _ = run_timed([str(TFS), "query", str(tfs_paths[k])] + qargs)
            _, jcp = run_timed([str(TFS), "query", str(tfs_paths[k])] + qargs + ["--json"], repeat=1)
            j = json.loads(jcp.stdout)
            st = j["stats"]
            lines.append(
                f"| {desc} | {base_ms:.1f} ms | **{tfs_ms:.1f} ms** | **{base_ms/tfs_ms:.2f}x** | "
                f"{st['blocks_read']}/{st['blocks_total']} (pruned={st['column_pruned']}) | {st['rows_matched']} |"
            )

        # 3. Dictionary-Pruned `grep -F` (especially rare / non-existent needles!)
        lines.append("\n## 3. Literal Search Latency (`zstd -dc | grep -F` vs `tfs grep -F`)\n")
        lines.append("| Dataset & Needle | `zstd -dc \\| grep -F` | **`tfs grep -F`** | Matches |")
        lines.append("|---|---:|---:|---:|")

        greps = [
            ("nginx_log", "NONEXISTENT_TOKEN_XYZ (absent — dict/template prune!)"),
            ("app_log", "NONEXISTENT_TOKEN_XYZ (absent — dict/template prune!)"),
            ("saas_csv", "NONEXISTENT_TOKEN_XYZ (absent — dict/type prune!)"),
            ("app_log", "ConnectionResetError"),
        ]
        for k, label in greps:
            needle = label.split(" ")[0]
            base_ms, _ = run_timed(f"zstd -dc '{zst_paths[k]}' | grep -F '{needle}' >/dev/null || true", shell=True)
            tfs_ms, cp = run_timed([str(TFS), "grep", "-F", needle, str(tfs_paths[k])], ok_codes=(0, 1))
            cnt = len(cp.stdout.splitlines())
            lines.append(f"| `{datasets[k].name}` (`{label}`) | {base_ms:.1f} ms | **{tfs_ms:.1f} ms** | {cnt} |")

    report = "\n".join(lines) + "\n"
    (RESULTS_DIR / "milestone4_tier_a.md").write_text(report)
    print(report)


if __name__ == "__main__":
    main()
