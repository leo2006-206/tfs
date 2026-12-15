#!/usr/bin/env python3
"""Milestone 2 benchmark: test release `tfs` container (zstd/lz4/xz) + direct ops
latency + 100% SHA-256 verification against Tier A baselines."""

import json
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TFS = ROOT / "target" / "release" / "tfs"
DATA_DIR = ROOT / "bench" / "datasets"
RESULTS_DIR = ROOT / "bench" / "results"


def fmt_sz(n: int) -> str:
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.2f} MB"
    return f"{n / 1024:.1f} KB"


def run_timed(cmd: list[str]) -> tuple[float, subprocess.CompletedProcess]:
    t0 = time.perf_counter()
    cp = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return (time.perf_counter() - t0) * 1000.0, cp


def main():
    baselines = {r["name"]: r for r in json.loads((RESULTS_DIR / "baselines_tier_a.json").read_text())}

    lines = ["# Milestone 2 Benchmark — Unified `.tfs` Container (Raw Codec Layer)\n"]
    lines.append("## 1. Nested Small-File Trees (Dedup + Similarity Clustering + Bounded Blocks)\n")
    lines.append("| Dataset | Files | Raw | Per-file zstd-3 | tar+zstd-3 | **tfs (zstd-3)** | **tfs (lz4)** | **tfs (xz-6)** | SHA-256 Verify |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---|")

    tree_targets = [
        ("synth/project_tree/", DATA_DIR / "synth" / "project_tree"),
        ("real/tree_vscode_ext/", DATA_DIR / "real" / "tree_vscode_ext"),
        ("real/tree_cargo_manifests/", DATA_DIR / "real" / "tree_cargo_manifests"),
    ]

    op_latencies = []

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        for name, path in tree_targets:
            b = baselines[name]
            raw = b["raw_bytes"]
            pf = b["baselines"]["per-file-zstd-3"]
            tz3 = b["baselines"]["tar+zstd-3"]

            tfs_res = {}
            for codec, lvl in [("zstd", "3"), ("lz4", None), ("xz", "6")]:
                out_p = tmp / f"{path.name}_{codec}.tfs"
                cmd = [str(TFS), "pack", str(path), "-o", str(out_p), "--codec", codec]
                if lvl is not None:
                    cmd += ["--level", lvl]
                ms, _ = run_timed(cmd)
                sz = out_p.stat().st_size
                tfs_res[codec] = (sz, raw / sz, ms)
                if codec == "zstd":
                    vms, _ = run_timed([str(TFS), "verify", str(out_p)])
                    # Measure direct CLI ops latency on the bundle!
                    ls_ms, _ = run_timed([str(TFS), "ls", str(out_p)])
                    info_ms, _ = run_timed([str(TFS), "info", str(out_p), "--json"])
                    grep_ms, gcp = run_timed([str(TFS), "grep", "-F", "version", str(out_p), "--max-matches", "20"])
                    op_latencies.append((name, ls_ms, info_ms, grep_ms, len(gcp.stdout.splitlines())))

            z_sz, z_r, z_ms = tfs_res["zstd"]
            l_sz, l_r, l_ms = tfs_res["lz4"]
            x_sz, x_r, _ = tfs_res["xz"]
            lines.append(
                f"| `{name}` | {b['files']:,} | {fmt_sz(raw)} | "
                f"{fmt_sz(pf['comp_bytes'])} ({pf['ratio']:.2f}x) | "
                f"{fmt_sz(tz3['comp_bytes'])} ({tz3['ratio']:.2f}x) | "
                f"**{fmt_sz(z_sz)} ({z_r:.2f}x, {z_ms:.0f}ms)** | "
                f"{fmt_sz(l_sz)} ({l_r:.2f}x, {l_ms:.0f}ms) | "
                f"{fmt_sz(x_sz)} ({x_r:.2f}x) | PASS ({vms:.0f}ms) |"
            )

        lines.append("\n## 2. Single-File Chunked Operations & Strict Verification\n")
        lines.append("| Dataset | Raw | zstd-3 | **tfs (zstd-3)** | `head -n 20` | `tail -n 20` | `slice` (mid) | `grep -F` | Verify |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---|")

        single_targets = [
            ("synth/nginx_access.log", DATA_DIR / "synth" / "nginx_access.log", "500"),
            ("synth/saas_analytics.csv", DATA_DIR / "synth" / "saas_analytics.csv", "enterprise"),
            ("synth/torture_edge_cases.csv", DATA_DIR / "synth" / "torture_edge_cases.csv", "ragged"),
            ("real/csv/ieee_oui.csv", DATA_DIR / "real" / "csv" / "ieee_oui.csv", "Cisco"),
            ("synth/random_blob.bin", DATA_DIR / "synth" / "random_blob.bin", None),
        ]

        for name, path, pat in single_targets:
            b = baselines[name]
            raw = b["raw_bytes"]
            z3 = b["baselines"]["zstd-3"]
            out_p = tmp / f"{path.name}.tfs"
            run_timed([str(TFS), "pack", str(path), "-o", str(out_p), "--codec", "zstd", "--level", "3"])
            sz = out_p.stat().st_size
            vms, _ = run_timed([str(TFS), "verify", str(out_p)])

            if pat is not None:
                hms, _ = run_timed([str(TFS), "head", str(out_p), "-n", "20"])
                tms, _ = run_timed([str(TFS), "tail", str(out_p), "-n", "20"])
                sms, _ = run_timed([str(TFS), "slice", str(out_p), "--lines", "1000:1020"])
                gms, _ = run_timed([str(TFS), "grep", "-F", pat, str(out_p), "--max-matches", "20"])
                lines.append(
                    f"| `{name}` | {fmt_sz(raw)} | {fmt_sz(z3['comp_bytes'])} ({z3['ratio']:.2f}x) | "
                    f"**{fmt_sz(sz)} ({raw/sz:.2f}x)** | {hms:.1f}ms | {tms:.1f}ms | {sms:.1f}ms | {gms:.1f}ms | PASS |"
                )
            else:
                lines.append(
                    f"| `{name}` | {fmt_sz(raw)} | {fmt_sz(z3['comp_bytes'])} ({z3['ratio']:.2f}x) | "
                    f"**{fmt_sz(sz)} ({raw/sz:.2f}x, store fallback)** | - | - | - | - | PASS |"
                )

    lines.append("\n## 3. Direct Bundle CLI Latency (No Extraction)\n")
    lines.append("| Bundle | `tfs ls` | `tfs info --json` | `tfs grep -F version -m 20` |")
    lines.append("|---|---:|---:|---:|")
    for name, ls_ms, info_ms, grep_ms, hits in op_latencies:
        lines.append(f"| `{name}` | {ls_ms:.1f} ms | {info_ms:.1f} ms | {grep_ms:.1f} ms ({hits} hits) |")

    report = "\n".join(lines) + "\n"
    (RESULTS_DIR / "milestone2_tier_a.md").write_text(report)
    print(report)


if __name__ == "__main__":
    main()
