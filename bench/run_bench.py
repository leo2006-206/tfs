#!/usr/bin/env python3
"""Benchmark baseline compressors (zstd -3, zstd -19, xz -6, tar+zstd) on the Tier A suite."""

import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
DATA_DIR = BENCH_DIR / "datasets"
RESULTS_DIR = BENCH_DIR / "results"


def dir_size(p: Path) -> tuple[int, int]:
    if p.is_file():
        return p.stat().st_size, 1
    files = [f for f in p.rglob("*") if f.is_file()]
    return sum(f.stat().st_size for f in files), len(files)


def bench_file(path: Path, tmp: Path) -> dict:
    raw = path.stat().st_size
    res = {"name": str(path.relative_to(DATA_DIR)), "kind": "file", "files": 1, "raw_bytes": raw, "baselines": {}}

    cases = [
        ("zstd-3", ["zstd", "-q", "-3", "-f", str(path), "-o", "{out}"], ["zstd", "-q", "-d", "-f", "{out}", "-o", "{dec}"]),
        ("zstd-19", ["zstd", "-q", "-19", "-f", str(path), "-o", "{out}"], ["zstd", "-q", "-d", "-f", "{out}", "-o", "{dec}"]),
        ("xz-6", ["xz", "-6", "-k", "-c", str(path)], ["xz", "-d", "-c", "{out}"]),
    ]

    for label, enc_cmd, dec_cmd in cases:
        out_p = tmp / f"{path.name}.{label}"
        dec_p = tmp / f"{path.name}.{label}.dec"
        t0 = time.perf_counter()
        if label == "xz-6":
            with out_p.open("wb") as fo:
                subprocess.run(enc_cmd, stdout=fo, check=True)
        else:
            subprocess.run([c.replace("{out}", str(out_p)) for c in enc_cmd], check=True)
        t_enc = time.perf_counter() - t0

        t1 = time.perf_counter()
        if label == "xz-6":
            with dec_p.open("wb") as fd:
                subprocess.run([c.replace("{out}", str(out_p)) for c in dec_cmd], stdout=fd, check=True)
        else:
            subprocess.run(
                [c.replace("{out}", str(out_p)).replace("{dec}", str(dec_p)) for c in dec_cmd],
                check=True,
            )
        t_dec = time.perf_counter() - t1

        comp = out_p.stat().st_size
        res["baselines"][label] = {
            "comp_bytes": comp,
            "ratio": round(raw / comp, 3) if comp else 0.0,
            "pack_mb_s": round((raw / (1024 * 1024)) / max(t_enc, 1e-6), 2),
            "unpack_mb_s": round((raw / (1024 * 1024)) / max(t_dec, 1e-6), 2),
        }
        out_p.unlink(missing_ok=True)
        dec_p.unlink(missing_ok=True)
    return res


def bench_dir(path: Path, tmp: Path) -> dict:
    raw, nfiles = dir_size(path)
    res = {"name": str(path.relative_to(DATA_DIR)) + "/", "kind": "dir", "files": nfiles, "raw_bytes": raw, "baselines": {}}

    # 1. Per-file zstd -3 sum (no cross-file context, simulates gzip/zstd per file)
    t0 = time.perf_counter()
    per_file_comp = 0
    for f in path.rglob("*"):
        if f.is_file():
            out_p = tmp / "one.zst"
            subprocess.run(["zstd", "-q", "-3", "-f", str(f), "-o", str(out_p)], check=True)
            per_file_comp += out_p.stat().st_size
    t_pf = time.perf_counter() - t0
    res["baselines"]["per-file-zstd-3"] = {
        "comp_bytes": per_file_comp,
        "ratio": round(raw / per_file_comp, 3) if per_file_comp else 0.0,
        "pack_mb_s": round((raw / (1024 * 1024)) / max(t_pf, 1e-6), 2),
    }

    # 2. Solid tar | zstd -3 & tar | zstd -19 & tar | xz -6
    tar_p = tmp / "bundle.tar"
    subprocess.run(["tar", "-cf", str(tar_p), "-C", str(path.parent), path.name], check=True)
    for label, cmd in [
        ("tar+zstd-3", ["zstd", "-q", "-3", "-f", str(tar_p), "-o", "{out}"]),
        ("tar+zstd-19", ["zstd", "-q", "-19", "-f", str(tar_p), "-o", "{out}"]),
        ("tar+xz-6", ["xz", "-6", "-k", "-c", str(tar_p)]),
    ]:
        out_p = tmp / f"bundle.{label}"
        t0 = time.perf_counter()
        if label == "tar+xz-6":
            with out_p.open("wb") as fo:
                subprocess.run(cmd, stdout=fo, check=True)
        else:
            subprocess.run([c.replace("{out}", str(out_p)) for c in cmd], check=True)
        t_enc = time.perf_counter() - t0
        comp = out_p.stat().st_size
        res["baselines"][label] = {
            "comp_bytes": comp,
            "ratio": round(raw / comp, 3) if comp else 0.0,
            "pack_mb_s": round((raw / (1024 * 1024)) / max(t_enc, 1e-6), 2),
        }
        out_p.unlink(missing_ok=True)
    tar_p.unlink(missing_ok=True)
    return res


def fmt_mb(n: int) -> str:
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.2f} MB"
    return f"{n / 1024:.1f} KB"


def main():
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    targets = [
        # Synthetic single files
        DATA_DIR / "synth" / "nginx_access.log",
        DATA_DIR / "synth" / "app_structured.log",
        DATA_DIR / "synth" / "saas_analytics.csv",
        DATA_DIR / "synth" / "market_ohlcv.csv",
        DATA_DIR / "synth" / "torture_edge_cases.csv",
        DATA_DIR / "synth" / "otel_events.jsonl",
        DATA_DIR / "synth" / "agent_transcripts.jsonl",
        DATA_DIR / "synth" / "prose_docs.txt",
        DATA_DIR / "synth" / "random_blob.bin",
        # Real local single files
        DATA_DIR / "real" / "csv" / "ieee_oui.csv",
        DATA_DIR / "real" / "csv" / "matplotlib_stocks.csv",
        DATA_DIR / "real" / "logs" / "dpkg.log",
        DATA_DIR / "real" / "logs" / "Xorg.0.log",
        DATA_DIR / "real" / "json" / "vscode_telemetry_core.json",
        DATA_DIR / "real" / "json" / "iso_639-3.json",
        DATA_DIR / "real" / "text" / "american_english_wordlist.txt",
        # Directory trees (small-file bundle tests)
        DATA_DIR / "synth" / "project_tree",
        DATA_DIR / "real" / "tree_vscode_ext",
        DATA_DIR / "real" / "tree_cargo_manifests",
    ]

    rows = []
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        for t in targets:
            if not t.exists():
                continue
            if t.is_file():
                rows.append(bench_file(t, tmp))
            else:
                rows.append(bench_dir(t, tmp))

    (RESULTS_DIR / "baselines_tier_a.json").write_text(json.dumps(rows, indent=2))

    md = ["# Tier A Baseline Benchmarks (zstd / xz / tar+zstd)\n"]
    md.append("## Single Files\n")
    md.append("| Dataset | Raw | zstd -3 (ratio / MB/s) | zstd -19 (ratio) | xz -6 (ratio) |")
    md.append("|---|---:|---:|---:|---:|")
    for r in rows:
        if r["kind"] != "file":
            continue
        z3 = r["baselines"]["zstd-3"]
        z19 = r["baselines"]["zstd-19"]
        xz = r["baselines"]["xz-6"]
        md.append(
            f"| `{r['name']}` | {fmt_mb(r['raw_bytes'])} | "
            f"{fmt_mb(z3['comp_bytes'])} ({z3['ratio']:.2f}x, {z3['pack_mb_s']:.0f} MB/s) | "
            f"{fmt_mb(z19['comp_bytes'])} ({z19['ratio']:.2f}x) | "
            f"{fmt_mb(xz['comp_bytes'])} ({xz['ratio']:.2f}x) |"
        )

    md.append("\n## Nested Small-File Trees\n")
    md.append("| Dataset | Files | Raw | Per-file zstd -3 | tar+zstd -3 | tar+zstd -19 | tar+xz -6 |")
    md.append("|---|---:|---:|---:|---:|---:|---:|")
    for r in rows:
        if r["kind"] != "dir":
            continue
        pf = r["baselines"]["per-file-zstd-3"]
        tz3 = r["baselines"]["tar+zstd-3"]
        tz19 = r["baselines"]["tar+zstd-19"]
        txz = r["baselines"]["tar+xz-6"]
        md.append(
            f"| `{r['name']}` | {r['files']:,} | {fmt_mb(r['raw_bytes'])} | "
            f"{fmt_mb(pf['comp_bytes'])} ({pf['ratio']:.2f}x) | "
            f"{fmt_mb(tz3['comp_bytes'])} ({tz3['ratio']:.2f}x) | "
            f"{fmt_mb(tz19['comp_bytes'])} ({tz19['ratio']:.2f}x) | "
            f"{fmt_mb(txz['comp_bytes'])} ({txz['ratio']:.2f}x) |"
        )

    report = "\n".join(md) + "\n"
    (RESULTS_DIR / "baselines_tier_a.md").write_text(report)
    print(report)


if __name__ == "__main__":
    main()
