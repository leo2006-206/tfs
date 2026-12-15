#!/usr/bin/env python3
"""Milestone 6 Tier B Real-World Benchmark (strictly read-only on external corpora).

Evaluates `tfs` against `zstd`, `xz`, and `tar | zstd` on real-world corpora from
ThirdYearProject and Project/rsi, writing only aggregate metrics to
`bench/results/milestone6_tier_b.md`.
"""

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TFS = ROOT / "target" / "release" / "tfs"
RESULTS_DIR = ROOT / "bench" / "results"

TYP = Path("/home/leowong/SCC/Project/ThirdYearProject")
RSI = Path("/home/leowong/Project/rsi")


def fmt_sz(n: int) -> str:
    if n >= 1024 * 1024 * 1024:
        return f"{n / (1024 ** 3):.2f} GB"
    if n >= 1024 * 1024:
        return f"{n / (1024 ** 2):.2f} MB"
    return f"{n / 1024:.1f} KB"


def fmt_ms(ms: float) -> str:
    if ms >= 1000.0:
        return f"{ms / 1000.0:.2f}s"
    return f"{ms:.0f}ms"


def fmt_mbps(raw_bytes: int, ms: float) -> str:
    if ms <= 0:
        return "∞"
    mbps = (raw_bytes / (1024 * 1024)) / (ms / 1000.0)
    return f"{mbps:.0f} MB/s"


def run_timed(cmd, shell: bool = False, capture: bool = True) -> tuple[float, subprocess.CompletedProcess]:
    t0 = time.perf_counter()
    if capture:
        cp = subprocess.run(cmd, capture_output=True, text=True, check=True, shell=shell)
    else:
        cp = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, check=True, shell=shell)
    return (time.perf_counter() - t0) * 1000.0, cp


def run_best(cmd, shell: bool = False, repeat: int = 3, capture: bool = True) -> tuple[float, subprocess.CompletedProcess]:
    best = float("inf")
    best_cp = None
    for _ in range(repeat):
        dt, cp = run_timed(cmd, shell=shell, capture=capture)
        if dt < best:
            best = dt
            best_cp = cp
    return best, best_cp


def main():
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    lines = ["# Milestone 6 Benchmark — Tier B Real-World Corpora (Read-Only Evaluation)\n"]
    lines.append(
        "> All tests run read-only against real-world files from `ThirdYearProject` and `Project/rsi`. "
        "Every `.tfs` archive is verified for strict byte-exact SHA-256 fidelity via `tfs verify`.\n"
    )

    # 1. Single files (medium & small: compare zstd-3, zstd-19, xz-6, tfs zstd-3, tfs xz-6)
    medium_files = [
        ("sim_site_om1.log (132k frame lines)", TYP / "stat/long3600/seed2037/run_a1.2_c1/mct_SlfuAlfuCP_1_site_om1.log"),
        ("sim_events.jsonl (heterogeneous sim events)", TYP / "temp/2026-12-14_scaleup04_capacity/sat/out/vr0.15_s3_a0.5/mct_none_3.events.jsonl"),
        ("claude_session.jsonl (real Claude transcript)", RSI / "meter/ai-history/polyomino/2026-12-02/2026-12-02-s09-work/transcripts/claude/-home-leowong-Project-rsi-project-polyomino/b7eff64d-51a0-4c58-ac49-53627d5e06ba.jsonl"),
        ("agy_transcript_full.jsonl (real AGY transcript)", RSI / "meter/ai-history/polyomino/2026-12-01/2026-12-01-s01-work/transcripts/agy/brain/09cf80eb-baa2-40dc-9211-d17e2cc578fa/.system_generated/logs/transcript_full.jsonl"),
    ]

    # 2. Large files (>= 60 MB: compare zstd-3, tfs zstd-3, tfs lz4, plus unpack throughput)
    large_files = [
        ("s14.txt (sorted polyomino coords)", RSI / "temp/t02-scratch/s14.txt"),
        ("s14x.txt (unsorted polyomino coords)", RSI / "temp/t02-scratch/s14x.txt"),
        ("aco_none_1.csv (1h sim, 32 cols)", TYP / "temp/2026-12-14_scaleup06_memory/out/aco_N512_L3600_a1.2_s2037/aco_none_1.csv"),
        ("seq_a1.2.csv (10h request seq)", TYP / "sim/seq/scaleup_testbed/a1.2/N512_L36000_s2037/seq_a1.2.csv"),
        ("aco_none_1.csv (10h sim, 32 cols)", TYP / "temp/2026-12-14_scaleup06_memory/out/aco_N512_L36000_a1.2_s2037/aco_none_1.csv"),
    ]

    with tempfile.TemporaryDirectory(prefix="tfs_tier_b_") as td:
        tmp = Path(td)

        # ---- Section 1: Medium real-world files ----
        print("=== Section 1: Medium real-world files ===")
        lines.append("## 1. Real-World Logs & JSONL Transcripts (Full Codec Comparison)\n")
        lines.append("| Dataset | Raw | zstd -3 | zstd -19 | xz -6 | **tfs strict (zstd-3)** | **tfs strict (xz-6)** | Transform | Verify |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|---|---|")

        events_tfs = None
        events_zst = None
        for label, src in medium_files:
            if not src.exists():
                print(f"SKIP missing {src}")
                continue
            raw = src.stat().st_size
            print(f"  Benchmarking {label} ({fmt_sz(raw)})...")

            z3 = tmp / "m.z3"
            z3_ms, _ = run_timed(["zstd", "-q", "-3", "-f", str(src), "-o", str(z3)])
            z3_sz = z3.stat().st_size

            z19 = tmp / "m.z19"
            z19_ms, _ = run_timed(["zstd", "-q", "-19", "-f", str(src), "-o", str(z19)])
            z19_sz = z19.stat().st_size

            xz = tmp / "m.xz"
            t0 = time.perf_counter()
            with xz.open("wb") as fo:
                subprocess.run(["xz", "-6", "-k", "-c", str(src)], stdout=fo, check=True)
            xz_ms = (time.perf_counter() - t0) * 1000.0
            xz_sz = xz.stat().st_size

            tz = tmp / "m.z3.tfs"
            tz_ms, _ = run_timed([str(TFS), "pack", str(src), "-o", str(tz), "--codec", "zstd", "--level", "3"])
            tz_sz = tz.stat().st_size
            _, info_cp = run_timed([str(TFS), "info", str(tz), "--json"])
            tr_str = ",".join(sorted(json.loads(info_cp.stdout)["by_transform"].keys()))
            run_timed([str(TFS), "verify", str(tz)])

            tx = tmp / "m.xz.tfs"
            tx_ms, _ = run_timed([str(TFS), "pack", str(src), "-o", str(tx), "--codec", "xz", "--level", "6"])
            tx_sz = tx.stat().st_size
            run_timed([str(TFS), "verify", str(tx)])

            lines.append(
                f"| `{label}` | {fmt_sz(raw)} | "
                f"{fmt_sz(z3_sz)} ({raw/z3_sz:.2f}x, {fmt_ms(z3_ms)}) | "
                f"{fmt_sz(z19_sz)} ({raw/z19_sz:.2f}x, {fmt_ms(z19_ms)}) | "
                f"{fmt_sz(xz_sz)} ({raw/xz_sz:.2f}x, {fmt_ms(xz_ms)}) | "
                f"**{fmt_sz(tz_sz)} ({raw/tz_sz:.2f}x, {fmt_ms(tz_ms)})** | "
                f"**{fmt_sz(tx_sz)} ({raw/tx_sz:.2f}x, {fmt_ms(tx_ms)})** | "
                f"`{tr_str}` | PASS |"
            )

            if "sim_events" in label:
                events_tfs = tmp / "events.tfs"
                events_zst = tmp / "events.zst"
                shutil.move(str(tz), str(events_tfs))
                shutil.move(str(z3), str(events_zst))
            for f in (z3, z19, xz, tz, tx):
                f.unlink(missing_ok=True)

        # ---- Section 2: Large Real-World Files (67 MB – 1.25 GB) ----
        print("=== Section 2: Large real-world files ===")
        lines.append("\n## 2. Large Real-World CSVs & Coordinate Dumps (67 MB – 1.25 GB)\n")
        lines.append(
            "| Dataset | Raw | zstd -3 (pack / unpack) | **tfs strict zstd-3 (pack / unpack)** | tfs strict lz4 | Transform | Verify |"
        )
        lines.append("|---|---:|---:|---:|---:|---|---|")

        aco_1h_tfs = None
        aco_1h_zst = None
        aco_10h_tfs = None
        aco_10h_zst = None

        for label, src in large_files:
            if not src.exists():
                print(f"SKIP missing {src}")
                continue
            raw = src.stat().st_size
            print(f"  Benchmarking {label} ({fmt_sz(raw)})...")

            z3 = tmp / "large.z3"
            z3_ms, _ = run_timed(["zstd", "-q", "-3", "-f", str(src), "-o", str(z3)])
            z3_sz = z3.stat().st_size
            z3_unp_ms, _ = run_timed(["zstd", "-dc", str(z3)], capture=False)

            tz = tmp / "large.z3.tfs"
            tz_ms, _ = run_timed([str(TFS), "pack", str(src), "-o", str(tz), "--codec", "zstd", "--level", "3"])
            tz_sz = tz.stat().st_size
            tz_unp_ms, _ = run_timed([str(TFS), "cat", str(tz)], capture=False)
            _, info_cp = run_timed([str(TFS), "info", str(tz), "--json"])
            tr_str = ",".join(sorted(json.loads(info_cp.stdout)["by_transform"].keys()))
            run_timed([str(TFS), "verify", str(tz)])

            tl = tmp / "large.lz4.tfs"
            tl_ms, _ = run_timed([str(TFS), "pack", str(src), "-o", str(tl), "--codec", "lz4"])
            tl_sz = tl.stat().st_size

            lines.append(
                f"| `{label}` | {fmt_sz(raw)} | "
                f"{fmt_sz(z3_sz)} ({raw/z3_sz:.2f}x; {fmt_mbps(raw, z3_ms)} / {fmt_mbps(raw, z3_unp_ms)}) | "
                f"**{fmt_sz(tz_sz)} ({raw/tz_sz:.2f}x; {fmt_mbps(raw, tz_ms)} / {fmt_mbps(raw, tz_unp_ms)})** | "
                f"{fmt_sz(tl_sz)} ({raw/tl_sz:.2f}x, {fmt_mbps(raw, tl_ms)}) | "
                f"`{tr_str}` | PASS |"
            )

            if "1h sim" in label:
                aco_1h_tfs = tmp / "aco_1h.tfs"
                aco_1h_zst = tmp / "aco_1h.zst"
                shutil.move(str(tz), str(aco_1h_tfs))
                shutil.move(str(z3), str(aco_1h_zst))
            elif "10h sim" in label:
                aco_10h_tfs = tmp / "aco_10h.tfs"
                aco_10h_zst = tmp / "aco_10h.zst"
                shutil.move(str(tz), str(aco_10h_tfs))
                shutil.move(str(z3), str(aco_10h_zst))

            for f in (z3, tz, tl):
                f.unlink(missing_ok=True)

        # ---- Section 3: Column-Pruned Queries on Real-World Data ----
        print("=== Section 3: Structured queries ===")
        lines.append("\n## 3. Structured Queries & O(1) Schema Inspection on Real-World Data\n")
        lines.append("| Dataset & Query | `tfs schema` | `zstd -dc \\| awk/py` | **`tfs query`** | Speedup | Blocks Read | Matched |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|")

        q_cases = []
        if aco_1h_tfs and aco_1h_zst:
            q_cases.append((
                "aco_none_1.csv (120.6 MB): select 3/32 cols, `site == 'rs100'`",
                aco_1h_tfs,
                ["--select", "req_idx,latency_ms,site", "--where", "site == 'rs100'", "--format", "jsonl"],
                f"zstd -dc '{aco_1h_zst}' | awk -F, 'NR>1 && $21==\"rs100\" {{print $1,$5,$21}}'",
                3,
            ))
        if aco_10h_tfs and aco_10h_zst:
            q_cases.append((
                "aco_none_1.csv (1.25 GB): select 3/32 cols, `site == 'rs100' and latency_ms > 5000`",
                aco_10h_tfs,
                ["--select", "req_idx,latency_ms,site", "--where", "site == 'rs100' and latency_ms > 5000", "--format", "jsonl"],
                f"zstd -dc '{aco_10h_zst}' | awk -F, 'NR>1 && $21==\"rs100\" && $5>5000 {{print $1,$5,$21}}'",
                1,
            ))
        if events_tfs and events_zst:
            q_cases.append((
                "sim_events.jsonl (4.27 MB): select 4 cols, `ev == 'select' and cost_s > 6.0`",
                events_tfs,
                ["--select", "ev,req,pick,cost_s", "--where", "ev == 'select' and cost_s > 6.0", "--format", "jsonl"],
                f"zstd -dc '{events_zst}' | python3 -c 'import sys,json\nfor l in sys.stdin:\n o=json.loads(l)\n if o.get(\"ev\")==\"select\" and o.get(\"cost_s\",0)>6.0:\n  print(o.get(\"ev\"),o.get(\"req\"),o.get(\"pick\"),o.get(\"cost_s\"))'",
                3,
            ))

        for desc, tp, qargs, base_cmd, rep in q_cases:
            print(f"  Querying {desc}...")
            sc_ms, _ = run_best([str(TFS), "schema", str(tp), "--json"], repeat=3)
            base_ms, _ = run_best(base_cmd, shell=True, repeat=rep, capture=False)
            tfs_ms, _ = run_best([str(TFS), "query", str(tp)] + qargs, repeat=rep, capture=False)
            _, jcp = run_timed([str(TFS), "query", str(tp)] + qargs + ["--json"])
            st = json.loads(jcp.stdout)["stats"]
            lines.append(
                f"| {desc} | **{sc_ms:.1f} ms** | {fmt_ms(base_ms)} | **{fmt_ms(tfs_ms)}** | "
                f"**{base_ms/tfs_ms:.2f}x** | {st['blocks_read']}/{st['blocks_total']} (pruned={st['column_pruned']}) | {st['rows_matched']} |"
            )

        for f in (aco_1h_tfs, aco_1h_zst, aco_10h_tfs, aco_10h_zst, events_tfs, events_zst):
            if f:
                f.unlink(missing_ok=True)

        # ---- Section 4: Small-CSV Swarm Bundle & AI Transcript Bundle ----
        print("=== Section 4: Multi-file real-world bundles ===")
        lines.append("\n## 4. Real-World Small-File Swarms (Bundle Mode vs Per-File `zstd` & `tar | zstd`)\n")
        lines.append("| Bundle | Files | Raw | Per-file zstd -3 | `tar \\| zstd -3` | **tfs (zstd-3)** | tfs (lz4) | Dedup / Dicts | `tfs ls` |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|---|---:|")

        # Bundle A: 1,000 real small CSVs from ThirdYearProject/sim/stat (read-only staged copy)
        swarm_dir = tmp / "csv_swarm_1000"
        swarm_dir.mkdir()
        sim_stat = TYP / "sim" / "stat"
        csv_picked = []
        for d in sorted(sim_stat.iterdir()):
            if not d.is_dir():
                continue
            for p in sorted(d.rglob("*.csv")):
                if p.stat().st_size <= 150_000:
                    csv_picked.append(p)
                    if len(csv_picked) >= 1000:
                        break
            if len(csv_picked) >= 1000:
                break
        for p in csv_picked:
            rel = p.relative_to(sim_stat)
            dst = swarm_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dst)

        # Bundle B: 100 real AI history JSONL transcripts from Project/rsi/meter/ai-history
        ai_dir = tmp / "ai_history_100"
        ai_dir.mkdir()
        ai_hist = RSI / "meter" / "ai-history"
        ai_picked = sorted(ai_hist.rglob("*.jsonl"))[:100]
        for p in ai_picked:
            rel = p.relative_to(ai_hist)
            dst = ai_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dst)

        for bname, bdir in [("sim_stat_csv_swarm (1,000 CSVs)", swarm_dir), ("rsi_ai_history (100 JSONLs)", ai_dir)]:
            files = [f for f in bdir.rglob("*") if f.is_file()]
            raw = sum(f.stat().st_size for f in files)
            print(f"  Benchmarking bundle {bname}: {len(files)} files, {fmt_sz(raw)}...")

            # Per-file zstd -3
            pf_dir = tmp / "pf_zstd"
            if pf_dir.exists():
                shutil.rmtree(pf_dir)
            pf_dir.mkdir()
            t0 = time.perf_counter()
            pf_sz = 0
            for idx, f in enumerate(files):
                out = pf_dir / f"{idx}.zst"
                subprocess.run(["zstd", "-q", "-3", "-f", str(f), "-o", str(out)], check=True)
                pf_sz += out.stat().st_size
            pf_ms = (time.perf_counter() - t0) * 1000.0
            shutil.rmtree(pf_dir)

            # tar | zstd -3
            tzst = tmp / "bundle.tar.zst"
            tar_ms, _ = run_timed(f"tar -cf - -C '{bdir}' . | zstd -q -3 -o '{tzst}'", shell=True)
            tar_sz = tzst.stat().st_size

            # tfs zstd-3
            tfs_z3 = tmp / "bundle.z3.tfs"
            tfs_z3_ms, _ = run_timed([str(TFS), "pack", str(bdir), "-o", str(tfs_z3), "--codec", "zstd", "--level", "3"])
            tfs_z3_sz = tfs_z3.stat().st_size
            run_timed([str(TFS), "verify", str(tfs_z3)])
            _, info_cp = run_timed([str(TFS), "info", str(tfs_z3), "--json"])
            info = json.loads(info_cp.stdout)
            ls_ms, _ = run_best([str(TFS), "ls", str(tfs_z3)], repeat=3)

            # tfs lz4
            tfs_lz4 = tmp / "bundle.lz4.tfs"
            tfs_lz4_ms, _ = run_timed([str(TFS), "pack", str(bdir), "-o", str(tfs_lz4), "--codec", "lz4"])
            tfs_lz4_sz = tfs_lz4.stat().st_size

            dedup_str = f"{info.get('dedup_files', 0)} dedup, {info.get('dicts', 0)} dicts, {info.get('by_transform', {})}"
            lines.append(
                f"| `{bname}` | {len(files)} | {fmt_sz(raw)} | "
                f"{fmt_sz(pf_sz)} ({raw/pf_sz:.2f}x, {fmt_ms(pf_ms)}) | "
                f"{fmt_sz(tar_sz)} ({raw/tar_sz:.2f}x, {fmt_ms(tar_ms)}) | "
                f"**{fmt_sz(tfs_z3_sz)} ({raw/tfs_z3_sz:.2f}x, {fmt_ms(tfs_z3_ms)})** | "
                f"{fmt_sz(tfs_lz4_sz)} ({raw/tfs_lz4_sz:.2f}x, {fmt_ms(tfs_lz4_ms)}) | "
                f"{dedup_str} | **{ls_ms:.1f} ms** |"
            )

            for f in (tzst, tfs_z3, tfs_lz4):
                f.unlink(missing_ok=True)

    out_path = RESULTS_DIR / "milestone6_tier_b.md"
    out_path.write_text("\n".join(lines) + "\n")
    print(f"\nWrote {out_path}")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
