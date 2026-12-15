#!/usr/bin/env python3
"""Milestone 3 full Tier A benchmark with fair wall-clock timings for zstd, xz, tar|zstd, and tfs."""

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


def run_timed(cmd: list[str], shell: bool = False) -> tuple[float, subprocess.CompletedProcess]:
    t0 = time.perf_counter()
    cp = subprocess.run(cmd, capture_output=True, text=True, check=True, shell=shell)
    return (time.perf_counter() - t0) * 1000.0, cp


def dir_stats(p: Path) -> tuple[int, int]:
    files = [f for f in p.rglob("*") if f.is_file()]
    return sum(f.stat().st_size for f in files), len(files)


def main():
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    lines = ["# Milestone 3 Benchmark — Format-Aware Reversible Transforms (Tier A)\n"]

    single_targets = [
        DATA_DIR / "synth" / "nginx_access.log",
        DATA_DIR / "synth" / "app_structured.log",
        DATA_DIR / "synth" / "saas_analytics.csv",
        DATA_DIR / "synth" / "market_ohlcv.csv",
        DATA_DIR / "synth" / "torture_edge_cases.csv",
        DATA_DIR / "synth" / "otel_events.jsonl",
        DATA_DIR / "synth" / "agent_transcripts.jsonl",
        DATA_DIR / "synth" / "prose_docs.txt",
        DATA_DIR / "synth" / "random_blob.bin",
        DATA_DIR / "real" / "csv" / "ieee_oui.csv",
        DATA_DIR / "real" / "csv" / "matplotlib_stocks.csv",
        DATA_DIR / "real" / "logs" / "dpkg.log",
        DATA_DIR / "real" / "logs" / "Xorg.0.log",
        DATA_DIR / "real" / "json" / "vscode_telemetry_core.json",
        DATA_DIR / "real" / "json" / "iso_639-3.json",
        DATA_DIR / "real" / "text" / "american_english_wordlist.txt",
    ]

    lines.append("## 1. Single Files (Compression Ratio, Transform Used & Wall-Clock Pack Time)\n")
    lines.append(
        "| Dataset | Raw | zstd -3 | zstd -19 | xz -6 | **tfs strict (zstd-3)** | **tfs strict (xz-6)** | Transform | Verify |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|---|---|")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        for p in single_targets:
            name = str(p.relative_to(DATA_DIR))
            raw = p.stat().st_size

            # Fair tool-call baselines
            z3_out = tmp / f"{p.name}.z3"
            z3_ms, _ = run_timed(["zstd", "-q", "-3", "-f", str(p), "-o", str(z3_out)])
            z3_sz = z3_out.stat().st_size

            z19_out = tmp / f"{p.name}.z19"
            z19_ms, _ = run_timed(["zstd", "-q", "-19", "-f", str(p), "-o", str(z19_out)])
            z19_sz = z19_out.stat().st_size

            xz_out = tmp / f"{p.name}.xz"
            t0 = time.perf_counter()
            with xz_out.open("wb") as fo:
                subprocess.run(["xz", "-6", "-k", "-c", str(p)], stdout=fo, check=True)
            xz_ms = (time.perf_counter() - t0) * 1000.0
            xz_sz = xz_out.stat().st_size

            # tfs strict (zstd -3)
            tfs_z3 = tmp / f"{p.name}.z3.tfs"
            tz_ms, _ = run_timed([str(TFS), "pack", str(p), "-o", str(tfs_z3), "--codec", "zstd", "--level", "3"])
            tz_sz = tfs_z3.stat().st_size
            _, info_cp = run_timed([str(TFS), "info", str(tfs_z3), "--json"])
            info = json.loads(info_cp.stdout)
            tr_str = ",".join(sorted(info["by_transform"].keys()))
            run_timed([str(TFS), "verify", str(tfs_z3)])

            # tfs strict (xz -6)
            tfs_xz = tmp / f"{p.name}.xz.tfs"
            tx_ms, _ = run_timed([str(TFS), "pack", str(p), "-o", str(tfs_xz), "--codec", "xz", "--level", "6"])
            tx_sz = tfs_xz.stat().st_size
            run_timed([str(TFS), "verify", str(tfs_xz)])

            lines.append(
                f"| `{name}` | {fmt_sz(raw)} | "
                f"{fmt_sz(z3_sz)} ({raw/z3_sz:.2f}x, {z3_ms:.0f}ms) | "
                f"{fmt_sz(z19_sz)} ({raw/z19_sz:.2f}x, {z19_ms:.0f}ms) | "
                f"{fmt_sz(xz_sz)} ({raw/xz_sz:.2f}x, {xz_ms:.0f}ms) | "
                f"**{fmt_sz(tz_sz)} ({raw/tz_sz:.2f}x, {tz_ms:.0f}ms)** | "
                f"**{fmt_sz(tx_sz)} ({raw/tx_sz:.2f}x, {tx_ms:.0f}ms)** | "
                f"`{tr_str}` | PASS |"
            )

            for f in (z3_out, z19_out, xz_out, tfs_z3, tfs_xz):
                f.unlink(missing_ok=True)

        # Semantic opt-in comparison on structured datasets
        lines.append("\n## 2. Opt-In `--semantic` Mode Comparison (zstd -3)\n")
        lines.append("| Dataset | Raw | zstd -3 | tfs strict (zstd-3) | **tfs --semantic (zstd-3)** |")
        lines.append("|---|---:|---:|---:|---:|")
        for rel in [
            "synth/saas_analytics.csv",
            "synth/market_ohlcv.csv",
            "synth/torture_edge_cases.csv",
            "real/csv/matplotlib_stocks.csv",
            "synth/otel_events.jsonl",
            "synth/agent_transcripts.jsonl",
        ]:
            p = DATA_DIR / rel
            raw = p.stat().st_size
            z3_out = tmp / "sem.z3"
            run_timed(["zstd", "-q", "-3", "-f", str(p), "-o", str(z3_out)])
            z3_sz = z3_out.stat().st_size

            tfs_s = tmp / "strict.tfs"
            run_timed([str(TFS), "pack", str(p), "-o", str(tfs_s), "--codec", "zstd", "--level", "3"])
            s_sz = tfs_s.stat().st_size

            tfs_m = tmp / "sem.tfs"
            run_timed([str(TFS), "pack", str(p), "-o", str(tfs_m), "--codec", "zstd", "--level", "3", "--mode", "semantic"])
            m_sz = tfs_m.stat().st_size
            run_timed([str(TFS), "verify", str(tfs_m)])

            lines.append(
                f"| `{rel}` | {fmt_sz(raw)} | {fmt_sz(z3_sz)} ({raw/z3_sz:.2f}x) | "
                f"{fmt_sz(s_sz)} ({raw/s_sz:.2f}x) | **{fmt_sz(m_sz)} ({raw/m_sz:.2f}x)** |"
            )

        # Nested Small-File Trees with FAIR wall-clock timings for pure tar|zstd / tar|xz / per-file zstd!
        lines.append("\n## 3. Nested Small-File Trees — Fair Size & Wall-Clock Pack/Query Comparison\n")
        lines.append(
            "| Dataset | Files | Raw | Per-file zstd -3 | `tar \\| zstd -3` | `tar \\| xz -6` | **tfs (zstd-3)** | **tfs (lz4)** | **tfs (xz-6)** |"
        )
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")

        query_rows = []
        tree_targets = [
            ("synth/project_tree/", DATA_DIR / "synth" / "project_tree"),
            ("real/tree_vscode_ext/", DATA_DIR / "real" / "tree_vscode_ext"),
            ("real/tree_cargo_manifests/", DATA_DIR / "real" / "tree_cargo_manifests"),
        ]
        for name, path in tree_targets:
            raw, nfiles = dir_stats(path)

            # Pure per-file zstd -3 preserving full directory structure (relative paths -> no collisions!)
            pf_dir = tmp / f"pf_{path.name}"
            pf_dir.mkdir(exist_ok=True)
            rel_files = [str(f.relative_to(path)) for f in path.rglob("*") if f.is_file()]
            t0 = time.perf_counter()
            subprocess.run(
                ["zstd", "-q", "-3", "-f", "--output-dir-mirror", str(pf_dir)] + rel_files,
                cwd=str(path),
                check=True,
            )
            pf_ms = (time.perf_counter() - t0) * 1000.0
            pf_sz = sum(f.stat().st_size for f in pf_dir.rglob("*") if f.is_file())

            # Pure `tar -cf - | zstd -3`
            tz_out = tmp / f"{path.name}.tar.zst"
            tz_ms, _ = run_timed(
                f"tar -cf - -C '{path.parent}' '{path.name}' | zstd -q -3 -o '{tz_out}'",
                shell=True,
            )
            tz_sz = tz_out.stat().st_size

            # Pure `tar -cf - | xz -6`
            tx_out = tmp / f"{path.name}.tar.xz"
            tx_ms, _ = run_timed(
                f"tar -cf - -C '{path.parent}' '{path.name}' | xz -6 > '{tx_out}'",
                shell=True,
            )
            tx_sz = tx_out.stat().st_size

            # tfs (zstd -3, lz4, xz -6)
            tfs_z = tmp / f"{path.name}_zstd.tfs"
            tfs_z_ms, _ = run_timed([str(TFS), "pack", str(path), "-o", str(tfs_z), "--codec", "zstd", "--level", "3"])
            tfs_z_sz = tfs_z.stat().st_size
            run_timed([str(TFS), "verify", str(tfs_z)])

            tfs_l = tmp / f"{path.name}_lz4.tfs"
            tfs_l_ms, _ = run_timed([str(TFS), "pack", str(path), "-o", str(tfs_l), "--codec", "lz4"])
            tfs_l_sz = tfs_l.stat().st_size

            tfs_x = tmp / f"{path.name}_xz.tfs"
            tfs_x_ms, _ = run_timed([str(TFS), "pack", str(path), "-o", str(tfs_x), "--codec", "xz", "--level", "6"])
            tfs_x_sz = tfs_x.stat().st_size

            # Fair direct-query latency: `tfs ls` vs `tar --zstd -tf`, `tfs grep` vs `tar --zstd -xO | grep`
            tar_ls_ms, _ = run_timed(["tar", "--zstd", "-tf", str(tz_out)])
            tfs_ls_ms, _ = run_timed([str(TFS), "ls", str(tfs_z)])
            tar_grep_ms, _ = run_timed(
                f"tar --zstd -xOf '{tz_out}' | grep -F -m 20 'version' >/dev/null || true",
                shell=True,
            )
            tfs_grep_ms, _ = run_timed([str(TFS), "grep", "-F", "version", str(tfs_z), "--max-matches", "20"])
            query_rows.append((name, tar_ls_ms, tfs_ls_ms, tar_grep_ms, tfs_grep_ms))

            lines.append(
                f"| `{name}` | {nfiles:,} | {fmt_sz(raw)} | "
                f"{fmt_sz(pf_sz)} ({raw/pf_sz:.2f}x, {pf_ms:.0f}ms) | "
                f"{fmt_sz(tz_sz)} ({raw/tz_sz:.2f}x, {tz_ms:.0f}ms) | "
                f"{fmt_sz(tx_sz)} ({raw/tx_sz:.2f}x, {tx_ms:.0f}ms) | "
                f"**{fmt_sz(tfs_z_sz)} ({raw/tfs_z_sz:.2f}x, {tfs_z_ms:.0f}ms)** | "
                f"{fmt_sz(tfs_l_sz)} ({raw/tfs_l_sz:.2f}x, {tfs_l_ms:.0f}ms) | "
                f"{fmt_sz(tfs_x_sz)} ({raw/tfs_x_sz:.2f}x, {tfs_x_ms:.0f}ms) |"
            )

        lines.append("\n## 4. Direct Inspection & Search Latency (`tar --zstd` vs `tfs`)\n")
        lines.append("| Bundle | `tar --zstd -tf` | **`tfs ls`** | `tar --zstd -xOf \\| grep` | **`tfs grep -F`** |")
        lines.append("|---|---:|---:|---:|---:|")
        for name, tar_ls, tfs_ls, tar_g, tfs_g in query_rows:
            lines.append(f"| `{name}` | {tar_ls:.1f} ms | **{tfs_ls:.1f} ms** | {tar_g:.1f} ms | **{tfs_g:.1f} ms** |")

    report = "\n".join(lines) + "\n"
    (RESULTS_DIR / "milestone3_tier_a.md").write_text(report)
    print(report)


if __name__ == "__main__":
    main()
