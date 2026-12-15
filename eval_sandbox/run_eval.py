#!/usr/bin/env python3
"""Main CLI entrypoint for the sandboxed agent-as-user CLI comparative evaluation."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import tempfile
from pathlib import Path

from fixtures import GEMINI_ROOT, build_base_fixtures
from report import export_to_shared, generate_report
from sandbox_runner import get_arms, run_arm


def main() -> int:
    arms_map = get_arms()
    parser = argparse.ArgumentParser(
        description="Run blind agent-as-user sandboxed comparative evaluation across CLI tools."
    )
    parser.add_argument(
        "--arms",
        nargs="+",
        default=list(arms_map.keys()),
        choices=list(arms_map.keys()),
        help="Tool arms to evaluate sequentially (default: all 5 arms)",
    )
    parser.add_argument(
        "--model",
        default="gemini-4-hydrogen-low",
        help="agy model ID (default: gemini-4-hydrogen-low; use gemini-4-neon-low for full run)",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="Run 3-task smoke subset (T01, T06, T11) to verify sandbox & logging",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=900,
        help="Per-arm wall-clock timeout in seconds (default: 900)",
    )
    parser.add_argument(
        "--run-id",
        default=None,
        help="Optional custom run directory name",
    )
    parser.add_argument(
        "--export-shared",
        action="store_true",
        help="Export REPORT.md, metrics, and thinking logs into shared/results/<run_id>/",
    )
    args = parser.parse_args()

    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
    tag = "smoke" if args.smoke else "full"
    run_id = args.run_id or f"{ts}_{tag}_{args.model}"
    run_dir = GEMINI_ROOT / "eval_runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    print(f"[eval] Building deterministic read-only fixtures (run_id={run_id})...", flush=True)
    with tempfile.TemporaryDirectory(prefix="tfs_eval_base_data_") as base_td:
        base_data_dir = Path(base_td) / "data"
        gt = build_base_fixtures(base_data_dir)
        print(
            f"[eval] Fixtures ready: single={gt['saas_raw_bytes']}B, bundle={gt['bundle_raw_bytes']}B, "
            f"T08=({gt['t08_csv_lines']}L, {gt['t08_csv_bytes']}B), T09={gt['t09_grep_count']}, "
            f"T11=({gt['t11_csv_cols']},{gt['t11_jsonl_keys']}), "
            f"T12=({gt['t12_csv_count']},{gt['t12_jsonl_count']},{gt['t12_comma_count']},{gt['t12_first_zip']})",
            flush=True,
        )

        all_metrics = []
        for arm_name in args.arms:
            arm = arms_map[arm_name]
            print(
                f"\n[eval] === Running arm '{arm.name}' ({arm.description}) | model={args.model} | smoke={args.smoke} ===",
                flush=True,
            )
            m = run_arm(
                arm=arm,
                base_data_dir=base_data_dir,
                ground_truth=gt,
                run_dir=run_dir,
                model=args.model,
                smoke=args.smoke,
                timeout_s=args.timeout,
            )
            all_metrics.append(m)
            c = m["counts"]
            ts_stats = m["transcript_stats"]
            print(
                f"[eval] Done '{arm.name}': native={c['pass_native']} workaround={c['pass_workaround']} "
                f"missing={c['missing']} failed={c['failed']} | wall={m['wall_seconds']}s | "
                f"turns={ts_stats.get('planner_turns', 0)} thinking_blocks={ts_stats.get('thinking_blocks', 0)} "
                f"transcript={ts_stats.get('transcript_found')}",
                flush=True,
            )

    (run_dir / "run_summary.json").write_text(
        json.dumps(all_metrics, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    report_path = generate_report(run_dir, all_metrics)
    print(f"\n[eval] Report written: {report_path}", flush=True)

    if args.export_shared:
        shared_dst = export_to_shared(run_dir)
        print(f"[eval] Exported to shared results: {shared_dst}", flush=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
