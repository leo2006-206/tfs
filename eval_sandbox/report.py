"""Side-by-side Markdown report generator & shared/results exporter."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from fixtures import SHARED_DIR


def _fmt_ratio(extra: dict[str, Any] | None) -> str:
    if not extra or "ratio" not in extra:
        return "-"
    kb = extra["compressed_bytes"] / 1024.0
    if kb >= 1024.0:
        sz = f"{kb / 1024.0:.2f} MB"
    else:
        sz = f"{kb:.1f} KB"
    return f"{extra['ratio']:.2f}x ({sz})"


def generate_report(run_dir: Path, all_metrics: list[dict[str, Any]]) -> Path:
    lines: list[str] = []
    model = all_metrics[0]["model"] if all_metrics else "unknown"
    smoke = all_metrics[0].get("smoke", False) if all_metrics else False
    mode_tag = "Smoke Test" if smoke else "Full Comparative Run"

    lines.append(f"# Agent-as-User Sandboxed CLI Evaluation — {mode_tag}\n")
    lines.append(f"- **Run ID:** `{run_dir.name}`")
    lines.append(f"- **Agent Model:** `{model}` (`agy`, isolated `bwrap` sandbox, zero external guides)")
    arms_str = ", ".join(f"`{m['arm']}`" for m in all_metrics)
    lines.append(f"- **Arms Evaluated:** {arms_str}\n")

    # 1. Executive Summary Table
    lines.append("## 1. Summary Comparison\n")
    lines.append(
        "| Arm | Native Pass | Workaround | Missing | Failed | Wall Time | Turns | Tool Calls | Thinking Blocks | T01 Ratio | T02 Bundle Ratio |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")

    for m in all_metrics:
        c = m["counts"]
        ts = m.get("transcript_stats", {})
        t_by_id = {t["task_id"]: t for t in m.get("tasks", [])}
        t01_r = _fmt_ratio((t_by_id.get("T01_pack_single") or {}).get("extra"))
        t02_r = _fmt_ratio((t_by_id.get("T02_pack_bundle") or {}).get("extra"))
        lines.append(
            f"| `{m['arm']}` | **{c['pass_native']}** | {c['pass_workaround']} | {c['missing']} | {c['failed']} "
            f"| {m['wall_seconds']:.1f}s | {ts.get('planner_turns', 0)} | {ts.get('tool_calls_total', 0)} "
            f"| {ts.get('thinking_blocks', 0)} | {t01_r} | {t02_r} |"
        )
    lines.append("")

    # 2. Task-by-Task Matrix
    lines.append("## 2. Per-Task Matrix\n")
    arm_names = [m["arm"] for m in all_metrics]
    header = "| Task | " + " | ".join(f"`{a}`" for a in arm_names) + " |"
    sep = "|---|" + "|".join("---" for _ in arm_names) + "|"
    lines.append(header)
    lines.append(sep)

    # Preserve task order from first arm
    task_ids: list[str] = []
    for m in all_metrics:
        for t in m.get("tasks", []):
            if t["task_id"] not in task_ids:
                task_ids.append(t["task_id"])

    badge = {
        "pass_native": "NATIVE",
        "pass_workaround": "WORKAROUND",
        "missing": "MISSING",
        "failed": "FAIL",
    }
    for tid in task_ids:
        row_cells = [f"`{tid}`"]
        for m in all_metrics:
            tmap = {t["task_id"]: t for t in m.get("tasks", [])}
            rec = tmap.get(tid)
            if not rec:
                row_cells.append("*(not reached)*")
            else:
                b = badge.get(rec["status"], rec["status"])
                row_cells.append(f"**{b}** ({rec['attempts']}a, {rec['elapsed_s']}s)")
        lines.append("| " + " | ".join(row_cells) + " |")
    lines.append("")

    # 3. Qualitative Agent Notes, Feelings & Wrap-Ups
    lines.append("## 3. Agent Qualitative Impressions & Friction Notes\n")
    for m in all_metrics:
        lines.append(f"### `{m['arm']}` ({m['description']})\n")
        wr = m.get("wrapup")
        if wr:
            lines.append(f"- **Overall Feeling:** {wr.get('feeling', '')}")
            lines.append(f"- **Overall Summary:** {wr.get('summary', '')}\n")
        else:
            lines.append("- *(No wrapup recorded.)*\n")

        lines.append("| Task | Outcome | Feeling | Notes |")
        lines.append("|---|---|---|---|")
        for t in m.get("tasks", []):
            feel = (t.get("feeling") or "").replace("|", "\\|").replace("\n", " ")
            notes = (t.get("notes") or "").replace("|", "\\|").replace("\n", " ")
            if t.get("status") == "missing" and t.get("reason"):
                reason = t["reason"].replace("|", "\\|").replace("\n", " ")
                notes = f"[reason: {reason}] {notes}"
            lines.append(f"| `{t['task_id']}` | `{t['status']}` | {feel} | {notes} |")
        lines.append("")

    report_path = run_dir / "REPORT.md"
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report_path


def export_to_shared(run_dir: Path) -> Path:
    """Copy reports, metrics, task results, and thinking logs into `shared/results/<run_id>/`."""
    dst = SHARED_DIR / "results" / run_dir.name
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True, exist_ok=True)

    for top in ("REPORT.md", "run_summary.json"):
        src = run_dir / top
        if src.is_file():
            shutil.copy2(src, dst / top)

    for arm_dir in sorted(p for p in run_dir.iterdir() if p.is_dir()):
        out_arm = dst / arm_dir.name
        out_arm.mkdir(parents=True, exist_ok=True)
        for fname in ("metrics.json", "task_results.jsonl", "thinking_log.md", "transcript_full.jsonl"):
            src = arm_dir / fname
            if src.is_file():
                shutil.copy2(src, out_arm / fname)
    return dst
