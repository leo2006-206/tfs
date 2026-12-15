"""Isolated bwrap sandbox runner for blind agent-as-user CLI evaluation using `agy`."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fixtures import GEMINI_ROOT, SHARED_DIR, prepare_arm_corrupt_check
from task_server import TaskHarnessState, TaskSocketServer

EVAL_DIR = Path(__file__).resolve().parent
TASKCTL_SCRIPT = EVAL_DIR / "taskctl.py"


@dataclass(frozen=True)
class ArmConfig:
    name: str
    tool_cmd: str
    host_bin: Path
    expose_in_work_bin: bool = True
    description: str = ""


def get_arms() -> dict[str, ArmConfig]:
    home = Path.home()
    return {
        "gemini-tfs": ArmConfig(
            name="gemini-tfs",
            tool_cmd="tfs",
            host_bin=GEMINI_ROOT / "target" / "release" / "tfs",
            expose_in_work_bin=True,
            description="Gemini tfs (release build)",
        ),
        "claude-tfs": ArmConfig(
            name="claude-tfs",
            tool_cmd="tfs",
            host_bin=SHARED_DIR / "claude-tfs" / "tfs",
            expose_in_work_bin=True,
            description="Claude tfs (pinned commit 3ce4832, m0-08)",
        ),
        "zstd": ArmConfig(
            name="zstd",
            tool_cmd="zstd",
            host_bin=Path("/usr/bin/zstd"),
            expose_in_work_bin=False,
            description="zstd (standard Unix CLI)",
        ),
        "ouch": ArmConfig(
            name="ouch",
            tool_cmd="ouch",
            host_bin=home / ".local" / "bin" / "ouch",
            expose_in_work_bin=True,
            description="ouch 0.8.3 (modern unified compression CLI)",
        ),
        "duckdb": ArmConfig(
            name="duckdb",
            tool_cmd="duckdb",
            host_bin=home / ".local" / "bin" / "duckdb",
            expose_in_work_bin=True,
            description="DuckDB v2.0.1 CLI (columnar/SQL engine)",
        ),
    }


def build_agent_prompt(tool_cmd: str) -> str:
    return (
        f"You are evaluating the CLI tool `{tool_cmd}` as a first-time user in a sandboxed workspace.\n\n"
        "Environment:\n"
        f"- Primary tool under test: `{tool_cmd}` (explore its built-in `--help` / subcommand help directly; no external manual is provided).\n"
        "- Test input files (read-only): `/work/data/`\n"
        "- Writable output directory: `/work/workspace/` (keep all created archives and output files here).\n"
        "- Standard Unix tools (`tar`, `grep`, `awk`, `sed`, `head`, `tail`, `wc`, `python3`, `sha256sum`, etc.) are available if needed.\n\n"
        "Sequential task protocol (`taskctl` is on PATH):\n"
        "1. Run `taskctl current` to read your current task.\n"
        f"2. Attempt the task using `{tool_cmd}` natively first whenever possible.\n"
        "   - If solved with native features of the tool, submit with `--mode native`.\n"
        "   - If the tool lacks a native operation and you solve it by piping/composing with standard Unix tools, submit with `--mode workaround`.\n"
        "   - If the tool cannot perform the task natively and no clean non-temp workaround applies, run `taskctl missing --reason \"...\" --notes \"...\" --feeling \"...\"`.\n"
        "3. Every `submit` and `missing` call MUST include:\n"
        "   - `--notes`: concise technical evaluation notes (what worked cleanly, confusing flags/errors, help gaps, friction).\n"
        "   - `--feeling`: a short 1-line candid impression of how the tool felt on this task.\n"
        "4. Repeat `taskctl current` -> solve -> `taskctl submit`/`missing` one task at a time until `ALL TASKS COMPLETE`.\n"
        "5. Finish by running `taskctl wrapup --summary \"...\" --feeling \"...\"` summarizing overall ergonomics, strengths, and friction points.\n\n"
        "Begin now by running `taskctl current`."
    )


def _parse_ndjson(raw_stdout: str) -> list[dict[str, Any]]:
    events = []
    for line in raw_stdout.splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                events.append(obj)
        except ValueError:
            continue
    return events


def _extract_agy_result(events: list[dict[str, Any]]) -> dict[str, Any]:
    conv_id = None
    result_ev = None
    for ev in events:
        if ev.get("conversation_id") and not conv_id:
            conv_id = ev["conversation_id"]
        if ev.get("event") == "result":
            result_ev = ev
    res = (result_ev or {}).get("result") or {}
    return {
        "conversation_id": res.get("conversation_id") or conv_id,
        "status": res.get("status"),
        "error": res.get("error"),
        "response": res.get("response", ""),
        "usage": res.get("usage") or {},
    }


def harvest_transcript(
    conversation_id: str | None,
    agy_home: Path,
    arm_out_dir: Path,
) -> dict[str, Any]:
    """Copy `transcript_full.jsonl` & render a structured `thinking_log.md` + step telemetry."""
    stats: dict[str, Any] = {
        "transcript_found": False,
        "planner_turns": 0,
        "thinking_blocks": 0,
        "tool_calls_total": 0,
        "shell_commands": [],
        "input_tokens": 0,
        "cache_read_tokens": 0,
        "output_tokens": 0,
    }
    if not conversation_id or not re.fullmatch(r"[A-Za-z0-9_-]+", conversation_id):
        return stats

    log_dir = agy_home / "brain" / conversation_id / ".system_generated" / "logs"
    full_src = log_dir / "transcript_full.jsonl"
    compact_src = log_dir / "transcript.jsonl"
    src = full_src if full_src.is_file() else compact_src
    if not src.is_file():
        return stats

    stats["transcript_found"] = True
    dst_full = arm_out_dir / "transcript_full.jsonl"
    shutil.copy2(src, dst_full)
    if compact_src.is_file() and compact_src != src:
        shutil.copy2(compact_src, arm_out_dir / "transcript.jsonl")

    md_lines = [
        f"# Agent Thinking & Command Log (`{arm_out_dir.name}`)",
        f"- **Conversation ID:** `{conversation_id}`\n",
    ]
    for raw_line in src.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            step = json.loads(raw_line)
        except ValueError:
            continue
        if not isinstance(step, dict):
            continue
        if step.get("type") != "PLANNER_RESPONSE":
            continue

        stats["planner_turns"] += 1
        stats["input_tokens"] += int(step.get("input_tokens") or 0)
        stats["cache_read_tokens"] += int(step.get("cache_read_tokens") or 0)
        stats["output_tokens"] += int(step.get("output_tokens") or 0)

        step_idx = step.get("step_index")
        ts = step.get("created_at", "")
        thinking = (step.get("thinking") or "").strip()
        tool_calls = step.get("tool_calls") or []
        stats["tool_calls_total"] += len(tool_calls)

        cmds_this_step = []
        for tc in tool_calls:
            if not isinstance(tc, dict):
                continue
            name = tc.get("name", "")
            args = tc.get("args") or {}
            cmd_raw = args.get("CommandLine") or args.get("command") or ""
            if isinstance(cmd_raw, str) and cmd_raw.startswith('"') and cmd_raw.endswith('"'):
                try:
                    cmd_raw = json.loads(cmd_raw)
                except ValueError:
                    pass
            if cmd_raw:
                stats["shell_commands"].append(cmd_raw)
                cmds_this_step.append(f"`{name}`: `{cmd_raw}`")
            else:
                cmds_this_step.append(f"`{name}`")

        if thinking or cmds_this_step:
            md_lines.append(f"## Step {step_idx} ({ts})")
            if thinking:
                stats["thinking_blocks"] += 1
                md_lines.append("**Thinking Summary:**")
                md_lines.append(f"> {thinking.replace(chr(10), chr(10) + '> ')}\n")
            if cmds_this_step:
                md_lines.append("**Tool Calls:**")
                for c in cmds_this_step:
                    md_lines.append(f"- {c}")
                md_lines.append("")

    (arm_out_dir / "thinking_log.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return stats


def _build_bwrap_cmd(
    *,
    arm: ArmConfig,
    host_data: Path,
    host_workspace: Path,
    host_work_bin: Path,
    host_xdg_cfg: Path,
    host_sock: Path,
    agy_bin: Path,
    agy_home: Path,
    model: str,
    timeout_s: int,
) -> list[str]:
    home = str(Path.home())
    uid = os.getuid()
    bus = f"/run/user/{uid}/bus"

    cmd = [
        "bwrap",
        "--unshare-all",
        "--share-net",
        "--die-with-parent",
        "--new-session",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/etc", "/etc",
        "--ro-bind-try", "/opt", "/opt",
        "--ro-bind-try", "/sys", "/sys",
    ]
    for name in ("bin", "sbin", "lib", "lib32", "lib64"):
        p = Path("/") / name
        if p.is_symlink():
            cmd += ["--symlink", os.readlink(p), str(p)]
        elif p.exists():
            cmd += ["--ro-bind", str(p), str(p)]

    cmd += [
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/home",
        "--tmpfs", "/tmp",
        "--tmpfs", "/run",
        "--ro-bind-try", "/run/systemd/resolve", "/run/systemd/resolve",
        # Bind agy binary & state so auth + transcript_full.jsonl work cleanly
        "--bind", str(agy_home), str(agy_home),
        "--ro-bind", str(agy_bin.resolve()), f"{home}/.local/bin/agy",
        # Sandbox workspace mounts
        "--ro-bind", str(host_data), "/work/data",
        "--bind", str(host_workspace), "/work/workspace",
        "--ro-bind", str(host_work_bin), "/work/bin",
        "--bind", str(host_xdg_cfg), "/work/xdg_config",
        "--ro-bind", str(host_sock), "/run/eval/taskctl.sock",
        "--chdir", "/work/workspace",
        "--clearenv",
        "--setenv", "HOME", home,
        "--setenv", "XDG_CONFIG_HOME", "/work/xdg_config",
        "--setenv", "USER", os.environ.get("USER", "leowong"),
        "--setenv", "LANG", "C.UTF-8",
        "--setenv", "TERM", "dumb",
        "--setenv", "EVAL_TASKCTL_SOCK", "/run/eval/taskctl.sock",
        "--setenv", "PATH", f"/work/bin:{home}/.local/bin:/usr/local/bin:/usr/bin:/bin",
    ]
    if os.path.exists(bus):
        cmd += [
            "--bind", bus, bus,
            "--setenv", "DBUS_SESSION_BUS_ADDRESS", f"unix:path={bus}",
        ]

    cmd += [
        "--",
        f"{home}/.local/bin/agy",
        "--input-format", "stream-json",
        "--output-format", "stream-json",
        "--model", model,
        "--dangerously-skip-permissions",
        "--disable-slash-commands",
        "--print-timeout", f"{timeout_s}s",
        "-p=",
    ]
    return cmd


def run_arm(
    *,
    arm: ArmConfig,
    base_data_dir: Path,
    ground_truth: dict[str, Any],
    run_dir: Path,
    model: str,
    smoke: bool = False,
    timeout_s: int = 900,
) -> dict[str, Any]:
    """Execute one isolated blind-agent arm sequentially and save all telemetry."""
    if not arm.host_bin.is_file():
        raise FileNotFoundError(f"Tool binary missing for arm '{arm.name}': {arm.host_bin}")

    arm_out_dir = run_dir / arm.name
    arm_out_dir.mkdir(parents=True, exist_ok=True)
    results_jsonl = arm_out_dir / "task_results.jsonl"
    if results_jsonl.exists():
        results_jsonl.unlink()

    agy_home = Path.home() / ".gemini" / "antigravity-cli"
    agy_bin = Path.home() / ".local" / "bin" / "agy"

    with tempfile.TemporaryDirectory(prefix=f"tfs_eval_{arm.name}_") as td_str:
        td = Path(td_str)
        arm_data = td / "data"
        shutil.copytree(base_data_dir, arm_data)
        corrupt_stem = prepare_arm_corrupt_check(arm.name, arm.host_bin, arm_data)

        arm_workspace = td / "workspace"
        arm_workspace.mkdir()
        arm_xdg = td / "xdg_config"
        arm_xdg.mkdir()
        arm_bin = td / "bin"
        arm_bin.mkdir()

        # Mount taskctl client and ONLY this arm's tool binary into /work/bin
        taskctl_dst = arm_bin / "taskctl"
        shutil.copy2(TASKCTL_SCRIPT, taskctl_dst)
        os.chmod(taskctl_dst, 0o755)

        if arm.expose_in_work_bin:
            tool_dst = arm_bin / arm.tool_cmd
            shutil.copy2(arm.host_bin.resolve(), tool_dst)
            os.chmod(tool_dst, 0o755)

        sock_path = td / "taskctl.sock"
        state = TaskHarnessState(
            arm_name=arm.name,
            tool_label=arm.tool_cmd,
            host_workspace=arm_workspace,
            results_jsonl=results_jsonl,
            ground_truth=ground_truth,
            corrupt_stem=corrupt_stem,
            smoke=smoke,
        )
        server = TaskSocketServer(sock_path, state)
        server.start()

        prompt = build_agent_prompt(arm.tool_cmd)
        stdin_line = json.dumps({"event": "user", "message": {"content": prompt}}, ensure_ascii=False) + "\n"
        cmd = _build_bwrap_cmd(
            arm=arm,
            host_data=arm_data,
            host_workspace=arm_workspace,
            host_work_bin=arm_bin,
            host_xdg_cfg=arm_xdg,
            host_sock=sock_path,
            agy_bin=agy_bin,
            agy_home=agy_home,
            model=model,
            timeout_s=timeout_s,
        )

        t0 = time.monotonic()
        timed_out = False
        try:
            cp = subprocess.run(
                cmd,
                input=stdin_line,
                capture_output=True,
                text=True,
                timeout=timeout_s + 30,
            )
            rc = cp.returncode
            raw_stdout = cp.stdout
            raw_stderr = cp.stderr
        except subprocess.TimeoutExpired as e:
            timed_out = True
            rc = 124
            raw_stdout = (e.stdout or b"").decode("utf-8", errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
            raw_stderr = (e.stderr or b"").decode("utf-8", errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        finally:
            server.stop()

        wall_s = round(time.monotonic() - t0, 2)

        (arm_out_dir / "stream_events.jsonl").write_text(raw_stdout, encoding="utf-8")
        if raw_stderr:
            (arm_out_dir / "stderr.log").write_text(raw_stderr, encoding="utf-8")

        events = _parse_ndjson(raw_stdout)
        parsed = _extract_agy_result(events)
        t_stats = harvest_transcript(parsed.get("conversation_id"), agy_home, arm_out_dir)

        counts = {"pass_native": 0, "pass_workaround": 0, "missing": 0, "failed": 0}
        for r in state.records:
            st = r.get("status", "failed")
            if st in counts:
                counts[st] += 1

        metrics = {
            "arm": arm.name,
            "tool_cmd": arm.tool_cmd,
            "description": arm.description,
            "model": model,
            "smoke": smoke,
            "exit_code": rc,
            "timed_out": timed_out,
            "wall_seconds": wall_s,
            "conversation_id": parsed.get("conversation_id"),
            "agy_status": parsed.get("status"),
            "agy_error": parsed.get("error"),
            "agy_usage": parsed.get("usage"),
            "total_tasks": len(state.tasks),
            "completed_tasks": len(state.records),
            "counts": counts,
            "wrapup": state.wrapup,
            "transcript_stats": {k: v for k, v in t_stats.items() if k != "shell_commands"},
            "shell_command_count": len(t_stats.get("shell_commands", [])),
            "tasks": state.records,
        }
        (arm_out_dir / "metrics.json").write_text(
            json.dumps(metrics, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return metrics
