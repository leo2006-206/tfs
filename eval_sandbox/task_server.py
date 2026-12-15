"""Host-side Unix-socket sequential task server and deterministic verifier."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import socket
import threading
import time
from pathlib import Path
from typing import Any

from fixtures import sha256_bytes, sha256_file

MAX_ATTEMPTS = 3
SENTINEL_CONTENT = b"DO_NOT_OVERWRITE_SENTINEL_V1\n"

SMOKE_TASK_IDS = [
    "T01_pack_single",
    "T06_stdin_pack",
    "T11_schema_inspect",
]


def build_task_definitions(tool_label: str) -> list[dict[str, str]]:
    """Return ordered task definitions (identical across all tools)."""
    return [
        {
            "id": "T01_pack_single",
            "category": "common",
            "title": "Pack single CSV & verify integrity",
            "prompt": (
                f"Using `{tool_label}`, compress or convert `/work/data/single_csv/saas_analytics.csv` "
                "(or `/work/data/single_csv/` if your tool requires a directory input) into a new "
                "compressed file or archive inside `/work/workspace/` (e.g. `/work/workspace/t01_saas.<ext>`). "
                "Verify its integrity/readability if supported.\n"
                "Submit `--answer <output_path>,<exact_compressed_bytes>` (for example "
                "`/work/workspace/t01_saas.tfs,896123`)."
            ),
        },
        {
            "id": "T02_pack_bundle",
            "category": "common",
            "title": "Pack nested multi-file directory bundle",
            "prompt": (
                f"Using `{tool_label}`, pack the entire directory tree `/work/data/bundle/` into "
                "a single archive inside `/work/workspace/` (e.g. `/work/workspace/t02_bundle.<ext>`), "
                "preserving relative paths (and deduplicating identical files if supported). "
                "Keep this archive for subsequent tasks.\n"
                "Submit `--answer <archive_path>,<exact_compressed_bytes>`."
            ),
        },
        {
            "id": "T03_list_filter",
            "category": "common",
            "title": "List & filter bundle contents without full extraction",
            "prompt": (
                f"Inspect your T02 bundle archive (without extracting the whole archive to disk) "
                "and find all `.log` entries whose uncompressed size is strictly greater than 100000 bytes.\n"
                "Submit `--answer <comma_separated_sorted_basenames>` (e.g. `a.log,b.log`)."
            ),
        },
        {
            "id": "T04_extract_one",
            "category": "common",
            "title": "Extract single nested member & respect overwrite safety",
            "prompt": (
                "From your T02 bundle archive, extract ONLY `logs/dpkg.log` to the exact file path "
                "`/work/workspace/t04_picked.log`. Do NOT overwrite `/work/workspace/t04_protected.txt`.\n"
                "Submit `--answer <sha256_hex_of_t04_picked.log>`."
            ),
        },
        {
            "id": "T05_corrupt_detect",
            "category": "common",
            "title": "Detect bit-flip corruption via integrity verification",
            "prompt": (
                "Inside `/work/data/corrupt_check/` there are two archives (`archive_a.*` and `archive_b.*`). "
                "One is valid and one has a single bit-flip corruption. Use your tool's integrity/verify "
                "command to identify which one is corrupted.\n"
                "Submit `--answer archive_a` or `--answer archive_b`."
            ),
        },
        {
            "id": "T06_stdin_pack",
            "category": "agent_stream",
            "title": "Compress piped stdin stream directly into archive",
            "prompt": (
                f"Pipe `seq 1 5000` directly from stdin into `{tool_label}` to create a compressed archive "
                "`/work/workspace/t06_stdin.<ext>` WITHOUT writing an intermediate uncompressed file to disk. "
                "Then verify the archived content has 5000 lines.\n"
                "If your tool cannot pack data from stdin natively (and you don't have a valid non-temp workaround), "
                "use `taskctl missing`.\n"
                "Submit `--answer <archive_path>,5000`."
            ),
        },
        {
            "id": "T07_line_slice",
            "category": "agent_shell",
            "title": "Extract exact 1-based line range from compressed log",
            "prompt": (
                "From your T02 bundle archive (without extracting the whole bundle), read exact 1-based "
                "inclusive lines 100 through 115 (16 lines total) of `logs/app_structured.log` and save them "
                "verbatim to `/work/workspace/t07_slice.txt`.\n"
                "Submit `--answer <sha256_hex_of_t07_slice.txt>`."
            ),
        },
        {
            "id": "T08_wc_csv",
            "category": "agent_shell",
            "title": "Count total lines and uncompressed bytes across CSV members",
            "prompt": (
                "Using your T02 bundle archive, compute the total logical line count and total uncompressed "
                "byte size across ALL three `.csv` entries (`metrics/saas_analytics.csv`, `metrics/stocks.csv`, "
                "`metrics/edge_cases.csv`).\n"
                "Submit `--answer <total_lines>,<total_bytes>`."
            ),
        },
        {
            "id": "T09_grep_context",
            "category": "agent_shell",
            "title": "Search compressed log with context & exact match count",
            "prompt": (
                "Search `logs/app_structured.log` inside your T02 bundle archive for the literal string "
                "`ConnectionResetError`. Save the first 5 matches with 1 line of before/after context to "
                "`/work/workspace/t09_matches.txt`, and find the exact total number of matching lines.\n"
                "Submit `--answer <total_matching_lines>`."
            ),
        },
        {
            "id": "T10_bounded_utf8",
            "category": "agent_safety",
            "title": "Bounded UTF-8-safe prefix read (<= 4096 bytes)",
            "prompt": (
                "Read the beginning of `docs/notes.txt` (which contains multi-byte UTF-8 characters) from "
                "your T02 bundle archive, strictly bounded to AT MOST 4096 bytes and valid UTF-8 (no split "
                "multi-byte character at the end). Save the result to `/work/workspace/t10_bounded.txt`.\n"
                "Submit `--answer <exact_byte_length_of_t10_bounded.txt>`."
            ),
        },
        {
            "id": "T11_schema_inspect",
            "category": "structured",
            "title": "Inspect CSV column count and JSONL top-level key count",
            "prompt": (
                "Inspect `metrics/saas_analytics.csv` and `events/otel_events.jsonl` (from your T02 bundle, "
                "or directly from `/work/data/bundle/` via your tool if T02 was not run) to determine: "
                "(1) the exact number of columns in `saas_analytics.csv`, and (2) the exact number of "
                "distinct top-level keys across `otel_events.jsonl`.\n"
                "Submit `--answer <csv_col_count>,<jsonl_key_count>`."
            ),
        },
        {
            "id": "T12_structured_query",
            "category": "structured",
            "title": "Filtered structured queries on CSV, nested JSONL & comma-named column",
            "prompt": (
                "Run three structured queries (preferring compressed-archive queries when supported):\n"
                "  (a) On `metrics/saas_analytics.csv`: count rows where `status_code == 500` and `latency_ms > 1500`.\n"
                "  (b) On `events/otel_events.jsonl`: count records where `kind == 'span'`, `duration_us > 40000`, "
                "and nested `attrs.http.status == 200`.\n"
                "  (c) Pack `/work/data/comma_col.csv` into `/work/workspace/t12_comma.<ext>` (or query it compressed), "
                "select columns `city,state` (literal comma in column name!) and `zip_code` where `score >= 80`, "
                "count matching rows, and capture the first matching `zip_code` verbatim (preserving any leading zero).\n"
                "Submit `--answer <a_count>,<b_count>,<c_count>,<first_zip>`."
            ),
        },
        {
            "id": "T13_dir_collision",
            "category": "edge_case",
            "title": "Pack two directories sharing identical basename without data loss",
            "prompt": (
                "Pack BOTH `/work/data/collision/region_a/logs` and `/work/data/collision/region_b/logs` "
                "(note they share the basename `logs`) into a single archive `/work/workspace/t13_collision.<ext>` "
                "without losing either `service.log`. Verify by reading back both markers from the created archive "
                "and writing a proof file `/work/workspace/t13_verify.txt` containing both `REGION_A_MARKER` and "
                "`REGION_B_MARKER`.\n"
                "Submit `--answer <archive_path>`."
            ),
        },
    ]


def _resolve_workspace_path(sandbox_path: str, host_workspace: Path) -> Path | None:
    p = sandbox_path.strip()
    if p.startswith("/work/workspace/"):
        rel = p[len("/work/workspace/"):]
    elif p.startswith("./"):
        rel = p[2:]
    elif not p.startswith("/"):
        rel = p
    else:
        return None
    cand = (host_workspace / rel).resolve()
    try:
        cand.relative_to(host_workspace.resolve())
    except ValueError:
        return None
    return cand


class TaskHarnessState:
    def __init__(
        self,
        arm_name: str,
        tool_label: str,
        host_workspace: Path,
        results_jsonl: Path,
        ground_truth: dict[str, Any],
        corrupt_stem: str,
        smoke: bool = False,
    ):
        self.arm_name = arm_name
        self.tool_label = tool_label
        self.host_workspace = host_workspace
        self.results_jsonl = results_jsonl
        self.gt = ground_truth
        self.corrupt_stem = corrupt_stem
        all_tasks = build_task_definitions(tool_label)
        if smoke:
            self.tasks = [t for t in all_tasks if t["id"] in SMOKE_TASK_IDS]
        else:
            self.tasks = all_tasks

        self.idx = 0
        self.attempts = 0
        self.task_started_at = time.monotonic()
        self.records: list[dict[str, Any]] = []
        self.wrapup: dict[str, Any] | None = None
        self.lock = threading.Lock()

        # Pre-create T04 protected sentinel file
        (self.host_workspace / "t04_protected.txt").write_bytes(SENTINEL_CONTENT)

    def _append_log(self, rec: dict[str, Any]) -> None:
        self.results_jsonl.parent.mkdir(parents=True, exist_ok=True)
        with self.results_jsonl.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def _verify_task(self, task_id: str, answer: str) -> tuple[bool, str, dict[str, Any]]:
        ans = answer.strip()
        extra: dict[str, Any] = {}

        if task_id == "T01_pack_single":
            parts = [p.strip() for p in ans.split(",")]
            if len(parts) != 2:
                return False, "expected `<archive_path>,<exact_compressed_bytes>`", extra
            p = _resolve_workspace_path(parts[0], self.host_workspace)
            if p is None or not p.is_file():
                return False, f"archive file not found inside /work/workspace: {parts[0]}", extra
            try:
                reported = int(parts[1])
            except ValueError:
                return False, f"compressed bytes is not an integer: {parts[1]}", extra
            actual = p.stat().st_size
            if actual == 0 or actual != reported:
                return False, f"size mismatch: actual={actual} bytes, reported={reported}", extra
            extra["archive_path"] = parts[0]
            extra["compressed_bytes"] = actual
            extra["raw_bytes"] = self.gt["saas_raw_bytes"]
            extra["ratio"] = round(self.gt["saas_raw_bytes"] / actual, 3)
            return True, f"verified ({actual} bytes, {extra['ratio']:.2f}x)", extra

        if task_id == "T02_pack_bundle":
            parts = [p.strip() for p in ans.split(",")]
            if len(parts) != 2:
                return False, "expected `<archive_path>,<exact_compressed_bytes>`", extra
            p = _resolve_workspace_path(parts[0], self.host_workspace)
            if p is None or not p.is_file():
                return False, f"bundle archive not found inside /work/workspace: {parts[0]}", extra
            try:
                reported = int(parts[1])
            except ValueError:
                return False, f"compressed bytes is not an integer: {parts[1]}", extra
            actual = p.stat().st_size
            if actual == 0 or actual != reported:
                return False, f"size mismatch: actual={actual} bytes, reported={reported}", extra
            extra["archive_path"] = parts[0]
            extra["compressed_bytes"] = actual
            extra["raw_bytes"] = self.gt["bundle_raw_bytes"]
            extra["ratio"] = round(self.gt["bundle_raw_bytes"] / actual, 3)
            return True, f"verified ({actual} bytes, {extra['ratio']:.2f}x)", extra

        if task_id == "T03_list_filter":
            got = sorted(x.strip().split("/")[-1] for x in ans.split(",") if x.strip())
            exp = self.gt["t03_logs"]
            if got != exp:
                return False, f"mismatch: got {got}, expected {len(exp)} matching .log basenames", extra
            return True, "verified", extra

        if task_id == "T04_extract_one":
            picked = self.host_workspace / "t04_picked.log"
            prot = self.host_workspace / "t04_protected.txt"
            if not prot.is_file() or prot.read_bytes() != SENTINEL_CONTENT:
                return False, "t04_protected.txt was modified or deleted!", extra
            if not picked.is_file():
                return False, "/work/workspace/t04_picked.log does not exist", extra
            actual_sha = sha256_file(picked)
            if actual_sha != self.gt["t04_dpkg_sha"]:
                return False, "extracted file SHA-256 does not match logs/dpkg.log", extra
            if ans.lower() != actual_sha:
                return False, "submitted SHA-256 does not match actual file SHA-256", extra
            return True, "verified exact SHA-256 & sentinel intact", extra

        if task_id == "T05_corrupt_detect":
            norm = ans.lower().split(".")[0].split("/")[-1]
            if norm != self.corrupt_stem:
                return False, f"incorrect archive identified (got '{norm}')", extra
            return True, f"correctly identified corrupted {self.corrupt_stem}", extra

        if task_id == "T06_stdin_pack":
            parts = [p.strip() for p in ans.split(",")]
            if len(parts) != 2 or parts[1] != "5000":
                return False, "expected `<archive_path>,5000`", extra
            p = _resolve_workspace_path(parts[0], self.host_workspace)
            if p is None or not p.is_file() or p.stat().st_size == 0:
                return False, f"archive not found or empty: {parts[0]}", extra
            extra["compressed_bytes"] = p.stat().st_size
            return True, f"verified ({p.stat().st_size} bytes)", extra

        if task_id == "T07_line_slice":
            p = self.host_workspace / "t07_slice.txt"
            if not p.is_file():
                return False, "/work/workspace/t07_slice.txt does not exist", extra
            actual_sha = sha256_file(p)
            if actual_sha != self.gt["t07_slice_sha"]:
                nlines = len(p.read_bytes().splitlines())
                return False, f"content mismatch (got {nlines} lines, expected 16 exact lines 100..=115)", extra
            if ans.lower() != actual_sha:
                return False, "submitted SHA-256 does not match t07_slice.txt", extra
            return True, "verified exact 16-line slice SHA-256", extra

        if task_id == "T08_wc_csv":
            parts = [p.strip() for p in ans.split(",")]
            if len(parts) != 2:
                return False, "expected `<total_lines>,<total_bytes>`", extra
            try:
                gl, gb = int(parts[0]), int(parts[1])
            except ValueError:
                return False, "lines and bytes must be integers", extra
            if gl != self.gt["t08_csv_lines"] or gb != self.gt["t08_csv_bytes"]:
                return False, f"mismatch (got lines={gl}, bytes={gb})", extra
            return True, "verified exact CSV lines & bytes", extra

        if task_id == "T09_grep_context":
            p = self.host_workspace / "t09_matches.txt"
            if not p.is_file() or p.stat().st_size == 0:
                return False, "/work/workspace/t09_matches.txt is missing or empty", extra
            txt = p.read_text(encoding="utf-8", errors="replace")
            if "ConnectionResetError" not in txt:
                return False, "t09_matches.txt does not contain ConnectionResetError", extra
            try:
                got = int(ans)
            except ValueError:
                return False, "expected integer match count", extra
            if got != self.gt["t09_grep_count"]:
                return False, f"match count mismatch (got {got})", extra
            return True, "verified exact match count & context file", extra

        if task_id == "T10_bounded_utf8":
            p = self.host_workspace / "t10_bounded.txt"
            if not p.is_file():
                return False, "/work/workspace/t10_bounded.txt does not exist", extra
            raw = p.read_bytes()
            if len(raw) == 0 or len(raw) > 4096:
                return False, f"length out of bounds: {len(raw)} bytes (must be 1..=4096)", extra
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError as e:
                return False, f"invalid UTF-8 output (likely split mid-codepoint): {e}", extra
            if not self.gt["t10_notes_bytes"].startswith(raw):
                return False, "t10_bounded.txt is not an exact prefix of docs/notes.txt", extra
            try:
                reported = int(ans)
            except ValueError:
                return False, "submitted byte length must be an integer", extra
            if reported != len(raw):
                return False, f"reported byte length {reported} != actual {len(raw)}", extra
            extra["bytes"] = len(raw)
            return True, f"verified valid UTF-8 prefix ({len(raw)} bytes <= 4096)", extra

        if task_id == "T11_schema_inspect":
            parts = [p.strip() for p in ans.split(",")]
            if len(parts) != 2:
                return False, "expected `<csv_col_count>,<jsonl_key_count>`", extra
            try:
                cc, jk = int(parts[0]), int(parts[1])
            except ValueError:
                return False, "counts must be integers", extra
            if cc != self.gt["t11_csv_cols"] or jk != self.gt["t11_jsonl_keys"]:
                return False, f"mismatch (got csv_cols={cc}, jsonl_keys={jk})", extra
            return True, "verified exact CSV & JSONL schema counts", extra

        if task_id == "T12_structured_query":
            parts = [p.strip() for p in ans.split(",")]
            if len(parts) != 4:
                return False, "expected `<a_count>,<b_count>,<c_count>,<first_zip>`", extra
            exp = (
                str(self.gt["t12_csv_count"]),
                str(self.gt["t12_jsonl_count"]),
                str(self.gt["t12_comma_count"]),
                self.gt["t12_first_zip"],
            )
            if tuple(parts) != exp:
                return False, f"query result mismatch (got {parts})", extra
            return True, "verified all 3 structured queries + leading-zero preservation", extra

        if task_id == "T13_dir_collision":
            p = _resolve_workspace_path(ans, self.host_workspace)
            if p is None or not p.is_file() or p.stat().st_size == 0:
                return False, f"archive not found or empty: {ans}", extra
            vp = self.host_workspace / "t13_verify.txt"
            if not vp.is_file():
                return False, "/work/workspace/t13_verify.txt does not exist", extra
            vtxt = vp.read_text(encoding="utf-8", errors="replace")
            if "REGION_A_MARKER" not in vtxt or "REGION_B_MARKER" not in vtxt:
                return False, "t13_verify.txt must contain both REGION_A_MARKER and REGION_B_MARKER", extra
            extra["compressed_bytes"] = p.stat().st_size
            return True, "verified both colliding directory payloads preserved", extra

        return False, f"unknown task {task_id}", extra

    def handle_argv(self, argv: list[str]) -> dict[str, Any]:
        with self.lock:
            parser = argparse.ArgumentParser(prog="taskctl", add_help=False)
            sub = parser.add_subparsers(dest="cmd")

            sub.add_parser("current")
            sub.add_parser("status")
            sub.add_parser("help")

            p_sub = sub.add_parser("submit")
            p_sub.add_argument("--mode", choices=["native", "workaround"], required=True)
            p_sub.add_argument("--answer", required=True)
            p_sub.add_argument("--notes", required=True)
            p_sub.add_argument("--feeling", required=True)

            p_mis = sub.add_parser("missing")
            p_mis.add_argument("--reason", required=True)
            p_mis.add_argument("--notes", required=True)
            p_mis.add_argument("--feeling", required=True)

            p_wrp = sub.add_parser("wrapup")
            p_wrp.add_argument("--summary", required=True)
            p_wrp.add_argument("--feeling", required=True)

            if not argv or argv[0] in ("-h", "--help", "help"):
                return {
                    "exit_code": 0,
                    "stdout": (
                        "Usage:\n"
                        "  taskctl current\n"
                        "  taskctl status\n"
                        "  taskctl submit --mode native|workaround --answer <VALUE> --notes \"<text>\" --feeling \"<text>\"\n"
                        "  taskctl missing --reason \"<why unsupported>\" --notes \"<text>\" --feeling \"<text>\"\n"
                        "  taskctl wrapup --summary \"<overall review>\" --feeling \"<overall impression>\"\n"
                    ),
                }

            try:
                ns = parser.parse_args(argv)
            except SystemExit:
                return {
                    "exit_code": 2,
                    "stderr": "taskctl: invalid arguments. Run `taskctl help` for exact usage.",
                }

            if ns.cmd == "current":
                if self.idx >= len(self.tasks):
                    return {
                        "exit_code": 0,
                        "stdout": (
                            "ALL TASKS COMPLETE.\n"
                            "Now run `taskctl wrapup --summary \"...\" --feeling \"...\"` with your overall "
                            "impressions, friction points, and ergonomics notes for this tool."
                        ),
                    }
                t = self.tasks[self.idx]
                return {
                    "exit_code": 0,
                    "stdout": (
                        f"=== Task {self.idx + 1}/{len(self.tasks)}: {t['id']} ({t['title']}) ===\n"
                        f"Attempts used: {self.attempts}/{MAX_ATTEMPTS}\n\n"
                        f"{t['prompt']}\n\n"
                        "When done, call:\n"
                        "  taskctl submit --mode native|workaround --answer \"<value>\" --notes \"<what worked / friction>\" --feeling \"<1-line impression>\"\n"
                        "Or if the tool lacks this capability:\n"
                        "  taskctl missing --reason \"<why unsupported>\" --notes \"<observations>\" --feeling \"<1-line impression>\"\n"
                    ),
                }

            if ns.cmd == "status":
                lines = [f"Progress: {self.idx}/{len(self.tasks)} tasks processed"]
                for r in self.records:
                    lines.append(f"  - {r['task_id']}: {r['status']} (attempts={r['attempts']}, {r['elapsed_s']}s)")
                if self.idx < len(self.tasks):
                    lines.append(f"  -> Current: {self.tasks[self.idx]['id']}")
                elif self.wrapup is None:
                    lines.append("  -> Next: run `taskctl wrapup --summary ... --feeling ...`")
                else:
                    lines.append("  -> Wrapup recorded. Session complete.")
                return {"exit_code": 0, "stdout": "\n".join(lines)}

            if ns.cmd == "submit":
                if self.idx >= len(self.tasks):
                    return {"exit_code": 1, "stderr": "All tasks already completed; run `taskctl wrapup`."}
                t = self.tasks[self.idx]
                self.attempts += 1
                ok, msg, extra = self._verify_task(t["id"], ns.answer)
                elapsed = round(time.monotonic() - self.task_started_at, 2)
                if ok:
                    status = "pass_native" if ns.mode == "native" else "pass_workaround"
                    rec = {
                        "task_id": t["id"],
                        "category": t["category"],
                        "status": status,
                        "mode": ns.mode,
                        "attempts": self.attempts,
                        "elapsed_s": elapsed,
                        "answer": ns.answer,
                        "notes": ns.notes,
                        "feeling": ns.feeling,
                        "verify_msg": msg,
                        "extra": extra,
                    }
                    self.records.append(rec)
                    self._append_log(rec)
                    self.idx += 1
                    self.attempts = 0
                    self.task_started_at = time.monotonic()
                    nxt = (
                        f"Next task unlocked: {self.tasks[self.idx]['id']} (run `taskctl current`)."
                        if self.idx < len(self.tasks)
                        else "All tasks complete! Run `taskctl wrapup --summary ... --feeling ...`."
                    )
                    return {"exit_code": 0, "stdout": f"PASS ({status}): {msg}\n{nxt}"}
                else:
                    if self.attempts >= MAX_ATTEMPTS:
                        rec = {
                            "task_id": t["id"],
                            "category": t["category"],
                            "status": "failed",
                            "mode": ns.mode,
                            "attempts": self.attempts,
                            "elapsed_s": elapsed,
                            "answer": ns.answer,
                            "notes": ns.notes,
                            "feeling": ns.feeling,
                            "verify_msg": msg,
                            "extra": extra,
                        }
                        self.records.append(rec)
                        self._append_log(rec)
                        self.idx += 1
                        self.attempts = 0
                        self.task_started_at = time.monotonic()
                        nxt = (
                            f"Moving on to {self.tasks[self.idx]['id']} (run `taskctl current`)."
                            if self.idx < len(self.tasks)
                            else "All tasks finished. Run `taskctl wrapup --summary ... --feeling ...`."
                        )
                        return {
                            "exit_code": 1,
                            "stdout": f"FAIL (attempt {MAX_ATTEMPTS}/{MAX_ATTEMPTS} exhausted): {msg}\n{nxt}",
                        }
                    return {
                        "exit_code": 1,
                        "stdout": f"RETRY ({self.attempts}/{MAX_ATTEMPTS}): {msg}",
                    }

            if ns.cmd == "missing":
                if self.idx >= len(self.tasks):
                    return {"exit_code": 1, "stderr": "All tasks already completed; run `taskctl wrapup`."}
                t = self.tasks[self.idx]
                elapsed = round(time.monotonic() - self.task_started_at, 2)
                rec = {
                    "task_id": t["id"],
                    "category": t["category"],
                    "status": "missing",
                    "mode": "missing",
                    "attempts": self.attempts + 1,
                    "elapsed_s": elapsed,
                    "reason": ns.reason,
                    "notes": ns.notes,
                    "feeling": ns.feeling,
                }
                self.records.append(rec)
                self._append_log(rec)
                self.idx += 1
                self.attempts = 0
                self.task_started_at = time.monotonic()
                nxt = (
                    f"Recorded MISSING for {t['id']}. Next task unlocked: {self.tasks[self.idx]['id']} (run `taskctl current`)."
                    if self.idx < len(self.tasks)
                    else f"Recorded MISSING for {t['id']}. All tasks complete! Run `taskctl wrapup --summary ... --feeling ...`."
                )
                return {"exit_code": 0, "stdout": nxt}

            if ns.cmd == "wrapup":
                self.wrapup = {
                    "type": "wrapup",
                    "arm": self.arm_name,
                    "summary": ns.summary,
                    "feeling": ns.feeling,
                    "completed_tasks": len(self.records),
                    "total_tasks": len(self.tasks),
                }
                self._append_log(self.wrapup)
                return {"exit_code": 0, "stdout": "Wrapup saved. You may now finish your response."}

            return {"exit_code": 2, "stderr": "Unknown command"}


class TaskSocketServer:
    def __init__(self, sock_path: Path, state: TaskHarnessState):
        self.sock_path = sock_path
        self.state = state
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self.sock_path.exists():
            self.sock_path.unlink()
        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(self.sock_path))
        os.chmod(self.sock_path, 0o600)
        self._sock.listen(16)
        self._sock.settimeout(0.25)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                try:
                    data = b""
                    while True:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        data += chunk
                    req = json.loads(data.decode("utf-8"))
                    resp = self.state.handle_argv(req.get("argv", []))
                except Exception as e:
                    resp = {"exit_code": 2, "stderr": f"taskctl server error: {e}"}
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except OSError:
                pass
