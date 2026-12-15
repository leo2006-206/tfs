"""Deterministic fixture builder & ground-truth computer for the agent-as-user sandbox eval."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import random
import shutil
import subprocess
from pathlib import Path

GEMINI_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = GEMINI_ROOT.parent
DATASETS_DIR = GEMINI_ROOT / "bench" / "datasets"
SHARED_DIR = REPO_ROOT / "shared"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def count_logical_lines(data: bytes) -> int:
    if not data:
        return 0
    nl = data.count(b"\n")
    return nl if data.endswith(b"\n") else nl + 1


def _make_utf8_notes() -> bytes:
    lines = []
    for i in range(1, 451):
        lines.append(
            f"Note {i:03d}: café résumé naïve 東京 🚀 latency_check=OK — multilingual payload segment #{i}\n"
        )
    return "".join(lines).encode("utf-8")


def _make_comma_col_csv() -> bytes:
    rows = ['"city,state",zip_code,note,score\n']
    cities = [
        ("Boston, MA", "02138"),
        ("Austin, TX", "78701"),
        ("Newark, NJ", "07102"),
        ("Seattle, WA", "98101"),
        ("Portland, ME", "04101"),
    ]
    for i in range(100):
        city, zc = cities[i % len(cities)]
        score = 50 + (i % 50)  # scores 50..99 -> scores >= 80 are i%50 >= 30 (40 rows)
        note = "line1\nline2\tval" if i in (1, 25) else f"ok_row_{i}"
        if "\n" in note:
            rows.append(f'"{city}",{zc},"{note}",{score}\n')
        else:
            rows.append(f'"{city}",{zc},{note},{score}\n')
    return "".join(rows).encode("utf-8")


def _make_collision_log(marker: str) -> bytes:
    lines = [
        f"2026-12-15T00:00:{i:02d}Z INFO worker={i % 4} tag={marker} seq={i}\n"
        for i in range(60)
    ]
    return "".join(lines).encode("utf-8")


def build_base_fixtures(data_dir: Path) -> dict:
    """Populate `data_dir` with deterministic copies of Tier A + synthetic eval files and return ground truth."""
    if data_dir.exists():
        shutil.rmtree(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    # 1. Single CSV (placed in its own directory so directory-only packers like claude-tfs M0 can pack it cleanly)
    single_dir = data_dir / "single_csv"
    single_dir.mkdir()
    saas_src = DATASETS_DIR / "synth" / "saas_analytics.csv"
    saas_single = single_dir / "saas_analytics.csv"
    shutil.copy2(saas_src, saas_single)

    # 2. Mixed bundle tree
    bundle = data_dir / "bundle"
    for sub in ("logs", "metrics", "events", "docs", "raw"):
        (bundle / sub).mkdir(parents=True)

    shutil.copy2(DATASETS_DIR / "synth" / "app_structured.log", bundle / "logs" / "app_structured.log")
    shutil.copy2(DATASETS_DIR / "real" / "logs" / "dpkg.log", bundle / "logs" / "dpkg.log")
    shutil.copy2(DATASETS_DIR / "real" / "logs" / "dpkg.log", bundle / "logs" / "dpkg_dup.log")
    shutil.copy2(DATASETS_DIR / "real" / "logs" / "Xorg.0.log", bundle / "logs" / "Xorg.0.log")

    shutil.copy2(saas_src, bundle / "metrics" / "saas_analytics.csv")
    shutil.copy2(DATASETS_DIR / "real" / "csv" / "matplotlib_stocks.csv", bundle / "metrics" / "stocks.csv")
    shutil.copy2(DATASETS_DIR / "synth" / "torture_edge_cases.csv", bundle / "metrics" / "edge_cases.csv")

    shutil.copy2(DATASETS_DIR / "synth" / "otel_events.jsonl", bundle / "events" / "otel_events.jsonl")
    shutil.copy2(DATASETS_DIR / "synth" / "agent_transcripts.jsonl", bundle / "events" / "agent_transcripts.jsonl")

    notes_bytes = _make_utf8_notes()
    (bundle / "docs" / "notes.txt").write_bytes(notes_bytes)
    (bundle / "docs" / "notes_dup.txt").write_bytes(notes_bytes)
    (bundle / "raw" / "sample.bin").write_bytes(bytes(range(256)) * 16)

    # 3. Colliding-basename directories
    reg_a = data_dir / "collision" / "region_a" / "logs"
    reg_b = data_dir / "collision" / "region_b" / "logs"
    reg_a.mkdir(parents=True)
    reg_b.mkdir(parents=True)
    (reg_a / "service.log").write_bytes(_make_collision_log("REGION_A_MARKER"))
    (reg_b / "service.log").write_bytes(_make_collision_log("REGION_B_MARKER"))

    # 4. Comma-in-column-name + leading-zero zip CSV
    comma_csv = data_dir / "comma_col.csv"
    comma_bytes = _make_comma_col_csv()
    comma_csv.write_bytes(comma_bytes)

    # Compute exact ground truth dynamically
    dpkg_sha = sha256_file(bundle / "logs" / "dpkg.log")

    # T03: .log files in bundle with raw size > 100_000 bytes
    t03_logs = sorted(
        p.name for p in (bundle / "logs").glob("*.log") if p.stat().st_size > 100_000
    )

    # T07: 1-based inclusive lines 100..=115 of app_structured.log
    app_lines = (bundle / "logs" / "app_structured.log").read_bytes().splitlines(keepends=True)
    t07_slice_bytes = b"".join(app_lines[99:115])
    t07_slice_sha = sha256_bytes(t07_slice_bytes)

    # T08: total lines and total bytes across all .csv files in bundle
    csv_files = sorted((bundle / "metrics").glob("*.csv"))
    t08_lines = sum(count_logical_lines(p.read_bytes()) for p in csv_files)
    t08_bytes = sum(p.stat().st_size for p in csv_files)

    # T09: literal match count of ConnectionResetError in app_structured.log
    t09_matches = sum(1 for ln in app_lines if b"ConnectionResetError" in ln)

    # T11: schema counts
    with (bundle / "metrics" / "saas_analytics.csv").open("r", encoding="utf-8", newline="") as f:
        csv_header = next(csv.reader(f))
    t11_csv_cols = len(csv_header)

    jsonl_keys: set[str] = set()
    with (bundle / "events" / "otel_events.jsonl").open("r", encoding="utf-8") as f:
        for line in f:
            obj = json.loads(line)
            if isinstance(obj, dict):
                jsonl_keys.update(obj.keys())
    t11_jsonl_keys = len(jsonl_keys)

    # T12: structured queries
    t12_csv_count = 0
    with (bundle / "metrics" / "saas_analytics.csv").open("r", encoding="utf-8", newline="") as f:
        rd = csv.DictReader(f)
        for row in rd:
            if int(row["status_code"]) == 500 and float(row["latency_ms"]) > 1500:
                t12_csv_count += 1

    t12_jsonl_count = 0
    with (bundle / "events" / "otel_events.jsonl").open("r", encoding="utf-8") as f:
        for line in f:
            obj = json.loads(line)
            if (
                obj.get("kind") == "span"
                and obj.get("duration_us", 0) > 40000
                and (obj.get("attrs") or {}).get("http.status") == 200
            ):
                t12_jsonl_count += 1

    t12_comma_count = 0
    t12_first_zip = ""
    with comma_csv.open("r", encoding="utf-8", newline="") as f:
        rd = csv.DictReader(f)
        for row in rd:
            if int(row["score"]) >= 80:
                t12_comma_count += 1
                if not t12_first_zip:
                    t12_first_zip = row["zip_code"]

    return {
        "saas_raw_bytes": saas_single.stat().st_size,
        "bundle_raw_bytes": sum(
            p.stat().st_size for p in bundle.rglob("*") if p.is_file()
        ),
        "bundle_text_bytes": sum(
            p.stat().st_size
            for p in bundle.rglob("*")
            if p.is_file() and p.suffix != ".bin"
        ),
        "t03_logs": t03_logs,
        "t04_dpkg_sha": dpkg_sha,
        "t07_slice_sha": t07_slice_sha,
        "t07_slice_lines": 16,
        "t08_csv_lines": t08_lines,
        "t08_csv_bytes": t08_bytes,
        "t09_grep_count": t09_matches,
        "t10_notes_bytes": notes_bytes,
        "t11_csv_cols": t11_csv_cols,
        "t11_jsonl_keys": t11_jsonl_keys,
        "t12_csv_count": t12_csv_count,
        "t12_jsonl_count": t12_jsonl_count,
        "t12_comma_count": t12_comma_count,
        "t12_first_zip": t12_first_zip,
    }


def _flip_middle_byte(path: Path) -> None:
    data = bytearray(path.read_bytes())
    idx = max(len(data) // 2, min(64, len(data) - 1))
    data[idx] ^= 0xFF
    path.write_bytes(bytes(data))


def prepare_arm_corrupt_check(arm_name: str, tool_bin: Path, data_dir: Path, seed: int = 42) -> str:
    """Create a native-format (good, bit-flipped) archive pair in `data_dir/corrupt_check/` for `arm_name`.

    Returns which stem ('archive_a' or 'archive_b') is corrupted.
    """
    out_dir = data_dir / "corrupt_check"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)

    src_dir = data_dir / "corrupt_src_tmp"
    if src_dir.exists():
        shutil.rmtree(src_dir)
    src_dir.mkdir()
    sample_file = src_dir / "dpkg.log"
    shutil.copy2(DATASETS_DIR / "real" / "logs" / "dpkg.log", sample_file)

    rng = random.Random(f"{seed}:{arm_name}")
    corrupt_stem = rng.choice(["archive_a", "archive_b"])

    env = dict(os.environ)
    for k in list(env):
        if k.startswith("TFS_"):
            env.pop(k, None)

    if arm_name == "gemini-tfs":
        ext = ".tfs"
        for stem in ("archive_a", "archive_b"):
            subprocess.run(
                [str(tool_bin), "pack", str(sample_file), "-o", str(out_dir / f"{stem}{ext}")],
                check=True,
                capture_output=True,
                env=env,
            )
    elif arm_name == "claude-tfs":
        ext = ".tfs"
        for stem in ("archive_a", "archive_b"):
            subprocess.run(
                [str(tool_bin), "pack", str(src_dir), "-o", str(out_dir / f"{stem}{ext}")],
                check=True,
                capture_output=True,
                env=env,
            )
    elif arm_name == "zstd":
        ext = ".zst"
        for stem in ("archive_a", "archive_b"):
            subprocess.run(
                [str(tool_bin), "-q", "-3", "-f", str(sample_file), "-o", str(out_dir / f"{stem}{ext}")],
                check=True,
                capture_output=True,
            )
    elif arm_name == "ouch":
        ext = ".tar.zst"
        for stem in ("archive_a", "archive_b"):
            subprocess.run(
                [str(tool_bin), "compress", "-y", str(sample_file), str(out_dir / f"{stem}{ext}")],
                check=True,
                capture_output=True,
            )
    elif arm_name == "duckdb":
        ext = ".parquet"
        for stem in ("archive_a", "archive_b"):
            dst = out_dir / f"{stem}{ext}"
            sql = f"COPY (SELECT * FROM read_csv_auto('{DATASETS_DIR / 'real' / 'csv' / 'matplotlib_stocks.csv'}')) TO '{dst}' (FORMAT PARQUET);"
            subprocess.run(
                [str(tool_bin), "-c", sql],
                check=True,
                capture_output=True,
            )
    else:
        raise ValueError(f"unknown arm: {arm_name}")

    _flip_middle_byte(out_dir / f"{corrupt_stem}{ext}")
    shutil.rmtree(src_dir)
    return corrupt_stem
