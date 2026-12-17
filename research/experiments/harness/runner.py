#!/usr/bin/env python3
"""
Multi-codec research evaluation harness for reversible format-aware preprocessing.

Mechanically enforces:
1. Pre-registration gate: refuses to run unless <exp_dir>/plan.md exists with required sections.
2. Stage-1 adversarial byte-exactness fuzzing on any custom transform plugin.
3. Multi-codec Pareto evaluation (store, lz4, zstd-3, xz-6) with total-size accounting & SHA-256 verification.
4. Immutable provenance auto-logging to <exp_dir>/runs.jsonl on every execution (pass or fail).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

HARNESS_DIR = Path(__file__).resolve().parent
RESEARCH_DIR = HARNESS_DIR.parent.parent
GEMINI_DIR = RESEARCH_DIR.parent
CORPUS_PATH = HARNESS_DIR / "corpus.json"
TFS_BIN = GEMINI_DIR / "target" / "release" / "tfs"

REQUIRED_PLAN_SECTIONS = [
    "## Problem Statement",
    "## Hypothesis",
    "## Why / Reasoning",
    "## Quantitative Expectations",
    "## Kill Criteria",
]

CODEC_SPECS: dict[str, tuple[str, int | None]] = {
    "store": ("store", None),
    "lz4": ("lz4", None),
    "zstd-3": ("zstd", 3),
    "xz-6": ("xz", 6),
}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def dir_raw_size_and_manifest_hash(dir_path: Path) -> tuple[int, str]:
    total = 0
    h = hashlib.sha256()
    files = sorted(p for p in dir_path.rglob("*") if p.is_file() and not p.is_symlink())
    for p in files:
        rel = p.relative_to(dir_path).as_posix()
        data = p.read_bytes()
        total += len(data)
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(hashlib.sha256(data).digest())
    return total, h.hexdigest()


def git_head() -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(GEMINI_DIR), "rev-parse", "--short", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        dirty = subprocess.call(
            ["git", "-C", str(GEMINI_DIR), "diff", "--quiet"],
            stderr=subprocess.DEVNULL,
        ) != 0
        return f"{out}-dirty" if dirty else out
    except Exception:
        return "unknown"


def require_prereg(exp_dir: Path) -> dict[str, Any]:
    plan_path = exp_dir / "plan.md"
    if not plan_path.is_file():
        raise SystemExit(
            f"[PRE-REG GATE BLOCKED] Missing {plan_path}. "
            "Protocol requires writing plan.md BEFORE running any experiment."
        )
    text = plan_path.read_text(encoding="utf-8")
    missing = [sec for sec in REQUIRED_PLAN_SECTIONS if sec not in text]
    if missing:
        raise SystemExit(
            f"[PRE-REG GATE BLOCKED] {plan_path} missing required sections: {missing}"
        )
    # Check sections are non-empty
    for sec in REQUIRED_PLAN_SECTIONS:
        idx = text.index(sec) + len(sec)
        nxt = text.find("\n## ", idx)
        body = (text[idx:] if nxt == -1 else text[idx:nxt]).strip()
        if len(body) < 15:
            raise SystemExit(
                f"[PRE-REG GATE BLOCKED] Section '{sec}' in {plan_path} is too short/empty."
            )
    return {
        "plan_path": str(plan_path),
        "plan_sha256": sha256_file(plan_path)[:16],
    }


def append_run_log(exp_dir: Path, record: dict[str, Any]) -> None:
    runs_path = exp_dir / "runs.jsonl"
    with runs_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=False) + "\n")


def load_corpus(split: str, niche: str | None = None, dataset_ids: list[str] | None = None) -> list[dict[str, Any]]:
    cfg = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    root = Path(cfg["root"])
    items = []
    for ds in cfg["datasets"]:
        if split != "all" and ds["split"] != split:
            continue
        if niche and ds["niche"] != niche:
            continue
        if dataset_ids and ds["id"] not in dataset_ids:
            continue
        full_path = root / ds["rel_path"]
        if not full_path.exists():
            raise SystemExit(f"Dataset missing on disk: {full_path}")
        item = dict(ds)
        item["path"] = full_path
        items.append(item)
    return items


def adversarial_fuzz_cases() -> list[tuple[str, bytes]]:
    # Deterministic pseudo-random incompressible bytes (xorshift64)
    state = 0xDEADBEEFCAFEBABE
    rand_buf = bytearray(65536)
    for i in range(0, 65536, 8):
        state ^= (state << 13) & 0xFFFFFFFFFFFFFFFF
        state ^= (state >> 7) & 0xFFFFFFFFFFFFFFFF
        state ^= (state << 17) & 0xFFFFFFFFFFFFFFFF
        rand_buf[i : i + 8] = state.to_bytes(8, "little")

    return [
        ("empty", b""),
        ("single_byte", b"x"),
        ("nul_bytes", b"alpha\x00beta\x00\x00gamma\n\x00"),
        ("invalid_utf8", b"\xff\xfe\x80\x81hello\xc3\x28world\n"),
        ("mixed_eol", b"a,b,c\r\n1,2,3\n4,5,6\r\n7,8,9"),
        ("no_trailing_newline", b'{"a":1,"b":2}\n{"a":3,"b":4}'),
        ("leading_zeros_and_neg_zero", b"id,zip,val\n001,02138,-0.00\n002,00000,+1.000\n003,007,1e-05\n"),
        ("ragged_quoted_csv", b'a,b,c\n"hello, ""world""",2\n3,"multi\nline",5,6\n'),
        ("huge_single_line", b"x" * 131072),
        ("pseudo_random_64k", bytes(rand_buf)),
        ("repeated_byte_64k", b"A" * 65536),
        ("unicode_cjk_emoji", "col1,col2\n你好世界,🚀🔥\ncafe\u0301,naïve\n".encode("utf-8")),
    ]


def run_stage1_fuzz(
    encode_fn: Callable[[bytes], bytes],
    decode_fn: Callable[[bytes], bytes],
) -> tuple[bool, list[str]]:
    failures = []
    for name, payload in adversarial_fuzz_cases():
        try:
            enc = encode_fn(payload)
            if not isinstance(enc, (bytes, bytearray)):
                failures.append(f"{name}: encode returned {type(enc).__name__}, expected bytes")
                continue
            dec = decode_fn(bytes(enc))
            if dec != payload:
                failures.append(
                    f"{name}: mismatch (orig={len(payload)}B sha={sha256_bytes(payload)[:10]} "
                    f"!= dec={len(dec)}B sha={sha256_bytes(dec)[:10]})"
                )
        except Exception as e:
            failures.append(f"{name}: exception {type(e).__name__}: {e}")
    return (len(failures) == 0), failures


def run_tfs_eval_one(
    ds: dict[str, Any],
    codec_name: str,
    transform_policy: str,
    extra_pack_args: list[str],
    jobs: int = 1,
) -> dict[str, Any]:
    codec_id, level = CODEC_SPECS[codec_name]
    src: Path = ds["path"]
    if ds["kind"] == "file":
        raw_bytes = src.stat().st_size
        orig_hash = sha256_file(src)
    else:
        raw_bytes, orig_hash = dir_raw_size_and_manifest_hash(src)

    with tempfile.TemporaryDirectory(prefix="tfs_exp_") as td:
        td_path = Path(td)
        out_tfs = td_path / f"{ds['id']}.tfs"
        cmd_pack = [
            str(TFS_BIN),
            "pack",
            str(src),
            "-o",
            str(out_tfs),
            "--codec",
            codec_id,
            "--transform",
            transform_policy,
            "-j",
            str(jobs),
            "--verify",
            "--json",
        ]
        if level is not None:
            cmd_pack.extend(["--level", str(level)])
        cmd_pack.extend(extra_pack_args)

        t0 = time.perf_counter()
        cp = subprocess.run(cmd_pack, capture_output=True, text=True)
        pack_s = time.perf_counter() - t0
        if cp.returncode != 0:
            return {
                "dataset": ds["id"],
                "niche": ds["niche"],
                "split": ds["split"],
                "codec": codec_name,
                "ok": False,
                "error": f"pack rc={cp.returncode}: {cp.stderr.strip()[:300]}",
            }
        comp_bytes = out_tfs.stat().st_size

        # Extract transforms used via `tfs info --json`
        info_cp = subprocess.run(
            [str(TFS_BIN), "info", str(out_tfs), "--json"],
            capture_output=True,
            text=True,
        )
        transforms_used: dict[str, int] = {}
        blocks = None
        dicts = None
        if info_cp.returncode == 0:
            try:
                info_j = json.loads(info_cp.stdout)
                transforms_used = info_j.get("by_transform", info_j.get("transforms", {}))
                blocks = info_j.get("blocks")
                dicts = info_j.get("dicts")
            except Exception:
                pass

        # Unpack & verify exact round-trip
        unpack_dir = td_path / "unpacked"
        unpack_dir.mkdir()
        t1 = time.perf_counter()
        up = subprocess.run(
            [str(TFS_BIN), "unpack", str(out_tfs), "-o", str(unpack_dir), "-j", str(jobs)],
            capture_output=True,
            text=True,
        )
        unpack_s = time.perf_counter() - t1
        if up.returncode != 0:
            return {
                "dataset": ds["id"],
                "niche": ds["niche"],
                "split": ds["split"],
                "codec": codec_name,
                "ok": False,
                "error": f"unpack rc={up.returncode}: {up.stderr.strip()[:300]}",
            }

        if ds["kind"] == "file":
            unpacked_files = list(unpack_dir.rglob("*"))
            unpacked_files = [p for p in unpacked_files if p.is_file()]
            if len(unpacked_files) != 1:
                verify_ok = False
            else:
                verify_ok = sha256_file(unpacked_files[0]) == orig_hash
        else:
            # tfs packs a dir under its basename
            sub = unpack_dir / src.name
            target_dir = sub if sub.is_dir() else unpack_dir
            _, dec_hash = dir_raw_size_and_manifest_hash(target_dir)
            verify_ok = dec_hash == orig_hash

        mb = raw_bytes / (1024 * 1024)
        return {
            "dataset": ds["id"],
            "niche": ds["niche"],
            "split": ds["split"],
            "kind": ds["kind"],
            "codec": codec_name,
            "ok": verify_ok,
            "raw_bytes": raw_bytes,
            "comp_bytes": comp_bytes,
            "ratio": round(raw_bytes / max(comp_bytes, 1), 4),
            "compress_ms": round(pack_s * 1000.0, 2),
            "compress_mb_s": round(mb / max(pack_s, 1e-6), 2),
            "decompress_ms": round(unpack_s * 1000.0, 2),
            "decompress_mb_s": round(mb / max(unpack_s, 1e-6), 2),
            "transforms": transforms_used,
            "blocks": blocks,
            "dicts": dicts,
        }


def compress_raw_via_tfs(payload: bytes, codec_name: str, jobs: int = 1) -> tuple[bytes, float, float]:
    """Compress/decompress raw bytes using tfs_core codecs via tfs CLI (`--transform raw`)."""
    codec_id, level = CODEC_SPECS[codec_name]
    with tempfile.TemporaryDirectory(prefix="tfs_codec_") as td:
        td_path = Path(td)
        in_file = td_path / "payload.bin"
        out_tfs = td_path / "payload.tfs"
        in_file.write_bytes(payload)
        cmd = [
            str(TFS_BIN),
            "pack",
            str(in_file),
            "-o",
            str(out_tfs),
            "--codec",
            codec_id,
            "--transform",
            "raw",
            "-j",
            str(jobs),
        ]
        if level is not None:
            cmd.extend(["--level", str(level)])
        t0 = time.perf_counter()
        subprocess.run(cmd, check=True, capture_output=True)
        c_s = time.perf_counter() - t0
        comp = out_tfs.read_bytes()

        t1 = time.perf_counter()
        cp = subprocess.run([str(TFS_BIN), "cat", str(out_tfs)], check=True, capture_output=True)
        d_s = time.perf_counter() - t1
        assert cp.stdout == payload, "tfs raw codec roundtrip mismatch!"
        return comp, c_s, d_s


def run_plugin_eval_one(
    ds: dict[str, Any],
    codec_name: str,
    encode_fn: Callable[[bytes], bytes],
    decode_fn: Callable[[bytes], bytes],
    jobs: int = 1,
) -> dict[str, Any]:
    if ds["kind"] != "file":
        return {
            "dataset": ds["id"],
            "niche": ds["niche"],
            "split": ds["split"],
            "codec": codec_name,
            "skipped": True,
            "reason": "plugin mode evaluates single-file datasets",
        }
    raw = ds["path"].read_bytes()
    raw_bytes = len(raw)
    orig_hash = sha256_bytes(raw)

    t0 = time.perf_counter()
    transformed = encode_fn(raw)
    enc_s = time.perf_counter() - t0

    comp_blob, codec_c_s, codec_d_s = compress_raw_via_tfs(transformed, codec_name, jobs=jobs)

    t1 = time.perf_counter()
    recovered = decode_fn(transformed)
    dec_s = time.perf_counter() - t1

    ok = sha256_bytes(recovered) == orig_hash
    total_c_s = enc_s + codec_c_s
    total_d_s = dec_s + codec_d_s
    mb = raw_bytes / (1024 * 1024)
    return {
        "dataset": ds["id"],
        "niche": ds["niche"],
        "split": ds["split"],
        "kind": "file",
        "codec": codec_name,
        "ok": ok,
        "raw_bytes": raw_bytes,
        "transformed_bytes": len(transformed),
        "comp_bytes": len(comp_blob),
        "ratio": round(raw_bytes / max(len(comp_blob), 1), 4),
        "encode_ms": round(enc_s * 1000.0, 2),
        "decode_ms": round(dec_s * 1000.0, 2),
        "compress_ms": round(total_c_s * 1000.0, 2),
        "compress_mb_s": round(mb / max(total_c_s, 1e-6), 2),
        "decompress_ms": round(total_d_s * 1000.0, 2),
        "decompress_mb_s": round(mb / max(total_d_s, 1e-6), 2),
    }


def summarize_by_niche(results: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    buckets: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for r in results:
        if r.get("skipped") or not r.get("ok"):
            continue
        buckets.setdefault((r["niche"], r["codec"]), []).append(r)

    summary: dict[str, dict[str, Any]] = {}
    for (niche, codec), rows in sorted(buckets.items()):
        tot_raw = sum(x["raw_bytes"] for x in rows)
        tot_comp = sum(x["comp_bytes"] for x in rows)
        tot_c_ms = sum(x["compress_ms"] for x in rows)
        tot_d_ms = sum(x["decompress_ms"] for x in rows)
        mb = tot_raw / (1024 * 1024)
        summary.setdefault(niche, {})[codec] = {
            "n_datasets": len(rows),
            "raw_bytes": tot_raw,
            "comp_bytes": tot_comp,
            "agg_ratio": round(tot_raw / max(tot_comp, 1), 4),
            "agg_comp_mb_s": round(mb / max(tot_c_ms / 1000.0, 1e-6), 2),
            "agg_decomp_mb_s": round(mb / max(tot_d_ms / 1000.0, 1e-6), 2),
        }
    return summary


def main() -> None:
    p = argparse.ArgumentParser(description="Multi-codec research evaluation harness")
    p.add_argument("--exp", required=True, help="Experiment directory name under gemini/research/experiments/")
    p.add_argument("--mode", choices=["tfs-raw", "tfs-auto", "plugin"], required=True)
    p.add_argument("--plugin", help="Path to Python transform module exposing encode(bytes)->bytes and decode(bytes)->bytes")
    p.add_argument("--split", choices=["dev", "held_out", "all"], default="dev")
    p.add_argument("--niche", default=None, help="Optional single niche filter")
    p.add_argument("--datasets", nargs="*", default=None, help="Optional dataset IDs")
    p.add_argument("--codecs", nargs="+", default=["store", "lz4", "zstd-3", "xz-6"], choices=list(CODEC_SPECS.keys()))
    p.add_argument("--jobs", type=int, default=1, help="Worker threads for tfs (default 1 for deterministic single-core comparisons)")
    p.add_argument("--tag", default="", help="Optional human tag for this run")
    p.add_argument("--extra-pack-args", nargs="*", default=[])
    args = p.parse_args()

    exp_dir = RESEARCH_DIR / "experiments" / args.exp
    prereg_meta = require_prereg(exp_dir)
    datasets = load_corpus(args.split, args.niche, args.datasets)
    if not datasets:
        raise SystemExit("No datasets matched the requested split/niche/datasets filter.")

    run_record: dict[str, Any] = {
        "ts": utc_now(),
        "exp": args.exp,
        "tag": args.tag,
        "git_head": git_head(),
        "mode": args.mode,
        "split": args.split,
        "codecs": args.codecs,
        "jobs": args.jobs,
        "prereg": prereg_meta,
    }

    encode_fn = None
    decode_fn = None
    if args.mode == "plugin":
        if not args.plugin:
            raise SystemExit("--plugin is required when --mode=plugin")
        plugin_path = Path(args.plugin).resolve()
        run_record["plugin_path"] = str(plugin_path)
        run_record["plugin_sha256"] = sha256_file(plugin_path)[:16]
        spec = importlib.util.spec_from_file_location("exp_plugin", plugin_path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        encode_fn = mod.encode
        decode_fn = mod.decode

        ok_fuzz, fuzz_failures = run_stage1_fuzz(encode_fn, decode_fn)
        run_record["stage1_fuzz_ok"] = ok_fuzz
        run_record["stage1_fuzz_failures"] = fuzz_failures
        if not ok_fuzz:
            run_record["overall_ok"] = False
            append_run_log(exp_dir, run_record)
            print("[STAGE-1 FUZZ FAILED] Logged failure to runs.jsonl:", file=sys.stderr)
            for f in fuzz_failures:
                print(f"  - {f}", file=sys.stderr)
            raise SystemExit(1)

    results: list[dict[str, Any]] = []
    for ds in datasets:
        for codec in args.codecs:
            if args.mode == "tfs-raw":
                r = run_tfs_eval_one(ds, codec, "raw", args.extra_pack_args, jobs=args.jobs)
            elif args.mode == "tfs-auto":
                r = run_tfs_eval_one(ds, codec, "auto", args.extra_pack_args, jobs=args.jobs)
            else:
                assert encode_fn and decode_fn
                r = run_plugin_eval_one(ds, codec, encode_fn, decode_fn, jobs=args.jobs)
            results.append(r)

    all_ok = all(r.get("ok", True) for r in results if not r.get("skipped"))
    run_record["overall_ok"] = all_ok
    run_record["niche_summary"] = summarize_by_niche(results)
    run_record["results"] = results
    append_run_log(exp_dir, run_record)

    # Compact stdout summary
    print(f"=== Run complete: exp={args.exp} mode={args.mode} split={args.split} ok={all_ok} ===")
    print(f"Logged to: {exp_dir / 'runs.jsonl'}")
    for niche, codecs_map in run_record["niche_summary"].items():
        parts = [
            f"{c}={m['agg_ratio']:.2f}x ({m['agg_comp_mb_s']:.0f}/{m['agg_decomp_mb_s']:.0f} MB/s)"
            for c, m in codecs_map.items()
        ]
        print(f"  {niche:18s} | " + " | ".join(parts))

    if not all_ok:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
