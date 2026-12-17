#!/usr/bin/env python3
"""
Residual Byte-Budget X-Ray Diagnostic ("Follow the Remaining Bytes").

Operates ONLY on Dev-split datasets to reveal where post-compression bytes still live
and measure concrete theoretical ceilings for SOTA hypotheses before writing Rust code:
  1. Tabular & Composite CSV X-Ray: column-by-column zstd-3 share, Corra horizontal diffs,
     and PIDS-style composite string sub-splitting (ieee_oui.csv).
  2. Log X-Ray: Denum numeric-token isolation + LogFold delimiter-skeleton split vs raw zstd-3.
  3. Pretty-JSON & JSONL X-Ray: skeleton/whitespace/keys vs leaf value streams vs raw zstd-3.
  4. Small-File Swarm Ordering X-Ray: path vs (ext, path) vs content-similarity ordering
     under 2 MiB solid blocks vs monolithic solid stream.
"""

from __future__ import annotations

import csv
import io
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parent
CORPUS_PATH = HARNESS_DIR / "corpus.json"


def zstd_size(data: bytes, level: int = 3) -> int:
    if not data:
        return 0
    cp = subprocess.run(
        ["zstd", f"-{level}", "-c", "-q"],
        input=data,
        capture_output=True,
        check=True,
    )
    return len(cp.stdout)


def xz_size(data: bytes, level: int = 6) -> int:
    if not data:
        return 0
    cp = subprocess.run(
        ["xz", f"-{level}", "-c"],
        input=data,
        capture_output=True,
        check=True,
    )
    return len(cp.stdout)


def encode_varint_signed(val: int) -> bytes:
    zz = (val << 1) ^ (val >> 63)
    out = bytearray()
    while True:
        b = zz & 0x7F
        zz >>= 7
        if zz:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def parse_fixed_dec(vals: list[str]) -> tuple[list[int] | None, int]:
    """Check if a column is clean integers or fixed-scale decimals; return scaled ints + scale."""
    scale = 0
    parsed_str = []
    for s in vals:
        s2 = s.strip()
        if not s2:
            return None, 0
        if "." in s2:
            parts = s2.split(".")
            if len(parts) != 2 or not parts[1].isdigit():
                return None, 0
            a = parts[0]
            if a.startswith("-"):
                a = a[1:]
            if a and not a.isdigit():
                return None, 0
            scale = max(scale, len(parts[1]))
            parsed_str.append(s2)
        else:
            a = s2[1:] if s2.startswith("-") else s2
            if not a.isdigit():
                return None, 0
            parsed_str.append(s2)
    mult = 10**scale
    ints = []
    for s2 in parsed_str:
        neg = s2.startswith("-")
        body = s2[1:] if neg else s2
        if "." in body:
            whole, frac = body.split(".")
            v = (int(whole) if whole else 0) * mult + int(frac.ljust(scale, "0"))
        else:
            v = int(body) * mult
        ints.append(-v if neg else v)
    return ints, scale


def delta_varint_bytes(ints: list[int]) -> bytes:
    out = bytearray()
    prev = 0
    for x in ints:
        out.extend(encode_varint_signed(x - prev))
        prev = x
    return bytes(out)


def raw_varint_bytes(ints: list[int]) -> bytes:
    out = bytearray()
    for x in ints:
        out.extend(encode_varint_signed(x))
    return bytes(out)


def xray_csv(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    raw_z3 = zstd_size(raw, 3)
    text = raw.decode("utf-8", errors="replace")
    reader = csv.reader(io.StringIO(text))
    rows = list(reader)
    header = rows[0]
    data_rows = [r for r in rows[1:] if len(r) == len(header)]
    ncols = len(header)
    cols = [[r[c] for r in data_rows] for c in range(ncols)]

    col_stats = []
    numeric_cols: dict[int, tuple[list[int], int]] = {}
    sum_col_z3 = 0
    for c in range(ncols):
        col_bytes = "\n".join(cols[c]).encode("utf-8")
        cz = zstd_size(col_bytes, 3)
        sum_col_z3 += cz
        uniq = len(set(cols[c]))
        ints, scale = parse_fixed_dec(cols[c])
        vdelta_z3 = None
        if ints is not None:
            numeric_cols[c] = (ints, scale)
            vdelta_z3 = zstd_size(delta_varint_bytes(ints), 3)
        col_stats.append(
            {
                "col": header[c],
                "uniq": uniq,
                "raw_z3": cz,
                "vdelta_z3": vdelta_z3,
                "scale": scale if ints is not None else None,
            }
        )

    # Corra horizontal diff probe across all numeric column pairs of matching scale
    corra_wins = []
    num_indices = sorted(numeric_cols.keys())
    for i in num_indices:
        ints_i, sc_i = numeric_cols[i]
        base_z3 = min(col_stats[i]["raw_z3"], col_stats[i]["vdelta_z3"] or 10**18)
        best = None
        for j in num_indices:
            if i == j:
                continue
            ints_j, sc_j = numeric_cols[j]
            if sc_i != sc_j:
                continue
            diffs = [a - b for a, b in zip(ints_i, ints_j)]
            hz_raw = zstd_size(raw_varint_bytes(diffs), 3)
            hz_vdelta = zstd_size(delta_varint_bytes(diffs), 3)
            hz = min(hz_raw, hz_vdelta)
            if hz < base_z3 * 0.92:
                gain = base_z3 - hz
                if best is None or gain > best["saved_bytes"]:
                    best = {
                        "target": header[i],
                        "ref": header[j],
                        "base_z3": base_z3,
                        "corra_z3": hz,
                        "saved_bytes": gain,
                        "pct_col_reduction": round(100.0 * gain / max(base_z3, 1), 1),
                    }
        if best:
            corra_wins.append(best)

    # Composite string check (specifically for MAC hex / address columns like ieee_oui.csv)
    composite_probes = {}
    for c in range(ncols):
        vals = cols[c]
        if not vals:
            continue
        # Check pure hex column (e.g., 6-char MAC prefix)
        hex_matches = sum(1 for v in vals if len(v) >= 4 and len(v) % 2 == 0 and all(ch in "0123456789ABCDEFabcdef" for ch in v))
        if hex_matches > 0.9 * len(vals):
            # Reversible binary decode + delta (for sorted/semi-sorted hex IDs)
            bin_vals = []
            outliers = []
            for idx, v in enumerate(vals):
                if len(v) == len(vals[0]) and all(ch in "0123456789ABCDEF" for ch in v):
                    bin_vals.append(int(v, 16))
                else:
                    outliers.append(f"{idx}:{v}")
                    bin_vals.append(0)
            bin_raw = b"".join(x.to_bytes((len(vals[0]) + 1) // 2, "big") for x in bin_vals)
            bin_delta = delta_varint_bytes(bin_vals)
            # Also test sorted hex + delta vs raw
            composite_probes[header[c]] = {
                "type": "hex_id",
                "ascii_z3": col_stats[c]["raw_z3"],
                "binary_z3": zstd_size(bin_raw, 3),
                "binary_delta_z3": zstd_size(bin_delta, 3),
                "outliers": len(outliers),
            }
        # Check multi-word space-separated address/org column (PIDS-style last-token country / zip split)
        elif col_stats[c]["uniq"] > 500 and sum(1 for v in vals if " " in v) > 0.7 * len(vals):
            # Split into last 2 whitespace tokens (often zip + country) vs prefix
            prefixes, penult, last_tok = [], [], []
            for v in vals:
                parts = v.rsplit(" ", 2)
                if len(parts) == 3:
                    prefixes.append(parts[0])
                    penult.append(parts[1])
                    last_tok.append(parts[2])
                else:
                    prefixes.append(v)
                    penult.append("")
                    last_tok.append("")
            split_z3 = (
                zstd_size("\n".join(prefixes).encode(), 3)
                + zstd_size("\n".join(penult).encode(), 3)
                + zstd_size("\n".join(last_tok).encode(), 3)
            )
            composite_probes[header[c]] = {
                "type": "tail_token_split",
                "ascii_z3": col_stats[c]["raw_z3"],
                "tail_split_z3": split_z3,
                "delta_bytes": col_stats[c]["raw_z3"] - split_z3,
                "last_tok_uniq": len(set(last_tok)),
            }

    return {
        "file": path.name,
        "raw_bytes": len(raw),
        "raw_z3": raw_z3,
        "rows": len(data_rows),
        "cols": ncols,
        "sum_col_raw_z3": sum_col_z3,
        "col_stats": sorted(col_stats, key=lambda x: -x["raw_z3"]),
        "corra_horizontal_wins": corra_wins,
        "composite_probes": composite_probes,
    }


TOKEN_RE = re.compile(r"(\d+|[A-Za-z_]+|[^\w\s]+|\s+)")


def xray_log(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    raw_z3 = zstd_size(raw, 3)
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines(keepends=True)

    # Probe A: Denum-inspired parser-free numeric isolation + exact length-bucketed delta
    # Replace each numeric token with placeholder '\x01' in skeleton; store numbers in length-bucketed streams!
    skeleton_parts: list[str] = []
    num_buckets: dict[int, list[int]] = defaultdict(list)
    num_lens: list[int] = []
    num_count = 0

    # Probe B: LogFold-inspired 4-lane universal token split (classes + alpha + numbers + punct + ws)
    class_stream = bytearray()
    alpha_toks: list[str] = []
    punct_toks: list[str] = []
    ws_toks: list[str] = []
    num_toks: list[str] = []

    for m in TOKEN_RE.finditer(text):
        tok = m.group(0)
        c0 = tok[0]
        if c0.isdigit():
            skeleton_parts.append("\x01")
            L = len(tok)
            num_lens.append(L)
            # Only parse ints up to 18 digits cleanly; preserve exact digit length L so leading zeros roundtrip!
            if L <= 18:
                num_buckets[L].append(int(tok))
            else:
                num_buckets[-1].append(0)
            num_count += 1
            class_stream.append(1)
            num_toks.append(tok)
        else:
            skeleton_parts.append(tok)
            if c0.isalpha() or c0 == "_":
                class_stream.append(2)
                alpha_toks.append(tok)
            elif c0.isspace():
                class_stream.append(3)
                ws_toks.append(tok)
            else:
                class_stream.append(4)
                punct_toks.append(tok)

    skel_bytes = "".join(skeleton_parts).encode("utf-8")
    skel_z3 = zstd_size(skel_bytes, 3)
    lens_z3 = zstd_size(bytes(min(x, 255) for x in num_lens), 3)
    buckets_delta_z3 = 0
    buckets_raw_z3 = 0
    for L, vals in num_buckets.items():
        if L == -1:
            continue
        buckets_delta_z3 += zstd_size(delta_varint_bytes(vals), 3)
        buckets_raw_z3 += zstd_size(raw_varint_bytes(vals), 3)

    denum_total_z3 = skel_z3 + lens_z3 + buckets_delta_z3

    # 4-lane lexer split total
    lane_class_z3 = zstd_size(bytes(class_stream), 3)
    lane_alpha_z3 = zstd_size("\x00".join(alpha_toks).encode("utf-8"), 3)
    lane_punct_z3 = zstd_size("\x00".join(punct_toks).encode("utf-8"), 3)
    lane_ws_z3 = zstd_size("\x00".join(ws_toks).encode("utf-8"), 3)
    lane_num_z3 = lens_z3 + buckets_delta_z3
    four_lane_total_z3 = lane_class_z3 + lane_alpha_z3 + lane_punct_z3 + lane_ws_z3 + lane_num_z3

    return {
        "file": path.name,
        "raw_bytes": len(raw),
        "lines": len(lines),
        "raw_z3": raw_z3,
        "num_tokens": num_count,
        "denum_probe": {
            "skel_z3": skel_z3,
            "lens_z3": lens_z3,
            "buckets_delta_z3": buckets_delta_z3,
            "buckets_raw_z3": buckets_raw_z3,
            "total_z3": denum_total_z3,
            "ratio_vs_raw": round(len(raw) / max(denum_total_z3, 1), 2),
            "pct_vs_raw_z3": round(100.0 * (raw_z3 - denum_total_z3) / max(raw_z3, 1), 1),
        },
        "four_lane_lexer_probe": {
            "class_z3": lane_class_z3,
            "alpha_z3": lane_alpha_z3,
            "punct_z3": lane_punct_z3,
            "ws_z3": lane_ws_z3,
            "num_z3": lane_num_z3,
            "total_z3": four_lane_total_z3,
            "pct_vs_raw_z3": round(100.0 * (raw_z3 - four_lane_total_z3) / max(raw_z3, 1), 1),
        },
    }


def shred_json_value(val: Any, path: str, leaf_buckets: dict[str, list[str]], skeleton: list[str]) -> None:
    if isinstance(val, dict):
        skeleton.append("{")
        for i, (k, v) in enumerate(val.items()):
            if i:
                skeleton.append(",")
            skeleton.append(k)
            shred_json_value(v, f"{path}.{k}" if path else k, leaf_buckets, skeleton)
        skeleton.append("}")
    elif isinstance(val, list):
        skeleton.append("[")
        for i, item in enumerate(val):
            if i:
                skeleton.append(",")
            shred_json_value(item, f"{path}[]", leaf_buckets, skeleton)
        skeleton.append("]")
    else:
        skeleton.append("V")
        leaf_buckets[path].append(json.dumps(val, ensure_ascii=False))


def xray_json(path: Path, is_jsonl: bool) -> dict[str, Any]:
    raw = path.read_bytes()
    raw_z3 = zstd_size(raw, 3)
    text = raw.decode("utf-8")

    # Separate whitespace/indentation budget
    ws_bytes = sum(len(m.group(0)) for m in re.finditer(r"\s+", text))
    leaf_buckets: dict[str, list[str]] = defaultdict(list)
    skeleton: list[str] = []

    if is_jsonl:
        for line in text.splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            shred_json_value(obj, "", leaf_buckets, skeleton)
            skeleton.append("\n")
    else:
        obj = json.loads(text)
        shred_json_value(obj, "", leaf_buckets, skeleton)

    skel_z3 = zstd_size("\x00".join(skeleton).encode("utf-8"), 3)
    # Measure exact formatting sidecar cost roughly via compact vs original diff length
    leaf_sizes = []
    tot_leaf_z3 = 0
    for p, vals in leaf_buckets.items():
        lz = zstd_size("\n".join(vals).encode("utf-8"), 3)
        tot_leaf_z3 += lz
        leaf_sizes.append((p, len(vals), len(set(vals)), lz))
    leaf_sizes.sort(key=lambda x: -x[3])

    # Coalesced vs separate leaf streams
    all_leaves_concat = b"\x1f".join("\n".join(vals).encode("utf-8") for _, vals in sorted(leaf_buckets.items()))
    coalesced_leaf_z3 = zstd_size(all_leaves_concat, 3)

    shred_sep_z3 = skel_z3 + tot_leaf_z3
    shred_coal_z3 = skel_z3 + coalesced_leaf_z3

    return {
        "file": path.name,
        "raw_bytes": len(raw),
        "raw_z3": raw_z3,
        "whitespace_raw_pct": round(100.0 * ws_bytes / max(len(raw), 1), 1),
        "unique_leaf_paths": len(leaf_buckets),
        "skel_z3": skel_z3,
        "sep_leaves_z3": tot_leaf_z3,
        "coalesced_leaves_z3": coalesced_leaf_z3,
        "shred_sep_total_z3": shred_sep_z3,
        "shred_coal_total_z3": shred_coal_z3,
        "pct_sep_vs_raw_z3": round(100.0 * (raw_z3 - shred_sep_z3) / max(raw_z3, 1), 1),
        "pct_coal_vs_raw_z3": round(100.0 * (raw_z3 - shred_coal_z3) / max(raw_z3, 1), 1),
        "top_leaf_paths": [
            {"path": p, "count": cnt, "uniq": u, "z3_bytes": z}
            for p, cnt, u, z in leaf_sizes[:8]
        ],
    }


def simhash_trigrams(data: bytes) -> int:
    """Fast 64-bit trigram SimHash (lightweight proxy for Nilsimsa/Odess content similarity)."""
    sample = data[:16384]
    if len(sample) < 3:
        return 0
    v = [0] * 64
    # Stride for speed on larger files
    step = 1 if len(sample) <= 4096 else 2
    for i in range(0, len(sample) - 2, step):
        # Fast 64-bit mix of 3 bytes
        x = (sample[i] | (sample[i + 1] << 8) | (sample[i + 2] << 16)) * 0x9E3779B97F4A7C15
        x = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        for b in range(64):
            if (x >> b) & 1:
                v[b] += 1
            else:
                v[b] -= 1
    out = 0
    for b in range(64):
        if v[b] > 0:
            out |= 1 << b
    return out


def chunked_zstd_size(files: list[tuple[str, bytes]], block_bytes: int | None) -> int:
    if block_bytes is None:
        return zstd_size(b"".join(b for _, b in files), 3)
    total = 0
    cur = bytearray()
    for _, b in files:
        if cur and len(cur) + len(b) > block_bytes:
            total += zstd_size(bytes(cur), 3)
            cur.clear()
        cur.extend(b)
    if cur:
        total += zstd_size(bytes(cur), 3)
    return total


def xray_swarm(dir_path: Path) -> dict[str, Any]:
    paths = sorted(p for p in dir_path.rglob("*") if p.is_file() and not p.is_symlink())
    items = [(p.relative_to(dir_path).as_posix(), p.read_bytes()) for p in paths]
    raw_bytes = sum(len(b) for _, b in items)

    # Order 1: Path order (like tar)
    by_path = list(items)
    # Order 2: (ext, size) order (like current tfs clustering)
    by_ext = sorted(items, key=lambda kv: (Path(kv[0]).suffix.lower(), len(kv[1]), kv[0]))
    # Order 3: Content-similarity (SimHash bit-order / gray-like sort by (ext, simhash) & global simhash)
    hashed = [(k, b, simhash_trigrams(b)) for k, b in items]
    by_sim_global = [(k, b) for k, b, _ in sorted(hashed, key=lambda t: (t[2], Path(t[0]).suffix.lower()))]
    by_sim_ext = [(k, b) for k, b, _ in sorted(hashed, key=lambda t: (Path(t[0]).suffix.lower(), t[2]))]

    # Also test greedy nearest-neighbor Hamming ordering on SimHash (within ext)
    rem = list(hashed)
    greedy: list[tuple[str, bytes]] = []
    if rem:
        rem.sort(key=lambda t: (Path(t[0]).suffix.lower(), t[2]))
        cur = rem.pop(0)
        greedy.append((cur[0], cur[1]))
        while rem:
            ch = cur[2]
            # Check small sliding window of 64 candidates by ext+hash for O(N) speed
            window = min(len(rem), 128)
            best_i = min(range(window), key=lambda idx: (ch ^ rem[idx][2]).bit_count())
            cur = rem.pop(best_i)
            greedy.append((cur[0], cur[1]))

    results = {}
    for name, ordered in [
        ("path_order", by_path),
        ("ext_size_order", by_ext),
        ("simhash_global", by_sim_global),
        ("simhash_within_ext", by_sim_ext),
        ("simhash_greedy_nn", greedy),
    ]:
        solid_z3 = chunked_zstd_size(ordered, None)
        blk2m_z3 = chunked_zstd_size(ordered, 2 * 1024 * 1024)
        blk512k_z3 = chunked_zstd_size(ordered, 512 * 1024)
        results[name] = {
            "solid_z3": solid_z3,
            "solid_ratio": round(raw_bytes / max(solid_z3, 1), 2),
            "blk2m_z3": blk2m_z3,
            "blk2m_ratio": round(raw_bytes / max(blk2m_z3, 1), 2),
            "blk512k_z3": blk512k_z3,
            "blk512k_ratio": round(raw_bytes / max(blk512k_z3, 1), 2),
        }

    return {
        "dir": dir_path.name,
        "n_files": len(items),
        "raw_bytes": raw_bytes,
        "orderings": results,
    }


def main() -> None:
    cfg = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    root = Path(cfg["root"])
    out: dict[str, Any] = {"csv": [], "logs": [], "json": [], "swarms": []}

    for rel in [
        "synth/market_ohlcv.csv",
        "synth/saas_analytics.csv",
        "real/csv/ieee_oui.csv",
        "real/csv/ieee_iab.csv",
    ]:
        out["csv"].append(xray_csv(root / rel))

    for rel in [
        "real/logs/Xorg.0.log",
        "real/logs/dpkg.log",
        "synth/app_structured.log",
        "synth/nginx_access.log",
    ]:
        out["logs"].append(xray_log(root / rel))

    for rel, is_jl in [
        ("real/json/vscode_telemetry_core.json", False),
        ("real/json/iso_639-3.json", False),
        ("synth/otel_events.jsonl", True),
        ("synth/agent_transcripts.jsonl", True),
    ]:
        out["json"].append(xray_json(root / rel, is_jl))

    for rel in ["synth/project_tree", "real/tree_vscode_ext"]:
        out["swarms"].append(xray_swarm(root / rel))

    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(json.dumps(out, indent=2), encoding="utf-8")
        print(f"Wrote X-Ray report to {sys.argv[1]}")
    else:
        print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
