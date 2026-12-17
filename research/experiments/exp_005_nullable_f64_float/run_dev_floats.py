#!/usr/bin/env python3
"""Run multi-codec ablation on the 5 Dev float CSVs + float torture fuzzing,
logging every run immutably to exp_005_nullable_f64_float/runs.jsonl."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

EXP_DIR = Path(__file__).resolve().parent
HARNESS_DIR = EXP_DIR.parent / "harness"
sys.path.insert(0, str(HARNESS_DIR))
sys.path.insert(0, str(EXP_DIR))

import plugin  # noqa: E402
import runner  # noqa: E402


def float_torture_cases() -> list[tuple[str, bytes]]:
    # Edge cases specifically targeting IEEE-754 float parsing/formatting/subnormal/Corra/nulls
    rows = ["a,b,c,d"]
    vals = [
        ("0.0", "-0.0", "1.0", ""),
        ("0", "-0.00", "+1.0", "NaN"),
        ("inf", "-inf", "Infinity", "1e-05"),
        ("1e-5", "1e+16", "1e16", "1.2345678901234567e-308"),
        ("5e-324", "1.7976931348623157e+308", "-1.7976931348623157e+308", "2.2250738585072014e-308"),
        ("63.99999999999999", "64.00000000000001", "-63.99999999999999", "-64.00000000000001"),
        ("10.970438003540039", "10.39472484588623", "", "100.0"),
        ("12.3", "12.340", "001.5", "not_a_float"),
    ]
    # Repeat enough rows (>16) to trigger TAG_FLOAT + Float-Corra!
    for i in range(40):
        a, b, c, d = vals[i % len(vals)]
        rows.append(f"{a},{b},{c},{d}")
    # Also all-f32-exact across negative/positive/zero/subnormal
    f32_rows = ["x,y"]
    import struct
    for i in range(50):
        v = (-1.0 if i % 3 == 0 else 1.0) * (0.0 if i == 0 else (2.0 ** ((i % 20) - 10)) * (1.0 + (i % 7) * 0.125))
        v32 = struct.unpack("<f", struct.pack("<f", v))[0]
        w32 = struct.unpack("<f", struct.pack("<f", v * 1.01 + 0.001))[0]
        f32_rows.append(f"{'' if i % 9 == 0 else repr(v32)},{'' if i % 11 == 0 else repr(w32)}")
    return [
        ("float_edge_matrix", ("\n".join(rows) + "\n").encode("utf-8")),
        ("float_f32_sign_nulls", ("\n".join(f32_rows) + "\n").encode("utf-8")),
    ]


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument(
        "--modes",
        nargs="+",
        default=[
            "base",
            "f64_raw_le",
            "f64_shuffle",
            "f64_bytedelta",
            "f64_xor",
            "f64_ulp",
            "f64_ulp_f32",
            "f64_corra",
            "f64_adaptive",
            "f64_adaptive_ungated",
        ],
    )
    p.add_argument("--codecs", nargs="+", default=["store", "lz4", "zstd-3", "xz-6"])
    p.add_argument("--tag", default="dev_float_ablation")
    args = p.parse_args()

    prereg_meta = runner.require_prereg(EXP_DIR)
    dev_dir = EXP_DIR / "dev_data"
    datasets = sorted(dev_dir.glob("*.csv"))
    if not datasets:
        raise SystemExit(f"No CSVs in {dev_dir}; run gen_dev_floats.py first.")

    for mode_name in args.modes:
        enc = lambda b, m=mode_name: plugin.encode_mode(b, m)
        ok_std, fails_std = runner.run_stage1_fuzz(enc, plugin.decode)
        fails_extra = []
        for cname, payload in float_torture_cases():
            e = enc(payload)
            d = plugin.decode(e)
            if d != payload:
                fails_extra.append(f"{cname}: mismatch")
        if not ok_std or fails_extra:
            raise SystemExit(f"[FUZZ FAIL] mode={mode_name}: {fails_std + fails_extra}")

        results = []
        for csv_path in datasets:
            ds = {
                "id": csv_path.stem,
                "niche": "dev_floats",
                "split": "dev",
                "kind": "file",
                "path": csv_path,
            }
            for codec in args.codecs:
                r = runner.run_plugin_eval_one(ds, codec, enc, plugin.decode, jobs=1)
                results.append(r)

        all_ok = all(r["ok"] for r in results)
        rec = {
            "ts": runner.utc_now(),
            "exp": EXP_DIR.name,
            "tag": f"{args.tag}:{mode_name}",
            "git_head": runner.git_head(),
            "mode": f"plugin:{mode_name}",
            "split": "dev",
            "codecs": args.codecs,
            "jobs": 1,
            "prereg": prereg_meta,
            "stage1_fuzz_ok": True,
            "overall_ok": all_ok,
            "results": results,
        }
        runner.append_run_log(EXP_DIR, rec)
        if not all_ok:
            raise SystemExit(f"[VERIFY FAIL] mode={mode_name}")

        # Print compact per-dataset summary line
        print(f"\n=== MODE: {mode_name} (fuzz+SHA256 100% OK) ===")
        by_ds: dict[str, dict[str, dict]] = {}
        for r in results:
            by_ds.setdefault(r["dataset"], {})[r["codec"]] = r
        for ds_id, cmap in by_ds.items():
            raw = cmap[args.codecs[0]]["raw_bytes"]
            enc_ms = cmap[args.codecs[0]]["encode_ms"]
            dec_ms = cmap[args.codecs[0]]["decode_ms"]
            mb = raw / (1024 * 1024)
            parts = [f"{c}={cmap[c]['ratio']:.2f}x ({cmap[c]['comp_bytes']//1024}KB)" for c in args.codecs]
            print(
                f"  {ds_id:28s} | "
                + " | ".join(parts)
                + f" | rust {mb/(enc_ms/1000):.0f}/{mb/(dec_ms/1000):.0f} MB/s"
            )


if __name__ == "__main__":
    main()
