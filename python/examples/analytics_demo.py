#!/usr/bin/env python3
"""Example: using `tfs` Python bindings for column-pruned analytics & agent transcript inspection."""

import statistics
import tempfile
from collections import defaultdict
from pathlib import Path

import tfs

ROOT = Path(__file__).resolve().parent.parent.parent
SAAS_CSV = ROOT / "bench" / "datasets" / "synth" / "saas_analytics.csv"
AGENT_JSONL = ROOT / "bench" / "datasets" / "synth" / "agent_transcripts.jsonl"


def main():
    with tempfile.TemporaryDirectory() as td:
        csv_arc = Path(td) / "saas.tfs"
        jsonl_arc = Path(td) / "agent.tfs"
        s1 = tfs.pack(SAAS_CSV, csv_arc)
        s2 = tfs.pack(AGENT_JSONL, jsonl_arc)
        print(f"Packed CSV:   {s1['raw_bytes']:,} -> {s1['archive_bytes']:,} B ({s1['ratio']:.2f}x)")
        print(f"Packed JSONL: {s2['raw_bytes']:,} -> {s2['archive_bytes']:,} B ({s2['ratio']:.2f}x)\n")

        # 1. Grouped p95 latency by region (column-pruned: skips 8 of 11 columns!)
        with tfs.open(csv_arc) as arc:
            cols = arc.read_columns(
                columns=["region", "latency_ms"],
                where="status_code == 500",
            )
            by_region = defaultdict(list)
            for reg, lat in zip(cols["region"], cols["latency_ms"]):
                by_region[reg].append(float(lat))

            print("HTTP 500 latency by region (read_columns, zero extraction):")
            for reg, vals in sorted(by_region.items()):
                vals.sort()
                p95 = vals[int(0.95 * (len(vals) - 1))]
                print(f"  {reg:15s}: n={len(vals):3d}  avg={statistics.mean(vals):6.1f}ms  p95={p95:6.1f}ms")

        # 2. Agent transcript token audit (field-pruned: never decompresses `content`/`thinking`!)
        with tfs.open(jsonl_arc) as arc:
            q = arc.query_with_stats(
                select=["model", "output_tokens"],
                where="type == 'PLANNER_RESPONSE'",
            )
            by_model = defaultdict(list)
            for model, tok in q["rows"]:
                by_model[model].append(tok)
            st = q["stats"]
            print(f"\nAgent output tokens by model (blocks read: {st['blocks_read']}/{st['blocks_total']}):")
            for m, toks in sorted(by_model.items()):
                print(f"  {m:20s}: steps={len(toks):4d}  total={sum(toks):7,d}  avg={statistics.mean(toks):5.1f}")


if __name__ == "__main__":
    main()
