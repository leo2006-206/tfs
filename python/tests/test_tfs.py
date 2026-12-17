#!/usr/bin/env python3
"""Integration tests for the `tfs` PyO3 Python bindings."""

import bz2
import statistics
import tempfile
import unittest
import zlib
from pathlib import Path

import tfs

ROOT = Path(__file__).resolve().parent.parent.parent
TIER_A = ROOT / "bench" / "datasets"


class TestTfsPythonBindings(unittest.TestCase):
    def test_builtin_and_custom_python_codecs(self):
        builtins = tfs.list_codecs()
        for c in ("zstd", "lz4", "xz", "store"):
            self.assertIn(c, builtins)

        # Register Python stdlib zlib & bz2 as pluggable custom codecs!
        tfs.register_codec(
            "custom:zlib",
            lambda data, level: zlib.compress(data, level if level is not None else 6),
            lambda data, raw_len: zlib.decompress(data),
        )
        tfs.register_codec(
            "custom:bz2",
            lambda data, level: bz2.compress(data, level if level is not None else 9),
            lambda data, raw_len: bz2.decompress(data),
        )
        self.assertIn("custom:zlib", tfs.list_codecs())
        self.assertIn("custom:bz2", tfs.list_codecs())

        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "sample.log"
            payload = "".join(
                f"2026-12-15T00:00:{i%60:02d}Z INFO req={i:05d} status=200\n"
                for i in range(600)
            )
            src.write_text(payload)

            for cid in ("custom:zlib", "custom:bz2", "lz4", "zstd"):
                out = Path(td) / f"out_{cid.replace(':', '_')}.tfs"
                summary = tfs.pack(src, out, codec=cid, verify=True)
                self.assertEqual(summary["entries"], 1)
                self.assertGreater(summary["ratio"], 1.5)

                with tfs.open(out) as arc:
                    self.assertEqual(len(arc), 1)
                    info = arc.info()
                    self.assertIn(cid, info["by_codec"])
                    self.assertEqual(arc.read_text(), payload)
                    self.assertEqual(arc.read_bytes(), payload.encode("utf-8"))

    def test_bundle_shell_ops_and_unpack(self):
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td) / "tree"
            (tree / "configs").mkdir(parents=True)
            (tree / "logs").mkdir(parents=True)
            dup = '[service]\nname = "api"\nport = 8080\n'
            (tree / "configs" / "a.toml").write_text(dup)
            (tree / "configs" / "b.toml").write_text(dup)
            (tree / "logs" / "app.log").write_text(
                "line 1 INFO ok\nline 2 ERROR timeout\nline 3 INFO recovered\nline 4 WARN slow"
            )

            arc_path = Path(td) / "bundle.tfs"
            s = tfs.pack(tree, arc_path, verify=True)
            self.assertEqual(s["entries"], 3)
            self.assertEqual(s["dedup_entries"], 1)

            rep = tfs.verify(arc_path)
            self.assertTrue(rep["ok"])

            with tfs.open(arc_path) as arc:
                self.assertIn("entries=3", repr(arc))
                tomls = arc.list(kind="toml")
                self.assertEqual(len(tomls), 2)

                st = arc.stat("logs/app.log")
                self.assertEqual(st["line_count"], 4)

                self.assertEqual(arc.head("logs/app.log", 2), [(1, "line 1 INFO ok"), (2, "line 2 ERROR timeout")])
                self.assertEqual(arc.tail("logs/app.log", 1), [(4, "line 4 WARN slow")])
                self.assertEqual(arc.slice("logs/app.log", start=2, end=3), [(2, "line 2 ERROR timeout"), (3, "line 3 INFO recovered")])

                wc_fast = arc.wc("logs/app.log", fast=True)
                self.assertEqual(wc_fast[0]["lines"], 4)
                self.assertIsNone(wc_fast[0]["words"])

                grep_res = arc.grep("ERROR", fixed_strings=True, context=1)
                self.assertEqual(len(grep_res["matches"]), 1)
                self.assertEqual(grep_res["matches"][0]["path"], "logs/app.log")
                self.assertEqual(grep_res["matches"][0]["line_number"], 2)

            out_dir = Path(td) / "extracted"
            up = tfs.unpack(arc_path, out_dir, globs=["**/*.toml"])
            self.assertEqual(up["files_extracted"], 2)
            self.assertEqual((out_dir / "configs" / "a.toml").read_text(), dup)

    def test_column_pruned_query_and_analytics_on_tier_a(self):
        saas_csv = TIER_A / "synth" / "saas_analytics.csv"
        agent_jsonl = TIER_A / "synth" / "agent_transcripts.jsonl"
        if not saas_csv.exists() or not agent_jsonl.exists():
            self.skipTest("Tier A datasets not generated")

        with tempfile.TemporaryDirectory() as td:
            csv_tfs = Path(td) / "saas.tfs"
            jsonl_tfs = Path(td) / "agent.tfs"
            tfs.pack(saas_csv, csv_tfs, verify=True)
            tfs.pack(agent_jsonl, jsonl_tfs, verify=True)

            # 1. Columnar CSV analytics via read_columns()
            with tfs.open(csv_tfs) as arc:
                sc = arc.schema()
                self.assertEqual(sc["format"], "tabular")
                self.assertTrue(sc["from_metadata_only"])

                qstats = arc.query_with_stats(
                    select=["region", "latency_ms"],
                    where="status_code == 500 and latency_ms > 1500",
                )
                self.assertTrue(qstats["stats"]["column_pruned"])
                self.assertLess(qstats["stats"]["blocks_read"], qstats["stats"]["blocks_total"])

                cols = arc.read_columns(
                    columns=["region", "latency_ms"],
                    where="status_code == 500",
                )
                self.assertEqual(len(cols["region"]), len(cols["latency_ms"]))
                self.assertGreater(len(cols["latency_ms"]), 100)
                lats = [float(x) for x in cols["latency_ms"]]
                avg_lat = statistics.mean(lats)
                self.assertGreater(avg_lat, 0.0)

            # 2. Field-pruned JSONL agent transcript inspection (skips content/thinking!)
            with tfs.open(jsonl_tfs) as arc:
                sc = arc.schema()
                self.assertEqual(sc["format"], "jsonl")
                self.assertTrue(sc["from_metadata_only"])

                rows = arc.query(
                    select=["session_id", "step_index", "model", "output_tokens"],
                    where="type == 'PLANNER_RESPONSE' and output_tokens > 850",
                    limit=10,
                )
                self.assertEqual(len(rows), 10)
                for r in rows:
                    self.assertGreater(r["output_tokens"], 850)
                    self.assertIn("session_id", r)

    def test_pack_and_unpack_jobs_and_mem_budget(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "data.csv"
            lines = ["id,group,val\n"] + [f"{i},g{i % 5},{i * 3}\n" for i in range(4000)]
            src.write_text("".join(lines), encoding="utf-8")

            arc_zstd = td / "data_zstd.tfs"
            s1 = tfs.pack(src, arc_zstd, codec="zstd", level=3, jobs=2, mem_budget="16M", verify=True)
            self.assertEqual(s1["entries"], 1)

            arc_xz = td / "data_xz.tfs"
            s2 = tfs.pack(src, arc_xz, codec="xz", level=6, jobs=1, mem_budget=24 * 1024 * 1024, verify=True)
            self.assertEqual(s2["entries"], 1)

            out_dir = td / "restored"
            u = tfs.unpack(arc_xz, out_dir, jobs=2, mem_budget="16M", force=True)
            self.assertEqual(u["files_extracted"], 1)
            self.assertEqual((out_dir / "data.csv").read_text(encoding="utf-8"), src.read_text(encoding="utf-8"))

            v1 = tfs.verify(arc_xz, jobs=2, mem_budget="16M")
            self.assertTrue(v1["ok"])
            with tfs.open(arc_xz) as arc:
                v2 = arc.verify(jobs=1, mem_budget="16M")
                self.assertTrue(v2["ok"])

            with self.assertRaises(ValueError):
                tfs.pack(src, td / "bad1.tfs", jobs=0)
            with self.assertRaises(ValueError):
                tfs.pack(src, td / "bad2.tfs", mem_budget="512K")
            with self.assertRaises(TypeError):
                tfs.unpack(arc_zstd, td / "bad_out", mem_budget=True)

    def test_json_tree_and_block_integrity_mode(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            # 1. Single-document JSON with transform="json"
            doc_path = td / "records.json"
            items = [
                {"id": i, "state": "open" if i % 2 else "closed", "tags": ["a", f"t{i%4}"]}
                for i in range(400)
            ]
            import json
            payload = json.dumps(items, indent=2) + "\n"
            doc_path.write_text(payload, encoding="utf-8")

            json_arc = td / "records.tfs"
            tfs.pack(doc_path, json_arc, transform="json", verify=True)
            with tfs.open(json_arc) as arc:
                info = arc.info()
                self.assertEqual(info["integrity_mode"], "file")
                self.assertIn("json_tree", info["by_transform"])
                self.assertEqual(arc.read_text(), payload)

            # 2. Mixed tree with integrity="block"
            tree = td / "tree"
            (tree / "small").mkdir(parents=True)
            for i in range(50):
                (tree / "small" / f"f_{i:02d}.toml").write_text(
                    f'[pkg]\nname = "p{i:02d}"\nver = "1.{i%5}.0"\n', encoding="utf-8"
                )
            big_csv = tree / "big.csv"
            big_csv.write_text(
                "id,v\n" + "".join(f"{i},{i*2}\n" for i in range(15000)),
                encoding="utf-8",
            )

            arc_file = td / "tree_file.tfs"
            arc_blk = td / "tree_block.tfs"
            s_file = tfs.pack(tree, arc_file, integrity="file", verify=True)
            s_blk = tfs.pack(tree, arc_blk, integrity="block", verify=True)
            self.assertLess(s_blk["archive_bytes"], s_file["archive_bytes"])

            with tfs.open(arc_blk) as arc:
                self.assertEqual(arc.info()["integrity_mode"], "block")
                self.assertIsNone(arc.stat("small/f_00.toml")["sha256"])
                self.assertIsInstance(arc.stat("big.csv")["sha256"], str)
                self.assertTrue(arc.verify()["ok"])

            out_dir = td / "out_blk"
            u = tfs.unpack(arc_blk, out_dir)
            self.assertEqual(u["files_extracted"], 51)
            self.assertEqual((out_dir / "big.csv").read_text(encoding="utf-8"), big_csv.read_text(encoding="utf-8"))

            with self.assertRaises(ValueError):
                tfs.pack(doc_path, td / "bad_integ.tfs", integrity="bogus")


if __name__ == "__main__":
    unittest.main(verbosity=2)
