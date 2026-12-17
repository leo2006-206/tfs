"""Automated Python binding regression tests for audit findings (H4, H6, H7, M7, M9, M14, Q3, C6)."""

import bz2
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import tfs


class TestAuditRegressions(unittest.TestCase):
    def test_h4_readme_quickstart_snippets_and_q3_csv_numeric_coercion(self):
        with tempfile.TemporaryDirectory() as td:
            csv_path = Path(td) / "saas.csv"
            csv_path.write_text(
                "id,zip,region,status_code,latency_ms\n"
                "1,02138,us-east-1,500,1200.5\n"
                "2,00123,us-east-1,500,1500\n"
                "3,94107,eu-west-1,200,50\n"
                "4,02138,us-east-1,500,1300\n"
            )
            arc_path = Path(td) / "saas.tfs"
            tfs.pack(str(csv_path), str(arc_path), codec="zstd", level=3, verify=True)

            with tfs.open(str(arc_path)) as arc:
                cols = arc.read_columns(
                    columns=["zip", "region", "latency_ms"],
                    where="status_code == 500 and latency_ms > 1000",
                )
                # Q3: numeric CSV cells coerced cleanly, leading-zero zip preserved as str
                self.assertEqual(cols["zip"], ["02138", "00123", "02138"])
                self.assertAlmostEqual(sum(cols["latency_ms"]), 4000.5)

                # README snippet #2: arc.slice(1, 3) works cleanly on single-file archive
                snippet = arc.slice(1, 3)
                self.assertEqual(len(snippet), 3)

                # README snippet #3: fixed_string kwarg works
                hits = arc.grep("us-east-1", fixed_string=True, max_matches=2)
                self.assertEqual(len(hits["matches"]), 2)

            # README snippet #4: register_codec with compress/decompress kwargs
            tfs.register_codec(
                "py-bz2-audit",
                compress=lambda data, level: bz2.compress(data, compresslevel=level or 9),
                decompress=lambda data, raw_len: bz2.decompress(data),
            )
            txt = Path(td) / "notes.txt"
            txt.write_text("hello custom bz2 codec\n" * 20)
            bz_arc = Path(td) / "notes.bz2.tfs"
            tfs.pack(str(txt), str(bz_arc), codec="py-bz2-audit", level=9, verify=True)

    def test_h6_read_columns_duplicate_and_order(self):
        with tempfile.TemporaryDirectory() as td:
            csv_path = Path(td) / "d.csv"
            csv_path.write_text("a,b,c\n1,2,3\n4,5,6\n7,8,9\n10,11,12\n")
            arc_path = Path(td) / "d.tfs"
            tfs.pack(str(csv_path), str(arc_path))
            with tfs.open(str(arc_path)) as arc:
                cols = arc.read_columns(columns=["c", "a", "a"])
                self.assertEqual(len(cols["a"]), 4)
                self.assertEqual(len(cols["c"]), 4)
                self.assertEqual(list(cols.keys()), ["c", "a"])

    def test_h7_register_codec_rejects_builtin_overwrite_and_non_callable(self):
        # Run in subprocess so an unfixed overwrite of built-in 'zstd' doesn't poison other tests
        script = (
            "import tfs\n"
            "for call, exc in [\n"
            "    (lambda: tfs.register_codec('zstd', lambda d, l: d, lambda d, n: d), ValueError),\n"
            "    (lambda: tfs.register_codec('bad-not-callable', 123, 456), TypeError),\n"
            "]:\n"
            "    try:\n"
            "        call()\n"
            "        raise SystemExit(1)\n"
            "    except exc:\n"
            "        pass\n"
        )
        cp = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=5)
        self.assertEqual(cp.returncode, 0, f"register_codec validation failed: rc={cp.returncode}, err={cp.stderr}")

    def test_m7_io_error_lifecycle_close_and_empty_pack(self):
        with self.assertRaises(OSError):
            tfs.open("/nonexistent/path/that/does/not/exist.tfs")

        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                tfs.pack([], str(Path(td) / "empty.tfs"))

            f = Path(td) / "a.txt"
            f.write_bytes(b"hello\xffworld\n")
            arc_path = Path(td) / "a.tfs"
            tfs.pack(str(f), str(arc_path))

            arc = tfs.open(str(arc_path))
            # Strict utf-8 decoding should raise UnicodeDecodeError on \xff when errors='strict'
            with self.assertRaises(UnicodeDecodeError):
                arc.read_text(errors="strict")
            arc.close()
            # Accessing closed archive should raise ValueError
            with self.assertRaises(ValueError):
                arc.info()

    def test_m9_overflow_and_zero_kib_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "a.txt"
            f.write_text("hello\n")
            with self.assertRaises(ValueError):
                tfs.pack(str(f), str(Path(td) / "a.tfs"), chunk_size_kib=0)
            with self.assertRaises(ValueError):
                tfs.pack(str(f), str(Path(td) / "b.tfs"), block_size_kib=1 << 54)

    def test_m14_keyboard_interrupt_and_codec_return_type_and_generator(self):
        def boom_ki(data, level):
            raise KeyboardInterrupt("user ctrl-c")

        tfs.register_codec("py-ki-test", boom_ki, lambda d, n: d)
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "a.txt"
            f.write_text("hello world\n" * 50)
            with self.assertRaises(KeyboardInterrupt):
                tfs.pack(str(f), str(Path(td) / "ki.tfs"), codec="py-ki-test")

            # Codec returning list[int] instead of bytes should be rejected
            tfs.register_codec("py-badret-test", lambda d, l: [1, 2, 3], lambda d, n: d)
            with self.assertRaises((TypeError, RuntimeError)):
                tfs.pack(str(f), str(Path(td) / "br.tfs"), codec="py-badret-test")

            # Generator input to tfs.pack should work
            out = Path(td) / "gen.tfs"
            tfs.pack((str(p) for p in [f]), str(out))
            self.assertTrue(out.exists())

    def test_c6_python_deep_where_does_not_sigabrt(self):
        """Run deep --where in isolated python subprocess so SIGABRT fails cleanly instead of killing unittest."""
        with tempfile.TemporaryDirectory() as td:
            csv_path = Path(td) / "d.csv"
            csv_path.write_text("a,b\n1,2\n3,4\n5,6\n7,8\n")
            arc_path = Path(td) / "d.tfs"
            tfs.pack(str(csv_path), str(arc_path))

            script = (
                "import tfs\n"
                f"with tfs.open({str(arc_path)!r}) as a:\n"
                "    try:\n"
                "        a.query(where='(' * 25000 + 'a==1' + ')' * 25000)\n"
                "        raise SystemExit(99)\n"
                "    except ValueError:\n"
                "        raise SystemExit(0)\n"
            )
            cp = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=5)
            self.assertEqual(
                cp.returncode,
                0,
                f"expected clean ValueError (exit 0), got rc={cp.returncode}, stderr={cp.stderr}",
            )

    def test_r2_m2_mem_budget_u64_and_jobs_rejects_bool(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "a.txt"
            src.write_text("hello world\n" * 100)
            arc = Path(td) / "a.tfs"

            # Valid u64 >= 2**63 must succeed (not raise TypeError)
            s = tfs.pack(src, arc, mem_budget=2**63)
            self.assertEqual(s["entries"], 1)

            # Out-of-range integers must raise ValueError or OverflowError (NOT TypeError)
            with self.assertRaises((ValueError, OverflowError)):
                tfs.pack(src, Path(td) / "ov1.tfs", mem_budget=2**64)
            with self.assertRaises(ValueError):
                tfs.pack(src, Path(td) / "neg.tfs", mem_budget=-(2**70))
            with self.assertRaises(ValueError):
                tfs.pack(src, Path(td) / "frac_ov.tfs", mem_budget="18446744073709551616.0")

            # bool must be rejected with TypeError for jobs on both pack & unpack
            with self.assertRaises(TypeError):
                tfs.pack(src, Path(td) / "b1.tfs", jobs=True)
            with self.assertRaises(TypeError):
                tfs.pack(src, Path(td) / "b2.tfs", jobs=False)
            with self.assertRaises(TypeError):
                tfs.unpack(arc, Path(td) / "u1", jobs=True)
            with self.assertRaises(TypeError):
                tfs.unpack(arc, Path(td) / "u2", jobs=False)

    def test_v2_m5_globs_str_and_bool_rejection_and_version_m1(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "dir"
            d.mkdir()
            (d / "a.txt").write_text("hello alpha\nworld\n")
            (d / "b.log").write_text("hello beta\n")
            arc_path = Path(td) / "dir.tfs"
            tfs.pack(d, arc_path, verify=True)

            # M1: module __version__ and archive creator reflect 0.2.0
            self.assertEqual(tfs.__version__, "0.2.0")
            with tfs.open(arc_path) as arc:
                self.assertIn("0.2.0", arc.info()["creator"])

                # M5: single str glob accepted consistently across wc, grep, unpack
                wc_res = arc.wc(globs="*.txt")
                self.assertEqual(len(wc_res), 1)
                self.assertEqual(wc_res[0]["path"], "a.txt")

                grep_res = arc.grep("hello", globs="*.txt")
                self.assertEqual(len(grep_res["matches"]), 1)
                self.assertEqual(grep_res["matches"][0]["path"], "a.txt")

                # M5: bool rejected with TypeError on integer kwargs
                for fn in [
                    lambda: arc.list(min_size=True),
                    lambda: arc.list(max_size=False),
                    lambda: arc.list(min_lines=True),
                    lambda: arc.list(max_lines=False),
                    lambda: arc.grep("hello", context=True),
                    lambda: arc.grep("hello", before_context=True),
                    lambda: arc.grep("hello", after_context=False),
                    lambda: arc.grep("hello", max_matches=True),
                    lambda: arc.head(n=True),
                    lambda: arc.tail(n=False),
                ]:
                    with self.assertRaises(TypeError):
                        fn()

            out_dir = Path(td) / "u_str"
            u_res = tfs.unpack(arc_path, out_dir, globs="*.txt")
            self.assertEqual(u_res["files_extracted"], 1)
            self.assertTrue((out_dir / "a.txt").exists())
            self.assertFalse((out_dir / "b.log").exists())

            for fn in [
                lambda: tfs.pack(d, Path(td) / "b1.tfs", block_size_kib=True),
                lambda: tfs.pack(d, Path(td) / "b2.tfs", chunk_size_kib=False),
                lambda: tfs.pack(d, Path(td) / "b3.tfs", level=True),
            ]:
                with self.assertRaises(TypeError):
                    fn()


if __name__ == "__main__":
    unittest.main()
