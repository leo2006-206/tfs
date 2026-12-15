# Session Handoff — `tfs` Audit Remediation (Phase 2 Next)

**Workspace:** `/home/leowong/Project/text-files-saver/gemini` (git-initialized; do NOT touch sibling `../claude/`).
**Current State:** Milestones 1–6 + **Audit Phase 1 (`C1–C9`, `H13–H14`)** are complete, tested, and committed (`13d3243`). All verifiable audit bugs (`C1–C9`, `H1–H14`, `M1–M15`) already have **automated Red-Green regression tests** in place.
**Next Goal:** Execute **Phase 2** (High-severity fixes + Python bindings), verify every Phase 2 test flips `RED → GREEN`, update `docs/AUDIT_ISSUES.md`, commit, and **STOP for a user checkpoint** before Phase 3.

---

## 1. Quick Verification Commands (Run First in Next Session)

```bash
# 1. Run existing core tests (20/20 GREEN)
cargo test --offline --manifest-path /home/leowong/Project/text-files-saver/gemini/Cargo.toml --lib --test container_ops --test query_ops --test transforms_roundtrip

# 2. Run full Rust suite including audit regressions (Phase 1 = 16/16 GREEN; Phase 2/3 = 23 RED)
cargo test --offline --no-fail-fast --manifest-path /home/leowong/Project/text-files-saver/gemini/Cargo.toml

# 3. Rebuild/stage Python extension (`python/tfs.abi3.so`) & run Python tests
#    (Currently: 3/3 test_tfs.py GREEN, 1/7 test_audit_regressions.py GREEN [C6], 6/7 RED [Phase 2/3])
bash /home/leowong/Project/text-files-saver/gemini/python/build_ext.sh
PYTHONPATH=/home/leowong/Project/text-files-saver/gemini/python python3 -m unittest discover -s /home/leowong/Project/text-files-saver/gemini/python/tests -v
```

---

## 2. Locked-In User Design Decisions (Q1–Q4)

- **Q1 (`H13` `tfs unpack` overwrite safety):** Refuse to overwrite existing files by default unless `--force` (`-f`) is passed. *(Done in Phase 1.)*
- **Q2 (`U5` `tfs grep` exit codes):** Follow standard `grep`/`rg` exit codes (`0` = match found, `1` = no match, `2` = error). *(Queued for Phase 3; test `q2_u5_grep_exit_codes_match_standard_grep` already written.)*
- **Q3 (`H4` CSV cell typing in `query` / Python `read_columns`):** Coerce numeric CSV cells cleanly to `int`/`float` while preserving leading-zero strings (e.g. `"02138"`) as strings. *(Queued for Phase 2; test `test_h4_readme_quickstart_snippets_and_q3_csv_numeric_coercion` already written.)*
- **Q4 (Checkpointed execution):** **Stop and report after Phase 2** so the user can check session size and decide whether to continue Phase 3 here or hand off again.

---

## 3. Progress Tracker (`docs/AUDIT_ISSUES.md`)

- **Full issue tracker (48 issues):** `docs/AUDIT_ISSUES.md` (11/48 checked off: all 9 Critical `C1–C9` + `H13–H14`).
- **Reusable review prompt:** `docs/REVIEW_PROMPT.md`.
- **Automated regression suites:**
  - `crates/tfs-cli/tests/audit_cli.rs` (21 tests: 12 Phase 1 GREEN, 9 Phase 2/3 RED)
  - `crates/tfs-core/tests/audit_regressions.rs` (18 tests: 4 Phase 1 GREEN, 14 Phase 2/3 RED)
  - `python/tests/test_audit_regressions.py` (7 tests: 1 Phase 1 GREEN, 6 Phase 2/3 RED)

---

## 4. Next Session Scope: Phase 2 Checklist (Then STOP for Checkpoint)

Implement the following fixes (and flip all corresponding tests from `RED → GREEN`):

1. **`--where` UTF-8 Escape Panic (`H1`)** — `crates/tfs-core/src/query/expr.rs`
   - Fix `\` escape scanning inside string literals to decode the next `char` (`s[i..].chars().next()`) and advance by `ch.len_utf8()`.
   - *Flips green:* `audit_cli::h1_where_utf8_escape_does_not_panic`.
2. **Query Engine & Schema Correctness (`H2`, `H3`, `H6`, `H9`, `H10`, `H12`)** — `crates/tfs-core/src/query/{engine,expr,schema}.rs`
   - `H2`: Multi-chunk JSONL (`Jsonl`+`Jsonl` and `Jsonl`+`Raw`) — build unified column schema when `select` is empty and project every chunk into `out_cols` without overwriting `out_cols`.
   - `H3`: Mixed `Tabular`+`Raw` CSV — populate `raw_header_cache` from `Tabular` chunks, use RFC-4180 parser on `Raw` fallback, and include `Raw` chunks in `inspect_schema` row count.
   - `H6`: `read_columns` — deduplicate/preserve requested column order instead of pushing duplicate values into `BTreeMap` (return ordered `Vec<(String, Vec<Value>)>` or deduplicated map preserving order in `tfs-py`).
   - `H9`: Top-level dotted JSONL keys (`http.status`, `service.name`) — check exact `key_map.get(full_name)` before dot-splitting; add `Tok::QuotedIdent` for backtick-quoted identifiers in `expr.rs` so `` `http.status` `` is never dot-split.
   - `H10`: Duplicate CSV headers (`id,val,val`) — index columns directly `0..col_names.len()` when `select` is empty.
   - `H12`: `query_entry` — dispatch on chunk `TransformKind::Tabular`/`Jsonl` before falling back to `entry.kind`.
   - *Flips green:* `h2_*`, `h3_*`, `h6_*` (core + Python), `h9_*`, `h10_*`, `h12_*`.
3. **Writer Safety & Wide Multi-Chunk CSV Header Propagation (`H8`, `H11`)** — `crates/tfs-core/src/container/writer.rs`
   - `H8`: Canonicalize `output` path, reject `output == input`, exclude `output` from directory walks, and write via sibling tempfile + atomic rename (after `--verify` if enabled).
   - `H11`: Replace the 64 KB `encode_tabular` probe in `writer.rs` with a lightweight header-row parser (preamble + first complete RFC-4180 row, no 64 KB cap / 4-row requirement) and run it whenever `Tabular` transform is active (including forced `--transform tabular`).
   - *Flips green:* `audit_cli::h8_*`, `audit_regressions::h11_*`.
4. **CLI `BrokenPipe` Safety (`H5`)** — `crates/tfs-cli/src/main.rs`
   - Replace raw `println!` across all subcommands (`ls`, `find`, `wc`, `grep -l`, `--json`, etc.) with fallible `writeln!` on locked stdout and handle `ErrorKind::BrokenPipe` with clean exit 0.
   - *Flips green:* `audit_cli::h5_broken_pipe_in_ls_exits_cleanly_without_panic`.
5. **Python Bindings, CSV Numeric Coercion (Q3) & README Alignment (`H4`, `H7`, `M7`, `M14`)** — `crates/tfs-py/src/lib.rs`, `crates/tfs-core/src/query/{engine,expr}.rs`, `README.md`
   - `H4` + Q3: Check `FieldVal::from_csv_cell` / `csv_cell_to_json` so numeric CSV cells coerce cleanly to `int`/`float` (not strings) while preserving leading-zero strings like `"02138"` as `str`. Align `tfs-py` signatures/aliases (`slice(start, end)` / `slice(member, start, end)`, `grep(..., fixed_string=...)` alias for `fixed_strings`, `register_codec(id, compress=..., decompress=...)` aliases for `compress_fn`/`decompress_fn`) and verify `README.md` snippets run cleanly.
   - `H7`: Reject overwriting built-in codecs (`store`, `zstd`, `lz4`, `xz`) and validate `is_callable()` in `register_codec`.
   - `M7`: Map `TfsError::Io` → `OSError`/`FileNotFoundError`, implement `Archive.close()` & real `__exit__` (raise `ValueError` after close), add `encoding`/`errors` to `read_text()`, reject empty `tfs.pack([], out)`.
   - `M14`: Preserve `KeyboardInterrupt`/`SystemExit` raised inside Python custom codecs, enforce `bytes`/`bytearray` codec return type (not `list[int]`), accept general iterables/generators in `tfs.pack`, accept `list[str]` in `Archive.list`, distinguish `select=[]` from `select=None`, add `unregister_codec` & GIL-safe `Drop`.
   - *Flips green:* `test_h4_*`, `test_h6_*`, `test_h7_*`, `test_m7_*`, `test_m14_*` (and rebuild `python/tfs.abi3.so` via `bash python/build_ext.sh`!).

### Phase 2 Exit Criteria (Then STOP)
- Rebuild release CLI (`cargo build --release --offline`) and Python extension (`bash python/build_ext.sh`).
- Confirm all 23 pre-existing tests, all 17 Phase 1 tests, and all Phase 2 tests (`H1–H12`, `M7`, `M14`) are **GREEN** (with zero compiler warnings).
- Check off completed issues in `docs/AUDIT_ISSUES.md`, commit Phase 2 cleanly, and **STOP for user checkpoint** before starting Phase 3.

---

## 5. Deferred to Phase 3 & 4 (After Phase 2 Checkpoint)

- **Phase 3 (Medium Bugs & UX Polish):** `M1`–`M6`, `M8`–`M13`, `M15`, plus `U1`–`U10` (including Q2 standard `grep` exit codes `0`/`1`/`2`, `--max-bytes` UTF-8 & JSON handling, `parse_target` `.tfs:` fix, `--level -1`, `block_size_kib`/`chunk_size_kib` overflow/zero rejection, open-`File` handle for `Archive`, binary `wc`/`head`/`grep` consistency, `grep` `truncated: true` / `-C` dedup / Unicode `-i -F` / `-l -m`, `schema`/`query` `M15` edge cases, and `docs/ARCHITECTURE.md` spec sync).
- **Phase 4 (Final Verification):** All 46 audit tests + 23 original tests 100% GREEN, Tier A benchmark re-verification (`bench/bench_m3.py`, `bench/bench_m4.py`) confirming zero ratio/latency regressions, final `docs/STATUS.md` update.
