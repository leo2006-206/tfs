# `tfs` Adversarial Security, Bug & UX Audit — Issue Tracker

**Audit Source:** Fresh-eyes `/boost` adversarial review (`2026-12-15`, baseline commit `67940f6`).
**Scope:** `/home/leowong/Project/text-files-saver/gemini` (`tfs-core`, `tfs-cli`, `tfs-py`, `README.md`, `docs/ARCHITECTURE.md`).
**Total Tracked Issues:** 48 (9 Critical, 14 High, 15 Medium, 10 Low / UX & Docs).

---

## Summary Table

| Severity | IDs | Count | Open | Fixed |
|---|---|---:|---:|---:|
| **Critical** | C1–C9 | 9 | 0 | 9 |
| **High** | H1–H14 | 14 | 0 | 14 |
| **Medium** | M1–M15 | 15 | 0 | 15 |
| **Low / UX & Docs** | U1–U10 | 10 | 0 | 10 |
| **Total** | | **48** | **0** | **48** |

---

## Critical (C1–C9)

- [x] **C1. Symlink Traversal / Arbitrary File Overwrite on `unpack`**
  - **Files:** `crates/tfs-core/src/ops/mod.rs:194-250`
  - **Root Cause:** `sanitize_dest_path` validates lexical components only; `File::create(&target)` and parent directory creation follow existing symlinks inside `dest_dir`, allowing arbitrary external file overwrite.
  - **Fix Direction:** Reject symlinks on every path component (`symlink_metadata` / `O_NOFOLLOW`), verify canonical parent stays within canonical `dest_dir`.

- [x] **C2. Setuid / Setgid / Sticky Permission Bits Restored from Untrusted Archives**
  - **Files:** `crates/tfs-core/src/container/writer.rs:256-259`, `crates/tfs-core/src/ops/mod.rs:252-256`
  - **Root Cause:** `extract_mode` preserves `0o7777` and `unpack_archive` applies untrusted `entry.unix_mode` directly via `fs::set_permissions`.
  - **Fix Direction:** Mask `mode & 0o0777` on both pack (default) and unpack.

- [x] **C3. Unbounded Allocations, Decompression/Amplification Bombs & Trailer `u64` Overflow**
  - **Files:** `crates/tfs-core/src/container/reader.rs:89-95,107,190,218,287`, `crates/tfs-core/src/codec/mod.rs:211-219`, `crates/tfs-core/src/transform/col_enc.rs:509-696`, `crates/tfs-core/src/transform/tabular.rs:530`, `crates/tfs-core/src/transform/jsonl.rs:265,443`, `crates/tfs-core/src/transform/log_template.rs:274,307`, `crates/tfs-core/src/ops/mod.rs:660`, `crates/tfs-core/src/query/engine.rs:415`
  - **Root Cause:** Unchecked `u64` addition in trailer bounds wraps around; `footer_raw_len` / `raw_len` / `Rle` / `FrontCode` lengths allocate unboundedly before validation; `XzCodec` uses `read_to_end` ignoring `raw_len`.
  - **Fix Direction:** Checked arithmetic everywhere (`checked_add`/`checked_mul`), validate file range `offset + len <= archive_size` prior to allocation, cap `XzDecoder` via `Read::take(raw_len + 1)`, verify `cbor_raw.len() == footer_raw_len`, enforce output caps + `try_reserve` + `sum(run_lens) == n` across all decoders.

- [x] **C4. Out-of-Bounds Panics & `FixedDecDelta` Divide-by-Zero on Crafted `.tfs` Archives**
  - **Files:** `crates/tfs-core/src/container/reader.rs:174-176,254-259`, `crates/tfs-core/src/transform/col_enc.rs:149-158,487-490,587`, `crates/tfs-core/src/transform/jsonl.rs:458-482`, `crates/tfs-core/src/transform/log_template.rs:324-330`, `crates/tfs-core/src/ops/mod.rs:679-744`, `crates/tfs-core/src/query/engine.rs:217-228,550-600`
  - **Root Cause:** Unchecked indexing on untrusted `dedup_of`, stream refs (`start + len` overflow), `FixedDecDelta` `10i64.pow(scale)` wrapping to `0` at `scale=64`, unchecked `DecodedColumn::get` `u32` addition, and unchecked template/key/shape indices.
  - **Fix Direction:** Replace untrusted indexing with `.get(...)` returning `TfsError::InvalidFormat`; enforce `1 <= scale <= 9`; use `checked_add` and validate spans in `DecodedColumn`.

- [x] **C5. Silent Data Corruption in `jsonl` Transform When Valid Key Precedes Non-UTF-8 Key**
  - **Files:** `crates/tfs-core/src/transform/jsonl.rs:326-353`
  - **Root Cause:** `encode_jsonl` pushes values into `key_cols` before validating UTF-8 on all keys in the object; aborting to `fallback_lines` mid-object leaves earlier columns shifted by 1 row.
  - **Fix Direction:** Validate UTF-8 for all keys in `pairs` before mutating `key_map`, `key_names`, or `key_cols`.

- [x] **C6. Unbounded Recursion Stack Overflow (SIGABRT) in `--where` Parser**
  - **Files:** `crates/tfs-core/src/query/expr.rs:424-459`
  - **Root Cause:** Recursive descent parser has no depth cap; deeply nested `((...))` or `!!!...` kills CLI or host Python interpreter with uncatchable `SIGABRT`.
  - **Fix Direction:** Enforce maximum recursion depth (e.g. `MAX_EXPR_DEPTH = 128`) returning `TfsError::Query`.

- [x] **C7. Infinite CPU Hang in `decode_tabular` & `query_tabular` via 0-Column `TabularMeta`**
  - **Files:** `crates/tfs-core/src/transform/tabular.rs:517-570`, `crates/tfs-core/src/query/engine.rs:196-238`
  - **Root Cause:** `col_names: []` is accepted, `num_rows * 64` wraps in release mode, and `for row_idx in 0..meta.num_rows` spins up to `2^58` iterations at 100% CPU.
  - **Fix Direction:** Reject `col_names.is_empty()`, use `checked_mul`, and require `meta.num_rows == col_len + ragged_rows.len() + usize::from(header_row.is_some())`.

- [x] **C8. Complete `tfs verify` Integrity Bypass via Self-`dedup_of`, Unverified `dicts`, and Unchecked `format_version`**
  - **Files:** `crates/tfs-core/src/container/reader.rs:108-110,210-214,296-352`
  - **Root Cause:** `verify()` skips any `dedup_of.is_some()` entry without checking bounds/self/cycles/matching `sha256` & `raw_size`; never verifies unreferenced `dicts` yet counts them as checked; `Archive::open` ignores `catalog.format_version` and `block.block_id`.
  - **Fix Direction:** Validate `catalog.format_version == FORMAT_VERSION` and `block.block_id == idx` in `Archive::open`; validate every `dedup_of` reference and every `dict` CRC32 in `verify()`.

- [x] **C9. Integer-Overflow Slice Panics in `col_enc.rs`, `log_template.rs`, and `ops/mod.rs`**
  - **Files:** `crates/tfs-core/src/transform/col_enc.rs:505-547,610-671,720-793`, `crates/tfs-core/src/transform/log_template.rs:277`, `crates/tfs-core/src/ops/mod.rs:663`
  - **Root Cause:** Unchecked `pos + len`, `total += l`, `pos + n * 2`, and `pos + n` overflow in bounds checks, causing slice panics in `cat` and `grep -F`.
  - **Fix Direction:** Use `checked_add`/`checked_mul` and `buf.get(pos..end)` throughout.

---

## High (H1–H14)

- [x] **H1. Guaranteed UTF-8 Char-Boundary Panic in `--where` String Escapes (CLI & Python)**
  - **Files:** `crates/tfs-core/src/query/expr.rs:317-335`
  - **Root Cause:** Consumes 1 byte after `\` inside string literals, landing mid-codepoint on multi-byte UTF-8 (`"a == '\é'"`) and panicking.
  - **Fix Direction:** Decode next char via `s[i..].chars().next()` and advance by `ch.len_utf8()`.

- [x] **H2. Multi-Chunk JSONL Query Corrupts Column Alignment & Row Widths**
  - **Files:** `crates/tfs-core/src/query/engine.rs:459-469,594-609,622-649`
  - **Root Cause:** Across chunks with no `--select`, `Jsonl` chunks emit rows ordered by per-chunk `meta.key_names` while `out_cols` is frozen from chunk 0; `Raw` fallback overwrites `out_cols` with different column order/width.
  - **Fix Direction:** Establish unified column list across all chunks (or lock `out_cols` and project every `Jsonl` and `Raw` chunk into `out_cols` consistently).

- [x] **H3. Mixed `Tabular` + `Raw` Multi-Chunk CSV Query Returns 0 Rows & `schema` Undercounts Rows**
  - **Files:** `crates/tfs-core/src/query/engine.rs:126-145,245-252`, `crates/tfs-core/src/query/schema.rs:53-63`
  - **Root Cause:** `raw_header_cache` is never populated from `Tabular` chunks, so a subsequent `Raw` chunk eats its first data row as headers; `inspect_schema` ignores `Raw` chunks when counting rows; `Raw` query path splits on `\n` (breaking multiline quoted CSV fields).
  - **Fix Direction:** Populate `raw_header_cache` from `Tabular` chunks; count rows across all chunks in `inspect_schema`; use RFC-4180 parser in `Raw` tabular query fallback.

- [x] **H4. All 4 `README.md` Python API Quickstart Snippets Crash with `TypeError`**
  - **Files:** `README.md:196-213`, `crates/tfs-py/src/lib.rs:178-182,417-424,468-479`, `crates/tfs-core/src/query/engine.rs:101-109`
  - **Root Cause:** Mismatches between README examples and `tfs-py` signatures (`slice(1, 10)` vs `(member, start, end)`, `fixed_string` vs `fixed_strings`, `compress`/`decompress` vs `compress_fn`/`decompress_fn`, and string vs numeric CSV cell values in `read_columns`).
  - **Fix Direction:** Align Python API ergonomics & kwargs (supporting intuitive calls), update README, and add an automated test running every README Python snippet.

- [x] **H5. `BrokenPipe` Panics in `ls`, `find`, `wc`, `grep -l`, and `--json` Commands**
  - **Files:** `crates/tfs-cli/src/main.rs:416,490-993`
  - **Root Cause:** Uses `println!` instead of fallible `writeln!` on locked stdout, panicking on `EPIPE` when piped to `head`, etc.
  - **Fix Direction:** Route all CLI stdout writes through a helper returning `io::Result<()>` and exit 0 cleanly on `ErrorKind::BrokenPipe`.

- [x] **H6. `read_columns` Corrupts Column Lengths on Duplicate Column Names & Reorders Keys**
  - **Files:** `crates/tfs-core/src/query/engine.rs:81-99`
  - **Root Cause:** Inserts into `BTreeMap` and appends once per selected occurrence, creating `2x`-length columns on duplicate names and sorting keys alphabetically instead of preserving requested order.
  - **Fix Direction:** Deduplicate or reject duplicate column names and return an ordered `Vec<(String, Vec<Value>)>` so Python preserves requested column order.

- [x] **H7. `tfs.register_codec` Allows Overwriting Built-In Codecs & Skips Callability Check**
  - **Files:** `crates/tfs-py/src/lib.rs:178-192`, `crates/tfs-core/src/codec/mod.rs:238-241`
  - **Root Cause:** Can overwrite reserved built-in IDs (`store`, `zstd`, `lz4`, `xz`) globally (breaking footer reads) and accepts non-callables until invocation.
  - **Fix Direction:** Reject built-in codec overwrites and validate `is_callable()` on registration.

- [x] **H8. `tfs pack` Silently Destroys Source File on Self-Overwrite & Recursively Packs Output Into Itself**
  - **Files:** `crates/tfs-core/src/container/writer.rs:153-238,726`
  - **Root Cause:** No self-overwrite check, no output exclusion when output is inside an input directory, and non-atomic `File::create(output)`.
  - **Fix Direction:** Canonicalize paths to reject output == input, exclude output path from directory walk, and write via sibling tempfile + atomic rename (after `--verify` if enabled).

- [x] **H9. Top-Level Dotted JSONL Keys Return `null` & Backtick Dotted Identifiers Fail in `--where`**
  - **Files:** `crates/tfs-core/src/query/engine.rs:214,468-483,585-605`, `crates/tfs-core/src/query/expr.rs:342-354,510-522`
  - **Root Cause:** `query_jsonl` splits `meta.key_names` on `.` before checking exact top-level keys; backtick-quoted identifiers in `--where` emit `Tok::Ident` and still get dot-split.
  - **Fix Direction:** Check exact `key_map.get(full_name)` before dot-splitting; introduce `Tok::QuotedIdent` that is never dot-split.

- [x] **H10. Duplicate CSV Column Names Silently Destroy Earlier Column Data & Duplicate Last Column**
  - **Files:** `crates/tfs-core/src/query/engine.rs:139-164,254-270`
  - **Root Cause:** `col_map` overwrites earlier indices for duplicate headers, causing even unprojected `tfs query` to drop earlier columns and duplicate the last one.
  - **Fix Direction:** Address columns by index `0..col_names.len()` when `select` is empty; handle/disambiguate duplicates cleanly.

- [x] **H11. Multi-Chunk Wide CSVs (Rows >= ~33 KB) Lose Header Propagation & Return `null` for Chunks `1..K`**
  - **Files:** `crates/tfs-core/src/container/writer.rs:531-543`
  - **Root Cause:** Sniffs chunk 0 header by running full `encode_tabular` (needs >= 4 rows) on a truncated 64 KB prefix, gated on `kind == DetectedKind::Tabular`. Fails on wide rows or split quotes and skips forced `--transform tabular`.
  - **Fix Direction:** Parse only preamble + first complete header row from chunk 0 (no 64 KB cap / 4-row requirement), and propagate whenever tabular transform is enabled.

- [x] **H12. `tfs schema` Succeeds While `tfs query` Refuses Forced `--transform tabular`/`jsonl` Files Sniffed as `Text`**
  - **Files:** `crates/tfs-core/src/query/schema.rs:46-106`, `crates/tfs-core/src/query/engine.rs:69-77`
  - **Root Cause:** `query_entry` checks `entry.kind` only instead of chunk `transform` first.
  - **Fix Direction:** Dispatch on chunk `TransformKind::Tabular`/`TransformKind::Jsonl` before falling back to `entry.kind`.

- [x] **H13. `tfs unpack` Silently Overwrites Existing Files, Accepts `""`/`"."` Paths, and Overwrites Duplicate Archive Entries**
  - **Files:** `crates/tfs-core/src/ops/mod.rs:194-260`, `crates/tfs-core/src/container/reader.rs:111-116`
  - **Root Cause:** `sanitize_dest_path` permits empty/`.`; `Archive::open` allows duplicate `entry.path`; `unpack` clobbers existing files in default `-o .` without guard.
  - **Fix Direction:** Require >= 1 `Component::Normal` and reject NUL bytes in `sanitize_dest_path`; reject duplicate `entry.path` in `Archive::open`; add overwrite protection (`--force` / `--no-clobber`).

- [x] **H14. O(K²) Duplicate-Key Scan in `jsonl.rs` Before Key-Count Guardrail**
  - **Files:** `crates/tfs-core/src/transform/jsonl.rs:148-157`
  - **Root Cause:** Quadratic loop checks duplicate keys per line before the 256-key cap is enforced, causing multi-second/minute CPU stall on wide JSON objects.
  - **Fix Direction:** Bail out immediately when `pairs.len() > 256` (or track keys with a small `HashSet`).

---

## Medium (M1–M15)

- [x] **M1. Binary file inconsistency in `wc` vs `wc --fast`, and `head`/`tail`/`slice` returning empty** (`writer.rs:525-529`, `ops/mod.rs:317-324,360-375,414-425`)
- [x] **M2. `grep_archive` reports `truncated: false` even when `--max-matches` truncated results** (`ops/mod.rs:974-1044`)
- [x] **M3. `grep -C` duplicates overlapping context lines, omits `--` separators, and drops context across chunk boundaries** (`ops/mod.rs:911-945`, `tfs-cli/src/main.rs:867-895`)
- [x] **M4. Global `--max-bytes` ignored by most commands, emits invalid JSON, exceeds cap by 1 byte, and splits UTF-8 codepoints** (`tfs-cli/src/main.rs:407-449`)
- [x] **M5. `parse_target` breaks on paths containing `.tfs:` and non-`.tfs` archives with colons in member names** (`tfs-cli/src/main.rs:352-368`)
- [x] **M6. Query expression parser/evaluator quirks** (RHS ident -> string literal, no scientific notation `1e2`, `1e-12` epsilon / `>2^53` precision loss, `"NaN"` `!=` false, nonexistent columns silently returning `null`/0 rows, empty vs `""`, undocumented `~`/`=`) (`query/expr.rs:123-216,364,485`)
- [x] **M7. Python binding exception types, lifecycle & `read_text()`** (`TfsError::Io` -> `RuntimeError` instead of `OSError`, CLI syntax in errors, no-op `__exit__`/no `close()`, lossy `read_text()`, `pack([], out)` empty archive, `member` ignoring `globs`) (`tfs-py/src/lib.rs:25-31,284-303,380-390`)
- [x] **M8. Packing symlink handling, double/triple-read TOCTOU, repeated `File::open` on read, lossy non-UTF-8 paths** (`writer.rs:159-218,426,503,633`, `reader.rs:216`)
- [x] **M9. Integer overflow on `block_size_kib * 1024` & `chunk_size_kib * 1024`, silent `0` clamping** (`tfs-cli/src/main.rs:528-529`, `tfs-py/src/lib.rs:235-236`)
- [x] **M10. Negative compression levels (`--level -1`) rejected by clap & unvalidated per-codec ranges** (`tfs-cli/src/main.rs:126-127`)
- [x] **M11. `tfs grep -i -F` uses ASCII-only lowercasing (misses Unicode case-insensitive matches)** (`ops/mod.rs:479-480,498-501`)
- [x] **M12. `tfs grep -l` ignores `--max-matches`, and `grep -m 0` scans entire archive / returns 1 match in direct path** (`ops/mod.rs:712-738,1029-1032`)
- [x] **M13. `tfs grep` binary-entry inconsistency (skips binary on archive target, searches on explicit `:member`)** (`ops/mod.rs:955-970`)
- [x] **M14. `tfs-py` swallows `KeyboardInterrupt`/`SystemExit` in custom codecs + API edge cases** (`list(glob)` single str, `select=[]` == all cols, `pack` iterable support, `bytes` vs `list[int]` codec output, `unregister_codec` & GIL-safe `Drop`) (`tfs-py/src/lib.rs:110-164,330-351,525-541`)
- [x] **M15. `schema` & `query` output bugs** (raw CSV comment preamble overcount, ragged-row count mismatch, mixed JSONL+Raw schema, `--format jsonl` key reordering, `column_pruned` when 1 block, CSV header `trim_matches('"')`, JSONL raw escaped keys) (`query/schema.rs:78-149,174`, `tfs-cli/src/main.rs:997-1006`, `query/engine.rs:175`, `tabular.rs:402`, `jsonl.rs:92,332`)

---

## Low / UX & Documentation (U1–U10)

- [x] **U1.** Single-file `tfs pack <file>` requires `-o` or `--per-file` instead of defaulting to `<file>.tfs`.
- [x] **U2.** Inconsistent glob flags across `unpack`, `ls`, `find`, `wc`, and `grep`.
- [x] **U3.** Silent flag conflicts / ignored flags (`pack --per-file -o`, `cat --json`, `:member --glob`, `slice 0:5` / `10:5`).
- [x] **U4.** Transform naming mismatch (`log_template` / `front_code` displayed in `info`/`README.md` vs `log` / `frontcode` in CLI `--transform`).
- [x] **U5.** `tfs grep` Unix convention gaps (exit `0` on no match instead of `1`, missing `-v`, `-c`, `-A`/`-B`, multi-archive `tfs grep pat *.tfs`). *(Exit codes `0`/`1`/`2` + `-v`/`-c`/`-A`/`-B` done; multi-archive deferred.)*
- [x] **U6.** `tfs ls` vs `tfs find` redundancy and inconsistent flags (`-l`, filters, TSV output).
- [x] **U7.** `tfs query` formatting & selection gaps (sanitized embedded `\n`/`\r`/`\t` in `--format table`, repeatable `-s/--select` with `\,` comma escaping, `--count` flag, piping hint in `query --help`; `--sort` intentionally skipped in favor of Unix piping).
- [x] **U8.** Missing high-value operations (stdin packing `tfs pack - -o out.tfs [--name ...]`, single-member unpack `tfs unpack a.tfs:member -o file`, multi-archive `verify`/`info`, `-L` short flag on `slice`, uniform top-level JSON object wrappers across all `--json` commands).
- [x] **U9.** Multi-directory basename collision (`d1/sub` + `d2/sub`) disambiguated by shortest distinct parent suffix and `.` prefix resolved cleanly in `tfs pack`.
- [x] **U10.** `docs/ARCHITECTURE.md` spec synced with actual v1 implementation (32B trailer layout & IEEE CRC32, 64 KB small-file threshold, actual CLI flags & Python API).
