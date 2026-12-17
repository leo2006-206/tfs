# Adversarial Audit Tracker — `tfs` v0.2 (Promotion Batch v2, commit `ad6c9bc`)

- **Date:** 2026-12-17
- **Target:** `/home/leowong/Project/text-files-saver/gemini/` (`ad6c9bc`, `~/.local/bin/tfs-g0.2`, `gemini/python/tfs.abi3.so`)
- **Hard Constraints:**
  - Work strictly inside `/home/leowong/Project/text-files-saver/gemini/`. **Never read, inspect, or touch sibling `../claude/`.**
  - Use `cargo test --offline` and `cargo build --release --offline`.
  - Rebuild `gemini/python/tfs.abi3.so` via `bash python/build_ext.sh` (offline-compatible) and re-install `~/.local/bin/tfs-g0.2`.
  - **User decision:** Backward compatibility with `tfs-g0.1` archives is **not required** (user will re-pack existing archives).
- **Protocol (`/leo-adversarial-audit-tdd`):**
  1. **Phase 0 (Complete):** Cold 3-part adversarial audit recorded below (0 code edits made yet).
  2. **Phase 1 (Next):** Red-first automated regression tests (isolated subprocesses with timeouts/RLIMITs for crash/OOM tests; live doc/README test) confirmed failing against unpatched code.
  3. **Phase 2:** Phased remediation in strict severity order: **Critical (`C1`–`C5`) → verify green → commit** → **High (`H1`–`H5`) → verify green → commit** → **Medium (`M1`–`M5`) + Low/UX (`L1`–`L2`) → verify green → commit** → **Final Verification Gate** (100% Rust + Python tests, zero compiler warnings, rebuild release binary & `.so`, re-verify benchmarks).

---

## Verified Clean Areas (Phase 0 Probes Passed)
- **`tfs grep -F` soundness across all 12 column tags** (`Raw`, `Const`, `Rle`, `IntDelta`, `IntRaw`, `FixedDecDelta`, `Dict`, `FrontCode`, `RawDelim`, `HexBinary`, `HorizDiff`, `Float64`): 0 mismatches against raw storage across 13 needles including cross-delimiter needles.
- **Adversarial JSON inputs to `JSHD`:** 10,000-deep `[[[...]]]` (cleanly falls back to `raw` at `MAX_DEPTH = 256`), 256-deep nested JSON, lone surrogates (`\uD800\uDFFF`), `i64::MIN`/`u64::MAX`/subnormals/`-0.0`, non-UTF-8 bytes inside strings, trailing garbage, and mixed CRLF/LF all roundtrip byte-exact without panicking.
- **`README.md` Python Quickstart:** Ran end-to-end against `bench/datasets/synth/saas_analytics.csv` cleanly.

---

## Findings Tracker (17 Issues: 5 Critical, 5 High, 5 Medium, 2 Low/UX)

### Critical

#### [x] C1 — Encoder-Side `Float-Corra` Transitive Chain Produces Corrupt, Undecodable Archives on Valid CSVs
- **Location:**
  - `crates/tfs-core/src/transform/col_enc.rs:935-948` (`build_float_plan`)
  - `crates/tfs-core/src/transform/col_enc.rs:1911-1915` (`encode_columns_table`)
- **Root Cause:** `build_float_plan` checks `if accepted.contains_key(&ri)` instead of iteratively resolving dependencies against `plan`. In a transitive Float-Corra chain `C -> B -> A` where `A` is rejected from `accepted`, `B` fails its `self_choice` fallback and is omitted from `plan` (encoded via `encode_string_col`, which leaves `float_bits: None` on decode), yet `C` sees `accepted.contains_key(&B) == true` and still emits `FSUB_CORRA_ULP` referencing `B`. Without `--verify`, `tfs pack` exits 0 silently and writes a permanently unreadable archive.
- **Live Repro (Confirmed):** 500-row 3-column CSV (`a,b,c`) with row 0 `1.5,1.5,1.5` and 5-decimal floats (`100.0 + (rng % 100000)/1e5`, `b = a + {1e-5, 2e-5}`, `c = b + 1e-5`):
  - `tfs pack corra3_d5.csv -o corra3_d5.csv.tfs --transform tabular --verify` fails with:
  - `Error [E_CORRUPT]: integrity check failed: corra3_d5.csv: invalid archive format: float64 corra reference column missing float cache`
- **Fix Strategy:** Replace single-pass `accepted -> plan` filter in `build_float_plan` with a fixed-point loop (or topological resolution): start with `plan = accepted`, repeatedly inspect every `(ti, choice)` whose `choice.ref_col == Some(ri)`: if `!plan.contains_key(&ri)`, fall back to `self_choice[&ti]` if it beats `0.97 * ascii_bits_per_canon` (with `ref_col: None`), else remove `ti` from `plan`, repeating until no entries change. Assert invariant: every `choice.ref_col` in returned `plan` is a key in `plan`.

#### [x] C2 — Unbounded Recursion Stack Overflow (`SIGABRT`) on Deep Acyclic `HorizDiff` / `Float-Corra` Chains
- **Location:**
  - `crates/tfs-core/src/transform/col_enc.rs:2998-3032` (`decode_columns_bounded::resolve`)
  - `crates/tfs-core/src/transform/col_enc.rs:3049-3078` (`decode_column_subset_bounded::resolve_sub`)
- **Root Cause:** Both `resolve` and `resolve_sub` recurse down `ref_col` dependencies with cycle detection (`visiting`) but no depth cap and no explicit iterative stack.
- **Live Repro (Confirmed):** Crafted 3.0 MB archive with 100,000 chained 1-row `HorizDiff` columns (`c0 -> c1 -> ... -> c99999`) under 8 MB OS stack:
  - `tfs cat probe3_corra_chain.tfs` → `rc = -6` (`SIGABRT`: `fatal runtime error: stack overflow, aborting`)
  - `tfs query probe3_corra_chain.tfs -s c0` → `rc = -6` (`SIGABRT`: `fatal runtime error: stack overflow, aborting`)
- **Fix Strategy:** Rewrite both `decode_columns_bounded` and `decode_column_subset_bounded` to use an **explicit heap-allocated iterative DFS post-order stack** (e.g., `Vec<(usize, bool)>` + `state: Vec<u8>` / `HashMap<usize, u8>` with `0=unvisited, 1=visiting, 2=done`) so arbitrary acyclic chains never touch the call stack, while still rejecting cycles and OOB `ref_idx` cleanly. (Optionally also cap `MAX_COL_REF_DEPTH` if desired, though iterative resolution handles any valid DAG in O(C) heap without stack growth.)

#### [x] C3 — `TFSC` Front-Code Path Amplification & Infallible Allocation OOM Crash (`SIGABRT`)
- **Location:** `crates/tfs-core/src/container/tfsc.rs:1008-1036` (`decode_catalog_columnar`)
- **Root Cause:** Front-coded path decoding has no total decoded path-bytes cap, computes unchecked `lcp + suf.len()`, uses infallible `Vec::with_capacity(lcp + suf.len())`, and clones `prev_p = cur.clone()` on every entry. A small zstd-compressed `TFSC` footer with 50,000 entries sharing a 32 KiB prefix expands to >1.5 GiB (or 200+ GiB) in `Archive::open`, aborting Rust's allocator.
- **Live Repro (Confirmed):** Crafted `TFSC` archive (`ne=50_000`, `lcp=32_768`):
  - Under 512 MiB `RLIMIT_AS`: `tfs info probe1_tfsc_bomb.tfs` → `rc = -6` (`SIGABRT`: `memory allocation of 32773 bytes failed`).
- **Fix Strategy:** Enforce a hard cap on total decoded path bytes (e.g. `MAX_TFSC_TOTAL_PATH_BYTES: usize = 256 * 1024 * 1024`, and `max_path_bytes` bounded by e.g. `max_meta_raw_bytes` or reasonable cap like `64 MiB` / `4 * meta_raw.len().max(1024*1024)` — check that real swarms with 100k paths of 100 B = 10 MB stay well within cap while amplification > 256 MiB or > 16x fails!). Use `checked_add` for `lcp + suf.len()`, use `try_alloc_vec` for `cur`, and eliminate the redundant `cur.clone()` by borrowing `&paths[i - 1].as_bytes()[..lcp]` directly from the previously pushed `String`! Also enforce reasonable `MAX_TFSC_ENTRIES` / `MAX_TFSC_BLOCKS` memory budget relative to `MAX_FOOTER_RAW_BYTES`.

#### [x] C4 — `JSHD` `COL_CONST` / `COL_RLE` Pre-Decode Amplification Bomb Bypassing `max_out_bytes`
- **Location:**
  - `crates/tfs-core/src/transform/json_tree.rs:1423-1437` (`COL_CONST`)
  - `crates/tfs-core/src/transform/json_tree.rs:1501-1531` (`COL_RLE`)
  - `crates/tfs-core/src/transform/json_tree.rs:2239-2248` (`decode_json_tree_bounded`)
- **Root Cause:** Each 6-byte `COL_CONST` or 7-byte `COL_RLE` stream with `n = 16_000_000` allocates a 128 MiB `ranges: Vec<(u32, u32)>` upfront before checking `max_out_bytes`. `decode_json_tree_bounded` loops over up to `1034` columns (`8 dyn_keys + 2 fallback + 1024 dedicated`) passing the full `max_out` independently to each column. A 2,692-byte archive (`raw_size = 2`) demands **24.6 GiB** (up to **132 GiB** at 1,024 cols).
- **Live Repro (Confirmed):** 2,692-byte archive (`raw_size = 2`, 202 `COL_CONST` cols × 16M rows) tries to allocate 24.6 GiB before emitting a single JSON byte.
- **Fix Strategy:**
  1. Never materialize `n` copies of `(0, end)` in `ranges` for `COL_CONST` (store `Const { val, remaining: usize }`) or `COL_RLE` (store `Rle { buf, runs: Vec<(u32, u32, usize)> }` with run cursor), OR enforce a **shared total decoded-row + byte budget** across all columns in `decode_json_tree_bounded`:
     - Every emitted JSON scalar/key writes at least 1 byte (strings write at least 2 bytes `""`, numbers ≥1 byte, keys ≥3 bytes `"":`), so the **total number of scalar/key cells across ALL columns** cannot legitimately exceed `max_out`!
     - Better yet: **both** store `COL_CONST`/`COL_RLE` compactly (O(1)/O(n_runs) RAM, zero expansion!) **AND** enforce a shared `remaining_row_budget = max_out` and `remaining_data_budget = max_out` across all `decode_jshd_column` calls so even `COL_DICT`/`COL_RAW_SPLIT`/`COL_HEX_BINARY` cannot multiply memory by `1034x`!

#### [x] C5 — `col_enc` `Float64` / `Const` / `Rle` Pre-Decode Amplification Bomb Bypassing `max_data_bytes`
- **Location:**
  - `crates/tfs-core/src/transform/col_enc.rs:2041-2083` (`decode_planes_to_words`)
  - `crates/tfs-core/src/transform/col_enc.rs:2106-2120` (`Const`)
  - `crates/tfs-core/src/transform/col_enc.rs:2197-2253` (`Rle`)
  - `crates/tfs-core/src/transform/col_enc.rs:2782-2786` (`Float64`)
  - `crates/tfs-core/src/transform/col_enc.rs:3027` (`decode_columns_bounded`), plus `jsonl.rs:455`, `log_template.rs:322`
- **Root Cause:** A 25-byte `Float64` stream with `n = 16_000_000` and 8 constant planes (`pkind = 1`) allocates `words` (128 MiB) + `spans` (128 MiB) + `row_bits` (256 MiB) = **512 MiB** upfront before checking `data_cap`. Similarly, 6-byte `Const` and 10-byte `Rle` allocate 128 MiB `spans` even when `max_data_bytes` is tiny (e.g. 16 B), and `decode_columns_bounded` passes the full `max_data_bytes` to every column without tracking a shared budget across columns (50 cols = 25 GiB from 1.5 KB).
- **Live Repro (Confirmed):** 269-byte archive (`raw_size = 16`) with 1 `Float64` const-plane column (`n = 16_000_000`) attempts 512 MiB upfront allocation (fails on `float64 row_bits` under 350 MiB `RLIMIT_AS`).
- **Fix Strategy:**
  1. In `decode_single_with_ref`:
     - For `Float64`: every canonical float formats to at least 1 byte (actually ≥1 byte, e.g. `"0"`), so **before** calling `decode_planes_to_words` or allocating `spans`/`row_bits`, check `m <= data_cap` AND `n <= data_cap.saturating_add(1)` (every row in a CSV/JSONL/Log chunk occupies ≥1 byte — delimiter or newline — so `n` rows cannot legitimately exceed `max_data_bytes + 1`!). Also check `n * 8 <= max_meta_cap` (or `n <= data_cap + 1`).
     - For `Const`: check `len <= data_cap`, `n.checked_mul(len) <= Some(data_cap)` (wait: `Const` of empty string `""` has `len == 0`, still each row in CSV/Log takes ≥1 byte delimiter/EOL so `n <= data_cap.saturating_add(1)`!).
     - For `Rle`: check total materialized bytes (`sum(rl * vl) <= data_cap`) AND `n <= data_cap.saturating_add(1)` before allocating `spans`!
  2. In `decode_columns_bounded` (and `decode_column_subset_bounded`, `jsonl.rs`, `log_template.rs`): track a **shared remaining memory budget** (both data bytes and span/metadata bytes) across all columns in the chunk so `C` columns cannot amplify memory by `C × max_data_bytes`!
  3. Also in `reader.rs:570-573`: notice `max_out = (chunk.raw_len as usize).saturating_mul(2).max(16 * 1024 * 1024)` — having a `16 MiB` floor is fine if total per-chunk budget (data + spans + aux) is strictly capped by `max_out` (so even a 16-byte forged chunk uses at most ~16-32 MiB, never 512 MiB or 25 GiB), or tighten `max_out` for `Strict` chunks to `(chunk.raw_len as usize).saturating_add(64 * 1024).min(MAX_BLOCK_RAW_BYTES)` (keep `Semantic` slightly looser, e.g. `2x + 64 KiB`)!

---

### High

#### [x] H1 — `tfs verify` Integrity Bypass: `Strict` `dedup_of` Entry Pointing to `Semantic` Target Never Verifies SHA-256
- **Location:** `crates/tfs-core/src/container/reader.rs:763-818` (`verify_detailed_with_options`)
- **Root Cause:** For `dedup_of` entries, `verify` only checks catalog metadata (`entry.raw_size == target.raw_size` and `entry.sha256 == target.sha256`), assuming `target` was SHA-256 verified. If `target` is `RoundtripMode::Semantic` (skipped SHA-256 check) while the alias is `RoundtripMode::Strict`, a forged/corrupt SHA-256 passes `tfs verify` (`ok: true`, rc 0) while `tfs unpack` fails with SHA-256 mismatch.
- **Live Repro (Confirmed):** `tfs verify --json probe5_verify_bypass1.tfs` → `rc=0, {"ok": true}`; `tfs unpack probe5_verify_bypass1.tfs:b.txt` → `rc=1, E_CORRUPT: SHA-256 mismatch`.
- **Fix Strategy:** In `verify_detailed_with_options`, when `entry.dedup_of == Some(target_u32)` and `entry.roundtrip_mode == RoundtripMode::Strict`: if `target.roundtrip_mode != RoundtripMode::Strict` (or simply fall through to actual chunk hash verification when `target.roundtrip_mode != RoundtripMode::Strict`), either reject mismatched `roundtrip_mode` or verify `target`'s chunks against `entry.sha256` & `entry.raw_size` (and if `!self.entry_has_sha256(idx)`, verify `target`'s block-SHA-256 slice coverage).

#### [x] H2 — `tfs verify` Integrity Bypass: `Semantic` Entry in `--integrity block` Mode Skips Slice Bounds Check
- **Location:** `crates/tfs-core/src/container/reader.rs:843-883` (`verify_detailed_with_options`)
- **Root Cause:** When `!self.entry_has_sha256(idx)`, slice validation is guarded by `if entry.roundtrip_mode == RoundtripMode::Strict`, so `Semantic` entries with omitted SHA-256 skip slice-bounds checks completely.
- **Live Repro (Confirmed):** Crafted `--integrity block` archive with `Semantic` entry `oob.txt` (`raw_size = 99999` on a 5-byte block): `tfs verify --json` → `rc=0, {"ok": true}`; `tfs cat` → `rc=1, stream slice out of block bounds`.
- **Fix Strategy:** Remove the `if entry.roundtrip_mode == RoundtripMode::Strict` gate around `ok_slice` in `reader.rs:844` — every entry with `!self.entry_has_sha256(idx)` MUST always satisfy valid single-chunk Raw block-SHA-256 slice coverage (`sref.offset_in_block + sref.len <= b.raw_len`, `sref.len == entry.raw_size`, `block_sha256.contains_key(&sref.block_id)`).

#### [x] H3 — `unpack` Block-Integrity Check Only Inspects `c.streams.first()` (Defense-in-Depth Mismatch vs `verify`)
- **Location:** `crates/tfs-core/src/ops/mod.rs:542-553` (`extract_entry_streaming`)
- **Root Cause:** Checks only `chunks.first().and_then(|c| c.streams.first())` without enforcing `chunks.len() == 1 && c.transform == TransformKind::Raw && c.streams.len() == 1 && s.len == entry.raw_size`.
- **Fix Strategy:** Match `reader.rs:845-858` strictly: `matches!(chunks, [c] if c.transform == TransformKind::Raw && matches!(c.streams.as_slice(), [s] if arc.block_sha256(s.block_id).is_some() && s.len == entry.raw_size))`.

#### [x] H4 — `sniff_content` Misclassifies `.jsonl` / `.ndjson` Files with First Line >64 KiB as `Json`
- **Location:** `crates/tfs-core/src/sniff/mod.rs:74-102`
- **Root Cause:** When line 1 of a `.jsonl` / `.ndjson` file is >64 KiB, Step 2 (`non_empty_lines.len() >= 2`) is skipped, and Step 3 sees `serde_json::from_str` return `e.is_eof()` on the 64 KiB prefix and returns `DetectedKind::Json` without checking `.jsonl` / `.ndjson` extension. This breaks `tfs query`, `tfs schema`, and `jsonl` transform.
- **Live Repro (Confirmed):** 20-line `.jsonl` with 70 KiB line 1 → `by_kind: ["json"]`, `tfs query` fails with `E_QUERY: 'big_line1.jsonl' has kind 'json'`.
- **Fix Strategy:** In `sniff/mod.rs:94-102`, before returning `DetectedKind::Json` on `e.is_eof()` (when `trimmed.starts_with('{')`), check if `path_hint.and_then(ext_lower)` is `"jsonl"` or `"ndjson"` — if so, return `DetectedKind::Jsonl`!

#### [x] H5 — Stale `README.md` Cites Broken `tfs help inspect` Command & Omits All v0.2 Features
- **Location:** `README.md:5, 14, 24, 35, 84, 108-141, 205-242, 262`
- **Details:**
  - Line 35 references `tfs help inspect`, which fails live (`rc=1`, `unknown help topic or command 'inspect'`). Replace with valid topics (`python`, `query`, `json`, `globs`, `transforms`, `exit-codes`).
  - Update test count (`75` → current passing count) and add v0.2 features (`--transform json`/`JSHD`, `--integrity block`, `TFSC` v1 columnar catalog, v2 column encoders `RawDelim`/`HexBinary`/`HorizDiff`/`Float64` (`zmij`), Dual-Path `S3c` guardrail & solid-block `JSHD` coalescing, Python `integrity=`/`transform="json"`).
  - Add an automated test verifying all `tfs help <topic>` invocations and `README.md` snippets execute cleanly.

---

### Medium

#### [ ] M1 — Stale Version `0.1.0` Across Workspace, CLI, Archive `creator`, and Python Package
- **Location:** `Cargo.toml:12`, `pyproject.toml:7`, `crates/tfs-py/Cargo.toml:3`
- **Fix Strategy:** Bump version to `0.2.0` across all 3 manifests and update any hardcoded `"tfs-0.1.0"` test fixtures if needed.

#### [ ] M2 — Loose `TFSC` Wire Validation (Wrapping Offsets, Reserved Flags, Unchecked `footer_raw_len`)
- **Location:** `crates/tfs-core/src/container/tfsc.rs:780, 893-894, 1157-1158, 1198`; `crates/tfs-core/src/container/reader.rs:153-160`
- **Fix Strategy:**
  - Use checked signed-delta addition (`i128` checked into `u64`, rejecting negative results or `u64` overflow) for block offsets (`893-894`) and solid stream offsets (`1157-1158`).
  - Reject unknown reserved flag bits: `hdr_flags & !0x0f != 0`, `bflags[i] & !0x07 != 0`, `cf & !0x07 != 0`, and reject `(hdr_flags & 0x08) != 0` when `nb == 0`.
  - In `reader.rs:153-160`, validate `trailer.footer_raw_len as usize == fbytes.len()` on the `TFSC` path as well.

#### [ ] M3 — Unchecked Trailing Bytes & Reserved Flags in `JSHD` and `col_enc` Decoders
- **Location:** `crates/tfs-core/src/transform/json_tree.rs:2468-2472`; `crates/tfs-core/src/transform/col_enc.rs:2474-2496, 2683-2695`
- **Fix Strategy:**
  - In `decode_json_tree_bounded`: reject `pos != buf.len()` and `dctx.op_pos != dctx.op_stream.len()`.
  - In `col_enc::decode_single_with_ref`: reject `HexBinary` `flags & !0x0f != 0`, `uuid_hyphens && fixed_hex_chars != 32`, and `Float64` `flags & !0x07 != 0`.

#### [ ] M4 — Step 4a Medium-JSON Solid Coalescing Peak RAM Under `--mem-budget`
- **Location:** `crates/tfs-core/src/container/writer.rs:1951-2061`
- **Fix Strategy:**
  - When `opts.mem_budget_bytes.is_some()` (or `plan.effective_jobs == 1`), compress `jshd_solid` and `raw_solid` sequentially instead of `rayon::join` (avoids 2× codec working-set spike) and drop `jshd_solid`/`raw_solid` immediately after each compress call before compressing the other (actually: compress `jshd_solid`, drop `jshd_solid`, compress `raw_solid`, drop `raw_solid`!).
  - When `grp.len() == 1` in `medium_json_by_ext`, push that lone file to `other_medium` instead of running the solid-coalesce path (avoids double-compressing a 1-file group).

#### [ ] M5 — Python Binding API Inconsistencies (`globs=` Handling & `bool`-as-`int` Coercion)
- **Location:** `crates/tfs-py/src/lib.rs:565, 732-735, 896, 953, 958, 1022`
- **Fix Strategy:**
  - Accept `str | Iterable[str]` via `extract_globs` consistently across `tfs.unpack(globs=...)`, `arc.wc(globs=...)`, and `arc.grep(globs=...)` (matching `arc.list(glob=...)`).
  - Reject `PyBool` on numeric integer arguments (`min_size`, `max_size`, `min_lines`, `max_lines`, `limit`, `context`, `before_context`, `after_context`, `block_size_kib`, `chunk_size_kib`) for consistency with `jobs` and `mem_budget`.

---

### Low / UX

#### [ ] L1 — Transform Name Consistency (`json` vs `json_tree`) & Missing `"close"` in `tfs help --json`
- **Location:** `crates/tfs-cli/src/main.rs:80, 1013, 1157-1165`
- **Fix Strategy:**
  - Update `tfs help transforms` to clearly document `json` (alias `json_tree`; reported as `json_tree` in `tfs info`) and include `json_tree` or alias clarity without breaking existing CLI/Python names.
  - Add `"close"` to `python_api.archive_methods` in `cli_schema_json()` (`main.rs:1013`).

#### [ ] L2 — `--integrity block` Reporting on 0-Block-Hash Archives & `EntrySummary::from_entry` Footgun
- **Location:** `crates/tfs-core/src/container/writer.rs:2022-2054, 2428-2433`; `crates/tfs-core/src/ops/mod.rs:153-164`
- **Fix Strategy:**
  - If `opts.integrity_mode == IntegrityMode::Block` and `block_sha256.is_empty()` (e.g., single-file archive or no multi-file raw solid blocks), downgrade effective catalog `integrity_mode` to `IntegrityMode::File` so `tfs info` accurately reflects that 100% of entries have per-file SHA-256.
  - Mark `EntrySummary::from_entry` with a doc warning (or deprecate in favor of `EntrySummary::from_archive`) so callers never accidentally emit `"0000...0000"` for block-integrity entries.
