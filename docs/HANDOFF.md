# Session Handoff 0007 — `tfs` v0.2 Hardened & Field-Validated → Next: v0.3 Research Roadmap (2016–2026 Addendum + `exp_008` Stream-Typed Backend)

- **Handoff Label:** `0007` (Series: `HANDOFF_0001.md` → … → `HANDOFF_0006.md` → `HANDOFF_0007.md` → next session writes `HANDOFF_0008.md` and syncs `docs/HANDOFF.md`)
- **Timestamp:** `2026-12-17T23:10Z`
- **Workspace:** `/home/leowong/Project/text-files-saver/gemini/` (strict boundary: **do NOT touch sibling `../claude/`**)
- **Git State (`main`):**
  - `d640104`: `fix(audit): resolve v0.2 Medium/Low findings M1-M5, L1-L2 and add v0.2 audit regression suite`
  - `9344eab`: `fix(audit): resolve v0.2 High findings H1-H5 (verify/unpack block-integrity checks, >64KiB jsonl sniffing, README)`
  - `b7903a1`: `fix(audit): resolve v0.2 Critical findings C1-C5 (Float-Corra chain, iterative DFS, TFSC/JSHD/col_enc memory bounds)`
  - Followed by this handoff & v0.3 research-roadmap sync commit.
- **Installed Binaries & Extensions:**
  - `~/.local/bin/tfs-g0.1` — untouched v0.1 (`tfs 0.1.0`) legacy CBOR baseline.
  - `~/.local/bin/tfs-g0.2` — hardened v0.2 (`tfs 0.2.0`, `gemini/target/release/tfs`, post-audit `d640104`).
  - `gemini/python/tfs.abi3.so` — rebuilt PyO3 Python extension (`tfs.__version__ == "0.2.0"`, `PYTHONPATH=gemini/python`).
- **Verification Status:**
  - **Rust Workspace (`cargo test --offline`):** `102 / 102` tests passing, **0 compiler warnings**.
  - **Python Extension (`unittest` + `analytics_demo.py`):** `14 / 14` tests passing, **0 compiler warnings**.
  - **Real-World Production Validation (User Migration Run):** `3,243 / 3,243` production archives upgraded from `v0.1` to `v0.2` with **0 failures**, `30.71 GB → 24.27 GB` (**6.4 GB / −21% saved**; `sim/fig/scaleup/testbed` `27.13 → 20.96 GB`, `−22.8%`), `43 / 43` independent `summary.json` SHA-256 cross-checks matching, and single-column 10 h query latency dropping **`0.34 s → 0.06 s` (5.7× faster)**.

---

## 1. Cold-Start Reading Order

1. `docs/HANDOFF.md` (`HANDOFF_0007.md`, this file)
2. `research/memory/PARETO_BOARD.md` — Verified `tfs-g0.2` 4-codec Dev & Held-Out frontier.
3. `research/memory/FINDINGS.md` — Confirmed wins (`exp_001`–`exp_007` + `promotion_batch_v2`), empirical dead ends (`1..11`), and calibrated surprises (`1..11`).
4. `research/hypotheses/backlog.md` — Complete `D1`–`D9` map and active **v0.3 roadmap (`H14`–`H17` / `exp_008`–`exp_011`)**.
5. `research/memory/DISCUSSIONS.md` — Full Director–User strategic decision log.

---

## 2. Summary of Completed Work Since `HANDOFF_0006`

### A. Cold Adversarial Security, Correctness & UX Audit of `tfs` v0.2 (`docs/AUDIT_ISSUES_v0.2.md`)
All **17 findings (`5 Critical`, `5 High`, `5 Medium`, `2 Low/UX`)** were reproduced with red-first tests and fixed in strict severity order:
- **Critical (`C1`–`C5`, `b7903a1`):**
  - `C1`: Fixed transitive `Float-Corra` (`C -> B -> A`) encoder plan pruning via fixed-point loop in `col_enc.rs`.
  - `C2`: Replaced recursive `resolve` / `resolve_sub` with explicit heap-allocated iterative DFS in `col_enc.rs`, AND fixed an `O(C^2)` linear stream scan in `query/engine.rs` uncovered by the 100k-column `HorizDiff` test.
  - `C3`: Bounded `TFSC` front-code decoded path bytes (`checked_add`, `try_alloc_vec`, eliminated `prev_p = cur.clone()`).
  - `C4`: Compact O(1)/O(runs) `COL_CONST`/`COL_RLE` representations + shared `(rem_rows, rem_bytes)` budget across all `JSHD` columns in `json_tree.rs`.
  - `C5`: Upfront row/materialized-byte bounds in `col_enc.rs` before `Float64`/`Const`/`Rle`/`Dict` allocation, shared column budgets in `jsonl.rs`/`log_template.rs`, and tightened chunk `max_out` in `reader.rs`/`query/engine.rs`.
- **High (`H1`–`H5`, `9344eab`):**
  - `H1`/`H2`: Closed both `tfs verify` bypasses (`Strict dedup_of -> Semantic` target now hashes chunks; omitted-SHA-256 slice bounds enforced regardless of `roundtrip_mode`).
  - `H3`: Aligned `unpack` block-integrity slice checks strictly with `verify` in `ops/mod.rs`.
  - `H4`: Fixed `sniff_content` in `sniff/mod.rs` so `.jsonl`/`.ndjson` files with >64 KiB line 1 stay `DetectedKind::Jsonl`.
  - `H5`: Removed broken `tfs help inspect` from `README.md`, documented all v0.2 features, and added automated live README help-topic tests.
- **Medium & Low/UX (`M1`–`M5`, `L1`–`L2`, `d640104`):**
  - `M1`: Bumped workspace, CLI, archive creator, and Python versions to `0.2.0` (`tfs.__version__`).
  - `M2`/`M3`: Tightened wire validation across `tfsc.rs`, `reader.rs`, `json_tree.rs`, and `col_enc.rs` (checked signed offset deltas, reserved flag bits, UUID `fixed_hex_chars == 32`, `footer_raw_len` check on `TFSC`, trailing bytes/opcodes).
  - `M4`: Sequentialized Step 4a medium-JSON solid compression with immediate buffer drops under `--mem-budget` / `-j 1`, emitted `raw_blk` directly on fallback (zero Step 4c re-compression), and bypassed solid coalescing for lone `grp.len() == 1` leftovers.
  - `M5`: Accepted single `str` globs in `tfs.unpack`/`arc.wc`/`arc.grep` and rejected `bool` on all Python integer kwargs.
  - `L1`/`L2`: Added `"close"` to `tfs help --json`, clarified `json`/`json_tree` in `tfs help transforms`, downgraded `integrity_mode` to `File` when `block_sha256` is empty, and deprecated `EntrySummary::from_entry`.

### B. Container Versioning Note (for Future v0.3 Format Bumps)
- `v0.1` and `v0.2` both write `FORMAT_VERSION = 1` + `footer_codec_tag = 0` (`v0.2` distinguishes `TFSC` vs CBOR by magic bytes). `v0.2` reads `v0.1` cleanly (Drive/Windows backups stay readable), while `v0.1` fails on `v0.2` with a CBOR decode error instead of an explicit version mismatch.
- Decision: Leave `v0.2` wire format untouched (all 3,243 upgraded archives remain standard). When introducing new v0.3 stream/backend wire features, bump `FORMAT_VERSION = 2` (or allocate a dedicated `FOOTER_CODEC_TFSC = 4` / feature flags) while keeping read support for v1 CBOR + v1 TFSC so older binaries fail with a clean version error without breaking existing archives.

---

## 3. Approved v0.3 Research Directions & Next Steps

Agreed strategic direction with the User (`2026-12-17T23:10Z`): **Pivot v0.3 from "preprocessors-only ahead of one monolithic codec" to "Format-Aware Shredding + Stream-Typed Specialized Backend Dispatch" (`D9`), anchored by a focused 2016–2026 codec/backend literature addendum and the highest-leverage remaining transform gaps.**

### Immediate Next Steps (Start Here Next Session!)

1. **Step 1 (Fast, Focused Literature Addendum — 2016–2026 Specialized Backends & Classic Codecs):**
   - Write `research/sota_study/sources/07_specialized_backends_2016_2026.md` (using Hydrogen/`flash` workers + source ledger per `research/protocol/researcher_guide.md`), specifically closing Phase 1's 2016–2023 backend/codec blind spot:
     - **`pcodec` (`pco`)** numeric quantile-binning + tANS (`2023–2025`, +29%–94% vs `zstd` on numbers at 1–5 GB/s decode);
     - **`htscodecs` Order-1 rANS** + bit/stripe packing (Bonfield, `2016–2022`, Sanger/CRAM, 200–600 MB/s on shredded categorical/ID streams);
     - **Fast CPU BWT (`libsais` `2021`, 70–130 MB/s) + `MTF/RLE` + `rANS` / `libbsc` (`BWT+QLFC`) / `Kanzi`** (`2016–2025`) for prose, source code, Markdown, JSON comments, and messy logs (+25%–50% vs `zstd -3`);
     - **`Brotli` (RFC 7932, `2016`)** static 120 KB text dictionary + 2nd-order context modeling & **WRT** word-replacing transforms;
     - **`Sprintz` (`2018`, FIRE adaptive forecasting)**, **`White-Box Compression` (`CIDR 2020`)**, **`TurboPFor` (`2016–2023`)**, **`PIDS` (`VLDB 2020`)**, and **`LogReducer` (`FAST 2021`) / `LogGrep` (`EuroSys 2023`)**.
   - Update `research/sota_study/SOTA_REPORT.md` / `FINDINGS.md` with exact numbers & dead ends from the 2016–2023 sweep.

2. **Step 2 (`exp_008`, Priority 1 — Pre-Register & Execute): Stream-Typed Specialized Backend (`D9` / `H14`)**
   - Prototype and benchmark a **per-column / per-block specialized backend** (fitting cleanly into `tfs`'s existing per-block `BlockDesc::codec_id` architecture — NOT rebuilding a monolithic LZ77 compressor):
     1. **Numeric binning + tANS (`pco`-style)** on `IntDelta`, `FixedDecDelta`, `HorizDiff`, `Float64` numeric columns (attacks the 21 GB numeric simulation CSV ceiling);
     2. **Order-1 rANS (`htscodecs`-style, ~300 LOC Rust)** on Markov structural/categorical streams (`Dict` IDs, `tpl_ids`, `schema_ids`, `JSHD` `op_stream`, `FrontCode` LCPs, high float planes);
     3. **Fast `BWT` (`libsais`/SA-IS) + `MTF/RLE` + `rANS`** (S3c-gated) on prose, source code, JSON comments (`vscode` 68.5% residual), `ieee_oui` addresses, and messy logs (`Xorg.0.log`).
   - **Success Gate:** Beat `tfs-g0.2 (zstd-3)` by **≥15%** on `tabular_num` + `prose_docs` + `json_pretty` comments at **≥50 MB/s single-core pack** and **≥150 MB/s decode** with 100% SHA-256 round-trip across Dev + blind Held-Out.

### Subsequent v0.3 Roadmap Queue (Priorities 2–5, Recorded in `research/hypotheses/backlog.md`)
- **Priority 2 — `exp_009` (`H15`, `D3`):** **Forest-`JSHD` for Heterogeneous Nested JSONL & AI Agent Transcripts** — generalize v0.2's `JSHD` to multi-document JSONL chunks + recursive embedded-JSON peeling (`claude_session.jsonl`, `agy_transcript_full.jsonl`).
- **Priority 3 — `exp_010` (`H13` + `H16`, `D4+D2`):** **Tabular v3** — Nullable Variable-Scale Decimal column encoder + Categorical/Soft-FD Corra (`col_A -> col_B` + exception lane) + 2nd-order / `Sprintz FIRE` / `LeCo`-lite linear numeric predictor.
- **Priority 4 — `exp_011` (`H3` + `H17`, `D2`):** **PIDS Composite String Splitting & Left-Context Messy-Log Transform** — unsupervised delimiter-skeleton sub-columns (ISO timestamps, URLs, IP:port, `k=v`) + left-context-keyed numeric isolation (`Xorg.0.log`, `apt_history.log`).
- **Priority 5 — Systems / Meta (`zone_maps` + `seek_table` + `H8`):** Populate reserved `ChunkDesc::zone_maps` & `seek_table` for 10× faster filtered queries on 100 MB–1 GB+ archives, then launch the **Autonomous Research-Agent Loop (`H8`, `D8`)** over the expanded transform + typed-backend primitive space.
