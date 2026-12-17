# Session Handoff 0006 — Promotion Batch v2 Shipped to Production (`tfs-g0.2`)

- **Handoff Label:** `0006` (Series: `HANDOFF_0001.md` → `HANDOFF_0002.md` → `HANDOFF_0003.md` → `HANDOFF_0004.md` → `HANDOFF_0005.md` → `HANDOFF_0006.md`)
- **Timestamp:** `2026-12-17T13:45Z`
- **Workspace:** `/home/leowong/Project/text-files-saver/gemini/` (strict boundary: **do NOT touch sibling `../claude/`**)
- **Installed Binaries:**
  - `~/.local/bin/tfs-g0.1` — preserved v1 release binary (pre-Promotion Batch v2) for side-by-side comparison.
  - `~/.local/bin/tfs-g0.2` — **new Promotion Batch v2 release binary** (`gemini/target/release/tfs`).
  - `gemini/python/tfs.abi3.so` — rebuilt PyO3 Python extension with `transform="json"` and `integrity="file"|"block"`.
- **Verification Status:**
  - **Rust Workspace:** `86 / 86` tests passing, `0` warnings (`cargo test --offline`).
  - **Python Extension:** `13 / 13` unittest cases passing (`PYTHONPATH=gemini/python python3 -m unittest discover -s gemini/python/tests -v`).
  - **Full 4-Codec Production Benchmark (`store`, `lz4`, `zstd-3`, `xz-6`, `-j 1`, `--verify` + full SHA-256 unpack check):** `120 / 120` runs (`18` Dev + `9` Held-Out + `3` small-file swarms w/ `--integrity block`) `100%` byte-exact (`overall_ok=True`), matching or beating every single `exp_001`–`exp_007` Pareto record with zero regressions.

---

## 1. What Shipped in Promotion Batch v2 (`crates/tfs-core`, `tfs-cli`, `tfs-py`)

### Phase 1 — Column Encoders (`col_enc.rs`, `tabular.rs`, `query/engine.rs`)
- Added `zmij = "1"` (`1.0.23`, offline-cached) to workspace `Cargo.toml` and `crates/tfs-core/Cargo.toml`.
- Preserved wire tags `0..=7` and added v2 tags: `RawDelim = 8`, `HexBinary = 9`, `HorizDiff = 10`, `Float64 = 11`.
- Implemented strict 3-tier string precedence: `Const → Int/FixedDec (+Cross-Scale Corra HorizDiff) → Float64 (+Float-Corra) → RLE → Exact-Cost Dict → Tier 1 HexBinaryDelta → Tier 2 FrontCode (lcp>=25% && avg>1.25) → Tier 3 EvenHexBinary → Gated RawDelim → RawSplit`.
- **Exact-Cost `Dict` Gate (caught on full `logs` benchmark):** Allows up to `65,535` dictionary entries (`<= 40%` sample cardinality) while requiring `dict_bytes + 2*N <= 92% * raw_bytes` for 2-byte IDs (`>256` entries) — eliminating short-string bloat while preserving high-cardinality log IP/URL/package wins (`Held-Out logs` jumped to `11.21x` z3 / `13.93x` xz-6).
- **`Float-Corra` Promotion Optimization:** Mean biased exponent scale pre-filter (`|diff| <= 12.0`) + `256`-row pair scoring cap + non-finite float rejection (`!fval.is_finite()`) before `zmij::Buffer::format_finite`.
- **Column-Pruned `tfs query` on Corra:** `query_tabular` in `crates/tfs-core/src/query/engine.rs` transitively resolves `column_ref_dependency` parent streams via `decode_column_subset_bounded`, preserving full column I/O pruning (`blocks_read < blocks_total`) even when selecting only `HorizDiff` / `Float-Corra` child columns.

### Phase 2 — Unified JSON Tree Shredder `JSHD` (`json_tree.rs`, `sniff/mod.rs`, `transform/mod.rs`)
- Ported hardened `v3_full` `JSHD` into `crates/tfs-core/src/transform/json_tree.rs` (`try_alloc_vec`, `max_out_bytes` enforcement, malformed/truncation fuzz tests).
- Exposed as `TransformKind::JsonTree` (`"json_tree"`), CLI `--transform json` (alias `json_tree`), Python `transform="json"` / `"json_tree"`.
- Upgraded `crates/tfs-core/src/sniff/mod.rs` to detect >64 KiB minified and pretty single-document JSON without `.json` extension via `serde_json::Error::is_eof()`.

### Phase 3 — Dual-Path `S3c` Guardrail & Solid-Block `JSHD` Coalescing (`writer.rs`)
- Implemented Dual-Path `S3c` (`MIN_CHUNK_FOR_SAMPLING = 256 KiB`, `[0.92, 1.03]` band, active backend codec):
  - Path A (`DetectedKind::Json`): fast `JSHD` once + `PostTransformSample` (`K = 8` proportional byte slices).
  - Path B (`Tabular | Jsonl | Log | Text`): `K = 8` stratified line runs (preserving `#` preamble + CSV header on chunk 0, `2% [32–96 KB]` Tabular/Text, `4% [64–160 KB]` Log/Jsonl) + $f$-amortized `meta_cbor`.
- **Solid-Block `JSHD` Coalescing (caught on `tree_vscode_ext` benchmark):** In multi-file bundles (Step 4a), medium (>64 KiB) `.json` groups coalesce their `jshd` streams into shared `<= 2 MiB` solid blocks and compare `solid(JSHD)` vs `solid(Raw)` apples-to-apples, pushing `tree_vscode_ext` from `7.77x` to **`8.51x`** z3 (full SHA-256!) / **`8.62x`** (`--integrity block`) and `10.59x` / `10.76x` xz-6!

### Phase 4 — `TFSC` v1 Columnar EOF Catalog & Opt-In `--integrity block` (`format.rs`, `tfsc.rs`, `writer.rs`, `reader.rs`, `ops/mod.rs`, `tfs-cli`, `tfs-py`)
- Writes self-framed `TFSC` v1 split footer (`zstd -3` structured columnar metadata + raw SHA-256/CRC32 digest tail) inside `ArchiveTrailer` (`footer_codec_tag = FOOTER_CODEC_STORE`, magic `b"TFSC"`).
- **100% Backward Compatible:** `Archive::open` sniffs `b"TFSC"` vs legacy CBOR so all v1 `.tfs` archives open and verify transparently.
- **Opt-In `--integrity <file|block>` (CLI) / `integrity="file"|"block"` (Python):**
  - Default `file` (Layer A): full 256-bit SHA-256 per unique file.
  - Opt-in `block` (Layer B): multi-file solid blocks (`slices.len() > 1`) store a 256-bit uncompressed-payload SHA-256 (`block_sha256`), verified automatically inside `Archive::read_block_with_limits` on every read/verify/unpack; single-file and multi-block files always retain per-file SHA-256.
  - Exposed in `ArchiveInfo.integrity_mode` (`tfs info` / `arc.info()`) and `EntrySummary.sha256: Option<String>` (`None`/`null` for block-authenticated solid entries, 64-hex string otherwise).

---

## 2. Verified Production Benchmark Summary (`tfs-g0.2`, `-j 1`, `100%` SHA-256 Verified)

| Split | Niche | `store` | `lz4` | `zstd-3` | `xz-6` | Highlight vs v1 (`zstd-3`) |
|---|---|---|---|---|---|---|
| Dev | `tabular_num` | `5.32x` | `6.48x` | **`7.72x`** | `8.23x` | `5.77x → 7.72x` (`+33.8%`) |
| Dev | `tabular_composite` | `1.13x` | `2.16x` | **`3.64x`** | `4.48x` | `3.35x → 3.64x` (`+8.7%`) |
| Dev | `logs` | `6.13x` | `9.84x` | **`14.45x`** | `17.42x` | Ratio held + `5×–6×` faster `xz-6` |
| Dev | `jsonl_events` | `3.73x` | `12.72x` | **`14.95x`** | `15.60x` | `13.78x → 14.95x` (`lz4 +51.4%`) |
| Dev | `json_pretty` | `3.15x` | `8.05x` | **`12.65x`** | `15.26x` | `9.42x → 12.65x` (`+34.3%`) |
| Dev | `prefix_text` | `2.20x` | `3.51x` | **`5.80x`** | `6.51x` | `5.79x → 5.80x` |
| Dev | `guardrail_stress` | `1.00x` | `1.81x` | **`2.32x`** | `2.61x` | `0.00%` regression |
| Dev | `small_file_swarm` | `1.31x` | `4.88x` | **`7.95x`** | `9.87x` | `tree_vscode_ext 8.51x` file / `8.62x` blk; `project_tree 4.32x` file / `8.32x` blk |
| Held-Out | `tabular_num` (`matplotlib_stocks`) | `3.88x` | `5.86x` | **`6.24x`** | `6.46x` | `2.68x → 6.24x` (`+132.8%`) |
| Held-Out | `tabular_composite` | `1.12x` | `1.64x` | **`2.74x`** | `3.20x` | `2.62x → 2.74x` |
| Held-Out | `logs` | `2.33x` | `7.96x` | **`11.21x`** | `13.93x` | `11.06x → 11.21x` |
| Held-Out | `json_pretty` | `6.70x` | `10.98x` | **`15.91x`** | `19.83x` | `10.75x → 15.91x` (`nvidia_gpus 34.41x`) |
| Held-Out | `prefix_text` | `1.00x` | `2.33x` | **`3.47x`** | `4.13x` | `3.43x → 3.47x` |
| Held-Out | `small_file_swarm` (`tree_cargo_manifests`) | `2.24x` | `8.22x` | **`12.13x`** | `13.75x` | `11.65x → 12.13x` file / **`12.79x`** blk (`14.59x` xz-6 blk) |

---

## 3. Recommended Next Directions

1. **Launch Autonomous Research-Agent Loop (`H8`, `D8`) on top of `tfs-g0.2`:** Now that v2 is the production baseline, run autonomous pre-registered research cycles targeting remaining residuals (`Xorg.0.log` semi-structured logs, `vscode` `comment` prose, short variable-precision decimals, and `tfs` multi-threaded / streaming throughput).
2. **Optional Hardening / Packaging Pass:** Run a focused adversarial audit pass on the new v2 wire parsers (`col_enc.rs` tags 8–11, `json_tree.rs`, `tfsc.rs`) or bump crate version `0.1.0 → 0.2.0` + update `README.md` with `--transform json` and `--integrity block` docs.
