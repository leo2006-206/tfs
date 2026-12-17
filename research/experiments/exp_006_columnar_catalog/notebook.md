# Lab Notebook — `exp_006_columnar_catalog`

## [2026-12-17T12:08Z] Pre-Registration Locked
- Pre-registered `plan.md` (`H11`, `D6 / Container Layer`, `[Wildcard]`) with explicit `## Why / Reasoning`, strict separation between Layer A (`C1`: 100% lossless full-SHA256 `Catalog` bijection) and Layer B (`C3`/`C4a`/`C4b`: integrity-vs-size Pareto frontier), single-file zero-bloat check, and strict kill criteria.
- Held-Out `tree_cargo_manifests/` remains strictly locked until Dev (`project_tree/`, `tree_vscode_ext/`, `saas_analytics.csv`, + adversarial catalog fuzz suite) passes 100% exact roundtrip verification and all kill criteria.
- Next: build isolated Rust crate `research/experiments/exp_006_columnar_catalog/` depending read-only on `tfs-core`, pack real Dev archives across all 4 codecs (`store`, `lz4`, `zstd-3`, `xz-6`), extract exact `Catalog` structs, and benchmark CBOR vs Columnar Catalog variants (`C1_zstd3`, `C1_zstd9`, `C1_xz6`, `C1_lz4`, `C1_store`, `C3_sha128`, `C4a_blksha_crc32`, `C4b_blksha_only`) plus `tar | codec` reference!

## [2026-12-17T12:12Z] Mid-Run Checkpoint (Dev Run #1 & Column Byte-Budget X-Ray)
- **What passed cleanly on Run #1 (Stage-1 adversarial catalog fuzz + 100% field-for-field CBOR-equivalent `Catalog` equality across all Dev datasets × 4 codecs):**
  - **Layer A (`C1_split_z3` — 100% lossless full 256-bit SHA-256 per file):**
    - `project_tree/` (2,500 files): CBOR raw `738.3 KB → 54.3 KB` meta (`13.6×` smaller raw); compressed footer `107.8 KB → 86.0 KB` (`-21.8 KB`, non-hash structural metadata `-66.7%` `32.7 KB → 10.9 KB`), total `3.70x → 4.21x` (`zstd-3`), `4.43x → 5.17x` (`xz-6`, `5.33x` w/ `C1_split_match`), **AND `5.1×` faster encode (`954 → 188 µs`), `4.1×` faster decode (`2,085 → 505 µs`)**!
    - `tree_vscode_ext/` (441 files): compressed footer `26.0 KB → 19.2 KB` (`-26.2%`, non-hash `-57.0%`), matching `tar|zstd` (`7.76x`) even with full 256-bit SHA-256 per file, `3.6×` faster decode (`404 → 113 µs`).
    - `saas_analytics_csv` (1 file, 22 blocks): footer **`1,238 B → 788 B` (`-36.3%` smaller than CBOR even on a 1-file archive!)**, `3.4×` faster decode (`17 → 5 µs`).
  - **Layer B (`C4a` / `C4b` — Integrity Frontier):**
    - `C4a_blksha_crc32_z3` (`project_tree/`): `zstd-3 7.13x` (beats `tar|zstd 5.88x`), `xz-6 10.42x` (beats `tar|xz 9.27x`), `lz4 4.59x` (beats `tar|lz4 3.48x`).
    - `C4b_blksha_only_z3` (`project_tree/`): `zstd-3 7.92x` (`-25.7%` vs `tar|zstd`), `xz-6 12.19x` (`-24.0%` vs `tar|xz`), `lz4 4.90x` (`-28.9%` vs `tar|lz4`).
- **Major Structural Waste Caught by Column Byte-Budget X-Ray (`EXP006_XRAY=1`):**
  - On `project_tree/`, per-column compressed metadata was: `paths=4,823 B`, `raw_size=1,110 B`, `line_cnt=155 B`, `dedup=115 B`, `hdr+blk=82 B`, `kind_rt=25 B`, `mtime=19 B`, `mode=14 B`, **and `chunks=3,500 B` (`9,764 B` raw — 32% of all structural metadata!!)**. Similarly on `tree_vscode_ext/`, `chunks=1,398 B` (27% of structural metadata!).
  - **Root Cause Found:** `tfs-core`'s `writer.rs` (line 1540) packs solid blocks in **`(basename(path), path)` order** (grouping similar filenames across directories for better LZ77), whereas `catalog.entries` is stored in **`path` order**! Walking `entries` in `path` order caused `solid_off_deltas` to jump on nearly every entry — AND `write_rle_u64` doubled non-zero deltas with `(val, 1)` run lengths!
  - **100% Lossless Fix (Zero Writer Changes):** Add a 1-bit `solid_cursor_mode` (`0 = entry order`, `1 = (basename(path), path)` order within each `block_id`) to `TFSC`. Since `paths` and `block_id` are already decoded before reconstructing solid offsets, sorting simple-solid entries per `block_id` by `(basename(path), path)` predicts `offset_in_block` **with 0 residual across every solid-block entry** (collapsing `chunks` from `9,764 B raw / 3,500 B z3` to **`~20 B`!**), while retaining exact ZigZag fallback residuals (with adaptive RLE vs raw varint flag) for arbitrary non-standard writers!
- Implementing `solid_cursor_mode` + adaptive RLE, re-verifying Dev + Stage-1 fuzzing, then unlocking blind Held-Out `tree_cargo_manifests/`.

## [2026-12-17T12:15Z] Post-Mortem (`H11` — Columnar Binary EOF Catalog `TFSC` v1 + Integrity Frontier)

### 1. Verdict & Hypothesis Recap
- **Verdict:** **`CONFIRMED` (Held-Out-Validated Container-Layer Breakthrough on both Layer A 100% lossless full-SHA256 AND Layer B opt-in integrity frontier).**
- **Hypothesis Recap:** Replacing row-oriented CBOR EOF catalogs with a columnar binary layout (`TFSC` v1: front-coded paths, delta/RLE `mtime`/`mode`/`kind`, solid-block fast-path with deterministic `(kind, ext, basename, path)` cursor prediction, lossless `dedup_of` SHA-256 elision, and split compressed-meta + raw-incompressible-hash tail) would cut structural non-hash metadata by ≥65%–80%, save ≥22–28 KB on `project_tree.tfs` without changing `tfs`'s per-file SHA-256 guarantee, avoid bloat on 1-file archives, decode faster than CBOR, and show how opt-in block-level SHA-256 beats `tar | zstd`.

### 2. Prediction vs. Reality (Results & Surprise Delta)
All Layer A variants passed Stage-1 adversarial catalog fuzzing (empty catalog, dicts, custom `CodecOptions.extra`, `seek_table`, `zone_maps`, negative mtime, `\n` in path, `dedup_of` matched + mismatched hash, out-of-order offsets) and 100% field-for-field CBOR-equivalent roundtrip verification across every Dev and blind Held-Out archive × 4 codecs.

| Dataset & Split | Codec | `V0` CBOR (`tfs` v1) | **`C1_split_z3` (Layer A: Full SHA-256)** | `C4a` (Blk-SHA + CRC32) | **`C4b` (Blk-SHA Only)** | `tar \| codec` |
|---|---|---|---|---|---|---|
| `project_tree/` (Dev, 2,500 files) | `store` | `0.88x` (`107.8 KB` ft) | **`0.92x` (`81.9 KB`, -25.9 KB)** | `1.01x` (`16.3 KB`) | **`1.02x` (`7.0 KB`)** | `0.20x` |
| `project_tree/` (Dev, 2,500 files) | `lz4` | `2.87x` (`107.8 KB` ft) | **`3.23x` (`81.9 KB`, -25.9 KB)** | `4.72x` (`16.3 KB`) | **`5.05x` (`7.0 KB`)** | `3.48x` |
| `project_tree/` (Dev, 2,500 files) | `zstd-3` | `3.70x` (`107.8 KB` ft) | **`4.32x` (`81.9 KB`, -25.9 KB)** | `7.45x` (`16.4 KB`) | **`8.32x` (`7.0 KB`)** | `5.88x` |
| `project_tree/` (Dev, 2,500 files) | `xz-6` | `4.43x` (`107.8 KB` ft) | **`5.34x` (`81.9 KB`; `5.42x` xz-meta)** | `11.12x` (`16.4 KB`) | **`13.17x` (`7.0 KB`)** | `9.27x` |
| `tree_vscode_ext/` (Dev, 441 files) | `lz4` | `4.55x` (`26.0 KB` ft) | **`4.57x` (`17.9 KB`, -31.2%)** | `4.60x` (`5.9 KB`) | **`4.60x` (`4.1 KB`)** | `4.44x` |
| `tree_vscode_ext/` (Dev, 441 files) | `zstd-3` | `7.71x` (`26.0 KB` ft) | **`7.77x` (`17.9 KB`, beats `tar|zstd`!)** | `7.85x` (`5.9 KB`) | **`7.87x` (`4.1 KB`)** | `7.76x` |
| `tree_vscode_ext/` (Dev, 441 files) | `xz-6` | `9.99x` (`26.0 KB` ft) | **`10.08x` (`17.9 KB`)** | `10.23x` (`5.9 KB`) | **`10.25x` (`4.1 KB`)** | `10.88x` |
| `saas_analytics_csv` (Dev, 1 file) | `zstd-3` | `9.29x` (`1,238 B` ft) | **`9.29x` (`787 B`, -36.4% vs CBOR!)** | `9.28x` (`1,463 B`) | `9.28x` (`1,460 B`) | `4.05x` |
| **`tree_cargo_manifests/` (BLIND HELD-OUT, 254 files, 152 uniq)** | `store` | `2.22x` (`10.7 KB` ft) | **`2.24x` (`6.9 KB`, -35.5% ft)** | `2.26x` (`2.8 KB`) | **`2.26x` (`2.2 KB`)** | `0.83x` |
| **`tree_cargo_manifests/` (BLIND HELD-OUT)** | `lz4` | `8.00x` (`10.7 KB` ft) | **`8.22x` (`6.9 KB`, -35.5% ft)** | `8.48x` (`2.8 KB`) | **`8.51x` (`2.2 KB`)** | `4.22x` |
| **`tree_cargo_manifests/` (BLIND HELD-OUT)** | `zstd-3` | `11.65x` (`10.7 KB` ft) | **`12.13x` (`6.9 KB`, -35.5% ft)** | **`12.70x` (`2.8 KB`)** | **`12.79x` (`2.2 KB`)** | `12.18x` |
| **`tree_cargo_manifests/` (BLIND HELD-OUT)** | `xz-6` | `13.13x` (`10.7 KB` ft) | **`13.75x` (`6.9 KB`, `13.79x` xz-meta)** | `14.48x` (`2.8 KB`) | **`14.59x` (`2.2 KB`)** | `15.02x` |

- **Catalog Decode (`tfs ls` Open Latency) — Always Faster Than CBOR:**
  - `project_tree/` (2,500 files): `2,178 µs` (CBOR) → **`1,218 µs` (`1.79×` faster)** (`493 µs` / `4.4×` faster without cursor sort).
  - `tree_vscode_ext/` (441 files): `431 µs` → **`288 µs` (`1.50×` faster)**.
  - `tree_cargo_manifests/` (Held-Out, 254 files): `189 µs` → **`90 µs` (`2.10×` faster)**.
  - `saas_analytics_csv` (1 file): `17 µs` → **`5 µs` (`3.40×` faster)**.
- **Prediction vs. Reality Calibration:**
  - Every prediction hit dead center: `project_tree` Layer A `C1_split_z3` saved **`25.9 KB`** (predicted `22–28 KB`), cutting non-hash structural metadata **`-79.3%`** (`32.7 KB → 6.8 KB`, `4.8×` smaller!), `C4b` hit **`8.32x`** (predicted `7.9x–8.5x`), and 1-file `saas_analytics` shrank **`-36.4%`** (`1,238 B → 787 B`).

### 3. Why / Reasoning (Causal Analysis)
1. **Why solid-block `(kind, ext, basename, path)` cursor prediction delivered a `25×` chunk-column collapse:**
   - Run #1 X-Ray exposed `chunks` as the #2 residual structural cost (`3,500 B` zstd-3 on `project_tree`, `1,398 B` on `tree_vscode_ext`) solely because `writer.rs` packs solid blocks sorted by `(kind, ext, basename, path)` while storing `catalog.entries` in `path` order. Adding a 1-byte `solid_cursor_mode` lets the decoder predict every `offset_in_block` with **zero residual**, collapsing `chunks` from `9,764 B raw (3,500 B z3)` → **`606 B raw (138 B z3)` (`-96.1%`)**!
2. **Why `C1_split_z3` beats `C1_joint_z3` AND `C1_split_match` (especially on `store`/`lz4`):**
   - Appending incompressible SHA-256 & CRC32 tails *uncompressed* (`C1_split_z3`) saves `1.1 KB` on `project_tree` (`83.0 → 81.9 KB`) and `473 B` on `tree_vscode_ext` vs joint compression (eliminating zstd framing overhead + wasted match-finder CPU on random cryptographic digests).
   - Keeping the footer meta codec fixed at **`zstd -3`** (matching `tfs-core` today) strictly outperforms matching `store`/`lz4` (`C1_split_match` cost `+38 KB` on `project_tree store`, `+15 KB` on `lz4`) while `xz-6` meta (`C1_split_match` on `xz-6`) only saves `1.8 KB` at `10×` encode cost (`9.8 ms` vs `0.9 ms`).
3. **Why `C4b` (block SHA-256) slightly increases 1-file multi-block archives (`saas_analytics`, 22 blocks):**
   - Look at `saas_analytics_csv` (`1` file, `22` column blocks): `1` per-file SHA-256 costs `32 B`, whereas `22` per-block SHA-256s cost `704 B`! **Sharp architectural lesson:** any opt-in compact integrity mode (`--integrity block` or `auto-swarm`) should ONLY engage on solid-block tiny-file clusters (`n_files_in_block > 1`), keeping per-file SHA-256 on large multi-block files!
4. **Why `C1_split_z3` STILL beats CBOR by `-36.4%` even on 1-file archives (`saas_analytics`):**
   - `saas_analytics.csv` has 22 `BlockDesc` + 22 `StreamRef` structs; eliminating CBOR string keys (`"block_id"`, `"offset_in_block"`, `"comp_len"`, `"raw_len"`, `"codec_id"`, `"crc32"`) cuts `4,019 B` raw CBOR down to `1,049 B` raw TFSC (`1,238 B → 787 B` compressed).

### 4. Conclusion & Promotion Decision
- **PROMOTION-READY (7th Held-Out-Validated Breakthrough for Promotion Batch v2!):**
  - **Layer A (`TFSC` v1 `C1_split_z3`, 100% lossless full 256-bit SHA-256 per file)** is an **unconditional drop-in win** across every archive shape (tiny-file swarms AND single-file multi-block archives) and every codec (`store`, `lz4`, `zstd-3`, `xz-6`): **-65% to -79% non-hash metadata**, **-24% to -36% total footer**, **`1.5×–3.4×` faster catalog decode (`tfs ls`)**, and zero semantic or integrity trade-off!
  - **Layer B (`C4a` block-SHA256+CRC32 / `C4b` block-SHA256-only)** is a clean, empirically mapped **opt-in container policy** (`--integrity block` for tiny-file solid clusters only, never for multi-block single files) when users prioritize beating `tar | zstd` (`8.32x` vs `5.88x` on `project_tree`, `12.79x` vs `12.18x` on Held-Out `tree_cargo_manifests`) over per-file 256-bit hashes.

### 5. Mandatory Evidence-Anchored 3-Branch Follow-Ups
- **Branch 1 — `[Exploit]` (Zero-Sort Cursor Replay via Writer-Side Entry Order or Bucket Index):** On `project_tree` (2,500 files), `C1_split_z3` decode takes `1,218 µs` vs `493 µs` without `(kind, ext, basename, path)` sorting (~`725 µs` spent sorting 2,347 paths on decode). Storing a 1-pass bucketed order (or caching `path_basename` indices in a `Vec<(&str, &str, u32)>` instead of re-splitting inside `sort_unstable_by`) would bring `tfs ls` open latency under **`600 µs` (`3.6×` faster than CBOR)** while keeping the exact `138 B` chunk column!
- **Branch 2 — `[Pivot]` (Directory-Tree Path Table / Parent-ID Encoding for Deep Monorepos):** `paths` (`4,823 B` on `project_tree`, `2,196 B` on `tree_vscode_ext`) now represents **60%–71% of all remaining non-hash metadata** in `TFSC`. Replacing flat string `FrontCode` with a deduplicated `(parent_dir_id, basename)` tree table could cut deep directory paths further and make `tfs ls <dir>/` prefix filtering O(subtree).
- **Branch 3 — `[Wildcard]` (Promotion Batch v2 into `tfs-core` + Autonomous Research-Agent Loop `H8`, `D8`):** We have now validated **7 orthogonal Held-Out breakthroughs** spanning `D1`–`D6` (`RawDelim`, Cross-Scale Corra, refined `HexBinary`, `JSHD` JSON Tree Shredder, `S3c` Stratified Guardrail, `TAG_FLOAT` Zmij Nullable `f64`, and `TFSC` Columnar Catalog). Integrating Promotion Batch v2 into production `tfs-core` establishes a massively stronger v2 baseline before launching the bounded autonomous evolutionary research-agent loop (`H8`, `D8`).
