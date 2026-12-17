# Experiment Plan — `exp_006_columnar_catalog`

- **exp_id:** `exp_006_columnar_catalog`
- **direction:** `D6 / Container Layer` (Small-File Swarm Archive Metadata & Integrity Layout)
- **hypothesis_id:** `H11`
- **mode:** `Wildcard` (orthogonal container-layer mechanism attacking EOF catalog bloat uncovered by `exp_001` `SURPRISE-1`)
- **split:** `dev` (`project_tree/`, `tree_vscode_ext/`, plus single-file regression anchors; Held-Out `tree_cargo_manifests/` strictly locked until Dev passes exact roundtrip verification, fuzzing, and kill criteria)
- **date:** `2026-12-17`

---

## Problem Statement

`exp_001` (`SURPRISE-1` & `EMPIRICAL-DEAD-END-5`) overturned the assumption that `tfs` trailed `tar | zstd` on `project_tree/` (`3.70x` / `181.7 KB` vs `tar | zstd` `5.88x` / `111.7 KB`) due to file ordering inside solid blocks. Archive anatomy revealed that `tfs`'s solid data blocks are ALREADY **`73.8 KB` (`9.11x`) — beating `tar | zstd` by 34%!** — whereas **`107.8 KB` (`59.4%` of the entire archive)** is consumed by the compressed row-oriented CBOR EOF catalog footer (`~32.7 KB` structural CBOR metadata + `~75.1 KB` incompressible 32-byte per-file SHA-256 digests).

---

## Hypothesis

Replacing row-oriented CBOR catalog serialization (`Catalog`) with a **Columnar Binary Catalog (`TFSC` v1)** — separating front-coded `paths`, delta/RLE `mtime`/`unix_mode`/`kind`/`roundtrip_mode`, single-stream solid-block fast-path flags (eliding redundant `raw_offset`, `raw_len`, `line_start`, `role`, and predicting `offset_in_block == prev_end`), and deduplicating `sha256` digests on `dedup_of` entries while isolating incompressible hashes at the tail — will:
1. **(Layer A — 100% Lossless Full-SHA256 `Catalog` Bijection, `C1`):** Cut non-hash structural catalog overhead by **≥65%–80%** (`~32.7 KB → ~6–10 KB` on `project_tree/`), reclaiming **≥22–28 KB** total archive size (`project_tree.tfs`: `3.70x → ~4.30x–4.50x`, `tree_vscode_ext`: measurable shrink) with **0% semantic/integrity change**, **≤0 bytes penalty on 1-file archives**, and **faster catalog decode (`tfs ls` latency < 2 ms)**; AND
2. **(Layer B — Opt-In Integrity Frontier, `C3` / `C4a` / `C4b`):** Quantify the exact Pareto curve of compact per-file integrity (`C3` 128-bit SHA-256, `C4a` block-SHA256 + 32-bit file CRC32, `C4b` block-level SHA-256 matching `tar | zstd` + block-level cryptographic verification), demonstrating `C4b` reaches **`~7.5x–8.5x` on `project_tree/`** — cleanly beating `tar | zstd` (`5.88x`) while preserving O(1) `tfs ls` and random-access `tfs cat`.

---

## Why / Reasoning

1. **Why row-oriented CBOR inflates multi-file catalogs even after `zstd -3`:**
   - Every `EntryDesc` serializes 8–10 repeated text field names (`"path"`, `"raw_size"`, `"sha256"`, `"mtime_unix_s"`, `"unix_mode"`, `"kind"`, `"roundtrip_mode"`, `"chunks"`) plus nested `ChunkDesc` & `StreamRef` field names, interleaved with **32-byte incompressible SHA-256 hashes** every ~180 bytes.
   - Those random 32-byte hashes break LZ77 match spans and prevent run-length/delta consolidation across entries whose `unix_mode` (`0o644`), `mtime`, `kind`, `roundtrip_mode`, `block_id`, and `transform` are nearly constant, and whose `paths` share long directory prefixes (`"src/pkg_012/mod_04/..."`).
   - Furthermore, for solid-block tiny files, 8 fields inside `ChunkDesc` + `StreamRef` (`raw_offset=0`, `raw_len=entry.raw_size`, `line_start=0`, `line_count=entry.line_count`, `transform=Raw`, `role="raw"`, `stream.len=entry.raw_size`, `offset_in_block=prev_end`) are **100% derivable from `EntryDesc` + running block cursor**!
2. **Why separating incompressible `sha256` digests from structured columns helps both size and speed:**
   - Compressing the structured columnar header (`C1_meta`) while storing the incompressible 32-byte SHA-256 array raw (appended uncompressed, or split into `[compressed_meta][raw_hashes]`) avoids wasting `zstd` match-finder CPU on 75 KB of cryptographic entropy and eliminates zstd block-framing overhead on incompressible bytes, while also eliding redundant hashes on `dedup_of` entries (100% lossless since `entries[i].sha256 == entries[dedup_of].sha256`).
3. **Why Layer A (`C1`, full 256-bit SHA-256) and Layer B (`C3`/`C4a`/`C4b`) must be measured separately:**
   - Information theory bounds 2,347 unique 32-byte SHA-256 digests at `75,104 B` incompressible floor. Layer A proves how much *pure structural* waste we eliminate with **zero change to `tfs`'s per-file SHA-256 guarantee**, whereas Layer B maps the explicit security-vs-size trade-off if a user opts into block-level Merkle/SHA-256 integrity for tiny-file swarms.
4. **Failure modes & single-file guard:**
   - On 1-file archives (`len(entries) == 1`), CBOR is already ~220 B compressed; a bloated columnar header could add overhead. Keeping `TFSC`'s fixed header ultra-compact (~18 B) and skipping empty optional columns ensures `TFSC` is *smaller* than CBOR even on 1-entry archives!

---

## Quantitative Expectations

Measured against production `tfs-core` (`ciborium` CBOR + `zstd -3` footer) across Dev swarms (`project_tree/`, `tree_vscode_ext/`) and 1-file anchor (`saas_analytics.csv`), across `store`, `lz4`, `zstd-3`, and `xz-6`:

| Target (Dev) | Metric | Baseline CBOR (`tfs` v1) | Expected `C1` (100% Full SHA-256) | Expected `C4b` (Block SHA-256) |
|---|---|---|---|---|
| `project_tree/` (2,500 files, `zstd-3`) | Footer bytes | `~107.8 KB` | **`~79–84 KB` (-22% to -27% footer, -65% to -80% non-hash!)** | **`~6–9 KB` (-92%+ footer!)** |
| `project_tree/` (`zstd-3`) | Total archive ratio | `3.70x` (`181.7 KB`) | **`4.25x–4.45x` (`151–158 KB`)** | **`7.9x–8.5x` (`80–84 KB`, beats `tar\|zstd 5.88x`!)** |
| `tree_vscode_ext/` (441 files, `zstd-3`) | Footer bytes | `~22–28 KB` | **`~14–19 KB` (-25% to -40% footer)** | **`~1.5–3 KB`** |
| `saas_analytics.csv` (1 file, `zstd-3`) | Footer bytes | `~200–350 B` | **`≤ CBOR` (zero bloat on 1-file archives!)** | **`≤ CBOR`** |
| `project_tree/` catalog decode (`tfs ls`) | Open latency | `~2–5 ms` | **`< 1.5 ms` (faster than CBOR!)** | **`< 0.5 ms`** |

---

## Kill Criteria

Declare `FALSIFIED` if ANY of the following holds on Dev:
1. `C1` (100% lossless full-SHA256 columnar catalog) fails exact field-for-field roundtrip equality on ANY real Dev catalog or ANY adversarial synthetic catalog fuzz case, OR
2. `C1` saves **< 15 KB** on `project_tree.tfs` footer (equivalent to `<45%` structural non-hash reduction), OR
3. `C1` catalog decode latency exceeds **10 ms** on `project_tree/` (or is slower than CBOR decode), OR
4. `C1` adds **> 32 bytes** overhead on 1-file archives compared to CBOR.
