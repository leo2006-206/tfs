# `tfs` — Text Files Saver

**Format-aware compression, archiving, and zero-extraction querying for text and structured data.**

`tfs` packs single files or entire directory trees into a unified, self-contained `.tfs` archive with **strict byte-exact (SHA-256 verified) round-trip fidelity by default**. Instead of treating structured text as opaque bytes, `tfs` detects content structure (`CSV/TSV`, `JSON`, `JSONL`, `Log`, sorted lists, prose, binary), applies reversible format-aware transforms (`Tabular`, `JsonTree`, `Jsonl`, `LogTemplate`, `FrontCode`) guarded by a dual-path adaptive raw-fallback rule, and compresses streams through a **pluggable `ByteCodec` layer** (`zstd`, `lz4`, `xz`, `store`, or custom Rust/Python codecs).

Because structure and metadata live inside the archive's compressed EOF catalog, you can inspect schemas in **O(1)** (~1–2 ms), run **column/field-pruned queries** without decompressing unused columns or huge JSONL text payloads, and use familiar Unix-style inspection commands (`ls`, `find`, `head`, `tail`, `slice`, `wc`, `grep`, `cat`) directly on compressed archives.

---

## Key Features

- **Format-Aware Reversible Transforms (Byte-Exact by Default):**
  - `tabular` (CSV/TSV): RFC-4180-aware parser, comment-preamble & EOL preservation, separate raw header storage, and per-column BtrBlocks-style encoders (`Const`, `Rle`, `IntDelta`, `IntRaw`, `FixedDecDelta`, `Dict`, `FrontCode`, `RawDelim`, `HexBinary` / `HexBinaryDelta`, cross-scale `HorizDiff` Corra, `zmij`-bijective `Float64` / `Float-Corra`, split `Raw`).
  - `json` (`json_tree` / `JSHD`): Unified shape-collapsed, suffix-key JSON tree shredder for pretty-printed and minified `.json` files, including solid-block `JSHD` coalescing across medium JSON bundles.
  - `jsonl`: Structural schema-shape deduplication + typed per-key value streams + exact fallback lane for irregular formatting.
  - `log_template`: CLP-style static template + typed variable-column separation (`LogTemplate`) for access logs, structured app logs, and simulation frame logs.
  - `front_code`: Shared-prefix delta coding for sorted wordlists and coordinate dumps.
  - **Dual-Path `S3c` Adaptive Guardrail:** Stratified line sampling and post-transform probing compare transformed size against raw byte-codec compression and fall back to `raw` unless it wins cleanly (zero regression on prose, random binaries, or irregular transcripts).
  - **Opt-In `--mode semantic`:** Normalizes CRLF→LF, compacts JSONL whitespace, and canonicalizes floats while preserving fixed-decimal column scales.
- **Unified Single-File & Multi-File `.tfs` Container with Columnar `TFSC` v1 Catalog:**
  - Compact `TFSC` v1 columnar binary EOF catalog (front-coded paths, delta/RLE metadata, deterministic solid-block cursor prediction, lossless `dedup_of` hash elision).
  - SHA-256 exact file deduplication across directory trees.
  - `(kind, ext)` clustering into bounded 2 MB solid blocks (including post-transform coalescing for medium `raw` and `json_tree` files up to 1 MB) + automatic `zstd` dictionary training when beneficial.
  - 4 MB line-aligned chunks for parallel compression, O(1) `head`/`tail`/`slice`, and random-access reads.
  - Per-block CRC32 checksums and per-entry SHA-256 integrity verification (`--integrity file`, default), plus opt-in `--integrity block` (256-bit SHA-256 per multi-file solid block for ultra-compact small-file swarms).
- **Streaming Bounded-RAM Packing, Atomic Parallel Unpack & Resource Controls:**
  - Bounded-memory streaming `pack`, atomic sibling-tempfile parallel `unpack`, and parallel `verify` controlled via `-j, --jobs <N>` (`--threads`) and `--mem-budget <SIZE>` (`--max-mem`, e.g. `128M`, `512MiB`, `2G`) in both CLI and Python (`jobs=`, `mem_budget=`).
  - Cross-codec memory limits actively cap `xz` LZMA2 dictionary/decoder memory and `zstd` window/hash/chain logs and streaming decoder `window_log_max`.
- **Pluggable `ByteCodec` Architecture:**
  - Built-in `zstd` (default), `lz4`, `xz`, and `store` (automatic `store` fallback for incompressible blocks).
  - Register custom compressors in Rust (`CodecRegistry`) or Python (`tfs.register_codec`).
- **Zero-Extraction Inspection & Structured Query Engine:**
  - `tfs schema`: O(1) metadata-only column/key & schema-shape inspection.
  - `tfs query --select ... --where ...`: True column/field I/O pruning (only decompresses referenced columns/keys).
  - `tfs cat <target> | <tool>`: Clean `BrokenPipe` handling (exit 0, silent stderr) for Unix pipelines (`rg`, `awk`, `jq`, `sed`).
  - Agent- & user-friendly `--json`, `--max-bytes`, structured `E_*` error hints, `tfs help --json`, and built-in topic guides (`tfs help python`, `tfs help query`, `tfs help transforms`, `tfs help json`, `tfs help globs`, `tfs help exit-codes`, `tfs help pack`).
- **Python Bindings (`tfs-py`):**
  - PyO3 (`abi3-py310`) native extension with GIL-releasing operations, `Archive` context manager, columnar `read_columns(...)`, `jobs=`/`mem_budget=` resource controls, and `register_codec(...)`.

---

## Benchmark Highlights

Every `.tfs` archive below is in **strict byte-exact mode** and passed full CRC32 + SHA-256 `tfs verify`.

### Tier A — Reproducible Synthetic & Local Corpora (`bench/results/milestone3_tier_a.md`, `milestone4_tier_a.md`)

| Dataset | Raw | `zstd -3` | `zstd -19` | `xz -6` | **`tfs` (`zstd -3`)** | **`tfs` (`xz -6`)** | Transform |
|---|---:|---:|---:|---:|---:|---:|---|
| `synth/nginx_access.log` | 11.27 MB | 8.07x (34ms) | 12.40x (5.3s) | 12.40x (3.3s) | **14.64x (109ms)** | **17.72x (1.5s)** | `log_template` |
| `synth/app_structured.log` | 6.20 MB | 7.14x (19ms) | 10.51x (2.5s) | 11.36x (2.0s) | **14.28x (56ms)** | **17.00x (1.7s)** | `log_template` |
| `synth/saas_analytics.csv` | 7.94 MB | 4.04x (37ms) | 5.41x (4.1s) | 6.17x (3.5s) | **9.29x (76ms)** | **9.87x (1.9s)** | `tabular` |
| `synth/market_ohlcv.csv` | 6.73 MB | 2.70x (37ms) | 3.71x (2.6s) | 4.14x (2.8s) | **3.95x (81ms)** | **4.84x (1.9s)** | `tabular` |
| `synth/otel_events.jsonl` | 4.66 MB | 5.91x (16ms) | 8.07x (1.7s) | 8.00x (1.0s) | **10.29x (48ms)** | **10.96x (1.1s)** | `jsonl` |
| `synth/agent_transcripts.jsonl` | 1.95 MB | 33.26x (6ms) | 49.99x (497ms) | 46.20x (122ms) | **71.69x (18ms)** | **90.27x (262ms)** | `jsonl` |
| `real/logs/dpkg.log` | 286.3 KB | 12.51x (3ms) | 17.18x (109ms) | 16.17x (40ms) | **15.53x (11ms)** | **21.29x (76ms)** | `log_template` |
| `real/text/wordlist.txt` | 962.0 KB | 3.26x (9ms) | 4.41x (137ms) | 4.80x (152ms) | **5.79x (19ms)** | **6.50x (291ms)** | `front_code` |
| `synth/prose_docs.txt` | 2.86 MB | 4.30x (15ms) | 5.95x (1.0s) | 5.95x (1.0s) | **4.30x (25ms)** | **5.95x (1.2s)** | `raw` (guardrail) |
| `synth/random_blob.bin` | 1.00 MB | 1.00x (5ms) | 1.00x (73ms) | 1.00x (162ms) | **1.00x (11ms)** | **1.00x (163ms)** | `raw` (`store`) |

### Tier B — Real-World Corpora up to 1.25 GB & 1,000-File Swarms (`bench/results/milestone6_tier_b.md`)

| Workload | Raw | `zstd -3` / `tar \| zstd -3` | **`tfs` (`zstd -3`)** | Notes |
|---|---:|---:|---:|---|
| Simulation site log (132k frame lines) | 2.81 MB | 20.86x (8ms) | **42.43x (27ms)** | Beats `zstd -19` (32.65x, 540ms); `tfs xz-6` reaches **53.73x** |
| Simulation events JSONL (heterogeneous) | 4.07 MB | 5.20x (21ms) | **8.81x (40ms)** | `tfs query` is **11.31x faster** than `zstd -dc \| python3` (5ms vs 57ms) |
| Request sequence CSV (`seq_a1.2.csv`) | 519.44 MB | 9.22x (666 MB/s) | **28.74x (475 MB/s)** | Unpacks at **1,425 MB/s**; 3.1× smaller than `zstd -3` |
| 10-hour simulation CSV (32 cols) | 1.17 GB | 4.70x (336 MB/s) | **7.50x (371 MB/s)** | `tfs schema` **9.1ms**; `tfs query` (3/32 cols) **4.52x faster** than `zstd -dc \| awk` (404ms vs 1.82s) |
| Polyomino coord dumps (`s14.txt` / `s14x.txt`) | 63.9 / 91.0 MB | 13.54x / 2.97x | **13.98x / 3.54x** | Auto-selects `front_code` on sorted, `log_template` on unsorted |
| Small-CSV swarm bundle (1,000 CSVs) | 68.13 MB | `per-file` 3.98x (1.65s) / `tar\|zstd` 5.46x (192ms) | **9.54x (147ms)** | Nearly 2× smaller & faster than `tar \| zstd -3`; `tfs ls` in **6.3ms**; even `tfs lz4` hits **6.38x (76ms)** |
| AI agent transcript bundle (100 JSONLs) | 15.32 MB | `per-file` 4.48x (216ms) / `tar\|zstd` 10.92x (29ms) | **6.59x (104ms)** | Coalesced 2 MB random-access solid blocks; `tfs ls` in **1.4ms** |

---

## Build & Install

### 1. Rust CLI (`tfs`)

```bash
cargo build --release
# Binary is at: ./target/release/tfs
./target/release/tfs --help
```

Run the Rust unit + integration test suite:

```bash
cargo test
```

### 2. Python Extension (`tfs-py`)

Requires Python 3.10+ (`abi3-py310` wheel/extension). Build and stage `python/tfs.abi3.so`:

```bash
bash python/build_ext.sh
PYTHONPATH=python python3 -m unittest discover -s python/tests -v
PYTHONPATH=python python3 python/examples/analytics_demo.py
```

*(Or install into a virtualenv with `maturin develop --release` using `pyproject.toml`.)*

---

## CLI Cookbook

### Pack, Unpack, Verify & Codecs

```bash
# Pack a single file (strict byte-exact SHA-256 default; defaults to <input>.tfs)
tfs pack events.csv --verify

# Pack from stdin directly into a .tfs archive
pg_dump mydb | tfs pack - -o backup.sql.tfs --name backup.sql

# Pack a directory tree into one unified bundle (dedup + solid clustering + dicts)
tfs pack ./sim_outputs -o sim_outputs.tfs

# Ultra-compact small-file swarm with opt-in block-level SHA-256 integrity (TFSC Layer B)
tfs pack ./small_swarm -o small_swarm.tfs --integrity block --verify

# Pack a pretty-printed or minified JSON document with the unified JSHD tree shredder
tfs pack catalog.json -o catalog.json.tfs --transform json --verify

# Pack with explicit CPU & RAM bounds (streaming bounded-RAM packing + cross-codec limits)
tfs pack ./sim_outputs -o sim_outputs.tfs -j 4 --mem-budget 256M --verify

# Compress each file 1-to-1 into <file>.tfs
tfs pack a.log b.csv --per-file --codec lz4

# Maximum ratio archival with xz-6 (with memory budget), explicit transform, or opt-in semantic normalization
tfs pack access.log -o access.log.tfs --codec xz --level 6 --mem-budget 512M --transform log_template
tfs pack metrics.csv -o metrics.sem.tfs --mode semantic

# Verify block CRC32s and strict SHA-256 digests (supports multiple archives and resource flags)
tfs verify sim_outputs.tfs -j 4 --mem-budget 256M
tfs verify *.tfs

# Unpack entire archive (parallel, atomic), glob subset, or a single member to a chosen file path
tfs unpack sim_outputs.tfs -o ./restored -j 4 --mem-budget 256M
tfs unpack sim_outputs.tfs -g "**/run_1/*.csv" -o ./subset --force
tfs unpack sim_outputs.tfs:logs/app.log -o ./latest.log

# List registered compression codecs, or view built-in CLI/Python guides
tfs codecs
tfs help python
tfs help --json
```

### Zero-Extraction Shell Inspection

Target either a single-file archive (`file.tfs`) or a bundle member (`bundle.tfs:path/inside/archive`):

```bash
tfs info sim_outputs.tfs --json
tfs ls -l sim_outputs.tfs -g "*.csv"
tfs ls -l sim_outputs.tfs --kind tabular --min-size 65536 --min-lines 100   # `tfs find` is an alias

tfs head -n 25 -N access.log.tfs
tfs tail -n 50 bundle.tfs:logs/worker.log
tfs slice -L 1000:1050 -N access.log.tfs
tfs wc --fast sim_outputs.tfs -g "*.csv" # O(1) metadata-only lines & bytes

# Built-in grep (standard grep exit codes 0/1/2, -A/-B/-C/-c/-v/-l, agent --json)
tfs grep -F "ConnectionResetError" logs_bundle.tfs -g "*.log" -C 2 --max-matches 20
tfs grep -c -v "INFO" app.log.tfs
tfs grep "ERROR|FATAL" app.log.tfs --json --max-bytes 65536
```

### Piping with `tfs cat` (Unix Composability)

Just like `zstd -dc | <tool>`, stream any entry directly into external tools. `tfs` handles `BrokenPipe` cleanly (exits 0 silently when downstream tools like `head` close the pipe early):

```bash
tfs cat app.log.tfs | rg -i "timeout" | head -n 20
tfs cat bundle.tfs:data/events.jsonl | jq -r 'select(.level=="error") | .msg'
tfs query metrics.csv.tfs --select host,latency_ms --format csv | awk -F, '$2 > 500'
```

### Structured Queries (O(1) Schema & Column/Field Pruning)

```bash
# O(1) metadata-only schema inspection (columns or JSONL keys + schema shapes)
tfs schema metrics.csv.tfs
tfs schema events.jsonl.tfs --json

# Column-pruned CSV query (reads only referenced column blocks!)
tfs query sim_10h.csv.tfs \
  --select req_idx,latency_ms,site \
  --where "site == 'rs100' and latency_ms > 5000" \
  --format table --stats

# Count matching rows directly, or select columns containing commas via `\,`
tfs query sim_10h.csv.tfs --where "site == 'rs100' and latency_ms > 5000" --count
tfs query data.csv.tfs --select "city\,state,population" --format csv | sort -t, -k2 -nr

# Field-pruned JSONL query with nested dotted paths (skips large content/thinking fields!)
tfs query otel_events.jsonl.tfs \
  --select service,op,duration_us,attrs.http.status \
  --where "kind == 'span' and duration_us > 40000 and attrs.http.status == 200" \
  --format jsonl --limit 100
```

Supported `--where` operators: `==`, `!=`, `<`, `<=`, `>`, `>=`, `contains`, `startswith`, `endswith`, `and`, `or`, `not`, parentheses `(...)`, dotted JSON paths (`attrs.http.status`), and `null`/`true`/`false`/numeric/quoted literals.

---

## Python API Quickstart

> Run `tfs help python` from the CLI at any time for copy-pasteable zero-extraction snippets (including pandas/polars workflows, bundle members, and the full `Archive` method summary).

```python
import bz2
import tfs

# 1. Pack & verify (supports transform="auto|raw|tabular|jsonl|json|log_template|front_code",
#    integrity="file|block", and optional jobs= / mem_budget= on pack/unpack/verify)
summary = tfs.pack(
    "saas_analytics.csv",
    "saas.tfs",
    codec="zstd",
    level=3,
    integrity="file",
    jobs=4,
    mem_budget="256M",
    verify=True,
)
print(f"Compressed {summary['ratio']:.2f}x")

# 2. Column-pruned analytics directly from the archive (GIL-releasing, zero extraction)
with tfs.open("saas.tfs") as arc:
    print(arc.schema())
    cols = arc.read_columns(
        columns=["region", "latency_ms"],
        where="status_code == 500 and latency_ms > 1000",
    )
    avg_ms = sum(cols["latency_ms"]) / len(cols["latency_ms"])
    print(f"500 errors: n={len(cols['latency_ms'])}, avg={avg_ms:.1f}ms")

    # Line slicing & literal search
    snippet = arc.slice(1, 10)
    hits = arc.grep("us-east-1", fixed_string=True, max_matches=5)

# 3. Register a custom Python ByteCodec adapter (e.g. bz2 or domain-specific compressor)
tfs.register_codec(
    "py-bz2",
    compress=lambda data, level: bz2.compress(data, compresslevel=level or 9),
    decompress=lambda data, raw_len: bz2.decompress(data),
)
tfs.pack("notes.txt", "notes.bz2.tfs", codec="py-bz2", level=9, verify=True)
```

---

## Architecture & Reproducing Benchmarks

- **Architecture & Binary Format Spec:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **Prior-Art Research Notes:** [`docs/RESEARCH.md`](docs/RESEARCH.md)
- **Reproduce Tier A Benchmarks:**
  ```bash
  python3 bench/collect_local.py
  python3 bench/synthesize.py
  python3 bench/bench_m3.py
  python3 bench/bench_m4.py
  ```

---

## Post-v0.2 Roadmap TODOs

The `.tfs` `TFSC` v1 columnar catalog already reserves fields (`seek_table`, `zone_maps`, `prev_footer_offset`) for clean extensions (streaming bounded-RAM packing, cross-codec resource controls, `TFSC` columnar EOF catalogs, `JSHD` JSON tree shredding, and v2 column encoders are shipped in v0.2):

1. **TODO 1 — Intra-Chunk `seek_table` & Column `zone_maps`:** Store line-offset checkpoints inside large chunks and per-chunk column `min`/`max` statistics in `ChunkDesc::zone_maps` so `tfs query --where` can skip entire 4 MB chunks without decompressing any blocks.
2. **TODO 2 — Multi-Archive `grep` / `ls` & Crash-Safe Streaming Append:** Support multi-archive `tfs grep pat *.tfs` / `tfs ls *.tfs` and optional `tfs append` via copy-on-write EOF catalog updates chained through `Catalog::prev_footer_offset` so new files or log rotations append in O(new data) without rewriting existing blocks.
3. **TODO 3 — Zero-Copy Arrow / DuckDB Integration in `tfs-py` & Fuzzy Column Suggestions:** Expose `to_arrow()` / PyCapsule Arrow Data Interface directly from decoded `tfs-core` columns so Polars, DuckDB, and PyArrow can scan `.tfs` archives without Python object materialization, and add fuzzy "did you mean?" column suggestions on `--where` unknown-column queries.
