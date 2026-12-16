# `tfs` (Text Files Saver) — Architecture Specification (v1)

A general-purpose Rust core CLI and Python library for compressing text and structured data files—from single large files to deeply nested trees of hundreds of thousands of small files—on top of a pluggable compression backend (`zstd` default, plus `lz4`, `xz`, `store`, and custom codecs), while keeping archives directly inspectable, searchable, and queryable for humans and AI agents.

---

## 1. Core Design Principles

1. **General-purpose, anti-overfitting:** All transforms operate on content-sniffed structural properties (delimiters, JSON shapes, log templates, shared line prefixes, cross-file similarity) with sample-based encoder selection and an **adaptive raw fallback** so weird inputs never bloat.
2. **Strict byte-exact default + opt-in semantic mode:**
   - **`strict` (default):** Guaranteed **SHA-256 byte-for-byte identical** round-trip (preserving CRLF/LF, trailing newlines, quoting, leading zeros, float text formatting, JSON key order & whitespace).
   - **`--mode semantic` (opt-in):** Explicitly stamped in archive metadata; permits canonical formatting and typed numeric encodings for extra ratio and faster typed analytics.
3. **One unified container format (`.tfs`):** Handles both 1-to-1 single-file compression (`data.csv.tfs`) and multi-file indexed directory bundles (`bundle.tfs`).
4. **Pluggable compression backend (Zarr v3-inspired `ByteCodec`):** Cleanly separates structural preprocessing from byte-level compression behind a `ByteCodec` trait + `CodecRegistry`, allowing drop-in `zstd`, `lz4`, `xz`, `store`, or custom Rust/Python codecs.
5. **Human & AI-agent ergonomics:** Familiar Unix shell primitives (`ls`/`find`, `cat`, `head`, `tail`, `slice`, `grep`, `wc`), simple structured queries (`schema`, `query`), context-safe output limits (`--max-bytes`, `--limit`, `-m`, uniform top-level JSON objects via `--json`), and `PyO3` Python bindings for complex analytics.
6. **Immutable v1 with forward-compatible roadmap hooks:** v1 targets write-once, read-many workloads while reserving container slots for **seekable intra-chunk frames** (TODO) and **streaming append** (TODO).

---

## 2. Pipeline Architecture

```mermaid
flowchart LR
    In["Input File(s) or Directory Tree"] --> Dedup["SHA-256 Hash & Exact Dedup"]
    Dedup --> Sniff["Content Sniffer (first 64 KB)"]
    Sniff --> Plan["Transform Planner & Adaptive Guard"]

    Plan --> T1["Tabular (CSV/TSV): Columnar + Sampled Encoders"]
    Plan --> T2["JSONL: Schema-ID + Key Shredding"]
    Plan --> T3["Log: CLP-Style Template + Var/Numeric Slots"]
    Plan --> T4["Prefix-Heavy Text: Line Front-Coding"]
    Plan --> T5["Small Text / Config (TOML/JSON/MD): Clustered Solid + Optional Dict"]
    Plan --> T6["Binary / High-Entropy: Raw Passthrough"]

    T1 & T2 & T3 & T4 & T5 & T6 --> Chunk["Chunker & Stream Packer"]
    Chunk --> Codec["Pluggable ByteCodec Adapter (zstd default | lz4 | xz | store | custom)"]
    Codec --> Out["Unified .tfs Container (Blocks + CBOR Footer + Trailer)"]
```

---

## 3. Pluggable Compression Backend (`ByteCodec` Adapter)

Inspired by Zarr v3's separation of structural filters from `Bytes-to-Bytes` codecs, `.tfs` treats the compressor as an interchangeable adapter identified by canonical string ID in block metadata.

```rust
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CodecOptions {
    pub level: Option<i32>,
    #[serde(default)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

pub trait ByteCodec: Send + Sync {
    /// Canonical codec ID persisted in `.tfs` block descriptors
    /// (e.g. "store", "zstd", "lz4", "xz", "custom:brotli").
    fn id(&self) -> &str;

    fn compress(&self, input: &[u8], opts: &CodecOptions) -> Result<Vec<u8>>;
    fn decompress(&self, input: &[u8], raw_len: usize) -> Result<Vec<u8>>;

    /// Optional dictionary capability. Codecs without dictionary support
    /// inherit these no-op defaults cleanly.
    fn supports_dict(&self) -> bool { false }
    fn train_dict(&self, _samples: &[&[u8]], _max_dict_bytes: usize) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn compress_with_dict(&self, input: &[u8], _dict: &[u8], opts: &CodecOptions) -> Result<Vec<u8>> {
        self.compress(input, opts)
    }
    fn decompress_with_dict(&self, input: &[u8], _dict: &[u8], raw_len: usize) -> Result<Vec<u8>> {
        self.decompress(input, raw_len)
    }
}
```

### Built-In & Custom Codecs
- **`zstd` (default):** Fast, strong ratio, supports optional trained dictionaries (`supports_dict() == true`) for small-file clusters.
- **`lz4`:** Ultra-fast speed-optimized backend (`lz4_flex`) for hot/interactive workloads.
- **`xz`:** High-ratio LZMA2 backend (`xz2`) for cold archival storage.
- **`store`:** Zero-overhead identity codec (automatically used when compressed output ≥ raw size).
- **Custom codecs:** Registered at runtime via `CodecRegistry::register(Arc<dyn ByteCodec>)` in Rust or `tfs.register_codec(name, compress_fn, decompress_fn)` in Python.

---

## 4. Unified Container Format (`.tfs` v1)

Payload blocks are written sequentially first; a compressed CBOR Catalog Footer + fixed 32-byte Trailer sit at EOF for single-pass writing and `O(1)` tail-seek opening.

```text
+------------------------------------------------------------------+
| Header (16 B, little-endian)                                     |
|   [0..4]  magic: "TFS1" (4B)                                     |
|   [4..6]  version: u16 (1)                                       |
|   [6..8]  flags: u16 (0)                                         |
|   [8..16] reserved: [u8; 8] (zero-filled)                        |
+------------------------------------------------------------------+
| Dictionary Section (0..K optional dictionaries, codec-tagged)    |
+------------------------------------------------------------------+
| Compressed Data Blocks (Block 0, Block 1, ..., Block M-1)        |
|   - Each block carries: block_id, offset, comp_len, raw_len,     |
|     codec_id (String), codec_opts, dict_id, crc32 (IEEE CRC32)   |
|   - Small files (<= 64 KB): clustered by (kind, ext) into        |
|     bounded solid blocks (default 2 MB uncompressed via          |
|     --block-size-kib); medium Raw files (<= solid_block_size/2)  |
|     also coalesce into solid blocks in multi-file bundles        |
|   - Large / standalone files: split into line-aligned chunks     |
|     (default 4 MB via --chunk-size-kib) with independent blocks  |
|     for Tabular/Jsonl streams >= 16 KB (column/field pruning)    |
+------------------------------------------------------------------+
| Catalog Footer (codec-compressed CBOR; zstd if smaller else store)|
|   - format_version: u16, creator: String, created_unix_s: u64,   |
|     default_codec: String, prev_footer_offset: Option<u64>       |
|   - dicts[]: { dict_id, codec_id, offset, len, crc32 }           |
|   - blocks[]: { block_id, offset, comp_len, raw_len, codec_id,   |
|                 codec_opts, dict_id, crc32 }                     |
|   - entries[]: { path, raw_size, sha256 ([u8; 32]), mtime_unix_s,|
|                  unix_mode (masked & 0o0777), line_count, kind,  |
|                  roundtrip_mode, dedup_of, chunks[] }            |
|   - Each chunk: { raw_offset, raw_len, line_start, line_count,   |
|                   transform, transform_meta, streams[],          |
|                   seek_table: Option<...>, zone_maps: Option<..>}|
+------------------------------------------------------------------+
| Fixed Trailer (32 B, always at EOF, little-endian)               |
|   [0..8]   footer_offset: u64                                    |
|   [8..16]  footer_comp_len: u64                                  |
|   [16..20] footer_raw_len: u32                                   |
|   [20..24] footer_crc32: u32   (IEEE CRC32 of compressed footer) |
|   [24]     footer_codec_tag: u8 (0=store,1=zstd,2=lz4,3=xz)      |
|   [25..28] reserved: [u8; 3]   (zero-filled)                     |
|   [28..32] magic_end: "1SFT" (4B)                                |
+------------------------------------------------------------------+
```

### Container Design Highlights
- **Single-file & bundle symmetry:** A 1-to-1 file (`foo.csv.tfs`) is simply a `.tfs` archive with `entries.len() == 1`. CLI commands automatically target the sole entry when no `:member` is given.
- **Small-file clustering & deduplication (DwarFS-inspired):** Exact duplicate files share a single chunk list via `sha256` dedup. Small non-identical files (`<= 64 KB`, plus coalesced medium `raw` files up to `solid_block_size / 2`) are clustered by `(detected_kind, ext)` into bounded solid blocks (default `2 MB`) so `zstd`/`lz4`/`xz` see rich cross-file context while single-file reads still decompress at most one bounded block.
- **Integrity & safety:** All dictionaries, data blocks, and the compressed footer are protected by IEEE CRC32 (`crc32fast`), and strict entries carry full 32-byte SHA-256 digests verified by `tfs verify` and `tfs unpack`. Unpacking strips special Unix permission bits (`& 0o0777`), rejects path traversal and symlinks (`O_NOFOLLOW`), and refuses to overwrite existing files unless `--force` is passed.
- **TODO — Seekable / Random-Access Intra-Chunk Frames:** Every `Chunk` already reserves a codec-agnostic `seek_table: Option<Vec<FrameSpan>>` and `zone_maps: Option<Vec<ColumnZoneMap>>` in CBOR metadata. Even in v1, splitting large files into logical chunks gives coarse chunk-level skipping for `head`, `tail`, and `slice`.
- **TODO — Streaming Append:** Because the Catalog Footer lives at EOF, v2 can append new blocks starting at `footer_offset` and atomically write an updated Catalog + Trailer at the new EOF (with an optional `prev_footer_offset` chain).

---

## 5. Content Sniffer & Reversible Transforms

Content sniffing inspects the first 64 KB without relying solely on file extensions (e.g., JSONL stored in `.log` is detected as `Jsonl`; CSVs with leading `#` comment lines like `Stocks.csv` are handled gracefully).

| Detected Kind | Strict Byte-Exact Transform (Default) | Opt-In `--mode semantic` | Direct Query / Search Win |
|---|---|---|---|
| **Tabular (CSV/TSV)** | Exact raw field byte slices (quotes preserved verbatim) + optional preamble/comment lines + row-ending/ragged side-channel. Transposed into **column streams**. Sample-based per-column encoder picks: `Const`, `Rle`, `IntDelta`, `IntRaw`, `FixedDecDelta`, `Dict`, `FrontCode`, or split `Raw`. | Normalizes CRLF→LF and canonical numeric formatting while preserving fixed-decimal column scales. | **Column pruning:** `query --select a,b` decodes only columns `a` and `b`. Dictionary columns enable fast predicate skipping. |
| **JSONL / NDJSON** | Parses ordered keys + raw JSON value byte slices + separator style (`:` vs `: `). Unique ordered key-tuples map to `schema_id`. Shredded into `schema_id` stream + per-key value streams (with sample-based `Dict`/`Delta` where bijective). Any malformed/quirky line drops into a verbatim `fallback_lines` lane. | Sorted-key compact JSON; recursive shredding of common nested fields (depth ≤ 2) into typed columns. | **Field projection:** Querying metadata/tool calls in agent transcripts skips decompressing giant `content`/`thinking` streams. |
| **Logs (Semi-Structured)** | CLP-inspired single-pass **online template tokenizer**: splits lines into static literal spans (`logtype` dictionary), repetitive `dict_var` slots, and high-entropy/numeric `raw_var` slots (delta+varint on monotonic counters/timestamps). Exact literals guarantee byte-exact reconstruction. | Optional timestamp normalization to epoch nanoseconds. | **Dictionary-pruned `grep`:** Skip chunks whose logtype + var dictionaries cannot match literal query tokens. |
| **Prefix-Heavy Text** | Triggered when adjacent lines share >25% average prefix (wordlists, file paths, symbol dumps, coordinate lists). **Line front-coding:** `(lcp_len: varint, suffix_bytes)`. | Same. | Fast streaming line scan. |
| **Config & Small Text (TOML/JSON/YAML/MD/TXT)** | Single file: raw codec. Bundle: **clustered bounded solid blocks** (grouped by format/key similarity) + optional trained dictionary when codec supports it. | Canonical minified JSON / canonical TOML. | Instant `ls`/`find`, parallel `grep`. |
| **Binary / High-Entropy** | Detected via NUL bytes / invalid UTF-8 → `Raw` passthrough (auto-falls back to `store` if incompressible). | Same. | Safe lossless preservation in directory trees. |

**Adaptive Guardrail:** Before committing a transformed chunk, verify compressed size against raw compression on the same codec. If the transform doesn't improve size by ≥2% (unless `--prefer-queryable` is set to preserve column/field pruning), fall back to `Raw`.

---

## 6. CLI & Python API

### 6.1 CLI (`tfs`)
Addressing: `file.csv.tfs` (single-file archive), `bundle.tfs:sub/path.csv` (specific member), `bundle.tfs` (all members, filterable with repeatable `-g, --glob <PATTERN>`).

- **Archive lifecycle:**
  - `tfs pack <path... | -> [-o <out.tfs>] [--name NAME] [--per-file] [--codec zstd|lz4|xz|store] [--level N] [--mode strict|semantic] [--transform auto|raw|tabular|jsonl|log_template|front_code] [--prefer-queryable] [--block-size-kib N] [--chunk-size-kib N] [--no-dict] [--verify]`
    *(Single filesystem input defaults `-o` to `<input>.tfs`; `-` packs stdin into `--name` defaulting to `stdin`; multi-directory basename collisions are automatically disambiguated by shortest distinct parent suffix.)*
  - `tfs unpack <archive.tfs | archive.tfs:member> [-g GLOB...] [-o <dest>] [--no-verify] [-f|--force]`
    *(Refuses to overwrite existing files unless `-f/--force` is passed; unpacking `archive.tfs:member -o path/to/file` writes that member directly to the chosen file path.)*
  - `tfs verify <archive.tfs...>` *(supports multiple archives; checks every archive and exits non-zero if any fail)*
  - `tfs info <archive.tfs...>` *(supports multiple archives)*
  - `tfs codecs`
- **Shell primitives (v1):**
  - `tfs ls <archive.tfs> [-l] [-g GLOB...] [--kind KIND] [--min-size N] [--max-size N] [--min-lines N] [--max-lines N]` *(visible alias: `find`)*
  - `tfs cat <target>` *(streaming stdout with clean `BrokenPipe` exit `0`)*
  - `tfs head <target> [-n 20] [-N]` / `tfs tail <target> [-n 20] [-N]`
  - `tfs slice <target> -L|--lines START:END [-N]` *(1-indexed inclusive)*
  - `tfs grep <pattern> <target> [-F] [-i] [-v] [-c] [-C N] [-B N] [-A N] [-l] [-g GLOB...] [-m N]` *(standard `grep`/`rg` exit codes: `0` = match, `1` = no match, `2` = error)*
  - `tfs wc <target> [-g GLOB...] [--fast]`
- **Structured queries (v1 — CSV/TSV & JSONL):**
  - `tfs schema <target>`
  - `tfs query <target> [-s|--select COL...] [-w|--where "expr"] [-n|--limit N] [-c|--count] [-f|--format table|csv|jsonl] [--stats]`
    - `--select` accepts comma-separated lists, repeatable `-s`, and escaped literal commas (`\,`).
    - Filter grammar: `==`, `!=`, `<`, `<=`, `>`, `>=`, `~` (regex), `contains`, `startswith`, `endswith`, `and`, `or`, `not`, parentheses, backtick-quoted identifiers, dotted JSONL paths, scientific notation, and `null`/`true`/`false`/numeric/quoted literals.
- **Agent-friendly global flags:** `--json` emits a uniform top-level JSON object across all supported commands; `--max-bytes N` enforces a UTF-8-safe / valid-JSON byte cap on stdout.

### 6.2 Python Bindings (`import tfs` via `PyO3` + `maturin`)
```python
import tfs

# Optional custom codec registration (also supports tfs.unregister_codec)
tfs.register_codec("custom:mycodec", compress=compress_fn, decompress=decompress_fn)

tfs.pack(["./logs", "./data.csv"], "out.tfs", codec="zstd", mode="strict", verify=True)
tfs.verify("out.tfs")

with tfs.open("out.tfs") as arc:
    info = arc.info()
    entries = arc.list(glob="**/*.csv")
    lines = arc.slice("logs/app.log", 100, 150)  # single-entry archives also allow arc.slice(100, 150)
    hits = arc.grep(r"ERROR|WARN", glob="**/*.log", max_matches=50)
    rows = arc.query("data.csv", select=["date", "latency_ms"], where="latency_ms > 500")
    cols = arc.read_columns("data.csv", columns=["date", "latency_ms"])  # ordered dict[str, list]
```

---

## 7. Workspace Layout (`gemini/`)

```text
gemini/
├── Cargo.toml                 # Workspace root
├── pyproject.toml             # Maturin config for tfs-py
├── docs/
│   ├── ARCHITECTURE.md        # This specification
│   ├── RESEARCH.md            # Prior-art notes & design tradeoffs
│   ├── STATUS.md              # Project status & benchmark ledger
│   └── AUDIT_ISSUES.md        # Adversarial security/bug/UX audit tracker
├── crates/
│   ├── tfs-core/              # Pure Rust core library
│   │   └── src/
│   │       ├── codec/         # ByteCodec trait, CodecRegistry, store/zstd/lz4/xz adapters
│   │       ├── container/     # Header, Trailer, CBOR Catalog, Block store, Dedup, Clustering
│   │       ├── sniff/         # Content sniffer & adaptive transform planner
│   │       ├── transform/     # Raw, Tabular, Jsonl, LogTemplate, FrontCode
│   │       ├── ops/           # ls/find, cat, head, tail, slice, grep, wc, unpack, verify
│   │       └── query/         # Column pruning, filter AST/eval, CSV/JSONL projection
│   ├── tfs-cli/               # CLI binary (`tfs`)
│   └── tfs-py/                # PyO3 Python bindings (`tfs`)
├── python/
│   ├── build_ext.sh           # Builds & stages python/tfs.abi3.so
│   ├── tests/                 # Automated Python & audit regression test suites
│   └── examples/              # Analytics demo scripts
└── bench/
    ├── collect_local.py       # Copies non-sensitive local real-world samples into bench/datasets/real/
    ├── synthesize.py          # Generates diverse synthetic datasets into bench/datasets/synth/
    ├── bench_m3.py            # Tier A compression & throughput benchmark
    ├── bench_m4.py            # Tier A schema, query & dictionary-pruned grep benchmark
    └── bench_m6_tier_b.py     # Tier B real-world large-scale benchmark
```

---

## 8. Two-Tier Diverse Benchmark Suite (Anti-Overfitting)

### Tier A: General-Purpose Suite (`bench/datasets/`, ~80–120 MB)
- **Real Local Samples (`bench/datasets/real/`, non-sensitive system & open-source files outside `~/Project` & `~/SCC`):**
  - Real messy CSVs: IEEE OUI registry (`oui.csv`, `iab.csv`, `mam.csv`, `oui36.csv` — CRLF + quoted commas, ~4.2 MB), Matplotlib `Stocks.csv` (comment preamble + sparse floats).
  - Real system logs: `/var/log/dpkg.log`, `dpkg.log.1`, `/var/log/Xorg.0.log`, `/var/log/apt/history.log`.
  - Real structured JSONs: VS Code `telemetry-core.json` (1.1 MB), `iso-codes` JSON suite (1.5 MB), NVIDIA `supported-gpus.json` (370 KB).
  - Real nested small-file trees: VS Code extension manifests/grammars (`package.json`, `.json`, `.md`) + open-source `Cargo.toml` files from `~/.cargo/registry/src/`.
  - Real sorted wordlist: `/usr/share/dict/american-english` (962 KB, front-coding benchmark).
- **Synthetic Classic Suite (`bench/datasets/synth/`):**
  - Nginx combined access logs + multi-level structured app logs with stack traces.
  - Wide mixed-type SaaS analytics CSV + financial OHLCV time-series CSV + strict-mode torture CSV (CRLF, leading zeros `"02138"`, `"-0.00"`, ragged rows, embedded newlines).
  - OpenTelemetry API event JSONL + synthetic multi-turn AI agent transcript JSONL (long markdown/code blocks, tool calls, repeated system prompt prefixes, Unicode).
  - 2,500-file nested `.toml`/`.yaml`/`.json`/`.md`/`.txt` config/project tree (~15% duplicate/template-derived files).
  - Natural-language prose (adaptive raw-fallback test) + incompressible random binary blob.

### Tier B: Real-World User Benchmark (Read-Only Sample)
- Representative read-only slices from `~/SCC/Project/ThirdYearProject` and `~/Project/rsi` (never modified or committed).

---

## 9. Roadmap & Milestones

1. **Milestone 1 — Workspace Scaffold, Tier A Suite & Baselines:** Cargo workspace + codec trait skeleton, `collect_local.py` + `synthesize.py`, baseline benchmark table (`zstd -3`, `zstd -19`, `tar+zstd`, `xz -6`).
2. **Milestone 2 — Unified Container, Pluggable Codecs & Shell Primitives:** `.tfs` v1 container, `store`/`zstd`/`lz4`/`xz` adapters + registry, exact dedup + small-file clustering + dict training, `pack`/`unpack`/`verify`/`info`, and `ls`/`find`/`cat`/`head`/`tail`/`slice`/`grep`/`wc`.
3. **Milestone 3 — Content Sniffer & Reversible Transforms:** Strict + `--mode semantic` `Tabular`, `Jsonl`, `LogTemplate`, `FrontCode` with sample-based encoder selection, adaptive guardrails, and 100% SHA-256 verification tests.
4. **Milestone 4 — Structured Query Engine (`schema` & `query`):** Column-pruned CSV/TSV and JSONL projection + filter AST evaluation + dictionary-pruned `grep`.
5. **Milestone 5 — Python Bindings (`tfs-py`):** `PyO3`/`maturin` module including custom Python codec registration and columnar handoff.
6. **Milestone 6 — Full Evaluation (Tier A + Tier B):** Head-to-head compression ratio, throughput, and query-latency benchmarks + tuning.
7. **Post-M6 Hardening & Streaming Resource Controls (Completed):**
   - Round 1 (`48/48`) and Round 2 (`20/20`) adversarial security, bug, and UX audits resolved with red-first automated regression tests (`87/87` Rust + Python tests passing).
   - Streaming bounded-RAM packing (`writer.rs`), atomic parallel streaming unpacking (`ops/mod.rs`), cross-codec CPU/RAM limits (`-j/--jobs`, `--mem-budget`), and `tfs help python` / `tfs help --json` agent & user UX redesign.
8. **Post-v1 TODOs:**
   - **TODO A:** Intra-chunk seekable frame table (`frame_seek_table`) & column `zone_maps` for sub-chunk random access and predicate pushdown across any codec.
   - **TODO B:** Multi-archive `grep` / `ls` & crash-safe **streaming append** via copy-on-write EOF catalog updates (`prev_footer_offset`).
   - **TODO C:** Zero-copy Arrow/DuckDB export helpers in `tfs-py` & fuzzy column suggestions on `E_QUERY`.
