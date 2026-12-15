# Prior-Art Research & Design Takeaways

Brief literature and systems survey conducted before finalizing `tfs` v1 architecture.

## 1. YScope CLP (Compressed Log Processor)
- **Key ideas:**
  - Separates unstructured log lines into **Logtype templates** (static text), **Dictionary variables** (repetitive strings: IPs, container IDs, levels, hostnames), and **Non-dictionary variables** (high-entropy/continuous numbers, timestamps, floats).
  - Never stuffs high-entropy numbers into string dictionaries—encodes them directly in typed/delta columnar streams.
  - **Search without full decompression:** Evaluates literal query substrings against the Logtype dictionary and Variable dictionary first; chunks with zero matching template/variable IDs skip decompressing message streams entirely.
- **Adopted in `tfs`:**
  - `LogTemplate` transform separates template dictionary, dictionary-encoded variable slots, and delta/varint numeric/timestamp slots.
  - `grep` uses dictionary-pruned skipping on templated logs and dictionary-encoded CSV/JSONL columns.

## 2. BtrBlocks & Vortex (Modern Columnar Encodings)
- **Key ideas:**
  - Decouples **logical schema** from **physical per-chunk encoding** (chunk 0 can be dictionary-encoded while chunk 1 adapts to raw or delta).
  - Uses **sample-based greedy encoding selection** per column rather than rigid hard-coded rules, preventing overfitting to a single dataset's shape.
  - Lightweight encodings (RLE, Dictionary, Delta/Frame-of-Reference, Bit-packing, Front-Coding) both shrink data *and* accelerate decompression/queries.
- **Adopted in `tfs`:**
  - Sample-based per-column encoder selection (`Const/RLE`, `Dict`, `Delta+ZigZag+Varint`, `FrontCode`, `Raw`) on every chunk.
  - Adaptive guardrail: if a transform doesn't beat raw compression on the configured codec (unless `--prefer-queryable` is set), automatically fall back to `Raw`.

## 3. Zarr v3 & Blosc2 (Pluggable Codec Pipeline)
- **Key ideas:**
  - Strictly separates structural transforms (`Array -> Array` / `Array -> Bytes`) from **Bytes-to-Bytes (`B -> B`) compressors**.
  - Codecs are identified by canonical string names + opaque configuration metadata stored per chunk, allowing drop-in registration of alternative or custom compressors.
- **Adopted in `tfs`:**
  - `ByteCodec` trait + `CodecRegistry` (built-ins: `store`, `zstd` default, `lz4`, `xz`; extensible in Rust and Python).
  - Optional dictionary capability (`supports_dict()`) cleanly degrades to standard compression for codecs without dictionary support.

## 4. DwarFS & Zstd Seekable Format (Small Files & Random Access)
- **Key ideas:**
  - **DwarFS** solves the "200k tiny files" problem via content-addressed deduplication + similarity-clustered compression blocks + compact decoupled metadata (avoiding both per-file context starvation and monolithic solid-tar amplification).
  - **Zstd Seekable Format** splits streams into independent bounded frames with an EOF seek table mapping uncompressed offsets to compressed frame offsets.
- **Adopted in `tfs`:**
  - Exact file SHA-256 deduplication + bounded similarity-clustered blocks (1–4 MB) + optional per-cluster trained dictionary.
  - EOF compressed CBOR catalog + fixed 32-byte trailer (enables `O(1)` open and future streaming append).
  - Codec-agnostic reserved `frame_seek_table` and `zone_maps` slots in chunk metadata (Roadmap TODO for intra-chunk seeking and predicate pushdown).

## 5. Known Pitfalls to Avoid
- **Trusting file extensions:** Real projects store JSONL inside `.log`, CSVs with leading `#` comment lines (`Stocks.csv`), and CRLF + quoted commas (`oui.csv`). Always sniff content and test round-trip byte-exactness.
- **Over-fragmenting small files:** Compressing 200k 50 KB files independently wastes ratio and inodes; conversely, one giant solid stream ruins `cat`/`grep` latency. Bounded 1–4 MB clustered blocks hit the sweet spot.
- **Silent lossiness:** Float parsing (`1.00` → `1.0`) or JSON key reordering breaks SHA-256 verification. Strict byte-exactness must be the default, with `--semantic` opt-in and explicitly stamped in archive metadata.
