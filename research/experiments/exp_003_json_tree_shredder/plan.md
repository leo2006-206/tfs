# exp_003 — Unified Shape-Collapsed & Map-Key Wildcard Reversible JSON Tree Shredder

- **exp_id:** `exp_003_json_tree_shredder`
- **direction:** `D3` (Semi-Structured Shredding) + `D1` (Format/Structure Routing)
- **hypothesis_id:** `H9` (Two-Regime Pretty/Minified JSON Shredder — unified into a single Shape-Collapsed + Suffix-Key Tree Shredder)
- **mode:** `Pivot` (orthogonal direction per Max-2-Exploit Quota after `exp_002` `D4+D2` Exploit)
- **split:** `dev` first (all ablations + debugging); `held_out` (`nvidia_gpus_json`, `iso_3166_2_json`) ONLY after Dev passes Kill Criteria and Stage-1 fuzzing
- **date:** `2026-12-17`

## Problem Statement
On the multi-codec Pareto board (`PARETO_BOARD.md`), the `json_pretty` niche is currently **100% raw fallback** in `tfs-auto` v1 (`store=1.00x`, `lz4=6.02x`, `zstd-3=9.42x`, `xz-6=12.29x` on Dev) because `tfs`'s JSONL shredder requires line-delimited JSON objects. Moreover, `exp_001` revealed that naive full-path JSON shredding fails catastrophically on real-world dynamic-key map documents like `vscode_telemetry_core.json` (which is **minified**, has `0%` indentation whitespace, and expands to **23,929 unique full paths**, causing a **-712.2%** size explosion when shredded per path).

Dev-only structural profiling of the two Dev JSON regimes exposed a striking unifying insight:
1. **`iso_639-3.json` (874.8 KB, 40% indentation whitespace, uniform array of 7,910 objects):** Only **8 unique object shapes** and **8 scalar keys** account for 100% of the document; `alpha_3` (7,910 rows) is sorted and 3-char fixed width.
2. **`vscode_telemetry_core.json` (1.086 MB, 0% indentation whitespace, deeply nested dynamic-key map):** Despite 23,929 full paths, **only 10 Object Shapes cover 5,320 / 5,825 (91.3%) of all objects**, and **only 8 scalar leaf keys** (`endPoint`, `classification`, `purpose`, `comment`, `isMeasurement`, `owner`, `endpoint`, `${prefix}`) cover **100% of all 23,930 scalar leaves**! All path explosion comes purely from dynamic map keys at depths 1 (594 sorted event names) and 2 (6,415 property names across 2,892 unique keys).

## Hypothesis
A single general-purpose, strictly byte-exact **Unified Shape-Collapsed & Map-Key Wildcard JSON Tree Shredder (`JSHD`)** implemented in native Rust (`-O` `cdylib`)—combining:
1. **Predictive Formatting Separation (`FormatStyle` + split delta/dict exception streams):** Predicts either `Minified` or `Pretty(eol, indent_unit, colon_ws)` across every RFC 8259 inter-token whitespace slot and records only mismatches, eliminating formatting bytes with zero loss of whitespace, CRLF, or trailing newlines.
2. **Verbatim Token Arena (Zero Unescaping):** Stores exact raw string interiors (preserving `\"`, `\/`, `\uXXXX`) and exact raw numeric slices, guaranteeing strict byte-exactness and high throughput.
3. **Unified Object-Shape + Dynamic-Key Grammar:** Registers frequent ordered `(key, child_type_tag)` object shapes (count ≥ 4, baking `null`/`true`/`false` directly into the shape tag for 0 value bytes) as compact 1-byte opcodes; encodes non-shape map objects via `OP_DYN_OBJ` whose keys flow into per-depth `dyn_keys[depth]` columns (compacted with LCP-gated `FrontCode` or `RawDelim`).
4. **Suffix-Key Columnar Value Routing + Homogeneous Array Shorthand:** Routes scalar leaves by `(parent_key, in_array, scalar_kind)` into homogeneous typed columns (`Const`, `RLE`, `IntDelta`, `FixedDecDelta`, low-cardinality `Dict` (`uniq <= 255 && uniq*4 <= rows`), LCP-gated `FrontCode` with constant-length optimization, refined `HexBinary`, and length-variance-gated `RawDelim`), plus `OP_ARR_STR` / `OP_ARR_NUM` shorthands for scalar arrays.

will achieve large strict byte-exact compression wins across **all four codecs (`store`, `lz4`, `zstd-3`, `xz-6`)** on **both** uniform pretty-printed arrays (`iso_639_3_json`) and minified nested dynamic-key maps (`vscode_telemetry_json`) at **≥80 MB/s** Rust encode speed, while cleanly rejecting non-JSON inputs (`0.0%` regression).

We evaluate a 4-stage ablation ladder to isolate each mechanism's causal contribution:
- `v0_fmt_only`: Reversible formatting prediction/stripping only (emits minified JSON).
- `v1_shape_col`: Formatting + Unified Shape/Map-Wildcard Tree Shredding + numeric/RLE/RawDelim columns (no `Dict`, no `FrontCode`, no `HexBinary`).
- `v2_shape_dict`: `v1` + low-cardinality `Dict` (`uniq <= 255 && uniq*4 <= rows`).
- `v3_full`: `v2` + LCP-gated `FrontCode` (split `[lcp][suffix]` + constant-length mode) + `exp_002`-refined `HexBinary` (gated after `FrontCode`, even-length) + typed array opcodes.

## Why / Reasoning
- **Why unifying Object Shapes + Suffix-Key Routing beats both raw LZ77 and naive path shredding:**
  - In **uniform pretty JSON** (`iso_639-3.json`), stripping 345 KB of indentation alone (`v0`) only saves ~10.4% under `zstd-3` because LZ77 already collapses repeated spaces well. The major residual gain (~30% additional!) comes from collapsing repeated object keys/syntax into 1-byte `shape_id` opcodes, isolating low-cardinality enums (`scope`, `type`) into `Dict`, front-coding sorted `alpha_3` (`17.1 KB → 4.4 KB`), and making `name` + `inverted_name` contiguous for LZ77 match finding.
  - In **minified dynamic-key maps** (`vscode_telemetry_core.json`), raw JSON interleaves repetitive schema boilerplate (`"classification":"SystemMetaData","endPoint":"none","purpose":"FeatureInsight"`) between every metric key and every English `comment` sentence. Even though `zstd-3` compresses each boilerplate span to a few back-reference tokens, those interleaved bytes dilute LZ77 match context across comments and keys, and `lz4`'s 64 KB window / `store` pay full repetition costs. Collapsing the 5,320 leaf schema objects to 1-byte `shape_id`s, routing all 4,740 `comment` strings into one contiguous `RawDelim` prose stream, isolating enums (`endPoint`, `classification`, `purpose`, `owner`) into `Dict`, and front-coding sorted map keys (`events.*`, `events.*.*`) eliminates structural noise without exploding path count.
- **Why low-cardinality `Dict` is capped (`uniq <= 255 && uniq*4 <= rows`):** Dev profiling showed that high-cardinality 2-byte `Dict` on `dyn_keys[d=2]` (`2,886 uniq / 5,863 rows`) *lost* `-3.8 KB` vs `FrontCode` under `zstd-3` because arbitrary 2-byte index entropy (`7.3 KB`) outweighed dictionary deduplication (`4.1 KB`). Capping `Dict` to 1-byte dense enums and using LCP-gated `FrontCode` for sorted high-cardinality keys avoids this trap.
- **Predicted codec asymmetry & failure risks:**
  - `store` and `lz4` should show massive gains on both files because syntax elimination, `Dict`, and `FrontCode` directly slash raw stream bytes and keep matches within `lz4`'s 64 KB window.
  - On `xz-6`, LZMA's large sliding dictionary and range coder already model minified JSON syntax very efficiently, so `vscode_telemetry_json` gains under `xz-6` could be smaller (~7%–13%) than under `zstd-3`/`lz4`, though `xz` encode speed should roughly double due to ~2.5×–5× smaller transformed input.
  - **Risk on unseen JSON (Held-Out):** Deeply irregular/heterogeneous JSON with many unique formatting styles (inline arrays mixed with pretty objects), mixed-type arrays, or rare keys could increase formatting-exception or opcode overhead; split `(delta_slot, ws_id)` exception coding and a raw fallback guard (`transformed_len` / small-doc bypass) mitigate worst-case regressions.

## Quantitative Expectations
*(Pre-registered BEFORE writing or running prototype code — evaluated on Dev split against `exp_001` `tfs-auto` baseline):*
1. **`iso_639_3_json` (874,782 B; baseline `store=1.00x`, `lz4=5.98x`, `zstd-3=9.01x`, `xz-6=12.57x`):**
   - `v0_fmt_only`: `zstd-3` ~`10.0x` (`-10%`), `store` ~`1.65x`.
   - `v3_full`: `store` **≥4.0x**, `lz4` **≥10.5x** (`-43%+`), `zstd-3` **≥14.0x** (`-35% to -42%`, ~`56–62 KB`), `xz-6` **≥16.0x** (`-21%+`, **≥2.0× faster** `xz` pack).
2. **`vscode_telemetry_json` (1,086,339 B; baseline `store=1.00x`, `lz4=6.05x`, `zstd-3=9.78x`, `xz-6=12.08x`):**
   - `v0_fmt_only`: `0.0%` change across all codecs (confirms minified baseline).
   - `v3_full`: `store` **≥2.2x**, `lz4` **≥8.0x** (`-24%+`), `zstd-3` **≥10.8x** (`-10% to -15%`, ~`95–100 KB`), `xz-6` **≥13.0x** (`-7% to -13%`, **≥1.5× faster** `xz` pack).
3. **Aggregate `json_pretty` Dev (`v3_full` vs `tfs-auto`):**
   - `store`: `1.00x → ≥2.8x`; `lz4`: `6.02x → ≥9.0x`; `zstd-3`: `9.42x → ≥12.0x`; `xz-6`: `12.29x → ≥14.2x`.
4. **Throughput & Guardrail Safety:**
   - Single-core native Rust encode **≥80 MB/s**, decode **≥100 MB/s** on Dev JSON files.
   - `0.0%` compression regression (`≤16 B` envelope tag overhead) and **≥500 MB/s** pass-through on `prose_docs_txt`, `random_blob_bin`, `saas_analytics_csv`, and `otel_events_jsonl`.

## Kill Criteria
- **Stage-1 Hard Gate:** Any failure on the 12-case adversarial fuzz suite, dedicated JSON edge-case fuzz suite (duplicate keys, `\uXXXX`, `-0.0`, `1e+05`, empty `{}`/`[]`, mixed CRLF/tabs/inline arrays, depth > 256), or any SHA-256 mismatch is an immediate block until fixed.
- **Regime A (`iso_639_3_json`):** **FALSIFIED** if `v3_full` improves `zstd-3` size by **<20%** over `tfs-auto`.
- **Regime B (`vscode_telemetry_json`):** **FALSIFIED** for Map-Key Wildcard Shredding if `v3_full` improves `zstd-3` size by **<5%** over `tfs-auto` (if so, document exact residual byte breakdown and pivot to restricting JSON shredding to high-whitespace/array documents).
- **Throughput Gate:** **BLOCKED** if single-core Rust encode speed drops below **50 MB/s** on Dev JSON files.
- **Held-Out Gate:** Run `--split held_out` (`nvidia_gpus_json`, `iso_3166_2_json`) **ONLY** after Dev meets all Kill Criteria and passes Stage-1 fuzzing.
