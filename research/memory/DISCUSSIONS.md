# Director–User Discussion & Decision Log

> Timestamped provenance of strategic discussions, user hypotheses, governance decisions, and scope adjustments between the User and Research Director, starting from the launch of the reversible format-aware preprocessing research project. Every future agent or autonomous loop should read this alongside `FINDINGS.md` and `PARETO_BOARD.md`.

---

## [2026-12-16T21:53Z – 22:15Z] Conceptual Alignment: Reversible Preprocessing Mechanics & Backend-Agnostic Trade-Offs
- **Topic:** Discussed what `tfs` does in its reversible preprocessing layer, standard literature terminology (reversible preprocessors/decorrelation filters, format/structure-aware compression, cascaded lightweight encodings, schema shredding, template extraction), ratio-vs-speed mechanics, and backend-agnostic effectiveness.
- **Key Takeaway Agreed:** Structural/mathematical transforms (syntax stripping, column transposition, arithmetic/prefix decorrelation) improve compression across *all* backends, whereas unaligned bit-packing before byte-oriented LZ77 (`lz4`/`zstd`) or over-fragmenting tiny streams before `xz` can backfire—making byte-friendly intermediate encodings plus black-box/sampled backend feedback essential.

## [2026-12-16T22:16Z – 22:25Z] Project Charter & Phase 1 SOTA Kickoff
- **User Direction & Operating Model:**
  - Launched research project to discover novel/better **reversible format-aware compression preprocessing** algorithms, ultimately building toward an **autonomous research-agent loop** (starting collaboratively first).
  - Designated the flagship reasoning model (Gemini 4 Neon) as **primary Research Director and Judge** with high autonomy inside `/home/leowong/Project/text-files-saver/gemini/` (strict boundary: never touch sibling `../claude/`).
  - User preference: concise executive summaries in chat; full technical reports persisted in `gemini/research/` for the Director and future agents.
  - Research ethos: **open-minded, novel, honest about failures** ("fail is ok, findings are good, no matter success or failure").
  - Worker tier: delegate searching/reading to cheap model tier (**Gemini 4 Hydrogen / `flash`**) and require every worker to persist raw reading notes and verified source ledgers on disk.
  - Adapted methodology from user's Claude Code `deep-research` skill.
- **User's Two Initial Guesses:** (1) Smarter format detection; (2) Better transformation algorithms—explicitly challenging the Director to uncover additional orthogonal directions.
- **Director Outcome (Phase 1 Completed `2026-12-16T22:45Z`):** 6 parallel Hydrogen researchers logged 220+ verified sources; Director synthesized [SOTA_REPORT.md](../sota_study/SOTA_REPORT.md) and expanded the search space from 2 to **8 orthogonal directions (`D1`–`D8`)** plus pruned dead ends (`LLMZip`/`FineZip`, `Squish`/`DeepSqueeze`, naive UTF-8 shuffle, unaligned bit-packing before LZ77, hot-path neural sniffing).

## [2026-12-16T22:55Z – 23:08Z] Research Memory & Anti-Tunnel-Vision Governance Design
- **User Suggestions (from prior `Project/rsi` polyomino research-agent loop experience):**
  1. **Incremental Research Memory & Pre-Registered Lab Notebook:** Write hypothesis, problem statement, and expectations *before* experiments, and record incremental thoughts/results/reflections *during* and *after* execution (countering agents' habit of only summarizing retroactively at the end).
  2. **Forced Exploration / Anti-Tunnel-Vision:** Force explicit generation of new directions/angles alongside small continuation tweaks to prevent linear plan fixation.
- **Director Critique & Adopted Design:**
  - Enforced pre-registration mechanically in `harness/runner.py` (`plan.md` gate) + automatic immutable `runs.jsonl` logging on every run (including failures).
  - Separated cold provenance (`exp_NNN/notebook.md`, `runs.jsonl`) from compact hot memory (`memory/FINDINGS.md`, `EVENTS.jsonl`, `PARETO_BOARD.md`).
  - Added **Evidence-Anchored 3-Branch Post-Mortem** (`[Exploit]`, `[Pivot]`, `[Wildcard]`), **Max-2-Exploit Quota**, **Dev vs. Held-Out Split**, **Stage-1 Adversarial Byte-Exactness Fuzzing**, and **Residual Byte-Budget X-Rays**.
- **User Approval (`2026-12-16T23:08Z`):** Approved full setup and execution of `exp_001` (Baseline Pareto Anchor + Dev Residual X-Ray).

## [2026-12-16T23:16Z – 23:29Z] `exp_001` Review, Discussion Provenance, Mandatory "Why" Standard & `exp_002` Launch
- **Diagnostic Highlights Reviewed:** `exp_001` established the 4-codec baseline across 27 datasets (`store`, `lz4`, `zstd-3`, `xz-6`), revealed **-59.2%/col Corra OHLC savings**, **45% ASCII hex `trace_id`/`span_id` in `otel_events.jsonl`**, and overturned the swarm-ordering hypothesis (`project_tree.tfs` data is already `9.11x`; `59.4%` / `107.8 KB` is EOF CBOR catalog footer!), while empirically killing naive length-pooled Denum, 4-lane log lexer, naive CSV tail-token split, and full-path JSON shredding on dynamic maps.
- **Two User Governance Additions Approved & Adopted:**
  1. **Persist Director–User Discussion Log (`memory/DISCUSSIONS.md`):** Maintain timestamped logs of all strategic human–Director discussions starting from the project kickoff prompt.
  2. **Mandatory `Why / Reasoning` Section Everywhere:** Enforce **Hypothesis → Why / Reasoning → Results → Conclusion** across `experiment_protocol.md`, `runner.py` pre-registration gate (`## Why / Reasoning`), experiment notebooks, and executive summaries.
- **Authorized Next Step:** Launch **`exp_002`** (`H2` Cross-Scale Corra Horizontal Diffs + `H10` Reversible Hex/UUID Binary Column Encoder) end-to-end under the updated protocol.

## [2026-12-16T23:56Z] Session Wrap-Up & Sequential Handoff Convention (`0001`, `0002`, ...)
- **Context Checkpoint:** Session reached ~80% context after completing `tfs` v1 housekeeping, Phase 1 SOTA (220+ sources), governance/memory/harness setup, `exp_001`, and `exp_002` (Dev + locked Held-Out).
- **User Convention Adopted:** Number session handoffs sequentially with zero-padded 4-digit labels (`0001`, `0002`, `0003`, ...) under `docs/handoffs/HANDOFF_NNNN.md`, keeping `docs/HANDOFF.md` synced to the latest handoff.
- **Handoffs Written:** Archived prior handoff as `docs/handoffs/HANDOFF_0001.md`, wrote `docs/handoffs/HANDOFF_0002.md`, and mirrored it to `docs/HANDOFF.md`. Next session starts cold from `HANDOFF_0002.md` + hot memory files (`DISCUSSIONS.md`, `FINDINGS.md`, `PARETO_BOARD.md`, `experiment_protocol.md`, `backlog.md`) and launches orthogonal `exp_003`.

## [2026-12-17T00:01Z – 00:30Z] Autonomous Director Session: Orthogonal Pivots `exp_003` (`H9` `JSHD`) & `exp_004` (`H1` Stratified Guardrail)
- **User Delegation:** Instructed Director to read `HANDOFF_0002.md` and autonomously decide and execute next steps.
- **Director Execution (Strictly Following Max-2-Exploit Quota & 4-Phase Protocol):**
  1. **`exp_003` (`H9`, `D3+D1`, `[Pivot]` — Unified Shape-Collapsed & Map-Key Wildcard JSON Tree Shredder `JSHD`):**
     - Unified both uniform pretty-printed arrays and minified dynamic-key maps into a single zero-unescaping RFC 8259 Rust `cdylib` (`FormatStyle` + frequent Object-Shape opcodes + per-depth `dyn_keys` + `(ctx_key, in_arr)` columnar routing + `OP_ARR_STR`/`OP_ARR_NUM` + `const_len` `FrontCode`).
     - Caught and fixed `FrontCode` misfiring on English prose at Mid-Run Checkpoint (`lcp_share >= 25% && avg_lcp > 1.25`).
     - Won unconditionally on Dev (`iso_639-3`: `15.09x` `-40.3%` z3; `vscode` minified: `11.15x` `-12.3%` z3, overturning `exp_001`'s `-712%` failure!) AND generalized even stronger on blind Held-Out (`nvidia_gpus` minified: **`33.80x` `-38.3%` z3, `9.21x` store, `22.67x` lz4, `41.32x` xz-6**; `iso_3166-2`: `11.25x` `-30.1%` z3) at `177–241 MB/s` Rust encode.
  2. **`exp_004` (`H1`, `D5`, `[Pivot]` — BtrBlocks Scale-Amortized Stratified Sampling Guardrail & Backend Proxy Ablation):**
     - Tested 5 strategies directly against production `tfs-core` read-only across 16 Dev files + 3 adversarial bimodal chunks + 8 blind Held-Out files × 4 codecs.
     - Caught two critical Run #1 failure modes at Mid-Run Checkpoint (unamortized $O(1)$ `meta_cbor` + micro-block framing inflation, and `LogTemplate` `tpl_counts >= 16` collapse under 2% samples) and confirmed `S4`'s `zstd-1` proxy exploded `store` `+96.9%` / `lz4` `+19.0%`.
     - Fixed with `S3c_amort_4pct_band` (solid sample + $f$-amortized `meta_cbor` + 4% `Log`/`Jsonl` stratified runs + `[0.92, 1.03]` band), achieving **`132/132` (`100.0%`) exact Oracle accuracy**, **`+0.00%B` loss**, **`4.47×` structured `xz-6` speedup (`9.98×` `tabular_num`, `6.11×` `logs`, `5.83×` `jsonl_events`)**, and **`1.28×–1.78×` `zstd-3` speedup** across Dev + Bimodal + Blind Held-Out!
- **Next Recommended Decision:** With **5 Held-Out-verified mechanisms ready across `D1`–`D5`**, either (a) run `exp_005` (`H12` Ryu-Bijective Nullable `f64` Floats OR `H11` Columnar Catalog Compression), OR (b) execute **Promotion Batch v2** integrating all 5 validated wins into `crates/tfs-core/` with red-first tests and full Tier A/B verification.
