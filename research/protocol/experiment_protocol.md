# Experiment & Anti-Tunnel-Vision Governance Protocol

This protocol governs all experimental iterations in `gemini/research/`—both collaborative human-director runs and future autonomous research-agent loops.

---

## 1. Mandatory 4-Phase Experiment Lifecycle

Every experiment receives a sequential ID `exp_NNN_<slug>` under `gemini/research/experiments/` and must pass four gates in strict order:

### Phase A — Pre-Registration (`plan.md`, written BEFORE running code)
The evaluation harness (`experiments/harness/runner.py`) **mechanically refuses to execute** unless `experiments/exp_NNN_<slug>/plan.md` exists and contains:
1. **Metadata:** `exp_id`, `direction` (`D1`–`D8`), `hypothesis_id`, `mode` (`Diagnostic | Exploit | Pivot | Wildcard`), `split` (`dev` during iteration; `held_out` only at final confirmation).
2. **`## Problem Statement`:** What specific compressed-byte bottleneck or latency tax is targeted, grounded in prior diagnostics or SOTA evidence.
3. **`## Hypothesis`:** Crisp, falsifiable technical claim.
4. **`## Why / Reasoning`:** Explicit mechanistic explanation of *why* this approach should beat the baseline (and under which codecs/data regimes it could fail)—never run a guess without stating the causal mechanism first.
5. **`## Quantitative Expectations`:** Predicted ratio/throughput deltas across `store`, `lz4`, `zstd-3`, and `xz-6` *before* seeing results (enables measuring **prediction error**).
6. **`## Kill Criteria`:** Pre-committed numeric threshold for declaring `FALSIFIED` and stopping (sunk-cost immunity).

### Phase B — Execution & Automatic Provenance (`runs.jsonl` + `[Mid-Run]` Checkpoints)
- Every harness invocation automatically appends an immutable JSON line to `exp_NNN_<slug>/runs.jsonl` (timestamp, git HEAD, code hash, config, byte-exactness status, per-dataset metrics). **Never edit or delete entries from `runs.jsonl`.**
- Whenever an intermediate run reveals a bug, surprise, regression, or pivot decision, append a brief timestamped `## [Mid-Run Checkpoint]` entry to `exp_NNN_<slug>/notebook.md` *before* changing code—never wait until the end to reconstruct thinking retroactively.

### Phase C — Post-Mortem & Evidence-Anchored 3-Branch Rule (`notebook.md`)
When closing an experiment (win, partial win, or falsified), append `## [Post-Mortem]` to `notebook.md` structured strictly as **Hypothesis → Why / Reasoning → Results → Conclusion**:
1. **Verdict & Hypothesis Recap:** `CONFIRMED` | `PARTIAL` | `FALSIFIED` | `DIAGNOSTIC_COMPLETE`.
2. **Prediction vs. Reality (Results & Surprise Delta):** Explicitly compare pre-registered expectations against measured numbers across codecs (`store`, `lz4`, `zstd-3`, `xz-6`).
3. **Why / Reasoning (Causal Analysis):** Why did bytes shrink, stall, or expand? Include exact metadata/sidecar overhead and codec-specific interactions (why `lz4` vs `zstd-3` vs `xz-6` behaved differently).
4. **Conclusion & Promotion Decision:** What is now known as fact, whether this earns promotion toward `tfs-core` or is closed/pivoted.
5. **Mandatory 3-Branch Follow-Ups** (anchored to the actual residual bytes / failure observed—no vague brainstorming):
   - **Branch 1 — `[Exploit]`:** One narrow refinement if real signal was observed (or `"None — killed by stop rule"` if falsified).
   - **Branch 2 — `[Pivot]`:** One alternative algorithmic mechanism attacking the *same* bottleneck differently.
   - **Branch 3 — `[Wildcard]`:** One orthogonal angle attacking a *different* layer of the stack or challenging a core assumption (must state why SOTA/prior runs have not ruled it out).

### Phase D — Two-Tier Memory Promotion
After every experiment closes (and whenever strategic direction is discussed with the user), update the compact **hot memory** files so future agents start fully informed without re-reading raw transcripts:
1. Append 1 compact JSON event to `memory/EVENTS.jsonl`.
2. Promote verified wins, **confirmed dead ends**, and high-value surprises (with `exp_id` citation) into `memory/FINDINGS.md`.
3. Update `memory/PARETO_BOARD.md` whenever any niche × codec Pareto frontier moves.
4. Update `memory/DISCUSSIONS.md` whenever user–Director alignment, new user hypotheses, or governance changes occur.
5. Add the strongest vetted `[Exploit]`, `[Pivot]`, and `[Wildcard]` candidates into `hypotheses/backlog.md`.

---

## 2. Anti-Tunnel-Vision Guardrails (Director Scheduling Rules)

1. **Max-2-Exploit Quota:** Never schedule more than **2 consecutive `[Exploit]` experiments** in the same direction (`D1`–`D8`) without running either an orthogonal `[Pivot]`/`[Wildcard]` experiment in another direction or a residual byte-budget diagnostic.
2. **MAP-Elites Niche Protection:** Maintain separate best-known Pareto entries per `(dataset_niche × codec)` in `PARETO_BOARD.md`. A gain on tabular CSV never masks stagnation on JSONL, logs, pretty JSON, or small-file swarms.
3. **Strict Dev vs. Held-Out Isolation:** Prototype, debug, and tune exclusively on `--split dev`. Run `--split held_out` only once a candidate passes Dev kill criteria and Stage-1 byte-exactness fuzzing. Never tune constants against held-out scores.
4. **Mandatory Stage-1 Byte-Exactness Gate:** Any reversible transform must pass 100% SHA-256 identity on all target files plus the adversarial fuzz suite (empty, 1-byte, NULs, invalid UTF-8, CRLF/LF mix, no trailing newline, leading zeros, huge lines, random binary) before its compression ratio counts.
5. **Zero-Bloat Total-Size Accounting:** All transform metadata, dictionaries, templates, sidecars, and permutation vectors MUST be included inside the measured compressed byte count.
