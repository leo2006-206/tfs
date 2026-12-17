# Reversible Format-Aware Compression Preprocessing — Research Workspace

**Project Goal:** Discover and empirically validate novel, high-leverage **reversible format-aware preprocessing algorithms** upstream of general-purpose/pluggable byte codecs (`zstd`, `lz4`, `xz`, `store`, custom `ByteCodec`), improving compression ratio, speed, and/or zero-extraction queryability with strict byte-exact round-trip fidelity by default.

**Operating Model:**
- **Director & Judge:** Flagship reasoning model (currently Gemini 4 Neon) acts as research director—formulating hypotheses, coordinating cheap worker models, judging evidence, and updating the roadmap.
- **Worker / Searcher / Reader Tier:** Cheap fast model (Gemini 4 Hydrogen / `flash`) handles web search, literature reading, source logging, and bounded experiments.
- **Epistemic Standard:** Every finding must be traceable to persisted sources or reproducible local benchmarks. **Negative results and falsified hypotheses are first-class findings** and must be logged transparently alongside wins.
- **Workspace Boundary:** Confined strictly to `/home/leowong/Project/text-files-saver/gemini/`. Do not touch sibling `../claude/`.

## Directory Layout

- `protocol/researcher_guide.md` — Adapted deep-research protocol (derived from Claude Code's `deep-research` skill, modified for Antigravity tools, Hydrogen worker delegation, and mandatory source ledgers).
- `sota_study/sources/` — Raw per-track reading notes, verified findings, gaps, and source ledgers written by Hydrogen researchers.
- `sota_study/SOTA_REPORT.md` — Full internal technical synthesis written for the Director and future autonomous research-agent loop.
- `memory/DISCUSSIONS.md` — Timestamped Director–User discussion & strategic decision log.
- `memory/EVENTS.jsonl` — Append-only timeline of all SOTA/diagnostic/experiment events.
- `memory/FINDINGS.md` — Curated hot memory (confirmed wins, dead ends, calibrated surprises).
- `memory/PARETO_BOARD.md` — Live MAP-Elites multi-codec niche scoreboard (`Dev` + locked `Held-Out`).
- `hypotheses/backlog.md` — Structured map of research directions and falsifiable hypotheses (covering format detection, transforms, and newly identified orthogonal directions).
- `experiments/` — Multi-codec harness (`harness/`) and pre-registered experiments (`exp_NNN_<slug>/`).
