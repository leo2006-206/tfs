# Reusable Adversarial Review Prompt (3-Part Audit)

Paste this prompt into a fresh session (optionally prefixed with `/boost`) to run a cold, zero-bias adversarial review of any CLI / library / binding project. Replace `<PROJECT_NAME>` and `<WORKSPACE_PATH>` as needed.

```markdown
Perform a thorough, adversarial review of `<PROJECT_NAME>` (`<WORKSPACE_PATH>`) focused on three areas. Report all findings prioritized by severity with exact repro steps and file/line references before making code edits.

### 1. User-Facing Bugs & Adversarial Edge-Case Testing (CLI & Language Bindings)
Actively challenge developer assumptions and try to break both the CLI and any language bindings (e.g., Python/FFI):
- Exercise malformed or hostile CLI invocations (invalid codec/backend names, extreme option/level values, bad flags, empty/missing/unreadable inputs, filenames with spaces/colons/unicode/symlinks, target/path parsing edge cases, truncated or bit-flipped files, output-capping / `--json` edge cases, piping/broken-pipe behavior).
- Exercise the language bindings with invalid arguments, raising/malformed user callbacks, closed handles, type mismatches, concurrency/GIL hazards, and edge-case data.
- Surface any panics, crashes, silent data corruption, misleading error messages, or broken invariants.

### 2. User Experience (UX) & Ergonomics Audit
Run every CLI subcommand across both common and unusual real-world scenarios and evaluate usability:
- Check whether commands behave intuitively and consistently (flags, exit codes, stdout/stderr formatting, help text, `--json` schemas, single-file vs multi-file targets).
- Identify hidden assumptions, confusing defaults, or misleading output/documentation (verify every README / docs example live).
- Flag obvious, high-value user operations that are missing or awkward, as well as any existing commands/flags that feel redundant, unclear, or difficult to use.

### 3. Source Code Inspection & Security Audit
Inspect all source code to find latent bugs and security vulnerabilities:
- Path traversal / Zip-Slip (`../`, absolute paths, symlink traversal during pack/unpack), overwrite safety, atomic writes, and permission/special-bit handling (setuid/setgid/sticky).
- Untrusted/malicious input parsing (decompression/amplification bombs, unbounded allocations from forged lengths, integer overflows, bounds checks, out-of-bounds slicing, infinite loops, stack-overflow recursion, panics on crafted headers/trailers/metadata, integrity-check bypasses).
- Memory safety / FFI soundness, concurrency/lock-poisoning hazards, algorithmic complexity DoS (e.g., O(N²)), and logic bugs in transforms, query parsing/evaluation, or search pruning (false negatives).
```
