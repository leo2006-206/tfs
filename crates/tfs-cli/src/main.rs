use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use tfs_core::container::{format_verify_issues, pack_paths, pack_paths_and_memory};
use tfs_core::ops::{
    archive_info, cat_entry, find_entries, grep_archive, head_lines, slice_lines, tail_lines,
    unpack_archive_configured, unpack_entry_to_file_configured, wc_entries, ArchiveInfo,
    FindFilter, GrepMatch, GrepOptions, UnpackOptions,
};
use tfs_core::{
    inspect_schema, max_allowed_jobs, parse_byte_size, query_entry, Archive, CodecOptions,
    CodecRegistry, DetectedKind, EntrySchema, IntegrityMode, MemoryInput, PackOptions,
    QueryOptions, RoundtripMode, TfsError, TransformPolicy, MIN_MEM_BUDGET_BYTES,
};

#[derive(Parser)]
#[command(
    name = "tfs",
    version,
    disable_help_subcommand = true,
    about = "Text Files Saver — format-aware compression & querying for text and structured data",
    after_help = "DISCOVERY, PYTHON & PIPING:\n  Run `tfs help --json` for the complete machine-readable CLI command & flag schema.\n  Run `tfs help <topic>` for curated guides: python, query, json, globs, transforms, exit-codes.\n  Python API (`import tfs`): run `tfs help python` to read/query `.tfs` CSV & JSONL archives\n    directly in Python (`arc.read_columns(...)`, `arc.query(...)`) with zero extraction.\n  Stream any archive member into external tools with `tfs cat`:\n    tfs cat app.log.tfs | rg ERROR\n    tfs cat bundle.tfs:data/events.jsonl | jq '.type'\n    tfs query data.csv.tfs --select id,latency_ms --format csv | awk -F, '...'"
)]
struct Cli {
    /// Emit machine-readable JSON output where supported
    #[arg(long, global = true)]
    json: bool,

    /// Cap stdout output to at most N bytes (safety guardrail for agent workflows)
    #[arg(long, global = true)]
    max_bytes: Option<usize>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Args, Debug, Clone, Default)]
struct GlobArgs {
    /// Restrict to archive entries matching glob pattern(s) (repeatable)
    #[arg(short = 'g', long = "glob", value_name = "PATTERN")]
    globs: Vec<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliMode {
    Strict,
    Semantic,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliIntegrity {
    /// Store full 256-bit SHA-256 per unique file (default)
    File,
    /// Store 256-bit SHA-256 per multi-file solid block (compact catalog for huge tiny-file trees)
    Block,
}

impl From<CliIntegrity> for IntegrityMode {
    fn from(m: CliIntegrity) -> Self {
        match m {
            CliIntegrity::File => IntegrityMode::File,
            CliIntegrity::Block => IntegrityMode::Block,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliTransform {
    Auto,
    Raw,
    Tabular,
    Jsonl,
    #[value(name = "json", alias = "json_tree")]
    JsonTree,
    #[value(name = "log_template")]
    LogTemplate,
    #[value(name = "front_code")]
    FrontCode,
}

#[derive(Clone, Copy, ValueEnum)]
enum QueryFormat {
    Table,
    Csv,
    Jsonl,
}

impl From<CliTransform> for TransformPolicy {
    fn from(t: CliTransform) -> Self {
        match t {
            CliTransform::Auto => TransformPolicy::Auto,
            CliTransform::Raw => TransformPolicy::Raw,
            CliTransform::Tabular => TransformPolicy::Tabular,
            CliTransform::Jsonl => TransformPolicy::Jsonl,
            CliTransform::JsonTree => TransformPolicy::JsonTree,
            CliTransform::LogTemplate => TransformPolicy::LogTemplate,
            CliTransform::FrontCode => TransformPolicy::FrontCode,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliKind {
    Tabular,
    Jsonl,
    Json,
    Log,
    Toml,
    Yaml,
    Markdown,
    Text,
    Binary,
}

impl From<CliKind> for DetectedKind {
    fn from(k: CliKind) -> Self {
        match k {
            CliKind::Tabular => DetectedKind::Tabular,
            CliKind::Jsonl => DetectedKind::Jsonl,
            CliKind::Json => DetectedKind::Json,
            CliKind::Log => DetectedKind::Log,
            CliKind::Toml => DetectedKind::Toml,
            CliKind::Yaml => DetectedKind::Yaml,
            CliKind::Markdown => DetectedKind::Markdown,
            CliKind::Text => DetectedKind::Text,
            CliKind::Binary => DetectedKind::Binary,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// List registered compression codec adapters
    Codecs,

    /// Pack one or more files, directory trees, or stdin (`-`) into a .tfs archive
    #[command(
        after_help = "EXAMPLES:\n  tfs pack data.csv --verify                                    # writes data.csv.tfs\n  tfs pack ./logs -o logs.tfs -j 4 --mem-budget 256M --verify   # bounded CPU & RAM\n  tfs pack ./big.csv -o big.tfs --codec xz --level 6 --mem-budget 512M\n  pg_dump db | tfs pack - -o backup.sql.tfs --name backup.sql\n\nNOTES:\n  Symlinks and empty directories are skipped; non-UTF-8 paths are rejected."
    )]
    Pack {
        /// Input file(s), directory path(s), or '-' to read from stdin
        #[arg(required = true)]
        inputs: Vec<PathBuf>,

        /// Output .tfs archive path (defaults to <input>.tfs for a single filesystem input)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Archive member name when reading from stdin ('-') [default: stdin]
        #[arg(long)]
        name: Option<String>,

        /// Compress each input file 1-to-1 into <file>.tfs
        #[arg(long)]
        per_file: bool,

        /// Compression codec adapter ID (zstd, lz4, xz, store)
        #[arg(long, default_value = "zstd")]
        codec: String,

        /// Codec compression level (zstd: -131072..=22 [default 3]; xz: 0..=9 [default 6])
        #[arg(long, allow_hyphen_values = true)]
        level: Option<i32>,

        /// Round-trip mode: strict (byte-exact SHA-256) or semantic
        #[arg(long, value_enum, default_value = "strict")]
        mode: CliMode,

        /// Integrity hash granularity: file (per-file 256-bit SHA-256, default) or block (per-solid-block 256-bit SHA-256 for multi-file clusters)
        #[arg(long, value_enum, default_value = "file")]
        integrity: CliIntegrity,

        /// Reversible preprocessing transform policy
        #[arg(long, value_enum, default_value = "auto")]
        transform: CliTransform,

        /// Keep columnar/shredded transforms for CSV/JSONL even when compression ratio is close to raw
        #[arg(long)]
        prefer_queryable: bool,

        /// Target uncompressed solid block size for small-file clusters (in KiB)
        #[arg(long, default_value_t = 2048)]
        block_size_kib: usize,

        /// Target uncompressed chunk size for large files (in KiB)
        #[arg(long, default_value_t = 4096)]
        chunk_size_kib: usize,

        /// Disable automatic dictionary training for small-file clusters
        #[arg(long)]
        no_dict: bool,

        /// Verify archive integrity (CRC32 + SHA-256) immediately after writing
        #[arg(long)]
        verify: bool,

        /// Maximum CPU worker threads (default: auto-detect cores; may be capped by --mem-budget)
        #[arg(short = 'j', long = "jobs", visible_alias = "threads", value_name = "N")]
        jobs: Option<usize>,

        /// Soft RAM budget across workers & codecs, e.g. 128M, 512MiB, 2G (minimum: 1M)
        #[arg(long = "mem-budget", visible_alias = "max-mem", value_name = "SIZE")]
        mem_budget: Option<String>,
    },

    /// Unpack an archive into a directory, or a single `archive.tfs:member` to a file path
    #[command(
        after_help = "EXAMPLES:\n  tfs unpack bundle.tfs -o ./restored -j 4 --mem-budget 256M\n  tfs unpack bundle.tfs -g '*.csv' -o ./csvs --force\n  tfs unpack bundle.tfs:logs/app.log -o ./app.log\n\nNOTES:\n  Refuses to overwrite existing files by default (pass -f/--force to overwrite).\n  If you only need to inspect or analyze data in Python, prefer `tfs help python` (zero extraction)."
    )]
    Unpack {
        /// Archive path (.tfs) or `archive.tfs:member`
        target: String,

        #[command(flatten)]
        glob_args: GlobArgs,

        /// Destination directory (default: '.') or output file path when unpacking `archive.tfs:member`
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Skip SHA-256 verification during extraction
        #[arg(long)]
        no_verify: bool,

        /// Overwrite existing files at the destination
        #[arg(short = 'f', long)]
        force: bool,

        /// Maximum CPU worker threads for parallel extraction (default: auto-detect cores)
        #[arg(short = 'j', long = "jobs", visible_alias = "threads", value_name = "N")]
        jobs: Option<usize>,

        /// Soft RAM budget for block cache & codec decoders, e.g. 128M, 512MiB, 2G (minimum: 1M)
        #[arg(long = "mem-budget", visible_alias = "max-mem", value_name = "SIZE")]
        mem_budget: Option<String>,
    },

    /// Verify block CRC32 checksums and strict SHA-256 digests for one or more archives
    Verify {
        /// Archive path(s) (.tfs)
        #[arg(required = true)]
        archives: Vec<PathBuf>,

        /// Maximum CPU worker threads (default: auto-detect cores)
        #[arg(short = 'j', long = "jobs", visible_alias = "threads", value_name = "N")]
        jobs: Option<usize>,

        /// Soft RAM budget for block cache & codec decoders, e.g. 128M, 512MiB, 2G (minimum: 1M)
        #[arg(long = "mem-budget", visible_alias = "max-mem", value_name = "SIZE")]
        mem_budget: Option<String>,
    },

    /// Show archive statistics, compression ratio, codecs, and content kinds
    Info {
        /// Archive path(s) (.tfs)
        #[arg(required = true)]
        archives: Vec<PathBuf>,
    },

    /// List and filter entries inside a .tfs archive
    #[command(visible_alias = "find")]
    Ls {
        /// Archive path (.tfs)
        archive: PathBuf,

        /// Long listing format (size, lines, kind, path, dedup)
        #[arg(short = 'l', long)]
        long: bool,

        #[command(flatten)]
        glob_args: GlobArgs,

        /// Filter by content-sniffed kind
        #[arg(long, value_enum)]
        kind: Option<CliKind>,

        /// Minimum uncompressed size in bytes
        #[arg(long)]
        min_size: Option<u64>,

        /// Maximum uncompressed size in bytes
        #[arg(long)]
        max_size: Option<u64>,

        /// Minimum logical line count (O(1) catalog metadata)
        #[arg(long)]
        min_lines: Option<u64>,

        /// Maximum logical line count (O(1) catalog metadata)
        #[arg(long)]
        max_lines: Option<u64>,
    },

    /// Stream an archive entry to stdout (`file.tfs` or `bundle.tfs:member`), e.g. `tfs cat a.tfs | rg foo`
    Cat {
        /// Target archive or `archive.tfs:member`
        target: String,
    },

    /// Show first N lines of an entry
    Head {
        /// Target archive or `archive.tfs:member`
        target: String,

        /// Number of lines
        #[arg(short = 'n', long, default_value_t = 20)]
        lines: u64,

        /// Prefix each line with its 1-based line number
        #[arg(short = 'N', long)]
        line_numbers: bool,
    },

    /// Show last N lines of an entry
    Tail {
        /// Target archive or `archive.tfs:member`
        target: String,

        /// Number of lines
        #[arg(short = 'n', long, default_value_t = 20)]
        lines: u64,

        /// Prefix each line with its 1-based line number
        #[arg(short = 'N', long)]
        line_numbers: bool,
    },

    /// Show a 1-based inclusive line range (`START:END`, `START:`, or `:END`)
    Slice {
        /// Target archive or `archive.tfs:member`
        target: String,

        /// Line range in START:END format (1-based inclusive)
        #[arg(short = 'L', long)]
        lines: String,

        /// Prefix each line with its 1-based line number
        #[arg(short = 'N', long)]
        line_numbers: bool,
    },

    /// Count lines, words, and bytes (use --fast for O(1) metadata-only lines & bytes)
    Wc {
        /// Target archive or `archive.tfs:member`
        target: String,

        #[command(flatten)]
        glob_args: GlobArgs,

        /// Skip word count to read lines & bytes in O(1) from catalog metadata
        #[arg(long)]
        fast: bool,
    },

    /// Search archive entries with regex or fixed strings
    Grep {
        /// Regex pattern (or literal string with -F)
        pattern: String,

        /// Target archive or `archive.tfs:member`
        target: String,

        /// Treat pattern as fixed literal string
        #[arg(short = 'F', long)]
        fixed_strings: bool,

        /// Case-insensitive match
        #[arg(short = 'i', long)]
        ignore_case: bool,

        /// Select non-matching lines
        #[arg(short = 'v', long)]
        invert_match: bool,

        /// Only print a count of matching lines per file
        #[arg(short = 'c', long)]
        count: bool,

        /// Lines of before and after context
        #[arg(short = 'C', long, default_value_t = 0)]
        context: usize,

        /// Lines of leading context before each match
        #[arg(short = 'B', long)]
        before_context: Option<usize>,

        /// Lines of trailing context after each match
        #[arg(short = 'A', long)]
        after_context: Option<usize>,

        /// Only print names of files with matches
        #[arg(short = 'l', long)]
        files_with_matches: bool,

        #[command(flatten)]
        glob_args: GlobArgs,

        /// Stop after at most N matches
        #[arg(short = 'm', long)]
        max_matches: Option<usize>,
    },

    /// Inspect CSV/TSV columns or JSONL keys & schema shapes (O(1) metadata-only when transformed)
    #[command(
        after_help = "NEXT STEPS:\n  Query directly from CLI: `tfs query <target> -s col1,col2 -w \"...\"` (see `tfs help query`).\n  Read directly in Python: `tfs help python` (`arc.read_columns(...)`, zero CSV extraction)."
    )]
    Schema {
        /// Target archive or `archive.tfs:member`
        target: String,
    },

    /// Run a column/field-pruned structured query over CSV/TSV or JSONL
    #[command(
        after_help = "PIPING:\n  Pipe `--format csv` or `--format jsonl` into external tools for sorting or aggregation (e.g. `tfs query data.csv.tfs -f csv | sort` or `-f jsonl | jq ...`).\n\nPYTHON:\n  To analyze `.tfs` CSV/JSONL directly in Python/pandas/polars without extracting CSVs, run `tfs help python` (`arc.read_columns(...)`).\n  For `--where` operators and syntax, run `tfs help query`."
    )]
    Query {
        /// Target archive or `archive.tfs:member`
        target: String,

        /// Columns or dotted JSONL fields to select (comma-separated, repeatable; escape literal commas as `\,`)
        #[arg(short = 's', long = "select")]
        select: Vec<String>,

        /// Filter expression (e.g. "site == 'om1' and latency_ms > 500")
        #[arg(short = 'w', long = "where")]
        where_expr: Option<String>,

        /// Return at most N matching rows
        #[arg(short = 'n', long)]
        limit: Option<usize>,

        /// Print only the count of matching rows
        #[arg(short = 'c', long)]
        count: bool,

        /// Output format (ignored when global --json or --count is set)
        #[arg(short = 'f', long, value_enum, default_value = "table")]
        format: QueryFormat,

        /// Print query execution & column-pruning stats to stderr
        #[arg(long)]
        stats: bool,
    },

    /// Show built-in documentation, a subcommand/topic guide, or the full CLI schema with `--json`
    Help {
        /// Optional subcommand name or topic (`python`, `query`, `json`, `globs`, `transforms`, `exit-codes`)
        topic: Option<String>,
    },
}

/// Split `archive.tfs:member/path` into `(archive_path, Some("member/path"))`,
/// while safely preserving archive paths that exist directly on disk, directories containing
/// `.tfs:`, and non-`.tfs` archives whose member paths contain colons (`M5`).
fn parse_target(raw: &str) -> (PathBuf, Option<String>) {
    let p = Path::new(raw);
    if p.exists() {
        return (p.to_path_buf(), None);
    }
    for (idx, _) in raw.rmatch_indices(':') {
        let left = &raw[..idx];
        let right = &raw[idx + 1..];
        if !left.is_empty() && Path::new(left).is_file() {
            return (PathBuf::from(left), Some(right.to_string()));
        }
    }
    if let Some(idx) = raw.rfind(".tfs:") {
        let arc = &raw[..idx + 4];
        let mem = &raw[idx + 5..];
        return (PathBuf::from(arc), Some(mem.to_string()));
    }
    (PathBuf::from(raw), None)
}

fn default_pack_output(input: &Path) -> Result<PathBuf> {
    let raw = input.to_string_lossy();
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        bail!(
            "cannot infer default output filename for '{}'; pass --output <file.tfs>",
            input.display()
        );
    }
    Ok(PathBuf::from(format!("{trimmed}.tfs")))
}

fn parse_line_range(spec: &str) -> Result<(u64, Option<u64>)> {
    let (a, b) = spec
        .split_once(':')
        .with_context(|| format!("invalid --lines range '{spec}' (expected START:END)"))?;
    let start = if a.is_empty() {
        1
    } else {
        let v = a
            .parse::<u64>()
            .with_context(|| format!("invalid start line '{a}'"))?;
        if v == 0 {
            bail!("invalid --lines range '{spec}': start line must be >= 1 (1-based)");
        }
        v
    };
    let end = if b.is_empty() {
        None
    } else {
        let v = b
            .parse::<u64>()
            .with_context(|| format!("invalid end line '{b}'"))?;
        if v == 0 {
            bail!("invalid --lines range '{spec}': end line must be >= 1 (1-based)");
        }
        if v < start {
            bail!(
                "invalid --lines range '{spec}': end line ({v}) cannot be less than start line ({start})"
            );
        }
        Some(v)
    };
    Ok((start, end))
}

fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    for u in UNITS {
        if v < 1024.0 || u == "TB" {
            if u == "B" {
                return format!("{n} B");
            }
            return format!("{v:.2} {u}");
        }
        v /= 1024.0;
    }
    format!("{n} B")
}

/// Format tabular rows with dynamic column widths, 2-space column gaps, and no trailing spaces.
fn format_aligned_rows(rows: &[Vec<String>], right_align: &[bool], indent: &str) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let ncols = rows.iter().map(Vec::len).max().unwrap_or(0);
    let mut widths = vec![0usize; ncols];
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    let mut out = String::new();
    for row in rows {
        out.push_str(indent);
        let last = row.len().saturating_sub(1);
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            let w = widths[i];
            let len = cell.chars().count();
            let pad = w.saturating_sub(len);
            let is_right = right_align.get(i).copied().unwrap_or(false);
            if i == last && !is_right {
                out.push_str(cell);
            } else if is_right {
                for _ in 0..pad {
                    out.push(' ');
                }
                out.push_str(cell);
            } else {
                out.push_str(cell);
                for _ in 0..pad {
                    out.push(' ');
                }
            }
        }
        out.push('\n');
    }
    out
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn write_text_bounded(text: &str, max_bytes: Option<usize>) -> Result<()> {
    let mut stdout = io::stdout().lock();
    let slice = match max_bytes {
        Some(cap) => truncate_utf8(text, cap),
        None => text,
    };
    stdout.write_all(slice.as_bytes())?;
    stdout.flush()?;
    if max_bytes.is_some() && slice.len() < text.len() {
        let _ = writeln!(
            io::stderr(),
            "[tfs: stdout truncated at {}/{} bytes (--max-bytes); narrow with -g/--limit/-m or page with `tfs slice`]",
            slice.len(),
            text.len()
        );
    }
    Ok(())
}

fn write_json_bounded(val: &serde_json::Value, max_bytes: Option<usize>) -> Result<()> {
    let mut pretty = serde_json::to_string_pretty(val)?;
    pretty.push('\n');
    let Some(cap) = max_bytes else {
        return write_text_bounded(&pretty, None);
    };
    if pretty.len() <= cap {
        return write_text_bounded(&pretty, None);
    }
    let mut compact = serde_json::to_string(val)?;
    compact.push('\n');
    if compact.len() <= cap {
        return write_text_bounded(&compact, None);
    }
    let full_bytes = compact.len();
    let env_full = format!("{{\"truncated\":true,\"full_bytes\":{full_bytes}}}\n");
    if env_full.len() <= cap {
        return write_text_bounded(&env_full, None);
    }
    let env_min = "{\"truncated\":true}\n";
    if env_min.len() <= cap {
        return write_text_bounded(env_min, None);
    }
    let _ = writeln!(
        io::stderr(),
        "[tfs: json stdout truncated (full_bytes={full_bytes}, --max-bytes={cap}); increase --max-bytes or narrow query]"
    );
    if cap >= 2 {
        return write_text_bounded("{}", None);
    }
    Ok(())
}

/// Parse repeatable `--select` arguments supporting comma-separated lists and `\,` / `\\` escapes (`U7`).
fn parse_select_args(raw_args: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for raw in raw_args {
        let mut cur = String::new();
        let mut chars = raw.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.peek().copied() {
                    Some(',') => {
                        chars.next();
                        cur.push(',');
                    }
                    Some('\\') => {
                        chars.next();
                        cur.push('\\');
                    }
                    _ => cur.push('\\'),
                }
            } else if ch == ',' {
                if cur.is_empty() {
                    bail!("empty column name in --select '{raw}'");
                }
                out.push(std::mem::take(&mut cur));
            } else {
                cur.push(ch);
            }
        }
        if cur.is_empty() {
            bail!("empty column name in --select '{raw}'");
        }
        out.push(cur);
    }
    Ok(out)
}

/// Sanitize embedded control characters (`\n`, `\r`, `\t`, etc.) for single-line `--format table` rendering (`U7`).
fn sanitize_table_cell(s: &str) -> String {
    if !s.chars().any(|c| c.is_control()) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:02x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn render_archive_info(info: &ArchiveInfo) -> String {
    let mut buf = String::new();
    let _ = writeln!(buf, "Archive:  {}", info.path);
    let _ = writeln!(
        buf,
        "Format:   v{} ({}) | default codec: {} | integrity: {}",
        info.format_version,
        info.creator,
        info.default_codec,
        info.integrity_mode.as_str()
    );
    let _ = writeln!(
        buf,
        "Size:     {} -> {} ({:.2}x)",
        fmt_bytes(info.raw_bytes),
        fmt_bytes(info.archive_bytes),
        info.ratio
    );
    let _ = writeln!(
        buf,
        "Layout:   {} entries ({} dedup), {} blocks, {} dicts",
        info.entries, info.dedup_entries, info.blocks, info.dicts
    );
    if !info.by_kind.is_empty() {
        let _ = writeln!(buf, "Kinds:");
        let rows: Vec<Vec<String>> = info
            .by_kind
            .iter()
            .map(|(k, ks)| {
                vec![
                    k.clone(),
                    format!("{} files", ks.files),
                    fmt_bytes(ks.raw_bytes),
                ]
            })
            .collect();
        buf.push_str(&format_aligned_rows(&rows, &[false, true, true], "  "));
    }
    if !info.by_transform.is_empty() {
        let _ = writeln!(buf, "Transforms:");
        let rows: Vec<Vec<String>> = info
            .by_transform
            .iter()
            .map(|(t, cnt)| vec![t.clone(), format!("{cnt} chunks")])
            .collect();
        buf.push_str(&format_aligned_rows(&rows, &[false, true], "  "));
    }
    if !info.by_codec.is_empty() {
        let _ = writeln!(buf, "Codecs:");
        let rows: Vec<Vec<String>> = info
            .by_codec
            .iter()
            .map(|(c, cs)| {
                let r = if cs.comp_bytes > 0 {
                    cs.raw_bytes as f64 / cs.comp_bytes as f64
                } else {
                    0.0
                };
                vec![
                    c.clone(),
                    format!("{} blocks", cs.blocks),
                    format!("{} -> {}", fmt_bytes(cs.raw_bytes), fmt_bytes(cs.comp_bytes)),
                    format!("({r:.2}x)"),
                ]
            })
            .collect();
        buf.push_str(&format_aligned_rows(&rows, &[false, true, true, true], "  "));
    }
    buf
}

fn print_lines_bounded(
    lines: &[(u64, String)],
    line_numbers: bool,
    as_json: bool,
    max_bytes: Option<usize>,
    target_hint: &str,
) -> Result<()> {
    if as_json {
        let items: Vec<serde_json::Value> = lines
            .iter()
            .map(|(no, text)| serde_json::json!({"line": no, "text": text}))
            .collect();
        return write_json_bounded(&serde_json::json!({"lines": items}), max_bytes);
    }
    let mut written = 0usize;
    let mut truncated = false;
    let mut last_line_no = 0u64;
    let mut stdout = io::stdout().lock();
    for (no, text) in lines {
        let formatted = if line_numbers {
            format!("{no}:{text}\n")
        } else {
            format!("{text}\n")
        };
        if let Some(cap) = max_bytes {
            if written + formatted.len() > cap {
                let rem = cap.saturating_sub(written);
                if rem > 0 {
                    let safe = truncate_utf8(&formatted, rem);
                    stdout.write_all(safe.as_bytes())?;
                    written += safe.len();
                }
                truncated = true;
                break;
            }
        }
        stdout.write_all(formatted.as_bytes())?;
        written += formatted.len();
        last_line_no = *no;
    }
    stdout.flush()?;
    if truncated {
        if last_line_no > 0 {
            let _ = writeln!(
                io::stderr(),
                "[tfs: stdout truncated at {written} bytes (--max-bytes) after line {last_line_no}; resume with `tfs slice -L {}: {target_hint}`]",
                last_line_no + 1
            );
        } else {
            let _ = writeln!(
                io::stderr(),
                "[tfs: stdout truncated at {written} bytes (--max-bytes); increase --max-bytes or use `tfs slice -L START:END {target_hint}`]"
            );
        }
    }
    Ok(())
}

/// Render `grep` matches with deduplicated overlapping context lines and `--` group separators (`M3`).
fn render_grep_matches(matches: &[GrepMatch], multi: bool, has_context: bool) -> String {
    let mut out = String::new();
    let mut emitted_group = false;
    let mut idx = 0usize;

    while idx < matches.len() {
        let path = matches[idx].path.as_str();
        let mut group_end = idx + 1;
        while group_end < matches.len() && matches[group_end].path == path {
            group_end += 1;
        }

        if has_context {
            let mut lines: BTreeMap<u64, (bool, &str)> = BTreeMap::new();
            for m in &matches[idx..group_end] {
                for (ln, txt) in &m.before {
                    lines.entry(*ln).or_insert((false, txt.as_str()));
                }
                lines.insert(m.line_number, (true, m.text.as_str()));
                for (ln, txt) in &m.after {
                    lines.entry(*ln).or_insert((false, txt.as_str()));
                }
            }

            let mut prev_ln: Option<u64> = None;
            for (ln, (is_match, txt)) in lines {
                if let Some(pl) = prev_ln {
                    if ln > pl + 1 {
                        out.push_str("--\n");
                    }
                } else if emitted_group {
                    out.push_str("--\n");
                }
                let sep = if is_match { ':' } else { '-' };
                if multi {
                    let _ = writeln!(out, "{path}{sep}{ln}{sep}{txt}");
                } else {
                    let _ = writeln!(out, "{ln}{sep}{txt}");
                }
                prev_ln = Some(ln);
                emitted_group = true;
            }
        } else {
            for m in &matches[idx..group_end] {
                if multi {
                    let _ = writeln!(out, "{}:{}:{}", m.path, m.line_number, m.text);
                } else {
                    let _ = writeln!(out, "{}:{}", m.line_number, m.text);
                }
            }
        }

        idx = group_end;
    }

    out
}

fn is_broken_pipe(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(ioe) = cause.downcast_ref::<io::Error>() {
            if ioe.kind() == io::ErrorKind::BrokenPipe {
                return true;
            }
        }
        if let Some(tfs_core::TfsError::Io(ioe)) = cause.downcast_ref::<tfs_core::TfsError>() {
            if ioe.kind() == io::ErrorKind::BrokenPipe {
                return true;
            }
        }
    }
    false
}

fn arg_to_schema_json(arg: &clap::Arg) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    obj.insert("id".into(), serde_json::json!(arg.get_id().as_str()));
    obj.insert("positional".into(), serde_json::json!(arg.is_positional()));
    if let Some(s) = arg.get_short() {
        obj.insert("short".into(), serde_json::json!(format!("-{s}")));
    }
    if let Some(l) = arg.get_long() {
        obj.insert("long".into(), serde_json::json!(format!("--{l}")));
    }
    let aliases: Vec<String> = arg
        .get_visible_aliases()
        .unwrap_or_default()
        .into_iter()
        .map(|a| format!("--{a}"))
        .collect();
    if !aliases.is_empty() {
        obj.insert("aliases".into(), serde_json::json!(aliases));
    }
    obj.insert("required".into(), serde_json::json!(arg.is_required_set()));
    let action = arg.get_action();
    let is_flag = matches!(
        action,
        clap::ArgAction::SetTrue | clap::ArgAction::SetFalse | clap::ArgAction::Count
    );
    obj.insert("takes_value".into(), serde_json::json!(!is_flag));
    let multiple = matches!(action, clap::ArgAction::Append)
        || arg.get_num_args().is_some_and(|r| r.max_values() > 1);
    if multiple {
        obj.insert("multiple".into(), serde_json::json!(true));
    }
    let defaults: Vec<String> = arg
        .get_default_values()
        .iter()
        .map(|v| v.to_string_lossy().into_owned())
        .collect();
    if !defaults.is_empty() {
        obj.insert("default".into(), serde_json::json!(defaults));
    }
    let possible: Vec<String> = arg
        .get_possible_values()
        .into_iter()
        .filter(|pv| !pv.is_hide_set())
        .map(|pv| pv.get_name().to_string())
        .collect();
    if !possible.is_empty() {
        obj.insert("possible_values".into(), serde_json::json!(possible));
    }
    if let Some(h) = arg.get_help() {
        obj.insert("help".into(), serde_json::json!(h.to_string()));
    }
    serde_json::Value::Object(obj)
}

fn cli_schema_json() -> serde_json::Value {
    let cmd = Cli::command();
    let global_options: Vec<serde_json::Value> = cmd
        .get_arguments()
        .filter(|a| a.get_id() != "help" && a.get_id() != "version")
        .map(arg_to_schema_json)
        .collect();
    let commands: Vec<serde_json::Value> = cmd
        .get_subcommands()
        .map(|sc| {
            let aliases: Vec<&str> = sc.get_visible_aliases().collect();
            let args: Vec<serde_json::Value> = sc
                .get_arguments()
                .filter(|a| {
                    a.get_id() != "help"
                        && a.get_id() != "version"
                        && !a.is_global_set()
                })
                .map(arg_to_schema_json)
                .collect();
            let mut m = serde_json::Map::new();
            m.insert("name".into(), serde_json::json!(sc.get_name()));
            if !aliases.is_empty() {
                m.insert("aliases".into(), serde_json::json!(aliases));
            }
            if let Some(about) = sc.get_about() {
                m.insert("about".into(), serde_json::json!(about.to_string()));
            }
            m.insert("args".into(), serde_json::json!(args));
            serde_json::Value::Object(m)
        })
        .collect();

    serde_json::json!({
        "name": cmd.get_name(),
        "version": env!("CARGO_PKG_VERSION"),
        "about": cmd.get_about().map(|a| a.to_string()).unwrap_or_default(),
        "addressing": {
            "single_file_archive": "file.tfs",
            "bundle_member": "bundle.tfs:path/inside/archive",
            "stdin_pack": "tfs pack - -o out.tfs [--name NAME]"
        },
        "global_options": global_options,
        "commands": commands,
        "help_topics": ["python", "query", "json", "globs", "transforms", "exit-codes"],
        "python_api": {
            "module": "tfs",
            "guide": "tfs help python",
            "note": "Prefer `import tfs; with tfs.open(path) as arc: arc.read_columns(...)` over unpacking or parsing `tfs cat` CSV output in Python.",
            "functions": ["open", "pack", "unpack", "verify", "list_codecs", "register_codec", "unregister_codec"],
            "archive_methods": ["info", "list", "stat", "schema", "read_columns", "query", "query_with_stats", "read_text", "read_bytes", "head", "tail", "slice", "wc", "grep", "verify", "close"]
        },
        "error_codes": {
            "E_EXISTS": "Target already exists (pass --force / -f on unpack)",
            "E_CORRUPT": "CRC32, decompression, or SHA-256 integrity failure",
            "E_NOT_FOUND": "File, archive, or member path not found",
            "E_CODEC": "Unknown codec ID or codec compression/decompression error",
            "E_FORMAT": "Invalid or unsafe .tfs archive structure or path",
            "E_QUERY": "Invalid --where expression, unknown column, or unsupported entry kind",
            "E_PERMISSION": "OS permission denied",
            "E_IO": "General filesystem or pipe I/O error",
            "E_INVALID_ARGS": "Conflicting or invalid CLI flags/arguments"
        },
        "exit_codes": {
            "0": "Success (for grep: >= 1 match found)",
            "1": "General failure (for grep: 0 matches found)",
            "2": "CLI usage/argument error (for grep: runtime or regex error)"
        }
    })
}

fn normalize_help_topic(topic: &str) -> String {
    let low = topic.to_ascii_lowercase();
    match low.as_str() {
        "py" | "tfs-py" | "python-api" => "python".to_string(),
        _ => low,
    }
}

fn help_topic_text(topic: &str) -> Option<&'static str> {
    let norm = normalize_help_topic(topic);
    match norm.as_str() {
        "python" => Some(concat!(
            "TOPIC: python (Direct Python API — Zero-Extraction Access via `import tfs`)\n",
            "\n",
            "Why use the Python API instead of unpacking `.tfs` or parsing `tfs cat` CSVs:\n",
            "  - Zero disk extraction and zero shell subprocess/CSV re-parsing overhead.\n",
            "  - GIL-releasing Rust decompression with true column/field I/O pruning.\n",
            "  - Returns native Python types (int/float/str/bool/None) ready for pandas/polars.\n",
            "\n",
            "Setup / Import:\n",
            "  import tfs\n",
            "  # If running from a source checkout (staging `python/tfs.abi3.so`):\n",
            "  #   bash python/build_ext.sh\n",
            "  #   PYTHONPATH=<repo>/python python3 your_script.py\n",
            "\n",
            "1. Column-pruned CSV/TSV analytics (reads ONLY referenced columns):\n",
            "  import tfs\n",
            "  with tfs.open(\"metrics.csv.tfs\") as arc:\n",
            "      print(arc.schema())  # O(1) metadata-only column & row inspection\n",
            "      cols = arc.read_columns(\n",
            "          columns=[\"region\", \"latency_ms\"],\n",
            "          where=\"status_code == 500 and latency_ms > 1000\",\n",
            "          limit=None,\n",
            "      )\n",
            "      # Load directly into pandas or polars without extracting a CSV:\n",
            "      #   import pandas as pd; df = pd.DataFrame(cols)\n",
            "      #   import polars as pl; df = pl.DataFrame(cols)\n",
            "\n",
            "2. Multi-file bundles (pass `member=` for any archive entry):\n",
            "  with tfs.open(\"bundle.tfs\") as arc:\n",
            "      csvs = arc.list(\"*.csv\")  # also supports kind='tabular', min_size=..., min_lines=...\n",
            "      rows = arc.query(\"runs/run1.csv\", select=[\"id\", \"score\"], where=\"score >= 90\")\n",
            "      cols = arc.read_columns(\"runs/run1.csv\", columns=[\"id\", \"score\"])\n",
            "\n",
            "3. JSONL field-pruned query, line slicing, grep, and raw reads:\n",
            "  with tfs.open(\"events.jsonl.tfs\") as arc:\n",
            "      res = arc.query_with_stats(select=[\"model\", \"tokens\"], where=\"type == 'RESPONSE'\")\n",
            "      # res == {\"columns\": [...], \"rows\": [[...], ...], \"stats\": {\"blocks_read\": ..., ...}}\n",
            "      first_20 = arc.head(20)         # [(line_no, text), ...]; or arc.head(member, 20)\n",
            "      page     = arc.slice(100, 150)  # 1-based inclusive; or arc.slice(member, 100, 150)\n",
            "      hits     = arc.grep(\"ERROR\", fixed_string=True, max_matches=20)\n",
            "      text     = arc.read_text()      # or arc.read_bytes()\n",
            "\n",
            "4. Pack / Unpack (with CPU & memory resource limits) and custom Python codecs:\n",
            "  tfs.pack(\"./data_dir\", \"data.tfs\", codec=\"zstd\", level=3, integrity=\"file\", jobs=4, mem_budget=\"256M\", verify=True)\n",
            "  # Optional: integrity=\"block\" (per-solid-block SHA-256 for tiny-file trees) or transform=\"json\"\n",
            "  tfs.unpack(\"data.tfs\", \"./out\", globs=[\"*.csv\"], jobs=4, mem_budget=\"256M\", force=False)\n",
            "  tfs.verify(\"data.tfs\")\n",
            "  tfs.list_codecs()\n",
            "  tfs.register_codec(\"py-bz2\", compress=lambda b, lvl: ..., decompress=lambda b, n: ...)\n",
            "\n",
            "Archive methods summary:\n",
            "  info(), verify(), list(glob=None, *, kind=None, min_size=None, max_size=None, min_lines=None, max_lines=None),\n",
            "  stat(member=None), schema(member=None), read_columns(member=None, *, columns=None, where=None, limit=None),\n",
            "  query(member=None, *, select=None, where=None, limit=None), query_with_stats(...),\n",
            "  read_text(member=None, *, encoding='utf-8', errors='strict'), read_bytes(member=None),\n",
            "  head(...), tail(...), slice(...), wc(member=None, *, globs=None, fast=False), grep(pattern, ...), close().\n",
        )),
        "query" => Some(concat!(
            "TOPIC: query (Structured CSV/TSV & JSONL Queries)\n",
            "\n",
            "Inspect schema in O(1) metadata-only mode:\n",
            "  tfs schema data.csv.tfs\n",
            "  tfs schema bundle.tfs:events/otel.jsonl --json\n",
            "\n",
            "Column/field-pruned queries:\n",
            "  tfs query data.csv.tfs -s col1,col2 -w \"status == 500 and latency > 1500\" -f table\n",
            "  tfs query data.csv.tfs -s 'city\\,state' -s zip_code --count\n",
            "  tfs query otel.jsonl.tfs -s service,attrs.http.status -w \"attrs.http.status == 200\" -f jsonl\n",
            "\n",
            "--select rules:\n",
            "  - Accepts comma-separated lists and/or repeatable `-s`/`--select`.\n",
            "  - Escape literal commas in column names as `\\,` (e.g. `-s 'city\\,state,score'`).\n",
            "\n",
            "--where grammar:\n",
            "  Operators: ==, !=, <, <=, >, >=, ~ (regex), contains, startswith, endswith, and, or, not, (...)\n",
            "  Literals:  'str', \"str\", integers, floats, scientific notation (1e-3), true, false, null\n",
            "  Fields:    bare identifiers, dotted nested JSONL paths (`attrs.http.status`), or backticks (`` `weird.col` ``).\n",
            "\n",
            "Python tip: run `tfs help python` to read filtered columns directly via `arc.read_columns(...)`.\n",
        )),
        "json" => Some(concat!(
            "TOPIC: json (Machine-Readable JSON Output & Errors)\n",
            "\n",
            "Global `--json` emits a uniform top-level JSON object on stdout across all supported commands:\n",
            "  codecs -> {\"codecs\": [...]}\n",
            "  ls     -> {\"entries\": [...]}\n",
            "  wc     -> {\"files\": [...], \"total\": {...}}\n",
            "  head/tail/slice -> {\"lines\": [{\"line\": N, \"text\": \"...\"}, ...]}\n",
            "  pack --per-file -> {\"archives\": [...]}\n",
            "  verify (multi)  -> {\"ok\": bool, \"archives\": [...]}\n",
            "  info (multi)    -> {\"archives\": [...]}\n",
            "  query --count   -> {\"count\": N, \"stats\": {...}}\n",
            "\n",
            "Errors under `--json` are emitted on stderr as a single JSON object:\n",
            "  {\"type\":\"error\",\"code\":\"E_...\",\"message\":\"...\",\"hint\":\"...\"}\n",
            "\n",
            "When `--max-bytes N` is smaller than the serialized JSON, stdout emits:\n",
            "  {\"truncated\":true,\"full_bytes\":M}\n",
        )),
        "globs" => Some(concat!(
            "TOPIC: globs (Archive Member Filtering)\n",
            "\n",
            "Use repeatable `-g, --glob <PATTERN>` on `ls`, `unpack`, `wc`, and `grep`:\n",
            "  tfs ls -l bundle.tfs -g '*.csv' -g '*.jsonl'\n",
            "  tfs grep -F ERROR bundle.tfs -g 'logs/**/*.log'\n",
            "  tfs unpack bundle.tfs -g '**/run_1/*.csv' -o ./out\n",
            "\n",
            "Note: `-g/--glob` cannot be combined with explicit `archive.tfs:member` addressing.\n",
        )),
        "transforms" => Some(concat!(
            "TOPIC: transforms (Format-Aware Reversible Transforms)\n",
            "\n",
            "Canonical names (use with `--transform` / `tfs-py`; `tfs info` reports `json_tree` for `json`):\n",
            "  auto         Sniff content & pick best transform with >=2% adaptive raw fallback (default)\n",
            "  raw          Bypass structural transforms; compress raw bytes directly\n",
            "  tabular      RFC-4180 CSV/TSV columnar transform (enables column-pruned `tfs query`)\n",
            "  jsonl        Schema-shape + per-key shredded JSONL transform (enables field-pruned `tfs query`)\n",
            "  json         Unified shape-collapsed + dynamic-key single-document JSON tree shredder (alias `json_tree`; shown as `json_tree` in `tfs info`)\n",
            "  log_template CLP-style static template + variable columns (enables dict-pruned `tfs grep -F`)\n",
            "  front_code   Prefix delta coding for sorted line lists\n",
        )),
        "exit-codes" => Some(concat!(
            "TOPIC: exit-codes (Exit Status & Error Codes)\n",
            "\n",
            "Exit codes:\n",
            "  0  Success (for `tfs grep`: at least one match found; also BrokenPipe on stdout)\n",
            "  1  Runtime / verification / I/O error (for `tfs grep`: zero matches found)\n",
            "  2  CLI argument parse error (for `tfs grep`: invalid regex or runtime error)\n",
            "\n",
            "Error codes (printed as `Error [E_...]` or JSON `\"code\"` on stderr):\n",
            "  E_EXISTS, E_CORRUPT, E_NOT_FOUND, E_CODEC, E_FORMAT, E_QUERY, E_PERMISSION, E_IO, E_INVALID_ARGS\n",
        )),
        _ => None,
    }
}

fn classify_error(err: &anyhow::Error) -> (&'static str, String, Option<&'static str>) {
    for cause in err.chain() {
        if let Some(te) = cause.downcast_ref::<TfsError>() {
            // Avoid `{err:#}` duplicating `TfsError::Io`'s inner `std::io::Error` source
            let msg = if matches!(te, TfsError::Io(_)) {
                te.to_string()
            } else {
                format!("{err:#}")
            };
            return (te.code(), msg, te.hint());
        }
        if let Some(ioe) = cause.downcast_ref::<io::Error>() {
            let (code, hint) = match ioe.kind() {
                io::ErrorKind::NotFound => (
                    "E_NOT_FOUND",
                    Some("check that the input file or archive path exists"),
                ),
                io::ErrorKind::PermissionDenied => (
                    "E_PERMISSION",
                    Some("check file and directory permissions"),
                ),
                io::ErrorKind::AlreadyExists => (
                    "E_EXISTS",
                    Some("pass --force (-f) to overwrite existing files"),
                ),
                _ => ("E_IO", None),
            };
            return (code, format!("{err:#}"), hint);
        }
    }
    let msg = format!("{err:#}");
    let hint = if msg.contains("--per-file expects regular files") {
        Some("omit --per-file to pack a directory tree into one archive: tfs pack <dir> -o <name>.tfs")
    } else if msg.contains("--output <file.tfs> is required when packing multiple inputs") {
        Some("pass -o <bundle.tfs> for one unified archive, or --per-file to write <file>.tfs per file")
    } else if msg.contains("--json is not supported with `tfs cat`") {
        Some("omit --json to stream raw bytes, or use `tfs head`/`tail`/`slice`/`query --json`")
    } else if msg.contains("explicit archive member and --glob") {
        Some("either target one member (`archive.tfs:path`) or filter the archive (`archive.tfs -g PATTERN`)")
    } else if msg.contains("--lines") {
        Some("pass 1-based inclusive line ranges such as `-L 1:50`, `-L 100:`, or `-L :25`")
    } else if msg.contains("--jobs") || msg.contains("--mem-budget") || msg.contains("byte size") {
        Some("pass e.g. `-j 4 --mem-budget 256M` (jobs >= 1, memory budget >= 1M)")
    } else if msg.contains("unknown help topic") {
        Some("valid topics: python, query, json, globs, transforms, exit-codes (or run `tfs help --json`)")
    } else {
        Some("run 'tfs help --json' or 'tfs <command> --help' to inspect valid flags")
    };
    ("E_INVALID_ARGS", msg, hint)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json_mode = cli.json;
    let is_grep = matches!(cli.command, Commands::Grep { .. });
    let is_verify = matches!(cli.command, Commands::Verify { .. });
    match run(cli) {
        Ok(code) => code,
        Err(e) if is_broken_pipe(&e) => ExitCode::SUCCESS,
        Err(e) => {
            let (code, msg, mut hint) = classify_error(&e);
            if is_verify && code == "E_CORRUPT" {
                hint = Some(
                    "archive data is corrupted; restore from backup or inspect affected entries with 'tfs verify --json <archive>'",
                );
            }
            if json_mode {
                let mut obj = serde_json::Map::new();
                obj.insert("type".into(), serde_json::json!("error"));
                obj.insert("code".into(), serde_json::json!(code));
                obj.insert("message".into(), serde_json::json!(msg));
                if let Some(h) = hint {
                    obj.insert("hint".into(), serde_json::json!(h));
                }
                let _ = writeln!(io::stderr(), "{}", serde_json::Value::Object(obj));
            } else {
                let _ = writeln!(io::stderr(), "Error [{code}]: {msg}");
                if let Some(h) = hint {
                    let _ = writeln!(io::stderr(), "Hint: {h}");
                }
            }
            if is_grep {
                // Q2 / U5: Standard grep/rg exit code 2 on error
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn plural(n: usize, singular: &str, plural: &str) -> String {
    if n == 1 {
        format!("{n} {singular}")
    } else {
        format!("{n} {plural}")
    }
}

fn validate_jobs_arg(jobs: Option<usize>) -> Result<()> {
    if let Some(n) = jobs {
        if n == 0 {
            bail!("--jobs must be >= 1 (omit --jobs to auto-detect CPU cores)");
        }
        let max_j = max_allowed_jobs();
        if n > max_j {
            bail!("--jobs ({n}) exceeds maximum allowed ({max_j}); omit --jobs to auto-detect CPU cores");
        }
    }
    Ok(())
}

fn parse_mem_budget_arg(spec: Option<&str>) -> Result<Option<u64>> {
    let Some(raw) = spec else {
        return Ok(None);
    };
    let bytes = parse_byte_size(raw).map_err(|e| {
        let detail = match e {
            TfsError::InvalidFormat(m) => m,
            other => other.to_string(),
        };
        anyhow::anyhow!("invalid --mem-budget '{raw}': {detail}")
    })?;
    if bytes < MIN_MEM_BUDGET_BYTES {
        bail!(
            "--mem-budget '{raw}' ({bytes} B) is too small; minimum is 1M ({MIN_MEM_BUDGET_BYTES} B)"
        );
    }
    Ok(Some(bytes))
}

fn codec_cli_metadata(id: &str) -> (&'static str, Option<i32>, &'static str) {
    match id {
        "zstd" => ("-131072..=22", Some(3), "balanced default (trained dicts supported)"),
        "lz4" => ("none", None, "ultra-fast compression & decompression"),
        "xz" => ("0..=9", Some(6), "maximum archival ratio (higher CPU/RAM)"),
        "store" => ("none", None, "uncompressed raw storage"),
        _ => ("custom", None, "registered custom codec"),
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    let registry = Arc::new(CodecRegistry::with_builtins());

    match cli.command {
        Commands::Codecs => {
            let list: Vec<_> = registry
                .list_ids()
                .into_iter()
                .map(|id| {
                    let dict = registry.get(&id).map(|c| c.supports_dict()).unwrap_or(false);
                    let (level_range, default_level, desc) = codec_cli_metadata(&id);
                    serde_json::json!({
                        "id": id,
                        "supports_dict": dict,
                        "level_range": level_range,
                        "default_level": default_level,
                        "description": desc,
                    })
                })
                .collect();
            if cli.json {
                write_json_bounded(&serde_json::json!({"codecs": list}), cli.max_bytes)?;
            } else {
                let rows: Vec<Vec<String>> = list
                    .iter()
                    .map(|item| {
                        let lvl = match item["default_level"].as_i64() {
                            Some(d) => format!(
                                "levels={} (default {d})",
                                item["level_range"].as_str().unwrap_or("")
                            ),
                            None => format!("levels={}", item["level_range"].as_str().unwrap_or("")),
                        };
                        vec![
                            item["id"].as_str().unwrap_or("").to_string(),
                            format!("dict={}", item["supports_dict"]),
                            lvl,
                            item["description"].as_str().unwrap_or("").to_string(),
                        ]
                    })
                    .collect();
                let formatted = format_aligned_rows(&rows, &[false, false, false, false], "");
                write_text_bounded(&formatted, cli.max_bytes)?;
            }
        }

        Commands::Pack {
            inputs,
            output,
            name,
            per_file,
            codec,
            level,
            mode,
            integrity,
            transform,
            prefer_queryable,
            block_size_kib,
            chunk_size_kib,
            no_dict,
            verify,
            jobs,
            mem_budget,
        } => {
            if per_file && output.is_some() {
                bail!("cannot combine --per-file with --output (-o)");
            }
            let stdin_count = inputs.iter().filter(|p| p.as_os_str() == "-").count();
            if stdin_count > 1 {
                bail!("stdin ('-') can only be specified once");
            }
            if stdin_count == 0 && name.is_some() {
                bail!("--name can only be used when packing from stdin ('-')");
            }
            if stdin_count > 0 && per_file {
                bail!("cannot combine --per-file with stdin ('-')");
            }
            if block_size_kib == 0 {
                bail!("--block-size-kib must be >= 1");
            }
            if chunk_size_kib == 0 {
                bail!("--chunk-size-kib must be >= 1");
            }
            validate_jobs_arg(jobs)?;
            let mem_budget_bytes = parse_mem_budget_arg(mem_budget.as_deref())?;
            let solid_block_size = block_size_kib
                .checked_mul(1024)
                .context("--block-size-kib overflows usize")?;
            let large_chunk_size = chunk_size_kib
                .checked_mul(1024)
                .context("--chunk-size-kib overflows usize")?;

            let opts = PackOptions {
                codec_id: codec,
                codec_opts: CodecOptions {
                    level,
                    ..Default::default()
                },
                mode: match mode {
                    CliMode::Strict => RoundtripMode::Strict,
                    CliMode::Semantic => RoundtripMode::Semantic,
                },
                integrity_mode: integrity.into(),
                transform_policy: transform.into(),
                prefer_queryable,
                solid_block_size,
                large_chunk_size,
                enable_dict: !no_dict,
                verify_after_write: verify,
                jobs,
                mem_budget_bytes,
                ..Default::default()
            };

            if per_file {
                let mut summaries = Vec::new();
                for inp in &inputs {
                    if !inp.is_file() {
                        bail!("--per-file expects regular files, got {}", inp.display());
                    }
                    let mut out_os = inp.as_os_str().to_os_string();
                    out_os.push(".tfs");
                    let out_path = PathBuf::from(out_os);
                    let sum = pack_paths(&[inp.clone()], &out_path, Arc::clone(&registry), &opts)?;
                    summaries.push(sum);
                }
                if cli.json {
                    write_json_bounded(&serde_json::json!({"archives": summaries}), cli.max_bytes)?;
                } else {
                    let mut buf = String::new();
                    for s in summaries {
                        let _ = writeln!(
                            buf,
                            "packed {} ({} -> {}, {:.2}x)",
                            s.output_path,
                            fmt_bytes(s.raw_bytes),
                            fmt_bytes(s.archive_bytes),
                            s.ratio
                        );
                    }
                    write_text_bounded(&buf, cli.max_bytes)?;
                }
            } else if stdin_count > 0 {
                let out_path = output.ok_or_else(|| {
                    anyhow::anyhow!("--output <file.tfs> is required when packing from stdin ('-')")
                })?;
                let mut buf = Vec::new();
                io::stdin().lock().read_to_end(&mut buf)?;
                let now_s = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let mem = MemoryInput {
                    archive_path: name.unwrap_or_else(|| "stdin".to_string()),
                    data: buf,
                    mtime_unix_s: now_s,
                    unix_mode: 0o644,
                };
                let fs_inputs: Vec<PathBuf> = inputs
                    .into_iter()
                    .filter(|p| p.as_os_str() != "-")
                    .collect();
                let sum = pack_paths_and_memory(&fs_inputs, &[mem], &out_path, registry, &opts)?;
                if cli.json {
                    write_json_bounded(&serde_json::to_value(&sum)?, cli.max_bytes)?;
                } else {
                    let msg = format!(
                        "packed {} (dedup: {}) into {} | {} -> {} ({:.2}x) | {}, {}\n",
                        plural(sum.entries, "entry", "entries"),
                        sum.dedup_entries,
                        sum.output_path,
                        fmt_bytes(sum.raw_bytes),
                        fmt_bytes(sum.archive_bytes),
                        sum.ratio,
                        plural(sum.blocks, "block", "blocks"),
                        plural(sum.dicts, "dict", "dicts"),
                    );
                    write_text_bounded(&msg, cli.max_bytes)?;
                }
            } else {
                // U1: Default single-input `tfs pack <input>` to `<input>.tfs`
                let out_path = match output {
                    Some(p) => p,
                    None if inputs.len() == 1 => default_pack_output(&inputs[0])?,
                    None => bail!(
                        "--output <file.tfs> is required when packing multiple inputs (or pass --per-file)"
                    ),
                };
                let sum = pack_paths(&inputs, &out_path, registry, &opts)?;
                if sum.entries == 0 && !cli.json {
                    let _ = writeln!(
                        io::stderr(),
                        "[tfs: warning: 0 regular files packed (symlinks and empty directories are skipped)]"
                    );
                }
                if cli.json {
                    write_json_bounded(&serde_json::to_value(&sum)?, cli.max_bytes)?;
                } else {
                    let msg = format!(
                        "packed {} (dedup: {}) into {} | {} -> {} ({:.2}x) | {}, {}\n",
                        plural(sum.entries, "entry", "entries"),
                        sum.dedup_entries,
                        sum.output_path,
                        fmt_bytes(sum.raw_bytes),
                        fmt_bytes(sum.archive_bytes),
                        sum.ratio,
                        plural(sum.blocks, "block", "blocks"),
                        plural(sum.dicts, "dict", "dicts"),
                    );
                    write_text_bounded(&msg, cli.max_bytes)?;
                }
            }
        }

        Commands::Unpack {
            target,
            glob_args,
            output,
            no_verify,
            force,
            jobs,
            mem_budget,
        } => {
            validate_jobs_arg(jobs)?;
            let mem_budget_bytes = parse_mem_budget_arg(mem_budget.as_deref())?;
            let (arc_path, member) = parse_target(&target);
            let unpack_opts = UnpackOptions {
                globs: glob_args.globs.clone(),
                verify_sha256: !no_verify,
                force,
                jobs,
                mem_budget_bytes,
            };
            if let Some(ref m) = member {
                if !glob_args.globs.is_empty() {
                    bail!("cannot specify both an explicit archive member and --glob (-g)");
                }
                let arc = Archive::open(&arc_path, registry)?;
                let (idx, entry) = arc.resolve_single_entry(Some(m))?;
                let member_basename = Path::new(&entry.path)
                    .file_name()
                    .ok_or_else(|| anyhow::anyhow!("invalid member path: '{}'", entry.path))?;
                let dest_file = match output {
                    None => PathBuf::from(member_basename),
                    Some(out_path) => {
                        let raw_s = out_path.to_string_lossy();
                        let trailing_sep = raw_s.ends_with('/')
                            || raw_s.ends_with(std::path::MAIN_SEPARATOR);
                        let is_real_dir = std::fs::symlink_metadata(&out_path)
                            .map(|md| md.is_dir())
                            .unwrap_or(false);
                        if trailing_sep || is_real_dir {
                            out_path.join(member_basename)
                        } else {
                            out_path
                        }
                    }
                };
                let sum = unpack_entry_to_file_configured(&arc, idx, &dest_file, &unpack_opts)?;
                if cli.json {
                    write_json_bounded(&serde_json::to_value(&sum)?, cli.max_bytes)?;
                } else {
                    let msg = format!(
                        "unpacked 1 file ({}) to {}\n",
                        fmt_bytes(sum.bytes_extracted),
                        sum.dest_dir
                    );
                    write_text_bounded(&msg, cli.max_bytes)?;
                }
            } else {
                let dest_dir = output.unwrap_or_else(|| PathBuf::from("."));
                let arc = Archive::open(&arc_path, registry)?;
                let sum = unpack_archive_configured(&arc, &dest_dir, &unpack_opts)?;
                if sum.files_extracted == 0 && !glob_args.globs.is_empty() && !cli.json {
                    let _ = writeln!(
                        io::stderr(),
                        "[tfs: 0 entries matched glob(s) {:?}; run `tfs ls {}` to inspect member paths]",
                        glob_args.globs,
                        arc_path.display()
                    );
                }
                if cli.json {
                    write_json_bounded(&serde_json::to_value(&sum)?, cli.max_bytes)?;
                } else {
                    let msg = format!(
                        "unpacked {} ({}) to {}\n",
                        plural(sum.files_extracted, "file", "files"),
                        fmt_bytes(sum.bytes_extracted),
                        sum.dest_dir
                    );
                    write_text_bounded(&msg, cli.max_bytes)?;
                }
            }
        }

        Commands::Verify {
            archives,
            jobs,
            mem_budget,
        } => {
            validate_jobs_arg(jobs)?;
            let mem_budget_bytes = parse_mem_budget_arg(mem_budget.as_deref())?;
            if archives.len() == 1 {
                let archive = &archives[0];
                match Archive::open(archive, Arc::clone(&registry)) {
                    Ok(arc) => {
                        let rep = arc.verify_detailed_with_budget(jobs, mem_budget_bytes)?;
                        if rep.ok {
                            if cli.json {
                                let payload = serde_json::json!({
                                    "path": archive.display().to_string(),
                                    "ok": true,
                                    "entries_checked": rep.entries_checked,
                                    "blocks_checked": rep.blocks_checked,
                                    "dicts_checked": rep.dicts_checked,
                                });
                                write_json_bounded(&payload, cli.max_bytes)?;
                            } else {
                                let msg = format!(
                                    "OK: verified {} entries, {} blocks, {} dicts in {}\n",
                                    rep.entries_checked,
                                    rep.blocks_checked,
                                    rep.dicts_checked,
                                    archive.display()
                                );
                                write_text_bounded(&msg, cli.max_bytes)?;
                            }
                        } else {
                            let summary = format_verify_issues(&rep.issues);
                            if cli.json {
                                let payload = serde_json::json!({
                                    "path": archive.display().to_string(),
                                    "ok": false,
                                    "code": "E_CORRUPT",
                                    "entries_checked": rep.entries_checked,
                                    "blocks_checked": rep.blocks_checked,
                                    "dicts_checked": rep.dicts_checked,
                                    "error": summary,
                                    "issues": rep.issues,
                                });
                                write_json_bounded(&payload, cli.max_bytes)?;
                                return Ok(ExitCode::FAILURE);
                            }
                            return Err(TfsError::Integrity(summary).into());
                        }
                    }
                    Err(e) => {
                        if cli.json {
                            let payload = serde_json::json!({
                                "path": archive.display().to_string(),
                                "ok": false,
                                "code": e.code(),
                                "error": e.to_string(),
                            });
                            write_json_bounded(&payload, cli.max_bytes)?;
                            return Ok(ExitCode::FAILURE);
                        }
                        return Err(e.into());
                    }
                }
            } else {
                let mut all_ok = true;
                let mut json_results = Vec::with_capacity(archives.len());
                let mut out_buf = String::new();
                for archive in &archives {
                    match Archive::open(archive, Arc::clone(&registry)) {
                        Ok(arc) => {
                            let rep = arc.verify_detailed_with_budget(jobs, mem_budget_bytes)?;
                            if rep.ok {
                                if cli.json {
                                    json_results.push(serde_json::json!({
                                        "path": archive.display().to_string(),
                                        "ok": true,
                                        "entries_checked": rep.entries_checked,
                                        "blocks_checked": rep.blocks_checked,
                                        "dicts_checked": rep.dicts_checked,
                                    }));
                                } else {
                                    let _ = writeln!(
                                        out_buf,
                                        "OK: verified {} entries, {} blocks, {} dicts in {}",
                                        rep.entries_checked,
                                        rep.blocks_checked,
                                        rep.dicts_checked,
                                        archive.display()
                                    );
                                }
                            } else {
                                all_ok = false;
                                let summary = format_verify_issues(&rep.issues);
                                if cli.json {
                                    json_results.push(serde_json::json!({
                                        "path": archive.display().to_string(),
                                        "ok": false,
                                        "code": "E_CORRUPT",
                                        "entries_checked": rep.entries_checked,
                                        "blocks_checked": rep.blocks_checked,
                                        "dicts_checked": rep.dicts_checked,
                                        "error": summary,
                                        "issues": rep.issues,
                                    }));
                                } else {
                                    let _ = writeln!(
                                        io::stderr(),
                                        "FAIL [E_CORRUPT]: {}: {summary}",
                                        archive.display()
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            all_ok = false;
                            if cli.json {
                                json_results.push(serde_json::json!({
                                    "path": archive.display().to_string(),
                                    "ok": false,
                                    "code": e.code(),
                                    "error": e.to_string(),
                                }));
                            } else {
                                let _ = writeln!(
                                    io::stderr(),
                                    "FAIL [{}]: {}: {e}",
                                    e.code(),
                                    archive.display()
                                );
                            }
                        }
                    }
                }
                if cli.json {
                    let payload = serde_json::json!({
                        "ok": all_ok,
                        "archives": json_results,
                    });
                    write_json_bounded(&payload, cli.max_bytes)?;
                } else if !out_buf.is_empty() {
                    write_text_bounded(&out_buf, cli.max_bytes)?;
                }
                if !all_ok {
                    return Ok(ExitCode::FAILURE);
                }
            }
        }

        Commands::Info { archives } => {
            if archives.len() == 1 {
                let arc = Archive::open(&archives[0], registry)?;
                let info = archive_info(&arc);
                if cli.json {
                    write_json_bounded(&serde_json::to_value(&info)?, cli.max_bytes)?;
                } else {
                    write_text_bounded(&render_archive_info(&info), cli.max_bytes)?;
                }
            } else {
                let mut infos = Vec::with_capacity(archives.len());
                for archive in &archives {
                    let arc = Archive::open(archive, Arc::clone(&registry))?;
                    infos.push(archive_info(&arc));
                }
                if cli.json {
                    write_json_bounded(&serde_json::json!({"archives": infos}), cli.max_bytes)?;
                } else {
                    let mut buf = String::new();
                    for (i, info) in infos.iter().enumerate() {
                        if i > 0 {
                            buf.push('\n');
                        }
                        buf.push_str(&render_archive_info(info));
                    }
                    write_text_bounded(&buf, cli.max_bytes)?;
                }
            }
        }

        Commands::Ls {
            archive,
            long,
            glob_args,
            kind,
            min_size,
            max_size,
            min_lines,
            max_lines,
        } => {
            let arc = Archive::open(&archive, registry)?;
            let list = find_entries(
                &arc,
                &FindFilter {
                    globs: glob_args.globs,
                    kind: kind.map(Into::into),
                    min_size,
                    max_size,
                    min_lines,
                    max_lines,
                },
            )?;
            if cli.json {
                write_json_bounded(&serde_json::json!({"entries": list}), cli.max_bytes)?;
            } else if long {
                let rows: Vec<Vec<String>> = list
                    .iter()
                    .map(|e| {
                        let lc = e
                            .line_count
                            .map(|n| format!("{n}L"))
                            .unwrap_or_else(|| "-".to_string());
                        let path = if e.dedup {
                            format!("{} [dedup]", e.path)
                        } else {
                            e.path.clone()
                        };
                        vec![fmt_bytes(e.raw_size), lc, e.kind.as_str().to_string(), path]
                    })
                    .collect();
                let formatted = format_aligned_rows(&rows, &[true, true, false, false], "");
                write_text_bounded(&formatted, cli.max_bytes)?;
            } else {
                let mut stdout = io::stdout().lock();
                let mut written = 0usize;
                let mut truncated = false;
                let total_entries = list.len();
                let mut shown = 0usize;
                for e in list {
                    let line = format!("{}\n", e.path);
                    if let Some(cap) = cli.max_bytes {
                        if written + line.len() > cap {
                            let rem = cap.saturating_sub(written);
                            if rem > 0 {
                                let safe = truncate_utf8(&line, rem);
                                stdout.write_all(safe.as_bytes())?;
                                written += safe.len();
                            }
                            truncated = true;
                            break;
                        }
                    }
                    stdout.write_all(line.as_bytes())?;
                    written += line.len();
                    shown += 1;
                }
                stdout.flush()?;
                if truncated {
                    let _ = writeln!(
                        io::stderr(),
                        "[tfs: stdout truncated at {written} bytes (--max-bytes) after {shown}/{total_entries} entries; filter with -g/--kind/--min-size]"
                    );
                }
            }
        }

        Commands::Cat { target } => {
            if cli.json {
                bail!("--json is not supported with `tfs cat` (use `head`/`tail`/`slice` for structured line output)");
            }
            let (arc_path, member) = parse_target(&target);
            let arc = Archive::open(&arc_path, registry)?;
            let (idx, entry) = arc.resolve_single_entry(member.as_deref())?;
            let raw_size = entry.raw_size;
            let stdout = io::stdout().lock();
            let written = cat_entry(&arc, idx, stdout, cli.max_bytes)?;
            if cli.max_bytes.is_some() && written < raw_size {
                let _ = writeln!(
                    io::stderr(),
                    "[tfs: stdout truncated at {written}/{raw_size} bytes (--max-bytes); page with `tfs slice -L START:END {target}`]"
                );
            }
        }

        Commands::Head {
            target,
            lines,
            line_numbers,
        } => {
            let (arc_path, member) = parse_target(&target);
            let arc = Archive::open(&arc_path, registry)?;
            let (idx, _) = arc.resolve_single_entry(member.as_deref())?;
            let out = head_lines(&arc, idx, lines)?;
            print_lines_bounded(&out, line_numbers, cli.json, cli.max_bytes, &target)?;
        }

        Commands::Tail {
            target,
            lines,
            line_numbers,
        } => {
            let (arc_path, member) = parse_target(&target);
            let arc = Archive::open(&arc_path, registry)?;
            let (idx, _) = arc.resolve_single_entry(member.as_deref())?;
            let out = tail_lines(&arc, idx, lines)?;
            print_lines_bounded(&out, line_numbers, cli.json, cli.max_bytes, &target)?;
        }

        Commands::Slice {
            target,
            lines,
            line_numbers,
        } => {
            let (arc_path, member) = parse_target(&target);
            let (start, end) = parse_line_range(&lines)?;
            let arc = Archive::open(&arc_path, registry)?;
            let (idx, _) = arc.resolve_single_entry(member.as_deref())?;
            let out = slice_lines(&arc, idx, start, end)?;
            print_lines_bounded(&out, line_numbers, cli.json, cli.max_bytes, &target)?;
        }

        Commands::Wc {
            target,
            glob_args,
            fast,
        } => {
            let (arc_path, member) = parse_target(&target);
            if member.is_some() && !glob_args.globs.is_empty() {
                bail!("cannot specify both an explicit archive member and --glob (-g)");
            }
            let arc = Archive::open(&arc_path, registry)?;
            let indices: Vec<usize> = if let Some(ref m) = member {
                vec![arc.resolve_single_entry(Some(m))?.0]
            } else if !glob_args.globs.is_empty() {
                find_entries(
                    &arc,
                    &FindFilter {
                        globs: glob_args.globs,
                        ..Default::default()
                    },
                )?
                .into_iter()
                .map(|e| e.index)
                .collect()
            } else {
                (0..arc.entries().len()).collect()
            };
            let stats = wc_entries(&arc, &indices, !fast)?;
            let mut tot_l = 0u64;
            let mut tot_w = 0u64;
            let mut tot_b = 0u64;
            for s in &stats {
                tot_l += s.lines;
                tot_b += s.bytes;
                if let Some(w) = s.words {
                    tot_w += w;
                }
            }
            if cli.json {
                let total = if fast {
                    serde_json::json!({"lines": tot_l, "bytes": tot_b})
                } else {
                    serde_json::json!({"lines": tot_l, "words": tot_w, "bytes": tot_b})
                };
                write_json_bounded(
                    &serde_json::json!({"files": stats, "total": total}),
                    cli.max_bytes,
                )?;
            } else {
                let mut rows: Vec<Vec<String>> = Vec::with_capacity(stats.len() + 1);
                for s in &stats {
                    if let Some(w) = s.words {
                        rows.push(vec![
                            s.lines.to_string(),
                            w.to_string(),
                            s.bytes.to_string(),
                            s.path.clone(),
                        ]);
                    } else {
                        rows.push(vec![
                            s.lines.to_string(),
                            s.bytes.to_string(),
                            s.path.clone(),
                        ]);
                    }
                }
                if stats.len() > 1 {
                    if !fast {
                        rows.push(vec![
                            tot_l.to_string(),
                            tot_w.to_string(),
                            tot_b.to_string(),
                            "total".to_string(),
                        ]);
                    } else {
                        rows.push(vec![
                            tot_l.to_string(),
                            tot_b.to_string(),
                            "total".to_string(),
                        ]);
                    }
                }
                let align: &[bool] = if !fast {
                    &[true, true, true, false]
                } else {
                    &[true, true, false]
                };
                let formatted = format_aligned_rows(&rows, align, "");
                write_text_bounded(&formatted, cli.max_bytes)?;
            }
        }

        Commands::Grep {
            pattern,
            target,
            fixed_strings,
            ignore_case,
            invert_match,
            count,
            context,
            before_context,
            after_context,
            files_with_matches,
            glob_args,
            max_matches,
        } => {
            if count && files_with_matches {
                bail!("cannot combine --count (-c) with --files-with-matches (-l)");
            }
            let (arc_path, member) = parse_target(&target);
            if member.is_some() && !glob_args.globs.is_empty() {
                bail!("cannot specify both an explicit archive member and --glob (-g)");
            }
            let arc = Archive::open(&arc_path, registry)?;
            let eff_before = if count { 0 } else { before_context.unwrap_or(context) };
            let eff_after = if count { 0 } else { after_context.unwrap_or(context) };
            let has_context = eff_before > 0 || eff_after > 0;
            let single_target = member.is_some() || arc.entries().len() == 1;

            let report = grep_archive(
                &arc,
                &GrepOptions {
                    pattern,
                    fixed_string: fixed_strings,
                    ignore_case,
                    context: if count { 0 } else { context },
                    before_context: if count { Some(0) } else { before_context },
                    after_context: if count { Some(0) } else { after_context },
                    invert_match,
                    files_with_matches,
                    max_matches,
                    globs: glob_args.globs,
                    member,
                },
            )?;

            let any_match = !report.matched_files.is_empty();

            if count {
                let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
                for m in &report.matches {
                    *counts.entry(m.path.as_str()).or_insert(0) += 1;
                }
                if cli.json {
                    let payload = serde_json::json!({
                        "counts": counts,
                        "total_matches": report.matches.len(),
                        "truncated": report.truncated,
                    });
                    write_json_bounded(&payload, cli.max_bytes)?;
                } else if single_target {
                    write_text_bounded(&format!("{}\n", report.matches.len()), cli.max_bytes)?;
                } else {
                    let mut buf = String::new();
                    for (path, cnt) in &counts {
                        let _ = writeln!(buf, "{path}:{cnt}");
                    }
                    write_text_bounded(&buf, cli.max_bytes)?;
                }
            } else if cli.json {
                write_json_bounded(&serde_json::to_value(&report)?, cli.max_bytes)?;
            } else if files_with_matches {
                let mut buf = String::new();
                for p in &report.matched_files {
                    let _ = writeln!(buf, "{p}");
                }
                write_text_bounded(&buf, cli.max_bytes)?;
            } else {
                let multi = !single_target;
                let rendered = render_grep_matches(&report.matches, multi, has_context);
                write_text_bounded(&rendered, cli.max_bytes)?;
            }

            // Q2 / U5: Standard grep/rg exit codes (0 = match found, 1 = no match)
            return Ok(if any_match {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            });
        }

        Commands::Schema { target } => {
            let (arc_path, member) = parse_target(&target);
            let arc = Archive::open(&arc_path, registry)?;
            let (idx, _) = arc.resolve_single_entry(member.as_deref())?;
            let schema = inspect_schema(&arc, idx)?;
            if cli.json {
                write_json_bounded(&serde_json::to_value(&schema)?, cli.max_bytes)?;
            } else {
                let mut buf = String::new();
                match schema {
                    EntrySchema::Tabular {
                        path,
                        delimiter,
                        columns,
                        row_count,
                        transform,
                        from_metadata_only,
                    } => {
                        let _ = writeln!(buf, "Path:      {path}");
                        let _ = writeln!(
                            buf,
                            "Format:    tabular (delimiter='{delimiter}', transform={transform}, metadata_only={from_metadata_only})"
                        );
                        if let Some(rc) = row_count {
                            let _ = writeln!(buf, "Rows:      {rc}");
                        }
                        let _ = writeln!(buf, "Columns ({}):", columns.len());
                        let rows: Vec<Vec<String>> = columns
                            .iter()
                            .enumerate()
                            .map(|(i, c)| vec![format!("[{i}]"), c.clone()])
                            .collect();
                        buf.push_str(&format_aligned_rows(&rows, &[true, false], "  "));
                    }
                    EntrySchema::Jsonl {
                        path,
                        keys,
                        schema_shapes,
                        line_count,
                        transform,
                        from_metadata_only,
                    } => {
                        let _ = writeln!(buf, "Path:      {path}");
                        let _ = writeln!(
                            buf,
                            "Format:    jsonl (transform={transform}, metadata_only={from_metadata_only})"
                        );
                        if let Some(lc) = line_count {
                            let _ = writeln!(buf, "Lines:     {lc}");
                        }
                        let _ = writeln!(buf, "Keys ({}): {}", keys.len(), keys.join(", "));
                        let _ = writeln!(buf, "Schema shapes ({}):", schema_shapes.len());
                        let rows: Vec<Vec<String>> = schema_shapes
                            .iter()
                            .take(12)
                            .enumerate()
                            .map(|(i, shape)| {
                                vec![format!("[{}]", i + 1), format!("{{{}}}", shape.join(", "))]
                            })
                            .collect();
                        buf.push_str(&format_aligned_rows(&rows, &[true, false], "  "));
                        if schema_shapes.len() > 12 {
                            let _ = writeln!(buf, "  ... ({} more shapes)", schema_shapes.len() - 12);
                        }
                    }
                }
                write_text_bounded(&buf, cli.max_bytes)?;
            }
        }

        Commands::Query {
            target,
            select,
            where_expr,
            limit,
            count,
            format,
            stats,
        } => {
            let parsed_select = parse_select_args(&select)?;
            let (arc_path, member) = parse_target(&target);
            let arc = Archive::open(&arc_path, registry)?;
            let (idx, _) = arc.resolve_single_entry(member.as_deref())?;
            let res = query_entry(
                &arc,
                idx,
                &QueryOptions {
                    select: parsed_select.clone(),
                    where_expr,
                    limit,
                },
            )?;
            if !parsed_select.is_empty() && !cli.json {
                if let Ok(EntrySchema::Tabular { columns, .. }) = inspect_schema(&arc, idx) {
                    let missing: Vec<&str> = parsed_select
                        .iter()
                        .filter(|s| !columns.iter().any(|c| c == *s))
                        .map(String::as_str)
                        .collect();
                    if !missing.is_empty() {
                        let preview: Vec<&str> = columns.iter().take(10).map(String::as_str).collect();
                        let more = if columns.len() > 10 {
                            format!(", ... (+{} more)", columns.len() - 10)
                        } else {
                            String::new()
                        };
                        let _ = writeln!(
                            io::stderr(),
                            "[tfs: warning: selected column(s) {:?} not found in schema (returned as null); available: {}{more}]",
                            missing,
                            preview.join(", ")
                        );
                    }
                }
            }

            if stats {
                eprintln!(
                    "[query: scanned={} matched={} blocks={}/{} column_pruned={}]",
                    res.stats.rows_scanned,
                    res.stats.rows_matched,
                    res.stats.blocks_read,
                    res.stats.blocks_total,
                    res.stats.column_pruned
                );
            }

            if count {
                if cli.json {
                    let payload = serde_json::json!({
                        "count": res.rows.len(),
                        "stats": res.stats,
                    });
                    write_json_bounded(&payload, cli.max_bytes)?;
                } else {
                    write_text_bounded(&format!("{}\n", res.rows.len()), cli.max_bytes)?;
                }
            } else if cli.json {
                write_json_bounded(&serde_json::to_value(&res)?, cli.max_bytes)?;
            } else {
                let mut out_buf = Vec::new();
                match format {
                    QueryFormat::Jsonl => {
                        for row in &res.rows {
                            out_buf.push(b'{');
                            for (i, (c, v)) in res.columns.iter().zip(row.iter()).enumerate() {
                                if i > 0 {
                                    out_buf.push(b',');
                                }
                                serde_json::to_writer(&mut out_buf, c)?;
                                out_buf.push(b':');
                                serde_json::to_writer(&mut out_buf, v)?;
                            }
                            out_buf.extend_from_slice(b"}\n");
                        }
                    }
                    QueryFormat::Csv => {
                        write_csv_row(&mut out_buf, &res.columns);
                        for row in &res.rows {
                            let strs: Vec<String> = row.iter().map(json_val_to_display).collect();
                            write_csv_row(&mut out_buf, &strs);
                        }
                    }
                    QueryFormat::Table => {
                        let safe_cols: Vec<String> = res
                            .columns
                            .iter()
                            .map(|c| sanitize_table_cell(c))
                            .collect();
                        let str_rows: Vec<Vec<String>> = res
                            .rows
                            .iter()
                            .map(|r| {
                                r.iter()
                                    .map(|v| sanitize_table_cell(&json_val_to_display(v)))
                                    .collect()
                            })
                            .collect();
                        let mut widths: Vec<usize> = safe_cols
                            .iter()
                            .map(|c| c.chars().count())
                            .collect();
                        for r in &str_rows {
                            for (i, cell) in r.iter().enumerate() {
                                if i < widths.len() {
                                    widths[i] = widths[i].max(cell.chars().count().min(48));
                                }
                            }
                        }
                        let last_col = safe_cols.len().saturating_sub(1);
                        for (i, c) in safe_cols.iter().enumerate() {
                            if i > 0 {
                                out_buf.extend_from_slice(b" | ");
                            }
                            out_buf.extend_from_slice(c.as_bytes());
                            if i < last_col {
                                for _ in c.chars().count()..widths[i] {
                                    out_buf.push(b' ');
                                }
                            }
                        }
                        out_buf.push(b'\n');
                        for (i, &w) in widths.iter().enumerate() {
                            if i > 0 {
                                out_buf.extend_from_slice(b"-+-");
                            }
                            for _ in 0..w {
                                out_buf.push(b'-');
                            }
                        }
                        out_buf.push(b'\n');
                        for r in &str_rows {
                            for (i, cell) in r.iter().enumerate() {
                                if i > 0 {
                                    out_buf.extend_from_slice(b" | ");
                                }
                                out_buf.extend_from_slice(cell.as_bytes());
                                if i < last_col {
                                    let w = widths.get(i).copied().unwrap_or(0);
                                    for _ in cell.chars().count()..w {
                                        out_buf.push(b' ');
                                    }
                                }
                            }
                            out_buf.push(b'\n');
                        }
                    }
                }
                let text = String::from_utf8_lossy(&out_buf);
                write_text_bounded(&text, cli.max_bytes)?;
            }
        }

        Commands::Help { topic } => {
            if cli.json {
                let schema = cli_schema_json();
                if let Some(ref t) = topic {
                    if let Some(txt) = help_topic_text(t) {
                        let payload = serde_json::json!({
                            "topic": normalize_help_topic(t),
                            "content": txt,
                        });
                        write_json_bounded(&payload, cli.max_bytes)?;
                    } else if let Some(cmd_obj) = schema["commands"].as_array().and_then(|arr| {
                        arr.iter().find(|c| {
                            c["name"].as_str() == Some(t.as_str())
                                || c.get("aliases")
                                    .and_then(|a| a.as_array())
                                    .is_some_and(|al| al.iter().any(|x| x.as_str() == Some(t.as_str())))
                        })
                    }) {
                        write_json_bounded(cmd_obj, cli.max_bytes)?;
                    } else {
                        bail!("unknown help topic or command '{t}' (valid topics: python, query, json, globs, transforms, exit-codes)");
                    }
                } else {
                    write_json_bounded(&schema, cli.max_bytes)?;
                }
            } else if let Some(ref t) = topic {
                if let Some(txt) = help_topic_text(t) {
                    write_text_bounded(txt, cli.max_bytes)?;
                } else {
                    let mut root = Cli::command();
                    if let Some(sc) = root.find_subcommand_mut(t) {
                        let help_str = sc.render_long_help().to_string();
                        write_text_bounded(&help_str, cli.max_bytes)?;
                    } else {
                        bail!("unknown help topic or command '{t}' (valid topics: python, query, json, globs, transforms, exit-codes)");
                    }
                }
            } else {
                let mut root = Cli::command();
                let help_str = root.render_help().to_string();
                write_text_bounded(&help_str, cli.max_bytes)?;
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn json_val_to_display(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn write_csv_row(out: &mut Vec<u8>, cells: &[String]) {
    for (i, c) in cells.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        if c.contains(',') || c.contains('"') || c.contains('\n') || c.contains('\r') {
            out.push(b'"');
            out.extend_from_slice(c.replace('"', "\"\"").as_bytes());
            out.push(b'"');
        } else {
            out.extend_from_slice(c.as_bytes());
        }
    }
    out.push(b'\n');
}
