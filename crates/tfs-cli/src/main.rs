use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use tfs_core::container::pack_paths;
use tfs_core::ops::{
    archive_info, cat_entry, find_entries, grep_archive, head_lines, slice_lines, tail_lines,
    unpack_archive_with_options, wc_entries, FindFilter, GrepMatch, GrepOptions,
};
use tfs_core::{
    inspect_schema, query_entry, Archive, CodecOptions, CodecRegistry, DetectedKind, EntrySchema,
    PackOptions, QueryOptions, RoundtripMode, TransformPolicy,
};

#[derive(Parser)]
#[command(
    name = "tfs",
    version,
    about = "Text Files Saver — format-aware compression & querying for text and structured data",
    after_help = "PIPING:\n  Like `zstd -dc | <tool>`, you can stream any archive member directly into external\n  shell tools with `tfs cat`:\n    tfs cat app.log.tfs | rg ERROR\n    tfs cat bundle.tfs:data/events.jsonl | jq '.type'\n    tfs query data.csv.tfs --select id,latency_ms --format csv | awk -F, '...'"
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
enum CliTransform {
    Auto,
    Raw,
    Tabular,
    Jsonl,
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

    /// Pack one or more files or directory trees into a .tfs archive
    Pack {
        /// Input file(s) or directory path(s)
        #[arg(required = true)]
        inputs: Vec<PathBuf>,

        /// Output .tfs archive path (defaults to <input>.tfs for a single input)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Compress each input file 1-to-1 into <file>.tfs
        #[arg(long)]
        per_file: bool,

        /// Compression codec adapter ID (zstd, lz4, xz, store)
        #[arg(long, default_value = "zstd")]
        codec: String,

        /// Codec compression level (codec-specific default if omitted)
        #[arg(long, allow_hyphen_values = true)]
        level: Option<i32>,

        /// Round-trip mode: strict (byte-exact SHA-256) or semantic
        #[arg(long, value_enum, default_value = "strict")]
        mode: CliMode,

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
    },

    /// Unpack all or glob-filtered entries from a .tfs archive
    Unpack {
        /// Archive path (.tfs)
        archive: PathBuf,

        #[command(flatten)]
        glob_args: GlobArgs,

        /// Destination directory
        #[arg(short, long, default_value = ".")]
        output: PathBuf,

        /// Skip SHA-256 verification during extraction
        #[arg(long)]
        no_verify: bool,

        /// Overwrite existing files at the destination
        #[arg(short = 'f', long)]
        force: bool,
    },

    /// Verify block CRC32 checksums and strict SHA-256 digests
    Verify {
        /// Archive path (.tfs)
        archive: PathBuf,
    },

    /// Show archive statistics, compression ratio, codecs, and content kinds
    Info {
        /// Archive path (.tfs)
        archive: PathBuf,
    },

    /// List and filter entries inside a .tfs archive (alias: find)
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
        #[arg(long)]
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
    Schema {
        /// Target archive or `archive.tfs:member`
        target: String,
    },

    /// Run a column/field-pruned structured query over CSV/TSV or JSONL
    Query {
        /// Target archive or `archive.tfs:member`
        target: String,

        /// Comma-separated columns or dotted JSONL fields to select (default: all)
        #[arg(short = 's', long = "select", value_delimiter = ',')]
        select: Vec<String>,

        /// Filter expression (e.g. "site == 'om1' and latency_ms > 500")
        #[arg(short = 'w', long = "where")]
        where_expr: Option<String>,

        /// Return at most N matching rows
        #[arg(short = 'n', long)]
        limit: Option<usize>,

        /// Output format (ignored when global --json is set)
        #[arg(short = 'f', long, value_enum, default_value = "table")]
        format: QueryFormat,

        /// Print query execution & column-pruning stats to stderr
        #[arg(long)]
        stats: bool,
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
    if cap >= 2 {
        return write_text_bounded("{}", None);
    }
    Ok(())
}

fn print_lines_bounded(
    lines: &[(u64, String)],
    line_numbers: bool,
    as_json: bool,
    max_bytes: Option<usize>,
) -> Result<()> {
    if as_json {
        return write_json_bounded(&serde_json::to_value(lines)?, max_bytes);
    }
    let mut written = 0usize;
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
                }
                break;
            }
        }
        stdout.write_all(formatted.as_bytes())?;
        written += formatted.len();
    }
    stdout.flush()?;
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    let is_grep = matches!(cli.command, Commands::Grep { .. });
    match run(cli) {
        Ok(code) => code,
        Err(e) if is_broken_pipe(&e) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(io::stderr(), "Error: {e:#}");
            if is_grep {
                // Q2 / U5: Standard grep/rg exit code 2 on error
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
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
                    serde_json::json!({"id": id, "supports_dict": dict})
                })
                .collect();
            if cli.json {
                write_json_bounded(&serde_json::to_value(&list)?, cli.max_bytes)?;
            } else {
                let rows: Vec<Vec<String>> = list
                    .iter()
                    .map(|item| {
                        vec![
                            item["id"].as_str().unwrap_or("").to_string(),
                            format!("dict={}", item["supports_dict"]),
                        ]
                    })
                    .collect();
                let formatted = format_aligned_rows(&rows, &[false, false], "");
                write_text_bounded(&formatted, cli.max_bytes)?;
            }
        }

        Commands::Pack {
            inputs,
            output,
            per_file,
            codec,
            level,
            mode,
            transform,
            prefer_queryable,
            block_size_kib,
            chunk_size_kib,
            no_dict,
            verify,
        } => {
            if per_file && output.is_some() {
                bail!("cannot combine --per-file with --output (-o)");
            }
            if block_size_kib == 0 {
                bail!("--block-size-kib must be >= 1");
            }
            if chunk_size_kib == 0 {
                bail!("--chunk-size-kib must be >= 1");
            }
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
                transform_policy: transform.into(),
                prefer_queryable,
                solid_block_size,
                large_chunk_size,
                enable_dict: !no_dict,
                verify_after_write: verify,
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
                    write_json_bounded(&serde_json::to_value(&summaries)?, cli.max_bytes)?;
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
                if cli.json {
                    write_json_bounded(&serde_json::to_value(&sum)?, cli.max_bytes)?;
                } else {
                    let msg = format!(
                        "packed {} entries (dedup: {}) into {} | {} -> {} ({:.2}x) | {} blocks, {} dicts\n",
                        sum.entries,
                        sum.dedup_entries,
                        sum.output_path,
                        fmt_bytes(sum.raw_bytes),
                        fmt_bytes(sum.archive_bytes),
                        sum.ratio,
                        sum.blocks,
                        sum.dicts
                    );
                    write_text_bounded(&msg, cli.max_bytes)?;
                }
            }
        }

        Commands::Unpack {
            archive,
            glob_args,
            output,
            no_verify,
            force,
        } => {
            let arc = Archive::open(&archive, registry)?;
            let sum = unpack_archive_with_options(&arc, &output, &glob_args.globs, !no_verify, force)?;
            if cli.json {
                write_json_bounded(&serde_json::to_value(&sum)?, cli.max_bytes)?;
            } else {
                let msg = format!(
                    "unpacked {} files ({}) to {}\n",
                    sum.files_extracted,
                    fmt_bytes(sum.bytes_extracted),
                    sum.dest_dir
                );
                write_text_bounded(&msg, cli.max_bytes)?;
            }
        }

        Commands::Verify { archive } => {
            let arc = Archive::open(&archive, registry)?;
            let rep = arc.verify()?;
            if cli.json {
                write_json_bounded(&serde_json::to_value(&rep)?, cli.max_bytes)?;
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
        }

        Commands::Info { archive } => {
            let arc = Archive::open(&archive, registry)?;
            let info = archive_info(&arc);
            if cli.json {
                write_json_bounded(&serde_json::to_value(&info)?, cli.max_bytes)?;
            } else {
                let mut buf = String::new();
                let _ = writeln!(buf, "Archive:  {}", info.path);
                let _ = writeln!(
                    buf,
                    "Format:   v{} ({}) | default codec: {}",
                    info.format_version, info.creator, info.default_codec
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
                write_text_bounded(&buf, cli.max_bytes)?;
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
                write_json_bounded(&serde_json::to_value(&list)?, cli.max_bytes)?;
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
                for e in list {
                    let line = format!("{}\n", e.path);
                    if let Some(cap) = cli.max_bytes {
                        if written + line.len() > cap {
                            let rem = cap.saturating_sub(written);
                            if rem > 0 {
                                stdout.write_all(truncate_utf8(&line, rem).as_bytes())?;
                            }
                            break;
                        }
                    }
                    stdout.write_all(line.as_bytes())?;
                    written += line.len();
                }
                stdout.flush()?;
            }
        }

        Commands::Cat { target } => {
            if cli.json {
                bail!("--json is not supported with `tfs cat` (use `head`/`tail`/`slice` for structured line output)");
            }
            let (arc_path, member) = parse_target(&target);
            let arc = Archive::open(&arc_path, registry)?;
            let (idx, _) = arc.resolve_single_entry(member.as_deref())?;
            let stdout = io::stdout().lock();
            cat_entry(&arc, idx, stdout, cli.max_bytes)?;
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
            print_lines_bounded(&out, line_numbers, cli.json, cli.max_bytes)?;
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
            print_lines_bounded(&out, line_numbers, cli.json, cli.max_bytes)?;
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
            print_lines_bounded(&out, line_numbers, cli.json, cli.max_bytes)?;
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
            if cli.json {
                write_json_bounded(&serde_json::to_value(&stats)?, cli.max_bytes)?;
            } else {
                let mut rows: Vec<Vec<String>> = Vec::with_capacity(stats.len() + 1);
                let mut tot_l = 0u64;
                let mut tot_w = 0u64;
                let mut tot_b = 0u64;
                for s in &stats {
                    tot_l += s.lines;
                    tot_b += s.bytes;
                    if let Some(w) = s.words {
                        tot_w += w;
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
            format,
            stats,
        } => {
            let (arc_path, member) = parse_target(&target);
            let arc = Archive::open(&arc_path, registry)?;
            let (idx, _) = arc.resolve_single_entry(member.as_deref())?;
            let res = query_entry(
                &arc,
                idx,
                &QueryOptions {
                    select,
                    where_expr,
                    limit,
                },
            )?;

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

            if cli.json {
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
                        let str_rows: Vec<Vec<String>> = res
                            .rows
                            .iter()
                            .map(|r| r.iter().map(json_val_to_display).collect())
                            .collect();
                        let mut widths: Vec<usize> = res
                            .columns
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
                        let last_col = res.columns.len().saturating_sub(1);
                        for (i, c) in res.columns.iter().enumerate() {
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
