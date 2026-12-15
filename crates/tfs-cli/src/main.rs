use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use tfs_core::container::pack_paths;
use tfs_core::ops::{
    archive_info, cat_entry, find_entries, grep_archive, head_lines, slice_lines, tail_lines,
    unpack_archive_with_options, wc_entries, FindFilter, GrepOptions,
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
    Log,
    Frontcode,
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
            CliTransform::Log => TransformPolicy::LogTemplate,
            CliTransform::Frontcode => TransformPolicy::FrontCode,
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

        /// Output .tfs archive path (required unless --per-file is set)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Compress each input file 1-to-1 into <file>.tfs
        #[arg(long)]
        per_file: bool,

        /// Compression codec adapter ID (zstd, lz4, xz, store)
        #[arg(long, default_value = "zstd")]
        codec: String,

        /// Codec compression level (codec-specific default if omitted)
        #[arg(long)]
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

        /// Optional glob pattern(s) restricting which entries to extract
        globs: Vec<String>,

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

    /// List entries inside a .tfs archive
    Ls {
        /// Archive path (.tfs)
        archive: PathBuf,

        /// Optional glob pattern
        glob: Option<String>,

        /// Long listing format (size, lines, kind, dedup, path)
        #[arg(short = 'l', long)]
        long: bool,
    },

    /// Search archive metadata by glob, content kind, or size
    Find {
        /// Archive path (.tfs)
        archive: PathBuf,

        /// Glob pattern(s) matching entry path or filename
        #[arg(long = "name")]
        names: Vec<String>,

        /// Filter by content-sniffed kind
        #[arg(long, value_enum)]
        kind: Option<CliKind>,

        /// Minimum uncompressed size in bytes
        #[arg(long)]
        min_size: Option<u64>,

        /// Maximum uncompressed size in bytes
        #[arg(long)]
        max_size: Option<u64>,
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

        /// Optional glob filter when targeting a multi-file bundle
        #[arg(long)]
        glob: Vec<String>,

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

        /// Lines of before/after context
        #[arg(short = 'C', long, default_value_t = 0)]
        context: usize,

        /// Only print names of files with matches
        #[arg(short = 'l', long)]
        files_with_matches: bool,

        /// Restrict search to members matching glob(s)
        #[arg(long)]
        glob: Vec<String>,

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
/// while safely preserving archive paths that exist directly on disk.
fn parse_target(raw: &str) -> (PathBuf, Option<String>) {
    let p = Path::new(raw);
    if p.exists() {
        return (p.to_path_buf(), None);
    }
    if let Some(idx) = raw.find(".tfs:") {
        let arc = &raw[..idx + 4];
        let mem = &raw[idx + 5..];
        return (PathBuf::from(arc), Some(mem.to_string()));
    }
    if let Some((left, right)) = raw.rsplit_once(':') {
        if Path::new(left).exists() {
            return (PathBuf::from(left), Some(right.to_string()));
        }
    }
    (PathBuf::from(raw), None)
}

fn parse_line_range(spec: &str) -> Result<(u64, Option<u64>)> {
    let (a, b) = spec
        .split_once(':')
        .with_context(|| format!("invalid --lines range '{spec}' (expected START:END)"))?;
    let start = if a.is_empty() {
        1
    } else {
        a.parse::<u64>()
            .with_context(|| format!("invalid start line '{a}'"))?
            .max(1)
    };
    let end = if b.is_empty() {
        None
    } else {
        Some(
            b.parse::<u64>()
                .with_context(|| format!("invalid end line '{b}'"))?,
        )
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

fn print_lines_bounded(
    lines: &[(u64, String)],
    line_numbers: bool,
    as_json: bool,
    max_bytes: Option<usize>,
) -> Result<()> {
    if as_json {
        let out = serde_json::to_string_pretty(lines)?;
        write_bounded(out.as_bytes(), max_bytes)?;
        write_newline()?;
        return Ok(());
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
                    stdout.write_all(&formatted.as_bytes()[..rem])?;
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

fn write_newline() -> Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}

fn write_bounded(bytes: &[u8], max_bytes: Option<usize>) -> Result<()> {
    let mut stdout = io::stdout().lock();
    match max_bytes {
        Some(cap) if bytes.len() > cap => stdout.write_all(&bytes[..cap])?,
        _ => stdout.write_all(bytes)?,
    }
    stdout.flush()?;
    Ok(())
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

fn main() -> Result<()> {
    match run() {
        Ok(()) => Ok(()),
        Err(e) if is_broken_pipe(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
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
            let mut stdout = io::stdout().lock();
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&list)?)?;
            } else {
                for item in list {
                    writeln!(
                        stdout,
                        "{}\tdict={}",
                        item["id"].as_str().unwrap_or(""),
                        item["supports_dict"]
                    )?;
                }
            }
            stdout.flush()?;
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
                solid_block_size: block_size_kib * 1024,
                large_chunk_size: chunk_size_kib * 1024,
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
                let mut stdout = io::stdout().lock();
                if cli.json {
                    writeln!(stdout, "{}", serde_json::to_string_pretty(&summaries)?)?;
                } else {
                    for s in summaries {
                        writeln!(
                            stdout,
                            "packed {} ({} -> {}, {:.2}x)",
                            s.output_path,
                            fmt_bytes(s.raw_bytes),
                            fmt_bytes(s.archive_bytes),
                            s.ratio
                        )?;
                    }
                }
                stdout.flush()?;
            } else {
                let out_path = output.context("--output <file.tfs> is required unless --per-file is set")?;
                let sum = pack_paths(&inputs, &out_path, registry, &opts)?;
                let mut stdout = io::stdout().lock();
                if cli.json {
                    writeln!(stdout, "{}", serde_json::to_string_pretty(&sum)?)?;
                } else {
                    writeln!(
                        stdout,
                        "packed {} entries (dedup: {}) into {} | {} -> {} ({:.2}x) | {} blocks, {} dicts",
                        sum.entries,
                        sum.dedup_entries,
                        sum.output_path,
                        fmt_bytes(sum.raw_bytes),
                        fmt_bytes(sum.archive_bytes),
                        sum.ratio,
                        sum.blocks,
                        sum.dicts
                    )?;
                }
                stdout.flush()?;
            }
        }

        Commands::Unpack {
            archive,
            globs,
            output,
            no_verify,
            force,
        } => {
            let arc = Archive::open(&archive, registry)?;
            let sum = unpack_archive_with_options(&arc, &output, &globs, !no_verify, force)?;
            let mut stdout = io::stdout().lock();
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&sum)?)?;
            } else {
                writeln!(
                    stdout,
                    "unpacked {} files ({}) to {}",
                    sum.files_extracted,
                    fmt_bytes(sum.bytes_extracted),
                    sum.dest_dir
                )?;
            }
            stdout.flush()?;
        }

        Commands::Verify { archive } => {
            let arc = Archive::open(&archive, registry)?;
            let rep = arc.verify()?;
            let mut stdout = io::stdout().lock();
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&rep)?)?;
            } else {
                writeln!(
                    stdout,
                    "OK: verified {} entries, {} blocks, {} dicts in {}",
                    rep.entries_checked,
                    rep.blocks_checked,
                    rep.dicts_checked,
                    archive.display()
                )?;
            }
            stdout.flush()?;
        }

        Commands::Info { archive } => {
            let arc = Archive::open(&archive, registry)?;
            let info = archive_info(&arc);
            let mut stdout = io::stdout().lock();
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&info)?)?;
            } else {
                writeln!(stdout, "Archive:  {}", info.path)?;
                writeln!(
                    stdout,
                    "Format:   v{} ({}) | default codec: {}",
                    info.format_version, info.creator, info.default_codec
                )?;
                writeln!(
                    stdout,
                    "Size:     {} -> {} ({:.2}x)",
                    fmt_bytes(info.raw_bytes),
                    fmt_bytes(info.archive_bytes),
                    info.ratio
                )?;
                writeln!(
                    stdout,
                    "Layout:   {} entries ({} dedup), {} blocks, {} dicts",
                    info.entries, info.dedup_entries, info.blocks, info.dicts
                )?;
                if !info.by_kind.is_empty() {
                    writeln!(stdout, "Kinds:")?;
                    for (k, ks) in &info.by_kind {
                        writeln!(stdout, "  {k:10} {:6} files  {}", ks.files, fmt_bytes(ks.raw_bytes))?;
                    }
                }
                if !info.by_transform.is_empty() {
                    writeln!(stdout, "Transforms:")?;
                    for (t, cnt) in &info.by_transform {
                        writeln!(stdout, "  {t:12} {:6} chunks", cnt)?;
                    }
                }
                if !info.by_codec.is_empty() {
                    writeln!(stdout, "Codecs:")?;
                    for (c, cs) in &info.by_codec {
                        let r = if cs.comp_bytes > 0 {
                            cs.raw_bytes as f64 / cs.comp_bytes as f64
                        } else {
                            0.0
                        };
                        writeln!(
                            stdout,
                            "  {c:10} {:6} blocks  {} -> {} ({:.2}x)",
                            cs.blocks,
                            fmt_bytes(cs.raw_bytes),
                            fmt_bytes(cs.comp_bytes),
                            r
                        )?;
                    }
                }
            }
            stdout.flush()?;
        }

        Commands::Ls {
            archive,
            glob,
            long,
        } => {
            let arc = Archive::open(&archive, registry)?;
            let globs = glob.into_iter().collect();
            let list = find_entries(
                &arc,
                &FindFilter {
                    globs,
                    ..Default::default()
                },
            )?;
            if cli.json {
                let s = serde_json::to_string_pretty(&list)?;
                write_bounded(s.as_bytes(), cli.max_bytes)?;
                write_newline()?;
            } else if long {
                let mut stdout = io::stdout().lock();
                for e in list {
                    let lc = e
                        .line_count
                        .map(|n| format!("{n:>8}L"))
                        .unwrap_or_else(|| "       - ".to_string());
                    let dup = if e.dedup { " [dedup]" } else { "" };
                    writeln!(
                        stdout,
                        "{:>10}  {}  {:8}  {}{}",
                        fmt_bytes(e.raw_size),
                        lc,
                        e.kind.as_str(),
                        e.path,
                        dup
                    )?;
                }
                stdout.flush()?;
            } else {
                let mut stdout = io::stdout().lock();
                for e in list {
                    writeln!(stdout, "{}", e.path)?;
                }
                stdout.flush()?;
            }
        }

        Commands::Find {
            archive,
            names,
            kind,
            min_size,
            max_size,
        } => {
            let arc = Archive::open(&archive, registry)?;
            let list = find_entries(
                &arc,
                &FindFilter {
                    globs: names,
                    kind: kind.map(Into::into),
                    min_size,
                    max_size,
                },
            )?;
            if cli.json {
                let s = serde_json::to_string_pretty(&list)?;
                write_bounded(s.as_bytes(), cli.max_bytes)?;
                write_newline()?;
            } else {
                let mut stdout = io::stdout().lock();
                for e in list {
                    writeln!(stdout, "{}\t{}\t{}", e.path, e.raw_size, e.kind.as_str())?;
                }
                stdout.flush()?;
            }
        }

        Commands::Cat { target } => {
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

        Commands::Wc { target, glob, fast } => {
            let (arc_path, member) = parse_target(&target);
            let arc = Archive::open(&arc_path, registry)?;
            let indices: Vec<usize> = if let Some(ref m) = member {
                vec![arc.resolve_single_entry(Some(m))?.0]
            } else if !glob.is_empty() {
                find_entries(
                    &arc,
                    &FindFilter {
                        globs: glob,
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
            let mut stdout = io::stdout().lock();
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&stats)?)?;
            } else {
                let mut tot_l = 0u64;
                let mut tot_w = 0u64;
                let mut tot_b = 0u64;
                for s in &stats {
                    tot_l += s.lines;
                    tot_b += s.bytes;
                    if let Some(w) = s.words {
                        tot_w += w;
                        writeln!(stdout, "{:>8} {:>10} {:>10} {}", s.lines, w, s.bytes, s.path)?;
                    } else {
                        writeln!(stdout, "{:>8} {:>10} {}", s.lines, s.bytes, s.path)?;
                    }
                }
                if stats.len() > 1 {
                    if !fast {
                        writeln!(stdout, "{:>8} {:>10} {:>10} total", tot_l, tot_w, tot_b)?;
                    } else {
                        writeln!(stdout, "{:>8} {:>10} total", tot_l, tot_b)?;
                    }
                }
            }
            stdout.flush()?;
        }

        Commands::Grep {
            pattern,
            target,
            fixed_strings,
            ignore_case,
            context,
            files_with_matches,
            glob,
            max_matches,
        } => {
            let (arc_path, member) = parse_target(&target);
            let arc = Archive::open(&arc_path, registry)?;
            let report = grep_archive(
                &arc,
                &GrepOptions {
                    pattern,
                    fixed_string: fixed_strings,
                    ignore_case,
                    context,
                    files_with_matches,
                    max_matches,
                    globs: glob,
                    member,
                },
            )?;
            if cli.json {
                let s = serde_json::to_string_pretty(&report)?;
                write_bounded(s.as_bytes(), cli.max_bytes)?;
                write_newline()?;
            } else if files_with_matches {
                let mut stdout = io::stdout().lock();
                for p in &report.matched_files {
                    writeln!(stdout, "{p}")?;
                }
                stdout.flush()?;
            } else {
                let multi = arc.entries().len() > 1;
                let mut written = 0usize;
                let mut stdout = io::stdout().lock();
                for m in &report.matches {
                    let mut chunk = String::new();
                    for (ln, txt) in &m.before {
                        if multi {
                            chunk.push_str(&format!("{}-{ln}-{txt}\n", m.path));
                        } else {
                            chunk.push_str(&format!("{ln}-{txt}\n"));
                        }
                    }
                    if multi {
                        chunk.push_str(&format!("{}:{}:{}\n", m.path, m.line_number, m.text));
                    } else {
                        chunk.push_str(&format!("{}:{}\n", m.line_number, m.text));
                    }
                    for (ln, txt) in &m.after {
                        if multi {
                            chunk.push_str(&format!("{}-{ln}-{txt}\n", m.path));
                        } else {
                            chunk.push_str(&format!("{ln}-{txt}\n"));
                        }
                    }
                    if let Some(cap) = cli.max_bytes {
                        if written + chunk.len() > cap {
                            break;
                        }
                    }
                    stdout.write_all(chunk.as_bytes())?;
                    written += chunk.len();
                }
                stdout.flush()?;
            }
        }

        Commands::Schema { target } => {
            let (arc_path, member) = parse_target(&target);
            let arc = Archive::open(&arc_path, registry)?;
            let (idx, _) = arc.resolve_single_entry(member.as_deref())?;
            let schema = inspect_schema(&arc, idx)?;
            if cli.json {
                let s = serde_json::to_string_pretty(&schema)?;
                write_bounded(s.as_bytes(), cli.max_bytes)?;
                write_newline()?;
            } else {
                let mut stdout = io::stdout().lock();
                match schema {
                    EntrySchema::Tabular {
                        path,
                        delimiter,
                        columns,
                        row_count,
                        transform,
                        from_metadata_only,
                    } => {
                        writeln!(stdout, "Path:      {path}")?;
                        writeln!(
                            stdout,
                            "Format:    tabular (delimiter='{delimiter}', transform={transform}, metadata_only={from_metadata_only})"
                        )?;
                        if let Some(rc) = row_count {
                            writeln!(stdout, "Rows:      {rc}")?;
                        }
                        writeln!(stdout, "Columns ({}):", columns.len())?;
                        for (i, c) in columns.iter().enumerate() {
                            writeln!(stdout, "  [{i}] {c}")?;
                        }
                    }
                    EntrySchema::Jsonl {
                        path,
                        keys,
                        schema_shapes,
                        line_count,
                        transform,
                        from_metadata_only,
                    } => {
                        writeln!(stdout, "Path:      {path}")?;
                        writeln!(
                            stdout,
                            "Format:    jsonl (transform={transform}, metadata_only={from_metadata_only})"
                        )?;
                        if let Some(lc) = line_count {
                            writeln!(stdout, "Lines:     {lc}")?;
                        }
                        writeln!(stdout, "Keys ({}): {}", keys.len(), keys.join(", "))?;
                        writeln!(stdout, "Schema shapes ({}):", schema_shapes.len())?;
                        for (i, shape) in schema_shapes.iter().take(12).enumerate() {
                            writeln!(stdout, "  [{}] {{{}}}", i + 1, shape.join(", "))?;
                        }
                        if schema_shapes.len() > 12 {
                            writeln!(stdout, "  ... ({} more shapes)", schema_shapes.len() - 12)?;
                        }
                    }
                }
                stdout.flush()?;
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
                let s = serde_json::to_string_pretty(&res)?;
                write_bounded(s.as_bytes(), cli.max_bytes)?;
                write_newline()?;
            } else {
                let mut out_buf = Vec::new();
                match format {
                    QueryFormat::Jsonl => {
                        for row in &res.rows {
                            let mut obj = serde_json::Map::with_capacity(res.columns.len());
                            for (c, v) in res.columns.iter().zip(row.iter()) {
                                obj.insert(c.clone(), v.clone());
                            }
                            let line = serde_json::to_string(&serde_json::Value::Object(obj))?;
                            out_buf.extend_from_slice(line.as_bytes());
                            out_buf.push(b'\n');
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
                        let mut widths: Vec<usize> = res.columns.iter().map(|c| c.len()).collect();
                        for r in &str_rows {
                            for (i, cell) in r.iter().enumerate() {
                                if i < widths.len() {
                                    widths[i] = widths[i].max(cell.len().min(48));
                                }
                            }
                        }
                        // Header
                        for (i, c) in res.columns.iter().enumerate() {
                            if i > 0 {
                                out_buf.extend_from_slice(b" | ");
                            }
                            let pad = format!("{:<width$}", c, width = widths[i]);
                            out_buf.extend_from_slice(pad.as_bytes());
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
                                let w = widths.get(i).copied().unwrap_or(0);
                                let pad = format!("{:<width$}", cell, width = w);
                                out_buf.extend_from_slice(pad.as_bytes());
                            }
                            out_buf.push(b'\n');
                        }
                    }
                }
                write_bounded(&out_buf, cli.max_bytes)?;
            }
        }
    }

    Ok(())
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
