use serde::{Deserialize, Serialize};

/// Content-sniffed file kind (independent of filename extension).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectedKind {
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

impl DetectedKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tabular => "tabular",
            Self::Jsonl => "jsonl",
            Self::Json => "json",
            Self::Log => "log",
            Self::Toml => "toml",
            Self::Yaml => "yaml",
            Self::Markdown => "markdown",
            Self::Text => "text",
            Self::Binary => "binary",
        }
    }

    pub fn is_text(&self) -> bool {
        !matches!(self, Self::Binary)
    }
}

/// Sniff content from the initial prefix (typically up to 64 KB) of a file.
pub fn sniff_content(sample: &[u8], path_hint: Option<&str>) -> DetectedKind {
    if sample.is_empty() {
        return DetectedKind::Text;
    }

    // 1. Binary check: NUL byte or high ratio of non-UTF-8 / control bytes
    let inspect_len = sample.len().min(64 * 1024);
    let slice = &sample[..inspect_len];
    if memchr::memchr(0, slice).is_some() {
        return DetectedKind::Binary;
    }
    let text = match std::str::from_utf8(slice) {
        Ok(s) => s,
        Err(e) => {
            // Allow truncated multi-byte UTF-8 sequence right at the 64KB boundary
            let valid_up_to = e.valid_up_to();
            if inspect_len - valid_up_to <= 4 && valid_up_to > 0 {
                std::str::from_utf8(&slice[..valid_up_to]).unwrap_or("")
            } else {
                return DetectedKind::Binary;
            }
        }
    };

    let mut non_empty_lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(32)
        .collect::<Vec<_>>();

    if non_empty_lines.is_empty() {
        return DetectedKind::Text;
    }

    // 2. JSONL check: multiple lines that each parse as JSON objects (catches JSONL inside .log!)
    if non_empty_lines.len() >= 2 && non_empty_lines[0].starts_with('{') {
        let mut parsed = 0usize;
        let check_n = non_empty_lines.len().min(10);
        for line in &non_empty_lines[..check_n] {
            if line.starts_with('{')
                && line.ends_with('}')
                && serde_json::from_str::<serde_json::Value>(line).is_ok()
            {
                parsed += 1;
            }
        }
        if parsed >= 2 && parsed * 10 >= check_n * 8 {
            return DetectedKind::Jsonl;
        }
    }

    // 3. Single JSON document check (handles both pretty-printed and minified >64KB JSON without extension)
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        match serde_json::from_str::<serde_json::Value>(trimmed) {
            Ok(_) => return DetectedKind::Json,
            Err(e) if sample.len() >= 64 * 1024 && e.is_eof() => {
                // Valid RFC 8259 prefix truncated strictly at the 64 KiB sniff window.
                // Respect explicit `.jsonl` / `.ndjson` extensions when line 1 alone exceeds 64 KiB.
                if trimmed.starts_with('{')
                    && matches!(path_hint.and_then(ext_lower).as_deref(), Some("jsonl" | "ndjson"))
                {
                    return DetectedKind::Jsonl;
                }
                return DetectedKind::Json;
            }
            Err(_) => {}
        }
        if let Some(ext) = path_hint.and_then(ext_lower) {
            if ext == "json" {
                return DetectedKind::Json;
            }
        }
        // Heuristic for truncated large pretty-printed JSON (>64KB)
        if trimmed.starts_with("{\n") || trimmed.starts_with("{\r\n") || trimmed.starts_with("[\n") {
            let quoted_kv = non_empty_lines
                .iter()
                .filter(|l| l.starts_with('"') && l.contains("\":"))
                .count();
            if quoted_kv >= 3 {
                return DetectedKind::Json;
            }
        }
    }

    // 4. Tabular (CSV / TSV) check — skip optional leading `#` comment lines (e.g. Stocks.csv)
    let data_lines: Vec<&str> = non_empty_lines
        .iter()
        .copied()
        .skip_while(|l| l.starts_with('#'))
        .take(16)
        .collect();
    if data_lines.len() >= 3 {
        for delim in *b",\t" {
            if looks_tabular(&data_lines, delim) {
                return DetectedKind::Tabular;
            }
        }
    }

    // 5. TOML check: [section] headers and key = value lines
    let toml_kv = non_empty_lines
        .iter()
        .filter(|l| {
            !l.starts_with('#')
                && ((l.starts_with('[') && l.ends_with(']'))
                    || l.split_once('=').is_some_and(|(k, _)| {
                        let kt = k.trim();
                        !kt.is_empty()
                            && kt
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
                    }))
        })
        .count();
    let non_comment = non_empty_lines
        .iter()
        .filter(|l| !l.starts_with('#'))
        .count();
    if non_comment >= 2
        && toml_kv * 10 >= non_comment * 7
        && (path_hint.and_then(ext_lower).as_deref() == Some("toml")
            || non_empty_lines
                .iter()
                .any(|l| l.starts_with('[') && l.ends_with(']')))
    {
        return DetectedKind::Toml;
    }

    // 6. YAML check
    if path_hint.and_then(ext_lower).as_deref().is_some_and(|e| e == "yaml" || e == "yml") {
        return DetectedKind::Yaml;
    }

    // 7. Markdown check
    if (path_hint.and_then(ext_lower).as_deref() == Some("md")
        || non_empty_lines.iter().any(|l| l.starts_with("# ") || l.starts_with("## ")))
        && non_empty_lines.iter().take(4).any(|l| l.starts_with('#'))
    {
        return DetectedKind::Markdown;
    }

    // 8. Log check: timestamped lines, log levels, or .log extension
    non_empty_lines.truncate(16);
    let log_like = non_empty_lines
        .iter()
        .filter(|l| looks_like_log_line(l))
        .count();
    if log_like * 10 >= non_empty_lines.len() * 5
        || path_hint.and_then(ext_lower).as_deref() == Some("log")
    {
        return DetectedKind::Log;
    }

    DetectedKind::Text
}

fn ext_lower(path: &str) -> Option<String> {
    let fname = path.rsplit('/').next().unwrap_or(path);
    let (_, ext) = fname.rsplit_once('.')?;
    Some(ext.to_ascii_lowercase())
}

fn count_unquoted_delim(line: &str, delim: u8) -> usize {
    let mut in_quotes = false;
    let mut count = 0;
    for b in line.bytes() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == delim && !in_quotes {
            count += 1;
        }
    }
    count
}

fn looks_tabular(lines: &[&str], delim: u8) -> bool {
    let first = count_unquoted_delim(lines[0], delim);
    if first == 0 {
        return false;
    }
    let matching = lines[1..]
        .iter()
        .filter(|l| count_unquoted_delim(l, delim) == first)
        .count();
    matching * 10 >= (lines.len() - 1) * 8
}

fn looks_like_log_line(line: &str) -> bool {
    let b = line.as_bytes();
    // ISO date or YYYY-MM-DD at start
    if b.len() >= 10
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[7] == b'-'
    {
        return true;
    }
    // Bracketed timestamp like [04:17:04] or [    12.345]
    if b.len() >= 6 && b[0] == b'[' && b[1..6].iter().any(u8::is_ascii_digit) {
        return true;
    }
    // IPv4 at start (e.g. Nginx/Apache access log)
    if b.len() >= 7 && b[0].is_ascii_digit() && line.contains(" HTTP/") {
        return true;
    }
    // Common log levels
    line.contains(" INFO ")
        || line.contains(" WARN ")
        || line.contains(" ERROR ")
        || line.contains(" DEBUG ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniff_jsonl_inside_log_extension() {
        let data = b"{\"a\":1,\"b\":\"x\"}\n{\"a\":2,\"b\":\"y\"}\n{\"a\":3,\"b\":\"z\"}\n";
        assert_eq!(sniff_content(data, Some("skip.log")), DetectedKind::Jsonl);
    }

    #[test]
    fn sniff_csv_with_comment_preamble() {
        let data = b"# Data source: test\nDate,Open,Close\n2026-01-01,10.5,11.2\n2026-01-02,11.2,11.8\n";
        assert_eq!(sniff_content(data, Some("Stocks.csv")), DetectedKind::Tabular);
    }

    #[test]
    fn sniff_binary() {
        let data = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        assert_eq!(sniff_content(data, Some("img.bin")), DetectedKind::Binary);
    }

    #[test]
    fn sniff_large_minified_and_pretty_json_without_extension() {
        let mut mini = String::from("{");
        for i in 0..3000 {
            if i > 0 {
                mini.push(',');
            }
            mini.push_str(&format!("\"metric_{i:04}\":{{\"val\":{i},\"tag\":\"ok\"}}"));
        }
        mini.push('}');
        assert!(mini.len() > 64 * 1024);
        assert_eq!(sniff_content(mini.as_bytes(), Some("stdin")), DetectedKind::Json);

        let mut pretty = String::from("{\n  \"items\": [\n");
        for i in 0..2500 {
            if i > 0 {
                pretty.push_str(",\n");
            }
            pretty.push_str(&format!("    {{\"id\": {i}, \"label\": \"item_{i:04}\"}}"));
        }
        pretty.push_str("\n  ]\n}\n");
        assert!(pretty.len() > 64 * 1024);
        assert_eq!(sniff_content(pretty.as_bytes(), None), DetectedKind::Json);
    }
}
