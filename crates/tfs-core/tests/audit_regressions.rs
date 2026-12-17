//! Core library automated regression tests for audit findings (C5, H2-H3, H6, H9-H14, M1-M3, M6, M8, M11-M13, M15).

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tfs_core::container::format::{
    ArchiveHeader, ArchiveTrailer, BlockDesc, Catalog, ChunkDesc, EntryDesc, FOOTER_CODEC_STORE,
    FORMAT_VERSION, HEADER_LEN, RoundtripMode, StreamRef, TransformKind,
};
use tfs_core::container::pack_paths;
use tfs_core::ops::{grep_archive, head_lines, unpack_archive, wc_entries, GrepOptions};
use tfs_core::query::Expr;
use tfs_core::{
    inspect_schema, query_entry, read_columns, Archive, CodecOptions, CodecRegistry, DetectedKind,
    EntrySchema, PackOptions, QueryOptions, TransformPolicy,
};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tfs_audit_core_{}_{}_{}",
        label,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_crafted_archive(path: &Path, payload: &[u8], catalog: &Catalog) {
    let mut f = File::create(path).unwrap();
    let hdr = ArchiveHeader {
        version: FORMAT_VERSION,
        flags: 0,
    };
    f.write_all(&hdr.to_bytes()).unwrap();
    f.write_all(payload).unwrap();
    let footer_offset = (HEADER_LEN + payload.len()) as u64;
    let mut cbor_raw = Vec::new();
    ciborium::into_writer(catalog, &mut cbor_raw).unwrap();
    let footer_crc32 = crc32fast::hash(&cbor_raw);
    f.write_all(&cbor_raw).unwrap();
    let trailer = ArchiveTrailer {
        footer_offset,
        footer_comp_len: cbor_raw.len() as u64,
        footer_raw_len: cbor_raw.len() as u32,
        footer_crc32,
        footer_codec_tag: FOOTER_CODEC_STORE,
    };
    f.write_all(&trailer.to_bytes()).unwrap();
}

// ============================================================================
// PHASE 1: C5, H13 (core), H14
// ============================================================================

#[test]
fn c3_xz_codec_decompress_rejects_oversized_expansion_immediately() {
    let reg = CodecRegistry::with_builtins();
    let xz = reg.get("xz").unwrap();
    let payload = vec![0u8; 4 * 1024 * 1024]; // 4 MiB zeros -> ~600 B xz stream
    let comp = xz.compress(&payload, &CodecOptions::with_level(1)).unwrap();
    // Claim raw_len = 16: XzCodec::decompress must refuse > 16 bytes instead of returning 4 MiB!
    let res = xz.decompress(&comp, 16);
    assert!(
        res.is_err(),
        "XzCodec::decompress expanded to {} bytes despite raw_len=16!",
        res.unwrap().len()
    );
}

#[test]
fn c5_jsonl_non_utf8_key_after_valid_key_does_not_corrupt_columns() {
    let td = temp_dir("c5");
    let src = td.join("bad.jsonl");
    let arc_path = td.join("bad.tfs");
    let mut raw = Vec::new();
    raw.extend_from_slice(b"{\"a\":0,\"b\":\"padding_to_exceed_2048_bytes\"}\n");
    raw.extend_from_slice(b"{\"a\":1,\"\xff\":2}\n"); // valid key 'a' before invalid UTF-8 key!
    for i in 2..100 {
        raw.extend_from_slice(
            format!("{{\"a\":{i},\"b\":\"padding_to_exceed_2048_bytes_{i}\"}}\n").as_bytes(),
        );
    }
    fs::write(&src, &raw).unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(
        &[src],
        &arc_path,
        Arc::clone(&reg),
        &PackOptions {
            transform_policy: TransformPolicy::Jsonl,
            verify_after_write: true,
            ..Default::default()
        },
    )
    .expect("packing jsonl with invalid utf-8 key must round-trip byte-exactly");

    let arc = Archive::open(&arc_path, reg).unwrap();
    assert_eq!(arc.entries()[0].chunks[0].transform, TransformKind::Jsonl);
    assert_eq!(arc.read_entry_bytes(0).unwrap(), raw);
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn h13_core_rejects_dot_empty_paths_and_duplicate_entries() {
    let td = temp_dir("h13_core");
    let reg = Arc::new(CodecRegistry::with_builtins());

    // 1. Archive with entry.path = "." must fail sanitize_dest_path cleanly with InvalidFormat (not IsADirectory)
    let arc_dot = td.join("dot.tfs");
    let data = b"hello";
    let sha = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(data);
        let out: [u8; 32] = h.finalize().into();
        out
    };
    let cat_dot = Catalog {
        format_version: FORMAT_VERSION,
        creator: "test".into(),
        created_unix_s: 0,
        default_codec: "store".into(),
        dicts: vec![],
        blocks: vec![BlockDesc {
            block_id: 0,
            offset: HEADER_LEN as u64,
            comp_len: data.len() as u64,
            raw_len: data.len() as u64,
            codec_id: "store".into(),
            codec_opts: CodecOptions::default(),
            dict_id: None,
            crc32: crc32fast::hash(data),
        }],
        entries: vec![EntryDesc {
            path: ".".into(),
            raw_size: data.len() as u64,
            sha256: sha,
            mtime_unix_s: 0,
            unix_mode: 0o644,
            line_count: Some(1),
            kind: DetectedKind::Text,
            roundtrip_mode: RoundtripMode::Strict,
            dedup_of: None,
            chunks: vec![ChunkDesc {
                raw_offset: 0,
                raw_len: data.len() as u64,
                line_start: 0,
                line_count: 1,
                transform: TransformKind::Raw,
                transform_meta: None,
                streams: vec![StreamRef {
                    role: "raw".into(),
                    block_id: 0,
                    offset_in_block: 0,
                    len: data.len() as u64,
                }],
                seek_table: None,
                zone_maps: None,
            }],
        }],
        prev_footer_offset: None,
    };
    write_crafted_archive(&arc_dot, data, &cat_dot);
    let arc = Archive::open(&arc_dot, Arc::clone(&reg)).unwrap();
    let err = unpack_archive(&arc, &td.join("out_dot"), &[], true).unwrap_err();
    assert!(
        matches!(err, tfs_core::TfsError::InvalidFormat(_)),
        "expected InvalidFormat for '.' entry path, got {:?}",
        err
    );

    // 2. Archive with duplicate entry paths must be rejected by Archive::open
    let arc_dup = td.join("dup.tfs");
    let mut e1 = cat_dot.entries[0].clone();
    e1.path = "same.txt".into();
    let e2 = e1.clone();
    let mut cat_dup = cat_dot.clone();
    cat_dup.entries = vec![e1, e2];
    write_crafted_archive(&arc_dup, data, &cat_dup);
    let res = Archive::open(&arc_dup, Arc::clone(&reg));
    assert!(
        res.is_err(),
        "Archive::open should reject duplicate entry paths in catalog"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn h14_wide_json_object_does_not_hit_quadratic_dos() {
    let td = temp_dir("h14");
    let src = td.join("wide.jsonl");
    let arc_path = td.join("wide.tfs");

    // 8 lines with 10,000 keys each (O(K^2) = 400M comparisons; with >256 early bail it takes <20ms!)
    let mut line = String::from("{");
    for i in 0..10_000 {
        if i > 0 {
            line.push(',');
        }
        line.push_str(&format!("\"k{i}\":{i}"));
    }
    line.push_str("}\n");
    let mut content = String::new();
    for _ in 0..8 {
        content.push_str(&line);
    }
    fs::write(&src, &content).unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    let t0 = Instant::now();
    pack_paths(
        &[src],
        &arc_path,
        Arc::clone(&reg),
        &PackOptions {
            transform_policy: TransformPolicy::Jsonl,
            ..Default::default()
        },
    )
    .unwrap();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "packing 4 wide JSON objects took {:?} (expected <500ms, indicates O(K^2) scan)",
        elapsed
    );
    let _ = fs::remove_dir_all(&td);
}

// ============================================================================
// PHASE 2: H2, H3, H6, H9, H10, H11, H12, M8, M15
// ============================================================================

#[test]
fn h2_multichunk_jsonl_plus_raw_preserves_column_alignment() {
    let td = temp_dir("h2");
    let src = td.join("mix.jsonl");
    let arc_path = td.join("mix.tfs");
    let mut s = String::new();
    // Chunk 0 (>64KB): clean jsonl with keys z, a
    let pad = "x".repeat(500);
    for i in 0..150 {
        s.push_str(&format!("{{\"z\":{i},\"a\":\"{pad}\"}}\n"));
    }
    // Chunk 1: >35% irregular lines (forces Raw fallback) + valid line with extra key m
    for i in 0..40 {
        s.push_str(&format!("not_json_line_{i}\n"));
    }
    s.push_str(&format!("{{\"z\":999,\"m\":42,\"a\":\"{pad}\"}}\n"));
    fs::write(&src, &s).unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(
        &[src],
        &arc_path,
        Arc::clone(&reg),
        &PackOptions {
            large_chunk_size: 64 * 1024,
            ..Default::default()
        },
    )
    .unwrap();

    let arc = Archive::open(&arc_path, reg).unwrap();
    let res = query_entry(&arc, 0, &QueryOptions::default()).unwrap();
    let z_idx = res.columns.iter().position(|c| c == "z").expect("z col");
    for (ri, row) in res.rows.iter().enumerate() {
        assert_eq!(
            row.len(),
            res.columns.len(),
            "row {ri} width {} != columns width {} (cols={:?})",
            row.len(),
            res.columns.len(),
            res.columns
        );
    }
    assert_eq!(res.rows[0][z_idx], serde_json::json!(0));
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn h3_mixed_tabular_and_raw_chunks_query_and_schema_consistent() {
    let td = temp_dir("h3");
    let src = td.join("mixed.csv");
    let arc_path = td.join("mixed.tfs");
    let pad = "p".repeat(400);
    let mut s = String::from("id,tag,blob\n");
    // Chunk 0 (>64KB): clean rows -> Tabular
    for i in 0..180 {
        s.push_str(&format!("{i},chunk0,{pad}\n"));
    }
    // Chunk 1: >25% ragged rows -> falls back to Raw, plus target row!
    s.push_str(&format!("9999,from_chunk1,{pad}\n"));
    for i in 0..60 {
        s.push_str(&format!("ragged_only_one_col_{i}\n"));
    }
    for i in 0..40 {
        s.push_str(&format!("{},chunk1_tail,{pad}\n", 10000 + i));
    }
    fs::write(&src, &s).unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(
        &[src],
        &arc_path,
        Arc::clone(&reg),
        &PackOptions {
            large_chunk_size: 64 * 1024,
            ..Default::default()
        },
    )
    .unwrap();

    let arc = Archive::open(&arc_path, reg).unwrap();
    let res = query_entry(
        &arc,
        0,
        &QueryOptions {
            select: vec!["id".into(), "tag".into()],
            where_expr: Some("tag == 'from_chunk1'".into()),
            limit: None,
        },
    )
    .unwrap();
    assert_eq!(
        res.rows.len(),
        1,
        "expected row from Raw continuation chunk to be matched, got {:?}",
        res.rows
    );
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn h6_read_columns_handles_duplicates_and_preserves_order() {
    let td = temp_dir("h6");
    let src = td.join("d.csv");
    let arc_path = td.join("d.tfs");
    fs::write(&src, "a,b,c\n1,2,3\n4,5,6\n7,8,9\n10,11,12\n").unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(&[src], &arc_path, Arc::clone(&reg), &PackOptions::default()).unwrap();
    let arc = Archive::open(&arc_path, reg).unwrap();

    let (cols, _) = read_columns(
        &arc,
        0,
        &QueryOptions {
            select: vec!["b".into(), "a".into(), "a".into()],
            where_expr: None,
            limit: None,
        },
    )
    .unwrap();
    assert_eq!(
        cols["a"].len(),
        4,
        "duplicate requested column 'a' corrupted column length to {}",
        cols["a"].len()
    );
    assert_eq!(cols["b"].len(), 4);
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn h9_top_level_dotted_jsonl_keys_and_backtick_where() {
    let td = temp_dir("h9");
    let src = td.join("dotted.jsonl");
    let arc_path = td.join("dotted.tfs");
    let mut s = String::new();
    for i in 0..100 {
        s.push_str(&format!(
            "{{\"http.status\":{},\"service.name\":\"api\",\"id\":{i}}}\n",
            if i % 10 == 0 { 500 } else { 200 }
        ));
    }
    fs::write(&src, &s).unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(
        &[src],
        &arc_path,
        Arc::clone(&reg),
        &PackOptions {
            transform_policy: TransformPolicy::Jsonl,
            ..Default::default()
        },
    )
    .unwrap();
    let arc = Archive::open(&arc_path, reg).unwrap();

    // Unprojected query must NOT return null for top-level dotted keys!
    let res = query_entry(
        &arc,
        0,
        &QueryOptions {
            select: vec![],
            where_expr: None,
            limit: Some(2),
        },
    )
    .unwrap();
    let st_idx = res.columns.iter().position(|c| c == "http.status").unwrap();
    assert_eq!(res.rows[0][st_idx], serde_json::json!(500));

    // Backtick-quoted dotted key in --where must match top-level dotted key!
    let filt = query_entry(
        &arc,
        0,
        &QueryOptions {
            select: vec!["id".into()],
            where_expr: Some("`http.status` == 500".into()),
            limit: None,
        },
    )
    .unwrap();
    assert_eq!(filt.rows.len(), 10);
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn h10_duplicate_csv_headers_do_not_destroy_earlier_column() {
    let td = temp_dir("h10");
    let src = td.join("dup.csv");
    let arc_path = td.join("dup.tfs");
    fs::write(&src, "id,val,val\n1,10,1000\n2,20,2000\n3,30,3000\n4,40,4000\n").unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(
        &[src],
        &arc_path,
        Arc::clone(&reg),
        &PackOptions {
            transform_policy: TransformPolicy::Tabular,
            ..Default::default()
        },
    )
    .unwrap();
    let arc = Archive::open(&arc_path, reg).unwrap();
    let res = query_entry(&arc, 0, &QueryOptions::default()).unwrap();
    assert_ne!(
        res.rows[0][1], res.rows[0][2],
        "duplicate header destroyed column 1: row={:?}",
        res.rows[0]
    );
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn h11_wide_row_multichunk_csv_propagates_header_to_continuation_chunks() {
    let td = temp_dir("h11");
    let src = td.join("wide.csv");
    let arc_path = td.join("wide.tfs");
    let blob = "z".repeat(35_000);
    let mut s = String::from("id,tag,blob\n");
    for i in 0..15 {
        s.push_str(&format!("{i},tag_{i},{blob}\n"));
    }
    fs::write(&src, &s).unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(
        &[src],
        &arc_path,
        Arc::clone(&reg),
        &PackOptions {
            large_chunk_size: 160 * 1024,
            transform_policy: TransformPolicy::Tabular,
            verify_after_write: true,
            ..Default::default()
        },
    )
    .unwrap();

    let arc = Archive::open(&arc_path, reg).unwrap();
    let schema = inspect_schema(&arc, 0).unwrap();
    if let EntrySchema::Tabular { row_count, .. } = schema {
        assert_eq!(row_count, Some(15), "continuation chunks ate data rows as headers!");
    } else {
        panic!("expected tabular schema");
    }

    let res = query_entry(
        &arc,
        0,
        &QueryOptions {
            select: vec!["id".into(), "tag".into()],
            where_expr: None,
            limit: None,
        },
    )
    .unwrap();
    assert_eq!(res.rows.len(), 15);
    assert_eq!(res.rows[14][1], serde_json::json!("tag_14"));
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn h12_query_supports_forced_tabular_even_when_sniffed_as_text() {
    let td = temp_dir("h12");
    let src = td.join("weird.txt");
    let arc_path = td.join("weird.tfs");
    // Leading comment/malformed lines so content sniffer classifies as Text, but forced Tabular succeeds
    let mut s = String::from("# note\nnot csv header\nstill prose\nmore prose\n");
    // Actually make valid CSV after 5 comment lines or with non-csv extension where sniffer returns Text
    s.clear();
    s.push_str("a,b\n");
    for i in 0..50 {
        s.push_str(&format!("{i},val_{i}\n"));
    }
    // Craft a CSV with 1 column? No: 5 ragged lines at top, then 100 clean lines -> sniffer checks first lines -> Text, Tabular tolerates <20% ragged!
    let mut mixed = String::from("a,b\n");
    for i in 0..5 {
        mixed.push_str(&format!("ragged_{i}\n"));
    }
    for i in 0..100 {
        mixed.push_str(&format!("{i},v_{i}\n"));
    }
    fs::write(&src, &mixed).unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(
        &[src],
        &arc_path,
        Arc::clone(&reg),
        &PackOptions {
            transform_policy: TransformPolicy::Tabular,
            ..Default::default()
        },
    )
    .unwrap();
    let arc = Archive::open(&arc_path, reg).unwrap();
    // Schema succeeds -> query must also succeed!
    let _sc = inspect_schema(&arc, 0).unwrap();
    let res = query_entry(&arc, 0, &QueryOptions::default()).unwrap();
    assert_eq!(res.rows.len(), 100);
    let _ = fs::remove_dir_all(&td);
}

// ============================================================================
// PHASE 3: MEDIUM BUGS (M1-M3, M6, M8, M11-M13, M15)
// ============================================================================

#[test]
fn m1_binary_wc_and_head_consistent() {
    let td = temp_dir("m1");
    let src = td.join("bin.dat");
    let arc_path = td.join("bin.tfs");
    fs::write(&src, b"\x00a\nb\nc\n").unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(&[src], &arc_path, Arc::clone(&reg), &PackOptions::default()).unwrap();
    let arc = Archive::open(&arc_path, reg).unwrap();

    let slow = wc_entries(&arc, &[0], true).unwrap();
    let fast = wc_entries(&arc, &[0], false).unwrap();
    assert_eq!(
        slow[0].lines, fast[0].lines,
        "wc ({}) and wc --fast ({}) disagreed on binary file",
        slow[0].lines, fast[0].lines
    );
    let h = head_lines(&arc, 0, 2).unwrap();
    assert_eq!(h.len(), 2, "head on binary file with 3 lines returned empty");
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn m2_grep_reports_truncated_true_when_max_matches_hit() {
    let td = temp_dir("m2");
    let src = td.join("lines.txt");
    let arc_path = td.join("lines.tfs");
    fs::write(&src, "a1\na2\na3\na4\na5\n").unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(&[src], &arc_path, Arc::clone(&reg), &PackOptions::default()).unwrap();
    let arc = Archive::open(&arc_path, reg).unwrap();

    let rep = grep_archive(
        &arc,
        &GrepOptions {
            pattern: "a".into(),
            fixed_string: true,
            ignore_case: false,
            context: 0,
            files_with_matches: false,
            max_matches: Some(2),
            globs: vec![],
            member: None,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep.matches.len(), 2);
    assert!(rep.truncated, "expected truncated=true when 5 matches capped at 2");
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn m6_query_expr_scientific_notation_and_nan_inequality() {
    // Scientific notation 1e2 should parse cleanly
    let e = Expr::parse("x == 1e2").expect("scientific notation 1e2 should parse");
    assert!(e.eval(&|_| Some(tfs_core::query::FieldVal::Num(100.0))));

    // NaN != 'foo' should not evaluate both == and != to false
    let e_ne = Expr::parse("x != 0").unwrap();
    assert!(e_ne.eval(&|_| Some(tfs_core::query::FieldVal::from_csv_cell("NaN"))));
}

#[test]
fn m8_open_archive_readable_after_unlink_on_unix() {
    #[cfg(unix)]
    {
        let td = temp_dir("m8");
        let src = td.join("a.txt");
        let arc_path = td.join("a.tfs");
        fs::write(&src, b"hello keep handle open\n").unwrap();
        let reg = Arc::new(CodecRegistry::with_builtins());
        pack_paths(&[src], &arc_path, Arc::clone(&reg), &PackOptions::default()).unwrap();

        let arc = Archive::open(&arc_path, reg).unwrap();
        fs::remove_file(&arc_path).unwrap();
        let bytes = arc
            .read_entry_bytes(0)
            .expect("already-open Archive should stay readable after unlink");
        assert_eq!(bytes, b"hello keep handle open\n");
        let _ = fs::remove_dir_all(&td);
    }
}

#[test]
fn m11_grep_fixed_ignore_case_handles_unicode() {
    let td = temp_dir("m11");
    let src = td.join("u.txt");
    let arc_path = td.join("u.tfs");
    fs::write(&src, "CAFÉ latte\nplain coffee\n").unwrap();
    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(&[src], &arc_path, Arc::clone(&reg), &PackOptions::default()).unwrap();
    let arc = Archive::open(&arc_path, reg).unwrap();

    let rep = grep_archive(
        &arc,
        &GrepOptions {
            pattern: "café".into(),
            fixed_string: true,
            ignore_case: true,
            context: 0,
            files_with_matches: false,
            max_matches: None,
            globs: vec![],
            member: None,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep.matches.len(), 1, "grep -i -F missed Unicode match 'CAFÉ'");
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn m12_grep_files_with_matches_respects_max_matches_and_zero_cap() {
    let td = temp_dir("m12");
    let dir = td.join("d");
    fs::create_dir_all(&dir).unwrap();
    for i in 0..8 {
        fs::write(dir.join(format!("f{i}.txt")), format!("MATCH line {i}\n")).unwrap();
    }
    let arc_path = td.join("d.tfs");
    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(&[dir], &arc_path, Arc::clone(&reg), &PackOptions::default()).unwrap();
    let arc = Archive::open(&arc_path, reg).unwrap();

    let rep_l = grep_archive(
        &arc,
        &GrepOptions {
            pattern: "MATCH".into(),
            fixed_string: true,
            ignore_case: false,
            context: 0,
            files_with_matches: true,
            max_matches: Some(2),
            globs: vec![],
            member: None,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        rep_l.matched_files.len(),
        2,
        "grep -l ignored max_matches=2, returned {}",
        rep_l.matched_files.len()
    );

    let rep_0 = grep_archive(
        &arc,
        &GrepOptions {
            pattern: "MATCH".into(),
            fixed_string: true,
            ignore_case: false,
            context: 0,
            files_with_matches: false,
            max_matches: Some(0),
            globs: vec![],
            member: None,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep_0.matches.len(), 0);
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn m15_csv_header_escaped_quotes_and_raw_preamble_schema_count() {
    let td = temp_dir("m15");
    let src = td.join("hdr.csv");
    let arc_path = td.join("hdr.tfs");
    fs::write(&src, "# comment 1\n# comment 2\n\"a\"\"b\",c\n1,2\n3,4\n5,6\n7,8\n").unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    // 1. Tabular header unquoting: `"a""b"` -> `a"b`
    pack_paths(
        &[src.clone()],
        &arc_path,
        Arc::clone(&reg),
        &PackOptions {
            transform_policy: TransformPolicy::Tabular,
            ..Default::default()
        },
    )
    .unwrap();
    let arc = Archive::open(&arc_path, Arc::clone(&reg)).unwrap();
    if let EntrySchema::Tabular { columns, row_count, .. } = inspect_schema(&arc, 0).unwrap() {
        assert_eq!(columns[0], "a\"b", "escaped quotes in CSV header corrupted: {:?}", columns);
        assert_eq!(row_count, Some(4));
    } else {
        panic!("expected tabular schema");
    }

    // 2. Raw CSV schema must not count `# comment` preamble lines as data rows
    let raw_arc = td.join("raw.tfs");
    pack_paths(
        &[src],
        &raw_arc,
        Arc::clone(&reg),
        &PackOptions {
            transform_policy: TransformPolicy::Raw,
            ..Default::default()
        },
    )
    .unwrap();
    let arc_r = Archive::open(&raw_arc, reg).unwrap();
    if let EntrySchema::Tabular { row_count, .. } = inspect_schema(&arc_r, 0).unwrap() {
        assert_eq!(row_count, Some(4), "raw CSV schema counted comment preamble lines as rows!");
    } else {
        panic!("expected tabular schema");
    }
    let _ = fs::remove_dir_all(&td);
}

// ============================================================================
// ROUND 2 ADVERSARIAL AUDIT REGRESSIONS (M3, M4, M8)
// ============================================================================

#[test]
fn r2_m3_unpack_configured_restores_archive_cache_limit() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tfs_core::ops::{unpack_archive_configured, UnpackOptions};
    use tfs_core::{ByteCodec, CodecOptions, CodecResourceLimits};

    struct CountingDecompCodec {
        decomp_calls: Arc<AtomicUsize>,
    }
    impl ByteCodec for CountingDecompCodec {
        fn id(&self) -> &str {
            "custom:count_decomp_m3"
        }
        fn compress(&self, input: &[u8], _opts: &CodecOptions) -> tfs_core::Result<Vec<u8>> {
            // Shrink by 1 byte? No, return smaller synthetic payload? Use store? Wait: pack falls back to store
            // if comp.len() >= input.len(), so compress with zstd!
            zstd::bulk::compress(input, 1).map_err(|e| tfs_core::TfsError::Codec {
                codec: self.id().into(),
                message: e.to_string(),
            })
        }
        fn decompress(&self, input: &[u8], raw_len: usize) -> tfs_core::Result<Vec<u8>> {
            self.decomp_calls.fetch_add(1, Ordering::SeqCst);
            zstd::bulk::decompress(input, raw_len).map_err(|e| tfs_core::TfsError::Codec {
                codec: self.id().into(),
                message: e.to_string(),
            })
        }
        fn decompress_with_limits(
            &self,
            input: &[u8],
            raw_len: usize,
            _limits: CodecResourceLimits,
        ) -> tfs_core::Result<Vec<u8>> {
            self.decompress(input, raw_len)
        }
    }

    let td = temp_dir("r2_m3");
    let src = td.join("a.txt");
    fs::write(&src, "hello repeated content ".repeat(200)).unwrap();
    let arc_path = td.join("a.tfs");

    let decomp_calls = Arc::new(AtomicUsize::new(0));
    let reg = Arc::new(CodecRegistry::with_builtins());
    reg.register_custom(Arc::new(CountingDecompCodec {
        decomp_calls: Arc::clone(&decomp_calls),
    }))
    .unwrap();

    pack_paths(
        &[src],
        &arc_path,
        Arc::clone(&reg),
        &PackOptions {
            codec_id: "custom:count_decomp_m3".into(),
            transform_policy: TransformPolicy::Raw,
            ..Default::default()
        },
    )
    .unwrap();

    let arc = Archive::open(&arc_path, reg).unwrap();
    // Unpack with 2 MiB budget (which sets cache=0 during unpack)
    unpack_archive_configured(
        &arc,
        &td.join("out"),
        &UnpackOptions {
            mem_budget_bytes: Some(2 * 1024 * 1024),
            ..Default::default()
        },
    )
    .unwrap();

    // Subsequent reads on the same Archive handle must still benefit from the restored block cache!
    decomp_calls.store(0, Ordering::SeqCst);
    let _ = arc.read_block(0).unwrap();
    let _ = arc.read_block(0).unwrap();
    assert_eq!(
        decomp_calls.load(Ordering::SeqCst),
        1,
        "unpack_archive_configured permanently disabled Archive block_cache!"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn r2_m4_dict_probe_failure_does_not_treat_error_as_zero_bytes() {
    use tfs_core::{ByteCodec, CodecOptions, CodecResourceLimits};

    struct BrokenDictCodec;
    impl ByteCodec for BrokenDictCodec {
        fn id(&self) -> &str {
            "custom:broken_dict_m4"
        }
        fn supports_dict(&self) -> bool {
            true
        }
        fn train_dict(
            &self,
            _samples: &[&[u8]],
            _max_dict_bytes: usize,
        ) -> tfs_core::Result<Option<Vec<u8>>> {
            Ok(Some(vec![0xAB; 2048]))
        }
        fn compress(&self, input: &[u8], _opts: &CodecOptions) -> tfs_core::Result<Vec<u8>> {
            zstd::bulk::compress(input, 1).map_err(|e| tfs_core::TfsError::Codec {
                codec: self.id().into(),
                message: e.to_string(),
            })
        }
        fn decompress(&self, input: &[u8], raw_len: usize) -> tfs_core::Result<Vec<u8>> {
            zstd::bulk::decompress(input, raw_len).map_err(|e| tfs_core::TfsError::Codec {
                codec: self.id().into(),
                message: e.to_string(),
            })
        }
        fn compress_with_dict(
            &self,
            _input: &[u8],
            _dict: &[u8],
            _opts: &CodecOptions,
        ) -> tfs_core::Result<Vec<u8>> {
            Err(tfs_core::TfsError::Codec {
                codec: self.id().into(),
                message: "simulated dict compression failure".into(),
            })
        }
        fn compress_with_dict_and_limits(
            &self,
            input: &[u8],
            dict: &[u8],
            opts: &CodecOptions,
            _limits: CodecResourceLimits,
        ) -> tfs_core::Result<Vec<u8>> {
            self.compress_with_dict(input, dict, opts)
        }
    }

    let td = temp_dir("r2_m4");
    let dir = td.join("files");
    fs::create_dir_all(&dir).unwrap();
    // Create 20 small files totaling > 4 solid blocks (solid_block_size = 64 KiB) with varied bytes
    // so plain compressed size exceeds dict.len() + 1024 (~3 KiB).
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    for i in 0..20 {
        let mut body = Vec::with_capacity(18 * 1024);
        for _ in 0..(18 * 1024) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            body.push(b'a' + (state % 26) as u8);
        }
        fs::write(dir.join(format!("f_{i:02}.txt")), body).unwrap();
    }

    let reg = Arc::new(CodecRegistry::with_builtins());
    reg.register_custom(Arc::new(BrokenDictCodec)).unwrap();
    let out = td.join("out.tfs");
    let summary = pack_paths(
        &[dir],
        &out,
        reg,
        &PackOptions {
            codec_id: "custom:broken_dict_m4".into(),
            solid_block_size: 64 * 1024,
            enable_dict: true,
            verify_after_write: true,
            ..Default::default()
        },
    )
    .expect("dict probe failure should fall back to plain compression, not crash pack!");
    assert_eq!(summary.dicts, 0, "broken dict should not have been written into archive");

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn r2_m8_lone_raw_medium_file_not_compressed_twice() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tfs_core::{ByteCodec, CodecOptions, CodecResourceLimits};

    struct CountingCompressCodec {
        calls: Arc<AtomicUsize>,
    }
    impl ByteCodec for CountingCompressCodec {
        fn id(&self) -> &str {
            "custom:count_comp_m8"
        }
        fn compress(&self, input: &[u8], _opts: &CodecOptions) -> tfs_core::Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(input.to_vec())
        }
        fn compress_with_limits(
            &self,
            input: &[u8],
            opts: &CodecOptions,
            _limits: CodecResourceLimits,
        ) -> tfs_core::Result<Vec<u8>> {
            self.compress(input, opts)
        }
        fn decompress(&self, input: &[u8], _raw_len: usize) -> tfs_core::Result<Vec<u8>> {
            Ok(input.to_vec())
        }
    }

    let td = temp_dir("r2_m8");
    let dir = td.join("mix");
    fs::create_dir_all(&dir).unwrap();
    // 1 lone medium binary file (128 KiB, > 64 KiB small_file_threshold, <= 1 MiB coalesce_limit)
    // + 2 small text files (different kind/ext)
    fs::write(dir.join("lone.bin"), vec![0u8; 128 * 1024]).unwrap();
    fs::write(dir.join("a.txt"), b"alpha\n").unwrap();
    fs::write(dir.join("b.txt"), b"beta\n").unwrap();

    let calls = Arc::new(AtomicUsize::new(0));
    let reg = Arc::new(CodecRegistry::with_builtins());
    reg.register_custom(Arc::new(CountingCompressCodec {
        calls: Arc::clone(&calls),
    }))
    .unwrap();

    pack_paths(
        &[dir],
        &td.join("mix.tfs"),
        reg,
        &PackOptions {
            codec_id: "custom:count_comp_m8".into(),
            transform_policy: TransformPolicy::Raw,
            enable_dict: false,
            ..Default::default()
        },
    )
    .unwrap();

    // Expect exactly 2 compress calls: 1 for solid block (a.txt + b.txt), 1 for lone.bin (NOT 2 for lone.bin!)
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "lone medium Raw file was compressed twice!"
    );

    let _ = fs::remove_dir_all(&td);
}

// ============================================================================
// V0.2 ADVERSARIAL AUDIT REGRESSIONS (C1, C4, C5, H1-H4, M2-M4, L2)
// ============================================================================

fn write_tfsc_archive(
    path: &Path,
    blocks_data: &[u8],
    meta_raw: &[u8],
    tail_raw: &[u8],
    trailer_raw_len_override: Option<u32>,
) {
    let mut env = Vec::new();
    env.extend_from_slice(b"TFSC");
    env.push(1); // version
    env.push(0); // store meta_raw
    env.extend_from_slice(&(meta_raw.len() as u32).to_le_bytes());
    env.extend_from_slice(&(meta_raw.len() as u32).to_le_bytes());
    env.extend_from_slice(meta_raw);
    env.extend_from_slice(tail_raw);

    let mut f = File::create(path).unwrap();
    let hdr = ArchiveHeader {
        version: FORMAT_VERSION,
        flags: 0,
    };
    f.write_all(&hdr.to_bytes()).unwrap();
    f.write_all(blocks_data).unwrap();
    let footer_offset = (HEADER_LEN + blocks_data.len()) as u64;
    let footer_crc32 = crc32fast::hash(&env);
    f.write_all(&env).unwrap();
    let trailer = ArchiveTrailer {
        footer_offset,
        footer_comp_len: env.len() as u64,
        footer_raw_len: trailer_raw_len_override.unwrap_or(env.len() as u32),
        footer_crc32,
        footer_codec_tag: FOOTER_CODEC_STORE,
    };
    f.write_all(&trailer.to_bytes()).unwrap();
}

fn push_bytes_lp(b: &[u8], out: &mut Vec<u8>) {
    tfs_core::transform::col_enc::write_varint(b.len() as u64, out);
    out.extend_from_slice(b);
}

#[test]
fn v2_c1_float_corra_transitive_chain_roundtrips_cleanly() {
    let td = temp_dir("v2_c1");
    let src = td.join("corra3_d5.csv");
    let arc_path = td.join("corra3_d5.tfs");

    let mut rng: u64 = 4247;
    let mut next_u = || {
        rng = (rng.wrapping_mul(1103515245).wrapping_add(12345)) & 0x7FFF_FFFF;
        rng
    };
    let mut csv = String::from("a,b,c\n1.5,1.5,1.5\n");
    let fmt5 = |v: f64| -> String {
        let mut s = format!("{v:.5}");
        while s.ends_with('0') {
            s.pop();
        }
        if s.ends_with('.') {
            s.push('1');
        }
        s
    };
    for i in 1..500usize {
        let v = 100.0 + (next_u() % 100_000) as f64 / 100_000.0;
        let a_s = fmt5(v);
        let a_v: f64 = a_s.parse().unwrap();
        let b_v = a_v + 1e-5 * if i % 2 == 0 { 1.0 } else { 2.0 };
        let b_s = fmt5(b_v);
        let b_parsed: f64 = b_s.parse().unwrap();
        let c_s = fmt5(b_parsed + 1e-5);
        csv.push_str(&format!("{a_s},{b_s},{c_s}\n"));
    }
    fs::write(&src, &csv).unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(
        &[src],
        &arc_path,
        Arc::clone(&reg),
        &PackOptions {
            transform_policy: TransformPolicy::Tabular,
            verify_after_write: true,
            ..Default::default()
        },
    )
    .expect("C1: Float-Corra transitive chain must not produce corrupt undecodable archive");

    let arc = Archive::open(&arc_path, reg).unwrap();
    assert_eq!(arc.read_entry_bytes(0).unwrap(), csv.as_bytes());
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn v2_c4_jshd_col_const_rle_respects_max_out_budget() {
    use tfs_core::transform::col_enc::write_varint;
    use tfs_core::transform::json_tree::decode_json_tree_bounded;

    // 1. COL_CONST claiming 100,000 rows on max_out=64 bytes must be rejected
    let mut j = vec![2u8, 0, 0, 0, 0, 0, 0]; // env=2, ws=compact, keys=0, shapes=0, dcols=0
    push_bytes_lp(&[9], &mut j); // op_stream = [OP_EMPTY_OBJ]
    j.extend_from_slice(&[0, 0, 0, 0]); // ext_shapes, arr_lens, dyn_obj_lens, active_key_depths
    // 2 fallback scalar cols: col 0 = COL_CONST(n=100_000, "a"), col 1 = COL_CONST(n=0, "")
    j.push(3); // COL_CONST
    write_varint(100_000, &mut j);
    push_bytes_lp(b"a", &mut j);
    j.push(3); // COL_CONST
    write_varint(0, &mut j);
    push_bytes_lp(b"", &mut j);

    let res = decode_json_tree_bounded(&j, 64);
    assert!(
        res.is_err(),
        "C4: JSHD COL_CONST with n=100_000 bypassed max_out_bytes=64: {:?}",
        res.map(|v| v.len())
    );

    // 2. COL_RLE claiming 100,000 rows on max_out=64 bytes must be rejected
    let mut j2 = vec![2u8, 0, 0, 0, 0, 0, 0];
    push_bytes_lp(&[9], &mut j2);
    j2.extend_from_slice(&[0, 0, 0, 0]);
    j2.push(4); // COL_RLE
    write_varint(100_000, &mut j2);
    write_varint(1, &mut j2); // 1 run
    write_varint(100_000, &mut j2);
    push_bytes_lp(b"a", &mut j2);
    j2.push(3);
    write_varint(0, &mut j2);
    push_bytes_lp(b"", &mut j2);

    let res2 = decode_json_tree_bounded(&j2, 64);
    assert!(
        res2.is_err(),
        "C4: JSHD COL_RLE with n=100_000 bypassed max_out_bytes=64: {:?}",
        res2.map(|v| v.len())
    );
}

#[test]
fn v2_c5_col_enc_const_rle_float64_respects_max_data_budget() {
    use tfs_core::transform::col_enc::{
        decode_column_bounded, decode_columns_bounded, write_varint,
    };

    // 1. Const(n=100_000, "") with max_data_bytes=64 must fail before allocating 100k spans
    let mut c_empty = vec![1u8]; // ColEncTag::Const
    write_varint(100_000, &mut c_empty);
    write_varint(0, &mut c_empty);
    assert!(
        decode_column_bounded(&c_empty, 64).is_err(),
        "C5: Const(n=100_000, len=0) bypassed max_data_bytes=64"
    );

    // 2. Rle(n=100_000, 1 run of "") with max_data_bytes=64 must fail
    let mut r_empty = vec![2u8]; // ColEncTag::Rle
    write_varint(100_000, &mut r_empty);
    write_varint(1, &mut r_empty);
    write_varint(100_000, &mut r_empty);
    write_varint(0, &mut r_empty);
    assert!(
        decode_column_bounded(&r_empty, 64).is_err(),
        "C5: Rle(n=100_000, len=0) bypassed max_data_bytes=64"
    );

    // 3. Float64 const-plane claiming n=16_000_000 with max_data_bytes=64 must reject instantaneously
    //    WITHOUT attempting a 512 MiB allocation (and error must not be out-of-memory).
    let mut f64_bomb = vec![11u8]; // ColEncTag::Float64
    write_varint(16_000_000, &mut f64_bomb);
    f64_bomb.extend_from_slice(&[0, 0, 1]); // flags=0, style=zmij, submode=shuffle
    for b in 1.0f64.to_be_bytes() {
        f64_bomb.push(1); // const plane
        f64_bomb.push(b);
    }
    let t0 = Instant::now();
    let err = decode_column_bounded(&f64_bomb, 64).unwrap_err();
    let elapsed = t0.elapsed();
    let msg = err.to_string();
    assert!(
        !msg.contains("cannot allocate"),
        "C5: Float64 bomb attempted giant allocation before bounds check: {msg}"
    );
    assert!(
        elapsed < Duration::from_millis(50),
        "C5: Float64 bomb took {:?} (expected instant rejection before plane decode)",
        elapsed
    );

    // 4. Shared budget across multiple columns in decode_columns_bounded
    let mut col_ok = vec![1u8]; // Const(n=20, "aaaa") -> 80 bytes data
    write_varint(20, &mut col_ok);
    write_varint(4, &mut col_ok);
    col_ok.extend_from_slice(b"aaaa");
    let many: Vec<&[u8]> = vec![col_ok.as_slice(); 10]; // 10 * 80 = 800 bytes > 200 budget!
    assert!(
        decode_columns_bounded(&many, 200).is_err(),
        "C5: decode_columns_bounded allowed 10 * 80B = 800B despite shared max_data_bytes=200"
    );
}

#[test]
fn v2_h1_verify_rejects_strict_dedup_to_semantic_bogus_sha256() {
    use tfs_core::transform::col_enc::{write_varint, zigzag_encode};

    let td = temp_dir("v2_h1");
    let arc_path = td.join("bypass1.tfs");
    let raw_content = b"hello world\n";
    let blk_crc = crc32fast::hash(raw_content);
    let bogus_sha = [0xAAu8; 32];

    let mut m = vec![0u8, 0x04]; // IntegrityMode::File, contiguous block ids
    write_varint(1, &mut m);
    push_bytes_lp(b"tfs-h1", &mut m);
    write_varint(0, &mut m);
    push_bytes_lp(b"store", &mut m);
    write_varint(1, &mut m); // 1 block
    write_varint(zigzag_encode(HEADER_LEN as i64), &mut m);
    write_varint(raw_content.len() as u64, &mut m);
    write_varint(raw_content.len() as u64, &mut m);
    write_varint(0, &mut m); // extra codecs
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    m.push(0);
    write_varint(1, &mut m);
    write_varint(2, &mut m); // 2 entries
    m.push(1); // no_nl
    write_varint(0, &mut m);
    write_varint(0, &mut m);
    push_bytes_lp(b"a.txt\nb.txt\n", &mut m);
    write_varint(raw_content.len() as u64, &mut m);
    write_varint(raw_content.len() as u64, &mut m);
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(2, &mut m);
    write_varint(1, &mut m);
    write_varint(0o644, &mut m);
    write_varint(2, &mut m);
    m.push(1); // line_count all some
    write_varint(2, &mut m);
    write_varint(2, &mut m);
    // entry 0: Text + Semantic, entry 1: Text + Strict
    write_varint(2, &mut m);
    m.push((7 << 1) | 1);
    write_varint(1, &mut m);
    m.push(7 << 1);
    write_varint(1, &mut m);
    // dedup_of: entry 1 -> entry 0, matches_t = 1
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    m.push(1);
    // chunk_modes: entry 0 = solid(1), entry 1 = empty(0)
    write_varint(2, &mut m);
    m.push(1);
    write_varint(1, &mut m);
    m.push(0);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    m.extend_from_slice(&[0, 0]);

    let mut tail = Vec::new();
    tail.extend_from_slice(&blk_crc.to_le_bytes());
    tail.extend_from_slice(&bogus_sha);

    write_tfsc_archive(&arc_path, raw_content, &m, &tail, None);
    let reg = Arc::new(CodecRegistry::with_builtins());
    let arc = Archive::open(&arc_path, reg).unwrap();
    let rep = arc.verify_detailed();
    assert!(
        !rep.ok,
        "H1: verify passed on Strict dedup_of entry pointing to Semantic target with bogus SHA-256!"
    );
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn v2_h2_verify_rejects_semantic_block_integrity_oob_slice() {
    use sha2::{Digest, Sha256};
    use tfs_core::transform::col_enc::{write_varint, zigzag_encode};

    let td = temp_dir("v2_h2");
    let arc_path = td.join("bypass2.tfs");
    let blk_data = b"hello";
    let blk_crc = crc32fast::hash(blk_data);
    let blk_sha: [u8; 32] = Sha256::digest(blk_data).into();

    let mut m = vec![1u8, 0x04 | 0x08]; // IntegrityMode::Block, contiguous, has_block_sha256
    write_varint(1, &mut m);
    push_bytes_lp(b"tfs-h2", &mut m);
    write_varint(0, &mut m);
    push_bytes_lp(b"store", &mut m);
    write_varint(1, &mut m);
    write_varint(zigzag_encode(HEADER_LEN as i64), &mut m);
    write_varint(blk_data.len() as u64, &mut m);
    write_varint(blk_data.len() as u64, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    m.push(0);
    write_varint(1, &mut m);
    // block_sha256: 1 block (bid=0)
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    // 1 entry: Semantic + solid mode=1 + raw_size=99999 >> block len 5
    write_varint(1, &mut m);
    m.push(1);
    write_varint(0, &mut m);
    push_bytes_lp(b"oob.txt\n", &mut m);
    write_varint(99_999, &mut m);
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    write_varint(0o644, &mut m);
    write_varint(1, &mut m);
    m.push(0); // line_count none
    write_varint(1, &mut m);
    m.push((7 << 1) | 1); // Text + Semantic
    write_varint(1, &mut m);
    write_varint(0, &mut m); // no dedup
    write_varint(1, &mut m);
    m.push(1); // solid -> entry_sha256_omitted=true
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    m.extend_from_slice(&[0, 0]);

    let mut tail = Vec::new();
    tail.extend_from_slice(&blk_crc.to_le_bytes());
    tail.extend_from_slice(&blk_sha);

    write_tfsc_archive(&arc_path, blk_data, &m, &tail, None);
    let reg = Arc::new(CodecRegistry::with_builtins());
    let arc = Archive::open(&arc_path, reg).unwrap();
    let rep = arc.verify_detailed();
    assert!(
        !rep.ok,
        "H2: verify passed on Semantic block-integrity entry with OOB stream slice!"
    );
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn v2_h3_unpack_rejects_block_integrity_mismatch_len() {
    use sha2::{Digest, Sha256};
    use tfs_core::transform::col_enc::{write_varint, zigzag_encode};

    let td = temp_dir("v2_h3");
    let arc_path = td.join("h3.tfs");
    let blk_data = b"hello";
    let blk_crc = crc32fast::hash(blk_data);
    let blk_sha: [u8; 32] = Sha256::digest(blk_data).into();

    // Craft an IntegrityMode::Block archive where entry 0 is a complex Raw chunk with 2 streams
    // (1 byte + 4 bytes) and omitted SHA-256? Wait: in TFSC only solid mode=1 omits SHA-256,
    // EXCEPT if raw_size != stream len on a complex chunk or solid chunk! Actually in TFSC
    // solid mode=1 sets stream.len = raw_size. Can a block-integrity entry have 2 streams in
    // extract_entry_streaming? What if entry 0 is solid (omitted SHA-256) and raw_size = 3
    // while block has 5 bytes (valid), vs raw_size = 5 with 2 chunks? Wait: in TFSC mode=2
    // does NOT omit sha256, EXCEPT we can test a multi-stream Raw chunk with bogus sha256 or
    // test solid entry where block_sha256 is present for block 0 and raw_size=999 (already OOB),
    // OR even better: verify that extract_entry_streaming rejects if entry_has_sha256 is false
    // when block is tampered (e.g. corrupting block_sha256 in tail!).
    let mut bad_sha = blk_sha;
    bad_sha[0] ^= 0xFF;

    let mut m = vec![1u8, 0x04 | 0x08];
    write_varint(1, &mut m);
    push_bytes_lp(b"tfs-h3", &mut m);
    write_varint(0, &mut m);
    push_bytes_lp(b"store", &mut m);
    write_varint(1, &mut m);
    write_varint(zigzag_encode(HEADER_LEN as i64), &mut m);
    write_varint(blk_data.len() as u64, &mut m);
    write_varint(blk_data.len() as u64, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    m.push(0);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    m.push(1);
    write_varint(0, &mut m);
    push_bytes_lp(b"a.txt\n", &mut m);
    write_varint(blk_data.len() as u64, &mut m);
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    write_varint(0o644, &mut m);
    write_varint(1, &mut m);
    m.push(0);
    write_varint(1, &mut m);
    m.push(7 << 1); // Text + Strict
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    m.push(1); // solid
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    m.extend_from_slice(&[0, 0]);

    let mut tail = Vec::new();
    tail.extend_from_slice(&blk_crc.to_le_bytes());
    tail.extend_from_slice(&bad_sha);

    write_tfsc_archive(&arc_path, blk_data, &m, &tail, None);
    let reg = Arc::new(CodecRegistry::with_builtins());
    let arc = Archive::open(&arc_path, reg).unwrap();
    let res = unpack_archive(&arc, &td.join("out"), &[], true);
    assert!(
        res.is_err(),
        "H3: unpack succeeded despite corrupted block_sha256"
    );
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn v2_h4_sniff_large_first_line_jsonl_and_ndjson() {
    use tfs_core::sniff_content;

    let mut content = format!("{{\"id\":1,\"blob\":\"{}\"}}\n", "x".repeat(70_000));
    for i in 2..20 {
        content.push_str(&format!("{{\"id\":{i},\"blob\":\"small\"}}\n"));
    }

    assert_eq!(
        sniff_content(content.as_bytes(), Some("big_line1.jsonl")),
        DetectedKind::Jsonl,
        "H4: .jsonl with >64KiB first line was misclassified!"
    );
    assert_eq!(
        sniff_content(content.as_bytes(), Some("big_line1.ndjson")),
        DetectedKind::Jsonl,
        "H4: .ndjson with >64KiB first line was misclassified!"
    );

    // End-to-end pack + query on >64KiB line-1 .jsonl must succeed!
    let td = temp_dir("v2_h4");
    let src = td.join("big_line1.jsonl");
    let arc_path = td.join("big_line1.tfs");
    fs::write(&src, &content).unwrap();
    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(&[src], &arc_path, Arc::clone(&reg), &PackOptions::default()).unwrap();
    let arc = Archive::open(&arc_path, reg).unwrap();
    let res = query_entry(
        &arc,
        0,
        &QueryOptions {
            select: vec!["id".into()],
            where_expr: None,
            limit: Some(3),
        },
    )
    .expect("H4: query on >64KiB line-1 .jsonl should succeed");
    assert_eq!(res.rows.len(), 3);
    assert_eq!(res.rows[0][0], serde_json::json!(1));
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn v2_m2_tfsc_rejects_wrapping_offsets_reserved_flags_and_raw_len_mismatch() {
    use tfs_core::container::tfsc::decode_catalog_columnar;
    use tfs_core::transform::col_enc::{write_varint, zigzag_encode};

    // 1. Reserved hdr_flags bit (0x80) must be rejected
    let mut m_flag = vec![0u8, 0x84];
    write_varint(1, &mut m_flag);
    push_bytes_lp(b"tfs", &mut m_flag);
    write_varint(0, &mut m_flag);
    push_bytes_lp(b"store", &mut m_flag);
    write_varint(0, &mut m_flag); // 0 blocks
    write_varint(0, &mut m_flag); // 0 entries
    assert!(
        decode_catalog_columnar(&m_flag, &[]).is_err(),
        "M2: reserved hdr_flags bit 0x80 was accepted!"
    );

    // 2. Negative/wrapping block offset delta (delta = -10 from prev_end = 0) must be rejected
    let mut m_wrap = vec![0u8, 0x04];
    write_varint(1, &mut m_wrap);
    push_bytes_lp(b"tfs", &mut m_wrap);
    write_varint(0, &mut m_wrap);
    push_bytes_lp(b"store", &mut m_wrap);
    write_varint(1, &mut m_wrap); // 1 block
    write_varint(zigzag_encode(-10), &mut m_wrap); // negative offset!
    write_varint(4, &mut m_wrap);
    write_varint(4, &mut m_wrap);
    write_varint(0, &mut m_wrap);
    write_varint(1, &mut m_wrap);
    write_varint(0, &mut m_wrap);
    write_varint(1, &mut m_wrap);
    write_varint(1, &mut m_wrap);
    m_wrap.push(0);
    write_varint(1, &mut m_wrap);
    write_varint(0, &mut m_wrap); // 0 entries
    assert!(
        decode_catalog_columnar(&m_wrap, &[0u8; 4]).is_err(),
        "M2: negative wrapping block offset delta was accepted!"
    );

    // 3. trailer.footer_raw_len mismatch on TFSC archive must be rejected by Archive::open
    let td = temp_dir("v2_m2");
    let arc_path = td.join("bad_raw_len.tfs");
    let mut m_ok = vec![0u8, 0x04];
    write_varint(1, &mut m_ok);
    push_bytes_lp(b"tfs", &mut m_ok);
    write_varint(0, &mut m_ok);
    push_bytes_lp(b"store", &mut m_ok);
    write_varint(0, &mut m_ok);
    write_varint(0, &mut m_ok);
    write_tfsc_archive(&arc_path, b"", &m_ok, &[], Some(999_999));
    let reg = Arc::new(CodecRegistry::with_builtins());
    assert!(
        Archive::open(&arc_path, reg).is_err(),
        "M2: Archive::open accepted TFSC archive with mismatched trailer.footer_raw_len!"
    );
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn v2_m3_jshd_and_col_enc_reject_trailing_bytes_and_reserved_flags() {
    use tfs_core::transform::col_enc::{decode_column_bounded, write_varint};
    use tfs_core::transform::json_tree::decode_json_tree_bounded;

    // 1. JSHD with trailing unconsumed bytes must be rejected
    let mut j = vec![2u8, 0, 0, 0, 0, 0, 0];
    push_bytes_lp(&[9], &mut j); // OP_EMPTY_OBJ -> "{}"
    j.extend_from_slice(&[0, 0, 0, 0]);
    // 2 empty fallback scalar cols
    for _ in 0..2 {
        j.push(3);
        write_varint(0, &mut j);
        push_bytes_lp(b"", &mut j);
    }
    j.extend_from_slice(b"GARBAGE_TAIL");
    assert!(
        decode_json_tree_bounded(&j, 1024).is_err(),
        "M3: JSHD accepted trailing garbage bytes!"
    );

    // 2. JSHD with trailing unconsumed opcodes must be rejected
    let mut j_op = vec![2u8, 0, 0, 0, 0, 0, 0];
    push_bytes_lp(&[9, 9], &mut j_op); // two root ops!
    j_op.extend_from_slice(&[0, 0, 0, 0]);
    for _ in 0..2 {
        j_op.push(3);
        write_varint(0, &mut j_op);
        push_bytes_lp(b"", &mut j_op);
    }
    assert!(
        decode_json_tree_bounded(&j_op, 1024).is_err(),
        "M3: JSHD accepted trailing unconsumed opcodes!"
    );

    // 3. HexBinary reserved flag bits (0x80) and uuid_hyphens with fixed_hex_chars != 32
    let mut hex_bad_flags = vec![9u8]; // ColEncTag::HexBinary
    write_varint(0, &mut hex_bad_flags);
    hex_bad_flags.push(0x80); // reserved bit
    write_varint(8, &mut hex_bad_flags);
    assert!(
        decode_column_bounded(&hex_bad_flags, 1024).is_err(),
        "M3: HexBinary accepted reserved flag bit 0x80!"
    );

    let mut hex_bad_uuid = vec![9u8];
    write_varint(0, &mut hex_bad_uuid);
    hex_bad_uuid.push(0x04); // uuid_hyphens = true
    write_varint(16, &mut hex_bad_uuid); // != 32!
    assert!(
        decode_column_bounded(&hex_bad_uuid, 1024).is_err(),
        "M3: HexBinary accepted uuid_hyphens with fixed_hex_chars=16!"
    );

    // 4. Float64 reserved flag bits (0x80)
    let mut f64_bad_flags = vec![11u8]; // ColEncTag::Float64
    write_varint(0, &mut f64_bad_flags);
    f64_bad_flags.extend_from_slice(&[0x80, 0, 1]);
    assert!(
        decode_column_bounded(&f64_bad_flags, 1024).is_err(),
        "M3: Float64 accepted reserved flag bit 0x80!"
    );
}

#[test]
fn v2_m4_medium_json_lone_file_not_double_compressed() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tfs_core::{ByteCodec, CodecOptions, CodecResourceLimits};

    struct CountingCompressCodec {
        calls: Arc<AtomicUsize>,
    }
    impl ByteCodec for CountingCompressCodec {
        fn id(&self) -> &str {
            "custom:count_comp_v2_m4"
        }
        fn compress(&self, input: &[u8], _opts: &CodecOptions) -> tfs_core::Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            // Make compressed payload slightly smaller so it's kept
            zstd::bulk::compress(input, 1).map_err(|e| tfs_core::TfsError::Codec {
                codec: self.id().into(),
                message: e.to_string(),
            })
        }
        fn compress_with_limits(
            &self,
            input: &[u8],
            opts: &CodecOptions,
            _limits: CodecResourceLimits,
        ) -> tfs_core::Result<Vec<u8>> {
            self.compress(input, opts)
        }
        fn decompress(&self, input: &[u8], raw_len: usize) -> tfs_core::Result<Vec<u8>> {
            zstd::bulk::decompress(input, raw_len).map_err(|e| tfs_core::TfsError::Codec {
                codec: self.id().into(),
                message: e.to_string(),
            })
        }
    }

    let td = temp_dir("v2_m4");
    let dir = td.join("mix");
    fs::create_dir_all(&dir).unwrap();
    // Create 2 medium JSON files (~90 KiB each) where random payloads make raw beat JSHD,
    // plus a 3rd medium JSON file pushed into a lone 1-file group under solid_block_size=200 KiB.
    let mut state: u64 = 0xDEAD_BEEF_CAFE_BABE;
    let mut rand_str = |len: usize| -> String {
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            s.push((b'a' + (state % 26) as u8) as char);
        }
        s
    };
    for fi in 0..3usize {
        let payload = format!("{{\"blob\":\"{}\"}}", rand_str(90_000));
        fs::write(dir.join(format!("f{fi}.json")), payload).unwrap();
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let reg = Arc::new(CodecRegistry::with_builtins());
    reg.register_custom(Arc::new(CountingCompressCodec {
        calls: Arc::clone(&calls),
    }))
    .unwrap();

    pack_paths(
        &[dir],
        &td.join("mix.tfs"),
        reg,
        &PackOptions {
            codec_id: "custom:count_comp_v2_m4".into(),
            transform_policy: TransformPolicy::Auto,
            solid_block_size: 200 * 1024,
            enable_dict: false,
            mem_budget_bytes: Some(32 * 1024 * 1024),
            verify_after_write: true,
            ..Default::default()
        },
    )
    .unwrap();

    // Group 0 ([f0, f1]): 2 calls (jshd_solid + raw_solid, emitting raw_blk directly without Step 4c re-compress!).
    // Group 1 ([f2], lone): routed to other_medium -> at most 2 calls (jshd + raw), NO Step 4c re-compress!
    // Total <= 4 calls (unpatched did 6+: Step 4a dual-compress on both groups + Step 4c re-compress of all 3!).
    assert!(
        calls.load(Ordering::SeqCst) <= 4,
        "M4: medium JSON coalescing triggered {} compress calls (expected <= 4)",
        calls.load(Ordering::SeqCst)
    );
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn v2_l2_block_integrity_downgrades_to_file_when_no_block_hashes() {
    use tfs_core::IntegrityMode;

    let td = temp_dir("v2_l2");
    let src = td.join("single.txt");
    let arc_path = td.join("single.tfs");
    fs::write(&src, "hello world\n".repeat(100)).unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(
        &[src],
        &arc_path,
        Arc::clone(&reg),
        &PackOptions {
            integrity_mode: IntegrityMode::Block,
            verify_after_write: true,
            ..Default::default()
        },
    )
    .unwrap();

    let arc = Archive::open(&arc_path, reg).unwrap();
    assert_eq!(
        arc.integrity_mode(),
        IntegrityMode::File,
        "L2: single-file archive with 0 block hashes should report IntegrityMode::File"
    );
    assert!(arc.entry_has_sha256(0));
    let _ = fs::remove_dir_all(&td);
}
