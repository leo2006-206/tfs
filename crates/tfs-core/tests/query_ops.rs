use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use tfs_core::container::pack_paths;
use tfs_core::ops::{grep_archive, GrepOptions};
use tfs_core::{
    inspect_schema, query_entry, read_columns, Archive, CodecRegistry, EntrySchema, PackOptions,
    QueryOptions, TransformPolicy,
};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tfs_qtest_{}_{}_{}",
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

#[test]
fn tabular_schema_and_column_pruned_query() {
    let td = temp_dir("tab_q");
    let src = td.join("wide.csv");
    // Generate >300 KB wide CSV so individual big columns become separate physical Blocks!
    let mut csv = String::from("id,site,latency_ms,status,big_payload_a,big_payload_b\n");
    for i in 0..4000 {
        let site = ["om1", "rs1", "rs2"][i % 3];
        let lat = 100 + (i % 900);
        let st = if i % 100 == 0 { 500 } else { 200 };
        csv.push_str(&format!(
            "{i},{site},{lat},{st},payload_alpha_{i:06}_xxxxxxxxxxxxxxxxxxxxxx,payload_beta_{i:06}_yyyyyyyyyyyyyyyyyyyyyy\n"
        ));
    }
    fs::write(&src, &csv).unwrap();

    let out = td.join("wide.csv.tfs");
    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(
        std::slice::from_ref(&src),
        &out,
        Arc::clone(&reg),
        &PackOptions {
            transform_policy: TransformPolicy::Tabular,
            verify_after_write: true,
            ..Default::default()
        },
    )
    .unwrap();

    let arc = Archive::open(&out, Arc::clone(&reg)).unwrap();

    // 1. O(1) metadata-only schema
    let schema = inspect_schema(&arc, 0).unwrap();
    match schema {
        EntrySchema::Tabular {
            columns,
            row_count,
            from_metadata_only,
            ..
        } => {
            assert!(from_metadata_only);
            assert_eq!(row_count, Some(4000));
            assert_eq!(columns.len(), 6);
        }
        other => panic!("expected Tabular schema, got {other:?}"),
    }

    // 2. Column-pruned query: select only id & latency_ms where site == 'om1' and status == 500
    let res = query_entry(
        &arc,
        0,
        &QueryOptions {
            select: vec!["id".into(), "latency_ms".into()],
            where_expr: Some("site == 'om1' and status == 500 and latency_ms >= 200".into()),
            limit: Some(10),
        },
    )
    .unwrap();
    assert!(res.stats.column_pruned);
    assert!(
        res.stats.blocks_read < res.stats.blocks_total,
        "expected column I/O pruning: read {} of {} blocks",
        res.stats.blocks_read,
        res.stats.blocks_total
    );
    assert!(!res.rows.is_empty());
    assert!(res.rows.len() <= 10);
    for row in &res.rows {
        let lat = row[1].as_f64().unwrap();
        assert!(lat >= 200.0);
    }

    // 3. Columnar `read_columns` helper for Python bindings
    let (cols, _) = read_columns(
        &arc,
        0,
        &QueryOptions {
            select: vec!["site".into(), "status".into()],
            where_expr: Some("status != 200".into()),
            limit: Some(5),
        },
    )
    .unwrap();
    assert_eq!(cols["site"].len(), 5);
    assert_eq!(cols["status"].len(), 5);

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn jsonl_schema_field_pruned_query_and_nested_dotted_paths() {
    let td = temp_dir("jsonl_q");
    let src = td.join("transcript.jsonl");
    let mut text = String::new();
    for i in 0..1500 {
        let big_content = format!("big markdown payload step {i} {}", "abcdefghij ".repeat(25));
        if i % 2 == 0 {
            text.push_str(&format!(
                "{{\"step\":{i},\"type\":\"PLANNER_RESPONSE\",\"tokens\":{},\"attrs\":{{\"http.status\":200,\"region\":\"us-east-1\"}},\"content\":\"{big_content}\"}}\n",
                100 + i
            ));
        } else {
            text.push_str(&format!(
                "{{\"step\":{i},\"type\":\"TOOL_RESULT\",\"status\":\"{}\",\"content\":\"{big_content}\"}}\n",
                if i % 15 == 1 { "ERROR" } else { "OK" }
            ));
        }
    }
    fs::write(&src, &text).unwrap();

    let out = td.join("transcript.jsonl.tfs");
    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(
        std::slice::from_ref(&src),
        &out,
        Arc::clone(&reg),
        &PackOptions {
            transform_policy: TransformPolicy::Jsonl,
            verify_after_write: true,
            ..Default::default()
        },
    )
    .unwrap();

    let arc = Archive::open(&out, Arc::clone(&reg)).unwrap();

    // Schema from metadata only
    let schema = inspect_schema(&arc, 0).unwrap();
    match schema {
        EntrySchema::Jsonl {
            keys,
            schema_shapes,
            from_metadata_only,
            ..
        } => {
            assert!(from_metadata_only);
            assert!(keys.contains(&"content".to_string()));
            assert_eq!(schema_shapes.len(), 2);
        }
        other => panic!("expected Jsonl schema, got {other:?}"),
    }

    // Query metadata + nested dotted key `"http.status"` WITHOUT reading giant `content` block!
    let res = query_entry(
        &arc,
        0,
        &QueryOptions {
            select: vec![
                "step".into(),
                "type".into(),
                "tokens".into(),
                "attrs.http.status".into(),
            ],
            where_expr: Some(
                "type == 'PLANNER_RESPONSE' and tokens > 1000 and attrs.http.status == 200".into(),
            ),
            limit: Some(5),
        },
    )
    .unwrap();
    assert!(res.stats.column_pruned);
    assert!(
        res.stats.blocks_read < res.stats.blocks_total,
        "expected JSONL field pruning: read {} of {} blocks",
        res.stats.blocks_read,
        res.stats.blocks_total
    );
    assert_eq!(res.rows.len(), 5);
    assert_eq!(res.rows[0][1], serde_json::json!("PLANNER_RESPONSE"));
    assert_eq!(res.rows[0][3], serde_json::json!(200));

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn dictionary_pruned_grep_matches_raw_exactly() {
    let td = temp_dir("grep_sound");
    let log_src = td.join("svc.log");
    let mut log_text = String::new();
    for i in 0..3000 {
        let lvl = if i == 1234 || i == 2345 {
            "CRITICAL"
        } else {
            "INFO"
        };
        log_text.push_str(&format!(
            "2026-12-15T01:00:{:02}Z {lvl} [worker@node-{:02}] req_id={i:06} latency={:.2}ms\n",
            i % 60,
            i % 8,
            1.25 + (i % 100) as f64 * 0.1
        ));
    }
    fs::write(&log_src, &log_text).unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    let raw_tfs = td.join("raw.tfs");
    let tpl_tfs = td.join("tpl.tfs");
    pack_paths(
        std::slice::from_ref(&log_src),
        &raw_tfs,
        Arc::clone(&reg),
        &PackOptions {
            transform_policy: TransformPolicy::Raw,
            ..Default::default()
        },
    )
    .unwrap();
    pack_paths(
        std::slice::from_ref(&log_src),
        &tpl_tfs,
        Arc::clone(&reg),
        &PackOptions {
            transform_policy: TransformPolicy::LogTemplate,
            ..Default::default()
        },
    )
    .unwrap();

    let arc_raw = Archive::open(&raw_tfs, Arc::clone(&reg)).unwrap();
    let arc_tpl = Archive::open(&tpl_tfs, Arc::clone(&reg)).unwrap();

    for needle in ["CRITICAL", "NOT_PRESENT_AT_ALL", "node-07", "001234", "worker@node-03"] {
        let opts = GrepOptions {
            pattern: needle.into(),
            fixed_string: true,
            ignore_case: false,
            context: 0,
            files_with_matches: false,
            max_matches: None,
            globs: vec![],
            member: None,
            ..Default::default()
        };
        let r1 = grep_archive(&arc_raw, &opts).unwrap();
        let r2 = grep_archive(&arc_tpl, &opts).unwrap();
        assert_eq!(
            r1.matches.len(),
            r2.matches.len(),
            "grep mismatch for needle '{needle}'"
        );
        for (a, b) in r1.matches.iter().zip(r2.matches.iter()) {
            assert_eq!(a.line_number, b.line_number, "line number mismatch for '{needle}'");
            assert_eq!(a.text, b.text, "line text mismatch for '{needle}'");
        }
    }

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn tabular_horiz_diff_and_float_corra_column_pruned_query() {
    use tfs_core::transform::col_enc::{column_ref_dependency, ColEncTag};

    let td = temp_dir("corra_prune");
    let src = td.join("market_corra.csv");
    let col_names = [
        "id",
        "open",
        "high",
        "low",
        "close",
        "f_base",
        "f_corr",
        "big_unused_a",
        "big_unused_b",
    ];
    let mut csv = format!("{}\n", col_names.join(","));
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let mut next_u64 = || {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        rng
    };
    let mut all_ohlc: Vec<[f64; 4]> = Vec::with_capacity(3500);
    let mut all_floats: Vec<[f64; 2]> = Vec::with_capacity(3500);
    for i in 0..3500usize {
        // Large row-to-row jumps so vertical delta is huge, while horizontal spread is tiny!
        let r1 = (next_u64() % 500_000) as f64;
        let open = 100.00 + r1 * 0.01;
        let high = open + 0.05 + ((i % 7) as f64) * 0.01;
        let low = open - 0.05 - ((i % 5) as f64) * 0.01;
        let close = open + 0.01 * (((i % 9) as f64) - 4.0);
        // Variable-precision IEEE-754 float values with huge vertical jumps & tight horizontal correlation
        let r2 = (next_u64() % 1_000_000) as f64;
        let f_base = 10.123456789012345 + r2 * 0.017123456789;
        let f_corr = f_base + 1e-6 * (((i % 11) as f64) - 5.0);
        all_ohlc.push([open, high, low, close]);
        all_floats.push([f_base, f_corr]);
        csv.push_str(&format!(
            "{i},{open:.2},{high:.2},{low:.2},{close:.2},{f_base},{f_corr},unused_payload_alpha_{i:06}_aaaaaaaaaaaaaaaaaaaaaa,unused_payload_beta_{i:06}_bbbbbbbbbbbbbbbbbbbbbb\n"
        ));
    }
    fs::write(&src, &csv).unwrap();

    let out = td.join("market_corra.csv.tfs");
    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(
        std::slice::from_ref(&src),
        &out,
        Arc::clone(&reg),
        &PackOptions {
            transform_policy: TransformPolicy::Tabular,
            verify_after_write: true,
            ..Default::default()
        },
    )
    .unwrap();

    let arc = Archive::open(&out, Arc::clone(&reg)).unwrap();
    let chunk = &arc.entries()[0].chunks[0];

    // Identify one dependent HorizDiff child in OHLC (cols 1..=4) and one Float-Corra child in floats (cols 5..=6)
    let mut ohlc_child: Option<usize> = None;
    for ci in 1..=4 {
        let raw_col = arc
            .read_stream_bytes(chunk.streams.iter().find(|s| s.role == format!("col:{ci}")).unwrap())
            .unwrap();
        if raw_col[0] == ColEncTag::HorizDiff as u8 && column_ref_dependency(&raw_col).unwrap().is_some() {
            ohlc_child = Some(ci);
        }
    }
    let ohlc_ci = ohlc_child.expect("expected at least one OHLC column to use HorizDiff");

    let mut float_child: Option<usize> = None;
    for ci in 5..=6 {
        let raw_col = arc
            .read_stream_bytes(chunk.streams.iter().find(|s| s.role == format!("col:{ci}")).unwrap())
            .unwrap();
        if raw_col[0] == ColEncTag::Float64 as u8 && column_ref_dependency(&raw_col).unwrap().is_some() {
            float_child = Some(ci);
        }
    }
    let float_ci = float_child.expect("expected one correlated float column to use Float-Corra");

    let ohlc_name = col_names[ohlc_ci];
    let float_name = col_names[float_ci];

    let mut expected_rows: Vec<(f64, f64)> = Vec::new();
    for i in 0..3500usize {
        let ov = all_ohlc[i][ohlc_ci - 1];
        let fv = all_floats[i][float_ci - 5];
        if ov > 2500.0 {
            expected_rows.push((ov, fv));
        }
    }

    // Select ONLY the two dependent child columns WITHOUT selecting their parent columns or unused big columns!
    let res = query_entry(
        &arc,
        0,
        &QueryOptions {
            select: vec![ohlc_name.into(), float_name.into()],
            where_expr: Some(format!("{ohlc_name} > 2500.0")),
            limit: None,
        },
    )
    .unwrap();

    assert!(res.stats.column_pruned, "expected column_pruned=true");
    assert!(
        res.stats.blocks_read < res.stats.blocks_total,
        "expected I/O pruning skipping unused big columns: read {} of {}",
        res.stats.blocks_read,
        res.stats.blocks_total
    );
    assert_eq!(res.rows.len(), expected_rows.len());
    for (got, (exp_o, exp_f)) in res.rows.iter().zip(expected_rows.iter()) {
        let go = got[0].as_f64().unwrap();
        let gf = got[1].as_f64().unwrap();
        assert!((go - exp_o).abs() < 1e-6, "ohlc mismatch: {go} vs {exp_o}");
        assert!((gf - exp_f).abs() < 1e-11, "float mismatch: {gf} vs {exp_f}");
    }

    let _ = fs::remove_dir_all(&td);
}
