use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tfs_core::container::pack_paths;
use tfs_core::ops::archive_info;
use tfs_core::{
    Archive, CodecOptions, CodecRegistry, PackOptions, RoundtripMode, TransformKind,
    TransformPolicy,
};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tfs_tr_test_{}_{}_{}",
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
fn strict_roundtrip_torture_csv_with_forced_tabular() {
    let td = temp_dir("torture_csv");
    let src = td.join("torture.csv");
    let mut raw = Vec::new();
    raw.extend_from_slice(b"# leading comment 1\r\n# leading comment 2\r\n");
    raw.extend_from_slice(b"id,zip,amt,label,note\r\n");
    for i in 0..200 {
        if i % 19 == 0 {
            raw.extend_from_slice(
                format!("{i},\"00123\",-0.00,\"multi\nline \"\"quoted\"\"\",\"has, comma\"\r\n")
                    .as_bytes(),
            );
        } else if i % 23 == 0 {
            raw.extend_from_slice(format!("{i},02138,+12.50,ragged\r\n").as_bytes());
        } else {
            raw.extend_from_slice(format!("{i},02138,100.000,normal,ok\r\n").as_bytes());
        }
    }
    raw.extend_from_slice(b"999,00001,-0.00,no_eol,end");
    fs::write(&src, &raw).unwrap();

    let out = td.join("torture.tfs");
    let reg = Arc::new(CodecRegistry::with_builtins());
    let opts = PackOptions {
        transform_policy: TransformPolicy::Tabular,
        verify_after_write: true,
        ..Default::default()
    };
    pack_paths(&[src], &out, Arc::clone(&reg), &opts).unwrap();

    let arc = Archive::open(&out, Arc::clone(&reg)).unwrap();
    let info = archive_info(&arc);
    assert!(info.by_transform.contains_key("tabular"), "expected tabular transform");
    assert_eq!(arc.read_entry_bytes(0).unwrap(), raw);

    // Also test --semantic mode normalizes `-0.00` / `100.000` cleanly without error
    let out_sem = td.join("torture_sem.tfs");
    let opts_sem = PackOptions {
        mode: RoundtripMode::Semantic,
        transform_policy: TransformPolicy::Tabular,
        verify_after_write: true,
        ..Default::default()
    };
    pack_paths(&[td.join("torture.csv")], &out_sem, Arc::clone(&reg), &opts_sem).unwrap();
    let arc_sem = Archive::open(&out_sem, Arc::clone(&reg)).unwrap();
    let sem_bytes = arc_sem.read_entry_bytes(0).unwrap();
    let sem_text = String::from_utf8(sem_bytes).unwrap();
    assert!(sem_text.contains("999,00001,0,no_eol,end"));

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn strict_roundtrip_jsonl_with_mixed_styles_and_fallback() {
    let td = temp_dir("jsonl");
    let src = td.join("events.jsonl");
    let mut raw = String::new();
    for i in 0..150 {
        if i % 30 == 0 {
            // Quirky non-standard line -> must hit fallback lane and round-trip identically!
            raw.push_str(&format!("{{  \"weird\" :  {i} , \"note\": \"extra spaces\"  }}\n"));
        } else if i % 2 == 0 {
            raw.push_str(&format!(
                "{{\"id\":{i},\"kind\":\"span\",\"svc\":\"gateway\",\"ok\":true,\"ms\":{}}}\n",
                i * 3
            ));
        } else {
            raw.push_str(&format!(
                "{{\"id\": {i}, \"kind\": \"metric\", \"val\": {:.2}, \"host\": \"n1\"}}\n",
                12.5 + i as f64
            ));
        }
    }
    raw.push_str("{\"id\":999,\"kind\":\"tail\",\"ok\":false}"); // no trailing EOL
    fs::write(&src, &raw).unwrap();

    let out = td.join("events.tfs");
    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(
        &[src.clone()],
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
    assert_eq!(arc.entries()[0].chunks[0].transform, TransformKind::Jsonl);
    assert_eq!(arc.read_entry_bytes(0).unwrap(), raw.as_bytes());

    // Semantic mode produces valid compact JSON lines
    let out_sem = td.join("events_sem.tfs");
    pack_paths(
        &[src],
        &out_sem,
        Arc::clone(&reg),
        &PackOptions {
            mode: RoundtripMode::Semantic,
            transform_policy: TransformPolicy::Jsonl,
            verify_after_write: true,
            ..Default::default()
        },
    )
    .unwrap();
    let arc_sem = Archive::open(&out_sem, Arc::clone(&reg)).unwrap();
    let decoded = String::from_utf8(arc_sem.read_entry_bytes(0).unwrap()).unwrap();
    for line in decoded.lines() {
        serde_json::from_str::<serde_json::Value>(line).expect("valid JSON line");
    }

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn strict_roundtrip_log_template_and_frontcode() {
    let td = temp_dir("log_fc");

    // 1. LogTemplate (mixed progress + syslog style)
    let log_src = td.join("app.log");
    let mut log_raw = String::new();
    for i in 0..500 {
        if i % 5 == 0 {
            log_raw.push_str(&format!("frame {i}/500\n"));
        } else {
            log_raw.push_str(&format!(
                "2026-12-15T00:00:{:02}.{:03}Z INFO [svc@node-01] req_id={i:06} latency={:.2}ms\n",
                (i / 10) % 60,
                i % 1000,
                1.5 + (i as f64) * 0.01
            ));
        }
    }
    fs::write(&log_src, &log_raw).unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    let log_out = td.join("app.log.tfs");
    pack_paths(
        &[log_src],
        &log_out,
        Arc::clone(&reg),
        &PackOptions {
            transform_policy: TransformPolicy::LogTemplate,
            verify_after_write: true,
            ..Default::default()
        },
    )
    .unwrap();
    let arc_log = Archive::open(&log_out, Arc::clone(&reg)).unwrap();
    assert_eq!(arc_log.entries()[0].chunks[0].transform, TransformKind::LogTemplate);
    assert_eq!(arc_log.read_entry_bytes(0).unwrap(), log_raw.as_bytes());

    // 2. FrontCode (sorted wordlist / path list)
    let fc_src = td.join("paths.txt");
    let mut fc_raw = String::new();
    for i in 0..400 {
        fc_raw.push_str(&format!("/usr/share/doc/package-{:03}/subsection/file_{i:04}.txt\n", i / 20));
    }
    fs::write(&fc_src, &fc_raw).unwrap();
    let fc_out = td.join("paths.tfs");
    pack_paths(
        &[fc_src],
        &fc_out,
        Arc::clone(&reg),
        &PackOptions {
            transform_policy: TransformPolicy::FrontCode,
            verify_after_write: true,
            ..Default::default()
        },
    )
    .unwrap();
    let arc_fc = Archive::open(&fc_out, Arc::clone(&reg)).unwrap();
    assert_eq!(arc_fc.entries()[0].chunks[0].transform, TransformKind::FrontCode);
    assert_eq!(arc_fc.read_entry_bytes(0).unwrap(), fc_raw.as_bytes());

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn strict_roundtrip_all_tier_a_single_files_if_present() {
    let bench_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("bench/datasets");
    if !bench_dir.exists() {
        return;
    }

    let td = temp_dir("tier_a");
    let reg = Arc::new(CodecRegistry::with_builtins());
    let files = [
        "synth/torture_edge_cases.csv",
        "synth/market_ohlcv.csv",
        "synth/otel_events.jsonl",
        "synth/agent_transcripts.jsonl",
        "synth/prose_docs.txt",
        "synth/random_blob.bin",
        "real/csv/ieee_oui.csv",
        "real/csv/matplotlib_stocks.csv",
        "real/logs/dpkg.log",
        "real/logs/Xorg.0.log",
        "real/text/american_english_wordlist.txt",
    ];

    for rel in files {
        let p = bench_dir.join(rel);
        if !p.exists() {
            continue;
        }
        let out = td.join(format!("{}.tfs", rel.replace('/', "_")));
        pack_paths(
            &[p.clone()],
            &out,
            Arc::clone(&reg),
            &PackOptions {
                codec_id: "zstd".into(),
                codec_opts: CodecOptions::with_level(3),
                mode: RoundtripMode::Strict,
                transform_policy: TransformPolicy::Auto,
                verify_after_write: true,
                ..Default::default()
            },
        )
        .unwrap_or_else(|e| panic!("failed strict round-trip on {rel}: {e}"));
    }

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn tabular_header_separated_and_semantic_preserves_fixed_dec() {
    use tfs_core::ops::{grep_archive, GrepOptions};
    use tfs_core::transform::col_enc::ColEncTag;
    use tfs_core::transform::tabular::parse_tabular_meta;

    let td = temp_dir("header_fixed_dec");
    let src = td.join("prices.csv");
    let mut raw = String::from("id,price,status\n");
    for i in 0..500 {
        raw.push_str(&format!("{i},{:.2},200\n", 100.00 + (i as f64) * 0.10));
    }
    fs::write(&src, &raw).unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    for (name, mode) in [
        ("strict", RoundtripMode::Strict),
        ("semantic", RoundtripMode::Semantic),
    ] {
        let out = td.join(format!("prices_{name}.tfs"));
        pack_paths(
            &[src.clone()],
            &out,
            Arc::clone(&reg),
            &PackOptions {
                mode,
                transform_policy: TransformPolicy::Tabular,
                verify_after_write: true,
                ..Default::default()
            },
        )
        .unwrap();

        let arc = Archive::open(&out, Arc::clone(&reg)).unwrap();
        let chunk = &arc.entries()[0].chunks[0];
        let meta = parse_tabular_meta(chunk.transform_meta.as_deref().unwrap()).unwrap();
        assert_eq!(meta.header_row.as_deref(), Some(b"id,price,status".as_slice()));

        let col0 = arc
            .read_stream_bytes(chunk.streams.iter().find(|s| s.role == "col:0").unwrap())
            .unwrap();
        let col1 = arc
            .read_stream_bytes(chunk.streams.iter().find(|s| s.role == "col:1").unwrap())
            .unwrap();
        let col2 = arc
            .read_stream_bytes(chunk.streams.iter().find(|s| s.role == "col:2").unwrap())
            .unwrap();
        assert_eq!(col0[0], ColEncTag::IntDelta as u8, "{name}: col 0 should use IntDelta");
        assert_eq!(
            col1[0],
            ColEncTag::FixedDecDelta as u8,
            "{name}: col 1 should use FixedDecDelta"
        );
        assert_eq!(col2[0], ColEncTag::Const as u8, "{name}: col 2 should use Const");

        let hits = grep_archive(
            &arc,
            &GrepOptions {
                pattern: "price".to_string(),
                fixed_string: true,
                ignore_case: false,
                context: 0,
                files_with_matches: false,
                max_matches: None,
                globs: Vec::new(),
                member: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(hits.matches.len(), 1);
        assert_eq!(hits.matches[0].line_number, 1);
    }

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn medium_raw_files_coalesce_into_solid_blocks_in_bundles() {
    let td = temp_dir("coalesce_raw");
    let dir = td.join("docs");
    fs::create_dir_all(&dir).unwrap();

    // 6 varied prose files (~90 KB each, > 64 KB threshold, < 1 MB coalesce limit) that fall back to Raw
    let sentences = [
        "When archiving diverse prose documents, bounded solid blocks preserve fast random access while exploiting cross-file vocabulary.",
        "Adaptive guardrails ensure reversible transforms never regress compression ratio compared to raw byte codecs.",
        "Columnar projection lets analytical queries skip unrelated streams without reading or decompressing unused fields.",
        "Self-contained archives embed dictionaries, CRC32 block checksums, and a compressed CBOR catalog at EOF.",
        "Deduplication via SHA-256 collapses identical configuration manifests across deep directory trees automatically.",
        "Streaming pipelines can inspect slices, line counts, and literal matches directly from compressed storage.",
    ];
    for i in 0..6 {
        let mut content = format!("Chapter {i}: Archival Design Notes\n\n");
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15 ^ (i as u64 * 1337);
        while content.len() < 90_000 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let s1 = sentences[((state >> 16) as usize) % sentences.len()];
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let s2 = sentences[((state >> 16) as usize) % sentences.len()];
            content.push_str(s1);
            content.push(' ');
            content.push_str(s2);
            content.push_str("\n\n");
        }
        fs::write(dir.join(format!("doc_{i:02}.md")), content).unwrap();
    }

    let out = td.join("docs.tfs");
    let reg = Arc::new(CodecRegistry::with_builtins());
    let summary = pack_paths(
        &[dir],
        &out,
        Arc::clone(&reg),
        &PackOptions {
            verify_after_write: true,
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(summary.entries, 6);
    assert!(
        summary.blocks <= 2,
        "expected 6 medium ~90KB raw files (~540KB total) to coalesce into 1 solid block, got {} blocks",
        summary.blocks
    );

    let _ = fs::remove_dir_all(&td);
}
