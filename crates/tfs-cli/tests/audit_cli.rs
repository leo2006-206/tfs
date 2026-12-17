//! Automated CLI & isolated-subprocess regression tests for all audit issues.
//!
//! Crash/OOM/hang tests (`C3`, `C4`, `C6`, `C7`, `C9`) run `tfs` as an isolated child process
//! with a strict wall-clock timeout so red-state failures report cleanly instead of aborting
//! or freezing the test harness.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use tfs_core::container::format::{
    ArchiveHeader, ArchiveTrailer, BlockDesc, Catalog, ChunkDesc, DictDesc, EntryDesc,
    FOOTER_CODEC_STORE, FORMAT_VERSION, HEADER_LEN, RoundtripMode, StreamRef, TransformKind,
};
use tfs_core::transform::col_enc::write_varint;
use tfs_core::transform::tabular::{Eol, TabularMeta};
use tfs_core::{CodecOptions, DetectedKind};

fn tfs_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tfs")
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tfs_audit_cli_{}_{}_{}",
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

/// Run `tfs` with a hard timeout; returns `Err(msg)` if the child timed out (hang).
fn run_tfs_timeout(args: &[&str], timeout: Duration) -> Result<Output, String> {
    let mut child = Command::new(tfs_bin())
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tfs");
    let start = Instant::now();
    loop {
        if let Some(_status) = child.try_wait().expect("try_wait") {
            return Ok(child.wait_with_output().expect("wait_with_output"));
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "tfs {:?} timed out after {:?} (possible infinite hang)",
                args, timeout
            ));
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

/// Assert `tfs` returned a clean handled error (exit code 1 or 2, NOT panic 101, NOT signal/SIGABRT, NOT timeout).
fn assert_clean_error(args: &[&str], timeout: Duration) {
    let out = run_tfs_timeout(args, timeout).expect("command hung");
    let code = out.status.code();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        matches!(code, Some(1) | Some(2)),
        "expected clean exit 1/2 for {:?}, got status={:?} (code={:?}), stderr={}",
        args,
        out.status,
        code,
        stderr
    );
    assert!(
        !stderr.contains("panicked at"),
        "unexpected Rust panic for {:?}: {}",
        args,
        stderr
    );
}

/// Helper to craft a raw `.tfs` v1 file with an arbitrary `Catalog` (STORE-encoded CBOR footer)
/// and arbitrary raw payload bytes between header and footer.
fn write_crafted_archive(
    path: &Path,
    payload: &[u8],
    catalog: &Catalog,
    trailer_override: Option<fn(&mut ArchiveTrailer)>,
) {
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
    let mut trailer = ArchiveTrailer {
        footer_offset,
        footer_comp_len: cbor_raw.len() as u64,
        footer_raw_len: cbor_raw.len() as u32,
        footer_crc32,
        footer_codec_tag: FOOTER_CODEC_STORE,
    };
    if let Some(ov) = trailer_override {
        ov(&mut trailer);
    }
    f.write_all(&trailer.to_bytes()).unwrap();
}

// ============================================================================
// PHASE 1: CRITICAL SECURITY & PARSER HARDENING (C1-C9, H13)
// ============================================================================

#[cfg(unix)]
#[test]
fn c1_unpack_refuses_symlink_overwrite_escape() {
    use std::os::unix::fs::symlink;
    let td = temp_dir("c1");
    let victim = td.join("victim.txt");
    let src = td.join("pwn.txt");
    let arc = td.join("pwn.tfs");
    let dest = td.join("dest");
    fs::create_dir_all(&dest).unwrap();
    fs::write(&victim, b"SAFE").unwrap();
    fs::write(&src, b"PWN").unwrap();

    let st = Command::new(tfs_bin())
        .args(["pack", src.to_str().unwrap(), "-o", arc.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st.success());

    symlink(&victim, dest.join("pwn.txt")).unwrap();
    // Must refuse symlink escape both with and without --force (and must never overwrite victim!)
    assert_clean_error(
        &["unpack", arc.to_str().unwrap(), "-o", dest.to_str().unwrap()],
        Duration::from_secs(3),
    );
    assert_clean_error(
        &["unpack", arc.to_str().unwrap(), "-o", dest.to_str().unwrap(), "--force"],
        Duration::from_secs(3),
    );
    assert_eq!(fs::read(&victim).unwrap(), b"SAFE", "victim file was overwritten via symlink!");
    let _ = fs::remove_dir_all(&td);
}

#[cfg(unix)]
#[test]
fn c2_unpack_strips_setuid_setgid_sticky_bits() {
    use std::os::unix::fs::PermissionsExt;
    let td = temp_dir("c2");
    let src = td.join("suid.sh");
    let arc = td.join("suid.tfs");
    let dest = td.join("out");
    fs::write(&src, b"#!/bin/sh\necho hi\n").unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o4755)).unwrap();

    let st = Command::new(tfs_bin())
        .args(["pack", src.to_str().unwrap(), "-o", arc.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st.success());

    let st2 = Command::new(tfs_bin())
        .args(["unpack", arc.to_str().unwrap(), "-o", dest.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st2.success());

    let mode = fs::metadata(dest.join("suid.sh")).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode & 0o7000, 0, "special mode bits were restored: {:o}", mode);
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn c3_trailer_u64_overflow_rejected_cleanly() {
    let td = temp_dir("c3_wrap");
    let arc = td.join("wrap.tfs");
    let cat = Catalog {
        format_version: FORMAT_VERSION,
        creator: "test".into(),
        created_unix_s: 0,
        default_codec: "store".into(),
        dicts: vec![],
        blocks: vec![],
        entries: vec![],
        prev_footer_offset: None,
    };
    write_crafted_archive(&arc, b"", &cat, Some(|t| {
        t.footer_offset = 16;
        t.footer_comp_len = u64::MAX - 47;
    }));
    assert_clean_error(&["info", arc.to_str().unwrap()], Duration::from_secs(3));
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn c3_forged_footer_raw_len_does_not_oom_sigabrt() {
    let td = temp_dir("c3_rawlen");
    let src = td.join("a.txt");
    let arc = td.join("a.tfs");
    fs::write(&src, b"hello world\n").unwrap();
    let st = Command::new(tfs_bin())
        .args(["pack", src.to_str().unwrap(), "-o", arc.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st.success());

    // Flip footer_raw_len (bytes [len-16..len-12]) to u32::MAX
    let mut raw = fs::read(&arc).unwrap();
    let n = raw.len();
    raw[n - 16..n - 12].copy_from_slice(&u32::MAX.to_le_bytes());
    fs::write(&arc, &raw).unwrap();

    assert_clean_error(&["info", arc.to_str().unwrap()], Duration::from_secs(3));
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn c3_xz_decompression_bomb_capped_by_raw_len() {
    let td = temp_dir("c3_xz_bomb");
    let arc = td.join("xzbomb.tfs");
    // Compress 8 MiB of zeros with xz (~1.2 KB compressed), but claim raw_len = 16 bytes!
    let zeros = vec![0u8; 8 * 1024 * 1024];
    let mut enc = xz2::write::XzEncoder::new(Vec::new(), 1);
    enc.write_all(&zeros).unwrap();
    let comp = enc.finish().unwrap();
    let crc = crc32fast::hash(&comp);
    let blk_off = HEADER_LEN as u64;

    let cat = Catalog {
        format_version: FORMAT_VERSION,
        creator: "test".into(),
        created_unix_s: 0,
        default_codec: "xz".into(),
        dicts: vec![],
        blocks: vec![BlockDesc {
            block_id: 0,
            offset: blk_off,
            comp_len: comp.len() as u64,
            raw_len: 16, // lies about huge expansion!
            codec_id: "xz".into(),
            codec_opts: CodecOptions::default(),
            dict_id: None,
            crc32: crc,
        }],
        entries: vec![EntryDesc {
            path: "bomb.txt".into(),
            raw_size: 16,
            sha256: [0u8; 32],
            mtime_unix_s: 0,
            unix_mode: 0o644,
            line_count: Some(1),
            kind: DetectedKind::Text,
            roundtrip_mode: RoundtripMode::Strict,
            dedup_of: None,
            chunks: vec![ChunkDesc {
                raw_offset: 0,
                raw_len: 16,
                line_start: 0,
                line_count: 1,
                transform: TransformKind::Raw,
                transform_meta: None,
                streams: vec![StreamRef {
                    role: "raw".into(),
                    block_id: 0,
                    offset_in_block: 0,
                    len: 16,
                }],
                seek_table: None,
                zone_maps: None,
            }],
        }],
        prev_footer_offset: None,
    };
    write_crafted_archive(&arc, &comp, &cat, None);
    // Must fail quickly without allocating 8 MiB -> also verify fast (< 2s)
    assert_clean_error(&["cat", arc.to_str().unwrap()], Duration::from_secs(3));
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn c3_rle_and_frontcode_amplification_bombs_rejected_cleanly() {
    let td = temp_dir("c3_amp");

    // 1. RLE bomb: tag=2 (Rle), n=10, num_runs=1, run_len=u32::MAX, val_len=1, val='A'
    let mut rle_stream = vec![2u8];
    write_varint(10, &mut rle_stream);
    write_varint(1, &mut rle_stream);
    write_varint(u32::MAX as u64, &mut rle_stream);
    write_varint(1, &mut rle_stream);
    rle_stream.push(b'A');

    let meta = TabularMeta {
        delimiter: b',',
        col_names: vec!["a".into()],
        has_header: false,
        num_rows: 10,
        default_eol: Eol::Lf,
        preamble: vec![],
        non_default_eols: vec![],
        ragged_rows: vec![],
        semantic: false,
        header_row: None,
    };
    let mut meta_cbor = Vec::new();
    ciborium::into_writer(&meta, &mut meta_cbor).unwrap();

    let rle_arc = td.join("rle_bomb.tfs");
    let cat = Catalog {
        format_version: FORMAT_VERSION,
        creator: "test".into(),
        created_unix_s: 0,
        default_codec: "store".into(),
        dicts: vec![],
        blocks: vec![BlockDesc {
            block_id: 0,
            offset: HEADER_LEN as u64,
            comp_len: rle_stream.len() as u64,
            raw_len: rle_stream.len() as u64,
            codec_id: "store".into(),
            codec_opts: CodecOptions::default(),
            dict_id: None,
            crc32: crc32fast::hash(&rle_stream),
        }],
        entries: vec![EntryDesc {
            path: "a.csv".into(),
            raw_size: 20,
            sha256: [0u8; 32],
            mtime_unix_s: 0,
            unix_mode: 0o644,
            line_count: Some(10),
            kind: DetectedKind::Tabular,
            roundtrip_mode: RoundtripMode::Strict,
            dedup_of: None,
            chunks: vec![ChunkDesc {
                raw_offset: 0,
                raw_len: 20,
                line_start: 0,
                line_count: 10,
                transform: TransformKind::Tabular,
                transform_meta: Some(meta_cbor.clone()),
                streams: vec![StreamRef {
                    role: "col:0".into(),
                    block_id: 0,
                    offset_in_block: 0,
                    len: rle_stream.len() as u64,
                }],
                seek_table: None,
                zone_maps: None,
            }],
        }],
        prev_footer_offset: None,
    };
    write_crafted_archive(&rle_arc, &rle_stream, &cat, None);
    assert_clean_error(&["cat", rle_arc.to_str().unwrap()], Duration::from_secs(3));

    // 2. FrontCode amplification bomb: 1 MB base string copied 2000 times -> 2 GB output from 1 MB stream!
    let mut fc_stream = vec![7u8]; // ColEncTag::FrontCode
    let n_rows = 2000u64;
    let base_len = 1_000_000u64;
    write_varint(n_rows, &mut fc_stream);
    // lcp_lens: 0 for row 0, base_len for rows 1..n_rows
    write_varint(0, &mut fc_stream);
    for _ in 1..n_rows {
        write_varint(base_len, &mut fc_stream);
    }
    // suf_lens: base_len for row 0, 0 for rows 1..n_rows
    write_varint(base_len, &mut fc_stream);
    for _ in 1..n_rows {
        write_varint(0, &mut fc_stream);
    }
    fc_stream.extend(std::iter::repeat(b'X').take(base_len as usize));

    let meta_fc = TabularMeta {
        delimiter: b',',
        col_names: vec!["a".into()],
        has_header: false,
        num_rows: n_rows as usize,
        default_eol: Eol::Lf,
        preamble: vec![],
        non_default_eols: vec![],
        ragged_rows: vec![],
        semantic: false,
        header_row: None,
    };
    let mut meta_fc_cbor = Vec::new();
    ciborium::into_writer(&meta_fc, &mut meta_fc_cbor).unwrap();

    let fc_arc = td.join("fc_bomb.tfs");
    let cat_fc = Catalog {
        format_version: FORMAT_VERSION,
        creator: "test".into(),
        created_unix_s: 0,
        default_codec: "store".into(),
        dicts: vec![],
        blocks: vec![BlockDesc {
            block_id: 0,
            offset: HEADER_LEN as u64,
            comp_len: fc_stream.len() as u64,
            raw_len: fc_stream.len() as u64,
            codec_id: "store".into(),
            codec_opts: CodecOptions::default(),
            dict_id: None,
            crc32: crc32fast::hash(&fc_stream),
        }],
        entries: vec![EntryDesc {
            path: "a.csv".into(),
            raw_size: 1024,
            sha256: [0u8; 32],
            mtime_unix_s: 0,
            unix_mode: 0o644,
            line_count: Some(n_rows),
            kind: DetectedKind::Tabular,
            roundtrip_mode: RoundtripMode::Strict,
            dedup_of: None,
            chunks: vec![ChunkDesc {
                raw_offset: 0,
                raw_len: 1024, // claims tiny chunk raw_len!
                line_start: 0,
                line_count: n_rows,
                transform: TransformKind::Tabular,
                transform_meta: Some(meta_fc_cbor),
                streams: vec![StreamRef {
                    role: "col:0".into(),
                    block_id: 0,
                    offset_in_block: 0,
                    len: fc_stream.len() as u64,
                }],
                seek_table: None,
                zone_maps: None,
            }],
        }],
        prev_footer_offset: None,
    };
    write_crafted_archive(&fc_arc, &fc_stream, &cat_fc, None);
    assert_clean_error(&["cat", fc_arc.to_str().unwrap()], Duration::from_secs(3));

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn c4_crafted_oob_dedup_stream_and_fixeddec_divzero_no_panic() {
    let td = temp_dir("c4");

    // 1. OOB dedup_of
    let arc1 = td.join("oob_dedup.tfs");
    let cat1 = Catalog {
        format_version: FORMAT_VERSION,
        creator: "test".into(),
        created_unix_s: 0,
        default_codec: "store".into(),
        dicts: vec![],
        blocks: vec![],
        entries: vec![EntryDesc {
            path: "a.txt".into(),
            raw_size: 5,
            sha256: [0u8; 32],
            mtime_unix_s: 0,
            unix_mode: 0o644,
            line_count: Some(1),
            kind: DetectedKind::Text,
            roundtrip_mode: RoundtripMode::Strict,
            dedup_of: Some(999_999),
            chunks: vec![],
        }],
        prev_footer_offset: None,
    };
    write_crafted_archive(&arc1, b"", &cat1, None);
    assert_clean_error(&["cat", arc1.to_str().unwrap()], Duration::from_secs(3));

    // 2. FixedDecDelta scale = 64 -> 10i64.pow(64) wraps to 0 -> div-by-zero panic
    let mut fd_stream = vec![5u8]; // ColEncTag::FixedDecDelta
    write_varint(1, &mut fd_stream);
    fd_stream.push(64); // invalid scale > 9!
    write_varint(0, &mut fd_stream);
    let meta = TabularMeta {
        delimiter: b',',
        col_names: vec!["x".into()],
        has_header: false,
        num_rows: 1,
        default_eol: Eol::Lf,
        preamble: vec![],
        non_default_eols: vec![],
        ragged_rows: vec![],
        semantic: false,
        header_row: None,
    };
    let mut meta_cbor = Vec::new();
    ciborium::into_writer(&meta, &mut meta_cbor).unwrap();
    let arc2 = td.join("divzero.tfs");
    let cat2 = Catalog {
        format_version: FORMAT_VERSION,
        creator: "test".into(),
        created_unix_s: 0,
        default_codec: "store".into(),
        dicts: vec![],
        blocks: vec![BlockDesc {
            block_id: 0,
            offset: HEADER_LEN as u64,
            comp_len: fd_stream.len() as u64,
            raw_len: fd_stream.len() as u64,
            codec_id: "store".into(),
            codec_opts: CodecOptions::default(),
            dict_id: None,
            crc32: crc32fast::hash(&fd_stream),
        }],
        entries: vec![EntryDesc {
            path: "a.csv".into(),
            raw_size: 4,
            sha256: [0u8; 32],
            mtime_unix_s: 0,
            unix_mode: 0o644,
            line_count: Some(1),
            kind: DetectedKind::Tabular,
            roundtrip_mode: RoundtripMode::Strict,
            dedup_of: None,
            chunks: vec![ChunkDesc {
                raw_offset: 0,
                raw_len: 4,
                line_start: 0,
                line_count: 1,
                transform: TransformKind::Tabular,
                transform_meta: Some(meta_cbor),
                streams: vec![StreamRef {
                    role: "col:0".into(),
                    block_id: 0,
                    offset_in_block: 0,
                    len: fd_stream.len() as u64,
                }],
                seek_table: None,
                zone_maps: None,
            }],
        }],
        prev_footer_offset: None,
    };
    write_crafted_archive(&arc2, &fd_stream, &cat2, None);
    assert_clean_error(&["cat", arc2.to_str().unwrap()], Duration::from_secs(3));

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn c6_where_deep_nesting_does_not_stack_overflow() {
    let td = temp_dir("c6");
    let csv = td.join("d.csv");
    let arc = td.join("d.tfs");
    fs::write(&csv, "a,b\n1,2\n3,4\n5,6\n7,8\n").unwrap();
    assert!(Command::new(tfs_bin())
        .args(["pack", csv.to_str().unwrap(), "-o", arc.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let deep_parens = format!("{}a==1{}", "(".repeat(25_000), ")".repeat(25_000));
    assert_clean_error(
        &["query", arc.to_str().unwrap(), "--where", &deep_parens],
        Duration::from_secs(3),
    );

    let deep_not = format!("{}a==1", "!".repeat(25_000));
    assert_clean_error(
        &["query", arc.to_str().unwrap(), "--where", &deep_not],
        Duration::from_secs(3),
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn c7_zero_col_tabular_does_not_hang() {
    let td = temp_dir("c7");
    let arc = td.join("hang.tfs");
    let meta = TabularMeta {
        delimiter: b',',
        col_names: vec![],
        has_header: false,
        num_rows: (1usize << 58) + 1,
        default_eol: Eol::None,
        preamble: vec![],
        non_default_eols: vec![],
        ragged_rows: vec![],
        semantic: false,
        header_row: None,
    };
    let mut meta_cbor = Vec::new();
    ciborium::into_writer(&meta, &mut meta_cbor).unwrap();
    let cat = Catalog {
        format_version: FORMAT_VERSION,
        creator: "test".into(),
        created_unix_s: 0,
        default_codec: "store".into(),
        dicts: vec![],
        blocks: vec![],
        entries: vec![EntryDesc {
            path: "hang.csv".into(),
            raw_size: 10,
            sha256: [0u8; 32],
            mtime_unix_s: 0,
            unix_mode: 0o644,
            line_count: Some(1),
            kind: DetectedKind::Tabular,
            roundtrip_mode: RoundtripMode::Strict,
            dedup_of: None,
            chunks: vec![ChunkDesc {
                raw_offset: 0,
                raw_len: 10,
                line_start: 0,
                line_count: 1,
                transform: TransformKind::Tabular,
                transform_meta: Some(meta_cbor),
                streams: vec![],
                seek_table: None,
                zone_maps: None,
            }],
        }],
        prev_footer_offset: None,
    };
    write_crafted_archive(&arc, b"", &cat, None);
    assert_clean_error(&["cat", arc.to_str().unwrap()], Duration::from_secs(2));
    assert_clean_error(&["query", arc.to_str().unwrap()], Duration::from_secs(2));
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn c8_verify_rejects_self_dedup_bogus_dict_and_bad_catalog_version() {
    let td = temp_dir("c8");
    let arc = td.join("bypass.tfs");
    let cat = Catalog {
        format_version: 999,
        creator: "test".into(),
        created_unix_s: 0,
        default_codec: "store".into(),
        dicts: vec![DictDesc {
            dict_id: 0,
            codec_id: "zstd".into(),
            offset: 9_999_999,
            len: 64,
            crc32: 0xDEAD_BEEF,
        }],
        blocks: vec![],
        entries: vec![EntryDesc {
            path: "fake.txt".into(),
            raw_size: 12_345,
            sha256: [0xaa; 32],
            mtime_unix_s: 0,
            unix_mode: 0o644,
            line_count: Some(1),
            kind: DetectedKind::Text,
            roundtrip_mode: RoundtripMode::Strict,
            dedup_of: Some(0), // self-reference!
            chunks: vec![],
        }],
        prev_footer_offset: None,
    };
    write_crafted_archive(&arc, b"", &cat, None);
    assert_clean_error(&["verify", arc.to_str().unwrap()], Duration::from_secs(3));
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn c9_col_enc_integer_overflow_slice_no_panic() {
    let td = temp_dir("c9");
    let arc = td.join("const_ov.tfs");
    // Const column: tag=1, n=1, len=u64::MAX
    let mut col = vec![1u8];
    write_varint(1, &mut col);
    write_varint(u64::MAX, &mut col);

    let meta = TabularMeta {
        delimiter: b',',
        col_names: vec!["x".into()],
        has_header: false,
        num_rows: 1,
        default_eol: Eol::Lf,
        preamble: vec![],
        non_default_eols: vec![],
        ragged_rows: vec![],
        semantic: false,
        header_row: None,
    };
    let mut meta_cbor = Vec::new();
    ciborium::into_writer(&meta, &mut meta_cbor).unwrap();
    let cat = Catalog {
        format_version: FORMAT_VERSION,
        creator: "test".into(),
        created_unix_s: 0,
        default_codec: "store".into(),
        dicts: vec![],
        blocks: vec![BlockDesc {
            block_id: 0,
            offset: HEADER_LEN as u64,
            comp_len: col.len() as u64,
            raw_len: col.len() as u64,
            codec_id: "store".into(),
            codec_opts: CodecOptions::default(),
            dict_id: None,
            crc32: crc32fast::hash(&col),
        }],
        entries: vec![EntryDesc {
            path: "ov.csv".into(),
            raw_size: 4,
            sha256: [0u8; 32],
            mtime_unix_s: 0,
            unix_mode: 0o644,
            line_count: Some(1),
            kind: DetectedKind::Tabular,
            roundtrip_mode: RoundtripMode::Strict,
            dedup_of: None,
            chunks: vec![ChunkDesc {
                raw_offset: 0,
                raw_len: 4,
                line_start: 0,
                line_count: 1,
                transform: TransformKind::Tabular,
                transform_meta: Some(meta_cbor),
                streams: vec![StreamRef {
                    role: "col:0".into(),
                    block_id: 0,
                    offset_in_block: 0,
                    len: col.len() as u64,
                }],
                seek_table: None,
                zone_maps: None,
            }],
        }],
        prev_footer_offset: None,
    };
    write_crafted_archive(&arc, &col, &cat, None);
    assert_clean_error(&["cat", arc.to_str().unwrap()], Duration::from_secs(3));
    assert_clean_error(&["grep", "-F", "foo", arc.to_str().unwrap()], Duration::from_secs(3));
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn h13_unpack_refuses_overwrite_without_force_and_allows_with_force() {
    let td = temp_dir("h13_force");
    let src = td.join("file.txt");
    let arc = td.join("file.tfs");
    let dest = td.join("dest");
    fs::create_dir_all(&dest).unwrap();
    fs::write(&src, b"NEW_DATA").unwrap();
    fs::write(dest.join("file.txt"), b"EXISTING_DATA").unwrap();

    assert!(Command::new(tfs_bin())
        .args(["pack", src.to_str().unwrap(), "-o", arc.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    // Q1: Must refuse to overwrite existing file by default!
    assert_clean_error(
        &["unpack", arc.to_str().unwrap(), "-o", dest.to_str().unwrap()],
        Duration::from_secs(3),
    );
    assert_eq!(fs::read(dest.join("file.txt")).unwrap(), b"EXISTING_DATA");

    // With --force, overwrite succeeds!
    let out = Command::new(tfs_bin())
        .args(["unpack", arc.to_str().unwrap(), "-o", dest.to_str().unwrap(), "--force"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "unpack --force failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(dest.join("file.txt")).unwrap(), b"NEW_DATA");
    let _ = fs::remove_dir_all(&td);
}

// ============================================================================
// PHASE 2 & 3: HIGH / MEDIUM CLI REGRESSIONS (H1, H5, H8, M4, M5, M9, M10, Q2)
// ============================================================================

#[test]
fn h1_where_utf8_escape_does_not_panic() {
    let td = temp_dir("h1");
    let csv = td.join("u.csv");
    let arc = td.join("u.tfs");
    fs::write(&csv, "a,b\né,1\nx,2\ny,3\nz,4\n").unwrap();
    assert!(Command::new(tfs_bin())
        .args(["pack", csv.to_str().unwrap(), "-o", arc.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let out = run_tfs_timeout(
        &["query", arc.to_str().unwrap(), "--where", "a == '\\é'"],
        Duration::from_secs(3),
    )
    .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked at") && out.status.code() != Some(101),
        "UTF-8 escape panicked: {}",
        stderr
    );
    let _ = fs::remove_dir_all(&td);
}

#[cfg(unix)]
#[test]
fn h5_broken_pipe_in_ls_exits_cleanly_without_panic() {
    let td = temp_dir("h5");
    let dir = td.join("many");
    fs::create_dir_all(&dir).unwrap();
    for i in 0..800 {
        fs::write(dir.join(format!("long_file_name_for_pipe_buffer_{i:04}.txt")), b"x\n").unwrap();
    }
    let arc = td.join("many.tfs");
    assert!(Command::new(tfs_bin())
        .args(["pack", dir.to_str().unwrap(), "-o", arc.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    // Spawn `tfs ls` with piped stdout, read 1 byte, drop stdout reader to trigger EPIPE
    let mut child = Command::new(tfs_bin())
        .args(["ls", arc.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Read;
        let mut stdout = child.stdout.take().unwrap();
        let mut buf = [0u8; 8];
        let _ = stdout.read(&mut buf);
        // Drop stdout -> closes read end of pipe
    }
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked at") && out.status.success(),
        "tfs ls panicked or errored on BrokenPipe: status={:?}, stderr={}",
        out.status,
        stderr
    );
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn h8_pack_rejects_self_overwrite_and_excludes_output_in_dir() {
    let td = temp_dir("h8");
    let f = td.join("self.txt");
    fs::write(&f, b"precious original content").unwrap();
    assert_clean_error(
        &["pack", f.to_str().unwrap(), "-o", f.to_str().unwrap()],
        Duration::from_secs(3),
    );
    assert_eq!(fs::read(&f).unwrap(), b"precious original content");

    let dir = td.join("d");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("a.txt"), b"alpha\n").unwrap();
    let out_in_dir = dir.join("out.tfs");
    for _ in 0..2 {
        assert!(Command::new(tfs_bin())
            .args(["pack", dir.to_str().unwrap(), "-o", out_in_dir.to_str().unwrap()])
            .status()
            .unwrap()
            .success());
    }
    let ls_out = Command::new(tfs_bin())
        .args(["ls", out_in_dir.to_str().unwrap()])
        .output()
        .unwrap();
    let listing = String::from_utf8_lossy(&ls_out.stdout);
    assert!(
        !listing.contains("out.tfs"),
        "archive recursively packed itself: {}",
        listing
    );
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn m4_max_bytes_does_not_split_utf8_or_exceed_cap() {
    let td = temp_dir("m4");
    let f = td.join("utf8.txt");
    let arc = td.join("utf8.tfs");
    fs::write(&f, "éééééééééé\n").unwrap();
    assert!(Command::new(tfs_bin())
        .args(["pack", f.to_str().unwrap(), "-o", arc.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    // Odd byte cap (5 bytes) must not emit invalid UTF-8 or exceed 5 bytes
    let out = Command::new(tfs_bin())
        .args(["--max-bytes", "5", "head", "-n", "5", arc.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        std::str::from_utf8(&out.stdout).is_ok(),
        "stdout truncated mid-UTF-8 codepoint: {:?}",
        out.stdout
    );
    assert!(
        out.stdout.len() <= 5,
        "stdout exceeded --max-bytes 5: len={}",
        out.stdout.len()
    );
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn m5_parse_target_handles_dir_with_tfs_colon() {
    let td = temp_dir("m5");
    let weird_dir = td.join("dir.tfs:1");
    fs::create_dir_all(&weird_dir).unwrap();
    let src_dir = td.join("src");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("m.txt"), b"hello_m5\n").unwrap();
    fs::write(src_dir.join("n.txt"), b"other\n").unwrap();
    let arc = weird_dir.join("bundle.tfs");
    assert!(Command::new(tfs_bin())
        .args(["pack", src_dir.to_str().unwrap(), "-o", arc.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let target = format!("{}:m.txt", arc.display());
    let out = Command::new(tfs_bin()).args(["cat", &target]).output().unwrap();
    assert!(
        out.status.success(),
        "cat failed on path containing .tfs:: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"hello_m5\n");
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn m9_zero_and_overflow_kib_flags_rejected() {
    let td = temp_dir("m9");
    let f = td.join("a.txt");
    let arc = td.join("a.tfs");
    fs::write(&f, b"hello\n").unwrap();
    assert_clean_error(
        &["pack", f.to_str().unwrap(), "-o", arc.to_str().unwrap(), "--chunk-size-kib", "0"],
        Duration::from_secs(3),
    );
    assert_clean_error(
        &[
            "pack",
            f.to_str().unwrap(),
            "-o",
            arc.to_str().unwrap(),
            "--block-size-kib",
            "18014398509481984", // 1 << 54
        ],
        Duration::from_secs(3),
    );
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn m10_negative_level_accepted_by_cli() {
    let td = temp_dir("m10");
    let f = td.join("a.txt");
    let arc = td.join("a.tfs");
    fs::write(&f, b"hello zstd fast negative level\n".repeat(100)).unwrap();
    let out = Command::new(tfs_bin())
        .args(["pack", f.to_str().unwrap(), "-o", arc.to_str().unwrap(), "--codec", "zstd", "--level", "-1"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "--level -1 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn q2_u5_grep_exit_codes_match_standard_grep() {
    let td = temp_dir("q2_grep");
    let f = td.join("a.txt");
    let arc = td.join("a.tfs");
    fs::write(&f, b"alpha\nbeta\ngamma\n").unwrap();
    assert!(Command::new(tfs_bin())
        .args(["pack", f.to_str().unwrap(), "-o", arc.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    // Match found -> exit 0
    let hit = Command::new(tfs_bin())
        .args(["grep", "beta", arc.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(hit.status.code(), Some(0));

    // No match -> exit 1 (standard grep/rg)
    let miss = Command::new(tfs_bin())
        .args(["grep", "NO_SUCH_PATTERN", arc.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        miss.status.code(),
        Some(1),
        "expected exit 1 on zero matches, got {:?}",
        miss.status.code()
    );

    // Invalid regex error -> exit 2 (standard grep/rg)
    let err = Command::new(tfs_bin())
        .args(["grep", "[unclosed", arc.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        err.status.code(),
        Some(2),
        "expected exit 2 on grep error, got {:?}",
        err.status.code()
    );
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn m15_query_format_jsonl_preserves_select_order() {
    let td = temp_dir("m15_order");
    let f = td.join("o.csv");
    let arc = td.join("o.tfs");
    fs::write(&f, "a,b,z\n1,2,3\n4,5,6\n7,8,9\n10,11,12\n").unwrap();
    assert!(Command::new(tfs_bin())
        .args(["pack", f.to_str().unwrap(), "-o", arc.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let out = Command::new(tfs_bin())
        .args(["query", arc.to_str().unwrap(), "--select", "z,a", "--format", "jsonl", "--limit", "1"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let line = String::from_utf8(out.stdout).unwrap();
    let z_pos = line.find("\"z\"").expect("z key missing");
    let a_pos = line.find("\"a\"").expect("a key missing");
    assert!(z_pos < a_pos, "expected z before a in JSONL output, got: {}", line);
    let _ = fs::remove_dir_all(&td);
}

// ============================================================================
// PHASE 3 UX PASS 2: U7, U8, U9 REGRESSIONS
// ============================================================================

#[test]
fn u7_query_table_sanitization_escaped_select_count_and_help() {
    let td = temp_dir("u7");
    let csv = td.join("weird.csv");
    let arc = td.join("weird.tfs");
    fs::write(
        &csv,
        concat!(
            "\"city,state\",note,score\n",
            "\"Austin, TX\",\"line1\nline2\tval\",10\n",
            "\"Boston, MA\",\"ok\r\nnext\",20\n",
            "\"Denver, CO\",\"clean\",30\n",
            "\"Miami, FL\",\"fine\",40\n",
            "\"Seattle, WA\",\"good\",50\n",
            "\"Portland, OR\",\"ok\",60\n",
            "\"Chicago, IL\",\"ok\",70\n",
            "\"Atlanta, GA\",\"ok\",80\n",
            "\"Dallas, TX\",\"ok\",90\n",
            "\"Phoenix, AZ\",\"ok\",100\n",
        ),
    )
    .unwrap();
    assert!(Command::new(tfs_bin())
        .args([
            "pack",
            csv.to_str().unwrap(),
            "-o",
            arc.to_str().unwrap(),
            "--transform",
            "tabular",
        ])
        .status()
        .unwrap()
        .success());

    // 1. Table mode sanitizes embedded \n, \r, \t so each row stays on a single line
    let tbl = Command::new(tfs_bin())
        .args(["query", arc.to_str().unwrap(), "--format", "table"])
        .output()
        .unwrap();
    assert!(tbl.status.success(), "stderr={}", String::from_utf8_lossy(&tbl.stderr));
    let tbl_str = String::from_utf8(tbl.stdout).unwrap();
    let tbl_lines: Vec<&str> = tbl_str.lines().collect();
    assert_eq!(tbl_lines.len(), 2 + 10, "multiline cell broke table layout:\n{}", tbl_str);
    assert!(tbl_str.contains("line1\\nline2\\tval"), "expected escaped newline/tab in table:\n{}", tbl_str);
    assert!(tbl_str.contains("ok\\r\\nnext"), "expected escaped CRLF in table:\n{}", tbl_str);

    // 2. Escaped comma in --select & repeatable -s
    let sel1 = Command::new(tfs_bin())
        .args([
            "query",
            arc.to_str().unwrap(),
            "--select",
            "city\\,state,score",
            "--where",
            "score >= 80",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(sel1.status.success(), "stderr={}", String::from_utf8_lossy(&sel1.stderr));
    let v1: serde_json::Value = serde_json::from_slice(&sel1.stdout).unwrap();
    assert_eq!(v1["columns"], serde_json::json!(["city,state", "score"]));
    assert_eq!(v1["rows"].as_array().unwrap().len(), 3);

    let sel2 = Command::new(tfs_bin())
        .args([
            "query",
            arc.to_str().unwrap(),
            "-s",
            "city\\,state",
            "-s",
            "score",
            "--limit",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(sel2.status.success(), "stderr={}", String::from_utf8_lossy(&sel2.stderr));
    let v2: serde_json::Value = serde_json::from_slice(&sel2.stdout).unwrap();
    assert_eq!(v2["columns"], serde_json::json!(["city,state", "score"]));
    assert_eq!(v2["rows"][0][0], "Austin, TX");

    // 3. --count in text and --json modes
    let cnt_txt = Command::new(tfs_bin())
        .args(["query", arc.to_str().unwrap(), "--where", "score >= 80", "--count"])
        .output()
        .unwrap();
    assert!(cnt_txt.status.success());
    assert_eq!(String::from_utf8(cnt_txt.stdout).unwrap().trim(), "3");

    let cnt_json = Command::new(tfs_bin())
        .args([
            "query",
            arc.to_str().unwrap(),
            "--where",
            "score >= 80",
            "--count",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(cnt_json.status.success());
    let cj: serde_json::Value = serde_json::from_slice(&cnt_json.stdout).unwrap();
    assert_eq!(cj["count"], 3);
    assert!(cj["stats"].is_object());

    // 4. query --help includes piping hint
    let help = Command::new(tfs_bin())
        .args(["query", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let help_str = String::from_utf8(help.stdout).unwrap();
    assert!(
        help_str.contains("PIPING:") && (help_str.contains("pipe") || help_str.contains("Pipe")),
        "expected piping note in query --help:\n{}",
        help_str
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn u8_stdin_pack_member_unpack_multi_verify_info_slice_short_and_json_objects() {
    let td = temp_dir("u8");

    // 1. Stdin packing with --name and default name
    let stdin_arc = td.join("from_stdin.tfs");
    let mut child = Command::new(tfs_bin())
        .args([
            "pack",
            "-",
            "-o",
            stdin_arc.to_str().unwrap(),
            "--name",
            "stream/hello.txt",
            "--verify",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"line1\nline2\nline3\nline4\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "stdin pack failed: {}", String::from_utf8_lossy(&out.stderr));

    let cat_out = Command::new(tfs_bin())
        .args(["cat", stdin_arc.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(cat_out.stdout, b"line1\nline2\nline3\nline4\n");

    let ls_json = Command::new(tfs_bin())
        .args(["ls", stdin_arc.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(ls_json.status.success());
    let ls_v: serde_json::Value = serde_json::from_slice(&ls_json.stdout).unwrap();
    assert!(ls_v.is_object(), "ls --json must be top-level object: {}", ls_v);
    assert_eq!(ls_v["entries"][0]["path"], "stream/hello.txt");

    // Reject --name without stdin
    let dummy_f = td.join("dummy.txt");
    fs::write(&dummy_f, b"abc\n").unwrap();
    assert_clean_error(
        &[
            "pack",
            dummy_f.to_str().unwrap(),
            "-o",
            td.join("bad.tfs").to_str().unwrap(),
            "--name",
            "foo.txt",
        ],
        Duration::from_secs(3),
    );

    // 2. Short flag -L on slice + consistent JSON object for head/tail/slice/wc/codecs
    let slice_out = Command::new(tfs_bin())
        .args(["slice", "-L", "2:3", stdin_arc.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(slice_out.status.success(), "slice -L failed: {}", String::from_utf8_lossy(&slice_out.stderr));
    let sv: serde_json::Value = serde_json::from_slice(&slice_out.stdout).unwrap();
    assert!(sv.is_object());
    assert_eq!(sv["lines"].as_array().unwrap().len(), 2);
    assert_eq!(sv["lines"][0]["line"], 2);
    assert_eq!(sv["lines"][0]["text"], "line2");

    let codecs_out = Command::new(tfs_bin()).args(["codecs", "--json"]).output().unwrap();
    assert!(codecs_out.status.success());
    let cv: serde_json::Value = serde_json::from_slice(&codecs_out.stdout).unwrap();
    assert!(cv.is_object() && cv["codecs"].is_array());

    let wc_out = Command::new(tfs_bin())
        .args(["wc", stdin_arc.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(wc_out.status.success());
    let wv: serde_json::Value = serde_json::from_slice(&wc_out.stdout).unwrap();
    assert!(wv.is_object() && wv["files"].is_array() && wv["total"]["lines"] == 4);

    // 3. Single-member unpack to chosen file path (with overwrite protection)
    let bundle_dir = td.join("bundle_src");
    fs::create_dir_all(bundle_dir.join("sub")).unwrap();
    fs::write(bundle_dir.join("sub/a.txt"), b"alpha_content\n").unwrap();
    fs::write(bundle_dir.join("sub/b.txt"), b"beta_content\n").unwrap();
    let bundle_arc = td.join("bundle.tfs");
    assert!(Command::new(tfs_bin())
        .args(["pack", bundle_dir.to_str().unwrap(), "-o", bundle_arc.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let target_member = format!("{}:sub/b.txt", bundle_arc.display());
    let chosen_file = td.join("nested_out/picked.txt");
    let up = Command::new(tfs_bin())
        .args(["unpack", &target_member, "-o", chosen_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(up.status.success(), "member unpack failed: {}", String::from_utf8_lossy(&up.stderr));
    assert_eq!(fs::read(&chosen_file).unwrap(), b"beta_content\n");

    // Refuses overwrite without --force, succeeds with --force
    assert_clean_error(
        &["unpack", &target_member, "-o", chosen_file.to_str().unwrap()],
        Duration::from_secs(3),
    );
    let up_force = Command::new(tfs_bin())
        .args(["unpack", &target_member, "-o", chosen_file.to_str().unwrap(), "--force"])
        .output()
        .unwrap();
    assert!(up_force.status.success());

    // 4. Multi-archive verify & info (both valid, and with one corrupted archive)
    let multi_info = Command::new(tfs_bin())
        .args(["info", stdin_arc.to_str().unwrap(), bundle_arc.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(multi_info.status.success());
    let miv: serde_json::Value = serde_json::from_slice(&multi_info.stdout).unwrap();
    assert!(miv.is_object() && miv["archives"].as_array().unwrap().len() == 2);

    let multi_ver_ok = Command::new(tfs_bin())
        .args(["verify", stdin_arc.to_str().unwrap(), bundle_arc.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(multi_ver_ok.status.success());
    let mvv: serde_json::Value = serde_json::from_slice(&multi_ver_ok.stdout).unwrap();
    assert_eq!(mvv["ok"], true);
    assert_eq!(mvv["archives"].as_array().unwrap().len(), 2);

    let bad_arc = td.join("corrupt.tfs");
    fs::write(&bad_arc, b"not a valid tfs archive at all").unwrap();
    let multi_ver_bad = Command::new(tfs_bin())
        .args(["verify", stdin_arc.to_str().unwrap(), bad_arc.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(!multi_ver_bad.status.success());
    let mvb: serde_json::Value = serde_json::from_slice(&multi_ver_bad.stdout).unwrap();
    assert_eq!(mvb["ok"], false);
    assert_eq!(mvb["archives"][0]["ok"], true);
    assert_eq!(mvb["archives"][1]["ok"], false);

    // 5. --per-file --json returns top-level object {"archives": [...]}
    let pf_out = Command::new(tfs_bin())
        .args(["pack", dummy_f.to_str().unwrap(), "--per-file", "--json"])
        .output()
        .unwrap();
    assert!(pf_out.status.success());
    let pfv: serde_json::Value = serde_json::from_slice(&pf_out.stdout).unwrap();
    assert!(pfv.is_object() && pfv["archives"].as_array().unwrap().len() == 1);

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn u9_pack_dir_basename_collision_and_dot_prefix() {
    let td = temp_dir("u9");

    // 1. Multi-directory basename collision: region_a/logs + region_b/logs
    let d1 = td.join("region_a/logs");
    let d2 = td.join("region_b/logs");
    fs::create_dir_all(&d1).unwrap();
    fs::create_dir_all(&d2).unwrap();
    fs::write(d1.join("app.log"), b"from_region_a\n").unwrap();
    fs::write(d2.join("app.log"), b"from_region_b\n").unwrap();

    let col_arc = td.join("colliding.tfs");
    let st = Command::new(tfs_bin())
        .args([
            "pack",
            d1.to_str().unwrap(),
            d2.to_str().unwrap(),
            "-o",
            col_arc.to_str().unwrap(),
            "--verify",
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "colliding dir basename pack failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );

    let ls_out = Command::new(tfs_bin())
        .args(["ls", col_arc.to_str().unwrap()])
        .output()
        .unwrap();
    let listing = String::from_utf8(ls_out.stdout).unwrap();
    assert!(
        listing.contains("region_a/logs/app.log") && listing.contains("region_b/logs/app.log"),
        "expected disambiguated prefixes, got:\n{}",
        listing
    );

    // 2. Packing `.` together with an external file sharing the same basename (`extra.txt`)
    let proj = td.join("myproj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(proj.join("extra.txt"), b"inside_proj\n").unwrap();
    fs::write(td.join("extra.txt"), b"outside_proj\n").unwrap();
    let dot_arc = td.join("dot_bundle.tfs");

    let dot_pack = Command::new(tfs_bin())
        .current_dir(&proj)
        .args([
            "pack",
            ".",
            "../extra.txt",
            "-o",
            dot_arc.to_str().unwrap(),
            "--verify",
        ])
        .output()
        .unwrap();
    assert!(
        dot_pack.status.success(),
        "packing '.' + '../extra.txt' failed: {}",
        String::from_utf8_lossy(&dot_pack.stderr)
    );
    let dot_ls = Command::new(tfs_bin())
        .args(["ls", dot_arc.to_str().unwrap()])
        .output()
        .unwrap();
    let dot_listing = String::from_utf8(dot_ls.stdout).unwrap();
    assert!(
        dot_listing.contains("myproj/extra.txt") && dot_listing.lines().any(|l| l == "extra.txt"),
        "expected 'myproj/extra.txt' and 'extra.txt', got:\n{}",
        dot_listing
    );

    let _ = fs::remove_dir_all(&td);
}

// ============================================================================
// AGENT UX ENHANCEMENTS: help --json, E_* ERROR CODES, --max-bytes HINTS, VERIFY DIAGNOSTICS
// ============================================================================

#[test]
fn agent_ux_help_json_error_codes_max_bytes_hints_and_verify_diagnostics() {
    let td = temp_dir("agent_ux");

    // 1. `tfs help --json` and `tfs help <topic>`
    let hj = Command::new(tfs_bin()).args(["help", "--json"]).output().unwrap();
    assert!(hj.status.success(), "help --json failed: {}", String::from_utf8_lossy(&hj.stderr));
    let schema: serde_json::Value = serde_json::from_slice(&hj.stdout).unwrap();
    assert_eq!(schema["name"], "tfs");
    assert!(schema["commands"].as_array().unwrap().len() >= 13);
    assert!(schema["error_codes"]["E_EXISTS"].is_string());
    assert!(schema["error_codes"]["E_CORRUPT"].is_string());

    let ht = Command::new(tfs_bin()).args(["help", "query"]).output().unwrap();
    assert!(ht.status.success());
    assert!(String::from_utf8(ht.stdout).unwrap().contains("TOPIC: query"));

    let hcmd = Command::new(tfs_bin()).args(["help", "pack", "--json"]).output().unwrap();
    assert!(hcmd.status.success());
    let pack_schema: serde_json::Value = serde_json::from_slice(&hcmd.stdout).unwrap();
    assert_eq!(pack_schema["name"], "pack");

    // 2. Structured error codes + hints (text & --json stderr)
    let src = td.join("important.log");
    let arc = td.join("important.tfs");
    let dest = td.join("out");
    fs::create_dir_all(&dest).unwrap();
    fs::write(&src, "éééééééééé\nline2\nline3\n").unwrap();
    fs::write(dest.join("important.log"), b"existing").unwrap();

    assert!(Command::new(tfs_bin())
        .args(["pack", src.to_str().unwrap(), "-o", arc.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let err_txt = Command::new(tfs_bin())
        .args(["unpack", arc.to_str().unwrap(), "-o", dest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!err_txt.status.success());
    let stderr_txt = String::from_utf8(err_txt.stderr).unwrap();
    assert!(stderr_txt.contains("Error [E_EXISTS]:"), "missing E_EXISTS code: {stderr_txt}");
    assert!(stderr_txt.contains("Hint:"), "missing Hint line: {stderr_txt}");

    let err_json = Command::new(tfs_bin())
        .args(["unpack", arc.to_str().unwrap(), "-o", dest.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(!err_json.status.success());
    let ej: serde_json::Value = serde_json::from_slice(&err_json.stderr).unwrap();
    assert_eq!(ej["type"], "error");
    assert_eq!(ej["code"], "E_EXISTS");
    assert!(ej["hint"].as_str().unwrap().contains("--force"));

    // 3. `--max-bytes` UTF-8 safety on `cat` + stderr continuation hints (only when truncated!)
    let cat_trunc = Command::new(tfs_bin())
        .args(["--max-bytes", "5", "cat", arc.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(cat_trunc.status.success());
    assert!(std::str::from_utf8(&cat_trunc.stdout).is_ok(), "cat split UTF-8!");
    assert!(cat_trunc.stdout.len() <= 5);
    let cat_err = String::from_utf8(cat_trunc.stderr).unwrap();
    assert!(cat_err.contains("stdout truncated") && cat_err.contains("tfs slice"), "missing cat hint: {cat_err}");

    let cat_full = Command::new(tfs_bin())
        .args(["--max-bytes", "4096", "cat", arc.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(cat_full.status.success());
    assert!(cat_full.stderr.is_empty(), "unexpected hint when not truncated: {:?}", String::from_utf8_lossy(&cat_full.stderr));

    // 4. Richer `tfs verify` diagnostics: bit-flip payload block -> offset + affected_entries
    let mut raw = fs::read(&arc).unwrap();
    raw[20] ^= 0xFF; // flip byte inside block 0 (starts at offset 16)
    fs::write(&arc, &raw).unwrap();

    let ver_txt = Command::new(tfs_bin())
        .args(["verify", arc.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!ver_txt.status.success());
    let vt_err = String::from_utf8(ver_txt.stderr).unwrap();
    assert!(vt_err.contains("E_CORRUPT"), "expected E_CORRUPT: {vt_err}");
    assert!(vt_err.contains("offset 16.."), "expected byte offset range: {vt_err}");
    assert!(vt_err.contains("important.log"), "expected affected entry path: {vt_err}");

    let ver_json = Command::new(tfs_bin())
        .args(["verify", arc.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(!ver_json.status.success());
    let vj: serde_json::Value = serde_json::from_slice(&ver_json.stdout).unwrap();
    assert_eq!(vj["ok"], false);
    assert_eq!(vj["code"], "E_CORRUPT");
    let iss = &vj["issues"][0];
    assert_eq!(iss["kind"], "block");
    assert_eq!(iss["id"], 0);
    assert_eq!(iss["offset"], 16);
    assert_eq!(iss["affected_entries"], serde_json::json!(["important.log"]));

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn resource_flags_jobs_and_mem_budget_across_codecs_pack_and_unpack() {
    let td = temp_dir("resource_flags");
    let src_dir = td.join("bundle_src");
    fs::create_dir_all(src_dir.join("sub")).unwrap();

    // Multi-chunk CSV (~300 KB) + multiple files to exercise both multi-chunk & multi-file parallel paths
    let mut big_csv = String::from("id,region,latency_ms,status\n");
    for i in 0..8000 {
        big_csv.push_str(&format!(
            "{i},us-east-{},{},{}\n",
            i % 4,
            100 + (i % 900),
            if i % 50 == 0 { 500 } else { 200 }
        ));
    }
    let big_csv_path = td.join("big.csv");
    fs::write(&big_csv_path, &big_csv).unwrap();
    fs::write(src_dir.join("a.csv"), &big_csv[..40_000]).unwrap();
    fs::write(src_dir.join("sub/b.log"), "INFO boot ok\nERROR timeout\n".repeat(400)).unwrap();
    fs::write(src_dir.join("sub/c.txt"), "hello world\n".repeat(300)).unwrap();

    // 1. Pack & unpack across all built-in codecs with --jobs / --threads and --mem-budget / --max-mem
    for (codec, level, jobs, mem) in [
        ("zstd", "3", "2", "16M"),
        ("zstd", "15", "1", "16MiB"),
        ("xz", "6", "2", "24M"),
        ("lz4", "0", "2", "8M"),
        ("store", "0", "1", "8M"),
    ] {
        let arc = td.join(format!("single_{codec}_{level}.tfs"));
        let mut pack_args = vec![
            "pack",
            big_csv_path.to_str().unwrap(),
            "-o",
            arc.to_str().unwrap(),
            "--codec",
            codec,
            "--chunk-size-kib",
            "64",
            "-j",
            jobs,
            "--mem-budget",
            mem,
            "--verify",
        ];
        if codec == "zstd" || codec == "xz" {
            pack_args.extend(["--level", level]);
        }
        let p_out = Command::new(tfs_bin()).args(&pack_args).output().unwrap();
        assert!(
            p_out.status.success(),
            "pack {codec}/{level} failed: {}",
            String::from_utf8_lossy(&p_out.stderr)
        );

        let dest = td.join(format!("out_{codec}_{level}"));
        let u_out = Command::new(tfs_bin())
            .args([
                "unpack",
                arc.to_str().unwrap(),
                "-o",
                dest.to_str().unwrap(),
                "--threads",
                jobs,
                "--max-mem",
                mem,
            ])
            .output()
            .unwrap();
        assert!(
            u_out.status.success(),
            "unpack {codec}/{level} failed: {}",
            String::from_utf8_lossy(&u_out.stderr)
        );
        assert_eq!(fs::read_to_string(dest.join("big.csv")).unwrap(), big_csv);
    }

    // 2. Multi-file parallel pack & unpack + single-member unpack with resource flags
    let bundle = td.join("bundle.tfs");
    let bp = Command::new(tfs_bin())
        .args([
            "pack",
            src_dir.to_str().unwrap(),
            "-o",
            bundle.to_str().unwrap(),
            "-j",
            "2",
            "--mem-budget",
            "16M",
            "--verify",
        ])
        .output()
        .unwrap();
    assert!(bp.status.success(), "bundle pack failed: {}", String::from_utf8_lossy(&bp.stderr));

    let bundle_out = td.join("bundle_out");
    let bu = Command::new(tfs_bin())
        .args([
            "unpack",
            bundle.to_str().unwrap(),
            "-o",
            bundle_out.to_str().unwrap(),
            "-j",
            "2",
            "--mem-budget",
            "16M",
        ])
        .output()
        .unwrap();
    assert!(bu.status.success(), "bundle unpack failed: {}", String::from_utf8_lossy(&bu.stderr));
    assert_eq!(fs::read(bundle_out.join("sub/c.txt")).unwrap(), fs::read(src_dir.join("sub/c.txt")).unwrap());

    let single_mem_out = td.join("picked.log");
    let su = Command::new(tfs_bin())
        .args([
            "unpack",
            &format!("{}:sub/b.log", bundle.display()),
            "-o",
            single_mem_out.to_str().unwrap(),
            "-j",
            "1",
            "--mem-budget",
            "8M",
        ])
        .output()
        .unwrap();
    assert!(su.status.success(), "member unpack failed: {}", String::from_utf8_lossy(&su.stderr));
    assert_eq!(fs::read(&single_mem_out).unwrap(), fs::read(src_dir.join("sub/b.log")).unwrap());

    // 3. Invalid --jobs / --mem-budget rejected cleanly with actionable hints
    for bad_args in [
        vec!["pack", big_csv_path.to_str().unwrap(), "-o", td.join("bad1.tfs").to_str().unwrap(), "-j", "0"],
        vec!["pack", big_csv_path.to_str().unwrap(), "-o", td.join("bad2.tfs").to_str().unwrap(), "--mem-budget", "512K"],
        vec!["pack", big_csv_path.to_str().unwrap(), "-o", td.join("bad3.tfs").to_str().unwrap(), "--mem-budget", "not_a_size"],
        vec!["unpack", bundle.to_str().unwrap(), "-o", td.join("bad_u").to_str().unwrap(), "-j", "0"],
        vec!["unpack", bundle.to_str().unwrap(), "-o", td.join("bad_u").to_str().unwrap(), "--mem-budget", "0"],
    ] {
        let out = Command::new(tfs_bin()).args(&bad_args).output().unwrap();
        assert!(!out.status.success(), "expected failure for {bad_args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("Hint:"), "expected Hint line for {bad_args:?}, got: {err}");
    }

    // 4. xz level 9 archive unpacked with tight 1M mem-budget hits decoder memlimit with helpful hint
    let xz9_arc = td.join("xz9.tfs");
    let p_xz9 = Command::new(tfs_bin())
        .args([
            "pack",
            big_csv_path.to_str().unwrap(),
            "-o",
            xz9_arc.to_str().unwrap(),
            "--codec",
            "xz",
            "--level",
            "9",
        ])
        .output()
        .unwrap();
    assert!(p_xz9.status.success());
    let u_tight = Command::new(tfs_bin())
        .args([
            "unpack",
            xz9_arc.to_str().unwrap(),
            "-o",
            td.join("xz9_tight_out").to_str().unwrap(),
            "--mem-budget",
            "1M",
        ])
        .output()
        .unwrap();
    assert!(!u_tight.status.success(), "expected xz-9 unpack under 1M mem-budget to fail");
    let tight_err = String::from_utf8_lossy(&u_tight.stderr);
    assert!(tight_err.contains("Error [E_CODEC]:"), "expected E_CODEC: {tight_err}");
    assert!(
        tight_err.contains("--mem-budget"),
        "expected --mem-budget hint: {tight_err}"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn cli_messages_redesign_and_help_python() {
    let td = temp_dir("cli_msg_py");

    // 1. `tfs help python`, alias `py`, JSON schema, and top-level / subcommand discovery cues
    let hp = Command::new(tfs_bin()).args(["help", "python"]).output().unwrap();
    assert!(hp.status.success());
    let hp_txt = String::from_utf8(hp.stdout).unwrap();
    assert!(hp_txt.contains("TOPIC: python"));
    assert!(hp_txt.contains("arc.read_columns"));
    assert!(hp_txt.contains("tfs.open"));

    let hpy_alias = Command::new(tfs_bin()).args(["help", "py", "--json"]).output().unwrap();
    assert!(hpy_alias.status.success());
    let hpy_j: serde_json::Value = serde_json::from_slice(&hpy_alias.stdout).unwrap();
    assert_eq!(hpy_j["topic"], "python");
    assert!(hpy_j["content"].as_str().unwrap().contains("import tfs"));

    let hj = Command::new(tfs_bin()).args(["help", "--json"]).output().unwrap();
    assert!(hj.status.success());
    let schema: serde_json::Value = serde_json::from_slice(&hj.stdout).unwrap();
    assert!(schema["help_topics"].as_array().unwrap().iter().any(|v| v == "python"));
    assert_eq!(schema["python_api"]["guide"], "tfs help python");

    for args in [vec!["--help"], vec!["schema", "--help"], vec!["query", "--help"]] {
        let out = Command::new(tfs_bin()).args(&args).output().unwrap();
        assert!(out.status.success());
        let txt = String::from_utf8(out.stdout).unwrap();
        assert!(
            txt.contains("tfs help python"),
            "expected 'tfs help python' cue in {args:?}:\n{txt}"
        );
    }

    // 2. Enriched `tfs codecs`
    let codecs_out = Command::new(tfs_bin()).args(["codecs"]).output().unwrap();
    assert!(codecs_out.status.success());
    let codecs_txt = String::from_utf8(codecs_out.stdout).unwrap();
    assert!(codecs_txt.contains("levels=-131072..=22") && codecs_txt.contains("levels=0..=9"));

    // 3. Helpful member-missing suggestions & multi-entry addressing hint (NOT `tfs verify`)
    let dir = td.join("proj");
    fs::create_dir_all(dir.join("data")).unwrap();
    fs::write(dir.join("data/metrics.csv"), "id,score\n1,95\n2,80\n").unwrap();
    fs::write(dir.join("notes.txt"), "hello\n").unwrap();
    let bundle = td.join("proj.tfs");
    assert!(Command::new(tfs_bin())
        .args(["pack", dir.to_str().unwrap(), "-o", bundle.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let no_mem = Command::new(tfs_bin()).args(["cat", bundle.to_str().unwrap()]).output().unwrap();
    assert!(!no_mem.status.success());
    let nm_err = String::from_utf8(no_mem.stderr).unwrap();
    assert!(nm_err.contains("data/metrics.csv"), "expected sample member paths: {nm_err}");
    assert!(nm_err.contains("tfs ls"), "expected tfs ls hint (not tfs verify): {nm_err}");

    let typo_mem = Command::new(tfs_bin())
        .args(["cat", &format!("{}:metrics.csv", bundle.display())])
        .output()
        .unwrap();
    assert!(!typo_mem.status.success());
    let tm_err = String::from_utf8(typo_mem.stderr).unwrap();
    assert!(
        tm_err.contains("did you mean: data/metrics.csv"),
        "expected basename suggestion: {tm_err}"
    );

    // 4. Raw CSV passed directly to `tfs schema` explains it is not a .tfs archive
    let raw_csv = dir.join("data/metrics.csv");
    let raw_err_out = Command::new(tfs_bin()).args(["schema", raw_csv.to_str().unwrap()]).output().unwrap();
    assert!(!raw_err_out.status.success());
    let raw_err = String::from_utf8(raw_err_out.stderr).unwrap();
    assert!(raw_err.contains("tfs pack"), "expected hint to pack raw file first: {raw_err}");

    // 5. Invalid codec level gives level range hint
    let bad_lvl = Command::new(tfs_bin())
        .args(["pack", raw_csv.to_str().unwrap(), "-o", td.join("bad_lvl.tfs").to_str().unwrap(), "--codec", "xz", "--level", "99"])
        .output()
        .unwrap();
    assert!(!bad_lvl.status.success());
    let bl_err = String::from_utf8(bad_lvl.stderr).unwrap();
    assert!(bl_err.contains("0..=9"), "expected xz level range hint: {bl_err}");

    // 6. Unknown `--select` column in `tfs query` warns with available columns
    let q_warn = Command::new(tfs_bin())
        .args(["query", &format!("{}:data/metrics.csv", bundle.display()), "-s", "typo_col"])
        .output()
        .unwrap();
    assert!(q_warn.status.success());
    let qw_err = String::from_utf8(q_warn.stderr).unwrap();
    assert!(
        qw_err.contains("typo_col") && qw_err.contains("available: id, score"),
        "expected unknown column warning: {qw_err}"
    );

    // 7. Unpack with unmatched glob warns on stderr; pack empty dir warns on stderr
    let u_zero = Command::new(tfs_bin())
        .args(["unpack", bundle.to_str().unwrap(), "-g", "*.doesnotexist", "-o", td.join("u0").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(u_zero.status.success());
    let uz_err = String::from_utf8(u_zero.stderr).unwrap();
    assert!(uz_err.contains("0 entries matched glob"), "expected zero-match glob notice: {uz_err}");

    let empty_dir = td.join("empty_dir");
    fs::create_dir_all(&empty_dir).unwrap();
    let p_zero = Command::new(tfs_bin())
        .args(["pack", empty_dir.to_str().unwrap(), "-o", td.join("empty.tfs").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(p_zero.status.success());
    let pz_err = String::from_utf8(p_zero.stderr).unwrap();
    assert!(pz_err.contains("0 regular files packed"), "expected empty-dir pack warning: {pz_err}");

    let _ = fs::remove_dir_all(&td);
}

// ============================================================================
// ROUND 2 ADVERSARIAL AUDIT REGRESSIONS (C1, H1-H3, M1-M9)
// ============================================================================

#[test]
fn r2_c1_corrupt_multichunk_unpack_force_preserves_existing_file() {
    let td = temp_dir("r2_c1");
    let src = td.join("big.txt");
    let arc = td.join("big.tfs");
    let dest = td.join("dest");
    fs::create_dir_all(&dest).unwrap();

    // Create 8-chunk file (~512 KB with 64 KiB chunks)
    let mut content = String::new();
    for i in 0..12_000 {
        content.push_str(&format!("line {i:06} payload abcdefghijklmnopqrstuvwxyz 0123456789\n"));
    }
    fs::write(&src, &content).unwrap();

    let st = Command::new(tfs_bin())
        .args([
            "pack",
            src.to_str().unwrap(),
            "-o",
            arc.to_str().unwrap(),
            "--chunk-size-kib",
            "64",
            "--transform",
            "raw",
        ])
        .status()
        .unwrap();
    assert!(st.success());

    // Corrupt block 3 inside the archive
    let reg = std::sync::Arc::new(tfs_core::CodecRegistry::with_builtins());
    let opened = tfs_core::Archive::open(&arc, reg).unwrap();
    assert!(opened.catalog().blocks.len() >= 5, "need multi-chunk archive");
    let blk3 = &opened.catalog().blocks[3];
    let corrupt_off = (blk3.offset + blk3.comp_len / 2) as usize;
    drop(opened);

    let mut raw = fs::read(&arc).unwrap();
    raw[corrupt_off] ^= 0xFF;
    fs::write(&arc, &raw).unwrap();

    // Pre-existing precious target file
    let target = dest.join("big.txt");
    fs::write(&target, b"PRECIOUS ORIGINAL CONTENT\n").unwrap();

    let out = Command::new(tfs_bin())
        .args(["unpack", arc.to_str().unwrap(), "-o", dest.to_str().unwrap(), "--force"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "corrupt unpack should fail");
    assert_eq!(
        fs::read(&target).unwrap(),
        b"PRECIOUS ORIGINAL CONTENT\n",
        "corrupted multi-chunk unpack --force destroyed existing target file!"
    );
    // Ensure no leftover tempfiles in dest
    let entries: Vec<_> = fs::read_dir(&dest)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["big.txt"], "leftover temp files in dest: {entries:?}");

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn r2_h1_excessive_jobs_rejected_without_hang() {
    let td = temp_dir("r2_h1");
    let src = td.join("a.txt");
    let arc = td.join("a.tfs");
    fs::write(&src, b"hello world\n".repeat(100)).unwrap();

    // Must fail quickly without hanging trying to spawn 100,000 OS threads
    assert_clean_error(
        &["pack", src.to_str().unwrap(), "-o", arc.to_str().unwrap(), "--jobs", "100000"],
        Duration::from_secs(3),
    );

    // Pack valid multi-file archive, then test unpack --jobs 100000
    let d = td.join("dir");
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("1.txt"), b"one\n").unwrap();
    fs::write(d.join("2.txt"), b"two\n").unwrap();
    assert!(Command::new(tfs_bin())
        .args(["pack", d.to_str().unwrap(), "-o", arc.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    assert_clean_error(
        &[
            "unpack",
            arc.to_str().unwrap(),
            "-o",
            td.join("out").to_str().unwrap(),
            "--jobs",
            "100000",
        ],
        Duration::from_secs(3),
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn r2_h2_long_no_newline_file_preserves_line_invariants_and_mem_budget() {
    let td = temp_dir("r2_h2");
    let src = td.join("nonl.txt");
    let arc = td.join("nonl.tfs");
    let total_len = 5 * 1024 * 1024usize;
    fs::write(&src, vec![b'a'; total_len]).unwrap();

    let p = Command::new(tfs_bin())
        .args([
            "pack",
            src.to_str().unwrap(),
            "-o",
            arc.to_str().unwrap(),
            "--chunk-size-kib",
            "1024",
            "--mem-budget",
            "4M",
            "--verify",
        ])
        .output()
        .unwrap();
    assert!(p.status.success(), "pack failed: {}", String::from_utf8_lossy(&p.stderr));

    // 1. No chunk may exceed the 4M memory budget!
    let reg = std::sync::Arc::new(tfs_core::CodecRegistry::with_builtins());
    let opened = tfs_core::Archive::open(&arc, reg).unwrap();
    let max_chunk_raw = opened.entries()[0]
        .chunks
        .iter()
        .map(|c| c.raw_len)
        .max()
        .unwrap_or(0);
    assert!(
        max_chunk_raw < 4 * 1024 * 1024,
        "chunk raw_len ({max_chunk_raw} B) exceeded 4M --mem-budget!"
    );

    // 2. Logical line invariants: file has 1 line of `total_len` bytes
    let head = Command::new(tfs_bin())
        .args(["head", "-n", "1", arc.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(head.status.success());
    assert_eq!(
        head.stdout.len(),
        total_len + 1, // + '\n' printed by head
        "head -n 1 truncated single no-newline line! got {} B",
        head.stdout.len()
    );

    let slice = Command::new(tfs_bin())
        .args(["slice", "-L", "1:5", arc.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(slice.status.success());
    let sv: serde_json::Value = serde_json::from_slice(&slice.stdout).unwrap();
    assert_eq!(
        sv["lines"].as_array().unwrap().len(),
        1,
        "slice fabricated extra lines on no-newline file!"
    );

    let grep = Command::new(tfs_bin())
        .args(["grep", "-F", "aaa", "-c", arc.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(grep.status.success());
    assert_eq!(
        String::from_utf8(grep.stdout).unwrap().trim(),
        "1",
        "grep fabricated extra matching lines on 1-line file!"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn r2_h3_zstd_mem_budget_does_not_inflate_window_and_enforces_decoder_limit() {
    let td = temp_dir("r2_h3");
    // 12 MiB file = 4 MiB pseudo-random block repeated 3x (matches 4 MiB apart, > zstd level 3 default 2 MiB window)
    let mut unit = vec![0u8; 4 * 1024 * 1024];
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for b in &mut unit {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x & 0xFF) as u8;
    }
    let mut big = Vec::with_capacity(12 * 1024 * 1024);
    big.extend_from_slice(&unit);
    big.extend_from_slice(&unit);
    big.extend_from_slice(&unit);
    let src = td.join("periodic.bin");
    fs::write(&src, &big).unwrap();

    let arc_default = td.join("default.tfs");
    let arc_big_budget = td.join("big_budget.tfs");
    assert!(Command::new(tfs_bin())
        .args([
            "pack",
            src.to_str().unwrap(),
            "-o",
            arc_default.to_str().unwrap(),
            "--codec",
            "zstd",
            "--level",
            "3",
            "--transform",
            "raw",
            "--chunk-size-kib",
            "16384",
            "-j",
            "1",
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(tfs_bin())
        .args([
            "pack",
            src.to_str().unwrap(),
            "-o",
            arc_big_budget.to_str().unwrap(),
            "--codec",
            "zstd",
            "--level",
            "3",
            "--transform",
            "raw",
            "--chunk-size-kib",
            "16384",
            "-j",
            "1",
            "--mem-budget",
            "2G",
        ])
        .status()
        .unwrap()
        .success());

    let sz_def = fs::metadata(&arc_default).unwrap().len();
    let sz_big = fs::metadata(&arc_big_budget).unwrap().len();
    assert!(
        sz_big.abs_diff(sz_def) < 256 * 1024,
        "--mem-budget 2G silently inflated zstd level-3 window! default={sz_def} B vs budget_2G={sz_big} B"
    );

    // Pack a genuine high-window (8 MiB, zstd level 19 on 12 MiB input) archive and verify
    // `unpack --mem-budget 1M` rejects it via zstd window_log_max!
    let big_arc = td.join("wlog_l19.tfs");
    assert!(Command::new(tfs_bin())
        .args([
            "pack",
            src.to_str().unwrap(),
            "-o",
            big_arc.to_str().unwrap(),
            "--codec",
            "zstd",
            "--level",
            "19",
            "--transform",
            "raw",
            "--chunk-size-kib",
            "16384",
            "-j",
            "1",
        ])
        .status()
        .unwrap()
        .success());

    let u = Command::new(tfs_bin())
        .args([
            "unpack",
            big_arc.to_str().unwrap(),
            "-o",
            td.join("u_out").to_str().unwrap(),
            "--no-verify",
            "--mem-budget",
            "1M",
        ])
        .output()
        .unwrap();
    assert!(
        !u.status.success(),
        "zstd unpack --mem-budget 1M failed to enforce window_log_max on level-19 8 MiB window block!"
    );
    let err = String::from_utf8_lossy(&u.stderr);
    assert!(err.contains("Error [E_CODEC]:"), "expected E_CODEC, got: {err}");

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn r2_m1_m6_m7_byte_size_overflow_error_codes_and_no_duplicate_errors() {
    let td = temp_dir("r2_m1_m6_m7");
    let src = td.join("a.txt");
    fs::write(&src, b"hello\n").unwrap();

    // M1: fractional >= 2^64 must NOT saturate to u64::MAX
    for spec in ["16777216.0T", "18446744073709551616.0"] {
        let out = Command::new(tfs_bin())
            .args([
                "pack",
                src.to_str().unwrap(),
                "-o",
                td.join("o.tfs").to_str().unwrap(),
                "--mem-budget",
                spec,
            ])
            .output()
            .unwrap();
        assert!(!out.status.success(), "fractional overflow '{spec}' should fail!");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("Error [E_INVALID_ARGS]:"),
            "expected E_INVALID_ARGS for '{spec}', got: {err}"
        );
    }

    // M7: invalid --mem-budget syntax must produce E_INVALID_ARGS (NOT E_FORMAT)
    for spec in ["0", "-10M", "badunit"] {
        let out = Command::new(tfs_bin())
            .args([
                "pack",
                src.to_str().unwrap(),
                "-o",
                td.join("o.tfs").to_str().unwrap(),
                &format!("--mem-budget={spec}"),
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("Error [E_INVALID_ARGS]:"),
            "expected E_INVALID_ARGS for --mem-budget={spec}, got: {err}"
        );
    }

    // M6: I/O error message must NOT duplicate path/os-error twice
    let missing = td.join("definitely_missing_r2.tfs");
    let miss_out = Command::new(tfs_bin())
        .args(["info", missing.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!miss_out.status.success());
    let miss_err = String::from_utf8(miss_out.stderr).unwrap();
    let count = miss_err.matches("definitely_missing_r2.tfs").count();
    assert_eq!(count, 1, "I/O error message duplicated path {count} times:\n{miss_err}");

    // M6: verify integrity error must NOT double-prefix "integrity check failed:"
    let arc = td.join("a.tfs");
    assert!(Command::new(tfs_bin())
        .args(["pack", src.to_str().unwrap(), "-o", arc.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    let mut raw = fs::read(&arc).unwrap();
    raw[18] ^= 0xFF;
    fs::write(&arc, &raw).unwrap();
    let ver_out = Command::new(tfs_bin())
        .args(["verify", arc.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!ver_out.status.success());
    let ver_err = String::from_utf8(ver_out.stderr).unwrap();
    assert!(
        !ver_err.contains("integrity check failed: integrity check failed"),
        "verify double-prefixed integrity error:\n{ver_err}"
    );
    // L1: verify hint must NOT tell the user to run `tfs verify <archive>` again
    assert!(
        !ver_err.contains("Hint: run 'tfs verify <archive>'"),
        "verify printed self-referential hint:\n{ver_err}"
    );

    // L2: case-insensitive `tfs help PYTHON` & `tfs help QUERY`
    let hp_upper = Command::new(tfs_bin()).args(["help", "PYTHON"]).output().unwrap();
    assert!(hp_upper.status.success());
    assert!(String::from_utf8(hp_upper.stdout).unwrap().contains("TOPIC: python"));

    // L4: `help --json` includes flag aliases (`--threads`, `--max-mem`) and `verify` accepts `-j` & `--mem-budget`
    let hj = Command::new(tfs_bin()).args(["help", "pack", "--json"]).output().unwrap();
    assert!(hj.status.success());
    let pack_j: serde_json::Value = serde_json::from_slice(&hj.stdout).unwrap();
    let has_threads_alias = pack_j["args"].as_array().unwrap().iter().any(|a| {
        a.get("aliases")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| arr.iter().any(|x| x == "--threads"))
    });
    assert!(has_threads_alias, "expected --threads alias in help pack --json: {pack_j}");

    let good_arc = td.join("good.tfs");
    let csv_f = td.join("data.csv");
    fs::write(&csv_f, "a,b\n1,2\n3,4\n").unwrap();
    assert!(Command::new(tfs_bin())
        .args(["pack", csv_f.to_str().unwrap(), "-o", good_arc.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    let v_lim = Command::new(tfs_bin())
        .args(["verify", good_arc.to_str().unwrap(), "-j", "2", "--mem-budget", "16M"])
        .output()
        .unwrap();
    assert!(v_lim.status.success(), "verify -j --mem-budget failed: {}", String::from_utf8_lossy(&v_lim.stderr));

    // L3: `query` with invalid `--where` must NOT emit unknown-column warning first
    let q_bad_w = Command::new(tfs_bin())
        .args(["query", good_arc.to_str().unwrap(), "-s", "bogus", "-w", "a =="])
        .output()
        .unwrap();
    assert!(!q_bad_w.status.success());
    let qbw_err = String::from_utf8(q_bad_w.stderr).unwrap();
    assert!(
        !qbw_err.contains("selected column(s)"),
        "spurious unknown-column warning emitted before invalid --where error:\n{qbw_err}"
    );

    // L5: unmatched glob on unpack must NOT create an empty destination directory
    let zero_dir = td.join("should_not_exist");
    let u_zero = Command::new(tfs_bin())
        .args(["unpack", good_arc.to_str().unwrap(), "-g", "*.nope", "-o", zero_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(u_zero.status.success());
    assert!(!zero_dir.exists(), "unmatched glob unpack created empty destination directory!");

    // L6: tiny `--max-bytes 15 --json` emits stderr truncation notice
    let tiny_j = Command::new(tfs_bin())
        .args(["--max-bytes", "15", "--json", "info", good_arc.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(tiny_j.status.success());
    let tj_err = String::from_utf8(tiny_j.stderr).unwrap();
    assert!(
        tj_err.contains("json stdout truncated"),
        "expected stderr truncation notice for tiny --max-bytes --json, got: {tj_err:?}"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn v2_cli_integrity_block_and_transform_json() {
    let td = temp_dir("v2_cli");
    let tree = td.join("swarm");
    fs::create_dir_all(&tree).unwrap();
    for i in 0..40usize {
        fs::write(
            tree.join(format!("mod_{i:02}.toml")),
            format!("[crate]\nname = \"m{i:02}\"\nver = \"0.1.{}\"\n", i % 5),
        )
        .unwrap();
    }
    let big_json = td.join("doc.json");
    let mut j = String::from("[\n");
    for i in 0..300usize {
        if i > 0 {
            j.push_str(",\n");
        }
        j.push_str(&format!(
            "  {{\"id\": {i}, \"kind\": \"event\", \"ok\": true, \"msg\": \"hello-{i}\"}}"
        ));
    }
    j.push_str("\n]\n");
    fs::write(&big_json, &j).unwrap();

    // 1. CLI `--transform json` + `--verify`
    let json_arc = td.join("doc.json.tfs");
    let st = Command::new(tfs_bin())
        .args([
            "pack",
            big_json.to_str().unwrap(),
            "-o",
            json_arc.to_str().unwrap(),
            "--transform",
            "json",
            "--verify",
        ])
        .output()
        .unwrap();
    assert!(st.status.success(), "pack --transform json failed: {}", String::from_utf8_lossy(&st.stderr));

    let info_j = Command::new(tfs_bin())
        .args(["info", json_arc.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(info_j.status.success());
    let iv: serde_json::Value = serde_json::from_slice(&info_j.stdout).unwrap();
    assert_eq!(iv["integrity_mode"], "file");
    assert!(iv["by_transform"].get("json_tree").is_some(), "expected json_tree in info: {iv}");

    // 2. CLI `--integrity block` + `--verify` + `info --json` + `ls --json` + `unpack`
    let blk_arc = td.join("swarm_block.tfs");
    let st2 = Command::new(tfs_bin())
        .args([
            "pack",
            tree.to_str().unwrap(),
            "-o",
            blk_arc.to_str().unwrap(),
            "--integrity",
            "block",
            "--verify",
        ])
        .output()
        .unwrap();
    assert!(st2.status.success(), "pack --integrity block failed: {}", String::from_utf8_lossy(&st2.stderr));

    let info_b = Command::new(tfs_bin())
        .args(["info", blk_arc.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(info_b.status.success());
    let ibv: serde_json::Value = serde_json::from_slice(&info_b.stdout).unwrap();
    assert_eq!(ibv["integrity_mode"], "block");

    let ls_b = Command::new(tfs_bin())
        .args(["ls", blk_arc.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(ls_b.status.success());
    let lbv: serde_json::Value = serde_json::from_slice(&ls_b.stdout).unwrap();
    assert!(
        lbv["entries"][0]["sha256"].is_null(),
        "expected sha256=null for solid-block entry under --integrity block: {}",
        lbv["entries"][0]
    );

    let out_dir = td.join("restored");
    let up = Command::new(tfs_bin())
        .args(["unpack", blk_arc.to_str().unwrap(), "-o", out_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(up.status.success(), "unpack --integrity block archive failed: {}", String::from_utf8_lossy(&up.stderr));
    assert_eq!(
        fs::read_to_string(out_dir.join("mod_00.toml")).unwrap(),
        "[crate]\nname = \"m00\"\nver = \"0.1.0\"\n"
    );

    let _ = fs::remove_dir_all(&td);
}

// ============================================================================
// V0.2 ADVERSARIAL AUDIT ISOLATED SUBPROCESS & DOC TESTS (C2-C5, H5, M1, L1)
// ============================================================================

fn write_tfsc_cli_archive(path: &Path, blocks_data: &[u8], meta_raw: &[u8], tail_raw: &[u8]) {
    let mut env = Vec::new();
    env.extend_from_slice(b"TFSC");
    env.push(1);
    env.push(0);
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
        footer_raw_len: env.len() as u32,
        footer_crc32,
        footer_codec_tag: FOOTER_CODEC_STORE,
    };
    f.write_all(&trailer.to_bytes()).unwrap();
}

fn cli_push_lp(b: &[u8], out: &mut Vec<u8>) {
    write_varint(b.len() as u64, out);
    out.extend_from_slice(b);
}

#[cfg(unix)]
fn run_tfs_ulimit_timeout(
    args: &[&str],
    vmem_kib: Option<u64>,
    stack_kib: Option<u64>,
    timeout: Duration,
) -> Result<Output, String> {
    let mut prefix = String::new();
    if let Some(v) = vmem_kib {
        prefix.push_str(&format!("ulimit -v {v}; "));
    }
    if let Some(s) = stack_kib {
        prefix.push_str(&format!("ulimit -s {s}; "));
    }
    prefix.push_str("exec \"$@\"");

    let mut cmd = Command::new("bash");
    cmd.arg("-c").arg(&prefix).arg("_").arg(tfs_bin()).args(args);
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn limited tfs");
    let mut out_pipe = child.stdout.take().unwrap();
    let mut err_pipe = child.stderr.take().unwrap();
    let out_t = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let _ = out_pipe.read_to_end(&mut buf);
        buf
    });
    let err_t = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let _ = err_pipe.read_to_end(&mut buf);
        buf
    });
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let stdout = out_t.join().unwrap_or_default();
            let stderr = err_t.join().unwrap_or_default();
            return Ok(Output {
                status,
                stdout,
                stderr,
            });
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_t.join();
            let _ = err_t.join();
            return Err(format!("tfs {:?} timed out after {:?}", args, timeout));
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

#[cfg(unix)]
#[test]
fn v2_c2_deep_horizdiff_chain_does_not_stack_overflow() {
    use tfs_core::transform::col_enc::zigzag_encode;

    let td = temp_dir("v2_c2");
    let arc = td.join("chain.tfs");
    let n_cols = 100_000usize;

    let meta = TabularMeta {
        delimiter: b',',
        col_names: (0..n_cols).map(|i| format!("c{i}")).collect(),
        has_header: false,
        num_rows: 1,
        default_eol: Eol::Lf,
        preamble: vec![],
        non_default_eols: vec![],
        ragged_rows: vec![],
        semantic: false,
        header_row: None,
    };
    let mut meta_cbor = Vec::new();
    ciborium::into_writer(&meta, &mut meta_cbor).unwrap();

    let mut blk = Vec::new();
    let mut streams: Vec<(String, usize, usize)> = Vec::with_capacity(n_cols);
    for i in 0..n_cols {
        let off = blk.len();
        if i + 1 < n_cols {
            blk.push(10); // HorizDiff
            write_varint(1, &mut blk);
            write_varint((i + 1) as u64, &mut blk);
            blk.extend_from_slice(&[0, 0, 0, 0]);
        } else {
            blk.push(4); // IntRaw
            write_varint(1, &mut blk);
            write_varint(zigzag_encode(42), &mut blk);
        }
        streams.push((format!("col:{i}"), off, blk.len() - off));
    }
    let blk_crc = crc32fast::hash(&blk);
    let raw_size = (n_cols * 3) as u64; // "42," * (n_cols-1) + "42\n"

    let mut m = vec![0u8, 0x04];
    write_varint(1, &mut m);
    cli_push_lp(b"tfs-c2", &mut m);
    write_varint(0, &mut m);
    cli_push_lp(b"store", &mut m);
    write_varint(1, &mut m);
    write_varint(zigzag_encode(HEADER_LEN as i64), &mut m);
    write_varint(blk.len() as u64, &mut m);
    write_varint(blk.len() as u64, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    m.push(0);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    m.push(1);
    write_varint(0, &mut m);
    cli_push_lp(b"chain.csv\n", &mut m);
    write_varint(raw_size, &mut m);
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    write_varint(0o644, &mut m);
    write_varint(1, &mut m);
    m.push(0);
    write_varint(1, &mut m);
    m.push(0); // Tabular + Strict
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    m.push(2); // complex chunk
    write_varint(1, &mut m);
    write_varint(1, &mut m); // 1 chunk
    m.extend_from_slice(&[0x01, 1]); // has_meta, Tabular
    write_varint(0, &mut m);
    write_varint(raw_size, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    cli_push_lp(&meta_cbor, &mut m);
    write_varint(n_cols as u64, &mut m);
    for (role, off, slen) in &streams {
        cli_push_lp(role.as_bytes(), &mut m);
        write_varint(0, &mut m);
        write_varint(*off as u64, &mut m);
        write_varint(*slen as u64, &mut m);
    }

    let mut tail = Vec::new();
    tail.extend_from_slice(&blk_crc.to_le_bytes());
    tail.extend_from_slice(&[0u8; 32]);
    write_tfsc_cli_archive(&arc, &blk, &m, &tail);

    // Must NOT crash with SIGABRT (stack overflow) under 8 MiB stack!
    let out_cat = run_tfs_ulimit_timeout(
        &["cat", arc.to_str().unwrap()],
        None,
        Some(8192),
        Duration::from_secs(10),
    )
    .expect("C2 cat timed out");
    assert_eq!(
        out_cat.status.code(),
        Some(0),
        "C2: tfs cat on 100k HorizDiff chain crashed/failed: status={:?}, stderr={}",
        out_cat.status,
        String::from_utf8_lossy(&out_cat.stderr)
    );
    assert_eq!(out_cat.stdout.len(), n_cols * 3);

    let out_q = run_tfs_ulimit_timeout(
        &["query", arc.to_str().unwrap(), "-s", "c0"],
        None,
        Some(8192),
        Duration::from_secs(10),
    )
    .expect("C2 query timed out");
    assert_eq!(
        out_q.status.code(),
        Some(0),
        "C2: tfs query -s c0 on 100k HorizDiff chain crashed/failed: status={:?}, stderr={}",
        out_q.status,
        String::from_utf8_lossy(&out_q.stderr)
    );
    let _ = fs::remove_dir_all(&td);
}

#[cfg(unix)]
#[test]
fn v2_c3_tfsc_frontcode_path_amplification_rejected_cleanly() {
    let td = temp_dir("v2_c3");
    let arc = td.join("tfsc_bomb.tfs");
    let ne = 50_000usize;
    let prefix_len = 32_768usize;

    let mut m = vec![0u8, 0x04];
    write_varint(1, &mut m);
    cli_push_lp(b"tfs-c3", &mut m);
    write_varint(0, &mut m);
    cli_push_lp(b"store", &mut m);
    write_varint(0, &mut m); // 0 blocks
    write_varint(ne as u64, &mut m);
    m.push(1); // no_nl
    write_varint(0, &mut m);
    for _ in 1..ne {
        write_varint(prefix_len as u64, &mut m);
    }
    let mut sufs = vec![b'a'; prefix_len];
    sufs.push(b'\n');
    for i in 1..ne {
        sufs.extend_from_slice(format!("{i}\n").as_bytes());
    }
    cli_push_lp(&sufs, &mut m);
    m.extend(std::iter::repeat(0u8).take(ne)); // raw_sizes=0
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(ne as u64, &mut m);
    write_varint(1, &mut m);
    write_varint(0o644, &mut m);
    write_varint(ne as u64, &mut m);
    m.push(0); // line_count none
    write_varint(1, &mut m);
    m.push(7 << 1);
    write_varint(ne as u64, &mut m);
    write_varint(0, &mut m); // dedup
    write_varint(1, &mut m);
    m.push(0);
    write_varint(ne as u64, &mut m);

    let tail = vec![0u8; 32 * ne];
    write_tfsc_cli_archive(&arc, b"", &m, &tail);

    // Under 512 MiB RLIMIT_AS, must return clean exit 1/2 (NOT SIGABRT)!
    let out = run_tfs_ulimit_timeout(
        &["info", arc.to_str().unwrap()],
        Some(512 * 1024),
        None,
        Duration::from_secs(10),
    )
    .expect("C3 info timed out");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        matches!(out.status.code(), Some(1) | Some(2)),
        "C3: expected clean error exit 1/2, got status={:?}, stderr={}",
        out.status,
        stderr
    );
    assert!(
        !stderr.contains("memory allocation"),
        "C3: hit OOM abort: {stderr}"
    );
    let _ = fs::remove_dir_all(&td);
}

#[cfg(unix)]
#[test]
fn v2_c4_jshd_col_const_bomb_rejected_without_oom() {
    use tfs_core::transform::col_enc::zigzag_encode;

    let td = temp_dir("v2_c4");
    let arc = td.join("jshd_bomb.tfs");

    let n_dcols = 200usize;
    let mut j = vec![2u8, 0, 0, 0, 0, 0];
    write_varint(n_dcols as u64, &mut j);
    for ci in 0..n_dcols {
        cli_push_lp(format!("k{ci}").as_bytes(), &mut j);
        j.push(0);
    }
    cli_push_lp(&[9], &mut j); // OP_EMPTY_OBJ
    j.extend_from_slice(&[0, 0, 0, 0]);
    for _ in 0..(2 + n_dcols) {
        j.push(3); // COL_CONST
        write_varint(16_000_000, &mut j);
        cli_push_lp(b"a", &mut j);
    }
    let blk_crc = crc32fast::hash(&j);

    let mut m = vec![0u8, 0x04];
    write_varint(1, &mut m);
    cli_push_lp(b"tfs-c4", &mut m);
    write_varint(0, &mut m);
    cli_push_lp(b"store", &mut m);
    write_varint(1, &mut m);
    write_varint(zigzag_encode(HEADER_LEN as i64), &mut m);
    write_varint(j.len() as u64, &mut m);
    write_varint(j.len() as u64, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    m.push(0);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    m.push(1);
    write_varint(0, &mut m);
    cli_push_lp(b"a.json\n", &mut m);
    write_varint(2, &mut m); // raw_size = 2
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    write_varint(0o644, &mut m);
    write_varint(1, &mut m);
    m.push(0);
    write_varint(1, &mut m);
    m.push(2 << 1); // Json + Strict
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    m.push(2);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    m.extend_from_slice(&[0, 5]); // cf=0, JsonTree
    write_varint(0, &mut m);
    write_varint(2, &mut m);
    write_varint(0, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    cli_push_lp(b"jshd", &mut m);
    write_varint(0, &mut m);
    write_varint(0, &mut m);
    write_varint(j.len() as u64, &mut m);

    let mut tail = Vec::new();
    tail.extend_from_slice(&blk_crc.to_le_bytes());
    tail.extend_from_slice(&[0u8; 32]);
    write_tfsc_cli_archive(&arc, &j, &m, &tail);

    let out = run_tfs_ulimit_timeout(
        &["cat", arc.to_str().unwrap()],
        Some(512 * 1024),
        None,
        Duration::from_secs(10),
    )
    .expect("C4 cat timed out");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        matches!(out.status.code(), Some(1) | Some(2)),
        "C4: expected clean error exit 1/2, got status={:?}, stderr={}",
        out.status,
        stderr
    );
    assert!(
        !stderr.contains("alloc") && !stderr.contains("memory"),
        "C4: attempted giant allocation instead of rejecting on budget: {stderr}"
    );
    let _ = fs::remove_dir_all(&td);
}

#[cfg(unix)]
#[test]
fn v2_c5_float64_const_plane_bomb_rejected_without_oom() {
    use tfs_core::transform::col_enc::zigzag_encode;

    let td = temp_dir("v2_c5");
    let arc = td.join("f64_bomb.tfs");

    let mut f64_s = vec![11u8];
    write_varint(16_000_000, &mut f64_s);
    f64_s.extend_from_slice(&[0, 0, 1]);
    for b in 1.0f64.to_be_bytes() {
        f64_s.push(1);
        f64_s.push(b);
    }
    let blk_crc = crc32fast::hash(&f64_s);

    let meta = TabularMeta {
        delimiter: b',',
        col_names: vec!["x".into()],
        has_header: false,
        num_rows: 16_000_000,
        default_eol: Eol::Lf,
        preamble: vec![],
        non_default_eols: vec![],
        ragged_rows: vec![],
        semantic: false,
        header_row: None,
    };
    let mut meta_cbor = Vec::new();
    ciborium::into_writer(&meta, &mut meta_cbor).unwrap();

    let mut m = vec![0u8, 0x04];
    write_varint(1, &mut m);
    cli_push_lp(b"tfs-c5", &mut m);
    write_varint(0, &mut m);
    cli_push_lp(b"store", &mut m);
    write_varint(1, &mut m);
    write_varint(zigzag_encode(HEADER_LEN as i64), &mut m);
    write_varint(f64_s.len() as u64, &mut m);
    write_varint(f64_s.len() as u64, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    m.push(0);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    m.push(1);
    write_varint(0, &mut m);
    cli_push_lp(b"f.csv\n", &mut m);
    write_varint(16, &mut m); // raw_size = 16
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    write_varint(0o644, &mut m);
    write_varint(1, &mut m);
    m.push(0);
    write_varint(1, &mut m);
    m.push(0); // Tabular + Strict
    write_varint(1, &mut m);
    write_varint(0, &mut m);
    write_varint(1, &mut m);
    m.push(2);
    write_varint(1, &mut m);
    write_varint(1, &mut m);
    m.extend_from_slice(&[0x01, 1]); // has_meta, Tabular
    write_varint(0, &mut m);
    write_varint(16, &mut m);
    write_varint(0, &mut m);
    write_varint(16_000_000, &mut m);
    cli_push_lp(&meta_cbor, &mut m);
    write_varint(1, &mut m);
    cli_push_lp(b"col:0", &mut m);
    write_varint(0, &mut m);
    write_varint(0, &mut m);
    write_varint(f64_s.len() as u64, &mut m);

    let mut tail = Vec::new();
    tail.extend_from_slice(&blk_crc.to_le_bytes());
    tail.extend_from_slice(&[0u8; 32]);
    write_tfsc_cli_archive(&arc, &f64_s, &m, &tail);

    let out = run_tfs_ulimit_timeout(
        &["cat", arc.to_str().unwrap()],
        Some(300 * 1024),
        None,
        Duration::from_secs(10),
    )
    .expect("C5 cat timed out");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        matches!(out.status.code(), Some(1) | Some(2)),
        "C5: expected clean error exit 1/2, got status={:?}, stderr={}",
        out.status,
        stderr
    );
    assert!(
        !stderr.contains("alloc") && !stderr.contains("memory"),
        "C5: Float64 bomb attempted giant allocation before bounds check: {stderr}"
    );
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn v2_h5_m1_l1_readme_help_commands_version_and_schema() {
    // H5: Every `tfs help <topic>` referenced in README.md must succeed!
    let readme_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("README.md");
    let readme = fs::read_to_string(&readme_path).expect("read README.md");

    // Extract tokens following `tfs help ` in README (handles `tfs help foo` and `tfs help a|b|c`)
    let mut topics_tested = 0usize;
    for line in readme.lines() {
        let mut rest = line;
        while let Some(idx) = rest.find("tfs help ") {
            let after = &rest[idx + "tfs help ".len()..];
            let token: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '|'))
                .collect();
            if !token.is_empty() && !token.starts_with('-') {
                for topic in token.split('|') {
                    if topic.is_empty() || topic == "COMMAND" || topic == "TOPIC" {
                        continue;
                    }
                    let out = Command::new(tfs_bin())
                        .args(["help", topic])
                        .output()
                        .unwrap();
                    assert!(
                        out.status.success(),
                        "H5: README cites broken command `tfs help {topic}`: stderr={}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                    topics_tested += 1;
                }
            }
            rest = after;
        }
    }
    assert!(topics_tested > 0, "H5: expected to test at least one `tfs help` topic from README.md");

    // M1: Version must be 0.2.0
    let ver = Command::new(tfs_bin()).arg("--version").output().unwrap();
    assert!(ver.status.success());
    let ver_s = String::from_utf8(ver.stdout).unwrap();
    assert!(
        ver_s.contains("0.2.0"),
        "M1: expected tfs --version to contain 0.2.0, got: {ver_s:?}"
    );

    // L1: `tfs help --json` has version 0.2.0 and `"close"` in `python_api.archive_methods`
    let hj = Command::new(tfs_bin()).args(["help", "--json"]).output().unwrap();
    assert!(hj.status.success());
    let schema: serde_json::Value = serde_json::from_slice(&hj.stdout).unwrap();
    assert_eq!(schema["version"], "0.2.0", "M1: help --json version mismatch");
    let methods = schema["python_api"]["archive_methods"].as_array().unwrap();
    assert!(
        methods.iter().any(|m| m == "close"),
        "L1: `close` missing from help --json python_api.archive_methods: {methods:?}"
    );

    // L1: `tfs help transforms` clearly mentions `json_tree`
    let ht = Command::new(tfs_bin()).args(["help", "transforms"]).output().unwrap();
    assert!(ht.status.success());
    let ht_s = String::from_utf8(ht.stdout).unwrap();
    assert!(
        ht_s.contains("json_tree"),
        "L1: `tfs help transforms` does not document `json_tree` alias/info name:\n{ht_s}"
    );
}

// Keep BTreeMap import used cleanly if needed
#[allow(dead_code)]
fn _dummy(_m: BTreeMap<String, String>) {}
