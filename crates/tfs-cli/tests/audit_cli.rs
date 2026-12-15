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

// Keep BTreeMap import used cleanly if needed
#[allow(dead_code)]
fn _dummy(_m: BTreeMap<String, String>) {}
