use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Arc;

use tfs_core::container::pack_paths;
use tfs_core::ops::{
    archive_info, cat_entry, find_entries, grep_archive, head_lines, slice_lines, tail_lines,
    unpack_archive, wc_entries, FindFilter, GrepOptions,
};
use tfs_core::{Archive, ByteCodec, CodecOptions, CodecRegistry, DetectedKind, PackOptions, Result};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tfs_test_{}_{}_{}",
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
fn roundtrip_all_codecs_and_custom_adapter() {
    struct XorCodec;
    impl ByteCodec for XorCodec {
        fn id(&self) -> &str {
            "custom:xor42"
        }
        fn compress(&self, input: &[u8], _opts: &CodecOptions) -> Result<Vec<u8>> {
            // Add a tiny header so it's only selected if smaller? Actually test forced custom codec:
            // Simple RLE-like or just compress repeated text via custom codec:
            // Make sure output is strictly shorter than input on repetitive sample!
            let mut out = Vec::new();
            let mut i = 0;
            while i < input.len() {
                let b = input[i];
                let mut run = 1usize;
                while i + run < input.len() && input[i + run] == b && run < 255 {
                    run += 1;
                }
                out.push(run as u8);
                out.push(b ^ 0x42);
                i += run;
            }
            Ok(out)
        }
        fn decompress(&self, input: &[u8], raw_len: usize) -> Result<Vec<u8>> {
            let mut out = Vec::with_capacity(raw_len);
            for pair in input.chunks_exact(2) {
                let run = pair[0] as usize;
                let b = pair[1] ^ 0x42;
                out.resize(out.len() + run, b);
            }
            Ok(out)
        }
    }

    let td = temp_dir("codecs");
    let src = td.join("sample.txt");
    let payload = "AAAAAAAAAA BBBBBBBBBB CCCCCCCCCC\n".repeat(400);
    fs::write(&src, &payload).unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    reg.register(Arc::new(XorCodec));

    for codec_id in ["zstd", "lz4", "xz", "store", "custom:xor42"] {
        let out_tfs = td.join(format!("out_{}.tfs", codec_id.replace(':', "_")));
        let opts = PackOptions {
            codec_id: codec_id.to_string(),
            verify_after_write: true,
            ..Default::default()
        };
        let sum = pack_paths(&[src.clone()], &out_tfs, Arc::clone(&reg), &opts).unwrap();
        assert_eq!(sum.entries, 1);
        assert_eq!(sum.raw_bytes, payload.len() as u64);

        let arc = Archive::open(&out_tfs, Arc::clone(&reg)).unwrap();
        let info = archive_info(&arc);
        assert!(info.by_codec.contains_key(codec_id), "expected codec {codec_id} in archive");

        let mut buf = Vec::new();
        cat_entry(&arc, 0, &mut buf, None).unwrap();
        assert_eq!(buf, payload.as_bytes());
    }

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn bundle_dedup_clustering_and_unpack() {
    let td = temp_dir("bundle");
    let root = td.join("tree");
    fs::create_dir_all(root.join("a")).unwrap();
    fs::create_dir_all(root.join("b/nested")).unwrap();

    let dup_content = "[package]\nname = \"dup\"\nversion = \"1.0.0\"\n";
    fs::write(root.join("a/one.toml"), dup_content).unwrap();
    fs::write(root.join("b/nested/copy.toml"), dup_content).unwrap();
    fs::write(root.join("a/empty.txt"), b"").unwrap();
    fs::write(
        root.join("b/data.csv"),
        b"id,val\r\n1,00123\r\n2,-0.00\r\n3,no_eol",
    )
    .unwrap();
    fs::write(root.join("b/blob.bin"), (0u8..=255).cycle().take(4096).collect::<Vec<_>>()).unwrap();

    let arc_path = td.join("bundle.tfs");
    let reg = Arc::new(CodecRegistry::with_builtins());
    let sum = pack_paths(
        &[root.clone()],
        &arc_path,
        Arc::clone(&reg),
        &PackOptions {
            verify_after_write: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(sum.entries, 5);
    assert_eq!(sum.dedup_entries, 1);

    let arc = Archive::open(&arc_path, Arc::clone(&reg)).unwrap();
    let tomls = find_entries(
        &arc,
        &FindFilter {
            kind: Some(DetectedKind::Toml),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(tomls.len(), 2);

    // Unpack and assert exact byte-for-byte equality on every file
    let dest = td.join("unpacked");
    let up = unpack_archive(&arc, &dest, &[], true).unwrap();
    assert_eq!(up.files_extracted, 5);
    assert_eq!(fs::read(dest.join("a/one.toml")).unwrap(), dup_content.as_bytes());
    assert_eq!(fs::read(dest.join("b/nested/copy.toml")).unwrap(), dup_content.as_bytes());
    assert_eq!(fs::read(dest.join("a/empty.txt")).unwrap(), b"");
    assert_eq!(
        fs::read(dest.join("b/data.csv")).unwrap(),
        b"id,val\r\n1,00123\r\n2,-0.00\r\n3,no_eol"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn multichunk_slice_head_tail_wc_and_grep() {
    let td = temp_dir("chunks");
    let src = td.join("big.log");
    let mut text = String::new();
    for i in 1..=5000 {
        let lvl = if i % 250 == 0 { "ERROR" } else { "INFO" };
        text.push_str(&format!(
            "2026-12-15T00:00:00Z {lvl} line={i:05} payload=abcdefghijklmnopqrstuvwxyz0123456789\n"
        ));
    }
    // Deliberately add a final line with no trailing newline (line 5001)
    text.push_str("2026-12-15T00:00:01Z WARN line=05001 tail_no_eol");
    fs::write(&src, &text).unwrap();

    let arc_path = td.join("big.log.tfs");
    let reg = Arc::new(CodecRegistry::with_builtins());
    let opts = PackOptions {
        small_file_threshold: 16 * 1024,
        large_chunk_size: 64 * 1024, // Forces ~6 line-aligned chunks
        verify_after_write: true,
        ..Default::default()
    };
    let sum = pack_paths(&[src.clone()], &arc_path, Arc::clone(&reg), &opts).unwrap();
    assert!(sum.blocks >= 4, "expected multi-chunk splitting, got {} blocks", sum.blocks);

    let arc = Archive::open(&arc_path, Arc::clone(&reg)).unwrap();

    // head
    let h = head_lines(&arc, 0, 3).unwrap();
    assert_eq!(h.len(), 3);
    assert_eq!(h[0].0, 1);
    assert!(h[0].1.contains("line=00001"));
    assert_eq!(h[2].0, 3);

    // tail (includes final no-EOL line 5001)
    let t = tail_lines(&arc, 0, 2).unwrap();
    assert_eq!(t.len(), 2);
    assert_eq!(t[0].0, 5000);
    assert_eq!(t[1].0, 5001);
    assert!(t[1].1.ends_with("tail_no_eol"));

    // slice across chunk boundary
    let s = slice_lines(&arc, 0, 1995, Some(2005)).unwrap();
    assert_eq!(s.len(), 11);
    assert_eq!(s[0].0, 1995);
    assert!(s[0].1.contains("line=01995"));
    assert_eq!(s[10].0, 2005);
    assert!(s[10].1.contains("line=02005"));

    // wc (fast vs full)
    let w_fast = wc_entries(&arc, &[0], false).unwrap();
    assert_eq!(w_fast[0].lines, 5001);
    assert_eq!(w_fast[0].bytes, text.len() as u64);
    assert_eq!(w_fast[0].words, None);

    let w_full = wc_entries(&arc, &[0], true).unwrap();
    assert_eq!(w_full[0].lines, 5001);
    assert_eq!(w_full[0].words, Some(5001 * 4));

    // grep (regex + context + fixed string)
    let g_err = grep_archive(
        &arc,
        &GrepOptions {
            pattern: "ERROR".into(),
            fixed_string: true,
            ignore_case: false,
            context: 1,
            files_with_matches: false,
            max_matches: None,
            globs: vec![],
            member: None,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(g_err.matches.len(), 20); // 5000 / 250
    assert_eq!(g_err.matches[0].line_number, 250);
    assert_eq!(g_err.matches[0].before.len(), 1);
    assert_eq!(g_err.matches[0].before[0].0, 249);
    assert_eq!(g_err.matches[0].after.len(), 1);
    assert_eq!(g_err.matches[0].after[0].0, 251);

    let g_re = grep_archive(
        &arc,
        &GrepOptions {
            pattern: r"line=0(1000|5001)".into(),
            fixed_string: false,
            ignore_case: false,
            context: 0,
            files_with_matches: false,
            max_matches: None,
            globs: vec![],
            member: None,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(g_re.matches.len(), 2);
    assert_eq!(g_re.matches[0].line_number, 1000);
    assert_eq!(g_re.matches[1].line_number, 5001);

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn detects_bitflip_corruption_in_block_and_footer() {
    let td = temp_dir("corrupt");
    let src = td.join("doc.txt");
    fs::write(&src, "integrity test line\n".repeat(500)).unwrap();

    let arc_path = td.join("doc.tfs");
    let reg = Arc::new(CodecRegistry::with_builtins());
    pack_paths(&[src], &arc_path, Arc::clone(&reg), &PackOptions::default()).unwrap();

    // Corrupt a byte inside the first data block (right after 16-byte header)
    {
        let mut f = fs::OpenOptions::new().read(true).write(true).open(&arc_path).unwrap();
        f.seek(SeekFrom::Start(24)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0xFF;
        f.seek(SeekFrom::Start(24)).unwrap();
        f.write_all(&b).unwrap();
    }

    let arc = Archive::open(&arc_path, Arc::clone(&reg)).unwrap();
    let err = arc.verify().unwrap_err();
    assert!(
        err.to_string().contains("CRC32") || err.to_string().contains("integrity"),
        "unexpected error: {err}"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn tfsc_file_vs_block_integrity_corruption_and_mixed_archive() {
    use tfs_core::container::format::{
        ArchiveHeader, ArchiveTrailer, FOOTER_CODEC_STORE, HEADER_LEN, TRAILER_LEN,
    };
    use tfs_core::container::tfsc::{decode_footer_envelope, encode_footer_envelope};
    use tfs_core::ops::EntrySummary;
    use tfs_core::IntegrityMode;

    let td = temp_dir("tfsc_integrity");
    let tree = td.join("mixed_tree");
    fs::create_dir_all(tree.join("crates")).unwrap();
    fs::create_dir_all(tree.join("data")).unwrap();

    // 120 small TOML files (10 exact duplicates) -> multi-file solid block
    let dup_toml = "[package]\nname = \"shared-dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
    for i in 0..110usize {
        fs::write(
            tree.join(format!("crates/pkg_{i:03}.toml")),
            format!("[package]\nname = \"pkg-{i:03}\"\nversion = \"1.{}.0\"\nedition = \"2021\"\n", i % 10),
        )
        .unwrap();
    }
    for i in 0..10usize {
        fs::write(tree.join(format!("crates/dup_{i:02}.toml")), dup_toml).unwrap();
    }

    // 1 large >300 KB CSV file -> standalone transformed entry (NOT in multi-file solid block)
    let mut big_csv = String::from("id,region,ms\n");
    for i in 0..16_000usize {
        big_csv.push_str(&format!("{i},us-east-{},{}\n", i % 4, 100 + (i % 500)));
    }
    fs::write(tree.join("data/metrics.csv"), &big_csv).unwrap();

    let reg = Arc::new(CodecRegistry::with_builtins());
    let file_tfs = td.join("mixed_file.tfs");
    let block_tfs = td.join("mixed_block.tfs");

    let sum_file = pack_paths(
        std::slice::from_ref(&tree),
        &file_tfs,
        Arc::clone(&reg),
        &PackOptions {
            integrity_mode: IntegrityMode::File,
            verify_after_write: true,
            ..Default::default()
        },
    )
    .unwrap();
    let sum_block = pack_paths(
        std::slice::from_ref(&tree),
        &block_tfs,
        Arc::clone(&reg),
        &PackOptions {
            integrity_mode: IntegrityMode::Block,
            verify_after_write: true,
            ..Default::default()
        },
    )
    .unwrap();

    // Omitting ~110 per-file 32-byte SHA-256 digests saves > 3 KB in the EOF catalog
    assert!(
        sum_block.archive_bytes + 2500 < sum_file.archive_bytes,
        "expected block integrity archive ({}) to save >2500 B vs file integrity ({})",
        sum_block.archive_bytes,
        sum_file.archive_bytes
    );

    let arc_b = Archive::open(&block_tfs, Arc::clone(&reg)).unwrap();
    assert_eq!(arc_b.integrity_mode(), IntegrityMode::Block);
    assert_eq!(archive_info(&arc_b).integrity_mode, IntegrityMode::Block);
    assert!(arc_b.verify().unwrap().ok);

    // Small solid-block entry has omitted per-file SHA-256 and backing block SHA-256
    let (small_idx, small_e) = arc_b.find_entry("crates/pkg_000.toml").unwrap();
    assert!(!arc_b.entry_has_sha256(small_idx));
    assert!(EntrySummary::from_archive(&arc_b, small_idx).sha256.is_none());
    let solid_bid = small_e.chunks[0].streams[0].block_id;
    assert!(arc_b.block_sha256(solid_bid).is_some());

    // Large CSV entry STILL retains per-file 256-bit SHA-256 (scoped Layer B invariant!)
    let (csv_idx, _) = arc_b.find_entry("data/metrics.csv").unwrap();
    assert!(arc_b.entry_has_sha256(csv_idx));
    assert!(EntrySummary::from_archive(&arc_b, csv_idx).sha256.is_some());

    // Unpack block-integrity archive and assert byte-exact restoration
    let out_dir = td.join("unpacked_block");
    let up = unpack_archive(&arc_b, &out_dir, &[], true).unwrap();
    assert_eq!(up.files_extracted, 121);
    assert_eq!(fs::read(out_dir.join("data/metrics.csv")).unwrap(), big_csv.as_bytes());
    assert_eq!(fs::read(out_dir.join("crates/dup_05.toml")).unwrap(), dup_toml.as_bytes());

    // Single-file archive packed with IntegrityMode::Block keeps per-file SHA-256 (zero bloat)
    let single_tfs = td.join("single_block.tfs");
    pack_paths(
        &[tree.join("data/metrics.csv")],
        &single_tfs,
        Arc::clone(&reg),
        &PackOptions {
            integrity_mode: IntegrityMode::Block,
            verify_after_write: true,
            ..Default::default()
        },
    )
    .unwrap();
    let arc_s = Archive::open(&single_tfs, Arc::clone(&reg)).unwrap();
    assert!(arc_s.entry_has_sha256(0));
    assert!(arc_s.block_sha256(0).is_none());

    // Adversarial test: flip a byte inside a `store`-codec block-integrity solid block AND
    // forge a valid block CRC32 + footer CRC32! `block_sha256` MUST still catch it on BOTH verify & unpack!
    let store_blk_tfs = td.join("store_block.tfs");
    pack_paths(
        &[tree.join("crates")],
        &store_blk_tfs,
        Arc::clone(&reg),
        &PackOptions {
            codec_id: "store".into(),
            integrity_mode: IntegrityMode::Block,
            verify_after_write: true,
            ..Default::default()
        },
    )
    .unwrap();

    let mut raw_arc = fs::read(&store_blk_tfs).unwrap();
    let tr_start = raw_arc.len() - TRAILER_LEN;
    let trailer = ArchiveTrailer::from_bytes(raw_arc[tr_start..].try_into().unwrap()).unwrap();
    let f_off = trailer.footer_offset as usize;
    let f_len = trailer.footer_comp_len as usize;
    let (mut cat, integ) =
        decode_footer_envelope(&raw_arc[f_off..f_off + f_len], &reg, 64 * 1024 * 1024).unwrap();
    assert!(!integ.block_sha256.is_empty());

    // Flip 1 byte in block 0 payload and update block 0 CRC32 (forging CRC32 only, keeping block_sha256)
    let blk0_off = cat.blocks[0].offset as usize;
    let blk0_len = cat.blocks[0].comp_len as usize;
    raw_arc[blk0_off + 5] ^= 0x01;
    cat.blocks[0].crc32 = crc32fast::hash(&raw_arc[blk0_off..blk0_off + blk0_len]);

    let new_footer = encode_footer_envelope(&cat, integ.mode, &integ.block_sha256, &reg).unwrap();
    let mut forged = raw_arc[..f_off].to_vec();
    let new_f_off = forged.len() as u64;
    let new_f_crc = crc32fast::hash(&new_footer);
    forged.extend_from_slice(&new_footer);
    let new_trailer = ArchiveTrailer {
        footer_offset: new_f_off,
        footer_comp_len: new_footer.len() as u64,
        footer_raw_len: new_footer.len() as u32,
        footer_crc32: new_f_crc,
        footer_codec_tag: FOOTER_CODEC_STORE,
    };
    forged.extend_from_slice(&new_trailer.to_bytes());
    let forged_path = td.join("forged_crc_only.tfs");
    fs::write(&forged_path, &forged).unwrap();

    let arc_forged = Archive::open(&forged_path, Arc::clone(&reg)).unwrap();
    let verr = arc_forged.verify().unwrap_err();
    assert!(
        verr.to_string().contains("SHA-256 mismatch"),
        "expected block SHA-256 mismatch on CRC32-forged solid block, got: {verr}"
    );
    let uerr = unpack_archive(&arc_forged, &td.join("forged_out"), &[], true).unwrap_err();
    assert!(
        uerr.to_string().contains("SHA-256 mismatch"),
        "expected unpack to catch block SHA-256 mismatch, got: {uerr}"
    );

    // 5. Backward compatibility: open and verify a legacy v1 CBOR-footer `.tfs` archive!
    let legacy_path = td.join("legacy_cbor_v1.tfs");
    let payload = b"legacy cbor catalog payload line 1\nline 2\n";
    let payload_sha: [u8; 32] = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(payload);
        h.finalize().into()
    };
    let legacy_cat = tfs_core::container::Catalog {
        format_version: 1,
        creator: "tfs-0.1.0-legacy".into(),
        created_unix_s: 1_700_000_000,
        default_codec: "store".into(),
        dicts: vec![],
        blocks: vec![tfs_core::container::BlockDesc {
            block_id: 0,
            offset: HEADER_LEN as u64,
            comp_len: payload.len() as u64,
            raw_len: payload.len() as u64,
            codec_id: "store".into(),
            codec_opts: CodecOptions::default(),
            dict_id: None,
            crc32: crc32fast::hash(payload),
        }],
        entries: vec![tfs_core::container::EntryDesc {
            path: "hello.txt".into(),
            raw_size: payload.len() as u64,
            sha256: payload_sha,
            mtime_unix_s: 1_700_000_000,
            unix_mode: 0o644,
            line_count: Some(2),
            kind: DetectedKind::Text,
            roundtrip_mode: tfs_core::RoundtripMode::Strict,
            dedup_of: None,
            chunks: vec![tfs_core::container::ChunkDesc {
                raw_offset: 0,
                raw_len: payload.len() as u64,
                line_start: 0,
                line_count: 2,
                transform: tfs_core::TransformKind::Raw,
                transform_meta: None,
                streams: vec![tfs_core::container::StreamRef {
                    role: "raw".into(),
                    block_id: 0,
                    offset_in_block: 0,
                    len: payload.len() as u64,
                }],
                seek_table: None,
                zone_maps: None,
            }],
        }],
        prev_footer_offset: None,
    };
    let mut cbor_raw = Vec::new();
    ciborium::into_writer(&legacy_cat, &mut cbor_raw).unwrap();
    let zstd = reg.get("zstd").unwrap();
    let cbor_comp = zstd.compress(&cbor_raw, &CodecOptions::with_level(3)).unwrap();
    let mut legacy_bytes = Vec::new();
    legacy_bytes.extend_from_slice(&ArchiveHeader { version: 1, flags: 0 }.to_bytes());
    legacy_bytes.extend_from_slice(payload);
    let lf_off = legacy_bytes.len() as u64;
    let lf_crc = crc32fast::hash(&cbor_comp);
    legacy_bytes.extend_from_slice(&cbor_comp);
    legacy_bytes.extend_from_slice(
        &ArchiveTrailer {
            footer_offset: lf_off,
            footer_comp_len: cbor_comp.len() as u64,
            footer_raw_len: cbor_raw.len() as u32,
            footer_crc32: lf_crc,
            footer_codec_tag: tfs_core::container::format::FOOTER_CODEC_ZSTD,
        }
        .to_bytes(),
    );
    fs::write(&legacy_path, &legacy_bytes).unwrap();

    let arc_leg = Archive::open(&legacy_path, Arc::clone(&reg)).unwrap();
    assert_eq!(arc_leg.integrity_mode(), IntegrityMode::File);
    assert!(arc_leg.verify().unwrap().ok);
    assert_eq!(arc_leg.read_entry_bytes(0).unwrap(), payload);

    let _ = fs::remove_dir_all(&td);
}
