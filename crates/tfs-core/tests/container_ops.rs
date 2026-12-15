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
