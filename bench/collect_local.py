#!/usr/bin/env python3
"""Collect non-sensitive real-world benchmark samples from local system/public dirs
(outside ~/Project and ~/SCC) into bench/datasets/real/."""

import os
import shutil
from pathlib import Path

BASE = Path(__file__).resolve().parent / "datasets" / "real"


def copy_if_readable(src: Path, dst: Path) -> bool:
    try:
        if src.is_file() and os.access(src, os.R_OK):
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            return True
    except OSError:
        pass
    return False


def main():
    if BASE.exists():
        shutil.rmtree(BASE)
    BASE.mkdir(parents=True, exist_ok=True)

    single_files = [
        # Real messy CSVs (CRLF + quoted commas; comment preamble + sparse floats)
        ("/usr/share/ieee-data/oui.csv", "csv/ieee_oui.csv"),
        ("/usr/share/ieee-data/iab.csv", "csv/ieee_iab.csv"),
        ("/usr/share/ieee-data/mam.csv", "csv/ieee_mam.csv"),
        ("/usr/share/ieee-data/oui36.csv", "csv/ieee_oui36.csv"),
        ("/usr/share/matplotlib/mpl-data/sample_data/Stocks.csv", "csv/matplotlib_stocks.csv"),
        # Real system logs (non-sensitive package/display logs)
        ("/var/log/dpkg.log", "logs/dpkg.log"),
        ("/var/log/dpkg.log.1", "logs/dpkg.log.1"),
        ("/var/log/Xorg.0.log", "logs/Xorg.0.log"),
        ("/var/log/apt/history.log", "logs/apt_history.log"),
        # Real large structured JSONs
        ("/usr/share/code/resources/app/telemetry-core.json", "json/vscode_telemetry_core.json"),
        ("/usr/share/doc/nvidia-kernel-common-595/supported-gpus.json", "json/nvidia_supported_gpus.json"),
        ("/usr/share/iso-codes/json/iso_639-3.json", "json/iso_639-3.json"),
        ("/usr/share/iso-codes/json/iso_3166-2.json", "json/iso_3166-2.json"),
        # Real sorted wordlist (front-coding benchmark)
        ("/usr/share/dict/american-english", "text/american_english_wordlist.txt"),
        ("/etc/mime.types", "text/mime.types.txt"),
    ]

    copied = 0
    total_bytes = 0
    skipped = []

    for src_s, rel_dst in single_files:
        src = Path(src_s)
        dst = BASE / rel_dst
        if copy_if_readable(src, dst):
            copied += 1
            total_bytes += dst.stat().st_size
        else:
            skipped.append(src_s)

    # Real nested small-file tree 1: VS Code extension manifests/grammars/readmes (.json, .md, .txt)
    vsc_ext = Path("/usr/share/code/resources/app/extensions")
    vsc_count = 0
    if vsc_ext.is_dir():
        for root, _, files in os.walk(vsc_ext):
            rel_root = Path(root).relative_to(vsc_ext)
            if len(rel_root.parts) > 3:
                continue
            for fn in files:
                if fn.endswith((".json", ".md", ".txt")):
                    src = Path(root) / fn
                    if src.stat().st_size <= 512 * 1024:
                        dst = BASE / "tree_vscode_ext" / rel_root / fn
                        if copy_if_readable(src, dst):
                            vsc_count += 1
                            total_bytes += dst.stat().st_size

    # Real nested small-file tree 2: Open-source Cargo.toml manifests from ~/.cargo/registry/src
    cargo_src = Path.home() / ".cargo" / "registry" / "src"
    toml_count = 0
    if cargo_src.is_dir():
        for root, _, files in os.walk(cargo_src):
            rel_root = Path(root).relative_to(cargo_src)
            if len(rel_root.parts) > 3:
                continue
            for fn in files:
                if fn in {"Cargo.toml", "README.md", "LICENSE-MIT", "LICENSE-APACHE"}:
                    src = Path(root) / fn
                    dst = BASE / "tree_cargo_manifests" / rel_root / fn
                    if copy_if_readable(src, dst):
                        toml_count += 1
                        total_bytes += dst.stat().st_size

    print(
        f"Collected real local samples into {BASE}:\n"
        f"  Individual files: {copied} (skipped: {len(skipped)})\n"
        f"  VS Code ext config/doc files: {vsc_count}\n"
        f"  Cargo manifest/doc files: {toml_count}\n"
        f"  Total size: {total_bytes / (1024 * 1024):.2f} MB"
    )
    if skipped:
        print("  Skipped (unreadable/missing):", skipped)


if __name__ == "__main__":
    main()
