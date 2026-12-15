#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cargo build --release --manifest-path "$ROOT/crates/tfs-py/Cargo.toml"
cp "$ROOT/crates/tfs-py/target/release/libtfs.so" "$ROOT/python/tfs.abi3.so"
echo "Staged $ROOT/python/tfs.abi3.so (import with PYTHONPATH=$ROOT/python)"
