#!/bin/sh
# .deb pour Debian 13 (trixie), construit directement sur une Debian 13 (Kaji).
# Binaire compilé dans son propre dossier (target/debian13) pour ne jamais se mélanger
# avec celui de Fedora, puis copié vers target/release/ pour cargo-deb.
#   packaging/build-deb.sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
CARGO_TARGET_DIR="$ROOT/target/debian13" cargo build --release --locked
mkdir -p "$ROOT/target/release"
cp "$ROOT/target/debian13/release/kura" "$ROOT/target/release/kura"
cargo deb --no-build
ls -l "$ROOT"/target/debian/*.deb
