#!/bin/sh
# .deb pour Debian 13 (trixie), construit directement sur Kaji (Debian 13).
#   packaging/build-deb.sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
cargo build --release --locked
cargo deb --no-build
ls -l "$ROOT"/target/debian/*.deb
