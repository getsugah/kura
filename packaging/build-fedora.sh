#!/bin/sh
# .rpm pour Fedora : binaire compilé dans un conteneur Fedora (GTK4 / libadwaita / VTE de Fedora),
# paquet généré sur l'hôte avec cargo-generate-rpm.
#   packaging/build-fedora.sh [version Fedora, 44 par défaut]
# Variables facultatives : PODMAN_OPTS (ex. options --root/--runroot pour un job sans session).
set -eu
REL=${1:-44}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck disable=SC2086
podman ${PODMAN_OPTS:-} run --rm -v "$ROOT":/src:Z -w /src \
    -v kura-cargo-fedora:/root/.cargo/registry \
    registry.fedoraproject.org/fedora:"$REL" sh -c '
        dnf -y -q install cargo rust gtk4-devel libadwaita-devel vte291-gtk4-devel >/dev/null &&
        CARGO_TARGET_DIR=/src/target/fedora cargo build --release --locked'
mkdir -p "$ROOT/target/release"
cp "$ROOT/target/fedora/release/kura" "$ROOT/target/release/kura"
cd "$ROOT" && cargo generate-rpm --auto-req no
ls -l "$ROOT"/target/generate-rpm/*.rpm
