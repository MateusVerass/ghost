#!/usr/bin/env bash
# Gera pacote Debian/Ubuntu/Kali (.deb) a partir do binário release compilado.
# Uso: bash packaging/build-deb.sh [versao]
set -euo pipefail

VERSION="${1:-0.1.0}"
ARCH="amd64"
PKG_NAME="ghost_${VERSION}_${ARCH}"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

if [[ ! -x target/release/ghost ]]; then
    echo "[*] Compilando ghost --release..."
    cargo build --release
fi

mkdir -p "${STAGE}/DEBIAN"
mkdir -p "${STAGE}/usr/local/bin"
mkdir -p "${STAGE}/usr/share/doc/ghost"

install -m 0755 target/release/ghost "${STAGE}/usr/local/bin/ghost"
install -m 0644 README.md LICENSE "${STAGE}/usr/share/doc/ghost/"

cat >"${STAGE}/DEBIAN/control" <<EOF
Package: ghost
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: MateusVerass <33964602+MateusVerass@users.noreply.github.com>
Depends: tor, iptables | nftables, iproute2
Recommends: obfs4proxy, snowflake-client, wireguard-tools, proxychains4
Description: OPSEC anonymity toolkit for Linux
 Fail-closed application sandbox (namespaces + Landlock + seccomp-bpf),
 dedicated Tor/Arti daemon, atomic iptables/nftables kill switch, WireGuard/
 AmneziaWG VPN, Snowflake/obfs4 bridges, DAITA cover traffic, and TUI panel.
EOF

dpkg-deb --build --root-owner-group "${STAGE}" "${PKG_NAME}.deb"
echo "[+] Pacote criado: ${PKG_NAME}.deb"
