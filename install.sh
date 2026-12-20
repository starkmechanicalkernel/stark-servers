#!/bin/sh
# Stark Servers installer - https://github.com/starkmechanicalkernel/stark-servers
# Copyright 2026 Stark Mechanical Kernel (StarkMK). Apache License 2.0.
#
#   curl -fsSL https://raw.githubusercontent.com/starkmechanicalkernel/stark-servers/main/install.sh | sh
#
# Downloads the latest release for this computer, checks its SHA-256 checksum, and installs
# `stark-servers` into ~/.local/bin (or ${STARK_INSTALL_DIR}).
set -eu

REPO="starkmechanicalkernel/stark-servers"
DIR="${STARK_INSTALL_DIR:-${HOME}/.local/bin}"
VERSION="${STARK_VERSION:-latest}"

say() { printf '%s\n' "$*"; }
fail() { say "error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "needs '$1'"; }
need curl; need tar; need uname

case "$(uname -s)" in
  Darwin) os="apple-darwin" ;;
  Linux)  os="unknown-linux-gnu" ;;
  *) fail "unsupported system $(uname -s). On Windows, download the .zip from https://github.com/${REPO}/releases" ;;
esac
case "$(uname -m)" in
  arm64|aarch64) arch="aarch64" ;;
  x86_64|amd64)  arch="x86_64" ;;
  *) fail "unsupported processor $(uname -m)" ;;
esac
target="${arch}-${os}"

if [ "${VERSION}" = "latest" ]; then
  VERSION=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" | sed 's#.*/tag/##')
  [ -n "${VERSION}" ] || fail "could not find the latest release"
fi
name="stark-servers-${VERSION}-${target}"
base="https://github.com/${REPO}/releases/download/${VERSION}"

tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT INT TERM
say "Downloading Stark Servers ${VERSION} for ${target}..."
curl -fsSL "${base}/${name}.tar.gz" -o "${tmp}/${name}.tar.gz" || fail "no build for ${target} in ${VERSION}"
curl -fsSL "${base}/SHA256SUMS.txt" -o "${tmp}/SHA256SUMS.txt" || fail "could not download checksums"

expected=$(grep " ${name}.tar.gz\$" "${tmp}/SHA256SUMS.txt" | cut -d' ' -f1)
[ -n "${expected}" ] || fail "no checksum for ${name}.tar.gz"
if command -v sha256sum >/dev/null 2>&1; then actual=$(sha256sum "${tmp}/${name}.tar.gz" | cut -d' ' -f1)
else actual=$(shasum -a 256 "${tmp}/${name}.tar.gz" | cut -d' ' -f1); fi
[ "${expected}" = "${actual}" ] || fail "checksum mismatch: the download is damaged or was tampered with"

tar xzf "${tmp}/${name}.tar.gz" -C "${tmp}"
mkdir -p "${DIR}"
install -m 755 "${tmp}/${name}/stark-servers" "${DIR}/"
say "Installed stark-servers ${VERSION} to ${DIR}"

case ":${PATH}:" in
  *":${DIR}:"*) ;;
  *) say ""; say "Add ${DIR} to your PATH, for example:"; say "  echo 'export PATH=\"${DIR}:\${PATH}\"' >> ~/.zshrc && exec zsh" ;;
esac
say ""
say "Manager:  stark-servers init --owner YOURNAME && stark-servers run"
say "Server:   stark-servers agent --manager wss://YOUR-MANAGER/agent --join CODE"
