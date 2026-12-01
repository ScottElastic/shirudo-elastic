#!/usr/bin/env bash
# Fetch the two helper binaries this project uses into tools/bin/ (git-ignored), checksum-verified:
#   elastic-package   builds and lints the Fleet package (install_package.py, CI)
#   otelcol-contrib   the OpenTelemetry Collector *contrib* build: the reference collector config needs its `unroll` processor
#
#   ./setup-tools.sh                  both
#   ./setup-tools.sh elastic-package  one
#   TOOLS_DIR=/some/dir ./setup-tools.sh   install elsewhere (default: <repo>/tools)
set -euo pipefail

ELASTIC_PACKAGE_VERSION=0.128.0
OTELCOL_VERSION=0.166.0

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS_DIR="${TOOLS_DIR:-$HERE/../tools}"
BIN="$TOOLS_DIR/bin"
mkdir -p "$BIN"

case "$(uname -s)" in Darwin) os=darwin ;; Linux) os=linux ;; *) echo "unsupported OS: $(uname -s)" >&2; exit 1 ;; esac
case "$(uname -m)" in arm64|aarch64) arch=arm64 ;; x86_64|amd64) arch=amd64 ;; *) echo "unsupported CPU: $(uname -m)" >&2; exit 1 ;; esac

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

fetch() {  # fetch <name> <binary> <tarball-url> <expected-sha256>
  local name="$1" binary="$2" url="$3" want="$4" tmp
  if [ -x "$BIN/$binary" ] && [ -z "${FORCE:-}" ]; then echo "$name: already in $BIN (FORCE=1 to replace)"; return; fi
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' RETURN
  echo "$name: downloading ${url##*/}"
  curl -fsSL "$url" -o "$tmp/pkg.tar.gz"
  got="$(sha256 "$tmp/pkg.tar.gz")"
  if [ "$got" != "$want" ]; then echo "$name: checksum mismatch (want $want, got $got)" >&2; exit 1; fi
  tar -xzf "$tmp/pkg.tar.gz" -C "$tmp"
  install -m 0755 "$tmp/$binary" "$BIN/$binary"
  echo "$name: installed $BIN/$binary"
}

want="${1:-all}"

if [ "$want" = all ] || [ "$want" = elastic-package ]; then
  base="https://github.com/elastic/elastic-package/releases/download/v${ELASTIC_PACKAGE_VERSION}"
  tarball="elastic-package_${ELASTIC_PACKAGE_VERSION}_${os}_${arch}.tar.gz"
  sum="$(curl -fsSL "$base/elastic-package_${ELASTIC_PACKAGE_VERSION}_checksums.txt" | awk -v f="$tarball" '$2==f{print $1}')"
  [ -n "$sum" ] || { echo "elastic-package: no checksum listed for $tarball" >&2; exit 1; }
  fetch elastic-package elastic-package "$base/$tarball" "$sum"
fi

if [ "$want" = all ] || [ "$want" = otelcol-contrib ]; then
  base="https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v${OTELCOL_VERSION}"
  tarball="otelcol-contrib_${OTELCOL_VERSION}_${os}_${arch}.tar.gz"
  sum="$(curl -fsSL "$base/$tarball.sha256" | awk '{print $1}')"
  [ -n "$sum" ] || { echo "otelcol-contrib: no checksum for $tarball" >&2; exit 1; }
  fetch otelcol-contrib otelcol-contrib "$base/$tarball" "$sum"
fi

echo
"$BIN/elastic-package" version 2>/dev/null | head -1 || true
"$BIN/otelcol-contrib" --version 2>/dev/null | head -1 || true
