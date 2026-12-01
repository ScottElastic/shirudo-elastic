#!/usr/bin/env bash
# Build (and sign) a package from upatches/<name>/ inside the Lima operator VM.
#   build_pkg.sh <name> [--keys <dir-inside-VM>]            e.g. kernel-obs-lineage, app-sandbox-audit     default: the test VM's operator keys, else a throwaway key
# The VM mounts only shirudo-src/, so the package is synced to shirudo-src/build/lineage/ first (gitignored there).
set -euo pipefail
PKGN="${1:?package name, e.g. kernel-obs-lineage}"; shift
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/shirudo-src"
DEST="$SRC/build/pkg-$PKGN"
mkdir -p "$DEST"
rsync -a --delete --exclude '*.bee' --exclude 'build/' --exclude 'vendor' --exclude 'bpf' "$ROOT/upatches/$PKGN/" "$DEST/$PKGN/"
ln -sfn ../../../vendor "$DEST/$PKGN/vendor"
ln -sfn ../../../bpf "$DEST/$PKGN/bpf"
KEYS_ARG="${2:-}"
limactl shell shirudo-dev -- bash -lc "
  set -euo pipefail
  cd '$DEST'
  export PATH='$SRC':'$SRC/tools/shirudo-build':\$PATH
  KEYS='$KEYS_ARG'
  if [ -z \"\$KEYS\" ]; then
    KEYS=\$(find '$SRC/build/test-vm' -maxdepth 6 -type d -path '*operator-keys/keys' 2>/dev/null | head -1)
  fi
  if [ -z \"\$KEYS\" ]; then
    KEYS='$DEST/tmpkeys'; [ -f \$KEYS/signing_key.pem ] || shirudo genkey --keys-dir \$KEYS >/dev/null
    echo 'NOTE: using a throwaway key (the test VM has no operator keys yet): compile check only'
  fi
  echo \"keys: \$KEYS\"
  rm -f $PKGN-*.bee
  shirudo bpm build $PKGN --version 0.1.0 --keys-dir \"\$KEYS\" 2>&1 | tail -40
  ls -la $PKGN-*.bee
"
