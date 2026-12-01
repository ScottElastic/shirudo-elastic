#!/usr/bin/env bash
# Build (and sign) the kernel-obs-lineage package inside the Lima operator VM.
#   build_lineage.sh [--keys <dir-inside-checkout>]     default: the test VM's operator keys, else a throwaway key
# The VM mounts only shirudo-src/, so the package is synced to shirudo-src/build/lineage/ first (gitignored there).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/shirudo-src"
DEST="$SRC/build/lineage"
mkdir -p "$DEST"
rsync -a --delete --exclude '*.bee' --exclude 'build/' --exclude 'vendor' --exclude 'bpf' "$ROOT/upatches/kernel-obs-lineage/" "$DEST/kernel-obs-lineage/"
ln -sfn ../../../vendor "$DEST/kernel-obs-lineage/vendor"
ln -sfn ../../../bpf "$DEST/kernel-obs-lineage/bpf"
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
  rm -f kernel-obs-lineage-*.bee
  shirudo bpm build kernel-obs-lineage --version 0.1.0 --keys-dir \"\$KEYS\" 2>&1 | tail -40
  ls -la kernel-obs-lineage-*.bee
"
