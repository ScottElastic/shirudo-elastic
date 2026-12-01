#!/usr/bin/env bash
# Replace kernel-obs-lineage on the target with the freshly built package: unload what is loaded (a signed unload directive for
# that exact payload, built on the operator side), then load the new upatch and print the verdict (verifier log tail on failure).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PKGN="${1:?package}"; shift
B="$ROOT/shirudo-src/build/pkg-$PKGN"
KEYS="${SHI_KEYS:-/tmp/shirudo-test-vm-private-$(id -u)/operator-keys/keys}"     # the operator keys that `make vm` created; override with SHI_KEYS
rm -rf "$B/out" && mkdir "$B/out"
tar xf "$B"/$PKGN-0.1.0.bee -C "$B/out" --strip-components=2 $PKGN-0.1.0/upatches
SHA=$("$ROOT/scripts/target.sh" "PKGN=$PKGN; "'shirudo-runtime upatch list --json 2>/dev/null' | grep -o '"name":"'$PKGN'"[^}]*"payload_sha256":"[0-9a-f]*"' | grep -o '[0-9a-f]\{64\}' | head -1 || true)
if [ -n "${SHA:-}" ]; then
  echo "unloading payload ${SHA:0:12}…"
  limactl shell shirudo-dev -- bash -lc "cd '$ROOT/shirudo-src' && export PATH='$ROOT/shirudo-src':'$ROOT/shirudo-src/tools/shirudo-build':\$PATH && shirudo build --unload $PKGN --payload-sha256 $SHA --keys-dir $KEYS -o build/pkg-$PKGN/out/prev.unload.upatch 2>&1 | tail -3" 
  "$ROOT/scripts/target.sh" "PKGN=$PKGN; "'shirudo-runtime upatch unload /workspace/shirudo/build/pkg-$PKGN/out/prev.unload.upatch 2>&1 | tail -2'
fi
"$ROOT/scripts/target.sh" "PKGN=$PKGN; "'
  shirudo-runtime upatch load --report=- /workspace/shirudo/build/pkg-$PKGN/out/$PKGN.upatch 2>/tmp/load.err >/tmp/report.json; rc=$?
  echo "exit=$rc"
  for k in phase category errno_name loader_return; do grep -o "\"$k\": *[^,}]*" /tmp/report.json | head -1; done
  if [ "$rc" != "0" ]; then echo ---VERIFIER-LOG-TAIL---; grep -o "\"verifier_log\": *\".*" /tmp/report.json | tail -c 2200 | sed "s/\\\\n/\n/g"; fi
' | tail -${1:-30} | cut -c1-230
