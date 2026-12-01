#!/usr/bin/env bash
# Show exactly how the forks under upatches/ differ from Shirudo's own upatches, at the commit recorded in NOTICE.
#   ./diff_upstream.sh            a file-level summary of the two forks, and a check that the two CVE blockers are verbatim upstream
#   ./diff_upstream.sh -u         the full diffs
# Needs shirudo-src/ checked out at that commit (docs/development.md).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; ROOT="$HERE/.."
UP="$ROOT/shirudo-src/upatches"; MINE="$ROOT/upatches"
[ -d "$UP" ] || { echo "shirudo-src/ is missing: see docs/development.md" >&2; exit 1; }
want="$(grep -oE "[0-9a-f]{40}" "$ROOT/NOTICE" | head -1)"
have="$(git -C "$ROOT/shirudo-src" rev-parse HEAD 2>/dev/null || true)"
[ -z "$want" ] || [ "$want" = "$have" ] || echo "warning: shirudo-src is at ${have:-unknown}, the forks are based on $want" >&2
mode="-rq"; [ "${1:-}" = "-u" ] && mode="-ru"
echo "== kernel-obs -> kernel-obs-lineage";  diff $mode "$UP/kernel-obs"   "$MINE/kernel-obs-lineage"  || true
echo "== app-sandbox -> app-sandbox-audit";  diff $mode "$UP/app-sandbox"  "$MINE/app-sandbox-audit"   || true
src="$UP/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/mitigation"
for n in cve-2026-31431-af-alg-block cve-2026-31431-alg-splice-block; do
  cmp -s "$src/$n.bpf.c" "$MINE/$n/$n.bpf.c" && echo "== $n: identical to upstream" || echo "== $n: DIFFERS from upstream"
done
