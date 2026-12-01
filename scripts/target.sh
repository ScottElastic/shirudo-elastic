#!/usr/bin/env bash
# Run a shell snippet on the Shirudo test target (VM `shi` inside the Lima operator VM).
#   target.sh 'shirudo-runtime status'          (the snippet is written to the shared checkout and run there: no quoting limits)
# Do NOT set TEST_VM_QEMU here: the running QEMU was exec'd by the wrapper and its command line no longer names it.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
printf '%s\n' "$1" > "$ROOT/shirudo-src/build/target-cmd.sh"
limactl shell shirudo-dev -- bash -lc "cd '$ROOT/shirudo-src' && timeout 600 make -s -C testing vm-ssh VM_NAME=${SHI_VM:-shi3} VM_SSH_COMMAND='bash /workspace/shirudo/build/target-cmd.sh'" 2>&1
