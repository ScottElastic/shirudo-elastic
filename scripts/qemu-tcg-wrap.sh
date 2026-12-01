#!/bin/bash
# QEMU wrapper for the Lima operator VM on Apple Silicon: nested KVM boots a guest kernel but its userspace spins
# (libguestfs-test-tool hangs at "Starting /init script", verified 2026-11-25, Lima 2.3 / vz / M4 Pro). Software emulation
# works (self-test passes in 12 s). Rewrites the KVM-only arguments of shirudo's test VM scripts and of libguestfs.
# Use:  TEST_VM_QEMU=<this file> make -C testing vm VM_NAME=shi
args=()
skip=0
for a in "$@"; do
  if [ "$skip" = 1 ]; then skip=0; continue; fi
  case "$a" in
    -enable-kvm) args+=(-accel tcg,thread=multi) ;;
    -cpu) args+=(-cpu); skip=0; next_cpu=1; continue ;;
    host) if [ "${next_cpu:-0}" = 1 ]; then args+=(max); next_cpu=0; else args+=("$a"); fi ;;
    virt,gic-version=host,accel=kvm:tcg) args+=("virt,accel=tcg") ;;
    virt,gic-version=host) args+=("virt") ;;
    *) next_cpu=0; args+=("$a") ;;
  esac
done
exec /usr/bin/qemu-system-aarch64 "${args[@]}"
