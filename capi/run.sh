#!/usr/bin/env bash
#
# Build the hookworm_capi cdylib and the C harness, link them, and run it.
# Linux/macOS. Set CC to override the compiler (default: cc).
set -euo pipefail
cd "$(dirname "$0")"

CC="${CC:-cc}"
# capi is a workspace member, so cargo builds into the workspace root's target/.
LIB="../target/debug"

echo "==> building cdylib"
cargo build

echo "==> compiling C harness with $CC"
# The C driver passes raw function pointers, so no -rdynamic/-ldl is needed;
# the cdylib carries its own libc/libdl dependencies.
"$CC" harness.c -L"$LIB" -lhookworm_capi -o "$LIB/harness"

echo "==> running"
# Let the loader find libhookworm_capi at runtime.
if [[ "$(uname)" == "Darwin" ]]; then
    DYLD_LIBRARY_PATH="$LIB" "$LIB/harness"
else
    LD_LIBRARY_PATH="$LIB" "$LIB/harness"
fi
