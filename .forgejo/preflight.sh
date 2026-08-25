#!/usr/bin/env bash
#
# Verify the runner host provides everything hookworm needs to build and test.
# Shared by every job in ci.yml. Kept as a script rather than an inline `run:`
# block so the three jobs cannot drift apart.
#
# cmake and a C compiler are not optional extras: zydis builds a vendored C
# library through its `cmake` build-dependency, so even `cargo check` needs them.
set -euo pipefail

missing=0
for bin in cargo rustc cmake cc; do
    if ! command -v "$bin" >/dev/null 2>&1; then
        echo "::error::required tool '$bin' is not on PATH on this runner"
        missing=1
    fi
done

if [ "$missing" -ne 0 ]; then
    echo "::error::install the missing tools on the runner host, or switch the workflow to container mode (see the header of ci.yml)"
    exit 1
fi

echo "cargo:  $(cargo --version)"
echo "rustc:  $(rustc --version)"
echo "cmake:  $(cmake --version | head -1)"
echo "cc:     $(cc --version | head -1)"
