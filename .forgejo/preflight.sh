#!/usr/bin/env bash
#
# Verify the job environment provides everything hookworm needs to build and
# test, and record the exact versions in the log. Shared by every job in ci.yml
# and kept as a script rather than an inline `run:` block so the three jobs
# cannot drift apart.
#
# In container mode this runs after the apt install step and confirms it worked;
# in host mode it is the only thing standing between a missing tool and a
# confusing cargo error forty lines later.
#
# cmake and a C compiler are not optional extras: zydis builds a vendored C
# library through its `cmake` build-dependency, so even `cargo check` needs them.
set -euo pipefail

missing=0
for bin in cargo rustc cmake cc; do
    if ! command -v "$bin" >/dev/null 2>&1; then
        echo "::error::required tool '$bin' is not on PATH in this job environment"
        missing=1
    fi
done

if [ "$missing" -ne 0 ]; then
    echo "::error::in container mode, add the tool to the 'Install build prerequisites' step; in host mode, install it on the runner host (see the header of ci.yml)"
    exit 1
fi

echo "cargo:  $(cargo --version)"
echo "rustc:  $(rustc --version)"
echo "cmake:  $(cmake --version | head -1)"
echo "cc:     $(cc --version | head -1)"
