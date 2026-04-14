#!/bin/bash -e
clang ./test/test_loader.c -lhookworm -L./target/debug -ldl -fPIC -rdynamic

RUST_BACKTRACE=1 LD_LIBRARY_PATH="./target/debug" ./a.out
