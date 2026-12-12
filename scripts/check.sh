#!/usr/bin/env bash
# Fast check for the userspace crates: format, lint, unit tests.
# Does not build the daemon or the eBPF object. Does not need root.
#   ./scripts/check.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

cargo fmt -p asprey-core -p asprey-common -- --check
cargo clippy -p asprey-core -p asprey-common -- -D warnings
cargo test -p asprey-core

echo "check ok"
