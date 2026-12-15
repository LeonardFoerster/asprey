#!/usr/bin/env bash
# Fast check for the userspace crates: format, lint, unit tests, then the
# unit file. Does not build the daemon or the eBPF object. Does not need
# root. Does not require /usr/bin/asprey to exist.
#   ./scripts/check.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

cargo fmt -p asprey-core -p asprey-common -- --check
cargo clippy -p asprey-core -p asprey-common -- -D warnings
cargo test -p asprey-core

unit="$root/packaging/asprey.service"
grep -qx 'ExecStart=/usr/bin/asprey' "$unit"

# verify exits 1 when ExecStart's path is missing. The copy uses /bin/true
# so a tree that has not been installed still parses. The grep above is
# what locks the real path, including an empty ExecStart.
unit_tmp=$(mktemp --suffix=.service)
trap 'rm -f "$unit_tmp"' EXIT
sed 's|^ExecStart=.*|ExecStart=/bin/true|' "$unit" > "$unit_tmp"
systemd-analyze verify "$unit_tmp"

echo "check ok"
