#!/usr/bin/env bash
# Install /etc/systemd/system/asprey.service pointing to /usr/bin/asprey,
# then reload systemd and enable + start asprey.service.
# This script does not copy configs/config.yml. The path that installs the
# binary, the unit, and the boot file is ./scripts/install.sh.
#   ./scripts/systemd_service.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
unit_src="$root/packaging/asprey.service"
unit_dst="/etc/systemd/system/asprey.service"

if [[ ! -f "$unit_src" ]]; then
  echo "missing unit template: $unit_src" >&2
  exit 1
fi

run_root() {
  if [[ "$(id -u)" -eq 0 ]]; then
    "$@"
  else
    sudo "$@"
  fi
}

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
sed 's|^ExecStart=.*|ExecStart=/usr/bin/asprey|' "$unit_src" > "$tmp"

run_root install -Dm 0644 "$tmp" "$unit_dst"
run_root systemctl daemon-reload
run_root systemctl enable --now asprey.service
run_root systemctl status --no-pager asprey.service
