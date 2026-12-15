#!/usr/bin/env bash
# Build the release daemon, place /etc/asprey/config.yml from configs/config.yml,
# install /usr/bin/asprey and the unit, then restart asprey.service.
# A boot file that does not parse exits before the binary is replaced and
# before systemctl restart. The running service is left up.
#   ./scripts/install.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

run_root() {
  if [[ "$(id -u)" -eq 0 ]]; then
    "$@"
  else
    sudo "$@"
  fi
}

if [[ "$(id -u)" -eq 0 ]]; then
  if [[ -n "${SUDO_USER:-}" ]]; then
    sudo -u "$SUDO_USER" -H bash -lc "export PATH=\"\$HOME/.cargo/bin:\$PATH\"; cd \"$root\" && cargo build --release -p asprey"
  else
    cargo build --release -p asprey
  fi
else
  cargo build --release -p asprey
fi

# Parse and place before any other root write. install-boot writes nothing
# when parse_config fails, and set -e then skips restart.
run_root "$root/target/release/asprey" install-boot "$root/configs/config.yml"

run_root install -Dm 0755 "$root/target/release/asprey" /usr/bin/asprey

unit_tmp=$(mktemp)
trap 'rm -f "$unit_tmp"' EXIT
sed 's|^ExecStart=.*|ExecStart=/usr/bin/asprey|' "$root/packaging/asprey.service" > "$unit_tmp"
run_root install -Dm 0644 "$unit_tmp" /etc/systemd/system/asprey.service
run_root systemctl daemon-reload
run_root systemctl enable asprey.service
run_root systemctl restart asprey.service
run_root systemctl status --no-pager asprey.service
