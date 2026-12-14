#!/usr/bin/env bash
# Build the release daemon, overwrite /usr/bin/asprey, and restart asprey.service.
#   ./scripts/install.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

if [[ "$(id -u)" -eq 0 ]]; then
  if [[ -n "${SUDO_USER:-}" ]]; then
    sudo -u "$SUDO_USER" -H bash -lc "export PATH=\"\$HOME/.cargo/bin:\$PATH\"; cd \"$root\" && cargo build --release -p asprey"
  else
    cargo build --release -p asprey
  fi
  install -Dm 0755 "$root/target/release/asprey" /usr/bin/asprey
  systemctl restart asprey.service
  systemctl status --no-pager asprey.service
else
  cargo build --release -p asprey
  sudo install -Dm 0755 "$root/target/release/asprey" /usr/bin/asprey
  sudo systemctl restart asprey.service
  sudo systemctl status --no-pager asprey.service
fi
