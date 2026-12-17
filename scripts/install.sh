#!/usr/bin/env bash
# Build the release daemon, place /etc/asprey/config.yml from configs/config.yml,
# install /usr/bin/asprey and the unit, then restart asprey.service.
# A boot file that does not parse exits before the binary is replaced and
# before systemctl restart. The running service is left up.
#
# When the service is already running, the new build attaches first, as the
# transient unit asprey-bridge, and the service restarts only after it logs
# `attached`. A build the kernel rejects leaves the old service and the old
# boot file in place. Run this from a shell Asprey does not track: a tracked
# one cannot use sudo or read /etc/asprey.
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

bin="$root/target/release/asprey"
config=/etc/asprey/config.yml
saved="$config.prev"
bridge=asprey-bridge.service
unit_tmp=$(mktemp)
# Until the restart starts, a failure puts the old boot file back and stops
# the bridge. After it, the bridge is the fallback and stays up.
restarting=0
had_config=0

cleanup() {
  local status=$?
  rm -f "$unit_tmp"
  if [[ "$status" -ne 0 && "$restarting" -eq 0 ]]; then
    run_root systemctl stop "$bridge" 2>/dev/null || true
    if [[ "$had_config" -eq 1 ]]; then
      run_root mv -f "$saved" "$config"
    fi
    echo "install failed before the restart; the running service was not touched" >&2
  fi
}
trap cleanup EXIT

# `systemctl restart` of a Type=simple unit returns before the probes attach,
# so read this start's own journal for the line.
wait_attached() {
  local unit=$1 invocation
  for _ in $(seq 1 120); do
    invocation=$(run_root systemctl show -p InvocationID --value "$unit")
    if [[ -n "$invocation" ]] &&
      run_root journalctl "_SYSTEMD_INVOCATION_ID=$invocation" --no-pager |
      grep -q 'attached; watching'; then
      return 0
    fi
    run_root systemctl is-active --quiet "$unit" || break
    sleep 0.5
  done
  echo "$unit did not attach; see: journalctl -u $unit" >&2
  return 1
}

if run_root test -f "$config"; then
  run_root cp -p "$config" "$saved"
  had_config=1
fi

# Parse and place before any other root write. install-boot writes nothing
# when parse_config fails, and set -e then skips restart.
run_root "$bin" install-boot "$root/configs/config.yml"

bridged=0
if run_root systemctl is-active --quiet asprey.service; then
  run_root systemctl reset-failed "$bridge" 2>/dev/null || true
  run_root systemd-run --unit="$bridge" --property=User=root \
    --property=LogsDirectory=asprey "$bin"
  wait_attached "$bridge"
  bridged=1
fi

run_root install -Dm 0755 "$bin" /usr/bin/asprey
sed 's|^ExecStart=.*|ExecStart=/usr/bin/asprey|' "$root/packaging/asprey.service" > "$unit_tmp"
run_root install -Dm 0644 "$unit_tmp" /etc/systemd/system/asprey.service
run_root systemctl daemon-reload
run_root systemctl enable asprey.service
restarting=1
run_root systemctl restart asprey.service
if ! wait_attached asprey.service; then
  if [[ "$bridged" -eq 1 ]]; then
    echo "$bridge is still enforcing. Stop it with systemctl once the service is fixed." >&2
  fi
  exit 1
fi
if [[ "$bridged" -eq 1 ]]; then
  run_root systemctl stop "$bridge"
fi
if [[ "$had_config" -eq 1 ]]; then
  run_root rm -f "$saved"
fi
run_root systemctl status --no-pager asprey.service
