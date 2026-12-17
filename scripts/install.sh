#!/usr/bin/env bash
# Build the release daemon, install /usr/bin/asprey and the unit, then restart
# asprey.service. A first install places /etc/asprey/config.yml from
# configs/config.yml. An existing boot file is kept, unless --replace-config
# is given; then the old file stays next to it.
# A boot file that does not parse exits before the binary is replaced and
# before systemctl restart. The running service is left up.
#
# When the service is already running, the new build attaches first, as the
# transient unit asprey-bridge, and the service restarts only after it logs
# `attached`. A build the kernel rejects leaves the old service and the old
# boot file in place. Run this from a shell Asprey does not track: a tracked
# one cannot use sudo or read /etc/asprey.
#   ./scripts/install.sh [--replace-config]
set -euo pipefail

replace_config=0
for arg in "$@"; do
  case "$arg" in
    --replace-config) replace_config=1 ;;
    *)
      echo "usage: $0 [--replace-config]" >&2
      exit 2
      ;;
  esac
done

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
# One name per run, so a bridge left by a failed run is not taken for this one.
bridge="asprey-bridge-$$.service"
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

# The unit is Type=notify, so `systemctl restart` returns once the daemon sends
# READY=1. A bridge is Type=simple and returns at once. Read this start's own
# journal for the `attached` line in both cases.
wait_attached() {
  local unit=$1 invocation journal
  for _ in $(seq 1 120); do
    invocation=$(run_root systemctl show -p InvocationID --value "$unit")
    if [[ -n "$invocation" ]]; then
      # Not piped into grep -q: that closes the pipe early, journalctl dies of
      # SIGPIPE, and pipefail makes the match count as a failure.
      journal=$(run_root journalctl "_SYSTEMD_INVOCATION_ID=$invocation" --no-pager)
      if [[ "$journal" == *'attached; watching'* ]]; then
        attached_journal=$journal
        return 0
      fi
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
# when parse_config fails, and set -e then skips restart. A kept file goes
# through it too, so the new build has read it before the service restarts.
boot_source="$root/configs/config.yml"
if [[ "$had_config" -eq 1 && "$replace_config" -eq 0 ]]; then
  boot_source="$saved"
fi
run_root "$bin" install-boot "$boot_source"

# A bridge left by an earlier run is enforcing too, service or no service.
leftover=$(run_root systemctl list-units --state=active --no-legend 'asprey-bridge*.service')
bridged=0
if [[ -n "$leftover" ]] || run_root systemctl is-active --quiet asprey.service; then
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
# The daemon names each path class the boot file leaves unblocked.
grep 'no longer blocked' <<<"$attached_journal" >&2 || true
# The service has attached. Every bridge, this run's or an older one, goes.
if [[ "$bridged" -eq 1 ]]; then
  run_root systemctl stop 'asprey-bridge*.service'
fi
if [[ "$had_config" -eq 1 ]]; then
  if [[ "$replace_config" -eq 1 ]]; then
    kept="$config.bak-$(date +%Y%m%d-%H%M%S)"
    run_root mv -f "$saved" "$kept"
    echo "replaced $config; the old file is $kept"
  else
    run_root rm -f "$saved"
    if ! run_root cmp -s "$config" "$root/configs/config.yml"; then
      echo "kept $config, which differs from configs/config.yml; --replace-config installs that file"
    fi
  fi
fi
run_root systemctl status --no-pager asprey.service
