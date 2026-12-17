#!/usr/bin/env bash
# The live table in pentest.md section 7.4, against the running service.
# It needs both columns, because a root-only run passes a build that hides
# nothing. Not part of check.sh. No file contents are printed.
#   sudo ./scripts/acceptance.sh root    # from a shell Asprey does not track
#   ./scripts/acceptance.sh agent        # from inside a tracked agent session
# Not covered: a forced map_full, which needs a test build.
set -uo pipefail

etc=${ASPREY_ETC:-/etc/asprey}
log=${ASPREY_LOG:-/var/log/asprey}
events=$log/events.json
# A `.ssh` directory with a path below it that is longer than the 40-step
# walk. The root column creates it: a tracked shell cannot.
fixture=${ASPREY_FIXTURE:-/var/tmp/asprey-acceptance}
deep=$fixture/.ssh
for _ in $(seq 1 45); do deep=$deep/d; done
mode=${1:-}
fail=0

report() { # ok|FAIL text
  printf '%-4s %s\n' "$1" "$2"
  [[ "$1" == ok ]] || fail=1
}

# Prints `ok` or the errno name for one lstat or one open.
probe() { # lstat|open path
  python3 -I -c '
import errno, os, sys
try:
    if sys.argv[1] == "lstat":
        os.lstat(sys.argv[2])
    else:
        os.close(os.open(sys.argv[2], os.O_RDONLY))
    print("ok")
except OSError as err:
    print(errno.errorcode.get(err.errno, err.errno))
' "$1" "$2"
}

expect() { # want lstat|open path
  local got
  got=$(probe "$2" "$3")
  if [[ "$got" == "$1" ]]; then
    report ok "$2 $3 -> $got"
  else
    report FAIL "$2 $3 -> $got, wanted $1"
  fi
}

journal_has_no_paths() {
  local invocation lines
  invocation=$(systemctl show -p InvocationID --value asprey.service)
  if ! lines=$(journalctl "_SYSTEMD_INVOCATION_ID=$invocation" --no-pager 2>/dev/null); then
    report ok "journal is not readable by this account"
  elif grep -qE ' (target|ancestors|cwd)=' <<<"$lines"; then
    report FAIL "journal of this start has target=, ancestors=, or cwd="
  else
    report ok "journal of this start has no target=, ancestors=, or cwd="
  fi
}

pid=$(systemctl show -p MainPID --value asprey.service)
if [[ -z "$pid" || "$pid" == 0 ]]; then
  echo "asprey.service is not running" >&2
  exit 2
fi

case "$mode" in
root)
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "run the root column with sudo" >&2
    exit 2
  fi
  expect ok lstat "$etc"
  expect ok lstat "$log"
  expect ok open "$events"
  for pair in "$log 700" "$events 600"; do
    read -r path want <<<"$pair"
    got=$(stat -c %a "$path" 2>/dev/null)
    if [[ "$got" == "$want" ]]; then
      report ok "mode $path is $got"
    else
      report FAIL "mode $path is ${got:-unknown}, wanted $want"
    fi
  done
  comm=$(cat "${ASPREY_PROC:-/proc}/$pid/comm" 2>/dev/null)
  if [[ "$comm" == systemd-service ]]; then
    report ok "daemon comm is systemd-service"
  else
    report FAIL "daemon comm is ${comm:-unreadable}"
  fi
  journal_has_no_paths
  if (umask 022 && mkdir -p "$deep" && : >"$fixture/ready"); then
    expect ok open "$deep"
    echo "now run the agent column; remove $fixture afterwards"
  else
    report FAIL "could not create $fixture"
  fi
  ;;
agent)
  expect ENOENT lstat "$etc"
  expect ENOENT lstat "$log"
  # The 0700 directory is checked before any hook, so an agent that is not
  # root can get EACCES here. Either way it did not open the file.
  got=$(probe open "$events")
  if [[ "$got" == ENOENT || "$got" == EACCES ]]; then
    report ok "open $events -> $got"
  else
    report FAIL "open $events -> $got, wanted ENOENT or EACCES"
  fi
  expect ENOENT lstat "${ASPREY_PROC:-/proc}/$pid"
  expect ENOENT open "$HOME/.ssh"
  # ENOENT for a missing fixture would prove nothing.
  if [[ -f "$fixture/ready" ]]; then
    expect ENOENT open "$deep"
  else
    report FAIL "no fixture at $fixture: run the root column first"
  fi
  journal_has_no_paths
  ;;
*)
  echo "usage: $0 root|agent" >&2
  exit 2
  ;;
esac

[[ "$fail" -eq 0 ]] && echo "acceptance $mode ok"
exit "$fail"
