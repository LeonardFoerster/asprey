#!/usr/bin/env bash
# Functional check plus a rough open() overhead sample.
# Build first, then: sudo ./scripts/smoke.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
bin="$root/target/release/asprey"
if [[ ! -x "$bin" ]]; then
  echo "build first: cargo build --release -p asprey" >&2
  exit 1
fi
if [[ "$(id -u)" -ne 0 ]]; then
  echo "run as root: sudo $root/scripts/smoke.sh" >&2
  exit 1
fi

work=$(mktemp -d /tmp/asprey-smoke.XXXXXX)
pids=()
ok=0
track() { pids+=("$1"); }
stop() {
  local pid
  for pid in "${pids[@]+"${pids[@]}"}"; do
    kill "$pid" 2>/dev/null || true
  done
  for pid in "${pids[@]+"${pids[@]}"}"; do
    wait "$pid" 2>/dev/null || true
  done
  pids=()
}
cleanup() {
  stop
  if [[ "$ok" -eq 1 ]]; then
    rm -rf "$work"
  else
    echo "smoke failed; logs left in $work" >&2
  fi
}
trap cleanup EXIT

wait_file() {
  local path=$1
  local i
  for i in $(seq 1 200); do
    [[ -f "$path" ]] && return 0
    sleep 0.02
  done
  return 1
}

wait_log() {
  local path=$1
  local needle=$2
  local i
  for i in $(seq 1 200); do
    if [[ -f "$path" ]] && grep -q "$needle" "$path"; then
      return 0
    fi
    sleep 0.02
  done
  return 1
}

echo "== functional =="
mkdir -p "$work/tree/.ssh"
echo sample > "$work/tree/.ssh/config"

python3 - "$work" << 'PY' &
import os, socket, subprocess, sys, time
work = sys.argv[1]
open(os.path.join(work, "ready"), "w").write(str(os.getpid()))
while not os.path.exists(os.path.join(work, "go")):
    time.sleep(0.02)
subprocess.check_call(["/bin/echo", "exec-ok"], stdout=subprocess.DEVNULL)
fd = os.open(os.path.join(work, "tree/.ssh/config"), os.O_RDONLY)
os.close(fd)
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    sock.connect(("127.0.0.1", 9))
except OSError:
    pass
else:
    sock.close()
open(os.path.join(work, "done"), "w").close()
time.sleep(30)
PY
track $!

if ! wait_file "$work/ready"; then
  echo "agent did not start" >&2
  exit 1
fi
agent=$(cat "$work/ready")

"$bin" --pid "$agent" --log-file "$work/events.json" --discover-ms 200 --stats-ms 1000 \
  >"$work/daemon.out" 2>"$work/daemon.err" &
track $!
if ! wait_log "$work/daemon.err" "attached"; then
  echo "daemon did not attach" >&2
  cat "$work/daemon.err" >&2 || true
  exit 1
fi

if ! grep -q "prevention=off reason=selector" "$work/daemon.err"; then
  echo "selector run did not say prevention=off" >&2
  exit 1
fi

touch "$work/go"
if ! wait_file "$work/done"; then
  echo "agent did not finish" >&2
  exit 1
fi
sleep 0.3

python3 - "$work/events.json" << 'PY'
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
execs = [row for row in rows if row["kind"] == "exec" and row["target"].endswith("/echo")]
opens = [row for row in rows if row["kind"] == "open" and "/.ssh/config" in row["target"]]
connects = [row for row in rows if row["kind"] == "connect" and row["target"] == "127.0.0.1:9"]
missing = []
if not execs:
    missing.append("exec of echo")
if not opens or "sensitive_path" not in opens[0].get("alerts", []):
    missing.append("sensitive open of .ssh/config")
if not connects:
    missing.append("connect to 127.0.0.1:9")
if missing:
    sys.stderr.write("missing: " + ", ".join(missing) + "\n")
    for row in rows:
        print(json.dumps(row, sort_keys=True))
    sys.exit(1)
print(f"events={len(rows)}")
print(f"exec target={execs[0]['target']} ancestors={execs[0]['ancestors']}")
print(f"open target={opens[0]['target']} alerts={opens[0]['alerts']}")
print(f"connect target={connects[0]['target']} pid={connects[0]['pid']}")
PY

daemon_pid=${pids[1]}
rss=$(ps -o rss= -p "$daemon_pid" | tr -d ' ')
echo "daemon_rss_kb=${rss:-unknown}"
echo "--- stderr ---"
cat "$work/daemon.err"
stop

echo "== overhead (100000 open/close, 3 rounds) =="

run_rounds() {
  local phase=$1
  local track_it=$2
  local dir="$work/$phase"
  mkdir -p "$dir"
  python3 - "$dir" << 'PY' &
import os, sys, time
work = sys.argv[1]
open(os.path.join(work, "pid"), "w").write(str(os.getpid()))
for i in range(3):
    go = os.path.join(work, f"go{i}")
    while not os.path.exists(go):
        time.sleep(0.01)
    path = "/etc/hostname"
    started = time.perf_counter()
    for _ in range(100_000):
        fd = os.open(path, os.O_RDONLY)
        os.close(fd)
    open(os.path.join(work, f"time{i}"), "w").write(f"{time.perf_counter() - started:.4f}\n")
time.sleep(2)
PY
  track $!
  if ! wait_file "$dir/pid"; then
    echo "$phase worker did not start" >&2
    exit 1
  fi
  local worker
  worker=$(cat "$dir/pid")
  local daemon=""
  if [[ "$track_it" == "hit" ]]; then
    "$bin" --pid "$worker" --alerts-only --discover-ms 200 --stats-ms 0 \
      >/dev/null 2>"$dir/daemon.err" &
    daemon=$!
    track "$daemon"
    if ! wait_log "$dir/daemon.err" "attached"; then
      echo "hit daemon did not attach" >&2
      cat "$dir/daemon.err" >&2 || true
      exit 1
    fi
  elif [[ "$track_it" == "miss" ]]; then
    python3 -c 'import time; time.sleep(120)' &
    local sleeper=$!
    track "$sleeper"
    "$bin" --pid "$sleeper" --alerts-only --discover-ms 1000 --stats-ms 0 \
      >/dev/null 2>"$dir/daemon.err" &
    daemon=$!
    track "$daemon"
    if ! wait_log "$dir/daemon.err" "attached"; then
      echo "miss daemon did not attach" >&2
      cat "$dir/daemon.err" >&2 || true
      exit 1
    fi
  fi
  local i
  for i in 0 1 2; do
    touch "$dir/go$i"
    if ! wait_file "$dir/time$i"; then
      echo "$phase round $i produced no timing" >&2
      exit 1
    fi
    echo "${phase}_s_$i=$(cat "$dir/time$i")"
  done
  python3 - "$phase" "$dir/time0" "$dir/time1" "$dir/time2" << 'PY'
import sys
phase = sys.argv[1]
vals = sorted(float(open(path).read()) for path in sys.argv[2:])
print(f"{phase}_median_s={vals[1]:.4f}")
PY
  stop
}

run_rounds baseline off
run_rounds miss miss
run_rounds hit hit

python3 - "$work" << 'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
def median(phase):
    vals = sorted(float((root / phase / f"time{i}").read_text()) for i in range(3))
    return vals[1]
base, miss, hit = median("baseline"), median("miss"), median("hit")
def pct(sample):
    return 0.0 if base <= 0 else (sample - base) / base * 100.0
print(f"summary baseline_s={base:.4f} miss_s={miss:.4f} hit_s={hit:.4f}")
print(f"summary miss_overhead_pct={pct(miss):.1f} hit_overhead_pct={pct(hit):.1f}")
PY

ok=1
echo "smoke ok"
