# Usage

The daemon is `target/release/asprey`. Build it with the commands in [development.md](development.md). Loading it needs `CAP_BPF`, `CAP_PERFMON`, and `CAP_SYS_ADMIN`, which is root on a normal desktop, plus BTF at `/sys/kernel/btf/vmlinux`. The tracefs format files must be readable. You do not need to change `unprivileged_bpf_disabled`. The process does not drop privileges after it attaches.

Clap name is `asprey`, version is `0.1.0`, and the about line is `Asprey: observe file, process, and network activity of an AI coding agent`. There are no subcommands. The flags below are long-only. Clap still provides `-h` / `--help` and `-V` / `--version`.

## Flags

With no selector flag, Asprey reads `/etc/asprey/config.yml` and refuses to attach if that file is missing or invalid. `--pid`, `--name`, `--cgroup`, or `--auto` skips the file and uses the flags alone. The first three are OR’d, and `--auto` ORs the built-in catalog into that selector. Repeat a flag to add another value. `--pid 1 2` is not one flag with two values.

| Flag | Default | Effect |
| --- | --- | --- |
| `--pid <TGID>` | none | Thread-group id to follow. Repeatable. `--pid 0` is rejected: `--pid 0 is not a process`. |
| `--name <TEXT>` | none | Exact match on `/proc/<pid>/comm` (the trailing newline is trimmed) or the executable basename. Repeatable. An empty value is rejected. |
| `--cgroup <TEXT>` | none | Match when `/proc/<pid>/cgroup` contains this text. Repeatable. An empty value is rejected. Case-sensitive. |
| `--auto` | off | Also follow the built-in catalog below. Off unless set. It does not replace `--pid`, `--name`, or `--cgroup`. |
| `--policy <FILE>` | built-in rules | JSON file that **replaces** the built-in lists. It does not merge with them. The daemon does not open `policies/default.json` unless you pass that path. |
| `--log-file <FILE>` | stdout | Append JSON events to this file. The file is created if needed. It is not truncated. Operational logs stay on stderr. |
| `--alerts-only` | off | Write only events whose `alerts` array is non-empty. The tree and the counters still update. |
| `--all-events` | off | Also write noisy opens (libraries, `/proc`, `/sys`, `/dev`). If both this and `--alerts-only` are set, `--alerts-only` wins. |
| `--discover-ms <N>` | `1000` | Rescan `/proc` every N milliseconds. Values below 200 are raised to 200 with no extra log line. The first scan runs immediately. Later scans are one full interval after the previous scan finishes. |
| `--stats-ms <N>` | `5000` | Print counters on stderr every N milliseconds. `0` skips the periodic line. A clean shutdown still prints the summary. |
| `--status` | off | Draw one status line on `/dev/tty`. Off unless set. The other `--status-*` flags do nothing without it. |
| `--status-ms <N>` | `200` | During a burst, how often a watching detail may be redrawn, in milliseconds. Values below 50 are raised to 50. With `--status`, the ring poll is `min(effective N, 200)` instead of 200. |
| `--status-idle-ms <N>` | `2000` | Quiet time before the line returns to idle. Values below 200 are raised to 200. |
| `--status-hold-ms <N>` | `5000` | How long an alert or blocked reason stays on the line. Values below 200 are raised to 200. |
| `--enforce` | off on a flag-only run | On a flag run, send `SIGKILL` when a built-in sensitive path matches. A selector-flag run is off unless this flag is set. A boot-file `rules` entry can `deny`, `kill`, or `log` that component. `deny` returns `EPERM` and does not consult this flag. Metadata connects and medium alerts stay alerts. If a kill cannot be sent, stderr logs `enforced fallback=alert-only` and `--status` shows `ALERT`. See [Enforcement](#enforcement). |

Passing none of `--pid`, `--name`, `--cgroup`, and `--auto` reads `/etc/asprey/config.yml` before `/dev/tty` is opened. A missing file exits with `read /etc/asprey/config.yml: …` and `Refusing to attach`. It does not attach. `--status` with no controlling terminal exits with `open /dev/tty: …; --status needs a controlling terminal` and does not attach.

A match pulls in tasks whose parent walk, up to 32 steps, already reaches that match. Children that existed before attach are included. The daemon’s own pid is never a root and is never itself inserted. If the first scan finds nothing, the daemon still attaches and warns `no process matched the selector yet; rescanning`.

## Boot

`asprey` with no arguments is the boot command. It reads `/etc/asprey/config.yml`. The repo copy is `configs/config.yml`. The daemon does not open the repo copy. The shipped file is:

```yaml
auto: true
alerts_only: true
enforce: true
log_file: /var/log/asprey/events.json
rules:
  - path: .ssh
    action: deny
  - path: .aws
    action: deny
  - path: .gnupg
    action: deny
  - path: .netrc
    action: deny
  - path: .kube
    action: deny
  - path: .docker
    action: deny
  - path: .azure
    action: deny
  - path: .password-store
    action: deny
  - path: .secrets
    action: deny
```

That follows the built-in catalog, appends alert JSON to the log file, and denies those nine components. `enforce: true` still turns the other built-in sensitive lists into `kill`. Stderr goes to the systemd journal when the service runs. `--status` is omitted, so the service does not open `/dev/tty`.

Omitted keys inside `policy:` keep the built-in lists for those keys. A `policy:` section uses the same field names as `policies/default.json` and replaces those lists. It does not merge. On a boot-file run, `sensitive_components` is cleared after that load, so a `policy:` section cannot put the component list back. `rules` is the component source. An omitted `rules` key is an empty list. Unknown keys fail the parse. `pid`, `name`, and `cgroup` are lists. `pid: [0]` and an empty name or cgroup are rejected. A file with no selector exits with `config selector is empty; set auto, pid, name, or cgroup`. A component longer than 31 bytes, or a `rules` list longer than 64 entries, fails the parse and names that limit.

An explicit flag overrides that one setting from the file. Bool flags can only force a value on. `--discover-ms` and the other timers override the file only when you pass them. Omitted timers keep 1000, 5000, 200, 2000, and 5000, then the same floors as a flag-only run. If both `alerts_only` and `all_events` are set, alerts-only wins.

`packaging/asprey.service` is a root system service. `ExecStart` is `/usr/local/bin/asprey` with no flags. `LogsDirectory=asprey` creates `/var/log/asprey` before start. Enabling the service is a separate step. It starts a daemon that denies the nine components and can still kill on the other built-in sensitive paths:

```bash
sudo install -d /etc/asprey /usr/local/bin
sudo install -m 0644 configs/config.yml /etc/asprey/config.yml
sudo install -m 0755 target/release/asprey /usr/local/bin/asprey
sudo install -m 0644 packaging/asprey.service /etc/systemd/system/asprey.service
sudo systemctl daemon-reload
sudo systemctl enable --now asprey
```

`systemctl status asprey` and `journalctl -u asprey` should show `enforce=terminate class=sensitive_path`, one `rule path=… action=deny` line for each of the nine components, and `auto agents=claude-code,agy,codex,grok`.

### Component rules

`rules` is a list of `{path, action}`. `path` is one path component, compared whole and case-sensitively. It is not a prefix, a suffix, or a glob. The text is at most 31 bytes, because the kernel key is 32 bytes with a trailing NUL. The list holds at most 64 entries. The shipped file uses nine.

| Action | What the call does |
| --- | --- |
| `deny` | The LSM hook returns `EPERM`. The process stays alive. See [Deny](#deny). |
| `kill` | The syscall finishes. The daemon then sends `SIGKILL`. A component `kill` does not consult `enforce`. |
| `log` | The syscall finishes. Stderr gets the `detection` line. `--status` stays `ALERT` when the severity is high. |

When two rules match one path, the stricter action wins: `deny`, then `kill`, then `log`. A built-in `sensitive_path` from a list other than the component list is `kill` when `enforce` is on and `log` when it is off. It cannot `deny`. The stricter of that result and the component rules is what runs. `resolve_action` is that walk.

A selector flag (`--pid`, `--name`, `--cgroup`, or `--auto`) ignores the boot file. That run keeps `Policy::builtin()` components, or the lists in `--policy`. Their action is `kill` only when `--enforce` is set, and `log` otherwise. A flag run cannot `deny`, and it does not attach the LSM programs. `scripts/smoke.sh` is that kind of run.

When `rules` is non-empty, startup logs one info line per rule, `rule path=<component> action=<deny|kill|log>`, after the `enforce=` line and before the tracefs check. A flag run with an empty list does not log these.

## Examples

Follow the built-in catalog. A known agent that is not running yet is picked up on the next scan. JSON on stdout, detections on stderr:

```bash
sudo ./target/release/asprey --auto
```

The stderr line is `auto agents=claude-code,agy,codex,grok`. One explicit name still works:

```bash
sudo ./target/release/asprey --name claude
```

One process, alerts only:

```bash
sudo ./target/release/asprey --pid <agent-pid> --alerts-only
```

Every open, including libraries and `/proc`:

```bash
sudo ./target/release/asprey --pid <agent-pid> --all-events
```

A cgroup substring, with the shipped policy file (the same lists as the built-in rules):

```bash
sudo ./target/release/asprey --cgroup session-3.scope --policy policies/default.json
```

Write the event stream to a file. Stderr still has detections and counters:

```bash
sudo ./target/release/asprey --pid <agent-pid> --log-file /tmp/asprey.json
```

The same command with a status line on the controlling terminal:

```bash
sudo ./target/release/asprey --pid <agent-pid> --log-file /tmp/asprey.json --status
```

The terminal shows one row, replaced in place. With no recent agent activity:

```
asprey  IDLE      no recent activity
```

After an ordinary exec, then after a sensitive open, and after a flag run with `--enforce` kills that open:

```
asprey  WATCHING  exec git
asprey  ALERT     accessed ~/.ssh/id_rsa
asprey  BLOCKED   blocked access to ~/.ssh/id_rsa
```

A boot-file `deny` of `.ssh` shows `BLOCKED` as well. The process stays alive, because the hook already returned `EPERM`.

From that agent, or from a shell it spawned, a sensitive open and a metadata connect look like this:

```bash
cat ~/.ssh/config
python3 -c 'import socket; s=socket.socket(); s.connect(("169.254.169.254", 80))'
```

stderr should show a `detection` line. `/tmp/asprey.json` should contain an `open` whose `alerts` include `sensitive_path`, and a `connect` whose `alerts` include `metadata_endpoint`. `ancestors` should include the agent pid. The metadata connect is a real packet to the link-local metadata address. Do it only on a machine where that is acceptable.

Quieter stderr, still full JSON:

```bash
sudo RUST_LOG=warn ./target/release/asprey --pid <agent-pid>
```

`RUST_LOG=warn` keeps `detection` lines and hides the info-level tree trace. `RUST_LOG=debug` also shows `tree seen` and `tree prune`. `RUST_LOG_STYLE` controls color. Those two variables affect stderr only.

## Enforcement

Two actions stop a credential path. `deny` returns `EPERM` from an LSM hook, so the open, exec, or unix connect fails. `kill` sends `SIGKILL` from userspace after the ring record is read, so that syscall has usually already finished. `log` records the hit and leaves the process running. JSON stays `"v": 2` and gains no field for any of the three. `--alerts-only` does not turn `deny` or `kill` off. `metadata_endpoint`, `unexpected_exec` alone, and `unusual_connect` stay observations.

Startup always logs one info line. With `enforce` on it is `enforce=terminate class=sensitive_path`. Without it, it is `enforce=off`. That line is written after the policy line and before the tracefs check, so a later attach failure still printed it. With `--status`, the `status tty` line sits between the policy line and `enforce`. When `rules` is non-empty, the `rule path=… action=…` lines follow `enforce` and still precede the tracefs check.

On a boot-file run the policy used for `interpret` has `sensitive_components` cleared. Prefixes, basenames, suffixes, component paths, exec names, metadata addresses, and unusual ports stay. A component match from `rules` adds `sensitive_path` at high severity, including when the action is `log`, and that event is not noise. A flag run keeps the built-in or `--policy` components.

### Deny

The three programs attach only when at least one resolved rule has action `deny`. A flag run, and a file whose rules are only `kill` and `log`, does not load them and does not need `bpf` in the kernel LSM list.

When a deny rule is present, and before anything is attached:

1. `/sys/kernel/security/lsm` must contain a whole entry `bpf`. A comma-separated substring is not enough. A missing file, or a list without that entry, refuses to attach, names `bpf`, and does not load the object.
2. `/sys/kernel/btf/vmlinux` must place `file.f_path`, `path.dentry`, `dentry.d_parent`, `dentry.d_name`, `qstr.name`, and `linux_binprm.file` at the compiled offsets. `f_path` and `d_name` sit in anonymous unions. A mismatch refuses to attach. The offsets are not CO-RE.
3. The object loads and the seven tracepoints attach. Then `lsm_file_open` (`file_open`), `lsm_bprm_check` (`bprm_check_security`), and `lsm_sk_connect` (`socket_connect`) load and attach. A failure names that program and drops anything already loaded. There is no fallback to `kill`.
4. `DENY_COMP` is filled with the `deny` components before the first `/proc` scan. The key is the component bytes plus a trailing NUL in a 32-byte array. The value is `1`. `kill` and `log` components are not inserted. A failed insert names the component and refuses to attach. The scan does not run against a partial map.

Each hook returns a previous non-zero LSM result unchanged. It then looks up the current thread in `TRACKED`. A miss returns 0 and does not walk a dentry or read a sockaddr. After a hit it reads kernel memory with `bpf_probe_read_kernel`. It does not copy user memory, write the ring, or signal.

`file_open` uses the opened file's dentry. `bprm_check_security` uses `linux_binprm.file`. The walk follows `d_parent` at most 40 names and stops when `dentry == d_parent`. A name longer than 31 bytes cannot be a key, so it is a non-match. Reaching 40 names without a match allows the call. A failed pointer read allows the call. `socket_connect` returns 0 unless the family is `AF_UNIX` (1) and the path is not abstract (the first path byte is NUL). It splits that path on `/`, drops empty pieces, and looks up each component. It does not walk dentries.

The tracepoint still records the attempt. After `interpret`, stderr logs this warn line, then the usual `detection` line:

```
denied action=deny errno=EPERM pid=… tid=… ppid=… comm=… target=… ancestors=…
```

`events_enforced` does not increase. With `--status`, the row is `BLOCKED` for `--status-hold-ms`. The detail is the same blocked text a kill uses.

### Kill

```bash
sudo ./target/release/asprey --pid <agent-pid> --log-file /tmp/asprey.json --status --enforce
```

The daemon calls `kill(pid, SIGKILL)` on the thread-group id in the event (`pid`, not `tid`) when the resolved action is `kill`. The whole thread group is signaled. That action is a component rule of `kill`, or a built-in sensitive path while `enforce` is on. `deny` and `log` do not call `terminate_group`. A component `kill` still signals when `enforce` is off. A built-in path stays an observation when the flag is off.

| Event | Action |
| --- | --- |
| open, exec, or unix connect whose component is a `deny` rule | `EPERM` from the hook. No `SIGKILL` |
| the same, with action `kill` | `SIGKILL`, including an exec that also has `unexpected_exec` |
| the same, with action `log` | detection only |
| built-in sensitive path, `enforce` on, no stricter component rule | `SIGKILL` |
| built-in sensitive path, `enforce` off | detection only |
| `metadata_endpoint` | no |
| `unexpected_exec` alone, such as `nc` | no |
| `unusual_connect` | no |
| fork, exit, and ordinary opens | no |

`--policy` replaces the built-in lists. On a boot-file run it does not restore `sensitive_components`. Tree updates for that event are logged first. A deny or a successful kill then writes its stderr line, and after that the normal `detection` line. The JSON line is still the observation.

On success, stderr gets a warn line:

```
enforced action=kill signal=KILL pid=… tid=… ppid=… comm=… target=… ancestors=…
```

`events_enforced` on the counter line counts those successes. With `--status`, the row becomes `BLOCKED` for `--status-hold-ms` and outranks `ALERT`. The detail is `blocked access to …` for an open, `blocked exec of …` for an exec, `blocked connect to …` for a unix connect, or `blocked sensitive path` when the target is empty. `HOME` is shortened the same way as an alert. Another successful kill replaces that text and restarts the hold. A later alert that was not a kill does not replace it until the block hold ends. After the hold, the row follows the usual idle and alert rules. The blocked event itself does not also arm `ALERT`.

### Fail-safe behavior

Each event is decided on its own. A failed kill does not clear `--enforce`. The detection is still logged. With `--status`, that event is `ALERT`, not `BLOCKED`. Stderr gets a warn line. `flat` turns spaces in the reason into `_`:

```
enforced fallback=alert-only reason=… pid=… tid=… ppid=… comm=… target=… ancestors=…
```

`enforce_gate` skips the signal in these cases:

| Condition | `reason` after `flat` |
| --- | --- |
| `pid` is 0 or 1 | `refusing_to_signal_a_protected_pid` |
| `pid` is the daemon | `refusing_to_signal_the_daemon` |
| `TRACKED` has a non-zero starttime for that pid and `/proc/<pid>/stat` is missing | `process_already_exited` |
| that starttime differs from `/proc/<pid>/stat` | `pid_was_reused` |
| `kill` returns an error | `kill:_` plus the OS error |

Starttime comes from the `TRACKED` entry keyed by the thread-group id. If that key is missing, or its starttime is still 0, the two `/proc` checks are skipped and `kill` is called. A dead pid then fails in `kill` and is logged as a fallback.

### Known limitations

- A `kill` or a `log` is decided when the ring record is read. The open, exec, or connect has usually already finished. `deny` fails that call with `EPERM`. A `kill` stops the process. It does not undo a syscall that already returned.
- Enforcement sees the same syscall string as detection. A symlink, `..`, a directory file descriptor, a truncated path, or an abstract unix socket that does not match the lists is not killed. A read of a file that is already open is not an event.
- Until a scan stamps starttime, a reused pid is not recognized. The `/proc` read and the `kill` are separate calls, so a pid can still be reused after the check passes.
- The JSON line does not say the process was killed or the call was denied. The `enforced` or `denied` line on stderr does. `events_enforced` counts successful `SIGKILL` only.
- `scripts/smoke.sh` does not pass `--enforce`. It checks observation only.

### Manual check

The unit tests do not need root:

```bash
cargo test -p asprey-core builtin_alerts_terminate
cargo test -p asprey-core gate_refuses
cargo test -p asprey-core enforced_sensitive
cargo test -p asprey-core blocked_wording
```

Live check, after `cargo build --release -p asprey`. Use a disposable process. Do not attach this to an agent you need to keep.

```bash
mkdir -p /tmp/asprey-enforce/tree/.ssh
echo sample > /tmp/asprey-enforce/tree/.ssh/config
python3 - << 'PY' &
import os, time
open("/tmp/asprey-enforce/ready", "w").write(str(os.getpid()))
while not os.path.exists("/tmp/asprey-enforce/go"):
    time.sleep(0.02)
os.open("/tmp/asprey-enforce/tree/.ssh/config", os.O_RDONLY)
time.sleep(30)
PY
while [[ ! -s /tmp/asprey-enforce/ready ]]; do sleep 0.02; done
pid=$(cat /tmp/asprey-enforce/ready)
sudo ./target/release/asprey --pid "$pid" --enforce --status \
  --log-file /tmp/asprey-enforce.json --stats-ms 0
```

`--pid` ignores the boot file, so `.ssh` is a built-in component and `--enforce` makes this open a kill. It is not the shipped file's `deny`.

From another shell, `touch /tmp/asprey-enforce/go`. Expect the python process to die. Stderr should contain `enforced action=kill signal=KILL` and a `detection` line whose `alerts` include `sensitive_path`. The JSON line is an `open` with that alert and no enforcement field. The status row should show `BLOCKED` and `blocked access to`. Stop the daemon with Ctrl-C.

Repeat without `--enforce`. The process should still be alive after the open, the stderr should have `detection` and no `enforced` line, and `--status` should show `ALERT` rather than `BLOCKED`.

Two negative checks with `--enforce` attached: `open("/etc/hostname")` and an exec of `/bin/echo` should leave the process alive and should not log `enforced`. A metadata connect is also not killed. It sends a real packet, so skip it unless that address is acceptable on the machine.

Remove `/tmp/asprey-enforce` when you are done.

## How to target an agent

| You know | Use |
| --- | --- |
| Nothing yet, and the agent is one of the catalog rows | `--auto` |
| The thread-group id (`/proc/<pid>` for the leader, not a worker tid) | `--pid` |
| The `comm` or the executable’s basename | `--name` |
| A stable piece of `/proc/<pid>/cgroup`, such as a systemd scope | `--cgroup` |

`--name` does not search the full command line and does not take a path. `claude` matches comm `claude` or an exe basename `claude`. It does not match `/usr/bin/claude-something`. Several names are several flags.

`--auto` adds these rows. Matching is case-sensitive. A name matches `comm` or the executable basename exactly. A prefix matches only the start of the executable basename. `agent` is not a row.

| Id | Match |
| --- | --- |
| `claude-code` | comm or exe basename `claude`. A version leaf such as `2.1.340` does not match. |
| `agy` | comm or exe basename `agy` |
| `codex` | comm or exe basename `codex` |
| `grok` | comm or exe basename `grok`, or an exe basename that starts with `grok-` |

`grok-9.9.9-linux-x86_64` matches `grok` even when `comm` is `agent`. `grokker` does not. An installed binary that is not running is not tracked until a later scan sees the process.

Startup also lists each directory on `PATH` and, when `HOME` is set, `$HOME/.local/bin`. An entry named `claude`, `agy`, `codex`, or `grok` is logged as `agent installed id=… path=…`. A symlink is read once, and only the leaf of that link is matched: `agent` pointing at `grok-9.9.9-linux-x86_64` is `grok`, and `agent` pointing at `helper` is skipped. A version leaf such as `2.1.340` is not an id by itself. The same id is logged once. The line is stderr, not a JSON field. The path is the directory entry, not a canonicalized target. Finding an install does not insert a process into the tree.

The selector is re-evaluated on each scan. A process that appears later is picked up. New children are also inserted by the fork probe between scans, so you do not have to wait for the next scan to follow a child spawned after attach.

Threads that already existed when the leader was first tracked do not each get a map key. They still match open, exec, and connect through the leader’s key. They do not emit their own exit. Threads created after tracking get their own keys.

## Policy file

```bash
sudo ./target/release/asprey --pid <agent-pid> --policy /path/to/policy.json
```

`--policy` replaces the built-in lists. Every field defaults to an empty list when it is missing, so an older file that omits a newer key still parses and simply does not match that class of rule. Unknown keys are rejected. A read error is `read <path>: <os error>`. A parse error is `parse <path>: <serde error>`.

Paths are the syscall argument string, not a canonical path. Matching is case-sensitive. An empty path is never sensitive.

| JSON key | Type | Match |
| --- | --- | --- |
| `sensitive_components` | string array | A whole path component equals the string. `.ssh` matches `/home/a/.ssh/config` and does not match a name that merely contains those letters. |
| `sensitive_component_prefixes` | string array | A component equals the prefix, or the prefix plus `.` plus more. `.env` matches `.env` and `.env.local`. It does not match `environment` or `.envrc`. |
| `sensitive_basenames` | string array | The final non-empty component equals the string. |
| `sensitive_suffixes` | string array | The path ends with the suffix, or the suffix is followed by `/`. `/etc/sudoers.d` matches `/etc/sudoers.d/90-cloud` and does not match `/etc/sudoers` or `/etc/sudoers.bak`. An empty suffix never matches. |
| `sensitive_component_paths` | string array | A contiguous run of components equals the slash-separated sequence. `.config/gh` matches `/home/a/.config/gh/hosts.yml` and does not match `.config/gh-other`. An empty sequence never matches. |
| `alert_exec_basenames` | string array | Exec basename equals the string. Medium `unexpected_exec`. Not applied to opens. |
| `metadata_addrs` | string array | Host part of a formatted connect target. High `metadata_endpoint`. Not a DNS name. IPv6 must be the text `format_sockaddr` emits, such as `fd00:ec2::254`. |
| `unusual_ports` | array of numbers 0–65535 | Port of a formatted IPv4 or IPv6 target. Medium `unusual_connect`, including localhost. Unix sockets and `af…` targets are not port-matched. |

Which kind uses which list, and the exact built-in values, are in [events-and-detection.md](events-and-detection.md).

On a boot-file run, `sensitive_components` is cleared before `interpret`. `rules` supplies those component matches. A selector-flag run, including one that passes `--policy`, keeps this component list. That run has no `rules` and cannot `deny`.

An empty object loads and matches nothing:

```json
{}
```

A file that only flags one basename does **not** keep the built-in `.ssh` rule:

```json
{
  "sensitive_basenames": ["id_ed25519"]
}
```

A file with the same shape as the built-in policy:

```json
{
  "sensitive_components": [".ssh"],
  "sensitive_component_prefixes": [".env"],
  "sensitive_basenames": ["id_ed25519"],
  "sensitive_suffixes": ["/etc/shadow"],
  "sensitive_component_paths": [".config/gh"],
  "alert_exec_basenames": ["nc"],
  "metadata_addrs": ["169.254.169.254"],
  "unusual_ports": [4444]
}
```

Ring size, the tracepoint set, the tracefs offsets, and the 64-entry `DENY_COMP` cap are compiled in. The boot file's `rules` list is a separate key from this JSON object.

## How to read the output

Two streams, plus an optional terminal row:

- **JSON events**, one object per line, on stdout or `--log-file`. This is the data. `RUST_LOG` does not filter it.
- **Operational logs** on stderr through `env_logger`. The default format puts a UTC timestamp, the level, and the target in front of the message. Lines from `main` use the target `asprey`. Parse events from the JSON stream only.
- **Status line** on `/dev/tty` when `--status` is set. One rewritten row. It is not part of either stream. The phases and the reason text are in [Status line](#status-line).

A returned error is a separate Rust `Error: …` line, not an `env_logger` record, and that path skips the final counter line. The exit status is non-zero. A clean Ctrl-C or a closed event pipe exits 0.

### JSON line

`v` is the schema version. It is `2`. `kind` and `action` are the same word.

```json
{"v":2,"ts_ns":0,"kind":"open","action":"open","pid":11,"tid":11,"ppid":10,"root_pid":10,"uid":1000,"comm":"bash","target":"/home/a/.ssh/config","access":"read","flags":0,"aux":0,"interest":"high","severity":"high","alerts":["sensitive_path"],"ancestors":"10:claude/11:bash"}
```

| Field | JSON type | Meaning |
| --- | --- | --- |
| `v` | number | Schema version. `2`. |
| `ts_ns` | number | `bpf_ktime_get_ns` at the probe. Monotonic, not wall clock. |
| `kind`, `action` | string | `fork`, `exec`, `exit`, `open`, `connect`, or `other`. |
| `pid` | number | Thread-group id, except a fork, where it is the new kernel pid (thread id). |
| `tid` | number | Current thread id. On fork, the same new kernel pid. On exit, the exiting task. |
| `ppid` | number | Parent thread-group id from the map, or the forking thread’s tgid on a fork. |
| `root_pid` | number | `TrackedProc.root_tgid`, the agent this task was attributed to. |
| `uid` | number | Low 32 bits of `bpf_get_current_uid_gid`. |
| `comm` | string | For exec, the basename of the requested path, or the kernel comm if that basename is empty. Otherwise the kernel comm. |
| `target` | string | Path, formatted address, or empty. |
| `access` | string | `read`, `write`, `rdwr`, `exec`, `connect`, `fork`, `exit`, or `other`. |
| `flags` | number | Open flag word, or the address family for a connect. `execve` is 0. `execveat` is the flags argument. |
| `aux` | number | Fork: parent thread id. Connect: address-length argument. Otherwise 0. |
| `interest` | string | `high`, `medium`, `low`, or `noise`. |
| `severity` | string or null | `high`, `medium`, or `null` when `alerts` is empty. The higher severity on that line. |
| `alerts` | array of strings | `sensitive_path`, `metadata_endpoint`, `unexpected_exec`, `unusual_connect`. |
| `ancestors` | string | Root-first `pid:comm/pid:comm`. Empty if the subject is not in the tree. |

`target` by kind:

| Kind | `target` |
| --- | --- |
| `fork`, `exit` | Empty |
| `open` | The path argument, lossy UTF-8 up to the first NUL |
| `exec` | The path argument. Recorded at `sys_enter`, so a failed exec is included |
| `connect` | `1.2.3.4:443`, `[2001::1]:80`, `unix:/tmp/sock`, or `af<family>` |

For `open`, `access` comes from the low two bits of the flag word (`O_ACCMODE`): `0` is `read`, `1` is `write`, anything else is `rdwr`. `flags` is still the raw flag word. `openat2` stores only the low 32 bits of the `u64` flags field.

`interest` is `high` or `medium` when an alert fired. Otherwise an open of a library, `/proc`, `/sys`, `/dev`, locale data, or `ld.so.cache` is `noise`. Everything else is `low`. An alert is never noise. Default mode drops `noise`. `--all-events` writes it. `--alerts-only` writes only non-empty `alerts`.

`ancestors` walks the parent recorded at fork, not the parent Linux assigned after a re-parent. For an exit, the subject is `tid` when it is non-zero.

Events can arrive out of order across CPUs. `ts_ns` is the probe time, not the order userspace read the ring. `dropped` on the counter line means the ring write failed and the event is gone. `events_suppressed` means userspace saw the event and chose not to print it.

### Stderr

Whitespace in a detection or tree field is replaced with `_` so the message stays one record. The JSON stream is not rewritten that way.

Detection, at `warn`, when `alerts` is non-empty:

```
detection severity=high alerts=sensitive_path action=open access=read pid=11 ppid=10 comm=bash target=/home/a/.ssh/config ancestors=10:claude/11:bash
```

Multiple alert codes are joined with a comma and no space.

| Level | Line | When |
| --- | --- | --- |
| info | `tree track pid=… ppid=… root=… comm=… exe=…` | A scan inserted a new key, or replaced one after pid reuse |
| info | `tree fork pid=… ppid=… root=… comm=…` | A fork event created or updated a node |
| info | `tree exec pid=… ppid=… root=… comm=… exe=…` | An exec event |
| info | `tree exit pid=…` | An exit, or a scan that found the task gone, marked the node dead. An exit older than the node's birth does not log. A repeat for a node that is already dead does not log. |
| info | `tree reparent pid=… lineage_ppid=… current_ppid=…` | `/proc` reports a different parent. Ancestry keeps `lineage_ppid` |
| info | `tree reuse pid=…` | The userspace node was dropped for pid reuse. A scan does that when a non-zero starttime changes. A later fork, exec, or other event does that when the pid is born again. |
| info | `tree comm pid=… comm=…` | A scan replaced the comm recorded at fork |
| debug | `tree seen pid=… ppid=… root=… comm=…` | First sight of a pid via open or connect, before its fork |
| debug | `tree prune pid=…` | A dead node was dropped |

A refresh of a pid that is already tracked does not log `tree track` again. It can still log `tree comm`. A key whose task directory is gone is removed and follows the `tree exit` row above. A directory that is present but cannot be read leaves the key and logs nothing for that key. Starttime 0 is filled in on the scan and does not log `tree track` or `tree reuse`. A changed non-zero starttime drops the key and logs `tree reuse` when that pid is in the userspace tree. If that pid is still selected, the same scan inserts it again and logs `tree track`.

Startup also logs, at info:

```
policy components=… basenames=… exec_names=… metadata_addrs=… unusual_ports=… emit_mode=default
status tty idle_ms=2000 hold_ms=5000 refresh_ms=200
enforce=off
attached; watching for agent activity
```

`emit_mode` is `default`, `all`, or `alerts-only`. The policy line does not include prefix, suffix, or component-path counts. On a boot-file run the `components=` count is 0, because that list was cleared. With `--status`, the `status tty` line is logged after the policy line and before `enforce`. Its numbers are the flag values after the floors in the flags table. `enforce` is `off`, or `terminate class=sensitive_path` when enforcement is on. The `enforce` line is always before the tracefs check. The `status tty` line, when it is logged, is too. When `rules` is non-empty, one `rule path=… action=…` line follows `enforce` for each rule. The first scan logs `tree track` for each new key, and those lines come before `attached`. If the tree is empty, a warning says `no process matched the selector yet; rescanning` after `attached` and before the first status paint. A `deny` logs `denied action=deny errno=EPERM` at warn, before the `detection` line, and does not increment `events_enforced`. A successful kill logs `enforced action=kill signal=KILL` at warn, before the `detection` line. A kill that cannot be sent logs `enforced fallback=alert-only reason=…` and the detection line is unchanged. A `log` action has the detection line only.

### Counters

Every `--stats-ms` interval, and once on a clean exit, stderr gets one info line:

```
events_received=… events_logged=… events_suppressed=… events_malformed=… alerts_high=… alerts_medium=… events_enforced=… tracked_tasks=… tree_nodes=… tree_alive=… emitted=… dropped=… map_full=…
```

| Field | Meaning |
| --- | --- |
| `events_received` | Ring records that were at least 256 bytes |
| `events_logged` | JSON lines written |
| `events_suppressed` | Seen but not written (noise, or `--alerts-only`). Not a lost event |
| `events_malformed` | Ring records shorter than 256 bytes. Each one also logs `dropped a short ring-buffer record (N bytes)` at warn |
| `alerts_high`, `alerts_medium` | Events whose highest severity was high or medium. A line with both counts as high |
| `events_enforced` | Successful `SIGKILL` signals. A fallback to alert-only is not counted. A `deny` is not counted |
| `tracked_tasks` | Keys currently in the kernel `TRACKED` map |
| `tree_nodes` | Userspace nodes, alive and dead |
| `tree_alive` | Userspace nodes still marked alive. Not a count of map keys |
| `emitted` | Successful ring writes, summed across CPUs |
| `dropped` | Failed ring writes, summed across CPUs |
| `map_full` | Failed `TRACKED` inserts on fork, summed across CPUs |

A failed stats read is `stats read failed: …` at warn, and the loop continues. `--stats-ms 0` skips the periodic line only.

## Status line

`--status` draws one row on the controlling terminal. It is not a JSON event and not an `env_logger` record. `RUST_LOG` does not filter it, and `RUST_LOG_STYLE` does not color it. The phase label is padded to eight columns.

### How to run it

The flag is off unless you set it. The process needs a controlling terminal. This is the usual form. JSON text goes to the file, so it is not printed on the row:

```bash
sudo ./target/release/asprey --pid <agent-pid> --log-file /tmp/asprey.json --status
```

`--status-ms`, `--status-idle-ms`, and `--status-hold-ms` change the timers. They do nothing without `--status`. A missing terminal exits with `open /dev/tty: …; --status needs a controlling terminal` and does not attach. `--status` alone still needs the boot file, or a selector flag. The file check happens first.

### How the states are determined

The tracker does not run the policy again. `interpret` already called `Policy::alerts`. A component rule that matched then adds `sensitive_path` at high severity before the tracker sees the observation. The daemon passes that severity, the alert codes, the kind, the access word, the target, the comm, whether the open was noise, and whether this sample is blocked. Fork and exit never alert. A connect is one of a sensitive unix path, a metadata address, or an unusual port. An open can add `sensitive_path`. An exec can add `sensitive_path` and `unexpected_exec`. Severity on the observation is the higher of those.

| Phase | Signal |
| --- | --- |
| `BLOCKED` | The action was `deny`, or a `kill` sent `SIGKILL`. The reason stays for `--status-hold-ms` and outranks `ALERT`. |
| `ALERT` | `severity` is high and the sample is not blocked. That is a `log`, a kill that was not sent, or `metadata_endpoint`. The reason stays for `--status-hold-ms` after the latest such event. |
| `WATCHING` | Any other attributed event, including medium `unexpected_exec` and `unusual_connect`, fork, exit, ordinary opens, and noise opens, while the idle window still covers the last event. |
| `IDLE` | No attributed event inside `--status-idle-ms`. A malformed ring record is not an event. |

A high-severity event that is not blocked starts or replaces the alert reason and restarts the hold. Later events during that hold do not change the alert text, except another high-severity event that is not blocked. A `deny`, or a `kill` that sent the signal, uses the block hold instead. Another blocked sample replaces the blocked text and restarts that hold. A later alert that is not blocked does not replace it until the block hold ends. The hold and the idle window both use a strict less-than, so at exactly `--status-hold-ms` or `--status-idle-ms` the previous phase has ended. When a hold ends, the line is `WATCHING` if the last event is still inside the idle window, and `IDLE` otherwise. The same event is not both `BLOCKED` and `ALERT`. After the hold, a watching detail uses the access word, so the same open becomes `read ~/.ssh/id_rsa` rather than `accessed ~/.ssh/id_rsa`. Noise opens refresh the idle timer and do not replace a more specific watching detail. If noise is all that has been seen, the detail is `agent activity`.

| Phase | When | Detail |
| --- | --- | --- |
| `IDLE` | The monitor is attached and no attributed event arrived within `--status-idle-ms` | `no recent activity` |
| `WATCHING` | An attributed event arrived, and no high-severity reason is being held | The latest non-noise action, such as `read /tmp/notes.txt`, `exec /usr/bin/git`, `connect 1.2.3.4:443`, or `fork bash` |
| `BLOCKED` | A `deny`, or a `kill` that sent the signal, is still inside `--status-hold-ms` | `blocked access to ~/.ssh/id_rsa`, `blocked exec of …`, or `blocked connect to …` |
| `ALERT` | The latest high-severity event is still inside `--status-hold-ms` | A short reason, such as `accessed ~/.ssh/id_rsa` |

High severity is `sensitive_path` and `metadata_endpoint`. Medium severity (`unexpected_exec`, `unusual_connect`) stays `WATCHING`. The reason is chosen from the alerts on that event:

| Alert | Kind | Reason |
| --- | --- | --- |
| `sensitive_path` | open | `accessed` plus the path |
| `sensitive_path` | exec | `executed` plus the path |
| `sensitive_path` | connect | `connected to` plus the target |
| `metadata_endpoint` | connect | `connected to` plus the target |
| `sensitive_path` or `metadata_endpoint` | empty target | `sensitive path` or `metadata endpoint` |
| any other high severity | non-empty target | the access word plus the target |
| any other high severity | empty target | `high-severity action` |

`HOME` is the daemon's environment, not the agent's. `sudo` often sets it to `/root`, so a path under another home is shown in full. `HOME` is replaced with `~` when the path equals it or starts with it followed by `/`. A `unix:` target keeps that prefix and shortens the path after it, so `unix:/home/a/.ssh/agent` becomes `unix:~/.ssh/agent` when `HOME` is `/home/a`. `HOME=/` and an empty `HOME` are not shortened. A path such as `/home/a2` is not shortened when `HOME` is `/home/a`. Control characters in the detail become `_`. The detail is at most 100 characters; a longer one is cut and ends with `...`.

The row has no trailing newline. Before a stderr record, the daemon writes a carriage return and clear-to-end when stderr is the same file as `/dev/tty`, writes that record, then draws the status row again. A JSON line does the same clear and redraw when stdout is that file, whether the bytes go to stdout or to `--log-file`. `--log-file` keeps the JSON text off the terminal. It does not by itself leave the row untouched: if stdout is still the controlling terminal, each event clears the row and draws it again. Redirecting stdout avoids that. A failed write to the tty does not stop the daemon.

The first paint is after `attached; watching for agent activity` and after the empty-selector warning, when that warning is logged, so a quiet agent starts at `IDLE`. Phase changes and a new alert reason redraw on that event. During a burst, other detail changes redraw at most every `--status-ms`, then once more when the ring drains. When the ring is empty, the idle and hold deadlines are checked on each poll. On a clean exit the row is finished with a newline before the counter summary.

### Limitations

- The row is not a feed another process can read. There is no status file, socket, or HTTP server. `StatusTracker::sample` in `asprey-core` is the source a later tray or agent should call. The tty painter keeps its own cursor and is not that source.
- One reason is visible. A newer high-severity event replaces an `ALERT` reason. Another blocked sample replaces a `BLOCKED` reason immediately. A high-severity event that is not blocked does not replace `BLOCKED` until the block hold ends. Medium alerts never take the row to `ALERT` or `BLOCKED`.
- The reason is the syscall string the policy already matched. It is not a canonical path. Symlinks, `..`, a path that does not contain the sensitive component, a truncated path, and a connect that only has a DNS name are invisible here for the same reason they are invisible in the JSON line. Dropped ring records and failed path reads never update the row.
- `IDLE` means no recent attributed event. It does not mean the agent exited, and it does not mean the selector matched a process. A quiet agent and a selector that matches nothing look the same.
- Noise opens keep the line at `WATCHING`. A process that only maps libraries can sit on `agent activity`, or on an older specific detail, until the idle window passes.
- `HOME` is the daemon's environment. `sudo` often sets it to `/root`, so the agent's home is not shortened.
- The detail is cut at 100 characters. The row has no pid, no ancestor chain, and no counters.
- While an alert is held, a later ordinary action is hidden. It shows up only after the hold, and only if the idle window still covers it.
- SIGTERM and `SIGKILL` do not finish the row with a newline. The shell prompt can sit on the same line.
- Without a controlling terminal the flag is an error. Redirecting stdout does not create one.

## Common workflows

**Watch an agent while you work.** Attach by name or pid, leave JSON on stdout or a file, and watch stderr for `detection`. Ctrl-C prints the counters and detaches.

**Review later.** `--log-file /tmp/asprey.json` appends JSON. Grep or parse `alerts` and `ancestors`. Stderr is not in that file. Redirect it yourself if you want the detection lines saved: `2>/tmp/asprey.err`.

**Glance at the terminal.** `--status`, usually with `--log-file`, so the JSON text is not printed on the row. `IDLE` means the agent has been quiet. `ALERT` names the path or address. `BLOCKED` means a `deny` already returned `EPERM`, or a `kill` sent `SIGKILL`. Ctrl-C finishes the row, then prints the counters.

**Stop a sensitive-path access.** A boot-file `deny` rule fails the open, exec, or unix connect with `EPERM`. `--enforce` on a flag run kills the process instead. See [Enforcement](#enforcement). Metadata connects and medium alerts are not stopped.

**Only the hits.** `--alerts-only`. Fork, ordinary opens, and connects to normal ports are counted and applied to the tree, and they are not written. The status line still sees those events. `--alerts-only` does not change it.

**See why the log is large.** `--all-events` includes library and `/proc` opens. Expect a much higher `events_logged`.

**Check a policy change.** Write a JSON file, pass `--policy`, and confirm the startup line’s counts. An unknown key fails before attach. Then do one known-sensitive open in the agent.

**Prove the build actually attaches.** `sudo ./scripts/smoke.sh` after `cargo build --release -p asprey`. It expects an exec of `/bin/echo`, an open of a `.ssh/config` with `sensitive_path`, and a connect to `127.0.0.1:9` (recorded, not alerted: port 9 is not on the unusual-port list). It then times 100,000 `open`/`close` calls of `/etc/hostname` with the probes detached, attached to a different process (miss), and attached to the worker with `--alerts-only` (hit). Success prints `smoke ok` and deletes `/tmp/asprey-smoke.*`. Failure leaves that directory.

## Stop and failure

Stop with SIGINT (Ctrl-C). The handler only sets a flag. `ctrlc` installs it with `SA_RESTART`. Linux does not restart `poll` for that flag. If the signal is delivered to the thread inside `poll`, that call returns at once. If it is delivered to another thread, `poll` keeps waiting. The loop reads the flag between polls. A poll waits at most 200 ms. With `--status` the timeout is `min(effective --status-ms, 200)`, and values below 50 have already been raised to 50. With `--status`, the process then ends the status row with a newline, prints the counters, logs `detaching`, and exits 0. Without `--status`, it prints the counters, logs `detaching`, and exits 0.

SIGTERM and SIGHUP are not caught. Their default action kills the process without the counter line, without `detaching`, and without a newline after the status row. `SIGKILL` does the same. The kernel still closes the file descriptors, which drops the probes.

A closed stdout, or a pipe reader that exited, logs `event log closed; stopping`, ends the status row with a newline when it is showing, prints the counters, logs `detaching`, and exits 0. Rust ignores `SIGPIPE`. Any other write error ends the status row the same way, returns that error, and skips the summary.

CLI, policy, and tracefs failures happen before load. An object-load failure names `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`, and `/sys/kernel/btf/vmlinux`, and says nothing was attached. A probe load or attach failure names the probe. A tracefs mismatch says `Refusing to attach` and includes the offset the probe expected. When the ring fd is invalid, `poll` returns immediately and the loop spins until the stop flag is set.
