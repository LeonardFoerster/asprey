<p align="center">
  <img src="assets/logo.svg" alt="Asprey — eBPF Linux Runtime Monitor for AI Agents" width="640" />
</p>

# Asprey

**Asprey** is a low-overhead Linux runtime monitor for AI coding agents. Built in Rust with [Aya](https://aya-rs.dev/) eBPF, it attaches to kernel tracepoints, tracks an agent and its full descendant process tree, records process executions, file opens, and outbound network connections, evaluates them against a userspace security policy, and emits structured JSON telemetry.

A selector-flag run **observes and logs**. A start with no selector flag follows [`configs/example.yml`](configs/example.yml), or `/etc/asprey/config.yml` when that file is present. Both set an `actions` map and can refuse a credential-like call inside the kernel, or stop the process afterward. Asprey does not rewrite syscall arguments. The sections below are the reference. This overview is the short form.

## Overview

Asprey follows a chosen agent and every descendant. It records what those processes execute, which files they open, and where they connect, then checks each event against a security policy. Interesting events leave as one JSON object per line (`"v": 2`).

### What it follows

`--pid`, `--name`, `--cgroup`, and `--auto` are combined. A match on any of them is enough. `--name` is an exact match on the trimmed process name or the executable basename. `--cgroup` is a case-sensitive substring of the cgroup path. `--auto` uses the built-in catalog: `claude`, `agy`, `codex`, `grok` (including an executable basename that starts with `grok-`), and `cursor` or `cursor-agent`. Names such as `agent`, `node`, and `python` do not match on their own.

At startup Asprey scans `/proc` and walks up to 32 parents, so children that already exist are included. After attach, new children arrive from the fork tracepoint. Asprey's own pid is never a root. A later scan treats a changed non-zero start time as pid reuse. The JSON line carries a root-first ancestry string such as `10:claude/11:bash`.

A start with no selector flag reads `/etc/asprey/config.yml`. A missing file uses the compiled example. Both enable `auto`, alerts-only JSON, and enforcement, and they write events to `/var/log/asprey/events.json`. Any selector flag ignores that file, so a one-off command does not inherit the service configuration. On a boot run, `auto` reads `/etc/asprey/agents.json` and seeds it from the compiled catalog when the file is missing. `--auto` on the command line uses the compiled catalog and does not write that file.

### What the kernel records

Seven global tracepoints run for every process: fork, exit, `execve`, `execveat`, `openat`, `openat2`, and `connect`. Each one looks up the current thread in the `TRACKED` map (at most 16,384 entries). A miss returns immediately and copies no user memory. A hit writes a fixed 256-byte event to a 256 KiB per-CPU ring buffer.

The event carries time, pid, tid, parent, the agent's root pid, uid, a short command name, and a target. File and exec paths are copied up to 199 characters. A connect is formatted as `1.2.3.4:443`, `[2001::1]:80`, or `unix:/tmp/sock`. Exec is recorded on entry, so a failed exec is included. Fork and exit update the process tree and do not raise alerts.

When the configuration names something to deny, Asprey also attaches three BPF LSM hooks: file open, program execution, and unix socket connect. Those hooks return `EPERM` for a matching name. A run with nothing to deny does not load them. The names live in the `DENY_COMP` map: deny-class components and basenames, deny component rules, and a slash-free `files` entry. A shared name is stored once. `kill` and `log` names are not inserted.

### What counts as sensitive

Policy stays in userspace. Matching is case-sensitive on the raw syscall string. Paths are not canonicalized.

| Code | Severity | When |
| --- | --- | --- |
| `sensitive_path` | high | An open, an exec, or a unix connect touches a credential-like path |
| `metadata_endpoint` | high | A connect host is `169.254.169.254`, `169.254.170.2`, or `fd00:ec2::254` |
| `unexpected_exec` | medium | An exec basename is a network tool such as `nc`, `nmap`, `socat`, `ngrok`, or `tcpdump` |
| `unusual_connect` | medium | An IPv4 or IPv6 connect uses port `4444`, `1337`, or `31337`, including localhost |

A connect carries one alert at most: a sensitive unix path, else a metadata address, else an unusual port. An exec can carry both `sensitive_path` and `unexpected_exec`, and the line's severity is then high.

The built-in lists use five shapes:

- **Components**, matched whole: `.ssh`, `.aws`, `.gnupg`, `.netrc`, `.kube`, `.docker`, `.azure`, `.password-store`, `.secrets`. `.ssh` matches `/home/a/.ssh/config`.
- **A prefix**: `.env`, which also matches `.env.local`. `.envrc` is a basename, not that prefix.
- **Basenames**: key filenames such as `id_ed25519`, `.pgpass`, `.npmrc`, `kubeconfig`, and `service-account.json`, plus names such as `credentials` and `secrets.json`.
- **Suffixes**: `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, and `/etc/sudoers.d`.
- **Component paths**: `.config/gh`, `.config/gcloud`, and `.local/share/keyrings`.

`--policy`, or a `policy:` section in the boot file, replaces those lists. It does not merge. A boot file that omits `policy:` keeps the compiled lists. Ordinary opens of `/proc`, `/sys`, `/dev`, shared libraries, and locale data are noise and stay out of the default JSON stream. An alert is never dropped as noise. `--all-events` keeps the noise. `--alerts-only` writes only lines that have an alert, and it wins when both flags are set.

### What a hit does

The shipped file sets one action per class:

- **Deny** for the nine credential components, and for the key filenames in `files` (`id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `.netrc`, `.pgpass`, `.npmrc`, `.pypirc`, `.git-credentials`, `.htpasswd`, `kubeconfig`, `service-account.json`). The LSM hook returns `EPERM`. The process keeps running. Asprey logs `denied` and does not send a signal.
- **Kill** for suffixes and component paths, such as `/etc/shadow` or `.config/gh`. After the event is read, Asprey sends `SIGKILL` to that thread group. The gate refuses pid 0, pid 1, and Asprey's own pid, and it checks a non-zero stored start time against `/proc` before the signal.
- **Log** for the `.env` prefix, for basenames such as `credentials` and `secrets.json`, and for network-tool execs, metadata addresses, and unusual ports. The call finishes and the event is an alert.

`kill` is delivered after the syscall has entered, so it stops the process from continuing and does not undo that call. `deny` fails the call itself and does not undo a file that is already open. A boot file may set per-component `rules` instead of `actions`. `deny` on that run is limited to components, basenames, and a slash-free `files` entry. A selector-flag run cannot deny. `--enforce` on a flag run arms `kill` only.

### What you see

Each emitted event is one JSON object on stdout or in `--log-file`. Fields include kind, pids, command, target, access (`read`, `write`, `exec`, `connect`, and so on), interest, severity, the alert list, and ancestors. The JSON line does not record a denial or a kill. That outcome is on stderr, as `denied` or `enforced`, ahead of the `detection` line.

Stderr also carries process-tree updates and periodic counters (`events_received`, `alerts_high`, `events_enforced`, `dropped`, and others). `RUST_LOG` filters stderr. It does not filter the JSON stream.

On a terminal at least 16 rows by 56 columns, stderr draws a dashboard: a session summary, one card per live agent (name, child count, latest meaningful action), a focused-agent line, and a recent-incidents strip. A deny, a kill, or an alert holds the card's action line, then the card falls back to the last command. Ordinary opens stay off the card. When stdin is also a terminal, `↑`/`↓` or `j`/`k` pin focus, `Esc` returns to auto-focus, `p` pauses redraw, and `q` quits. With `--status`, the header chip shows `IDLE`, `WATCHING`, `ALERT`, or `BLOCKED`. `BLOCKED` follows a deny or a successful kill and outranks `ALERT`. A smaller terminal prints scrolling panels. `Ctrl-C` ends the frame, prints the counters, logs `detaching`, and drops the probes. `SIGTERM` does not run that shutdown log. The kernel still detaches the probes when the process exits.

### What it leaves out

Asprey needs Linux with kernel BTF, readable tracefs, and `CAP_BPF`, `CAP_PERFMON`, and `CAP_SYS_ADMIN`. Before load it checks the running kernel's tracepoint layout against the compiled x86_64 offsets and refuses to attach on a mismatch.

It does not see `read`, `write`, `mmap`, `unlink`, `bind`, or `accept`. It does not recover DNS names, and it does not inspect file contents. A symlink, a `..` path, or a directory-file-descriptor path whose string omits the sensitive component can miss a kill or log match. The deny hook walks kernel directory-entry names, so a symlink into `.ssh` can still be refused when the syscall string never contains `.ssh`. Paths longer than 199 bytes, and unix paths longer than 62 bytes, are truncated. Pids are the daemon's own pid namespace. Two copies of Asprey can attach at once.

---

## Table of Contents

- [Overview](#overview)
  - [What it follows](#what-it-follows)
  - [What the kernel records](#what-the-kernel-records)
  - [What counts as sensitive](#what-counts-as-sensitive)
  - [What a hit does](#what-a-hit-does)
  - [What you see](#what-you-see)
  - [What it leaves out](#what-it-leaves-out)
- [Capabilities & Current State](#capabilities--current-state)
- [Architecture](#architecture)
  - [Event Flow](#event-flow)
  - [Workspace Crates](#workspace-crates)
  - [Kernel Probes & Shared Records](#kernel-probes--shared-records)
- [Quick Start](#quick-start)
  - [Requirements](#requirements)
  - [Build & Verify](#build--verify)
  - [Running as a Systemd Service](#running-as-a-systemd-service)
- [Targeting Agents & CLI Reference](#targeting-agents--cli-reference)
  - [Built-in Agent Catalog (`--auto`)](#built-in-agent-catalog---auto)
  - [CLI Flags](#cli-flags)
- [Detection Policy & Noise Filtering](#detection-policy--noise-filtering)
  - [Alert Codes & Severities](#alert-codes--severities)
  - [Path Matching Rules](#path-matching-rules)
  - [Custom Policy Files (`--policy`)](#custom-policy-files---policy)
  - [Noise Filtering](#noise-filtering)
- [Enforcement (`--enforce`)](#enforcement---enforce)
- [Outputs & Terminal Status](#outputs--terminal-status)
  - [JSON Event Stream (`v: 2`)](#json-event-stream-v-2)
  - [Stderr Logs & Counters](#stderr-logs--counters)
  - [Live Terminal Status (`--status`)](#live-terminal-status---status)
- [Known Limitations](#known-limitations)
- [Documentation](#documentation)
- [License](#license)

---

## Capabilities & Current State

Version `0.2.0` (prototype):

- **Flexible agent selection:** Target an agent by thread-group ID (`--pid`), `comm` or executable basename (`--name`), cgroup substring (`--cgroup`), or `--auto` (the built-in catalog: `claude-code`, `agy`, `codex`, `grok`, and `cursor`). Follows both pre-existing descendants (up to 32 parent-walk steps) and children spawned after attach.
- **Minimal kernel footprint:** Attaches seven global tracepoints (`sched_process_fork`, `sched_process_exit`, `sys_enter_execve`, `sys_enter_execveat`, `sys_enter_openat`, `sys_enter_openat2`, `sys_enter_connect`). Untracked tasks hit a single `TRACKED` map lookup and return immediately without copying user memory.
- **Startup tracefs validation:** Reads `events/sched/sched_process_fork/format` and `events/syscalls/sys_enter_openat/format` before loading eBPF programs, refusing to attach if the running kernel's tracepoint layout disagrees with the compiled `x86_64` offsets.
- **Userspace policy & lineage:** Evaluates credential-like paths, cloud metadata IP addresses, unusual network-tool execs, and unusual destination ports in userspace, while maintaining an in-memory process tree to report root-first `ancestors` chains.
- **Structured outputs:** Emits one JSON object per line (`v: 2`) to `stdout` or `--log-file`, operational logs and periodic counters to `stderr`, and an optional live single-row status indicator (`--status`) on `/dev/tty`. A terminal stderr at least 16 rows and 56 columns draws one card per tracked agent. The frame fills the terminal and is drawn again when the window size changes.
- **Class actions:** The shipped file sets `actions`. The nine credential components are `deny` inside the syscall. The `files` list denies `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `.netrc`, `.pgpass`, `.npmrc`, `.pypirc`, `.git-credentials`, `.htpasswd`, `kubeconfig`, and `service-account.json`. `credentials`, `secrets.json`, and `.envrc` stay `log` through the basename class. Suffixes and component paths are `kill`. The `.env` prefix and the medium classes are `log`. A file may use per-component `rules` instead.
- **Optional enforcement (`--enforce`):** Logs `enforce=on`. A `kill` class, rule, or file entry terminates the thread group with `SIGKILL`, guarded by fail-safe PID and start-time checks. On the shipped file that is a suffix or a component path. A `log` class stays an alert. `deny` does not signal.
- **Boot configuration:** Running `asprey` with no selector flags reads `/etc/asprey/config.yml`. A missing file follows the compiled [`configs/example.yml`](configs/example.yml). [`configs/config.yml`](configs/config.yml) is the same run, copied into place for [`packaging/asprey.service`](packaging/asprey.service). Both include a `policy:` section equal to the compiled detection lists, and an `actions` map instead of `rules`. An older file that still lists `rules` and omits `actions` keeps those component rules. An older file with neither matches no component. An older file with no `policy:` key keeps the compiled lists.

---

## Architecture

Asprey splits responsibility cleanly between kernel space and userspace: **the kernel `TRACKED` map decides attribution, while the userspace `ProcTree` reconstructs lineage and evaluates policy.** Keeping policy in userspace ensures the eBPF miss path is a fast map lookup and allows the ruleset to be unit-tested without `CAP_BPF`.

### Event Flow

```text
/proc scan                           7 global tracepoints
(pid, name, cgroup, --auto)          fork, exit, execve, execveat,
        |                            openat, openat2, connect
        v                                    |
 userspace inserts roots                     v
 into the TRACKED eBPF map           eBPF: tid hit, else tgid hit?
        |                                    | no  -> return immediately
        |                                    | yes -> 256-byte Event
        v                                    v
 in-memory ProcTree  <-----------  256 KiB per-CPU EVENTS ring buffer
        |
        v
 Policy::alerts (paths, exec basenames, metadata addrs, unusual ports)
        |
        +--> JSON event line (stdout or --log-file)
        +--> stderr detection / tree / counter logs
        +--> wide-terminal frame when stderr is a tty (16×56)
        +--> optional /dev/tty status row (--status)
        +--> deny: EPERM from the LSM hook, then a denied line (no SIGKILL)
        +--> kill: optional kill(pid, SIGKILL)
```

### Workspace Crates

| Crate | Role |
| --- | --- |
| `asprey` | Host daemon binary: CLI parsing, `/etc/asprey/config.yml` loading, eBPF loader (`build.rs` embeds the `asprey-ebpf` object via `aya-build`), ring-buffer polling loop, JSON output, `stderr` logging, and `/dev/tty` status rendering. |
| `asprey-core` | Pure-userspace logic with **no `aya` dependency**: policy matching, component rules, `ProcTree` lineage tracking, `/proc` discovery, event decoding, tracefs and deny-layout checks, enforcement gating, and `StatusTracker`. Can be tested without root or `CAP_BPF`. |
| `asprey-common` | `no_std` `#[repr(C)]` POD types shared between eBPF and userspace (`Event`, `TrackedProc`, `Counters`, the 32-byte deny key, and layout constants). Aya `Pod` support is gated behind the `user` feature. |
| `asprey-ebpf` | `no_std` eBPF tracepoints (`on_fork`, `on_exit`, `on_exec`, `on_execat`, `on_open`, `on_open2`, `on_connect`) and three LSM hooks (`lsm_file_open`, `lsm_bprm_check`, `lsm_sk_connect`). Not a default workspace member; compiled with `--release` and debug info for BTF. |

### Kernel Probes & Shared Records

- **`TRACKED` map:** Hash map keyed by thread ID (`tid`), storing `{ root_tgid, ppid, starttime }` (`TrackedProc`, 16 bytes), up to `MAX_TRACKED = 16,384` entries.
- **`DENY_COMP` map:** Hash map of names whose action is `deny`: component rules, deny-class components and basenames, and slash-free `files` entries. The key is 32 bytes, NUL-terminated, so the name is at most 31 bytes. The value is `1`. At most 64 entries. A shared name is stored once. `kill` and `log` names are not inserted. A flag-only run leaves the map empty.
- **Miss/hit behavior:** Syscall probes (`exec*`, `open*`, `connect`) and `on_fork` check `tid` first and fall back to `tgid` if the task is not the thread-group leader. `on_exit` checks **only** `tid` and removes that key.
- **`Event` record:** Fixed `256`-byte `#[repr(C)]` struct (`align 8`) written to a `256 KiB` per-CPU ring buffer (`EVENTS`), carrying `ts_ns`, `pid`, `tid`, `ppid`, `root_pid`, `uid`, `kind`, `flags`, `aux`, `comm[16]`, and `target[200]`.
- **Target capture limits:** File/exec paths are copied up to 200 bytes (199 + NUL); `sockaddr` copies 16 bytes (`AF_INET`), 28 bytes (`AF_INET6`), or 64 bytes (`AF_UNIX`, 62 bytes of path).

---

## Quick Start

### Requirements

- **OS:** Linux with kernel BTF available at `/sys/kernel/btf/vmlinux` and readable tracefs (`/sys/kernel/tracing` or `/sys/kernel/debug/tracing`).
- **Toolchain:** Rust nightly (pinned in [`rust-toolchain.toml`](rust-toolchain.toml) with `rustfmt`, `clippy`, and `rust-src`) and `bpf-linker` on `PATH`.
- **Runtime privileges:** `CAP_BPF`, `CAP_PERFMON`, and `CAP_SYS_ADMIN` (typically `root` on a standard desktop) to load and attach eBPF programs.

### Build & Verify

```bash
# 1. Install bpf-linker
cargo install bpf-linker --locked

# 2. Run fast userspace checks (fmt, clippy, unit tests — no root required)
./scripts/check.sh

# 3. Build the release daemon (compiles and embeds asprey-ebpf)
cargo build --release -p asprey

# 4. Run the root-only live smoke test (observation only, no --enforce)
sudo ./scripts/smoke.sh
```

Run Asprey interactively against the built-in agent catalog:

```bash
sudo ./target/release/asprey --auto
```

Or attach to a specific PID with a JSON log file and live terminal status row:

```bash
sudo ./target/release/asprey --pid <agent-pid> --log-file /tmp/asprey.json --status
```

Stop cleanly with `Ctrl-C` (`SIGINT`), which finishes the status row, prints final counters, logs `detaching`, and drops the probe links.

### Running as a Systemd Service

Running `asprey` with no selector flags reads `/etc/asprey/config.yml`. When that file is missing, the daemon follows [`configs/example.yml`](configs/example.yml), which is compiled into the binary. The example enables `auto`, which on a boot run follows `/etc/asprey/agents.json` (seeded from the compiled catalog when the file is missing), `--alerts-only`, `enforce: true`, and logs JSON events to `/var/log/asprey/events.json`:

```yaml
auto: true
alerts_only: true
enforce: true
log_file: /var/log/asprey/events.json
actions:
  sensitive_components: deny
  sensitive_component_prefixes: log
  sensitive_basenames: log
  sensitive_suffixes: kill
  sensitive_component_paths: kill
  unexpected_exec: log
  metadata_endpoint: log
  unusual_connect: log
# Deny on this list is a name with no '/'. That name goes into DENY_COMP.
# credentials, secrets.json, and .envrc stay alerts through the basename
# class. .netrc is already a denied component and is stored once.
files:
  - path: "id_rsa"
    action: deny
  - path: "id_dsa"
    action: deny
  - path: "id_ecdsa"
    action: deny
  - path: "id_ed25519"
    action: deny
  - path: ".netrc"
    action: deny
  - path: ".pgpass"
    action: deny
  - path: ".npmrc"
    action: deny
  - path: ".pypirc"
    action: deny
  - path: ".git-credentials"
    action: deny
  - path: ".htpasswd"
    action: deny
  - path: "kubeconfig"
    action: deny
  - path: "service-account.json"
    action: deny
policy:
  sensitive_components:
    - ".ssh"
    - ".aws"
    - ".gnupg"
    - ".netrc"
    - ".kube"
    - ".docker"
    - ".azure"
    - ".password-store"
    - ".secrets"
  sensitive_component_prefixes:
    - ".env"
  sensitive_basenames:
    - "id_rsa"
    - "id_dsa"
    - "id_ecdsa"
    - "id_ed25519"
    - "credentials"
    - "credentials.json"
    - "credentials.yml"
    - "credentials.yaml"
    - "secrets.json"
    - "secrets.yaml"
    - "secrets.yml"
    - ".netrc"
    - ".pgpass"
    - ".npmrc"
    - ".pypirc"
    - ".git-credentials"
    - ".htpasswd"
    - ".envrc"
    - "kubeconfig"
    - "service-account.json"
  sensitive_suffixes:
    - "/etc/shadow"
    - "/etc/gshadow"
    - "/etc/sudoers"
    - "/etc/sudoers.d"
  sensitive_component_paths:
    - ".config/gh"
    - ".config/gcloud"
    - ".local/share/keyrings"
  alert_exec_basenames:
    - "nc"
    - "ncat"
    - "netcat"
    - "socat"
    - "nmap"
    - "tcpdump"
    - "mitmproxy"
    - "ngrok"
    - "chisel"
    - "proxychains"
    - "proxychains4"
    - "masscan"
  metadata_addrs:
    - "169.254.169.254"
    - "169.254.170.2"
    - "fd00:ec2::254"
  unusual_ports:
    - 4444
    - 1337
    - 31337
```

`sensitive_components` is `deny`. Those nine names are denied inside the syscall. The `files` list denies the key filenames `id_rsa`, `id_ed25519`, `kubeconfig`, and the rest of that list, also inside the syscall. `credentials`, `secrets.json`, and the `.env` prefix stay alerts. A suffix such as `/etc/shadow` and a component path such as `.config/gh` are `kill`. The three medium classes stay alerts. `policy:` holds the lists. The section replaces the compiled lists and does not merge. An `actions` run keeps `sensitive_components`, so a name added there is denied. A machine file that still lists `rules` and omits `actions` keeps those component rules. A machine file that omits `policy:` keeps the compiled lists. Do not install this file until the deny hooks attach on that kernel.

Install the binary, config, and [`packaging/asprey.service`](packaging/asprey.service):

```bash
sudo install -d /etc/asprey /usr/local/bin
sudo install -m 0644 configs/config.yml /etc/asprey/config.yml
sudo install -m 0755 target/release/asprey /usr/local/bin/asprey
sudo install -m 0644 packaging/asprey.service /etc/systemd/system/asprey.service
sudo systemctl daemon-reload
sudo systemctl enable --now asprey
```

Verify with `systemctl status asprey` or `journalctl -u asprey`.

---

## Targeting Agents & CLI Reference

Passing any selector flag (`--pid`, `--name`, `--cgroup`, or `--auto`) skips `/etc/asprey/config.yml` and the example. Multiple selectors are **OR'd** together, and repeatable flags can be passed multiple times. On each `/proc` rescan, Asprey also pulls in any existing task whose parent chain reaches a matched process within 32 steps (excluding Asprey's own PID).

### Built-in Agent Catalog (`--auto`)

| ID | Match Rule (case-sensitive) |
| --- | --- |
| `claude-code` | `comm` or executable basename equals `claude` |
| `agy` | `comm` or executable basename equals `agy` |
| `codex` | `comm` or executable basename equals `codex` |
| `grok` | `comm` or executable basename equals `grok`, or executable basename starts with `grok-` |
| `cursor` | `comm` or executable basename equals `cursor` or `cursor-agent` |

At startup with `--auto`, Asprey also scans `PATH` and `$HOME/.local/bin` and logs `agent installed id=… path=…` on `stderr` for discovered binaries (this logs installation presence only and does not track non-running binaries until a process appears).

### CLI Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--pid <TGID>` | none | Follow thread-group ID (repeatable; `0` is rejected). |
| `--name <TEXT>` | none | Exact match on trimmed `/proc/<pid>/comm` or executable basename (repeatable). |
| `--cgroup <TEXT>` | none | Case-sensitive substring match on `/proc/<pid>/cgroup` (repeatable). |
| `--auto` | off | Include the built-in AI agent catalog in the selector. |
| `--policy <FILE>` | built-in | Load a JSON policy file that **replaces** the built-in rule lists. |
| `--log-file <FILE>` | `stdout` | Append JSON event lines to `<FILE>` (created if missing, never truncated). |
| `--alerts-only` | off | Emit JSON lines only when `alerts` is non-empty (overrides `--all-events`). |
| `--all-events` | off | Include noisy opens (shared libraries, `/proc`, `/sys`, `/dev`, locale data). |
| `--discover-ms <N>` | `1000` | `/proc` rescan interval in ms (values below `200` are raised to `200`). |
| `--stats-ms <N>` | `5000` | Periodic counter log interval on `stderr` in ms (`0` disables periodic lines). |
| `--status` | off | Draw a single live status row on `/dev/tty`. |
| `--status-ms <N>` | `200` | Minimum redraw interval for `WATCHING` detail updates in ms (floor `50`). |
| `--status-idle-ms <N>` | `2000` | Quiet duration before returning to `IDLE` in ms (floor `200`). |
| `--status-hold-ms <N>` | `5000` | Hold duration for `ALERT` and `BLOCKED` reasons in ms (floor `200`). |
| `--enforce` | off (flag run) | Log `enforce=on`. A `kill` rule sends `SIGKILL`. A built-in `sensitive_path` stays an alert. `deny` is not available on a flag-only run. |

---

## Detection Policy & Noise Filtering

### Alert Codes & Severities

| Alert Code | Severity | Trigger Condition |
| --- | --- | --- |
| `sensitive_path` | `high` | An `open`, `exec`, or `AF_UNIX` `connect` target matches a credential-like path rule. |
| `metadata_endpoint` | `high` | A `connect` target's host matches a configured metadata IP (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`). |
| `unexpected_exec` | `medium` | An `exec` basename matches a network-tool name (`nc`, `ncat`, `netcat`, `socat`, `nmap`, `tcpdump`, `mitmproxy`, `ngrok`, `chisel`, `proxychains`, `proxychains4`, `masscan`). |
| `unusual_connect` | `medium` | An IPv4 or IPv6 `connect` targets a configured unusual port (`4444`, `1337`, `31337`), including localhost. |

A `connect` event carries at most one alert, evaluated in priority order: `sensitive_path` (Unix socket) → `metadata_endpoint` → `unusual_connect`. An `exec` can carry both `sensitive_path` and `unexpected_exec` (resulting in `high` severity).

### Path Matching Rules

Path matching operates case-sensitively on the raw syscall string (split on `/`) using five matchers defined in [`policies/default.json`](policies/default.json):

- **Components** (`sensitive_components`): `.ssh`, `.aws`, `.gnupg`, `.netrc`, `.kube`, `.docker`, `.azure`, `.password-store`, `.secrets`
- **Component prefixes** (`sensitive_component_prefixes`): `.env` (matches `.env`, `.env.local`, etc.)
- **Basenames** (`sensitive_basenames`): `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `credentials`, `credentials.json`, `credentials.yml`, `credentials.yaml`, `secrets.json`, `secrets.yaml`, `secrets.yml`, `.netrc`, `.pgpass`, `.npmrc`, `.pypirc`, `.git-credentials`, `.htpasswd`, `.envrc`, `kubeconfig`, `service-account.json`
- **Suffixes** (`sensitive_suffixes`): `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d`
- **Component paths** (`sensitive_component_paths`): `.config/gh`, `.config/gcloud`, `.local/share/keyrings`

### Custom Policy Files (`--policy`)

Passing `--policy <FILE>` **replaces** all built-in lists (it does not merge). Missing JSON keys default to empty lists, and unknown keys are rejected. An empty `{}` policy loads and matches nothing. The same keys sit under `policy:` in the shipped boot file. A `policy:` section in `/etc/asprey/config.yml` replaces the compiled lists the same way. A file that omits the key keeps them.

### Noise Filtering

In the default emit mode, `open` events are classified as `noise` and suppressed from JSON output when they are non-alerting opens of `/proc/...`, `/sys/...`, `/dev/...`, library directories (`/usr/lib/`, `/usr/lib64/`, `/lib/`, `/lib64/`), locale directories, `.so` / `.so.*` files, `ld.so.cache`, or `locale-archive`. Use `--all-events` to emit noise, or `--alerts-only` to emit only events with non-empty `alerts`.

---

## Enforcement (`--enforce`)

Enforcement is **off** on flag-based runs unless `--enforce` is passed. The example and the shipped boot file set `enforce: true`. They deny the nine credential components and the key filenames in `files`, kill on a suffix or a component path, and log the other classes. `credentials` and `secrets.json` stay alerts.

- **`deny`:** The LSM hook returns `EPERM`. The process stays up. Stderr logs `denied action=deny errno=EPERM`, then the `detection` line. `events_enforced` does not increase. The status row is `BLOCKED`.
- **`kill`:** `SIGKILL` the thread group after the ring record. On the shipped file this is `sensitive_suffixes` and `sensitive_component_paths`. A `rules` or `files` entry whose action is `kill` does this too. A class set to `log` stays an alert, including when `enforce` is on.
- **`log`:** The call finishes. Stderr gets the `detection` line. High severity is `ALERT`.
- **How it works:** After `interpret` classifies the event in userspace, `terminate_group` calls `kill(pid, SIGKILL)` on the event's thread-group ID (`pid`).
- **Fail-safe gating (`enforce_gate`):** Before signaling, Asprey refuses to kill PID `0`, PID `1`, or its own PID, and verifies that a non-zero `TRACKED` `starttime` still matches `/proc/<pid>/stat` to guard against PID reuse. If gated or if `kill` fails, Asprey logs `enforced fallback=alert-only reason=…` on `stderr` and leaves the event as an `ALERT`.
- **Important caveat:** Because probes attach at `sys_enter` and the ring buffer is read asynchronously, the syscall has usually already entered/completed before `SIGKILL` is delivered; enforcement stops the process from continuing, but does not undo the syscall itself.

---

## Outputs & Terminal Status

### JSON Event Stream (`v: 2`)

Events are written as newline-delimited JSON to `stdout` or `--log-file`:

```json
{"v":2,"ts_ns":0,"kind":"open","action":"open","pid":11,"tid":11,"ppid":10,"root_pid":10,"uid":1000,"comm":"bash","target":"/home/a/.ssh/config","access":"read","flags":0,"aux":0,"interest":"high","severity":"high","alerts":["sensitive_path"],"ancestors":"10:claude/11:bash"}
```

Key fields include `ts_ns` (monotonic `bpf_ktime_get_ns`), `kind`/`action` (`fork`, `exec`, `exit`, `open`, `connect`, `other`), `pid`/`tid`/`ppid`/`root_pid`, `uid`, `comm`, `target`, `access` (`read`, `write`, `rdwr`, `exec`, `connect`, `fork`, `exit`, `other`), `interest` (`high`, `medium`, `low`, `noise`), `severity` (`high`, `medium`, or `null`), `alerts`, and root-first `ancestors`.

### Stderr Logs & Counters

When stderr is not a terminal, operational logs go to `stderr` via `env_logger` (default `info`; override with `RUST_LOG=warn` or `RUST_LOG=debug`). `scripts/smoke.sh` uses that path and matches the word `attached`.

A terminal at least 16 rows and 56 columns draws the frame instead. The frame fills that terminal, and a resize draws it again. Each card is one live agent: its name, how many children are alive, and one action line. A deny, a kill, or an alert holds that line, then it falls back to the last command. Ordinary opens stay off the card. Policy, rule, tracking, and counter lines stay off the frame. Redirect stderr to keep them. A smaller terminal prints `❯ asprey  ·  agent watch` and scrolling panels. After the frame restores the primary screen it prints `finished`, then the counter line and `detaching`.

```
  asprey                          ▌ WATCHING
  ▰▰▰▰▰▱▱▱▱▱
  ────────────────────────────────────────────
  ╭─ agents ───────────────────────────────╮
  │ ❯ agy                         4 alive  │
  │     ✘ deny    …/test/ssh.txt           │
  │   claude                      2 alive  │
  │     ❯ exec    /usr/bin/git             │
  ╰────────────────────────────────────────╯
  ❯ watch    ✔ clear    ✘ deny    ⚠ warn
```

With `--status`, the header chip is the status phase. Without it, the header shows the newest report word and does not invent a phase. JSON `"v"` stays 2.

Operational lines:

- `detection severity=… alerts=… action=…` (at `warn`) for every non-empty `alerts` hit.
- `denied action=deny errno=EPERM …` (at `warn`) when a component rule denied the call, then the `detection` line.
- `enforced action=kill signal=KILL …` or `enforced fallback=alert-only reason=…` (at `warn`) when the resolved action is `kill`.
- `tree track`, `tree fork`, `tree exec`, `tree exit`, `tree reparent`, `tree reuse`, `tree comm` (and `tree seen` / `tree prune` at `debug`).
- Periodic and shutdown counters: `events_received`, `events_logged`, `events_suppressed`, `events_malformed`, `alerts_high`, `alerts_medium`, `events_enforced`, `tracked_tasks`, `tree_nodes`, `tree_alive`, `emitted`, `dropped`, `map_full`.

### Live Terminal Status (`--status`)

When `--status` is set (requires a controlling terminal at `/dev/tty`), Asprey renders a single rewritten status row. When the wide-terminal frame owns that tty, the header chip is this row and the last line is not also drawn.

| Phase | Meaning | Example Detail |
| --- | --- | --- |
| `IDLE` | No attributed event within `--status-idle-ms` | `no recent activity` |
| `WATCHING` | Recent non-high-severity activity (including medium alerts and noise) | `exec /usr/bin/git`, `read /tmp/notes.txt` |
| `ALERT` | High-severity hit (`sensitive_path` without kill, or `metadata_endpoint`) held for `--status-hold-ms` | `accessed ~/.ssh/id_rsa` |
| `BLOCKED` | A `deny` or a successful `kill`, held for `--status-hold-ms` (outranks `ALERT`) | `blocked access to ~/.ssh/id_rsa` |

---

## Known Limitations

- **Linux `x86_64` tracepoint offsets:** Offset constants (`FORK_CHILD_PID_OFF = 20`, `SYSCALL_ARGS_OFF = 16`, etc.) are compiled in and checked against tracefs at startup rather than using CO-RE relocations; non-`x86_64` or older kernels with differing layouts will refuse to attach.
- **Non-canonical paths & no content inspection:** Symlinks, `..` traversal, directory-fd relative paths that omit sensitive components, and paths exceeding 199 bytes (or 62 bytes for `AF_UNIX`) are not canonicalized or recovered.
- **No DNS or payload visibility:** `connect` captures only the raw `sockaddr` (IP/port or Unix socket path), not DNS names. `read`, `write`, `mmap`, `unlink`, `bind`, and `accept` are not probed.
- **Capacity & PID namespace:** `TRACKED` holds up to `16,384` thread IDs and `EVENTS` is `256 KiB` per CPU; overflows increment `map_full` or `dropped`. PIDs are in the daemon's namespace without container PID translation.
- **Clean shutdown on `SIGINT` only:** `SIGTERM` and `SIGHUP` are not caught by the `ctrlc` handler; the kernel still detaches probes on fd close, but final counters and `detaching` logs are skipped.

---

## Documentation

| Guide | Contents |
| --- | --- |
| [docs/usage.md](docs/usage.md) | Complete CLI flags, boot configuration, agent targeting, enforcement manual checks, JSON schema, and `--status` rules |
| [docs/architecture.md](docs/architecture.md) | Kernel/userspace split, eBPF probe details, `ProcTree` state machine, event flow, and design trade-offs |
| [docs/events-and-detection.md](docs/events-and-detection.md) | Probe capture details, rule matching semantics, noise filter rules, and false-positive/gap analysis |
| [docs/development.md](docs/development.md) | Toolchain setup, test commands, crate layout, and how to add new rules or probes |
| [AGENT.md](AGENT.md) | Engineering contract for AI agents modifying this repository |
| [TODO.md](TODO.md) | Open task cards |

---

## License

This project is a prototype. The Rust workspace is licensed under `MIT OR Apache-2.0`. The Apache-2.0 text is [LICENSE-APACHE](LICENSE-APACHE). The embedded eBPF object carries a `Dual MIT/GPL` license section as required by the Linux kernel.
