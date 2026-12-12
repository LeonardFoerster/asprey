# Asprey — agent instructions

Product name: **Asprey**. Binary, clap name, and crate names stay `asprey`, `asprey-common`, `asprey-core`, `asprey-ebpf`. Version `0.1.0`. Workspace license `MIT OR Apache-2.0`. The eBPF object license section is the 13-byte string `Dual MIT/GPL`.

This file is the contract for an agent changing the tree. The guides under `docs/` are the human manuals. Read the guide that matches the change, then edit. If this file and a guide disagree, fix both in the same change. If either disagrees with the source, the source wins, and the write-up is corrected in that change.

Do not rename crates unless that is the task. Do not add a policy language, a graphical UI, DNS recovery, path canonicalization, container pid translation, or a non-Linux target as a drive-by.

## Read this first

| Before you… | Read |
| --- | --- |
| Change a flag, the policy file, enforcement wording, or the JSON line | [docs/usage.md](docs/usage.md) |
| Move code, change startup order, or touch attribution | [docs/architecture.md](docs/architecture.md) |
| Change what a probe records or how a rule matches | [docs/events-and-detection.md](docs/events-and-detection.md) |
| Add a rule, an event kind, or a crate module | [docs/development.md](docs/development.md) |
| Describe current behavior to a person | [README.md](README.md) and [docs/README.md](docs/README.md) |
| Start a session | [TODO.md](TODO.md) |

A documented limitation is not a bug to fix in passing. The last section lists the ones agents are most likely to "correct."

## How a session works

1. Take the lowest numbered open card in [TODO.md](TODO.md), or the slice the human named. The card's use case is the task. Do not widen it.
2. Name the layer (`asprey-common`, `asprey-ebpf`, `asprey-core`, `asprey`, docs). List non-goals for this change.
3. If the layer is unclear, or the change is on the ask-first list below, ask the human before editing.
4. For behavior in `asprey-core`, write or adjust the unit test first. The test states the acceptance criterion. Then make it pass.
5. Keep the diff inside the files the task needs. A cleanup of a neighboring function is a different task.
6. Run the fast check. Format and lint the Rust you touched.
7. If a flag, JSON field, policy key, alert code, probe, or user-visible sentence changed, update the matching guide and the root `README.md` in the same change.
8. Report what you ran. A green `asprey-core` test does not mean the daemon attached.

Open work is [TODO.md](TODO.md). One session takes one open card. Parked items are not work. Do not pick the next feature from the limitations list or from the parked list.

## Repository map

```
asprey-ebpf     tracepoints, plus LSM hooks when a rule is deny.
                Miss path: previous LSM retval, then tid lookup, else tgid lookup, return.
asprey-common   repr(C) Event (256 bytes), TrackedProc, Counters, DENY_KEY_LEN, deny offsets. no_std.
asprey-core     policy, rules, tree, /proc, track plans, decode, tracefs check, deny BTF check, status source, enforce gate, boot file. No aya.
asprey          daemon: CLI, load, DENY_COMP fill, ring loop, JSON, stderr, optional tty, optional SIGKILL.
policies/default.json   mirror of Policy::builtin(). Not opened unless --policy points at it.
configs/config.yml      shipped boot file. Nine deny rules. Not opened unless no selector flag is set; the daemon reads /etc/asprey/config.yml.
scripts/smoke.sh        root observation check. --pid run. Does not pass --enforce. Does not load the boot file.
```

`asprey-ebpf` is not a default workspace member. Both that package and the daemon declare a binary named `asprey`. The host binary is the `asprey` package. Do not `cargo run -p asprey-ebpf`.

Dependency direction:

```
asprey-ebpf  →  asprey-common, aya-ebpf
asprey-core  →  asprey-common
asprey       →  asprey-common, asprey-core, aya, libc, clap
```

`asprey-common` does not depend on the other crates. `asprey-core` does not depend on `aya`, the daemon, or the probes. The daemon does not reach into private `asprey-core` modules. Probes do not call userspace policy.

`TRACKED` (thread id → `{root_tgid, ppid, starttime}`) is the attribution source. `ProcTree` exists so a line can show `pid:comm/pid:comm`. The kernel map decides whether a task is followed. The userspace tree explains lineage.

## Where a change goes

| The code… | Lives in |
| --- | --- |
| Shared record layout, kind numbers, trace offsets, map and ring sizes | `asprey-common/src/lib.rs` |
| Probe body, miss path, user-memory copy, LSM hooks, kernel-memory reads | `asprey-ebpf/src/main.rs` |
| Attach list, map names, capability error text | `asprey/src/load.rs` |
| CLI, scan loop, ring drain, stderr, counters, `kill` | `asprey/src/main.rs` |
| Painting `/dev/tty` | `asprey/src/status_out.rs` |
| Status phase and the line text | `asprey-core/src/status.rs` (`StatusTracker::sample`) |
| Policy schema, built-in lists, `Policy::alerts` | `asprey-core/src/policy.rs` and `policies/default.json` |
| JSON line and the noise filter | `asprey-core/src/observe.rs` |
| Ancestry, pid reuse, prune | `asprey-core/src/proctree.rs` |
| `/proc` scan and the selector | `asprey-core/src/discover.rs` |
| Built-in agent catalog for `--auto`, and which installed paths count | `asprey-core/src/agents.rs` (`include_known_agents`, `installed_agents`). The daemon ORs the catalog into the selector, lists `PATH` and `$HOME/.local/bin`, and writes the stderr lines. |
| Keep, stamp, and remove for one `TRACKED` value or one seed | `asprey-core/src/track.rs` (`plan_reconcile`, `plan_sync_seed`). The daemon applies the plan and writes the stderr line. |
| sockaddr formatting | `asprey-core/src/decode.rs` |
| Tracefs offset check, and the deny BTF member check | `asprey-core/src/layout.rs` (`validate_trace_formats`, `validate_deny_layout`) |
| Whether the resolved action is a kill | `asprey-core/src/enforce.rs` (`enforcement_action`). Terminate only for `RuleAction::Kill` |
| Component action order | `asprey-core/src/rules.rs` (`resolve_decision`, `resolve_action`). One walk. `deny` beats `kill` beats `log` |
| Boot file parse and flag override | `asprey-core/src/config.rs` (`parse_config`, `resolve`). The daemon reads `/etc/asprey/config.yml` and applies the result. `rules` is the component source on that run |

A new `asprey-core` module is `src/<name>.rs`, a private `mod` in `lib.rs`, and a `pub use` of what the daemon should call. Keep `aya` out of that crate.

Put a business rule next to the data it constrains: path match rules in `Policy`, the component action in `resolve_decision`, tree life rules in `ProcTree`, the keep/stamp/remove choice in `plan_reconcile` and `plan_sync_seed`, the kill decision in `enforcement_action`, the status phase in `StatusTracker`. The daemon orchestrates those results. It does not grow a second matcher. `DENY_COMP` is the kernel match for `deny` only.

Do not add a trait for every type. `discover` already takes a `proc_root: &Path`. That path is the seam. Add a port when a test double or a second real implementation needs it. `reconcile` and `sync_seed` in `asprey/src/main.rs` apply `plan_reconcile` and `plan_sync_seed` from `asprey-core` to the Aya `TRACKED` map and write the stderr line.

`status.rs`, `proctree.rs`, and `main.rs` are already large. New behavior is a named function with a test in the crate that owns the decision. A file split is its own task.

## Kernel path

Every open, exec, connect, fork, and exit on the machine enters a probe. On a miss the probe returns. It does not copy user memory, write the ring, run policy, log, allocate, or signal. Fork and the syscall probes look up the current thread id and, when that misses and the thread is not the leader, the thread-group id. Exit looks up only the exiting tid.

Copy user memory only after the lookup hits. Paths are at most `TARGET_LEN` (200). `sockaddr` is 16 bytes (`AF_INET`), 28 (`AF_INET6`), or 64 (`AF_UNIX`). A failed path read emits no event and does not increment `dropped`. Connect still emits when the family read succeeded and the rest of the copy failed. Userspace then formats `af0`, because the family was stored in `flags` and `target` stayed zero. Exit does not fall back to the leader. Only that tid is removed.

When a rule is `deny`, three LSM programs also run for tracked tasks: `lsm_file_open`, `lsm_bprm_check`, `lsm_sk_connect`. A previous non-zero LSM return is returned unchanged, before the `TRACKED` lookup, so a miss cannot undo another denial. A miss returns 0 and does not walk a dentry or read a sockaddr. After a hit the program reads kernel memory with `bpf_probe_read_kernel` and returns `-EPERM` when a component is in `DENY_COMP`. It does not copy user memory, write the ring, signal, or rewrite syscall arguments. The open and exec walks follow `d_parent` at most 40 names. A name longer than 31 bytes is not a key. The 40-name bound allows the call. `socket_connect` looks up components of a non-abstract `AF_UNIX` path and does not walk dentries. `bpf_d_path` is not a substitute. A flag run and a kill/log-only run do not call `Lsm::load`.

Program names are at most 15 characters: `on_fork`, `on_exit`, `on_exec`, `on_execat`, `on_open`, `on_open2`, `on_connect`, `lsm_file_open`, `lsm_bprm_check`, `lsm_sk_connect`. The eBPF panic handler loops. Do not allocate there.

`RING_BUF_BYTES` (256 KiB), `MAX_TRACKED` (16,384), and `MAX_DENY_COMPONENTS` (64) are part of the overhead story. Do not raise them quietly.

## Shared records

All types in `asprey-common` are `repr(C)`, have no pointers, and have no padding. Sizes are asserted.

| Item | Value |
| --- | --- |
| `Event` | 256 bytes, align 8. `comm` at offset 40, `target` at offset 56 |
| `TrackedProc` | 16 bytes: `root_tgid`, `ppid`, `starttime` |
| `Counters` | 24 bytes: `emitted`, `dropped`, `map_full` |
| `COMM_LEN` | 16, including the trailing NUL |
| `TARGET_LEN` | 200, so one event fits in the 512-byte eBPF stack |
| `KIND_*` | `fork` 1, `exec` 2, `exit` 3, `open` 4, `connect` 5. Anything else is the name `other` |
| `FORK_CHILD_PID_OFF` | 20, size 4. Not CO-RE |
| `SYSCALL_ARGS_OFF` | 16. First per-syscall argument. `filename` is at 24, `flags` at 32. Six slots span 48 bytes. |
| `DENY_KEY_LEN` | 32. Size-asserted. Component text is at most 31 bytes |
| `MAX_DENY_COMPONENTS` | 64. Asserted |
| `FILE_F_PATH_OFF` | 64. Not CO-RE |
| `PATH_DENTRY_OFF` | 8 |
| `DENTRY_PARENT_OFF` | 24 |
| `DENTRY_NAME_OFF` | 32 |
| `QSTR_NAME_OFF` | 8 |
| `BINPRM_FILE_OFF` | 88 |

`Event` fields are `ts_ns`, `pid`, `tid`, `ppid`, `root_pid`, `uid`, `kind`, `flags`, `aux`, `comm[16]`, `target[200]`. Kind numbers live once, next to `kind_name`. A size or offset change updates the asserts. A JSON field added or renamed bumps `"v"` in `to_json_line` and [docs/usage.md](docs/usage.md). The line is `"v": 2` today.

`FORK_CHILD_PID_OFF` is 20 and `SYSCALL_ARGS_OFF` is 16. They are not CO-RE and they are not `cfg`'d on `target_arch`. `validate_trace_formats` must refuse a mismatch before load. It checks `child_pid` in the fork format, and `filename` at byte 24 and `flags` at byte 32 in `sys_enter_openat`. That file names each argument. A field called `args` is the raw syscall event, and a match on that name would not describe the record the probes attach to. A wrong `child_pid` offset would poison `TRACKED`.

The deny member offsets are not CO-RE either. `validate_deny_layout` reads vmlinux BTF and refuses LSM attach when `file.f_path`, `path.dentry`, `dentry.d_parent`, `dentry.d_name`, `qstr.name`, or `linux_binprm.file` disagree. `f_path` and `d_name` sit in anonymous unions. The check runs only when a rule is `deny`, and it runs before `Ebpf::load`. `[u8; DENY_KEY_LEN]` is already `aya::Pod` in aya 0.14. Do not add a key newtype for that. The eBPF crate does not enable the `user` feature.

The `user` feature on `asprey-common` is what implements `aya::Pod`. The daemon turns it on. The eBPF crate does not.

## Userspace path

Startup order in `asprey/src/main.rs`:

1. Parse the CLI. With no `--pid`, `--name`, `--cgroup`, or `--auto`, read `/etc/asprey/config.yml` and refuse to attach if it is missing, unreadable, or invalid. A selector flag ignores that file, so `scripts/smoke.sh` does not pick up `enforce: true` from it. Then reject `--pid 0`, an empty `--name` or `--cgroup`, and an empty selector. This happens before the logger and before `/dev/tty` is opened. `--auto`, from the flag or the file, fills the selector from the catalog.
2. If `--status`, open `/dev/tty` before load. Failure returns without attaching.
3. Load `--policy` when that flag is set. Otherwise use a `policy` section from the boot file, or `Policy::builtin()` when the section is omitted. A selector-flag run does not read the boot file. Capture `selector_present` before `resolve` moves the flags. When it is false, clear `sensitive_components` after the policy load so the file's `rules` are the only component source. A `policy:` section cannot put that list back. Log the policy line (`components`, `basenames`, `exec_names`, `metadata_addrs`, `unusual_ports`, `emit_mode`) after the clear. If `--status`, log `status tty` with the timer values after the floors below. Then log `enforce=off` or `enforce=terminate class=sensitive_path`. When `run.rules` is non-empty, log `rule path=<component> action=<deny|kill|log>` once per rule. With `--auto`, log `auto agents=…`. Then log `agent installed id=… path=…` for each catalog binary on `PATH` or `$HOME/.local/bin`. One `read_link` hop, the same id once, and the install is not a root. Those lines are before the tracefs check.
4. Read the tracefs format files. Refuse to attach on mismatch. Nothing is loaded yet.
5. Call `load(attach_lsm)`. `attach_lsm` is true when any rule has action `deny`. The function raises `RLIMIT_MEMLOCK` to infinity first. Failure of that call is a debug log and does not stop startup. When `attach_lsm` is true, it reads `/sys/kernel/security/lsm` and requires a whole entry `bpf`, then `validate_deny_layout` on `/sys/kernel/btf/vmlinux`, and only then loads the object. It attaches every tracepoint. It calls `Lsm::load` and `attach` for the three deny programs only when `attach_lsm` is true. A failure returns before the daemon stays attached and names the program or `bpf`. Earlier links from this process are dropped with the object. There is no fallback to `kill`.
6. `fill_deny` inserts only `deny` components into `DENY_COMP` (key bytes plus a trailing NUL, value `1`) before the JSON writer and before the first `/proc` scan. A failed insert names the component and returns. Do not scan with a partial map. A flag run leaves the map empty.
7. Open the JSON writer (`log_file` from the boot file, or `--log-file`, otherwise stdout). This is after attach. If the open fails, the probes drop with the process and `detaching` is not logged.
8. Install the `ctrlc` handler. SIGINT only.
9. Scan `/proc`, fill `TRACKED`, and log `tree track` for each new key. Then log `attached; watching for agent activity`. If the tree is empty, log `no process matched the selector yet; rescanning` after that line and before the first status paint.
10. Drain the ring until the flag clears or the log pipe breaks.
11. On a clean return, end the status row, print counters, log `detaching`, and drop the links.

Timer floors are applied with no extra log line. `--discover-ms`, `--status-idle-ms`, and `--status-hold-ms` below 200 become 200. `--status-ms` below 50 becomes 50. The ring poll waits 200 ms, or `min(effective --status-ms, 200)` when `--status` is set. `--stats-ms 0` skips the periodic counter line. A clean shutdown still prints the summary. If both `--alerts-only` and `--all-events` are set, alerts-only wins.

For one ring record the daemon already does this, in this order:

1. A record shorter than 256 bytes increments `events_malformed`, is logged as `dropped a short ring-buffer record`, and is not interpreted. It does not increment `events_received`. A longer record is kept. `event_from_bytes` copies the first 256 bytes.
2. `interpret` updates the tree, runs `Policy::alerts`, and chooses interest and emit. Tree updates are logged here.
3. For an open, an exec, or a unix connect whose path after `unix:` is non-empty, `resolve_decision` chooses the action. `builtin_sensitive` is true when the alerts already contain `sensitive_path`, and that is computed before a component-rule alert is added. A component hit calls `record_component_match`, which adds `sensitive_path` at high severity and recomputes interest and emit. Then: `deny` logs `denied action=deny errno=EPERM`, does not call `terminate_group`, does not increment `events_enforced`, and passes `blocked: true`. `kill` runs `terminate_group`. `blocked` is true only when the signal is sent, and `events_enforced` increments on success. `log` and `None` do not signal, and `blocked` is false. The denied or enforced line is logged here, before the detection line.
4. With `--status`, `StatusTracker::observe` takes the same observation, including whether step 3 set `blocked`. The row is painted from `sample`. Passing `blocked: true` is what makes the row `BLOCKED`.
5. A non-empty alert list produces a stderr `detection` line.
6. An emitted event is one JSON object per line.

`--alerts-only` changes emit. It does not turn deny or kill off. The JSON object has no enforcement field. `kind` and `action` are both `kind_name` of the event. Dropping or renaming either one bumps `"v"`.

JSON is the data stream. `log` / `env_logger` is stderr only. `RUST_LOG` filters stderr, not the JSON lines. `RUST_LOG_STYLE` colors stderr records only. Stderr fields pass through `flat`, which turns whitespace into `_`. Do not do that to the JSON stream.

Release profile is `panic = "abort"`. The eBPF package keeps debug info (`debug = 2`, `codegen-units = 1`, `strip = false`) because the loader reads BTF. aya-build always compiles that package with `--release`.

Only SIGINT is handled. `ctrlc` is built without the `termination` feature, so SIGTERM does not run the detach log. The handler is installed with `SA_RESTART`, but Linux does not restart `poll`. The flag is read between polls.

## Attribution rules the tests lock

Break these only on purpose, and update the test and the docs.

- `--pid`, `--name`, `--cgroup`, and `--auto` are OR'd. `--name` is an exact match on trimmed `comm` or the executable basename. `--cgroup` is a substring. `--auto` adds the catalog: `claude` (not a version leaf), `agy`, `codex`, and `grok` or an exe basename prefix `grok-`. Comm `agent` alone does not match. `--auto` is off unless set.
- The parent walk stops at 32 steps. The daemon's own pid is omitted from the scan and is never a root. A walk may pass through it.
- Fork inserts `{ root_tgid, ppid: parent tgid, starttime: 0 }`. Starttime 0 is filled in on the next scan. It is not pid reuse. The stamp keeps `root_tgid` and `ppid`, including when the proc starttime is 0.
- A changed non-zero starttime removes the key and discards the userspace node. That is pid reuse. A task directory that is present but cannot be read leaves the key. A seed starttime of 0 still replaces a non-zero map value. An equal non-zero starttime does not rewrite `ppid` or `root_tgid`. On a stamp from a seed, `ppid` stays the map value, and `root_tgid` is copied from the seed only when the map value is 0.
- `task_dir` tries `/proc/<tid>` first, then `/proc/<ppid>/task/<tid>`. The stored `ppid` is the parent tgid.
- A new life is `died_ns != 0` and `ts_ns > died_ns`. Timestamp 0 never resurrects a pid.
- An exit is ignored only when the node is alive, `born_ns` and `ts_ns` are both non-zero, and `ts_ns` is older than `born_ns`. An exit timestamp of 0 still marks a live node dead and does not overwrite `died_ns`.
- A non-leader exit uses `tid` as the tree key. The leader stays alive.
- Lineage parent is the fork parent, or the first `/proc` sample. When `/proc` names a different parent, the daemon logs `tree reparent` and stores that parent on `reparent_ppid`. The same parent is not logged again. Ancestry does not follow that link.
- Ancestry is root-first, at most 32 steps. The string is `pid:comm/pid:comm`. `/`, `"`, and control characters in `comm` become `_`.
- Exec is the enter tracepoint, so a failed exec is included. Userspace sets `comm` to the basename of the requested path. A `/proc` refresh does not replace a stored exec path such as `/usr/bin/git` with the basename `git`. A root discovered from `/proc` is labeled with the executable basename.
- Prune drops dead tasks that are not ancestors of a live task, oldest death first. It runs above 4096 nodes or above 256 dead leaves. Live nodes and dead ancestors are kept. These caps are not CLI flags.
- `/proc/<pid>/stat` parsing starts after the last `)`, because `comm` may contain spaces and parentheses.

## Policy

Policy stays in userspace so the miss path stays a lookup and the rules can be tested without `CAP_BPF`.

Four codes, as `pub const` strings. Severity lives on `Alert`. The line's `severity` is `max_severity`.

| Code | Severity | When |
| --- | --- | --- |
| `sensitive_path` | high | An open, an exec, or a unix connect touches a credential-like path |
| `metadata_endpoint` | high | A connect whose formatted host is a configured metadata address |
| `unexpected_exec` | medium | An exec whose basename is on the network-tool list |
| `unusual_connect` | medium | An IPv4 or IPv6 connect to a configured port, including localhost |

Fork and exit do not alert. A connect is one choice, in this order: a sensitive unix path, else a metadata address, else an unusual port. An open can add `sensitive_path`. An exec can add `sensitive_path` and `unexpected_exec` together, and `severity` is then high. You do not recompute severity in the daemon.

The matcher sees the syscall string, or the formatted sockaddr. It does not canonicalize. Matching is case-sensitive. Empty path pieces are dropped.

- A component matches whole. `.ssh` matches `/home/a/.ssh/config`. It does not match a name that merely contains those letters.
- A component prefix matches the prefix, or the prefix plus `.` and a suffix. `.env` matches `.env.local`. `environment` is not an `.env` prefix. `.envrc` is a basename, not that prefix.
- A basename is the final component, compared whole.
- A suffix matches the end of the path, or the suffix followed by `/`. `/etc/sudoers.bak` is not `/etc/sudoers`. `/etc/sudoers.d/90-cloud` is under `/etc/sudoers.d`.
- A component path is a contiguous run of components. `.config/gh-other` is not `.config/gh`.

`format_sockaddr` emits `1.2.3.4:443`, `[2001::1]:80`, and `unix:/tmp/sock`. An abstract Unix socket becomes `unix:` with an empty path. Localhost on port 4444 is unusual. Port 9 is not. The built-in lists and the file schema are in [docs/events-and-detection.md](docs/events-and-detection.md) and [docs/usage.md](docs/usage.md).

`policies/default.json` must stay equal to `Policy::builtin()` (`shipped_policy_file_matches_builtin`). The daemon does not open that file unless `--policy` points at it. `--policy` replaces the lists. It does not merge. Missing keys load as empty lists. Unknown keys do not parse. A new `Policy` field needs `#[serde(default)]`. `deny_unknown_fields` stays.

An open is noise when the path is empty, is `/proc` or `/proc/…`, is `/sys` or `/sys/…`, starts with `/dev/`, starts with `/lib/`, `/lib64/`, `/usr/lib/`, or `/usr/lib64/`, ends with `.so` or contains `.so.`, starts with `/usr/share/locale/` or `/usr/lib/locale/`, or ends with `/ld.so.cache` or `/locale-archive`. Exact `/dev` is not noise. Alerts are never classified as noise. Noise opens are dropped in the default emit mode. `--all-events` and `--alerts-only` are the other modes.

### Add a detection rule

1. Extend `Policy::builtin` in `asprey-core/src/policy.rs`.
2. Mirror the same JSON in `policies/default.json`.
3. Match the case from `Policy::alerts`. Reuse an existing code or add a `pub const` next to `ALERT_*`, and set `Severity` on the `Alert`.
4. Add a unit test next to the other policy tests. Use fixture paths such as `/home/a/.ssh/config`. Do not paste a real home directory or a live hostname.
5. Run `cargo test -p asprey-core`.
6. Document the list in [docs/usage.md](docs/usage.md) and the match in [docs/events-and-detection.md](docs/events-and-detection.md).

A basename, prefix, suffix, component path, exec name, address, or port stays in userspace. A component action lives in the boot file and in `resolve_action`. Only `deny` is inserted into `DENY_COMP`. Do not add a second walker. Do not canonicalize paths in the matcher.

## Enforcement

The shipped boot file sets `enforce: true` and denies `.ssh`, `.aws`, `.gnupg`, `.netrc`, `.kube`, `.docker`, `.azure`, `.password-store`, and `.secrets`. A selector-flag run ignores that file. `--enforce` is off on that run unless the flag is set. The flag run keeps the built-in or `--policy` components. Their action is `kill` only when `enforce` is on, and `log` otherwise. That run cannot `deny` and does not attach the LSM programs.

`deny` returns `EPERM` from the LSM hook. The ring loop then logs `denied action=deny errno=EPERM` and sets `blocked`. It does not call `terminate_group` and does not increment `events_enforced`. `kill` and `log` do not fail the syscall. The tracepoints stay `sys_enter`. The ring is read later. JSON gains no field.

`enforcement_action` returns terminate only when the resolved action is `Kill`. `Deny`, `Log`, and `None` return `None`. A `sensitive_path` alert alone is not enough. That includes a component `log` and a component `deny`. A component `kill` does not consult `enforce`. A built-in sensitive path, including one that also has `unexpected_exec`, is `kill` only when `enforce` is on, which `resolve_action` already encodes. `metadata_endpoint`, `unexpected_exec` alone, and `unusual_connect` stay observations.

`terminate_group` reads the `TRACKED` starttime for the event's thread-group id (`pid`, not `tid`) and calls `enforce_gate`. On `Kill` it calls `kill(pid, SIGKILL)`, logs `enforced action=kill signal=KILL`, increments `events_enforced`, and marks the status sample `BLOCKED`. A skip or a failed `kill` logs `enforced fallback=alert-only` and leaves the sample unblocked, so that high-severity event stays `ALERT`. `blocked` is true only when the signal is sent.

The gate refuses pid 0, pid 1, and the daemon's own pid. When the stored starttime is non-zero it also refuses a missing `/proc/<pid>/stat` and a starttime that does not match. Starttime 0, or a missing `TRACKED` key, skips those two checks and the daemon still calls `kill`. The `/proc` read and the `kill` are not atomic.

Do not enforce metadata or medium alerts from this path. Do not signal from a probe. `events_enforced` counts successful `SIGKILL` only. `scripts/smoke.sh` does not pass `--enforce`. The live kill check is manual and is described in [docs/usage.md](docs/usage.md). The live deny check stays manual.

## Status

`--status` is off unless set. The row is not a `log` record and is not JSON.

`StatusTracker::sample` is the source. `asprey/src/status_out.rs` only paints `/dev/tty` and keeps its own `StatusCursor`. A later tray or agent reuses `sample`. It does not scrape the tty row and it does not add a socket, a file, or an HTTP channel.

Phases are `idle`, `watching`, `alert`, and `blocked`.

- `blocked: true` starts `BLOCKED` for the hold and outranks `ALERT`. The daemon passes that for a `deny` and for a `kill` that sent the signal. The same event does not also start `ALERT`. Another blocked sample replaces the text and restarts the hold. A `log` stays `ALERT`. Do not change `StatusTracker` detail strings for this.
- Otherwise high severity (`sensitive_path`, `metadata_endpoint`) starts `ALERT`. Medium stays `watching`.
- Any other attributed event refreshes `WATCHING` until the idle window passes. Noise refreshes that deadline and does not replace an existing watching detail. An empty watching detail becomes `agent activity`.
- Holds and the idle window use a strict less-than (`now < until`, and elapsed `< idle`).
- The detail string shortens a path under `HOME` and clips at 100 characters. Control characters in that detail become `_`. The JSON `target` stays the syscall string.
- `--log-file` keeps JSON text off the terminal. If stdout is still that tty, each JSON line clears the row and draws it again.

## Add an event type

1. Add a constant next to `KIND_*` in `asprey-common` and an arm in `kind_name`. Anything else is logged as `other`.
2. Add a short `#[tracepoint]` function in `asprey-ebpf/src/main.rs`. Call `tracked_for_current()` first and return 0 on a miss, unless you are deliberately matching the exit probe, which looks up only the tid. Copy user memory only after the lookup. Keep the program name at most 15 characters.
3. Add a `("name", "category", "tracepoint")` row to `PROBES` in `asprey/src/load.rs`. The name must match the function.
4. Reuse `prepare`, `emit`, and `emit_path` when the record is still an `Event`.
5. Teach `access_of` in `observe.rs`. `interpret` special-cases fork, exec, and exit. Anything else goes through `ProcTree::ensure`. `Policy::alerts` only matches open, exec, and connect until you extend it.
6. If the probe reads a new field from a tracepoint record, put the offset in `asprey-common` and extend `validate_trace_formats` so a mismatch refuses to attach. Do not convert the existing offsets to CO-RE in passing.
7. If the JSON object gains or renames a field, bump `"v"` in `to_json_line` and update [docs/usage.md](docs/usage.md).

Changing `Event`, `TrackedProc`, or `Counters` means updating the size and offset asserts. Both sides compile `asprey-common`. Keep the types free of pointers and padding.

## Checks

Toolchain: nightly, from `rust-toolchain.toml`, with `rustfmt`, `clippy`, and `rust-src`. `bpf-linker` must be on `PATH` to build the eBPF object. `asprey/build.rs` calls `aya_build::build_ebpf`. `AYA_BUILD_SKIP=1` skips that compile and does not produce a runnable daemon by itself.

Fast check. No root, no eBPF load:

```bash
./scripts/check.sh
```

That script runs these three commands, in this order:

```bash
cargo fmt -p asprey-core -p asprey-common -- --check
cargo clippy -p asprey-core -p asprey-common -- -D warnings
cargo test -p asprey-core
```

Tests live in the same file under `#[cfg(test)]`. They cover policy (including `policies/default.json` against `Policy::builtin()`), component rules and `resolve_action`, which resolved action `enforcement_action` terminates, the kill gate, ancestry, re-parent, pid reuse, exit-before-fork, prune, `/proc` stat, descendant discovery, sockaddr formatting, the JSON line, the tracefs accept/reject check, the synthetic deny-layout accept/reject check, the known-agent catalog (`--auto`) and the installed-path report, the status tracker, one check that `interpret`, `resolve_action`, `enforcement_action`, and `StatusTracker` agree on a flag-run kill and on a boot-file `deny`, the track-map plans (`plan_reconcile`, `plan_sync_seed`), and the boot file (`parse_config`, `resolve`, including the nine shipped `deny` rules, a list over the cap, and that a selector flag ignores a file that sets `enforce`). There are no tests in `asprey` or `asprey-ebpf`. `./scripts/check.sh` does not attach the LSM programs. The host `vmlinux` test is `#[ignore]` and is not part of that script.

The script lints `asprey-core` and `asprey-common` only. The daemon crate and the eBPF crate need a separate, explicit request. Clippy on `asprey` builds the eBPF object.

Release binary:

```bash
cargo build --release -p asprey
```

Live observation check, after that build, as root:

```bash
sudo ./scripts/smoke.sh
```

It expects an exec of `/bin/echo`, an open of a `.ssh/config` with `sensitive_path`, and a connect to `127.0.0.1:9`, then samples `open` overhead. Success prints `smoke ok`. It does not fail the run on the overhead percentage. It does not pass `--enforce`.

Do not claim the daemon attaches, that smoke passed, or that a kill landed unless that command was run in this session and its output said so. `asprey-core` cannot show a verifier rejection or a BTF load error.

## Code conventions

- Daemon errors are `anyhow::Result`. Core returns `Result<_, String>` or `serde_json::Error`. Do not unwrap in the daemon.
- `asprey-core` modules are private. Re-export from `lib.rs`. The daemon imports the crate root only.
- Comments explain a constraint (layout, ordering, why a fallback exists), not the next line.
- Alert codes are `pub const` strings. Do not sprinkle the same literal through the daemon.
- Workspace edition is 2024. Resolver is 2.
- There is no `LICENSE` file in the tree. Do not invent one unless that is the task.
- Fixtures use paths like `/home/a/.ssh/config`. Do not paste real home-directory paths, live hostnames, or tokens into docs, tests, or logs.

## Ask before changing

- Renaming crates or the `asprey` binary.
- Signaling from a probe, or rewriting syscall arguments from a probe. `DENY_COMP` is the kernel match for a `deny` component. Editing that map, the three LSM programs, or `resolve_action` is the path this tree already has.
- The shared `Event` / `TrackedProc` / `Counters` layout, the tracefs offsets, or the deny member offsets.
- Switching attribution from the kernel map to the userspace tree.
- Treating `policies/default.json` as something the daemon loads by itself.
- Enabling `ctrlc`'s `termination` feature, or dropping privileges after load, as a silent behavior change.
- Raising `RING_BUF_BYTES` or `MAX_TRACKED`.
- Bumping JSON `"v"`.
- Enforcing `metadata_endpoint`, `unexpected_exec` alone, or `unusual_connect`.
- Adding a graphical UI, a socket or HTTP status server, a second log schema, or a cgroup-scoped open probe. The global tracepoint is the current design. A cgroup move is a later design. A later tray reuses `StatusTracker::sample`.

## Documented behavior that is easy to mistake for a bug

Leave these in place unless the task names them.

- `kill` and `log` do not fail the syscall that was entered. `deny` returns `EPERM` from the LSM hook. The JSON line does not record the kill or the denial. `events_enforced` counts successful `SIGKILL` only.
- The deny member offsets are not CO-RE. A vmlinux BTF that disagrees refuses LSM attach. The dentry walk stops at 40 names and allows the call. A name longer than 31 bytes is not a key. The hooks do not call `bpf_d_path`. A bind mount whose chain omits the component is allowed.
- Starttime 0 in `TRACKED` skips the pid-reuse check and still calls `kill`. The `/proc` read and the `kill` are separate calls.
- Pids are the daemon's pid namespace. Container pids are not translated.
- A child re-parented before attach is attributed only if some still-living ancestor matches the selector.
- When the leader's map key is removed, threads that never received their own key stop matching, and their exit was never emitted.
- A failed `TRACKED` insert still emits the fork event, but that child has no key of its own. Insert flags are `0`, so a colliding key is replaced and its starttime is cleared to 0.
- `dropped` means a ring write failed. A failed path read is silent and is not counted as `dropped`.
- Exec is `sys_enter`, not `sched_process_exec`. The record includes a failed exec.
- Paths are the syscall string. Unix paths longer than 62 bytes and file paths longer than 199 bytes are truncated. DNS names are not recovered.
- Only SIGINT runs the detach log. SIGTERM and `SIGKILL` do not. A release panic aborts and also skips the log.
- Probes are global. The miss path does not copy user memory, and the tracepoint still runs.
- The offset constants are the x86_64 record. A kernel whose format file disagrees refuses to attach. One whose format file happens to match on another architecture has not been validated here.
- There is no probe for read, write, mmap, unlink, bind, or accept. There is no `sys_enter_open` and no `sched_process_exec`.
- Two daemons can attach. There is no pidfile and no exclusive lock.
- `setrlimit(RLIMIT_MEMLOCK)` failure does not stop startup.
