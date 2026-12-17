# Asprey — agent instructions

Product name: **Asprey**. Binary, clap name, and crate names stay `asprey`, `asprey-common`, `asprey-core`, `asprey-ebpf`. Version `0.2.0`. Workspace license `MIT OR Apache-2.0`. The eBPF object license section is the 13-byte string `Dual MIT/GPL`.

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
asprey-ebpf     tracepoints. Miss path: tid lookup, else tgid lookup, return.
asprey-common   repr(C) Event (256 bytes), TrackedProc, Counters. no_std.
asprey-core     policy, component rules, tree, /proc, track plans, inode pin plans, decode, tracefs and deny-layout checks, status source, enforce gate, boot file, identity line. No aya.
asprey          daemon: CLI, load, ring loop, JSON, stderr, optional tty, optional SIGKILL.
policies/default.json   mirror of Policy::builtin(). Not opened unless --policy points at it.
scripts/smoke.sh        root observation check. Does not pass --enforce.
```

`asprey-ebpf` is not a default workspace member. Both that package and the daemon declare a binary named `asprey`. The host binary is the `asprey` package. Do not `cargo run -p asprey-ebpf`.

Dependency direction:

```
asprey-ebpf  →  asprey-common, aya-ebpf
asprey-core  →  asprey-common
asprey       →  asprey-common, asprey-core, aya, libc, clap
```

`asprey-common` does not depend on the other crates. `asprey-core` does not depend on `aya`, the daemon, or the probes. The daemon does not reach into private `asprey-core` modules. Probes do not call userspace policy.

`TRACKED` (thread id → `{root_tgid, ppid, starttime, degraded}`) is the attribution source. `ProcTree` exists so a line can show `pid:comm/pid:comm`. The kernel map decides whether a task is followed. The userspace tree explains lineage.

## Where a change goes

| The code… | Lives in |
| --- | --- |
| Shared record layout, kind numbers, trace offsets, map and ring sizes | `asprey-common/src/lib.rs` |
| Probe body, miss path, user-memory copy | `asprey-ebpf/src/main.rs` |
| Attach list, map names, capability error text | `asprey/src/load.rs` |
| CLI, scan loop, ring drain, stderr, counters, `kill` | `asprey/src/main.rs` |
| Painting `/dev/tty` | `asprey/src/status_out.rs`. The wide-terminal dashboard frame is `asprey/src/log_out.rs`. It draws `AgentBoard::sample_snapshot`. |
| Status phase and the line text | `asprey-core/src/status.rs` (`StatusTracker::sample`) |
| Agent cards & incidents on the wide frame | `asprey-core/src/board.rs` (`AgentBoard::observe`, `AgentBoard::sample_snapshot`, `agent_presence`). `terminal_frame` in `asprey-core/src/report.rs` draws the summary bar, agent cards, focus line, and recent incidents strip. The daemon publishes the snapshot in batches (immediately on blocks/alerts). |
| Policy schema, built-in lists, `Policy::alerts` | `asprey-core/src/policy.rs`, `policies/default.json`, and the `policy:` section of `configs/example.yml` and `configs/config.yml` |
| JSON line and the noise filter | `asprey-core/src/observe.rs` |
| Event-log modes and the pathless stderr lines | `asprey-core/src/channel.rs` (`open_private_event_log`, `format_denied_line`, `format_enforced_line`, `format_enforced_fallback_line`, `format_detection_line`). The daemon opens the file before `load` and logs those strings. |
| Ancestry, pid reuse, prune | `asprey-core/src/proctree.rs` |
| `/proc` scan and the selector | `asprey-core/src/discover.rs` |
| Built-in agent catalog for `--auto`, and which installed paths count | `asprey-core/src/agents.rs` (`include_known_agents`, `installed_agents`). The daemon ORs the catalog into the selector, lists `PATH` and `$HOME/.local/bin`, and writes the stderr lines. |
| Keep, stamp, and remove for one `TRACKED` value or one seed, and whether a summed counter moved up | `asprey-core/src/track.rs` (`plan_reconcile`, `plan_sync_seed`, `counter_advanced`). The daemon applies the plan and writes the stderr line. After each ring drain it logs when `map_full` moves up. |
| Which inodes to pin | `asprey-core/src/pins.rs` (`plan_pin_candidates`, `select_pins`, `pin_list_sha256`). The daemon stats, expands one directory level, and writes `INODE_RULES`. A refresh removes a key that is no longer planned only when its file is deleted (`retained_keys`). |
| sockaddr formatting | `asprey-core/src/decode.rs` |
| Tracefs offset check and the deny-hook BTF offsets | `asprey-core/src/layout.rs` |
| Whether a resolved action becomes a kill | `asprey-core/src/enforce.rs` |
| Component rules, the class map, and the stricter action | `asprey-core/src/rules.rs` (`resolve_action`, `resolve_decision`, `resolve_event`) |
| Boot file parse, flag override, and placing the file | `asprey-core/src/config.rs` (`parse_config`, `load_boot_config`, `resolve`, `install_boot_file`). The daemon reads `/etc/asprey/config.yml` when that file exists. A missing file uses the compiled `configs/example.yml`. `LoadedBoot.boot_sha256` is the SHA-256 of the text that was parsed. A missing file hashes the compiled example. `rules` and `actions` are carried only when that file was read. `actions` replaces `rules`. `install_boot_file` parses first, creates the destination directory at `0700` when it is missing, and `fchmod`s the directory and `config.yml` (`0600`) on the open descriptors. A bad file writes nothing. |
| Attach identity line | `asprey-core/src/identity.rs` (`sha256_hex`, `gnu_build_id`, `format_identity_line`). The daemon logs that stderr line immediately before `attached`. It is not JSON. |

A new `asprey-core` module is `src/<name>.rs`, a private `mod` in `lib.rs`, and a `pub use` of what the daemon should call. Keep `aya` out of that crate.

Put a business rule next to the data it constrains: path match rules in `Policy`, component actions and the class map in `resolve_event`, tree life rules in `ProcTree`, the keep/stamp/remove choice in `plan_reconcile` and `plan_sync_seed`, the kill decision in `enforcement_action`, the status phase in `StatusTracker`, the agent card in `AgentBoard`. The daemon orchestrates those results. It does not grow a second matcher. `DENY_COMP` holds `deny` component rules, and on an `actions` run the component names and basenames whose class is `deny`, plus a slash-free `files` entry whose action is `deny`. A shared name is stored once. The tracepoints do not match paths.

Do not add a trait for every type. `discover` already takes a `proc_root: &Path`. That path is the seam. Add a port when a test double or a second real implementation needs it. `reconcile` and `sync_seed` in `asprey/src/main.rs` apply `plan_reconcile` and `plan_sync_seed` from `asprey-core` to the Aya `TRACKED` map and write the stderr line. `plan_pin_candidates` and `select_pins` choose the inode paths. The daemon stats, expands one directory level, and writes `INODE_RULES`. A later discover tick removes the keys that are no longer pinned.

`status.rs`, `proctree.rs`, and `main.rs` are already large. New behavior is a named function with a test in the crate that owns the decision. A file split is its own task.

## Kernel path

Every open, exec, connect, fork, and exit on the machine enters a probe. On a miss the probe returns. It does not copy user memory, write the ring, run policy, log, allocate, or signal. Fork and the syscall probes look up the current thread id and, when that misses and the thread is not the leader, the thread-group id. Exit looks up only the exiting tid. On a run that denies something, a non-zero `degraded` denies every LSM hook for that task and for a task whose `root_tgid` entry is degraded, with `ENOENT`. An untracked task is allowed. The leader fallback stays.

Copy user memory only after the lookup hits. Paths are at most `TARGET_LEN` (200). `sockaddr` is 16 bytes (`AF_INET`), 28 (`AF_INET6`), or 64 (`AF_UNIX`). A failed path read emits no event, does not increment `dropped`, and increments `path_fault`. Connect still emits when the family read succeeded and the rest of the copy failed. Userspace then formats `af0`, because the family was stored in `flags` and `target` stayed zero. Exit does not fall back to the leader. Only that tid is removed.

`lsm_sk_connect` walks a unix path with `bpf_loop` over one 108-byte kernel copy. A `while` over those bytes, a `memset` of the component key, or a copied key fails to load with E2BIG. The daemon then does not stay attached. Do not replace that callback with a byte loop.

The dentry walks are `bpf_loop` too (`name_step`, `above_step`). As a `while` over 40 names, `lsm_file_open` passes the verifier limit of 1,000,000 instructions. Only the root tests load the programs, so run them after any change to `asprey-ebpf`.

Program names are at most 15 characters: `on_fork`, `on_exit`, `on_exec`, `on_execat`, `on_open`, `on_open2`, `on_connect`. The eBPF panic handler loops. Do not allocate there.

`RING_BUF_BYTES` (256 KiB) and `MAX_TRACKED` (16,384) are part of the overhead story. Do not raise them quietly.

## Shared records

All types in `asprey-common` are `repr(C)`, have no pointers, and have no padding. Sizes are asserted.

| Item | Value |
| --- | --- |
| `Event` | 256 bytes, align 8. `comm` at offset 40, `target` at offset 56 |
| `TrackedProc` | 24 bytes, align 8: `root_tgid`, `ppid`, `starttime`, `degraded` at offset 16, `_pad` |
| `Counters` | 48 bytes: `emitted`, `dropped`, `map_full`, `walk_cap`, `path_fault`, `read_denied` |
| `COMM_LEN` | 16, including the trailing NUL |
| `TARGET_LEN` | 200, so one event fits in the 512-byte eBPF stack |
| `KIND_*` | `fork` 1, `exec` 2, `exit` 3, `open` 4, `connect` 5. Anything else is the name `other` |
| `FORK_CHILD_PID_OFF` | 20, size 4. Not CO-RE |
| `SYSCALL_ARGS_OFF` | 16. First per-syscall argument. `filename` is at 24, `flags` at 32. Six slots span 48 bytes. |

`Event` fields are `ts_ns`, `pid`, `tid`, `ppid`, `root_pid`, `uid`, `kind`, `flags`, `aux`, `comm[16]`, `target[200]`. Kind numbers live once, next to `kind_name`. A size or offset change updates the asserts. A JSON field added or renamed bumps `"v"` in `to_json_line` and [docs/usage.md](docs/usage.md). The line is `"v": 3` today. `enforced` is `""`, `kill`, or `skipped`. An empty string means the action was not `kill`. Readers of `"v": 2` lines will not see the field.

`FORK_CHILD_PID_OFF` is 20 and `SYSCALL_ARGS_OFF` is 16. They are not CO-RE and they are not `cfg`'d on `target_arch`. `validate_trace_formats` must refuse a mismatch before load. It checks `child_pid` in the fork format, and `filename` at byte 24 and `flags` at byte 32 in `sys_enter_openat`. That file names each argument. A field called `args` is the raw syscall event, and a match on that name would not describe the record the probes attach to. A wrong `child_pid` offset would poison `TRACKED`.

The `user` feature on `asprey-common` is what implements `aya::Pod`. The daemon turns it on. The eBPF crate does not.

## Userspace path

Startup order in `asprey/src/main.rs`:

1. Parse the CLI. With no `--pid`, `--name`, `--cgroup`, or `--auto`, read `/etc/asprey/config.yml`. A missing file uses the compiled `configs/example.yml` and later logs `config source=example`. An unreadable or invalid file refuses to attach. A selector flag ignores the file and the example, so `scripts/smoke.sh` does not pick up `enforce: true` from either. Then reject `--pid 0`, an empty `--name` or `--cgroup`, and an empty selector. This happens before the logger and before `/dev/tty` is opened. `--auto`, from the flag or the file, fills the selector from the catalog.
2. If `--status`, open `/dev/tty` before load. Failure returns without attaching. The logger is installed next. When stderr is a terminal of at least 16 rows and 56 columns, it enters the alternate screen and draws the dashboard frame in `asprey/src/log_out.rs` (session summary bar with mode and cumulative counters, agent cards with `cwd` disambiguation and incident badges, focused-agent metadata line, and recent incidents strip). When stdin is also a TTY, non-canonical no-echo mode (with `ISIG` preserved for `Ctrl-C`) enables keyboard controls (`↑/↓` or `j/k` to pin focus, `Esc` for auto-focus, `p` to pause/resume redraws, `q` to quit). The frame fills that terminal and is drawn again when the window size changes. A smaller terminal prints `❯ asprey  ·  agent watch` and scrolling panels. When that frame is on the same tty, the header chip is the status row and the last-line row is not drawn. A pipe, a journal, or any other stderr that is not a terminal stays an `env_logger` record, so `scripts/smoke.sh` still sees `attached` as ordinary text. Default filter `info`. `RUST_LOG` overrides the filter. `RUST_LOG_STYLE` and `NO_COLOR` color the frame. A pipe stays plain. Truecolor needs `COLORTERM=truecolor` or `24bit`. Anything else uses the 16-color fallback.
3. Load `--policy` when that flag is set. Otherwise use a `policy` section from the boot file, or `Policy::builtin()` when the section is omitted. The compiled example and `configs/config.yml` include that section, equal to `Policy::builtin()`. A selector-flag run does not read the boot file or the example, and its rule list is empty. A boot-file run that omits `actions` clears `sensitive_components` so `rules` are the only component source. An `actions` run keeps the policy lists, including `sensitive_components`. When the example supplied the run, log `config source=example`, then log the policy line (`components`, `basenames`, `exec_names`, `metadata_addrs`, `unusual_ports`, `emit_mode`). If `--status`, log `status tty` with the timer values after the floors below. Then log `enforce=off` or `enforce=on`. Then log `action class=… action=…` for each class when `actions` is set, or `rule path=… action=…` for each component rule, and `file path=… action=…` for each userspace file entry. A boot run with `auto` reads `/etc/asprey/agents.json`. A missing file is seeded from the compiled catalog's installed binaries and written. An invalid file refuses to attach. A write failure is logged and the in-memory list is kept. Enabled rows replace the compiled catalog for that run. `--auto` on the command line does not read or write the file and still uses the compiled catalog. Log `auto agents=…` from the file on a boot run, or from the catalog on a flag run. Then log `agent installed id=… path=…` for each catalog binary on `PATH` or `$HOME/.local/bin`. One `read_link` hop, the same id once, and the install is not a root. Those lines are before the tracefs check.
4. Read the tracefs format files. Refuse to attach on mismatch. Nothing is loaded yet.
5. Open the JSON writer (`log_file` from the boot file, or `--log-file`, otherwise stdout). This is before `load`. The file is append. `open_private_event_log` `fchmod`s it to `0600` on the open descriptor, including when the inode already existed, and `fchmod`s a parent directory named `asprey` to `0700`. Any other parent is left alone. If the open fails, the process returns before attach and `detaching` is not logged.
6. Call `load`. It raises `RLIMIT_MEMLOCK` to infinity first. Failure of that call is a debug log and does not stop startup. It then loads the object and attaches every tracepoint. When a deny name will be inserted, or the `.env` prefix compare is armed, it also requires `bpf` in `/sys/kernel/security/lsm`, checks the dentry offsets in vmlinux BTF, and attaches `lsm_file_open`, `lsm_bprm_check`, and `lsm_sk_connect`. The hooks load when the prefix is armed even if `deny_names` is empty. A run that inserts no deny name and does not arm the prefix does not load those programs. A failure returns before the daemon stays attached and does not fall back from `deny` to `kill`. Earlier links from this process are dropped with the object. `DENY_COMP` is filled from those names after load and before the `/proc` scan. On a `rules` run the names are the `deny` components. On an `actions` run they are the component names and basenames whose class is `deny`. A slash-free `files` deny is added on either run. A name already present is stored once. `plan_pin_candidates` and `select_pins` then choose `INODE_RULES` paths (suffixes and component paths only for a path class on `deny`, or, without `actions`, when a name is denied; either also attaches the hooks): `/etc/asprey`, `/var/log/asprey`, `/etc/ld.so.preload` when any deny name is set, each absolute suffix, each component path under `HOME` and `/root`, and `<base>/<deny-name>` for `/etc`, `/root`, and `HOME`. The daemon stats those paths, appends one level of directory children, and `fill_inodes` writes the map. The planner does not touch the filesystem. When `HOME` is set and `.ssh` is a deny name, a missing `HOME/.ssh` refuses to attach with `required deny inode was not pinned. Refusing to attach`. That line has no path. The same plan runs again on each discover tick and removes keys it no longer produces. The key is `(s_dev, subvolume, i_ino)`; the btrfs offsets for the subvolume come from vmlinux BTF at load. After the fill, a self-check looks up `/` and the homes, and every pinned path, from a briefly tracked thread.
7. Install the `ctrlc` handler. SIGINT only.
8. Scan `/proc`, fill `TRACKED`, and log `tree track` for each new key. Then log one stderr identity line, `identity build_id=… git=… boot_sha256=… path_rules=… inode_rules=…`, and then `attached; watching for agent activity`. The identity line is not JSON. `build_id` is the GNU note in `/proc/self/exe`, or `unknown` when that note is missing; a missing note still attaches. `git` is the embedded `git describe` string with whitespace turned into `_`. `boot_sha256` is the SHA-256 of the boot text that was parsed, or `none` on a selector-flag run that did not parse a file. A missing boot file hashes the compiled example. `path_rules` and `inode_rules` are the counts of successful deny-map inserts from that startup fill. A later refresh is not copied into the line. If the tree is empty, log `no process matched the selector yet; rescanning` after `attached` and before the first status paint.
9. Drain the ring until the flag clears or the log pipe breaks. After each drain, and before the discover scan, read the summed counters once. When `map_full` increases, log `map_full count={n}` at error, at most once a second, and continue. When `walk_cap` increases, log `walk_cap count={n}` at error and continue. When `dropped` or `path_fault` increases, log `degraded dropped={n} path_fault={n}` at warn, at most once a second, and show it on the status row. A stats read error logs `stats read failed` at warn, leaves the last values, and does not exit. Neither counter line contains a path, a comm, or a pid. On the discover tick, after `sync_targets` returns, the inode plan runs again. `missing_required` logs `inode pin required path missing` at error and does not exit. An insert error logs `inode insert failed` with no path and does not exit. The `inodes inserted=… skipped=… dropped=… sha256=…` line is logged only when `inserted`, `skipped`, `dropped`, or `removed` differs from the last logged report, and the self-check then runs again. No path list. Inode-rule refusals are logged as `inode_deny dev=… subvol=… ino=… count=…`, with the pinned path only in `inode-denials.log` (`0600`).
10. On a clean return, end the status row, restore stdin `termios` and the primary screen when the frame was up (the UI thread is joined before that restore, then `finished` is printed), print counters, log `detaching`, and drop the links. A loop error does not log `detaching`, as with a JSON write error. The links drop when the process returns. A startup failure also does not log `detaching`.

Timer floors are applied with no extra log line. `--discover-ms`, `--status-idle-ms`, and `--status-hold-ms` below 200 become 200. `--status-ms` below 50 becomes 50. The ring poll waits 200 ms, or `min(effective --status-ms, 200)` when `--status` is set. `--stats-ms 0` skips the periodic counter line. A clean shutdown still prints the summary. If both `--alerts-only` and `--all-events` are set, alerts-only wins.

For one ring record the daemon already does this, in this order:

1. A record shorter than 256 bytes increments `events_malformed`, is logged as `dropped a short ring-buffer record`, and is not interpreted. It does not increment `events_received`. A longer record is kept. `event_from_bytes` copies the first 256 bytes.
2. `interpret` updates the tree, runs `Policy::alerts`, and chooses interest and emit. Tree updates are logged here.
3. Resolve the action with `resolve_event`. An `actions` run uses the class action. `enforce` does not change it. A `files` entry still applies, and the stricter action wins. `rule=` is the winning class, unless a stricter `files` entry cleared it. Otherwise the decision is `resolve_decision`, and `rule=` is the winning component. A component or file hit records `sensitive_path`. If the action is `deny`, log `denied action=deny errno=ENOENT` with `rule=` when a component or a class won, and do not call `terminate_group`. The `denied`, `enforced`, and `detection` lines omit `target`, `ancestors`, and `cwd`. `target` and `ancestors` stay on the JSON line. If `enforcement_action` is terminate, `terminate_group` runs. JSON `enforced` is `kill` when that call returns `Ok`, `skipped` when it returns `Err`, and `""` when the action was not `kill`. The skip reason is not on the JSON line. The `denied` or `enforced` line is logged here, before the detection line. `events_enforced` counts a successful `SIGKILL` only.
4. With `--status`, `StatusTracker::observe` takes the same observation, including whether step 3 killed. The row is painted from `sample`. The agent board takes that same event on every run: root, kind, target, severity, and whether step 3 denied or killed. It also stores a hint word for that root: ordinary, unusual, sensitive, stopped, or chain. chain is a high hit and a medium hit inside the same hold. stopped is a deny or a successful kill and stays until that hold ends. The frame does not draw the word. `AgentBoard::sample` joins that memory to the live roots. The wide frame draws those cards. An ordinary open does not change a card's action line. The hold is `--status-hold-ms` after the 200 ms floor, including when `--status` is off.
5. A non-empty alert list produces a stderr `detection` line.
6. An emitted event is one JSON object per line.

`--alerts-only` changes emit. It does not turn `deny` or `kill` off. The JSON object is `"v": 3` and always contains `enforced`: `""` when the action was not `kill`, `kill` when `terminate_group` returned `Ok`, or `skipped` when it returned `Err`. The skip reason stays on stderr. `kind` and `action` are both `kind_name` of the event. Dropping or renaming either one bumps `"v"`.

JSON is the data stream. `log` / `env_logger` is stderr only. `RUST_LOG` filters stderr, not the JSON lines. `RUST_LOG_STYLE` colors stderr records only. Stderr fields pass through `flat`, which turns whitespace into `_`. Do not do that to the JSON stream.

Release profile is `panic = "abort"`. The eBPF package keeps debug info (`debug = 2`, `codegen-units = 1`, `strip = false`) because the loader reads BTF. aya-build always compiles that package with `--release`.

Only SIGINT is handled. `ctrlc` is built without the `termination` feature, so SIGTERM does not run the detach log. The handler is installed with `SA_RESTART`, but Linux does not restart `poll`. The flag is read between polls.

## Attribution rules the tests lock

Break these only on purpose, and update the test and the docs.

- `--pid`, `--name`, `--cgroup`, and `--auto` are OR'd. `--name` is an exact match on trimmed `comm` or the executable basename. `--cgroup` is a substring. `--auto` adds the catalog: `claude` (not a version leaf), `agy`, `codex`, `grok` or an exe basename prefix `grok-`, and `cursor` or `cursor-agent`. Comm `agent`, `node`, and `python` do not match. `--auto` is off unless set.
- The parent walk stops at 32 steps. The daemon's own pid is omitted from the scan and is never a root. A walk may pass through it.
- Fork inserts `{ root_tgid, ppid: parent tgid, starttime: 0, degraded: 0 }`. Starttime 0 is filled in on the next scan. It is not pid reuse. The stamp keeps `root_tgid`, `ppid`, and `degraded`, including when the proc starttime is 0. A fresh seed and a starttime replace write `degraded: 0`.
- A changed non-zero starttime removes the key and discards the userspace node. That is pid reuse. A task directory that is present but cannot be read leaves the key. A seed starttime of 0 still replaces a non-zero map value. An equal non-zero starttime does not rewrite `ppid`, `root_tgid`, or `degraded`. On a stamp from a seed, `ppid` and `degraded` stay the map value, and `root_tgid` is copied from the seed only when the map value is 0.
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

`policies/default.json` must stay equal to `Policy::builtin()` (`shipped_policy_file_matches_builtin`). The `policy:` section of `configs/example.yml` and `configs/config.yml` must stay equal to that same value (`shipped_policy_matches_builtin`). A boot file that omits `policy:` still uses `Policy::builtin()`. The daemon does not open `policies/default.json` unless `--policy` points at it. `--policy` replaces the lists. It does not merge. Missing keys load as empty lists. A boot file's `policy:` section is different: its entries are added to `Policy::builtin()`, `remove:` drops built-in entries, and `replace: true` gives the `--policy` behavior. `shipped_policy_matches_builtin` reads the shipped sections with `replace`. Unknown keys do not parse. A new `Policy` field needs `#[serde(default)]`. `deny_unknown_fields` stays.

An open is noise when the path is empty, is `/proc` or `/proc/…`, is `/sys` or `/sys/…`, starts with `/dev/`, starts with `/lib/`, `/lib64/`, `/usr/lib/`, or `/usr/lib64/`, ends with `.so` or contains `.so.`, starts with `/usr/share/locale/` or `/usr/lib/locale/`, or ends with `/ld.so.cache` or `/locale-archive`. Exact `/dev` is not noise. Alerts are never classified as noise. Noise opens are dropped in the default emit mode. `--all-events` and `--alerts-only` are the other modes.

### Add a detection rule

1. Extend `Policy::builtin` in `asprey-core/src/policy.rs`.
2. Mirror the same JSON in `policies/default.json`.
3. Mirror the same lists under `policy:` in `configs/example.yml` and `configs/config.yml`. The shipped file's `actions` map denies credential names (`sensitive_components`, `sensitive_component_prefixes`, and `sensitive_basenames`) `sensitive_suffixes`, and `sensitive_component_paths`, and logs the other three. `kill` is not used for files. The inode pin, not `SIGKILL`, fails the suffix and component-path opens, and their event line stays `log`. The shipped `files` list denies the key filenames. A file that uses `rules` instead still clears `sensitive_components`, so a denied component on that file belongs under `rules`. A slash-free `files` deny still applies on that run.
4. Match the case from `Policy::alerts`. Reuse an existing code or add a `pub const` next to `ALERT_*`, and set `Severity` on the `Alert`.
5. Add a unit test next to the other policy tests. Use fixture paths such as `/home/a/.ssh/config`. Do not paste a real home directory or a live hostname.
6. Run `cargo test -p asprey-core`.
7. Document the list in [docs/usage.md](docs/usage.md) and the match in [docs/events-and-detection.md](docs/events-and-detection.md).

Do not put the rule in the kernel. Do not canonicalize paths in the matcher.

## Enforcement

`--enforce` is off on a selector-flag run unless that flag is set. A start with no selector flag uses `/etc/asprey/config.yml` or, when that file is missing, `configs/example.yml`. Both set `enforce: true` and an `actions` map: `sensitive_components`, `sensitive_component_prefixes`, `sensitive_basenames`, `sensitive_suffixes`, and `sensitive_component_paths` are `deny`, and every other class is `log`. `kill` is not used for files. The `files` list denies the key filenames `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `.netrc`, `.pgpass`, `.npmrc`, `.pypirc`, `.git-credentials`, `.htpasswd`, `kubeconfig`, and `service-account.json`. `credentials`, `secrets.json`, and the other basenames are exact `PATH_RULES` keys. A directory of that name is denied too. `.env` and `.env.local` are denied in the kernel when this file is the run. `.env` is not a `PATH_RULES` key. `.envrc` is denied because it is a basename, not because it is the prefix. `/etc/shadow`, `/etc/sudoers`, and `.config/gh` are `deny` on the class, which the inode pins enforce. `SIGKILL` is not that control. `unexpected_exec`, `metadata_endpoint`, and `unusual_connect` stay `log`. Case-sensitive names miss `SSH` and `.Env`. The userspace matcher does not canonicalize. The dentry walk is the kernel object. They omit `rules`. `kill` remains legal on a custom `rules` entry and on a `files` path. The shipped file does not use it. `SIGKILL` does not fail the syscall that already entered, and it ends stealth for that process. `deny` is the BPF LSM hooks `lsm_file_open`, `lsm_bprm_check`, and `lsm_sk_connect`, plus the `PATH_RULES` map. It returns `ENOENT` and does not signal. `kill` and `log` do not fail the syscall. The ring is still read. A `kill` can still signal after the call has entered.

`enforcement_action` returns terminate only when the resolved action is `kill`. A component `deny` or `log` does not. A built-in `sensitive_path` that is not a component rule is `log`, including when `enforce` is on, on a run that omits `actions`. That includes a sensitive open, a sensitive exec (including one that also has `unexpected_exec`), and a unix connect whose path is sensitive. `metadata_endpoint`, `unexpected_exec` alone, and `unusual_connect` stay observations unless `actions` sets that class to `kill`. A class set to `log` stays an observation even when `enforce` is on. A component match reports `sensitive_path` at high severity for `deny`, `kill`, and `log`.

`terminate_group` reads the `TRACKED` starttime for the event's thread-group id (`pid`, not `tid`). A missing key or any other map error returns before `enforce_gate`. Otherwise it opens a `pidfd` and calls `enforce_gate`. On `Kill` it sends `SIGKILL` through the `pidfd`, logs `enforced action=kill signal=KILL`, increments `events_enforced`, and marks the status sample `BLOCKED`. A skip or a failed `kill` logs `enforced fallback=alert-only` and leaves the sample unblocked, so that high-severity event stays `ALERT`.

The gate refuses pid 0, pid 1, and the daemon's own pid. It does not read the map. A non-zero stored starttime must equal `/proc/<pid>/stat`. A stored 0 (forked, not yet scanned) passes when the process started no later than the event (`event_start_ticks`). A missing key and any other map error return before the gate. Custom `rules` and `files` may still say `kill`.

Do not enforce metadata or medium alerts except through the boot file `actions` class for that code. A selector-flag run with `--enforce` needs `--policy`, whose `sensitive_components` become `deny` rules. Without `--enforce` it logs `prevention=off reason=selector`. Every refusal to a tracked caller is `ENOENT`, including ptrace and block devices. Do not signal from a probe. `scripts/smoke.sh` does not pass `--enforce`. The live kill check is manual and is described in [docs/usage.md](docs/usage.md).

## Status

`--status` is off unless set. The row is not a `log` record and is not JSON.

`StatusTracker::sample` is the source. `asprey/src/status_out.rs` paints `/dev/tty` and keeps its own `StatusCursor`. It also stores the latest sample. When the frame is pinned to that tty, the last-line row is not drawn and the header chip reads the sample. A later tray or agent reuses `sample`. It does not scrape the tty row and it does not add a socket, a file, or an HTTP channel.

Phases are `idle`, `watching`, `alert`, and `blocked`.

- A `deny`, or a successful kill, starts `BLOCKED` for the hold and outranks `ALERT`. The same event does not also start `ALERT`. Another `deny` or successful kill replaces the text and restarts the hold.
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

That script runs these three commands, in this order, then checks the unit file:

```bash
cargo fmt -p asprey-core -p asprey-common -- --check
cargo clippy -p asprey-core -p asprey-common -- -D warnings
cargo test -p asprey-core
```

After the tests it requires the line `ExecStart=/usr/bin/asprey` in `packaging/asprey.service` and runs `systemd-analyze verify` on a temporary copy whose `ExecStart` is `/bin/true`. It does not need `/usr/bin/asprey` to exist, does not need root, and does not build the eBPF object.

Tests live in the same file under `#[cfg(test)]`. They cover policy (including `policies/default.json` against `Policy::builtin()`), which resolved action would terminate, the kill gate, component rules and `resolve_action`, ancestry, re-parent, pid reuse, exit-before-fork, prune, `/proc` stat, descendant discovery, sockaddr formatting, the JSON line, the tracefs accept/reject check, the deny-layout BTF check, the known-agent catalog (`--auto`) and the installed-path report, the status tracker, one check that `interpret`, `enforcement_action`, and `StatusTracker` agree on one event, the track-map plans (`plan_reconcile`, `plan_sync_seed`, `counter_advanced`), and the boot file (`parse_config`, `load_boot_config`, `resolve`, including that a missing file uses the example, the shipped `actions` map, the shipped key-filename `files` denies, the shipped `policy:` section equals `Policy::builtin()`, and a selector flag ignores a file that sets `enforce` and `actions`; the SHA-256 of the parsed text, the example hash when the file is missing, and `install_boot_file` at directory `0700` and file `0600`, with a bad YAML writing nothing), the identity line (`sha256_hex`, `gnu_build_id`, `format_identity_line`), the `actions` map (eight classes, `deny` on components, basenames, and a slash-free `files` entry, mutual exclusion with `rules`, stricter class, deny names), the agent board (quiet card, exec line, deny hold, alert does not replace a deny, same-name pid, pid reuse, hint word), the terminal frame strings, the inode pin plan (`pin_plan_requires_home_ssh_and_prefers_explicit_paths`, `pin_plan_keeps_explicit_paths_when_the_map_is_full`, `pin_list_hash_ignores_nothing_about_order`), and the walk-cap constant denies. `open_private_event_log` tightens an existing `0644` file and an existing `0755` directory named `asprey`, leaves any other parent alone, and the operator stderr lines omit `target=`, `ancestors=`, and `cwd=`. There are no tests in `asprey` or `asprey-ebpf`. `./scripts/check.sh` does not attach the LSM programs.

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
- The Apache-2.0 text is `LICENSE-APACHE`. Do not add another license file unless that is the task.
- Fixtures use paths like `/home/a/.ssh/config`. Do not paste real home-directory paths, live hostnames, or tokens into docs, tests, or logs.

## Ask before changing

- Renaming crates or the `asprey` binary.
- Signaling from a probe, or rewriting syscall arguments. `DENY_COMP` is the kernel component match for `deny`. Do not add a second one, and do not match `kill` or `log` in a probe.
- The shared `Event` / `TrackedProc` / `Counters` layout, or the tracefs offsets.
- Switching attribution from the kernel map to the userspace tree.
- Treating `policies/default.json` as something the daemon loads by itself.
- Enabling `ctrlc`'s `termination` feature, or dropping privileges after load, as a silent behavior change.
- Raising `RING_BUF_BYTES` or `MAX_TRACKED`.
- Bumping JSON `"v"`.
- Enforcing `metadata_endpoint`, `unexpected_exec` alone, or `unusual_connect` other than by the boot file `actions` class for that code.
- Adding a graphical UI, a socket or HTTP status server, a second log schema, or a cgroup-scoped open probe. The global tracepoint is the current design. A cgroup move is a later design. A later tray reuses `StatusTracker::sample`.

## Documented behavior that is easy to mistake for a bug

Leave these in place unless the task names them.

- `kill` does not stop the syscall that was entered. `deny` stops that call. `lsm_perm` (`file_permission`) refuses a `read` on a descriptor of a protected file, and does not undo bytes already read, nor cover write or `mmap`. The JSON line records a kill as `enforced` `kill` or `skipped`. It does not record a denial (`enforced` is `""`) or the skip reason.
- A missing `TRACKED` key and a map read error do not signal. A stored starttime of 0 signals only a process that started no later than the event. The signal goes through a `pidfd` opened before the check.
- Pids are the daemon's pid namespace. Container pids are not translated.
- A child re-parented before attach is attributed only if some still-living ancestor matches the selector.
- When the leader's map key is removed, threads that never received their own key stop matching, and their exit was never emitted.
- `lsm_task_alloc` reserves a slot for a tracked task's child (key `tid | PENDING_FORK_BIT`) and fails the `fork` with `EAGAIN` when the map is full. `tp_fork` removes the reservation before it inserts the child, and exit removes a leftover one. A `TRACKED` insert that still fails (no LSM hooks, or a race between CPUs) emits the fork event, leaves the child untracked, and marks the parent tid, its tgid, and the root `degraded`. An untracked task is allowed. Summed `map_full` moving up logs `map_full count={n}` at error and the daemon stays attached: exiting would detach every hook. Summed `walk_cap` moving up logs `walk_cap count={n}` at error and does not return. Neither line contains a path, a comm, or a pid. A stats read error logs `stats read failed` at warn and does not exit. Insert flags are `0`, so a colliding key is replaced and its starttime is cleared to 0.
- `dropped` means a ring write failed. A failed path read writes no event and is counted as `path_fault`, not `dropped`.
- Exec is `sys_enter`, not `sched_process_exec`. The record includes a failed exec.
- Paths are the syscall string. Unix paths longer than 62 bytes and file paths longer than 199 bytes are truncated. DNS names are not recovered.
- Only SIGINT runs the detach log. SIGTERM and `SIGKILL` do not. A release panic aborts and also skips the log.
- Probes are global. The miss path does not copy user memory, and the tracepoint still runs.
- The offset constants are the x86_64 record. A kernel whose format file disagrees refuses to attach. One whose format file happens to match on another architecture has not been validated here.
- `ALLOW_DIRS` forgives only `.env` and `.envrc` names below a listed directory, for every tracked agent. Do not widen it to other names, exec, or connect. There is no probe for read, write, mmap, unlink, bind, or accept. The deny hooks do refuse unlink and other changes to protected entries, without an event. There is no `sys_enter_open` and no `sched_process_exec`.
- Two daemons can attach. There is no pidfile and no exclusive lock.
- `setrlimit(RLIMIT_MEMLOCK)` failure does not stop startup.
- The unix deny walk is `bpf_loop`, not a byte loop. A `while` over the 108 path bytes makes `lsm_sk_connect` fail the verifier, and the process exits before it stays attached.
