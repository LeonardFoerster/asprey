# Architecture

Asprey is a Cargo workspace. The daemon (`asprey`) loads an embedded eBPF object, fills a kernel map with the agent’s threads, and reads a ring of fixed-size events. Userspace updates an in-memory process tree, runs the policy, and writes JSON. The kernel map decides which tasks are attributed to the agent. The userspace tree exists so a log line can name the chain back to that agent.

```
/proc scan                          tracepoints
(name, pid, cgroup)                 fork, exit, execve, execveat,
        |                           openat, openat2, connect
        v                                   |
 userspace inserts roots                    v
 into the TRACKED map               eBPF: tid hit, else tgid hit?
        |                                   | no  -> return
        |                                   | yes -> 256-byte Event
        v                                   v
 in-memory process tree  <------  EVENTS ring buffer
        |
        v
 policy (paths, exec names, addresses, ports)
        |
        +--> one JSON object per line
        |
        +--> optional status line on /dev/tty (--status)
        |
        +--> optional EPERM from the deny hooks (DENY_COMP)
        +--> optional SIGKILL (kill rule, or enforce on a built-in sensitive path)
```

Detections, tree updates, and counters go to stderr. JSON goes to stdout, or to `--log-file`. `--status` draws one row on the controlling terminal from the same observation. It is off unless set. A boot-file `deny` rule returns `EPERM` from an LSM hook. A `kill` rule, and a built-in sensitive path while `enforce` is on, send `SIGKILL` from userspace after the ring is read. `kill` and `log` do not fail the syscall.

## Crates

| Crate | Role |
| --- | --- |
| `asprey-ebpf` | `no_std` tracepoints, plus three LSM programs when a rule is `deny`. Not a default workspace member. Both this package and the daemon declare a binary named `asprey`. The host binary is the `asprey` package. |
| `asprey-common` | `no_std` POD records shared by the probes and the daemon. `Pod` for Aya exists only behind the `user` feature, which the daemon turns on. |
| `asprey-core` | Policy, component rules, process tree, `/proc` discovery, decode, tracefs check, deny BTF check, status text. No `aya`, so `cargo test -p asprey-core` does not need `CAP_BPF`. Modules are private. The crate root re-exports what the daemon calls. |
| `asprey` | CLI, load, ring loop, JSON, stderr, and the optional tty status line. `build.rs` calls `aya_build::build_ebpf` and the object is embedded from `$OUT_DIR/asprey`. |

## Kernel and userspace

### What the probes do

Seven tracepoints. Program names stay inside the 15-character BPF object-name limit.

| Program | Tracepoint | On a hit |
| --- | --- | --- |
| `on_fork` | `sched/sched_process_fork` | Read `child_pid` at byte 20. Insert that thread id into `TRACKED`. Emit a fork event. No user-memory copy. |
| `on_exit` | `sched/sched_process_exit` | Look up **only** the current thread id. Remove that key. Emit an exit event. No tgid fallback, no user-memory copy. |
| `on_exec` | `syscalls/sys_enter_execve` | Copy the path from argument 0. `flags` is 0. |
| `on_execat` | `syscalls/sys_enter_execveat` | Copy the path from argument 1. `flags` is argument 4 (`flags`, not `envp`), truncated to `u32`. |
| `on_open` | `syscalls/sys_enter_openat` | Copy the path from argument 1. `flags` is argument 2. |
| `on_open2` | `syscalls/sys_enter_openat2` | Copy the path from argument 1. `flags` is the low 32 bits of the first `u64` of `struct open_how`. |
| `on_connect` | `syscalls/sys_enter_connect` | Copy a `sockaddr`. `flags` is the address family. `aux` is the address-length argument. |

For fork and the syscall probes, the miss path looks up the current thread id and, if that misses and the thread is not the leader, the thread-group id. A miss returns without copying user memory and without writing the ring. Exit does not use the leader fallback, so a thread that never received its own key emits no exit even while its leader is tracked.

On a hit, the probe fills `ts_ns` from `bpf_ktime_get_ns`, `tid` and `pid` (tgid) from `bpf_get_current_pid_tgid`, `ppid` and `root_pid` from the map value, `uid` from the low 32 bits of `bpf_get_current_uid_gid`, and `comm` from `bpf_get_current_comm`. Fork then overwrites `pid` and `tid` with the new kernel pid, `ppid` with the forking thread’s tgid, and `aux` with the forking thread’s tid. The fork `comm` is still the parent’s, because the tracepoint runs in the parent before the child is woken.

Path copies use `bpf_probe_read_user_str_bytes` into a 200-byte buffer. A null pointer or a failed read returns with no event and does not increment `dropped`. Connect reads the address family first. If that read fails, there is no event. If it succeeds, the event is still emitted when the rest of the copy fails. In that case `target` stays zero and userspace formats it as `af0`, while `flags` still holds the family. A successful copy is 16 bytes for `AF_INET` (2), 28 for `AF_INET6` (10), or 64 for `AF_UNIX` (1). Any other family stores only the 2-byte family.

Fork inserts `{ root_tgid, ppid: parent tgid, starttime: 0 }` under the child thread id. If the insert fails, `map_full` increments and the fork event is still emitted. The insert flags are `0`, so a colliding key is replaced and its `starttime` is cleared back to 0. The next scan treats 0 as “not yet stamped” and does not discard the key for that reason.

The ring write increments per-CPU `emitted` on success and `dropped` on failure. Userspace sums them.

The object license section is the 13-byte string `Dual MIT/GPL`.

### Deny hooks

Three BPF LSM programs share `TRACKED` with the tracepoints. They attach only when at least one boot-file rule has action `deny`. Program names stay inside the 15-character limit.

| Program | Hook | On a hit |
| --- | --- | --- |
| `lsm_file_open` | `file_open` | Walk the opened file's dentry. |
| `lsm_bprm_check` | `bprm_check_security` | Walk `linux_binprm.file`. |
| `lsm_sk_connect` | `socket_connect` | Split a non-abstract `AF_UNIX` path. Other families return 0. |

A previous non-zero LSM return is passed through, so this program does not undo another denial. The hook then looks up the current thread the same way as a syscall probe. A miss returns 0 and does not walk a dentry or read a sockaddr. After a hit the program reads kernel memory with `bpf_probe_read_kernel`. It does not copy user memory, write the ring, allocate, log, or signal. If any component is in `DENY_COMP`, it returns `-EPERM` (`-1`). Otherwise it returns 0.

The open and exec walks follow `d_parent` at most 40 names and stop when `dentry == d_parent`. A name longer than 31 bytes is not a key. Reaching the bound without a match allows the call. A failed pointer read allows the call. The connect hook does not walk dentries. `bpf_d_path` is not used. The bound, and a bind mount whose chain omits the component, are part of the match.

`DENY_COMP` is a hash map. The key is `[u8; 32]`, the component text plus a trailing NUL. The value is `u8` `1`. `max_entries` is `MAX_DENY_COMPONENTS` (64). Only `deny` components are inserted. `kill` and `log` stay out of the map. Userspace fills it after load and before the first `/proc` scan. A flag run leaves the map empty and does not call `Lsm::load`.

The programs live in the same object as the tracepoints. `Ebpf::load` does not verify a program until that program's `load` is called, so a flag run does not need `bpf` in the LSM list. If the object's own BTF cannot be loaded into the kernel, an object that contains an LSM section fails that load for every run, including one that never attaches the hooks. The object is not split.

Before that load, when a deny rule is present, the daemon reads `/sys/kernel/security/lsm` and requires a whole entry `bpf`. It also reads `/sys/kernel/btf/vmlinux` and refuses when `file.f_path` (64), `path.dentry` (8), `dentry.d_parent` (24), `dentry.d_name` (32), `qstr.name` (8), or `linux_binprm.file` (88) disagree. Those offsets are not CO-RE. `f_path` and `d_name` sit in anonymous unions. A failed LSM load or attach names the program and drops the object. There is no fallback to `kill`. A failed `DENY_COMP` insert names the component and returns before the scan.

### What userspace does

Startup order in `asprey/src/main.rs`:

1. Parse the CLI. With no `--pid`, `--name`, `--cgroup`, or `--auto`, read `/etc/asprey/config.yml` and refuse to attach if it is missing, unreadable, or invalid. A selector flag ignores that file. Then reject `--pid 0`, an empty `--name` or `--cgroup`, and an empty selector. `--auto`, from the flag or the file, fills the selector from the catalog. This happens before the logger.
2. If `--status`, open `/dev/tty`. Failure returns `open /dev/tty: …; --status needs a controlling terminal`. Nothing is loaded. The logger then clears that row before each stderr record when stderr is the same file. Without `--status`, `env_logger` on stderr. Default filter `info`. `RUST_LOG` overrides the filter. `RUST_LOG_STYLE` selects the color of stderr records only.
3. Load `--policy` when that flag is set. Otherwise use a `policy` section from the boot file, or `Policy::builtin()` when the section is omitted. A selector-flag run never reads the boot file, so it is `--policy` or `Policy::builtin()`. A boot-file run then clears `sensitive_components`, so the file's `rules` are the only component source. The policy log is written after that clear, which is why `components=` is 0 on a boot-file run. With `--status`, log `status tty idle_ms=… hold_ms=… refresh_ms=…` using the values after the floors in [usage.md](usage.md). Then log `enforce=off` or `enforce=terminate class=sensitive_path`. When `rules` is non-empty, log `rule path=… action=…` once per rule. With `--auto`, log `auto agents=…`. Then log `agent installed id=… path=…` for each catalog binary on `PATH` or `$HOME/.local/bin`. A symlink contributes one `read_link` leaf and is not canonicalized. The same id is logged once. An install is not inserted as a root. This is before the tracefs check.
4. Read the tracefs format files. Refuse to attach on mismatch. Nothing is loaded yet.
5. `load` starts here. When a rule is `deny`, the LSM list check and the BTF member check run first and return before the object is loaded. Then raise `RLIMIT_MEMLOCK` to infinity. Failure of that call is a debug log and does not stop startup.
6. Load the object and attach every tracepoint. When a rule is `deny`, the three LSM programs are loaded and attached after the tracepoints. A failure returns before the daemon stays attached. Earlier links from this process are dropped with the object. The object-load error names capabilities and `/sys/kernel/btf/vmlinux`. It does not name a probe. A probe load or attach error names that probe. `DENY_COMP` is filled with the deny components before the JSON writer is opened and before the `/proc` scan. A failed insert names the component and returns. The map handle is taken on every run so the file descriptor stays alive. A run with no `deny` rule leaves it empty.
7. Open the JSON writer. `log_file` from the boot file, or `--log-file`, is created and appended. Otherwise stdout. This happens after attach, so a failure to open the file drops the probes and does not print `detaching`. Each JSON line clears and redraws the status row when stdout is the same file as `/dev/tty`. That test follows stdout, not the log file: `--log-file` keeps the JSON text off the terminal, and the row is still cleared and drawn again when stdout is the terminal.
8. Install a `ctrlc` handler. The crate is built without the `termination` feature, so the handler is SIGINT only.
9. Scan `/proc` and fill `TRACKED`. Each new key logs `tree track` before `attached; watching for agent activity`. If nothing matched, `no process matched the selector yet; rescanning` is logged after that line. The first status paint is after both, so a quiet agent starts at `IDLE`.
10. Drain the ring, interpret events, apply a `deny` log or a `kill`, update the status tracker, rescan, and print counters until the flag clears or the log pipe breaks. A phase change, a new alert reason, or a new blocked reason redraws on that event. During a burst, other detail changes redraw at most every `--status-ms`, then once more when the ring drains. When the ring is empty, each poll checks the idle and hold deadlines.
11. On that clean return, end the status row with a newline if it is showing, print counters once more, log `detaching`, and drop the probe links. An error return after the row is showing also ends the row, and still skips the summary.

There is no pidfile and no exclusive lock. Two daemons each attach their own programs.

### Shared records

All types in `asprey-common` are `repr(C)`, have no pointers, and have no padding. Sizes are asserted.

| Item | Value |
| --- | --- |
| `Event` | 256 bytes, align 8. `comm` at offset 40, `target` at offset 56 |
| `TrackedProc` | 16 bytes: `root_tgid`, `ppid`, `starttime` |
| `Counters` | 24 bytes: `emitted`, `dropped`, `map_full` |
| `COMM_LEN` | 16, including the trailing NUL |
| `TARGET_LEN` | 200, so one event fits in the 512-byte eBPF stack with scratch |
| `MAX_TRACKED` | 16,384 thread ids |
| `RING_BUF_BYTES` | 256 KiB |
| `KIND_*` | `fork` 1, `exec` 2, `exit` 3, `open` 4, `connect` 5. Anything else is the name `other` |
| `FORK_CHILD_PID_OFF` | 20, size 4. Not CO-RE |
| `SYSCALL_ARGS_OFF` | 16. First per-syscall argument. `filename` is at 24, `flags` at 32. Six slots span 48 bytes. |
| `DENY_KEY_LEN` | 32. Component text plus a trailing NUL, so the text is at most 31 bytes |
| `MAX_DENY_COMPONENTS` | 64. Asserted. The shipped file uses nine |
| `FILE_F_PATH_OFF` | 64. Not CO-RE. Anonymous union that holds `f_path` |
| `PATH_DENTRY_OFF` | 8 |
| `DENTRY_PARENT_OFF` | 24 |
| `DENTRY_NAME_OFF` | 32. Anonymous union that holds `d_name` |
| `QSTR_NAME_OFF` | 8 |
| `BINPRM_FILE_OFF` | 88 |

`Event` fields are `ts_ns`, `pid`, `tid`, `ppid`, `root_pid`, `uid`, `kind`, `flags`, `aux`, `comm[16]`, `target[200]`.

## Process-tree tracking

`TRACKED` is a hash map from thread id to `TrackedProc`.

- Userspace inserts roots and every task whose parent walk already reaches a match, so children that existed before attach are included. The walk stops at 32 steps. The daemon’s own pid is omitted from the scan and is never chosen as a root. A walk may pass through it to an earlier match.
- `--pid`, `--name`, `--cgroup`, and `--auto` are OR’d. `--name` is an exact match on trimmed `/proc/<pid>/comm` or the executable basename. `--cgroup` is a substring of the cgroup file. `--auto` adds the catalog in `asprey-core/src/agents.rs`: exact names plus an executable-basename prefix (`grok-`). It is off unless set.
- The fork probe inserts new thread ids with `starttime` 0. The next scan stamps `/proc` starttime.
- `task_dir` uses `/proc/<tid>` when that path is a directory, and otherwise `/proc/<ppid>/task/<tid>`. The stored `ppid` is the parent tgid, which is the directory the fallback needs. A comment in `asprey/src/main.rs` and on `task_dir` says a non-leader has no `/proc/<tid>` directory. The function still tries that path first. On current Linux a non-leader thread usually does have `/proc/<tid>`, so the direct path is the one that hits. The task-subdirectory path is the fallback when the direct directory is absent. If neither directory exists, the key is removed and the userspace node is marked dead with `CLOCK_MONOTONIC`.
- If starttime differs, the key is removed and the userspace node is discarded. That is pid reuse. Starttime 0 is filled in, not treated as reuse.

Those choices are `plan_reconcile` and `plan_sync_seed` in `asprey-core/src/track.rs`. `plan_reconcile` takes the current `TrackedProc` and a proc snapshot. `plan_sync_seed` takes that value or a missing key, and the seed. They do not read the map, the clock, or `/proc`. The daemon classifies `task_dir` and `read_info`, inserts with flags `0`, removes by key, and writes the stderr line. A map error other than a missing key does not become a plan. `asprey-core` does not depend on `aya`.

A directory that exists but cannot be read keeps the key. A stamp of an existing key writes the proc starttime onto that value and keeps `root_tgid` and `ppid`, including when the proc starttime is 0, and the daemon still inserts it. For a seed, map starttime 0 and a non-zero seed starttime is that same stamp, except `root_tgid` is filled from the seed when it is 0, and `ppid` stays the map value. For a seed, both starttimes 0, or equal non-zero starttimes, do not write the map and do not rewrite `ppid` or `root_tgid`. A non-zero map starttime that differs from the seed, including a seed starttime of 0, replaces the map value with the seed, then discards the userspace node, then refreshes it. `tree track` is logged only for an insert or that replace. Every seed that was read still refreshes the userspace node once. A root passes the executable basename. Any other pid passes an empty exe string, so a stored path such as `/usr/bin/git` is not replaced by `git`.

Existing keys are reconciled before seeds are applied. When that removes a key because starttime changed and the pid is still selected, the seed loop inserts it again. If the userspace node was present, that scan logs `tree reuse` before `tree track`. The node refresh can log another tree line between them.

Syscall probes match the current tid first, then the tgid. A thread that was already running at attach, and never received its own key, still hits open, exec, and connect while the leader’s key remains. When that leader key is removed, those threads stop matching. Threads cloned after tracking keep their own keys, including across the leader’s exit, while their `/proc` directory is still visible.

`ProcTree` is only the log lineage.

- A new life is `died_ns != 0` and `ts_ns > died_ns`. Timestamp 0 never resurrects a pid. A dead node whose `died_ns` is still 0 stays dead.
- Fork and exec that are not a new life fill in lineage and stay dead. Open and connect do not backfill a dead node. They resurrect a pid only when the timestamp is a new life.
- An exit is ignored only when the node is alive, `born_ns` and `ts_ns` are both non-zero, and `ts_ns` is older than `born_ns`. That keeps a late exit from the previous life from killing the new one. An exit timestamp of 0 still marks a live node dead, and it does not overwrite `died_ns`. A second exit does not move `died_ns` forward.
- `ppid` is the fork parent, or the first `/proc` sample. Linux re-parenting a child does not rewrite ancestry. The daemon logs `tree reparent` once and stores the new parent on `reparent_ppid`. If the original parent had already exited before attach, it is not in `/proc` and cannot be recovered.
- An exec is the enter tracepoint, so it includes a failed exec. Userspace sets `comm` to the basename of the requested path. The fork `comm` stays the parent’s until the next scan or an exec. A scan logs `tree comm` when it changes. A `/proc` refresh does not replace a stored exec path such as `/usr/bin/git` with the basename `git`. A root discovered from `/proc` is labeled with the executable basename, because no syscall path exists yet.
- Exit of a non-leader uses `tid` as the tree key. The leader stays alive.
- Ancestry walks the lineage parent, root first, at most 32 steps, and stops at the recorded root. The string is `pid:comm/pid:comm`. `/`, `"`, and control characters in `comm` become `_`.
- Prune drops dead tasks that are not ancestors of a live task, oldest death first. It runs when the tree has more than 4096 nodes or when those dead leaves exceed 256. Live nodes and dead ancestors are kept, so the tree can grow past 4096. These caps are not CLI flags.

## Event flow

1. A tracepoint runs for every matching syscall on the machine.
2. The probe returns unless the task is in `TRACKED` (with the exit exception above).
3. A hit writes one `Event` into a 256 KiB per-CPU ring, or increments `dropped` if the write fails.
4. The daemon takes one ring record. A record shorter than 256 bytes increments `events_malformed`, logs `dropped a short ring-buffer record (N bytes)` at warn, and is not interpreted.
5. `interpret` updates the tree, runs `Policy::alerts`, classifies interest, and decides whether to emit. Tree updates are logged (`tree …`) here, before any kill.
6. For an open, an exec, or a unix connect whose path after `unix:` is non-empty, `resolve_decision` picks `deny`, `kill`, `log`, or none. `builtin_sensitive` is whether step 5 already reported `sensitive_path`. A component-rule hit then adds that alert at high severity and recomputes interest and emit. `deny` logs `denied action=deny errno=EPERM` and does not call `terminate_group`. `kill` runs `terminate_group`. See [Enforcement](#enforcement). That stderr line is logged here, before the detection line. `--alerts-only` does not change this step. The JSON object is not marked.
7. With `--status`, the same observation updates `StatusTracker`, including whether step 6 set `blocked`. A `deny` and a successful kill both do. A phase change, a new alert reason, or a new blocked reason redraws on that event. The tracker does not write JSON and does not change `emit`.
8. A non-empty `alerts` list produces a stderr `detection` line.
9. An emitted event is one JSON object per line. See [usage.md](usage.md) for the fields.

Connect targets are formatted in userspace from the raw `sockaddr`: `1.2.3.4:443`, `[2001::1]:80`, `unix:/tmp/sock`, or `af<family>`. Policy sees that string, not the raw bytes. An abstract Unix socket, whose path starts with NUL, becomes `unix:` with an empty path.

Before any program is loaded, the daemon reads `events/sched/sched_process_fork/format` and `events/syscalls/sys_enter_openat/format`, trying `/sys/kernel/tracing` and then `/sys/kernel/debug/tracing`. `sys_enter_openat` stands in for every `sys_enter_*` argument layout. Attach is refused unless `child_pid` is at offset 20 size 4, `filename` is at offset 24 size 8, and `flags` is at offset 32 size 8. An older kernel that inlines `char comm[16]` places `child_pid` at byte 44. The constants are compiled in. They are not CO-RE relocations. The x86_64 per-syscall record is an 8-byte header, a 4-byte `nr`, then one `unsigned long` slot per argument starting at byte 16. The format file names those slots. A single field called `args` is `raw_syscalls/sys_enter`, and the probes do not attach to that event. A later `__data_loc` such as `__filename_val` does not move the slots.

## Enforcement

`deny`, `kill`, and `log` are the component actions. `deny` is the LSM path in [Deny hooks](#deny-hooks). It adds no JSON field. `kill` and `log` add no probe. The tracepoints stay `sys_enter`, so those two actions do not fail the syscall. The ring is read later, and the open, exec, or connect has usually already finished.

`resolve_action` is the one walk. On a boot-file run the component list in `Policy` is empty, and `rules` is the source. On a flag run the built-in or `--policy` components remain, and there are no rules, so `deny` is unavailable. A built-in `sensitive_path` is `kill` only when `enforce` is on. A component `kill` does not consult that flag. `enforcement_action` returns terminate only when the resolved action is `kill`. A `sensitive_path` alert alone is not enough, because `log` and `deny` also report that code. `metadata_endpoint`, `unexpected_exec` alone, and `unusual_connect` stay observations. `--alerts-only` does not turn `deny` or `kill` off.

`deny` logs `denied action=deny errno=EPERM` at warn, does not increment `events_enforced`, and marks the status sample `BLOCKED`. The process is not signaled.

`terminate_group` reads the `TRACKED` starttime for the event's thread-group id (`pid`, not `tid`) and calls `enforce_gate`. On success it calls `kill(pid, SIGKILL)`, logs `enforced action=kill signal=KILL` at warn, increments `events_enforced`, and marks the status sample `BLOCKED`. A skip or a failed `kill` logs `enforced fallback=alert-only` and leaves the sample unblocked, so that high-severity event stays `ALERT`. The detection line and the JSON object are still written afterward. The JSON object has no enforcement field. One failed kill does not clear the flag. `events_enforced` counts successful `SIGKILL` only.

The gate refuses pid 0, pid 1, and the daemon's own pid. When the stored starttime is non-zero it also refuses a missing `/proc/<pid>/stat` and a starttime that does not match that file. Starttime 0, or a missing `TRACKED` key, skips those two checks and the daemon still calls `kill`. A dead pid then fails in `kill` and is logged as a fallback. The reason strings, the status wording, and the manual check are in [usage.md](usage.md#enforcement).

## Status

The status source is `StatusTracker` in `asprey-core`. It does not load eBPF and it does not open a terminal. `StatusTracker::sample` is what a tty row, and a later tray or agent, should read. The tty adapter is `asprey/src/status_out.rs`. It keeps a `StatusCursor` so it can skip an unchanged sample. That cursor is not shared with the tracker, so another consumer can follow the same tracker without fighting the row.

Derivation, for one decoded ring record:

1. `interpret` updates the process tree and calls `Policy::alerts`. A component-rule hit then adds `sensitive_path` before the tracker runs. The observation carries `severity` (`max_severity`), the alert codes, `interest`, `access`, `target`, and `comm`. The tracker does not call the policy again.
2. The daemon passes those fields in, plus `noise` when `interest` is `noise`. A short or malformed record is not passed.
3. `blocked: true` starts `BLOCKED` for `--status-hold-ms`. The daemon sets that for a `deny` and for a `kill` that sent the signal. The detail is `blocked access to`, `blocked exec of`, `blocked connect to`, or `blocked sensitive path` when the target is empty. That hold outranks `ALERT`. The same event does not also start `ALERT`. Another blocked sample replaces the blocked text and restarts the hold. A later alert that is not blocked does not replace it until the block hold ends. The hold and the idle window both use a strict less-than, so the phase has already changed at exactly that many milliseconds.
4. Otherwise, high severity starts `ALERT` and stores a reason: `accessed` or `executed` for `sensitive_path`, `connected to` for a sensitive unix path or `metadata_endpoint`. A `log` action stays on this path. The hold is `--status-hold-ms` from that event. A later high-severity event that is not blocked replaces the reason and restarts the hold.
5. Any other attributed event, including medium severity, is `WATCHING` until `--status-idle-ms` passes with no events. Noise refreshes that deadline and leaves the previous detail in place.
6. Otherwise the sample is `IDLE` with `no recent activity`.

`format_status_line` is the text the tty writes. Another consumer can ignore it and use `StatusPhase` plus the detail string. The words, the timers, and the limits are in [usage.md](usage.md).

## Design decisions

- **Policy stays in userspace.** The miss path is then a lookup and a return, and the rules can be unit-tested without `CAP_BPF`. The cost is that every open on the machine still enters the tracepoint.
- **One 256-byte record for every kind.** The probe and the daemon cannot drift field by field. The cost is unused `target` bytes on fork and exit, and a hard cap on path length.
- **Compiled offsets, checked at startup, not CO-RE.** A wrong `child_pid` offset would poison `TRACKED`. Refusing to attach is safer than relocating a layout this prototype has not tested. The cost is that other architectures and older fork layouts do not run.
- **The kernel map attributes. The userspace tree explains.** Ancestry can be repaired when fork and exit arrive out of order without letting a userspace bug decide which tasks the probes follow.
- **Lineage parent is not rewritten on re-parent.** The log answers “who spawned this”, not “who owns it after the parent exited”.
- **Noise opens are dropped by default.** Shared libraries and `/proc` dominate `open` rate. Alerts are never classified as noise. `--all-events` and `--alerts-only` are the other two emit modes.
- **`--policy` replaces the built-in lists.** It does not merge. Missing keys load as empty lists. Unknown keys are rejected. `policies/default.json` is the checked-in mirror of `Policy::builtin()`, not a file the daemon opens on its own.
- **Global tracepoints, not a cgroup program.** The agent is selected from userspace after the probes are already attached. Moving open and connect onto a cgroup once the agent is known is a later design. This prototype does not do it.
- **`asprey-core` has no eBPF dependency.** The fast test does not need root. The live check is `sudo ./scripts/smoke.sh` after a release build.
- **The status line is opt-in and not a second event schema.** It reads the observation the daemon already built. `StatusTracker::sample` is the reusable source. The tty row is one consumer. It does not add a ring, a socket, a status file, or an HTTP server. The default is off, so stdout JSON and stderr logs stay as they were. High severity is held on the row so the reason stays readable. Medium severity stays `WATCHING`. A `deny` and a successful kill are `BLOCKED` and outrank `ALERT`.
- **`deny` is a kernel component match. `kill` and `log` stay in userspace.** See [Enforcement](#enforcement). `DENY_COMP` holds only `deny` components. Basename, prefix, suffix, and component-path rules stay in `Policy`. The probes do not signal and do not rewrite syscall arguments. A flag run does not attach the LSM programs.

## Current limitations

- `kill` and `log` do not stop the syscall that was entered. `deny` returns `EPERM` from the LSM hook and does not increment `events_enforced`. None of the three covers `metadata_endpoint`, `unexpected_exec` alone, or `unusual_connect`. A missing or zero starttime in `TRACKED` skips the pid-reuse check. The `/proc` read and the `kill` are separate calls, so a pid can still be reused between them. The JSON line does not record the kill or the denial. The dentry walk allows a path deeper than 40 names, a component longer than 31 bytes, and a bind mount whose chain omits the denied name. Details and the manual kill check are in [usage.md](usage.md).
- Pids are the daemon’s pid namespace. Container pids are not translated.
- A child re-parented before attach is attributed only if some still-living ancestor matches the selector.
- When the leader’s map key is removed, threads that never received their own key stop matching, and their exit was never emitted.
- The map holds at most 16,384 thread ids. A failed insert still emits the fork event, but that child has no key of its own.
- The ring is 256 KiB. `dropped` means a ring write failed. Those events are gone. A failed path read is silent and is not counted as `dropped`.
- Exec is the enter tracepoint, not `sched_process_exec`. The record is the attempt, including a failed exec.
- Paths are the syscall string, not a canonical path. Unix paths longer than 62 bytes and file paths longer than 199 bytes are truncated.
- Connect records the `sockaddr` only. DNS names are not recovered.
- Only SIGINT runs the detach log. SIGTERM and `SIGKILL` do not. The kernel drops the probes when the process file descriptors close. A release panic aborts and also skips the log.
- Probes are global. The miss path does not copy user memory, and it is not free: the tracepoint still runs.
- The offset constants are not behind `target_arch`. A non-x86_64 kernel whose format file disagrees will refuse to attach. One whose format file happens to match has not been validated here. The deny member offsets are the same kind of constant. A vmlinux BTF that disagrees refuses the LSM attach and leaves the tracepoints unattached for that run, because the check runs before `Ebpf::load`. A flag run does not perform that check.
- There is no probe for read, write, mmap, unlink, bind, or accept. There is no `sys_enter_open` and no `sched_process_exec`.

Detection gaps and false positives are in [events-and-detection.md](events-and-detection.md).
