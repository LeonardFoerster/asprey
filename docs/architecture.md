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
        +--> deny: ENOENT from the LSM hook
        +--> kill: optional SIGKILL
```

Detections, tree updates, and counters go to stderr. JSON goes to stdout, or to `--log-file`. `--status` draws one row on the controlling terminal from the same observation. It is off unless set. A boot-file `deny` rule returns `ENOENT` from a BPF LSM hook. `kill` sends `SIGKILL` from userspace after the ring record. `--enforce` is off on a selector-flag run unless that flag is set. On that run a built-in `sensitive_path` stays `log`, and `deny` is not available.

## Crates

| Crate | Role |
| --- | --- |
| `asprey-ebpf` | `no_std` tracepoints. Not a default workspace member. Both this package and the daemon declare a binary named `asprey`. The host binary is the `asprey` package. |
| `asprey-common` | `no_std` POD records shared by the probes and the daemon. `Pod` for Aya exists only behind the `user` feature, which the daemon turns on. |
| `asprey-core` | Policy, process tree, `/proc` discovery, decode, tracefs check, status text, the boot-file hash, and the attach identity line. No `aya`, so `cargo test -p asprey-core` does not need `CAP_BPF`. Modules are private. The crate root re-exports what the daemon calls. |
| `asprey` | CLI, load, ring loop, JSON, stderr, and the optional tty status line. `build.rs` embeds `git describe` as `ASPREY_GIT_DESCRIBE` (a failed describe embeds `unknown` and does not fail the build), then calls `aya_build::build_ebpf`. The object is embedded from `$OUT_DIR/asprey`. |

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

Path copies use `bpf_probe_read_user_str_bytes` into a 200-byte buffer. A null pointer or a failed read returns with no event, does not increment `dropped`, and increments `path_fault`. Connect reads the address family first. If that read fails, there is no event. If it succeeds, the event is still emitted when the rest of the copy fails. In that case `target` stays zero and userspace formats it as `af0`, while `flags` still holds the family. A successful copy is 16 bytes for `AF_INET` (2), 28 for `AF_INET6` (10), or 64 for `AF_UNIX` (1). Any other family stores only the 2-byte family.

Fork inserts `{ root_tgid, ppid: parent tgid, starttime: 0 }` under the child thread id. If the insert fails, `map_full` increments and the fork event is still emitted. With the LSM hooks attached, `lsm_task_alloc` reserves that slot first, under the parent thread id with `PENDING_FORK_BIT`, and fails the `fork` with `EAGAIN` when it cannot. A summed `map_full` increase is logged and the process stays up. The insert flags are `0`, so a colliding key is replaced and its `starttime` is cleared back to 0. The next scan treats 0 as “not yet stamped” and does not discard the key for that reason.

The ring write increments per-CPU `emitted` on success and `dropped` on failure. Userspace sums them.

The object license section is the 13-byte string `Dual MIT/GPL`.

### What userspace does

Startup order in `asprey/src/main.rs`:

1. Parse the CLI. With no `--pid`, `--name`, `--cgroup`, or `--auto`, read `/etc/asprey/config.yml`. A missing file uses the compiled `configs/example.yml`. An unreadable or invalid file refuses to attach. A selector flag ignores the file and the example. Then reject `--pid 0`, an empty `--name` or `--cgroup`, and an empty selector. `--auto` on the command line fills the selector from the compiled catalog. `auto` in the boot file fills it from `/etc/asprey/agents.json`. This happens before the logger.
2. If `--status`, open `/dev/tty`. Failure returns `open /dev/tty: …; --status needs a controlling terminal`. Nothing is loaded. The logger is installed next. When stderr is a terminal of at least 16 rows and 56 columns, the logger enters the alternate screen and draws the frame: wordmark, sheen bar, one agents panel, footer. The frame fills that terminal and is drawn again when the window size changes. A smaller terminal prints `❯ asprey  ·  agent watch` and scrolling panels. When that frame is on the same tty, the header chip is the status row and the last-line row is not drawn. Otherwise the logger clears that row before each stderr record when stderr is the same file. A pipe, a journal, or any other stderr that is not a terminal stays an `env_logger` record. Default filter `info`. `RUST_LOG` overrides the filter. `RUST_LOG_STYLE` and `NO_COLOR` color the frame. A pipe stays plain. Truecolor needs `COLORTERM=truecolor` or `24bit`. JSON `"v"` stays 2.
3. Load `--policy` when that flag is set. Otherwise use a `policy` section from the boot file, or `Policy::builtin()` when the section is omitted. The compiled example and `configs/config.yml` include that section, equal to `Policy::builtin()`. A selector-flag run never reads the boot file or the example, so it is `--policy` or `Policy::builtin()`, and its rule list is empty. A boot-file run that omits `actions` clears `sensitive_components` after that load, so the file's `rules` are the only component source. An `actions` run keeps the policy lists. A slash-free `files` entry whose action is `deny` is copied into `DENY_COMP` with the other deny names. A `files` path that contains `/` stays a userspace `log` or `kill`. When the example was used because `/etc/asprey/config.yml` was missing, log `config source=example` before the policy line. With `--status`, log `status tty idle_ms=… hold_ms=… refresh_ms=…` using the values after the floors in [usage.md](usage.md). Then log `enforce=off` or `enforce=on`. Then log `action class=… action=…` for each class when `actions` is set, or `rule path=… action=…` for each boot-file rule, and `file path=… action=…` for each file entry. A boot run with `auto` reads `/etc/asprey/agents.json`, seeds it from installed catalog binaries when it is missing, and follows the enabled rows. `--auto` on the command line still uses the compiled catalog and does not touch that file. Log `auto agents=…`. Then log `agent installed id=… path=…` for each catalog binary on `PATH` or `$HOME/.local/bin`. A symlink contributes one `read_link` leaf and is not canonicalized. The same id is logged once. An install is not inserted as a root. This is before the tracefs check.
4. Read the tracefs format files. Refuse to attach on mismatch. Nothing is loaded yet.
5. Open the JSON writer. `log_file` from the boot file, or `--log-file`, is created and appended. Otherwise stdout. This happens before `load`. A failure returns before attach and does not print `detaching`. The file is `fchmod`ed to `0600` on the open descriptor, including when the inode already existed. A parent directory whose final component is `asprey` is `fchmod`ed to `0700`. Any other parent is left alone. Each JSON line clears and redraws the status row when stdout is the same file as `/dev/tty` and the frame is not on that screen. When the frame is up and stdout is that tty, the line is written and the frame is drawn again. That test follows stdout, not the log file: `--log-file` keeps the JSON text off the terminal.
6. Raise `RLIMIT_MEMLOCK` to infinity. Failure is a debug log and does not stop startup.
7. Load the object and attach every tracepoint. When a deny name will be inserted, the `.env` prefix compare is armed, or a path class is pinned, also require `bpf` in `/sys/kernel/security/lsm`, refuse a vmlinux BTF layout that disagrees with the dentry offsets, and attach `lsm_file_open`, `lsm_bprm_check`, and `lsm_sk_connect`. The hooks load when the prefix is armed even if no deny name is inserted. A run that inserts no deny name and does not arm the prefix does not load those programs. A failure returns before the daemon stays attached. Earlier links from this process are dropped with the object. There is no fallback from `deny` to `kill`. The object-load error names capabilities and `/sys/kernel/btf/vmlinux`. It does not name a probe. A probe load or attach error names that probe. `DENY_COMP` is filled from those names after load and before the `/proc` scan. A failed insert refuses to attach. On a `rules` run the names are the `deny` components. On an `actions` run they are the component names and basenames whose class is `deny`. A slash-free `files` deny is added on either run, and a name already present is stored once.
8. Install a `ctrlc` handler. The crate is built without the `termination` feature, so the handler is SIGINT only.
9. Scan `/proc` and fill `TRACKED`. Each new key logs `tree track`. Immediately before `attached; watching for agent activity` the daemon logs one stderr line, `identity build_id=… git=… boot_sha256=… path_rules=… inode_rules=…`. That line is not JSON. After it comes `optional_probes attached=… missing=…`, then `attached`. The deny maps and the inode pins are filled before this. The pin list is `/etc/asprey`, `/var/log/asprey`, the deny names under `/etc`, `/root`, `HOME`, and each directory under `/home`, and the suffix and component-path credentials, with one level of directory children. A missing required `HOME/.ssh` refuses to attach, and each discover scan refreshes the pins. `build_id` is the GNU note in `/proc/self/exe`, or `unknown` when the note is missing; a missing note still attaches. `git` is the embedded `git describe` string, with whitespace turned into `_`. `boot_sha256` is the SHA-256 of the boot text that was parsed. A selector-flag run logs `boot_sha256=none`. A missing boot file hashes the compiled example. `path_rules` and `inode_rules` count successful deny-map inserts. If nothing matched, `no process matched the selector yet; rescanning` is logged after `attached`. The first status paint is after both, so a quiet agent starts at `IDLE`.
10. Drain the ring, interpret events, maybe terminate, update the status tracker, rescan, and print counters until the flag clears or the log pipe breaks. A phase change, a new alert reason, or a new blocked reason redraws on that event. During a burst, other detail changes redraw at most every `--status-ms`, then once more when the ring drains. When the ring is empty, each poll checks the idle and hold deadlines.
11. On that clean return, end the status row with a newline if it is showing. If the frame was up, the sheen thread is joined and the primary screen is restored before `finished`, the counter line, and `detaching`. Then drop the probe links. An error return restores the primary screen without `finished`, ends the row when it is showing, and still skips the summary.

There is no pidfile and no exclusive lock. Two daemons each attach their own programs.

### Shared records

All types in `asprey-common` are `repr(C)`, have no pointers, and have no padding. Sizes are asserted.

| Item | Value |
| --- | --- |
| `Event` | 256 bytes, align 8. `comm` at offset 40, `target` at offset 56 |
| `TrackedProc` | 24 bytes, align 8: `root_tgid`, `ppid`, `starttime`, `degraded` at offset 16, `_pad` |
| `Counters` | 48 bytes: `emitted`, `dropped`, `map_full`, `walk_cap`, `path_fault`, `read_denied` |
| `COMM_LEN` | 16, including the trailing NUL |
| `TARGET_LEN` | 200, so one event fits in the 512-byte eBPF stack with scratch |
| `MAX_TRACKED` | 16,384 thread ids |
| `RING_BUF_BYTES` | 256 KiB |
| `KIND_*` | `fork` 1, `exec` 2, `exit` 3, `open` 4, `connect` 5. Anything else is the name `other` |
| `FORK_CHILD_PID_OFF` | 20, size 4. Not CO-RE |
| `SYSCALL_ARGS_OFF` | 16. First per-syscall argument. `filename` is at 24, `flags` at 32. Six slots span 48 bytes. |

`Event` fields are `ts_ns`, `pid`, `tid`, `ppid`, `root_pid`, `uid`, `kind`, `flags`, `aux`, `comm[16]`, `target[200]`.

## Process-tree tracking

`TRACKED` is a hash map from thread id to `TrackedProc`.

- Userspace inserts roots and every task whose parent walk already reaches a match, so children that existed before attach are included. The walk stops at 32 steps. The daemon’s own pid is omitted from the scan and is never chosen as a root. A walk may pass through it to an earlier match.
- `--pid`, `--name`, `--cgroup`, and `--auto` are OR’d. `--name` is an exact match on trimmed `/proc/<pid>/comm` or the executable basename. `--cgroup` is a substring of the cgroup file. `--auto` adds the catalog in `asprey-core/src/agents.rs`: exact names (`claude`, `agy`, `codex`, `grok`, `cursor`, `cursor-agent`) plus an executable-basename prefix (`grok-`). It is off unless set.
- The fork probe inserts new thread ids with `starttime` 0. The next scan stamps `/proc` starttime.
- `task_dir` uses `/proc/<tid>` when that path is a directory, and otherwise `/proc/<ppid>/task/<tid>`. The stored `ppid` is the parent tgid, which is the directory the fallback needs. A comment in `asprey/src/main.rs` and on `task_dir` says a non-leader has no `/proc/<tid>` directory. The function still tries that path first. On current Linux a non-leader thread usually does have `/proc/<tid>`, so the direct path is the one that hits. The task-subdirectory path is the fallback when the direct directory is absent. If neither directory exists, the key is removed and the userspace node is marked dead with `CLOCK_MONOTONIC`.
- If starttime differs, the key is removed and the userspace node is discarded. That is pid reuse. Starttime 0 is filled in, not treated as reuse.

Those choices are `plan_reconcile` and `plan_sync_seed` in `asprey-core/src/track.rs`. `plan_reconcile` takes the current `TrackedProc` and a proc snapshot. `plan_sync_seed` takes that value or a missing key, and the seed. They do not read the map, the clock, or `/proc`. The daemon classifies `task_dir` and `read_info`, inserts with flags `0`, removes by key, and writes the stderr line. A map error other than a missing key does not become a plan. `asprey-core` does not depend on `aya`.

A directory that exists but cannot be read keeps the key. A stamp of an existing key writes the proc starttime onto that value and keeps `root_tgid`, `ppid`, and `degraded`, including when the proc starttime is 0, and the daemon still inserts it. For a seed, map starttime 0 and a non-zero seed starttime is that same stamp, except `root_tgid` is filled from the seed when it is 0, and `ppid` stays the map value. For a seed, both starttimes 0, or equal non-zero starttimes, do not write the map and do not rewrite `ppid`, `root_tgid`, or `degraded`. A non-zero map starttime that differs from the seed, including a seed starttime of 0, replaces the map value with the seed, then discards the userspace node, then refreshes it. `tree track` is logged only for an insert or that replace. Every seed that was read still refreshes the userspace node once. A root passes the executable basename. Any other pid passes an empty exe string, so a stored path such as `/usr/bin/git` is not replaced by `git`.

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
6. Resolve the action with `resolve_event`. An `actions` run uses the class action, and a `files` entry still applies with the stricter action winning. `rule=` is then the class. A stricter `files` entry clears `rule=`. Otherwise a component rule is `deny`, `kill`, or `log`, and the stricter one wins. A built-in `sensitive_path` that is not from the component list is `log`. `deny` logs `denied action=deny errno=ENOENT` with `rule=` when a component or a class won, and does not call `terminate_group`. The `denied`, `enforced`, and `detection` lines omit `target`, `ancestors`, and `cwd`. The JSON object still has `target` and `ancestors`. `kill` calls `terminate_group`. See [Enforcement](#enforcement). That line is logged here, before the detection line. `--alerts-only` does not change this step. The JSON object is `"v": 3` and records `enforced` as `""`, `kill`, or `skipped`. An empty string means the action was not `kill`. A component match still reports `sensitive_path`.
7. With `--status`, the same observation updates `StatusTracker`, including whether step 6 killed. A phase change, a new alert reason, or a new blocked reason redraws on that event. The tracker does not write JSON and does not change `emit`. The agent board takes that same event on every run, including when `--status` is off. It also stores a hint word for that root: ordinary, unusual, sensitive, stopped, or chain. chain is a high hit and a medium hit inside the same hold. stopped is a deny or a successful kill and stays until that hold ends. The wide frame does not draw the word yet. `AgentBoard::sample` joins the remembered action to the live roots, and the wide frame draws one card per root. An ordinary open does not change a card's action line. JSON and the operations log stay as they were.
8. A non-empty `alerts` list produces a stderr `detection` line.
9. An emitted event is one JSON object per line. See [usage.md](usage.md) for the fields.

Connect targets are formatted in userspace from the raw `sockaddr`: `1.2.3.4:443`, `[2001::1]:80`, `unix:/tmp/sock`, or `af<family>`. Policy sees that string, not the raw bytes. An abstract Unix socket, whose path starts with NUL, becomes `unix:` with an empty path.

Before any program is loaded, the daemon reads `events/sched/sched_process_fork/format` and `events/syscalls/sys_enter_openat/format`, trying `/sys/kernel/tracing` and then `/sys/kernel/debug/tracing`. `sys_enter_openat` stands in for every `sys_enter_*` argument layout. Attach is refused unless `child_pid` is at offset 20 size 4, `filename` is at offset 24 size 8, and `flags` is at offset 32 size 8. An older kernel that inlines `char comm[16]` places `child_pid` at byte 44. The constants are compiled in. They are not CO-RE relocations. The x86_64 per-syscall record is an 8-byte header, a 4-byte `nr`, then one `unsigned long` slot per argument starting at byte 16. The format file names those slots. A single field called `args` is `raw_syscalls/sys_enter`, and the probes do not attach to that event. A later `__data_loc` such as `__filename_val` does not move the slots.

## Enforcement

A boot-file `rules` list names one path component and one action: `deny`, `kill`, or `log`. `deny` is stricter than `kill`, and `kill` is stricter than `log`. The shipped file and the example omit `rules` and set `actions`: `sensitive_components`, `sensitive_component_prefixes`, `sensitive_basenames`, `sensitive_suffixes`, and `sensitive_component_paths` are `deny`, and every other class is `log`. `kill` is not used for files. Their `files` list denies `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `.netrc`, `.pgpass`, `.npmrc`, `.pypirc`, `.git-credentials`, `.htpasswd`, `kubeconfig`, and `service-account.json`. `credentials`, `secrets.json`, and the other basenames are exact `PATH_RULES` keys. A directory of that name is denied too. `.env` and `.env.local` are denied in the kernel when this file is the run. `.env` is not a `PATH_RULES` key. `.envrc` is denied because it is a basename, not because it is the prefix. `/etc/shadow`, `/etc/sudoers`, and `.config/gh` are `deny` on the class, which the inode pins enforce. `SIGKILL` is not that control. `unexpected_exec`, `metadata_endpoint`, and `unusual_connect` stay `log`. Case-sensitive names miss `SSH` and `.Env`. The userspace matcher does not canonicalize. The dentry walk is the kernel object. `kill` remains legal on a custom `rules` entry and on a `files` path. The shipped file does not use it. `SIGKILL` does not fail the syscall that already entered, and it ends stealth for that process. An omitted or empty `rules` key on a file that was read, and that also omits `actions`, matches no component. `actions` replaces `rules` and sets one action for each detection class. A selector flag ignores both. That run keeps `Policy::builtin()` components for alerts. A built-in sensitive path stays `log`. It cannot `deny`, and `--enforce` does not turn that path into `kill`.

`deny` is three BPF LSM programs, `lsm_file_open`, `lsm_bprm_check`, and `lsm_sk_connect`, attached when a deny name will be inserted, the `.env` prefix compare is armed, or a path class is pinned. They share `TRACKED` with the tracepoints. `DENY_COMP` holds the `deny` component rules, or, on an `actions` run, the component names and basenames whose class is `deny`, plus a slash-free `files` deny. A name in that map is an exact dentry name, so a directory of that name is denied, and so is a file opened inside that directory. Userspace `files` matching still compares the final component, so that nested open can return `ENOENT` without a `files` hit on the denied line. A miss returns 0 and does not walk dentries. A hit walks at most 40 dentry names for an open or an exec. A tracked caller cannot ptrace untracked targets, including the daemon. A tracked open of a block device is refused. Both return `ENOENT`, like every other refusal. A connect copies 108 bytes of the kernel sockaddr once and walks that path with `bpf_loop`. A byte loop there exceeds the verifier limit, and `lsm_sk_connect` then fails to load. The hook returns `ENOENT` when a name is in the map. An abstract unix socket does not match. The tracepoints still run at `sys_enter`, so the ring record is produced and the daemon still logs the event. It does not call `terminate_group`. Stderr gets `denied action=deny errno=ENOENT`, then the `detection` line. The status row is `BLOCKED`. `events_enforced` counts `SIGKILL` only. `lsm_perm` is attached with them. On `file_permission` it judges a read of a tracked task with the inode pins and the name walk of `lsm_file_open`, and returns `ENOENT` and raises `read_denied`. A write is not judged. An untracked task costs one `TRACKED` lookup. `lsm_inode_rename`, `lsm_inode_link`, and `lsm_inode_symlink` are attached with them, so a protected object does not get a second name and another file does not take a protected one. `ALLOW_DIRS` holds the inodes of the excepted project directories: a first pass records how high each kind of exception sits above the file, and the name walk denies an env name that has none above it. Both passes are `bpf_loop` callbacks. `lsm_inode_unlink`, `rmdir`, `create`, `mknod`, `mkdir`, and `setattr` refuse to change, delete, or create a protected entry, or an entry of a pinned directory.

`kill` and `log` do not fail the syscall. `enforcement_action` returns terminate only when the resolved action is `kill`. That is a component `kill`, a file `kill`, or an `actions` class set to `kill`. A built-in `sensitive_path` from a matcher other than the component list stays `log` when `actions` is omitted. A component `log` stays `log`. `metadata_endpoint`, `unexpected_exec` alone, and `unusual_connect` stay observations unless `actions` sets that class to `kill`. `--alerts-only` does not turn `deny` or `kill` off. The JSON line is `"v": 3`. `enforced` is `""`, `kill`, or `skipped`. An empty string means the action was not `kill`. Readers of `"v": 2` lines will not see the field. A component match is `sensitive_path` at high severity, including when the action is `log`.

`terminate_group` reads the `TRACKED` starttime for the event's thread-group id (`pid`, not `tid`). A missing key or any other map error returns before `enforce_gate`. Otherwise it opens a `pidfd` and calls `enforce_gate`. On success it sends `SIGKILL` through the `pidfd`, logs `enforced action=kill signal=KILL` at warn, increments `events_enforced`, and marks the status sample `BLOCKED`. A skip or a failed `kill` logs `enforced fallback=alert-only` and leaves the sample unblocked, so that high-severity event stays `ALERT`. The detection line and the JSON object are still written afterward. `enforced` is `kill` when `terminate_group` returned `Ok` and `skipped` when it returned `Err`. The skip reason stays on stderr. One failed kill does not clear the flag.

The gate refuses pid 0, pid 1, and the daemon's own pid. It does not read the map. A non-zero stored starttime must equal `/proc/<pid>/stat`. A stored 0 (forked, not yet scanned) passes when the process started no later than the event (`event_start_ticks`). A missing key and any other map error return before the gate. Custom `rules` and `files` may still say `kill`. The reason strings, the status wording, and the manual check are in [usage.md](usage.md#enforcement).

## Status

The status source is `StatusTracker` in `asprey-core`. It does not load eBPF and it does not open a terminal. `StatusTracker::sample` is what a tty row, and a later tray or agent, should read. The tty adapter is `asprey/src/status_out.rs`. It keeps a `StatusCursor` so it can skip an unchanged sample. That cursor is not shared with the tracker, so another consumer can follow the same tracker without fighting the row.

Derivation, for one decoded ring record:

1. `interpret` updates the process tree and calls `Policy::alerts`. The observation carries `severity` (`max_severity`), the alert codes, `interest`, `access`, `target`, and `comm`. The tracker does not call the policy again.
2. The daemon passes those fields in, plus `noise` when `interest` is `noise`. A short or malformed record is not passed.
3. A `deny`, or a successful `kill`, starts `BLOCKED` for `--status-hold-ms`. The detail is `blocked access to`, `blocked exec of`, `blocked connect to`, or `blocked sensitive path` when the target is empty. That hold outranks `ALERT`. The same event does not also start `ALERT`. Another `deny` or successful kill replaces the blocked text and restarts the hold. A later alert that was not blocked does not replace it until the block hold ends. The hold and the idle window both use a strict less-than, so the phase has already changed at exactly that many milliseconds.
4. Otherwise, high severity starts `ALERT` and stores a reason: `accessed` or `executed` for `sensitive_path`, `connected to` for a sensitive unix path or `metadata_endpoint`. The hold is `--status-hold-ms` from that event. A later high-severity event that was not a successful kill replaces the reason and restarts the hold.
5. Any other attributed event, including medium severity, is `WATCHING` until `--status-idle-ms` passes with no events. Noise refreshes that deadline and leaves the previous detail in place.
6. Otherwise the sample is `IDLE` with `no recent activity`.

`format_status_line` is the text the tty writes when the frame is not pinned to that terminal. The frame reads the same sample and draws the phase chip. Another consumer can ignore the line and use `StatusPhase` plus the detail string. The words, the timers, and the limits are in [usage.md](usage.md).

## Design decisions

- **Policy stays in userspace.** The miss path is then a lookup and a return, and the rules can be unit-tested without `CAP_BPF`. The cost is that every open on the machine still enters the tracepoint.
- **One 256-byte record for every kind.** The probe and the daemon cannot drift field by field. The cost is unused `target` bytes on fork and exit, and a hard cap on path length.
- **Compiled offsets, checked at startup, not CO-RE.** A wrong `child_pid` offset would poison `TRACKED`. Refusing to attach is safer than relocating a layout this prototype has not tested. The cost is that other architectures and older fork layouts do not run.
- **The kernel map attributes. The userspace tree explains.** Ancestry can be repaired when fork and exit arrive out of order without letting a userspace bug decide which tasks the probes follow.
- **Lineage parent is not rewritten on re-parent.** The log answers “who spawned this”, not “who owns it after the parent exited”.
- **Noise opens are dropped by default.** Shared libraries and `/proc` dominate `open` rate. Alerts are never classified as noise. `--all-events` and `--alerts-only` are the other two emit modes.
- **`--policy` replaces the built-in lists.** It does not merge. Missing keys load as empty lists. Unknown keys are rejected. `policies/default.json` is the checked-in mirror of `Policy::builtin()`, not a file the daemon opens on its own. The shipped boot file's `policy:` section is that same set. A boot file that omits the key still uses the compiled lists.
- **Global tracepoints, not a cgroup program.** The agent is selected from userspace after the probes are already attached. Moving open and connect onto a cgroup once the agent is known is a later design. This prototype does not do it.
- **`asprey-core` has no eBPF dependency.** The fast test does not need root. The live check is `sudo ./scripts/smoke.sh` after a release build.
- **The status line is opt-in and not a second event schema.** It reads the observation the daemon already built. `StatusTracker::sample` is the reusable source. The tty row is one consumer. It does not add a ring, a socket, a status file, or an HTTP server. The default is off, so stdout JSON and stderr logs stay as they were. High severity is held on the row so the reason stays readable. Medium severity stays `WATCHING`. A successful kill is `BLOCKED` and outranks `ALERT`.
- **`deny` is a kernel LSM check. `kill` and `log` stay userspace.** See [Enforcement](#enforcement). The component action is resolved in `asprey-core`. Only `deny` names are copied into `DENY_COMP`. The tracepoints do not match paths. A flag-only run attaches the deny programs only with `--enforce --policy`.

## Current limitations

- `kill` does not stop the syscall that was entered. `deny` stops that call. A `read` of a protected file through an already-open descriptor is refused by `lsm_perm`; a write or `mmap` of one is not. Neither covers `metadata_endpoint`, `unexpected_exec` alone, or `unusual_connect`. Starttime `0`, a missing `TRACKED` key, and a map read error do not signal. The `/proc` compare still runs when the stored starttime is non-zero. The `/proc` read and the `kill` are separate calls, so a pid can still be reused between them. The JSON line records a kill as `enforced` `kill` or `skipped` and does not record a denial or the skip reason. A bind mount whose dentry names are not the component can miss a `deny` rule. Details are in [usage.md](usage.md).
- Pids are the daemon’s pid namespace. Container pids are not translated.
- A child re-parented before attach is attributed only if some still-living ancestor matches the selector.
- When the leader’s map key is removed, threads that never received their own key stop matching, and their exit was never emitted.
- The map holds at most 16,384 thread ids. A failed insert still emits the fork event, but that child has no key of its own.
- The ring is 256 KiB. `dropped` means a ring write failed. Those events are gone. A failed path read writes no event and is counted as `path_fault`, not `dropped`.
- Exec is the enter tracepoint, not `sched_process_exec`. The record is the attempt, including a failed exec.
- Paths are the syscall string, not a canonical path. Unix paths longer than 62 bytes and file paths longer than 199 bytes are truncated.
- Connect records the `sockaddr` only. DNS names are not recovered.
- Only SIGINT runs the detach log. SIGTERM and `SIGKILL` do not. The kernel drops the probes when the process file descriptors close. A release panic aborts and also skips the log.
- Probes are global. The miss path does not copy user memory, and it is not free: the tracepoint still runs.
- The offset constants are not behind `target_arch`. A non-x86_64 kernel whose format file disagrees will refuse to attach. One whose format file happens to match has not been validated here.
- There is no probe for read, write, mmap, unlink, bind, or accept. There is no `sys_enter_open` and no `sched_process_exec`.

Detection gaps and false positives are in [events-and-detection.md](events-and-detection.md).

## Lifetime

The links belong to the daemon process and nothing is pinned under bpffs, so a stop, restart, or crash leaves the machine with no hooks until the next start. This is deliberate: a pinned LSM program with an empty `TRACKED` map would allow every call. `scripts/install.sh` covers an upgrade by attaching the new build before it restarts the service. The unit is `Type=notify` and ordered before user sessions, and the daemon keeps `/var/log/asprey/last-seen` so the next start can log how long nothing was attached. See [usage.md](usage.md).
