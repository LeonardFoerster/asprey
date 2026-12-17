# Events and detection

Asprey records seven tracepoints and classifies them in userspace. The tracepoints do not decide whether something is sensitive. `Policy::alerts` and `resolve_action` do, after the path or the socket address has been turned into a string. Fork and exit never alert. A `deny` rule fails the open, exec, or unix connect from a BPF LSM hook, which walks kernel dentry names or the unix socket path. `kill` and `log` use the syscall string and do not fail the call. With a resolved `kill`, Asprey sends `SIGKILL` to that thread group. Other alerts stay observations.

The lists below are `Policy::builtin()`, [`policies/default.json`](../policies/default.json), and the `policy:` section of [`configs/example.yml`](../configs/example.yml) and [`configs/config.yml`](../configs/config.yml). A boot file that omits `policy:` still uses `Policy::builtin()`. Passing `--policy` replaces the lists and does not merge. A boot file's `policy:` section adds to them; `remove:` and `replace: true` are how it protects less. A selector-flag run does not read the boot file. The file schema is in [usage.md](usage.md).

## Monitored events

| Kind | Tracepoint | What is captured | Alert |
| --- | --- | --- | --- |
| `fork` | `sched/sched_process_fork` | New kernel pid in `pid` and `tid`. Parent tgid in `ppid`. Parent tid in `aux`. Forking thread's `comm`. `target` empty. The child is inserted into `TRACKED` with the parent's `root_tgid` and `starttime` 0. | none |
| `exit` | `sched/sched_process_exit` | Exiting tid removed from `TRACKED`. `pid` is the thread-group id. `tid` is the exiting task. `target` empty. No leader fallback. | none |
| `exec` | `sys_enter_execve`, `sys_enter_execveat` | Requested path in `target`. `comm` becomes that path's basename. `execve` flags are 0. `execveat` flags are syscall argument 4, truncated to `u32`. Recorded at enter, so a failed exec is included. | `sensitive_path` and/or `unexpected_exec` |
| `open` | `sys_enter_openat`, `sys_enter_openat2` | Path in `target`. `flags` is the open flag word (`openat2`: low 32 bits of `open_how.flags`). `access` is `read`, `write`, or `rdwr` from the low two bits. | `sensitive_path` |
| `connect` | `sys_enter_connect` | Formatted `sockaddr` in `target`. `flags` is the address family (`AF_UNIX` 1, `AF_INET` 2, `AF_INET6` 10). `aux` is the address length. | one of `sensitive_path`, `metadata_endpoint`, `unusual_connect` |

Every event also carries `ts_ns` (`bpf_ktime_get_ns`), `uid` (low 32 bits of the current uid), `root_pid` (the agent's thread-group id stored in the map), and the kernel `comm` except where exec replaces it. The JSON line adds `interest`, `severity`, `alerts`, and `ancestors`. Field-by-field decoding is in [usage.md](usage.md).

Copy sizes:

| Target | Bytes copied | If the copy fails |
| --- | --- | --- |
| Path (`exec`, `open`) | at most 200, NUL-terminated | No event, and `dropped` is not incremented |
| IPv4 `sockaddr` | 16 | Family read succeeded: event is still emitted, `target` formats as `af0` |
| IPv6 `sockaddr` | 28 | same |
| Unix `sockaddr` | 64 (2-byte family + 62 of path) | same |
| Other address family | 2 (the family only) | `target` is `af<family>` |

A Unix path longer than 62 bytes is truncated. A file path longer than 199 bytes plus a NUL is truncated. An abstract Unix socket, whose path starts with NUL, becomes `unix:` with an empty path.

## Detection logic

Four codes exist.

| Code | Severity | When |
| --- | --- | --- |
| `sensitive_path` | high | An open, an exec, or a unix-socket connect touches a credential-like path |
| `metadata_endpoint` | high | A connect whose formatted host is a configured metadata address |
| `unexpected_exec` | medium | An exec whose basename is on the network-tool list |
| `unusual_connect` | medium | An IPv4 or IPv6 connect to a configured port, including localhost |

`severity` on the line is the higher of the alerts on that line. An exec of a sensitive path that is also an alert basename has both `sensitive_path` and `unexpected_exec`, and `severity` is `high`. A connect carries at most one alert, tested in this order: sensitive unix path, else metadata address, else unusual port. A unix socket is never an unusual port.

## What `--enforce` terminates

`enforcement_action` returns terminate only when the resolved action is `kill`. A component rule supplies `deny`, `kill`, or `log`. A built-in `sensitive_path` from a matcher other than the component list is `log`, including when `enforce` is on, on a run that omits `actions`. On that boot-file run the component list is the file's `rules`, not `sensitive_components`. An `actions` run keeps the policy lists and uses one action per class. The shipped file sets `sensitive_components`, `sensitive_component_prefixes`, `sensitive_basenames`, `sensitive_suffixes`, and `sensitive_component_paths` to `deny`, and every other class to `log`. `kill` is not used for files. `.env` and `.env.local` are denied in the kernel when this file is the run. `.env` is not a `PATH_RULES` key. `.envrc` is denied because it is a basename, not because it is the prefix. `credentials`, `secrets.json`, and the other basenames are exact `PATH_RULES` keys. A directory of that name is denied too. `/etc/shadow`, `/etc/sudoers`, and `.config/gh` are `deny` on the class, which the inode pins enforce. A pin covers what exists and the direct entries of a pinned directory, not a matching path created later elsewhere. The event line for these two classes says `log`, and a refusal shows as `inode_deny`. `SIGKILL` is not that control. `unexpected_exec`, `metadata_endpoint`, and `unusual_connect` stay `log`. Case-sensitive names miss `SSH` and `.Env`. The userspace matcher does not canonicalize. The dentry walk is the kernel object. The kernel also denies the slash-free key filenames in `files`. `deny` is valid for `sensitive_components`, `sensitive_basenames`, `sensitive_component_prefixes` when every prefix is `.env`, `sensitive_suffixes`, `sensitive_component_paths`, and a `files` path with no `/`. The other classes are `kill` or `log`, and `enforce` does not override them. `kill` remains legal on a custom `rules` entry and on a `files` path. The shipped file does not use it. `SIGKILL` does not fail the syscall that already entered, and it ends stealth for that process. The daemon sends `SIGKILL` for `kill` and does not signal for `deny` or `log`. How a rule or an `actions` map is written, the fallback reasons, and the manual check are in [usage.md](usage.md).

| Alert | Action |
| --- | --- |
| component rule `deny` on an open, exec, or unix connect | `ENOENT` from the LSM hook. No `SIGKILL`. The alert is still `sensitive_path` |
| slash-free `files` entry `deny`, such as `id_ed25519` | `ENOENT` from the LSM hook. No `SIGKILL`. The alert is still `sensitive_path`. `rule=` is empty when the file is stricter than the class |
| component rule `kill` | `SIGKILL`, including when `unexpected_exec` is also set |
| component rule `log`, or a built-in `sensitive_path` | detection only |
| `metadata_endpoint` | no, unless `actions` sets that class to `kill` |
| `unexpected_exec` alone | no, unless `actions` sets that class to `kill` |
| `unusual_connect` | no, unless `actions` sets that class to `kill` |

`deny` matches kernel dentry names for open and exec, at most 40 names, and the unix socket path for connect. A tracked open whose dentry chain reaches 40 steps, counting a mount crossing as a step, returns `ENOENT` even when no deny name was seen. An untracked open is unchanged. `walk_cap` counts those denials. An increase logs `walk_cap count=N` at error, and the stats line prints the total. Neither has a path. `kill` and `log` match the syscall string. A symlink into `.ssh` fails the `deny` hook even when the syscall string does not contain `.ssh`. A bind mount whose dentry names are not the component can miss. An abstract unix socket does not match. Fork and exit never alert, so they are not enforced. Tree updates are logged before the action. The `denied` or `enforced` line is logged before the `detection` line. A failed `kill` leaves the event as a normal high-severity detection. The JSON line records `enforced` as `skipped`. The status row is `BLOCKED` after a `deny` or a successful signal. Another blocked event replaces that text and restarts the hold. A high-severity event that was not blocked does not replace it. The syscall-string gaps below apply to `kill` and `log`.

### Path rules

The input is the syscall string, split on `/`, with empty pieces dropped. Matching is case-sensitive.

- **Component.** The whole component equals the string. `.ssh` matches `/home/a/.ssh/config` and `proj/.ssh/id_ed25519`. It does not match `notssh` or a name that merely contains the letters.
- **Component prefix.** The component equals the prefix, or the prefix plus `.` plus more. `.env` matches `.env` and `.env.local`. It does not match `environment`, `not.env`, or `.envrc`.
- **Basename.** The final non-empty component equals the string. `id_ed25519` matches `/home/a/.ssh/id_ed25519` and also a relative `id_ed25519`. `credentials` does not match `mycredentials`.
- **Suffix.** The path ends with the suffix, or the suffix is followed by `/`. `/etc/sudoers` matches that file and does not match `/etc/sudoers.bak`. `/etc/sudoers.d` matches the directory and `/etc/sudoers.d/90-cloud`. An empty suffix never matches.
- **Component path.** A contiguous run of components equals the sequence. `.config/gh` matches `/home/a/.config/gh/hosts.yml` and does not match `/home/a/.config/gh-other/x`.

Open and exec both use these five lists. A unix connect strips the `unix:` prefix and then uses the same lists. An empty path is not sensitive.

A boot-file `files` entry is separate from the class lists. A path containing `/` matches the syscall string exactly, so `/home/a/work/app/.env` does not match `/home/a/work/app/.env.local` or `/home/a/other/.env`. That path accepts `log` or `kill`. A path with no `/` matches the final component, so `credentials` matches `/home/a/work/app/credentials` and does not match `mycredentials`. That path also accepts `deny`, and the name is inserted into `DENY_COMP`. The kernel hook matches the name on any dentry in the walk, including a directory of that name and a file opened inside that directory. Userspace still matches only the final component, so a nested open can return `ENOENT` without a `files` hit on the denied line. A path that contains `..` is compared as written. The stricter of the file action and the class or component action wins. A stricter file clears `rule=` because the file path is not the class or component name. A hit is still `sensitive_path`. The shipped file denies `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `.netrc`, `.pgpass`, `.npmrc`, `.pypirc`, `.git-credentials`, `.htpasswd`, `kubeconfig`, and `service-account.json`. `.netrc` is already a component, so the map stores it once. `credentials`, `credentials.json`, `secrets.json`, and `.envrc` are `deny` through `sensitive_basenames`, exact `PATH_RULES` keys, and a directory of that name is denied too. `.env` is not inserted. `/etc/shadow`, `/etc/sudoers`, and `.config/gh` are `deny` on the class, which the inode pins enforce. A pin covers what exists and the direct entries of a pinned directory, not a matching path created later elsewhere. The event line for these two classes says `log`, and a refusal shows as `inode_deny`. `SIGKILL` is not that control.

### Inode cache

`INODE_RULES` is a cache of `/etc/asprey`, `/var/log/asprey`, `/etc/ld.so.preload` when any deny name is set, each absolute suffix and each component path under `HOME` and `/root` when its class is pinned, and `<base>/<deny-name>` for bases `/etc`, `/root`, and `HOME`, plus one level of children of those directories. `plan_pin_candidates` and `select_pins` choose the paths. The daemon stats them and writes the map. The cache is not a proof that every hard link is covered. A hard link with a benign name in a directory the scan never visits, to an inode that was never pinned, is still allowed. The name walk is the primary control. The cache refreshes on the discover interval. The cap is 1,024. Explicit paths are kept ahead of children. A refresh removes a key that is no longer pinned only when its file has no link left. A renamed or replaced file that still has one stays pinned, unless it was only ever pinned through a symlinked child. A tracked task cannot do that rename itself. A path class is pinned when its `actions` class is `deny`, or, without `actions`, when the run denies a name. A run that denies nothing caches only `/etc/asprey` and `/var/log/asprey`.

The key is `(s_dev, subvolume, i_ino)`. btrfs subvolumes share one `s_dev` and repeat inode numbers, and each subvolume root is inode 256. The daemon reads the subvolume ID with `statx` (`STATX_SUBVOL`, Linux 6.10), and the probe reads it from the btrfs inode at offsets taken from vmlinux BTF. With btrfs built as a module, the offsets come from `/sys/kernel/btf/btrfs`. When either is unavailable, the pins are kept without it and a warning says that they can refuse unrelated files. A key whose pinned path is gone is kept while the file still has a link. `lsm_inode_rename` and `lsm_inode_link` refuse a tracked task whose source or destination is pinned or has a denied name on its `d_parent` walk, and `lsm_inode_symlink` does so for the new link. `lsm_inode_unlink`, `rmdir`, `create`, `mknod`, `mkdir`, and `setattr` apply the same check. All of these also refuse when the parent directory is pinned. A boot-file `exceptions:` entry forgives `.env` and `.envrc` names below one directory; see [usage.md](usage.md#project-exceptions).

After each change to the map a self-check stats `/`, the homes, and every pinned path from a briefly tracked thread. A `/` or home that cannot be found, or an inode rule that does not match its pin, logs `self-check FAILED`.

Each inode rule that refuses something is logged on the discover tick as `inode_deny dev=<maj:min> subvol=<id> ino=<n> count=<n>`. The same line with `pin="<path>"` is appended to `inode-denials.log`, mode `0600`, beside the `--log-file` or in `/var/log/asprey`. Stderr carries no path.

### Built-in lists

**Components:** `.ssh`, `.aws`, `.gnupg`, `.netrc`, `.kube`, `.docker`, `.azure`, `.password-store`, `.secrets`

**Component prefixes:** `.env`

**Basenames:** `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `credentials`, `credentials.json`, `credentials.yml`, `credentials.yaml`, `secrets.json`, `secrets.yaml`, `secrets.yml`, `.netrc`, `.pgpass`, `.npmrc`, `.pypirc`, `.git-credentials`, `.htpasswd`, `.envrc`, `kubeconfig`, `service-account.json`

**Suffixes:** `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d`

**Component paths:** `.config/gh`, `.config/gcloud`, `.local/share/keyrings`

**Exec basenames (medium):** `nc`, `ncat`, `netcat`, `socat`, `nmap`, `tcpdump`, `mitmproxy`, `ngrok`, `chisel`, `proxychains`, `proxychains4`, `masscan`

**Metadata addresses (high):** `169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`

Compared to the host part of the formatted target. `169.254.169.254:80` matches. A DNS name such as `metadata.internal` does not, because the probe never sees the name. IPv6 must match the `Display` form, `fd00:ec2::254`.

**Unusual ports (medium):** `4444`, `1337`, `31337`

`127.0.0.1:4444` matches. `127.0.0.1:9` does not. That is why the smoke test expects the connect event and does not expect an alert on it.

### What is not an alert

- Fork and exit.
- An open or exec of an ordinary path, including `/usr/bin/git` and `/etc/hostname`.
- A connect to any port other than the three above, and any address other than the metadata list.
- A connect whose family is not IPv4, IPv6, or Unix (`af…`), except a unix path that itself matches a sensitive rule.

### Noise, which is separate from alerts

Default logging drops some opens even when they are not alerts. An alert is never dropped as noise. An open is noise when the path is empty, or when it is:

- `/proc`, `/proc/…`, `/sys`, `/sys/…`, or `/dev/…` (`/dev` alone is not noise)
- under `/usr/lib/`, `/usr/lib64/`, `/lib/`, `/lib64/`, `/usr/share/locale/`, or `/usr/lib/locale/`
- ending in `.so`, or containing `.so.`
- ending in `/ld.so.cache` or `/locale-archive`

The filter is a prefix and a suffix on the syscall string. A relative `libfoo.so` still matches. Fork, exec, exit, connect, and ordinary file opens are not noise. `--all-events` writes noise. `--alerts-only` writes only alerts. If both are set, `--alerts-only` wins.

## Status line

`--status` does not change what is detected or what is written as JSON. It folds each interpreted event into a row on `/dev/tty`. High severity (`sensitive_path`, `metadata_endpoint`) is `ALERT` and keeps a short reason for the hold interval. A `deny` or a successful kill is `BLOCKED` for that same interval and outranks `ALERT`. Medium severity and ordinary events are `WATCHING`. No attributed event inside the idle interval returns to `IDLE`. Noise opens refresh that timer and do not replace a more specific watching detail. `--alerts-only` does not change the row. A dropped ring record or a failed path read moves the row to `ALERT` with the two counts. A path the matchers miss does not move it. The words, the reason text, the flags, and the limits of the indicator are in [usage.md](usage.md).

## How to extend detection

Keep the rule in userspace. The steps are in [development.md](development.md): extend `Policy::builtin`, mirror `policies/default.json` and the boot file's `policy:` section, match it from `Policy::alerts`, add a unit test.

Use the existing matchers (component, prefix, basename, suffix, component path) unless the new signal is actually a different shape, such as a new address or a new exec basename. A new JSON key needs `#[serde(default)]` so older files still load. Unknown keys stay rejected.

A new event kind is a new probe plus a `KIND_*` constant. It does not alert until `Policy::alerts` grows an arm for it. `interpret` will still insert the task into the tree through `ProcTree::ensure`.

## False positives and gaps

These are properties of the current matchers, not a backlog of features that already exist.

**The path is not canonical.** A symlink, a path with `..`, or a file opened through a directory file descriptor whose path string does not contain `.ssh` will not match. A file whose contents are secret and whose name is ordinary will not match. The probe does not read the file.

**Names collide with ordinary files.** A project file named `credentials` or `secrets.json` alerts. The shipped file denies a dentry named `id_ed25519`, `kubeconfig`, or another key filename in `files`, including a directory of that name. A directory literally named `.ssh` is denied even when it is not a user's SSH directory. `.env.local` alerts because of the `.env` prefix.

**`foo.so` is hidden.** A project file whose syscall path ends in `.so` or contains `.so.` is noise unless it also matches a sensitive rule. A secret stored under a library-like name and not on the sensitive lists is dropped in the default emit mode.

**Failed execs are included.** `sys_enter_execve` records the attempt. A failing `nc` still alerts `unexpected_exec`. There is no `sched_process_exec` probe to confirm the image changed.

**Short and odd addresses.** Unix paths longer than 62 bytes are cut off, so a sensitive suffix past that point is invisible. An abstract Unix socket becomes `unix:` and does not match a path. If the `sockaddr` body copy fails after the family was read, the line is `af0` and will not match metadata or a port. IPv6 metadata matches only the exact formatted host.

**Threads without their own key.** A thread that was already running at attach matches open, exec, and connect through its leader, and emits no exit. When the leader's key is removed, those threads disappear from the log without an exit event.

**Attribution gaps.** Pids are the daemon's namespace. A child whose ancestor chain was already re-parented to init before attach is included only if some living ancestor still matches the selector. The original parent cannot be recovered. Parent walks stop at 32 steps.

**The map and the ring lose events.** More than 16,384 tracked thread ids increments `map_full`. The fork line is still emitted, and later syscalls from that child miss unless another key (its leader) hits. With the LSM hooks attached, the `fork` fails with `EAGAIN` instead, so no untracked child is created. A full ring increments `dropped` and the event is gone. A failed path read produces no event and is counted as `path_fault`, not `dropped`.

**The boundary is the open, the exec, and the connect.** A `read` on a descriptor that was already open, inherited across `exec`, or passed in by an untracked process is judged by `lsm_perm` (`file_permission`) with the same inode pins and name walk as the open, and returns `ENOENT`. A write, `mmap`, or `sendfile` on such a descriptor is not checked, and bytes already in the process are out of reach. A refused read has no event and no path: it only raises `read_denied`. The kernel denies no IPv4 or IPv6 connect. `metadata_endpoint` and `unusual_connect` are detection, not enforcement. `bind` and `accept` are out of scope.

**Other kernel checks.** A tracked process gets `ENOENT` when it opens a block device. Character devices are not covered by that check. A tracked caller cannot ptrace untracked targets, including the daemon; that call also returns `ENOENT`. Tracked processes can ptrace each other. Every Asprey refusal uses `ENOENT`.

**No content, no DNS, no other syscalls.** A `read` of an already-open fd on a protected file is refused but not logged as an event. Writes of an already-open fd are invisible. Unlink, bind, and accept are invisible. A connect to a metadata hostname is invisible unless the address is one of the three configured literals.
