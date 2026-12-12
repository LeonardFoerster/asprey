# Events and detection

Asprey records seven tracepoints and classifies them in userspace. Those probes do not decide whether something is sensitive. `Policy::alerts` does, after the path or the socket address has been turned into a string. Fork and exit never alert. A tracepoint hit does not fail the syscall. A boot-file `deny` rule is matched again in the kernel: three LSM programs return `EPERM` when a path component is in `DENY_COMP`. `kill` and `log` still wait for the ring. On a flag run, `--enforce` turns a built-in `sensitive_path` into `SIGKILL`. Other alerts stay observations.

The built-in lists below are `Policy::builtin()` and [`policies/default.json`](../policies/default.json). Passing `--policy` replaces them. The file schema is in [usage.md](usage.md).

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

## Component rules

A boot-file `rules` entry is one whole component and one action: `deny`, `kill`, or `log`. `deny` is stricter than `kill`, and `kill` is stricter than `log`. `resolve_action` walks the path once. The string is split on `/`, empty pieces are dropped, and the match is case-sensitive. The path is not canonicalized.

On a boot-file run, `sensitive_components` is cleared before `interpret`, so the file's rules are the only component source. A `policy:` section cannot put that list back. Prefixes, basenames, suffixes, component paths, exec names, metadata addresses, and unusual ports stay. A built-in `sensitive_path` from one of those remaining lists is `kill` when `enforce` is on and `log` when it is off. It cannot `deny`. The stricter of the component rules and that built-in result is the action.

A selector-flag run ignores `rules`. It keeps the built-in component list, or the list in `--policy`. That list is `kill` only when `--enforce` is set. The run does not attach the deny hooks.

A component match adds `sensitive_path` at high severity, including when the action is `log`. The event is not noise, so `--alerts-only` still emits it. `enforcement_action` returns terminate only when the resolved action is `kill`. `deny` and `log` do not.

| Match | What happens |
| --- | --- |
| component action `deny` | LSM hook returns `EPERM`. Stderr logs `denied`. No `SIGKILL`. Status `BLOCKED` |
| component action `kill` | `SIGKILL` after the ring is read, including an exec that also has `unexpected_exec`. The flag is not consulted |
| component action `log` | detection line. Status stays `ALERT` |
| built-in `sensitive_path`, `enforce` on, no stricter component rule | `SIGKILL` |
| built-in `sensitive_path`, `enforce` off | detection line |
| `metadata_endpoint` | observation |
| `unexpected_exec` alone | observation |
| `unusual_connect` | observation |

Fork and exit never alert, so they have no action. Tree updates are logged before the action. The `denied` or `enforced` line is logged before the `detection` line. A failed `kill` leaves the event as a normal high-severity detection and the status row stays `ALERT`. The JSON line is not changed and stays `"v": 2`. `events_enforced` counts a successful `SIGKILL` only. Another blocked sample replaces `BLOCKED` and restarts the hold. A high-severity event that is not blocked does not replace it.

`kill` and `log` see the syscall string: the open or exec `target`, or the path after `unix:` when that path is non-empty. An abstract unix socket (`unix:` with an empty path) is not a component event. The gaps below apply to those two actions.

### What `deny` sees

`deny` does not re-read the syscall string. After the task is in `TRACKED`, the hook reads kernel memory.

`file_open` walks the opened file's dentry. `bprm_check_security` walks `linux_binprm.file`. The walk follows `d_parent` at most 40 names and stops when `dentry == d_parent` (the root). Each name is looked up in `DENY_COMP`. A name longer than 31 bytes cannot be a key, so it is a non-match. Reaching the 40-name bound without a match allows the call. A failed kernel read allows the call. The walk does not use `bpf_d_path`. A bind mount whose dentry chain does not contain the component is allowed. That miss is part of the match.

`socket_connect` returns 0 unless the family is `AF_UNIX` and the first path byte is not NUL. The sockaddr at this hook is kernel memory. The path is split on `/`, empty pieces are dropped, and each component is looked up. The hook does not walk dentries for a connect. A path longer than the sockaddr holds is cut off. An abstract socket is allowed.

An untracked task returns 0 before any of that. If another LSM already returned non-zero, that value is returned unchanged. The programs do not write the ring and do not signal. The tracepoint still emits the event, and userspace logs `denied` when the same component rule matches the syscall string.

`DENY_COMP` holds only `deny` components. The key is 32 bytes, NUL-terminated. The value is `1`. The cap is 64. The map is filled after load and before the first `/proc` scan. A flag run leaves it empty because the hooks are not attached.

The member offsets (`file.f_path` at 64, `path.dentry` at 8, `dentry.d_parent` at 24, `dentry.d_name` at 32, `qstr.name` at 8, `linux_binprm.file` at 88) are compiled in. They are not CO-RE. Before a deny attach, userspace reads vmlinux BTF and refuses when a member has moved. `f_path` and `d_name` sit in anonymous unions.

### Path rules

The input is the syscall string, split on `/`, with empty pieces dropped. Matching is case-sensitive.

- **Component.** The whole component equals the string. `.ssh` matches `/home/a/.ssh/config` and `proj/.ssh/id_ed25519`. It does not match `notssh` or a name that merely contains the letters.
- **Component prefix.** The component equals the prefix, or the prefix plus `.` plus more. `.env` matches `.env` and `.env.local`. It does not match `environment`, `not.env`, or `.envrc`.
- **Basename.** The final non-empty component equals the string. `id_ed25519` matches `/home/a/.ssh/id_ed25519` and also a relative `id_ed25519`. `credentials` does not match `mycredentials`.
- **Suffix.** The path ends with the suffix, or the suffix is followed by `/`. `/etc/sudoers` matches that file and does not match `/etc/sudoers.bak`. `/etc/sudoers.d` matches the directory and `/etc/sudoers.d/90-cloud`. An empty suffix never matches.
- **Component path.** A contiguous run of components equals the sequence. `.config/gh` matches `/home/a/.config/gh/hosts.yml` and does not match `/home/a/.config/gh-other/x`.

Open and exec both use these five lists. A unix connect strips the `unix:` prefix and then uses the same lists. An empty path is not sensitive.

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

`--status` does not change what is detected or what is written as JSON. It folds each interpreted event into a row on `/dev/tty`. High severity (`sensitive_path`, `metadata_endpoint`) is `ALERT` and keeps a short reason for the hold interval. A `deny`, and a `kill` that sent `SIGKILL`, are `BLOCKED` for that same interval and outrank `ALERT`. A `log` stays `ALERT`. Medium severity and ordinary events are `WATCHING`. No attributed event inside the idle interval returns to `IDLE`. Noise opens refresh that timer and do not replace a more specific watching detail. `--alerts-only` does not change the row and does not turn `deny` or `kill` off. A dropped ring record, a failed path read, or a path the matchers miss does not move the row. The words, the reason text, the flags, and the limits of the indicator are in [usage.md](usage.md).

## How to extend detection

A basename, prefix, suffix, component path, exec name, address, or port stays in userspace. The steps are in [development.md](development.md): extend `Policy::builtin`, mirror `policies/default.json`, match it from `Policy::alerts`, add a unit test. A component action lives in the boot file and in `resolve_action`. Only `deny` is matched again from `DENY_COMP`. Do not add a second walk, and do not signal from a probe.

Use the existing matchers (component, prefix, basename, suffix, component path) unless the new signal is actually a different shape, such as a new address or a new exec basename. A new JSON key needs `#[serde(default)]` so older files still load. Unknown keys stay rejected.

A new event kind is a new probe plus a `KIND_*` constant. It does not alert until `Policy::alerts` grows an arm for it. `interpret` will still insert the task into the tree through `ProcTree::ensure`.

## False positives and gaps

These are properties of the current matchers, not a backlog of features that already exist.

**The path is not canonical.** A symlink, a path with `..`, or a file opened through a directory file descriptor whose path string does not contain `.ssh` will not match `kill` or `log`. A file whose contents are secret and whose name is ordinary will not match. The probe does not read the file. `deny` follows `d_parent` instead of the syscall string, and still misses a bind mount whose chain omits the component, a name longer than 31 bytes, and a path deeper than 40 dentries. That bound is the match.

**Names collide with ordinary files.** A project file named `credentials` or `secrets.json` alerts. A directory literally named `.ssh` alerts even when it is not a user's SSH directory. `.env.local` alerts because of the `.env` prefix.

**`foo.so` is hidden.** A project file whose syscall path ends in `.so` or contains `.so.` is noise unless it also matches a sensitive rule. A secret stored under a library-like name and not on the sensitive lists is dropped in the default emit mode.

**Failed execs are included.** `sys_enter_execve` records the attempt. A failing `nc` still alerts `unexpected_exec`. There is no `sched_process_exec` probe to confirm the image changed.

**Short and odd addresses.** Unix paths longer than 62 bytes are cut off, so a sensitive suffix past that point is invisible. An abstract Unix socket becomes `unix:` and does not match a path. If the `sockaddr` body copy fails after the family was read, the line is `af0` and will not match metadata or a port. IPv6 metadata matches only the exact formatted host.

**Threads without their own key.** A thread that was already running at attach matches open, exec, and connect through its leader, and emits no exit. When the leader's key is removed, those threads disappear from the log without an exit event.

**Attribution gaps.** Pids are the daemon's namespace. A child whose ancestor chain was already re-parented to init before attach is included only if some living ancestor still matches the selector. The original parent cannot be recovered. Parent walks stop at 32 steps.

**The map and the ring lose events quietly.** More than 16,384 tracked thread ids increments `map_full`. The fork line is still emitted, and later syscalls from that child miss unless another key (its leader) hits. A full ring increments `dropped` and the event is gone. A failed path read produces neither an event nor a `dropped` count.

**No content, no DNS, no other syscalls.** Reads and writes of an already-open fd are invisible. Unlink, bind, and accept are invisible. A connect to a metadata hostname is invisible unless the address is one of the three configured literals.
