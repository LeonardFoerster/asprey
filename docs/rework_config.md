# Boot-file rework

This file is a plan. The tree does not do this yet. Current behavior is [usage.md](usage.md), [events-and-detection.md](events-and-detection.md), and [architecture.md](architecture.md). When this plan is implemented, those guides, the root [README](../README.md), and [AGENT.md](../AGENT.md) are updated in the same change. Until that change lands, those files stay the source of truth.

The plan adds per-component actions to `/etc/asprey/config.yml`. A rule names one path component and one action: `deny`, `kill`, or `log`. The shipped file sets the nine credential components to `deny`.

## Deny and kill

Both apply only after a watched task is already in the kernel `TRACKED` map. Everyone else is left alone.

| | `deny` | `kill` |
| --- | --- | --- |
| When it runs | Inside the syscall, on the kernel hook, before the call returns | After the daemon reads the ring record |
| What the call does | The open, exec, or unix connect returns `EPERM` | The call finishes. A following read of a small file can finish too |
| The process | Stays up. It can see that this call failed | The thread group receives `SIGKILL`. The process cannot catch it or print its own explanation |
| What is stopped | That call. Bytes from that call are not copied into the process | The process, after the fact. Bytes already read stay in its memory until it dies. Bytes already sent are not pulled back |
| Stderr | `denied action=deny errno=EPERM`, then the usual `detection` line | `enforced action=kill signal=KILL`, then the usual `detection` line |
| Status row | `BLOCKED` | `BLOCKED` |
| `events_enforced` | Unchanged. That counter counts signals | Incremented on a successful `SIGKILL` |

`log` is the third action. The call finishes, the process stays up, and the daemon writes only the `detection` line. With `--status`, a high-severity log is `ALERT`.

`deny` is stricter than `kill`, and `kill` is stricter than `log`. The winning action is one of those three. A path is never both denied and killed.

The hook for `deny` cannot be one of the existing `sys_enter` tracepoints. Their return value does not fail the syscall. `deny` is a BPF LSM check. `kill` and `log` stay on the ring path that exists today.

## Decisions

These are the product decisions for the rework.

1. Each component rule names its own action. There is no single mode for the whole run.
2. A rule's `path` is one whole path component. `.ssh` matches `/home/a/.ssh/config` and a `.ssh` directory anywhere else. It does not match a name that merely contains those letters. Matching stays case-sensitive. Empty pieces are dropped. The string is not canonicalized on the `kill` and `log` path.
3. The actions are `deny`, `kill`, and `log`, with the meanings in the table above.
4. A component rule covers open (`openat`, `openat2`), exec (`execve`, `execveat`), and a unix-socket connect.
5. Rules apply to a task in `TRACKED`, which is the watched agent and children forked from it. The lookup is the current thread id, then the thread-group id when the thread is not the leader. A miss allows the call and emits nothing.
6. The boot file's `rules` list replaces the built-in component names for that run. A component is matched from rules only when the boot file was read. The nine names are `.ssh`, `.aws`, `.gnupg`, `.netrc`, `.kube`, `.docker`, `.azure`, `.password-store`, and `.secrets`.
7. An omitted or empty `rules` key on a boot file that was read means no component matches. It does not fall back to the built-in nine.
8. A start that passes `--pid`, `--name`, `--cgroup`, or `--auto` still ignores the boot file. That run keeps `Policy::builtin()` components. Their action is `kill` when `--enforce` is set and `log` otherwise. Those runs cannot `deny`. `scripts/smoke.sh` stays a flag run.
9. Filenames such as `id_ed25519`, the `.env` prefix, suffixes such as `/etc/shadow`, component paths such as `.config/gh`, exec names such as `nmap`, the metadata addresses, and ports `4444`, `1337`, and `31337` stay built in. Their behavior stays as it is today. `enforce: true` still turns a built-in `sensitive_path` into `kill`. It does not turn `metadata_endpoint`, `unexpected_exec` alone, or `unusual_connect` into a kill. It does not override a component rule.
10. When a component rule and a built-in `sensitive_path` both match one path, the stricter action wins. Two component rules on one path use the same order.
11. The shipped boot file gives each of the nine components `action: deny`.
12. The JSON line stays `"v": 2`. It gains no action field and no enforcement field.
13. `events_enforced` counts successful `SIGKILL` signals only.

## Shipped file

`configs/config.yml` becomes:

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

`configs/example.yml` is compiled into the daemon and used when `/etc/asprey/config.yml` is missing. Install still copies a boot file to that path when the machine should differ from the example, as [usage.md](usage.md) already says. The example and `configs/config.yml` parse to the same run, so this change updates both. A machine that keeps an older four-line file after the binary is upgraded will have an omitted `rules` key. On a boot-file start that means the nine components are no longer matched. The install step replaces the file in the same change that ships `deny`.

`enforce: true` remains so a built-in credential path that is not one of those components, such as `id_ed25519` or `/etc/shadow`, is still killed. A component rule does not consult that flag.

## Rule file

`rules` is a list. Each entry has `path` and `action`. `deny_unknown_fields` stays. Unknown keys, an unknown action, a missing field, a duplicate `path`, an empty `path`, a `path` that contains `/`, a `path` of `.` or `..`, and a `path` longer than 31 bytes fail the parse and the daemon refuses to attach.

```yaml
rules:
  - path: .ssh
    action: deny
  - path: .aws
    action: log
  - path: work
    action: kill
```

`path` is the component text, not a directory prefix and not a glob. `/home/a/secrets` is a parse error because of the slashes. To cover a concrete directory, the operator names the component they care about (`secrets`).

On a boot-file run, `rules` is the only component source. `sensitive_components` inside a `policy:` section or inside a `--policy` JSON file is not consulted on that run. It is not merged. The other keys of `--policy` and `policy:` still replace the built-in lists they already replace: basenames, prefixes, suffixes, component paths, exec names, metadata addresses, and unusual ports. A flag-only run never reads `rules`. There, `--policy` still replaces `sensitive_components` as it does today, and those names use `kill` only when `--enforce` is set.

## Resolving one event

This function lives in `asprey-core` and is covered by unit tests. The daemon and the LSM do not grow a second copy of the order.

Inputs are the component rules loaded for this run (empty when the boot file was not read), the built-in or `--policy` alerts for the event, and whether `enforce` is on.

1. Walk every component of the path. For each component that has a rule, keep the stricter action. `deny` beats `kill`. `kill` beats `log`.
2. If the alerts contain `sensitive_path` from a built-in match other than the replaced component list, that match contributes `kill` when `enforce` is on and `log` when it is off. On a boot-file run the built-in component list is not one of those matches.
3. The result is the stricter of step 1 and step 2. If neither step matches, there is no component or `sensitive_path` action.
4. `metadata_endpoint`, `unexpected_exec`, and `unusual_connect` do not enter this function.

Examples for a boot-file run with `enforce: true`:

| Path | Rules | Built-in also matches | Result |
| --- | --- | --- | --- |
| `/home/a/.ssh/config` | `.ssh: deny` | no | `deny` |
| `/home/a/.ssh/id_ed25519` | `.ssh: log` | basename `id_ed25519` | `kill` |
| `/home/a/.ssh/id_ed25519` | `.ssh: deny` | basename `id_ed25519` | `deny` |
| `/home/a/.aws/.secrets/token` | `.aws: log`, `.secrets: deny` | no | `deny` |
| `/home/a/work/notes` | `work: kill` | no | `kill` |
| `/tmp/readme` | none of these | no | no component action |

A flag-only run with `--enforce` and no `--policy` still treats `/home/a/.ssh/config` as `kill`, because the built-in component list is the source and `deny` is not available.

Path text:

- `kill` and `log` use the syscall string the probes already copy. A symlink whose text does not contain the component does not match. `..` is not removed.
- `deny` on open and exec uses the kernel dentry names of the file the kernel is opening. A symlink into `.ssh` fails even when the syscall string does not contain `.ssh`. The walk is the dentry parent chain, at most 40 names, and it stops at the root. Hitting the bound without a match allows the call.
- `deny` on a unix connect uses the socket path in the sockaddr. An abstract socket, whose path starts with a NUL, does not match. A path longer than the sockaddr can hold is cut off, as it is today.

A bind mount of `~/.ssh` onto a path whose dentry names are not `.ssh` can miss a `deny` rule. The hook sees dentry names, not a canonical absolute path.

## What the daemon does with the result

The ring record is still produced at `sys_enter`, which is before the LSM hook. The daemon still runs `interpret`, updates the tree, and writes the JSON line under the existing emit rules. It uses the resolved action as follows.

| Action | Kernel | Daemon |
| --- | --- | --- |
| `deny` | Return `EPERM` from the hook | Do not call `terminate_group`. Log `denied action=deny errno=EPERM` with the same pid, tid, ppid, comm, target, and ancestors fields as the `enforced` line, then the `detection` line. Status is `BLOCKED` with the existing blocked detail (`blocked access to …`, `blocked exec of …`, `blocked connect to …`). |
| `kill` | Allow the syscall | Keep today's `terminate_group`, gate, `enforced` line, and `BLOCKED` row. The gate still refuses pid 0, pid 1, the daemon's pid, a missing `/proc/<pid>/stat` when the stored starttime is non-zero, and a starttime that does not match. |
| `log` | Allow the syscall | `detection` line only. Status is `ALERT` when the severity is high. |
| none | Allow | Today's path. A medium alert stays an observation. |

`alerts` on the JSON line still include `sensitive_path` when a component rule matches, at high severity, including when the action is `log`. That keeps `"v": 2`. The line still does not say whether the process was killed or the call was denied. Stderr does.

A component match is not noise. `--alerts-only` still emits it. `--alerts-only` does not turn `deny` or `kill` off.

## Kernel integration

`deny` is three BPF LSM programs in `asprey-ebpf`, attached by `asprey/src/load.rs` next to the existing tracepoints. Program names stay at most 15 characters: `lsm_file_open`, `lsm_bprm_check`, `lsm_sk_connect`. Hooks are `file_open`, `bprm_check_security`, and `socket_connect`.

The programs and the tracepoints share the `TRACKED` map. A new hash map, `DENY_COMP`, holds only the components whose action is `deny`. The key is a 32-byte NUL-terminated component. The value is a `u8` of `1`. `kill` and `log` components are not inserted. The map is filled from the resolved boot-file rules after load and before the first `/proc` scan. A flag-only run leaves the map empty, so the hooks allow every call.

Each program:

1. Look up the current thread in `TRACKED`, then the thread-group id if the thread is not the leader. On a miss, return `0`.
2. Read path components from kernel memory. Do not copy user memory. Do not allocate. Bound the walk at 40 components.
3. If any component is in `DENY_COMP`, return `-EPERM`. Otherwise return `0`.

`socket_connect` returns `0` unless the family is `AF_UNIX` and the path is not abstract. `bprm_check_security` uses the executable file's dentry. `file_open` uses the opened file's dentry.

The miss path stays a map lookup and a return. It does not walk dentries.

Startup reads `/sys/kernel/security/lsm`. If any loaded rule has action `deny` and that list does not contain `bpf`, or a deny program fails to load or attach, the daemon refuses to attach, names the missing LSM or the program, and drops anything already loaded. It does not quietly fall back to `kill`. A run whose rules are only `kill` and `log` does not require BPF LSM. The tracepoints still attach as they do today.

This needs `CONFIG_BPF_LSM` and `bpf` in the kernel LSM list, plus the capabilities the daemon already requires. Confirm the aya 0.14 LSM attach calls against that crate when writing the loader. Do not invent a second object file. The programs live in the existing `asprey-ebpf` object.

`DENY_COMP` is not raised quietly past the number of rules. The shipped file has nine entries. A few dozen rules are enough. Pick a fixed cap, assert it, and reject a longer list at parse time.

## Userspace integration

| Piece | Where | What changes |
| --- | --- | --- |
| Rule types, parse, the stricter-action function | `asprey-core`. A new private module `src/rules.rs`, `pub use` of what the daemon calls from `lib.rs` | Parse and `resolve_action`. No `aya` |
| Boot file | `asprey-core/src/config.rs`, `configs/config.yml` | `rules` on `FileConfig`. `resolve` carries the rules only when the boot file was read. A selector flag yields an empty rule list and the built-in components |
| Alerts | `asprey-core/src/policy.rs` | `Policy::builtin().sensitive_components` stays, for flag-only runs and for `policies/default.json`. `Policy::alerts` does not grow a second component walker. The rule walker is the new function. On a boot-file run the daemon passes an empty component list into the built-in match, or skips that list, so the file's rules are the only component source |
| Kill decision | `asprey-core/src/enforce.rs` | `enforcement_action` kills only when the resolved action is `kill`. A `sensitive_path` alert alone is no longer enough, because a `log` or `deny` rule also reports `sensitive_path` |
| Ring loop | `asprey/src/main.rs` | After `interpret`, compute the action, deny-log or `terminate_group` from the table above, then the detection line. Fill `DENY_COMP` before the scan |
| Load and attach | `asprey/src/load.rs`, `asprey-ebpf/src/main.rs` | LSM programs, `DENY_COMP`, the `/sys/kernel/security/lsm` check |
| Shared map key size | `asprey-common/src/lib.rs` | The 32-byte component key and the deny-map cap, with size asserts. No change to `Event`, `TrackedProc`, or `Counters` |
| Status | `asprey-core/src/status.rs` | `deny` sets `blocked` the same way a successful kill does. The detail strings stay |

The daemon keeps importing the crate root only. Do not put the component list in the probes that already exist. The tracepoints stay a lookup, a copy, and a ring write.

## Tests

`./scripts/check.sh` is the gate. New tests sit in `asprey-core` under `#[cfg(test)]`. There are still no tests in `asprey` or `asprey-ebpf`.

Parser and `resolve`:

- The shipped `configs/config.yml` parses to `auto`, alerts-only, `enforce: true`, the log path, and the nine `deny` rules.
- A selector flag ignores a file that sets `enforce: true` and `rules`, including a `deny` rule.
- Omitted `rules` on a file that is read yields an empty list.
- Duplicate `path`, empty `path`, a slash, `.`, `..`, a name longer than 31 bytes, an unknown action, and an unknown key each fail.
- `--policy` or a `policy:` section does not put `sensitive_components` back on a boot-file run.

Action function:

- The five rows in the example table above.
- A flag-run shape: built-in `.ssh` and `enforce` resolve to `kill`. The same path with `enforce` off resolves to `log`.
- `deny` and `log` do not request `terminate_group`. `kill` does.
- A component log plus `enforce: true` and no built-in basename stays `log`.
- Medium alerts do not change the action.
- Substring non-matches stay non-matches: `environment` is not `.env`, and `notssh` is not `.ssh`.

Policy mirror:

- `policies/default.json` still matches `Policy::builtin()`, including the nine components, because flag-only runs still use that list.

Smoke, in the same change, keeps using `--pid` and keeps expecting an exec of `/bin/echo`, a `sensitive_path` open of a `.ssh/config`, and a connect to `127.0.0.1:9`. That open stays a built-in component match. Smoke does not pass `--enforce` and does not load the boot file, so it does not prove `deny`.

## Live check

After `cargo build --release -p asprey`, on a kernel whose `/sys/kernel/security/lsm` contains `bpf`:

1. Install the new `configs/config.yml` to `/etc/asprey/config.yml`.
2. Start a disposable process that waits, then opens a `.ssh/config` under a fixture home. Attach with no selector flag so the boot file is read.
3. Expect startup to log `enforce=terminate class=sensitive_path` and the deny rules. Expect the open to fail with `EPERM`, the process to still be alive, stderr to contain `denied action=deny errno=EPERM` and `detection` with `sensitive_path`, and no `enforced action=kill` line.
4. Repeat with that rule set to `kill`. Expect the open to succeed and the process to die with `SIGKILL`, and stderr to contain `enforced action=kill`.
5. Repeat with that rule set to `log`. Expect the open to succeed, the process to stay alive, a `detection` line, and neither `denied` nor `enforced`.
6. Run the same open from a shell that is not a watched agent. Expect the open to succeed and no detection.

A kernel without `bpf` in the LSM list must refuse to attach when a `deny` rule is loaded, and must still attach a `kill`/`log` file.

Do not claim this check passed unless it was run and the output said so.

## Docs in the implementation change

Update, in that change, only to describe what the code then does:

- [usage.md](usage.md): the `rules` key, the three actions, the shipped file, the flag-run fallback, and a deny subsection beside Enforcement.
- [events-and-detection.md](events-and-detection.md): component rules, the dentry walk for `deny`, and the syscall string for `kill` and `log`.
- [architecture.md](architecture.md): the LSM programs, `DENY_COMP`, and the startup refusal.
- [development.md](development.md): where a rule lives, and that `./scripts/check.sh` does not attach the LSM.
- Root [README](../README.md): the shipped file denies the nine components.
- [AGENT.md](../AGENT.md): the boot-file rules, the action order, and that this deny map is the kernel match. Remove this plan's items from the ask-before list only for the pieces that landed.

Leave [TODO.md](../TODO.md) unless a card is opened for the work. This file is not a card.

## Landing order

Do not ship `action: deny` in `/etc/asprey/config.yml` before the hook attaches. A binary that only parses `deny` and then allows the syscall would drop today's kill for those components.

1. Add the parser, the action function, and the tests. Keep the shipped file and the runtime matcher unchanged.
2. In the next change, add the map and the three LSM programs, fill the map, branch the ring loop, switch the shipped file to the nine `deny` rules, and update the guides. `./scripts/check.sh` passes. The live check above is manual.

## Out of scope

- A directory prefix, a glob, or the other four matchers as rule kinds. Those detections stay built in.
- Merging `--policy` with the built-in lists.
- A new alert code, a JSON field, or a bump of `"v"`.
- Enforcing `metadata_endpoint`, `unexpected_exec` alone, or `unusual_connect`.
- Failing `kill` and `log` calls. They stay post-facto.
- Inserting `TRACKED` earlier than today's scan and fork probe. An agent that starts and opens `.ssh` before the first scan is not yet covered. The scan interval stays `--discover-ms` (default 1000, floor 200). Children forked after a parent is tracked are covered by the fork probe.
- Reads and writes of a file that is already open.
- fanotify, landlock, and seccomp.
- Raising `RING_BUF_BYTES` or `MAX_TRACKED`.
- A reload of the boot file without a restart. Changing a rule means restarting the daemon.
- Signaling from a probe, or rewriting syscall arguments.
