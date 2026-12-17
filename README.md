<p align="center">
  <img src="assets/logo.svg" alt="Asprey" width="640" />
</p>

# Asprey

Asprey is a Linux monitor following an AI coding agent and the processes that agent starts, logs exec, open, and connect as JSON, and can block or stop a sensitive access. A process that never matches the selector, and whose ancestor never matches, is not watched. A full track map makes `fork` fail for a tracked agent on a run with deny rules; the daemon stays attached.

It is a student project for `x86_64` Linux, version `0.2.0`, written in Rust with [Aya](https://aya-rs.dev/). Attaching the probes needs root. It watches those syscalls and records the path or address. It does not open the file or look at its contents.

## What I worked out

- An untracked process costs one map lookup. The probe copies user memory only after that hit. See [`asprey-ebpf/src/main.rs`](asprey-ebpf/src/main.rs).
- A child stays tied to the agent that forked it. The log line shows that chain, such as `10:claude/11:bash`. See [`asprey-core/src/proctree.rs`](asprey-core/src/proctree.rs).
- The rules run in ordinary Rust tests, with no root and no eBPF load. [`./scripts/check.sh`](scripts/check.sh) runs format, clippy, and those tests.
- `deny` returns `ENOENT` from a BPF LSM hook. `kill` is a `SIGKILL` afterward, and it does not undo the syscall that already started. See [`asprey-core/src/enforce.rs`](asprey-core/src/enforce.rs).

```mermaid
flowchart LR
    Proc["/proc scan and fork/exit"] -->|root and child tids| Tracked[("TRACKED map")]
    Probes["Tracepoints: exec, open, connect"] --> Tracked
    Tracked -->|hit| Ring["Ring buffer, 256 KiB"]
    LSM["BPF LSM hooks"] -.->|DENY_COMP match| Enoent["Return ENOENT"]
    Ring --> Userspace["ProcTree and policy"]
    Userspace --> JSON["JSON stream, v: 3"]
    Userspace --> TUI["Terminal frame"]
    Userspace -.->|kill action| Kill["SIGKILL, gated"]
```

The probes are `sched_process_fork`, `sched_process_exit`, `sys_enter_execve`, `sys_enter_execveat`, `sys_enter_openat`, `sys_enter_openat2`, and `sys_enter_connect`. The three LSM hooks (`lsm_file_open`, `lsm_bprm_check`, `lsm_sk_connect`) load only when the run has something to deny.

`--pid`, `--name`, `--cgroup`, and `--auto` are OR'd. `--auto` uses a built-in catalog. The ids are `claude-code`, `agy`, `codex`, `grok`, and `cursor`. Claude Code matches a process named `claude`. Cursor also matches `cursor-agent`. A versioned Grok binary matches the `grok-` prefix. The comms `agent`, `node`, and `python` do not match. Startup walks at most 32 parents. After that, fork and exit keep the tree.

## Code map

| Crate | What it is |
| --- | --- |
| [`asprey`](asprey/src/main.rs) | The daemon: CLI, load, ring loop, JSON, and the terminal |
| [`asprey-core`](asprey-core/src/lib.rs) | Policy, the process tree, `/proc` discovery, and the kill gate |
| [`asprey-common`](asprey-common/src/lib.rs) | `no_std` `repr(C)` records shared with the probes |
| [`asprey-ebpf`](asprey-ebpf/src/main.rs) | The tracepoints and LSM hooks |

The guides under [`docs/`](docs/README.md) describe the current behavior. [`AGENT.md`](AGENT.md) is the note I use when changing the tree. [`TODO.md`](TODO.md) is the task list.

## Build and run

Linux `x86_64`, kernel BTF at `/sys/kernel/btf/vmlinux`, and tracefs under `/sys/kernel/tracing` or `/sys/kernel/debug/tracing`. The Rust toolchain is the nightly pinned in [`rust-toolchain.toml`](rust-toolchain.toml), plus `bpf-linker`. The loader needs `CAP_BPF`, `CAP_PERFMON`, and `CAP_SYS_ADMIN`.

```bash
cargo install bpf-linker --locked
./scripts/check.sh                 # format, clippy, userspace tests; no root
cargo build --release -p asprey    # compiles and embeds the eBPF object
sudo ./target/release/asprey --auto
sudo ./target/release/asprey --pid <agent-pid> --log-file /tmp/asprey.json --status
```

`sudo ./scripts/smoke.sh` is a live observation check after that build. Ctrl-C (`SIGINT`) prints the counters and detaches. `SIGTERM` does not run that log. The kernel still drops the probes when the process exits.

With no selector flag, Asprey reads `/etc/asprey/config.yml`, or the compiled [`configs/example.yml`](configs/example.yml) when that file is missing. A `--pid`, `--name`, `--cgroup`, or `--auto` on the command line ignores both files. A service unit is in [`packaging/asprey.service`](packaging/asprey.service). `sudo ./scripts/install.sh` builds the release daemon, installs `/usr/bin/asprey` and the unit, and restarts the service. A first install places `configs/config.yml` at `/etc/asprey/config.yml`. A later run keeps that file, so new shipped rules are not applied to it. `--replace-config` installs the repo file and leaves the old one as `config.yml.bak-<time>`. A running service keeps enforcing until the new build has attached. The field list for the identity line that journal prints before `attached` is in [docs/usage.md](docs/usage.md).

A boot file can list project directories where agents may use `.env` files. See [usage](docs/usage.md#project-exceptions).

`asprey check-config [FILE]` shows what a boot file would block without attaching, and exits `1` when that is less than the built-in lists. See [usage](docs/usage.md#check-a-boot-file).

## What a run records

One JSON object per line, on stdout or `--log-file`. This line is the shape, with a sensitive open:

```json
{"v":3,"ts_ns":0,"kind":"open","action":"open","pid":11,"tid":11,"ppid":10,"root_pid":10,"uid":1000,"comm":"bash","target":"/home/a/.ssh/config","access":"read","flags":0,"aux":0,"interest":"high","severity":"high","alerts":["sensitive_path"],"ancestors":"10:claude/11:bash","enforced":""}
```

On a terminal of at least 16 rows and 56 columns, stderr is a full-screen frame with one card per tracked agent. `↑`/`↓` or `j`/`k` moves focus, `Esc` returns to auto-focus, `p` pauses, and `q` quits. `--status` shows `IDLE`, `WATCHING`, `ALERT`, or `BLOCKED`. A pipe stays plain `env_logger` text. `RUST_LOG` filters that text and does not filter the JSON.

Policy matches the syscall string as the process passed it. Paths are not canonicalized. Case-sensitive names miss `SSH` and `.Env`. The userspace matcher does not canonicalize. The dentry walk is the kernel object. The built-in lists are [`policies/default.json`](policies/default.json). `--policy` replaces those lists. The example boot file sets an actions map: names that identify a credential are `deny` (`sensitive_components`, `sensitive_component_prefixes`, and `sensitive_basenames`), the two path classes are `deny` too, and every other class is `log`. `kill` is not used for files. `.env` and `.env.local` are denied in the kernel when this file is the run. `.envrc` is denied because it is a basename, not because it is the prefix. `credentials`, `secrets.json`, and the other basenames are exact `PATH_RULES` keys, so a directory of that name is denied too. `/etc/shadow`, `/etc/sudoers`, and `.config/gh` are `deny` on the class, which the inode pins enforce. `SIGKILL` is not that control. `unexpected_exec`, `metadata_endpoint`, and `unusual_connect` stay `log`. `kill` remains legal on a custom `rules` entry and on a `files` path. The shipped file does not use it. `SIGKILL` does not fail the syscall that already entered, and it ends stealth for that process. On a command-line selector run, `--enforce` requires `--policy` and denies that policy's components. Without `--enforce` the run logs `prevention=off reason=selector`. The alert codes, the noise filter, and the exact actions are in [docs/usage.md](docs/usage.md).

## Limits

- Startup checks the compiled `x86_64` tracefs offsets and refuses to attach when the kernel's format file disagrees.
- A file path longer than 199 bytes is cut. A Unix socket path longer than 62 bytes is cut. `..` and paths relative to a directory fd stay as the syscall wrote them.
- There is no probe for `read`, `write`, `mmap`, `unlink`, `bind`, or `accept`. DNS names are not recovered.
- Coverage is the open, the exec, and the connect. A `read` on a descriptor that is already open, inherited across `exec`, or passed in by an untracked process is refused when the file is protected (`lsm_file_perm`, `file_permission`). A write, `mmap`, or `sendfile` on such a descriptor is not checked, and no network address is denied. Metadata and port matches are detection only.
- Nothing is pinned. While the daemon is stopped, restarting, or crashed, nothing is denied. The unit starts before user sessions and restarts a crash after 100 ms, and the next start logs `gap since_last_seen_ms`. Measured on one BPF LSM machine with `sudo scripts/acceptance.sh gap`: about 3.3 s from `systemctl restart` to `attached`, and about 3.5 s from `kill -9` to `attached`. The logged `gap since_last_seen_ms` was 4221 and 3490, up to a second more because the stamp is refreshed once a second. Nearly all of it is startup, not the restart delay.
- `TRACKED` holds 16,384 thread ids. The ring is one 256 KiB buffer.

More of this is in [docs/events-and-detection.md](docs/events-and-detection.md).

## Guides

| Guide | Read it for |
| --- | --- |
| [docs/usage.md](docs/usage.md) | Flags, the boot file, enforcement, the JSON line, the terminal |
| [docs/architecture.md](docs/architecture.md) | The kernel and userspace split, and the trade-offs |
| [docs/events-and-detection.md](docs/events-and-detection.md) | What a probe records, and how a rule matches |
| [docs/development.md](docs/development.md) | Toolchain, tests, and how to add a rule or a probe |

## License

The Rust workspace is `MIT OR Apache-2.0`. The Apache text is [LICENSE-APACHE](LICENSE-APACHE). The embedded eBPF object carries the 13-byte license string `Dual MIT/GPL`, which the kernel requires.
