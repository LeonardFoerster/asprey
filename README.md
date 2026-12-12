# Asprey

Asprey is a low-overhead Linux runtime monitor for AI coding agents. It follows an agent and the processes that descend from it, records execs, file opens, and outbound connects, and logs policy hits. The prototype observes and logs. `--enforce` terminates a process that touches a sensitive path. It does not rewrite a syscall, and it is off unless set.

The binary, the clap name, and the crates are `asprey`, `asprey-common`, `asprey-core`, and `asprey-ebpf`.

## Current state

Version `0.1.0`. What it does today:

- Selects an agent by thread-group id, `comm` or executable basename, a cgroup substring, or `--auto` (the built-in catalog: Claude Code, agy, Codex, and Grok). Then it follows descendants that already exist and children created after attach.
- Attaches global tracepoints for `sched_process_fork`, `sched_process_exit`, `execve`, `execveat`, `openat`, `openat2`, and `connect`. Untracked tasks hit a map lookup and return.
- Writes one JSON object per line (`v` 2) to stdout or `--log-file`. Detections, process-tree updates, and counters go to stderr.
- Applies a userspace policy: credential-like paths, cloud metadata addresses, a fixed list of network-tool exec names, and a few unusual ports. `--policy` replaces those lists.
- Refuses to attach if the running kernel's tracepoint layout does not match the compiled x86_64 offsets.
- Optional one-line status on the controlling terminal (`--status`): `IDLE`, `WATCHING`, `ALERT`, or `BLOCKED`, with a short reason. Off unless you set the flag. Idle, watching, and alert come from the same policy result as the JSON line. `BLOCKED` is a successful `--enforce` kill and outranks `ALERT`. Flags, the state rules, and the limits are in [docs/usage.md](docs/usage.md).
- Optional enforcement (`--enforce`): on a `sensitive_path` hit, send `SIGKILL` to that thread group. A one-off command is off unless you set the flag. The shipped boot file turns it on. If the signal cannot be sent, the event stays an alert and stderr says why.
- Starts from `/etc/asprey/config.yml` when you pass no selector flag. The shipped file follows the catalog, writes alert JSON to `/var/log/asprey/events.json`, and sets `enforce: true`. `--pid`, `--name`, `--cgroup`, or `--auto` ignores that file. `packaging/asprey.service` runs the binary with no flags. The install steps are in [docs/usage.md](docs/usage.md).

What it does not do: a policy language, a graphical UI, DNS recovery, path canonicalization, container pid translation, or non-Linux targets. Enforcement does not cover metadata addresses or medium alerts, and it does not stop a syscall that has already entered.

## Quick start

Requirements: Linux with BTF at `/sys/kernel/btf/vmlinux`, Rust nightly (`rust-toolchain.toml` selects it, including `rust-src`), and `bpf-linker` on `PATH`. Running the daemon needs `CAP_BPF`, `CAP_PERFMON`, and `CAP_SYS_ADMIN` (root on a normal desktop).

```bash
cargo install bpf-linker --locked
./scripts/check.sh
cargo build --release -p asprey
sudo ./target/release/asprey --auto
```

`./scripts/check.sh` does not load eBPF and does not need root. `asprey` with no arguments reads `/etc/asprey/config.yml`. `--auto` follows the catalog and picks up a known agent that starts later, on the next scan. Startup logs each catalog binary found on `PATH` or `$HOME/.local/bin` as `agent installed id=… path=…`. That line does not mean the process is being tracked. An explicit name is `sudo ./target/release/asprey --name claude`. Attach to a live pid with `sudo ./target/release/asprey --pid <agent-pid> --log-file /tmp/asprey.json`. Add `--status` for a one-line `IDLE` / `WATCHING` / `ALERT` / `BLOCKED` row on the controlling terminal. Add `--enforce` to terminate a process that hits `sensitive_path`. Stop with Ctrl-C. `sudo ./scripts/smoke.sh` is the root-only observation check. It does not pass `--enforce`. Build the release binary first.

Flags, the policy file, and the JSON line are documented in [docs/usage.md](docs/usage.md).

## Documentation

| Guide | Read it for |
| --- | --- |
| [docs/usage.md](docs/usage.md) | Flags, policy file, enforcement, targeting an agent, reading the logs |
| [docs/architecture.md](docs/architecture.md) | Kernel and userspace split, process tree, event flow, trade-offs |
| [docs/events-and-detection.md](docs/events-and-detection.md) | What each probe records, how rules match, gaps and false positives |
| [docs/development.md](docs/development.md) | Build, tests, layout, adding a rule or an event type |
| [AGENT.md](AGENT.md) | Contract for AI agents changing the tree |
| [TODO.md](TODO.md) | Open task cards for one agent session |

## License and status

This is a prototype. The workspace license is `MIT OR Apache-2.0`. There is no `LICENSE` file in the tree. The embedded eBPF object carries a `Dual MIT/GPL` license section, which the kernel requires for the program.

The behavior above is what the source does now. If this file and the code disagree, the code wins. The longer guides are the place to fix.
