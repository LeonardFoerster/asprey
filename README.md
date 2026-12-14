<p align="center">
  <img src="assets/logo.svg" alt="Asprey — eBPF Linux Runtime Monitor for AI Agents" width="640" />
</p>

# Asprey

**Asprey** is a Linux eBPF runtime monitor for AI coding agents. Written in Rust with [Aya](https://aya-rs.dev/), it tracks an agent and its full descendant process tree, logs process executions, file opens, and outbound network connections as structured JSON, and can deny or terminate sensitive accesses based on policy.

Asprey is not an antivirus or EDR—it does not scan files, inspect code, or analyze payloads. It is a last-line syscall guardrail: if Asprey intercepts an action, something has already gone wrong upstream.

> Prototype (`0.2.0`), Linux `x86_64`.

---

## How it works

Asprey splits detection across kernel and userspace so untracked processes pay only a single eBPF map lookup:

```mermaid
flowchart LR
    Proc["/proc scan & fork/exit"] -->|root & child tids| Tracked[("TRACKED map")]
    Probes["Tracepoints: exec, open, connect"] --> Tracked
    Tracked -->|hit| Ring["Per-CPU ring buffer"]
    LSM["BPF LSM hooks"] -.->|DENY_COMP match| Eperm["Return EPERM"]
    Ring --> Userspace["ProcTree + Policy"]
    Userspace --> JSON["JSON stream (v: 2)"]
    Userspace --> TUI["Terminal UI / --status"]
    Userspace -.->|kill rule + enforce| Kill["SIGKILL (gated)"]
```

- **Targeting:** Select processes by `--pid`, `--name`, `--cgroup`, or `--auto` (built-in catalog: `claude-code`, `agy`, `codex`, `grok`, `cursor`). Startup scans `/proc` up to 32 parent links; `fork` and `exit` tracepoints maintain the tree afterward.
- **Kernel probes:** Seven tracepoints (`sched_process_fork`, `sched_process_exit`, `sys_enter_execve`, `sys_enter_execveat`, `sys_enter_openat`, `sys_enter_openat2`, `sys_enter_connect`) plus three BPF LSM hooks (`lsm_file_open`, `lsm_bprm_check`, `lsm_sk_connect`) loaded only when the configuration has `deny` rules.
- **Userspace evaluation:** `ProcTree` reconstructs root-first `ancestors` chains (e.g. `10:claude/11:bash`) and evaluates paths, metadata IPs, network-tool execs, and unusual ports.

### Workspace crates

| Crate | Role |
| --- | --- |
| `asprey` | Daemon binary: CLI, `/etc/asprey/config.yml` loading, eBPF loader, ring-buffer loop, JSON/stderr/TTY output |
| `asprey-core` | Pure-userspace policy matching, `ProcTree`, `/proc` discovery, tracefs checks, enforcement gating (testable without root) |
| `asprey-common` | `no_std` `#[repr(C)]` types shared with eBPF (`Event`, `TrackedProc`, `Counters`, deny key) |
| `asprey-ebpf` | `no_std` eBPF tracepoints and LSM hooks (compiled with `--release` and BTF debug info via `aya-build`) |

---

## Quick start

### Requirements

- **OS:** Linux (`x86_64`) with kernel BTF (`/sys/kernel/btf/vmlinux`) and readable tracefs (`/sys/kernel/tracing` or `/sys/kernel/debug/tracing`).
- **Toolchain:** Rust nightly (pinned in [`rust-toolchain.toml`](rust-toolchain.toml)) and `bpf-linker`.
- **Privileges:** `CAP_BPF`, `CAP_PERFMON`, and `CAP_SYS_ADMIN` (typically `root`).

### Build and run

```bash
cargo install bpf-linker --locked
./scripts/check.sh                   # fmt, clippy, userspace tests (no root)
cargo build --release -p asprey      # compiles and embeds asprey-ebpf
sudo ./scripts/smoke.sh              # live observation smoke test
```

Run interactively against the built-in agent catalog, or attach to a specific PID with JSON logging and the live status indicator:

```bash
sudo ./target/release/asprey --auto
sudo ./target/release/asprey --pid <agent-pid> --log-file /tmp/asprey.json --status
```

Stop with `Ctrl-C` (`SIGINT`) to flush final counters and detach probes cleanly.

### Systemd service

Running `asprey` with no selector flags reads `/etc/asprey/config.yml` (falling back to the compiled [`configs/example.yml`](configs/example.yml)). The default service config enables `auto`, `alerts_only`, `enforce`, and writes JSON events to `/var/log/asprey/events.json`. Passing any selector flag ignores `/etc/asprey/config.yml`.

```bash
sudo install -d /etc/asprey /usr/local/bin
sudo install -m 0644 configs/config.yml /etc/asprey/config.yml
sudo install -m 0755 target/release/asprey /usr/local/bin/asprey
sudo install -m 0644 packaging/asprey.service /etc/systemd/system/asprey.service
sudo systemctl daemon-reload
sudo systemctl enable --now asprey
```

---

## Policy and enforcement

Policy matching runs in userspace against raw syscall strings using [`policies/default.json`](policies/default.json) (overridable via `--policy <FILE>`, which replaces the built-in lists rather than merging). Ordinary opens of `/proc`, `/sys`, `/dev`, shared libraries, and locale data are filtered as noise unless `--all-events` is passed.

| Alert code | Severity | Trigger | Default boot action |
| --- | --- | --- | --- |
| `sensitive_path` | `high` | Open, exec, or Unix socket matching credential paths (`.ssh`, `.aws`, `.gnupg`, `.env*`, `id_ed25519`, `/etc/shadow`, `.config/gh`, etc.) | `deny` (components & key files), `kill` (suffixes & component paths), `log` (`.env*` & generic names) |
| `metadata_endpoint` | `high` | Connect to `169.254.169.254`, `169.254.170.2`, or `fd00:ec2::254` | `log` |
| `unexpected_exec` | `medium` | Exec of network tools (`nc`, `ncat`, `socat`, `nmap`, `tcpdump`, `ngrok`, `chisel`, etc.) | `log` |
| `unusual_connect` | `medium` | IPv4/IPv6 connect to port `4444`, `1337`, or `31337` | `log` |

- **`deny`:** Enforced inside the kernel by the BPF LSM hooks, returning `EPERM` without killing the process. Available in config-driven runs; selector-flag runs do not load `DENY_COMP`.
- **`kill`:** Sends `SIGKILL` to the thread group after reading the ring-buffer event, gated against PID `0`, PID `1`, Asprey's own PID, and PID reuse via `/proc/<pid>/stat` start-time checks. Because probes fire at `sys_enter`, `kill` stops subsequent execution rather than undoing the triggering syscall.
- **`log`:** Emits the alert without blocking or signaling. Selector-flag runs default to observe-only; `--enforce` arms `kill` rules.

---

## Outputs

### JSON event stream (`v: 2`)

Events are written as newline-delimited JSON to `stdout` or `--log-file`:

```json
{"v":2,"ts_ns":0,"kind":"open","action":"open","pid":11,"tid":11,"ppid":10,"root_pid":10,"uid":1000,"comm":"bash","target":"/home/a/.ssh/config","access":"read","flags":0,"aux":0,"interest":"high","severity":"high","alerts":["sensitive_path"],"ancestors":"10:claude/11:bash"}
```

### Terminal UI and `--status`

When `stderr` is a terminal at least 16 rows by 56 columns, Asprey draws a live dashboard showing active agents, child counts, and recent actions (`↑`/`↓` or `j`/`k` to focus, `Esc` for auto-focus, `p` to pause, `q` to quit). Non-TTY `stderr` receives `env_logger` lines and periodic counters (`RUST_LOG` filters `stderr`, not JSON).

```text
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

With `--status`, the header chip (or a single `/dev/tty` status row) tracks `IDLE`, `WATCHING`, `ALERT`, and `BLOCKED`.

---

## Known limitations

- **Tracepoint offsets:** Validates compiled `x86_64` tracefs offsets at startup instead of using CO-RE relocations; non-`x86_64` or mismatched kernels refuse to attach.
- **Path & socket capture:** Non-canonicalized paths (`..`, relative fd paths) can miss userspace `kill`/`log` rules (though `deny` walks kernel dentries). Paths are truncated at 199 bytes (62 bytes for `AF_UNIX`).
- **Syscall scope:** Does not probe `read`, `write`, `mmap`, `unlink`, `bind`, or `accept`, and does not inspect file payloads or resolve DNS names.
- **Capacity & signals:** `TRACKED` holds up to `16,384` thread IDs and `EVENTS` is `256 KiB` per CPU. Clean counter/detach logging runs on `SIGINT`; `SIGTERM` exits directly (the kernel still detaches probes).

---

## Documentation

| Guide | Contents |
| --- | --- |
| [docs/usage.md](docs/usage.md) | Full CLI flags, boot config, enforcement checks, JSON schema, `--status` rules |
| [docs/architecture.md](docs/architecture.md) | Kernel/userspace split, eBPF probes, `ProcTree` state machine, trade-offs |
| [docs/events-and-detection.md](docs/events-and-detection.md) | Capture details, rule matching, noise filters, gap analysis |
| [docs/development.md](docs/development.md) | Toolchain setup, test commands, adding rules or probes |
| [AGENT.md](AGENT.md) | Engineering contract for AI agents modifying this repository |
| [TODO.md](TODO.md) | Open task cards |

## License

The Rust workspace is licensed under `MIT OR Apache-2.0` (see [LICENSE-APACHE](LICENSE-APACHE)). The embedded eBPF object carries a `Dual MIT/GPL` license section as required by the Linux kernel.
