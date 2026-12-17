# Development

Asprey builds on Linux. The daemon loads eBPF, so the machine that runs it needs BTF and the capabilities in [usage.md](usage.md). Compiling and testing `asprey-core` does not.

The product, the clap name, the binary, and the crates are named `asprey`. Leave those names unless the task is a rename. Agent sessions follow the root [AGENT.md](../AGENT.md). Open work is [TODO.md](../TODO.md). If you change a user-visible flag, JSON field, policy key, alert code, or probe, update `docs/` and the root `README.md` in the same change.

## Prerequisites

- Linux with BTF at `/sys/kernel/btf/vmlinux` when you load the daemon. The build itself does not attach probes.
- Rust nightly. [`rust-toolchain.toml`](../rust-toolchain.toml) selects channel `nightly`, profile `minimal`, and components `rustfmt`, `clippy`, and `rust-src`. The date is not pinned. aya-build 0.2.1 sets `rust-version` to 1.98.0, which is why the toolchain is nightly rather than stable.
- `bpf-linker` on `PATH`. `asprey-ebpf/build.rs` panics if it is missing.

Workspace edition is 2024. Resolver is 2. Package version is `0.2.0`. License is `MIT OR Apache-2.0`. The Apache-2.0 text is [`LICENSE-APACHE`](../LICENSE-APACHE). There is no CI configuration.

Release profile sets `panic = "abort"`. The `asprey-ebpf` release package keeps debug info (`debug = 2`), one codegen unit, and does not strip. The loader needs that debug info to read the object's BTF. aya-build always compiles that package with `--release`.

## Build

```bash
cargo install bpf-linker --locked
cargo test -p asprey-core
cargo build --release -p asprey
```

The binary is `target/release/asprey`.

`cargo build --release -p asprey` runs `asprey/build.rs`, which embeds `git describe --tags --always --dirty` as `ASPREY_GIT_DESCRIBE` before it calls `aya_build::build_ebpf`. A failed or empty describe embeds `unknown` and does not fail the build. On a little-endian host the same build compiles `asprey-ebpf` for `bpfel-unknown-none` and the daemon embeds `$OUT_DIR/asprey`. The nested build uses nightly and `-Z build-std=core`, which is why `rust-src` has to be installed. `asprey-ebpf` is omitted from `default-members`, so a plain workspace build does not try to build it as a host binary. Do not `cargo run -p asprey-ebpf`. That package is a `no_std` BPF program, and its binary is also named `asprey`.

`AYA_BUILD_SKIP=1` (or `true`) tells aya-build to skip that compile. The daemon still expects the object at `$OUT_DIR/asprey`, so a skipped build does not produce a runnable binary on its own.

A successful compile does not prove the daemon will attach. At process start it still refuses to run if capabilities or BTF are missing, or if the kernel's tracefs format does not match the compiled offsets.

Workspace dependency pins are in the root `Cargo.toml`: `aya` 0.14.0, `aya-build` 0.2.0, `aya-ebpf` 0.2.1, `clap` 4.5.20 with `derive`, `ctrlc` 3.4 with no features. The lockfile may resolve compatible newer patch versions. `ctrlc` without the `termination` feature handles SIGINT only.

## Tests

```bash
./scripts/check.sh
```

`scripts/acceptance.sh root` (with sudo, untracked) and then `scripts/acceptance.sh agent` (inside an agent session) check the installed service live. `sudo scripts/acceptance.sh gap` restarts the service and kills it with `kill -9`, and prints each gap. None of them is part of the fast check.

`./scripts/check.sh` is the fast check. It does not load eBPF, does not attach the LSM programs, and does not need root. It runs `cargo fmt -p asprey-core -p asprey-common -- --check`, then `cargo clippy -p asprey-core -p asprey-common -- -D warnings`, then `cargo test -p asprey-core`. After the tests it requires the line `ExecStart=/usr/bin/asprey` in `packaging/asprey.service` and runs `systemd-analyze verify` on a temporary copy whose `ExecStart` is `/bin/true`. It does not need `/usr/bin/asprey` to exist. Tests live next to the code under `#[cfg(test)]`. They cover policy matching (including `policies/default.json` against `Policy::builtin()`), which resolved action would terminate, the kill gate (protected pid, daemon pid, exit, reuse, unstamped starttime), ancestry, re-parent, pid reuse, exit-before-fork, prune, `/proc` stat parsing, descendant discovery, sockaddr formatting, the JSON line, the tracefs accept/reject check, the status tracker (idle, watching, alert hold, blocked hold, home shortening), one check that `interpret`, `enforcement_action`, and `StatusTracker` agree on one event, the track-map plans (keep, stamp, remove, and seed replace, including a seed starttime of 0), and the boot file (`configs/example.yml` compiled in, `configs/config.yml` parsed by `parse_config`, the shipped `actions` map, the shipped key-filename `files` denies, the shipped `policy:` section equals `Policy::builtin()`, a missing file uses the example, a selector flag ignores a file that sets `enforce` and `actions`, a bad rule path refuses to parse, the SHA-256 of the parsed text, the example hash when the file is missing, and `install_boot_file` at directory `0700` and file `0600`, with a bad YAML writing nothing), the identity line (`sha256_hex`, `gnu_build_id`, `format_identity_line`), the `actions` map (eight classes, `deny` on components, basenames, and a slash-free `files` entry, mutual exclusion with `rules`, stricter class, deny names), the stricter-action function (`resolve_action`, `resolve_event`), the deny-layout BTF check, the agent board (quiet card, exec line, deny hold, alert does not replace a deny, same-name pid, pid reuse, hint word), the terminal frame strings (one plain operations-log record, a Watching row that contains `attached`, agent cards with process, path, and pid, an empty panel, stable banner width, no ANSI), the inode pin plan (`pin_plan_requires_home_ssh_and_prefers_explicit_paths`, `pin_plan_keeps_explicit_paths_when_the_map_is_full`, `pin_list_hash_ignores_nothing_about_order`), and the walk-cap constant denies. `open_private_event_log` tightens an existing `0644` file and an existing `0755` directory named `asprey`, leaves any other parent alone, and the operator stderr lines omit `target=`, `ancestors=`, and `cwd=`. There are no tests in `asprey` or `asprey-ebpf`. `scripts/smoke.sh` does not pass `--enforce`. The live steps for a kill are in [usage.md](usage.md).

The live check needs the release binary and root:

```bash
sudo ./scripts/smoke.sh
```

It refuses to run otherwise. It creates `/tmp/asprey-smoke.XXXXXX`, expects an exec of `/bin/echo`, an open of a `.ssh/config` with `sensitive_path`, and a connect to `127.0.0.1:9`, then samples `open` overhead. Success prints `smoke ok` and deletes the directory. Failure leaves it. The script does not fail the run on the overhead percentage. It prints it.

`./scripts/check.sh` runs `rustfmt` and `clippy` on `asprey-core` and `asprey-common`. Clippy on `asprey` builds the eBPF object, so the fast check does not lint that crate.

## Load and debug the probes

There is no separate loader and no project command that dumps the eBPF object. The daemon loads the embedded object after the tracefs check.

What you can see without extra tools:

- Tracefs mismatch, before load. The error names the field, the offset the kernel reported, the offset the probe expected, and `Refusing to attach`. The files are `events/sched/sched_process_fork/format` and `events/syscalls/sys_enter_openat/format` under `/sys/kernel/tracing` or `/sys/kernel/debug/tracing`. Fork must have `child_pid` at offset 20 size 4. Openat must have `filename` at offset 24 size 8 and `flags` at offset 32 size 8. The openat file names each argument. It does not contain a field called `args`.
- Object load failure. The error includes the Aya error, `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`, and `/sys/kernel/btf/vmlinux`. It says nothing was attached. It does not name a probe.
- Probe load or attach failure. The error names the program (`on_fork`, `on_exit`, `on_exec`, `on_execat`, `on_open`, `on_open2`, `on_connect`) and the tracepoint. Earlier probes from this process are released with the object.
- `RUST_LOG=debug` shows `tree seen`, `tree prune`, and a failed `setrlimit(RLIMIT_MEMLOCK)`. `setrlimit` failure does not stop startup. On a kernel that still charges locked memory for BPF, load may then fail.
- The counter line. `dropped` is a full ring. `map_full` is a failed fork insert. `path_fault` is a path that could not be copied. `events_malformed` is a short record. `events_suppressed` is not loss. See [usage.md](usage.md).

The probes are attached for the life of the process. Ctrl-C logs `detaching` and drops the links. SIGTERM does not run that path. The kernel drops the programs when the file descriptors close.

`asprey-core` cannot help you debug a verifier rejection or a BTF load error. Those happen only in the daemon.

## Layout

```
Cargo.toml                 workspace
rust-toolchain.toml
policies/default.json      mirror of Policy::builtin(); not read unless --policy points here
configs/example.yml        compiled default; used when /etc/asprey/config.yml is missing
configs/config.yml         same run as the example; a first install.sh copies it to /etc/asprey/config.yml
packaging/asprey.service   systemd system unit; ExecStart=/usr/bin/asprey, no flags
scripts/install.sh         build, install-boot, /usr/bin/asprey, the unit, then restart
scripts/smoke.sh           root functional check and open() timing
asprey/src/main.rs         CLI, /proc sync, ring loop, stderr lines, status flags
asprey/src/log_out.rs      wide-terminal frame, palette, sheen thread
asprey/src/status_out.rs   /dev/tty status row; latest sample for the frame
asprey/src/load.rs         embedded object, PROBES, TRACKED / STATS / EVENTS
asprey/build.rs            ASPREY_GIT_DESCRIBE, then aya_build::build_ebpf
asprey-common/src/lib.rs   Event, TrackedProc, Counters, offsets, kind numbers
asprey-ebpf/src/main.rs    tracepoint bodies and the three deny LSM hooks
asprey-ebpf/build.rs       bpf-linker must be on PATH
asprey-core/src/lib.rs     private mods, public re-exports
asprey-core/src/policy.rs  schema, built-in lists, Policy::alerts
asprey-core/src/rules.rs   component rules, the `actions` map, `resolve_action`, `resolve_event`
asprey-core/src/enforce.rs gate for a resolved `kill`
asprey-core/src/observe.rs JSON line, noise filter, EmitMode
asprey-core/src/channel.rs event-log modes and the pathless stderr lines (`open_private_event_log`, `format_denied_line`, `format_enforced_line`, `format_enforced_fallback_line`, `format_detection_line`)
asprey-core/src/proctree.rs ancestry, pid reuse, prune
asprey-core/src/discover.rs /proc scan and selector
asprey-core/src/agents.rs   built-in agent catalog for `--auto` and the installed-path report
asprey-core/src/track.rs   keep, stamp, and remove plans for TRACKED
asprey-core/src/decode.rs  sockaddr formatting
asprey-core/src/layout.rs  tracefs offset check and the deny-hook BTF offsets
asprey-core/src/config.rs  boot file, `rules`, `actions`, example fallback, flag override, `install_boot_file` (`parse_config`, `load_boot_config`, `resolve`)
asprey-core/src/identity.rs SHA-256, the GNU build-id note, and the identity line
asprey-core/src/status.rs  status source (sample) and the line text
asprey-core/src/board.rs   agent cards for the wide frame (`AgentBoard`, `agent_presence`)
asprey-core/src/report.rs  plain terminal frame, panels, and the operations-log line
```

| Change | Where |
| --- | --- |
| CLI, scan loop, stderr, counters | `asprey/src/main.rs` |
| Keep, stamp, and remove for one `TRACKED` value or one seed | `plan_reconcile` and `plan_sync_seed` in `asprey-core/src/track.rs`. The daemon writes the map and the stderr line. |
| Tty status row | `asprey/src/status_out.rs` paints. `StatusTracker::sample` in `asprey-core/src/status.rs` is the source. The painter keeps a `StatusCursor`. The wide-terminal frame in `asprey/src/log_out.rs` reads the latest sample and skips that row when it owns the tty. The agents panel is `AgentBoard::sample` in `asprey-core/src/board.rs`. |
| Attach list, map names, capability error text | `asprey/src/load.rs` |
| Record layout, kind numbers, offsets, map and ring sizes | `asprey-common/src/lib.rs` |
| Probe body | `asprey-ebpf/src/main.rs` |
| Policy schema and built-in lists | `asprey-core/src/policy.rs`, `policies/default.json`, and the `policy:` section of `configs/example.yml` and `configs/config.yml` |
| JSON line and noise filter | `asprey-core/src/observe.rs` |
| Event-log modes and the pathless stderr lines | `asprey-core/src/channel.rs`. The daemon opens the file before `load` and logs the strings. |
| New public type | `pub use` it from `asprey-core/src/lib.rs`. The daemon does not reach into private modules. |

## Add a detection rule

1. Extend `Policy::builtin` in `asprey-core/src/policy.rs`.
2. Mirror the same JSON in `policies/default.json`. `shipped_policy_file_matches_builtin` compares them.
3. Mirror the same lists under `policy:` in `configs/example.yml` and `configs/config.yml`. `shipped_policy_matches_builtin` compares them. The shipped `actions` map denies credential names (`sensitive_components`, `sensitive_component_prefixes`, and `sensitive_basenames`) and logs every other class. `kill` is not used for files. A file that uses `rules` instead still clears `sensitive_components`, so a denied component on that file belongs under `rules`.
4. Match the case from `Policy::alerts`. Reuse an existing code or add a `pub const` next to `ALERT_*`, and set `Severity` on the `Alert`.
5. Add a unit test next to the other policy tests.
6. Run `cargo test -p asprey-core`.
7. Document the list in [usage.md](usage.md) and the match in [events-and-detection.md](events-and-detection.md).

A new `Policy` field needs `#[serde(default)]`. Otherwise files that omit the key fail to parse. `deny_unknown_fields` stays. Do not canonicalise paths in the matcher. The syscall string is the input on purpose. Do not put the rule in the kernel.

Fork and exit return no alerts. A connect is one if/else: a sensitive unix path, else a metadata address, else an unusual port. An open can add `sensitive_path`. An exec can add `sensitive_path` and `unexpected_exec`. `severity` on the JSON line is the maximum. You do not compute it in the daemon.

## Add an event type

1. Add a constant next to `KIND_*` in `asprey-common` and an arm in `kind_name`. Anything else is logged as `other`.
2. Add a short `#[tracepoint]` function in `asprey-ebpf/src/main.rs`. Call `tracked_for_current()` first and return 0 on a miss, unless you are deliberately matching the exit probe, which looks up only the tid. Copy user memory only after the lookup. Keep the program name under 15 characters.
3. Add a `("name", "category", "tracepoint")` row to `PROBES` in `asprey/src/load.rs`. The name must match the function.
4. Reuse `prepare`, `emit`, and `emit_path` when the record is still an `Event`.
5. Teach `access_of` in `observe.rs`. `interpret` special-cases fork, exec, and exit. Anything else goes through `ProcTree::ensure`. `Policy::alerts` only matches open, exec, and connect until you extend it.
6. If the probe reads a new field from a tracepoint record, put the offset in `asprey-common` and extend `validate_trace_formats` so a mismatch refuses to attach. Do not convert the existing offsets to CO-RE in passing.
7. If the JSON object gains or renames a field, bump `"v"` in `to_json_line` and update [usage.md](usage.md).

Changing `Event`, `TrackedProc`, or `Counters` means updating the size and offset asserts. Both sides compile `asprey-common`. Keep the types free of pointers and padding. `TARGET_LEN` is 200 so one event fits in the 512-byte eBPF stack. `event_from_bytes` copies `size_of::<Event>()` bytes and rejects shorter records.

A new `asprey-core` module is `src/<name>.rs`, a private `mod` in `lib.rs`, and a `pub use` of what the daemon should call. Keep `aya` out of that crate.

## Invariants the tests lock

Break these only on purpose, and update the test and the docs.

- `policies/default.json` equals `Policy::builtin()`. The `policy:` section of `configs/example.yml` and `configs/config.yml` equals that same value. A boot file that omits `policy:` still uses the compiled lists. Missing keys load as empty lists. Unknown keys do not parse.
- `.ssh` matches as a whole component. `environment` is not an `.env` prefix. `.envrc` is a basename. `/etc/sudoers.bak` is not `/etc/sudoers`. `/etc/sudoers.d/90-cloud` is under `/etc/sudoers.d`. `.config/gh-other` is not `.config/gh`.
- A slash-free `files` path may be `deny` and is inserted into `DENY_COMP`. A path that contains `/` stays `log` or `kill`. The shipped file denies the key filenames. `credentials` and `secrets.json` are `deny` through `sensitive_basenames`.
- A connect is a sensitive unix path, else a metadata address, else an unusual port. Localhost on port 4444 is unusual. Port 9 is not.
- An exec can carry both `sensitive_path` (high) and `unexpected_exec` (medium). `severity` is high.
- Fork and exit do not alert.
- Ancestry is root-first and does not follow a re-parent. A new life requires `died_ns != 0` and a strictly later `ts_ns`. Timestamp 0 does not resurrect a pid.
- A non-leader exit does not retire the leader.
- `/proc/<pid>/stat` parsing starts after the last `)`, because `comm` may contain spaces and parentheses.
- `format_sockaddr` emits `1.2.3.4:443`, `[2001::1]:80`, and `unix:/tmp/sock`.
- `validate_trace_formats` accepts `child_pid` at offset 20 and rejects `child_pid` at offset 44.
- The JSON object uses `"v": 3`, including `enforced` (`""`, `kill`, or `skipped`), and the field names in [usage.md](usage.md). An empty string means the action was not `kill`. Readers of `"v": 2` lines will not see the field.
- `Event` is 256 bytes. `comm` is at offset 40. `target` is at offset 56.

## Hot path and safety

Every open, exec, connect, fork, and exit on the machine enters a probe. The miss path must stay a hash lookup and a return. Do not allocate on the eBPF path. Do not log from the probe. Do not read file contents. The tool copies a path or a `sockaddr` and stops there.

Asprey runs as root and attaches global tracepoints. A bug in the probe runs in kernel context on every matching syscall. Do not signal or rewrite a syscall from a probe. `--enforce` terminates from userspace, after `Policy::alerts`, and only for `sensitive_path`.

## btrfs inode rules

`./scripts/btrfs-subvol-test.sh` mounts a throwaway btrfs image with two subvolumes and attaches the probes. It shows that a key without the subvolume ID refuses the other file, and that the full key does not. It asks for `sudo` after building.
