# Asprey task cards

Open work for one agent session. The contract is [AGENT.md](AGENT.md). This file is the board.

Take the lowest numbered card that is still open. Finish that card before opening another. One session, one card. A card that does not name a layer and a test is not ready.

When the card is done, check its box and leave the acceptance results in the session report. Do not delete the card. Parked items are not cards. Do not implement one because it looks like a bug. Promoting a parked item means writing a new card with a use case, a layer, the files it may touch, an acceptance test, and non-goals.

The source wins when a card and the code disagree. Update the card in that same change if the disagreement is a mistake in the card. Do not "correct" a locked behavior while doing the card.

## Ready

### 1. One check command

- [x] Done. `./scripts/check.sh` exited 0. The log compiled `asprey-core` only. It did not build `asprey` or `asprey-ebpf`.

**Use case.** When an agent finishes a userspace change, one command runs format, lint, and the fast tests, because those three steps are prose today and easy to skip.

**Layer.** `scripts`, docs.

**May touch.**

- `scripts/check.sh`
- [AGENT.md](AGENT.md) section "Checks"
- [docs/development.md](docs/development.md) section "Tests"
- [README.md](README.md) quick start, the `cargo test -p asprey-core` line only

**Acceptance.**

- `./scripts/check.sh` exits 0 on this tree.
- It runs, in order, `cargo fmt -p asprey-core -p asprey-common -- --check`, `cargo clippy -p asprey-core -p asprey-common -- -D warnings`, and `cargo test -p asprey-core`.
- It does not build `asprey` or `asprey-ebpf`, and it does not need root.
- `AGENT.md` names `./scripts/check.sh` as the fast check. The three commands stay written there so a reader can see what the script runs.
- `scripts/smoke.sh` is unchanged.

**Non-goals.** A CI workflow. Clippy or fmt on `asprey` or `asprey-ebpf`. A new test. Any runtime behavior change.

**Docs.** The files under "May touch". No flag, JSON field, alert code, or probe change.

**Done when.** The session report shows the script's exit code and that it did not invoke the eBPF build.

### 2. Lock the userspace pipeline

- [x] Done. `cargo test -p asprey-core pipeline_matches_daemon_order` passed. `./scripts/check.sh` exited 0 and did not build `asprey` or `asprey-ebpf`.

**Use case.** When one attributed event has been decoded, `interpret`, `enforcement_action`, and `StatusTracker` agree on alert, kill, and phase, because those three are tested apart and the composition lives only in `asprey/src/main.rs`.

**Layer.** `asprey-core`.

**May touch.**

- `asprey-core/src/lib.rs`, a `#[cfg(test)]` module only. No new production module.
- The test-list sentence in [AGENT.md](AGENT.md) and [docs/development.md](docs/development.md).

**Acceptance.** One test, `pipeline_matches_daemon_order`, builds a fixture `Event` and asserts the current behavior. Use `Policy::builtin()`, `ProcTree`, `interpret`, `enforcement_action`, `to_json_line`, and `StatusTracker::with_home` so `HOME` is not the machine's home. Fixture paths stay synthetic, such as `/home/a/.ssh/config`.

`interpret` formats a connect from the raw `sockaddr` in `target`. Put address bytes there, not the text `169.254.169.254:80`. An open or an exec puts the path in `target` as bytes. A fork uses `KIND_FORK` and an empty target.

| Fixture | `enforcement_action` | `sample` after `observe` |
| --- | --- | --- |
| Open `/home/a/.ssh/config`, caller passes `blocked: true` | `Some(Terminate)` | `Blocked` |
| Same open, `blocked: false` | `Some(Terminate)` | `Alert` |
| Connect `169.254.169.254:80` | `None` | `Alert` |
| Connect `127.0.0.1:4444` | `None` | `Watching` |
| Connect `127.0.0.1:9` | `None` | `Watching` |
| Fork | `None`, alerts empty | `Watching` |

Also assert, for the sensitive open:

- `interpret` returns a non-empty tree update list and alert `sensitive_path` before any status call. The test calls `interpret` first.
- The JSON line is `"v": 2` and has no enforcement field.
- `blocked: true` does not also leave the phase at `Alert` for that same timestamp.

`cargo test -p asprey-core pipeline_matches_daemon_order` passes. No production function changes. If a fixture does not match the table, the table is wrong and the test locks the source. Do not change `Policy` or `StatusTracker` to make the table true.

**Non-goals.** Moving `terminate_group` or the ring loop. A kill test that calls `kill`. A tty test. Enforcement of metadata or medium alerts. A new JSON field.

**Docs.** One clause in the existing test-list sentences. [docs/usage.md](docs/usage.md) stays as it is.

**Done when.** The new test is the only production-tree change besides those two sentences, and the fast check is green.

### 3. Move track-sync decisions into the core

- [x] Done. Ten `track::` tests passed. `./scripts/check.sh` exited 0 (70 tests) and did not build `asprey` or `asprey-ebpf`. `AYA_BUILD_SKIP=1 cargo check -p asprey` exited 0 and did not attach.

**Use case.** When a scan sees a tracked thread id or a `/proc` seed, the core returns the map edit, because `reconcile` and `sync_seed` in `asprey/src/main.rs` decide who stays in `TRACKED` and no test can reach them without Aya.

**Layer.** `asprey-core` for the decision. `asprey` applies it to the Aya map and writes the stderr line.

**May touch.**

- `asprey-core/src/discover.rs`, or a new private `asprey-core/src/track.rs` plus `pub use` from `lib.rs` if `discover.rs` would otherwise mix scanning with map edits.
- `asprey/src/main.rs`, `reconcile` and `sync_seed` only, plus the call in `sync_targets`.
- One sentence each in [docs/architecture.md](docs/architecture.md) and [AGENT.md](AGENT.md) if they still say this decision lives only in the daemon.

**Acceptance.** Pure functions over `TrackedProc`, `TrackedSeed`, and a proc snapshot. No `aya`, no `kill`, no clock read. Tests in the same file call them without `/proc` and without root. The daemon keeps map I/O, `mono_ns`, `log_updates`, and `flat`.

`reconcile`, for one existing map value:

| Seen in `/proc` | Plan | Daemon still does |
| --- | --- | --- |
| No `task_dir` | Remove, reason gone | `remove` the key, `observe_exit(mono_ns(), …)` |
| Directory exists, `read_info` fails | Keep | Nothing to the map |
| `starttime` on the map is `0` | Stamp the proc starttime onto that value | `insert` the stamped value. Not reuse. |
| Map starttime is non-zero and differs | Remove, reason reused | `remove` the key, `tree.discard` |
| Map starttime is non-zero and equal | Keep | Nothing to the map |

A stamp does not call `note_task` inside the planner. Reconcile today does not.

`sync_seed`, given the current map value or a missing key. `fresh` is what `sync_seed` returns today. `note_task` stays once, through `remember_tree`. A root still passes `exe_base`. Any other pid still passes an empty exe string.

| Map value | Seed starttime | Plan | `fresh` | Tree |
| --- | --- | --- | --- | --- |
| Absent | any | Insert `seed_to_tracked` | true | `note_task` |
| starttime `0` | non-zero | Stamp starttime. If `root_tgid` is `0`, set it from `seed.root_pid`. Keep `ppid`. | false | `note_task` |
| starttime `0` | `0` | No map write | false | `note_task` |
| equal, non-zero | same | No map write | false | `note_task` |
| non-zero | different, including `0` | Replace with `seed_to_tracked` | true | `discard`, then `note_task` |

The last row is the current branch. Do not special-case a seed starttime of `0` into a keep. A map error other than a missing key stays in the daemon and does not become a plan.

Stderr text is unchanged, including `tree track` only when `fresh` is true. `cargo test -p asprey-core` passes. The new tests name the rows they lock.

**Non-goals.** A trait or a repository interface. Changing fork-probe insert flags, `MAX_TRACKED`, or attribution. Moving `kill`. Rewriting `ProcTree`. Raising the scan rate. "Fixing" starttime `0` so that it refuses `kill` or refuses a seed replace.

**Docs.** Architecture and `AGENT.md` only where they place this decision. No flag or JSON change, so [docs/usage.md](docs/usage.md) stays as it is.

**Done when.** `asprey-core` does not depend on `aya`, the daemon is the only writer of the `TRACKED` map, and the fast check is green.

### 4. Boot config file

- [x] Done. `cargo test -p asprey-core --lib config::` passed, 12 tests. `./scripts/check.sh` is the gate for the rest of the crate. The service was not enabled.

**Use case.** Start Asprey at boot from one short YAML file, with no flags, so an agent that appears before anyone is looking is followed and killed on a sensitive path.

**Layer.** `asprey-core`, `asprey`, docs, `configs`, `packaging`.

**Acceptance.** `configs/config.yml` parses to catalog, alerts-only, `enforce: true`, and `/var/log/asprey/events.json`. A selector flag ignores that file. `./scripts/check.sh` exits 0.

A later change compiles `configs/example.yml` and uses it when `/etc/asprey/config.yml` is missing. An unreadable or invalid boot file still refuses to attach.

**Non-goals.** Enabling the service. A policy language, merging rules, new probes, or a kernel deny.

## Parked

These are not open work. A session does not start one of them from this list.

- A policy language, a merge of `--policy` with the built-in lists, or loading `policies/default.json` when `--policy` is absent.
- A graphical UI, a tray, a socket, a status file, or an HTTP status server.
- DNS recovery, path canonicalization, container pid translation, a non-Linux target.
- Cgroup-scoped probes, CO-RE offsets, probes for read, write, mmap, unlink, bind, or accept.
- Enforcement of `metadata_endpoint`, `unexpected_exec` alone, or `unusual_connect`.
- A kernel deny or a signal from a probe.
- Renaming the `asprey` crates or binary.
- Splitting `main.rs`, `proctree.rs`, or `status.rs` for length alone.
- CI, a `LICENSE` file, or enabling `ctrlc`'s `termination` feature.
