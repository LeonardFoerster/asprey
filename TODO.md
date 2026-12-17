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
| Open `/home/a/.ssh/config`, caller passes `blocked: true` | `None` | `Blocked` |
| Same open, `blocked: false` | `None` | `Alert` |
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

### 5. `policy:` adds to the built-in lists

- [x] Done. The six new `policy_` tests in `config.rs` passed. `./scripts/check.sh` exited 0 (220 tests) and did not build `asprey` or `asprey-ebpf`. `cargo test -p asprey` passed 4, with 7 root tests ignored.

**Use case.** When an operator adds one name in `policy:`, every built-in name stays protected, because today the section replaces the lists and a list that is left out becomes empty.

**Layer.** `asprey-core`, docs, `configs`.

**May touch.**

- `asprey-core/src/config.rs`, `asprey-core/src/policy.rs`
- `configs/config.yml`, `configs/example.yml`
- [docs/usage.md](docs/usage.md), [docs/events-and-detection.md](docs/events-and-detection.md), [AGENT.md](AGENT.md) section "Policy"

**Acceptance.** Tests in `config.rs`:

- A boot `policy:` with one extra `sensitive_components` name yields every built-in list plus that name, without duplicates.
- A list that is left out keeps its built-in entries.
- `replace: true` in the section gives today's behavior: only what the file lists.
- `remove:`, keyed by list name, drops exactly the named entries. Naming an entry that is not built in is an error.
- `./scripts/check.sh` exits 0.

**Non-goals.** Changing `--policy`, which still replaces. Merging `rules` or `files`. Per-project exceptions.

**Docs.** Say that an installed file which lists every built-in entry behaves as before, and one that had dropped entries gets them back.

**Done when.** No boot file without `replace` or `remove` can protect less than `Policy::builtin()` through `policy:`.

### 6. Every file class can say `deny` or `log`

- [x] Done. `cargo test -p asprey-core` passed 225, including the new `pins.rs` and `rules.rs` tests. `./scripts/check.sh` exited 0. `cargo test -p asprey` passed 4, with 7 root tests ignored. The daemon warning and the `install.sh` message were not run against a live service. A denied path class keeps `log` on the event line, because a suffix also matches paths that no pin covers.

**Use case.** When the file says `log` or `deny` for a class, that is what happens, because today `sensitive_suffixes` and `sensitive_component_paths` cannot say `deny` and the inode pin blocks them whatever they say.

**Layer.** `asprey-core`, `asprey`, docs, `configs`.

**May touch.**

- `asprey-core/src/config.rs`, `rules.rs`, `pins.rs`
- `asprey/src/main.rs`, the pin plan and the enforcing switch only
- `scripts/install.sh`, the message only
- `configs/config.yml`, `configs/example.yml`
- [docs/usage.md](docs/usage.md), [docs/events-and-detection.md](docs/events-and-detection.md), [AGENT.md](AGENT.md)

**Acceptance.**

- `actions.sensitive_suffixes: deny` and `actions.sensitive_component_paths: deny` parse.
- Tests in `pins.rs`: a path class is pinned when it is `deny` and not pinned when it is `log`, whatever the other classes say. `/etc/asprey` and `/var/log/asprey` are always pinned.
- Both shipped files set the two classes to `deny`, so a fresh install blocks what it blocks today.
- An installed file that still says `log` for either class logs a warning at startup that names the class and says it is no longer blocked. `install.sh` prints the same.
- `./scripts/check.sh` and `cargo test -p asprey` pass.

**Non-goals.** `deny` for `unexpected_exec`, `metadata_endpoint`, or `unusual_connect`. New probes. Matching a full path in the kernel: a denied path class is still enforced by inode pins.

**Docs.** State that a pinned path covers what exists and the direct entries of a pinned directory, not a path created later elsewhere.

**Done when.** No class is blocked while the file says `log`.

### 7. `asprey check-config`

- [x] Done. The five `check::` tests passed. `./scripts/check.sh` exited 0 (230 tests). `asprey check-config configs/config.yml` printed no warning and exited 0. A file with only a `.ssh` rule exited 1, and an invalid or missing file exited 2.

**Use case.** Before restarting the service, an operator sees what a file will block and whether that is less than the default.

**Layer.** `asprey-core` for the report, `asprey` for the subcommand, docs.

**May touch.**

- A new `asprey-core/src/check.rs`, plus `pub use` from `lib.rs`
- `asprey/src/main.rs`, the CLI
- [docs/usage.md](docs/usage.md), [README.md](README.md)

**Acceptance.**

- `asprey check-config [FILE]` defaults to `/etc/asprey/config.yml`. It loads no eBPF object and needs no root for a readable file.
- It lists denied names, whether the `.env` prefix is denied, the path classes planned for pins, and what is only logged.
- It warns for each built-in name or path class that the file does not deny, and when the run would deny nothing.
- Exit status is 0 with no warning, 1 with a warning, 2 for a file that does not parse.
- Tests in `check.rs`: the shipped file gives no warning, a file without `.ssh` names it, an invalid file is an error.
- The report uses the same functions as the daemon for deny names, so the two cannot disagree.

**Non-goals.** Reading the BPF maps of a running daemon. Editing the file. JSON output.

**Docs.** The command and its exit status in usage.

**Done when.** The session report shows the output for `configs/config.yml`.

### 8. Per-project exceptions for env files

- [x] Done. The three `exceptions::` tests passed. `./scripts/check.sh` exited 0 (234 tests). The root test `an_exception_opens_env_files_in_one_project_only` and the six other root tests passed (7 passed, 0 failed). The first two versions of the walk failed the verifier limit of 1,000,000 instructions. The dentry walks are now `bpf_loop` callbacks (`name_step`, `above_step`).

**Use case.** An agent working in one named project may create and read that project's `.env` files, so the operator does not have to remove the rule for every directory.

**Layer.** `asprey-common`, `asprey-ebpf`, `asprey-core`, `asprey`, docs.

**Decide first.**

- Which names an exception can allow. Proposed: the `.env` prefix and `.envrc` only, never a credential directory or a key file.
- Whether it applies to every tracked agent or to one selector. Proposed: every agent.
- How the kernel identifies the project. Proposed: the inode of each listed directory in a new map, checked against the ancestors of the entry. A path string or the agent's working directory is not enough.

**May touch.** The config parser, a new map and the name walk in the probe, the loader, and the guides.

**Acceptance.**

- The boot file takes a list of absolute directories with the names allowed under each. A relative path, `/`, a home directory, or a name outside the allowed set is an error.
- Root test: under a listed directory, `.env` can be created, read, and deleted. The same name outside it, a `.ssh` inside it, and a symlink or rename that leads out of it are still refused.
- A tracked task cannot rename or link a protected file from elsewhere into a listed directory.
- With no list, behavior is unchanged.

**Non-goals.** Exceptions set from inside the project. Wildcards. Exceptions for `connect` or exec.

**Docs.** Say that an exception gives every tracked agent those names in that directory.

**Done when.** The root tests pass in a session that ran them, and the report shows their output.

## Parked

These are not open work. A session does not start one of them from this list.

- A policy language, a merge of `--policy` with the built-in lists, or loading `policies/default.json` when `--policy` is absent. Card 5 covers only the boot file's `policy:` section.
- A graphical UI, a tray, a socket, a status file, or an HTTP status server.
- DNS recovery, path canonicalization, container pid translation, a non-Linux target.
- Cgroup-scoped probes, CO-RE offsets, probes for read, write, mmap, unlink, bind, or accept.
- Enforcement of `metadata_endpoint`, `unexpected_exec` alone, or `unusual_connect`.
- A kernel deny or a signal from a probe.
- Renaming the `asprey` crates or binary.
- Splitting `main.rs`, `proctree.rs`, or `status.rs` for length alone.
- CI, or enabling `ctrlc`'s `termination` feature.
