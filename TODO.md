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

## Security gap cards

Cards 9 to 18 come from a review of the documented limits. Each names a gap a user may not expect. Take them in order unless the human reorders them. Cards 11, 12, 13 and 14 each need a line moved out of **Parked** first. The card says which. A card marked "Decide first" stops for the human before any edit.

### 9. Gap while the daemon is not running

- [x] Done. `systemd-analyze verify` passed and `./scripts/check.sh` exited 0. `sudo scripts/acceptance.sh gap` on a BPF LSM kernel: restart gap 4221 ms logged (3300 ms wall), `kill -9` gap 3490 ms logged (3472 ms wall). Startup time dominates, so shortening it is a new card.

**Use case.** After `systemctl stop`, during a restart, after a crash, and before the unit starts at boot, nothing is denied. An agent started in that window has full access to credentials, and a descriptor it opens stays open after Asprey attaches.

**Layer.** `packaging`, `scripts`, `asprey` (startup order), docs.

**Decide first.**

- Accept the gap and only shrink it, or hold the LSM links across restarts. Pinning a program under bpffs with an empty `TRACKED` map would allow every call (see [architecture.md](docs/architecture.md#lifetime)), so a pin is not an option without a fail-closed design. Proposed: shrink it.
- Whether the unit starts before the display manager and before user sessions. Decided: `Before=display-manager.service systemd-user-sessions.service`, `Type=notify` so "started" means attached, and `Restart=on-failure` with `RestartSec=100ms` and `StartLimitIntervalSec=0`.
- Whether a restart should hand the maps to the new process. Proposed: no. Keep the `install.sh` bridge and extend it.

**May touch.** `packaging/asprey.service`, `scripts/install.sh`, `scripts/systemd_service.sh`, `asprey/src/main.rs`, `asprey/src/notify.rs` (`READY=1` and the `last-seen` stamp), `asprey-core/src/lastseen.rs`, the guides. The stamp is `/var/log/asprey/last-seen`.

**Acceptance.**

- The unit orders itself before user sessions start, and `systemd-analyze verify packaging/asprey.service` passes.
- A crash (`kill -9`) restarts the service within the configured delay, and the journal says how long nothing was attached.
- `scripts/install.sh` still attaches the new build before it restarts the service. `scripts/acceptance.sh` covers a plain `systemctl restart` and prints the gap it measured.
- The README limit says what the gap is, and how long it was in the test.

**Non-goals.** Pinning programs under bpffs. A watchdog that kills agents when the daemon dies. A kernel-resident default deny.

**Docs.** `usage.md` "Restarts are a gap", the README limits, `architecture.md` "Lifetime".

**Done when.** The acceptance script ran as root on a BPF LSM kernel, and the report shows the measured gap.

### 10. Already-open descriptors and inherited descriptors

- [x] Done. `lsm_perm` (`file_permission`) loaded and the root tests passed: inherited descriptor (also across `exec`), `SCM_RIGHTS` descriptor, and the counter. `./scripts/check.sh` exited 0. Bench, one-byte `pread` loop: untracked 953 ns, tracked 2729 ns, so about 1.8 µs added per tracked read, from the name walk. The btrfs root test needs `scripts/btrfs-subvol-test.sh` and fails under a bare `--ignored`; that is not this card.

**Use case.** A tracked agent can read a secret through a descriptor that was opened before Asprey attached, inherited across `exec`, or passed over a unix socket by an untracked process. No open event is recorded, so nothing denies it.

**Layer.** `asprey-ebpf`, `asprey-core`, `asprey`, docs.

**Decide first.**

- Which hook decides it. Proposed: LSM `file_permission` for a tracked task, using the same inode pins and `DENY_COMP` walk as `file_open`. This moves the "probes for read, write, mmap" item out of **Parked** for this one hook only.
- Whether to also close the descriptor. Proposed: no. Deny the read and log it.
- The cost per `read`. Proposed: an untracked task costs one map lookup, as the other hooks do.

**May touch.** The new hook in `asprey-ebpf/src/main.rs`, the hook list in `asprey/src/load.rs`, `asprey-core/src/pins.rs` only if the key changes, the guides, and the **Parked** line for this hook.

**Acceptance.**

- Root test: a tracked process inherits an open `.env` descriptor from an untracked parent. `read` returns an error. The same read from an untracked process works.
- Root test: a descriptor passed with `SCM_RIGHTS` is refused the same way.
- A descriptor for a file that is not protected reads normally, and a benchmark shows the added time on a tracked `read` loop.
- The verifier loads the program on the pinned kernel.
- A refusal is counted and logged without a path.

**Non-goals.** `write`, `mmap` or `sendfile` coverage. Revoking a descriptor. Any change to the untracked path.

**Docs.** README limits, `events-and-detection.md`, `architecture.md`.

**Done when.** The root tests pass in a session that ran them.

### 11. Network destinations are detected, never denied

- [ ] Open.

**Use case.** An agent can connect to the cloud metadata address or any other host. The shipped file only logs `metadata_endpoint`, `unusual_connect` and `unexpected_exec`. An operator wants to refuse the metadata address.

**Layer.** `asprey-common`, `asprey-ebpf`, `asprey-core`, `asprey`, docs.

**Decide first.** This moves "Enforcement of `metadata_endpoint`, `unexpected_exec` alone, or `unusual_connect`" out of **Parked** for `metadata_endpoint` only.

- The match key. Proposed: exact IPv4 and IPv6 address from the policy list, compared in `lsm_sk_connect`. Ports and `unexpected_exec` stay `log`.
- The error. Proposed: `EACCES`, not `ENOENT`, since the call is a connect.
- Whether `sendto` and `sendmsg` on an unconnected UDP socket are covered. Proposed: no, and the docs say so.

**May touch.** The connect hook, a new address map, `policy.rs`, `config.rs`, `check.rs`, the loader, the guides.

**Acceptance.**

- A boot file with `metadata_endpoint: deny` is accepted, and one with `unusual_connect: deny` is an error that says why.
- Root test: a tracked `connect` to `169.254.169.254` fails with `EACCES` and is logged. A connect to another address works. An untracked process is unchanged.
- `asprey check-config` reports a file that logs the metadata address as weaker than a file that denies it.

**Non-goals.** DNS-name rules. A general firewall. Port denial. IPv4-mapped IPv6 evasion beyond the one canonical form tested.

**Docs.** The README limit "no network address is denied" is rewritten to name the one denied class.

**Done when.** The root test passes in a session that ran it.

### 12. Paths are matched as the syscall wrote them

- [ ] Open.

**Use case.** `kill` and `log` rules and the alert text use the syscall string. `SSH` or `.Env`, a `..` path, and a path relative to a directory descriptor are not matched. A `deny` rule is stricter because the hook walks kernel names, but the logged alert and a `kill` rule still miss these.

**Layer.** `asprey-core`, `asprey` (a `/proc/<pid>/cwd` and `fd` lookup), docs.

**Decide first.** Canonicalization is **Parked**.

- Where it happens. Proposed: userspace only, after the event is read, so the probe stays unchanged. The process may already have exited, and then the raw string stays.
- Case folding. Proposed: no, because Linux filesystems are case-sensitive. Document it.
- Whether the normalized path replaces `target` or becomes a new field. Proposed: a new `resolved` field, so `v: 3` consumers keep working. That is a JSON change and asks the human.

**May touch.** `asprey-core/src/rules.rs` and `report.rs`, a new `canon.rs`, the JSON writer, the guides.

**Acceptance.**

- Unit tests: `/home/a/x/../.ssh/id_rsa` matches `.ssh`. A relative path is joined with the task's cwd at event time.
- A symlink is resolved only when the link can be read, and a failed read leaves the raw string and logs nothing new.
- Detection of the raw string is unchanged for every existing test (234 pass).
- A relative open through `dirfd` is resolved from `/proc/<pid>/fd/<n>` when the process is alive, and skipped otherwise.

**Non-goals.** Resolving paths in the kernel. Fixing a `kill` race. Case-insensitive matching.

**Docs.** The README paragraph about canonicalization, `events-and-detection.md`, `usage.md` JSON section.

**Done when.** `./scripts/check.sh` exits 0 and the report lists the new tests.

### 13. Truncated paths

- [ ] Open.

**Use case.** A file path is cut at 199 bytes and a unix socket path at 62. A long path that ends in `.ssh/id_rsa` can show a prefix that matches nothing. An abstract socket becomes an empty `unix:`.

**Layer.** `asprey-common`, `asprey-ebpf`, `asprey-core`, docs.

**Decide first.**

- Whether to raise the limit. The `Event` is 256 bytes in `asprey-common`. A larger record means a larger ring. Proposed: keep 200, and add a `truncated` flag in `flags` or a new field so a consumer can tell.
- What a truncated event does under `deny`. The hook walks kernel names, so it is not affected. Proposed: no change.
- Whether a truncated sensitive prefix is an alert. Proposed: a new `path_truncated` code, medium, log only.

**May touch.** The copy in `asprey-ebpf`, `asprey-common` (a flag bit), `decode.rs`, `policy.rs`, the guides.

**Acceptance.**

- Unit test: a 300-byte path decodes with `truncated` set. A 150-byte path does not.
- The JSON line carries the flag, and `v` stays 3 only if the field is additive. Otherwise the card stops and asks.
- Root test: a deny rule still refuses a 300-byte path to a protected file.
- An abstract socket is logged with its name hex-encoded or flagged, not as an empty path.

**Non-goals.** A larger event. Reading the full path in userspace.

**Docs.** `events-and-detection.md` copy-size table, README limits, `usage.md` JSON fields.

**Done when.** `./scripts/check.sh` exits 0, and the root test passes in a session that ran it.

### 14. `kill` happens after the syscall

- [ ] Open.

**Use case.** An operator who sets `kill` expects the access to stop. The signal goes out when userspace reads the ring record, so the open, exec or connect has usually finished. Reading a short file is complete by then.

**Layer.** `asprey-core`, `asprey` (startup validation), docs. No probe change.

**Decide first.**

- Whether `kill` stays legal for files. Proposed: keep it, and make the daemon say so. The shipped file does not use it.
- The warning. Proposed: `check-config` and startup print `kill on <class> does not stop the access; use deny` for any file class set to `kill`.
- Whether the unit test pins the order of events. Proposed: yes.

**May touch.** `check.rs`, `config.rs`, the startup log in `main.rs`, the guides.

**Acceptance.**

- `asprey check-config` on a file with `sensitive_components: kill` prints the warning and exits 0. On the shipped file it prints nothing.
- Unit test for each file class set to `kill`.
- A root test that opens a 1 KiB file under a `kill` rule shows that the read returned data. It is kept as proof of the limit.
- The JSON `enforced` value stays `kill` or `skipped`.

**Non-goals.** Stopping the syscall from a tracepoint. A new field for denials. Changing the pid-reuse logic.

**Docs.** The `kill` paragraph in the README, `usage.md` "Known limitations".

**Done when.** `./scripts/check.sh` exits 0 and the report quotes the root test result.

### 15. A full `TRACKED` map

- [ ] Open.

**Use case.** The map holds 16,384 thread ids. A child whose insert fails is untracked, so it is allowed. `lsm_task_alloc` now reserves a slot and fails the `fork`, but the README still says a failed insert leaves the child untracked, and a race between CPUs is only covered by `degraded`.

**Layer.** `asprey-ebpf`, `asprey`, tests, docs.

**Decide first.**

- Whether the docs or the code is wrong. Read `lsm_task_alloc` and `mark_degraded` first, then write down what holds when the map is full on a run with LSM hooks and on a run without them.
- The size. Proposed: leave `MAX_TRACKED` at 16,384, and add a counter that warns at 90 percent.

**May touch.** The fork path and `task_alloc` in `asprey-ebpf`, a test-only map size, `main.rs`, the guides.

**Acceptance.**

- Root test with a small test-only map: fork until refused, then show that no tracked child exists without a key, and that a protected open by the last child is still denied.
- A run without LSM hooks logs that a full map weakens enforcement, and keeps running.
- A warning at 90 percent full, once per crossing.
- `architecture.md` and the README limit state what the code does.

**Non-goals.** A dynamic map size. Dropping tracking for old processes.

**Docs.** README limits, `architecture.md` "Current limitations".

**Done when.** The root test passes in a session that ran it.

### 16. Pin coverage: other homes, hard links, and the 1,024 cap

- [ ] Open.

**Use case.** Pins cover `HOME` and each directory directly under `/home`. A home elsewhere (`/var/home`, `/srv/...`, a nested path) is not pinned. A hard link to a pinned inode from a directory the scan never visits is allowed. When more than 1,024 candidates exist, the rest are dropped.

**Layer.** `asprey-core/src/pins.rs`, `discover.rs`, `asprey`, docs.

**Decide first.**

- Where homes come from. Proposed: `/etc/passwd` entries with a login shell and uid of 1000 or more, plus `HOME`, plus a boot-file list `homes:`. Network users from NSS are not read.
- Whether the cap is raised. Proposed: 4,096, with `LimitNOFILE` raised to match.
- Hard links. The `inode_link` hook already refuses a tracked task. Proposed: also log when a pinned inode has more links than the pin saw at startup.

**May touch.** `pins.rs`, `discover.rs`, `config.rs` (a `homes:` list), the `LimitNOFILE` in the unit and installer, the guides.

**Acceptance.**

- Unit tests: a passwd file with `/var/home/ann` yields that home. A home with `/` or a system path is refused.
- A listed home that does not exist is a warning, not a refusal.
- Root test: a home outside `/home` is protected after the change.
- The `inodes` line shows `inserted`, `dropped` and the cap, and a drop at the cap logs at error once.
- `check-config` lists the homes it would pin.

**Non-goals.** Pinning every file on disk. Reading LDAP or other NSS sources. Following mounts the scan has not entered.

**Docs.** `usage.md` pin paragraph, `events-and-detection.md` "Inode cache", README limits.

**Done when.** The root test passes in a session that ran it, and `check.sh` exits 0.

### 17. Renamed and overflow pins are lost

- [ ] Open.

**Use case.** The daemon holds a descriptor on each pinned inode, so a rename while it runs stays denied. A file renamed before a restart is not pinned again, a renamed file that does not fit in the cap is dropped, and a file moved out of a pinned directory stays denied until restart. The held descriptors can make an unmount report busy.

**Layer.** `asprey-core/src/pins.rs`, `asprey/src/load.rs`, docs.

**Decide first.**

- How a pin is found again after a restart. Proposed: a state file under `/var/log/asprey` (root-owned, mode 0600) holding `(dev, subvolume, ino)` keys from the last run. It is only a hint. Each key is checked with `open_by_handle_at` or a file-handle record before it is trusted.
- Whether to release a descriptor on unmount. Proposed: a `--release-on-umount` is not added. The docs give the `systemctl stop` step.

**May touch.** `pins.rs`, `load.rs`, a new state file reader in `asprey-core`, the guides.

**Acceptance.**

- Unit tests for the state file: a key that no longer matches is dropped, a file with the wrong owner or mode is ignored.
- Root test: pin a file, stop the daemon, rename the file, start the daemon, open it as a tracked task. It is refused.
- The `inodes` line shows `restored=<n>`.
- A file pinned from the state file counts against the cap.

**Non-goals.** Pinning under bpffs. Fixing renames by an untracked process. Watching with fanotify.

**Docs.** `usage.md` pin paragraph (remove "not pinned again"), `events-and-detection.md`, README limits.

**Done when.** The root test passes in a session that ran it.

### 18. btrfs subvolume ids and BTF offsets

- [ ] Open.

**Use case.** A pin is keyed by `(s_dev, subvolume, i_ino)`. When the subvolume id or the BTF offsets are missing, the pins are kept without them, and a tracked process can get `ENOENT` on an unrelated file with the same inode number. The split-BTF path for btrfs built as a module was written against a synthetic blob and never run on a `CONFIG_BTRFS_FS=m` kernel.

**Layer.** `asprey-core/src/layout.rs`, `asprey/src/load.rs`, scripts, docs.

**Decide first.**

- What the daemon does when the offsets cannot be read on a btrfs host. Proposed: refuse to pin btrfs paths and say so, instead of pinning without the subvolume. Today it warns and over-blocks.
- Where the module test runs. Proposed: a VM image with `CONFIG_BTRFS_FS=m`, started by a script, not CI.

**May touch.** `layout.rs`, `load.rs`, `scripts/btrfs-subvol-test.sh`, the guides.

**Acceptance.**

- Unit tests for split BTF with a real `/sys/kernel/btf/btrfs` file captured from a module kernel and checked in as a test fixture.
- Root test on a btrfs mount with two subvolumes that reuse an inode number: a pinned file in one is refused, the other is allowed. Run once with btrfs built in and once as a module.
- On a missing offset the daemon logs `btrfs pins skipped` and starts. The old over-blocking mode is behind an explicit setting or removed.
- `scripts/btrfs-subvol-test.sh` exits 0 on both kernels and prints which one it ran on.

**Non-goals.** Other filesystems. CO-RE offsets (**Parked**). Making btrfs required.

**Docs.** `usage.md` pin paragraph, `events-and-detection.md` "Inode cache", README limits.

**Done when.** The script output from both kernels is in the report.

## Parked

These are not open work. A session does not start one of them from this list.

- A policy language, a merge of `--policy` with the built-in lists, or loading `policies/default.json` when `--policy` is absent. Card 5 covers only the boot file's `policy:` section.
- A graphical UI, a tray, a socket, a status file, or an HTTP status server.
- DNS recovery, path canonicalization, container pid translation, a non-Linux target.
- Cgroup-scoped probes, CO-RE offsets, probes for write, mmap, unlink, bind, or accept. The `file_permission` read hook is card 10 only.
- Enforcement of `metadata_endpoint`, `unexpected_exec` alone, or `unusual_connect`.
- A kernel deny or a signal from a probe.
- Renaming the `asprey` crates or binary.
- Splitting `main.rs`, `proctree.rs`, or `status.rs` for length alone.
- CI, or enabling `ctrlc`'s `termination` feature.
