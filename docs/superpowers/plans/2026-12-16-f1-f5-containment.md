# F1–F5 Containment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A tracked agent that loses a child, opens a credential name, or walks past the dentry budget is denied in the kernel, and the shipped boot file no longer treats `kill` as file containment.

**Architecture:** Decisions that can be tested without `CAP_BPF` live in `asprey-core` (and the two shared constants in `asprey-common`). The probes in `asprey-ebpf` call those constants and otherwise stay a lookup plus an exact name or inode compare. The daemon applies the plans: it fills maps, refreshes inode pins on the existing rescan interval, logs counts with no paths, and exits non-zero when `map_full` moves. Untracked processes stay allowed. That is the product boundary in finding F1.

**Tech Stack:** Rust nightly (workspace edition 2024), `asprey-common` (`no_std`, `repr(C)`), `asprey-core` (no `aya`), `asprey-ebpf` (`aya-ebpf`), daemon (`aya`). Fast check is `./scripts/check.sh`. That script does not load eBPF.

This plan is one sequence because F2 and F3 replace the same shipped `kill` classes, F5 is the inode cache those classes move onto, and F1 changes `TrackedProc` before any further pin work. F4 shares the LSM walk with F2. Stopping after Task 4 leaves F1 and F4 in place without the new action map. Stopping after Task 7 leaves the shipped file on the new promise without the inode refresh.

## Global Constraints

- Product, binary, and crate names stay `asprey`, `asprey-common`, `asprey-core`, `asprey-ebpf`. Version stays `0.2.0`.
- Do not add a policy language, a graphical UI, DNS recovery, path canonicalization, container pid translation, or a non-Linux target.
- Do not signal from a probe. Do not match `kill` or `log` in a probe. `PATH_RULES` stays exact names. The `.env` prefix is one extra compare, not a second policy language.
- Do not raise `RING_BUF_BYTES` (256 KiB) or `MAX_TRACKED` (16,384). Do not raise `WALK_MAX` (40) or `MAX_DENY_INODES` (1,024).
- Do not remove the thread-leader fallback in `tracked_for_current`. F1 is a new thread group whose insert failed. The fallback covers a thread that missed its own key.
- Untracked callers stay allowed. Do not deny every uid.
- Agent-facing errno for a path deny, a walk-cap deny, and a degraded-root deny is the existing `enoent()` (`-ENOENT`). Do not return a new errno. Do not change `eperm()` on `lsm_ptrace` or `eacces()` on the block-device arm. Those are F8, F12, and F13.
- `alerts_only` stays. It does not turn deny off.
- The unix deny walk stays `bpf_loop`. Do not replace it with a `while` over the 108 path bytes. Do not add a byte loop inside `unix_step`.
- A failed required LSM load still returns before the daemon stays attached. Do not fall back from `deny` to `kill`.
- Miss path stays a lookup and a return. Copy user memory only after the lookup hits. A degraded hit returns `enoent()` before any path copy.
- Fixtures use paths such as `/home/a/.ssh/config`. Do not paste a real home directory, a live hostname, or a token.
- `./scripts/check.sh` must stay root-free and must not build `asprey-ebpf`. A green core test does not mean the daemon attached.
- This plan authorizes two layout changes that `AGENT.md` otherwise lists as ask-first: `TrackedProc` grows from 16 to 24 bytes, and `Counters` grows from 24 to 32 bytes. No other shared-record field moves. JSON `"v"` becomes `3` because Task 9 adds `enforced`. That bump is the F3 requirement for a `kill` action that remains legal on a custom rule or file.
- Do not edit `pentest.md` or `docs/rework_config.md`. Do not rewrite done cards in `TODO.md`.
- Commits use the repo style: `feat:`, `fix:`, `test:`, `docs:`.

## File structure

| File | Responsibility in this plan |
| --- | --- |
| `asprey-common/src/lib.rs` | `WALK_EXHAUSTED_DENIES`, `TrackedProc.degraded`, `Counters.walk_cap`, `membership_denies` |
| `asprey-ebpf/src/main.rs` | Fail closed at the walk cap, degraded root, `.env` prefix compare, `PREFIX_ON` |
| `asprey-core/src/track.rs` | Preserve `degraded` across stamp; fresh seed writes `0` |
| `asprey-core/src/enforce.rs` | Starttime `0` and a missing key skip the signal |
| `asprey-core/src/rules.rs` | `env_prefix_deny_enabled`; basename deny already feeds `deny_names` |
| `asprey-core/src/config.rs` | `sensitive_component_prefixes: deny` parses; shipped actions change |
| `asprey-core/src/pins.rs` | New module. Which paths to pin, which are required, which fit in 1,024 |
| `asprey-core/src/observe.rs` | JSON `"v": 3` and `enforced` |
| `asprey-core/src/lib.rs` | `pub use` the new functions; update `pipeline_matches_daemon_order` |
| `asprey/src/load.rs` | `PREFIX_ON`, inode fill report, `walk_cap` in `sum_counters` |
| `asprey/src/main.rs` | Exit on `map_full`, refresh pins, pass `enforced`, split the map-read error |
| `configs/example.yml`, `configs/config.yml` | Shipped promise |
| `README.md`, `AGENT.md`, `docs/usage.md`, `docs/events-and-detection.md`, `docs/architecture.md`, `docs/development.md` | Sentences that name the old actions, the old sizes, or `"v": 2` |

`policies/default.json` does not change. The detection lists stay `Policy::builtin()`. Only the action map and the kernel representation change.

## Out of scope

- F6 through F15, including inherited descriptors, ring drops as a kill miss, journal privacy beyond "do not log paths", ptrace and block-device errno, pinning the BPF links, and selector-run prevention state.
- Widening the catalog to `node`, `python`, or `agent`.
- Clearing `degraded` without a process restart.
- Inserting an inode from inside the probe when a name matches.
- Walking the whole disk.
- A general prefix map. Only the prefix `.env` is armed, and any other deny prefix refuses to attach.

---

### Task 1: Lock the walk-cap direction

**Files:**
- Modify: `asprey-common/src/lib.rs` (next to `MAX_TRACKED`)
- Test: `asprey-core/src/lib.rs` (`#[cfg(test)]` module)
- Modify: `docs/development.md` (the test-list sentence) and `AGENT.md` (the same sentence)

**Interfaces:**
- Consumes: nothing
- Produces: `asprey_common::WALK_EXHAUSTED_DENIES: bool` equals `true`. Task 2 returns deny from the probe when this constant is true.

- [ ] **Step 1: Write the failing test**

In `asprey-core/src/lib.rs`, inside the existing `#[cfg(test)] mod tests`, add:

```rust
#[test]
fn walk_cap_denies() {
    assert!(asprey_common::WALK_EXHAUSTED_DENIES);
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test -p asprey-core walk_cap_denies -- --nocapture`

Expected: FAIL to compile, `WALK_EXHAUSTED_DENIES` is not found.

- [ ] **Step 3: Add the constant**

In `asprey-common/src/lib.rs`, after `MAX_TRACKED`:

```rust
/// `path_denied` returns deny when the dentry walk hits `WALK_MAX`.
/// The probe copies this direction. Do not flip it to allow.
pub const WALK_EXHAUSTED_DENIES: bool = true;
```

Add one clause to the test-list sentence in `AGENT.md` and `docs/development.md`: the walk-cap constant denies.

- [ ] **Step 4: Run the test to verify it passes**

Run: `cargo test -p asprey-core walk_cap_denies -- --nocapture`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add asprey-common/src/lib.rs asprey-core/src/lib.rs AGENT.md docs/development.md
git commit -m "test: lock the dentry walk cap as deny"
```

---

### Task 2: Deny when the dentry walk hits the cap

**Files:**
- Modify: `asprey-common/src/lib.rs` (`Counters`)
- Modify: `asprey-ebpf/src/main.rs` (`path_denied`, `bump`, callers of `path_denied` / `file_denied`)
- Modify: `asprey/src/load.rs` (`sum_counters`)
- Modify: `asprey/src/main.rs` (`print_stats`)
- Modify: `docs/events-and-detection.md`, `docs/usage.md`, `AGENT.md` (the `Counters` size sentence and the walk sentence)

**Interfaces:**
- Consumes: `WALK_EXHAUSTED_DENIES`
- Produces: `Counters` is 32 bytes: `emitted`, `dropped`, `map_full`, `walk_cap` (`u64` each). `path_denied` returns `0` allow, `1` name deny, `2` walk cap. Callers return `enoent()` for `1` and `2`, and `bump(Stat::WalkCap)` only for `2`. `sum_counters` adds `walk_cap`. The periodic line gains `walk_cap={}`.

- [ ] **Step 1: Extend `Counters` and the size assert**

Replace the struct and the assert. Every `Counters { emitted, dropped, map_full }` literal must gain `walk_cap: 0`. Today that literal is in `sum_counters`.

```rust
pub struct Counters {
    pub emitted: u64,
    pub dropped: u64,
    pub map_full: u64,
    pub walk_cap: u64,
}
```

```rust
const _: () = assert!(core::mem::size_of::<Counters>() == 32);
```

`sum_counters` adds `total.walk_cap = total.walk_cap.wrapping_add(cpu.walk_cap);`.

In `print_stats`, append ` walk_cap={}` and `counters.walk_cap` to the existing info line. Do not log a path.

- [ ] **Step 2: Change the probe return at the cap**

In `asprey-ebpf/src/main.rs`:

```rust
const WALK_ALLOW: u8 = 0;
const WALK_DENY: u8 = 1;
const WALK_CAP: u8 = 2;
```

Add `WalkCap` to `Stat` and the `bump` match:

```rust
Stat::WalkCap => counters.walk_cap = counters.walk_cap.wrapping_add(1),
```

Change the comment on `WALK_MAX` from "allow the call if a path is deeper than this" to: "Stop at the root, or deny the call if the walk cannot finish. `WALK_EXHAUSTED_DENIES` is the direction. Deep tracked paths that are not secrets fail closed."

`file_denied` and `path_denied` return `u8`. At `steps == WALK_MAX`, return `WALK_CAP` when `asprey_common::WALK_EXHAUSTED_DENIES` is true. Do not return allow. A failed `read_ptr`, a null dentry, and `dentry == d_parent` still return `WALK_ALLOW`. Do not raise `WALK_MAX`.

`name_denied` still returns `bool`. A true result becomes `WALK_DENY`.

Add this helper next to `enoent` and use it from `lsm_open`, `lsm_getattr`, and `lsm_exec` where they currently branch on `file_denied` / `path_denied`:

```rust
fn finish_walk(code: u8) -> i32 {
    if code == WALK_CAP {
        bump(Stat::WalkCap);
    }
    if code == WALK_ALLOW { 0 } else { enoent() }
}
```

`bump` stays out of `path_denied`. That function is already `inline(never)` because the loop must not share the unix path buffer. A helper call inside the loop is a verifier risk. The cap return is the last statement, and the caller bumps.

Inode deny and the block-device arm stay as they are and still return before the walk. Block devices stay `eacces()`.

- [ ] **Step 3: Document the false positive**

In `docs/events-and-detection.md`, next to the walk description, state: a tracked open whose dentry chain reaches 40 steps, counting a mount crossing as a step, returns `ENOENT` even when no deny name was seen. An untracked open is unchanged. `walk_cap` counts those denials. The operator line that prints the counter is the stats line, and it has no path.

In `AGENT.md`, change the `Counters` row from 24 bytes (`emitted`, `dropped`, `map_full`) to 32 bytes with `walk_cap`.

In `docs/usage.md`, add `walk_cap` to the counter-line field list.

- [ ] **Step 4: Build the object**

Run: `cargo build --release -p asprey`

Expected: the eBPF object links. If `lsm_open` fails the verifier, do not raise `WALK_MAX` and do not move `bump` into `path_denied`. Report the verifier log and stop this task. `./scripts/check.sh` does not prove this build.

If `bpf-linker` is missing, say so. Do not claim the hooks attach.

- [ ] **Step 5: Commit**

```bash
git add asprey-common/src/lib.rs asprey-ebpf/src/main.rs asprey/src/load.rs asprey/src/main.rs AGENT.md docs/events-and-detection.md docs/usage.md
git commit -m "feat: deny a dentry walk that exhausts its budget"
```

---

### Task 3: Degraded bit when a child cannot be tracked

**Files:**
- Modify: `asprey-common/src/lib.rs` (`TrackedProc`, new `membership_denies`)
- Modify: `asprey-core/src/track.rs` (`TrackEdit`, `From` impls, test helpers)
- Modify: `asprey-ebpf/src/main.rs` (`tp_fork`, `prior_or_untracked`)
- Test: `asprey-core/src/track.rs`
- Modify: `AGENT.md` (the `TrackedProc` size sentence and the leader-fallback sentence)

**Interfaces:**
- Consumes: nothing from Task 2 except that both edit `asprey-ebpf/src/main.rs`
- Produces:
  - `TrackedProc` is 24 bytes, align 8. Fields: `root_tgid: u32`, `ppid: u32`, `starttime: u64`, `degraded: u8`, `_pad: [u8; 7]`. `degraded` is at offset 16.
  - `pub const fn membership_denies(own_degraded: u8, root_degraded: u8) -> bool`
  - `TrackEdit` has `degraded: u8`. `From<TrackedProc>` copies it. `From<TrackEdit>` copies it. `seed_to_edit` sets `degraded: 0`. A stamp copies the existing bit. A starttime replace (the reuse row) writes the seed, so `degraded` is `0`.

- [ ] **Step 1: Write the failing tests**

In `asprey-core/src/track.rs` tests:

```rust
#[test]
fn membership_denies_a_degraded_root_and_allows_unrelated() {
    assert!(!asprey_common::membership_denies(0, 0));
    assert!(asprey_common::membership_denies(1, 0));
    assert!(asprey_common::membership_denies(0, 1));
}

#[test]
fn stamp_keeps_degraded_and_a_fresh_seed_clears_it() {
    let mut existing = tracked(7, 3, 0);
    existing.degraded = 1;
    let plan = plan_reconcile(existing, ProcSnapshot::Live { starttime: 9 });
    match plan {
        ReconcilePlan::Stamp(edit) => {
            assert_eq!(edit.starttime, 9);
            assert_eq!(edit.degraded, 1);
        }
        other => panic!("expected stamp, got {other:?}"),
    }
    let fresh = plan_sync_seed(None, &seed(3, 7, 9));
    match fresh.edit {
        SeedEdit::Write(edit) => assert_eq!(edit.degraded, 0),
        SeedEdit::Unchanged => panic!("expected a fresh insert"),
    }
}
```

Update the local `tracked()` and `edit()` helpers to set `degraded: 0`. Update every `TrackedProc { ... }` and `TrackEdit { ... }` the compiler then names.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test -p asprey-core track:: -- --nocapture`

Expected: FAIL to compile, `membership_denies` and `degraded` are missing.

- [ ] **Step 3: Implement the layout and the copy rules**

`TrackedProc`:

```rust
pub struct TrackedProc {
    pub root_tgid: u32,
    pub ppid: u32,
    pub starttime: u64,
    /// Non-zero means this root lost a child insert. Hooks deny the root.
    pub degraded: u8,
    pub _pad: [u8; 7],
}
```

Asserts:

```rust
const _: () = assert!(core::mem::size_of::<TrackedProc>() == 24);
const _: () = assert!(core::mem::align_of::<TrackedProc>() == 8);
const _: () = assert!(core::mem::offset_of!(TrackedProc, degraded) == 16);
```

```rust
pub const fn membership_denies(own_degraded: u8, root_degraded: u8) -> bool {
    own_degraded != 0 || root_degraded != 0
}
```

`TrackEdit` gains `pub degraded: u8`. Both `From` impls copy it. `seed_to_edit` sets `degraded: 0`. The stamp arm already builds the edit with `TrackEdit::from(existing)`, so the bit survives. Do not special-case it further.

In `tp_fork`, the child value sets `degraded: 0` and `_pad: [0; 7]`. On insert error:

```rust
if PROC_STATE.insert(&child_pid, &child, 0).is_err() {
    bump(Stat::MapFull);
    mark_degraded(parent_tid);
    if parent_tid != parent_tgid {
        mark_degraded(parent_tgid);
    }
    if info.root_tgid != 0 && info.root_tgid != parent_tid && info.root_tgid != parent_tgid {
        mark_degraded(info.root_tgid);
    }
}
```

```rust
fn mark_degraded(key: u32) {
    let Some(mut info) = (unsafe { PROC_STATE.get(&key) }.copied()) else {
        return;
    };
    info.degraded = 1;
    let _ = PROC_STATE.insert(&key, &info, 0);
}
```

Replace the untracked arm of `prior_or_untracked`:

```rust
let Some(info) = tracked_for_current() else {
    return Some(0);
};
let root_degraded = if info.root_tgid != 0 {
    unsafe { PROC_STATE.get(&info.root_tgid) }
        .map(|root| root.degraded)
        .unwrap_or(0)
} else {
    0
};
if membership_denies(info.degraded, root_degraded) {
    return Some(enoent());
}
None
```

A task that is not in the map is still `Some(0)` (allow). The child whose insert failed is that case until the next process scans it. Say that in a comment above `mark_degraded`: the bit denies the root that is already tracked; it does not invent a key for the child. Leader fallback stays in `tracked_for_current`.

`AGENT.md`: `TrackedProc` is 24 bytes. A non-zero `degraded` denies every LSM hook for that task and for a task whose `root_tgid` entry is degraded, with `ENOENT`. An untracked task is allowed. The leader fallback stays.

- [ ] **Step 4: Run the track tests**

Run: `cargo test -p asprey-core track:: -- --nocapture`

Expected: PASS, including the existing stamp and seed rows. A stamp of starttime `0` still does not become a remove.

- [ ] **Step 5: Build the object**

Run: `cargo build --release -p asprey`

Expected: link succeeds. If the extra `PROC_STATE.get` in `prior_or_untracked` is rejected, keep the own-bit check (it does not need a second lookup) and move the root lookup into a separate `#[inline(never)]` function that returns `u8`. Do not drop the leader fallback to make the verifier happy.

- [ ] **Step 6: Commit**

```bash
git add asprey-common/src/lib.rs asprey-core/src/track.rs asprey-ebpf/src/main.rs AGENT.md
git commit -m "feat: deny a root that failed to track a child"
```

---

### Task 4: Exit when `map_full` moves

**Files:**
- Modify: `asprey-core/src/track.rs`
- Modify: `asprey/src/main.rs` (the poll loop, after the ring drain, beside `next_discover`)
- Modify: `README.md` (one sentence on coverage), `docs/usage.md` (the empty-tree line and the counter line), `AGENT.md` (the 32-step and catalog sentences stay; add the exit)

**Interfaces:**
- Consumes: `Counters.map_full` from Task 2
- Produces: `pub fn counter_advanced(previous: u64, current: u64) -> bool` is `current > previous`. The daemon stores `last_map_full` and `last_walk_cap`, both starting at `0`. When `map_full` advances it logs `map_full count={n}` at error and returns `Err`. When `walk_cap` advances it logs `walk_cap count={n}` at error and does not return.

- [ ] **Step 1: Write the failing test**

```rust
#[test]
fn counter_advances_only_upward() {
    assert!(!counter_advanced(0, 0));
    assert!(counter_advanced(0, 1));
    assert!(!counter_advanced(4, 4));
    assert!(counter_advanced(4, 5));
}
```

Export `counter_advanced` from `asprey-core/src/lib.rs` next to the other `track` exports.

- [ ] **Step 2: Run it to verify it fails**

Run: `cargo test -p asprey-core counter_advances_only_upward -- --nocapture`

Expected: FAIL to compile.

- [ ] **Step 3: Implement the function and the daemon check**

```rust
pub fn counter_advanced(previous: u64, current: u64) -> bool {
    current > previous
}
```

In the daemon, after the ring-drain `loop` ends and before `sync_targets` on the discover tick, read `sum_counters` once. On a read error, log `stats read failed` at warn and leave the last values. Do not exit on a stats read error.

```rust
if counter_advanced(last_map_full, counters.map_full) {
    log::error!("map_full count={}", counters.map_full);
    anyhow::bail!("map_full");
}
if counter_advanced(last_walk_cap, counters.walk_cap) {
    log::error!("walk_cap count={}", counters.walk_cap);
    last_walk_cap = counters.walk_cap;
}
last_map_full = counters.map_full;
```

The `map_full` error returns from `run` before `detaching` only if the existing error path skips that log. Match the existing early-return style: a startup failure does not log `detaching`; a loop error should log `detaching` if the links are about to drop. Read the bottom of `main` and use the path that already drops the links. Do not install a `SIGTERM` handler.

The log lines contain no path, no comm, and no pid.

- [ ] **Step 4: Write the product-boundary sentences**

In `docs/usage.md`, next to `no process matched the selector yet; rescanning`:

- That line is the window before the first seed. An agent that starts in that window is untracked until a later scan sees a matching comm or an ancestor. Forks of an untracked process are not repaired by the fork probe. The rescan can repair a process whose comm matches later.
- `node`, `python`, and `agent` comms do not match. That is the catalog boundary. A Node or Python agent is out of scope until a card names it. Coverage is the executable basename list in the README, not every child of a shell.
- A non-zero `map_full` exits the process. `Restart=on-failure` in `packaging/asprey.service` starts a new process with an empty map. The degraded bit denies the already-tracked root until that exit. The child that failed to insert is untracked during that window.

In `README.md`, keep the sentence that Asprey follows an agent and the processes it starts. Add one sentence: a process that never matches the selector, and whose ancestor never matches, is not watched. A full track map exits the daemon instead of leaving that tree allowed.

Do not change `include_known_agents`.

- [ ] **Step 5: Run the test and the fast check**

Run: `cargo test -p asprey-core counter_advances_only_upward -- --nocapture`

Expected: PASS.

Run: `./scripts/check.sh`

Expected: exit 0. It does not build the eBPF object.

- [ ] **Step 6: Commit**

```bash
git add asprey-core/src/track.rs asprey-core/src/lib.rs asprey/src/main.rs README.md docs/usage.md AGENT.md
git commit -m "feat: exit the daemon when the track map rejects a child"
```

---

### Task 5: Refuse `kill` when the starttime is unknown

**Files:**
- Modify: `asprey-core/src/enforce.rs`
- Modify: `asprey/src/main.rs` (`terminate_group`)
- Modify: `AGENT.md` (the enforcement paragraph that says starttime `0` still calls `kill`)
- Modify: `docs/usage.md` and `docs/architecture.md` (the same sentence)

**Interfaces:**
- Consumes: nothing from the degraded bit. `enforce_gate` still does not read the map.
- Produces: `enforce_gate(..., expected_starttime: 0, ...)` returns `EnforceGate::Skip("starttime not stamped")` for any pid other than the protected and daemon skips, which stay first. A non-zero expected starttime keeps the current arms. `terminate_group` on `MapError::KeyNotFound` returns `"starttime not stamped"`. Any other map error returns `"map-read"` and does not call `enforce_gate`.

- [ ] **Step 1: Change the existing test first**

In `gate_refuses_protected_and_reused_pids`, replace the two starttime-`0` assertions that expect `Kill`:

```rust
assert_eq!(
    enforce_gate(80, 50, 0, None),
    EnforceGate::Skip("starttime not stamped")
);
assert_eq!(
    enforce_gate(80, 50, 0, Some(9)),
    EnforceGate::Skip("starttime not stamped")
);
```

Leave the pid `0`, pid `1`, daemon, exited, reused, and matching non-zero arms as they are. Pid `0` with expected `0` still returns the protected-pid skip, because that check is first.

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test -p asprey-core gate_refuses_protected_and_reused_pids -- --nocapture`

Expected: FAIL. The two assertions still see `EnforceGate::Kill`.

- [ ] **Step 3: Implement the skip**

In `enforce_gate`, after the daemon-pid check and before the `expected_starttime != 0` block:

```rust
if expected_starttime == 0 {
    return EnforceGate::Skip("starttime not stamped");
}
```

The old `if expected_starttime != 0` wrapper then becomes the whole remainder. Delete the wrapper so a non-zero starttime always compares `/proc`. Update the doc comment that says zero means the scan has not stamped it and the daemon still calls `kill`.

In `terminate_group`:

```rust
let expected = match probe.tracked.get(&pid, 0) {
    Ok(info) => info.starttime,
    Err(aya::maps::MapError::KeyNotFound) => {
        return Err("starttime not stamped".to_string());
    }
    Err(_) => return Err("map-read".to_string()),
};
```

A key that exists with starttime `0` still reaches `enforce_gate` and skips with the same reason. A read error does not.

- [ ] **Step 4: Update the guides**

Replace the sentence that a zero starttime skips the reuse check and still signals. The new sentence: starttime `0`, a missing `TRACKED` key, and a map read error do not signal. The `/proc` compare still runs when the stored starttime is non-zero. Pid `1` and the daemon's pid stay refused. Custom `rules` and `files` may still say `kill`. The shipped file does not, after Task 7.

Do not edit the done card 3 in `TODO.md`.

- [ ] **Step 5: Run the enforce tests**

Run: `cargo test -p asprey-core enforce:: -- --nocapture`

Expected: PASS. `only_kill_terminates` still signals for `RuleAction::Kill`. Deny and log still do not.

- [ ] **Step 6: Commit**

```bash
git add asprey-core/src/enforce.rs asprey/src/main.rs AGENT.md docs/usage.md docs/architecture.md
git commit -m "fix: skip kill when the starttime is unstamped or the map read fails"
```

---

### Task 6: Arm a kernel deny for the `.env` prefix

**Files:**
- Modify: `asprey-core/src/config.rs` (`finish_actions`, the reject test)
- Modify: `asprey-core/src/rules.rs`
- Modify: `asprey-ebpf/src/main.rs` (`name_denied`, `UnixScan`, `unix_denied`, `unix_step`, `component_key_denied`)
- Modify: `asprey/src/load.rs` (`Probe`, `load`)
- Modify: `asprey/src/main.rs` (call the arm function before `fill_deny`)
- Test: `asprey-core/src/rules.rs`

**Interfaces:**
- Consumes: `DetectionActions`, `Policy::sensitive_component_prefixes`
- Produces:
  - `pub fn env_prefix_deny_enabled(actions: Option<&DetectionActions>, prefixes: &[String]) -> Result<bool, String>`
  - `Ok(false)` when `actions` is `None`, or the prefix class is not `Deny`, or the prefix list is empty.
  - `Ok(true)` when the class is `Deny` and every prefix equals `.env`.
  - `Err` containing `sensitive_component_prefixes` when the class is `Deny` and any prefix is not `.env`.
  - Map `PREFIX_ON`: `Array<u8>` with one entry. Value `1` arms the compare. Missing or `0` does not.
  - `sensitive_component_prefixes: deny` parses. Suffixes, component paths, and the three medium classes still reject `deny`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn env_prefix_deny_is_only_the_dot_env_prefix() {
    let mut actions = class_actions(RuleAction::Deny, RuleAction::Log);
    actions.sensitive_component_prefixes = RuleAction::Deny;
    assert_eq!(
        env_prefix_deny_enabled(Some(&actions), &[".env".to_string()]).unwrap(),
        true
    );
    assert_eq!(
        env_prefix_deny_enabled(Some(&actions), &[]).unwrap(),
        false
    );
    actions.sensitive_component_prefixes = RuleAction::Log;
    assert_eq!(
        env_prefix_deny_enabled(Some(&actions), &[".env".to_string()]).unwrap(),
        false
    );
    actions.sensitive_component_prefixes = RuleAction::Deny;
    let err = env_prefix_deny_enabled(
        Some(&actions),
        &[".env".to_string(), ".secret".to_string()],
    )
    .unwrap_err();
    assert!(err.contains("sensitive_component_prefixes"), "{err}");
    assert!(err.contains(".secret"), "{err}");
}
```

Export the function from `lib.rs` next to `deny_names`.

Replace the parse fixture in `actions_reject_a_missing_class_a_prefix_deny_and_rules` so `sensitive_component_prefixes: deny` is expected to parse. Move the `cannot be deny` assertion onto a suffix:

```rust
sensitive_suffixes: deny
```

with the other classes set to `log` or `deny` as the schema allows (`sensitive_components` and `sensitive_basenames` may be `deny`). The error still contains `sensitive_suffixes` and `cannot be deny`.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test -p asprey-core env_prefix_deny_is_only_the_dot_env_prefix -- --nocapture`

Expected: FAIL to compile.

Run: `cargo test -p asprey-core actions_reject_a_missing_class_a_prefix_deny_and_rules -- --nocapture`

Expected: FAIL. The prefix fixture is still rejected, or the suffix fixture is accepted, depending on which half you changed. Both halves must match Step 1 before Step 3.

- [ ] **Step 3: Allow the action and implement the predicate**

In `finish_actions`, use `required_action` for `sensitive_component_prefixes` instead of `action_not_deny`. Leave `action_not_deny` on suffixes, component paths, and the three medium classes. Change its error string to: `deny applies to sensitive_components, sensitive_basenames, and sensitive_component_prefixes only`.

```rust
pub fn env_prefix_deny_enabled(
    actions: Option<&DetectionActions>,
    prefixes: &[String],
) -> Result<bool, String> {
    let Some(actions) = actions else {
        return Ok(false);
    };
    if actions.sensitive_component_prefixes != RuleAction::Deny {
        return Ok(false);
    }
    if prefixes.is_empty() {
        return Ok(false);
    }
    if let Some(other) = prefixes.iter().find(|prefix| prefix.as_str() != ".env") {
        return Err(format!(
            "actions.sensitive_component_prefixes deny supports only \".env\", not \"{other}\""
        ));
    }
    Ok(true)
}
```

Do not insert `.env` into `deny_names`. Exact `.env` and `.env.*` are the probe compare. `.envrc` stays a basename, not this prefix.

- [ ] **Step 4: Arm the probe without a loop**

In `asprey-ebpf/src/main.rs`:

```rust
#[map]
static PREFIX_ON: Array<u8> = Array::with_max_entries(1, 0);
```

```rust
fn prefix_env_armed() -> bool {
    PREFIX_ON.get(0).copied() == Some(1)
}
```

Call `prefix_env_armed` once at the start of `path_denied`, outside the `while`, and pass the `bool` into `name_denied`. After the exact `deny_hit` and before stealth:

```rust
if env_prefix && env_component_denied(&buf, len) {
    return true;
}
```

```rust
fn env_component_denied(buf: &[u8], len: usize) -> bool {
    if len < 4 || len > DENY_KEY_LEN - 1 {
        return false;
    }
    if buf[0] != b'.' || buf[1] != b'e' || buf[2] != b'n' || buf[3] != b'v' {
        return false;
    }
    len == 4 || buf[4] == b'.'
}
```

Length greater than 31 already returned false. `.envrc` has `buf[4] == b'r'` and does not match. `environment` does not start with `.env`.

For unix sockets, steal one pad byte on `UnixScan` so the size stays 160 and `path` stays at offset 48:

```rust
denied: u8,
env_prefix: u8,
_pad: [u8; 6],
```

Set `env_prefix` once in `unix_denied` before `bpf_loop`, from `prefix_env_armed`. In `unix_step`, after a component is complete, the existing `component_key_denied` call stays. Add the prefix only as a fixed five-byte compare on `scan.name`, gated by `scan.env_prefix != 0`. Do not walk `scan.len` with a `while`. Do not call `bpf_probe_read` inside `unix_step`.

If `cargo build --release -p asprey` then rejects `lsm_sk_connect`, delete the unix prefix compare and the `UnixScan` field, and leave the dentry compare in place. Document that a unix path whose component is `.env.local` is not kernel-denied until a later card. Do not "fix" the rejection with a byte loop.

In `load.rs`, take the map `PREFIX_ON` onto `Probe` as `pub prefix_on: Array<MapData, u8>`. Add:

```rust
pub fn set_env_prefix_deny(probe: &mut Probe, enabled: bool) -> anyhow::Result<()> {
    let value = u8::from(enabled);
    probe
        .prefix_on
        .set(0, value, 0)
        .map_err(|err| anyhow::anyhow!("set PREFIX_ON: {err}. Refusing to attach"))
}
```

In `main`, after `deny_names` is computed and `load` has returned, and before `fill_deny`:

```rust
let env_prefix = env_prefix_deny_enabled(run.actions.as_ref(), &policy.sensitive_component_prefixes)
    .map_err(|err| anyhow::anyhow!("{err}. Refusing to attach"))?;
load::set_env_prefix_deny(&mut probe, env_prefix)?;
```

A `rules` run with no `actions` passes `None` and arms nothing, even if `.ssh` is denied. The hardcoded compare does not run unless the flag is `1`.

- [ ] **Step 5: Run the core tests and build**

Run: `cargo test -p asprey-core env_prefix_deny_is_only_the_dot_env_prefix -- --nocapture`

Expected: PASS.

Run: `cargo test -p asprey-core actions_reject_a_missing_class_a_prefix_deny_and_rules -- --nocapture`

Expected: PASS.

Run: `cargo build --release -p asprey`

Expected: link succeeds, or the unix fallback in Step 4 was taken and the dentry compare remains.

- [ ] **Step 6: Commit**

```bash
git add asprey-core/src/rules.rs asprey-core/src/config.rs asprey-core/src/lib.rs asprey-ebpf/src/main.rs asprey/src/load.rs asprey/src/main.rs
git commit -m "feat: deny the .env prefix from the dentry walk when the class is deny"
```

---

### Task 7: Point the shipped action map at deny and log

**Files:**
- Modify: `configs/example.yml`, `configs/config.yml`
- Modify: `asprey-core/src/config.rs` (the shipped-action assertions)
- Modify: `README.md`, `docs/usage.md`, `docs/events-and-detection.md`, `docs/architecture.md`, `AGENT.md`

**Interfaces:**
- Consumes: Task 6, so `sensitive_component_prefixes: deny` parses. `deny_names_for_actions` already inserts basenames when that class is `Deny`.
- Produces: the shipped `actions` map is:
  - `sensitive_components: deny`
  - `sensitive_component_prefixes: deny`
  - `sensitive_basenames: deny`
  - `sensitive_suffixes: log`
  - `sensitive_component_paths: log`
  - `unexpected_exec: log`
  - `metadata_endpoint: log`
  - `unusual_connect: log`
  - The `files` list is unchanged.
  - The `policy:` lists are unchanged.

The promise, written in the comment above `actions:` in both YAML files: names that identify a credential are `deny`; every other class on this file is `log`; `kill` is not used for files. Suffixes and component paths are contained by the inode pins in Task 8, not by `SIGKILL`.

- [ ] **Step 1: Update the shipped-action test**

In the test that reads the compiled example (the assertions around `actions.sensitive_component_prefixes`, `sensitive_suffixes`, and `sensitive_component_paths`):

```rust
assert_eq!(actions.sensitive_components, RuleAction::Deny);
assert_eq!(actions.sensitive_component_prefixes, RuleAction::Deny);
assert_eq!(actions.sensitive_basenames, RuleAction::Deny);
assert_eq!(actions.sensitive_suffixes, RuleAction::Log);
assert_eq!(actions.sensitive_component_paths, RuleAction::Log);
assert_eq!(actions.unexpected_exec, RuleAction::Log);
assert_eq!(actions.metadata_endpoint, RuleAction::Log);
assert_eq!(actions.unusual_connect, RuleAction::Log);
```

Add this test in `rules.rs`:

```rust
#[test]
fn shipped_deny_covers_basenames_and_not_the_env_prefix_key() {
    let text = include_str!("../../configs/example.yml");
    let config = parse_config(text).unwrap();
    let actions = config.actions.unwrap();
    let policy = config.policy.unwrap_or_else(Policy::builtin);
    let names = deny_names(&policy, Some(&actions), &config.rules, &config.files).unwrap();
    assert!(names.iter().any(|name| name == "credentials"));
    assert!(names.iter().any(|name| name == "secrets.json"));
    assert!(names.iter().any(|name| name == ".envrc"));
    assert!(!names.iter().any(|name| name == ".env"));
    assert_eq!(names.iter().filter(|name| name.as_str() == ".netrc").count(), 1);
    assert!(env_prefix_deny_enabled(Some(&actions), &policy.sensitive_component_prefixes).unwrap());
}
```

`parse_config` is already in the crate. Import it in the rules test module if it is not in scope. The example path is relative to `asprey-core/src/rules.rs`.

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test -p asprey-core shipped_deny_covers_basenames_and_not_the_env_prefix_key -- --nocapture`

Expected: FAIL. The example still has `log` and `kill`.

- [ ] **Step 3: Change both YAML files and the guides**

Set the eight actions to the table above. Replace the comments that say the basename class and the `.env` prefix stay alerts, and that suffixes and component paths kill.

Write the same promise in:

- `README.md` (the paragraph that says suffixes and component paths are `kill`)
- `AGENT.md` (the enforcement paragraph and the boot-file sentence)
- `docs/usage.md` (the example block and the prose under it)
- `docs/events-and-detection.md` (the action paragraph)
- `docs/architecture.md` (the boot-file action sentence)

State these facts in those guides, in the existing sections:

- `.env` and `.env.local` are denied in the kernel when this file is the run. `.envrc` is denied because it is a basename, not because it is the prefix.
- `credentials`, `secrets.json`, and the other basenames are exact `PATH_RULES` keys. A directory of that name is denied too, because the walk matches any dentry.
- `/etc/shadow`, `/etc/sudoers`, and `.config/gh` are `log` on the class. The inode pin is what fails the open for the paths Task 8 lists. `SIGKILL` is not that control.
- `unexpected_exec`, `metadata_endpoint`, and `unusual_connect` stay `log`.
- Case-sensitive names miss `SSH` and `.Env`. That is accepted. The userspace matcher does not canonicalize. The dentry walk is the kernel object.
- `kill` remains legal on a custom `rules` entry and on a `files` path. The shipped file does not use it. `SIGKILL` does not fail the syscall that already entered, and it ends stealth for that process.

Do not change `Policy::builtin()` or `policies/default.json`.

- [ ] **Step 4: Run the config and rules tests**

Run: `cargo test -p asprey-core --lib config:: rules:: -- --nocapture`

Expected: PASS. `shipped_policy_matches_builtin` still passes because the lists did not change. Fix any other test that hardcoded `sensitive_suffixes: kill` as the example's value. A test that builds its own `DetectionActions` with `Kill` stays valid: `kill` is still a legal action.

- [ ] **Step 5: Commit**

```bash
git add configs/example.yml configs/config.yml asprey-core/src/config.rs asprey-core/src/rules.rs README.md AGENT.md docs/usage.md docs/events-and-detection.md docs/architecture.md
git commit -m "feat: deny credential names and stop using kill for shipped file classes"
```

---

### Task 8: Pin the suffix and component-path inodes, and refresh them

**Files:**
- Create: `asprey-core/src/pins.rs`
- Modify: `asprey-core/src/lib.rs` (`mod pins`, `pub use`)
- Modify: `asprey/src/load.rs` (`fill_inodes`, replace `collect_deny_inode_paths` as the decision source)
- Modify: `asprey/src/main.rs` (startup fill and the discover tick)
- Modify: `docs/events-and-detection.md`, `docs/usage.md`, `AGENT.md`, `docs/development.md`

**Interfaces:**
- Consumes: deny names from `deny_names`, suffix and component-path lists from `Policy`, `MAX_DENY_INODES` (1,024), `sha256_hex`
- Produces:

```rust
pub struct PinCandidate {
    pub path: String,
    pub required: bool,
}

pub struct PinReport {
    pub insert: Vec<String>,
    pub skipped: usize,
    pub dropped: usize,
    pub missing_required: bool,
}

pub fn plan_pin_candidates(
    home: Option<&str>,
    deny_names: &[String],
    suffixes: &[String],
    component_paths: &[String],
) -> Vec<PinCandidate>

pub fn select_pins(candidates: &[PinCandidate], present: &[&str]) -> PinReport

pub fn pin_list_sha256(paths: &[String]) -> String
```

`present` is the set of candidate paths whose `metadata` succeeded. The daemon is the only caller that touches the filesystem.

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn pin_plan_requires_home_ssh_and_prefers_explicit_paths() {
    let names = vec![".ssh".to_string(), "id_ed25519".to_string()];
    let suffixes = vec!["/etc/shadow".to_string(), "/etc/sudoers.d".to_string()];
    let sequences = vec![".config/gh".to_string()];
    let candidates = plan_pin_candidates(Some("/home/a"), &names, &suffixes, &sequences);
    let ssh = candidates.iter().find(|c| c.path == "/home/a/.ssh").unwrap();
    assert!(ssh.required);
    assert!(candidates.iter().any(|c| c.path == "/etc/shadow" && !c.required));
    assert!(candidates.iter().any(|c| c.path == "/home/a/.config/gh" && !c.required));
    assert!(candidates.iter().any(|c| c.path == "/etc/asprey" && !c.required));
    assert!(candidates.iter().any(|c| c.path == "/var/log/asprey" && !c.required));

    let present = ["/etc/shadow", "/etc/asprey"];
    let missing = select_pins(&candidates, &present);
    assert!(missing.missing_required);
    assert!(missing.insert.iter().any(|p| p == "/etc/shadow"));
    assert!(!missing.insert.iter().any(|p| p == "/home/a/.ssh"));

    let with_ssh = ["/home/a/.ssh", "/etc/shadow"];
    let ok = select_pins(&candidates, &with_ssh);
    assert!(!ok.missing_required);
}

#[test]
fn pin_plan_keeps_explicit_paths_when_the_map_is_full() {
    let mut candidates = vec![PinCandidate {
        path: "/etc/shadow".to_string(),
        required: false,
    }];
    for index in 0..1024 {
        candidates.push(PinCandidate {
            path: format!("/tmp/child-{index}"),
            required: false,
        });
    }
    let present: Vec<&str> = candidates.iter().map(|c| c.path.as_str()).collect();
    let report = select_pins(&candidates, &present);
    assert_eq!(report.insert.len(), 1024);
    assert!(report.insert.iter().any(|p| p == "/etc/shadow"));
    assert!(report.dropped >= 1);
    assert!(!report.missing_required);
}

#[test]
fn pin_list_hash_ignores_nothing_about_order() {
    let first = pin_list_sha256(&["/etc/shadow".to_string(), "/etc/sudoers".to_string()]);
    let second = pin_list_sha256(&["/etc/sudoers".to_string(), "/etc/shadow".to_string()]);
    assert_ne!(first, second);
    assert_eq!(first.len(), 64);
}
```

`select_pins` must put `required == true` and the explicit paths from `plan_pin_candidates` ahead of any path the daemon later marks as a child. Children are not produced by `plan_pin_candidates`. The daemon appends them after the planned list, with `required: false`. The 1,024 cap then drops the tail, so `/etc/shadow` survives a flood of children. The second test builds that order itself: the explicit path is first.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test -p asprey-core pins:: -- --nocapture`

Expected: FAIL to compile. The module does not exist.

- [ ] **Step 3: Implement the planner**

`plan_pin_candidates` pushes, in this order, and skips a duplicate path already pushed:

1. `/etc/asprey`, `/var/log/asprey`, neither required.
2. When `deny_names` is non-empty, `/etc/ld.so.preload`, not required.
3. Each suffix that starts with `/`, not required. Ignore a suffix that does not start with `/`.
4. When `home` is `Some`, each component path joined onto that home (`/home/a` + `.config/gh` → `/home/a/.config/gh`). Also join each component path onto `/root`. Not required.
5. For each deny name, `/etc/<name>` and `/root/<name>`. When `home` is `Some`, `<home>/<name>`. The home path is `required: true` only when the name is `.ssh`. Every other deny-name path is not required.

No `..` collapse and no symlink resolution. Join with a single `/` and skip empty pieces. Do not read the filesystem.

`select_pins`:

- A candidate whose path is in `present` is inserted, in candidate order.
- A candidate whose path is not in `present` increments `skipped`. If `required` is true, `missing_required` becomes true.
- After that filter, if `insert` is longer than 1,024, keep the first 1,024 and set `dropped` to the excess. Because callers pass explicit paths first, the excess is the tail.

`pin_list_sha256` joins `paths` with `\n` and calls `sha256_hex`. An empty list hashes the empty string.

`pub use` the three functions and the two structs from `lib.rs`.

- [ ] **Step 4: Teach the daemon to stat, expand one directory level, and refresh**

Delete the path-decision body of `collect_deny_inode_paths`. Keep a daemon function:

```rust
pub struct InodeFill {
    pub inserted: usize,
    pub skipped: usize,
    pub dropped: usize,
    pub sha256: String,
}
```

`fill_inodes` takes the `PinReport.insert` paths. For each path, `metadata` failure increments a local skip (the report already skipped absent candidates; this catches a race) and continues. Success inserts `InodeKey` as today, flag `0`. An insert error returns `Err` and the caller refuses to attach on the startup call. On the refresh call, an insert error logs `inode insert failed` with no path and continues.

Startup in `main`, replacing the `collect_deny_inode_paths` call:

```rust
let home = std::env::var("HOME").ok();
let candidates = plan_pin_candidates(
    home.as_deref(),
    &deny_names,
    &policy.sensitive_suffixes,
    &policy.sensitive_component_paths,
);
let expanded = load::expand_pin_dirs(&candidates);
let present = load::present_pins(&expanded);
let report = select_pins(&expanded, &present);
if report.missing_required {
    anyhow::bail!("required deny inode was not pinned. Refusing to attach");
}
let fill = load::fill_inodes(&mut probe, &report)?;
log::info!(
    "inodes inserted={} skipped={} dropped={} sha256={}",
    fill.inserted, fill.skipped, fill.dropped, fill.sha256
);
```

`expand_pin_dirs` copies the planned candidates, then for each planned path that is a directory, pushes one level of `read_dir` children with `required: false`. It does not recurse. It does not follow a child into a second directory. `present_pins` returns the paths for which `metadata` succeeds, as `Vec<String>`.

The error string does not contain a path. A host whose `HOME` is set, whose deny names include `.ssh`, and whose `HOME/.ssh` cannot be statted does not attach. Say that in `docs/usage.md`: create the directory, or remove `.ssh` from `sensitive_components`, before expecting the unit to start. A missing `/etc/shadow` is a skip, not a refused attach.

On the discover tick, after `sync_targets` returns, call the same plan, expand, select, and `fill_inodes`. Do not refuse attach on `missing_required` during refresh: log `inode pin required path missing` with no path, at error, and keep running. Startup remains the hard refusal. Refresh inserts the new inode of a replaced file. Do not delete old keys. A stale inode that stays denied is fail-closed. Document that a replaced file's previous inode stays pinned until restart.

Log the same `inodes inserted=...` line only when `inserted`, `skipped`, or `dropped` differs from the last logged report. No path list.

`identity` still logs `inode_rules=` as the startup insert count. Pass `fill.inserted`.

- [ ] **Step 5: Document the cache**

In `docs/events-and-detection.md`: the inode map is a cache of `/etc/asprey`, `/var/log/asprey`, `/etc/ld.so.preload` when any deny name is set, each absolute suffix, each component path under `HOME` and `/root`, and `<base>/<deny-name>` for bases `/etc`, `/root`, and `HOME`, plus one level of children of those directories. It is not a proof that every hard link is covered. A hard link with a benign name in a directory the scan never visits, to an inode that was never pinned, is still allowed. The name walk is the primary control. The cache refreshes on the discover interval. The cap is 1,024. Explicit paths are kept ahead of children.

In `AGENT.md`, replace the sentence that `fill_inodes` runs once. Name `plan_pin_candidates` and `select_pins` as the decision, and the daemon as the `stat` and the map write.

Add the two tests to the test-list sentence in `AGENT.md` and `docs/development.md`.

- [ ] **Step 6: Run the pin tests and the fast check**

Run: `cargo test -p asprey-core pins:: -- --nocapture`

Expected: PASS.

Run: `./scripts/check.sh`

Expected: exit 0.

- [ ] **Step 7: Commit**

```bash
git add asprey-core/src/pins.rs asprey-core/src/lib.rs asprey/src/load.rs asprey/src/main.rs AGENT.md docs/events-and-detection.md docs/usage.md docs/development.md
git commit -m "feat: refresh inode pins for suffix and component-path credentials"
```

---

### Task 9: Record the kill outcome on the JSON line

**Files:**
- Modify: `asprey-core/src/observe.rs` (`to_json_line`)
- Modify: `asprey-core/src/lib.rs` (`pipeline_matches_daemon_order` and the other `to_json_line` call)
- Modify: `asprey/src/main.rs` (the `write_line` call)
- Modify: `docs/usage.md`, `AGENT.md`, `docs/architecture.md`, `docs/development.md`

**Interfaces:**
- Consumes: `enforcement_action` and the `terminate_group` `Result` from Task 5
- Produces: `to_json_line(event, observation, enforced: &str) -> String`. The object is `"v": 3` and always contains `enforced`. Legal values the daemon writes: `""` when the action was not `kill`, `"kill"` when `terminate_group` returned `Ok`, `"skipped"` when it returned `Err`. No other field is added. `kind` and `action` stay `kind_name`.

- [ ] **Step 1: Update the pipeline assertions**

In `pipeline_matches_daemon_order`, change the `to_json_line` call inside `finish` to pass `""`. Replace the version assertions:

```rust
assert!(killed.json.contains("\"v\":3"));
let parsed: serde_json::Value = serde_json::from_str(&killed.json).unwrap();
assert_eq!(parsed["v"].as_u64(), Some(3));
assert_eq!(parsed["enforced"].as_str(), Some(""));
assert!(parsed.as_object().unwrap().keys().all(|key| key == "enforced" || !key.contains("enforce")));
```

Add this test in `observe.rs`:

```rust
#[test]
fn json_line_records_kill_and_skip() {
    let event = Event::new();
    let observation = Observation {
        emit: true,
        alerts: Vec::new(),
        severity: None,
        interest: crate::INTEREST_NOISE,
        access: "",
        ancestors: String::new(),
        comm: "bash".to_string(),
        target: String::new(),
        updates: Vec::new(),
    };
    let killed = to_json_line(&event, &observation, "kill");
    let skipped = to_json_line(&event, &observation, "skipped");
    assert!(killed.contains("\"v\":3"));
    assert!(killed.contains("\"enforced\":\"kill\""));
    assert!(skipped.contains("\"enforced\":\"skipped\""));
}
```

Match the real `Observation` fields if any name above differs. Do not invent a field.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test -p asprey-core pipeline_matches_daemon_order -- --nocapture`

Expected: FAIL. The line is still `"v": 2` or the new argument does not compile.

- [ ] **Step 3: Add the field**

```rust
pub fn to_json_line(event: &Event, observation: &Observation, enforced: &str) -> String {
    serde_json::json!({
        "v": 3,
        "enforced": enforced,
        // existing fields, unchanged, in the same order after enforced
    })
    .to_string()
}
```

Keep every current field. Put `enforced` immediately after `v`.

In the daemon, compute the string in the `enforcement_action` match:

```rust
let mut enforced = "";
let blocked = match enforcement_action(decision.action) {
    Some(EnforceAction::Terminate) => {
        match terminate_group(...) {
            Ok(()) => {
                enforced = "kill";
                // existing success log and counter
                true
            }
            Err(reason) => {
                enforced = "skipped";
                // existing fallback log
                false
            }
        }
    }
    // deny and none leave enforced as ""
};
```

Pass `enforced` into `to_json_line`. A `deny` line has `"enforced":""`. The denial stays on the stderr `denied` line. Do not put the skip reason in JSON.

Fix the comment above that match if it still says the hook returns `EPERM`. The hook returns `ENOENT`. Do not change `lsm_ptrace` or the block-device arm.

Update the other `to_json_line` call in `asprey-core/src/lib.rs` and the one in `observe.rs` tests to pass `""`.

- [ ] **Step 4: Update the guides**

`docs/usage.md`: the line is `"v": 3`. `enforced` is `""`, `kill`, or `skipped`. An empty string means the action was not `kill`. Readers of `"v": 2` lines will not see the field.

`AGENT.md`: replace `"v": 2` and "the JSON object has no enforcement field" with the `"v": 3` sentence. `kind` and `action` are still both `kind_name`.

`docs/architecture.md` and `docs/development.md`: the same version sentence.

- [ ] **Step 5: Run the observe and pipeline tests**

Run: `cargo test -p asprey-core pipeline_matches_daemon_order json_line_records_kill_and_skip -- --nocapture`

Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add asprey-core/src/observe.rs asprey-core/src/lib.rs asprey/src/main.rs docs/usage.md docs/architecture.md docs/development.md AGENT.md
git commit -m "feat: record kill and skipped kill on the JSON line"
```

---

### Task 10: Fast check and the guide sweep

**Files:**
- Modify: only sentences the earlier tasks missed. Do not add behavior here.

**Interfaces:**
- Consumes: the public names from Tasks 1–9
- Produces: `./scripts/check.sh` exits 0, and a repo search does not describe the shipped file as killing suffixes

- [ ] **Step 1: Search for the old promise**

Run:

```bash
rg -n "sensitive_suffixes: kill|sensitive_component_paths: kill|\"v\": 2|size_of::<TrackedProc>\\(\\) == 16|size_of::<Counters>\\(\\) == 24" --glob '!docs/superpowers/**' --glob '!pentest.md' --glob '!docs/rework_config.md' --glob '!TODO.md'
```

Expected: no hits in living guides or source. Hits inside done historical files (`TODO.md`, `pentest.md`, `docs/rework_config.md`) stay. A hit in `README.md`, `AGENT.md`, `docs/usage.md`, `docs/events-and-detection.md`, `docs/architecture.md`, `docs/development.md`, `configs/`, or `src/` is a miss from an earlier task. Fix that sentence in this task.

- [ ] **Step 2: Run the fast check**

Run: `./scripts/check.sh`

Expected: exit 0. The log compiles `asprey-core` and `asprey-common` only. It does not build `asprey-ebpf`.

- [ ] **Step 3: Format the Rust the tasks touched**

Run: `cargo fmt -p asprey-core -p asprey-common`

If `asprey` or `asprey-ebpf` were edited, format those too only when `bpf-linker` is present for the eBPF crate. `cargo fmt -p asprey` builds the eBPF object. Record whether that build ran.

- [ ] **Step 4: Commit if Step 1 changed anything**

```bash
git add -u
git commit -m "docs: align the guides with the containment map"
```

Skip the commit when Step 1 changed nothing.

---

## Spec coverage

| Finding change | Task |
| --- | --- |
| F1 degraded bit, `ENOENT`, leader fallback kept, untracked still allowed | 3 |
| F1 `map_full` exits non-zero so `Restart=on-failure` matters | 4 |
| F1 pre-seed race documented, not a global deny | 4 |
| F1 `node` / `python` / `agent` written down as out of scope | 4 |
| F2 promise: credential names `deny`, other shipped classes `log`, `kill` not used for those files | 7 |
| F2 `.env` / `.env.*` kernel compare, 31-byte cap kept, same `ENOENT` | 6 |
| F2 other prefixes refuse to attach instead of failing open | 6 |
| F2 basenames `credentials`, `secrets.json`, `.envrc` become exact keys | 7, via existing `deny_names_for_actions` |
| F2 suffixes and component paths move to inode pins | 8 |
| F2 `alerts_only` unchanged | global constraint |
| F3 shipped `kill` classes stop being the control | 7 |
| F3 starttime `0` does not signal; map read error is `map-read` | 5 |
| F3 JSON `enforced` and `"v": 3` because custom `kill` remains legal | 9 |
| F4 cap returns deny, counter `walk_cap`, userspace constant locks the direction | 1, 2 |
| F4 deep-path false positive documented | 2 |
| F5 counts, skips, hash, no path list | 8 |
| F5 required `HOME/.ssh` refuses attach | 8 |
| F5 refresh on the discover interval, cap 1,024, explicit paths first | 8 |
| F5 docs: the inode map is a cache, the name walk is primary | 8 |

Residual, written in the guides and not given a task:

- The child whose insert failed is untracked until a new process scans it.
- A hard link in an unscanned directory, to an inode never pinned, is allowed.
- A unix `.env` component is denied only if Task 6's object still links with the five-byte compare. If the verifier rejects it, the fallback leaves unix prefix deny unimplemented and says so.
- `kill` on a custom rule still does not unwind the syscall that already entered.
- The hooks are attached before `PATH_RULES` and `INODE_RULES` are filled. Closing that window is F10, not this plan.

## Self-review

- Spec coverage is the table above. F6–F15 have no tasks.
- Placeholder scan: no task says "add validation" or "similar to Task N" without the code. The unix verifier fallback is a named deletion, not an open decision.
- Type names used later are defined in the task that produces them: `WALK_EXHAUSTED_DENIES`, `Counters.walk_cap`, `membership_denies`, `TrackEdit.degraded`, `counter_advanced`, `env_prefix_deny_enabled`, `PinCandidate`, `PinReport`, `plan_pin_candidates`, `select_pins`, `pin_list_sha256`, `to_json_line(..., enforced)`.
