# Plan: fix the 10 findings from the review of `8f14293..HEAD`

Findings come from reading the code. Each fix starts by reproducing its bug
(unit test, or an ignored root test) so the fix is proven, not assumed.

## Decisions to confirm

| # | Decision | Proposal |
| --- | --- | --- |
| A | A full task map no longer exits the daemon. This changes documented behavior. | Stay attached, and fail `fork` for tracked tasks while the map is full. |
| B | What counts as observe-only | No deny name and no `.env` prefix deny. Not per class: the shipped `config.yml` marks suffixes and component paths `log` and relies on the pin to block them. |
| C | Upgrades and the boot file | Keep the existing file. `--replace-config` installs the repo copy and keeps a backup. New shipped defaults then do not reach existing installs on their own. |
| D | Tracked agents lose rename and hard link of denied names | Accept. `mv .env.example x` by an agent fails, as reading it already does. |

## Phase 1: secrets and system files

### 1. Rename gets around protection (`load.rs`, `asprey-ebpf`)
Two gaps: a renamed pinned file loses its pin, and a renamed name-denied file
(`.env`, a stray `id_rsa`) loses its denied name.
- Hold an `O_PATH` descriptor for each pinned inode. Remove the key only when
  `fstat` shows `st_nlink == 0`. A held inode number also cannot be reused.
  This covers renaming the file or any parent directory.
- Add LSM `inode_rename` and `inode_link` hooks: refuse a tracked task whose
  source is pinned or has a denied name on its `d_parent` walk.
- Raise `LimitNOFILE` for up to 1,024 descriptors, in the unit and at startup.
- Limits: held descriptors can make an unmount report busy. A file renamed
  before a daemon restart is not pinned again.
- Test: rename and link a pinned file and a `.env`, wait two ticks, open.

### 3. Log file opening (`asprey-core/src/channel.rs`)
- Open with `O_NOFOLLOW`. `fchmod` only a regular file with one link.
- Follow a symlink only if root owns it and only root can write its directory,
  so `/dev/stdout` still works. A character device is written, never chmodded.
- Tests: planted symlink, hard link, `/dev/null`, existing 0644 log.

### 6. Upgrade keeps the config (`scripts/install.sh`)
- With an existing file, run `install-boot` on the saved copy. That validates
  it against the new binary and keeps its content.
- `--replace-config` as in decision C. Print when the two files differ.

## Phase 2: enforcement gaps

### 2. Full task map (`asprey-ebpf`, `main.rs`, `load.rs`)
Staying attached is not enough: a child that failed to insert is untracked,
and so allowed. It must not be created.
- Add LSM `task_alloc`: for a tracked parent, reserve a map slot under a
  placeholder key (tid with the high bit). If that fails, return `EAGAIN`.
  `tp_fork` frees the placeholder just before inserting the child.
- `reconcile` skips placeholder keys. Exit removes a leftover one.
- A failed insert during the `/proc` scan logs and degrades the root instead
  of returning an error.
- Keep `degraded` as the backstop for the race between CPUs. Without LSM
  hooks, log and keep running.
- `MAX_TRACKED` stays 16,384.
- Test: a test-only small map, fork until refused, confirm denial holds.

### 5. `kill` on new processes (`enforce.rs`, `main.rs`)
- For an unstamped key, accept the pid if its `/proc` start time is not later
  than the event time (convert monotonic to boot time). A reused pid would
  have started later.
- Signal through `pidfd`, opened before the check, to close the race.
- A process that already exited still cannot be killed.
- Tests: unstamped and older, unstamped and newer, stamped mismatch.

### 4. Observe-only runs (`pins.rs`, `main.rs`)
- Pass an `enforcing` flag (decision B) to `plan_pin_candidates`. When false,
  plan only Asprey's own paths.
- Tests: `--pid` without `--enforce`, all-`log` actions, shipped config.

## Phase 3: pre-existing and nits

### 7. btrfs built as a module (`layout.rs`, `load.rs`)
- Parse split BTF from `/sys/kernel/btf/btrfs` on top of vmlinux BTF.
- Unit test with a synthetic split blob. This machine has btrfs built in, so
  a real check needs a VM with `CONFIG_BTRFS_FS=m`.

### 8. Long `.env.*` names (`asprey-ebpf`)
- Run the prefix check before the 31-byte length limit, in the dentry walk and
  the unix socket walk. Check that the verifier still loads both.
- Test: a 40-byte `.env.*` name is refused.

### 9. Leftover bridge (`install.sh`)
- Give each run its own bridge unit name. A run stops only its own bridge on
  failure, and all bridges once the service has attached.

### 10. False "did not attach" (`install.sh`)
- Capture the journal in a variable, then match it, as `acceptance.sh` does.

## Order and checks

- Branch from `main`. One commit per finding, in the order 3, 6, 10, 9, 1, 2,
  5, 4, 8, 7: small and independent first, then the eBPF work.
- Each commit updates the docs it makes wrong (`usage.md`, `architecture.md`,
  `events-and-detection.md`, `AGENT.md`, `README.md`).
- After each: `./scripts/check.sh`. After eBPF changes, also build the daemon.
- Root and BPF LSM needed: the load test, the rename and full-map tests,
  `scripts/smoke.sh`, `scripts/acceptance.sh`, and an installer upgrade. These
  are run by hand from a shell Asprey does not track.
- No change here is on the `AGENT.md` ask-first list.
