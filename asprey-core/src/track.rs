//! Map edits for one tracked thread id or one `/proc` seed.
//!
//! The daemon reads the map and `/proc`, then applies the plan. These
//! functions do not read the clock, the filesystem, or the map.

use asprey_common::TrackedProc;

use crate::discover::TrackedSeed;

/// What one `/proc` lookup found for a key already in the map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcSnapshot {
    /// `task_dir` found neither `/proc/<tid>` nor `/proc/<ppid>/task/<tid>`.
    Absent,
    /// A directory was there and `read_info` failed.
    Unreadable,
    /// `read_info` returned this starttime.
    Live { starttime: u64 },
}

/// Value the daemon may insert into `TRACKED`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackEdit {
    pub root_tgid: u32,
    pub ppid: u32,
    pub starttime: u64,
    pub degraded: u8,
}

impl From<TrackedProc> for TrackEdit {
    fn from(value: TrackedProc) -> Self {
        Self {
            root_tgid: value.root_tgid,
            ppid: value.ppid,
            starttime: value.starttime,
            degraded: value.degraded,
        }
    }
}

impl From<TrackEdit> for TrackedProc {
    fn from(edit: TrackEdit) -> Self {
        Self {
            root_tgid: edit.root_tgid,
            ppid: edit.ppid,
            starttime: edit.starttime,
            degraded: edit.degraded,
            _pad: [0; 7],
        }
    }
}

/// What to do with one existing map value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcilePlan {
    /// The task is gone. The daemon removes the key and marks the node dead.
    RemoveGone,
    /// Leave the map entry as it is.
    Keep,
    /// Insert this value. Only the starttime was filled in. This is not reuse.
    Stamp(TrackEdit),
    /// The pid was reused. The daemon removes the key and discards the node.
    RemoveReused,
}

/// Map write for one seed. `Unchanged` means the daemon does not call `insert`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedEdit {
    Unchanged,
    Write(TrackEdit),
}

/// `fresh` is true when the key is inserted or replaced. That is when the
/// daemon logs `tree track`. `discard` is only the replaced-starttime row:
/// the daemon discards the userspace node, then `remember_tree` still runs once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedPlan {
    pub edit: SeedEdit,
    pub fresh: bool,
    pub discard: bool,
}

/// Starttime 0 is filled in from proc. It is not reuse. A missing task
/// directory is removal even when starttime is still 0. An unreadable
/// directory leaves the key alone.
pub fn plan_reconcile(existing: TrackedProc, seen: ProcSnapshot) -> ReconcilePlan {
    match seen {
        ProcSnapshot::Absent => ReconcilePlan::RemoveGone,
        ProcSnapshot::Unreadable => ReconcilePlan::Keep,
        ProcSnapshot::Live { starttime } if existing.starttime == 0 => {
            let mut edit = TrackEdit::from(existing);
            edit.starttime = starttime;
            ReconcilePlan::Stamp(edit)
        }
        ProcSnapshot::Live { starttime } if existing.starttime != starttime => {
            ReconcilePlan::RemoveReused
        }
        ProcSnapshot::Live { .. } => ReconcilePlan::Keep,
    }
}

/// A missing key is `None`. Any other map error stays in the daemon.
/// Starttime 0 is a stamp, including when the seed starttime is also 0
/// (no write). A non-zero map starttime that differs from the seed, even a
/// seed starttime of 0, is a replace with `seed_to_edit`.
pub fn plan_sync_seed(existing: Option<TrackedProc>, seed: &TrackedSeed) -> SeedPlan {
    let Some(existing) = existing else {
        return SeedPlan {
            edit: SeedEdit::Write(seed_to_edit(seed)),
            fresh: true,
            discard: false,
        };
    };
    if existing.starttime == 0 && seed.starttime != 0 {
        let mut edit = TrackEdit::from(existing);
        edit.starttime = seed.starttime;
        if edit.root_tgid == 0 {
            edit.root_tgid = seed.root_pid;
        }
        return SeedPlan {
            edit: SeedEdit::Write(edit),
            fresh: false,
            discard: false,
        };
    }
    if existing.starttime != seed.starttime {
        return SeedPlan {
            edit: SeedEdit::Write(seed_to_edit(seed)),
            fresh: true,
            discard: true,
        };
    }
    SeedPlan {
        edit: SeedEdit::Unchanged,
        fresh: false,
        discard: false,
    }
}

/// A summed counter advanced. A decrease, including a wrap, is not an advance.
pub fn counter_advanced(previous: u64, current: u64) -> bool {
    current > previous
}

fn seed_to_edit(seed: &TrackedSeed) -> TrackEdit {
    TrackEdit {
        root_tgid: seed.root_pid,
        ppid: seed.ppid,
        starttime: seed.starttime,
        degraded: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tracked(root_tgid: u32, ppid: u32, starttime: u64) -> TrackedProc {
        TrackedProc {
            root_tgid,
            ppid,
            starttime,
            degraded: 0,
            _pad: [0; 7],
        }
    }

    fn edit(root_tgid: u32, ppid: u32, starttime: u64) -> TrackEdit {
        TrackEdit {
            root_tgid,
            ppid,
            starttime,
            degraded: 0,
        }
    }

    fn seed(ppid: u32, root_pid: u32, starttime: u64) -> TrackedSeed {
        TrackedSeed {
            pid: 11,
            ppid,
            root_pid,
            starttime,
            comm: "bash".to_string(),
            exe_base: "bash".to_string(),
            cwd: String::new(),
        }
    }

    #[test]
    fn reconcile_no_task_dir_removes_gone() {
        assert_eq!(
            plan_reconcile(tracked(7, 3, 100), ProcSnapshot::Absent),
            ReconcilePlan::RemoveGone
        );
        assert_eq!(
            plan_reconcile(tracked(7, 3, 0), ProcSnapshot::Absent),
            ReconcilePlan::RemoveGone
        );
    }

    #[test]
    fn reconcile_unreadable_task_keeps_the_key() {
        assert_eq!(
            plan_reconcile(tracked(7, 3, 0), ProcSnapshot::Unreadable),
            ReconcilePlan::Keep
        );
        assert_eq!(
            plan_reconcile(tracked(7, 3, 100), ProcSnapshot::Unreadable),
            ReconcilePlan::Keep
        );
    }

    #[test]
    fn reconcile_zero_starttime_stamps_proc_starttime() {
        let existing = tracked(7, 3, 0);
        assert_eq!(
            plan_reconcile(existing, ProcSnapshot::Live { starttime: 55 }),
            ReconcilePlan::Stamp(edit(7, 3, 55))
        );
        assert_eq!(
            plan_reconcile(existing, ProcSnapshot::Live { starttime: 0 }),
            ReconcilePlan::Stamp(edit(7, 3, 0))
        );
    }

    #[test]
    fn reconcile_changed_starttime_removes_reused() {
        assert_eq!(
            plan_reconcile(tracked(7, 3, 100), ProcSnapshot::Live { starttime: 200 }),
            ReconcilePlan::RemoveReused
        );
    }

    #[test]
    fn reconcile_matching_starttime_keeps_the_key() {
        assert_eq!(
            plan_reconcile(tracked(7, 3, 100), ProcSnapshot::Live { starttime: 100 }),
            ReconcilePlan::Keep
        );
    }

    #[test]
    fn sync_seed_absent_key_inserts_seed_and_is_fresh() {
        for starttime in [0, 40] {
            let plan = plan_sync_seed(None, &seed(10, 9, starttime));
            assert_eq!(
                plan,
                SeedPlan {
                    edit: SeedEdit::Write(edit(9, 10, starttime)),
                    fresh: true,
                    discard: false,
                }
            );
        }
    }

    #[test]
    fn sync_seed_zero_starttime_stamps_nonzero_seed() {
        let seed = seed(99, 9, 40);
        assert_eq!(
            plan_sync_seed(Some(tracked(0, 3, 0)), &seed),
            SeedPlan {
                edit: SeedEdit::Write(edit(9, 3, 40)),
                fresh: false,
                discard: false,
            }
        );
        assert_eq!(
            plan_sync_seed(Some(tracked(8, 3, 0)), &seed),
            SeedPlan {
                edit: SeedEdit::Write(edit(8, 3, 40)),
                fresh: false,
                discard: false,
            }
        );
    }

    #[test]
    fn sync_seed_zero_starttime_and_zero_seed_does_not_write() {
        assert_eq!(
            plan_sync_seed(Some(tracked(0, 3, 0)), &seed(99, 9, 0)),
            SeedPlan {
                edit: SeedEdit::Unchanged,
                fresh: false,
                discard: false,
            }
        );
    }

    #[test]
    fn sync_seed_equal_nonzero_starttime_does_not_write() {
        assert_eq!(
            plan_sync_seed(Some(tracked(8, 3, 40)), &seed(99, 9, 40)),
            SeedPlan {
                edit: SeedEdit::Unchanged,
                fresh: false,
                discard: false,
            }
        );
    }

    #[test]
    fn sync_seed_changed_starttime_replaces_including_seed_zero() {
        for starttime in [0, 77] {
            assert_eq!(
                plan_sync_seed(Some(tracked(8, 3, 40)), &seed(99, 9, starttime)),
                SeedPlan {
                    edit: SeedEdit::Write(edit(9, 99, starttime)),
                    fresh: true,
                    discard: true,
                }
            );
        }
    }

    #[test]
    fn counter_advances_only_upward() {
        assert!(!counter_advanced(0, 0));
        assert!(counter_advanced(0, 1));
        assert!(!counter_advanced(4, 4));
        assert!(counter_advanced(4, 5));
    }

    #[test]
    fn membership_denies_a_degraded_root_and_allows_unrelated() {
        assert!(!asprey_common::membership_denies(1, 0, 0));
        assert!(asprey_common::membership_denies(1, 1, 0));
        assert!(asprey_common::membership_denies(1, 0, 1));
    }

    #[test]
    fn a_degraded_root_keeps_its_files_on_a_run_that_denies_nothing() {
        assert!(!asprey_common::membership_denies(0, 1, 0));
        assert!(!asprey_common::membership_denies(0, 0, 1));
        assert!(!asprey_common::membership_denies(0, 1, 1));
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
}
