//! In-memory process tree. The kernel map is the source of attribution;
//! this mirror exists so a log line can show the chain back to the agent.
//!
//! Fork and exit events can arrive out of order: the ring buffer is per-CPU,
//! and a short-lived child often exits on a different CPU from the parent's
//! fork. Each event carries `bpf_ktime_get_ns`. A birth whose timestamp is
//! not newer than the death already recorded for that pid fills in lineage
//! and stays dead. A birth newer than that death is a reused pid and replaces
//! the node. Timestamps of zero carry no order; they never resurrect a task.
//!
//! `ppid` is the parent recorded at fork (or the first `/proc` sample). After
//! the parent exits the kernel re-parents the child, and a later `/proc`
//! sample would point ancestry at init. The lineage parent is kept. The new
//! parent is stored once so the daemon can log the re-parent.

use std::collections::{HashMap, HashSet};

const MAX_NODES: usize = 4096;
const MAX_WALK: usize = 32;
/// Dead tasks that are not ancestors of a live task. Kept briefly so a
/// reordered fork can still fill in the chain, then dropped.
const MAX_DEAD_LEAVES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskNode {
    pub pid: u32,
    pub ppid: u32,
    pub root_pid: u32,
    pub comm: String,
    pub exe: String,
    pub alive: bool,
    /// `bpf_ktime` of the birth that created this life. Zero if unknown.
    pub born_ns: u64,
    /// `bpf_ktime` of the exit, or of the `/proc` scan that noticed it was gone.
    pub died_ns: u64,
    /// Parent currently reported by `/proc` when it differs from [`Self::ppid`].
    pub reparent_ppid: u32,
    /// Session directory. Set on the root from `/proc/<pid>/cwd`. Empty on a child.
    pub cwd: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreeUpdate {
    Fork {
        pid: u32,
        ppid: u32,
        root_pid: u32,
        comm: String,
    },
    Exec {
        pid: u32,
        ppid: u32,
        root_pid: u32,
        comm: String,
        exe: String,
    },
    Exit {
        pid: u32,
    },
    Reparent {
        pid: u32,
        lineage_ppid: u32,
        current_ppid: u32,
    },
    Reuse {
        pid: u32,
    },
    /// `/proc` replaced the comm recorded at fork (still the parent's name).
    Comm {
        pid: u32,
        comm: String,
    },
    /// First sight of a pid via open or connect, before its fork event.
    Seen {
        pid: u32,
        ppid: u32,
        root_pid: u32,
        comm: String,
    },
    Pruned {
        pid: u32,
    },
}

/// One new task. Grouped so `insert_birth` stays within the argument limit.
struct Birth<'a> {
    ts_ns: u64,
    pid: u32,
    ppid: u32,
    root_pid: u32,
    comm: &'a str,
    exe: &'a str,
    reason: &'a str,
}

#[derive(Clone, Debug, Default)]
pub struct ProcTree {
    nodes: HashMap<u32, TaskNode>,
}

impl ProcTree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn alive_len(&self) -> usize {
        self.nodes.values().filter(|node| node.alive).count()
    }

    pub fn get(&self, pid: u32) -> Option<&TaskNode> {
        self.nodes.get(&pid)
    }

    /// Every node, alive or dead. The agent board groups these by root.
    pub fn tasks(&self) -> impl Iterator<Item = &TaskNode> {
        self.nodes.values()
    }

    /// Session directory recorded for the root. Empty when that node is missing.
    pub fn session_cwd(&self, root_pid: u32) -> &str {
        self.nodes
            .get(&root_pid)
            .map(|node| node.cwd.as_str())
            .unwrap_or("")
    }

    /// Store the session directory on a root. A child pid is left unchanged.
    pub fn set_session_cwd(&mut self, pid: u32, cwd: &str) {
        if let Some(node) = self.nodes.get_mut(&pid)
            && node.root_pid == pid
        {
            node.cwd = cwd.to_string();
        }
    }

    pub fn upsert_root(&mut self, pid: u32, ppid: u32, comm: &str, exe: &str) -> Vec<TreeUpdate> {
        self.nodes.insert(
            pid,
            TaskNode {
                pid,
                ppid,
                root_pid: pid,
                comm: comm.to_string(),
                exe: exe.to_string(),
                alive: true,
                born_ns: 0,
                died_ns: 0,
                reparent_ppid: 0,
                cwd: String::new(),
            },
        );
        let mut updates = vec![TreeUpdate::Fork {
            pid,
            ppid,
            root_pid: pid,
            comm: comm.to_string(),
        }];
        updates.extend(self.prune(MAX_NODES));
        updates
    }

    pub fn observe_fork(
        &mut self,
        ts_ns: u64,
        child: u32,
        ppid: u32,
        root: u32,
        comm: &str,
    ) -> Vec<TreeUpdate> {
        let root_pid = self.root_of(ppid, root);
        if let Some(existing) = self.nodes.get(&child) {
            if existing.alive {
                return self.refresh_live(child, ppid, root_pid, comm, "", ts_ns);
            }
            if is_new_life(existing.died_ns, ts_ns) {
                let mut updates = vec![TreeUpdate::Reuse { pid: child }];
                updates.extend(self.insert_birth(Birth {
                    ts_ns,
                    pid: child,
                    ppid,
                    root_pid,
                    comm,
                    exe: "",
                    reason: "fork",
                }));
                return updates;
            }
            return self.fill_dead(child, ppid, root_pid, comm, "");
        }
        self.insert_birth(Birth {
            ts_ns,
            pid: child,
            ppid,
            root_pid,
            comm,
            exe: "",
            reason: "fork",
        })
    }

    pub fn observe_exec(
        &mut self,
        ts_ns: u64,
        pid: u32,
        ppid: u32,
        root: u32,
        comm: &str,
        exe: &str,
    ) -> Vec<TreeUpdate> {
        let root_pid = self.root_of(ppid, root);
        if let Some(existing) = self.nodes.get(&pid) {
            if existing.alive {
                return self.apply_exec(pid, ppid, root_pid, comm, exe, ts_ns);
            }
            if is_new_life(existing.died_ns, ts_ns) {
                let mut updates = vec![TreeUpdate::Reuse { pid }];
                updates.extend(self.insert_birth(Birth {
                    ts_ns,
                    pid,
                    ppid,
                    root_pid,
                    comm,
                    exe,
                    reason: "exec",
                }));
                return updates;
            }
            return self.fill_dead(pid, ppid, root_pid, comm, exe);
        }
        // Exec with no fork: the process was the one we attached to, or the
        // fork event has not been read yet. A later exit with an earlier
        // timestamp keeps this node dead via `fill_dead` / the exit path.
        self.insert_birth(Birth {
            ts_ns,
            pid,
            ppid,
            root_pid,
            comm,
            exe,
            reason: "exec",
        })
    }

    /// Remember a task we saw do something before its fork event arrived.
    /// Does not resurrect a pid that has already exited.
    pub fn ensure(
        &mut self,
        ts_ns: u64,
        pid: u32,
        ppid: u32,
        root: u32,
        comm: &str,
    ) -> Vec<TreeUpdate> {
        match self.nodes.get(&pid) {
            Some(node) if node.alive => Vec::new(),
            Some(node) if is_new_life(node.died_ns, ts_ns) => {
                let root_pid = self.root_of(ppid, root);
                let mut updates = vec![TreeUpdate::Reuse { pid }];
                updates.extend(self.insert_birth(Birth {
                    ts_ns,
                    pid,
                    ppid,
                    root_pid,
                    comm,
                    exe: "",
                    reason: "event",
                }));
                updates
            }
            Some(_) => Vec::new(),
            None => {
                let root_pid = self.root_of(ppid, root);
                self.insert_birth(Birth {
                    ts_ns,
                    pid,
                    ppid,
                    root_pid,
                    comm,
                    exe: "",
                    reason: "event",
                })
            }
        }
    }

    /// Insert a task discovered from `/proc`, or refresh `comm` if it is
    /// already known. An exec path already stored on the node is left as it
    /// is; `/proc` discovery only has the executable basename.
    pub fn note_task(
        &mut self,
        pid: u32,
        ppid: u32,
        root: u32,
        comm: &str,
        exe: &str,
    ) -> Vec<TreeUpdate> {
        if self.nodes.contains_key(&pid) {
            return self.note_existing(pid, ppid, root, comm, exe);
        }
        if pid == root {
            let mut updates = self.upsert_root(pid, ppid, comm, exe);
            // upsert_root reports a fork-shaped insert. Discovery is not a fork.
            if let Some(TreeUpdate::Fork { .. }) = updates.first() {
                updates.remove(0);
            }
            return updates;
        }
        let mut updates = self.observe_fork(0, pid, ppid, root, comm);
        if !exe.is_empty()
            && let Some(node) = self.nodes.get_mut(&pid)
            && node.exe.is_empty()
        {
            node.exe = exe.to_string();
        }
        // A `/proc` sample is not a fork event. Drop the fork-shaped record
        // so the daemon does not log a birth that already happened.
        updates.retain(|update| !matches!(update, TreeUpdate::Fork { .. }));
        updates
    }

    pub fn observe_exit(
        &mut self,
        ts_ns: u64,
        pid: u32,
        ppid: u32,
        root: u32,
        comm: &str,
    ) -> Vec<TreeUpdate> {
        let state = self.nodes.get(&pid).map(|node| (node.alive, node.born_ns));
        let root_pid = self.root_of(ppid, root);
        match state {
            // Exit from the previous life of a reused pid.
            Some((true, born_ns)) if born_ns != 0 && ts_ns != 0 && ts_ns < born_ns => Vec::new(),
            // Already dead. Do not move `died_ns` forward: a scan clock is
            // later than the exit, and a reused pid is compared against the
            // original exit time.
            Some((false, _)) => self.fill_dead(pid, ppid, root_pid, comm, ""),
            None => {
                self.nodes.insert(
                    pid,
                    TaskNode {
                        pid,
                        ppid,
                        root_pid,
                        comm: comm.to_string(),
                        exe: String::new(),
                        alive: false,
                        born_ns: 0,
                        died_ns: ts_ns,
                        reparent_ppid: 0,
                        cwd: String::new(),
                    },
                );
                let mut updates = vec![TreeUpdate::Exit { pid }];
                updates.extend(self.prune(MAX_NODES));
                updates
            }
            Some((true, _)) => {
                let node = self.nodes.get_mut(&pid).expect("checked above");
                node.alive = false;
                if ts_ns != 0 {
                    node.died_ns = ts_ns;
                }
                if node.ppid == 0 && ppid != 0 {
                    node.ppid = ppid;
                }
                if node.root_pid == 0 && root_pid != 0 {
                    node.root_pid = root_pid;
                }
                if node.comm.is_empty() && !comm.is_empty() {
                    node.comm = comm.to_string();
                }
                let mut updates = vec![TreeUpdate::Exit { pid }];
                updates.extend(self.prune(MAX_NODES));
                updates
            }
        }
    }

    /// Drop a pid that was reused. The next `note_task` starts a new node,
    /// so the previous exec path cannot leak onto the new task.
    pub fn discard(&mut self, pid: u32) -> Vec<TreeUpdate> {
        if self.nodes.remove(&pid).is_some() {
            vec![TreeUpdate::Reuse { pid }]
        } else {
            Vec::new()
        }
    }

    /// Root-first chain `pid:comm/pid:comm`. Stops at the recorded root.
    /// Walks the lineage parent, not the re-parent recorded from `/proc`.
    pub fn ancestry(&self, pid: u32) -> String {
        let mut chain = Vec::new();
        let mut current = pid;
        for _ in 0..MAX_WALK {
            let Some(node) = self.nodes.get(&current) else {
                break;
            };
            chain.push(format!("{}:{}", node.pid, sanitize(&node.comm)));
            if node.pid == node.root_pid || node.ppid == 0 || node.ppid == node.pid {
                break;
            }
            current = node.ppid;
        }
        chain.reverse();
        chain.join("/")
    }

    /// Drop dead tasks that no live task still needs as an ancestor.
    pub fn prune(&mut self, max_nodes: usize) -> Vec<TreeUpdate> {
        let mut updates = Vec::new();
        loop {
            let keep = self.lineage_of_live();
            let mut leaves: Vec<(u64, u32)> = self
                .nodes
                .values()
                .filter(|node| !keep.contains(&node.pid))
                .map(|node| (node.died_ns, node.pid))
                .collect();
            if leaves.is_empty() {
                break;
            }
            let over_cap = self.nodes.len() > max_nodes;
            let over_dead = leaves.len() > MAX_DEAD_LEAVES;
            if !over_cap && !over_dead {
                break;
            }
            leaves.sort_unstable();
            let Some((_, victim)) = leaves.first().copied() else {
                break;
            };
            self.nodes.remove(&victim);
            updates.push(TreeUpdate::Pruned { pid: victim });
        }
        updates
    }

    fn note_existing(
        &mut self,
        pid: u32,
        ppid: u32,
        root: u32,
        comm: &str,
        exe: &str,
    ) -> Vec<TreeUpdate> {
        let mut updates = Vec::new();
        let Some(node) = self.nodes.get_mut(&pid) else {
            return updates;
        };
        if !comm.is_empty() && node.comm != comm {
            node.comm = comm.to_string();
            updates.push(TreeUpdate::Comm {
                pid,
                comm: comm.to_string(),
            });
        }
        if node.exe.is_empty() && !exe.is_empty() {
            node.exe = exe.to_string();
        }
        if node.root_pid == 0 && root != 0 {
            node.root_pid = if pid == root { pid } else { root };
        }
        if node.ppid == 0 && ppid != 0 {
            node.ppid = ppid;
        } else if ppid != 0 && node.ppid != 0 && ppid != node.ppid && node.reparent_ppid != ppid {
            // Keep `ppid` as the fork parent. `/proc` now names whoever
            // inherited the child (init, or a subreaper).
            node.reparent_ppid = ppid;
            let lineage_ppid = node.ppid;
            updates.push(TreeUpdate::Reparent {
                pid,
                lineage_ppid,
                current_ppid: ppid,
            });
        }
        updates
    }

    fn apply_exec(
        &mut self,
        pid: u32,
        ppid: u32,
        root_pid: u32,
        comm: &str,
        exe: &str,
        ts_ns: u64,
    ) -> Vec<TreeUpdate> {
        let node = self.nodes.get_mut(&pid).expect("caller checked");
        if node.born_ns == 0 && ts_ns != 0 {
            node.born_ns = ts_ns;
        }
        if node.ppid == 0 && ppid != 0 {
            node.ppid = ppid;
        }
        if node.root_pid == 0 && root_pid != 0 {
            node.root_pid = root_pid;
        }
        if !comm.is_empty() {
            node.comm = comm.to_string();
        }
        node.exe = exe.to_string();
        node.alive = true;
        vec![TreeUpdate::Exec {
            pid,
            ppid: node.ppid,
            root_pid: node.root_pid,
            comm: node.comm.clone(),
            exe: exe.to_string(),
        }]
    }

    fn refresh_live(
        &mut self,
        pid: u32,
        ppid: u32,
        root_pid: u32,
        comm: &str,
        exe: &str,
        ts_ns: u64,
    ) -> Vec<TreeUpdate> {
        let node = self.nodes.get_mut(&pid).expect("caller checked");
        if node.born_ns == 0 && ts_ns != 0 {
            node.born_ns = ts_ns;
        }
        if node.ppid == 0 && ppid != 0 {
            node.ppid = ppid;
        }
        if node.root_pid == 0 && root_pid != 0 {
            node.root_pid = root_pid;
        }
        if node.comm.is_empty() && !comm.is_empty() {
            node.comm = comm.to_string();
        }
        if node.exe.is_empty() && !exe.is_empty() {
            node.exe = exe.to_string();
        }
        Vec::new()
    }

    /// A birth event for a pid that has already exited. Record lineage if
    /// the exit arrived first, and do not mark the task alive again.
    fn fill_dead(
        &mut self,
        pid: u32,
        ppid: u32,
        root_pid: u32,
        comm: &str,
        exe: &str,
    ) -> Vec<TreeUpdate> {
        let node = self.nodes.get_mut(&pid).expect("caller checked");
        if node.ppid == 0 && ppid != 0 {
            node.ppid = ppid;
        }
        if node.root_pid == 0 && root_pid != 0 {
            node.root_pid = root_pid;
        }
        if node.comm.is_empty() && !comm.is_empty() {
            node.comm = comm.to_string();
        }
        if node.exe.is_empty() && !exe.is_empty() {
            node.exe = exe.to_string();
        }
        node.alive = false;
        Vec::new()
    }

    fn insert_birth(&mut self, birth: Birth<'_>) -> Vec<TreeUpdate> {
        let Birth {
            ts_ns,
            pid,
            ppid,
            root_pid,
            comm,
            exe,
            reason,
        } = birth;
        self.nodes.insert(
            pid,
            TaskNode {
                pid,
                ppid,
                root_pid,
                comm: comm.to_string(),
                exe: exe.to_string(),
                alive: true,
                born_ns: ts_ns,
                died_ns: 0,
                reparent_ppid: 0,
                cwd: String::new(),
            },
        );
        let update = match reason {
            "exec" => TreeUpdate::Exec {
                pid,
                ppid,
                root_pid,
                comm: comm.to_string(),
                exe: exe.to_string(),
            },
            "fork" => TreeUpdate::Fork {
                pid,
                ppid,
                root_pid,
                comm: comm.to_string(),
            },
            _ => TreeUpdate::Seen {
                pid,
                ppid,
                root_pid,
                comm: comm.to_string(),
            },
        };
        let mut updates = vec![update];
        updates.extend(self.prune(MAX_NODES));
        updates
    }

    fn root_of(&self, ppid: u32, fallback: u32) -> u32 {
        self.nodes
            .get(&ppid)
            .map(|parent| parent.root_pid)
            .filter(|root| *root != 0)
            .unwrap_or(fallback)
    }

    fn lineage_of_live(&self) -> HashSet<u32> {
        let mut keep = HashSet::new();
        for node in self.nodes.values() {
            if !node.alive {
                continue;
            }
            let mut current = node.pid;
            for _ in 0..MAX_WALK {
                if !keep.insert(current) {
                    break;
                }
                let Some(next) = self.nodes.get(&current) else {
                    break;
                };
                if next.ppid == 0 || next.ppid == current {
                    break;
                }
                current = next.ppid;
            }
        }
        keep
    }
}

/// A later timestamp is a new occupant of this pid. Equal timestamps are not:
/// fork and exit of one task can share a clock reading only in tests, and a
/// reused pid's birth is strictly after the previous exit.
fn is_new_life(died_ns: u64, ts_ns: u64) -> bool {
    died_ns != 0 && ts_ns > died_ns
}

fn sanitize(comm: &str) -> String {
    comm.chars()
        .map(|ch| {
            if ch.is_control() || ch == '/' || ch == '"' {
                '_'
            } else {
                ch
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fork_keeps_the_agent_root() {
        let mut tree = ProcTree::new();
        tree.upsert_root(10, 1, "claude", "/usr/bin/claude");
        tree.observe_fork(100, 11, 10, 10, "bash");
        tree.observe_fork(200, 12, 11, 10, "git");
        assert_eq!(tree.get(12).unwrap().root_pid, 10);
        assert_eq!(tree.ancestry(12), "10:claude/11:bash/12:git");
    }

    #[test]
    fn exec_updates_comm_and_exit_keeps_the_node() {
        let mut tree = ProcTree::new();
        tree.upsert_root(10, 1, "bash", "");
        tree.observe_exec(50, 10, 1, 10, "curl", "/usr/bin/curl");
        tree.observe_exit(80, 10, 1, 10, "curl");
        let node = tree.get(10).unwrap();
        assert_eq!(node.comm, "curl");
        assert!(!node.alive);
        assert_eq!(node.exe, "/usr/bin/curl");
        assert_eq!(tree.ancestry(10), "10:curl");
    }

    #[test]
    fn exec_without_fork_inserts_the_task() {
        let mut tree = ProcTree::new();
        tree.upsert_root(10, 1, "claude", "");
        let updates = tree.observe_exec(40, 11, 10, 10, "git", "/usr/bin/git");
        assert!(matches!(updates[0], TreeUpdate::Exec { pid: 11, .. }));
        assert_eq!(tree.get(11).unwrap().root_pid, 10);
        assert_eq!(tree.ancestry(11), "10:claude/11:git");
        assert!(tree.get(11).unwrap().alive);
    }

    #[test]
    fn exit_before_fork_stays_dead_and_keeps_lineage() {
        let mut tree = ProcTree::new();
        tree.upsert_root(10, 1, "claude", "");
        tree.observe_exit(200, 11, 10, 10, "");
        tree.observe_fork(100, 11, 10, 10, "bash");
        let node = tree.get(11).unwrap();
        assert!(!node.alive);
        assert_eq!(node.comm, "bash");
        assert_eq!(node.died_ns, 200);
        assert_eq!(tree.ancestry(11), "10:claude/11:bash");
        assert_eq!(tree.alive_len(), 1);
    }

    #[test]
    fn fork_after_exit_with_a_later_timestamp_is_pid_reuse() {
        let mut tree = ProcTree::new();
        tree.observe_fork(100, 11, 10, 10, "old");
        tree.observe_exit(150, 11, 10, 10, "old");
        let updates = tree.observe_fork(300, 11, 10, 10, "new");
        assert!(
            updates
                .iter()
                .any(|update| matches!(update, TreeUpdate::Reuse { pid: 11 }))
        );
        let node = tree.get(11).unwrap();
        assert!(node.alive);
        assert_eq!(node.comm, "new");
        assert_eq!(node.born_ns, 300);
        assert_eq!(node.died_ns, 0);
    }

    #[test]
    fn stale_exit_does_not_kill_the_new_life() {
        let mut tree = ProcTree::new();
        tree.observe_fork(300, 11, 10, 10, "new");
        let updates = tree.observe_exit(100, 11, 10, 10, "old");
        assert!(updates.is_empty());
        assert!(tree.get(11).unwrap().alive);
        assert_eq!(tree.get(11).unwrap().comm, "new");
    }

    #[test]
    fn reparent_keeps_the_fork_parent() {
        let mut tree = ProcTree::new();
        tree.upsert_root(10, 1, "claude", "");
        tree.observe_fork(100, 11, 10, 10, "bash");
        tree.observe_exit(150, 11, 10, 10, "bash");
        tree.observe_fork(120, 12, 11, 10, "git");
        let updates = tree.note_task(12, 1, 10, "git", "");
        assert_eq!(
            updates,
            vec![TreeUpdate::Reparent {
                pid: 12,
                lineage_ppid: 11,
                current_ppid: 1,
            }]
        );
        let node = tree.get(12).unwrap();
        assert_eq!(node.ppid, 11);
        assert_eq!(node.reparent_ppid, 1);
        assert_eq!(tree.ancestry(12), "10:claude/11:bash/12:git");
        assert!(tree.note_task(12, 1, 10, "git", "").is_empty());
    }

    #[test]
    fn ancestry_stops_on_a_cycle() {
        let mut tree = ProcTree::new();
        tree.observe_fork(1, 1, 2, 9, "a");
        tree.observe_fork(2, 2, 1, 9, "b");
        let chain = tree.ancestry(1);
        assert!(chain.starts_with("2:b/1:a") || chain.starts_with("1:a"));
        assert!(chain.len() < 200);
    }

    #[test]
    fn note_task_refreshes_comm_and_keeps_a_recorded_exec_path() {
        let mut tree = ProcTree::new();
        tree.observe_fork(10, 11, 10, 10, "claude");
        tree.observe_exec(20, 11, 10, 10, "bash", "/usr/bin/bash");
        tree.note_task(11, 10, 10, "bash", "bash");
        let node = tree.get(11).unwrap();
        assert_eq!(node.comm, "bash");
        assert_eq!(node.exe, "/usr/bin/bash");
        let updates = tree.note_task(11, 10, 10, "git", "");
        assert_eq!(
            updates,
            vec![TreeUpdate::Comm {
                pid: 11,
                comm: "git".to_string(),
            }]
        );
        assert_eq!(tree.get(11).unwrap().comm, "git");
        assert_eq!(tree.get(11).unwrap().exe, "/usr/bin/bash");
    }

    #[test]
    fn prune_drops_dead_leaves_and_keeps_dead_ancestors() {
        let mut tree = ProcTree::new();
        tree.upsert_root(1, 0, "agent", "");
        tree.observe_fork(10, 2, 1, 1, "dead-parent");
        tree.observe_fork(20, 3, 2, 1, "live-child");
        tree.observe_fork(30, 4, 1, 1, "dead-leaf");
        tree.observe_exit(40, 2, 1, 1, "dead-parent");
        tree.observe_exit(50, 4, 1, 1, "dead-leaf");
        tree.prune(2);
        assert!(tree.get(2).is_some(), "dead parent of a live task stays");
        assert!(tree.get(3).is_some());
        assert!(tree.get(4).is_none(), "unreferenced dead leaf goes");
    }

    #[test]
    fn prune_keeps_a_dead_grandparent_of_a_live_task() {
        let mut tree = ProcTree::new();
        tree.upsert_root(1, 0, "agent", "");
        tree.observe_fork(10, 2, 1, 1, "grand");
        tree.observe_fork(20, 3, 2, 1, "parent");
        tree.observe_fork(30, 4, 3, 1, "child");
        tree.observe_exit(40, 2, 1, 1, "grand");
        tree.observe_exit(50, 3, 2, 1, "parent");
        tree.prune(1);
        assert!(tree.get(2).is_some());
        assert!(tree.get(3).is_some());
        assert!(tree.get(4).is_some());
        assert_eq!(tree.ancestry(4), "1:agent/2:grand/3:parent/4:child");
    }

    #[test]
    fn session_cwd_stays_on_the_root_when_a_child_is_recorded() {
        let mut tree = ProcTree::new();
        tree.note_task(10, 1, 10, "claude", "claude");
        tree.set_session_cwd(10, "/home/a/work/app");
        tree.note_task(11, 10, 10, "bash", "");
        tree.set_session_cwd(11, "/tmp");
        assert_eq!(tree.session_cwd(10), "/home/a/work/app");
        assert!(tree.session_cwd(11).is_empty());
        tree.set_session_cwd(10, "/home/a/work/other");
        assert_eq!(tree.session_cwd(10), "/home/a/work/other");
    }
}
