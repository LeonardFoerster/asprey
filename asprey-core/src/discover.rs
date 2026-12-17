//! Find agent processes and the tasks already descended from them.
//!
//! `/proc` is the discovery source. The kernel map then follows new forks
//! until the next scan. A scan also picks up children that existed before
//! the daemon attached.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_WALK: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub starttime: u64,
    pub comm: String,
    pub exe_base: String,
    pub cgroup: String,
    /// `read_link` of `cwd`. Empty when the link is missing or not UTF-8.
    pub cwd: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackedSeed {
    pub pid: u32,
    pub ppid: u32,
    pub root_pid: u32,
    pub starttime: u64,
    pub comm: String,
    pub exe_base: String,
    /// Session directory copied from the task. The tree keeps the root's value.
    pub cwd: String,
}

#[derive(Clone, Debug, Default)]
pub struct Selector {
    pub pids: Vec<u32>,
    pub names: Vec<String>,
    pub cgroups: Vec<String>,
    /// Executable basename must start with one of these. Empty strings do not
    /// match. `--name` does not fill this field. The agent catalog does.
    pub exe_prefixes: Vec<String>,
}

impl Selector {
    pub fn is_empty(&self) -> bool {
        self.pids.is_empty()
            && self.names.is_empty()
            && self.cgroups.is_empty()
            && self.exe_prefixes.iter().all(|prefix| prefix.is_empty())
    }

    pub fn needs_cgroup(&self) -> bool {
        self.cgroups.iter().any(|fragment| !fragment.is_empty())
    }

    pub fn matches(&self, proc: &ProcInfo) -> bool {
        if self.pids.contains(&proc.pid) {
            return true;
        }
        if self
            .names
            .iter()
            .any(|name| name == &proc.comm || name == &proc.exe_base)
        {
            return true;
        }
        if self
            .exe_prefixes
            .iter()
            .any(|prefix| !prefix.is_empty() && proc.exe_base.starts_with(prefix.as_str()))
        {
            return true;
        }
        self.cgroups
            .iter()
            .any(|fragment| !fragment.is_empty() && proc.cgroup.contains(fragment))
    }
}

/// `ppid` and `starttime` from `/proc/<pid>/stat`. `comm` may contain spaces
/// and parentheses, so the parse starts after the last `)`.
pub fn parse_proc_stat(stat: &str) -> Option<(u32, u64)> {
    let rest = stat.rsplit_once(')')?.1.trim_start();
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse().ok()?;
    // Field 22 (starttime) is 18 fields after ppid (field 4).
    let starttime = fields.nth(17)?.parse().ok()?;
    Some((ppid, starttime))
}

pub fn list_briefs(proc_root: &Path) -> Vec<ProcInfo> {
    list_briefs_with(proc_root, true, true)
}

/// Scan `/proc`, reading `cgroup` only when `selector` filters by cgroup and
/// skipping `cwd` (which is read lazily only for matched agent roots).
pub fn list_briefs_for(proc_root: &Path, selector: &Selector) -> Vec<ProcInfo> {
    list_briefs_with(proc_root, selector.needs_cgroup(), false)
}

fn list_briefs_with(proc_root: &Path, read_cgroup: bool, read_cwd: bool) -> Vec<ProcInfo> {
    let Ok(entries) = fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        if let Some(info) = read_info_with(&entry.path(), pid, read_cgroup, read_cwd) {
            out.push(info);
        }
    }
    out
}

/// Directory that holds `comm` and `stat` for this task.
///
/// Thread-group leaders live at `/proc/<pid>`. Other threads do not, so a
/// key inserted by the fork probe is looked up under `/proc/<ppid>/task/<pid>`.
/// The fork probe stores the parent's tgid in `ppid`, which is the thread's
/// thread-group id.
pub fn task_dir(proc_root: &Path, pid: u32, ppid: u32) -> Option<PathBuf> {
    let direct = proc_root.join(pid.to_string());
    if direct.is_dir() {
        return Some(direct);
    }
    if ppid != 0 {
        let task = proc_root
            .join(ppid.to_string())
            .join("task")
            .join(pid.to_string());
        if task.is_dir() {
            return Some(task);
        }
    }
    None
}

/// The text of `path`, with U+FFFD for what is not UTF-8. A process chooses
/// the bytes of its own name, and `comm` and `stat` carry them.
pub fn read_lossy(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn read_info(dir: &Path, pid: u32) -> Option<ProcInfo> {
    read_info_with(dir, pid, true, true)
}

pub fn read_info_with(
    dir: &Path,
    pid: u32,
    read_cgroup: bool,
    read_cwd_flag: bool,
) -> Option<ProcInfo> {
    let comm = read_lossy(&dir.join("comm"))?;
    let stat = read_lossy(&dir.join("stat"))?;
    let (ppid, starttime) = parse_proc_stat(&stat)?;
    let exe_base = fs::read_link(dir.join("exe"))
        .ok()
        .and_then(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_default();
    let cgroup = if read_cgroup {
        fs::read_to_string(dir.join("cgroup")).unwrap_or_default()
    } else {
        String::new()
    };
    let cwd = if read_cwd_flag {
        read_cwd_at(&dir.join("cwd"))
    } else {
        String::new()
    };
    Some(ProcInfo {
        pid,
        ppid,
        starttime,
        comm: comm.trim().to_string(),
        exe_base,
        cgroup,
        cwd,
    })
}

/// Read `/proc/<pid>/cwd` for a matched root process. Empty when missing or not UTF-8.
pub fn read_cwd(proc_root: &Path, pid: u32) -> String {
    read_cwd_at(&proc_root.join(pid.to_string()).join("cwd"))
}

fn read_cwd_at(path: &Path) -> String {
    fs::read_link(path)
        .ok()
        .and_then(|target| target.to_str().map(str::to_string))
        .unwrap_or_default()
}

/// Every listed task whose parent walk reaches a selector match.
/// `skip_pid` is never a root, so the daemon does not track itself.
pub fn select_tree(procs: &[ProcInfo], selector: &Selector, skip_pid: u32) -> Vec<TrackedSeed> {
    if selector.is_empty() {
        return Vec::new();
    }
    let by_pid: HashMap<u32, &ProcInfo> = procs.iter().map(|proc| (proc.pid, proc)).collect();
    let mut seeds = Vec::new();
    for proc in procs {
        if proc.pid == skip_pid {
            continue;
        }
        let Some(root_pid) = find_root(&by_pid, selector, skip_pid, proc.pid) else {
            continue;
        };
        seeds.push(TrackedSeed {
            pid: proc.pid,
            ppid: proc.ppid,
            root_pid,
            starttime: proc.starttime,
            comm: proc.comm.clone(),
            exe_base: proc.exe_base.clone(),
            cwd: proc.cwd.clone(),
        });
    }
    seeds.sort_by_key(|seed| seed.pid);
    seeds
}

fn find_root(
    procs: &HashMap<u32, &ProcInfo>,
    selector: &Selector,
    skip_pid: u32,
    start: u32,
) -> Option<u32> {
    let mut pid = start;
    for _ in 0..MAX_WALK {
        let proc = procs.get(&pid)?;
        if proc.pid != skip_pid && selector.matches(proc) {
            return Some(proc.pid);
        }
        if proc.ppid == 0 || proc.ppid == pid {
            return None;
        }
        pid = proc.ppid;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, ppid: u32, comm: &str) -> ProcInfo {
        ProcInfo {
            pid,
            ppid,
            starttime: 1000 + u64::from(pid),
            comm: comm.to_string(),
            exe_base: comm.to_string(),
            cgroup: "0::/user.slice/session.scope\n".to_string(),
            cwd: String::new(),
        }
    }

    #[test]
    fn read_info_follows_one_cwd_symlink_and_misses_quietly() {
        let dir = std::env::temp_dir().join(format!("asprey-cwd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("comm"), "claude\n").unwrap();
        fs::write(
            dir.join("stat"),
            "10 (claude) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1000 0\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("/home/a/work/app", dir.join("cwd")).unwrap();
        let info = read_info(&dir, 10).unwrap();
        assert_eq!(info.cwd, "/home/a/work/app");
        fs::remove_file(dir.join("cwd")).unwrap();
        let missing = read_info(&dir, 10).unwrap();
        assert!(missing.cwd.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stat_parser_handles_spaces_in_comm() {
        let stat = "42 (a) b) S 7 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 999 0";
        assert_eq!(parse_proc_stat(stat), Some((7, 999)));
    }

    #[test]
    fn select_tree_follows_existing_children_and_skips_the_daemon() {
        let mut agent = proc(10, 1, "claude");
        agent.cgroup = "0::/agent.slice\n".to_string();
        let bash = proc(11, 10, "bash");
        let git = proc(12, 11, "git");
        let other = proc(20, 1, "other");
        let daemon = proc(30, 10, "asprey");
        let procs = vec![proc(1, 0, "init"), agent, bash, git, other, daemon];
        let selector = Selector {
            names: vec!["claude".to_string()],
            ..Selector::default()
        };
        let seeds = select_tree(&procs, &selector, 30);
        let ids: Vec<u32> = seeds.iter().map(|seed| seed.pid).collect();
        assert_eq!(ids, vec![10, 11, 12]);
        assert!(seeds.iter().all(|seed| seed.root_pid == 10));
    }

    #[test]
    fn cgroup_and_pid_selectors_match() {
        let mut in_scope = proc(5, 1, "node");
        in_scope.cgroup = "0::/user.slice/session-3.scope\n".to_string();
        let outside = proc(6, 1, "node");
        let selector = Selector {
            cgroups: vec!["session-3.scope".to_string()],
            ..Selector::default()
        };
        assert!(selector.matches(&in_scope));
        assert!(!selector.matches(&outside));

        let by_pid = Selector {
            pids: vec![6],
            ..Selector::default()
        };
        assert!(by_pid.matches(&outside));
    }

    #[test]
    fn list_briefs_reads_a_fake_proc() {
        let root = std::env::temp_dir().join(format!("asprey-proc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = root.join("42");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("comm"), "claude\n").unwrap();
        fs::write(
            dir.join("stat"),
            "42 (claude) S 7 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 999 0\n",
        )
        .unwrap();
        fs::write(dir.join("cgroup"), "0::/agent.slice\n").unwrap();
        let briefs = list_briefs(&root);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(briefs.len(), 1);
        assert_eq!(briefs[0].pid, 42);
        assert_eq!(briefs[0].ppid, 7);
        assert_eq!(briefs[0].starttime, 999);
        assert_eq!(briefs[0].comm, "claude");
    }

    #[test]
    fn task_dir_finds_a_non_leader_thread() {
        let root = std::env::temp_dir().join(format!("asprey-task-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let leader = root.join("10");
        let thread = leader.join("task").join("11");
        fs::create_dir_all(&thread).unwrap();
        assert_eq!(task_dir(&root, 10, 1).unwrap(), leader);
        assert_eq!(task_dir(&root, 11, 10).unwrap(), thread);
        assert!(task_dir(&root, 11, 1).is_none());
        assert!(task_dir(&root, 99, 10).is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn list_briefs_for_skips_cgroup_and_cwd_unless_needed() {
        let root = std::env::temp_dir().join(format!("asprey-lazy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = root.join("42");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("comm"), "claude\n").unwrap();
        fs::write(
            dir.join("stat"),
            "42 (claude) S 7 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 999 0\n",
        )
        .unwrap();
        fs::write(dir.join("cgroup"), "0::/agent.slice\n").unwrap();
        std::os::unix::fs::symlink("/home/a/work/app", dir.join("cwd")).unwrap();

        let name_sel = Selector {
            names: vec!["claude".to_string()],
            ..Selector::default()
        };
        let briefs = list_briefs_for(&root, &name_sel);
        assert_eq!(briefs.len(), 1);
        assert!(briefs[0].cgroup.is_empty());
        assert!(briefs[0].cwd.is_empty());

        let cgroup_sel = Selector {
            cgroups: vec!["agent.slice".to_string()],
            ..Selector::default()
        };
        let briefs_cg = list_briefs_for(&root, &cgroup_sel);
        assert_eq!(briefs_cg.len(), 1);
        assert_eq!(briefs_cg[0].cgroup, "0::/agent.slice\n");
        assert!(briefs_cg[0].cwd.is_empty());

        assert_eq!(read_cwd(&root, 42), "/home/a/work/app");
        assert!(read_cwd(&root, 999).is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    /// A process names itself with `PR_SET_NAME`, in any bytes.
    #[test]
    fn a_comm_that_is_not_utf8_is_still_listed() {
        let dir = std::env::temp_dir().join(format!("asprey-comm-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("comm"), b"a\xff\n").unwrap();
        fs::write(
            dir.join("stat"),
            b"7 (a\xff) S 1 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 4242 0 0\n",
        )
        .unwrap();
        let info = read_info(&dir, 7);
        fs::remove_dir_all(&dir).unwrap();
        let info = info.expect("listed");
        assert_eq!((info.ppid, info.starttime), (1, 4242));
        assert_eq!(info.comm, "a\u{fffd}");
    }
}
