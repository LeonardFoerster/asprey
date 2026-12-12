//! Built-in catalog of coding agents `--auto` follows.
//!
//! A row is an exact `comm` or executable basename, plus an optional
//! basename prefix. The prefix is how a versioned leaf such as
//! `grok-9.9.9-linux-x86_64` is recognized. `agent` alone is not a row:
//! that comm is shared by unrelated programs.

use std::fs;
use std::path::Path;

use crate::discover::Selector;

/// One directory entry the caller already listed.
///
/// `link_leaf` is the file name from a single `read_link`. It is absent for a
/// regular file. The target is not resolved further.
pub struct InstallEntry {
    pub path: String,
    pub name: String,
    pub link_leaf: Option<String>,
}

/// One catalog id found on disk. The path is the directory entry, not the
/// symlink target. An install is not a tracked process.
pub struct InstalledAgent {
    pub id: &'static str,
    pub path: String,
}

struct KnownAgent {
    id: &'static str,
    names: &'static [&'static str],
    exe_prefixes: &'static [&'static str],
}

const KNOWN: &[KnownAgent] = &[
    KnownAgent {
        id: "claude-code",
        names: &["claude"],
        exe_prefixes: &[],
    },
    KnownAgent {
        id: "agy",
        names: &["agy"],
        exe_prefixes: &[],
    },
    KnownAgent {
        id: "codex",
        names: &["codex"],
        exe_prefixes: &[],
    },
    KnownAgent {
        id: "grok",
        names: &["grok"],
        exe_prefixes: &["grok-"],
    },
];

/// Append the catalog to `selector`. Existing pids, names, and cgroups stay.
pub fn include_known_agents(selector: &mut Selector) {
    for agent in KNOWN {
        selector
            .names
            .extend(agent.names.iter().map(|name| (*name).to_string()));
        selector.exe_prefixes.extend(
            agent
                .exe_prefixes
                .iter()
                .map(|prefix| (*prefix).to_string()),
        );
    }
}

/// Selector that matches only the catalog.
pub fn auto_selector() -> Selector {
    let mut selector = Selector::default();
    include_known_agents(&mut selector);
    selector
}

/// Files and symlinks in `dir`. A missing directory is an empty list.
/// Symlinks contribute one `read_link` leaf and are not canonicalized.
pub fn read_install_entries(dir: &Path) -> Vec<InstallEntry> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if !kind.is_file() && !kind.is_symlink() {
            continue;
        }
        let path = entry.path();
        let link_leaf = if kind.is_symlink() {
            fs::read_link(&path).ok().and_then(|target| {
                target
                    .file_name()
                    .and_then(|leaf| leaf.to_str())
                    .map(str::to_string)
            })
        } else {
            None
        };
        out.push(InstallEntry {
            path: path.to_string_lossy().into_owned(),
            name,
            link_leaf,
        });
    }
    out.sort_by(|left, right| left.path.cmp(&right.path));
    out
}

/// Catalog ids present in `entries`, in catalog order. The same id is returned
/// once, using the first matching entry.
pub fn installed_agents(entries: &[InstallEntry]) -> Vec<InstalledAgent> {
    let mut found = Vec::new();
    for agent in KNOWN {
        if let Some(entry) = entries.iter().find(|entry| entry_matches(agent, entry)) {
            found.push(InstalledAgent {
                id: agent.id,
                path: entry.path.clone(),
            });
        }
    }
    found
}

fn entry_matches(agent: &KnownAgent, entry: &InstallEntry) -> bool {
    if agent.names.iter().any(|name| *name == entry.name) {
        return true;
    }
    let Some(leaf) = entry.link_leaf.as_deref() else {
        return false;
    };
    if agent.names.contains(&leaf) {
        return true;
    }
    agent
        .exe_prefixes
        .iter()
        .any(|prefix| !prefix.is_empty() && leaf.starts_with(prefix))
}

/// Comma-separated catalog ids, in catalog order. The daemon logs this once.
pub fn known_agent_ids() -> String {
    KNOWN
        .iter()
        .map(|agent| agent.id)
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::*;
    use crate::discover::ProcInfo;

    fn proc(comm: &str, exe_base: &str) -> ProcInfo {
        ProcInfo {
            pid: 10,
            ppid: 1,
            starttime: 1000,
            comm: comm.to_string(),
            exe_base: exe_base.to_string(),
            cgroup: String::new(),
        }
    }

    #[test]
    fn auto_selector_is_non_empty_and_the_default_is_empty() {
        assert!(Selector::default().is_empty());
        assert!(!auto_selector().is_empty());
        assert_eq!(known_agent_ids(), "claude-code,agy,codex,grok");
    }

    #[test]
    fn claude_matches_comm_and_not_the_version_leaf() {
        let selector = auto_selector();
        assert!(selector.matches(&proc("claude", "2.1.340")));
        assert!(!selector.matches(&proc("2.1.340", "2.1.340")));
        assert!(!selector.matches(&proc("Claude", "2.1.340")));
    }

    #[test]
    fn agy_and_codex_match_and_agent_alone_does_not() {
        let selector = auto_selector();
        assert!(selector.matches(&proc("agy", "agy")));
        assert!(selector.matches(&proc("codex", "codex")));
        assert!(!selector.matches(&proc("agent", "agent")));
    }

    #[test]
    fn grok_matches_its_comm_or_a_versioned_basename() {
        let selector = auto_selector();
        assert!(selector.matches(&proc("grok", "grok")));
        assert!(selector.matches(&proc("agent", "grok-9.9.9-linux-x86_64")));
        assert!(!selector.matches(&proc("grokker", "grokker")));
        assert!(!selector.matches(&proc("other", "grokker")));
    }

    #[test]
    fn auto_keeps_an_explicit_pid() {
        let mut selector = Selector {
            pids: vec![4],
            ..Selector::default()
        };
        include_known_agents(&mut selector);
        let mut by_pid = proc("other", "other");
        by_pid.pid = 4;
        assert!(selector.matches(&by_pid));
        assert!(selector.matches(&proc("codex", "other")));
    }

    #[test]
    fn reports_installed_agents_from_a_fake_directory() {
        let dir = std::env::temp_dir().join(format!("asprey-install-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let _cleanup = DirGuard(&dir);

        std::os::unix::fs::symlink("2.1.340", dir.join("claude")).unwrap();
        fs::write(dir.join("2.1.340"), b"").unwrap();
        fs::write(dir.join("agy"), b"").unwrap();
        std::os::unix::fs::symlink("grok-9.9.9-linux-x86_64", dir.join("agent")).unwrap();

        let found = installed_agents(&read_install_entries(&dir));
        let ids: Vec<_> = found.iter().map(|agent| agent.id).collect();
        assert_eq!(ids, vec!["claude-code", "agy", "grok"]);
        assert!(found[0].path.ends_with("/claude"), "{}", found[0].path);
        assert!(found[2].path.ends_with("/agent"), "{}", found[2].path);

        let unrelated = dir.join("unrelated");
        fs::create_dir_all(&unrelated).unwrap();
        std::os::unix::fs::symlink("helper", unrelated.join("agent")).unwrap();
        assert!(installed_agents(&read_install_entries(&unrelated)).is_empty());
    }

    #[test]
    fn the_same_installed_id_is_reported_once() {
        let entries = [
            InstallEntry {
                path: "/opt/agents/grok".to_string(),
                name: "grok".to_string(),
                link_leaf: None,
            },
            InstallEntry {
                path: "/opt/agents/agent".to_string(),
                name: "agent".to_string(),
                link_leaf: Some("grok-9.9.9-linux-x86_64".to_string()),
            },
        ];
        let found = installed_agents(&entries);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "grok");
        assert_eq!(found[0].path, "/opt/agents/grok");
    }

    struct DirGuard<'a>(&'a Path);

    impl Drop for DirGuard<'_> {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(self.0);
        }
    }
}
