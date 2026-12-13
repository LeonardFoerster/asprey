//! Built-in catalog of coding agents `--auto` follows.
//!
//! A row is an exact `comm` or executable basename, plus an optional
//! basename prefix. The prefix is how a versioned leaf such as
//! `grok-9.9.9-linux-x86_64` is recognized. `agent` alone is not a row:
//! that comm is shared by unrelated programs.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::discover::Selector;

/// Path the boot run reads when `auto` is on. A selector flag does not open it.
pub const AGENTS_CONFIG_PATH: &str = "/etc/asprey/agents.json";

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
    KnownAgent {
        id: "cursor",
        names: &["cursor", "cursor-agent"],
        exe_prefixes: &[],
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

/// One row in [`AGENTS_CONFIG_PATH`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentEntry {
    pub id: String,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub exe_prefixes: Vec<String>,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
}

fn enabled_by_default() -> bool {
    true
}

/// The agents file. `agents` may be empty.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentFile {
    #[serde(default)]
    pub agents: Vec<AgentEntry>,
}

/// Parse and check one agents file. The caller refuses to attach on `Err`.
pub fn parse_agents(text: &str) -> Result<AgentFile, String> {
    let file = serde_json::from_str::<AgentFile>(text).map_err(|err| err.to_string())?;
    let mut seen = Vec::new();
    for agent in &file.agents {
        if agent.id.is_empty() {
            return Err("agent id is empty".to_string());
        }
        if seen.iter().any(|id| id == &agent.id) {
            return Err(format!("duplicate agent id \"{}\"", agent.id));
        }
        seen.push(agent.id.clone());
        if agent.names.is_empty() && agent.exe_prefixes.is_empty() {
            return Err(format!(
                "agent \"{}\" needs a name or an executable prefix",
                agent.id
            ));
        }
        if agent.names.iter().any(|name| name.is_empty())
            || agent.exe_prefixes.iter().any(|prefix| prefix.is_empty())
        {
            return Err(format!("agent \"{}\" has an empty name", agent.id));
        }
    }
    Ok(file)
}

pub fn agents_to_json(file: &AgentFile) -> String {
    serde_json::to_string_pretty(file).expect("agent file is json")
}

/// One row per catalog id present in `entries`, in catalog order.
pub fn seed_agents(entries: &[InstallEntry]) -> AgentFile {
    AgentFile {
        agents: installed_agents(entries)
            .into_iter()
            .filter_map(|found| catalog_entry(found.id))
            .collect(),
    }
}

/// Append catalog ids that are installed and not already in `file`.
/// Existing names, prefixes, and `enabled` stay as the user left them.
pub fn merge_installed(file: &AgentFile, installed: &[InstalledAgent]) -> (AgentFile, bool) {
    let mut agents = file.agents.clone();
    let mut changed = false;
    for found in installed {
        if agents.iter().any(|agent| agent.id == found.id) {
            continue;
        }
        let Some(entry) = catalog_entry(found.id) else {
            continue;
        };
        agents.push(entry);
        changed = true;
    }
    (AgentFile { agents }, changed)
}

fn catalog_entry(id: &str) -> Option<AgentEntry> {
    let known = KNOWN.iter().find(|agent| agent.id == id)?;
    Some(AgentEntry {
        id: known.id.to_string(),
        names: known.names.iter().map(|name| (*name).to_string()).collect(),
        exe_prefixes: known
            .exe_prefixes
            .iter()
            .map(|prefix| (*prefix).to_string())
            .collect(),
        enabled: true,
    })
}

/// Enabled rows replace the compiled catalog for one boot run.
pub fn apply_agent_file(selector: &mut Selector, file: &AgentFile) {
    for agent in file.agents.iter().filter(|agent| agent.enabled) {
        selector.names.extend(agent.names.iter().cloned());
        selector
            .exe_prefixes
            .extend(agent.exe_prefixes.iter().cloned());
    }
}

/// Enabled ids in file order. The boot run logs this instead of the catalog.
pub fn enabled_agent_ids(file: &AgentFile) -> String {
    file.agents
        .iter()
        .filter(|agent| agent.enabled)
        .map(|agent| agent.id.as_str())
        .collect::<Vec<_>>()
        .join(",")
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
            cwd: String::new(),
        }
    }

    #[test]
    fn auto_selector_is_non_empty_and_the_default_is_empty() {
        assert!(Selector::default().is_empty());
        assert!(!auto_selector().is_empty());
        assert_eq!(known_agent_ids(), "claude-code,agy,codex,grok,cursor");
    }

    #[test]
    fn cursor_matches_its_names_and_generic_comms_do_not() {
        let selector = auto_selector();
        assert!(selector.matches(&proc("cursor", "other")));
        assert!(selector.matches(&proc("other", "cursor")));
        assert!(selector.matches(&proc("cursor-agent", "cursor-agent")));
        assert!(selector.matches(&proc("other", "cursor-agent")));
        assert!(!selector.matches(&proc("agent", "agent")));
        assert!(!selector.matches(&proc("node", "node")));
        assert!(!selector.matches(&proc("python", "python")));
        assert!(!selector.matches(&proc("cursor-agent-extra", "cursor-agent-extra")));

        let entries = [
            InstallEntry {
                path: "/opt/bin/cursor".to_string(),
                name: "cursor".to_string(),
                link_leaf: None,
            },
            InstallEntry {
                path: "/opt/bin/cursor-agent".to_string(),
                name: "cursor-agent".to_string(),
                link_leaf: None,
            },
        ];
        let found = installed_agents(&entries);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "cursor");
        assert_eq!(found[0].path, "/opt/bin/cursor");
        let seeded = seed_agents(&entries);
        assert_eq!(
            seeded.agents[0].names,
            vec!["cursor".to_string(), "cursor-agent".to_string()]
        );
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

    #[test]
    fn agents_file_parses_and_rejects_a_bad_row() {
        let text = r#"{"agents":[{"id":"claude-code","names":["claude"],"exe_prefixes":[],"enabled":true}]}"#;
        let file = parse_agents(text).unwrap();
        assert_eq!(file.agents[0].id, "claude-code");
        assert!(file.agents[0].enabled);

        let omitted = r#"{"agents":[{"id":"cursor","names":["cursor"]}]}"#;
        assert!(parse_agents(omitted).unwrap().agents[0].enabled);

        let duplicate = r#"{"agents":[{"id":"cursor","names":["cursor"]},{"id":"cursor","names":["cursor-agent"]}]}"#;
        assert!(parse_agents(duplicate).unwrap_err().contains("duplicate"));

        let empty = r#"{"agents":[{"id":"cursor"}]}"#;
        assert!(parse_agents(empty).unwrap_err().contains("name"));

        let unknown = r#"{"agents":[{"id":"cursor","names":["cursor"],"extra":1}]}"#;
        let err = parse_agents(unknown).unwrap_err();
        assert!(err.contains("extra") || err.contains("unknown"), "{err}");
    }

    #[test]
    fn merge_appends_a_new_install_and_keeps_a_disabled_custom_row() {
        let file = parse_agents(
            r#"{"agents":[{"id":"cursor","names":["cursor","cursor-agent"],"enabled":true},{"id":"claude-code","names":["claude"],"enabled":false}]}"#,
        )
        .unwrap();
        let installed = [
            InstalledAgent {
                id: "claude-code",
                path: "/usr/bin/claude".to_string(),
            },
            InstalledAgent {
                id: "codex",
                path: "/usr/bin/codex".to_string(),
            },
        ];
        let (merged, changed) = merge_installed(&file, &installed);
        assert!(changed);
        assert_eq!(
            merged.agents[0].names,
            vec!["cursor".to_string(), "cursor-agent".to_string()]
        );
        assert!(!merged.agents[1].enabled);
        assert_eq!(merged.agents[2].id, "codex");
        assert_eq!(merged.agents[2].names, vec!["codex".to_string()]);

        let (again, changed) = merge_installed(&merged, &installed);
        assert!(!changed);
        assert_eq!(again.agents.len(), merged.agents.len());

        let mut selector = Selector::default();
        apply_agent_file(&mut selector, &merged);
        assert!(!selector.matches(&proc("claude", "claude")));
        assert!(selector.matches(&proc("cursor", "other")));
        assert!(selector.matches(&proc("cursor-agent", "cursor-agent")));
        assert!(selector.matches(&proc("codex", "other")));
        assert!(!selector.matches(&proc("agy", "agy")));
        assert_eq!(enabled_agent_ids(&merged), "cursor,codex");
    }

    struct DirGuard<'a>(&'a Path);

    impl Drop for DirGuard<'_> {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(self.0);
        }
    }
}
