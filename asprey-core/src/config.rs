//! Boot file and the choice between that file, the example, and the command line.
//!
//! A start with no selector flag reads [`BOOT_CONFIG_PATH`]. A missing file
//! uses [`EXAMPLE_CONFIG`]. An unreadable or invalid file refuses to attach.
//! A start that already passes `--pid`, `--name`, `--cgroup`, or `--auto`
//! ignores both, so a one-off command keeps today's defaults. Bool flags can
//! only force a value on. Timer flags are `Option` so an omitted flag does not
//! replace a number from the file.

use std::path::PathBuf;

use serde::Deserialize;
use serde::de::{self, Deserializer};

use asprey_common::{DENY_KEY_LEN, MAX_DENY_COMPONENTS};

use crate::exceptions::{ProjectException, validate_exceptions};
use crate::identity::sha256_hex;
use crate::observe::EmitMode;
use crate::policy::Policy;
use crate::rules::{ComponentRule, DetectionActions, FileRule, MAX_FILE_RULES, RuleAction};

/// Path the daemon reads when the command line has no selector flag.
pub const BOOT_CONFIG_PATH: &str = "/etc/asprey/config.yml";

/// Repo example, compiled into the binary. Used when [`BOOT_CONFIG_PATH`] is missing.
pub const EXAMPLE_CONFIG: &str = include_str!("../../configs/example.yml");

const DEFAULT_DISCOVER_MS: u64 = 1000;
const DEFAULT_STATS_MS: u64 = 5000;
const DEFAULT_STATUS_MS: u64 = 200;
const DEFAULT_STATUS_IDLE_MS: u64 = 2000;
const DEFAULT_STATUS_HOLD_MS: u64 = 5000;

/// One parsed boot file. Omitted keys take the defaults below, not the
/// built-in policy lists. A present `policy` section adds to those lists, as
/// [`PolicyDraft`] describes.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    #[serde(default)]
    pub auto: bool,
    #[serde(default)]
    pub pid: Vec<u32>,
    #[serde(default)]
    pub name: Vec<String>,
    #[serde(default)]
    pub cgroup: Vec<String>,
    #[serde(default)]
    pub alerts_only: bool,
    #[serde(default)]
    pub all_events: bool,
    #[serde(default)]
    pub enforce: bool,
    #[serde(default)]
    pub status: bool,
    #[serde(default)]
    pub log_file: Option<PathBuf>,
    #[serde(default)]
    pub discover_ms: Option<u64>,
    #[serde(default)]
    pub stats_ms: Option<u64>,
    #[serde(default)]
    pub status_ms: Option<u64>,
    #[serde(default)]
    pub status_idle_ms: Option<u64>,
    #[serde(default)]
    pub status_hold_ms: Option<u64>,
    /// The lists after the merge, not the section as written.
    #[serde(default, deserialize_with = "deserialize_policy")]
    pub policy: Option<Policy>,
    /// One component and one action. Omitted or empty matches nothing. It
    /// does not fall back to the built-in component names.
    #[serde(default)]
    pub rules: Vec<ComponentRule>,
    /// Userspace path or basename. Omitted or empty matches nothing.
    /// `deny` is valid when `path` has no `/` and fits a `DENY_COMP` key.
    /// A path that contains `/` stays `log` or `kill`.
    #[serde(default)]
    pub files: Vec<FileRule>,
    /// One action per detection class. Absent keeps `rules`. Mutually
    /// exclusive with a non-empty `rules` list. `files` still applies.
    #[serde(default, deserialize_with = "deserialize_actions")]
    pub actions: Option<DetectionActions>,
    /// Project directories where `.env` names are not refused.
    #[serde(default)]
    pub exceptions: Vec<ProjectException>,
}

/// YAML shape for `policy`. Its lists are added to [`Policy::builtin`], so a
/// list that is left out keeps every built-in entry. Protecting less takes
/// `remove` or `replace`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDraft {
    /// Use only what this section lists.
    #[serde(default)]
    replace: bool,
    /// Built-in entries to drop, by list name.
    #[serde(default)]
    remove: Option<Policy>,
    #[serde(default)]
    sensitive_components: Vec<String>,
    #[serde(default)]
    sensitive_component_prefixes: Vec<String>,
    #[serde(default)]
    sensitive_basenames: Vec<String>,
    #[serde(default)]
    sensitive_suffixes: Vec<String>,
    #[serde(default)]
    sensitive_component_paths: Vec<String>,
    #[serde(default)]
    alert_exec_basenames: Vec<String>,
    #[serde(default)]
    metadata_addrs: Vec<String>,
    #[serde(default)]
    unusual_ports: Vec<u16>,
}

fn deserialize_policy<'de, D>(deserializer: D) -> Result<Option<Policy>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<PolicyDraft>::deserialize(deserializer)?
        .map(finish_policy)
        .transpose()
        .map_err(de::Error::custom)
}

fn finish_policy(draft: PolicyDraft) -> Result<Policy, String> {
    let listed = Policy {
        sensitive_components: draft.sensitive_components,
        sensitive_component_prefixes: draft.sensitive_component_prefixes,
        sensitive_basenames: draft.sensitive_basenames,
        sensitive_suffixes: draft.sensitive_suffixes,
        sensitive_component_paths: draft.sensitive_component_paths,
        alert_exec_basenames: draft.alert_exec_basenames,
        metadata_addrs: draft.metadata_addrs,
        unusual_ports: draft.unusual_ports,
    };
    if draft.replace {
        if draft.remove.is_some() {
            return Err("policy.replace and policy.remove cannot both be set".to_string());
        }
        return Ok(listed);
    }
    let mut policy = Policy::builtin();
    let remove = draft.remove.as_ref();
    macro_rules! merge {
        ($($list:ident),+) => {$(
            for entry in remove.map_or(&[][..], |remove| &remove.$list) {
                let Some(at) = policy.$list.iter().position(|have| have == entry) else {
                    return Err(format!(
                        "policy.remove.{}: {entry} is not a built-in entry",
                        stringify!($list)
                    ));
                };
                policy.$list.remove(at);
            }
            for entry in listed.$list {
                if !policy.$list.contains(&entry) {
                    policy.$list.push(entry);
                }
            }
        )+};
    }
    merge!(
        sensitive_components,
        sensitive_component_prefixes,
        sensitive_basenames,
        sensitive_suffixes,
        sensitive_component_paths,
        alert_exec_basenames,
        metadata_addrs,
        unusual_ports
    );
    Ok(policy)
}

/// YAML shape for `actions`. Missing keys are reported by [`finish_actions`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionsDraft {
    #[serde(default)]
    sensitive_components: Option<RuleAction>,
    #[serde(default)]
    sensitive_component_prefixes: Option<RuleAction>,
    #[serde(default)]
    sensitive_basenames: Option<RuleAction>,
    #[serde(default)]
    sensitive_suffixes: Option<RuleAction>,
    #[serde(default)]
    sensitive_component_paths: Option<RuleAction>,
    #[serde(default)]
    unexpected_exec: Option<RuleAction>,
    #[serde(default)]
    metadata_endpoint: Option<RuleAction>,
    #[serde(default)]
    unusual_connect: Option<RuleAction>,
}

fn deserialize_actions<'de, D>(deserializer: D) -> Result<Option<DetectionActions>, D::Error>
where
    D: Deserializer<'de>,
{
    let draft = Option::<ActionsDraft>::deserialize(deserializer)?;
    match draft {
        None => Ok(None),
        Some(draft) => finish_actions(draft).map(Some).map_err(de::Error::custom),
    }
}

fn finish_actions(draft: ActionsDraft) -> Result<DetectionActions, String> {
    Ok(DetectionActions {
        sensitive_components: required_action("sensitive_components", draft.sensitive_components)?,
        sensitive_component_prefixes: required_action(
            "sensitive_component_prefixes",
            draft.sensitive_component_prefixes,
        )?,
        sensitive_basenames: required_action("sensitive_basenames", draft.sensitive_basenames)?,
        sensitive_suffixes: required_action("sensitive_suffixes", draft.sensitive_suffixes)?,
        sensitive_component_paths: required_action(
            "sensitive_component_paths",
            draft.sensitive_component_paths,
        )?,
        unexpected_exec: action_not_deny("unexpected_exec", draft.unexpected_exec)?,
        metadata_endpoint: action_not_deny("metadata_endpoint", draft.metadata_endpoint)?,
        unusual_connect: action_not_deny("unusual_connect", draft.unusual_connect)?,
    })
}

fn required_action(name: &str, value: Option<RuleAction>) -> Result<RuleAction, String> {
    value.ok_or_else(|| format!("actions.{name} is required"))
}

fn action_not_deny(name: &str, value: Option<RuleAction>) -> Result<RuleAction, String> {
    let action = required_action(name, value)?;
    if action == RuleAction::Deny {
        return Err(format!(
            "actions.{name} cannot be deny; deny applies to the sensitive_ classes only"
        ));
    }
    Ok(action)
}

/// Flags that were actually passed. Absent bools are false. Absent timers
/// are `None`, which means "use the file, or the historical default".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlagSet {
    pub selector_present: bool,
    pub pids: Vec<u32>,
    pub names: Vec<String>,
    pub cgroups: Vec<String>,
    pub auto: bool,
    pub enforce: bool,
    pub status: bool,
    pub alerts_only: bool,
    pub all_events: bool,
    pub log_file: Option<PathBuf>,
    pub policy_path: Option<PathBuf>,
    pub discover_ms: Option<u64>,
    pub stats_ms: Option<u64>,
    pub status_ms: Option<u64>,
    pub status_idle_ms: Option<u64>,
    pub status_hold_ms: Option<u64>,
}

/// Where the policy lists come from after flags and the file are combined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicySource {
    Builtin,
    Inline(Policy),
    Path(PathBuf),
}

/// The run the daemon should start. Timer floors are applied by the daemon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedRun {
    pub pids: Vec<u32>,
    pub names: Vec<String>,
    pub cgroups: Vec<String>,
    pub auto: bool,
    pub enforce: bool,
    pub status: bool,
    pub emit: EmitMode,
    pub log_file: Option<PathBuf>,
    pub policy: PolicySource,
    /// Boot-file rules, or empty when a selector flag ignored the file.
    pub rules: Vec<ComponentRule>,
    /// Boot-file file list, or empty when a selector flag ignored the file.
    pub files: Vec<FileRule>,
    /// Class map from the boot file, or `None` when the file was ignored
    /// or the key was omitted.
    pub actions: Option<DetectionActions>,
    pub exceptions: Vec<ProjectException>,
    pub discover_ms: u64,
    pub stats_ms: u64,
    pub status_ms: u64,
    pub status_idle_ms: u64,
    pub status_hold_ms: u64,
}

/// Boot file the daemon will resolve. `from_example` is set when the machine
/// file was missing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedBoot {
    pub config: FileConfig,
    pub from_example: bool,
    /// Lowercase hex SHA-256 of the text `parse_config` saw.
    pub boot_sha256: String,
}

pub fn parse_config(text: &str) -> Result<FileConfig, String> {
    let config = serde_saphyr::from_str::<FileConfig>(text).map_err(|err| err.to_string())?;
    validate_rules(&config.rules)?;
    validate_files(&config.files)?;
    validate_exceptions(&config.exceptions)?;
    if config.actions.is_some() && !config.rules.is_empty() {
        return Err("actions and rules cannot both be set".to_string());
    }
    Ok(config)
}

/// Turn a read of [`BOOT_CONFIG_PATH`] into a config. `NotFound` selects the
/// example. Any other read error, and a file that does not parse, refuses.
pub fn load_boot_config(read: std::io::Result<String>) -> Result<LoadedBoot, String> {
    match read {
        Ok(text) => {
            let boot_sha256 = sha256_hex(text.as_bytes());
            parse_config(&text)
                .map(|config| LoadedBoot {
                    config,
                    from_example: false,
                    boot_sha256,
                })
                .map_err(|err| format!("parse {BOOT_CONFIG_PATH}: {err}. Refusing to attach"))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(LoadedBoot {
            config: example_config(),
            from_example: true,
            boot_sha256: sha256_hex(EXAMPLE_CONFIG.as_bytes()),
        }),
        Err(err) => Err(format!(
            "read {BOOT_CONFIG_PATH}: {err}. Refusing to attach"
        )),
    }
}

/// Parse `text`, then write `dest_dir/config.yml`.
///
/// A parse error writes nothing. The directory is `fchmod`ed to `0700` and
/// the file fd to `0600`, including when those inodes already existed.
/// `create` modes are not enough: umask and an existing inode keep the old
/// mode.
pub fn install_boot_file(text: &str, dest_dir: &std::path::Path) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    // `File::set_permissions` is `fchmod` on the open fd. This nightly has
    // no `std::os::unix::fs::fchmod`. chmod-by-path would race and would
    // not tighten an inode that already existed.
    fn fchmod_mode(file: &std::fs::File, mode: u32, what: &std::path::Path) -> Result<(), String> {
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(|err| format!("fchmod {}: {err}", what.display()))
    }

    parse_config(text)?;
    if !dest_dir.exists() {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(false)
            .create(dest_dir)
            .map_err(|err| format!("create {}: {err}", dest_dir.display()))?;
    }
    let dir = std::fs::File::open(dest_dir)
        .map_err(|err| format!("open {}: {err}", dest_dir.display()))?;
    fchmod_mode(&dir, 0o700, dest_dir)?;
    let path = dest_dir.join("config.yml");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .map_err(|err| format!("open {}: {err}", path.display()))?;
    file.write_all(text.as_bytes())
        .map_err(|err| format!("write {}: {err}", path.display()))?;
    fchmod_mode(&file, 0o600, &path)?;
    Ok(())
}

fn example_config() -> FileConfig {
    parse_config(EXAMPLE_CONFIG).expect("configs/example.yml")
}

pub fn resolve(file: Option<FileConfig>, flags: FlagSet) -> Result<ResolvedRun, String> {
    if flags.selector_present {
        // The boot file and its actions are skipped here, so `--enforce`
        // alone would log `enforce=on` over an empty rule list.
        if flags.enforce && flags.policy_path.is_none() {
            return Err(
                "enforce requires a policy source: a selector flag skips the boot file, so add --policy. Refusing to attach"
                    .to_string(),
            );
        }
        return finish(false, flags_only(flags));
    }
    let file = file.unwrap_or_else(example_config);
    finish(true, from_file(file, flags))
}

fn flags_only(flags: FlagSet) -> ResolvedRun {
    ResolvedRun {
        pids: flags.pids,
        names: flags.names,
        cgroups: flags.cgroups,
        auto: flags.auto,
        enforce: flags.enforce,
        status: flags.status,
        emit: emit_mode(flags.alerts_only, flags.all_events),
        log_file: flags.log_file,
        policy: policy_source(None, flags.policy_path),
        rules: Vec::new(),
        files: Vec::new(),
        actions: None,
        exceptions: Vec::new(),
        discover_ms: flags.discover_ms.unwrap_or(DEFAULT_DISCOVER_MS),
        stats_ms: flags.stats_ms.unwrap_or(DEFAULT_STATS_MS),
        status_ms: flags.status_ms.unwrap_or(DEFAULT_STATUS_MS),
        status_idle_ms: flags.status_idle_ms.unwrap_or(DEFAULT_STATUS_IDLE_MS),
        status_hold_ms: flags.status_hold_ms.unwrap_or(DEFAULT_STATUS_HOLD_MS),
    }
}

fn from_file(file: FileConfig, flags: FlagSet) -> ResolvedRun {
    let (alerts_only, all_events) = if flags.alerts_only || flags.all_events {
        (flags.alerts_only, flags.all_events)
    } else {
        (file.alerts_only, file.all_events)
    };
    ResolvedRun {
        pids: if flags.pids.is_empty() {
            file.pid
        } else {
            flags.pids
        },
        names: if flags.names.is_empty() {
            file.name
        } else {
            flags.names
        },
        cgroups: if flags.cgroups.is_empty() {
            file.cgroup
        } else {
            flags.cgroups
        },
        auto: flags.auto || file.auto,
        enforce: flags.enforce || file.enforce,
        status: flags.status || file.status,
        emit: emit_mode(alerts_only, all_events),
        log_file: flags.log_file.or(file.log_file),
        policy: policy_source(file.policy, flags.policy_path),
        rules: file.rules,
        files: file.files,
        actions: file.actions,
        exceptions: file.exceptions,
        discover_ms: flags
            .discover_ms
            .or(file.discover_ms)
            .unwrap_or(DEFAULT_DISCOVER_MS),
        stats_ms: flags.stats_ms.or(file.stats_ms).unwrap_or(DEFAULT_STATS_MS),
        status_ms: flags
            .status_ms
            .or(file.status_ms)
            .unwrap_or(DEFAULT_STATUS_MS),
        status_idle_ms: flags
            .status_idle_ms
            .or(file.status_idle_ms)
            .unwrap_or(DEFAULT_STATUS_IDLE_MS),
        status_hold_ms: flags
            .status_hold_ms
            .or(file.status_hold_ms)
            .unwrap_or(DEFAULT_STATUS_HOLD_MS),
    }
}

fn finish(from_file: bool, run: ResolvedRun) -> Result<ResolvedRun, String> {
    if run.pids.contains(&0) {
        return Err("--pid 0 is not a process".to_string());
    }
    if run.names.iter().any(|name| name.is_empty())
        || run.cgroups.iter().any(|cgroup| cgroup.is_empty())
    {
        return Err("--name and --cgroup values must be non-empty".to_string());
    }
    if run.pids.is_empty() && run.names.is_empty() && run.cgroups.is_empty() && !run.auto {
        if from_file {
            return Err("config selector is empty; set auto, pid, name, or cgroup".to_string());
        }
        return Err("pass at least one of --pid, --name, --cgroup, or --auto".to_string());
    }
    Ok(run)
}

fn emit_mode(alerts_only: bool, all_events: bool) -> EmitMode {
    if alerts_only {
        EmitMode::AlertsOnly
    } else if all_events {
        EmitMode::All
    } else {
        EmitMode::Default
    }
}

fn validate_files(files: &[FileRule]) -> Result<(), String> {
    if files.len() > MAX_FILE_RULES {
        return Err(format!(
            "files list has {} entries; the cap is {MAX_FILE_RULES}",
            files.len()
        ));
    }
    for (index, file) in files.iter().enumerate() {
        if file.path.is_empty() {
            return Err("file path \"\" is empty".to_string());
        }
        if file.path == "." || file.path == ".." {
            return Err(format!("file path \"{}\" is not a file", file.path));
        }
        if file.action == RuleAction::Deny {
            if file.path.contains('/') {
                return Err(format!(
                    "file path \"{}\" cannot deny; a path with '/' is not a component key",
                    file.path
                ));
            }
            if file.path.len() > DENY_KEY_LEN - 1 {
                return Err(format!(
                    "file path \"{}\" is longer than {} bytes",
                    file.path,
                    DENY_KEY_LEN - 1
                ));
            }
        }
        if files[..index]
            .iter()
            .any(|earlier| earlier.path == file.path)
        {
            return Err(format!("duplicate file path \"{}\"", file.path));
        }
    }
    Ok(())
}

fn validate_rules(rules: &[ComponentRule]) -> Result<(), String> {
    if rules.len() > MAX_DENY_COMPONENTS as usize {
        return Err(format!(
            "rules list has {} entries; the cap is {MAX_DENY_COMPONENTS}",
            rules.len()
        ));
    }
    for (index, rule) in rules.iter().enumerate() {
        validate_rule_path(&rule.path)?;
        if rules[..index]
            .iter()
            .any(|earlier| earlier.path == rule.path)
        {
            return Err(format!("duplicate rule path \"{}\"", rule.path));
        }
    }
    Ok(())
}

fn validate_rule_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("rule path \"\" is empty".to_string());
    }
    if path.contains('/') {
        return Err(format!("rule path \"{path}\" contains '/'"));
    }
    if path == "." || path == ".." {
        return Err(format!("rule path \"{path}\" is not a component"));
    }
    // The map key is the component plus a trailing NUL.
    if path.len() > DENY_KEY_LEN - 1 {
        return Err(format!(
            "rule path \"{path}\" is longer than {} bytes",
            DENY_KEY_LEN - 1
        ));
    }
    Ok(())
}

fn policy_source(inline: Option<Policy>, path: Option<PathBuf>) -> PolicySource {
    if let Some(path) = path {
        return PolicySource::Path(path);
    }
    match inline {
        Some(policy) => PolicySource::Inline(policy),
        None => PolicySource::Builtin,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use asprey_common::{KIND_CONNECT, KIND_EXEC, KIND_OPEN};

    use super::*;
    use crate::enforce::{EnforceAction, enforcement_action};
    use crate::policy::ALERT_SENSITIVE_PATH;
    use crate::rules::{RuleAction, deny_names, resolve_action, resolve_event};
    use crate::sha256_hex;

    fn shipped_text() -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../configs/config.yml");
        fs::read_to_string(path).expect("configs/config.yml")
    }

    fn selector_flags() -> FlagSet {
        FlagSet {
            selector_present: true,
            pids: vec![10],
            ..FlagSet::default()
        }
    }

    #[test]
    fn shipped_file_follows_the_catalog_and_enforces() {
        let config = parse_config(&shipped_text()).unwrap();
        assert!(config.auto);
        assert!(config.alerts_only);
        assert!(config.enforce);
        assert_eq!(
            config.log_file.as_deref(),
            Some(Path::new("/var/log/asprey/events.json"))
        );
        assert_eq!(config.policy.as_ref(), Some(&Policy::builtin()));
        assert!(!config.status);
        let paths = [
            ".ssh",
            ".aws",
            ".gnupg",
            ".netrc",
            ".kube",
            ".docker",
            ".azure",
            ".password-store",
            ".secrets",
        ];
        let key_files = [
            "id_rsa",
            "id_dsa",
            "id_ecdsa",
            "id_ed25519",
            ".netrc",
            ".pgpass",
            ".npmrc",
            ".pypirc",
            ".git-credentials",
            ".htpasswd",
            "kubeconfig",
            "service-account.json",
        ];
        assert_eq!(config.files.len(), key_files.len());
        for (file, path) in config.files.iter().zip(key_files.iter().copied()) {
            assert_eq!(file.path, path);
            assert_eq!(file.action, RuleAction::Deny);
        }
        assert!(config.rules.is_empty());
        let actions = config.actions.expect("actions");
        assert_eq!(actions.sensitive_components, RuleAction::Deny);
        assert_eq!(actions.sensitive_component_prefixes, RuleAction::Deny);
        assert_eq!(actions.sensitive_basenames, RuleAction::Deny);
        assert_eq!(actions.sensitive_suffixes, RuleAction::Deny);
        assert_eq!(actions.sensitive_component_paths, RuleAction::Deny);
        assert_eq!(actions.unexpected_exec, RuleAction::Log);
        assert_eq!(actions.metadata_endpoint, RuleAction::Log);
        assert_eq!(actions.unusual_connect, RuleAction::Log);
        let policy = config.policy.as_ref().unwrap();
        let names = deny_names(
            policy,
            config.actions.as_ref(),
            &config.rules,
            &config.files,
        )
        .unwrap();
        let mut expected: Vec<String> = paths.iter().map(|path| (*path).to_string()).collect();
        for name in &policy.sensitive_basenames {
            if !expected.iter().any(|have| have == name) {
                expected.push(name.clone());
            }
        }
        for path in key_files {
            if !expected.iter().any(|name| name == path) {
                expected.push((*path).to_string());
            }
        }
        assert_eq!(names, expected);
        assert!(names.iter().any(|name| name == "credentials"));
        assert!(names.iter().any(|name| name == "secrets.json"));
        assert!(names.iter().any(|name| name == ".envrc"));
        assert!(!names.iter().any(|name| name == ".env"));
        assert_eq!(
            names
                .iter()
                .filter(|name| name.as_str() == ".netrc")
                .count(),
            1
        );
        assert!(!names.iter().any(|name| name.contains('/')));
        let run = resolve(Some(config.clone()), FlagSet::default()).unwrap();
        assert!(run.auto);
        assert!(run.enforce);
        assert_eq!(run.emit, EmitMode::AlertsOnly);
        assert_eq!(run.policy, PolicySource::Inline(Policy::builtin()));
        assert!(run.rules.is_empty());
        assert_eq!(run.actions, config.actions);
    }

    #[test]
    fn shipped_actions_decide_each_class() {
        let cases = [
            (
                KIND_OPEN,
                "/home/a/.ssh/config",
                Some(RuleAction::Deny),
                "sensitive_components",
            ),
            (
                KIND_OPEN,
                "/home/a/.ssh/id_ed25519",
                Some(RuleAction::Deny),
                "sensitive_components",
            ),
            (
                KIND_OPEN,
                "/tmp/id_ed25519",
                Some(RuleAction::Deny),
                "sensitive_basenames",
            ),
            (
                KIND_OPEN,
                "/tmp/kubeconfig",
                Some(RuleAction::Deny),
                "sensitive_basenames",
            ),
            (
                KIND_OPEN,
                "/tmp/credentials",
                Some(RuleAction::Deny),
                "sensitive_basenames",
            ),
            (
                KIND_OPEN,
                "/tmp/secrets.json",
                Some(RuleAction::Deny),
                "sensitive_basenames",
            ),
            (
                KIND_OPEN,
                "/home/a/app/.env.local",
                Some(RuleAction::Deny),
                "sensitive_component_prefixes",
            ),
            (
                KIND_OPEN,
                "/etc/shadow",
                Some(RuleAction::Log),
                "sensitive_suffixes",
            ),
            (
                KIND_OPEN,
                "/etc/sudoers.d/90-cloud",
                Some(RuleAction::Log),
                "sensitive_suffixes",
            ),
            (
                KIND_OPEN,
                "/home/a/.config/gh/hosts.yml",
                Some(RuleAction::Log),
                "sensitive_component_paths",
            ),
            (
                KIND_EXEC,
                "/usr/bin/nmap",
                Some(RuleAction::Log),
                "unexpected_exec",
            ),
            (
                KIND_CONNECT,
                "169.254.169.254:80",
                Some(RuleAction::Log),
                "metadata_endpoint",
            ),
            (
                KIND_CONNECT,
                "127.0.0.1:4444",
                Some(RuleAction::Log),
                "unusual_connect",
            ),
            (KIND_CONNECT, "127.0.0.1:9", None, ""),
        ];
        for (kind, target, action, class) in cases {
            let decision = shipped_decision(kind, target);
            assert_eq!(decision.action, action, "{target}");
            assert_eq!(decision.rule, class, "{target}");
            assert_eq!(
                enforcement_action(decision.action),
                action
                    .filter(|action| *action == RuleAction::Kill)
                    .map(|_| EnforceAction::Terminate),
                "{target}"
            );
        }
    }

    fn shipped_decision(kind: u32, target: &str) -> crate::rules::RuleDecision {
        let config = parse_config(&shipped_text()).unwrap();
        let policy = config.policy.clone().unwrap();
        let hit = policy.detection_hit(kind, target);
        resolve_event(
            kind,
            target,
            hit,
            config.actions.as_ref(),
            &config.rules,
            &config.files,
        )
    }

    #[test]
    fn shipped_policy_matches_builtin() {
        // Read with `replace`, or the merge would hide a missing entry.
        let listed = |text: &str| text.replace("\npolicy:\n", "\npolicy:\n  replace: true\n");
        let example = parse_config(&listed(EXAMPLE_CONFIG)).unwrap();
        let shipped = parse_config(&listed(&shipped_text())).unwrap();
        assert_eq!(example.policy.as_ref(), Some(&Policy::builtin()));
        assert_eq!(shipped.policy.as_ref(), Some(&Policy::builtin()));
        assert_eq!(example, shipped);
        let omitted = resolve(
            Some(parse_config("auto: true\n").unwrap()),
            FlagSet::default(),
        )
        .unwrap();
        assert_eq!(omitted.policy, PolicySource::Builtin);
    }

    #[test]
    fn selector_flag_ignores_rules_and_enforce() {
        let text = "\
enforce: true
rules:
  - path: .ssh
    action: deny
";
        let config = parse_config(text).unwrap();
        assert_eq!(config.rules[0].action, RuleAction::Deny);
        let run = resolve(Some(config), selector_flags()).unwrap();
        assert!(run.rules.is_empty());
        assert!(!run.enforce);
    }

    #[test]
    fn omitted_or_empty_rules_stay_empty() {
        let small = parse_config("auto: true\n").unwrap();
        assert!(small.rules.is_empty());
        let run = resolve(Some(small), FlagSet::default()).unwrap();
        assert!(run.rules.is_empty());

        let empty = parse_config("auto: true\nrules: []\n").unwrap();
        assert!(empty.rules.is_empty());
        let run = resolve(Some(empty), FlagSet::default()).unwrap();
        assert!(run.rules.is_empty());
    }

    #[test]
    fn invalid_rules_name_the_bad_value() {
        let cases = [
            (
                "auto: true\nrules:\n  - path: .ssh\n    action: deny\n  - path: .ssh\n    action: log\n",
                ".ssh",
            ),
            (
                "auto: true\nrules:\n  - path: \"\"\n    action: deny\n",
                "\"\"",
            ),
            (
                "auto: true\nrules:\n  - path: /home/a/secrets\n    action: deny\n",
                "/home/a/secrets",
            ),
            (
                "auto: true\nrules:\n  - path: \".\"\n    action: deny\n",
                "\".\"",
            ),
            (
                "auto: true\nrules:\n  - path: \"..\"\n    action: deny\n",
                "\"..\"",
            ),
            (
                "auto: true\nrules:\n  - path: .ssh\n    action: bounce\n",
                "bounce",
            ),
            (
                "auto: true\nrules:\n  - path: .ssh\n    action: deny\n    glob: 1\n",
                "glob",
            ),
            ("auto: true\nrules:\n  - action: deny\n", "path"),
            ("auto: true\nrules:\n  - path: .ssh\n", "action"),
        ];
        for (text, bad) in cases {
            let err = parse_config(text).unwrap_err();
            assert!(err.contains(bad), "missing {bad} in {err}");
        }

        let ok = "a".repeat(31);
        let text = format!("auto: true\nrules:\n  - path: {ok}\n    action: log\n");
        let config = parse_config(&text).unwrap();
        assert_eq!(config.rules[0].path, ok);
        assert_eq!(config.rules[0].action, RuleAction::Log);

        let bad = "b".repeat(32);
        let text = format!("auto: true\nrules:\n  - path: {bad}\n    action: deny\n");
        let err = parse_config(&text).unwrap_err();
        assert!(err.contains(&bad), "{err}");

        let mut over = String::from("auto: true\nrules:\n");
        for index in 0..=64 {
            over.push_str(&format!("  - path: c{index}\n    action: log\n"));
        }
        let err = parse_config(&over).unwrap_err();
        assert!(err.contains("64"), "{err}");

        let text = "auto: true\nrules:\n  - path: work\n    action: kill\n";
        let config = parse_config(text).unwrap();
        assert_eq!(config.rules[0].action, RuleAction::Kill);
    }

    #[test]
    fn files_list_accepts_dozens_and_rejects_deny() {
        let mut text = String::from("auto: true\nfiles:\n");
        for index in 0..40 {
            text.push_str(&format!("  - path: /home/a/file{index}\n    action: log\n"));
        }
        let config = parse_config(&text).unwrap();
        assert_eq!(config.files.len(), 40);
        let run = resolve(Some(config), selector_flags()).unwrap();
        assert!(run.files.is_empty());

        let mut over = String::from("auto: true\nfiles:\n");
        for index in 0..=MAX_FILE_RULES {
            over.push_str(&format!("  - path: /home/a/f{index}\n    action: log\n"));
        }
        let err = parse_config(&over).unwrap_err();
        assert!(err.contains("256"), "{err}");

        let err = parse_config(
            "auto: true\nfiles:\n  - path: /home/a/.ssh/id_ed25519\n    action: deny\n",
        )
        .unwrap_err();
        assert!(err.contains("cannot deny"), "{err}");
        assert!(err.contains('/'), "{err}");

        let bare =
            parse_config("auto: true\nfiles:\n  - path: id_ed25519\n    action: deny\n").unwrap();
        assert_eq!(bare.files[0].action, RuleAction::Deny);
        let ok = "a".repeat(31);
        let parsed = parse_config(&format!(
            "auto: true\nfiles:\n  - path: {ok}\n    action: deny\n"
        ))
        .unwrap();
        assert_eq!(parsed.files[0].path, ok);
        let long = "b".repeat(32);
        let err = parse_config(&format!(
            "auto: true\nfiles:\n  - path: {long}\n    action: deny\n"
        ))
        .unwrap_err();
        assert!(err.contains(&long), "{err}");
        let logged = parse_config(&format!(
            "auto: true\nfiles:\n  - path: {long}\n    action: log\n"
        ))
        .unwrap();
        assert_eq!(logged.files[0].action, RuleAction::Log);

        let err = parse_config(
            "auto: true\nfiles:\n  - path: /home/a/x\n    action: log\n  - path: /home/a/x\n    action: kill\n",
        )
        .unwrap_err();
        assert!(err.contains("duplicate"), "{err}");
    }

    #[test]
    fn policy_components_do_not_become_rules() {
        let text = "\
auto: true
policy:
  replace: true
  sensitive_components: [\".ssh\"]
rules:
  - path: work
    action: kill
";
        let config = parse_config(text).unwrap();
        assert!(config.rules.iter().all(|rule| rule.path != ".ssh"));
        let run = resolve(Some(config), FlagSet::default()).unwrap();
        assert_eq!(
            resolve_action("/home/a/.ssh/config", &run.rules, false),
            None
        );
        match run.policy {
            PolicySource::Inline(policy) => {
                assert_eq!(policy.sensitive_components, vec![".ssh".to_string()]);
                assert!(policy.sensitive_basenames.is_empty());
            }
            other => panic!("expected inline policy, got {other:?}"),
        }
    }

    #[test]
    fn unknown_key_is_rejected() {
        let err = parse_config("auto: true\nextra: 1\n").unwrap_err();
        assert!(err.contains("extra"), "{err}");
    }

    fn policy_of(text: &str) -> Policy {
        parse_config(text).unwrap().policy.unwrap()
    }

    #[test]
    fn policy_section_adds_to_the_builtin_lists() {
        let text = "auto: true\npolicy:\n  sensitive_components: [vault, .ssh]\n  unusual_ports: [9001, 4444]\n";
        let mut wanted = Policy::builtin();
        wanted.sensitive_components.push("vault".to_string());
        wanted.unusual_ports.push(9001);
        // Lists that are left out keep their entries, and nothing is twice.
        assert_eq!(policy_of(text), wanted);
    }

    #[test]
    fn policy_replace_keeps_only_what_the_file_lists() {
        let inline = policy_of("policy:\n  replace: true\n  sensitive_basenames: [only-this]\n");
        assert_eq!(inline.sensitive_basenames, vec!["only-this".to_string()]);
        assert!(inline.sensitive_components.is_empty());
        assert!(!inline.path_is_sensitive_for_test("/home/a/.ssh/config"));
    }

    #[test]
    fn policy_remove_drops_exactly_the_named_entries() {
        let text =
            "policy:\n  remove:\n    sensitive_components: [.docker]\n    unusual_ports: [1337]\n";
        let mut wanted = Policy::builtin();
        wanted.sensitive_components.retain(|name| name != ".docker");
        wanted.unusual_ports.retain(|port| *port != 1337);
        assert_eq!(policy_of(text), wanted);
    }

    #[test]
    fn policy_remove_of_a_name_that_is_not_built_in_is_an_error() {
        let err =
            parse_config("policy:\n  remove:\n    sensitive_components: [.dokcer]\n").unwrap_err();
        assert!(err.contains(".dokcer"), "{err}");
        assert!(err.contains("sensitive_components"), "{err}");
    }

    /// With `replace` there is nothing built in to remove from.
    #[test]
    fn policy_replace_and_remove_cannot_both_be_set() {
        let text = "policy:\n  replace: true\n  remove:\n    sensitive_components: [.ssh]\n";
        let err = parse_config(text).unwrap_err();
        assert!(err.contains("replace"), "{err}");
    }

    #[test]
    fn policy_section_rejects_an_unknown_key() {
        let err = parse_config("policy:\n  sensitive_component: [x]\n").unwrap_err();
        assert!(err.contains("sensitive_component"), "{err}");
    }

    #[test]
    fn omitted_policy_means_builtin() {
        let run = resolve(
            Some(parse_config("auto: true\n").unwrap()),
            FlagSet::default(),
        )
        .unwrap();
        assert_eq!(run.policy, PolicySource::Builtin);
    }

    #[test]
    fn empty_selector_fails() {
        let err = resolve(Some(parse_config("{}\n").unwrap()), FlagSet::default()).unwrap_err();
        assert!(err.contains("config selector is empty"), "{err}");
    }

    #[test]
    fn missing_boot_file_uses_the_example() {
        let missing = std::io::Error::new(std::io::ErrorKind::NotFound, "absent");
        let loaded = load_boot_config(Err(missing)).unwrap();
        assert!(loaded.from_example);
        let shipped = parse_config(&shipped_text()).unwrap();
        assert_eq!(loaded.config, shipped);
        let run = resolve(None, FlagSet::default()).unwrap();
        assert!(run.auto);
        assert!(run.enforce);
        assert_eq!(run.emit, EmitMode::AlertsOnly);
        assert_eq!(
            run.log_file.as_deref(),
            Some(Path::new("/var/log/asprey/events.json"))
        );
        assert_eq!(run.policy, PolicySource::Inline(Policy::builtin()));
    }

    #[test]
    fn install_boot_file_sets_modes_and_refuses_a_bad_file() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!("asprey-boot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let dest = root.join("etc-asprey");
        let bad = "auto: true\nextra: 1\n";
        let err = install_boot_file(bad, &dest).unwrap_err();
        assert!(err.contains("extra"), "{err}");
        assert!(!dest.exists());

        let text = "auto: true\n";
        install_boot_file(text, &dest).unwrap();
        let dir_mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        let file = dest.join("config.yml");
        let file_mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text);

        // An existing looser inode is tightened. create's mode is not enough.
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        install_boot_file(text, &dest).unwrap();
        let dir_mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn boot_sha256_is_the_text_that_was_parsed() {
        let text = "auto: true\n";
        let loaded = load_boot_config(Ok(text.to_string())).unwrap();
        assert_eq!(loaded.boot_sha256, sha256_hex(text.as_bytes()));
        assert!(!loaded.from_example);

        let missing = std::io::Error::new(std::io::ErrorKind::NotFound, "absent");
        let loaded = load_boot_config(Err(missing)).unwrap();
        assert!(loaded.from_example);
        assert_eq!(loaded.boot_sha256, sha256_hex(EXAMPLE_CONFIG.as_bytes()));
    }

    #[test]
    fn unreadable_or_invalid_boot_file_refuses() {
        let denied = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        let err = load_boot_config(Err(denied)).unwrap_err();
        assert!(err.contains(BOOT_CONFIG_PATH), "{err}");
        assert!(err.contains("Refusing to attach"), "{err}");
        let err = load_boot_config(Ok("auto: true\nextra: 1\n".to_string())).unwrap_err();
        assert!(err.contains("extra"), "{err}");
        assert!(err.contains("Refusing to attach"), "{err}");
    }

    #[test]
    fn selector_flag_ignores_a_file_that_enforces() {
        let file = parse_config(&shipped_text()).unwrap();
        let run = resolve(Some(file), selector_flags()).unwrap();
        assert!(!run.enforce);
        assert!(!run.auto);
        assert!(run.rules.is_empty());
        assert!(run.actions.is_none());
        assert_eq!(run.pids, vec![10]);
        assert_eq!(run.emit, EmitMode::Default);
        assert!(run.log_file.is_none());
        assert_eq!(run.policy, PolicySource::Builtin);
    }

    #[test]
    fn file_enforce_stays_on_without_the_flag() {
        let run = resolve(
            Some(parse_config(&shipped_text()).unwrap()),
            FlagSet::default(),
        )
        .unwrap();
        assert!(run.enforce);
    }

    #[test]
    fn explicit_log_path_overrides_the_file() {
        let mut flags = FlagSet::default();
        flags.log_file = Some(PathBuf::from("/tmp/asprey.json"));
        let run = resolve(Some(parse_config(&shipped_text()).unwrap()), flags).unwrap();
        assert_eq!(run.log_file.unwrap(), PathBuf::from("/tmp/asprey.json"));
    }

    #[test]
    fn timer_default_does_not_clobber_the_file() {
        let text = "auto: true\ndiscover_ms: 250\nstats_ms: 0\n";
        let run = resolve(Some(parse_config(text).unwrap()), FlagSet::default()).unwrap();
        assert_eq!(run.discover_ms, 250);
        assert_eq!(run.stats_ms, 0);
        let mut flags = FlagSet::default();
        flags.discover_ms = Some(400);
        let run = resolve(Some(parse_config(text).unwrap()), flags).unwrap();
        assert_eq!(run.discover_ms, 400);
    }

    #[test]
    fn alerts_only_beats_all_events() {
        let text = "auto: true\nalerts_only: true\nall_events: true\n";
        let run = resolve(Some(parse_config(text).unwrap()), FlagSet::default()).unwrap();
        assert_eq!(run.emit, EmitMode::AlertsOnly);

        let mut flags = FlagSet::default();
        flags.all_events = true;
        let file = parse_config("auto: true\nalerts_only: true\n").unwrap();
        let run = resolve(Some(file), flags).unwrap();
        assert_eq!(run.emit, EmitMode::All);

        let mut flags = FlagSet::default();
        flags.alerts_only = true;
        flags.all_events = true;
        let run = resolve(Some(parse_config("auto: true\n").unwrap()), flags).unwrap();
        assert_eq!(run.emit, EmitMode::AlertsOnly);
    }

    #[test]
    fn policy_path_flag_overrides_an_inline_section() {
        let text = "auto: true\npolicy:\n  sensitive_basenames: [only-this]\n";
        let mut flags = FlagSet::default();
        flags.policy_path = Some(PathBuf::from("/tmp/policy.json"));
        let run = resolve(Some(parse_config(text).unwrap()), flags).unwrap();
        assert_eq!(
            run.policy,
            PolicySource::Path(PathBuf::from("/tmp/policy.json"))
        );
    }

    #[test]
    fn pid_zero_and_empty_name_fail() {
        let err = resolve(
            Some(parse_config("pid: [0]\nauto: true\n").unwrap()),
            FlagSet::default(),
        )
        .unwrap_err();
        assert!(err.contains("--pid 0"), "{err}");
        let err = resolve(
            Some(parse_config("name: [\"\"]\n").unwrap()),
            FlagSet::default(),
        )
        .unwrap_err();
        assert!(err.contains("non-empty"), "{err}");
    }

    #[test]
    fn a_path_class_may_be_deny() {
        let text = actions_text()
            .lines()
            .map(|line| match line.trim().split(':').next() {
                Some(key @ ("sensitive_suffixes" | "sensitive_component_paths")) => {
                    format!("  {key}: deny")
                }
                _ => line.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n");
        let actions = parse_config(&text).unwrap().actions.unwrap();
        assert_eq!(actions.sensitive_suffixes, RuleAction::Deny);
        assert_eq!(actions.sensitive_component_paths, RuleAction::Deny);
    }

    fn actions_text() -> &'static str {
        "\
auto: true
actions:
  sensitive_components: deny
  sensitive_component_prefixes: kill
  sensitive_basenames: deny
  sensitive_suffixes: kill
  sensitive_component_paths: kill
  unexpected_exec: log
  metadata_endpoint: log
  unusual_connect: log
files:
  - path: /home/a/work/app/.env
    action: kill
"
    }

    #[test]
    fn actions_map_parses_and_a_selector_flag_drops_it() {
        let config = parse_config(actions_text()).unwrap();
        let actions = config.actions.expect("actions");
        assert_eq!(actions.sensitive_components, RuleAction::Deny);
        assert_eq!(actions.sensitive_basenames, RuleAction::Deny);
        assert_eq!(actions.sensitive_component_prefixes, RuleAction::Kill);
        assert_eq!(actions.metadata_endpoint, RuleAction::Log);
        assert!(config.rules.is_empty());
        assert_eq!(config.files.len(), 1);
        let run = resolve(Some(config), FlagSet::default()).unwrap();
        assert!(run.actions.is_some());
        assert_eq!(run.files.len(), 1);
        let ignored = resolve(
            Some(parse_config(actions_text()).unwrap()),
            selector_flags(),
        )
        .unwrap();
        assert!(ignored.actions.is_none());
        assert!(ignored.files.is_empty());
        assert!(ignored.rules.is_empty());
    }

    #[test]
    fn machine_actions_file_parses_when_present() {
        let text = match std::fs::read_to_string("/etc/asprey/config.yml") {
            Ok(text) => text,
            Err(_) => return,
        };
        if !text.contains("\nactions:") && !text.starts_with("actions:") {
            return;
        }
        let config = parse_config(&text).unwrap_or_else(|err| panic!("{err}"));
        let actions = config.actions.expect("actions");
        let policy = config.policy.unwrap_or_else(Policy::builtin);
        deny_names(&policy, Some(&actions), &config.rules, &config.files)
            .unwrap_or_else(|err| panic!("{err}"));
    }

    #[test]
    fn actions_reject_a_missing_class_a_prefix_deny_and_rules() {
        let err = parse_config("auto: true\nactions:\n  sensitive_components: deny\n").unwrap_err();
        assert!(
            err.contains("actions.sensitive_component_prefixes"),
            "{err}"
        );

        parse_config(
            "\
auto: true
actions:
  sensitive_components: deny
  sensitive_component_prefixes: deny
  sensitive_basenames: deny
  sensitive_suffixes: log
  sensitive_component_paths: log
  unexpected_exec: log
  metadata_endpoint: log
  unusual_connect: log
",
        )
        .expect("sensitive_component_prefixes deny parses");

        let err = parse_config(
            "\
auto: true
actions:
  sensitive_components: deny
  sensitive_component_prefixes: log
  sensitive_basenames: deny
  sensitive_suffixes: log
  sensitive_component_paths: log
  unexpected_exec: deny
  metadata_endpoint: log
  unusual_connect: log
",
        )
        .unwrap_err();
        assert!(err.contains("unexpected_exec"), "{err}");
        assert!(err.contains("cannot be deny"), "{err}");

        let err = parse_config(&format!(
            "{}\nrules:\n  - path: .ssh\n    action: deny\n",
            actions_text()
        ))
        .unwrap_err();
        assert!(err.contains("actions and rules"), "{err}");

        let err =
            parse_config("auto: true\nactions:\n  sensitive_components: deny\n  extra: log\n")
                .unwrap_err();
        assert!(err.contains("extra"), "{err}");
    }

    impl Policy {
        fn path_is_sensitive_for_test(&self, path: &str) -> bool {
            self.alerts(KIND_OPEN, path)
                .iter()
                .any(|alert| alert.code == ALERT_SENSITIVE_PATH)
        }
    }
}
