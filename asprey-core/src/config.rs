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

use asprey_common::{DENY_KEY_LEN, MAX_DENY_COMPONENTS};

use crate::observe::EmitMode;
use crate::policy::Policy;
use crate::rules::{ComponentRule, FileRule, MAX_FILE_RULES, RuleAction};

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
/// built-in policy lists. A present `policy` section replaces those lists.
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
    #[serde(default)]
    pub policy: Option<Policy>,
    /// One component and one action. Omitted or empty matches nothing. It
    /// does not fall back to the built-in component names.
    #[serde(default)]
    pub rules: Vec<ComponentRule>,
    /// Userspace path or basename. Omitted or empty matches nothing.
    /// `deny` is rejected: only `rules` fill the kernel map.
    #[serde(default)]
    pub files: Vec<FileRule>,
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
}

pub fn parse_config(text: &str) -> Result<FileConfig, String> {
    let config = serde_saphyr::from_str::<FileConfig>(text).map_err(|err| err.to_string())?;
    validate_rules(&config.rules)?;
    validate_files(&config.files)?;
    Ok(config)
}

/// Turn a read of [`BOOT_CONFIG_PATH`] into a config. `NotFound` selects the
/// example. Any other read error, and a file that does not parse, refuses.
pub fn load_boot_config(read: std::io::Result<String>) -> Result<LoadedBoot, String> {
    match read {
        Ok(text) => parse_config(&text)
            .map(|config| LoadedBoot {
                config,
                from_example: false,
            })
            .map_err(|err| format!("parse {BOOT_CONFIG_PATH}: {err}. Refusing to attach")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(LoadedBoot {
            config: example_config(),
            from_example: true,
        }),
        Err(err) => Err(format!(
            "read {BOOT_CONFIG_PATH}: {err}. Refusing to attach"
        )),
    }
}

fn example_config() -> FileConfig {
    parse_config(EXAMPLE_CONFIG).expect("configs/example.yml")
}

pub fn resolve(file: Option<FileConfig>, flags: FlagSet) -> Result<ResolvedRun, String> {
    if flags.selector_present {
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
            return Err(format!(
                "file path \"{}\" cannot deny; deny is a component rule",
                file.path
            ));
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

    use asprey_common::KIND_OPEN;

    use super::*;
    use crate::policy::ALERT_SENSITIVE_PATH;
    use crate::rules::{RuleAction, resolve_action};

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
        assert!(config.policy.is_none());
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
        assert!(config.files.is_empty());
        assert_eq!(config.rules.len(), paths.len());
        for (rule, path) in config.rules.iter().zip(paths) {
            assert_eq!(rule.path, path);
            assert_eq!(rule.action, RuleAction::Deny);
        }
        let run = resolve(Some(config.clone()), FlagSet::default()).unwrap();
        assert!(run.auto);
        assert!(run.enforce);
        assert_eq!(run.emit, EmitMode::AlertsOnly);
        assert!(matches!(run.policy, PolicySource::Builtin));
        assert_eq!(run.rules, config.rules);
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
        assert!(err.contains("deny is a component rule"), "{err}");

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

    #[test]
    fn policy_section_replaces_and_does_not_merge() {
        let text = "auto: true\npolicy:\n  sensitive_basenames: [only-this]\n";
        let config = parse_config(text).unwrap();
        let inline = config.policy.clone().unwrap();
        assert_eq!(inline.sensitive_basenames, vec!["only-this".to_string()]);
        assert!(inline.sensitive_components.is_empty());
        assert_ne!(inline, Policy::builtin());
        let run = resolve(Some(config), FlagSet::default()).unwrap();
        match run.policy {
            PolicySource::Inline(policy) => {
                assert!(!policy.path_is_sensitive_for_test("/home/a/.ssh/config"));
            }
            other => panic!("expected inline policy, got {other:?}"),
        }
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
        assert!(matches!(run.policy, PolicySource::Builtin));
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

    impl Policy {
        fn path_is_sensitive_for_test(&self, path: &str) -> bool {
            self.alerts(KIND_OPEN, path)
                .iter()
                .any(|alert| alert.code == ALERT_SENSITIVE_PATH)
        }
    }
}
