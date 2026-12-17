//! What a boot file would block, without attaching.
//!
//! The deny names, the `.env` prefix, and the planned path classes come from
//! the functions the daemon calls, so the report cannot disagree with it.
//! Nothing here reads the filesystem or a BPF map.

use crate::config::{FileConfig, FlagSet, PolicySource, resolve};
use crate::pins::PathPins;
use crate::policy::Policy;
use crate::rules::{DetectionActions, RuleAction, deny_names, env_prefix_deny_enabled};

/// The lists a boot-file run matches. Without `actions` the file's `rules`
/// are the only component source, so the policy components are dropped.
pub fn boot_policy(mut policy: Policy, actions: Option<&DetectionActions>) -> Policy {
    if actions.is_none() {
        policy.sensitive_components.clear();
    }
    policy
}

/// What one boot file does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckReport {
    /// Names refused wherever they appear in a path.
    pub denied_names: Vec<String>,
    pub env_prefix: bool,
    /// Entries of the path classes planned for inode pins.
    pub pinned_paths: Vec<String>,
    /// Each project exception, as `directory: names`.
    pub exceptions: Vec<String>,
    /// What matches without being refused, with its action.
    pub not_blocked: Vec<String>,
    /// Each way the file protects less than the built-in lists.
    pub warnings: Vec<String>,
}

impl CheckReport {
    /// `0` with no warning and `1` with one. A file that does not parse has
    /// no report, and the command exits `2`.
    pub fn exit_status(&self) -> u8 {
        u8::from(!self.warnings.is_empty())
    }

    pub fn lines(&self) -> Vec<String> {
        let list = |items: &[String]| {
            if items.is_empty() {
                "none".to_string()
            } else {
                items.join(" ")
            }
        };
        let mut lines = vec![
            format!("denied names: {}", list(&self.denied_names)),
            format!(
                "denied .env prefix: {}",
                if self.env_prefix { "yes" } else { "no" }
            ),
            format!("pinned paths: {}", list(&self.pinned_paths)),
            format!("matched but not blocked: {}", list(&self.not_blocked)),
        ];
        lines.extend(
            self.exceptions
                .iter()
                .map(|exception| format!("exception: {exception}")),
        );
        lines.extend(
            self.warnings
                .iter()
                .map(|warning| format!("warning: {warning}")),
        );
        lines
    }
}

/// Report on `config`, or say why the daemon would refuse to attach with it.
pub fn check_config(config: FileConfig) -> Result<CheckReport, String> {
    let run = resolve(Some(config), FlagSet::default())?;
    let policy = match run.policy {
        PolicySource::Inline(policy) => policy,
        PolicySource::Builtin => Policy::builtin(),
        PolicySource::Path(_) => return Err("a boot file cannot name a policy file".to_string()),
    };
    let actions = run.actions.as_ref();
    let policy = boot_policy(policy, actions);
    let denied_names = deny_names(&policy, actions, &run.rules, &run.files)?;
    let env_prefix = env_prefix_deny_enabled(actions, &policy.sensitive_component_prefixes)?;
    let pins = PathPins::for_run(actions, !denied_names.is_empty() || env_prefix);

    let mut pinned_paths = Vec::new();
    if pins.suffixes {
        pinned_paths.extend(policy.sensitive_suffixes.iter().cloned());
    }
    if pins.component_paths {
        pinned_paths.extend(policy.sensitive_component_paths.iter().cloned());
    }

    let mut not_blocked = Vec::new();
    let mut note = |what: String, action: RuleAction| {
        if action != RuleAction::Deny {
            not_blocked.push(format!("{what}={}", action.as_str()));
        }
    };
    if let Some(actions) = actions {
        for (class, action) in actions.classes() {
            note(class.to_string(), action);
        }
    }
    for rule in &run.rules {
        note(format!("rule:{}", rule.path), rule.action);
    }
    for file in &run.files {
        note(format!("file:{}", file.path), file.action);
    }

    let builtin = Policy::builtin();
    let mut warnings = Vec::new();
    if denied_names.is_empty() && !env_prefix && pinned_paths.is_empty() {
        warnings.push("this file denies nothing".to_string());
    }
    for (class, names) in [
        ("sensitive_components", &builtin.sensitive_components),
        ("sensitive_basenames", &builtin.sensitive_basenames),
    ] {
        for name in names.iter().filter(|name| !denied_names.contains(name)) {
            warnings.push(format!("not denied: {class} {name}"));
        }
    }
    if !env_prefix {
        for prefix in &builtin.sensitive_component_prefixes {
            warnings.push(format!("not denied: sensitive_component_prefixes {prefix}"));
        }
    }
    for (class, paths) in [
        ("sensitive_suffixes", &builtin.sensitive_suffixes),
        (
            "sensitive_component_paths",
            &builtin.sensitive_component_paths,
        ),
    ] {
        for path in paths.iter().filter(|path| !pinned_paths.contains(path)) {
            warnings.push(format!("not denied: {class} {path}"));
        }
    }

    let exceptions: Vec<String> = run
        .exceptions
        .iter()
        .map(|exception| format!("{}: {}", exception.path, exception.names.join(" ")))
        .collect();
    for exception in &exceptions {
        warnings.push(format!("every tracked agent is allowed in {exception}"));
    }

    Ok(CheckReport {
        exceptions,
        denied_names,
        env_prefix,
        pinned_paths,
        not_blocked,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::{CheckReport, check_config};
    use crate::config::{EXAMPLE_CONFIG, parse_config};

    fn check(text: &str) -> Result<CheckReport, String> {
        check_config(parse_config(text)?)
    }

    const ACTIONS: &str = "\
auto: true
actions:
  sensitive_components: deny
  sensitive_component_prefixes: deny
  sensitive_basenames: deny
  sensitive_suffixes: deny
  sensitive_component_paths: deny
  unexpected_exec: log
  metadata_endpoint: log
  unusual_connect: log
";

    #[test]
    fn the_shipped_files_give_no_warning() {
        for text in [EXAMPLE_CONFIG, include_str!("../../configs/config.yml")] {
            let report = check(text).unwrap();
            assert_eq!(report.warnings, Vec::<String>::new());
            assert_eq!(report.exit_status(), 0);
            assert!(report.env_prefix);
            assert!(report.denied_names.iter().any(|name| name == ".ssh"));
            assert!(report.pinned_paths.iter().any(|path| path == "/etc/shadow"));
        }
    }

    #[test]
    fn a_file_without_ssh_names_it() {
        let text = format!("{ACTIONS}policy:\n  remove:\n    sensitive_components: [.ssh]\n");
        let report = check(&text).unwrap();
        assert_eq!(report.warnings, ["not denied: sensitive_components .ssh"]);
        assert_eq!(report.exit_status(), 1);
    }

    #[test]
    fn a_path_class_on_log_names_its_paths() {
        let text = ACTIONS.replace("sensitive_suffixes: deny", "sensitive_suffixes: log");
        let report = check(&text).unwrap();
        assert!(
            report
                .warnings
                .contains(&"not denied: sensitive_suffixes /etc/shadow".to_string())
        );
        assert!(
            report
                .not_blocked
                .contains(&"sensitive_suffixes=log".to_string())
        );
    }

    #[test]
    fn a_file_that_denies_nothing_says_so() {
        let report = check("auto: true\nrules:\n  - path: .ssh\n    action: kill\n").unwrap();
        assert_eq!(report.warnings[0], "this file denies nothing");
        assert!(report.not_blocked.contains(&"rule:.ssh=kill".to_string()));
        assert!(report.pinned_paths.is_empty());
    }

    #[test]
    fn an_exception_is_listed_and_counts_as_weaker() {
        let text = format!("{ACTIONS}exceptions:\n  - path: /srv/app\n    names: [.env]\n");
        let report = check(&text).unwrap();
        assert_eq!(report.exceptions, ["/srv/app: .env"]);
        assert_eq!(report.exit_status(), 1);
    }

    #[test]
    fn a_file_the_daemon_refuses_is_an_error() {
        for text in ["auto: true\nextra: 1\n", "enforce: true\n"] {
            assert!(check(text).is_err(), "{text}");
        }
    }
}
