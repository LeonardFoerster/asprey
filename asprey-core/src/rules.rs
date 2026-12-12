//! One path component, one action. `Deny` is stricter than `Kill`, and
//! `Kill` is stricter than `Log`. A path is never both denied and killed.

use asprey_common::{KIND_CONNECT, KIND_EXEC, KIND_OPEN};
use serde::Deserialize;

/// What to do when a path component matches.
///
/// A built-in `sensitive_path` hit cannot be [`RuleAction::Deny`]. Only a
/// component rule can deny.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Deny,
    Kill,
    Log,
}

impl RuleAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Kill => "kill",
            Self::Log => "log",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Log => 1,
            Self::Kill => 2,
            Self::Deny => 3,
        }
    }

    fn stricter(self, other: Self) -> Self {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }
}

/// A whole path component and the action that component takes.
///
/// `path` is one component, not a prefix and not a glob. Matching is
/// case-sensitive.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentRule {
    pub path: String,
    pub action: RuleAction,
}

/// Result of one component walk. `component_hit` is set only when a rule
/// matched. A built-in sensitive path does not set it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleDecision {
    pub action: Option<RuleAction>,
    pub component_hit: bool,
    /// A `files` entry matched. The alert is still `sensitive_path`.
    pub file_hit: bool,
    /// Component whose action was selected. Empty when no component rule won.
    pub rule: String,
}

/// One userspace file. `deny` is not a valid action. The cap is [`MAX_FILE_RULES`].
pub const MAX_FILE_RULES: usize = 256;

/// A path or a basename, matched against the syscall string.
///
/// A path that contains `/` matches that whole string. A path with no `/`
/// matches the final component, compared whole. The string is not
/// canonicalized, so `..` stays in the text.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRule {
    pub path: String,
    pub action: RuleAction,
}

/// The stricter action for `path`, and whether a component rule matched.
///
/// Components are `path` split on `/`, with empty pieces dropped. The string
/// is not canonicalized, so `..` stays a component. `builtin_sensitive` is a
/// `sensitive_path` hit from a matcher other than the component list this
/// run replaced. That hit is [`RuleAction::Log`]. It does not become a kill
/// when enforce is on. Only a component rule whose action is `kill` signals.
/// A built-in hit cannot deny, and a stricter component rule still wins.
pub fn resolve_decision(
    path: &str,
    rules: &[ComponentRule],
    files: &[FileRule],
    builtin_sensitive: bool,
) -> RuleDecision {
    let mut chosen: Option<RuleAction> = None;
    let mut component_hit = false;
    let mut rule_name = String::new();
    for component in path.split('/').filter(|piece| !piece.is_empty()) {
        let Some(rule) = rules.iter().find(|rule| rule.path == component) else {
            continue;
        };
        component_hit = true;
        let next = match chosen {
            Some(current) => current.stricter(rule.action),
            None => rule.action,
        };
        // Equal rank keeps the earlier rule. A stricter one replaces the name.
        if chosen.is_none_or(|current| next != current) {
            rule_name = rule.path.clone();
        }
        chosen = Some(next);
    }
    if builtin_sensitive {
        let next = match chosen {
            Some(current) => current.stricter(RuleAction::Log),
            None => RuleAction::Log,
        };
        // The built-in hit is log and has no component name. A component
        // that stays stricter keeps the name recorded above.
        if chosen.is_none_or(|current| next != current) {
            rule_name.clear();
        }
        chosen = Some(next);
    }
    let mut file_hit = false;
    if let Some(file) = winning_file(path, files) {
        file_hit = true;
        let next = match chosen {
            Some(current) => current.stricter(file.action),
            None => file.action,
        };
        // A file path is not a deny-map key, so it does not keep a rule name.
        if chosen.is_none_or(|current| next != current) {
            rule_name.clear();
        }
        chosen = Some(next);
    }
    RuleDecision {
        action: chosen,
        component_hit,
        file_hit,
        rule: rule_name,
    }
}

/// The strictest file entry that matches `path`, if any.
fn winning_file<'a>(path: &str, files: &'a [FileRule]) -> Option<&'a FileRule> {
    let base = path
        .split('/')
        .rfind(|piece| !piece.is_empty())
        .unwrap_or("");
    let mut chosen: Option<&FileRule> = None;
    for file in files {
        let hit = if file.path.contains('/') {
            path == file.path
        } else {
            base == file.path
        };
        if !hit {
            continue;
        }
        chosen = Some(match chosen {
            Some(current) if current.action.rank() >= file.action.rank() => current,
            _ => file,
        });
    }
    chosen
}

/// The stricter action for `path`, or `None` when nothing matches.
pub fn resolve_action(
    path: &str,
    rules: &[ComponentRule],
    builtin_sensitive: bool,
) -> Option<RuleAction> {
    resolve_decision(path, rules, &[], builtin_sensitive).action
}

/// Path a component rule sees. Open and exec use the syscall string. A unix
/// connect uses the path after `unix:` when that path is non-empty. Other
/// connects are not component events.
pub fn component_path(kind: u32, target: &str) -> Option<&str> {
    match kind {
        KIND_OPEN | KIND_EXEC => Some(target),
        KIND_CONNECT => target.strip_prefix("unix:").filter(|path| !path.is_empty()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(path: &str, action: RuleAction) -> ComponentRule {
        ComponentRule {
            path: path.to_string(),
            action,
        }
    }

    /// Only `Kill` asks the daemon to call `terminate_group`.
    fn requests_terminate(action: Option<RuleAction>) -> bool {
        matches!(action, Some(RuleAction::Kill))
    }

    #[test]
    fn example_rows() {
        assert_eq!(
            resolve_action(
                "/home/a/.ssh/config",
                &[rule(".ssh", RuleAction::Deny)],
                false,
            ),
            Some(RuleAction::Deny)
        );
        assert_eq!(
            resolve_action(
                "/home/a/.ssh/id_ed25519",
                &[rule(".ssh", RuleAction::Log)],
                true,
            ),
            Some(RuleAction::Log)
        );
        assert_eq!(
            resolve_action(
                "/home/a/.ssh/id_ed25519",
                &[rule(".ssh", RuleAction::Deny)],
                true,
            ),
            Some(RuleAction::Deny)
        );
        let aws_and_secrets = [
            rule(".aws", RuleAction::Log),
            rule(".secrets", RuleAction::Deny),
        ];
        assert_eq!(
            resolve_action("/home/a/.aws/.secrets/token", &aws_and_secrets, false),
            Some(RuleAction::Deny)
        );
        // Deny is stricter than log even when the log component comes later.
        assert_eq!(
            resolve_action("/home/a/.secrets/.aws/token", &aws_and_secrets, false),
            Some(RuleAction::Deny)
        );
        assert_eq!(
            resolve_action(
                "/home/a/work/notes",
                &[rule("work", RuleAction::Kill)],
                false,
            ),
            Some(RuleAction::Kill)
        );
        assert_eq!(resolve_action("/tmp/readme", &[], false), None);
    }

    fn file(path: &str, action: RuleAction) -> FileRule {
        FileRule {
            path: path.to_string(),
            action,
        }
    }

    #[test]
    fn file_rules_match_a_whole_path_or_a_basename() {
        let files = [
            file("/home/a/work/app/.env", RuleAction::Kill),
            file("credentials", RuleAction::Log),
        ];
        let exact = resolve_decision("/home/a/work/app/.env", &[], &files, false);
        assert_eq!(exact.action, Some(RuleAction::Kill));
        assert!(exact.file_hit);
        assert!(exact.rule.is_empty());
        assert_eq!(
            crate::enforce::enforcement_action(exact.action),
            Some(crate::enforce::EnforceAction::Terminate)
        );

        assert!(
            resolve_decision("/home/a/work/app/.env.local", &[], &files, false)
                .action
                .is_none()
        );
        assert!(
            resolve_decision("/home/a/other/.env", &[], &files, false)
                .action
                .is_none()
        );

        let base = resolve_decision("/home/a/work/app/credentials", &[], &files, true);
        assert_eq!(base.action, Some(RuleAction::Log));
        assert!(base.file_hit);
        assert_eq!(crate::enforce::enforcement_action(base.action), None);
        assert_eq!(
            resolve_decision("/home/a/work/app/mycredentials", &[], &files, false).action,
            None
        );

        let denied = resolve_decision(
            "/home/a/.ssh/config",
            &[rule(".ssh", RuleAction::Deny)],
            &[file("/home/a/.ssh/config", RuleAction::Kill)],
            true,
        );
        assert_eq!(denied.action, Some(RuleAction::Deny));
        assert_eq!(denied.rule, ".ssh");
        assert!(denied.file_hit);
    }

    #[test]
    fn winning_component_is_the_stricter_rule() {
        let rules = [
            rule(".ssh", RuleAction::Log),
            rule(".aws", RuleAction::Deny),
        ];
        let decision = resolve_decision("/home/a/.ssh/.aws/config", &rules, &[], true);
        assert_eq!(decision.action, Some(RuleAction::Deny));
        assert_eq!(decision.rule, ".aws");
        assert!(decision.component_hit);
        let builtin = resolve_decision("/tmp/id_ed25519", &[], &[], true);
        assert_eq!(builtin.action, Some(RuleAction::Log));
        assert!(builtin.rule.is_empty());
        assert!(!builtin.component_hit);
    }

    #[test]
    fn builtin_sensitive_is_log() {
        assert_eq!(
            resolve_action("/home/a/.ssh/config", &[], true),
            Some(RuleAction::Log)
        );
        assert_eq!(
            resolve_action("/tmp/id_ed25519", &[], true),
            Some(RuleAction::Log)
        );
    }

    #[test]
    fn only_kill_requests_terminate() {
        let deny = resolve_action(
            "/home/a/.ssh/config",
            &[rule(".ssh", RuleAction::Deny)],
            false,
        );
        let log = resolve_action(
            "/home/a/.ssh/config",
            &[rule(".ssh", RuleAction::Log)],
            false,
        );
        let kill = resolve_action(
            "/home/a/work/notes",
            &[rule("work", RuleAction::Kill)],
            false,
        );
        assert_eq!(deny, Some(RuleAction::Deny));
        assert_eq!(log, Some(RuleAction::Log));
        assert_eq!(kill, Some(RuleAction::Kill));
        assert!(!requests_terminate(deny));
        assert!(!requests_terminate(log));
        assert!(requests_terminate(kill));
        assert!(!requests_terminate(None));
    }

    #[test]
    fn component_log_stays_log_when_enforce_is_on() {
        assert_eq!(
            resolve_action(
                "/home/a/.ssh/config",
                &[rule(".ssh", RuleAction::Log)],
                false,
            ),
            Some(RuleAction::Log)
        );
    }

    #[test]
    fn no_rule_and_not_builtin_is_none() {
        // metadata_endpoint, unexpected_exec, and unusual_connect are not
        // inputs. A medium alert stays an observation.
        assert_eq!(
            resolve_action(
                "/home/a/work/notes",
                &[rule(".ssh", RuleAction::Kill)],
                false,
            ),
            None
        );
    }

    #[test]
    fn match_is_one_whole_component() {
        let ssh = [rule(".ssh", RuleAction::Deny)];
        assert_eq!(
            resolve_action(
                "/home/a/environment",
                &[rule(".env", RuleAction::Deny)],
                false,
            ),
            None
        );
        assert_eq!(resolve_action("/home/a/notssh/config", &ssh, false), None);
        assert_eq!(resolve_action("/home/a/.SSH/config", &ssh, false), None);
        assert_eq!(
            resolve_action("/home/a/.ssh/config", &ssh, false),
            Some(RuleAction::Deny)
        );
        assert_eq!(
            resolve_action("/var/.ssh/known_hosts", &ssh, false),
            Some(RuleAction::Deny)
        );
        assert_eq!(
            resolve_action("//.ssh//config", &ssh, false),
            Some(RuleAction::Deny)
        );
        assert_eq!(
            resolve_action("/home/a/../.ssh/config", &ssh, false),
            Some(RuleAction::Deny)
        );
    }
}
