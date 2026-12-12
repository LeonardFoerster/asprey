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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleDecision {
    pub action: Option<RuleAction>,
    pub component_hit: bool,
}

/// The stricter action for `path`, and whether a component rule matched.
///
/// Components are `path` split on `/`, with empty pieces dropped. The string
/// is not canonicalized, so `..` stays a component. `builtin_sensitive` is a
/// `sensitive_path` hit from a matcher other than the component list this
/// run replaced. That hit is [`RuleAction::Kill`] when `enforce` is on and
/// [`RuleAction::Log`] when it is off. A built-in hit cannot deny.
pub fn resolve_decision(
    path: &str,
    rules: &[ComponentRule],
    builtin_sensitive: bool,
    enforce: bool,
) -> RuleDecision {
    let mut chosen: Option<RuleAction> = None;
    let mut component_hit = false;
    for component in path.split('/').filter(|piece| !piece.is_empty()) {
        let Some(rule) = rules.iter().find(|rule| rule.path == component) else {
            continue;
        };
        component_hit = true;
        chosen = Some(match chosen {
            Some(current) => current.stricter(rule.action),
            None => rule.action,
        });
    }
    if builtin_sensitive {
        // A built-in sensitive_path match cannot deny. A stricter component
        // rule still wins.
        let builtin = if enforce {
            RuleAction::Kill
        } else {
            RuleAction::Log
        };
        chosen = Some(match chosen {
            Some(current) => current.stricter(builtin),
            None => builtin,
        });
    }
    RuleDecision {
        action: chosen,
        component_hit,
    }
}

/// The stricter action for `path`, or `None` when nothing matches.
pub fn resolve_action(
    path: &str,
    rules: &[ComponentRule],
    builtin_sensitive: bool,
    enforce: bool,
) -> Option<RuleAction> {
    resolve_decision(path, rules, builtin_sensitive, enforce).action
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
                true
            ),
            Some(RuleAction::Deny)
        );
        assert_eq!(
            resolve_action(
                "/home/a/.ssh/id_ed25519",
                &[rule(".ssh", RuleAction::Log)],
                true,
                true
            ),
            Some(RuleAction::Kill)
        );
        assert_eq!(
            resolve_action(
                "/home/a/.ssh/id_ed25519",
                &[rule(".ssh", RuleAction::Deny)],
                true,
                true
            ),
            Some(RuleAction::Deny)
        );
        let aws_and_secrets = [
            rule(".aws", RuleAction::Log),
            rule(".secrets", RuleAction::Deny),
        ];
        assert_eq!(
            resolve_action("/home/a/.aws/.secrets/token", &aws_and_secrets, false, true),
            Some(RuleAction::Deny)
        );
        // Deny is stricter than log even when the log component comes later.
        assert_eq!(
            resolve_action("/home/a/.secrets/.aws/token", &aws_and_secrets, false, true),
            Some(RuleAction::Deny)
        );
        assert_eq!(
            resolve_action(
                "/home/a/work/notes",
                &[rule("work", RuleAction::Kill)],
                false,
                true
            ),
            Some(RuleAction::Kill)
        );
        assert_eq!(resolve_action("/tmp/readme", &[], false, true), None);
    }

    #[test]
    fn flag_run_builtin_is_kill_or_log() {
        assert_eq!(
            resolve_action("/home/a/.ssh/config", &[], true, true),
            Some(RuleAction::Kill)
        );
        assert_eq!(
            resolve_action("/home/a/.ssh/config", &[], true, false),
            Some(RuleAction::Log)
        );
    }

    #[test]
    fn only_kill_requests_terminate() {
        let deny = resolve_action(
            "/home/a/.ssh/config",
            &[rule(".ssh", RuleAction::Deny)],
            false,
            true,
        );
        let log = resolve_action(
            "/home/a/.ssh/config",
            &[rule(".ssh", RuleAction::Log)],
            false,
            true,
        );
        let kill = resolve_action(
            "/home/a/work/notes",
            &[rule("work", RuleAction::Kill)],
            false,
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
                true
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
                true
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
                false
            ),
            None
        );
        assert_eq!(
            resolve_action("/home/a/notssh/config", &ssh, false, true),
            None
        );
        assert_eq!(
            resolve_action("/home/a/.SSH/config", &ssh, false, true),
            None
        );
        assert_eq!(
            resolve_action("/home/a/.ssh/config", &ssh, false, false),
            Some(RuleAction::Deny)
        );
        assert_eq!(
            resolve_action("/var/.ssh/known_hosts", &ssh, false, true),
            Some(RuleAction::Deny)
        );
        assert_eq!(
            resolve_action("//.ssh//config", &ssh, false, false),
            Some(RuleAction::Deny)
        );
        assert_eq!(
            resolve_action("/home/a/../.ssh/config", &ssh, false, true),
            Some(RuleAction::Deny)
        );
    }
}
