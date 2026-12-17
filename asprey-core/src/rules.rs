//! One path component, one action. `Deny` is stricter than `Kill`, and
//! `Kill` is stricter than `Log`. A path is never both denied and killed.

use asprey_common::{DENY_KEY_LEN, KIND_CONNECT, KIND_EXEC, KIND_OPEN, MAX_DENY_COMPONENTS};
use serde::Deserialize;

use crate::policy::{DetectionHit, Policy};

/// What to do when a path matches.
///
/// A built-in `sensitive_path` hit is not itself [`RuleAction::Deny`].
/// Deny comes from a component rule, a class set to deny, or a slash-free
/// `files` entry.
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

/// One userspace file. `deny` is valid only when `path` has no `/`.
/// The cap is [`MAX_FILE_RULES`].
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
        // The file path is not the component or class name on the denied line.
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

/// One action for each detection class.
///
/// `deny` is valid on the five `sensitive_` classes, and on
/// `sensitive_component_prefixes` only when every prefix is `.env`. The other
/// three classes are `kill` or `log`. `enforce` is not an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetectionActions {
    pub sensitive_components: RuleAction,
    pub sensitive_component_prefixes: RuleAction,
    pub sensitive_basenames: RuleAction,
    pub sensitive_suffixes: RuleAction,
    pub sensitive_component_paths: RuleAction,
    pub unexpected_exec: RuleAction,
    pub metadata_endpoint: RuleAction,
    pub unusual_connect: RuleAction,
}

impl DetectionActions {
    pub fn classes(self) -> [(&'static str, RuleAction); 8] {
        [
            ("sensitive_components", self.sensitive_components),
            (
                "sensitive_component_prefixes",
                self.sensitive_component_prefixes,
            ),
            ("sensitive_basenames", self.sensitive_basenames),
            ("sensitive_suffixes", self.sensitive_suffixes),
            ("sensitive_component_paths", self.sensitive_component_paths),
            ("unexpected_exec", self.unexpected_exec),
            ("metadata_endpoint", self.metadata_endpoint),
            ("unusual_connect", self.unusual_connect),
        ]
    }
}

/// The action for one event.
///
/// `actions` set uses the class map. A `files` entry still applies, and the
/// stricter action wins. `rules` are not consulted on that path. `actions`
/// absent is [`resolve_decision`]: component rules, then a built-in sensitive
/// path as `log`, then files. A connect that is not a unix path has no
/// component decision when `actions` is absent.
pub fn resolve_event(
    kind: u32,
    target: &str,
    hit: DetectionHit,
    actions: Option<&DetectionActions>,
    rules: &[ComponentRule],
    files: &[FileRule],
) -> RuleDecision {
    let Some(actions) = actions else {
        let builtin = hit.has_sensitive_path();
        return match component_path(kind, target) {
            Some(path) => resolve_decision(path, rules, files, builtin),
            None => RuleDecision {
                action: None,
                component_hit: false,
                file_hit: false,
                rule: String::new(),
            },
        };
    };
    // A denied path class is enforced by inode pins alone, and the matcher
    // cannot tell whether one covers this path. The event is logged, and
    // `inode_deny` reports what was refused.
    let mut event = *actions;
    for action in [
        &mut event.sensitive_suffixes,
        &mut event.sensitive_component_paths,
    ] {
        if *action == RuleAction::Deny {
            *action = RuleAction::Log;
        }
    }
    let matched = matching_class(hit, &event);
    let mut decision = RuleDecision {
        action: matched.map(|(action, _)| action),
        component_hit: false,
        file_hit: false,
        rule: matched
            .map(|(_, class)| class.to_string())
            .unwrap_or_default(),
    };
    let Some(path) = component_path(kind, target) else {
        return decision;
    };
    let Some(file) = winning_file(path, files) else {
        return decision;
    };
    decision.file_hit = true;
    let next = match decision.action {
        Some(current) => current.stricter(file.action),
        None => file.action,
    };
    // The file path is not a class name. A stricter file replaces the class.
    if decision.action.is_none_or(|current| next != current) {
        decision.rule.clear();
    }
    decision.action = Some(next);
    decision
}

fn matching_class(
    hit: DetectionHit,
    actions: &DetectionActions,
) -> Option<(RuleAction, &'static str)> {
    let mut best: Option<(RuleAction, &'static str)> = None;
    for (on, action, class) in [
        (
            hit.sensitive_components,
            actions.sensitive_components,
            "sensitive_components",
        ),
        (
            hit.sensitive_component_prefixes,
            actions.sensitive_component_prefixes,
            "sensitive_component_prefixes",
        ),
        (
            hit.sensitive_basenames,
            actions.sensitive_basenames,
            "sensitive_basenames",
        ),
        (
            hit.sensitive_suffixes,
            actions.sensitive_suffixes,
            "sensitive_suffixes",
        ),
        (
            hit.sensitive_component_paths,
            actions.sensitive_component_paths,
            "sensitive_component_paths",
        ),
        (
            hit.unexpected_exec,
            actions.unexpected_exec,
            "unexpected_exec",
        ),
        (
            hit.metadata_endpoint,
            actions.metadata_endpoint,
            "metadata_endpoint",
        ),
        (
            hit.unusual_connect,
            actions.unusual_connect,
            "unusual_connect",
        ),
    ] {
        if !on {
            continue;
        }
        best = Some(match best {
            Some((prev, name)) if prev.rank() >= action.rank() => (prev, name),
            _ => (action, class),
        });
    }
    best
}

/// Names inserted into `DENY_COMP`.
///
/// An `actions` run contributes the deny components and deny basenames.
/// A `rules` run contributes the deny components. A `files` entry whose
/// action is `deny` contributes its path. That path has no `/`. A name
/// already stored is kept once. `kill` and `log` insert nothing.
pub fn deny_names(
    policy: &Policy,
    actions: Option<&DetectionActions>,
    rules: &[ComponentRule],
    files: &[FileRule],
) -> Result<Vec<String>, String> {
    let mut names = match actions {
        Some(actions) => deny_names_for_actions(policy, actions)?,
        None => {
            let incoming: Vec<String> = rules
                .iter()
                .filter(|rule| rule.action == RuleAction::Deny)
                .map(|rule| rule.path.clone())
                .collect();
            let mut names = Vec::new();
            push_deny_names(&mut names, "rules", &incoming, false)?;
            names
        }
    };
    let incoming: Vec<String> = files
        .iter()
        .filter(|file| file.action == RuleAction::Deny)
        .map(|file| file.path.clone())
        .collect();
    push_deny_names(&mut names, "files", &incoming, true)?;
    Ok(names)
}

/// Component rules for a selector run that passed `--enforce --policy`. The
/// policy's components are the only names that run can deny.
pub fn deny_rules_from_policy(policy: &Policy) -> Vec<ComponentRule> {
    policy
        .sensitive_components
        .iter()
        .map(|path| ComponentRule {
            path: path.clone(),
            action: RuleAction::Deny,
        })
        .collect()
}

/// `DENY_COMP` names for an `actions` run.
///
/// A `deny` component and a `deny` basename are both exact dentry names.
/// The hook matches that name anywhere in the walk, so a basename also
/// denies a directory of that name. `kill` and `log` insert nothing. A name
/// that is both a component and a basename is stored once. A deny prefix is
/// not inserted: the probe compares `.env` only when that class is armed.
pub fn deny_names_for_actions(
    policy: &Policy,
    actions: &DetectionActions,
) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    if actions.sensitive_components == RuleAction::Deny {
        push_deny_names(
            &mut names,
            "sensitive_components",
            &policy.sensitive_components,
            false,
        )?;
    }
    if actions.sensitive_basenames == RuleAction::Deny {
        push_deny_names(
            &mut names,
            "sensitive_basenames",
            &policy.sensitive_basenames,
            true,
        )?;
    }
    Ok(names)
}

/// Whether the dentry walk should compare the `.env` component prefix.
///
/// `None`, a class that is not `deny`, and an empty prefix list arm nothing.
/// `deny` with any prefix other than `.env` refuses to attach. `.env` is not
/// inserted into `DENY_COMP`; the probe does the prefix compare itself.
pub fn env_prefix_deny_enabled(
    actions: Option<&DetectionActions>,
    prefixes: &[String],
) -> Result<bool, String> {
    let Some(actions) = actions else {
        return Ok(false);
    };
    if actions.sensitive_component_prefixes != RuleAction::Deny {
        return Ok(false);
    }
    if prefixes.is_empty() {
        return Ok(false);
    }
    if let Some(other) = prefixes.iter().find(|prefix| prefix.as_str() != ".env") {
        return Err(format!(
            "actions.sensitive_component_prefixes deny supports only \".env\", not \"{other}\""
        ));
    }
    Ok(true)
}

fn push_deny_names(
    names: &mut Vec<String>,
    label: &str,
    incoming: &[String],
    skip_known: bool,
) -> Result<(), String> {
    for (index, path) in incoming.iter().enumerate() {
        if path.is_empty() {
            return Err(format!("{label} entry is empty"));
        }
        if path.contains('/') {
            return Err(format!("{label} entry \"{path}\" contains '/'"));
        }
        if path == "." || path == ".." {
            return Err(format!("{label} entry \"{path}\" is not a component"));
        }
        if path.len() > DENY_KEY_LEN - 1 {
            return Err(format!(
                "{label} entry \"{path}\" is longer than {} bytes",
                DENY_KEY_LEN - 1
            ));
        }
        if incoming[..index].iter().any(|earlier| earlier == path) {
            return Err(format!("duplicate {label} entry \"{path}\""));
        }
        if skip_known && names.iter().any(|have| have == path) {
            continue;
        }
        if names.len() >= MAX_DENY_COMPONENTS as usize {
            return Err(format!(
                "deny names exceed {MAX_DENY_COMPONENTS}; the map holds {MAX_DENY_COMPONENTS}"
            ));
        }
        names.push(path.clone());
    }
    Ok(())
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
    use crate::parse_config;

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

    fn class_actions(components: RuleAction, basenames: RuleAction) -> DetectionActions {
        DetectionActions {
            sensitive_components: components,
            sensitive_component_prefixes: RuleAction::Kill,
            sensitive_basenames: basenames,
            sensitive_suffixes: RuleAction::Kill,
            sensitive_component_paths: RuleAction::Kill,
            unexpected_exec: RuleAction::Kill,
            metadata_endpoint: RuleAction::Log,
            unusual_connect: RuleAction::Log,
        }
    }

    #[test]
    fn class_action_is_the_stricter_hit_and_ignores_enforce() {
        let actions = class_actions(RuleAction::Log, RuleAction::Deny);
        let policy = Policy::builtin();
        let nested = policy.detection_hit(KIND_EXEC, "/home/a/.ssh/nc");
        let decision = resolve_event(
            KIND_EXEC,
            "/home/a/.ssh/nc",
            nested,
            Some(&actions),
            &[],
            &[],
        );
        assert_eq!(decision.action, Some(RuleAction::Kill));
        assert_eq!(decision.rule, "unexpected_exec");
        assert!(!decision.component_hit);

        let key = policy.detection_hit(KIND_OPEN, "/tmp/id_ed25519");
        let decision = resolve_event(KIND_OPEN, "/tmp/id_ed25519", key, Some(&actions), &[], &[]);
        assert_eq!(decision.action, Some(RuleAction::Deny));
        assert_eq!(decision.rule, "sensitive_basenames");
        assert_eq!(crate::enforce::enforcement_action(decision.action), None);

        let meta = policy.detection_hit(KIND_CONNECT, "169.254.169.254:80");
        let decision = resolve_event(
            KIND_CONNECT,
            "169.254.169.254:80",
            meta,
            Some(&actions),
            &[],
            &[],
        );
        assert_eq!(decision.action, Some(RuleAction::Log));
        assert_eq!(decision.rule, "metadata_endpoint");

        let mut killing_meta = actions;
        killing_meta.metadata_endpoint = RuleAction::Kill;
        let decision = resolve_event(
            KIND_CONNECT,
            "169.254.169.254:80",
            meta,
            Some(&killing_meta),
            &[],
            &[],
        );
        assert_eq!(decision.action, Some(RuleAction::Kill));
        assert_eq!(
            crate::enforce::enforcement_action(decision.action),
            Some(crate::enforce::EnforceAction::Terminate)
        );

        let port = policy.detection_hit(KIND_CONNECT, "127.0.0.1:4444");
        let untouched = resolve_event(KIND_CONNECT, "127.0.0.1:4444", port, None, &[], &[]);
        assert!(untouched.action.is_none());
    }

    #[test]
    fn file_kill_beats_a_class_log_and_class_deny_beats_a_file() {
        let actions = class_actions(RuleAction::Log, RuleAction::Deny);
        let policy = Policy::builtin();
        let files = [file("/home/a/.ssh/config", RuleAction::Kill)];
        let hit = policy.detection_hit(KIND_OPEN, "/home/a/.ssh/config");
        let decision = resolve_event(
            KIND_OPEN,
            "/home/a/.ssh/config",
            hit,
            Some(&actions),
            &[],
            &files,
        );
        assert_eq!(decision.action, Some(RuleAction::Kill));
        assert!(decision.rule.is_empty());
        assert!(decision.file_hit);

        let denied = [file("/tmp/id_ed25519", RuleAction::Kill)];
        let key = policy.detection_hit(KIND_OPEN, "/tmp/id_ed25519");
        let decision = resolve_event(
            KIND_OPEN,
            "/tmp/id_ed25519",
            key,
            Some(&actions),
            &[],
            &denied,
        );
        assert_eq!(decision.action, Some(RuleAction::Deny));
        assert_eq!(decision.rule, "sensitive_basenames");
        assert!(decision.file_hit);
    }

    #[test]
    fn deny_names_keep_a_shared_basename_once() {
        let mut policy = Policy::builtin();
        policy.sensitive_components = vec![".ssh".to_string(), ".netrc".to_string()];
        policy.sensitive_basenames = vec![".netrc".to_string(), "id_ed25519".to_string()];
        let both = class_actions(RuleAction::Deny, RuleAction::Deny);
        assert_eq!(
            deny_names_for_actions(&policy, &both).unwrap(),
            vec![
                ".ssh".to_string(),
                ".netrc".to_string(),
                "id_ed25519".to_string()
            ]
        );
        let basenames = class_actions(RuleAction::Log, RuleAction::Deny);
        assert_eq!(
            deny_names_for_actions(&policy, &basenames).unwrap(),
            vec![".netrc".to_string(), "id_ed25519".to_string()]
        );
        let none = class_actions(RuleAction::Log, RuleAction::Log);
        assert!(deny_names_for_actions(&policy, &none).unwrap().is_empty());

        policy.sensitive_basenames = vec!["a/b".to_string()];
        let err = deny_names_for_actions(&policy, &basenames).unwrap_err();
        assert!(err.contains("sensitive_basenames"), "{err}");
        assert!(err.contains('/'), "{err}");

        policy.sensitive_components = (0..65).map(|index| format!("c{index}")).collect();
        let err = deny_names_for_actions(&policy, &both).unwrap_err();
        assert!(err.contains("64"), "{err}");
    }

    #[test]
    fn deny_names_add_a_slash_free_file_once() {
        let mut policy = Policy::builtin();
        policy.sensitive_components = vec![".netrc".to_string()];
        let actions = class_actions(RuleAction::Deny, RuleAction::Log);
        let files = [
            file(".netrc", RuleAction::Deny),
            file("id_ed25519", RuleAction::Deny),
            file("/etc/shadow", RuleAction::Kill),
        ];
        assert_eq!(
            deny_names(&policy, Some(&actions), &[], &files).unwrap(),
            vec![".netrc".to_string(), "id_ed25519".to_string()]
        );
        let rules = [
            rule(".ssh", RuleAction::Deny),
            rule("work", RuleAction::Log),
        ];
        assert_eq!(
            deny_names(&policy, None, &rules, &files[1..2]).unwrap(),
            vec![".ssh".to_string(), "id_ed25519".to_string()]
        );
    }

    #[test]
    fn env_prefix_deny_is_only_the_dot_env_prefix() {
        let mut actions = class_actions(RuleAction::Deny, RuleAction::Log);
        actions.sensitive_component_prefixes = RuleAction::Deny;
        assert_eq!(
            env_prefix_deny_enabled(None, &[".env".to_string()]).unwrap(),
            false
        );
        assert_eq!(
            env_prefix_deny_enabled(Some(&actions), &[".env".to_string()]).unwrap(),
            true
        );
        let names = deny_names(&Policy::builtin(), Some(&actions), &[], &[]).unwrap();
        assert!(
            !names.iter().any(|name| name == ".env" || name == ".envrc"),
            "{names:?}"
        );
        assert_eq!(env_prefix_deny_enabled(Some(&actions), &[]).unwrap(), false);
        actions.sensitive_component_prefixes = RuleAction::Log;
        assert_eq!(
            env_prefix_deny_enabled(Some(&actions), &[".env".to_string()]).unwrap(),
            false
        );
        actions.sensitive_component_prefixes = RuleAction::Deny;
        let err =
            env_prefix_deny_enabled(Some(&actions), &[".env".to_string(), ".secret".to_string()])
                .unwrap_err();
        assert!(err.contains("sensitive_component_prefixes"), "{err}");
        assert!(err.contains(".secret"), "{err}");
    }

    #[test]
    fn shipped_deny_covers_basenames_and_not_the_env_prefix_key() {
        let text = include_str!("../../configs/example.yml");
        let config = parse_config(text).unwrap();
        let actions = config.actions.unwrap();
        let policy = config.policy.unwrap_or_else(Policy::builtin);
        let names = deny_names(&policy, Some(&actions), &config.rules, &config.files).unwrap();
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
        assert!(
            env_prefix_deny_enabled(Some(&actions), &policy.sensitive_component_prefixes).unwrap()
        );
    }

    /// A suffix also matches paths that no pin covers, so the event line must
    /// not say the call was refused. `inode_deny` reports real refusals.
    #[test]
    fn a_denied_path_class_does_not_claim_the_event_was_refused() {
        let actions = DetectionActions {
            sensitive_components: RuleAction::Deny,
            sensitive_component_prefixes: RuleAction::Deny,
            sensitive_basenames: RuleAction::Deny,
            sensitive_suffixes: RuleAction::Deny,
            sensitive_component_paths: RuleAction::Deny,
            unexpected_exec: RuleAction::Log,
            metadata_endpoint: RuleAction::Log,
            unusual_connect: RuleAction::Log,
        };
        for target in ["/tmp/x/etc/shadow", "/home/a/.config/gh/hosts.yml"] {
            let hit = Policy::builtin().detection_hit(KIND_OPEN, target);
            let decision = resolve_event(KIND_OPEN, target, hit, Some(&actions), &[], &[]);
            assert_eq!(decision.action, Some(RuleAction::Log), "{target}");
        }
    }
}
