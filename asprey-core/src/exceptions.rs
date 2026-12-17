//! Project directories where env files are not refused.
//!
//! The kernel identifies a directory by inode and forgives only env names
//! below it. The daemon resolves each path once, at attach. Nothing here
//! reads the filesystem.

use asprey_common::{ALLOW_ENV, ALLOW_ENVRC, KIND_OPEN, MAX_ALLOW_DIRS};
use serde::Deserialize;

use crate::policy::DetectionHit;
use crate::rules::{RuleAction, RuleDecision};

/// One `exceptions:` entry of the boot file.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectException {
    /// An absolute directory.
    pub path: String,
    /// `.env`, which covers `.env.*` too, and `.envrc`.
    pub names: Vec<String>,
}

impl ProjectException {
    /// The `ALLOW_DIRS` value.
    pub fn bits(&self) -> u8 {
        self.names.iter().fold(0, |bits, name| {
            bits | match name.as_str() {
                ".env" => ALLOW_ENV,
                ".envrc" => ALLOW_ENVRC,
                _ => 0,
            }
        })
    }
}

/// Refuse an entry that would reach further than one project.
pub(crate) fn validate_exceptions(exceptions: &[ProjectException]) -> Result<(), String> {
    if exceptions.len() > MAX_ALLOW_DIRS as usize {
        return Err(format!("exceptions holds at most {MAX_ALLOW_DIRS} entries"));
    }
    let mut seen = Vec::new();
    for exception in exceptions {
        let path = exception.path.as_str();
        let refuse = |why: &str| Err(format!("exceptions path {path:?}: {why}"));
        let Some(rest) = path.strip_prefix('/') else {
            return refuse("not an absolute path");
        };
        let parts: Vec<&str> = rest.strip_suffix('/').unwrap_or(rest).split('/').collect();
        if parts == [""] {
            return refuse("the root directory is not a project");
        }
        if parts.iter().any(|part| matches!(*part, "" | "." | "..")) {
            return refuse("write the path without empty, `.`, or `..` parts");
        }
        if parts == ["root"] || parts == ["home"] || (parts.len() == 2 && parts[0] == "home") {
            return refuse("a home directory is not a project");
        }
        if seen.contains(&parts) {
            return refuse("listed twice");
        }
        seen.push(parts);
        if exception.names.is_empty() {
            return refuse("names is empty");
        }
        if let Some(name) = exception
            .names
            .iter()
            .find(|name| !matches!(name.as_str(), ".env" | ".envrc"))
        {
            return refuse(&format!(
                "only .env and .envrc can be allowed, not {name:?}"
            ));
        }
    }
    Ok(())
}

/// Turn a `deny` into `log` for an open that an exception may let through, so
/// the event line does not claim a refusal. A relative target may be below a
/// listed directory. A credential directory in the path is never excepted.
pub fn soften_excepted(
    decision: &mut RuleDecision,
    kind: u32,
    target: &str,
    hit: DetectionHit,
    exceptions: &[ProjectException],
) {
    if kind != KIND_OPEN || decision.action != Some(RuleAction::Deny) || hit.sensitive_components {
        return;
    }
    let last = target.rsplit('/').next().unwrap_or("");
    // A basename hit other than `.envrc` is a name no exception covers.
    if hit.sensitive_basenames && last != ".envrc" {
        return;
    }
    let may_apply = exceptions.iter().any(|exception| {
        let bits = exception.bits();
        let below = if target.starts_with('/') {
            let dir = exception.path.trim_end_matches('/');
            match target
                .strip_prefix(dir)
                .and_then(|rest| rest.strip_prefix('/'))
            {
                Some(rest) => rest,
                None => return false,
            }
        } else {
            target
        };
        below.split('/').any(|part| {
            (bits & ALLOW_ENV != 0 && (part == ".env" || part.starts_with(".env.")))
                || (bits & ALLOW_ENVRC != 0 && part == ".envrc")
        })
    });
    if may_apply {
        decision.action = Some(RuleAction::Log);
    }
}

#[cfg(test)]
mod tests {
    use asprey_common::{ALLOW_ENV, ALLOW_ENVRC, KIND_EXEC, KIND_OPEN, exempt_bits};

    use super::{ProjectException, soften_excepted, validate_exceptions};
    use crate::policy::Policy;
    use crate::rules::{RuleAction, RuleDecision};

    fn entry(path: &str, names: &[&str]) -> ProjectException {
        ProjectException {
            path: path.to_string(),
            names: names.iter().map(|name| name.to_string()).collect(),
        }
    }

    #[test]
    fn an_exception_is_one_project_and_env_names_only() {
        validate_exceptions(&[entry("/home/a/work/app", &[".env", ".envrc"])]).unwrap();
        for path in [
            "work/app",
            "/",
            "/root",
            "/home",
            "/home/a",
            "/home/a/",
            "/srv/../root",
        ] {
            assert!(
                validate_exceptions(&[entry(path, &[".env"])]).is_err(),
                "{path}"
            );
        }
        for names in [&[][..], &[".ssh"], &["id_rsa"], &[".env", "credentials"]] {
            assert!(
                validate_exceptions(&[entry("/srv/app", names)]).is_err(),
                "{names:?}"
            );
        }
        let twice = [
            entry("/srv/app", &[".env"]),
            entry("/srv/app/", &[".envrc"]),
        ];
        assert!(validate_exceptions(&twice).is_err());
    }

    #[test]
    fn only_env_names_are_exemptible_in_the_kernel() {
        for (name, bits) in [
            (".env", ALLOW_ENV),
            (".env.local", ALLOW_ENV),
            (".envrc", ALLOW_ENVRC),
            (".environment", 0),
            (".ssh", 0),
            ("credentials", 0),
        ] {
            assert_eq!(exempt_bits(name.as_bytes(), name.len()), bits, "{name}");
        }
    }

    #[test]
    fn the_event_line_does_not_claim_a_refusal_an_exception_lifts() {
        let list = [entry("/srv/app", &[".env"])];
        let action = |kind, target: &str| {
            let hit = Policy::builtin().detection_hit(kind, target);
            let mut decision = RuleDecision {
                action: Some(RuleAction::Deny),
                component_hit: false,
                file_hit: false,
                rule: String::new(),
            };
            soften_excepted(&mut decision, kind, target, hit, &list);
            decision.action.unwrap()
        };
        for target in ["/srv/app/.env", "/srv/app/web/.env.local", ".env"] {
            assert_eq!(action(KIND_OPEN, target), RuleAction::Log, "{target}");
        }
        for target in [
            "/srv/other/.env",
            "/srv/app2/.env",
            "/srv/app/.ssh/.env",
            "/srv/app/.envrc",
            "/srv/app/credentials",
        ] {
            assert_eq!(action(KIND_OPEN, target), RuleAction::Deny, "{target}");
        }
        assert_eq!(action(KIND_EXEC, "/srv/app/.env"), RuleAction::Deny);
    }
}
