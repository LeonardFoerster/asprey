//! Paths to pin in `INODE_RULES`.
//!
//! The daemon stats these paths and writes the map. Nothing here reads the
//! filesystem. Directory children are appended by the daemon after this list,
//! so the 1,024 cap drops that tail first.

use std::collections::HashSet;

use asprey_common::MAX_DENY_INODES;

use crate::sha256_hex;

/// One path the daemon may stat and insert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinCandidate {
    pub path: String,
    pub required: bool,
}

/// Paths to insert, after the present-set filter and the map cap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinReport {
    pub insert: Vec<String>,
    pub skipped: usize,
    pub dropped: usize,
    pub missing_required: bool,
}

const PIN_CAP: usize = MAX_DENY_INODES as usize;

/// Explicit paths, in the order the cap must prefer. Duplicates are not pushed
/// again. A later required join of the same path keeps the requirement:
/// `HOME=/root` would otherwise lose it behind the earlier `/root` join.
pub fn plan_pin_candidates(
    home: Option<&str>,
    deny_names: &[String],
    suffixes: &[String],
    component_paths: &[String],
) -> Vec<PinCandidate> {
    let mut out = Vec::new();
    push_unique(&mut out, "/etc/asprey".to_string(), false);
    push_unique(&mut out, "/var/log/asprey".to_string(), false);
    if !deny_names.is_empty() {
        push_unique(&mut out, "/etc/ld.so.preload".to_string(), false);
    }
    for suffix in suffixes {
        if suffix.starts_with('/') {
            push_unique(&mut out, suffix.clone(), false);
        }
    }
    if let Some(home) = home {
        for sequence in component_paths {
            push_unique(&mut out, join_path(home, sequence), false);
        }
    }
    for sequence in component_paths {
        push_unique(&mut out, join_path("/root", sequence), false);
    }
    for name in deny_names {
        push_unique(&mut out, join_path("/etc", name), false);
        push_unique(&mut out, join_path("/root", name), false);
        if let Some(home) = home {
            push_unique(&mut out, join_path(home, name), name == ".ssh");
        }
    }
    out
}

fn push_unique(out: &mut Vec<PinCandidate>, path: String, required: bool) {
    if let Some(existing) = out.iter_mut().find(|candidate| candidate.path == path) {
        if required {
            existing.required = true;
        }
        return;
    }
    out.push(PinCandidate { path, required });
}

/// Join with one `/` and drop empty pieces. `..` is left as a component.
fn join_path(base: &str, rest: &str) -> String {
    let mut pieces = base
        .split('/')
        .chain(rest.split('/'))
        .filter(|piece| !piece.is_empty());
    let mut path = String::new();
    if base.starts_with('/') {
        path.push('/');
    }
    if let Some(first) = pieces.next() {
        path.push_str(first);
        for piece in pieces {
            path.push('/');
            path.push_str(piece);
        }
    }
    path
}

/// Keep present paths in candidate order. Absent required paths set
/// `missing_required`. The tail past [`PIN_CAP`] is `dropped`.
pub fn select_pins(candidates: &[PinCandidate], present: &[&str]) -> PinReport {
    let present: HashSet<&str> = present.iter().copied().collect();
    let mut insert = Vec::new();
    let mut skipped = 0usize;
    let mut missing_required = false;
    for candidate in candidates {
        if present.contains(candidate.path.as_str()) {
            insert.push(candidate.path.clone());
        } else {
            skipped += 1;
            if candidate.required {
                missing_required = true;
            }
        }
    }
    let dropped = insert.len().saturating_sub(PIN_CAP);
    if dropped > 0 {
        insert.truncate(PIN_CAP);
    }
    PinReport {
        insert,
        skipped,
        dropped,
        missing_required,
    }
}

/// SHA-256 of `paths` joined by `\n`. An empty list hashes the empty string.
/// Order is part of the input.
pub fn pin_list_sha256(paths: &[String]) -> String {
    sha256_hex(paths.join("\n").as_bytes())
}

#[cfg(test)]
mod tests {
    use super::{PinCandidate, pin_list_sha256, plan_pin_candidates, select_pins};

    #[test]
    fn pin_plan_requires_home_ssh_and_prefers_explicit_paths() {
        let names = vec![".ssh".to_string(), "id_ed25519".to_string()];
        let suffixes = vec!["/etc/shadow".to_string(), "/etc/sudoers.d".to_string()];
        let sequences = vec![".config/gh".to_string()];
        let candidates = plan_pin_candidates(Some("/home/a"), &names, &suffixes, &sequences);
        let ssh = candidates
            .iter()
            .find(|c| c.path == "/home/a/.ssh")
            .unwrap();
        assert!(ssh.required);
        assert!(
            candidates
                .iter()
                .any(|c| c.path == "/etc/shadow" && !c.required)
        );
        assert!(
            candidates
                .iter()
                .any(|c| c.path == "/home/a/.config/gh" && !c.required)
        );
        assert!(
            candidates
                .iter()
                .any(|c| c.path == "/etc/asprey" && !c.required)
        );
        assert!(
            candidates
                .iter()
                .any(|c| c.path == "/var/log/asprey" && !c.required)
        );

        let present = ["/etc/shadow", "/etc/asprey"];
        let missing = select_pins(&candidates, &present);
        assert!(missing.missing_required);
        assert!(missing.insert.iter().any(|p| p == "/etc/shadow"));
        assert!(!missing.insert.iter().any(|p| p == "/home/a/.ssh"));

        let with_ssh = ["/home/a/.ssh", "/etc/shadow"];
        let ok = select_pins(&candidates, &with_ssh);
        assert!(!ok.missing_required);
    }

    #[test]
    fn pin_plan_keeps_explicit_paths_when_the_map_is_full() {
        let mut candidates = vec![PinCandidate {
            path: "/etc/shadow".to_string(),
            required: false,
        }];
        for index in 0..1024 {
            candidates.push(PinCandidate {
                path: format!("/tmp/child-{index}"),
                required: false,
            });
        }
        let present: Vec<&str> = candidates.iter().map(|c| c.path.as_str()).collect();
        let report = select_pins(&candidates, &present);
        assert_eq!(report.insert.len(), 1024);
        assert!(report.insert.iter().any(|p| p == "/etc/shadow"));
        assert!(report.dropped >= 1);
        assert!(!report.missing_required);
    }

    #[test]
    fn pin_plan_keeps_ssh_required_when_home_is_root() {
        let names = vec![".ssh".to_string()];
        let candidates = plan_pin_candidates(Some("/root"), &names, &[], &[]);
        let matches: Vec<_> = candidates
            .iter()
            .filter(|candidate| candidate.path == "/root/.ssh")
            .collect();
        assert_eq!(matches.len(), 1);
        assert!(matches[0].required);
    }

    #[test]
    fn pin_list_hash_ignores_nothing_about_order() {
        let first = pin_list_sha256(&["/etc/shadow".to_string(), "/etc/sudoers".to_string()]);
        let second = pin_list_sha256(&["/etc/sudoers".to_string(), "/etc/shadow".to_string()]);
        assert_ne!(first, second);
        assert_eq!(first.len(), 64);
    }
}
