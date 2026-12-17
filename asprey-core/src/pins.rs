//! Paths to pin in `INODE_RULES`.
//!
//! The daemon stats these paths and writes the map. Nothing here reads the
//! filesystem. Directory children are appended by the daemon after this list,
//! so the 1,024 cap drops that tail first.

use std::collections::{HashMap, HashSet};

use asprey_common::{InodeKey, MAX_DENY_INODES};

use crate::rules::{DetectionActions, RuleAction};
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

/// Which of the two path classes the run pins. A pin refuses whatever a class
/// says, so a class is pinned only when it is `deny`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PathPins {
    pub suffixes: bool,
    pub component_paths: bool,
}

impl PathPins {
    /// An `actions` run follows its classes. A `rules` or selector run has
    /// none, and pins both when it denies a name.
    pub fn for_run(actions: Option<&DetectionActions>, denies_names: bool) -> Self {
        match actions {
            Some(actions) => Self {
                suffixes: actions.sensitive_suffixes == RuleAction::Deny,
                component_paths: actions.sensitive_component_paths == RuleAction::Deny,
            },
            None => Self {
                suffixes: denies_names,
                component_paths: denies_names,
            },
        }
    }

    pub fn any(self) -> bool {
        self.suffixes || self.component_paths
    }
}

/// The path classes that are not `deny`, so nothing blocks their paths.
pub fn unblocked_path_classes(actions: &DetectionActions) -> Vec<(&'static str, RuleAction)> {
    [
        ("sensitive_suffixes", actions.sensitive_suffixes),
        (
            "sensitive_component_paths",
            actions.sensitive_component_paths,
        ),
    ]
    .into_iter()
    .filter(|(_, action)| *action != RuleAction::Deny)
    .collect()
}

const PIN_CAP: usize = MAX_DENY_INODES as usize;

/// Explicit paths, in the order the cap must prefer. Duplicates are not pushed
/// again. A later required join of the same path keeps the requirement:
/// `HOME=/root` would otherwise lose it behind the earlier `/root` join.
///
/// `operator_homes` are the other login homes. The unit runs as root, so
/// `home` there is `/root`, and the operator's credentials are under these.
/// Their paths are optional: a user without `.ssh` does not refuse the attach.
///
/// An inode rule refuses the open whatever its class says, so `paths` says
/// which path classes are planned. A run that denies no name and pins neither
/// class plans only Asprey's own directories.
pub fn plan_pin_candidates(
    home: Option<&str>,
    operator_homes: &[String],
    deny_names: &[String],
    suffixes: &[String],
    component_paths: &[String],
    paths: PathPins,
) -> Vec<PinCandidate> {
    let mut out = Vec::new();
    push_unique(&mut out, "/etc/asprey".to_string(), false);
    push_unique(&mut out, "/var/log/asprey".to_string(), false);
    let suffixes = if paths.suffixes { suffixes } else { &[] };
    let component_paths = if paths.component_paths {
        component_paths
    } else {
        &[]
    };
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
    for other in operator_homes {
        for sequence in component_paths {
            push_unique(&mut out, join_path(other, sequence), false);
        }
        for name in deny_names {
            push_unique(&mut out, join_path(other, name), false);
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

/// The `s_dev` of the mount that holds `path`, as the kernel encodes it
/// (`major << 20 | minor`), from the text of `/proc/self/mountinfo`.
///
/// `stat` is not that number on btrfs: it reports one anonymous device per
/// subvolume, and the hook reads the superblock's. `path` must be canonical.
/// The longest mount point wins, and the later line wins a tie, which is the
/// mount on top.
pub fn superblock_dev(mountinfo: &str, path: &str) -> Option<u32> {
    let mut best: Option<(usize, u32)> = None;
    for line in mountinfo.lines() {
        let mut fields = line.split(' ');
        let (Some(dev), Some(point)) = (fields.nth(2), fields.nth(1)) else {
            continue;
        };
        // mountinfo writes these four as octal escapes. Backslash is last.
        let point = point
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\");
        let holds = point == "/"
            || path
                .strip_prefix(point.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
        if !holds || best.is_some_and(|(length, _)| length > point.len()) {
            continue;
        }
        let (major, minor) = dev.split_once(':')?;
        let dev = (major.parse::<u32>().ok()? << 20) | minor.parse::<u32>().ok()?;
        best = Some((point.len(), dev));
    }
    best.map(|(_, dev)| dev)
}

/// Keys that have only ever been pinned through a symlinked child. `held` are
/// the keys pinned before this fill and `before` the previous answer: a key
/// once pinned as itself stays off the list, although a link now reaches it.
pub fn link_only_keys(
    linked: &[InodeKey],
    firm: &[InodeKey],
    held: &HashSet<InodeKey>,
    before: &HashSet<InodeKey>,
) -> HashSet<InodeKey> {
    let firm: HashSet<InodeKey> = firm.iter().copied().collect();
    linked
        .iter()
        .filter(|key| !firm.contains(key) && (before.contains(key) || !held.contains(key)))
        .copied()
        .collect()
}

/// Put the keys that are already pinned first, keeping the order otherwise.
/// Links added since the last fill then cannot take the room of earlier ones.
pub fn held_first(linked: &mut [InodeKey], held: &HashSet<InodeKey>) {
    linked.sort_by_key(|key| !held.contains(key));
}

/// Keys to keep although no current pin produces them: their file still has
/// a name, so it was renamed and not deleted. `links` pairs each held key
/// with its link count. A `link_only` key is not kept: anyone who can write a
/// pinned directory can make one and remove the link again.
pub fn retained_keys(
    links: &[(InodeKey, u64)],
    planned: &HashSet<InodeKey>,
    link_only: &HashSet<InodeKey>,
) -> Vec<InodeKey> {
    links
        .iter()
        .filter(|(key, count)| *count > 0 && !planned.contains(key) && !link_only.contains(key))
        .map(|(key, _)| *key)
        .collect()
}

/// The keys to put in the map, at most `cap`, and how many did not fit.
///
/// `firm` are the current pins of explicit paths and real directory children,
/// `linked` the current pins reached through a symlinked child. A retained key
/// only takes room that `firm` leaves.
pub fn insert_order(
    firm: &[InodeKey],
    retained: &[InodeKey],
    linked: &[InodeKey],
    cap: usize,
) -> (Vec<InodeKey>, usize) {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut dropped = 0usize;
    for key in firm.iter().chain(retained).chain(linked) {
        if seen.contains(key) {
            continue;
        }
        if out.len() >= cap {
            dropped += 1;
            continue;
        }
        seen.insert(*key);
        out.push(*key);
    }
    (out, dropped)
}

/// Keys in the map that no current pin produces.
pub fn stale_keys(in_map: &[InodeKey], wanted: &HashSet<InodeKey>) -> Vec<InodeKey> {
    in_map
        .iter()
        .filter(|key| !wanted.contains(key))
        .copied()
        .collect()
}

/// Refusals since the last report, from running totals. `seen` is updated.
/// A total that went down belongs to a key that was removed and added again.
pub fn new_hits(
    seen: &mut HashMap<InodeKey, u64>,
    totals: &[(InodeKey, u64)],
) -> Vec<(InodeKey, u64)> {
    let mut out = Vec::new();
    for &(key, total) in totals {
        let before = seen.insert(key, total).unwrap_or(0);
        let fresh = total.checked_sub(before).unwrap_or(total);
        if fresh > 0 {
            out.push((key, fresh));
        }
    }
    out
}

/// SHA-256 of `paths` joined by `\n`. An empty list hashes the empty string.
/// Order is part of the input.
pub fn pin_list_sha256(paths: &[String]) -> String {
    sha256_hex(paths.join("\n").as_bytes())
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use asprey_common::InodeKey;

    use crate::rules::{DetectionActions, RuleAction};

    use super::{
        PathPins, PinCandidate, new_hits, pin_list_sha256, plan_pin_candidates, select_pins,
        stale_keys, superblock_dev, unblocked_path_classes,
    };

    #[test]
    fn pin_device_is_the_superblock_not_the_subvolume() {
        let info = "\
28 1 0:37 /@ / rw - btrfs /dev/x rw
40 28 0:37 /@log /var/log rw - btrfs /dev/x rw
41 28 0:26 / /proc rw - proc proc rw
50 28 8:2 / /mnt/a\\040b rw - ext4 /dev/y rw
";
        assert_eq!(superblock_dev(info, "/var/log/asprey"), Some(37));
        assert_eq!(superblock_dev(info, "/var/logs"), Some(37));
        assert_eq!(superblock_dev(info, "/proc"), Some(26));
        assert_eq!(superblock_dev(info, "/mnt/a b/c"), Some((8 << 20) | 2));
    }

    const BOTH: PathPins = PathPins {
        suffixes: true,
        component_paths: true,
    };

    fn actions(names: RuleAction, suffixes: RuleAction, paths: RuleAction) -> DetectionActions {
        DetectionActions {
            sensitive_components: names,
            sensitive_component_prefixes: names,
            sensitive_basenames: names,
            sensitive_suffixes: suffixes,
            sensitive_component_paths: paths,
            unexpected_exec: RuleAction::Log,
            metadata_endpoint: RuleAction::Log,
            unusual_connect: RuleAction::Log,
        }
    }

    /// Whether `/etc/shadow` and `/home/a/.config/gh` are planned.
    fn path_classes_planned(actions: &DetectionActions) -> (bool, bool) {
        let denies_names = actions.sensitive_components == RuleAction::Deny;
        let candidates = plan_pin_candidates(
            Some("/home/a"),
            &[],
            &[],
            &["/etc/shadow".to_string()],
            &[".config/gh".to_string()],
            PathPins::for_run(Some(actions), denies_names),
        );
        let has = |path: &str| candidates.iter().any(|pin| pin.path == path);
        assert!(has("/etc/asprey") && has("/var/log/asprey"));
        (has("/etc/shadow"), has("/home/a/.config/gh"))
    }

    #[test]
    fn a_path_class_is_pinned_when_it_is_deny_and_only_then() {
        use RuleAction::{Deny, Kill, Log};
        for names in [Deny, Log] {
            assert_eq!(
                path_classes_planned(&actions(names, Deny, Log)),
                (true, false)
            );
            assert_eq!(
                path_classes_planned(&actions(names, Log, Deny)),
                (false, true)
            );
            assert_eq!(
                path_classes_planned(&actions(names, Kill, Log)),
                (false, false)
            );
        }
    }

    /// A `rules` or selector run has no classes, and keeps what it did before.
    #[test]
    fn a_run_without_actions_pins_the_paths_when_it_denies_a_name() {
        assert_eq!(PathPins::for_run(None, true), BOTH);
        assert_eq!(PathPins::for_run(None, false), PathPins::default());
    }

    #[test]
    fn path_classes_that_are_not_deny_are_named() {
        use RuleAction::{Deny, Kill, Log};
        assert_eq!(
            unblocked_path_classes(&actions(Deny, Log, Kill)),
            [
                ("sensitive_suffixes", Log),
                ("sensitive_component_paths", Kill)
            ]
        );
        assert!(unblocked_path_classes(&actions(Deny, Deny, Deny)).is_empty());
    }

    #[test]
    fn pin_plan_requires_home_ssh_and_prefers_explicit_paths() {
        let names = vec![".ssh".to_string(), "id_ed25519".to_string()];
        let suffixes = vec!["/etc/shadow".to_string(), "/etc/sudoers.d".to_string()];
        let sequences = vec![".config/gh".to_string()];
        let candidates =
            plan_pin_candidates(Some("/home/a"), &[], &names, &suffixes, &sequences, BOTH);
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
        let candidates = plan_pin_candidates(Some("/root"), &[], &names, &[], &[], BOTH);
        let matches: Vec<_> = candidates
            .iter()
            .filter(|candidate| candidate.path == "/root/.ssh")
            .collect();
        assert_eq!(matches.len(), 1);
        assert!(matches[0].required);
    }

    #[test]
    fn pin_plan_covers_operator_homes_when_the_daemon_home_is_root() {
        let names = vec![".ssh".to_string()];
        let sequences = vec![".config/gh".to_string()];
        let homes = vec!["/home/a".to_string()];
        let candidates = plan_pin_candidates(Some("/root"), &homes, &names, &[], &sequences, BOTH);
        for path in ["/home/a/.config/gh", "/home/a/.ssh"] {
            let pin = candidates.iter().find(|c| c.path == path).unwrap();
            assert!(!pin.required, "{path}");
        }
    }

    #[test]
    fn pin_plan_of_an_observe_only_run_keeps_only_asprey_paths() {
        let suffixes = vec!["/etc/shadow".to_string()];
        let sequences = vec![".config/gh".to_string()];
        let homes = vec!["/home/a".to_string()];
        let candidates = plan_pin_candidates(
            Some("/root"),
            &homes,
            &[],
            &suffixes,
            &sequences,
            PathPins::default(),
        );
        let paths: Vec<&str> = candidates.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(paths, ["/etc/asprey", "/var/log/asprey"]);
    }

    fn key(subvol: u64, ino: u64) -> InodeKey {
        InodeKey {
            dev: 1,
            _pad: 0,
            ino,
            subvol,
        }
    }

    #[test]
    fn stale_keys_tells_subvolumes_apart() {
        let wanted = HashSet::from([key(258, 256)]);
        let in_map = [key(258, 256), key(257, 256)];
        assert_eq!(stale_keys(&in_map, &wanted), vec![key(257, 256)]);
    }

    #[test]
    fn a_renamed_file_is_retained_and_a_deleted_one_is_not() {
        let planned = HashSet::from([key(1, 1)]);
        let links = [(key(1, 1), 1), (key(1, 2), 1), (key(1, 3), 0)];
        assert_eq!(
            super::retained_keys(&links, &planned, &HashSet::new()),
            vec![key(1, 2)]
        );
    }

    #[test]
    fn a_removed_link_leaves_no_retained_key_behind() {
        let (real, junk) = (key(1, 1), key(1, 9));
        let none = HashSet::new();
        // The junk link appears, then is still there on the next fill.
        let first = super::link_only_keys(&[junk], &[real], &HashSet::from([real]), &none);
        let held = HashSet::from([real, junk]);
        let second = super::link_only_keys(&[junk], &[real], &held, &first);
        assert_eq!(second, HashSet::from([junk]));
        // Removed: its target still exists, and the key still goes.
        let links = [(junk, 1)];
        assert!(super::retained_keys(&links, &HashSet::from([real]), &second).is_empty());
    }

    #[test]
    fn a_file_once_pinned_as_itself_is_not_link_only() {
        let moved = key(1, 2);
        let held = HashSet::from([moved]);
        let only = super::link_only_keys(&[moved], &[], &held, &HashSet::new());
        assert!(only.is_empty());
    }

    #[test]
    fn a_new_link_does_not_take_the_room_of_an_earlier_one() {
        let (earlier, junk) = (key(1, 1), key(1, 9));
        let mut linked = [junk, earlier];
        super::held_first(&mut linked, &HashSet::from([earlier]));
        assert_eq!(
            super::insert_order(&[], &[], &linked, 1),
            (vec![earlier], 1)
        );
    }

    #[test]
    fn a_retained_key_never_displaces_a_current_pin() {
        let firm = [key(1, 1), key(1, 2)];
        let junk = [key(1, 8), key(1, 9)];
        assert_eq!(
            super::insert_order(&firm, &junk, &[], 2),
            (firm.to_vec(), 2)
        );
    }

    #[test]
    fn a_symlinked_child_yields_to_a_renamed_file() {
        let (firm, renamed, linked) = (key(1, 1), key(1, 2), key(1, 3));
        assert_eq!(
            super::insert_order(&[firm], &[renamed], &[linked], 2),
            (vec![firm, renamed], 1)
        );
    }

    #[test]
    fn new_hits_reports_only_the_increase() {
        let mut seen = HashMap::new();
        let a = key(258, 300);
        assert_eq!(new_hits(&mut seen, &[(a, 2)]), vec![(a, 2)]);
        assert!(new_hits(&mut seen, &[(a, 2)]).is_empty());
        assert_eq!(new_hits(&mut seen, &[(a, 5)]), vec![(a, 3)]);
        assert_eq!(new_hits(&mut seen, &[(a, 1)]), vec![(a, 1)]);
    }

    #[test]
    fn pin_list_hash_ignores_nothing_about_order() {
        let first = pin_list_sha256(&["/etc/shadow".to_string(), "/etc/sudoers".to_string()]);
        let second = pin_list_sha256(&["/etc/sudoers".to_string(), "/etc/shadow".to_string()]);
        assert_ne!(first, second);
        assert_eq!(first.len(), 64);
    }
}
