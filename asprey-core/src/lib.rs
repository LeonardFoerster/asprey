//! Userspace logic that does not need a kernel. Policy, component rules, the
//! process tree, `/proc` discovery, track-map plans, inode pin plans, and event
//! decoding live here so they can be tested without `CAP_BPF`.

mod agents;
mod board;
mod channel;
mod check;
mod config;
mod decode;
mod discover;
mod enforce;
mod exceptions;
mod identity;
mod lastseen;
mod layout;
mod observe;
mod pins;
mod policy;
mod proctree;
mod report;
mod rules;
mod status;
mod track;

pub use agents::{
    AGENTS_CONFIG_PATH, AgentEntry, AgentFile, InstallEntry, InstalledAgent, agents_to_json,
    apply_agent_file, auto_selector, enabled_agent_ids, include_known_agents, installed_agents,
    known_agent_ids, merge_installed, parse_agents, read_install_entries, seed_agents,
};
pub use board::{
    AgentBoard, AgentBrand, AgentCard, AgentPresence, BoardEvent, BoardSnapshot, CardVerb,
    DashboardSummary, FeedEvent, FeedKind, Hint, Incident, MAX_FEED_EVENTS, MAX_INCIDENTS,
    MAX_VERBOSE_EVENTS, agent_presence,
};
pub use channel::{
    format_denied_line, format_detection_line, format_enforced_fallback_line, format_enforced_line,
    open_private_event_log,
};
pub use check::{CheckReport, boot_policy, check_config};
pub use config::{
    BOOT_CONFIG_PATH, EXAMPLE_CONFIG, FileConfig, FlagSet, LoadedBoot, PolicySource, ResolvedRun,
    install_boot_file, load_boot_config, parse_config, resolve,
};
pub use decode::{bytes_to_string, event_from_bytes, format_sockaddr};
pub use discover::{
    ProcInfo, Selector, TrackedSeed, list_briefs, list_briefs_for, parse_proc_stat, read_cwd,
    read_info, read_info_with, read_lossy, select_tree, task_dir,
};
pub use enforce::{
    EnforceAction, EnforceGate, enforce_gate, enforcement_action, event_start_ticks,
};
pub use exceptions::{ProjectException, soften_excepted};
pub use identity::{format_identity_line, gnu_build_id, sha256_hex};
pub use lastseen::{LAST_SEEN_PATH, format_stamp, gap_ms, parse_stamp};
pub use layout::{
    BtrfsOffsets, btrfs_offsets, validate_deny_layout, validate_extended_layout,
    validate_trace_formats,
};
pub use observe::{
    EmitMode, INTEREST_NOISE, Observation, interpret, record_component_match, to_json_line,
};
pub use pins::{
    PathPins, PinCandidate, PinReport, held_first, insert_order, link_only_keys, new_hits,
    pin_list_sha256, plan_pin_candidates, retained_keys, select_pins, stale_keys, superblock_dev,
    unblocked_path_classes,
};
pub use policy::{
    ALERT_METADATA_ENDPOINT, ALERT_SENSITIVE_PATH, ALERT_UNEXPECTED_EXEC, ALERT_UNUSUAL_CONNECT,
    Alert, DetectionHit, Policy, Severity, alerts_include_medium,
};
pub use proctree::{ProcTree, TreeUpdate};
pub use report::{
    EventFilter, FRAME_HISTORY, FRAME_MIN_COLS, FRAME_MIN_ROWS, FrameInput, LeftRowKind, Report,
    ReportFields, ReportKind, ReportTone, RightRowKind, SPLIT_MIN_COLS, SystemLog, TerminalFrame,
    UiRecord, columns, format_report_line, panel_body, terminal_activity_row, terminal_frame,
    terminal_panel, terminal_width,
};
pub use rules::{
    ComponentRule, DetectionActions, FileRule, MAX_FILE_RULES, RuleAction, RuleDecision,
    component_path, deny_names, deny_names_for_actions, deny_rules_from_policy,
    env_prefix_deny_enabled, resolve_action, resolve_decision, resolve_event,
};
pub use status::{
    StatusCursor, StatusEvent, StatusPhase, StatusSample, StatusTracker, format_status_line,
};
pub use track::{
    ProcSnapshot, ReconcilePlan, SeedEdit, SeedPlan, TrackEdit, counter_advanced, plan_reconcile,
    plan_sync_seed,
};

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use asprey_common::{Event, KIND_CONNECT, KIND_FORK, KIND_OPEN};

    use crate::{
        ALERT_SENSITIVE_PATH, ComponentRule, EmitMode, EnforceAction, INTEREST_NOISE, Observation,
        Policy, ProcTree, RuleDecision, StatusEvent, StatusPhase, StatusTracker, component_path,
        enforcement_action, interpret, record_component_match, resolve_decision, to_json_line,
    };

    const IDLE: Duration = Duration::from_millis(2_000);
    const HOLD: Duration = Duration::from_millis(5_000);

    struct Pipeline {
        alerts: Vec<&'static str>,
        saw_tree_update: bool,
        action: Option<EnforceAction>,
        phase: StatusPhase,
        json: String,
    }

    fn put_bytes(dst: &mut [u8], src: &[u8]) {
        dst[..src.len()].copy_from_slice(src);
    }

    fn open_path(path: &[u8]) -> Event {
        let mut event = Event::new();
        event.kind = KIND_OPEN;
        event.pid = 11;
        event.tid = 11;
        event.ppid = 10;
        event.root_pid = 10;
        event.ts_ns = 50;
        put_bytes(&mut event.comm, b"bash");
        put_bytes(&mut event.target, path);
        event
    }

    /// Address family 2 is `AF_INET`. The port is big-endian, matching `format_sockaddr`.
    fn connect_v4(octets: [u8; 4], port: u16) -> Event {
        let mut event = Event::new();
        event.kind = KIND_CONNECT;
        event.pid = 11;
        event.tid = 11;
        event.ppid = 10;
        event.root_pid = 10;
        event.ts_ns = 60;
        event.flags = 2;
        let port = port.to_be_bytes();
        let sockaddr = [
            2, 0, port[0], port[1], octets[0], octets[1], octets[2], octets[3],
        ];
        put_bytes(&mut event.target, &sockaddr);
        put_bytes(&mut event.comm, b"bash");
        event
    }

    fn fork_event() -> Event {
        let mut event = Event::new();
        event.kind = KIND_FORK;
        event.pid = 12;
        event.tid = 12;
        event.ppid = 11;
        event.root_pid = 10;
        event.ts_ns = 70;
        put_bytes(&mut event.comm, b"bash");
        event
    }

    fn observe_phase(event: &Event, observation: &Observation, blocked: bool) -> StatusPhase {
        let mut tracker = StatusTracker::with_home(IDLE, HOLD, Some("/home/a".to_string()));
        let now = Instant::now();
        tracker.observe(
            now,
            StatusEvent {
                kind: event.kind,
                access: observation.access,
                target: &observation.target,
                comm: &observation.comm,
                noise: observation.interest == INTEREST_NOISE,
                severity: observation.severity,
                alerts: &observation.alerts,
                blocked,
            },
        );
        tracker.sample(now).phase
    }

    /// `blocked` is the caller's kill result. This test does not call `kill`.
    /// Flag run: no component rules, built-in lists, `enforce` on.
    fn finish(event: &Event, observation: &mut Observation, blocked: bool) -> Pipeline {
        let action = flag_run_action(event, observation);
        let json = to_json_line(event, observation, "");
        let phase = observe_phase(event, observation, blocked);
        Pipeline {
            alerts: observation.alerts.clone(),
            saw_tree_update: !observation.updates.is_empty(),
            action,
            phase,
            json,
        }
    }

    fn flag_run_action(event: &Event, observation: &mut Observation) -> Option<EnforceAction> {
        decide(event, observation, &[])
    }

    fn decide(
        event: &Event,
        observation: &mut Observation,
        rules: &[ComponentRule],
    ) -> Option<EnforceAction> {
        let builtin_sensitive = observation.alerts.contains(&ALERT_SENSITIVE_PATH);
        let decision = match component_path(event.kind, &observation.target) {
            Some(path) => resolve_decision(path, rules, &[], builtin_sensitive),
            None => RuleDecision {
                action: None,
                component_hit: false,
                file_hit: false,
                rule: String::new(),
            },
        };
        if decision.component_hit || decision.file_hit {
            record_component_match(observation);
        }
        enforcement_action(decision.action)
    }

    fn daemon_step(event: &Event, blocked: bool) -> Pipeline {
        let mut tree = ProcTree::new();
        let mut observation = interpret(&mut tree, &Policy::builtin(), event, EmitMode::Default);
        finish(event, &mut observation, blocked)
    }

    #[test]
    fn pipeline_matches_daemon_order() {
        let open = open_path(b"/home/a/.ssh/config");
        let mut tree = ProcTree::new();
        let mut observation = interpret(&mut tree, &Policy::builtin(), &open, EmitMode::Default);
        assert!(!observation.updates.is_empty());
        assert_eq!(observation.alerts, vec!["sensitive_path"]);

        let killed = finish(&open, &mut observation, true);
        let alerted = finish(&open, &mut observation, false);
        assert!(killed.saw_tree_update);
        assert_eq!(killed.alerts, vec!["sensitive_path"]);
        assert_eq!(alerted.alerts, vec!["sensitive_path"]);
        assert_eq!(killed.action, None);
        assert_eq!(alerted.action, None);
        assert_eq!(killed.phase, StatusPhase::Blocked);
        assert_ne!(killed.phase, StatusPhase::Alert);
        assert_eq!(alerted.phase, StatusPhase::Alert);
        assert_eq!(killed.json, alerted.json);
        assert!(killed.json.contains("\"v\":3"));
        let parsed: serde_json::Value = serde_json::from_str(&killed.json).unwrap();
        assert_eq!(parsed["v"].as_u64(), Some(3));
        assert_eq!(parsed["enforced"].as_str(), Some(""));
        assert!(
            parsed
                .as_object()
                .unwrap()
                .keys()
                .all(|key| key == "enforced" || !key.contains("enforce"))
        );

        let metadata = daemon_step(&connect_v4([169, 254, 169, 254], 80), false);
        assert_eq!(metadata.alerts, vec!["metadata_endpoint"]);
        assert_eq!(metadata.action, None);
        assert_eq!(metadata.phase, StatusPhase::Alert);

        let unusual = daemon_step(&connect_v4([127, 0, 0, 1], 4444), false);
        assert_eq!(unusual.alerts, vec!["unusual_connect"]);
        assert_eq!(unusual.action, None);
        assert_eq!(unusual.phase, StatusPhase::Watching);

        let discard = daemon_step(&connect_v4([127, 0, 0, 1], 9), false);
        assert!(discard.alerts.is_empty());
        assert_eq!(discard.action, None);
        assert_eq!(discard.phase, StatusPhase::Watching);

        let fork = daemon_step(&fork_event(), false);
        assert!(fork.alerts.is_empty());
        assert_eq!(fork.action, None);
        assert_eq!(fork.phase, StatusPhase::Watching);
    }

    #[test]
    fn walk_cap_denies() {
        assert!(asprey_common::WALK_EXHAUSTED_DENIES);
    }
}

#[cfg(test)]
mod direction_tests {
    use std::time::{Duration, Instant};

    use asprey_common::stealth_hides;

    use super::*;

    #[test]
    fn stealth_hides_asprey_only_under_etc_and_log() {
        for (name, parent, hidden) in [
            ("asprey", "etc", true),
            ("asprey", "log", true),
            ("asprey", "projects", false),
            ("asprey", "logs", false),
            ("ld.so.preload", "etc", true),
            ("ld.so.preload", "bin", false),
            ("asprey.service", "etc", false),
        ] {
            assert_eq!(
                stealth_hides(name.as_bytes(), parent.as_bytes()),
                hidden,
                "{parent}/{name}"
            );
        }
    }

    #[test]
    fn selector_enforce_without_a_policy_refuses() {
        let flags = FlagSet {
            selector_present: true,
            pids: vec![10],
            enforce: true,
            ..FlagSet::default()
        };
        let err = resolve(None, flags.clone()).unwrap_err();
        assert!(err.contains("enforce requires a policy source"), "{err}");

        let run = resolve(
            None,
            FlagSet {
                policy_path: Some("policy.json".into()),
                ..flags
            },
        )
        .unwrap();
        let rules = deny_rules_from_policy(&Policy::builtin());
        assert!(run.enforce);
        assert!(!rules.is_empty());
        assert!(rules.iter().all(|rule| rule.action == RuleAction::Deny));
        assert_eq!(
            deny_names(&Policy::builtin(), None, &rules, &[])
                .unwrap()
                .len(),
            rules.len()
        );
    }

    #[test]
    fn degraded_shows_as_alert_and_expires() {
        let start = Instant::now();
        let mut tracker =
            StatusTracker::with_home(Duration::from_secs(1), Duration::from_secs(5), None);
        tracker.degrade(start, "dropped=3 path_fault=0".to_string());
        let sample = tracker.sample(start);
        assert_eq!(sample.phase, StatusPhase::Alert);
        assert_eq!(sample.detail, "dropped=3 path_fault=0");
        let later = tracker.sample(start + Duration::from_secs(6));
        assert_eq!(later.phase, StatusPhase::Idle);
    }
}
