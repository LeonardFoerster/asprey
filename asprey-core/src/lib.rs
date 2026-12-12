//! Userspace logic that does not need a kernel. Policy, component rules, the
//! process tree, `/proc` discovery, track-map plans, and event decoding live
//! here so they can be tested without `CAP_BPF`.

mod agents;
mod config;
mod decode;
mod discover;
mod enforce;
mod layout;
mod observe;
mod policy;
mod proctree;
mod rules;
mod status;
mod track;

pub use agents::{
    InstallEntry, InstalledAgent, auto_selector, include_known_agents, installed_agents,
    known_agent_ids, read_install_entries,
};
pub use config::{
    BOOT_CONFIG_PATH, FileConfig, FlagSet, PolicySource, ResolvedRun, parse_config, resolve,
};
pub use decode::{bytes_to_string, event_from_bytes, format_sockaddr};
pub use discover::{
    ProcInfo, Selector, TrackedSeed, list_briefs, parse_proc_stat, read_info, select_tree, task_dir,
};
pub use enforce::{EnforceAction, EnforceGate, enforce_gate, enforcement_action};
pub use layout::{validate_deny_layout, validate_trace_formats};
pub use observe::{
    EmitMode, INTEREST_NOISE, Observation, interpret, record_component_match, to_json_line,
};
pub use policy::{
    ALERT_METADATA_ENDPOINT, ALERT_SENSITIVE_PATH, ALERT_UNEXPECTED_EXEC, ALERT_UNUSUAL_CONNECT,
    Alert, Policy, Severity,
};
pub use proctree::{ProcTree, TreeUpdate};
pub use rules::{
    ComponentRule, RuleAction, RuleDecision, component_path, resolve_action, resolve_decision,
};
pub use status::{
    StatusCursor, StatusEvent, StatusPhase, StatusSample, StatusTracker, format_status_line,
};
pub use track::{
    ProcSnapshot, ReconcilePlan, SeedEdit, SeedPlan, TrackEdit, plan_reconcile, plan_sync_seed,
};

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use asprey_common::{Event, KIND_CONNECT, KIND_FORK, KIND_OPEN};

    use crate::{
        ALERT_SENSITIVE_PATH, ComponentRule, EmitMode, EnforceAction, INTEREST_NOISE, Observation,
        Policy, ProcTree, RuleAction, RuleDecision, Severity, StatusEvent, StatusPhase,
        StatusTracker, component_path, enforcement_action, interpret, record_component_match,
        resolve_decision, to_json_line,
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

    /// Flag run: no component rules, built-in lists, `enforce` on.
    /// `blocked` is the caller's kill result. This test does not call `kill`.
    fn finish(event: &Event, observation: &mut Observation, blocked: bool) -> Pipeline {
        let action = flag_run_action(event, observation);
        let json = to_json_line(event, observation);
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
        decide(event, observation, &[], true)
    }

    fn decide(
        event: &Event,
        observation: &mut Observation,
        rules: &[ComponentRule],
        enforce: bool,
    ) -> Option<EnforceAction> {
        let builtin_sensitive = observation.alerts.contains(&ALERT_SENSITIVE_PATH);
        let decision = match component_path(event.kind, &observation.target) {
            Some(path) => resolve_decision(path, rules, builtin_sensitive, enforce),
            None => RuleDecision {
                action: None,
                component_hit: false,
            },
        };
        if decision.component_hit {
            record_component_match(observation, EmitMode::Default);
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
        assert_eq!(killed.action, Some(EnforceAction::Terminate));
        assert_eq!(alerted.action, Some(EnforceAction::Terminate));
        assert_eq!(killed.phase, StatusPhase::Blocked);
        assert_ne!(killed.phase, StatusPhase::Alert);
        assert_eq!(alerted.phase, StatusPhase::Alert);
        assert_eq!(killed.json, alerted.json);
        assert!(killed.json.contains("\"v\":2"));
        let parsed: serde_json::Value = serde_json::from_str(&killed.json).unwrap();
        assert_eq!(parsed["v"].as_u64(), Some(2));
        assert!(
            parsed
                .as_object()
                .unwrap()
                .keys()
                .all(|key| !key.contains("enforce"))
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

        // Boot-file run: component rules are the only component source.
        let mut policy = Policy::builtin();
        policy.sensitive_components.clear();
        let mut boot_tree = ProcTree::new();
        let mut boot = interpret(&mut boot_tree, &policy, &open, EmitMode::AlertsOnly);
        assert!(boot.alerts.is_empty());
        let rules = [ComponentRule {
            path: ".ssh".to_string(),
            action: RuleAction::Deny,
        }];
        let builtin_sensitive = boot.alerts.contains(&ALERT_SENSITIVE_PATH);
        let decision = resolve_decision(&boot.target, &rules, builtin_sensitive, true);
        assert!(decision.component_hit);
        assert_eq!(decision.action, Some(RuleAction::Deny));
        record_component_match(&mut boot, EmitMode::AlertsOnly);
        assert!(boot.alerts.contains(&ALERT_SENSITIVE_PATH));
        assert_eq!(boot.severity, Some(Severity::High));
        assert!(boot.emit);
        assert_eq!(enforcement_action(decision.action), None);
        assert_eq!(observe_phase(&open, &boot, true), StatusPhase::Blocked);

        // A component log stays log when enforce is on and the built-in
        // component list did not hit.
        let log_open = open_path(b"/home/a/work/notes");
        let mut log_tree = ProcTree::new();
        let mut logged = interpret(&mut log_tree, &policy, &log_open, EmitMode::Default);
        let log_rules = [ComponentRule {
            path: "work".to_string(),
            action: RuleAction::Log,
        }];
        assert_eq!(decide(&log_open, &mut logged, &log_rules, true), None);
        assert_eq!(logged.alerts, vec!["sensitive_path"]);
        assert_eq!(logged.severity, Some(Severity::High));
        assert_eq!(observe_phase(&log_open, &logged, false), StatusPhase::Alert);
    }
}
