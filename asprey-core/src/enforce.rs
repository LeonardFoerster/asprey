//! Decide when a resolved action becomes a userspace signal.
//!
//! `kill` is applied after `interpret`, because the tracepoints run at
//! `sys_enter` and cannot fail the syscall. `deny` returns `ENOENT` from the
//! LSM hook and does not signal. `log` stays an alert. Metadata connects and
//! medium alerts stay observations unless the boot file's `actions` map sets
//! that class to `kill`.

use crate::rules::RuleAction;

/// What the daemon should do with one interpreted event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnforceAction {
    /// A resolved `kill`. The daemon calls `terminate_group`.
    Terminate,
}

/// `kill` is the only action that signals. `deny` is already decided in the
/// kernel, and `log` stays an alert.
pub fn enforcement_action(action: Option<RuleAction>) -> Option<EnforceAction> {
    match action {
        Some(RuleAction::Kill) => Some(EnforceAction::Terminate),
        Some(RuleAction::Deny | RuleAction::Log) | None => None,
    }
}

/// Result of the checks that run before `kill`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnforceGate {
    Kill,
    /// Enforcement cannot be applied. The caller keeps the alert and logs this.
    Skip(&'static str),
}

/// `expected_starttime` is the `/proc` starttime stored for this pid.
/// `live_starttime` is `None` when `/proc/<pid>/stat` cannot be read.
///
/// Zero means the scan has not stamped the key, as for a process the agent
/// has just forked. `event_ticks` is when the event happened, in the same
/// ticks as a starttime. The process that made the event started no later
/// than that, and a reuse of its pid started after it.
pub fn enforce_gate(
    pid: u32,
    our_pid: u32,
    expected_starttime: u64,
    live_starttime: Option<u64>,
    event_ticks: u64,
) -> EnforceGate {
    if pid <= 1 {
        return EnforceGate::Skip("refusing to signal a protected pid");
    }
    if pid == our_pid {
        return EnforceGate::Skip("refusing to signal the daemon");
    }
    let Some(actual) = live_starttime else {
        return EnforceGate::Skip("process already exited");
    };
    let same = if expected_starttime == 0 {
        actual <= event_ticks
    } else {
        actual == expected_starttime
    };
    if !same {
        return EnforceGate::Skip("pid was reused");
    }
    EnforceGate::Kill
}

/// A probe's `CLOCK_MONOTONIC` stamp in `/proc` starttime ticks, which count
/// from boot and include suspend. `monotonic_ns` and `boottime_ns` are the
/// two clocks now.
pub fn event_start_ticks(
    event_ns: u64,
    monotonic_ns: u64,
    boottime_ns: u64,
    ticks_per_second: u64,
) -> u64 {
    let suspended = boottime_ns.saturating_sub(monotonic_ns);
    let since_boot = u128::from(event_ns) + u128::from(suspended);
    (since_boot * u128::from(ticks_per_second) / 1_000_000_000) as u64
}

#[cfg(test)]
mod tests {
    use asprey_common::{KIND_CONNECT, KIND_EXEC, KIND_OPEN};

    use super::*;
    use crate::policy::{ALERT_SENSITIVE_PATH, Policy};
    use crate::rules::{ComponentRule, component_path, resolve_action};

    #[test]
    fn only_kill_terminates() {
        assert_eq!(
            enforcement_action(Some(RuleAction::Kill)),
            Some(EnforceAction::Terminate)
        );
        assert_eq!(enforcement_action(Some(RuleAction::Deny)), None);
        assert_eq!(enforcement_action(Some(RuleAction::Log)), None);
        assert_eq!(enforcement_action(None), None);
    }

    #[test]
    fn component_log_does_not_terminate_when_enforce_is_on() {
        let rules = [ComponentRule {
            path: ".ssh".to_string(),
            action: RuleAction::Log,
        }];
        let action = resolve_action("/home/a/.ssh/config", &rules, false);
        assert_eq!(action, Some(RuleAction::Log));
        assert_eq!(enforcement_action(action), None);
    }

    /// Empty rules. A built-in sensitive path is log, so it does not signal.
    #[test]
    fn builtin_sensitive_does_not_terminate() {
        let policy = Policy::builtin();
        let decide = |kind, target: &str| {
            let alerts = policy.alerts(kind, target);
            let builtin = alerts
                .iter()
                .any(|alert| alert.code == ALERT_SENSITIVE_PATH);
            let action = match component_path(kind, target) {
                Some(path) => resolve_action(path, &[], builtin),
                None => None,
            };
            enforcement_action(action)
        };
        assert_eq!(decide(KIND_OPEN, "/home/a/.ssh/config"), None);
        assert_eq!(decide(KIND_EXEC, "/tmp/id_ed25519"), None);
        assert_eq!(decide(KIND_CONNECT, "unix:/home/a/.ssh/agent"), None);
        assert_eq!(decide(KIND_EXEC, "/home/a/.ssh/nc"), None);
        assert_eq!(decide(KIND_EXEC, "/usr/bin/nc"), None);
        assert_eq!(decide(KIND_CONNECT, "169.254.169.254:80"), None);
        assert_eq!(decide(KIND_CONNECT, "127.0.0.1:4444"), None);
        assert_eq!(decide(KIND_OPEN, "/etc/hostname"), None);
    }

    #[test]
    fn component_kill_terminates_and_deny_does_not() {
        let kill = resolve_action(
            "/home/a/work/notes",
            &[ComponentRule {
                path: "work".to_string(),
                action: RuleAction::Kill,
            }],
            false,
        );
        let deny = resolve_action(
            "/home/a/.ssh/config",
            &[ComponentRule {
                path: ".ssh".to_string(),
                action: RuleAction::Deny,
            }],
            true,
        );
        assert_eq!(enforcement_action(kill), Some(EnforceAction::Terminate));
        assert_eq!(enforcement_action(deny), None);
    }

    #[test]
    fn gate_refuses_protected_and_reused_pids() {
        assert_eq!(
            enforce_gate(0, 50, 0, None, 100),
            EnforceGate::Skip("refusing to signal a protected pid")
        );
        assert_eq!(
            enforce_gate(1, 50, 0, None, 100),
            EnforceGate::Skip("refusing to signal a protected pid")
        );
        assert_eq!(
            enforce_gate(50, 50, 9, Some(9), 100),
            EnforceGate::Skip("refusing to signal the daemon")
        );
        assert_eq!(
            enforce_gate(80, 50, 9, None, 100),
            EnforceGate::Skip("process already exited")
        );
        assert_eq!(
            enforce_gate(80, 50, 9, Some(10), 100),
            EnforceGate::Skip("pid was reused")
        );
        assert_eq!(enforce_gate(80, 50, 9, Some(9), 100), EnforceGate::Kill);
    }

    /// The fork probe stores starttime 0 until the next scan.
    #[test]
    fn gate_kills_an_unstamped_process_that_is_old_enough_for_the_event() {
        assert_eq!(enforce_gate(80, 50, 0, Some(99), 100), EnforceGate::Kill);
        assert_eq!(enforce_gate(80, 50, 0, Some(100), 100), EnforceGate::Kill);
        assert_eq!(
            enforce_gate(80, 50, 0, Some(101), 100),
            EnforceGate::Skip("pid was reused")
        );
        assert_eq!(
            enforce_gate(80, 50, 0, None, 100),
            EnforceGate::Skip("process already exited")
        );
    }

    #[test]
    fn event_ticks_count_the_time_suspended() {
        use super::event_start_ticks;
        // 2 s on the probe clock, after 5 s asleep, at 100 ticks a second.
        assert_eq!(
            event_start_ticks(2_000_000_000, 3_000_000_000, 8_000_000_000, 100),
            700
        );
    }
}
