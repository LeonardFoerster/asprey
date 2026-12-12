//! Decide when a detection becomes an enforcement action.
//!
//! Tracepoints run at `sys_enter` and their return value does not fail the
//! syscall, so the daemon applies the decision after `interpret`. The only
//! action is to terminate the offending thread group. Medium alerts and
//! metadata connects stay observations.

use crate::policy::ALERT_SENSITIVE_PATH;

/// What the daemon should do with one interpreted event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnforceAction {
    /// `sensitive_path` on an open, exec, or unix connect.
    Terminate,
}

/// High-severity credential paths are the only enforced class.
/// Metadata addresses and medium alerts are left as alerts.
pub fn enforcement_action(alerts: &[&str]) -> Option<EnforceAction> {
    if alerts.contains(&ALERT_SENSITIVE_PATH) {
        Some(EnforceAction::Terminate)
    } else {
        None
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
/// Zero means the scan has not stamped it yet. `live_starttime` is `None`
/// when `/proc/<pid>/stat` cannot be read.
pub fn enforce_gate(
    pid: u32,
    our_pid: u32,
    expected_starttime: u64,
    live_starttime: Option<u64>,
) -> EnforceGate {
    if pid <= 1 {
        return EnforceGate::Skip("refusing to signal a protected pid");
    }
    if pid == our_pid {
        return EnforceGate::Skip("refusing to signal the daemon");
    }
    if expected_starttime != 0 {
        match live_starttime {
            None => return EnforceGate::Skip("process already exited"),
            Some(actual) if actual != expected_starttime => {
                return EnforceGate::Skip("pid was reused");
            }
            Some(_) => {}
        }
    }
    EnforceGate::Kill
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{ALERT_METADATA_ENDPOINT, ALERT_UNEXPECTED_EXEC, ALERT_UNUSUAL_CONNECT};

    #[test]
    fn sensitive_path_terminates() {
        assert_eq!(
            enforcement_action(&[ALERT_SENSITIVE_PATH]),
            Some(EnforceAction::Terminate)
        );
        assert_eq!(
            enforcement_action(&[ALERT_SENSITIVE_PATH, ALERT_UNEXPECTED_EXEC]),
            Some(EnforceAction::Terminate)
        );
    }

    #[test]
    fn other_alerts_stay_observations() {
        assert_eq!(enforcement_action(&[]), None);
        assert_eq!(enforcement_action(&[ALERT_METADATA_ENDPOINT]), None);
        assert_eq!(enforcement_action(&[ALERT_UNEXPECTED_EXEC]), None);
        assert_eq!(enforcement_action(&[ALERT_UNUSUAL_CONNECT]), None);
    }

    #[test]
    fn builtin_alerts_terminate_only_sensitive_paths() {
        let policy = crate::policy::Policy::builtin();
        let decide = |kind, target: &str| {
            let alerts = policy.alerts(kind, target);
            let codes: Vec<&str> = alerts.iter().map(|alert| alert.code).collect();
            enforcement_action(&codes)
        };
        use asprey_common::{KIND_CONNECT, KIND_EXEC, KIND_OPEN};
        assert_eq!(
            decide(KIND_OPEN, "/home/a/.ssh/config"),
            Some(EnforceAction::Terminate)
        );
        assert_eq!(
            decide(KIND_EXEC, "/tmp/id_ed25519"),
            Some(EnforceAction::Terminate)
        );
        assert_eq!(
            decide(KIND_CONNECT, "unix:/home/a/.ssh/agent"),
            Some(EnforceAction::Terminate)
        );
        assert_eq!(
            decide(KIND_EXEC, "/home/a/.ssh/nc"),
            Some(EnforceAction::Terminate)
        );
        assert_eq!(decide(KIND_EXEC, "/usr/bin/nc"), None);
        assert_eq!(decide(KIND_CONNECT, "169.254.169.254:80"), None);
        assert_eq!(decide(KIND_CONNECT, "127.0.0.1:4444"), None);
        assert_eq!(decide(KIND_OPEN, "/etc/hostname"), None);
    }

    #[test]
    fn gate_refuses_protected_and_reused_pids() {
        assert_eq!(
            enforce_gate(0, 50, 0, None),
            EnforceGate::Skip("refusing to signal a protected pid")
        );
        assert_eq!(
            enforce_gate(1, 50, 0, None),
            EnforceGate::Skip("refusing to signal a protected pid")
        );
        assert_eq!(
            enforce_gate(50, 50, 9, Some(9)),
            EnforceGate::Skip("refusing to signal the daemon")
        );
        assert_eq!(
            enforce_gate(80, 50, 9, None),
            EnforceGate::Skip("process already exited")
        );
        assert_eq!(
            enforce_gate(80, 50, 9, Some(10)),
            EnforceGate::Skip("pid was reused")
        );
        assert_eq!(enforce_gate(80, 50, 9, Some(9)), EnforceGate::Kill);
        // Starttime 0 means the scan has not stamped the key, so the
        // `/proc` checks are skipped and the daemon still calls `kill`.
        assert_eq!(enforce_gate(80, 50, 0, None), EnforceGate::Kill);
        assert_eq!(enforce_gate(80, 50, 0, Some(9)), EnforceGate::Kill);
    }
}
