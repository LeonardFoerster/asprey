//! Apply one kernel event to the process tree and the policy.
//!
//! Opens of libraries, procfs, sysfs, and device nodes are marked `noise`
//! and omitted unless the caller asks for every event. Alerts are never
//! treated as noise. Fork, exec, exit, connect, and ordinary file opens
//! stay in the log.

use asprey_common::{Event, KIND_CONNECT, KIND_EXEC, KIND_EXIT, KIND_FORK, KIND_OPEN, kind_name};

use crate::decode::{bytes_to_string, format_sockaddr};
use crate::policy::{ALERT_SENSITIVE_PATH, Alert, Policy, Severity, basename, max_severity};
use crate::proctree::{ProcTree, TreeUpdate};

pub const INTEREST_HIGH: &str = "high";
pub const INTEREST_MEDIUM: &str = "medium";
pub const INTEREST_LOW: &str = "low";
pub const INTEREST_NOISE: &str = "noise";

/// What the daemon writes. The tree and the counters are updated either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmitMode {
    /// Drop opens classified as noise.
    Default,
    /// Write every event, including noise.
    All,
    /// Write only events that raised an alert.
    AlertsOnly,
}

pub struct Observation {
    pub emit: bool,
    pub alerts: Vec<&'static str>,
    pub severity: Option<Severity>,
    pub interest: &'static str,
    pub access: &'static str,
    pub ancestors: String,
    pub comm: String,
    pub target: String,
    pub updates: Vec<TreeUpdate>,
}

pub fn interpret(
    tree: &mut ProcTree,
    policy: &Policy,
    event: &Event,
    mode: EmitMode,
) -> Observation {
    let kernel_comm = bytes_to_string(&event.comm);
    let (comm, target) = match event.kind {
        KIND_CONNECT => (kernel_comm, format_sockaddr(&event.target)),
        KIND_EXEC => {
            let path = bytes_to_string(&event.target);
            let base = basename(&path).to_string();
            let comm = if base.is_empty() { kernel_comm } else { base };
            (comm, path)
        }
        _ => (kernel_comm, bytes_to_string(&event.target)),
    };

    let updates = match event.kind {
        KIND_FORK => tree.observe_fork(event.ts_ns, event.pid, event.ppid, event.root_pid, &comm),
        KIND_EXEC => tree.observe_exec(
            event.ts_ns,
            event.pid,
            event.ppid,
            event.root_pid,
            &comm,
            &target,
        ),
        KIND_EXIT => {
            // The probe records the thread-group id in `pid` and the exiting
            // task in `tid`. A sibling thread exiting is not the process
            // exiting. Its parent in the tree is the leader.
            let exiting = if event.tid != 0 { event.tid } else { event.pid };
            let parent = if event.tid != 0 && event.tid != event.pid {
                event.pid
            } else {
                event.ppid
            };
            tree.observe_exit(event.ts_ns, exiting, parent, event.root_pid, &comm)
        }
        _ => tree.ensure(event.ts_ns, event.pid, event.ppid, event.root_pid, &comm),
    };

    let found = policy.alerts(event.kind, &target);
    let severity = max_severity(&found);
    let alerts: Vec<&'static str> = found.iter().map(|alert| alert.code).collect();
    let interest = interest_of(event.kind, &target, &found);
    let access = access_of(event.kind, event.flags);
    // Ancestry is the chain of the process the event is about. An exit
    // event's `pid` is the leader; the node we marked dead may be a thread.
    let subject = if event.kind == KIND_EXIT && event.tid != 0 {
        event.tid
    } else {
        event.pid
    };
    let ancestors = tree.ancestry(subject);
    let emit = match mode {
        EmitMode::All => true,
        EmitMode::AlertsOnly => !alerts.is_empty(),
        EmitMode::Default => interest != INTEREST_NOISE,
    };
    Observation {
        emit,
        alerts,
        severity,
        interest,
        access,
        ancestors,
        comm,
        target,
        updates,
    }
}

/// A component rule matched. The alert is `sensitive_path` at high severity
/// for `deny`, `kill`, and `log`, and the event is not noise, so every emit
/// mode writes it.
pub fn record_component_match(observation: &mut Observation) {
    if !observation.alerts.contains(&ALERT_SENSITIVE_PATH) {
        observation.alerts.push(ALERT_SENSITIVE_PATH);
    }
    observation.severity = Some(Severity::High);
    observation.interest = INTEREST_HIGH;
    observation.emit = true;
}

pub fn to_json_line(event: &Event, observation: &Observation, enforced: &str) -> String {
    serde_json::json!({
        "v": 3,
        "enforced": enforced,
        "ts_ns": event.ts_ns,
        "kind": kind_name(event.kind),
        "action": kind_name(event.kind),
        "pid": event.pid,
        "tid": event.tid,
        "ppid": event.ppid,
        "root_pid": event.root_pid,
        "uid": event.uid,
        "comm": observation.comm,
        "target": observation.target,
        "access": observation.access,
        "flags": event.flags,
        "aux": event.aux,
        "interest": observation.interest,
        "severity": observation.severity.map(Severity::as_str),
        "alerts": observation.alerts,
        "ancestors": observation.ancestors,
    })
    .to_string()
}

fn interest_of(kind: u32, target: &str, alerts: &[Alert]) -> &'static str {
    match max_severity(alerts) {
        Some(Severity::High) => INTEREST_HIGH,
        Some(Severity::Medium) => INTEREST_MEDIUM,
        None if kind == KIND_OPEN && open_is_noise(target) => INTEREST_NOISE,
        None => INTEREST_LOW,
    }
}

/// Shared libraries and kernel virtual filesystems dominate an agent's
/// `open` rate and say nothing about what it did. Paths are the syscall
/// argument, so a relative `libfoo.so` is still matched by suffix.
fn open_is_noise(path: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    if path == "/proc"
        || path.starts_with("/proc/")
        || path == "/sys"
        || path.starts_with("/sys/")
        || path.starts_with("/dev/")
    {
        return true;
    }
    if path.starts_with("/usr/lib/")
        || path.starts_with("/usr/lib64/")
        || path.starts_with("/lib/")
        || path.starts_with("/lib64/")
        || path.starts_with("/usr/share/locale/")
        || path.starts_with("/usr/lib/locale/")
    {
        return true;
    }
    if path.ends_with(".so") || path.contains(".so.") {
        return true;
    }
    path.ends_with("/ld.so.cache") || path.ends_with("/locale-archive")
}

fn access_of(kind: u32, flags: u32) -> &'static str {
    match kind {
        // `O_ACCMODE` is the low two bits: 0 read, 1 write, 2 read-write.
        KIND_OPEN => match flags & 0b11 {
            0 => "read",
            1 => "write",
            _ => "rdwr",
        },
        KIND_EXEC => "exec",
        KIND_CONNECT => "connect",
        KIND_FORK => "fork",
        KIND_EXIT => "exit",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asprey_common::{KIND_CONNECT, KIND_EXEC, KIND_EXIT, KIND_FORK, KIND_OPEN};

    fn put_str(buf: &mut [u8], text: &str) {
        buf[..text.len()].copy_from_slice(text.as_bytes());
    }

    #[test]
    fn open_of_ssh_alerts_and_names_the_agent() {
        let mut tree = ProcTree::new();
        tree.upsert_root(10, 1, "claude", "");
        let mut event = Event::new();
        event.kind = KIND_OPEN;
        event.pid = 11;
        event.tid = 11;
        event.ppid = 10;
        event.root_pid = 10;
        event.ts_ns = 50;
        put_str(&mut event.comm, "bash");
        put_str(&mut event.target, "/home/a/.ssh/config");
        let observation = interpret(&mut tree, &Policy::builtin(), &event, EmitMode::Default);
        assert_eq!(observation.alerts, vec!["sensitive_path"]);
        assert_eq!(observation.severity, Some(Severity::High));
        assert_eq!(observation.interest, INTEREST_HIGH);
        assert_eq!(observation.access, "read");
        assert!(observation.emit);
        assert_eq!(observation.ancestors, "10:claude/11:bash");
        let line = to_json_line(&event, &observation, "");
        assert!(line.contains("\"kind\":\"open\""));
        assert!(line.contains("\"action\":\"open\""));
        assert!(line.contains("\"v\":3"));
        assert!(line.contains("sensitive_path"));
        assert!(line.contains("\"severity\":\"high\""));
    }

    #[test]
    fn alerts_only_suppresses_a_normal_open() {
        let mut tree = ProcTree::new();
        let mut event = Event::new();
        event.kind = KIND_OPEN;
        event.pid = 3;
        event.root_pid = 3;
        put_str(&mut event.comm, "git");
        put_str(&mut event.target, "/tmp/x");
        let observation = interpret(&mut tree, &Policy::builtin(), &event, EmitMode::AlertsOnly);
        assert!(!observation.emit);
        assert!(observation.alerts.is_empty());
        assert_eq!(observation.interest, INTEREST_LOW);
    }

    #[test]
    fn library_opens_are_noise_unless_every_event_is_requested() {
        let mut tree = ProcTree::new();
        let mut event = Event::new();
        event.kind = KIND_OPEN;
        event.pid = 3;
        event.root_pid = 3;
        put_str(&mut event.comm, "node");
        put_str(&mut event.target, "/usr/lib/libc.so.6");
        let hidden = interpret(&mut tree, &Policy::builtin(), &event, EmitMode::Default);
        assert!(!hidden.emit);
        assert_eq!(hidden.interest, INTEREST_NOISE);
        let shown = interpret(&mut tree, &Policy::builtin(), &event, EmitMode::All);
        assert!(shown.emit);
    }

    #[test]
    fn a_sensitive_open_is_not_hidden_as_noise() {
        let mut tree = ProcTree::new();
        let mut event = Event::new();
        event.kind = KIND_OPEN;
        event.pid = 3;
        event.root_pid = 3;
        event.flags = 1;
        put_str(&mut event.comm, "bash");
        put_str(&mut event.target, "/home/a/.aws/credentials");
        let observation = interpret(&mut tree, &Policy::builtin(), &event, EmitMode::Default);
        assert!(observation.emit);
        assert_eq!(observation.interest, INTEREST_HIGH);
        assert_eq!(observation.access, "write");
    }

    #[test]
    fn exec_uses_the_new_basename() {
        let mut tree = ProcTree::new();
        tree.upsert_root(10, 1, "bash", "");
        let mut event = Event::new();
        event.kind = KIND_EXEC;
        event.pid = 10;
        event.ppid = 1;
        event.root_pid = 10;
        event.ts_ns = 20;
        put_str(&mut event.comm, "bash");
        put_str(&mut event.target, "/usr/bin/nc");
        let observation = interpret(&mut tree, &Policy::builtin(), &event, EmitMode::AlertsOnly);
        assert!(observation.emit);
        assert_eq!(observation.comm, "nc");
        assert_eq!(observation.alerts, vec!["unexpected_exec"]);
        assert_eq!(observation.severity, Some(Severity::Medium));
        assert_eq!(observation.interest, INTEREST_MEDIUM);
        assert_eq!(tree.get(10).unwrap().exe, "/usr/bin/nc");
    }

    #[test]
    fn thread_exit_does_not_retire_the_leader() {
        let mut tree = ProcTree::new();
        tree.upsert_root(10, 1, "claude", "");
        tree.observe_fork(10, 11, 10, 10, "claude");
        let mut event = Event::new();
        event.kind = KIND_EXIT;
        event.pid = 10;
        event.tid = 11;
        event.ppid = 1;
        event.root_pid = 10;
        event.ts_ns = 30;
        put_str(&mut event.comm, "claude");
        let observation = interpret(&mut tree, &Policy::builtin(), &event, EmitMode::Default);
        assert!(observation.emit);
        assert!(tree.get(10).unwrap().alive, "leader stays");
        assert!(!tree.get(11).unwrap().alive, "thread is dead");
        assert_eq!(observation.ancestors, "10:claude/11:claude");
    }

    #[test]
    fn exit_before_fork_still_attributes_the_child() {
        let mut tree = ProcTree::new();
        tree.upsert_root(10, 1, "claude", "");
        let mut exit = Event::new();
        exit.kind = KIND_EXIT;
        exit.pid = 11;
        exit.tid = 11;
        exit.ppid = 10;
        exit.root_pid = 10;
        exit.ts_ns = 200;
        put_str(&mut exit.comm, "bash");
        interpret(&mut tree, &Policy::builtin(), &exit, EmitMode::Default);
        let mut fork = Event::new();
        fork.kind = KIND_FORK;
        fork.pid = 11;
        fork.tid = 11;
        fork.ppid = 10;
        fork.root_pid = 10;
        fork.ts_ns = 100;
        put_str(&mut fork.comm, "bash");
        let observation = interpret(&mut tree, &Policy::builtin(), &fork, EmitMode::Default);
        assert!(!tree.get(11).unwrap().alive);
        assert_eq!(observation.ancestors, "10:claude/11:bash");
    }

    #[test]
    fn connect_to_metadata_is_high() {
        let mut tree = ProcTree::new();
        tree.upsert_root(10, 1, "claude", "");
        let mut event = Event::new();
        event.kind = KIND_CONNECT;
        event.pid = 10;
        event.tid = 10;
        event.ppid = 1;
        event.root_pid = 10;
        event.flags = 2;
        event.target[0] = 2;
        event.target[2] = 0;
        event.target[3] = 80;
        event.target[4] = 169;
        event.target[5] = 254;
        event.target[6] = 169;
        event.target[7] = 254;
        put_str(&mut event.comm, "claude");
        let observation = interpret(&mut tree, &Policy::builtin(), &event, EmitMode::Default);
        assert_eq!(observation.target, "169.254.169.254:80");
        assert_eq!(observation.alerts, vec!["metadata_endpoint"]);
        assert_eq!(observation.severity, Some(Severity::High));
        assert_eq!(observation.access, "connect");
    }

    #[test]
    fn kind_names_cover_every_probe() {
        assert_eq!(kind_name(KIND_FORK), "fork");
        assert_eq!(kind_name(KIND_EXEC), "exec");
        assert_eq!(kind_name(KIND_EXIT), "exit");
        assert_eq!(kind_name(KIND_OPEN), "open");
        assert_eq!(kind_name(KIND_CONNECT), "connect");
        assert_eq!(kind_name(0), "other");
    }

    #[test]
    fn json_line_records_kill_and_skip() {
        let event = Event::new();
        let observation = Observation {
            emit: true,
            alerts: Vec::new(),
            severity: None,
            interest: crate::INTEREST_NOISE,
            access: "",
            ancestors: String::new(),
            comm: "bash".to_string(),
            target: String::new(),
            updates: Vec::new(),
        };
        let killed = to_json_line(&event, &observation, "kill");
        let skipped = to_json_line(&event, &observation, "skipped");
        assert!(killed.contains("\"v\":3"));
        assert!(killed.contains("\"enforced\":\"kill\""));
        assert!(skipped.contains("\"enforced\":\"skipped\""));
    }
}
