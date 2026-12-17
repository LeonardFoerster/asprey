//! Three-state status derived from an interpreted event.
//!
//! [`StatusTracker::sample`] is the source. It does not write to a terminal.
//! The daemon paints [`format_status_line`] on `/dev/tty` when `--status` is
//! set. A later tray or agent should call `sample` and keep its own
//! [`StatusCursor`], rather than scraping that row.
//!
//! High severity stays [`StatusPhase::Alert`] for the hold interval so the
//! reason remains readable. A terminated sensitive-path access stays
//! [`StatusPhase::Blocked`] for that same interval and outranks an alert.
//! Any other attributed event is [`StatusPhase::Watching`] until
//! `idle_after` passes with no events. Noise opens refresh that timer and
//! do not replace a more specific detail.

use std::time::{Duration, Instant};

use asprey_common::{KIND_CONNECT, KIND_EXEC};

use crate::policy::{ALERT_METADATA_ENDPOINT, ALERT_SENSITIVE_PATH, Severity};

const DETAIL_MAX: usize = 100;
const DETAIL_IDLE: &str = "no recent activity";
const DETAIL_ACTIVITY: &str = "agent activity";

/// What the status line is showing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusPhase {
    /// The monitor is running and no attributed event arrived inside the idle window.
    Idle,
    /// Attributed activity that is not a held high-severity alert.
    Watching,
    /// A high-severity action, still inside the hold interval.
    Alert,
    /// `--enforce` terminated the process that touched a sensitive path.
    Blocked,
}

impl StatusPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Watching => "watching",
            Self::Alert => "alert",
            Self::Blocked => "blocked",
        }
    }

    /// Fixed-width label used on the terminal line.
    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "IDLE",
            Self::Watching => "WATCHING",
            Self::Alert => "ALERT",
            Self::Blocked => "BLOCKED",
        }
    }
}

/// One interpreted event, borrowed from the observation the daemon already has.
#[derive(Clone, Copy, Debug)]
pub struct StatusEvent<'a> {
    pub kind: u32,
    pub access: &'a str,
    pub target: &'a str,
    pub comm: &'a str,
    /// Library, procfs, sysfs, and device opens. They keep the phase active
    /// without replacing a more specific watching detail.
    pub noise: bool,
    pub severity: Option<Severity>,
    pub alerts: &'a [&'static str],
    /// The daemon terminated this process. Stronger than a plain alert.
    pub blocked: bool,
}

/// Phase plus the clause drawn after the label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusSample {
    pub phase: StatusPhase,
    pub detail: String,
}

/// Compact line: `asprey  ALERT     accessed ~/.ssh/id_rsa`.
pub fn format_status_line(sample: &StatusSample) -> String {
    format!("asprey  {:<8}  {}", sample.phase.label(), sample.detail)
}

#[derive(Debug)]
pub struct StatusTracker {
    idle_after: Duration,
    alert_hold: Duration,
    home: Option<String>,
    last_event: Option<Instant>,
    alert_until: Option<Instant>,
    alert_detail: String,
    blocked_until: Option<Instant>,
    blocked_detail: String,
    watching_detail: String,
}

impl StatusTracker {
    /// `home` is the `HOME` directory, used only to shorten paths on the line.
    pub fn new(idle_after: Duration, alert_hold: Duration) -> Self {
        Self::with_home(idle_after, alert_hold, std::env::var("HOME").ok())
    }

    pub fn with_home(idle_after: Duration, alert_hold: Duration, home: Option<String>) -> Self {
        Self {
            idle_after,
            alert_hold,
            home,
            last_event: None,
            alert_until: None,
            alert_detail: String::new(),
            blocked_until: None,
            blocked_detail: String::new(),
            watching_detail: String::new(),
        }
    }

    pub fn observe(&mut self, now: Instant, event: StatusEvent<'_>) {
        self.last_event = Some(now);
        if event.blocked {
            self.blocked_detail = blocked_reason(&event, self.home.as_deref());
            self.blocked_until = Some(now + self.alert_hold);
        } else if event.severity == Some(Severity::High) {
            self.alert_detail = alert_reason(&event, self.home.as_deref());
            self.alert_until = Some(now + self.alert_hold);
        }
        // Noise is the common open path. Leave the previous detail in place
        // so a library storm does not allocate a new string per event.
        if event.noise {
            if self.watching_detail.is_empty() {
                self.watching_detail = DETAIL_ACTIVITY.to_string();
            }
        } else {
            let detail = watch_reason(&event, self.home.as_deref());
            if self.watching_detail != detail {
                self.watching_detail = detail;
            }
        }
    }

    /// The monitor lost something: a dropped record, a failed path copy, or
    /// a full map. Shown as an alert for the hold. A deny still outranks it.
    pub fn degrade(&mut self, now: Instant, detail: String) {
        self.last_event = Some(now);
        self.alert_detail = detail;
        self.alert_until = Some(now + self.alert_hold);
    }

    /// Phase and detail at `now`. This is the value a terminal row, a tray
    /// icon, or another agent should display.
    pub fn sample(&self, now: Instant) -> StatusSample {
        StatusSample {
            phase: self.phase_at(now),
            detail: self.detail_at(now).to_string(),
        }
    }

    fn phase_at(&self, now: Instant) -> StatusPhase {
        if self.blocked_until.is_some_and(|until| now < until) {
            return StatusPhase::Blocked;
        }
        if self.alert_until.is_some_and(|until| now < until) {
            return StatusPhase::Alert;
        }
        match self.last_event {
            Some(at) if now.saturating_duration_since(at) < self.idle_after => {
                StatusPhase::Watching
            }
            _ => StatusPhase::Idle,
        }
    }

    fn detail_at(&self, now: Instant) -> &str {
        match self.phase_at(now) {
            StatusPhase::Blocked => self.blocked_detail.as_str(),
            StatusPhase::Alert => self.alert_detail.as_str(),
            StatusPhase::Watching => {
                if self.watching_detail.is_empty() {
                    DETAIL_ACTIVITY
                } else {
                    self.watching_detail.as_str()
                }
            }
            StatusPhase::Idle => DETAIL_IDLE,
        }
    }
}

/// Last sample a consumer has shown. Independent of [`StatusTracker`], so two
/// consumers can follow one tracker without sharing paint state.
#[derive(Clone, Debug, Default)]
pub struct StatusCursor {
    phase: Option<StatusPhase>,
    detail: String,
}

impl StatusCursor {
    /// An alert is waiting and this cursor has not shown that reason yet.
    pub fn needs_immediate(&self, sample: &StatusSample) -> bool {
        matches!(sample.phase, StatusPhase::Alert | StatusPhase::Blocked)
            && (self.phase != Some(sample.phase) || self.detail != sample.detail)
    }

    pub fn phase_changed(&self, sample: &StatusSample) -> bool {
        self.phase != Some(sample.phase)
    }

    /// Record `sample`. Returns whether it differed from the previous one.
    pub fn push(&mut self, sample: &StatusSample) -> bool {
        if self.phase == Some(sample.phase) && self.detail == sample.detail {
            return false;
        }
        self.phase = Some(sample.phase);
        self.detail.clone_from(&sample.detail);
        true
    }
}

fn blocked_reason(event: &StatusEvent<'_>, home: Option<&str>) -> String {
    let shown = display_path(event.target, home);
    let text = if shown.is_empty() {
        "blocked sensitive path".to_string()
    } else {
        match event.kind {
            KIND_EXEC => format!("blocked exec of {shown}"),
            KIND_CONNECT => format!("blocked connect to {shown}"),
            _ => format!("blocked access to {shown}"),
        }
    };
    clip(text)
}

fn alert_reason(event: &StatusEvent<'_>, home: Option<&str>) -> String {
    let shown = display_path(event.target, home);
    let text = if event.alerts.contains(&ALERT_SENSITIVE_PATH) {
        if shown.is_empty() {
            "sensitive path".to_string()
        } else {
            match event.kind {
                KIND_EXEC => format!("executed {shown}"),
                KIND_CONNECT => format!("connected to {shown}"),
                _ => format!("accessed {shown}"),
            }
        }
    } else if event.alerts.contains(&ALERT_METADATA_ENDPOINT) {
        if shown.is_empty() {
            "metadata endpoint".to_string()
        } else {
            format!("connected to {shown}")
        }
    } else if shown.is_empty() {
        "high-severity action".to_string()
    } else {
        format!("{} {shown}", event.access)
    };
    clip(text)
}

fn watch_reason(event: &StatusEvent<'_>, home: Option<&str>) -> String {
    let shown = display_path(event.target, home);
    if shown.is_empty() {
        let comm = sanitize(event.comm);
        if comm.is_empty() {
            return clip(event.access.to_string());
        }
        return clip(format!("{} {comm}", event.access));
    }
    clip(format!("{} {shown}", event.access))
}

fn display_path(path: &str, home: Option<&str>) -> String {
    // Connect targets keep the `unix:` prefix the decoder already added.
    let (prefix, body) = path
        .strip_prefix("unix:")
        .map(|body| ("unix:", body))
        .unwrap_or(("", path));
    let shortened = match home {
        Some(home) => shorten_home(body, home),
        None => body.to_string(),
    };
    let mut shown = String::with_capacity(prefix.len() + shortened.len());
    shown.push_str(prefix);
    shown.push_str(&shortened);
    sanitize(&shown)
}

fn shorten_home(path: &str, home: &str) -> String {
    let home = home.trim_end_matches('/');
    if home.is_empty() || home == "/" {
        return path.to_string();
    }
    if path == home {
        return "~".to_string();
    }
    let mut prefix = String::with_capacity(home.len() + 1);
    prefix.push_str(home);
    prefix.push('/');
    if let Some(rest) = path.strip_prefix(&prefix) {
        let mut out = String::with_capacity(rest.len() + 2);
        out.push_str("~/");
        out.push_str(rest);
        return out;
    }
    path.to_string()
}

fn sanitize(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { '_' } else { ch })
        .collect()
}

fn clip(text: String) -> String {
    if text.chars().count() <= DETAIL_MAX {
        return text;
    }
    let mut out: String = text.chars().take(DETAIL_MAX - 3).collect();
    out.push_str("...");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use asprey_common::{KIND_CONNECT, KIND_EXEC, KIND_FORK, KIND_OPEN};

    fn tracker() -> StatusTracker {
        StatusTracker::with_home(
            Duration::from_millis(2_000),
            Duration::from_millis(5_000),
            Some("/home/a".to_string()),
        )
    }

    fn at(ms: u64) -> Instant {
        Instant::now() + Duration::from_millis(ms)
    }

    fn ev<'a>(
        kind: u32,
        access: &'a str,
        target: &'a str,
        comm: &'a str,
        noise: bool,
        severity: Option<Severity>,
        alerts: &'a [&'static str],
    ) -> StatusEvent<'a> {
        StatusEvent {
            kind,
            access,
            target,
            comm,
            noise,
            severity,
            alerts,
            blocked: false,
        }
    }

    #[test]
    fn starts_idle_before_any_event() {
        let status = tracker();
        let now = at(0);
        let sample = status.sample(now);
        assert_eq!(sample.phase, StatusPhase::Idle);
        assert_eq!(sample.detail, "no recent activity");
        assert_eq!(sample.phase.as_str(), "idle");
        assert!(StatusCursor::default().phase_changed(&sample));
    }

    #[test]
    fn status_line_is_one_padded_row() {
        let alert = StatusSample {
            phase: StatusPhase::Alert,
            detail: "accessed ~/.ssh/id_rsa".to_string(),
        };
        let watching = StatusSample {
            phase: StatusPhase::Watching,
            detail: "exec git".to_string(),
        };
        let idle = StatusSample {
            phase: StatusPhase::Idle,
            detail: "no recent activity".to_string(),
        };
        assert_eq!(
            format_status_line(&alert),
            "asprey  ALERT     accessed ~/.ssh/id_rsa"
        );
        assert_eq!(format_status_line(&watching), "asprey  WATCHING  exec git");
        assert_eq!(
            format_status_line(&idle),
            "asprey  IDLE      no recent activity"
        );
        assert!(!format_status_line(&alert).contains('\n'));
    }

    #[test]
    fn ordinary_open_becomes_watching() {
        let mut status = tracker();
        let now = at(0);
        status.observe(
            now,
            ev(
                KIND_OPEN,
                "read",
                "/tmp/notes.txt",
                "bash",
                false,
                None,
                &[],
            ),
        );
        let sample = status.sample(now);
        assert_eq!(sample.phase, StatusPhase::Watching);
        assert_eq!(sample.detail, "read /tmp/notes.txt");
        let mut cursor = StatusCursor::default();
        assert!(cursor.push(&sample));
        assert!(!cursor.push(&sample));
    }

    #[test]
    fn sensitive_open_is_alert_and_shortens_home() {
        let mut status = tracker();
        let now = at(0);
        status.observe(
            now,
            ev(
                KIND_OPEN,
                "read",
                "/home/a/.ssh/id_rsa",
                "bash",
                false,
                Some(Severity::High),
                &[ALERT_SENSITIVE_PATH],
            ),
        );
        let sample = status.sample(now);
        let mut cursor = StatusCursor::default();
        assert!(cursor.needs_immediate(&sample));
        assert_eq!(sample.phase, StatusPhase::Alert);
        assert_eq!(sample.detail, "accessed ~/.ssh/id_rsa");
        assert!(cursor.push(&sample));
        assert!(!cursor.needs_immediate(&sample));
        assert_eq!(
            format_status_line(&sample),
            "asprey  ALERT     accessed ~/.ssh/id_rsa"
        );
    }

    #[test]
    fn home_prefix_must_be_a_directory_boundary() {
        let mut status = tracker();
        let now = at(0);
        status.observe(
            now,
            ev(
                KIND_OPEN,
                "read",
                "/home/a2/.ssh/id_rsa",
                "bash",
                false,
                Some(Severity::High),
                &[ALERT_SENSITIVE_PATH],
            ),
        );
        assert_eq!(status.sample(now).detail, "accessed /home/a2/.ssh/id_rsa");
    }

    #[test]
    fn root_home_is_not_shortened() {
        let mut status = StatusTracker::with_home(
            Duration::from_millis(2_000),
            Duration::from_millis(5_000),
            Some("/".to_string()),
        );
        let now = at(0);
        status.observe(
            now,
            ev(
                KIND_OPEN,
                "read",
                "/etc/shadow",
                "bash",
                false,
                Some(Severity::High),
                &[ALERT_SENSITIVE_PATH],
            ),
        );
        assert_eq!(status.sample(now).detail, "accessed /etc/shadow");
    }

    #[test]
    fn metadata_connect_names_the_target() {
        let mut status = tracker();
        let now = at(0);
        status.observe(
            now,
            ev(
                KIND_CONNECT,
                "connect",
                "169.254.169.254:80",
                "python3",
                false,
                Some(Severity::High),
                &[ALERT_METADATA_ENDPOINT],
            ),
        );
        assert_eq!(status.sample(now).detail, "connected to 169.254.169.254:80");
    }

    #[test]
    fn exec_of_a_sensitive_path_says_executed() {
        let mut status = tracker();
        let now = at(0);
        status.observe(
            now,
            ev(
                KIND_EXEC,
                "exec",
                "/home/a/.ssh/id_rsa",
                "id_rsa",
                false,
                Some(Severity::High),
                &[ALERT_SENSITIVE_PATH],
            ),
        );
        assert_eq!(status.sample(now).detail, "executed ~/.ssh/id_rsa");
    }

    #[test]
    fn unix_connect_to_a_sensitive_path_says_connected() {
        let mut status = tracker();
        let now = at(0);
        status.observe(
            now,
            ev(
                KIND_CONNECT,
                "connect",
                "unix:/home/a/.ssh/agent",
                "ssh",
                false,
                Some(Severity::High),
                &[ALERT_SENSITIVE_PATH],
            ),
        );
        assert_eq!(status.sample(now).detail, "connected to unix:~/.ssh/agent");
    }

    #[test]
    fn medium_exec_stays_watching() {
        let mut status = tracker();
        let now = at(0);
        status.observe(
            now,
            ev(
                KIND_EXEC,
                "exec",
                "/usr/bin/nc",
                "nc",
                false,
                Some(Severity::Medium),
                &["unexpected_exec"],
            ),
        );
        let sample = status.sample(now);
        assert_eq!(sample.phase, StatusPhase::Watching);
        assert_eq!(sample.detail, "exec /usr/bin/nc");
        let mut cursor = StatusCursor::default();
        assert!(!cursor.needs_immediate(&sample));
        assert!(cursor.phase_changed(&sample));
        assert!(cursor.push(&sample));
        assert!(!cursor.phase_changed(&sample));
    }

    #[test]
    fn alert_holds_across_later_activity_then_falls_back() {
        let mut status = tracker();
        let start = at(0);
        status.observe(
            start,
            ev(
                KIND_OPEN,
                "read",
                "/home/a/.ssh/id_rsa",
                "bash",
                false,
                Some(Severity::High),
                &[ALERT_SENSITIVE_PATH],
            ),
        );
        // Late enough that the idle window still covers the moment the hold ends.
        status.observe(
            start + Duration::from_millis(4_500),
            ev(KIND_OPEN, "read", "/tmp/x", "bash", false, None, &[]),
        );
        let during = start + Duration::from_millis(4_999);
        assert_eq!(status.sample(during).phase, StatusPhase::Alert);
        assert_eq!(status.sample(during).detail, "accessed ~/.ssh/id_rsa");

        let after = start + Duration::from_millis(5_000);
        let sample = status.sample(after);
        assert_eq!(sample.phase, StatusPhase::Watching);
        assert_eq!(sample.detail, "read /tmp/x");
        assert_eq!(
            status
                .sample(start + Duration::from_millis(4_500 + 2_000))
                .phase,
            StatusPhase::Idle
        );
    }

    #[test]
    fn alert_with_no_later_event_returns_to_idle_when_the_hold_outlasts_idle() {
        let mut status = tracker();
        let start = at(0);
        status.observe(
            start,
            ev(
                KIND_OPEN,
                "read",
                "/home/a/.ssh/config",
                "bash",
                false,
                Some(Severity::High),
                &[ALERT_SENSITIVE_PATH],
            ),
        );
        let after_hold = start + Duration::from_millis(5_000);
        assert_eq!(status.sample(after_hold).phase, StatusPhase::Idle);
    }

    #[test]
    fn after_a_short_hold_the_same_action_stays_watching_until_idle() {
        let mut status = StatusTracker::with_home(
            Duration::from_millis(10_000),
            Duration::from_millis(1_000),
            Some("/home/a".to_string()),
        );
        let start = at(0);
        status.observe(
            start,
            ev(
                KIND_OPEN,
                "read",
                "/home/a/.ssh/id_rsa",
                "bash",
                false,
                Some(Severity::High),
                &[ALERT_SENSITIVE_PATH],
            ),
        );
        let after = start + Duration::from_millis(1_000);
        let sample = status.sample(after);
        assert_eq!(sample.phase, StatusPhase::Watching);
        assert_eq!(sample.detail, "read ~/.ssh/id_rsa");
        assert_eq!(
            status.sample(start + Duration::from_millis(10_000)).phase,
            StatusPhase::Idle
        );
    }

    #[test]
    fn noise_counts_as_activity_but_does_not_replace_the_detail() {
        let mut status = tracker();
        let start = at(0);
        status.observe(
            start,
            ev(
                KIND_OPEN,
                "read",
                "/tmp/notes.txt",
                "bash",
                false,
                None,
                &[],
            ),
        );
        status.observe(
            start + Duration::from_millis(10),
            ev(
                KIND_OPEN,
                "read",
                "/usr/lib/libc.so.6",
                "bash",
                true,
                None,
                &[],
            ),
        );
        let during = start + Duration::from_millis(10 + 1_999);
        let sample = status.sample(during);
        assert_eq!(sample.phase, StatusPhase::Watching);
        assert_eq!(sample.detail, "read /tmp/notes.txt");
        assert_eq!(
            status
                .sample(start + Duration::from_millis(10 + 2_000))
                .phase,
            StatusPhase::Idle
        );
    }

    #[test]
    fn noise_alone_is_agent_activity() {
        let mut status = tracker();
        let now = at(0);
        status.observe(
            now,
            ev(
                KIND_OPEN,
                "read",
                "/usr/lib/libc.so.6",
                "bash",
                true,
                None,
                &[],
            ),
        );
        let sample = status.sample(now);
        assert_eq!(sample.phase, StatusPhase::Watching);
        assert_eq!(sample.detail, "agent activity");
    }

    #[test]
    fn fork_uses_comm_when_the_target_is_empty() {
        let mut status = tracker();
        let now = at(0);
        status.observe(now, ev(KIND_FORK, "fork", "", "bash", false, None, &[]));
        assert_eq!(status.sample(now).detail, "fork bash");
    }

    #[test]
    fn control_characters_and_long_paths_stay_on_one_line() {
        let mut status = tracker();
        let now = at(0);
        status.observe(
            now,
            ev(KIND_OPEN, "read", "/tmp/a\nb", "bash", false, None, &[]),
        );
        assert_eq!(status.sample(now).detail, "read /tmp/a_b");

        let long = format!("/tmp/{}", "a".repeat(200));
        status.observe(now, ev(KIND_OPEN, "read", &long, "bash", false, None, &[]));
        let detail = status.sample(now).detail;
        assert!(detail.ends_with("..."));
        assert!(detail.chars().count() <= DETAIL_MAX);
        assert!(!detail.contains('\n'));
    }

    #[test]
    fn a_new_alert_replaces_the_reason_and_extends_the_hold() {
        let mut status = tracker();
        let start = at(0);
        status.observe(
            start,
            ev(
                KIND_OPEN,
                "read",
                "/home/a/.ssh/id_rsa",
                "bash",
                false,
                Some(Severity::High),
                &[ALERT_SENSITIVE_PATH],
            ),
        );
        let mut cursor = StatusCursor::default();
        assert!(cursor.push(&status.sample(start)));
        let later = start + Duration::from_millis(4_000);
        status.observe(
            later,
            ev(
                KIND_CONNECT,
                "connect",
                "169.254.169.254:80",
                "python3",
                false,
                Some(Severity::High),
                &[ALERT_METADATA_ENDPOINT],
            ),
        );
        assert!(cursor.needs_immediate(&status.sample(later)));
        assert_eq!(
            status.sample(later).detail,
            "connected to 169.254.169.254:80"
        );
        assert_eq!(
            status.sample(later + Duration::from_millis(4_999)).phase,
            StatusPhase::Alert
        );
        // The second alert is the last event, and the idle window is shorter
        // than the hold, so the line goes idle when the reason expires.
        assert_eq!(
            status.sample(later + Duration::from_millis(5_000)).phase,
            StatusPhase::Idle
        );
    }

    #[test]
    fn enforced_sensitive_open_is_blocked_and_outranks_alert() {
        let mut status = tracker();
        let now = at(0);
        status.observe(
            now,
            StatusEvent {
                kind: KIND_OPEN,
                access: "read",
                target: "/home/a/.ssh/id_rsa",
                comm: "bash",
                noise: false,
                severity: Some(Severity::High),
                alerts: &[ALERT_SENSITIVE_PATH],
                blocked: true,
            },
        );
        let sample = status.sample(now);
        assert_eq!(sample.phase, StatusPhase::Blocked);
        assert_eq!(sample.detail, "blocked access to ~/.ssh/id_rsa");
        assert_eq!(
            format_status_line(&sample),
            "asprey  BLOCKED   blocked access to ~/.ssh/id_rsa"
        );
        let cursor = StatusCursor::default();
        assert!(cursor.needs_immediate(&sample));

        let during = now + Duration::from_millis(1_000);
        status.observe(
            during,
            ev(
                KIND_CONNECT,
                "connect",
                "169.254.169.254:80",
                "python3",
                false,
                Some(Severity::High),
                &[ALERT_METADATA_ENDPOINT],
            ),
        );
        assert_eq!(status.sample(during).phase, StatusPhase::Blocked);
        assert_eq!(
            status.sample(during).detail,
            "blocked access to ~/.ssh/id_rsa"
        );
        let after = now + Duration::from_millis(5_000);
        assert_eq!(status.sample(after).phase, StatusPhase::Alert);
        assert_eq!(
            status.sample(after).detail,
            "connected to 169.254.169.254:80"
        );
    }

    #[test]
    fn blocked_wording_follows_the_action() {
        let mut status = tracker();
        let now = at(0);
        status.observe(
            now,
            StatusEvent {
                kind: KIND_EXEC,
                access: "exec",
                target: "/etc/shadow",
                comm: "bash",
                noise: false,
                severity: Some(Severity::High),
                alerts: &[ALERT_SENSITIVE_PATH],
                blocked: true,
            },
        );
        assert_eq!(status.sample(now).detail, "blocked exec of /etc/shadow");
        status.observe(
            now,
            StatusEvent {
                kind: KIND_CONNECT,
                access: "connect",
                target: "",
                comm: "bash",
                noise: false,
                severity: Some(Severity::High),
                alerts: &[ALERT_SENSITIVE_PATH],
                blocked: true,
            },
        );
        assert_eq!(status.sample(now).detail, "blocked sensitive path");
    }
}
