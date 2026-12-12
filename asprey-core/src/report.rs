//! Plain terminal text. No ANSI, no cursor addressing.
//!
//! [`format_report_line`] is one operations-log record. [`terminal_panel`] is
//! the box a non-terminal stderr path can print. [`terminal_frame`] is the
//! wide-terminal screen. The daemon painter adds color.

/// A frame is drawn only when the terminal is at least this tall.
pub const FRAME_MIN_ROWS: usize = 16;
/// A frame is drawn only when the terminal is at least this wide.
pub const FRAME_MIN_COLS: usize = 56;
/// Activity rows kept by the daemon painter. Older rows stay in the log.
pub const FRAME_HISTORY: usize = 32;

/// Which operational record this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportKind {
    Logging,
    Enforce,
    Watching,
    Warning,
    Alert,
    Blocked,
    Denied,
    Finished,
    Detached,
    Policy,
    Rules,
    Tracking,
    Counters,
}

impl ReportKind {
    /// Kinds drawn on a terminal. Policy, rules, tracking, and counters stay
    /// in the operations log.
    pub fn shows_on_terminal(self) -> bool {
        matches!(
            self,
            Self::Logging
                | Self::Enforce
                | Self::Watching
                | Self::Warning
                | Self::Alert
                | Self::Blocked
                | Self::Denied
                | Self::Finished
                | Self::Detached
        )
    }

    /// Short word on an activity row.
    pub fn short(self) -> &'static str {
        match self {
            Self::Logging | Self::Watching => "watch",
            Self::Enforce | Self::Finished | Self::Detached => "clear",
            Self::Warning => "warn",
            Self::Alert => "alert",
            Self::Blocked => "block",
            Self::Denied => "deny",
            Self::Policy => "policy",
            Self::Rules => "rules",
            Self::Tracking => "track",
            Self::Counters => "stats",
        }
    }

    /// Word in the header when `--status` is off.
    pub fn word(self) -> &'static str {
        match self {
            Self::Logging => "LOG",
            Self::Enforce => "ENFORCE",
            Self::Watching => "WATCH",
            Self::Warning => "WARN",
            Self::Alert => "ALERT",
            Self::Blocked => "BLOCKED",
            Self::Denied => "DENY",
            Self::Finished => "FINISHED",
            Self::Detached => "DETACHED",
            Self::Policy => "POLICY",
            Self::Rules => "RULES",
            Self::Tracking => "TRACK",
            Self::Counters => "STATS",
        }
    }

    pub fn mark(self) -> &'static str {
        match self {
            Self::Logging | Self::Watching => "❯",
            Self::Enforce | Self::Finished | Self::Detached => "✔",
            Self::Warning | Self::Alert => "⚠",
            Self::Blocked | Self::Denied => "✘",
            _ => "·",
        }
    }
}

/// Green, gold, and rose. The painter maps these to hex.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportTone {
    Green,
    Yellow,
    Red,
}

impl ReportKind {
    pub fn default_tone(self) -> ReportTone {
        match self {
            Self::Warning | Self::Alert => ReportTone::Yellow,
            Self::Blocked | Self::Denied => ReportTone::Red,
            _ => ReportTone::Green,
        }
    }
}

/// Label/value body under the newest field record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportFields {
    pub process: String,
    pub path: String,
    pub level: String,
    pub access: String,
    pub result: String,
    pub signal: String,
    pub ids: String,
    pub lineage: String,
    pub cwd: String,
}

impl ReportFields {
    fn is_empty(&self) -> bool {
        self.process.is_empty()
            && self.path.is_empty()
            && self.level.is_empty()
            && self.access.is_empty()
            && self.result.is_empty()
            && self.signal.is_empty()
            && self.ids.is_empty()
            && self.lineage.is_empty()
            && self.cwd.is_empty()
    }
}

/// One operational record. Strings are plain text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub kind: ReportKind,
    pub tone: ReportTone,
    pub message: String,
    pub comm: String,
    pub target: String,
    pub fields: ReportFields,
    /// Enforce stays one line (`off`, or the rule summary). Empty means the
    /// field body is used instead.
    pub compact: String,
}

impl Report {
    pub fn new(kind: ReportKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            tone: kind.default_tone(),
            message: message.into(),
            comm: String::new(),
            target: String::new(),
            fields: ReportFields::default(),
            compact: String::new(),
        }
    }
}

/// Banner, panel, and footer. Every line has the same column width.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalFrame {
    pub lines: Vec<String>,
    pub bar_line: usize,
    pub panel_top: usize,
    pub activity_start: usize,
    pub activity_len: usize,
    pub detail_start: usize,
    pub detail_len: usize,
    pub footer_line: usize,
}

/// Inputs for one frame. `rows` is newest first.
pub struct FrameInput<'a> {
    pub columns: usize,
    /// Terminal height. `0` lets the frame pick a short default.
    pub max_lines: usize,
    /// `IDLE`, `WATCHING`, `ALERT`, or `BLOCKED` when `--status` is on.
    pub phase_label: Option<&'a str>,
    pub phase_detail: &'a str,
    /// Used when `phase_label` is absent. Not a status phase.
    pub header_word: &'a str,
    pub rows: &'a [Report],
    pub home: Option<&'a str>,
}

/// One operations-log record. No box drawing and no color.
pub fn format_report_line(report: &Report) -> String {
    let mut line = sanitize_line(&report.message);
    if line.is_empty() {
        line = report.kind.word().to_string();
    }
    line
}

/// Column width shared by the panel and the frame. A missing size is 80.
/// The result stays inside 24..=88 so a banner does not change width between
/// lines of one screen.
pub fn terminal_width(columns: usize) -> usize {
    let cols = if columns == 0 { 80 } else { columns };
    cols.clamp(24, 88)
}

/// Scrolling box for a stderr that is not the wide frame. No cursor codes.
pub fn terminal_panel(report: &Report, columns: usize) -> String {
    let width = terminal_width(columns);
    let inner = width.saturating_sub(2);
    let body = if report.message.is_empty() {
        report.kind.word().to_string()
    } else {
        sanitize_line(&report.message)
    };
    let wrapped = wrap_plain(&body, inner);
    let mut lines = Vec::with_capacity(wrapped.len() + 2);
    lines.push(top_border(report.kind.short(), width));
    if wrapped.is_empty() {
        lines.push(side("", width));
    } else {
        for line in wrapped {
            lines.push(side(&line, width));
        }
    }
    lines.push(bottom_border(width));
    lines.join("\n")
}

/// One activity row, exactly `width` columns. The newest row carries `❯`.
pub fn terminal_activity_row(
    report: &Report,
    newest: bool,
    width: usize,
    home: Option<&str>,
) -> String {
    let gutter = if newest { "❯ " } else { "  " };
    let mark = report.kind.mark();
    let kind = report.kind.short();
    let structured = !report.comm.is_empty() && !report.target.is_empty();
    let text = if structured {
        let who_budget = 8;
        let kind_budget = 6;
        let fixed = columns(gutter) + columns(mark) + 2 + who_budget + 1 + kind_budget + 1;
        let rest_budget = width.saturating_sub(fixed);
        let who = clip_cell(&report.comm, who_budget);
        let path = shorten_target(&report.target, home, rest_budget);
        format!("{gutter}{mark}  {who:<8} {kind:<6} {path}")
    } else {
        let message = if report.message.is_empty() {
            report.kind.word().to_string()
        } else {
            sanitize_line(&report.message)
        };
        format!("{gutter}{mark}  {message}")
    };
    fit(&text, width)
}

/// Label/value lines for the newest field record. Empty fields are omitted.
/// Enforce does not use this; it stays a compact row.
pub fn panel_body(fields: &ReportFields, width: usize) -> Vec<String> {
    let rows = [
        ("process", fields.process.as_str()),
        ("path", fields.path.as_str()),
        ("level", fields.level.as_str()),
        ("access", fields.access.as_str()),
        ("result", fields.result.as_str()),
        ("signal", fields.signal.as_str()),
        ("ids", fields.ids.as_str()),
        ("lineage", fields.lineage.as_str()),
        ("cwd", fields.cwd.as_str()),
    ];
    rows.iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(label, value)| fit(&format!("  {label:<8} {value}"), width))
        .collect()
}

pub fn terminal_frame(input: &FrameInput<'_>) -> TerminalFrame {
    let width = terminal_width(input.columns);
    let inner = width.saturating_sub(2);
    let max_lines = if input.max_lines == 0 {
        24
    } else {
        input.max_lines.max(8)
    };
    // header, bar, rule, panel top, panel bottom, rule, footer.
    let chrome = 7;
    let room = max_lines.saturating_sub(chrome).max(1);

    let newest = input.rows.first();
    let mut detail = detail_lines(newest, inner);
    let separator = usize::from(!detail.is_empty());
    if detail.len() + separator >= room {
        let keep = room.saturating_sub(1 + separator);
        detail.truncate(keep);
    }
    let activity_slots = room.saturating_sub(detail.len() + separator).max(1);
    let visible: Vec<&Report> = input.rows.iter().take(activity_slots).collect();
    let activity_len = visible.len().max(1);

    let mut lines = Vec::new();
    lines.push(header_line(
        width,
        input.phase_label,
        input.phase_detail,
        input.header_word,
    ));
    let bar_line = lines.len();
    lines.push(bar_line_text(width));
    lines.push(rule_line(width));
    let panel_top = lines.len();
    lines.push(top_border("activity", width));
    let activity_start = lines.len();
    if visible.is_empty() {
        lines.push(side("", width));
    } else {
        for (index, report) in visible.iter().enumerate() {
            let row = terminal_activity_row(report, index == 0, inner, input.home);
            lines.push(side(&row, width));
        }
    }
    let detail_start = lines.len();
    let detail_len = detail.len();
    if !detail.is_empty() {
        lines.push(side("", width));
        for line in &detail {
            lines.push(side(line, width));
        }
    }
    lines.push(bottom_border(width));
    lines.push(rule_line(width));
    let footer_line = lines.len();
    lines.push(footer_line_text(width));

    debug_assert!(lines.iter().all(|line| columns(line) == width));

    TerminalFrame {
        lines,
        bar_line,
        panel_top,
        activity_start,
        activity_len,
        detail_start,
        detail_len,
        footer_line,
    }
}

fn detail_lines(newest: Option<&Report>, inner: usize) -> Vec<String> {
    let Some(report) = newest else {
        return Vec::new();
    };
    if !report.compact.is_empty() {
        return vec![fit(&format!("  {}", sanitize_line(&report.compact)), inner)];
    }
    if report.kind == ReportKind::Enforce || report.fields.is_empty() {
        return Vec::new();
    }
    panel_body(&report.fields, inner)
}

fn header_line(width: usize, phase: Option<&str>, detail: &str, header_word: &str) -> String {
    let left = "  asprey";
    let right = match phase {
        Some(label) => {
            let chip = format!("▌ {} {}", phase_mark(label), label);
            let detail = sanitize_line(detail);
            let needed = columns(left) + 2 + columns(&detail) + 2 + columns(&chip);
            if detail.is_empty() || needed > width {
                chip
            } else {
                format!("{detail}  {chip}")
            }
        }
        None => {
            let word = if header_word.is_empty() {
                "WATCH"
            } else {
                header_word
            };
            word.to_string()
        }
    };
    bookend(width, left, &right)
}

fn phase_mark(label: &str) -> &'static str {
    match label {
        "WATCHING" => "❯",
        "ALERT" | "BLOCKED" => "✘",
        _ => "·",
    }
}

fn bar_line_text(width: usize) -> String {
    fit("  ▰▰▰▰▰▱▱▱▱▱", width)
}

fn rule_line(width: usize) -> String {
    "─".repeat(width)
}

fn footer_line_text(width: usize) -> String {
    fit("❯ watch    ✔ clear    ✘ deny    ⚠ warn", width)
}

fn top_border(title: &str, width: usize) -> String {
    if width < 2 {
        return fit("╭╮", width);
    }
    let title = sanitize_line(title);
    let prefix = format!("╭─ {title} ");
    if columns(&prefix) + 1 > width {
        return fit(&format!("╭─ {title} ╮"), width);
    }
    let fill = width - columns(&prefix) - 1;
    let mut line = prefix;
    line.push_str(&"─".repeat(fill));
    line.push('╮');
    line
}

fn bottom_border(width: usize) -> String {
    if width < 2 {
        return fit("╰╯", width);
    }
    let mut line = String::from("╰");
    line.push_str(&"─".repeat(width - 2));
    line.push('╯');
    line
}

fn side(inner: &str, width: usize) -> String {
    if width < 2 {
        return fit(inner, width);
    }
    let mut line = String::from("│");
    line.push_str(&fit(inner, width - 2));
    line.push('│');
    line
}

fn bookend(width: usize, left: &str, right: &str) -> String {
    let lw = columns(left);
    let rw = columns(right);
    if lw + rw >= width {
        return fit(&format!("{left} {right}"), width);
    }
    let mut line = String::with_capacity(width);
    line.push_str(left);
    line.extend(std::iter::repeat_n(' ', width - lw - rw));
    line.push_str(right);
    line
}

fn shorten_target(target: &str, home: Option<&str>, budget: usize) -> String {
    let shown = shorten_home(&sanitize_line(target), home);
    if budget == 0 {
        return String::new();
    }
    if columns(&shown) <= budget {
        return shown;
    }
    if budget == 1 {
        return "…".to_string();
    }
    let keep = budget - 1;
    let chars: Vec<char> = shown.chars().collect();
    let start = chars.len().saturating_sub(keep);
    let mut out = String::from("…");
    out.extend(chars[start..].iter());
    out
}

fn shorten_home(path: &str, home: Option<&str>) -> String {
    let Some(home) = home else {
        return path.to_string();
    };
    let (prefix, body) = path
        .strip_prefix("unix:")
        .map(|body| ("unix:", body))
        .unwrap_or(("", path));
    let home = home.trim_end_matches('/');
    if home.is_empty() || home == "/" {
        return path.to_string();
    }
    let shortened = if body == home {
        "~".to_string()
    } else {
        let mut root = String::with_capacity(home.len() + 1);
        root.push_str(home);
        root.push('/');
        if let Some(rest) = body.strip_prefix(&root) {
            format!("~/{rest}")
        } else {
            body.to_string()
        }
    };
    format!("{prefix}{shortened}")
}

fn wrap_plain(text: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return Vec::new();
    }
    if text.is_empty() {
        return vec![String::new()];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut used = 0;
    for ch in text.chars() {
        let w = char_width(ch);
        if used + w > width && !current.is_empty() {
            lines.push(std::mem::take(&mut current));
            used = 0;
        }
        current.push(ch);
        used += w;
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

fn clip_cell(text: &str, width: usize) -> String {
    let clean = sanitize_line(text);
    if columns(&clean) <= width {
        return clean;
    }
    fit(&clean, width).trim_end().to_string()
}

fn fit(text: &str, width: usize) -> String {
    let cols = columns(text);
    if cols == width {
        return text.to_string();
    }
    if cols < width {
        let mut out = text.to_string();
        out.extend(std::iter::repeat_n(' ', width - cols));
        return out;
    }
    if width == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut used = 0;
    let limit = width.saturating_sub(1);
    for ch in text.chars() {
        let w = char_width(ch);
        if used + w > limit {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    while columns(&out) < width {
        out.push(' ');
    }
    if columns(&out) > width {
        out = out.chars().take(width).collect();
    }
    out
}

fn sanitize_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch == '\n' || ch == '\r' {
            if !out.ends_with(' ') {
                out.push(' ');
            }
        } else if ch.is_control() {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

/// Every scalar in this UI is one cell. The marks are drawn one column wide.
pub fn columns(text: &str) -> usize {
    text.chars().map(char_width).sum()
}

fn char_width(ch: char) -> usize {
    if ch.is_control() { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn watching() -> Report {
        Report::new(
            ReportKind::Watching,
            "attached; watching for agent activity",
        )
    }

    fn deny() -> Report {
        let mut report = Report::new(
            ReportKind::Denied,
            "denied action=deny target=/home/a/work/test/ssh.txt comm=agy",
        );
        report.tone = ReportTone::Red;
        report.comm = "agy".to_string();
        report.target = "/home/a/work/test/ssh.txt".to_string();
        report.fields.process = "agy".to_string();
        report.fields.path = "/home/a/work/test/ssh.txt".to_string();
        report.fields.result = "EPERM".to_string();
        report.fields.ids = "pid 1   tid 2   ppid 3".to_string();
        report
    }

    fn assert_plain(text: &str) {
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(!text.contains('\u{7}'), "{text}");
    }

    #[test]
    fn operations_log_is_one_plain_record() {
        let line = format_report_line(&watching());
        assert_eq!(line, "attached; watching for agent activity");
        assert!(!line.contains('\n'));
        for mark in ["╭", "╮", "╰", "╯", "│", "─", "▰", "▱", "❯", "✔", "✘", "⚠"]
        {
            assert!(!line.contains(mark), "{line} contains {mark}");
        }
        assert_plain(&line);
    }

    #[test]
    fn watching_frame_and_row_contain_attached() {
        let report = watching();
        let row = terminal_activity_row(&report, true, 60, None);
        assert!(row.contains("attached"), "{row}");
        assert_plain(&row);

        let frame = terminal_frame(&FrameInput {
            columns: 64,
            max_lines: 24,
            phase_label: None,
            phase_detail: "",
            header_word: report.kind.word(),
            rows: std::slice::from_ref(&report),
            home: None,
        });
        let text = frame.lines.join("\n");
        assert!(text.contains("attached"), "{text}");
        assert!(text.contains("╭"), "{text}");
        assert_plain(&text);

        let panel = terminal_panel(&report, 64);
        assert!(panel.contains("attached"), "{panel}");
        assert!(panel.contains("╭"), "{panel}");
        assert_plain(&panel);
    }

    #[test]
    fn deny_row_shows_process_and_path_without_the_field_name() {
        let report = deny();
        let row = terminal_activity_row(&report, true, 72, None);
        assert!(row.contains("agy"), "{row}");
        assert!(row.contains("/home/a/work/test/ssh.txt"), "{row}");
        assert!(row.contains("deny"), "{row}");
        assert!(!row.contains("target="), "{row}");
        assert_plain(&row);

        let frame = terminal_frame(&FrameInput {
            columns: 72,
            max_lines: 24,
            phase_label: Some("ALERT"),
            phase_detail: "accessed ssh.txt",
            header_word: "DENY",
            rows: &[report],
            home: None,
        });
        let text = frame.lines.join("\n");
        assert!(text.contains("agy"), "{text}");
        assert!(text.contains("ssh.txt"), "{text}");
        assert!(!text.contains("target="), "{text}");
        assert!(text.contains("EPERM"), "{text}");
        assert!(text.contains("process"), "{text}");
        assert_plain(&text);
    }

    #[test]
    fn denied_result_names_the_rule() {
        let mut report = deny();
        report.fields.result = "EPERM .ssh".to_string();
        let frame = terminal_frame(&FrameInput {
            columns: 72,
            max_lines: 24,
            phase_label: Some("BLOCKED"),
            phase_detail: "blocked access to ssh.txt",
            header_word: "DENY",
            rows: &[report],
            home: None,
        });
        let text = frame.lines.join("\n");
        assert!(text.contains("EPERM .ssh"), "{text}");
    }

    #[test]
    fn frame_shows_the_session_directory() {
        let mut report = deny();
        report.fields.cwd = "/home/a/work/app".to_string();
        let frame = terminal_frame(&FrameInput {
            columns: 72,
            max_lines: 24,
            phase_label: Some("ALERT"),
            phase_detail: "accessed ssh.txt",
            header_word: "DENY",
            rows: &[report],
            home: None,
        });
        let text = frame.lines.join("\n");
        assert!(text.contains("cwd"), "{text}");
        assert!(text.contains("/home/a/work/app"), "{text}");
    }

    #[test]
    fn banner_width_is_stable() {
        let report = deny();
        let width = terminal_width(64);
        let frame = terminal_frame(&FrameInput {
            columns: 64,
            max_lines: 20,
            phase_label: Some("WATCHING"),
            phase_detail: "exec git",
            header_word: "WATCH",
            rows: &[report.clone(), watching()],
            home: Some("/home/a"),
        });
        assert!(frame.lines.len() >= 8, "{}", frame.lines.len());
        for line in &frame.lines {
            assert_eq!(columns(line), width, "{line}");
            assert_plain(line);
        }
        assert_eq!(frame.bar_line, 1);
        assert!(frame.lines[0].contains("asprey"));
        assert!(frame.lines[0].contains('▌'));
        assert!(frame.lines[0].contains("WATCHING"));
        assert!(frame.lines[frame.bar_line].contains('▰'));
        assert!(frame.lines[frame.footer_line].contains("watch"));
        assert!(frame.lines[frame.footer_line].contains("deny"));

        let quiet = terminal_frame(&FrameInput {
            columns: 64,
            max_lines: 20,
            phase_label: None,
            phase_detail: "",
            header_word: "DENY",
            rows: &[report],
            home: None,
        });
        for line in &quiet.lines {
            assert_eq!(columns(line), width, "{line}");
        }
        assert!(!quiet.lines[0].contains('▌'));
        assert!(!quiet.lines[0].contains("IDLE"));
        assert!(!quiet.lines[0].contains("WATCHING"));
        assert!(quiet.lines[0].contains("DENY"));
    }

    #[test]
    fn enforce_stays_a_compact_row() {
        let mut report = Report::new(ReportKind::Enforce, "enforce=off");
        report.compact = "off".to_string();
        report.fields.process = "should-not-expand".to_string();
        let frame = terminal_frame(&FrameInput {
            columns: 56,
            max_lines: 18,
            phase_label: None,
            phase_detail: "",
            header_word: "ENFORCE",
            rows: &[report],
            home: None,
        });
        let text = frame.lines.join("\n");
        assert!(text.contains("off"), "{text}");
        assert!(!text.contains("should-not-expand"), "{text}");
        assert!(!text.contains("lineage"), "{text}");
        assert_eq!(frame.detail_len, 1);
    }

    #[test]
    fn terminal_kinds_stay_the_same_set() {
        for kind in [
            ReportKind::Logging,
            ReportKind::Enforce,
            ReportKind::Watching,
            ReportKind::Warning,
            ReportKind::Alert,
            ReportKind::Blocked,
            ReportKind::Denied,
            ReportKind::Finished,
            ReportKind::Detached,
        ] {
            assert!(kind.shows_on_terminal());
        }
        for kind in [
            ReportKind::Policy,
            ReportKind::Rules,
            ReportKind::Tracking,
            ReportKind::Counters,
        ] {
            assert!(!kind.shows_on_terminal());
        }
    }

    #[test]
    fn no_core_string_carries_ansi() {
        let report = watching();
        let pieces = [
            format_report_line(&report),
            terminal_panel(&report, 40),
            terminal_activity_row(&report, false, 40, None),
            terminal_frame(&FrameInput {
                columns: 40,
                max_lines: 16,
                phase_label: Some("BLOCKED"),
                phase_detail: "blocked access to ~/.ssh/id_rsa",
                header_word: "WATCH",
                rows: &[report],
                home: Some("/home/a"),
            })
            .lines
            .join("\n"),
        ];
        for piece in pieces {
            assert_plain(&piece);
        }
    }

    #[test]
    fn terminal_width_does_not_jump_between_banner_lines() {
        assert_eq!(terminal_width(0), 80);
        assert_eq!(terminal_width(56), 56);
        assert_eq!(terminal_width(200), 88);
        assert_eq!(terminal_width(10), 24);
    }
}
