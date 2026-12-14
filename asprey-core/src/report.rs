//! Plain terminal text. No ANSI, no cursor addressing.
//!
//! [`format_report_line`] is one operations-log record. [`terminal_panel`] is
//! the box a non-terminal stderr path can print. [`terminal_frame`] is the
//! wide-terminal screen: one card per tracked agent. The daemon painter adds color.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::board::{
    AgentBrand, AgentCard, BoardSnapshot, CardVerb, DashboardSummary, FeedEvent, FeedKind, Hint,
};
use crate::policy::Severity;

/// A frame is drawn only when the terminal is at least this tall.
pub const FRAME_MIN_ROWS: usize = 16;
/// A frame is drawn only when the terminal is at least this wide.
pub const FRAME_MIN_COLS: usize = 56;
/// Minimum terminal width for the 2-column split (live events left, agents right).
pub const SPLIT_MIN_COLS: usize = 92;
/// Activity rows kept by the daemon painter. Older rows stay in the log.
pub const FRAME_HISTORY: usize = 64;

/// Which operational record this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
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

/// One operational record. Strings are plain text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

/// One UI stream record written by the daemon and tailed by `asprey tui`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiRecord {
    Board { snapshot: BoardSnapshot },
    Report { report: Report },
    Status { phase: String, detail: String },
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

/// Filter mode for the live events panel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EventFilter {
    #[default]
    All,
    Elevated,
    Blocks,
}

impl EventFilter {
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Elevated => "elevated",
            Self::Blocks => "blocks",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::All => Self::Elevated,
            Self::Elevated => Self::Blocks,
            Self::Blocks => Self::All,
        }
    }
}

/// One daemon/system lifecycle log line shown in the live events stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemLog {
    pub kind: ReportKind,
    pub message: String,
    pub age_secs: Option<u64>,
}

/// Paint category for a row in the left (live events) pane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeftRowKind {
    Border,
    BlockHeader { brand: AgentBrand, is_kill: bool },
    BlockDetail,
    AlertHeader { brand: AgentBrand },
    AlertDetail,
    AgentOpen { brand: AgentBrand },
    AgentClose { brand: AgentBrand },
    Exec { brand: AgentBrand },
    Verbose { brand: AgentBrand },
    System,
    Muted,
    Blank,
}

/// Paint category for a row in the right (agents + posture) rail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RightRowKind {
    Border,
    AgentHeader { brand: AgentBrand, hint: Hint },
    AgentSub,
    PostureMode,
    PostureHints,
    PostureTotals,
    Muted,
    Blank,
}

/// Banner, panel, and footer. Every line has the same column width.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalFrame {
    pub lines: Vec<String>,
    pub summary_line: Option<usize>,
    pub panel_top: usize,
    pub panel_bottom: usize,
    /// Column index where the right rail begins when the 2-column split is active.
    pub split_col: Option<usize>,
    /// Paint kinds for the left pane (or full width in narrow mode),
    /// aligned with `panel_top..=panel_bottom`.
    pub left_rows: Vec<LeftRowKind>,
    /// Paint kinds for the right pane when `split_col.is_some()`,
    /// aligned with `panel_top..=panel_bottom`.
    pub right_rows: Vec<RightRowKind>,
    /// In narrow mode, maps a line index to its compact agent row style.
    pub narrow_agent_rows: Vec<(usize, RightRowKind)>,
    pub overflow_line: Option<usize>,
    pub footer_line: usize,
    pub max_scroll: usize,
}

/// Inputs for one frame. `cards` is the order the board already chose.
pub struct FrameInput<'a> {
    pub columns: usize,
    /// Terminal height. `0` is 24 lines. A positive height is filled exactly.
    pub max_lines: usize,
    /// `IDLE`, `WATCHING`, `ALERT`, or `BLOCKED` when `--status` is on.
    pub phase_label: Option<&'a str>,
    pub phase_detail: &'a str,
    /// Used when `phase_label` is absent. Not a status phase.
    pub header_word: &'a str,
    pub summary: &'a DashboardSummary,
    pub cards: &'a [AgentCard],
    pub events: &'a [FeedEvent],
    pub system_logs: &'a [SystemLog],
    pub pinned_pid: Option<u32>,
    pub filter: EventFilter,
    pub detailed: bool,
    pub event_scroll: usize,
    pub paused: bool,
    pub interactive: bool,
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
/// A known size is that many columns, so one frame matches the window.
pub fn terminal_width(columns: usize) -> usize {
    if columns == 0 { 80 } else { columns }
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
    let height = if input.max_lines == 0 {
        24
    } else {
        input.max_lines
    };
    if height < 10 {
        return short_frame(input, width, height);
    }
    if width >= SPLIT_MIN_COLS {
        split_frame(input, width, height)
    } else {
        narrow_frame(input, width, height)
    }
}

fn split_frame(input: &FrameInput<'_>, width: usize, height: usize) -> TerminalFrame {
    // Layout: header (1), rule (1), split panels (height - 4), rule (1), footer (1).
    let panel_height = height - 4;
    let body_h = panel_height - 2;
    let right_w = (width * 32 / 100).clamp(28, 36);
    let left_w = width - right_w;

    let (left_pane, left_rows, max_scroll) = build_events_pane(input, left_w, body_h);
    let (right_pane, right_rows, overflow_rel) = build_agents_rail(input, right_w, body_h);

    let mut lines = Vec::with_capacity(height);
    lines.push(header_line(
        width,
        input.phase_label,
        input.phase_detail,
        input.header_word,
        input.paused,
    ));
    lines.push(rule_line(width));
    let panel_top = lines.len();
    for (left_line, right_line) in left_pane.into_iter().zip(right_pane) {
        let mut combined = String::with_capacity(left_line.len() + right_line.len());
        combined.push_str(&left_line);
        combined.push_str(&right_line);
        lines.push(combined);
    }
    let panel_bottom = lines.len() - 1;
    let overflow_line = overflow_rel.map(|rel| panel_top + rel);
    lines.push(rule_line(width));
    let footer_line = lines.len();
    lines.push(footer_line_text(width, input.interactive, input.detailed));

    debug_assert_eq!(lines.len(), height);
    debug_assert!(lines.iter().all(|line| columns(line) == width));

    TerminalFrame {
        lines,
        summary_line: None,
        panel_top,
        panel_bottom,
        split_col: Some(left_w),
        left_rows,
        right_rows,
        narrow_agent_rows: Vec::new(),
        overflow_line,
        footer_line,
        max_scroll,
    }
}

fn narrow_frame(input: &FrameInput<'_>, width: usize, height: usize) -> TerminalFrame {
    // Layout: header (1), summary (1), rule (1), panel (height - 5), rule (1), footer (1).
    let inner = width.saturating_sub(2);
    let panel_height = height - 5;
    let body_h = panel_height - 2;

    let mut lines = Vec::with_capacity(height);
    lines.push(header_line(
        width,
        input.phase_label,
        input.phase_detail,
        input.header_word,
        input.paused,
    ));
    let summary_line = lines.len();
    lines.push(summary_line_text(input.summary, width));
    lines.push(rule_line(width));

    let panel_top = lines.len();
    let mut left_rows = Vec::with_capacity(panel_height);
    let mut narrow_agent_rows = Vec::new();
    let mut overflow_line = None;

    let agents_title = agents_panel_title(input.cards.len());
    lines.push(top_border(&agents_title, width));
    left_rows.push(LeftRowKind::Border);

    // Compact agents shelf: 1 row per agent, capped at 3 rows (or 2 + overflow).
    let max_agent_rows = if body_h >= 6 {
        3.min(body_h.saturating_sub(3))
    } else {
        1.min(body_h)
    };
    let agent_rows_used = if input.cards.is_empty() {
        let idx = lines.len();
        lines.push(side(&fit("  · no agent tracked", inner), width));
        left_rows.push(LeftRowKind::Muted);
        narrow_agent_rows.push((idx, RightRowKind::Muted));
        1
    } else {
        let total = input.cards.len();
        let needs_overflow = total > max_agent_rows && max_agent_rows >= 2;
        let show = if needs_overflow {
            max_agent_rows - 1
        } else {
            total.min(max_agent_rows)
        };
        let mut used = 0;
        for card in input.cards.iter().take(show) {
            let is_pinned = input.pinned_pid == Some(card.pid);
            let is_focused = is_pinned || (input.pinned_pid.is_none() && card.focused);
            let idx = lines.len();
            lines.push(side(
                &narrow_agent_row(card, inner, is_focused, is_pinned),
                width,
            ));
            left_rows.push(LeftRowKind::Blank);
            narrow_agent_rows.push((
                idx,
                RightRowKind::AgentHeader {
                    brand: card.brand,
                    hint: card.hint,
                },
            ));
            used += 1;
        }
        if needs_overflow {
            let remaining = total.saturating_sub(show);
            let noun = if remaining == 1 { "agent" } else { "agents" };
            let idx = lines.len();
            overflow_line = Some(idx);
            lines.push(side(
                &fit(&format!("  · +{remaining} more {noun}"), inner),
                width,
            ));
            left_rows.push(LeftRowKind::Muted);
            narrow_agent_rows.push((idx, RightRowKind::Muted));
            used += 1;
        }
        used
    };

    let remaining_body = body_h.saturating_sub(agent_rows_used);
    let max_scroll = if remaining_body >= 2 {
        let events_title = events_panel_title(input);
        lines.push(mid_border(&events_title, width));
        left_rows.push(LeftRowKind::Border);
        let events_h = remaining_body - 1;
        let (rows, scroll) = render_event_rows(input, inner, events_h);
        for (text, kind) in rows {
            lines.push(side(&text, width));
            left_rows.push(kind);
        }
        scroll
    } else {
        for _ in 0..remaining_body {
            lines.push(side("", width));
            left_rows.push(LeftRowKind::Blank);
        }
        0
    };

    lines.push(bottom_border(width));
    left_rows.push(LeftRowKind::Border);
    let panel_bottom = lines.len() - 1;
    lines.push(rule_line(width));
    let footer_line = lines.len();
    lines.push(footer_line_text(width, input.interactive, input.detailed));

    debug_assert_eq!(lines.len(), height);
    debug_assert!(lines.iter().all(|line| columns(line) == width));

    TerminalFrame {
        lines,
        summary_line: Some(summary_line),
        panel_top,
        panel_bottom,
        split_col: None,
        left_rows,
        right_rows: Vec::new(),
        narrow_agent_rows,
        overflow_line,
        footer_line,
        max_scroll,
    }
}

/// A window shorter than the chrome. The line count stays at `height` so the
/// painter does not scroll.
fn short_frame(input: &FrameInput<'_>, width: usize, height: usize) -> TerminalFrame {
    let inner = width.saturating_sub(2);
    let row = match input.cards.first() {
        Some(card) => {
            let is_pinned = input.pinned_pid == Some(card.pid);
            let is_focused = is_pinned || card.focused;
            narrow_agent_row(card, inner, is_focused, is_pinned)
        }
        None => fit("  · no agent tracked", inner),
    };
    let mut lines = vec![
        header_line(
            width,
            input.phase_label,
            input.phase_detail,
            input.header_word,
            input.paused,
        ),
        summary_line_text(input.summary, width),
        rule_line(width),
        top_border(&agents_panel_title(input.cards.len()), width),
        side(&row, width),
        bottom_border(width),
        rule_line(width),
        footer_line_text(width, input.interactive, input.detailed),
    ];
    while lines.len() < height {
        lines.insert(5, side("", width));
    }
    lines.truncate(height);
    let len = lines.len();
    let panel_top = 3.min(len.saturating_sub(1));
    let panel_bottom = len.saturating_sub(3).max(panel_top);
    let mut left_rows = Vec::new();
    for idx in panel_top..=panel_bottom {
        if idx == panel_top || idx == panel_bottom {
            left_rows.push(LeftRowKind::Border);
        } else {
            left_rows.push(LeftRowKind::Muted);
        }
    }
    TerminalFrame {
        lines,
        summary_line: (len > 1).then_some(1),
        panel_top,
        panel_bottom,
        split_col: None,
        left_rows,
        right_rows: Vec::new(),
        narrow_agent_rows: Vec::new(),
        overflow_line: None,
        footer_line: len.saturating_sub(1),
        max_scroll: 0,
    }
}

fn build_events_pane(
    input: &FrameInput<'_>,
    width: usize,
    body_h: usize,
) -> (Vec<String>, Vec<LeftRowKind>, usize) {
    let inner = width.saturating_sub(2);
    let title = events_panel_title(input);
    let mut lines = Vec::with_capacity(body_h + 2);
    let mut kinds = Vec::with_capacity(body_h + 2);
    lines.push(top_border(&title, width));
    kinds.push(LeftRowKind::Border);

    let (rows, max_scroll) = render_event_rows(input, inner, body_h);
    for (text, kind) in rows {
        lines.push(side(&text, width));
        kinds.push(kind);
    }

    lines.push(bottom_border(width));
    kinds.push(LeftRowKind::Border);
    (lines, kinds, max_scroll)
}

fn render_event_rows(
    input: &FrameInput<'_>,
    inner: usize,
    body_h: usize,
) -> (Vec<(String, LeftRowKind)>, usize) {
    let elevated_pids: HashSet<u32> = input
        .cards
        .iter()
        .filter(|card| card.hint.is_elevated())
        .map(|card| card.pid)
        .collect();

    let mut all_rows: Vec<(String, LeftRowKind)> = Vec::new();
    let mut prev_was_block_or_alert = false;

    for event in input.events {
        if !input.detailed && !event.kind.is_normal() {
            continue;
        }
        if let Some(pid) = input.pinned_pid
            && event.root_pid != pid
        {
            continue;
        }
        let matches_filter = match input.filter {
            EventFilter::All => true,
            EventFilter::Elevated => {
                matches!(
                    event.kind,
                    FeedKind::Deny | FeedKind::Kill | FeedKind::Alert
                ) || elevated_pids.contains(&event.root_pid)
            }
            EventFilter::Blocks => event.kind.is_block(),
        };
        if !matches_filter {
            continue;
        }
        let is_block = event.kind.is_block();
        let is_alert = event.kind == FeedKind::Alert;
        if (is_block || is_alert || prev_was_block_or_alert) && !all_rows.is_empty() {
            all_rows.push((fit("", inner), LeftRowKind::Blank));
        }
        match event.kind {
            FeedKind::Deny | FeedKind::Kill => {
                let is_kill = event.kind == FeedKind::Kill;
                let (head, detail) = format_block_event(event, inner, input.home, is_kill);
                all_rows.push((
                    head,
                    LeftRowKind::BlockHeader {
                        brand: event.brand,
                        is_kill,
                    },
                ));
                all_rows.push((detail, LeftRowKind::BlockDetail));
                prev_was_block_or_alert = true;
            }
            FeedKind::Alert => {
                let (head, detail) = format_alert_event(event, inner, input.home);
                all_rows.push((head, LeftRowKind::AlertHeader { brand: event.brand }));
                if let Some(detail_line) = detail {
                    all_rows.push((detail_line, LeftRowKind::AlertDetail));
                }
                prev_was_block_or_alert = true;
            }
            FeedKind::AgentOpen => {
                let line = format_lifecycle_event(event, inner, input.home, true);
                all_rows.push((line, LeftRowKind::AgentOpen { brand: event.brand }));
                prev_was_block_or_alert = false;
            }
            FeedKind::AgentClose => {
                let line = format_lifecycle_event(event, inner, input.home, false);
                all_rows.push((line, LeftRowKind::AgentClose { brand: event.brand }));
                prev_was_block_or_alert = false;
            }
            FeedKind::Exec => {
                let line = format_verbose_event(event, inner, input.home, "exec");
                all_rows.push((line, LeftRowKind::Exec { brand: event.brand }));
                prev_was_block_or_alert = false;
            }
            FeedKind::Open => {
                let line = format_verbose_event(event, inner, input.home, "open");
                all_rows.push((line, LeftRowKind::Verbose { brand: event.brand }));
                prev_was_block_or_alert = false;
            }
            FeedKind::Connect => {
                let line = format_verbose_event(event, inner, input.home, "net ");
                all_rows.push((line, LeftRowKind::Verbose { brand: event.brand }));
                prev_was_block_or_alert = false;
            }
        }
    }

    // System lifecycle logs appear in "all" view when not pinned to a single agent.
    if input.pinned_pid.is_none() && input.filter == EventFilter::All {
        if prev_was_block_or_alert && !all_rows.is_empty() && !input.system_logs.is_empty() {
            all_rows.push((fit("", inner), LeftRowKind::Blank));
        }
        for log in input.system_logs {
            all_rows.push((format_system_log(log, inner), LeftRowKind::System));
        }
    }

    if all_rows.is_empty() {
        let empty_msg = if input.pinned_pid.is_some() || input.filter != EventFilter::All {
            "  · no events match filter"
        } else {
            "  · waiting for events"
        };
        let mut out = Vec::with_capacity(body_h);
        if body_h > 0 {
            out.push((fit(empty_msg, inner), LeftRowKind::Muted));
        }
        while out.len() < body_h {
            out.push((fit("", inner), LeftRowKind::Blank));
        }
        return (out, 0);
    }

    let max_scroll = all_rows.len().saturating_sub(body_h);
    let start = input.event_scroll.min(max_scroll);
    let mut visible: Vec<(String, LeftRowKind)> =
        all_rows.into_iter().skip(start).take(body_h).collect();
    while visible.len() < body_h {
        visible.push((fit("", inner), LeftRowKind::Blank));
    }
    (visible, max_scroll)
}

fn format_block_event(
    event: &FeedEvent,
    inner: usize,
    home: Option<&str>,
    is_kill: bool,
) -> (String, String) {
    let badge = if is_kill { "[ KILL ]" } else { "[ DENY ]" };
    let age = format_age(event.age_secs);
    let who = format_event_actor(event);
    let head = fit(&format!(" ┃ {badge} {age:>3}  {who}"), inner);

    let result = if event.result == "KILL" || (is_kill && event.result.is_empty()) {
        "SIGKILL"
    } else if event.result.is_empty() {
        "ENOENT"
    } else {
        event.result.as_str()
    };
    let rule = sanitize_line(&event.rule);
    let right = if rule.is_empty() {
        format!("{result} ")
    } else {
        format!("{rule} → {result} ")
    };
    let prefix = " ┃  ";
    let path_budget = inner.saturating_sub(columns(prefix) + columns(&right) + 2);
    let path = shorten_target(&event.path, home, path_budget);
    let left = format!("{prefix}{path}");
    let detail = bookend(inner, &left, &right);
    (head, detail)
}

fn format_alert_event(
    event: &FeedEvent,
    inner: usize,
    home: Option<&str>,
) -> (String, Option<String>) {
    let age = format_age(event.age_secs);
    let who = format_event_actor(event);
    let sev = match event.severity {
        Some(Severity::High) => "high",
        Some(Severity::Medium) => "med",
        None => "",
    };
    let rule = sanitize_line(&event.rule);
    let meta = match (sev.is_empty(), rule.is_empty()) {
        (true, true) => String::new(),
        (false, true) => format!("{sev} "),
        (true, false) => format!("{rule} "),
        (false, false) => format!("{sev} · {rule} "),
    };
    let left = format!(" │ ⚠ ALERT {age:>3}  {who}");
    let head = if meta.is_empty() {
        fit(&left, inner)
    } else {
        bookend(inner, &left, &meta)
    };
    let detail = if event.path.is_empty() {
        None
    } else {
        let prefix = " │  ";
        let path_budget = inner.saturating_sub(columns(prefix) + 1);
        let path = shorten_target(&event.path, home, path_budget);
        Some(fit(&format!("{prefix}{path}"), inner))
    };
    (head, detail)
}

fn format_lifecycle_event(
    event: &FeedEvent,
    inner: usize,
    home: Option<&str>,
    opened: bool,
) -> String {
    let age = format_age(event.age_secs);
    let tag = if opened { "+ start" } else { "- exit " };
    let glyph = event.brand.glyph();
    let agent = sanitize_line(&event.agent);
    let prefix = format!("   {tag} {age:>3}  {glyph} {agent}");
    if event.path.is_empty() {
        fit(&format!("{prefix}  pid {}", event.root_pid), inner)
    } else {
        let budget = inner.saturating_sub(columns(&prefix) + 3);
        let path = shorten_target(&event.path, home, budget);
        fit(&format!("{prefix}  {path}"), inner)
    }
}

fn format_verbose_event(
    event: &FeedEvent,
    inner: usize,
    home: Option<&str>,
    label: &str,
) -> String {
    let age = format_age(event.age_secs);
    let who = format_event_actor(event);
    let prefix = format!("   · {label}  {age:>3}  {who}  ");
    let path_budget = inner.saturating_sub(columns(&prefix) + 1);
    let path = shorten_target(&event.path, home, path_budget);
    fit(&format!("{prefix}{path}"), inner)
}

fn format_system_log(log: &SystemLog, inner: usize) -> String {
    let age = log
        .age_secs
        .map(format_age)
        .unwrap_or_else(|| "—".to_string());
    let msg = sanitize_line(&log.message);
    fit(&format!("   · sys   {age:>3}  {msg}"), inner)
}

fn format_event_actor(event: &FeedEvent) -> String {
    let glyph = event.brand.glyph();
    let agent = sanitize_line(&event.agent);
    let comm = sanitize_line(&event.child_comm);
    if comm.is_empty() || comm == agent {
        format!("{glyph} {agent}")
    } else {
        format!("{glyph} {agent} · {comm}")
    }
}

fn build_agents_rail(
    input: &FrameInput<'_>,
    width: usize,
    body_h: usize,
) -> (Vec<String>, Vec<RightRowKind>, Option<usize>) {
    let inner = width.saturating_sub(2);
    let mut lines = Vec::with_capacity(body_h + 2);
    let mut kinds = Vec::with_capacity(body_h + 2);
    let mut overflow_rel = None;

    lines.push(top_border(&agents_panel_title(input.cards.len()), width));
    kinds.push(RightRowKind::Border);

    let show_posture = body_h >= 6;
    let posture_h = if show_posture { 4 } else { 0 };
    let agents_h = body_h.saturating_sub(posture_h);

    if input.cards.is_empty() {
        if agents_h > 0 {
            lines.push(side(&fit("  · no agent tracked", inner), width));
            kinds.push(RightRowKind::Muted);
        }
    } else {
        let total = input.cards.len();
        let airy = total * 3 <= agents_h + 1;
        let stride = if airy { 3 } else { 2 };
        let needs_overflow = total * 2 > agents_h && agents_h >= 3;
        let budget_limit = if needs_overflow {
            agents_h - 1
        } else {
            agents_h
        };
        let mut used = 0usize;
        let mut drawn = 0usize;
        for card in input.cards {
            if used + 2 > budget_limit {
                break;
            }
            if drawn > 0 && stride == 3 && used + 3 <= budget_limit {
                lines.push(side("", width));
                kinds.push(RightRowKind::Blank);
                used += 1;
            }
            let is_pinned = input.pinned_pid == Some(card.pid);
            let is_focused = is_pinned || (input.pinned_pid.is_none() && card.focused);
            lines.push(side(
                &rail_agent_header(card, inner, is_focused, is_pinned),
                width,
            ));
            kinds.push(RightRowKind::AgentHeader {
                brand: card.brand,
                hint: card.hint,
            });
            lines.push(side(&rail_agent_sub(card, inner), width));
            kinds.push(RightRowKind::AgentSub);
            used += 2;
            drawn += 1;
        }
        if needs_overflow {
            let remaining = total.saturating_sub(drawn);
            if remaining > 0 {
                let noun = if remaining == 1 { "agent" } else { "agents" };
                overflow_rel = Some(lines.len());
                lines.push(side(
                    &fit(&format!("  · +{remaining} more {noun}"), inner),
                    width,
                ));
                kinds.push(RightRowKind::Muted);
            }
        }
    }

    while lines.len() < 1 + agents_h {
        lines.push(side("", width));
        kinds.push(RightRowKind::Blank);
    }

    if show_posture {
        lines.push(mid_border("posture", width));
        kinds.push(RightRowKind::Border);

        let mode = if input.summary.mode.is_empty() {
            "OBSERVE"
        } else {
            input.summary.mode.as_str()
        };
        lines.push(side(
            &fit(&format!("  mode   {}", sanitize_line(mode)), inner),
            width,
        ));
        kinds.push(RightRowKind::PostureMode);

        let hints = format_hints_summary(input.cards);
        lines.push(side(&fit(&format!("  hints  {hints}"), inner), width));
        kinds.push(RightRowKind::PostureHints);

        let totals = format!(
            "  totals {}✘ · {}☠ · {}⚠",
            input.summary.denies, input.summary.kills, input.summary.alerts
        );
        lines.push(side(&fit(&totals, inner), width));
        kinds.push(RightRowKind::PostureTotals);
    }

    lines.push(bottom_border(width));
    kinds.push(RightRowKind::Border);
    (lines, kinds, overflow_rel)
}

fn rail_agent_header(card: &AgentCard, inner: usize, focused: bool, pinned: bool) -> String {
    let gutter = if pinned {
        "▸ "
    } else if focused {
        "❯ "
    } else {
        "  "
    };
    let hint_text = format!("{} ", card.hint.display_label());
    let max_left = inner.saturating_sub(columns(&hint_text) + 1);
    let prefix = format!("{gutter}{} ", card.brand.glyph());
    let name_budget = max_left.saturating_sub(columns(&prefix));
    let name = clip_cell(&card.name, name_budget);
    let left = format!("{prefix}{name}");
    bookend(inner, &left, &hint_text)
}

fn rail_agent_sub(card: &AgentCard, inner: usize) -> String {
    let mut parts = Vec::new();
    let cwd = cwd_leaf(&card.cwd);
    if !cwd.is_empty() && !card.name.ends_with(&format!("({cwd})")) {
        parts.push(cwd.to_string());
    }
    parts.push(format!("{}a", card.alive_children));
    if card.blocks > 0 || card.alerts > 0 {
        let mut counts = Vec::new();
        if card.blocks > 0 {
            counts.push(format!("{}✘", card.blocks));
        }
        if card.alerts > 0 {
            counts.push(format!("{}⚠", card.alerts));
        }
        parts.push(counts.join(" "));
    } else if card.verb == CardVerb::Quiet {
        parts.push("quiet".to_string());
    }
    fit(&format!("    {}", parts.join(" · ")), inner)
}

fn narrow_agent_row(card: &AgentCard, inner: usize, focused: bool, pinned: bool) -> String {
    let gutter = if pinned {
        "▸ "
    } else if focused {
        "❯ "
    } else {
        "  "
    };
    let mut right = format!("{}  {}a", card.hint.display_label(), card.alive_children);
    if card.blocks > 0 || card.alerts > 0 {
        right.push_str(" ·");
        if card.blocks > 0 {
            right.push_str(&format!(" {}✘", card.blocks));
        }
        if card.alerts > 0 {
            right.push_str(&format!(" {}⚠", card.alerts));
        }
    }
    right.push(' ');
    let left = format!(
        "{gutter}{} {}",
        card.brand.glyph(),
        sanitize_line(&card.name)
    );
    bookend(inner, &left, &right)
}

fn agents_panel_title(count: usize) -> String {
    if count == 0 {
        "agents".to_string()
    } else {
        format!("agents ({count})")
    }
}

fn events_panel_title(input: &FrameInput<'_>) -> String {
    let mode = if input.detailed { "detailed" } else { "normal" };
    if let Some(pid) = input.pinned_pid
        && let Some(card) = input.cards.iter().find(|c| c.pid == pid)
    {
        let base = format!(
            "live events · {} [{}] · {mode}",
            sanitize_line(&card.name),
            card.hint.display_label()
        );
        if input.filter == EventFilter::All {
            return base;
        }
        return format!("{base} · {}", input.filter.label());
    }
    if input.filter == EventFilter::All {
        format!("live events ({mode})")
    } else {
        format!("live events ({mode} · {})", input.filter.label())
    }
}

fn format_hints_summary(cards: &[AgentCard]) -> String {
    if cards.is_empty() {
        return "idle".to_string();
    }
    let mut stopped = 0usize;
    let mut chain = 0usize;
    let mut sensitive = 0usize;
    let mut unusual = 0usize;
    for card in cards {
        match card.hint {
            Hint::Stopped => stopped += 1,
            Hint::Chain => chain += 1,
            Hint::Sensitive => sensitive += 1,
            Hint::Unusual => unusual += 1,
            Hint::Ordinary => {}
        }
    }
    let mut parts = Vec::new();
    if stopped > 0 {
        parts.push(format!("{stopped} stop"));
    }
    if chain > 0 {
        parts.push(format!("{chain} chain"));
    }
    if sensitive > 0 {
        parts.push(format!("{sensitive} sens"));
    }
    if unusual > 0 {
        parts.push(format!("{unusual} unus"));
    }
    if parts.is_empty() {
        "all ordinary".to_string()
    } else {
        parts.join(" · ")
    }
}

fn cwd_leaf(cwd: &str) -> &str {
    let trimmed = cwd.trim_end_matches('/');
    if trimmed.is_empty() {
        return "";
    }
    trimmed.rsplit('/').next().unwrap_or("")
}

fn format_age(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else {
        format!("{}h", secs / 3600)
    }
}

fn header_line(
    width: usize,
    phase: Option<&str>,
    detail: &str,
    header_word: &str,
    paused: bool,
) -> String {
    let left = "  asprey";
    let pause_tag = if paused { "[PAUSED]  " } else { "" };
    let right = match phase {
        Some(label) => {
            let chip = format!("▌ {} {}", phase_mark(label), label);
            let detail = sanitize_line(detail);
            let full = if detail.is_empty() {
                format!("{pause_tag}{chip}")
            } else {
                format!("{pause_tag}{detail}  {chip}")
            };
            if columns(left) + 2 + columns(&full) <= width {
                full
            } else {
                let compact = format!("{pause_tag}{chip}");
                if columns(left) + 2 + columns(&compact) <= width {
                    compact
                } else {
                    chip
                }
            }
        }
        None => {
            let word = if header_word.is_empty() {
                "WATCH"
            } else {
                header_word
            };
            format!("{pause_tag}{word}")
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

fn summary_line_text(summary: &DashboardSummary, width: usize) -> String {
    let mode = if summary.mode.is_empty() {
        "OBSERVE"
    } else {
        summary.mode.as_str()
    };
    let agents_noun = if summary.agents == 1 {
        "agent"
    } else {
        "agents"
    };
    let denies_noun = if summary.denies == 1 {
        "deny"
    } else {
        "denies"
    };
    let kills_noun = if summary.kills == 1 { "kill" } else { "kills" };
    let alerts_noun = if summary.alerts == 1 {
        "alert"
    } else {
        "alerts"
    };
    let text = format!(
        "  {} · {} {} · {} {} · {} {} · {} {}",
        sanitize_line(mode),
        summary.agents,
        agents_noun,
        summary.denies,
        denies_noun,
        summary.kills,
        kills_noun,
        summary.alerts,
        alerts_noun,
    );
    fit(&text, width)
}

fn rule_line(width: usize) -> String {
    "─".repeat(width)
}

fn footer_line_text(width: usize, interactive: bool, detailed: bool) -> String {
    if interactive {
        let mode_hint = if detailed { "d normal" } else { "d detailed" };
        let keys = format!("↑↓ scroll  Tab agent  {mode_hint}  f filter  p pause  q quit");
        if width >= 104 {
            bookend(width, "  ┃ [DENY]/[KILL]  │ ⚠ alert", &keys)
        } else {
            fit(&format!("  {keys}"), width)
        }
    } else {
        fit(
            "  ┃ [DENY]/[KILL]   │ ⚠ alert   + start/- exit   · sys",
            width,
        )
    }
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

fn mid_border(title: &str, width: usize) -> String {
    if width < 2 {
        return fit("├┤", width);
    }
    let title = sanitize_line(title);
    let prefix = format!("├─ {title} ");
    if columns(&prefix) + 1 > width {
        return fit(&format!("├─ {title} ┤"), width);
    }
    let fill = width - columns(&prefix) - 1;
    let mut line = prefix;
    line.push_str(&"─".repeat(fill));
    line.push('┤');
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
    let mut kept = Vec::new();
    let mut used = 0;
    for ch in shown.chars().rev() {
        let w = char_width(ch);
        if used + w > keep {
            break;
        }
        kept.push(ch);
        used += w;
    }
    kept.reverse();
    let mut out = String::from("…");
    out.extend(kept);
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

/// Terminal column width of `text`, accounting for control, combining, and
/// East Asian wide / emoji scalars.
pub fn columns(text: &str) -> usize {
    text.chars().map(char_width).sum()
}

fn char_width(ch: char) -> usize {
    if ch.is_control() || is_zero_width(ch) {
        0
    } else if is_wide_char(ch) {
        2
    } else {
        1
    }
}

fn is_zero_width(ch: char) -> bool {
    matches!(
        ch as u32,
        0x0300..=0x036F
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x200B..=0x200D
            | 0x20D0..=0x20FF
            | 0xFE00..=0xFE0F
            | 0xFE20..=0xFE2F
            | 0xFEFF
    )
}

fn is_wide_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x1100..=0x115F
            | 0x2E80..=0x303E
            | 0x3040..=0x33FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xA000..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6F
            | 0xFF00..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F300..=0x1FAFF
            | 0x20000..=0x3FFFD
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board::{
        AgentBrand, AgentCard, CardVerb, DashboardSummary, FeedEvent, FeedKind, Hint,
    };
    use crate::policy::Severity;

    fn summary() -> DashboardSummary {
        DashboardSummary {
            mode: "ENFORCE".to_string(),
            agents: 2,
            denies: 1,
            kills: 0,
            alerts: 3,
        }
    }

    fn deny_card() -> AgentCard {
        AgentCard {
            pid: 10,
            name: "agy".to_string(),
            brand: AgentBrand::Agy,
            hint: Hint::Stopped,
            cwd: "/home/a/work/asprey".to_string(),
            alive_children: 4,
            verb: CardVerb::Deny,
            path: "/home/a/work/test/ssh.txt".to_string(),
            result: "ENOENT".to_string(),
            child_comm: "cat".to_string(),
            rule: "sensitive_path".to_string(),
            alerts: 2,
            blocks: 1,
            age_secs: Some(3),
            focused: true,
        }
    }

    fn exec_card() -> AgentCard {
        AgentCard {
            pid: 11,
            name: "claude".to_string(),
            brand: AgentBrand::Claude,
            hint: Hint::Ordinary,
            cwd: "/home/a/work/web".to_string(),
            alive_children: 2,
            verb: CardVerb::Exec,
            path: "/usr/bin/git".to_string(),
            result: String::new(),
            child_comm: "git".to_string(),
            rule: String::new(),
            alerts: 0,
            blocks: 0,
            age_secs: Some(12),
            focused: false,
        }
    }

    fn sample_deny_event() -> FeedEvent {
        FeedEvent {
            root_pid: 10,
            agent: "agy".to_string(),
            brand: AgentBrand::Agy,
            child_comm: "cat".to_string(),
            kind: FeedKind::Deny,
            verb: CardVerb::Deny,
            severity: Some(Severity::High),
            rule: "sensitive_path".to_string(),
            path: "/home/a/work/test/ssh.txt".to_string(),
            result: "ENOENT".to_string(),
            age_secs: 15,
        }
    }

    fn sample_exec_event() -> FeedEvent {
        FeedEvent {
            root_pid: 11,
            agent: "claude".to_string(),
            brand: AgentBrand::Claude,
            child_comm: "git".to_string(),
            kind: FeedKind::Exec,
            verb: CardVerb::Exec,
            severity: None,
            rule: String::new(),
            path: "/usr/bin/git".to_string(),
            result: String::new(),
            age_secs: 22,
        }
    }

    fn sample_open_event() -> FeedEvent {
        FeedEvent {
            root_pid: 11,
            agent: "claude".to_string(),
            brand: AgentBrand::Claude,
            child_comm: "cat".to_string(),
            kind: FeedKind::Open,
            verb: CardVerb::Quiet,
            severity: None,
            rule: String::new(),
            path: "/home/a/work/web/README.md".to_string(),
            result: String::new(),
            age_secs: 25,
        }
    }

    fn sample_agent_open_event() -> FeedEvent {
        FeedEvent {
            root_pid: 11,
            agent: "claude".to_string(),
            brand: AgentBrand::Claude,
            child_comm: String::new(),
            kind: FeedKind::AgentOpen,
            verb: CardVerb::Quiet,
            severity: None,
            rule: String::new(),
            path: "/home/a/work/web".to_string(),
            result: String::new(),
            age_secs: 30,
        }
    }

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
        report.fields.result = "ENOENT".to_string();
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
    fn watching_row_contains_attached_and_an_empty_frame_says_so() {
        let report = watching();
        let row = terminal_activity_row(&report, true, 60, None);
        assert!(row.contains("attached"), "{row}");
        assert_plain(&row);

        let sum = DashboardSummary::default();
        let frame = terminal_frame(&FrameInput {
            columns: 64,
            max_lines: 24,
            phase_label: None,
            phase_detail: "",
            header_word: report.kind.word(),
            summary: &sum,
            cards: &[],
            events: &[],
            system_logs: &[],
            pinned_pid: None,
            filter: EventFilter::All,
            detailed: false,
            event_scroll: 0,
            paused: false,
            interactive: false,
            home: None,
        });
        let text = frame.lines.join("\n");
        assert!(text.contains("agents"), "{text}");
        assert!(text.contains("no agent tracked"), "{text}");
        assert!(text.contains("waiting for events"), "{text}");
        assert!(!text.contains("attached"), "{text}");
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

        let sum = summary();
        let frame = terminal_frame(&FrameInput {
            columns: 120,
            max_lines: 24,
            phase_label: Some("ALERT"),
            phase_detail: "accessed ssh.txt",
            header_word: "DENY",
            summary: &sum,
            cards: &[deny_card(), exec_card()],
            events: &[sample_deny_event(), sample_exec_event()],
            system_logs: &[SystemLog {
                kind: ReportKind::Watching,
                message: "attached to 2 agents".to_string(),
                age_secs: Some(45),
            }],
            pinned_pid: None,
            filter: EventFilter::All,
            detailed: false,
            event_scroll: 0,
            paused: false,
            interactive: false,
            home: Some("/home/a"),
        });
        let text = frame.lines.join("\n");
        assert!(frame.split_col.is_some());
        assert!(text.contains("live events (normal)"), "{text}");
        assert!(text.contains("agents (2)"), "{text}");
        assert!(text.contains("posture"), "{text}");
        assert!(text.contains("ENFORCE"), "{text}");
        assert!(text.contains("▲ agy"), "{text}");
        assert!(text.contains("✳ claude"), "{text}");
        assert!(text.contains("STOPPED"), "{text}");
        assert!(text.contains("ordinary"), "{text}");
        assert!(text.contains("[ DENY ]"), "{text}");
        assert!(text.contains("ssh.txt"), "{text}");
        assert!(text.contains("ENOENT"), "{text}");
        assert!(text.contains("attached to 2 agents"), "{text}");
        assert!(!text.contains("target="), "{text}");
        assert_plain(&text);
    }

    #[test]
    fn focused_card_shortens_a_home_path() {
        let sum = summary();
        let frame = terminal_frame(&FrameInput {
            columns: 120,
            max_lines: 24,
            phase_label: Some("BLOCKED"),
            phase_detail: "blocked access to ssh.txt",
            header_word: "DENY",
            summary: &sum,
            cards: &[deny_card(), exec_card()],
            events: &[sample_deny_event(), sample_exec_event()],
            system_logs: &[],
            pinned_pid: None,
            filter: EventFilter::All,
            detailed: true,
            event_scroll: 0,
            paused: false,
            interactive: false,
            home: Some("/home/a"),
        });
        let text = frame.lines.join("\n");
        assert!(text.contains("~/work/test/ssh.txt"), "{text}");
        assert!(text.contains("claude"), "{text}");
        assert!(text.contains("/usr/bin/git"), "{text}");
        assert!(text.contains("agents (2)"), "{text}");
        let deny_at = text.find("▲ agy").unwrap();
        let claude_at = text.find("✳ claude").unwrap();
        assert!(deny_at < claude_at, "{text}");
    }

    #[test]
    fn banner_width_is_stable() {
        let width = terminal_width(64);
        let sum = summary();
        let frame = terminal_frame(&FrameInput {
            columns: 64,
            max_lines: 20,
            phase_label: Some("WATCHING"),
            phase_detail: "exec git",
            header_word: "WATCH",
            summary: &sum,
            cards: &[deny_card(), exec_card()],
            events: &[sample_deny_event()],
            system_logs: &[],
            pinned_pid: None,
            filter: EventFilter::All,
            detailed: false,
            event_scroll: 0,
            paused: false,
            interactive: false,
            home: Some("/home/a"),
        });
        assert!(frame.lines.len() >= 8, "{}", frame.lines.len());
        for line in &frame.lines {
            assert_eq!(columns(line), width, "{line}");
            assert_plain(line);
        }
        assert_eq!(frame.summary_line, Some(1));
        assert!(frame.lines[0].contains("asprey"));
        assert!(frame.lines[0].contains('▌'));
        assert!(frame.lines[0].contains("WATCHING"));
        assert!(frame.lines[1].contains("ENFORCE"));
        assert!(frame.lines[frame.footer_line].contains("start"));
        assert!(frame.lines[frame.footer_line].contains("DENY"));

        let quiet = terminal_frame(&FrameInput {
            columns: 64,
            max_lines: 20,
            phase_label: None,
            phase_detail: "",
            header_word: "DENY",
            summary: &sum,
            cards: &[deny_card()],
            events: &[],
            system_logs: &[],
            pinned_pid: None,
            filter: EventFilter::All,
            detailed: false,
            event_scroll: 0,
            paused: false,
            interactive: false,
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
    fn enforce_stays_off_the_agent_panel() {
        let mut report = Report::new(ReportKind::Enforce, "enforce=off");
        report.compact = "off".to_string();
        report.fields.process = "should-not-expand".to_string();
        let panel = terminal_panel(&report, 56);
        assert!(panel.contains("enforce=off"), "{panel}");
        let sum = DashboardSummary::default();
        let frame = terminal_frame(&FrameInput {
            columns: 56,
            max_lines: 18,
            phase_label: None,
            phase_detail: "",
            header_word: "ENFORCE",
            summary: &sum,
            cards: &[],
            events: &[],
            system_logs: &[],
            pinned_pid: None,
            filter: EventFilter::All,
            detailed: false,
            event_scroll: 0,
            paused: false,
            interactive: false,
            home: None,
        });
        let text = frame.lines.join("\n");
        assert!(text.contains("agents"), "{text}");
        assert!(!text.contains("should-not-expand"), "{text}");
        assert!(!text.contains("enforce=off"), "{text}");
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
        let sum = summary();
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
                summary: &sum,
                cards: &[deny_card()],
                events: &[sample_deny_event()],
                system_logs: &[],
                pinned_pid: Some(10),
                filter: EventFilter::All,
                detailed: false,
                event_scroll: 0,
                paused: true,
                interactive: true,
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
    fn terminal_width_follows_the_window() {
        assert_eq!(terminal_width(0), 80);
        assert_eq!(terminal_width(56), 56);
        assert_eq!(terminal_width(200), 200);
        assert_eq!(terminal_width(10), 10);
    }

    #[test]
    fn frame_fills_the_terminal() {
        let sum = summary();
        let frame = terminal_frame(&FrameInput {
            columns: 140,
            max_lines: 40,
            phase_label: Some("ALERT"),
            phase_detail: "accessed ssh.txt",
            header_word: "DENY",
            summary: &sum,
            cards: &[deny_card()],
            events: &[sample_deny_event()],
            system_logs: &[],
            pinned_pid: None,
            filter: EventFilter::All,
            detailed: false,
            event_scroll: 0,
            paused: false,
            interactive: true,
            home: None,
        });
        assert_eq!(frame.lines.len(), 40);
        assert_eq!(frame.footer_line, 39);
        for line in &frame.lines {
            assert_eq!(columns(line), 140, "{line}");
            assert_plain(line);
        }
        assert!(frame.lines[0].contains("asprey"));
        assert!(frame.lines[frame.panel_top].starts_with('╭'));
        assert!(frame.lines[frame.panel_top].ends_with('╮'));
        assert!(frame.lines[frame.footer_line].contains("q quit"));
        let text = frame.lines.join("\n");
        assert!(text.contains("ENFORCE"), "{text}");
        assert!(text.contains("ssh.txt"), "{text}");
        assert!(text.contains("ENOENT"), "{text}");

        let quiet = terminal_frame(&FrameInput {
            columns: 80,
            max_lines: 16,
            phase_label: None,
            phase_detail: "",
            header_word: "WATCH",
            summary: &sum,
            cards: &[],
            events: &[],
            system_logs: &[],
            pinned_pid: None,
            filter: EventFilter::All,
            detailed: false,
            event_scroll: 0,
            paused: false,
            interactive: false,
            home: None,
        });
        assert_eq!(quiet.lines.len(), 16);
        assert_eq!(quiet.footer_line, 15);
        for line in &quiet.lines {
            assert_eq!(columns(line), 80, "{line}");
        }

        let unknown = terminal_frame(&FrameInput {
            columns: 0,
            max_lines: 0,
            phase_label: None,
            phase_detail: "",
            header_word: "WATCH",
            summary: &sum,
            cards: &[],
            events: &[],
            system_logs: &[],
            pinned_pid: None,
            filter: EventFilter::All,
            detailed: false,
            event_scroll: 0,
            paused: false,
            interactive: false,
            home: None,
        });
        assert_eq!(unknown.lines.len(), 24);
        assert!(unknown.lines.iter().all(|line| columns(line) == 80));

        let short = terminal_frame(&FrameInput {
            columns: 40,
            max_lines: 5,
            phase_label: Some("WATCHING"),
            phase_detail: "exec git",
            header_word: "WATCH",
            summary: &sum,
            cards: &[exec_card()],
            events: &[],
            system_logs: &[],
            pinned_pid: None,
            filter: EventFilter::All,
            detailed: false,
            event_scroll: 0,
            paused: false,
            interactive: true,
            home: None,
        });
        assert_eq!(short.lines.len(), 5);
        for line in &short.lines {
            assert_eq!(columns(line), 40, "{line}");
            assert_plain(line);
        }
        assert!(short.lines[0].contains("asprey"));
    }

    #[test]
    fn overflow_paused_interactive_and_wide_chars_align_borders() {
        let sum = summary();
        let mut cards = Vec::new();
        for i in 0..8u32 {
            let mut c = exec_card();
            c.pid = 100 + i;
            c.name = format!("agent-{i}");
            c.path = format!("/home/a/日本語/file-{i}.txt");
            cards.push(c);
        }
        let frame = terminal_frame(&FrameInput {
            columns: 120,
            max_lines: 18,
            phase_label: Some("WATCHING"),
            phase_detail: "exec",
            header_word: "WATCH",
            summary: &sum,
            cards: &cards,
            events: &[sample_deny_event()],
            system_logs: &[],
            pinned_pid: Some(100),
            filter: EventFilter::All,
            detailed: false,
            event_scroll: 0,
            paused: true,
            interactive: true,
            home: Some("/home/a"),
        });
        assert_eq!(frame.lines.len(), 18);
        for line in &frame.lines {
            assert_eq!(columns(line), 120, "misaligned: {line}");
            assert_plain(line);
        }
        assert!(frame.lines[0].contains("[PAUSED]"), "{}", frame.lines[0]);
        assert!(frame.overflow_line.is_some());
        let ov = &frame.lines[frame.overflow_line.unwrap()];
        assert!(ov.contains("more agent"), "{ov}");
        assert!(frame.lines[frame.panel_top + 1].contains('▸'));
        assert!(frame.lines[frame.footer_line].contains("↑↓ scroll"));
    }

    #[test]
    fn filter_blocks_only_hides_exec_and_system_logs() {
        let sum = summary();
        let frame = terminal_frame(&FrameInput {
            columns: 120,
            max_lines: 20,
            phase_label: Some("BLOCKED"),
            phase_detail: "blocked",
            header_word: "DENY",
            summary: &sum,
            cards: &[deny_card(), exec_card()],
            events: &[sample_deny_event(), sample_exec_event()],
            system_logs: &[SystemLog {
                kind: ReportKind::Watching,
                message: "attached to 2 agents".to_string(),
                age_secs: Some(30),
            }],
            pinned_pid: None,
            filter: EventFilter::Blocks,
            detailed: true,
            event_scroll: 0,
            paused: false,
            interactive: true,
            home: Some("/home/a"),
        });
        let text = frame.lines.join("\n");
        assert!(text.contains("live events (detailed · blocks)"), "{text}");
        assert!(text.contains("[ DENY ]"), "{text}");
        assert!(!text.contains("/usr/bin/git"), "{text}");
        assert!(!text.contains("attached to 2 agents"), "{text}");
    }

    #[test]
    fn normal_mode_hides_verbose_reads_and_detailed_shows_them() {
        let sum = summary();
        let events = [
            sample_deny_event(),
            sample_exec_event(),
            sample_open_event(),
            sample_agent_open_event(),
        ];
        let normal = terminal_frame(&FrameInput {
            columns: 120,
            max_lines: 24,
            phase_label: Some("WATCHING"),
            phase_detail: "",
            header_word: "WATCH",
            summary: &sum,
            cards: &[deny_card(), exec_card()],
            events: &events,
            system_logs: &[],
            pinned_pid: None,
            filter: EventFilter::All,
            detailed: false,
            event_scroll: 0,
            paused: false,
            interactive: true,
            home: Some("/home/a"),
        });
        let normal_text = normal.lines.join("\n");
        assert!(
            normal_text.contains("live events (normal)"),
            "{normal_text}"
        );
        assert!(normal_text.contains("[ DENY ]"), "{normal_text}");
        assert!(normal_text.contains("+ start"), "{normal_text}");
        assert!(!normal_text.contains("/usr/bin/git"), "{normal_text}");
        assert!(!normal_text.contains("README.md"), "{normal_text}");
        assert!(normal.lines[normal.footer_line].contains("d detailed"));

        let detailed = terminal_frame(&FrameInput {
            columns: 120,
            max_lines: 24,
            phase_label: Some("WATCHING"),
            phase_detail: "",
            header_word: "WATCH",
            summary: &sum,
            cards: &[deny_card(), exec_card()],
            events: &events,
            system_logs: &[],
            pinned_pid: None,
            filter: EventFilter::All,
            detailed: true,
            event_scroll: 0,
            paused: false,
            interactive: true,
            home: Some("/home/a"),
        });
        let detailed_text = detailed.lines.join("\n");
        assert!(
            detailed_text.contains("live events (detailed)"),
            "{detailed_text}"
        );
        assert!(detailed_text.contains("[ DENY ]"), "{detailed_text}");
        assert!(detailed_text.contains("+ start"), "{detailed_text}");
        assert!(detailed_text.contains("/usr/bin/git"), "{detailed_text}");
        assert!(detailed_text.contains("README.md"), "{detailed_text}");
        assert!(detailed.lines[detailed.footer_line].contains("d normal"));
    }

    #[test]
    fn ui_record_round_trip() {
        let board = UiRecord::Board {
            snapshot: BoardSnapshot {
                summary: DashboardSummary {
                    mode: "enforce".to_string(),
                    agents: 1,
                    denies: 2,
                    kills: 0,
                    alerts: 1,
                },
                cards: vec![deny_card()],
                incidents: vec![],
                events: vec![],
            },
        };
        let report = UiRecord::Report {
            report: Report::new(ReportKind::Denied, "denied action=deny"),
        };
        let status = UiRecord::Status {
            phase: "BLOCKED".to_string(),
            detail: "blocked access to .ssh".to_string(),
        };

        for rec in [board, report, status] {
            let line = serde_json::to_string(&rec).unwrap();
            let decoded: UiRecord = serde_json::from_str(&line).unwrap();
            assert_eq!(decoded, rec);
        }
    }
}
