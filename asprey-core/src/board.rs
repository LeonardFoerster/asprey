//! One card per tracked agent for the wide terminal.
//!
//! A card stays while its root or any attributed task is alive. The action
//! line holds a deny, a kill, or an alert, then falls back to the latest
//! exec. An ordinary open does not move the line. The count is live
//! descendants and comes from the tree, not from the event.
//!
//! The hold uses a strict less-than, the same comparison as the status row.
//! A deny or a kill outranks an alert until that hold ends. A changed
//! non-zero birth is pid reuse and clears the card. Birth 0 is a stamp,
//! not a new life.
//!
//! `hint` remembers one word for that same hold. The frame does not draw it.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use asprey_common::{KIND_CONNECT, KIND_EXEC, KIND_OPEN};

use crate::policy::Severity;
use crate::proctree::TaskNode;

/// Maximum number of recent incidents retained for the dashboard strip.
pub const MAX_INCIDENTS: usize = 8;
/// Maximum number of normal-mode feed events retained (denies, kills, alerts, agent lifecycle).
pub const MAX_FEED_EVENTS: usize = 128;
/// Maximum number of verbose feed events retained for detailed mode (exec, open, connect).
pub const MAX_VERBOSE_EVENTS: usize = 256;

/// Word on the second line of a card.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CardVerb {
    Quiet,
    Exec,
    Alert,
    Deny,
    Block,
}

impl CardVerb {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quiet => "quiet",
            Self::Exec => "exec",
            Self::Alert => "alert",
            Self::Deny => "deny",
            Self::Block => "block",
        }
    }

    pub fn mark(self) -> &'static str {
        match self {
            Self::Quiet => "·",
            Self::Exec => "❯",
            Self::Alert => "⚠",
            Self::Deny | Self::Block => "✘",
        }
    }
}

/// One selector root that still has a live task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentPresence {
    pub pid: u32,
    pub name: String,
    pub cwd: String,
    pub alive_children: u32,
    /// Birth of the root node. Zero when the root node is missing or unstamped.
    pub born_ns: u64,
}

/// Known agent identity for logo glyph and brand color.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentBrand {
    Claude,
    Codex,
    Agy,
    Grok,
    #[default]
    Other,
}

impl AgentBrand {
    pub fn from_name(name: &str) -> Self {
        let lower = name.trim().to_ascii_lowercase();
        let base = lower.split([' ', '(']).next().unwrap_or("");
        if base == "claude" || base == "claude-code" || base.starts_with("claude-") {
            Self::Claude
        } else if base == "codex" || base.starts_with("codex-") {
            Self::Codex
        } else if base == "agy" || base.starts_with("agy-") {
            Self::Agy
        } else if base == "grok" || base.starts_with("grok-") {
            Self::Grok
        } else {
            Self::Other
        }
    }

    pub fn glyph(self) -> &'static str {
        match self {
            Self::Claude => "✳",
            Self::Codex => "◎",
            Self::Agy => "▲",
            Self::Grok => "⊘",
            Self::Other => "◈",
        }
    }
}

/// One card the frame can draw. `path` is the syscall string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCard {
    pub pid: u32,
    pub name: String,
    pub brand: AgentBrand,
    pub hint: Hint,
    pub cwd: String,
    pub alive_children: u32,
    pub verb: CardVerb,
    pub path: String,
    pub result: String,
    pub child_comm: String,
    pub rule: String,
    pub alerts: u32,
    pub blocks: u32,
    pub age_secs: Option<u64>,
    pub focused: bool,
}

/// Classification for one entry in the live event stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FeedKind {
    Deny,
    Kill,
    Alert,
    AgentOpen,
    AgentClose,
    Exec,
    Open,
    Connect,
}

impl FeedKind {
    /// Shown in normal mode (denies, kills, alerts, and agent open/close).
    pub fn is_normal(self) -> bool {
        matches!(
            self,
            Self::Deny | Self::Kill | Self::Alert | Self::AgentOpen | Self::AgentClose
        )
    }

    pub fn is_block(self) -> bool {
        matches!(self, Self::Deny | Self::Kill)
    }
}

/// One live event for the dashboard event stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedEvent {
    pub root_pid: u32,
    pub agent: String,
    pub brand: AgentBrand,
    pub child_comm: String,
    pub kind: FeedKind,
    pub verb: CardVerb,
    pub severity: Option<Severity>,
    pub rule: String,
    pub path: String,
    pub result: String,
    pub age_secs: u64,
}

/// One recent alert, deny, or kill kept for the dashboard incidents strip.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub root_pid: u32,
    pub agent: String,
    pub child_comm: String,
    pub verb: CardVerb,
    pub rule: String,
    pub path: String,
    pub result: String,
    pub age_secs: u64,
}

/// Session-wide counters and posture for the dashboard summary bar.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardSummary {
    pub mode: String,
    pub agents: usize,
    pub denies: u64,
    pub kills: u64,
    pub alerts: u64,
}

/// Complete dashboard state sampled for one frame repaint.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardSnapshot {
    pub summary: DashboardSummary,
    pub cards: Vec<AgentCard>,
    pub incidents: Vec<Incident>,
    pub events: Vec<FeedEvent>,
}

/// One hint word for a tracked agent. Display only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Hint {
    #[default]
    Ordinary,
    Unusual,
    Sensitive,
    Stopped,
    Chain,
}

impl Hint {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::Unusual => "unusual",
            Self::Sensitive => "sensitive",
            Self::Stopped => "stopped",
            Self::Chain => "chain",
        }
    }

    /// Display label on the dashboard rail: elevated hints stand out in caps.
    pub fn display_label(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::Unusual => "UNUSUAL",
            Self::Sensitive => "SENSITIVE",
            Self::Stopped => "STOPPED",
            Self::Chain => "CHAIN",
        }
    }

    pub fn is_elevated(self) -> bool {
        self != Self::Ordinary
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct HintMemory {
    word: Hint,
    until: Option<Instant>,
    high_until: Option<Instant>,
    medium_until: Option<Instant>,
}

fn hint_open(until: Option<Instant>, now: Instant) -> bool {
    until.is_some_and(|until| now < until)
}

fn step_hint(
    memory: HintMemory,
    high: bool,
    medium: bool,
    blocked: bool,
    now: Instant,
    hold: Duration,
) -> HintMemory {
    if !blocked && !high && !medium {
        if hint_open(memory.until, now) {
            return memory;
        }
        return HintMemory {
            word: Hint::Ordinary,
            until: None,
            high_until: memory.high_until,
            medium_until: memory.medium_until,
        };
    }

    let mut next = memory;
    if high {
        next.high_until = Some(now + hold);
    }
    if medium {
        next.medium_until = Some(now + hold);
    }
    let stopped_held = memory.word == Hint::Stopped && hint_open(memory.until, now);
    if blocked {
        next.word = Hint::Stopped;
        next.until = Some(now + hold);
        return next;
    }
    if stopped_held {
        return next;
    }
    let high_open = hint_open(next.high_until, now);
    let medium_open = hint_open(next.medium_until, now);
    next.word = if high_open && medium_open {
        Hint::Chain
    } else if high {
        Hint::Sensitive
    } else {
        Hint::Unusual
    };
    next.until = Some(now + hold);
    next
}

/// One attributed event. The daemon already resolved the action.
#[derive(Clone, Copy, Debug)]
pub struct BoardEvent<'a> {
    pub root_pid: u32,
    pub kind: u32,
    pub target: &'a str,
    pub comm: &'a str,
    pub rule: &'a str,
    pub severity: Option<Severity>,
    /// A deny, or a kill that sent `SIGKILL`.
    pub blocked: bool,
    /// The resolved action is deny. A kill leaves this false.
    pub denied: bool,
    /// Max severity is high. Independent of `medium`.
    pub high: bool,
    /// This event carries `unexpected_exec` or `unusual_connect`.
    pub medium: bool,
}

#[derive(Clone, Debug, Default)]
struct AgentState {
    born_ns: u64,
    last_name: String,
    brand: AgentBrand,
    hold_until: Option<Instant>,
    hold_verb: Option<CardVerb>,
    hold_path: String,
    hold_result: String,
    hold_comm: String,
    hold_rule: String,
    hold_at: Option<Instant>,
    last_exec: String,
    exec_comm: String,
    exec_at: Option<Instant>,
    alerts: u32,
    blocks: u32,
    hint: HintMemory,
}

#[derive(Clone, Debug)]
struct IncidentRecord {
    root_pid: u32,
    agent_fallback: String,
    child_comm: String,
    verb: CardVerb,
    rule: String,
    path: String,
    result: String,
    at: Instant,
}

#[derive(Clone, Debug)]
struct FeedRecord {
    seq: u64,
    root_pid: u32,
    agent_fallback: String,
    brand: AgentBrand,
    child_comm: String,
    kind: FeedKind,
    verb: CardVerb,
    severity: Option<Severity>,
    rule: String,
    path: String,
    result: String,
    at: Instant,
}

/// Remembered action lines. The tree snapshot is passed in at sample time.
#[derive(Debug)]
pub struct AgentBoard {
    hold: Duration,
    mode: String,
    agents: HashMap<u32, AgentState>,
    known_live: HashMap<u32, (String, AgentBrand, String)>,
    focus: Option<u32>,
    denies: u64,
    kills: u64,
    alerts: u64,
    next_seq: u64,
    incidents: VecDeque<IncidentRecord>,
    normal_events: VecDeque<FeedRecord>,
    verbose_events: VecDeque<FeedRecord>,
}

impl AgentBoard {
    pub fn new(hold: Duration) -> Self {
        Self::with_mode(hold, "OBSERVE")
    }

    pub fn with_mode(hold: Duration, mode: impl Into<String>) -> Self {
        Self {
            hold,
            mode: mode.into(),
            agents: HashMap::new(),
            known_live: HashMap::new(),
            focus: None,
            denies: 0,
            kills: 0,
            alerts: 0,
            next_seq: 0,
            incidents: VecDeque::new(),
            normal_events: VecDeque::new(),
            verbose_events: VecDeque::new(),
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    fn push_feed(&mut self, mut record: FeedRecord) {
        record.seq = self.alloc_seq();
        if record.kind.is_normal() {
            self.normal_events.push_front(record);
            while self.normal_events.len() > MAX_FEED_EVENTS {
                self.normal_events.pop_back();
            }
        } else {
            self.verbose_events.push_front(record);
            while self.verbose_events.len() > MAX_VERBOSE_EVENTS {
                self.verbose_events.pop_back();
            }
        }
    }

    pub fn observe(&mut self, now: Instant, event: BoardEvent<'_>) {
        if event.root_pid == 0 {
            return;
        }
        let any_held = self
            .agents
            .values()
            .any(|state| state.hold_until.is_some_and(|until| now < until));
        let mut take_focus = false;
        let mut incident: Option<IncidentRecord> = None;
        let mut feed: Option<FeedRecord> = None;
        {
            let state = self.agents.entry(event.root_pid).or_default();
            state.hint = step_hint(
                state.hint,
                event.high,
                event.medium,
                event.blocked,
                now,
                self.hold,
            );
            if event.kind == KIND_EXEC {
                state.last_exec = event.target.to_string();
                state.exec_comm = event.comm.to_string();
                state.exec_at = Some(now);
            }
            let hold_active = state.hold_until.is_some_and(|until| now < until);
            let held_block =
                hold_active && matches!(state.hold_verb, Some(CardVerb::Deny | CardVerb::Block));
            if event.blocked {
                let (verb, result) = if event.denied {
                    self.denies = self.denies.saturating_add(1);
                    (CardVerb::Deny, "ENOENT")
                } else {
                    self.kills = self.kills.saturating_add(1);
                    (CardVerb::Block, "KILL")
                };
                state.blocks = state.blocks.saturating_add(1);
                state.hold_verb = Some(verb);
                state.hold_path = event.target.to_string();
                state.hold_result = result.to_string();
                state.hold_comm = event.comm.to_string();
                state.hold_rule = event.rule.to_string();
                state.hold_until = Some(now + self.hold);
                state.hold_at = Some(now);
                take_focus = true;
                incident = Some(IncidentRecord {
                    root_pid: event.root_pid,
                    agent_fallback: state.last_name.clone(),
                    child_comm: event.comm.to_string(),
                    verb,
                    rule: event.rule.to_string(),
                    path: event.target.to_string(),
                    result: result.to_string(),
                    at: now,
                });
                feed = Some(FeedRecord {
                    seq: 0,
                    root_pid: event.root_pid,
                    agent_fallback: state.last_name.clone(),
                    brand: state.brand,
                    child_comm: event.comm.to_string(),
                    kind: if event.denied {
                        FeedKind::Deny
                    } else {
                        FeedKind::Kill
                    },
                    verb,
                    severity: event.severity,
                    rule: event.rule.to_string(),
                    path: event.target.to_string(),
                    result: result.to_string(),
                    at: now,
                });
            } else if event.severity.is_some() {
                self.alerts = self.alerts.saturating_add(1);
                state.alerts = state.alerts.saturating_add(1);
                incident = Some(IncidentRecord {
                    root_pid: event.root_pid,
                    agent_fallback: state.last_name.clone(),
                    child_comm: event.comm.to_string(),
                    verb: CardVerb::Alert,
                    rule: event.rule.to_string(),
                    path: event.target.to_string(),
                    result: String::new(),
                    at: now,
                });
                feed = Some(FeedRecord {
                    seq: 0,
                    root_pid: event.root_pid,
                    agent_fallback: state.last_name.clone(),
                    brand: state.brand,
                    child_comm: event.comm.to_string(),
                    kind: FeedKind::Alert,
                    verb: CardVerb::Alert,
                    severity: event.severity,
                    rule: event.rule.to_string(),
                    path: event.target.to_string(),
                    result: String::new(),
                    at: now,
                });
                // A deny or a kill stays on the line until its hold ends.
                if !held_block {
                    state.hold_verb = Some(CardVerb::Alert);
                    state.hold_path = event.target.to_string();
                    state.hold_result.clear();
                    state.hold_comm = event.comm.to_string();
                    state.hold_rule = event.rule.to_string();
                    state.hold_until = Some(now + self.hold);
                    state.hold_at = Some(now);
                    take_focus = true;
                }
            } else if event.kind == KIND_EXEC {
                feed = Some(FeedRecord {
                    seq: 0,
                    root_pid: event.root_pid,
                    agent_fallback: state.last_name.clone(),
                    brand: state.brand,
                    child_comm: event.comm.to_string(),
                    kind: FeedKind::Exec,
                    verb: CardVerb::Exec,
                    severity: None,
                    rule: String::new(),
                    path: event.target.to_string(),
                    result: String::new(),
                    at: now,
                });
                if !hold_active && !any_held {
                    take_focus = true;
                }
            } else if matches!(event.kind, KIND_OPEN | KIND_CONNECT) && !event.target.is_empty() {
                feed = Some(FeedRecord {
                    seq: 0,
                    root_pid: event.root_pid,
                    agent_fallback: state.last_name.clone(),
                    brand: state.brand,
                    child_comm: event.comm.to_string(),
                    kind: if event.kind == KIND_OPEN {
                        FeedKind::Open
                    } else {
                        FeedKind::Connect
                    },
                    verb: CardVerb::Quiet,
                    severity: None,
                    rule: String::new(),
                    path: event.target.to_string(),
                    result: String::new(),
                    at: now,
                });
            }
        }
        if let Some(record) = incident {
            self.incidents.push_front(record);
            while self.incidents.len() > MAX_INCIDENTS {
                self.incidents.pop_back();
            }
        }
        if let Some(record) = feed {
            self.push_feed(record);
        }
        if take_focus {
            self.focus = Some(event.root_pid);
        }
    }

    /// Hint for one root. A missing root, pid 0, and an expired hold are `Ordinary`.
    pub fn hint(&self, root_pid: u32, now: Instant) -> Hint {
        self.agents
            .get(&root_pid)
            .filter(|state| hint_open(state.hint.until, now))
            .map(|state| state.hint.word)
            .unwrap_or(Hint::Ordinary)
    }

    /// Cards for the agents that are present now, held ones first.
    pub fn sample(&mut self, now: Instant, present: &[AgentPresence]) -> Vec<AgentCard> {
        self.sample_snapshot(now, present).cards
    }

    /// Complete dashboard snapshot: summary, ordered agent cards, and recent incidents.
    pub fn sample_snapshot(&mut self, now: Instant, present: &[AgentPresence]) -> BoardSnapshot {
        let live: HashSet<u32> = present.iter().map(|agent| agent.pid).collect();
        self.agents.retain(|pid, _| live.contains(pid));
        if self.focus.is_some_and(|pid| !live.contains(&pid)) {
            self.focus = None;
        }
        for agent in present {
            self.note_birth(agent);
        }

        let mut drafts: Vec<Draft> = present.iter().map(|agent| self.draft(now, agent)).collect();
        drafts.sort_by(|left, right| {
            left.band.cmp(&right.band).then_with(|| {
                newer_first(left.at, right.at).then_with(|| left.card.pid.cmp(&right.card.pid))
            })
        });
        let names = display_names(&drafts);
        let mut live_names: HashMap<u32, String> = HashMap::with_capacity(drafts.len());
        let mut live_brands: HashMap<u32, AgentBrand> = HashMap::with_capacity(drafts.len());
        for (draft, name) in drafts.iter_mut().zip(names) {
            if let Some(state) = self.agents.get_mut(&draft.card.pid) {
                state.last_name = name.clone();
                state.brand = draft.card.brand;
            }
            live_names.insert(draft.card.pid, name.clone());
            live_brands.insert(draft.card.pid, draft.card.brand);
            draft.card.name = name;
        }
        // Detect newly closed agents (were live, now gone).
        let departed: Vec<(u32, String, AgentBrand, String)> = self
            .known_live
            .iter()
            .filter(|(pid, _)| !live.contains(pid))
            .map(|(pid, (name, brand, cwd))| (*pid, name.clone(), *brand, cwd.clone()))
            .collect();
        for (pid, name, brand, cwd) in departed {
            self.known_live.remove(&pid);
            self.push_feed(FeedRecord {
                seq: 0,
                root_pid: pid,
                agent_fallback: name,
                brand,
                child_comm: String::new(),
                kind: FeedKind::AgentClose,
                verb: CardVerb::Quiet,
                severity: None,
                rule: String::new(),
                path: cwd,
                result: String::new(),
                at: now,
            });
        }

        // Detect newly opened agents (live now, not previously known).
        for draft in &drafts {
            let pid = draft.card.pid;
            let name = draft.card.name.clone();
            let brand = draft.card.brand;
            let cwd = draft.card.cwd.clone();
            let is_new = self
                .known_live
                .insert(pid, (name.clone(), brand, cwd.clone()))
                .is_none();
            if is_new {
                self.push_feed(FeedRecord {
                    seq: 0,
                    root_pid: pid,
                    agent_fallback: name,
                    brand,
                    child_comm: String::new(),
                    kind: FeedKind::AgentOpen,
                    verb: CardVerb::Quiet,
                    severity: None,
                    rule: String::new(),
                    path: cwd,
                    result: String::new(),
                    at: now,
                });
            }
        }

        for record in &mut self.incidents {
            if let Some(name) = live_names.get(&record.root_pid) {
                record.agent_fallback = name.clone();
            }
        }
        for record in self
            .normal_events
            .iter_mut()
            .chain(self.verbose_events.iter_mut())
        {
            if let Some(name) = live_names.get(&record.root_pid) {
                record.agent_fallback = name.clone();
            }
            if let Some(&brand) = live_brands.get(&record.root_pid) {
                record.brand = brand;
            }
        }
        let cards: Vec<AgentCard> = drafts.into_iter().map(|draft| draft.card).collect();
        let incidents: Vec<Incident> = self
            .incidents
            .iter()
            .map(|record| {
                let agent = live_names
                    .get(&record.root_pid)
                    .cloned()
                    .filter(|name| !name.is_empty())
                    .or_else(|| {
                        (!record.agent_fallback.is_empty()).then(|| record.agent_fallback.clone())
                    })
                    .unwrap_or_else(|| record.root_pid.to_string());
                Incident {
                    root_pid: record.root_pid,
                    agent,
                    child_comm: record.child_comm.clone(),
                    verb: record.verb,
                    rule: record.rule.clone(),
                    path: record.path.clone(),
                    result: record.result.clone(),
                    age_secs: now.saturating_duration_since(record.at).as_secs(),
                }
            })
            .collect();
        let mut merged: Vec<&FeedRecord> = self
            .normal_events
            .iter()
            .chain(self.verbose_events.iter())
            .collect();
        merged.sort_by_key(|record| std::cmp::Reverse(record.seq));
        let events: Vec<FeedEvent> = merged
            .into_iter()
            .map(|record| {
                let agent = live_names
                    .get(&record.root_pid)
                    .cloned()
                    .filter(|name| !name.is_empty())
                    .or_else(|| {
                        (!record.agent_fallback.is_empty()).then(|| record.agent_fallback.clone())
                    })
                    .unwrap_or_else(|| record.root_pid.to_string());
                let brand = live_brands
                    .get(&record.root_pid)
                    .copied()
                    .filter(|b| *b != AgentBrand::Other)
                    .unwrap_or(record.brand);
                FeedEvent {
                    root_pid: record.root_pid,
                    agent,
                    brand,
                    child_comm: record.child_comm.clone(),
                    kind: record.kind,
                    verb: record.verb,
                    severity: record.severity,
                    rule: record.rule.clone(),
                    path: record.path.clone(),
                    result: record.result.clone(),
                    age_secs: now.saturating_duration_since(record.at).as_secs(),
                }
            })
            .collect();
        let summary = DashboardSummary {
            mode: self.mode.clone(),
            agents: cards.len(),
            denies: self.denies,
            kills: self.kills,
            alerts: self.alerts,
        };
        BoardSnapshot {
            summary,
            cards,
            incidents,
            events,
        }
    }

    fn note_birth(&mut self, agent: &AgentPresence) {
        let reused = self.agents.get(&agent.pid).is_some_and(|state| {
            state.born_ns != 0 && agent.born_ns != 0 && state.born_ns != agent.born_ns
        });
        if reused {
            self.agents.insert(
                agent.pid,
                AgentState {
                    born_ns: agent.born_ns,
                    ..AgentState::default()
                },
            );
            if self.focus == Some(agent.pid) {
                self.focus = None;
            }
            return;
        }
        if let Some(state) = self.agents.get_mut(&agent.pid)
            && state.born_ns == 0
            && agent.born_ns != 0
        {
            state.born_ns = agent.born_ns;
        }
    }

    fn draft(&self, now: Instant, agent: &AgentPresence) -> Draft {
        let state = self.agents.get(&agent.pid);
        let (verb, path, result, child_comm, rule, at, band) = match state {
            Some(state) if state.hold_until.is_some_and(|until| now < until) => (
                state.hold_verb.unwrap_or(CardVerb::Alert),
                state.hold_path.clone(),
                state.hold_result.clone(),
                state.hold_comm.clone(),
                state.hold_rule.clone(),
                state.hold_at,
                0,
            ),
            Some(state) if !state.last_exec.is_empty() => (
                CardVerb::Exec,
                state.last_exec.clone(),
                String::new(),
                state.exec_comm.clone(),
                String::new(),
                state.exec_at,
                1,
            ),
            _ => (
                CardVerb::Quiet,
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                None,
                2,
            ),
        };
        let (alerts, blocks) = state
            .map(|state| (state.alerts, state.blocks))
            .unwrap_or((0, 0));
        let age_secs = at.map(|when| now.saturating_duration_since(when).as_secs());
        let hint = self.hint(agent.pid, now);
        let brand = AgentBrand::from_name(&agent.name);
        Draft {
            band,
            at,
            raw_name: agent.name.clone(),
            card: AgentCard {
                pid: agent.pid,
                name: String::new(),
                brand,
                hint,
                cwd: agent.cwd.clone(),
                alive_children: agent.alive_children,
                verb,
                path,
                result,
                child_comm,
                rule,
                alerts,
                blocks,
                age_secs,
                focused: self.focus == Some(agent.pid),
            },
        }
    }
}

struct Draft {
    band: u8,
    at: Option<Instant>,
    raw_name: String,
    card: AgentCard,
}

fn newer_first(left: Option<Instant>, right: Option<Instant>) -> std::cmp::Ordering {
    match (left, right) {
        (Some(left), Some(right)) => right.cmp(&left),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

fn display_names(drafts: &[Draft]) -> Vec<String> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for draft in drafts {
        if !draft.raw_name.is_empty() {
            *counts.entry(draft.raw_name.as_str()).or_default() += 1;
        }
    }
    let mut cwd_counts: HashMap<(&str, &str), usize> = HashMap::new();
    for draft in drafts {
        if counts.get(draft.raw_name.as_str()).copied().unwrap_or(0) > 1 {
            let base = cwd_basename(&draft.card.cwd);
            if !base.is_empty() {
                *cwd_counts
                    .entry((draft.raw_name.as_str(), base))
                    .or_default() += 1;
            }
        }
    }
    drafts
        .iter()
        .map(|draft| {
            if draft.raw_name.is_empty() {
                draft.card.pid.to_string()
            } else if counts.get(draft.raw_name.as_str()).copied().unwrap_or(0) > 1 {
                let base = cwd_basename(&draft.card.cwd);
                if !base.is_empty()
                    && cwd_counts
                        .get(&(draft.raw_name.as_str(), base))
                        .copied()
                        .unwrap_or(0)
                        == 1
                {
                    format!("{} ({base})", draft.raw_name)
                } else {
                    format!("{} {}", draft.raw_name, draft.card.pid)
                }
            } else {
                draft.raw_name.clone()
            }
        })
        .collect()
}

fn cwd_basename(cwd: &str) -> &str {
    let trimmed = cwd.trim_end_matches('/');
    if trimmed.is_empty() {
        return "";
    }
    trimmed.rsplit('/').next().unwrap_or("")
}

/// Group live tasks by `root_pid`. A dead root with a live child stays.
pub fn agent_presence<'a>(nodes: impl IntoIterator<Item = &'a TaskNode>) -> Vec<AgentPresence> {
    let mut grouped: HashMap<u32, Group> = HashMap::new();
    for node in nodes {
        if node.root_pid == 0 {
            continue;
        }
        let group = grouped.entry(node.root_pid).or_default();
        if node.pid == node.root_pid {
            group.born_ns = node.born_ns;
            group.name = agent_name(node);
            group.cwd = node.cwd.clone();
            if node.alive {
                group.root_alive = true;
            }
        } else if node.alive {
            group.alive_children = group.alive_children.saturating_add(1);
        }
    }
    let mut present: Vec<AgentPresence> = grouped
        .into_iter()
        .filter(|(_, group)| group.root_alive || group.alive_children > 0)
        .map(|(pid, group)| AgentPresence {
            pid,
            name: group.name,
            cwd: group.cwd,
            alive_children: group.alive_children,
            born_ns: group.born_ns,
        })
        .collect();
    present.sort_by_key(|agent| agent.pid);
    present
}

#[derive(Default)]
struct Group {
    name: String,
    cwd: String,
    alive_children: u32,
    root_alive: bool,
    born_ns: u64,
}

fn agent_name(node: &TaskNode) -> String {
    if !node.comm.is_empty() {
        return node.comm.clone();
    }
    node.exe
        .rsplit('/')
        .find(|part| !part.is_empty())
        .unwrap_or("")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use asprey_common::{KIND_CONNECT, KIND_OPEN};

    fn at(ms: u64) -> Instant {
        Instant::now() + Duration::from_millis(ms)
    }

    fn board() -> AgentBoard {
        AgentBoard::new(Duration::from_millis(5_000))
    }

    fn presence(pid: u32, name: &str, children: u32, born: u64) -> AgentPresence {
        presence_cwd(pid, name, "", children, born)
    }

    fn presence_cwd(pid: u32, name: &str, cwd: &str, children: u32, born: u64) -> AgentPresence {
        AgentPresence {
            pid,
            name: name.to_string(),
            cwd: cwd.to_string(),
            alive_children: children,
            born_ns: born,
        }
    }

    fn event<'a>(
        root: u32,
        kind: u32,
        target: &'a str,
        severity: Option<Severity>,
        blocked: bool,
        denied: bool,
    ) -> BoardEvent<'a> {
        BoardEvent {
            root_pid: root,
            kind,
            target,
            comm: "",
            rule: "",
            severity,
            blocked,
            denied,
            high: matches!(severity, Some(Severity::High)),
            medium: matches!(severity, Some(Severity::Medium)),
        }
    }

    fn node(pid: u32, root: u32, comm: &str, exe: &str, alive: bool, born: u64) -> TaskNode {
        TaskNode {
            pid,
            ppid: 1,
            root_pid: root,
            comm: comm.to_string(),
            exe: exe.to_string(),
            alive,
            born_ns: born,
            died_ns: 0,
            reparent_ppid: 0,
            cwd: String::new(),
        }
    }

    #[test]
    fn live_root_with_no_notable_event_is_quiet() {
        let mut board = board();
        let cards = board.sample(at(0), &[presence(10, "agy", 4, 1)]);
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].pid, 10);
        assert_eq!(cards[0].name, "agy");
        assert_eq!(cards[0].alive_children, 4);
        assert_eq!(cards[0].verb, CardVerb::Quiet);
        assert!(cards[0].path.is_empty());
        assert!(cards[0].result.is_empty());
        assert!(!cards[0].focused);
    }

    #[test]
    fn exec_sets_the_action_and_an_open_leaves_it() {
        let mut board = board();
        let now = at(0);
        board.observe(
            now,
            event(10, KIND_EXEC, "/usr/bin/git", None, false, false),
        );
        board.observe(
            now,
            event(10, KIND_OPEN, "/home/a/src/main.rs", None, false, false),
        );
        let cards = board.sample(now, &[presence(10, "claude", 2, 1)]);
        assert_eq!(cards[0].verb, CardVerb::Exec);
        assert_eq!(cards[0].path, "/usr/bin/git");
        assert!(cards[0].focused);
        assert_eq!(cards[0].alive_children, 2);
    }

    #[test]
    fn deny_holds_then_falls_back_to_the_exec() {
        let mut board = board();
        let start = at(0);
        board.observe(
            start,
            event(10, KIND_EXEC, "/usr/bin/git", None, false, false),
        );
        board.observe(
            start + Duration::from_millis(10),
            event(
                10,
                KIND_OPEN,
                "/home/a/.ssh/config",
                Some(Severity::High),
                true,
                true,
            ),
        );
        let during = board.sample(
            start + Duration::from_millis(10),
            &[presence(10, "agy", 4, 1)],
        );
        assert_eq!(during[0].verb, CardVerb::Deny);
        assert_eq!(during[0].path, "/home/a/.ssh/config");
        assert_eq!(during[0].result, "ENOENT");
        assert!(during[0].focused);

        let after = board.sample(
            start + Duration::from_millis(5_010),
            &[presence(10, "agy", 4, 1)],
        );
        assert_eq!(after[0].verb, CardVerb::Exec);
        assert_eq!(after[0].path, "/usr/bin/git");
        assert!(after[0].result.is_empty());
    }

    #[test]
    fn alert_does_not_replace_a_deny_hold() {
        let mut board = board();
        let start = at(0);
        board.observe(
            start,
            event(
                10,
                KIND_OPEN,
                "/home/a/.ssh/config",
                Some(Severity::High),
                true,
                true,
            ),
        );
        board.observe(
            start + Duration::from_millis(10),
            event(
                10,
                KIND_CONNECT,
                "169.254.169.254:80",
                Some(Severity::High),
                false,
                false,
            ),
        );
        let cards = board.sample(
            start + Duration::from_millis(10),
            &[presence(10, "agy", 1, 1)],
        );
        assert_eq!(cards[0].verb, CardVerb::Deny);
        assert_eq!(cards[0].path, "/home/a/.ssh/config");
        assert_eq!(cards[0].result, "ENOENT");
    }

    #[test]
    fn later_deny_replaces_the_held_line() {
        let mut board = board();
        let start = at(0);
        board.observe(
            start,
            event(
                10,
                KIND_OPEN,
                "/home/a/.ssh/config",
                Some(Severity::High),
                true,
                true,
            ),
        );
        board.observe(
            start + Duration::from_millis(10),
            event(
                10,
                KIND_OPEN,
                "/home/a/.aws/credentials",
                Some(Severity::High),
                true,
                true,
            ),
        );
        let during = board.sample(
            start + Duration::from_millis(5_000),
            &[presence(10, "agy", 0, 1)],
        );
        assert_eq!(during[0].verb, CardVerb::Deny);
        assert_eq!(during[0].path, "/home/a/.aws/credentials");

        let after = board.sample(
            start + Duration::from_millis(5_010),
            &[presence(10, "agy", 0, 1)],
        );
        assert_eq!(after[0].verb, CardVerb::Quiet);
    }

    #[test]
    fn kill_holds_as_block_then_falls_back() {
        let mut board = board();
        let start = at(0);
        board.observe(
            start,
            event(
                10,
                KIND_EXEC,
                "/usr/bin/curl",
                Some(Severity::Medium),
                true,
                false,
            ),
        );
        let during = board.sample(start, &[presence(10, "claude", 0, 1)]);
        assert_eq!(during[0].verb, CardVerb::Block);
        assert_eq!(during[0].path, "/usr/bin/curl");
        assert_eq!(during[0].result, "KILL");

        let after = board.sample(
            start + Duration::from_millis(5_000),
            &[presence(10, "claude", 0, 1)],
        );
        assert_eq!(after[0].verb, CardVerb::Exec);
        assert_eq!(after[0].path, "/usr/bin/curl");
    }

    #[test]
    fn medium_alert_holds_then_falls_back_to_the_exec() {
        let mut board = board();
        let start = at(0);
        board.observe(
            start,
            event(10, KIND_EXEC, "/usr/bin/git", None, false, false),
        );
        board.observe(
            start + Duration::from_millis(10),
            event(
                10,
                KIND_CONNECT,
                "127.0.0.1:4444",
                Some(Severity::Medium),
                false,
                false,
            ),
        );
        let during = board.sample(
            start + Duration::from_millis(10),
            &[presence(10, "agy", 0, 1)],
        );
        assert_eq!(during[0].verb, CardVerb::Alert);
        assert_eq!(during[0].path, "127.0.0.1:4444");
        assert!(during[0].result.is_empty());

        let after = board.sample(
            start + Duration::from_millis(5_010),
            &[presence(10, "agy", 0, 1)],
        );
        assert_eq!(after[0].verb, CardVerb::Exec);
        assert_eq!(after[0].path, "/usr/bin/git");
    }

    #[test]
    fn dead_root_with_a_live_child_keeps_the_card() {
        let nodes = [
            node(10, 10, "agy", "/usr/bin/agy", false, 5),
            node(11, 10, "bash", "", true, 6),
            node(12, 12, "other", "", false, 1),
        ];
        let present = agent_presence(nodes.iter());
        assert_eq!(present.len(), 1);
        assert_eq!(present[0].pid, 10);
        assert_eq!(present[0].name, "agy");
        assert_eq!(present[0].alive_children, 1);
        assert_eq!(present[0].born_ns, 5);
    }

    #[test]
    fn root_name_falls_back_to_the_exe_basename() {
        let nodes = [node(10, 10, "", "/usr/local/bin/claude", true, 1)];
        let present = agent_presence(nodes.iter());
        assert_eq!(present[0].name, "claude");
        assert_eq!(present[0].alive_children, 0);
    }

    #[test]
    fn same_comm_cards_include_the_pid() {
        let mut board = board();
        let cards = board.sample(
            at(0),
            &[presence(10, "agy", 1, 1), presence(11, "agy", 0, 2)],
        );
        let mut names: Vec<&str> = cards.iter().map(|card| card.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["agy 10", "agy 11"]);
    }

    #[test]
    fn held_card_sorts_ahead_of_a_newer_exec() {
        let mut board = board();
        let start = at(0);
        board.observe(
            start,
            event(
                11,
                KIND_OPEN,
                "/home/a/.ssh/config",
                Some(Severity::High),
                true,
                true,
            ),
        );
        board.observe(
            start + Duration::from_millis(20),
            event(10, KIND_EXEC, "/usr/bin/git", None, false, false),
        );
        let cards = board.sample(
            start + Duration::from_millis(20),
            &[presence(10, "claude", 1, 1), presence(11, "agy", 2, 1)],
        );
        assert_eq!(cards[0].pid, 11);
        assert_eq!(cards[0].verb, CardVerb::Deny);
        assert!(cards[0].focused);
        assert_eq!(cards[1].pid, 10);
        assert_eq!(cards[1].verb, CardVerb::Exec);
        assert!(!cards[1].focused);
    }

    #[test]
    fn open_does_not_move_focus() {
        let mut board = board();
        let now = at(0);
        board.observe(
            now,
            event(10, KIND_EXEC, "/usr/bin/git", None, false, false),
        );
        board.observe(
            now,
            event(11, KIND_OPEN, "/home/a/src/main.rs", None, false, false),
        );
        let cards = board.sample(
            now,
            &[presence(10, "claude", 0, 1), presence(11, "agy", 0, 1)],
        );
        let claude = cards.iter().find(|card| card.pid == 10).unwrap();
        let agy = cards.iter().find(|card| card.pid == 11).unwrap();
        assert!(claude.focused);
        assert_eq!(agy.verb, CardVerb::Quiet);
        assert!(!agy.focused);
    }

    #[test]
    fn reused_pid_clears_the_held_line() {
        let mut board = board();
        let start = at(0);
        board.observe(
            start,
            event(
                10,
                KIND_OPEN,
                "/home/a/.ssh/config",
                Some(Severity::High),
                true,
                true,
            ),
        );
        let stamped = board.sample(start, &[presence(10, "agy", 0, 5)]);
        assert_eq!(stamped[0].verb, CardVerb::Deny);

        let reused = board.sample(start, &[presence(10, "agy", 0, 9)]);
        assert_eq!(reused[0].verb, CardVerb::Quiet);
        assert!(!reused[0].focused);
        assert!(reused[0].path.is_empty());
    }

    #[test]
    fn stamp_from_zero_keeps_the_held_line() {
        let mut board = board();
        let start = at(0);
        board.observe(
            start,
            event(
                10,
                KIND_OPEN,
                "/home/a/.ssh/config",
                Some(Severity::High),
                true,
                true,
            ),
        );
        let unstamped = board.sample(start, &[presence(10, "agy", 0, 0)]);
        assert_eq!(unstamped[0].verb, CardVerb::Deny);
        let stamped = board.sample(start, &[presence(10, "agy", 0, 5)]);
        assert_eq!(stamped[0].verb, CardVerb::Deny);
        assert_eq!(stamped[0].path, "/home/a/.ssh/config");
    }

    #[test]
    fn gone_agent_drops_off_the_board() {
        let mut board = board();
        let now = at(0);
        board.observe(
            now,
            event(10, KIND_EXEC, "/usr/bin/git", None, false, false),
        );
        let cards = board.sample(now, &[]);
        assert!(cards.is_empty());
        let again = board.sample(now, &[presence(10, "claude", 0, 1)]);
        assert_eq!(again[0].verb, CardVerb::Quiet);
    }

    #[test]
    fn unattributed_event_does_not_create_a_card() {
        let mut board = board();
        let now = at(0);
        board.observe(now, event(0, KIND_EXEC, "/usr/bin/git", None, false, false));
        let cards = board.sample(now, &[presence(10, "agy", 0, 1)]);
        assert_eq!(cards[0].verb, CardVerb::Quiet);
        assert!(!cards[0].focused);
    }

    #[test]
    fn per_agent_counts_and_summary_survive_hold_expiry() {
        let mut board = AgentBoard::with_mode(Duration::from_millis(5_000), "ENFORCE");
        let start = at(0);
        board.observe(
            start,
            BoardEvent {
                root_pid: 10,
                kind: KIND_OPEN,
                target: "/home/a/.ssh/config",
                comm: "cat",
                rule: "sensitive_path",
                severity: Some(Severity::High),
                blocked: true,
                denied: true,
                high: true,
                medium: false,
            },
        );
        board.observe(
            start + Duration::from_millis(100),
            BoardEvent {
                root_pid: 10,
                kind: KIND_CONNECT,
                target: "169.254.169.254:80",
                comm: "curl",
                rule: "metadata_endpoint",
                severity: Some(Severity::High),
                blocked: false,
                denied: false,
                high: true,
                medium: false,
            },
        );
        let after = board.sample_snapshot(
            start + Duration::from_millis(6_000),
            &[presence_cwd(10, "agy", "/home/a/work/asprey", 2, 1)],
        );
        assert_eq!(after.summary.mode, "ENFORCE");
        assert_eq!(after.summary.agents, 1);
        assert_eq!(after.summary.denies, 1);
        assert_eq!(after.summary.kills, 0);
        assert_eq!(after.summary.alerts, 1);
        assert_eq!(after.cards[0].verb, CardVerb::Quiet);
        assert_eq!(after.cards[0].blocks, 1);
        assert_eq!(after.cards[0].alerts, 1);
        assert_eq!(after.incidents.len(), 2);
        assert_eq!(after.incidents[0].verb, CardVerb::Alert);
        assert_eq!(after.incidents[0].rule, "metadata_endpoint");
        assert_eq!(after.incidents[1].verb, CardVerb::Deny);
        assert_eq!(after.incidents[1].rule, "sensitive_path");
    }

    #[test]
    fn incidents_are_newest_first_and_capped() {
        let mut board = board();
        let start = at(0);
        for i in 0..(MAX_INCIDENTS + 3) {
            board.observe(
                start + Duration::from_secs(i as u64),
                BoardEvent {
                    root_pid: 10,
                    kind: KIND_OPEN,
                    target: &format!("/secret/{i}"),
                    comm: "cat",
                    rule: "sensitive_path",
                    severity: Some(Severity::High),
                    blocked: true,
                    denied: true,
                    high: true,
                    medium: false,
                },
            );
        }
        let snap = board.sample_snapshot(
            start + Duration::from_secs(20),
            &[presence(10, "agy", 1, 1)],
        );
        assert_eq!(snap.incidents.len(), MAX_INCIDENTS);
        assert_eq!(
            snap.incidents[0].path,
            format!("/secret/{}", MAX_INCIDENTS + 2)
        );
        assert_eq!(snap.incidents[0].age_secs, 20 - (MAX_INCIDENTS as u64 + 2));
        assert_eq!(snap.incidents[MAX_INCIDENTS - 1].path, "/secret/3");
        assert_eq!(snap.summary.denies, (MAX_INCIDENTS + 3) as u64);
    }

    #[test]
    fn cwd_disambiguates_duplicate_names_with_pid_fallback() {
        let mut board = board();
        let snap = board.sample_snapshot(
            at(0),
            &[
                presence_cwd(10, "claude", "/home/a/work/asprey", 1, 1),
                presence_cwd(11, "claude", "/home/a/work/web", 1, 2),
                presence_cwd(20, "agy", "/home/a/work/same", 0, 3),
                presence_cwd(21, "agy", "/home/a/work/same", 0, 4),
            ],
        );
        let mut names: Vec<&str> = snap.cards.iter().map(|c| c.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            ["agy 20", "agy 21", "claude (asprey)", "claude (web)"]
        );
    }

    #[test]
    fn age_secs_tracks_exec_and_held_events() {
        let mut board = board();
        let start = at(0);
        board.observe(
            start,
            BoardEvent {
                root_pid: 10,
                kind: KIND_EXEC,
                target: "/usr/bin/git",
                comm: "git",
                rule: "",
                severity: None,
                blocked: false,
                denied: false,
                high: false,
                medium: false,
            },
        );
        board.observe(
            start + Duration::from_secs(2),
            BoardEvent {
                root_pid: 11,
                kind: KIND_OPEN,
                target: "/home/a/.ssh/id_rsa",
                comm: "cat",
                rule: "sensitive_path",
                severity: Some(Severity::High),
                blocked: true,
                denied: true,
                high: true,
                medium: false,
            },
        );
        let snap = board.sample_snapshot(
            start + Duration::from_secs(5),
            &[presence(10, "claude", 0, 1), presence(11, "agy", 0, 2)],
        );
        assert_eq!(snap.cards[0].pid, 11);
        assert_eq!(snap.cards[0].age_secs, Some(3));
        assert_eq!(snap.cards[0].child_comm, "cat");
        assert_eq!(snap.cards[0].rule, "sensitive_path");
        assert_eq!(snap.cards[1].pid, 10);
        assert_eq!(snap.cards[1].age_secs, Some(5));
        assert_eq!(snap.cards[1].child_comm, "git");
    }

    #[test]
    fn hint_step_names_the_observation() {
        let hold = Duration::from_millis(5_000);
        let start = at(0);
        let ordinary = step_hint(HintMemory::default(), false, false, false, start, hold);
        assert_eq!(ordinary.word, Hint::Ordinary);

        let sensitive = step_hint(HintMemory::default(), true, false, false, start, hold);
        assert_eq!(sensitive.word, Hint::Sensitive);
        assert_eq!(sensitive.word.as_str(), "sensitive");

        let unusual = step_hint(HintMemory::default(), false, true, false, start, hold);
        assert_eq!(unusual.word, Hint::Unusual);

        let both = step_hint(HintMemory::default(), true, true, false, start, hold);
        assert_eq!(both.word, Hint::Chain);

        let stopped = step_hint(HintMemory::default(), true, true, true, start, hold);
        assert_eq!(stopped.word, Hint::Stopped);

        let during = step_hint(
            sensitive,
            false,
            false,
            false,
            start + Duration::from_millis(4_999),
            hold,
        );
        assert_eq!(during.word, Hint::Sensitive);

        let expired = step_hint(
            sensitive,
            false,
            false,
            false,
            start + Duration::from_millis(5_000),
            hold,
        );
        assert_eq!(expired.word, Hint::Ordinary);

        let chain = step_hint(
            sensitive,
            false,
            true,
            false,
            start + Duration::from_millis(10),
            hold,
        );
        assert_eq!(chain.word, Hint::Chain);

        let too_late = step_hint(sensitive, false, true, false, start + hold, hold);
        assert_eq!(too_late.word, Hint::Unusual);

        let held_stop = step_hint(
            stopped,
            false,
            true,
            false,
            start + Duration::from_millis(10),
            hold,
        );
        assert_eq!(held_stop.word, Hint::Stopped);
        assert_eq!(held_stop.until, stopped.until);

        let replaced = step_hint(
            stopped,
            true,
            false,
            true,
            start + Duration::from_millis(10),
            hold,
        );
        assert_eq!(replaced.word, Hint::Stopped);
        assert_eq!(
            replaced.until,
            Some(start + Duration::from_millis(10) + hold)
        );
    }

    #[test]
    fn board_remembers_the_hint_for_the_hold() {
        let mut board = board();
        let start = at(0);
        board.observe(
            start,
            event(10, KIND_EXEC, "/usr/bin/git", None, false, false),
        );
        assert_eq!(board.hint(10, start), Hint::Ordinary);

        board.observe(
            start + Duration::from_millis(10),
            event(
                10,
                KIND_OPEN,
                "/home/a/.ssh/config",
                Some(Severity::High),
                false,
                false,
            ),
        );
        assert_eq!(
            board.hint(10, start + Duration::from_millis(4_999)),
            Hint::Sensitive
        );
        board.observe(
            start + Duration::from_millis(20),
            event(10, KIND_OPEN, "/home/a/src/main.rs", None, false, false),
        );
        assert_eq!(
            board.hint(10, start + Duration::from_millis(20)),
            Hint::Sensitive
        );
        assert_eq!(
            board.hint(10, start + Duration::from_millis(5_010)),
            Hint::Ordinary
        );
    }

    #[test]
    fn medium_after_a_high_hit_is_chain_for_that_root_only() {
        let mut board = board();
        let start = at(0);
        board.observe(
            start,
            event(
                10,
                KIND_OPEN,
                "/home/a/.ssh/config",
                Some(Severity::High),
                false,
                false,
            ),
        );
        board.observe(
            start + Duration::from_millis(10),
            event(
                10,
                KIND_CONNECT,
                "127.0.0.1:4444",
                Some(Severity::Medium),
                false,
                false,
            ),
        );
        board.observe(
            start + Duration::from_millis(10),
            event(
                11,
                KIND_CONNECT,
                "127.0.0.1:4444",
                Some(Severity::Medium),
                false,
                false,
            ),
        );
        assert_eq!(
            board.hint(10, start + Duration::from_millis(10)),
            Hint::Chain
        );
        assert_eq!(
            board.hint(11, start + Duration::from_millis(10)),
            Hint::Unusual
        );
    }

    #[test]
    fn one_exec_with_both_classes_is_chain() {
        let mut board = board();
        let start = at(0);
        board.observe(
            start,
            BoardEvent {
                root_pid: 10,
                kind: KIND_EXEC,
                target: "/home/a/.ssh/curl",
                comm: "curl",
                rule: "",
                severity: Some(Severity::High),
                blocked: false,
                denied: false,
                high: true,
                medium: true,
            },
        );
        assert_eq!(board.hint(10, start), Hint::Chain);
    }

    #[test]
    fn stopped_outranks_chain_until_the_hold_ends() {
        let mut board = board();
        let start = at(0);
        board.observe(
            start,
            event(
                10,
                KIND_OPEN,
                "/home/a/.ssh/config",
                Some(Severity::High),
                true,
                true,
            ),
        );
        board.observe(
            start + Duration::from_millis(10),
            event(
                10,
                KIND_CONNECT,
                "127.0.0.1:4444",
                Some(Severity::Medium),
                false,
                false,
            ),
        );
        assert_eq!(
            board.hint(10, start + Duration::from_millis(10)),
            Hint::Stopped
        );
        assert_eq!(
            board.hint(10, start + Duration::from_millis(5_000)),
            Hint::Ordinary
        );
    }

    #[test]
    fn stamp_keeps_the_hint_and_reuse_clears_it() {
        let mut board = board();
        let start = at(0);
        board.observe(
            start,
            event(
                10,
                KIND_OPEN,
                "/home/a/.ssh/config",
                Some(Severity::High),
                false,
                false,
            ),
        );
        board.sample(start, &[presence(10, "agy", 0, 5)]);
        assert_eq!(board.hint(10, start), Hint::Sensitive);

        board.sample(start, &[presence(10, "agy", 0, 9)]);
        assert_eq!(board.hint(10, start), Hint::Ordinary);
    }

    #[test]
    fn root_zero_does_not_store_a_hint() {
        let mut board = board();
        let start = at(0);
        board.observe(
            start,
            event(
                0,
                KIND_OPEN,
                "/home/a/.ssh/config",
                Some(Severity::High),
                false,
                false,
            ),
        );
        assert_eq!(board.hint(0, start), Hint::Ordinary);
    }
}
