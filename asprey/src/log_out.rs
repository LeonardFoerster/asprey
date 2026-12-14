//! Terminal painter. Color hex lives only in this file.
//!
//! A pipe stays an `env_logger` record, so `attached` is ordinary text.
//! A wide terminal takes the alternate screen. The UI thread handles resize,
//! status updates, and optional TTY keyboard navigation, and is joined before
//! [`RESTORE_TTY`].

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, IsTerminal, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use asprey_core::{
    AgentBrand, BoardSnapshot, DashboardSummary, EventFilter, FRAME_HISTORY, FRAME_MIN_COLS,
    FRAME_MIN_ROWS, FrameInput, Hint, LeftRowKind, Report, ReportFields, ReportKind, ReportTone,
    RightRowKind, StatusSample, SystemLog, TerminalFrame, columns, terminal_frame, terminal_panel,
};
use log::{Level, Log, Metadata, Record};

use crate::status_out::StatusOut;

// Autowrap stays off on the alternate screen. A line as wide as the terminal
// would otherwise wrap and scroll the header off.
const ENTER_ALT: &[u8] = b"\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[2J\x1b[H";
const RESTORE_TTY: &[u8] = b"\x1b[?7h\x1b[?25h\x1b[?1049l";
const SYNC_BEGIN: &str = "\x1b[?2026h";
const SYNC_END: &str = "\x1b[?2026l";
const RESET: &str = "\x1b[0m";

const ACCENT: Rgb = Rgb(0xa7, 0x8b, 0xfa);
const BRIGHT: Rgb = Rgb(0xd8, 0xb4, 0xfe);
const DEEP: Rgb = Rgb(0x7c, 0x5c, 0xd6);
const TEXT: Rgb = Rgb(0xe9, 0xe4, 0xf5);
const ALT: Rgb = Rgb(0xb9, 0xa7, 0xe6);
const GOOD: Rgb = Rgb(0x86, 0xd6, 0xa2);
const WARN: Rgb = Rgb(0xf0, 0xc5, 0x60);
const BAD: Rgb = Rgb(0xee, 0x7d, 0x92);
const BAD_BG: Rgb = Rgb(0x3a, 0x18, 0x22);
const DARK_INK: Rgb = Rgb(0x18, 0x14, 0x20);
const RULE: Rgb = Rgb(0x6b, 0x65, 0x77);
const BRAND_CLAUDE: Rgb = Rgb(0xd9, 0x77, 0x57);
const BRAND_CODEX: Rgb = Rgb(0x10, 0xa3, 0x7f);

static WAKE_FD: AtomicI32 = AtomicI32::new(-1);
static WINCH_INSTALLED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Rgb(u8, u8, u8);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColorMode {
    Plain,
    Ansi16,
    True,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Surface {
    Pipe,
    Compact,
    Frame,
}

struct Paint {
    tty: Option<File>,
    surface: Surface,
    color: ColorMode,
    rows: u16,
    cols: u16,
    history: std::collections::VecDeque<(Report, Instant)>,
    snapshot: BoardSnapshot,
    pending_snapshot: Option<BoardSnapshot>,
    pinned_pid: Option<u32>,
    filter: EventFilter,
    detailed: bool,
    event_scroll: usize,
    paused: bool,
    interactive: bool,
    saved_termios: Option<libc::termios>,
    phase_label: Option<String>,
    phase_detail: String,
    home: Option<String>,
    alt_screen: bool,
    stop: bool,
    stdout_is_tty: bool,
}

struct Shared {
    paint: Mutex<Paint>,
    status: Mutex<Option<Arc<Mutex<StatusOut>>>>,
    running: Mutex<Option<Arc<AtomicBool>>>,
    wake_w: AtomicI32,
    wake_r: AtomicI32,
    ui_thread: Mutex<Option<JoinHandle<()>>>,
    ui_hub: Mutex<Option<Arc<crate::ui_log::UiHub>>>,
}

/// Handle the daemon keeps so it can restore the terminal.
#[derive(Clone)]
pub struct Session {
    shared: Arc<Shared>,
}

/// Restores the primary screen on drop, including when startup fails
/// after the alternate screen was entered.
pub struct Restore(pub Session);

impl Drop for Restore {
    fn drop(&mut self) {
        self.0.restore_screen(false);
    }
}

struct Logger {
    env: env_logger::Logger,
    shared: Arc<Shared>,
}

pub fn install() -> anyhow::Result<Session> {
    let stderr = io::stderr();
    let is_tty = stderr.is_terminal();
    let (rows, cols) = window_size(stderr.as_raw_fd()).unwrap_or((0, 0));
    let surface = if !is_tty {
        Surface::Pipe
    } else if rows as usize >= FRAME_MIN_ROWS && cols as usize >= FRAME_MIN_COLS {
        Surface::Frame
    } else {
        Surface::Compact
    };
    let color = color_mode(is_tty);
    let stdout_is_tty = is_tty && same_file(stderr.as_raw_fd(), io::stdout().as_raw_fd());
    let tty = if is_tty {
        dup_file(stderr.as_raw_fd())
    } else {
        None
    };
    let (wake_r, wake_w) = if surface == Surface::Frame {
        pipe_pair()
    } else {
        (-1, -1)
    };

    let paint = Paint {
        tty,
        surface,
        color,
        rows,
        cols,
        history: std::collections::VecDeque::new(),
        snapshot: BoardSnapshot::default(),
        pending_snapshot: None,
        pinned_pid: None,
        filter: EventFilter::All,
        detailed: false,
        event_scroll: 0,
        paused: false,
        interactive: false,
        saved_termios: None,
        phase_label: None,
        phase_detail: String::new(),
        home: std::env::var("HOME").ok().filter(|home| !home.is_empty()),
        alt_screen: false,
        stop: false,
        stdout_is_tty,
    };
    let shared = Arc::new(Shared {
        paint: Mutex::new(paint),
        status: Mutex::new(None),
        running: Mutex::new(None),
        wake_w: AtomicI32::new(wake_w),
        wake_r: AtomicI32::new(wake_r),
        ui_thread: Mutex::new(None),
        ui_hub: Mutex::new(None),
    });

    let env = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .target(env_logger::Target::Stderr)
        .build();
    let max_level = env.filter();
    log::set_boxed_logger(Box::new(Logger {
        env,
        shared: Arc::clone(&shared),
    }))
    .map_err(|err| anyhow::anyhow!("logger: {err}"))?;
    log::set_max_level(max_level);

    if surface == Surface::Frame {
        enter_frame(&shared, wake_r, wake_w);
    } else if surface == Surface::Compact {
        let mut guard = lock_paint(&shared);
        let header = compact_header(guard.color);
        if let Some(tty) = guard.tty.as_mut() {
            let _ = writeln!(tty, "{header}");
            let _ = tty.flush();
        }
    }

    Ok(Session { shared })
}

impl Session {
    pub fn is_frame(&self) -> bool {
        lock_paint(&self.shared).surface == Surface::Frame
    }

    pub fn attach_running(&self, running: Arc<AtomicBool>) {
        *lock_running(&self.shared) = Some(running);
    }

    pub fn attach_status(&self, status: Arc<Mutex<StatusOut>>) {
        let frame = lock_paint(&self.shared).surface == Surface::Frame;
        {
            let mut guard = status.lock().unwrap_or_else(|err| err.into_inner());
            if frame && guard.shares_stderr() {
                guard.pin_frame();
            }
            if frame {
                let shared = Arc::clone(&self.shared);
                guard.set_on_sample(Arc::new(move |sample| note_sample(&shared, sample)));
            }
        }
        *lock_status(&self.shared) = Some(status);
        if frame {
            let mut guard = lock_paint(&self.shared);
            guard.phase_label = Some("IDLE".into());
            guard.phase_detail = "no recent activity".into();
            guard.repaint();
        }
    }

    /// JSON written to this same tty would land on the alternate screen.
    pub fn json_shares_frame(&self) -> bool {
        let guard = lock_paint(&self.shared);
        guard.alt_screen && guard.stdout_is_tty
    }

    pub fn repaint_if_frame(&self) {
        let mut guard = lock_paint(&self.shared);
        if guard.alt_screen {
            guard.repaint();
        }
    }

    pub fn attach_ui_hub(&self, hub: Arc<crate::ui_log::UiHub>) {
        *self
            .shared
            .ui_hub
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = Some(hub);
    }

    pub fn has_ui_clients(&self) -> bool {
        self.shared
            .ui_hub
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .as_ref()
            .is_some_and(|hub| hub.has_clients())
    }

    pub fn tui_pid(&self) -> Option<u32> {
        self.shared
            .ui_hub
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .as_ref()
            .and_then(|hub| hub.tui_pid())
    }

    pub fn wants_board(&self) -> bool {
        self.is_frame() || self.has_ui_clients()
    }

    pub fn take_new_ui_client(&self) -> bool {
        self.shared
            .ui_hub
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .as_ref()
            .is_some_and(|hub| hub.take_new_client())
    }

    pub fn publish_status(&self, phase: &str, detail: &str) {
        let hub = self
            .shared
            .ui_hub
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        if let Some(hub) = hub {
            hub.write_status(phase, detail);
        }
    }

    pub fn push_report(&self, report: Report) {
        if lock_paint(&self.shared).surface == Surface::Frame {
            push_frame(&self.shared, report);
        }
    }

    pub fn set_phase(&self, phase: String, detail: String) {
        let wake_fd = self.shared.wake_w.load(Ordering::Relaxed);
        {
            let mut guard = lock_paint(&self.shared);
            if guard.surface != Surface::Frame {
                return;
            }
            guard.phase_label = Some(phase);
            guard.phase_detail = detail;
            if !guard.paused {
                guard.repaint();
            }
        }
        wake(wake_fd);
    }

    /// Replace the dashboard snapshot and redraw when the wide frame is up.
    pub fn show_board(&self, snapshot: BoardSnapshot) {
        let hub = self
            .shared
            .ui_hub
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        if let Some(hub) = hub {
            hub.write_board(&snapshot);
        }
        let wake_fd = self.shared.wake_w.load(Ordering::Relaxed);
        let changed = {
            let mut guard = lock_paint(&self.shared);
            if guard.surface != Surface::Frame {
                false
            } else if guard.paused {
                guard.pending_snapshot = Some(snapshot);
                false
            } else if guard.snapshot == snapshot {
                false
            } else {
                guard.apply_snapshot(snapshot);
                guard.repaint();
                true
            }
        };
        if changed {
            wake(wake_fd);
        }
    }

    /// Leave the alternate screen. `announce` prints `finished` on the
    /// primary screen. The UI thread is joined first, and raw termios is
    /// restored unconditionally.
    pub fn restore_screen(&self, announce: bool) {
        {
            let mut guard = lock_paint(&self.shared);
            if !guard.alt_screen {
                if let Some(orig) = guard.saved_termios.take() {
                    restore_stdin_termios(&orig);
                }
                return;
            }
            guard.stop = true;
        }
        WAKE_FD.store(-1, Ordering::Relaxed);
        wake(self.shared.wake_w.load(Ordering::Relaxed));
        if let Some(handle) = lock_ui_thread(&self.shared).take() {
            let _ = handle.join();
        }
        let mut guard = lock_paint(&self.shared);
        if let Some(orig) = guard.saved_termios.take() {
            restore_stdin_termios(&orig);
        }
        if let Some(tty) = guard.tty.as_mut() {
            let _ = tty.write_all(RESTORE_TTY);
            let _ = tty.flush();
            if announce {
                let _ = writeln!(tty, "finished");
            }
        }
        guard.alt_screen = false;
        guard.interactive = false;
        // Later records, including `detaching`, are ordinary stderr text.
        guard.surface = Surface::Pipe;
        close_fd(&self.shared.wake_r);
        close_fd(&self.shared.wake_w);
    }
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.env.enabled(metadata)
    }

    fn log(&self, record: &Record<'_>) {
        if !self.env.matches(record) {
            return;
        }
        let report = classify(record);
        let surface = lock_paint(&self.shared).surface;
        match surface {
            Surface::Pipe => {
                if report.kind.shows_on_terminal()
                    && !matches!(report.kind, ReportKind::Finished | ReportKind::Detached)
                {
                    let hub = self
                        .shared
                        .ui_hub
                        .lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .clone();
                    if let Some(hub) = hub {
                        hub.write_report(&report);
                    }
                }
                self.env.log(record);
            }
            Surface::Compact => {
                self.suspend_status();
                if report.kind.shows_on_terminal() {
                    self.write_terminal(&report);
                } else {
                    self.env.log(record);
                }
                self.repaint_status();
            }
            Surface::Frame => {
                if report.kind.shows_on_terminal()
                    && !matches!(report.kind, ReportKind::Finished | ReportKind::Detached)
                {
                    push_frame(&self.shared, report);
                }
            }
        }
    }

    fn flush(&self) {
        self.env.flush();
    }
}

impl Logger {
    fn suspend_status(&self) {
        with_status(&self.shared, StatusOut::suspend);
    }

    fn repaint_status(&self) {
        with_status(&self.shared, StatusOut::repaint);
    }

    fn write_terminal(&self, report: &Report) {
        let mut guard = lock_paint(&self.shared);
        let columns = if guard.cols == 0 {
            80
        } else {
            guard.cols as usize
        };
        let color = guard.color;
        // A non-tty caller gets the plain box. Compact is a tty, so it is colored.
        let panel = terminal_panel(report, columns);
        let text = if color == ColorMode::Plain || guard.surface == Surface::Pipe {
            format!("{panel}\n")
        } else {
            colorize_panel(&panel, report.tone, color)
        };
        if let Some(tty) = guard.tty.as_mut() {
            let _ = tty.write_all(text.as_bytes());
            let _ = tty.flush();
        }
    }
}

fn enter_frame(shared: &Arc<Shared>, wake_r: i32, wake_w: i32) {
    let stdin_fd = if io::stdin().is_terminal() {
        let fd = io::stdin().as_raw_fd();
        if let Some(orig) = enable_raw_stdin(fd) {
            let mut guard = lock_paint(shared);
            guard.saved_termios = Some(orig);
            guard.interactive = true;
            fd
        } else {
            -1
        }
    } else {
        -1
    };
    {
        let mut guard = lock_paint(shared);
        if let Some(tty) = guard.tty.as_mut() {
            let _ = tty.write_all(ENTER_ALT);
            let _ = tty.flush();
        }
        guard.alt_screen = true;
        guard.repaint();
    }
    if wake_r < 0 {
        return;
    }
    install_winch(wake_w);
    let thread_shared = Arc::clone(shared);
    let handle = std::thread::Builder::new()
        .name("asprey-ui".into())
        .spawn(move || ui_loop(thread_shared, wake_r, stdin_fd))
        .ok();
    *lock_ui_thread(shared) = handle;
}

fn ui_loop(shared: Arc<Shared>, wake_r: i32, stdin_fd: i32) {
    loop {
        let timeout = {
            let guard = lock_paint(&shared);
            if guard.stop || !guard.alt_screen {
                break;
            }
            let has_live_ages = !guard.paused
                && (!guard.snapshot.events.is_empty()
                    || !guard.history.is_empty()
                    || guard
                        .snapshot
                        .cards
                        .iter()
                        .any(|card| card.age_secs.is_some()));
            if has_live_ages { 1000 } else { -1 }
        };
        let (wake_ready, stdin_ready) = poll_ui_fds(wake_r, stdin_fd, timeout);
        if wake_ready {
            drain_fd(wake_r);
        }
        if stdin_ready && stdin_fd >= 0 {
            handle_stdin(&shared, stdin_fd);
        }
        if let Some(sample) = latest_status(&shared) {
            let mut guard = lock_paint(&shared);
            let label = sample.phase.label();
            let changed =
                guard.phase_label.as_deref() != Some(label) || guard.phase_detail != sample.detail;
            if changed && guard.surface == Surface::Frame && !guard.stop {
                guard.phase_label = Some(label.to_string());
                guard.phase_detail = sample.detail.clone();
                if !guard.paused {
                    guard.repaint();
                }
            }
        }
        let mut guard = lock_paint(&shared);
        if guard.stop || !guard.alt_screen {
            break;
        }
        let fd = guard
            .tty
            .as_ref()
            .map(|file| file.as_raw_fd())
            .unwrap_or(-1);
        let resized = match window_size(fd) {
            Some((rows, cols)) if rows != guard.rows || cols != guard.cols => {
                guard.rows = rows;
                guard.cols = cols;
                true
            }
            _ => false,
        };
        if resized {
            if let Some(tty) = guard.tty.as_mut() {
                let _ = tty.write_all(b"\x1b[2J\x1b[H");
            }
            guard.repaint();
        }
    }
}

fn handle_stdin(shared: &Shared, stdin_fd: i32) {
    let mut buf = [0u8; 32];
    let n = unsafe { libc::read(stdin_fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n <= 0 {
        return;
    }
    let bytes = &buf[..n as usize];
    let mut quit = false;
    {
        let mut guard = lock_paint(shared);
        if guard.stop || !guard.alt_screen {
            return;
        }
        let mut repaint = false;
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                0x1b => {
                    if i + 2 < bytes.len() && bytes[i + 1] == b'[' {
                        match bytes[i + 2] {
                            b'A' => repaint |= guard.scroll_events(-1),
                            b'B' => repaint |= guard.scroll_events(1),
                            _ => {}
                        }
                        i += 3;
                    } else if i + 1 == bytes.len() {
                        let changed = guard.pinned_pid.take().is_some()
                            || guard.filter != EventFilter::All
                            || guard.event_scroll != 0;
                        guard.filter = EventFilter::All;
                        guard.event_scroll = 0;
                        repaint |= changed;
                        i += 1;
                    } else {
                        i += 1;
                    }
                }
                b'q' | b'Q' => {
                    quit = true;
                    break;
                }
                b'p' | b'P' => {
                    guard.paused = !guard.paused;
                    if !guard.paused
                        && let Some(pending) = guard.pending_snapshot.take()
                    {
                        guard.apply_snapshot(pending);
                    }
                    repaint = true;
                    i += 1;
                }
                b'j' => {
                    repaint |= guard.scroll_events(1);
                    i += 1;
                }
                b'k' => {
                    repaint |= guard.scroll_events(-1);
                    i += 1;
                }
                b'\t' | b']' => {
                    repaint |= guard.cycle_agent(1);
                    i += 1;
                }
                b'[' => {
                    repaint |= guard.cycle_agent(-1);
                    i += 1;
                }
                b'f' | b'F' => {
                    guard.filter = guard.filter.next();
                    guard.event_scroll = 0;
                    repaint = true;
                    i += 1;
                }
                b'd' | b'D' => {
                    guard.detailed = !guard.detailed;
                    guard.event_scroll = 0;
                    repaint = true;
                    i += 1;
                }
                _ => {
                    i += 1;
                }
            }
        }
        if repaint && !quit {
            guard.repaint();
        }
    }
    if quit && let Some(running) = lock_running(shared).as_ref() {
        running.store(false, Ordering::SeqCst);
    }
}

fn push_frame(shared: &Shared, report: Report) {
    let wake_fd = shared.wake_w.load(Ordering::Relaxed);
    {
        let mut guard = lock_paint(shared);
        while guard.history.len() >= FRAME_HISTORY {
            guard.history.pop_back();
        }
        guard.history.push_front((report, Instant::now()));
        if !guard.paused {
            guard.repaint();
        }
    }
    wake(wake_fd);
}

fn note_sample(shared: &Shared, sample: &StatusSample) {
    let hub = shared
        .ui_hub
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    if let Some(hub) = hub {
        hub.write_status(sample.phase.label(), &sample.detail);
    }
    let wake_fd = shared.wake_w.load(Ordering::Relaxed);
    {
        let mut guard = lock_paint(shared);
        if guard.surface != Surface::Frame {
            return;
        }
        guard.phase_label = Some(sample.phase.label().to_string());
        guard.phase_detail = sample.detail.clone();
        if !guard.paused {
            guard.repaint();
        }
    }
    wake(wake_fd);
}

fn latest_status(shared: &Shared) -> Option<StatusSample> {
    let slot = lock_status(shared);
    let status = slot.as_ref()?;
    status
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .latest_sample()
}

fn with_status(shared: &Shared, body: impl FnOnce(&mut StatusOut)) {
    let slot = lock_status(shared);
    let Some(status) = slot.as_ref() else {
        return;
    };
    let mut guard = status.lock().unwrap_or_else(|err| err.into_inner());
    if guard.frame_pinned() || !guard.shares_stderr() {
        return;
    }
    body(&mut guard);
}

impl Paint {
    fn apply_snapshot(&mut self, snapshot: BoardSnapshot) {
        if let Some(pid) = self.pinned_pid
            && !snapshot.cards.iter().any(|card| card.pid == pid)
        {
            self.pinned_pid = None;
        }
        self.snapshot = snapshot;
    }

    fn scroll_events(&mut self, delta: isize) -> bool {
        let max_scroll = self.build_frame().max_scroll;
        let next = if delta > 0 {
            self.event_scroll.saturating_add(1).min(max_scroll)
        } else {
            self.event_scroll.saturating_sub(1)
        };
        if next == self.event_scroll {
            return false;
        }
        self.event_scroll = next;
        true
    }

    fn cycle_agent(&mut self, delta: isize) -> bool {
        let len = self.snapshot.cards.len();
        if len == 0 {
            let cleared = self.pinned_pid.take().is_some();
            if cleared {
                self.event_scroll = 0;
            }
            return cleared;
        }
        // Positions: 0 = [all], 1..=len = cards[idx - 1].
        let slots = len + 1;
        let cur = self
            .pinned_pid
            .and_then(|pid| self.snapshot.cards.iter().position(|c| c.pid == pid))
            .map(|idx| idx + 1)
            .unwrap_or(0);
        let next = if delta > 0 {
            (cur + 1) % slots
        } else if cur == 0 {
            slots - 1
        } else {
            cur - 1
        };
        self.pinned_pid = if next == 0 {
            None
        } else {
            Some(self.snapshot.cards[next - 1].pid)
        };
        self.event_scroll = 0;
        true
    }

    fn repaint(&mut self) {
        let bytes = self.frame_bytes(true);
        self.write_tty(&bytes);
    }

    fn frame_bytes(&self, clear_below: bool) -> Vec<u8> {
        let frame = self.build_frame();
        let mut buf = String::with_capacity(frame.lines.len() * 128);
        buf.push_str(SYNC_BEGIN);
        buf.push_str("\x1b[H");
        let last = frame.lines.len().saturating_sub(1);
        for (index, line) in frame.lines.iter().enumerate() {
            buf.push_str(&self.paint_line(index, line, &frame));
            buf.push_str("\x1b[K");
            // A newline on the last row scrolls the header off the window.
            if index != last {
                buf.push_str("\r\n");
            }
        }
        if clear_below {
            buf.push_str("\x1b[J");
        }
        buf.push_str(SYNC_END);
        buf.into_bytes()
    }

    fn write_tty(&mut self, bytes: &[u8]) {
        if let Some(tty) = self.tty.as_mut() {
            let _ = tty.write_all(bytes);
            let _ = tty.flush();
        }
    }

    fn build_frame(&self) -> TerminalFrame {
        let now = Instant::now();
        let header_word = self
            .history
            .front()
            .map(|(report, _)| report.kind.word())
            .unwrap_or("WATCH");
        let system_logs: Vec<SystemLog> = self
            .history
            .iter()
            .filter(|(report, _)| {
                !matches!(
                    report.kind,
                    ReportKind::Alert | ReportKind::Blocked | ReportKind::Denied
                ) && !(report.kind == ReportKind::Enforce && report.compact == "off")
            })
            .map(|(report, at)| SystemLog {
                kind: report.kind,
                message: if report.message.is_empty() {
                    report.kind.word().to_string()
                } else {
                    report.message.clone()
                },
                age_secs: Some(now.saturating_duration_since(*at).as_secs()),
            })
            .collect();
        terminal_frame(&FrameInput {
            columns: usize::from(self.cols),
            max_lines: usize::from(self.rows),
            phase_label: self.phase_label.as_deref(),
            phase_detail: &self.phase_detail,
            header_word,
            summary: &self.snapshot.summary,
            cards: &self.snapshot.cards,
            events: &self.snapshot.events,
            system_logs: &system_logs,
            pinned_pid: self.pinned_pid,
            filter: self.filter,
            detailed: self.detailed,
            event_scroll: self.event_scroll,
            paused: self.paused,
            interactive: self.interactive,
            home: self.home.as_deref(),
        })
    }

    fn paint_line(&self, index: usize, line: &str, frame: &TerminalFrame) -> String {
        if self.color == ColorMode::Plain {
            return line.to_string();
        }
        if index == 0 {
            return paint_header(line, self.color);
        }
        if frame.summary_line == Some(index) {
            return paint_summary(line, self.color, &self.snapshot.summary);
        }
        if index == frame.footer_line {
            return paint_footer(line, self.color);
        }
        if line.chars().all(|ch| ch == '─') {
            return paint_border(line, self.color);
        }
        if index >= frame.panel_top && index <= frame.panel_bottom {
            let rel = index - frame.panel_top;
            if let Some(split_col) = frame.split_col {
                let (left_seg, right_seg) = split_at_col(line, split_col);
                let left_kind = frame
                    .left_rows
                    .get(rel)
                    .copied()
                    .unwrap_or(LeftRowKind::Blank);
                let right_kind = frame
                    .right_rows
                    .get(rel)
                    .copied()
                    .unwrap_or(RightRowKind::Blank);
                let mut out = paint_left_segment(left_seg, left_kind, self.color);
                out.push_str(&paint_right_segment(right_seg, right_kind, self.color));
                return out;
            }
            if let Some((_, right_kind)) = frame
                .narrow_agent_rows
                .iter()
                .find(|(row_idx, _)| *row_idx == index)
            {
                return paint_right_segment(line, *right_kind, self.color);
            }
            let left_kind = frame
                .left_rows
                .get(rel)
                .copied()
                .unwrap_or(LeftRowKind::Blank);
            return paint_left_segment(line, left_kind, self.color);
        }
        paint_muted_row(line, self.color)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Style {
    rgb: Rgb,
    ansi: u8,
    bold: bool,
    dim: bool,
}

struct StyleWriter {
    mode: ColorMode,
    current: Option<Style>,
    out: String,
}

impl StyleWriter {
    fn new(mode: ColorMode, cap: usize) -> Self {
        Self {
            mode,
            current: None,
            out: String::with_capacity(cap),
        }
    }

    fn set(&mut self, rgb: Rgb, ansi: u8, bold: bool, dim: bool) {
        if self.mode == ColorMode::Plain {
            return;
        }
        let next = Style {
            rgb,
            ansi,
            bold,
            dim,
        };
        if self.current == Some(next) {
            return;
        }
        let need_reset = self
            .current
            .is_some_and(|prev| (prev.bold && !bold) || (prev.dim && !dim));
        if need_reset {
            self.out.push_str(RESET);
            if bold {
                self.out.push_str("\x1b[1m");
            }
            if dim {
                self.out.push_str("\x1b[2m");
            }
            write_fg(&mut self.out, self.mode, rgb, ansi);
        } else {
            let prev = self.current;
            if bold && !prev.is_some_and(|p| p.bold) {
                self.out.push_str("\x1b[1m");
            }
            if dim && !prev.is_some_and(|p| p.dim) {
                self.out.push_str("\x1b[2m");
            }
            if !prev.is_some_and(|p| p.rgb == rgb && p.ansi == ansi) {
                write_fg(&mut self.out, self.mode, rgb, ansi);
            }
        }
        self.current = Some(next);
    }

    fn push(&mut self, ch: char) {
        self.out.push(ch);
    }

    fn push_str(&mut self, s: &str) {
        self.out.push_str(s);
    }

    fn finish(mut self) -> String {
        if self.current.is_some() {
            self.out.push_str(RESET);
        }
        self.out
    }
}

fn write_fg(out: &mut String, mode: ColorMode, rgb: Rgb, ansi: u8) {
    match mode {
        ColorMode::Plain => {}
        ColorMode::Ansi16 => {
            let _ = write!(out, "\x1b[{ansi}m");
        }
        ColorMode::True => {
            let _ = write!(out, "\x1b[38;2;{};{};{}m", rgb.0, rgb.1, rgb.2);
        }
    }
}

fn paint_header(line: &str, mode: ColorMode) -> String {
    let Some(at) = line.find("asprey") else {
        return line.to_string();
    };
    let mut out = String::with_capacity(line.len() + 64);
    out.push_str(&line[..at]);
    out.push_str(&wordmark(mode));
    out.push_str(&paint_chip(&line[at + "asprey".len()..], mode));
    out.push_str(RESET);
    out
}

fn wordmark(mode: ColorMode) -> String {
    let letters = ['a', 's', 'p', 'r', 'e', 'y'];
    let last = letters.len() - 1;
    let mut out = String::from("\x1b[1m");
    for (index, ch) in letters.iter().enumerate() {
        let t = index as f32 / last as f32;
        let rgb = if t < 0.5 {
            lerp(DEEP, ACCENT, t * 2.0)
        } else {
            lerp(ACCENT, BRIGHT, (t - 0.5) * 2.0)
        };
        write_fg(&mut out, mode, rgb, 35);
        out.push(*ch);
    }
    out.push_str(RESET);
    out
}

fn paint_chip(rest: &str, mode: ColorMode) -> String {
    let mut w = StyleWriter::new(mode, rest.len() + 48);
    let rest = if let Some(pos) = rest.find("[PAUSED]") {
        w.set(TEXT, 37, false, false);
        w.push_str(&rest[..pos]);
        w.set(WARN, 33, true, false);
        w.push_str("[PAUSED]");
        &rest[pos + "[PAUSED]".len()..]
    } else {
        rest
    };
    let Some(at) = rest.find('▌') else {
        let word = rest.trim_end();
        let spaces = rest.len() - word.len();
        w.set(ACCENT, 35, false, false);
        w.push_str(word);
        w.set(TEXT, 37, false, false);
        for _ in 0..spaces {
            w.push(' ');
        }
        return w.finish();
    };
    w.set(TEXT, 37, false, false);
    w.push_str(&rest[..at]);
    w.set(BRIGHT, 95, false, false);
    w.push('▌');
    let after = &rest[at + '▌'.len_utf8()..];
    let (tone, ansi) = if after.contains("ALERT") || after.contains("BLOCKED") {
        (BAD, 31)
    } else if after.contains("WATCHING") {
        (GOOD, 32)
    } else {
        (ALT, 37)
    };
    w.set(tone, ansi, false, false);
    w.push_str(after);
    w.finish()
}

fn paint_summary(line: &str, mode: ColorMode, summary: &DashboardSummary) -> String {
    let mut w = StyleWriter::new(mode, line.len() + 64);
    for (idx, part) in line.split(" · ").enumerate() {
        if idx > 0 {
            w.set(RULE, 90, false, false);
            w.push_str(" · ");
        }
        match idx {
            0 => {
                let trimmed = part.trim();
                let (rgb, ansi, bold) = match trimmed {
                    "ENFORCE" | "KILL" => (ACCENT, 35, true),
                    "DENY" => (GOOD, 32, true),
                    _ => (ALT, 37, false),
                };
                w.set(rgb, ansi, bold, false);
                w.push_str(part);
            }
            1 => {
                if summary.agents > 0 {
                    w.set(TEXT, 37, false, false);
                } else {
                    w.set(ALT, 37, false, true);
                }
                w.push_str(part);
            }
            2 => {
                if summary.denies > 0 {
                    w.set(BAD, 31, true, false);
                } else {
                    w.set(ALT, 37, false, true);
                }
                w.push_str(part);
            }
            3 => {
                if summary.kills > 0 {
                    w.set(BAD, 31, true, false);
                } else {
                    w.set(ALT, 37, false, true);
                }
                w.push_str(part);
            }
            4 => {
                if summary.alerts > 0 {
                    w.set(WARN, 33, true, false);
                } else {
                    w.set(ALT, 37, false, true);
                }
                w.push_str(part);
            }
            _ => {
                w.set(ALT, 37, false, true);
                w.push_str(part);
            }
        }
    }
    w.finish()
}

fn paint_border(line: &str, mode: ColorMode) -> String {
    let mut w = StyleWriter::new(mode, line.len() + 48);
    if let Some(start) = line.find("─ ")
        && let Some(end_rel) = line[start + "─ ".len()..].find(" ─")
    {
        let title_start = start + "─ ".len();
        let title_end = title_start + end_rel;
        w.set(RULE, 90, false, false);
        w.push_str(&line[..title_start]);
        w.set(ACCENT, 35, false, false);
        w.push_str(&line[title_start..title_end]);
        w.set(RULE, 90, false, false);
        w.push_str(&line[title_end..]);
        return w.finish();
    }
    w.set(RULE, 90, false, false);
    w.push_str(line);
    w.finish()
}

fn split_at_col(line: &str, col: usize) -> (&str, &str) {
    let mut used = 0usize;
    for (idx, ch) in line.char_indices() {
        if used >= col {
            return (&line[..idx], &line[idx..]);
        }
        let mut buf = [0u8; 4];
        used += columns(ch.encode_utf8(&mut buf));
    }
    (line, "")
}

fn brand_style(brand: AgentBrand) -> (Rgb, u8) {
    match brand {
        AgentBrand::Claude => (BRAND_CLAUDE, 33),
        AgentBrand::Codex => (BRAND_CODEX, 32),
        AgentBrand::Agy => (ACCENT, 35),
        AgentBrand::Grok => (TEXT, 97),
        AgentBrand::Other => (ALT, 37),
    }
}

fn hint_style(hint: Hint) -> (Rgb, u8, bool, bool) {
    match hint {
        Hint::Stopped => (BAD, 31, true, false),
        Hint::Chain => (ACCENT, 35, true, false),
        Hint::Sensitive => (WARN, 33, true, false),
        Hint::Unusual => (WARN, 33, false, false),
        Hint::Ordinary => (ALT, 37, false, true),
    }
}

fn write_bg(out: &mut String, mode: ColorMode, rgb: Rgb, ansi_bg: u8) {
    match mode {
        ColorMode::Plain => {}
        ColorMode::Ansi16 => {
            let _ = write!(out, "\x1b[{ansi_bg}m");
        }
        ColorMode::True => {
            let _ = write!(out, "\x1b[48;2;{};{};{}m", rgb.0, rgb.1, rgb.2);
        }
    }
}

fn paint_left_segment(seg: &str, kind: LeftRowKind, mode: ColorMode) -> String {
    match kind {
        LeftRowKind::Border => paint_border(seg, mode),
        LeftRowKind::Blank => paint_border(seg, mode),
        LeftRowKind::Muted | LeftRowKind::System => paint_muted_row(seg, mode),
        LeftRowKind::BlockHeader { brand, is_kill } => {
            paint_block_header(seg, brand, is_kill, mode)
        }
        LeftRowKind::BlockDetail => paint_block_detail(seg, mode),
        LeftRowKind::AlertHeader { brand } => paint_alert_header(seg, brand, mode),
        LeftRowKind::AlertDetail => paint_alert_detail(seg, mode),
        LeftRowKind::AgentOpen { brand } => paint_lifecycle_row(seg, brand, true, mode),
        LeftRowKind::AgentClose { brand } => paint_lifecycle_row(seg, brand, false, mode),
        LeftRowKind::Exec { brand } => paint_exec_row(seg, brand, mode),
        LeftRowKind::Verbose { brand } => paint_verbose_row(seg, brand, mode),
    }
}

fn paint_lifecycle_row(seg: &str, brand: AgentBrand, opened: bool, mode: ColorMode) -> String {
    let mut w = StyleWriter::new(mode, seg.len() + 64);
    let Some(inner) = seg.strip_prefix('│').and_then(|s| s.strip_suffix('│')) else {
        w.set(TEXT, 37, false, false);
        w.push_str(seg);
        return w.finish();
    };
    w.set(RULE, 90, false, false);
    w.push('│');
    let tag = if opened { "+ start" } else { "- exit " };
    let glyph = brand.glyph();
    if let Some(gpos) = inner.find(glyph) {
        if let Some(tpos) = inner[..gpos].find(tag) {
            let after_tag = tpos + tag.len();
            w.set(TEXT, 37, false, false);
            w.push_str(&inner[..tpos]);
            if opened {
                w.set(GOOD, 32, true, false);
            } else {
                w.set(ALT, 37, false, true);
            }
            w.push_str(&inner[tpos..after_tag]);
            w.set(ALT, 37, false, true);
            w.push_str(&inner[after_tag..gpos]);
        } else {
            w.set(ALT, 37, false, true);
            w.push_str(&inner[..gpos]);
        }
        let (brgb, bansi) = brand_style(brand);
        w.set(brgb, bansi, opened, !opened);
        w.push_str(glyph);
        if opened {
            w.set(TEXT, 37, false, false);
        } else {
            w.set(ALT, 37, false, true);
        }
        w.push_str(&inner[gpos + glyph.len()..]);
    } else {
        w.set(ALT, 37, false, true);
        w.push_str(inner);
    }
    w.set(RULE, 90, false, false);
    w.push('│');
    w.finish()
}

fn paint_verbose_row(seg: &str, brand: AgentBrand, mode: ColorMode) -> String {
    let mut w = StyleWriter::new(mode, seg.len() + 64);
    let Some(inner) = seg.strip_prefix('│').and_then(|s| s.strip_suffix('│')) else {
        w.set(ALT, 37, false, true);
        w.push_str(seg);
        return w.finish();
    };
    w.set(RULE, 90, false, false);
    w.push('│');
    let glyph = brand.glyph();
    if let Some(gpos) = inner.find(glyph) {
        w.set(ALT, 37, false, true);
        w.push_str(&inner[..gpos]);
        let (brgb, bansi) = brand_style(brand);
        w.set(brgb, bansi, false, true);
        w.push_str(glyph);
        w.set(ALT, 37, false, true);
        w.push_str(&inner[gpos + glyph.len()..]);
    } else {
        w.set(ALT, 37, false, true);
        w.push_str(inner);
    }
    w.set(RULE, 90, false, false);
    w.push('│');
    w.finish()
}

fn paint_block_header(seg: &str, brand: AgentBrand, is_kill: bool, mode: ColorMode) -> String {
    let Some(inner) = seg.strip_prefix('│').and_then(|s| s.strip_suffix('│')) else {
        return seg.to_string();
    };
    let badge = if is_kill { "[ KILL ]" } else { "[ DENY ]" };
    let mut out = String::with_capacity(seg.len() + 96);
    write_fg(&mut out, mode, RULE, 90);
    out.push('│');
    if let Some(pos) = inner.find(badge) {
        // Subtle dark-red tint across the inner row.
        write_bg(&mut out, mode, BAD_BG, 41);
        write_fg(&mut out, mode, BAD, 31);
        out.push_str("\x1b[1m");
        out.push_str(&inner[..pos]);
        // Solid inverted red pill for [ DENY ] / [ KILL ].
        write_bg(&mut out, mode, BAD, 41);
        write_fg(&mut out, mode, DARK_INK, 30);
        out.push_str("\x1b[1m");
        out.push_str(badge);
        out.push_str(RESET);
        // Rest of line on subtle dark-red tint, with brand logo highlighted.
        let rest = &inner[pos + badge.len()..];
        write_bg(&mut out, mode, BAD_BG, 41);
        let glyph = brand.glyph();
        if let Some(gpos) = rest.find(glyph) {
            write_fg(&mut out, mode, ALT, 37);
            out.push_str(&rest[..gpos]);
            let (brgb, bansi) = brand_style(brand);
            write_fg(&mut out, mode, brgb, bansi);
            out.push_str("\x1b[1m");
            out.push_str(glyph);
            out.push_str(RESET);
            write_bg(&mut out, mode, BAD_BG, 41);
            write_fg(&mut out, mode, TEXT, 37);
            out.push_str("\x1b[1m");
            out.push_str(&rest[gpos + glyph.len()..]);
        } else {
            write_fg(&mut out, mode, TEXT, 37);
            out.push_str("\x1b[1m");
            out.push_str(rest);
        }
        out.push_str(RESET);
    } else {
        write_fg(&mut out, mode, BAD, 31);
        out.push_str(inner);
        out.push_str(RESET);
    }
    write_fg(&mut out, mode, RULE, 90);
    out.push('│');
    out.push_str(RESET);
    out
}

fn paint_block_detail(seg: &str, mode: ColorMode) -> String {
    let Some(inner) = seg.strip_prefix('│').and_then(|s| s.strip_suffix('│')) else {
        return seg.to_string();
    };
    let mut out = String::with_capacity(seg.len() + 96);
    write_fg(&mut out, mode, RULE, 90);
    out.push('│');
    write_bg(&mut out, mode, BAD_BG, 41);
    if let Some(bar_pos) = inner.find('┃') {
        let after_bar = bar_pos + '┃'.len_utf8();
        write_fg(&mut out, mode, BAD, 31);
        out.push_str("\x1b[1m");
        out.push_str(&inner[..after_bar]);
        out.push_str(RESET);
        write_bg(&mut out, mode, BAD_BG, 41);
        let rest = &inner[after_bar..];
        if let Some(arrow) = rest.rfind('→') {
            // Highlight rule + → EPERM/SIGKILL on the right.
            let rule_start = rest[..arrow].rfind("  ").map(|p| p + 2).unwrap_or(arrow);
            write_fg(&mut out, mode, TEXT, 37);
            out.push_str(&rest[..rule_start]);
            write_fg(&mut out, mode, WARN, 33);
            out.push_str(&rest[rule_start..arrow]);
            write_fg(&mut out, mode, BAD, 31);
            out.push_str("\x1b[1m");
            out.push_str(&rest[arrow..]);
        } else {
            write_fg(&mut out, mode, TEXT, 37);
            out.push_str(rest);
        }
    } else {
        write_fg(&mut out, mode, TEXT, 37);
        out.push_str(inner);
    }
    out.push_str(RESET);
    write_fg(&mut out, mode, RULE, 90);
    out.push('│');
    out.push_str(RESET);
    out
}

fn paint_alert_header(seg: &str, brand: AgentBrand, mode: ColorMode) -> String {
    let mut w = StyleWriter::new(mode, seg.len() + 64);
    let Some(inner) = seg.strip_prefix('│').and_then(|s| s.strip_suffix('│')) else {
        w.set(WARN, 33, false, false);
        w.push_str(seg);
        return w.finish();
    };
    w.set(RULE, 90, false, false);
    w.push('│');
    if let Some(alert_pos) = inner.find("⚠ ALERT") {
        let after_alert = alert_pos + "⚠ ALERT".len();
        w.set(WARN, 33, true, false);
        w.push_str(&inner[..after_alert]);
        let rest = &inner[after_alert..];
        let glyph = brand.glyph();
        if let Some(gpos) = rest.find(glyph) {
            w.set(ALT, 37, false, true);
            w.push_str(&rest[..gpos]);
            let (brgb, bansi) = brand_style(brand);
            w.set(brgb, bansi, true, false);
            w.push_str(glyph);
            let after_glyph = &rest[gpos + glyph.len()..];
            if let Some(meta_pos) = after_glyph.rfind("  ") {
                w.set(TEXT, 37, false, false);
                w.push_str(&after_glyph[..meta_pos]);
                w.set(WARN, 33, false, false);
                w.push_str(&after_glyph[meta_pos..]);
            } else {
                w.set(TEXT, 37, false, false);
                w.push_str(after_glyph);
            }
        } else {
            w.set(TEXT, 37, false, false);
            w.push_str(rest);
        }
    } else {
        w.set(WARN, 33, false, false);
        w.push_str(inner);
    }
    w.set(RULE, 90, false, false);
    w.push('│');
    w.finish()
}

fn paint_alert_detail(seg: &str, mode: ColorMode) -> String {
    let mut w = StyleWriter::new(mode, seg.len() + 48);
    let Some(inner) = seg.strip_prefix('│').and_then(|s| s.strip_suffix('│')) else {
        w.set(TEXT, 37, false, false);
        w.push_str(seg);
        return w.finish();
    };
    w.set(RULE, 90, false, false);
    w.push('│');
    if let Some(bar_pos) = inner.find('│') {
        let after = bar_pos + '│'.len_utf8();
        w.set(WARN, 33, false, false);
        w.push_str(&inner[..after]);
        w.set(TEXT, 37, false, false);
        w.push_str(&inner[after..]);
    } else {
        w.set(TEXT, 37, false, false);
        w.push_str(inner);
    }
    w.set(RULE, 90, false, false);
    w.push('│');
    w.finish()
}

fn paint_exec_row(seg: &str, brand: AgentBrand, mode: ColorMode) -> String {
    let mut w = StyleWriter::new(mode, seg.len() + 64);
    let Some(inner) = seg.strip_prefix('│').and_then(|s| s.strip_suffix('│')) else {
        w.set(TEXT, 37, false, false);
        w.push_str(seg);
        return w.finish();
    };
    w.set(RULE, 90, false, false);
    w.push('│');
    let glyph = brand.glyph();
    if let Some(gpos) = inner.find(glyph) {
        if let Some(exec_pos) = inner[..gpos].find("· exec") {
            let after_exec = exec_pos + "· exec".len();
            w.set(TEXT, 37, false, false);
            w.push_str(&inner[..exec_pos]);
            w.set(GOOD, 32, false, false);
            w.push_str(&inner[exec_pos..after_exec]);
            w.set(ALT, 37, false, true);
            w.push_str(&inner[after_exec..gpos]);
        } else {
            w.set(ALT, 37, false, true);
            w.push_str(&inner[..gpos]);
        }
        let (brgb, bansi) = brand_style(brand);
        w.set(brgb, bansi, false, false);
        w.push_str(glyph);
        w.set(TEXT, 37, false, false);
        w.push_str(&inner[gpos + glyph.len()..]);
    } else {
        w.set(TEXT, 37, false, false);
        w.push_str(inner);
    }
    w.set(RULE, 90, false, false);
    w.push('│');
    w.finish()
}

fn paint_right_segment(seg: &str, kind: RightRowKind, mode: ColorMode) -> String {
    match kind {
        RightRowKind::Border | RightRowKind::Blank => paint_border(seg, mode),
        RightRowKind::Muted => paint_muted_row(seg, mode),
        RightRowKind::AgentHeader { brand, hint } => paint_agent_header(seg, brand, hint, mode),
        RightRowKind::AgentSub => paint_agent_sub(seg, mode),
        RightRowKind::PostureMode => paint_posture_mode(seg, mode),
        RightRowKind::PostureHints => paint_posture_hints(seg, mode),
        RightRowKind::PostureTotals => paint_posture_totals(seg, mode),
    }
}

fn paint_agent_header(seg: &str, brand: AgentBrand, hint: Hint, mode: ColorMode) -> String {
    let mut w = StyleWriter::new(mode, seg.len() + 64);
    let Some(inner) = seg.strip_prefix('│').and_then(|s| s.strip_suffix('│')) else {
        w.set(TEXT, 37, false, false);
        w.push_str(seg);
        return w.finish();
    };
    w.set(RULE, 90, false, false);
    w.push('│');

    let hint_label = hint.display_label();
    let (left_part, right_part) = if let Some(hpos) = inner.rfind(hint_label) {
        (&inner[..hpos], &inner[hpos..])
    } else {
        (inner, "")
    };

    let glyph = brand.glyph();
    let (brgb, bansi) = brand_style(brand);
    if let Some(gpos) = left_part.find(glyph) {
        let before = &left_part[..gpos];
        for ch in before.chars() {
            if matches!(ch, '▸' | '❯') {
                w.set(ACCENT, 35, true, false);
            } else {
                w.set(TEXT, 37, false, false);
            }
            w.push(ch);
        }
        w.set(brgb, bansi, true, false);
        w.push_str(glyph);
        w.set(TEXT, 37, hint.is_elevated(), false);
        w.push_str(&left_part[gpos + glyph.len()..]);
    } else {
        w.set(TEXT, 37, false, false);
        w.push_str(left_part);
    }

    if !right_part.is_empty() {
        let (hrgb, hansi, hbold, hdim) = hint_style(hint);
        w.set(hrgb, hansi, hbold, hdim);
        w.push_str(right_part);
    }

    w.set(RULE, 90, false, false);
    w.push('│');
    w.finish()
}

fn paint_agent_sub(seg: &str, mode: ColorMode) -> String {
    let mut w = StyleWriter::new(mode, seg.len() + 48);
    let Some(inner) = seg.strip_prefix('│').and_then(|s| s.strip_suffix('│')) else {
        w.set(ALT, 37, false, true);
        w.push_str(seg);
        return w.finish();
    };
    w.set(RULE, 90, false, false);
    w.push('│');
    for token in inner.split_inclusive(' ') {
        if token.contains('✘') {
            w.set(BAD, 31, true, false);
        } else if token.contains('⚠') {
            w.set(WARN, 33, true, false);
        } else if token.trim() == "·" {
            w.set(RULE, 90, false, false);
        } else {
            w.set(ALT, 37, false, true);
        }
        w.push_str(token);
    }
    w.set(RULE, 90, false, false);
    w.push('│');
    w.finish()
}

fn paint_posture_mode(seg: &str, mode: ColorMode) -> String {
    let mut w = StyleWriter::new(mode, seg.len() + 48);
    let Some(inner) = seg.strip_prefix('│').and_then(|s| s.strip_suffix('│')) else {
        w.set(TEXT, 37, false, false);
        w.push_str(seg);
        return w.finish();
    };
    w.set(RULE, 90, false, false);
    w.push('│');
    if let Some(pos) = inner.find("mode") {
        let val_start = pos + "mode".len();
        w.set(ALT, 37, false, true);
        w.push_str(&inner[..val_start]);
        let val = &inner[val_start..];
        let trimmed = val.trim();
        let (rgb, ansi, bold) = match trimmed {
            "ENFORCE" | "KILL" => (ACCENT, 35, true),
            "DENY" => (GOOD, 32, true),
            _ => (TEXT, 37, false),
        };
        w.set(rgb, ansi, bold, false);
        w.push_str(val);
    } else {
        w.set(TEXT, 37, false, false);
        w.push_str(inner);
    }
    w.set(RULE, 90, false, false);
    w.push('│');
    w.finish()
}

fn paint_posture_hints(seg: &str, mode: ColorMode) -> String {
    let mut w = StyleWriter::new(mode, seg.len() + 48);
    let Some(inner) = seg.strip_prefix('│').and_then(|s| s.strip_suffix('│')) else {
        w.set(ALT, 37, false, true);
        w.push_str(seg);
        return w.finish();
    };
    w.set(RULE, 90, false, false);
    w.push('│');
    if let Some(pos) = inner.find("hints") {
        let val_start = pos + "hints".len();
        w.set(ALT, 37, false, true);
        w.push_str(&inner[..val_start]);
        for part in inner[val_start..].split_inclusive(" · ") {
            if part.contains("stop") {
                w.set(BAD, 31, true, false);
            } else if part.contains("chain") {
                w.set(ACCENT, 35, true, false);
            } else if part.contains("sens") || part.contains("unus") {
                w.set(WARN, 33, false, false);
            } else {
                w.set(ALT, 37, false, true);
            }
            w.push_str(part);
        }
    } else {
        w.set(ALT, 37, false, true);
        w.push_str(inner);
    }
    w.set(RULE, 90, false, false);
    w.push('│');
    w.finish()
}

fn paint_posture_totals(seg: &str, mode: ColorMode) -> String {
    let mut w = StyleWriter::new(mode, seg.len() + 48);
    let Some(inner) = seg.strip_prefix('│').and_then(|s| s.strip_suffix('│')) else {
        w.set(ALT, 37, false, true);
        w.push_str(seg);
        return w.finish();
    };
    w.set(RULE, 90, false, false);
    w.push('│');
    if let Some(pos) = inner.find("totals") {
        let val_start = pos + "totals".len();
        w.set(ALT, 37, false, true);
        w.push_str(&inner[..val_start]);
        for token in inner[val_start..].split_inclusive(' ') {
            if (token.contains('✘') || token.contains('☠')) && !token.trim_start().starts_with('0')
            {
                w.set(BAD, 31, true, false);
            } else if token.contains('⚠') && !token.trim_start().starts_with('0') {
                w.set(WARN, 33, true, false);
            } else if token.trim() == "·" {
                w.set(RULE, 90, false, false);
            } else {
                w.set(ALT, 37, false, true);
            }
            w.push_str(token);
        }
    } else {
        w.set(ALT, 37, false, true);
        w.push_str(inner);
    }
    w.set(RULE, 90, false, false);
    w.push('│');
    w.finish()
}

fn paint_muted_row(line: &str, mode: ColorMode) -> String {
    let mut w = StyleWriter::new(mode, line.len() + 32);
    if let Some(inner) = line.strip_prefix('│').and_then(|s| s.strip_suffix('│')) {
        w.set(RULE, 90, false, false);
        w.push('│');
        w.set(ALT, 37, false, true);
        w.push_str(inner);
        w.set(RULE, 90, false, false);
        w.push('│');
    } else {
        w.set(ALT, 37, false, true);
        w.push_str(line);
    }
    w.finish()
}

fn paint_footer(line: &str, mode: ColorMode) -> String {
    let mut w = StyleWriter::new(mode, line.len() + 48);
    for ch in line.chars() {
        match ch {
            '┃' | '✘' => w.set(BAD, 31, true, false),
            '⚠' | '│' => w.set(WARN, 33, false, false),
            '❯' | '✔' => w.set(GOOD, 32, false, false),
            _ => w.set(ALT, 37, false, true),
        }
        w.push(ch);
    }
    w.finish()
}

fn colorize_panel(panel: &str, tone: ReportTone, mode: ColorMode) -> String {
    let mut out = String::new();
    let lines: Vec<&str> = panel.split('\n').collect();
    for (index, line) in lines.iter().enumerate() {
        if index == 0 || index + 1 == lines.len() {
            out.push_str(&fg(mode, RULE, 90));
        } else {
            out.push_str(&fg(mode, tone_rgb(tone), tone_ansi(tone)));
        }
        out.push_str(line);
        out.push_str(RESET);
        out.push('\n');
    }
    out
}

fn compact_header(mode: ColorMode) -> String {
    if mode == ColorMode::Plain {
        return "❯ asprey  ·  agent watch".to_string();
    }
    let mut out = fg(mode, ACCENT, 35);
    out.push_str("\x1b[1m❯ ");
    out.push_str(&wordmark(mode));
    out.push_str("\x1b[2m");
    out.push_str(&fg(mode, ALT, 37));
    out.push_str("  ·  agent watch");
    out.push_str(RESET);
    out
}

fn tone_rgb(tone: ReportTone) -> Rgb {
    match tone {
        ReportTone::Green => GOOD,
        ReportTone::Yellow => WARN,
        ReportTone::Red => BAD,
    }
}

fn tone_ansi(tone: ReportTone) -> u8 {
    match tone {
        ReportTone::Green => 32,
        ReportTone::Yellow => 33,
        ReportTone::Red => 31,
    }
}

fn fg(mode: ColorMode, rgb: Rgb, ansi: u8) -> String {
    match mode {
        ColorMode::Plain => String::new(),
        ColorMode::Ansi16 => format!("\x1b[{ansi}m"),
        ColorMode::True => format!("\x1b[38;2;{};{};{}m", rgb.0, rgb.1, rgb.2),
    }
}

fn lerp(from: Rgb, to: Rgb, t: f32) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    let mix = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t).round() as u8;
    Rgb(mix(from.0, to.0), mix(from.1, to.1), mix(from.2, to.2))
}

fn color_mode(is_tty: bool) -> ColorMode {
    if !is_tty || no_color() || style_never() || term_dumb() {
        return ColorMode::Plain;
    }
    if truecolor() {
        ColorMode::True
    } else {
        ColorMode::Ansi16
    }
}

fn no_color() -> bool {
    std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty())
}

fn style_never() -> bool {
    std::env::var("RUST_LOG_STYLE")
        .ok()
        .is_some_and(|value| value.eq_ignore_ascii_case("never"))
}

fn term_dumb() -> bool {
    std::env::var("TERM")
        .ok()
        .is_some_and(|value| value.eq_ignore_ascii_case("dumb"))
}

fn truecolor() -> bool {
    std::env::var("COLORTERM").ok().is_some_and(|value| {
        let value = value.to_ascii_lowercase();
        value == "truecolor" || value == "24bit"
    })
}

fn classify(record: &Record<'_>) -> Report {
    let message = record.args().to_string();
    let kind = kind_of(record.level(), &message);
    let mut tone = kind.default_tone();
    if kind == ReportKind::Alert && message.contains("severity=high") {
        tone = ReportTone::Red;
    }
    let comm = field(&message, "comm").to_string();
    let target = field(&message, "target").to_string();
    let mut report = Report {
        kind,
        tone,
        message: message.clone(),
        comm: comm.clone(),
        target: target.clone(),
        fields: ReportFields::default(),
        compact: String::new(),
    };
    if kind == ReportKind::Enforce {
        report.compact = if message.contains("=off") {
            "off".into()
        } else {
            message
                .strip_prefix("enforce=")
                .unwrap_or(&message)
                .to_string()
        };
    } else if !comm.is_empty() || !target.is_empty() {
        report.fields.process = comm;
        report.fields.path = target;
        report.fields.level = field(&message, "severity").into();
        report.fields.access = field(&message, "access").into();
        report.fields.result = field(&message, "alerts").into();
        report.fields.signal = field(&message, "signal").into();
        report.fields.ids = ids_of(&message);
        report.fields.lineage = field(&message, "ancestors").into();
        report.fields.cwd = field(&message, "cwd").into();
        if kind == ReportKind::Denied {
            let rule = field(&message, "rule");
            report.fields.result = if rule.is_empty() {
                "ENOENT".to_string()
            } else {
                format!("ENOENT {rule}")
            };
        }
    }
    report
}

fn kind_of(level: Level, message: &str) -> ReportKind {
    if message.starts_with("detaching") {
        ReportKind::Detached
    } else if message.starts_with("finished") {
        ReportKind::Finished
    } else if message.starts_with("attached;") {
        ReportKind::Watching
    } else if message.starts_with("no process matched")
        || message.starts_with("dropped a short")
        || message.starts_with("event log closed")
        || message.starts_with("stats read failed")
        || message.starts_with("enforced fallback")
    {
        ReportKind::Warning
    } else if message.starts_with("enforced action=kill") {
        ReportKind::Blocked
    } else if message.starts_with("denied ") {
        ReportKind::Denied
    } else if message.starts_with("detection ") {
        ReportKind::Alert
    } else if message.starts_with("enforce=") {
        ReportKind::Enforce
    } else if message.starts_with("policy ") {
        ReportKind::Policy
    } else if message.starts_with("status tty")
        || message.starts_with("auto agents")
        || message.starts_with("agent installed")
    {
        ReportKind::Rules
    } else if message.starts_with("tree ") {
        ReportKind::Tracking
    } else if message.starts_with("events_received=") {
        ReportKind::Counters
    } else {
        match level {
            Level::Error | Level::Warn => ReportKind::Warning,
            _ => ReportKind::Logging,
        }
    }
}

fn field<'a>(message: &'a str, key: &str) -> &'a str {
    let prefix = format!("{key}=");
    let mut search = message;
    while let Some(at) = search.find(&prefix) {
        let abs = message.len() - search.len() + at;
        let boundary = abs == 0 || message.as_bytes().get(abs.wrapping_sub(1)) == Some(&b' ');
        if boundary {
            let value = &search[at + prefix.len()..];
            let end = value.find(' ').unwrap_or(value.len());
            return &value[..end];
        }
        let next = at + prefix.len();
        if next >= search.len() {
            break;
        }
        search = &search[next..];
    }
    ""
}

fn ids_of(message: &str) -> String {
    let pid = field(message, "pid");
    let tid = field(message, "tid");
    let ppid = field(message, "ppid");
    if pid.is_empty() && tid.is_empty() && ppid.is_empty() {
        return String::new();
    }
    let mut parts = Vec::new();
    if !pid.is_empty() {
        parts.push(format!("pid {pid}"));
    }
    if !tid.is_empty() {
        parts.push(format!("tid {tid}"));
    }
    if !ppid.is_empty() {
        parts.push(format!("ppid {ppid}"));
    }
    parts.join("   ")
}

fn lock_paint(shared: &Shared) -> std::sync::MutexGuard<'_, Paint> {
    shared.paint.lock().unwrap_or_else(|err| err.into_inner())
}

fn lock_status(shared: &Shared) -> std::sync::MutexGuard<'_, Option<Arc<Mutex<StatusOut>>>> {
    shared.status.lock().unwrap_or_else(|err| err.into_inner())
}

fn lock_running(shared: &Shared) -> std::sync::MutexGuard<'_, Option<Arc<AtomicBool>>> {
    shared.running.lock().unwrap_or_else(|err| err.into_inner())
}

fn lock_ui_thread(shared: &Shared) -> std::sync::MutexGuard<'_, Option<JoinHandle<()>>> {
    shared
        .ui_thread
        .lock()
        .unwrap_or_else(|err| err.into_inner())
}

fn window_size(fd: i32) -> Option<(u16, u16)> {
    if fd < 0 {
        return None;
    }
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut size) } == -1 {
        return None;
    }
    if size.ws_row == 0 || size.ws_col == 0 {
        None
    } else {
        Some((size.ws_row, size.ws_col))
    }
}

fn dup_file(fd: i32) -> Option<File> {
    let duped = unsafe { libc::dup(fd) };
    if duped < 0 {
        None
    } else {
        Some(unsafe { File::from_raw_fd(duped) })
    }
}

fn pipe_pair() -> (i32, i32) {
    let mut fds = [0; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return (-1, -1);
    }
    for fd in fds {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags >= 0 {
            unsafe {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
    }
    (fds[0], fds[1])
}

fn install_winch(wake_w: i32) {
    WAKE_FD.store(wake_w, Ordering::Relaxed);
    if WINCH_INSTALLED.swap(true, Ordering::Relaxed) {
        return;
    }
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        // sighandler_t is an integer on this glibc target. Cast through a
        // pointer so the handler is not a direct function-to-integer cast.
        action.sa_sigaction = on_winch as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut action.sa_mask);
        action.sa_flags = libc::SA_RESTART;
        libc::sigaction(libc::SIGWINCH, &action, std::ptr::null_mut());
    }
}

extern "C" fn on_winch(_sig: libc::c_int) {
    let fd = WAKE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte = [1u8];
        unsafe {
            libc::write(fd, byte.as_ptr().cast(), 1);
        }
    }
}

fn wake(fd: i32) {
    if fd < 0 {
        return;
    }
    let byte = [1u8];
    unsafe {
        libc::write(fd, byte.as_ptr().cast(), 1);
    }
}

fn enable_raw_stdin(fd: i32) -> Option<libc::termios> {
    if fd < 0 {
        return None;
    }
    let mut orig = unsafe { std::mem::zeroed::<libc::termios>() };
    if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
        return None;
    }
    let mut raw = orig;
    // Keep ISIG enabled so Ctrl-C continues to deliver SIGINT normally.
    raw.c_lflag &= !(libc::ICANON | libc::ECHO);
    raw.c_cc[libc::VMIN] = 0;
    raw.c_cc[libc::VTIME] = 0;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
        return None;
    }
    Some(orig)
}

fn restore_stdin_termios(orig: &libc::termios) {
    unsafe {
        libc::tcsetattr(0, libc::TCSANOW, orig);
    }
}

fn poll_ui_fds(wake_r: i32, stdin_fd: i32, timeout_ms: i32) -> (bool, bool) {
    if wake_r < 0 && stdin_fd < 0 {
        if timeout_ms > 0 {
            std::thread::sleep(Duration::from_millis(timeout_ms as u64));
        }
        return (false, false);
    }
    if stdin_fd >= 0 {
        let mut fds = [
            libc::pollfd {
                fd: wake_r,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stdin_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        unsafe {
            libc::poll(fds.as_mut_ptr(), 2, timeout_ms);
        }
        (
            (fds[0].revents & libc::POLLIN) != 0,
            (fds[1].revents & libc::POLLIN) != 0,
        )
    } else {
        let mut pollfd = libc::pollfd {
            fd: wake_r,
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe {
            libc::poll(&mut pollfd, 1, timeout_ms);
        }
        ((pollfd.revents & libc::POLLIN) != 0, false)
    }
}

fn drain_fd(fd: i32) {
    if fd < 0 {
        return;
    }
    let mut buf = [0u8; 64];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
    }
}

fn close_fd(slot: &AtomicI32) {
    let fd = slot.swap(-1, Ordering::Relaxed);
    if fd >= 0 {
        unsafe {
            libc::close(fd);
        }
    }
}

fn same_file(left: i32, right: i32) -> bool {
    file_id(left)
        .zip(file_id(right))
        .is_some_and(|(a, b)| a == b)
}

fn file_id(fd: i32) -> Option<(u64, u64)> {
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return None;
    }
    Some((stat.st_dev as u64, stat.st_ino as u64))
}
