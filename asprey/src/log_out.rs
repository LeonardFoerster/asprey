//! Terminal painter. Color hex lives only in this file.
//!
//! A pipe stays an `env_logger` record, so `attached` is ordinary text.
//! A wide terminal takes the alternate screen. The sheen thread repaints
//! one bar line and is joined before [`RESTORE_TTY`].

use std::fs::File;
use std::io::{self, IsTerminal, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use asprey_core::{
    FRAME_HISTORY, FRAME_MIN_COLS, FRAME_MIN_ROWS, FrameInput, Report, ReportFields, ReportKind,
    ReportTone, StatusSample, TerminalFrame, terminal_frame, terminal_panel,
};
use log::{Level, Log, Metadata, Record};

use crate::status_out::StatusOut;

const ENTER_ALT: &[u8] = b"\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H";
const RESTORE_TTY: &[u8] = b"\x1b[?25h\x1b[?1049l";
const RESET: &str = "\x1b[0m";

const ACCENT: Rgb = Rgb(0xa7, 0x8b, 0xfa);
const BRIGHT: Rgb = Rgb(0xd8, 0xb4, 0xfe);
const DEEP: Rgb = Rgb(0x7c, 0x5c, 0xd6);
const TEXT: Rgb = Rgb(0xe9, 0xe4, 0xf5);
const ALT: Rgb = Rgb(0xb9, 0xa7, 0xe6);
const GOOD: Rgb = Rgb(0x86, 0xd6, 0xa2);
const WARN: Rgb = Rgb(0xf0, 0xc5, 0x60);
const BAD: Rgb = Rgb(0xee, 0x7d, 0x92);
const RULE: Rgb = Rgb(0x6b, 0x65, 0x77);
const PEAK: Rgb = Rgb(0xf4, 0xef, 0xff);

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
    history: std::collections::VecDeque<Report>,
    phase_label: Option<String>,
    phase_detail: String,
    home: Option<String>,
    tick: u64,
    animate: bool,
    alt_screen: bool,
    stop: bool,
    stdout_is_tty: bool,
}

struct Shared {
    paint: Mutex<Paint>,
    status: Mutex<Option<Arc<Mutex<StatusOut>>>>,
    wake_w: AtomicI32,
    wake_r: AtomicI32,
    sheen: Mutex<Option<JoinHandle<()>>>,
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
        phase_label: None,
        phase_detail: String::new(),
        home: std::env::var("HOME").ok().filter(|home| !home.is_empty()),
        tick: 0,
        animate: false,
        alt_screen: false,
        stop: false,
        stdout_is_tty,
    };
    let shared = Arc::new(Shared {
        paint: Mutex::new(paint),
        status: Mutex::new(None),
        wake_w: AtomicI32::new(wake_w),
        wake_r: AtomicI32::new(wake_r),
        sheen: Mutex::new(None),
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
            let _ = write!(tty, "{header}\n");
            let _ = tty.flush();
        }
    }

    Ok(Session { shared })
}

impl Session {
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
            guard.animate = false;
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

    /// Leave the alternate screen. `announce` prints `finished` on the
    /// primary screen. The sheen thread is joined first.
    pub fn restore_screen(&self, announce: bool) {
        {
            let mut guard = lock_paint(&self.shared);
            if !guard.alt_screen {
                return;
            }
            guard.stop = true;
            guard.animate = false;
        }
        WAKE_FD.store(-1, Ordering::Relaxed);
        wake(self.shared.wake_w.load(Ordering::Relaxed));
        if let Some(handle) = lock_sheen(&self.shared).take() {
            let _ = handle.join();
        }
        let mut guard = lock_paint(&self.shared);
        if let Some(tty) = guard.tty.as_mut() {
            let _ = tty.write_all(RESTORE_TTY);
            let _ = tty.flush();
            if announce {
                let _ = writeln!(tty, "finished");
            }
        }
        guard.alt_screen = false;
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
            Surface::Pipe => self.env.log(record),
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
        .name("asprey-sheen".into())
        .spawn(move || sheen_loop(thread_shared, wake_r))
        .ok();
    *lock_sheen(shared) = handle;
}

fn sheen_loop(shared: Arc<Shared>, wake_r: i32) {
    loop {
        let animate = {
            let guard = lock_paint(&shared);
            if guard.stop || !guard.alt_screen {
                break;
            }
            guard.animate
        };
        let timeout = if animate { 80 } else { -1 };
        poll_fd(wake_r, timeout);
        drain_fd(wake_r);
        if let Some(sample) = latest_status(&shared) {
            let mut guard = lock_paint(&shared);
            let label = sample.phase.label();
            let changed =
                guard.phase_label.as_deref() != Some(label) || guard.phase_detail != sample.detail;
            if changed && guard.surface == Surface::Frame && !guard.stop {
                guard.phase_label = Some(label.to_string());
                guard.phase_detail = sample.detail.clone();
                let animate = frame_animates(&guard);
                guard.animate = animate;
                guard.repaint();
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
        } else if guard.animate {
            guard.repaint_bar();
        }
    }
}

fn push_frame(shared: &Shared, report: Report) {
    let wake_fd = shared.wake_w.load(Ordering::Relaxed);
    {
        let mut guard = lock_paint(shared);
        while guard.history.len() >= FRAME_HISTORY {
            guard.history.pop_back();
        }
        guard.history.push_front(report);
        let animate = frame_animates(&guard);
        guard.animate = animate;
        guard.repaint();
    }
    wake(wake_fd);
}

fn note_sample(shared: &Shared, sample: &StatusSample) {
    let wake_fd = shared.wake_w.load(Ordering::Relaxed);
    {
        let mut guard = lock_paint(shared);
        if guard.surface != Surface::Frame {
            return;
        }
        guard.phase_label = Some(sample.phase.label().to_string());
        guard.phase_detail = sample.detail.clone();
        let animate = frame_animates(&guard);
        guard.animate = animate;
        guard.repaint();
    }
    wake(wake_fd);
}

fn frame_animates(paint: &Paint) -> bool {
    should_animate(&paint.history, paint.phase_label.as_deref())
}

fn should_animate(history: &std::collections::VecDeque<Report>, phase: Option<&str>) -> bool {
    if let Some(phase) = phase {
        return matches!(phase, "WATCHING" | "ALERT" | "BLOCKED");
    }
    match history.front() {
        Some(report) if !quiet_watch(report) => true,
        _ => false,
    }
}

fn quiet_watch(report: &Report) -> bool {
    report.kind == ReportKind::Watching && report.message.contains("attached")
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
    fn repaint(&mut self) {
        let bytes = self.frame_bytes(true);
        self.write_tty(&bytes);
    }

    fn repaint_bar(&mut self) {
        self.tick = self.tick.wrapping_add(1);
        let frame = self.build_frame();
        let Some(line) = frame.lines.get(frame.bar_line) else {
            return;
        };
        let painted = self.paint_line(frame.bar_line, line, &frame);
        let row = frame.bar_line + 1;
        let bytes = format!("\x1b[{row};1H{painted}\x1b[K").into_bytes();
        self.write_tty(&bytes);
    }

    fn frame_bytes(&self, clear_below: bool) -> Vec<u8> {
        let frame = self.build_frame();
        let mut buf = String::from("\x1b[H");
        for (index, line) in frame.lines.iter().enumerate() {
            buf.push_str(&self.paint_line(index, line, &frame));
            buf.push_str("\x1b[K\r\n");
        }
        if clear_below {
            buf.push_str("\x1b[J");
        }
        buf.into_bytes()
    }

    fn write_tty(&mut self, bytes: &[u8]) {
        if let Some(tty) = self.tty.as_mut() {
            let _ = tty.write_all(bytes);
            let _ = tty.flush();
        }
    }

    fn build_frame(&self) -> TerminalFrame {
        let rows: Vec<Report> = self.history.iter().cloned().collect();
        let header_word = rows
            .first()
            .map(|report| report.kind.word())
            .unwrap_or("WATCH");
        terminal_frame(&FrameInput {
            columns: usize::from(self.cols),
            max_lines: usize::from(self.rows),
            phase_label: self.phase_label.as_deref(),
            phase_detail: &self.phase_detail,
            header_word,
            rows: &rows,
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
        if index == frame.bar_line {
            return paint_bar(line, self.color, self.tick, self.animate);
        }
        if index == frame.footer_line {
            return paint_footer(line, self.color);
        }
        if index == frame.panel_top || line.starts_with('╰') || line.chars().all(|ch| ch == '─')
        {
            return paint_border(line, self.color);
        }
        if (frame.activity_start..frame.activity_start + frame.activity_len).contains(&index) {
            let newest = index == frame.activity_start;
            let tone = self
                .history
                .front()
                .map(|report| report.tone)
                .unwrap_or(ReportTone::Green);
            return paint_activity(line, self.color, newest, tone);
        }
        paint_detail(line, self.color)
    }
}

fn paint_header(line: &str, mode: ColorMode) -> String {
    let Some(at) = line.find("asprey") else {
        return line.to_string();
    };
    let mut out = String::new();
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
        out.push_str(&fg(mode, rgb, 35));
        out.push(*ch);
    }
    out.push_str(RESET);
    out
}

fn paint_chip(rest: &str, mode: ColorMode) -> String {
    let Some(at) = rest.find('▌') else {
        let word = rest.trim_end();
        let spaces = rest.len() - word.len();
        let mut out = fg(mode, ACCENT, 35);
        out.push_str(word);
        out.push_str(RESET);
        out.push_str(&" ".repeat(spaces));
        return out;
    };
    let mut out = fg(mode, TEXT, 37);
    out.push_str(&rest[..at]);
    out.push_str(&fg(mode, BRIGHT, 95));
    out.push('▌');
    let after = &rest[at + '▌'.len_utf8()..];
    let tone = if after.contains("ALERT") || after.contains("BLOCKED") {
        BAD
    } else if after.contains("WATCHING") {
        GOOD
    } else {
        ALT
    };
    let ansi = if after.contains("ALERT") || after.contains("BLOCKED") {
        31
    } else if after.contains("WATCHING") {
        32
    } else {
        37
    };
    out.push_str(&fg(mode, tone, ansi));
    out.push_str(after);
    out
}

fn paint_bar(line: &str, mode: ColorMode, tick: u64, animate: bool) -> String {
    let filled = line.chars().filter(|ch| *ch == '▰').count().max(1);
    let mut index = 0;
    let mut out = String::new();
    for ch in line.chars() {
        if ch == '▰' {
            out.push_str(&fg(mode, sheen_rgb(index, filled, tick, animate), 35));
            out.push(ch);
            index += 1;
        } else if ch == '▱' {
            out.push_str(&fg(mode, RULE, 90));
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out.push_str(RESET);
    out
}

fn sheen_rgb(index: usize, count: usize, tick: u64, animate: bool) -> Rgb {
    let x = if count <= 1 {
        0.0
    } else {
        index as f32 / (count - 1) as f32
    };
    let base = lerp(DEEP, BRIGHT, x);
    if !animate {
        return base;
    }
    let phase = tick as f32 * 0.45;
    let wave = ((x * std::f32::consts::PI) - phase).cos().max(0.0);
    lerp(base, PEAK, wave)
}

fn paint_border(line: &str, mode: ColorMode) -> String {
    let mut out = fg(mode, RULE, 90);
    if let Some(at) = line.find("activity") {
        out.push_str(&line[..at]);
        out.push_str(&fg(mode, ACCENT, 35));
        out.push_str("activity");
        out.push_str(&fg(mode, RULE, 90));
        out.push_str(&line[at + "activity".len()..]);
    } else {
        out.push_str(line);
    }
    out.push_str(RESET);
    out
}

fn paint_activity(line: &str, mode: ColorMode, newest: bool, tone: ReportTone) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::new();
    let mut marks = 0;
    for (index, ch) in chars.iter().enumerate() {
        let border = *ch == '│' && (index == 0 || index + 1 == chars.len());
        if border {
            out.push_str(&fg(mode, RULE, 90));
            out.push(*ch);
            continue;
        }
        if !newest {
            out.push_str("\x1b[2m");
            out.push_str(&fg(mode, RULE, 90));
            out.push(*ch);
            continue;
        }
        if matches!(ch, '❯' | '✔' | '✘' | '⚠') {
            marks += 1;
            if marks == 1 && *ch == '❯' {
                out.push_str("\x1b[1m");
                out.push_str(&fg(mode, ACCENT, 35));
            } else {
                out.push_str(&fg(mode, tone_rgb(tone), tone_ansi(tone)));
            }
            out.push(*ch);
            continue;
        }
        out.push_str("\x1b[1m");
        out.push_str(&fg(mode, ACCENT, 35));
        out.push(*ch);
    }
    out.push_str(RESET);
    out
}

fn paint_detail(line: &str, mode: ColorMode) -> String {
    let mut out = fg(mode, RULE, 90);
    let chars: Vec<char> = line.chars().collect();
    for (index, ch) in chars.iter().enumerate() {
        if *ch == '│' && (index == 0 || index + 1 == chars.len()) {
            out.push_str(&fg(mode, RULE, 90));
            out.push(*ch);
        } else {
            out.push_str(&fg(mode, TEXT, 37));
            out.push(*ch);
        }
    }
    out.push_str(RESET);
    out
}

fn paint_footer(line: &str, mode: ColorMode) -> String {
    let mut out = String::new();
    for ch in line.chars() {
        match ch {
            '❯' => {
                out.push_str(&fg(mode, GOOD, 32));
                out.push(ch);
            }
            '✔' => {
                out.push_str(&fg(mode, GOOD, 32));
                out.push(ch);
            }
            '✘' => {
                out.push_str(&fg(mode, BAD, 31));
                out.push(ch);
            }
            '⚠' => {
                out.push_str(&fg(mode, WARN, 33));
                out.push(ch);
            }
            _ => {
                out.push_str("\x1b[2m");
                out.push_str(&fg(mode, ALT, 37));
                out.push(ch);
            }
        }
    }
    out.push_str(RESET);
    out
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
                "EPERM".to_string()
            } else {
                format!("EPERM {rule}")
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

fn lock_sheen(shared: &Shared) -> std::sync::MutexGuard<'_, Option<JoinHandle<()>>> {
    shared.sheen.lock().unwrap_or_else(|err| err.into_inner())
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

fn poll_fd(fd: i32, timeout_ms: i32) {
    if fd < 0 {
        if timeout_ms > 0 {
            std::thread::sleep(Duration::from_millis(timeout_ms as u64));
        }
        return;
    }
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    unsafe {
        libc::poll(&mut pollfd, 1, timeout_ms);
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
