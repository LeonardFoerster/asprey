//! One-line status on the controlling terminal.
//!
//! The line has no trailing newline, so a later stderr record or JSON line
//! that shares this terminal clears it first. A tty write error is ignored.
//! The monitor keeps running.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use asprey_core::{StatusCursor, StatusSample, StatusTracker, format_status_line};
use log::{Log, Metadata, Record};

pub struct StatusOut {
    tty: File,
    line: String,
    on_screen: bool,
    finished: bool,
    share_stdout: bool,
    share_stderr: bool,
}

impl StatusOut {
    pub fn open() -> io::Result<Self> {
        let tty = File::options().write(true).open("/dev/tty")?;
        let tty_fd = tty.as_raw_fd();
        Ok(Self {
            share_stdout: same_file(tty_fd, io::stdout().as_raw_fd()),
            share_stderr: same_file(tty_fd, io::stderr().as_raw_fd()),
            tty,
            line: String::new(),
            on_screen: false,
            finished: false,
        })
    }

    pub fn shares_stdout(&self) -> bool {
        self.share_stdout
    }

    pub fn shares_stderr(&self) -> bool {
        self.share_stderr
    }

    pub fn set_line(&mut self, line: &str) {
        if self.finished || (self.line == line && self.on_screen) {
            return;
        }
        self.line = line.to_string();
        self.paint();
    }

    /// Erase the status line so the next full-line write is not glued to it.
    pub fn suspend(&mut self) {
        if self.finished || !self.on_screen {
            return;
        }
        let _ = self.tty.write_all(b"\r\x1b[2K");
        let _ = self.tty.flush();
        self.on_screen = false;
    }

    pub fn repaint(&mut self) {
        if self.finished || self.line.is_empty() {
            return;
        }
        self.paint();
    }

    /// Finish the current row so the next log line and the shell prompt
    /// start on a new line. Later paints do nothing.
    pub fn finish(&mut self) {
        if self.finished {
            return;
        }
        if self.on_screen {
            let _ = self.tty.write_all(b"\n");
            let _ = self.tty.flush();
            self.on_screen = false;
        }
        self.finished = true;
    }

    fn paint(&mut self) {
        let _ = write!(self.tty, "\r\x1b[2K{}", self.line);
        let _ = self.tty.flush();
        self.on_screen = true;
    }
}

pub struct StatusRefresh {
    every: Duration,
    next: Instant,
    cursor: StatusCursor,
}

impl StatusRefresh {
    pub fn new(every: Duration) -> Self {
        Self {
            every,
            next: Instant::now(),
            cursor: StatusCursor::default(),
        }
    }

    /// Per event. Alert, blocked, and phase changes paint immediately. A
    /// watching-detail change waits until `every` has passed.
    pub fn on_event(&mut self, tracker: &StatusTracker, out: &Mutex<StatusOut>) {
        let now = Instant::now();
        let sample = tracker.sample(now);
        if !self.cursor.needs_immediate(&sample)
            && !self.cursor.phase_changed(&sample)
            && now < self.next
        {
            return;
        }
        self.next = now + self.every;
        self.paint(&sample, out);
    }

    /// Clock check when the ring is idle or a batch has drained. Paints if
    /// the visible line changed, and does not delay the next event paint.
    pub fn on_tick(&mut self, tracker: &StatusTracker, out: &Mutex<StatusOut>) {
        let sample = tracker.sample(Instant::now());
        self.paint(&sample, out);
    }

    fn paint(&mut self, sample: &StatusSample, out: &Mutex<StatusOut>) {
        if !self.cursor.push(sample) {
            return;
        }
        let line = format_status_line(sample);
        out.lock()
            .unwrap_or_else(|err| err.into_inner())
            .set_line(&line);
    }
}

pub struct StatusLogger {
    inner: env_logger::Logger,
    status: Arc<Mutex<StatusOut>>,
    share_stderr: bool,
}

impl StatusLogger {
    pub fn install(status: Arc<Mutex<StatusOut>>) -> anyhow::Result<()> {
        let share_stderr = status
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .shares_stderr();
        let logger =
            env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
                .target(env_logger::Target::Stderr)
                .build();
        let max_level = logger.filter();
        log::set_boxed_logger(Box::new(Self {
            inner: logger,
            status,
            share_stderr,
        }))?;
        log::set_max_level(max_level);
        Ok(())
    }
}

impl Log for StatusLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.inner.enabled(metadata)
    }

    fn log(&self, record: &Record<'_>) {
        if !self.inner.matches(record) {
            return;
        }
        if self.share_stderr {
            self.status
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .suspend();
        }
        self.inner.log(record);
        if self.share_stderr {
            self.status
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .repaint();
        }
    }

    fn flush(&self) {
        self.inner.flush();
    }
}

fn same_file(left: i32, right: i32) -> bool {
    match (file_id(left), file_id(right)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

fn file_id(fd: i32) -> Option<(u64, u64)> {
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return None;
    }
    Some((stat.st_dev as u64, stat.st_ino as u64))
}
