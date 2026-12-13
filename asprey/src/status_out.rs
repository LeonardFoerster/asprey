//! One-line status on the controlling terminal.
//!
//! The line has no trailing newline, so a later stderr record or JSON line
//! that shares this terminal clears it first. A tty write error is ignored.
//! The monitor keeps running.
//!
//! When the wide-terminal frame is pinned to this tty, the last-line row is
//! not drawn. The frame reads [`StatusOut::latest_sample`] instead.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use asprey_core::{StatusCursor, StatusSample, StatusTracker, format_status_line};

type SampleHook = Arc<dyn Fn(&StatusSample) + Send + Sync>;

pub struct StatusOut {
    tty: File,
    line: String,
    sample: Option<StatusSample>,
    on_screen: bool,
    finished: bool,
    frame_pinned: bool,
    share_stdout: bool,
    share_stderr: bool,
    on_sample: Option<SampleHook>,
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
            sample: None,
            on_screen: false,
            finished: false,
            frame_pinned: false,
            on_sample: None,
        })
    }

    /// Latest phase, for a frame that must not scrape the tty row.
    pub fn latest_sample(&self) -> Option<StatusSample> {
        self.sample.clone()
    }

    pub fn frame_pinned(&self) -> bool {
        self.frame_pinned
    }

    /// The frame owns this tty, so the last-line row is not drawn.
    pub fn pin_frame(&mut self) {
        self.frame_pinned = true;
        if self.on_screen {
            let _ = self.tty.write_all(b"\r\x1b[2K");
            let _ = self.tty.flush();
            self.on_screen = false;
        }
    }

    pub fn set_on_sample(&mut self, hook: Arc<dyn Fn(&StatusSample) + Send + Sync>) {
        self.on_sample = Some(hook);
    }

    pub fn shares_stdout(&self) -> bool {
        self.share_stdout
    }

    pub fn shares_stderr(&self) -> bool {
        self.share_stderr
    }

    pub fn set_line(&mut self, line: &str) {
        if self.finished || self.frame_pinned || (self.line == line && self.on_screen) {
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
        let hook = {
            let mut guard = out.lock().unwrap_or_else(|err| err.into_inner());
            guard.sample = Some(sample.clone());
            let hook = guard.on_sample.clone();
            if !guard.frame_pinned {
                let line = format_status_line(sample);
                guard.set_line(&line);
            }
            hook
        };
        if let Some(hook) = hook {
            hook(sample);
        }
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
