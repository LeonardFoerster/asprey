//! Daemon UI stream hub (`@systemd-service-ui`) and `asprey tui` client.

use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, ErrorKind, IsTerminal, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use asprey_core::{BoardSnapshot, FRAME_HISTORY, Report, UiRecord};

pub const UI_SOCK_NAME: &str = "systemd-service-ui";
const ACCEPT_POLL_MS: i32 = 200;
const CLIENT_WRITE_TIMEOUT_MS: u64 = 50;
const TUI_READ_TIMEOUT_MS: u64 = 200;
const TUI_RECONNECT_MS: u64 = 200;

struct HubState {
    clients: Vec<(UnixStream, u32)>,
    last_board: Option<BoardSnapshot>,
    last_status: Option<(String, String)>,
    recent_reports: VecDeque<Report>,
}

pub struct UiHub {
    state: Arc<Mutex<HubState>>,
    client_count: Arc<AtomicUsize>,
    tui_pid: Arc<AtomicU32>,
    new_client: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl UiHub {
    pub fn bind(target: &str) -> io::Result<Self> {
        let addr = resolve_addr(target)?;
        let listener = UnixListener::bind_addr(&addr)?;
        listener.set_nonblocking(true)?;

        let state = Arc::new(Mutex::new(HubState {
            clients: Vec::new(),
            last_board: None,
            last_status: None,
            recent_reports: VecDeque::with_capacity(FRAME_HISTORY),
        }));
        let client_count = Arc::new(AtomicUsize::new(0));
        let tui_pid = Arc::new(AtomicU32::new(0));
        let new_client = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let accept_state = Arc::clone(&state);
        let accept_count = Arc::clone(&client_count);
        let accept_pid = Arc::clone(&tui_pid);
        let accept_new = Arc::clone(&new_client);
        let accept_stop = Arc::clone(&stop);
        let accept_thread = thread::Builder::new().spawn(move || {
            accept_loop(
                listener,
                accept_state,
                accept_count,
                accept_pid,
                accept_new,
                accept_stop,
            );
        })?;

        Ok(Self {
            state,
            client_count,
            tui_pid,
            new_client,
            stop,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn has_clients(&self) -> bool {
        self.client_count.load(Ordering::Acquire) > 0
    }

    pub fn tui_pid(&self) -> Option<u32> {
        let pid = self.tui_pid.load(Ordering::Acquire);
        (pid != 0).then_some(pid)
    }

    pub fn take_new_client(&self) -> bool {
        self.new_client.swap(false, Ordering::AcqRel)
    }

    pub fn write_board(&self, snapshot: &BoardSnapshot) {
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        if guard.last_board.as_ref() == Some(snapshot) {
            return;
        }
        guard.last_board = Some(snapshot.clone());
        if guard.clients.is_empty() {
            return;
        }
        broadcast(
            &mut guard.clients,
            &self.client_count,
            &self.tui_pid,
            &UiRecord::Board {
                snapshot: snapshot.clone(),
            },
        );
    }

    pub fn write_report(&self, report: &Report) {
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        if guard.recent_reports.len() >= FRAME_HISTORY {
            guard.recent_reports.pop_front();
        }
        guard.recent_reports.push_back(report.clone());
        if guard.clients.is_empty() {
            return;
        }
        broadcast(
            &mut guard.clients,
            &self.client_count,
            &self.tui_pid,
            &UiRecord::Report {
                report: report.clone(),
            },
        );
    }

    pub fn write_status(&self, phase: &str, detail: &str) {
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        if let Some((prev_phase, prev_detail)) = &guard.last_status
            && prev_phase == phase
            && prev_detail == detail
        {
            return;
        }
        guard.last_status = Some((phase.to_string(), detail.to_string()));
        if guard.clients.is_empty() {
            return;
        }
        broadcast(
            &mut guard.clients,
            &self.client_count,
            &self.tui_pid,
            &UiRecord::Status {
                phase: phase.to_string(),
                detail: detail.to_string(),
            },
        );
    }
}

impl Drop for UiHub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

fn resolve_addr(target: &str) -> io::Result<SocketAddr> {
    if target.contains('/') {
        SocketAddr::from_pathname(target)
    } else {
        let name = target.strip_prefix('@').unwrap_or(target);
        SocketAddr::from_abstract_name(name)
    }
}

fn authorized_peer_pid(stream: &UnixStream) -> Option<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    (rc == 0 && cred.uid == unsafe { libc::geteuid() } && cred.pid > 0).then_some(cred.pid as u32)
}

fn accept_loop(
    listener: UnixListener,
    state: Arc<Mutex<HubState>>,
    client_count: Arc<AtomicUsize>,
    tui_pid: Arc<AtomicU32>,
    new_client: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) {
    let mut pfd = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    while !stop.load(Ordering::Acquire) {
        pfd.revents = 0;
        let ready = unsafe { libc::poll(&mut pfd, 1, ACCEPT_POLL_MS) };
        if ready <= 0 {
            continue;
        }
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let Some(peer_pid) = authorized_peer_pid(&stream) else {
                        continue;
                    };
                    let _ = stream.set_nonblocking(false);
                    let _ = stream
                        .set_write_timeout(Some(Duration::from_millis(CLIENT_WRITE_TIMEOUT_MS)));
                    let mut guard = state.lock().unwrap_or_else(|err| err.into_inner());
                    if seed_client(&mut stream, &guard) {
                        guard.clients.push((stream, peer_pid));
                        client_count.store(guard.clients.len(), Ordering::Release);
                        tui_pid.store(peer_pid, Ordering::Release);
                        new_client.store(true, Ordering::Release);
                    }
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }
}

fn seed_client(stream: &mut UnixStream, state: &HubState) -> bool {
    for report in &state.recent_reports {
        if !write_record(
            stream,
            &UiRecord::Report {
                report: report.clone(),
            },
        ) {
            return false;
        }
    }
    if let Some(board) = &state.last_board
        && !write_record(
            stream,
            &UiRecord::Board {
                snapshot: board.clone(),
            },
        )
    {
        return false;
    }
    if let Some((phase, detail)) = &state.last_status
        && !write_record(
            stream,
            &UiRecord::Status {
                phase: phase.clone(),
                detail: detail.clone(),
            },
        )
    {
        return false;
    }
    stream.flush().is_ok()
}

fn broadcast(
    clients: &mut Vec<(UnixStream, u32)>,
    client_count: &AtomicUsize,
    tui_pid: &AtomicU32,
    record: &UiRecord,
) {
    let Ok(mut line) = serde_json::to_string(record) else {
        return;
    };
    line.push('\n');
    let bytes = line.as_bytes();
    clients.retain_mut(|(stream, _)| stream.write_all(bytes).is_ok() && stream.flush().is_ok());
    client_count.store(clients.len(), Ordering::Release);
    tui_pid.store(
        clients.last().map(|(_, pid)| *pid).unwrap_or(0),
        Ordering::Release,
    );
}

fn write_record(stream: &mut UnixStream, record: &UiRecord) -> bool {
    let Ok(mut line) = serde_json::to_string(record) else {
        return true;
    };
    line.push('\n');
    stream.write_all(line.as_bytes()).is_ok()
}

pub fn run_tui(socket_target: &str) -> anyhow::Result<()> {
    if !io::stderr().is_terminal() {
        anyhow::bail!("asprey tui requires a terminal on stderr");
    }
    let addr = resolve_addr(socket_target)?;
    let session = crate::log_out::install()?;
    let running = Arc::new(AtomicBool::new(true));
    session.attach_running(Arc::clone(&running));
    {
        let running = Arc::clone(&running);
        ctrlc::set_handler(move || running.store(false, Ordering::SeqCst))?;
    }

    if !session.is_frame() {
        session.restore_screen(false);
        anyhow::bail!("terminal is too small for the TUI frame (need at least 16x56)");
    }

    session.set_phase("IDLE".to_string(), "waiting for daemon".to_string());

    while running.load(Ordering::Acquire) {
        let Ok(stream) = UnixStream::connect_addr(&addr) else {
            session.set_phase("IDLE".to_string(), "waiting for daemon".to_string());
            thread::sleep(Duration::from_millis(TUI_RECONNECT_MS));
            continue;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(TUI_READ_TIMEOUT_MS)));
        let mut reader = BufReader::new(stream);
        let mut pending = String::new();

        while running.load(Ordering::Acquire) {
            match reader.read_line(&mut pending) {
                Ok(0) => {
                    session.set_phase("IDLE".to_string(), "waiting for daemon".to_string());
                    break;
                }
                Ok(_) => {
                    if !pending.ends_with('\n') {
                        continue;
                    }
                    apply_line(&pending, &session);
                    pending.clear();
                }
                Err(err)
                    if err.kind() == ErrorKind::WouldBlock || err.kind() == ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(_) => {
                    session.set_phase("IDLE".to_string(), "waiting for daemon".to_string());
                    break;
                }
            }
        }
    }

    session.restore_screen(false);
    Ok(())
}

fn apply_line(line: &str, session: &crate::log_out::Session) {
    let Ok(rec) = serde_json::from_str::<UiRecord>(line.trim_end()) else {
        return;
    };
    match rec {
        UiRecord::Board { snapshot } => session.show_board(snapshot),
        UiRecord::Report { report } => session.push_report(report),
        UiRecord::Status { phase, detail } => session.set_phase(phase, detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asprey_core::{AgentBrand, CardVerb, DashboardSummary, FeedEvent, FeedKind, ReportKind};

    #[test]
    fn ui_hub_seeds_on_connect_and_pushes_realtime_updates() {
        let sock = format!("systemd-service-ui-test-{}", std::process::id());
        let hub = UiHub::bind(&sock).expect("bind ui hub");

        let seed_report = Report::new(ReportKind::Watching, "attached; watching");
        hub.write_report(&seed_report);
        hub.write_status("IDLE", "no recent activity");

        let addr = resolve_addr(&sock).expect("resolve abstract addr");
        let stream = UnixStream::connect_addr(&addr).expect("connect to ui hub");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");
        let mut reader = BufReader::new(stream);

        let mut line = String::new();
        reader.read_line(&mut line).expect("read seeded report");
        let rec: UiRecord = serde_json::from_str(line.trim_end()).expect("parse report");
        assert!(matches!(rec, UiRecord::Report { .. }));

        line.clear();
        reader.read_line(&mut line).expect("read seeded status");
        let rec: UiRecord = serde_json::from_str(line.trim_end()).expect("parse status");
        assert!(matches!(
            rec,
            UiRecord::Status { ref phase, .. } if phase == "IDLE"
        ));

        let mut snapshot = BoardSnapshot {
            summary: DashboardSummary {
                mode: "ENFORCE".into(),
                agents: 1,
                denies: 1,
                kills: 0,
                alerts: 1,
            },
            cards: Vec::new(),
            incidents: Vec::new(),
            events: vec![FeedEvent {
                root_pid: 4242,
                agent: "claude".into(),
                brand: AgentBrand::Claude,
                child_comm: "cat".into(),
                kind: FeedKind::Deny,
                verb: CardVerb::Deny,
                severity: None,
                rule: "sensitive_path".into(),
                path: "/home/a/.ssh/id_rsa".into(),
                result: "ENOENT".into(),
                age_secs: 0,
            }],
        };
        hub.write_board(&snapshot);

        line.clear();
        reader.read_line(&mut line).expect("read pushed board");
        let rec: UiRecord = serde_json::from_str(line.trim_end()).expect("parse board");
        assert_eq!(
            rec,
            UiRecord::Board {
                snapshot: snapshot.clone()
            }
        );

        snapshot.summary.kills = 1;
        snapshot.events[0].kind = FeedKind::Kill;
        snapshot.events[0].verb = CardVerb::Block;
        hub.write_board(&snapshot);

        line.clear();
        reader.read_line(&mut line).expect("read pushed kill board");
        let rec: UiRecord = serde_json::from_str(line.trim_end()).expect("parse kill board");
        assert_eq!(rec, UiRecord::Board { snapshot });
    }
}
