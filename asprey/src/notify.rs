//! Talking to systemd and to the next start: `READY=1` when the probes are
//! attached, and the last-seen stamp that lets a restart report its gap.

use std::fs::File;
use std::io::{self, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use asprey_core::{LAST_SEEN_PATH, format_stamp, gap_ms, open_private_event_log, parse_stamp};

/// Tell systemd the unit is up. With no `NOTIFY_SOCKET` this does nothing, so
/// a manual run and a bridge unit are unchanged.
pub fn ready() {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    if let Err(err) = send(&socket, b"READY=1") {
        log::warn!("READY=1 was not sent to systemd: {err}");
    }
}

fn send(socket: &std::ffi::OsStr, message: &[u8]) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = socket.as_bytes();
    let addr = match bytes.strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(Path::new(socket))?,
    };
    let sock = UnixDatagram::unbound()?;
    sock.send_to_addr(message, &addr)?;
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

const REFRESH: Duration = Duration::from_secs(1);

/// The open stamp file. One small write per second keeps the gap measurable to
/// about that much.
pub struct LastSeen {
    file: File,
    next: Instant,
}

impl LastSeen {
    /// Open the stamp next to the event log, or at [`LAST_SEEN_PATH`]. Returns
    /// the stamp's owner and, from the previous run's stamp, the gap in
    /// milliseconds when there was one. A failure is logged and the daemon
    /// runs without the stamp.
    pub fn open(log_file: Option<&Path>) -> (Option<Self>, Option<u64>) {
        let path = log_file.map_or_else(
            || PathBuf::from(LAST_SEEN_PATH),
            |log| log.with_file_name("last-seen"),
        );
        let previous = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| parse_stamp(&text));
        let gap = gap_ms(previous, now_ms());
        match open_private_event_log(&path) {
            Ok(file) => {
                let mut stamp = Self {
                    file,
                    next: Instant::now(),
                };
                stamp.touch(Instant::now());
                (Some(stamp), gap)
            }
            Err(err) => {
                log::warn!("last-seen stamp not kept: {err}");
                (None, gap)
            }
        }
    }

    /// Rewrite the stamp now, for a clean stop.
    pub fn flush(&mut self) {
        self.next = Instant::now();
        self.touch(self.next);
    }

    /// Rewrite the stamp when a second has passed. The file is opened for
    /// append, so it is truncated first. A body torn between the two reads
    /// back as no stamp.
    pub fn touch(&mut self, now: Instant) {
        if now < self.next {
            return;
        }
        self.next = now + REFRESH;
        let body = format_stamp(now_ms());
        if self.file.set_len(0).is_err() || self.file.write_all(body.as_bytes()).is_err() {
            log::warn!("last-seen stamp write failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use super::send;

    #[test]
    fn ready_reaches_a_path_socket() {
        let dir = std::env::temp_dir().join(format!("asprey-notify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notify");
        let listener = UnixDatagram::bind(&path).unwrap();
        send(path.as_os_str(), b"READY=1").unwrap();
        let mut buf = [0u8; 16];
        let n = listener.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ready_reaches_an_abstract_socket() {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;
        let name = format!("asprey-notify-test-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let listener = UnixDatagram::bind_addr(&addr).unwrap();
        send(format!("@{name}").as_ref(), b"READY=1").unwrap();
        let mut buf = [0u8; 16];
        let n = listener.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
    }
}
