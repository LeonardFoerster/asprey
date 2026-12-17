use std::collections::VecDeque;
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Error};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Symlinks followed in one path, as many as the kernel allows.
const MAX_LINKS: usize = 40;

/// Open `path` for append and tighten the private channel.
///
/// Create-time mode is not enough: umask and an existing inode keep the old
/// mode. The mode is set with `fchmod` on the fd this call holds.
///
/// The parent is `fchmod`ed to `0700` only when its final component is
/// `asprey`. That is `/var/log/asprey` from `LogsDirectory=asprey`. A parent
/// such as `/tmp` is not a log directory, and chmod there would break the
/// machine. Empty parents and `/` are skipped.
///
/// The daemon is root, so no symlink anywhere in the path is followed unless
/// someone else could not have planted it (`/dev/stdout`). A regular file or a
/// pipe must belong to the daemon or to root: its owner can read it. The one
/// exception is what a `/proc` descriptor link names, which the caller opened.
/// A regular file with a second hard link is refused. Only a regular file is
/// `fchmod`ed: a device or a pipe keeps its mode. A pipe with no reader is an
/// error, not a wait.
pub fn open_private_event_log(path: &Path) -> Result<File, String> {
    open_log(path, link_trusted)
}

/// Whether to follow a link, from its owner and its directory's owner and mode.
type LinkTrust = fn(u32, u32, u32) -> bool;

/// [`open_private_event_log`] with the link rule chosen by the caller, so a
/// test can follow a link that it made itself.
fn open_log(path: &Path, trusted: LinkTrust) -> Result<File, String> {
    let shown = path.display();
    let parent = sealable_parent(path);
    let name = path
        .file_name()
        .ok_or_else(|| format!("open {shown}: the path does not name a file"))?;
    let (asked, dir, file, by_descriptor) =
        open_in_parent(path.parent(), name, parent.is_some(), trusted)
            .map_err(|err| format!("open {shown}: {err}"))?;

    if let Some(parent) = parent
        && parent.file_name().is_some_and(|name| name == "asprey")
    {
        let sealed =
            reopen_dir(&asked).map_err(|err| format!("open {}: {err}", parent.display()))?;
        fchmod(&sealed, 0o700, parent)?;
    }

    let meta = file
        .metadata()
        .map_err(|err| format!("stat {shown}: {err}"))?;
    if (meta.is_file() || meta.file_type().is_fifo())
        && !by_descriptor
        && !owner_trusted(meta.uid(), effective_uid())
    {
        return Err(format!("open {shown}: the file belongs to another user"));
    }
    if meta.is_file() {
        if meta.nlink() > 1 {
            return Err(format!(
                "open {shown}: the file has more than one hard link"
            ));
        }
        fchmod(&file, 0o600, path)?;
    }
    // Non-blocking was for the open alone.
    set_blocking(&file).map_err(|err| format!("fcntl {shown}: {err}"))?;

    if let Some(parent) = parent
        && !by_descriptor
    {
        reopen_dir(&dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|err| format!("fsync {}: {err}", parent.display()))?;
    }
    Ok(file)
}

fn sealable_parent(path: &Path) -> Option<&Path> {
    let parent = path.parent()?;
    if parent.as_os_str().is_empty() || parent == Path::new("/") {
        None
    } else {
        Some(parent)
    }
}

/// Walk `parent` one component at a time, holding each directory, so nothing
/// that was checked can be swapped before it is used. Then open `name` in it.
/// Returns the directory `parent` names, the directory that holds the file,
/// which differs when `name` is a link, the file, and whether a `/proc`
/// descriptor link led to it. Missing directories are made when `create` is set.
fn open_in_parent(
    parent: Option<&Path>,
    name: &OsStr,
    create: bool,
    trusted: LinkTrust,
) -> io::Result<(File, File, File, bool)> {
    let parent = parent.unwrap_or(Path::new(""));
    let start = if parent.is_absolute() { "/" } else { "." };
    let mut dir = open_at(None, OsStr::new(start), libc::O_PATH | libc::O_DIRECTORY)?;
    let mut rest: VecDeque<OsString> = components(parent);
    rest.push_back(name.to_os_string());
    let mut links = 0;
    let mut asked = None;
    while let Some(part) = rest.pop_front() {
        let last = rest.is_empty();
        // The first time only `name` is left, `dir` is what `parent` named.
        if last && asked.is_none() {
            asked = Some(dir.try_clone()?);
        }
        let entry = match open_at(Some(&dir), &part, libc::O_PATH | libc::O_NOFOLLOW) {
            Ok(entry) => Some(entry),
            Err(err) if err.kind() == io::ErrorKind::NotFound && last => None,
            Err(err) if err.kind() == io::ErrorKind::NotFound && create => {
                make_dir(&dir, &part)?;
                Some(open_at(Some(&dir), &part, libc::O_PATH | libc::O_NOFOLLOW)?)
            }
            Err(err) => return Err(err),
        };
        let meta = entry.as_ref().map(File::metadata).transpose()?;
        if let Some((link, meta)) = entry.as_ref().zip(meta.as_ref())
            && meta.file_type().is_symlink()
        {
            let holder = dir.metadata()?;
            if !trusted(meta.uid(), holder.uid(), holder.mode()) {
                return Err(Error::other(
                    "refusing to follow a symlink that is not root's",
                ));
            }
            links += 1;
            if links > MAX_LINKS {
                return Err(Error::from_raw_os_error(libc::ELOOP));
            }
            // A descriptor link such as `/proc/self/fd/1` can name a pipe,
            // which has no path. Only the kernel can follow it.
            if last && on_procfs(&dir)? {
                let file = open_at(Some(&dir), &part, LOG_FLAGS)?;
                return Ok((asked.map_or_else(|| dir.try_clone(), Ok)?, dir, file, true));
            }
            let target = read_link_of(link)?;
            if target.is_absolute() {
                dir = open_at(None, OsStr::new("/"), libc::O_PATH | libc::O_DIRECTORY)?;
            }
            for part in components(&target).into_iter().rev() {
                rest.push_front(part);
            }
        } else if last {
            let flags = LOG_FLAGS | libc::O_CREAT | libc::O_NOFOLLOW;
            let file = open_at(Some(&dir), &part, flags)?;
            return Ok((asked.map_or_else(|| dir.try_clone(), Ok)?, dir, file, false));
        } else {
            // Not a directory fails at the next step.
            dir = entry.ok_or_else(|| Error::from_raw_os_error(libc::ENOENT))?;
        }
    }
    Err(Error::other("the path does not name a file"))
}

/// Non-blocking so a pipe with no reader cannot stop the daemon.
const LOG_FLAGS: i32 = libc::O_WRONLY | libc::O_APPEND | libc::O_NOCTTY | libc::O_NONBLOCK;

/// The names in `path`. The root and `.` are left out, `..` is kept.
fn components(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|part| match part {
            std::path::Component::Normal(name) => Some(name.to_os_string()),
            std::path::Component::ParentDir => Some(OsString::from("..")),
            _ => None,
        })
        .collect()
}

fn c_name(name: &OsStr) -> io::Result<CString> {
    Ok(CString::new(name.as_bytes())?)
}

/// `openat` below `dir`, or below the working directory. A created file is
/// mode `0600`.
fn open_at(dir: Option<&File>, name: &OsStr, flags: i32) -> io::Result<File> {
    let name = c_name(name)?;
    let dir = dir.map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd);
    // SAFETY: a NUL-terminated name, and the mode `O_CREAT` reads.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC, 0o600) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: `fd` is a new descriptor that nothing else owns.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// A readable descriptor on a directory held with `O_PATH`.
fn reopen_dir(dir: &File) -> io::Result<File> {
    open_at(
        Some(dir),
        OsStr::new("."),
        libc::O_RDONLY | libc::O_DIRECTORY,
    )
}

fn make_dir(dir: &File, name: &OsStr) -> io::Result<()> {
    let name = c_name(name)?;
    // SAFETY: a live descriptor, a NUL-terminated name, and a mode.
    if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) } == 0 {
        return Ok(());
    }
    match Error::last_os_error() {
        err if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        err => Err(err),
    }
}

/// The target of the symlink that `link` holds with `O_PATH`.
fn read_link_of(link: &File) -> io::Result<PathBuf> {
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: an empty name reads the descriptor itself, into `buf.len()` bytes.
    let len = unsafe {
        libc::readlinkat(
            link.as_raw_fd(),
            c"".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let len = usize::try_from(len).map_err(|_| Error::last_os_error())?;
    buf.truncate(len);
    Ok(PathBuf::from(OsString::from_vec(buf)))
}

fn on_procfs(dir: &File) -> io::Result<bool> {
    // SAFETY: `statfs` is plain data, and the call fills it.
    let mut stats: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: a live descriptor and a valid pointer.
    if unsafe { libc::fstatfs(dir.as_raw_fd(), &mut stats) } != 0 {
        return Err(Error::last_os_error());
    }
    Ok(stats.f_type == libc::PROC_SUPER_MAGIC)
}

fn set_blocking(file: &File) -> io::Result<()> {
    let fd = file.as_raw_fd();
    // SAFETY: a live descriptor and integer arguments, in both calls.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

fn effective_uid() -> u32 {
    // SAFETY: takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

fn owner_trusted(owner: u32, daemon: u32) -> bool {
    owner == daemon || owner == 0
}

fn link_trusted(link_uid: u32, dir_uid: u32, dir_mode: u32) -> bool {
    link_uid == 0 && dir_uid == 0 && dir_mode & 0o022 == 0
}

fn fchmod(file: &File, mode: u32, what: &Path) -> Result<(), String> {
    file.set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(|err: Error| format!("fchmod {}: {err}", what.display()))
}

// `ts_ns` is the probe's monotonic stamp. Sort on it: the wall clock the
// logger prints can step. It is last so a reader can still match the verb.
pub fn format_denied_line(
    rule_suffix: &str,
    pid: u32,
    tid: u32,
    ppid: u32,
    comm: &str,
    ts_ns: u64,
) -> String {
    format!(
        "denied action=deny errno=ENOENT{rule_suffix} pid={pid} tid={tid} ppid={ppid} comm={comm} ts_ns={ts_ns}"
    )
}

pub fn format_enforced_line(pid: u32, tid: u32, ppid: u32, comm: &str, ts_ns: u64) -> String {
    format!(
        "enforced action=kill signal=KILL pid={pid} tid={tid} ppid={ppid} comm={comm} ts_ns={ts_ns}"
    )
}

pub fn format_enforced_fallback_line(
    reason: &str,
    pid: u32,
    tid: u32,
    ppid: u32,
    comm: &str,
    ts_ns: u64,
) -> String {
    format!(
        "enforced fallback=alert-only reason={reason} pid={pid} tid={tid} ppid={ppid} comm={comm} ts_ns={ts_ns}"
    )
}

#[allow(clippy::too_many_arguments)]
pub fn format_detection_line(
    severity: &str,
    alerts: &str,
    action: &str,
    access: &str,
    pid: u32,
    ppid: u32,
    comm: &str,
    ts_ns: u64,
) -> String {
    format!(
        "detection severity={severity} alerts={alerts} action={action} access={access} pid={pid} ppid={ppid} comm={comm} ts_ns={ts_ns}"
    )
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    use super::open_private_event_log;

    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn scratch() -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "asprey-channel-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn open_private_event_log_tightens_an_existing_0644_file_and_0755_asprey_dir() {
        let root = scratch();
        let dir = root.join("asprey");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.join("events.json");
        {
            let mut created = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o644)
                .open(&path)
                .unwrap();
            created.write_all(b"old\n").unwrap();
        }
        assert_eq!(mode_of(&path), 0o644);
        assert_eq!(mode_of(&dir), 0o755);

        let mut file = open_private_event_log(&path).unwrap();
        file.write_all(b"new\n").unwrap();
        drop(file);

        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(mode_of(&dir), 0o700);
        let mut body = String::new();
        fs::File::open(&path)
            .unwrap()
            .read_to_string(&mut body)
            .unwrap();
        assert_eq!(body, "old\nnew\n");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn open_private_event_log_does_not_chmod_a_parent_not_named_asprey() {
        let root = scratch();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let path = root.join("events.json");
        fs::write(&path, b"keep\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        let _file = open_private_event_log(&path).unwrap();

        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(mode_of(&root), 0o755);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn open_private_event_log_refuses_a_planted_symlink() {
        let root = scratch();
        let target = root.join("passwd");
        fs::write(&target, b"keep\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let link = root.join("events.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(open_private_event_log(&link).is_err());
        assert_eq!(mode_of(&target), 0o644);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn open_private_event_log_refuses_a_hard_linked_file() {
        let root = scratch();
        let target = root.join("passwd");
        fs::write(&target, b"keep\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let link = root.join("events.json");
        fs::hard_link(&target, &link).unwrap();

        assert!(open_private_event_log(&link).is_err());
        assert_eq!(mode_of(&target), 0o644);
        let _ = fs::remove_dir_all(&root);
    }

    /// Fails with a permission error if the device were `fchmod`ed, and as
    /// root it would leave the mode changed.
    #[test]
    fn open_private_event_log_leaves_a_device_alone() {
        let before = mode_of(Path::new("/dev/null"));
        open_private_event_log(Path::new("/dev/null")).unwrap();
        assert_eq!(mode_of(Path::new("/dev/null")), before);
    }

    fn mkfifo(path: &Path) {
        let name = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path and a mode.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    }

    #[test]
    fn open_private_event_log_refuses_a_planted_directory_link_higher_up() {
        let root = scratch();
        let secret = root.join("secret");
        fs::create_dir(&secret).unwrap();
        std::os::unix::fs::symlink(&secret, root.join("logs")).unwrap();

        for tail in ["events.json", "asprey/events.json"] {
            assert!(open_private_event_log(&root.join("logs").join(tail)).is_err());
        }
        assert_eq!(fs::read_dir(&secret).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn open_private_event_log_does_not_wait_for_a_fifo_reader() {
        let root = scratch();
        let path = root.join("events.json");
        mkfifo(&path);
        let (done, wait) = std::sync::mpsc::channel();
        let opened = path.clone();
        std::thread::spawn(move || done.send(open_private_event_log(&opened).is_err()));
        let refused = wait.recv_timeout(std::time::Duration::from_secs(2));
        // Lets a stuck open return.
        let _reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path);
        assert_eq!(refused, Ok(true));
        let _ = fs::remove_dir_all(&root);
    }

    /// Writes to a full pipe must wait, not fail.
    #[test]
    fn open_private_event_log_writes_to_its_own_fifo_in_blocking_mode() {
        let root = scratch();
        let path = root.join("events.json");
        mkfifo(&path);
        let _reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .unwrap();
        let file = open_private_event_log(&path).unwrap();
        // SAFETY: a live descriptor and a command with no argument.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(flags & libc::O_NONBLOCK, 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[ignore = "needs root"]
    fn open_private_event_log_refuses_another_users_file_and_fifo() {
        let root = scratch();
        let (file, fifo) = (root.join("events.json"), root.join("pipe"));
        fs::write(&file, b"").unwrap();
        mkfifo(&fifo);
        let _reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();
        for path in [&file, &fifo] {
            std::os::unix::fs::chown(path, Some(65534), None).unwrap();
            assert!(open_private_event_log(path).is_err(), "{path:?}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// The `/dev/stdout` case: the shell, not root, made the file or pipe.
    #[test]
    #[ignore = "needs root"]
    fn open_private_event_log_follows_a_descriptor_link_to_any_owner() {
        let root = scratch();
        let path = root.join("redirected");
        let held = fs::File::create(&path).unwrap();
        std::os::unix::fs::chown(&path, Some(65534), None).unwrap();
        let link = format!("/proc/self/fd/{}", held.as_raw_fd());
        let mut file = open_private_event_log(Path::new(&link)).unwrap();
        file.write_all(b"line\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "line\n");

        let (mut read, write) = std::io::pipe().unwrap();
        let link = format!("/proc/self/fd/{}", write.as_raw_fd());
        let mut file = open_private_event_log(Path::new(&link)).unwrap();
        file.write_all(b"line\n").unwrap();
        let mut got = [0; 5];
        read.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"line\n");
        let _ = fs::remove_dir_all(&root);
    }

    /// `asprey/events.json -> /dev/null` must not chmod `/dev`.
    #[test]
    fn a_followed_log_link_tightens_the_asked_directory_and_not_the_target() {
        let root = scratch();
        let (asked, target) = (root.join("asprey"), root.join("target"));
        for dir in [&asked, &target] {
            fs::create_dir(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = asked.join("events.json");
        std::os::unix::fs::symlink(target.join("events.log"), &path).unwrap();

        super::open_log(&path, |_, _, _| true).unwrap();

        assert_eq!(mode_of(&target), 0o755);
        assert_eq!(mode_of(&asked), 0o700);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn only_a_root_link_in_a_root_directory_is_followed() {
        use super::link_trusted;
        assert!(link_trusted(0, 0, 0o40755));
        assert!(!link_trusted(1000, 0, 0o40755));
        assert!(!link_trusted(0, 1000, 0o40755));
        assert!(!link_trusted(0, 0, 0o41777));
        assert!(!link_trusted(0, 0, 0o40775));
    }

    #[test]
    fn operator_lines_keep_class_pid_and_comm_and_omit_paths() {
        use super::{
            format_denied_line, format_detection_line, format_enforced_fallback_line,
            format_enforced_line,
        };

        let denied = format_denied_line(" rule=sensitive_components", 11, 11, 10, "bash", 7);
        let killed = format_enforced_line(11, 11, 10, "bash", 7);
        let fallback = format_enforced_fallback_line(
            "refusing_to_signal_a_protected_pid",
            11,
            11,
            10,
            "bash",
            7,
        );
        let detection =
            format_detection_line("high", "sensitive_path", "open", "read", 11, 10, "bash", 7);
        let bare = format_denied_line("", 11, 11, 10, "bash", 7);

        assert_eq!(
            denied,
            "denied action=deny errno=ENOENT rule=sensitive_components pid=11 tid=11 ppid=10 comm=bash ts_ns=7"
        );
        assert_eq!(
            killed,
            "enforced action=kill signal=KILL pid=11 tid=11 ppid=10 comm=bash ts_ns=7"
        );
        assert_eq!(
            fallback,
            "enforced fallback=alert-only reason=refusing_to_signal_a_protected_pid pid=11 tid=11 ppid=10 comm=bash ts_ns=7"
        );
        assert_eq!(
            detection,
            "detection severity=high alerts=sensitive_path action=open access=read pid=11 ppid=10 comm=bash ts_ns=7"
        );
        assert_eq!(
            bare,
            "denied action=deny errno=ENOENT pid=11 tid=11 ppid=10 comm=bash ts_ns=7"
        );
        for line in [&denied, &killed, &fallback, &detection, &bare] {
            assert!(!line.contains("target="), "{line}");
            assert!(!line.contains("ancestors="), "{line}");
            assert!(!line.contains("cwd="), "{line}");
        }
    }
}
