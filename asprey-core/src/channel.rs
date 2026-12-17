use std::fs::{DirBuilder, File, Metadata, OpenOptions};
use std::io::Error;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Open `path` for append and tighten the private channel.
///
/// Create-time mode is not enough: umask and an existing inode keep the old
/// mode. `set_permissions` is `fchmod` on the fd this call holds.
///
/// The parent is `fchmod`ed to `0700` only when its final component is
/// `asprey`. That is `/var/log/asprey` from `LogsDirectory=asprey`. A parent
/// such as `/tmp` is not a log directory, and chmod there would break the
/// machine. Empty parents and `/` are skipped.
///
/// The daemon is root, so a symlink is followed only when someone else could
/// not have planted it (`/dev/stdout`). A regular file with a second hard
/// link is refused. Only a regular file is `fchmod`ed: a device or a pipe
/// keeps its mode.
pub fn open_private_event_log(path: &Path) -> Result<File, String> {
    if let Some(parent) = sealable_parent(path) {
        if !parent.exists() {
            DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(parent)
                .map_err(|err| format!("create {}: {err}", parent.display()))?;
        }
        if parent.file_name().is_some_and(|name| name == "asprey") {
            let dir = OpenOptions::new()
                .read(true)
                .custom_flags(follow_flags(parent)? | libc::O_DIRECTORY)
                .open(parent)
                .map_err(|err| format!("open {}: {err}", parent.display()))?;
            fchmod(&dir, 0o700, parent)?;
        }
    }

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(follow_flags(path)? | libc::O_NOCTTY)
        .open(path)
        .map_err(|err| format!("open {}: {err}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|err| format!("stat {}: {err}", path.display()))?;
    if meta.is_file() {
        if meta.nlink() > 1 {
            return Err(format!(
                "open {}: the file has more than one hard link",
                path.display()
            ));
        }
        fchmod(&file, 0o600, path)?;
    }

    if let Some(parent) = sealable_parent(path) {
        let dir = File::open(parent).map_err(|err| format!("open {}: {err}", parent.display()))?;
        dir.sync_all()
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

/// `O_NOFOLLOW`, unless `path` is a symlink that only root could have made.
fn follow_flags(path: &Path) -> Result<i32, String> {
    let link: Metadata = match path.symlink_metadata() {
        Ok(meta) if meta.file_type().is_symlink() => meta,
        _ => return Ok(libc::O_NOFOLLOW),
    };
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let dir = dir
        .metadata()
        .map_err(|err| format!("stat {}: {err}", dir.display()))?;
    if link_trusted(link.uid(), dir.uid(), dir.mode()) {
        Ok(0)
    } else {
        Err(format!(
            "open {}: refusing to follow a symlink that is not root's",
            path.display()
        ))
    }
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
