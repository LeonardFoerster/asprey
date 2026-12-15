use std::fs::{DirBuilder, File, OpenOptions};
use std::io::Error;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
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
            let dir =
                File::open(parent).map_err(|err| format!("open {}: {err}", parent.display()))?;
            fchmod(&dir, 0o700, parent)?;
        }
    }

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| format!("open {}: {err}", path.display()))?;
    fchmod(&file, 0o600, path)?;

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

fn fchmod(file: &File, mode: u32, what: &Path) -> Result<(), String> {
    file.set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(|err: Error| format!("fchmod {}: {err}", what.display()))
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
}
