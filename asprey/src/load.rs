//! Load the embedded eBPF object and attach the tracepoints.
//!
//! The LSM programs are loaded when a deny name will be inserted, or when the
//! `.env` prefix compare is armed. A flag-only run, and a run whose actions
//! are only `kill` or `log`, does not need BPF LSM. The programs stay in the
//! object either way; `Ebpf::load` does not verify a program until that
//! program's `load` is called.

use std::collections::{HashMap as StdHashMap, HashSet};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use asprey_common::{
    BTRFS_SUPER_MAGIC, Counters, DENY_KEY_LEN, InodeKey, MAX_DENY_INODES, MAX_TRACKED,
    StealthConfig, TrackedProc,
};
use asprey_core::{
    BtrfsOffsets, PinCandidate, PinReport, ProjectException, btrfs_offsets, held_first,
    insert_order, link_only_keys, new_hits, pin_list_sha256, retained_keys, stale_keys,
    superblock_dev, validate_deny_layout, validate_extended_layout,
};
use aya::maps::{Array, HashMap, MapData, PerCpuArray, PerCpuHashMap, RingBuf};
use aya::programs::{Lsm, TracePoint};
use aya::{Ebpf, EbpfLoader};

pub struct Probe {
    _ebpf: Ebpf,
    _links: Vec<aya::programs::trace_point::TracePointLinkId>,
    _lsm: Vec<aya::programs::lsm::LsmLinkId>,
    pub tracked: HashMap<MapData, u32, TrackedProc>,
    pub deny: HashMap<MapData, [u8; DENY_KEY_LEN], u8>,
    pub prefix_on: Array<MapData, u8>,
    pub inodes: HashMap<MapData, InodeKey, u8>,
    pub inode_hits: PerCpuHashMap<MapData, InodeKey, u64>,
    allow: HashMap<MapData, InodeKey, u8>,
    /// Keeps each excepted directory's inode number from being reused.
    allow_held: Vec<File>,
    /// The probe reads btrfs subvolume IDs, so the keys carry them.
    pub subvol_keys: bool,
    /// The pinned path behind each key, for the denial report.
    pub pinned: StdHashMap<InodeKey, String>,
    hits_seen: StdHashMap<InodeKey, u64>,
    /// An `O_PATH` descriptor for each pinned inode. It tells a renamed file
    /// from a deleted one, and keeps the inode number from being reused.
    held: StdHashMap<InodeKey, File>,
    /// Keys whose pinned path is gone while the file still exists.
    pub moved: HashSet<InodeKey>,
    /// Keys only ever pinned through a symlinked child. They are not retained.
    link_only: HashSet<InodeKey>,
    pub stealth: Array<MapData, StealthConfig>,
    pub stats: PerCpuArray<MapData, Counters>,
    pub events: RingBuf<MapData>,
    /// Optional tracepoints, by program name, split by whether they attached.
    pub optional_attached: Vec<&'static str>,
    pub optional_missing: Vec<&'static str>,
}

const PROBES: &[(&str, &str, &str)] = &[
    ("tp_fork", "sched", "sched_process_fork"),
    ("tp_exit", "sched", "sched_process_exit"),
    ("tp_exec", "syscalls", "sys_enter_execve"),
    ("tp_execat", "syscalls", "sys_enter_execveat"),
    ("tp_open", "syscalls", "sys_enter_openat"),
    ("tp_open2", "syscalls", "sys_enter_openat2"),
    ("tp_connect", "syscalls", "sys_enter_connect"),
];

const OPTIONAL_PROBES: &[(&str, &str, &str)] = &[
    ("tp_open_legacy", "syscalls", "sys_enter_open"),
    ("tp_open_handle", "syscalls", "sys_enter_open_by_handle_at"),
];

const LSM_PROBES: &[(&str, &str)] = &[
    ("lsm_open", "file_open"),
    ("lsm_perm", "file_permission"),
    ("lsm_getattr", "inode_getattr"),
    ("lsm_exec", "bprm_check_security"),
    ("lsm_conn", "socket_connect"),
    ("lsm_ptrace", "ptrace_access_check"),
    ("lsm_rename", "inode_rename"),
    ("lsm_link", "inode_link"),
    ("lsm_symlink", "inode_symlink"),
    ("lsm_unlink", "inode_unlink"),
    ("lsm_rmdir", "inode_rmdir"),
    ("lsm_create", "inode_create"),
    ("lsm_mknod", "inode_mknod"),
    ("lsm_mkdir", "inode_mkdir"),
    ("lsm_setattr", "inode_setattr"),
    ("lsm_task_alloc", "task_alloc"),
];

const STEALTH_LSM_PROBES: &[(&str, &str)] = &[
    ("lsm_open", "file_open"),
    ("lsm_getattr", "inode_getattr"),
    ("lsm_ptrace", "ptrace_access_check"),
];

pub fn load(attach_lsm: bool) -> anyhow::Result<Probe> {
    load_with(attach_lsm, read_btrfs_offsets(), MAX_TRACKED)
}

/// [`load`] with the btrfs offsets chosen by the caller. `None` keys every
/// inode with subvolume 0. `max_tracked` is [`MAX_TRACKED`] outside tests.
fn load_with(
    attach_lsm: bool,
    offsets: Option<BtrfsOffsets>,
    max_tracked: u32,
) -> anyhow::Result<Probe> {
    let stealth_lsm = if attach_lsm {
        require_bpf_lsm()?;
        let btf = std::fs::read("/sys/kernel/btf/vmlinux").map_err(|err| {
            anyhow::anyhow!(
                "read /sys/kernel/btf/vmlinux: {err}. Refusing to attach the deny hooks"
            )
        })?;
        validate_deny_layout(&btf).map_err(anyhow::Error::msg)?;
        validate_extended_layout(&btf).map_err(anyhow::Error::msg)?;
        true
    } else {
        bpf_lsm_ready()
    };
    bump_memlock();
    bump_nofile();
    let mut loader = EbpfLoader::new();
    loader.map_max_entries("PROC_STATE", max_tracked);
    let armed = u8::from(attach_lsm);
    loader.override_global("DENY_ARMED", &armed, true);
    if let Some(offsets) = &offsets {
        loader
            .override_global("SB_S_MAGIC_OFF", &offsets.s_magic, true)
            .override_global("BTRFS_VFS_INODE_OFF", &offsets.vfs_inode, true)
            .override_global("BTRFS_ROOT_OFF", &offsets.root, true)
            .override_global("BTRFS_ROOT_ID_OFF", &offsets.root_id, true);
    }
    let object = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/asprey"));
    let mut ebpf = loader.load(object).map_err(|err| {
        anyhow::anyhow!(
            "failed to load the eBPF object: {err}. asprey needs CAP_BPF, CAP_PERFMON, and CAP_SYS_ADMIN (usually root) and a kernel with BTF at /sys/kernel/btf/vmlinux. Nothing was attached"
        )
    })?;

    let mut links = Vec::with_capacity(PROBES.len());
    for (name, category, tracepoint) in PROBES {
        let program: &mut TracePoint = ebpf
            .program_mut(name)
            .ok_or_else(|| anyhow::anyhow!("eBPF program `{name}` is missing from the object"))?
            .try_into()
            .map_err(|err| anyhow::anyhow!("program `{name}` is not a tracepoint: {err}"))?;
        program.load().map_err(|err| {
            anyhow::anyhow!(
                "load probe `{name}`: {err}. The daemon did not stay attached. Needs root (CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN) and BTF"
            )
        })?;
        let link = program.attach(category, tracepoint).map_err(|err| {
            anyhow::anyhow!(
                "attach `{name}` to {category}/{tracepoint}: {err}. The daemon did not stay attached. Earlier probes from this process are released with the object. Check tracefs ({category}/{tracepoint}) and CAP_PERFMON"
            )
        })?;
        links.push(link);
    }

    let mut optional_attached = Vec::new();
    let mut optional_missing = Vec::new();
    for &(name, category, tracepoint) in OPTIONAL_PROBES {
        match attach_optional(&mut ebpf, name, category, tracepoint) {
            Ok(link) => {
                links.push(link);
                optional_attached.push(name);
            }
            Err(err) => {
                log::debug!("optional probe {name}: {err}");
                optional_missing.push(name);
            }
        }
    }

    let mut lsm_links = Vec::new();
    if attach_lsm {
        let btf = aya::Btf::from_sys_fs().map_err(|err| {
            anyhow::anyhow!("read vmlinux BTF: {err}. Refusing to attach the deny hooks")
        })?;
        for (name, hook) in LSM_PROBES {
            let program: &mut Lsm = ebpf
                .program_mut(name)
                .ok_or_else(|| anyhow::anyhow!("eBPF program `{name}` is missing from the object"))?
                .try_into()
                .map_err(|err| anyhow::anyhow!("program `{name}` is not an LSM hook: {err}"))?;
            program.load(hook, &btf).map_err(|err| {
                anyhow::anyhow!(
                    "load probe `{name}`: {err}. Refusing to attach. The daemon did not stay attached"
                )
            })?;
            let link = program.attach().map_err(|err| {
                anyhow::anyhow!(
                    "attach `{name}` to {hook}: {err}. Refusing to attach. Earlier probes from this process are released with the object"
                )
            })?;
            lsm_links.push(link);
        }
    } else if stealth_lsm {
        // Best effort, and only on a run that denies nothing. Say when a
        // hide did not attach: the run has no camouflage for that hook.
        match aya::Btf::from_sys_fs() {
            Ok(btf) => {
                for &(name, hook) in STEALTH_LSM_PROBES {
                    match attach_stealth(&mut ebpf, name, hook, &btf) {
                        Ok(link) => lsm_links.push(link),
                        Err(err) => log::warn!("stealth hook {name} not attached: {err}"),
                    }
                }
            }
            Err(err) => log::warn!("stealth hooks not attached: {err}"),
        }
    }

    let tracked = HashMap::try_from(
        ebpf.take_map("PROC_STATE")
            .ok_or_else(|| anyhow::anyhow!("PROC_STATE map missing"))?,
    )?;
    let deny = HashMap::try_from(
        ebpf.take_map("PATH_RULES")
            .ok_or_else(|| anyhow::anyhow!("PATH_RULES map missing"))?,
    )?;
    let prefix_on = Array::try_from(
        ebpf.take_map("PREFIX_ON")
            .ok_or_else(|| anyhow::anyhow!("PREFIX_ON map missing"))?,
    )?;
    let inodes = HashMap::try_from(
        ebpf.take_map("INODE_RULES")
            .ok_or_else(|| anyhow::anyhow!("INODE_RULES map missing"))?,
    )?;
    let inode_hits = PerCpuHashMap::try_from(
        ebpf.take_map("INODE_HITS")
            .ok_or_else(|| anyhow::anyhow!("INODE_HITS map missing"))?,
    )?;
    let allow = HashMap::try_from(
        ebpf.take_map("ALLOW_DIRS")
            .ok_or_else(|| anyhow::anyhow!("missing map ALLOW_DIRS"))?,
    )?;
    let stealth = Array::try_from(
        ebpf.take_map("STEALTH_CFG")
            .ok_or_else(|| anyhow::anyhow!("STEALTH_CFG map missing"))?,
    )?;
    let stats = PerCpuArray::try_from(
        ebpf.take_map("CPU_STATS")
            .ok_or_else(|| anyhow::anyhow!("CPU_STATS map missing"))?,
    )?;
    let events = RingBuf::try_from(
        ebpf.take_map("RING_EV")
            .ok_or_else(|| anyhow::anyhow!("RING_EV map missing"))?,
    )?;

    Ok(Probe {
        _ebpf: ebpf,
        _links: links,
        _lsm: lsm_links,
        tracked,
        deny,
        prefix_on,
        inodes,
        inode_hits,
        subvol_keys: offsets.is_some(),
        pinned: StdHashMap::new(),
        hits_seen: StdHashMap::new(),
        held: StdHashMap::new(),
        moved: HashSet::new(),
        link_only: HashSet::new(),
        allow,
        allow_held: Vec::new(),
        stealth,
        stats,
        events,
        optional_attached,
        optional_missing,
    })
}

fn attach_optional(
    ebpf: &mut Ebpf,
    name: &str,
    category: &str,
    tracepoint: &str,
) -> anyhow::Result<aya::programs::trace_point::TracePointLinkId> {
    let program: &mut TracePoint = ebpf
        .program_mut(name)
        .ok_or_else(|| anyhow::anyhow!("missing from the object"))?
        .try_into()?;
    program.load()?;
    Ok(program.attach(category, tracepoint)?)
}

fn attach_stealth(
    ebpf: &mut Ebpf,
    name: &str,
    hook: &str,
    btf: &aya::Btf,
) -> anyhow::Result<aya::programs::lsm::LsmLinkId> {
    let program: &mut Lsm = ebpf
        .program_mut(name)
        .ok_or_else(|| anyhow::anyhow!("missing from the object"))?
        .try_into()?;
    program.load(hook, btf)?;
    Ok(program.attach()?)
}

impl Probe {
    /// Some LSM hook that applies inode rules is attached.
    pub fn hooks_attached(&self) -> bool {
        !self._lsm.is_empty()
    }
}

pub fn set_stealth_pid(probe: &mut Probe, pid: u32) -> anyhow::Result<()> {
    set_stealth_slot(probe, 0, Some(pid))
}

pub fn set_stealth_tui_pid(probe: &mut Probe, pid: Option<u32>) -> anyhow::Result<()> {
    set_stealth_slot(probe, 1, pid)
}

fn set_stealth_slot(probe: &mut Probe, index: u32, pid: Option<u32>) -> anyhow::Result<()> {
    let mut cfg = StealthConfig {
        pid_ascii: [0u8; 16],
        pid_len: 0,
        _pad: [0u8; 3],
        proc_dev: proc_dev()?,
    };
    if let Some(pid) = pid {
        let text = pid.to_string();
        let bytes = text.as_bytes();
        if bytes.len() <= 15 {
            cfg.pid_ascii[..bytes.len()].copy_from_slice(bytes);
            cfg.pid_len = bytes.len() as u8;
        }
    }
    probe
        .stealth
        .set(index, cfg, 0)
        .map_err(|err| anyhow::anyhow!("set stealth pid slot {index}: {err}"))?;
    Ok(())
}

/// `s_dev` of `/proc`. The hide matches it, because the root dentry of that
/// filesystem is named `/` and not `proc`. procfs `stat` reports `s_dev`.
fn proc_dev() -> anyhow::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    let dev = std::fs::metadata("/proc")?.dev();
    Ok((libc::major(dev) << 20) | libc::minor(dev))
}

fn bpf_lsm_ready() -> bool {
    let Ok(text) = std::fs::read_to_string("/sys/kernel/security/lsm") else {
        return false;
    };
    if !text.split(',').any(|entry| entry.trim() == "bpf") {
        return false;
    }
    let Ok(btf) = std::fs::read("/sys/kernel/btf/vmlinux") else {
        return false;
    };
    validate_deny_layout(&btf).is_ok()
}

/// Arm the `.env` prefix compare. Value `1` enables it. `0` does not.
/// A failed update refuses to attach.
pub fn set_env_prefix_deny(probe: &mut Probe, enabled: bool) -> anyhow::Result<()> {
    let value = u8::from(enabled);
    probe
        .prefix_on
        .set(0, value, 0)
        .map_err(|err| anyhow::anyhow!("set PREFIX_ON: {err}. Refusing to attach"))
}

/// Insert deny names. A failed insert refuses to attach; the caller drops
/// `Probe` before the `/proc` scan, so the map is never used half-filled.
pub fn fill_deny(probe: &mut Probe, names: &[String]) -> anyhow::Result<usize> {
    let mut inserted = 0usize;
    for name in names {
        let bytes = name.as_bytes();
        if bytes.len() >= DENY_KEY_LEN {
            anyhow::bail!("deny name `{name}` does not fit the map key. Refusing to attach");
        }
        let mut key = [0u8; DENY_KEY_LEN];
        key[..bytes.len()].copy_from_slice(bytes);
        probe.deny.insert(key, 1u8, 0).map_err(|err| {
            anyhow::anyhow!("insert deny name `{name}`: {err}. Refusing to attach")
        })?;
        inserted += 1;
    }
    Ok(inserted)
}

/// Write `ALLOW_DIRS`, once, at attach. A directory that cannot be used is
/// skipped with a warning, which refuses more and never less. No symlink is
/// followed, so a path cannot be pointed at a wider directory.
pub fn fill_exceptions(probe: &mut Probe, exceptions: &[ProjectException]) -> anyhow::Result<()> {
    if exceptions.is_empty() {
        return Ok(());
    }
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|err| anyhow::anyhow!("read /proc/self/mountinfo: {err}. Refusing to attach"))?;
    for exception in exceptions {
        let path = exception.path.as_str();
        let skip = |why: &str| log::warn!("exception {path:?} not applied: {why}");
        let dir = match open_without_links(path) {
            Ok(dir) => dir,
            Err(err) => {
                skip(&err.to_string());
                continue;
            }
        };
        let Some((key, unsure, file)) = inode_key(&mountinfo, path, probe.subvol_keys) else {
            skip("its inode cannot be read");
            continue;
        };
        if unsure {
            skip("btrfs without a subvolume ID would also except other directories");
            continue;
        }
        if file.metadata()?.ino() != dir.metadata()?.ino() {
            skip("it changed while being read");
            continue;
        }
        probe
            .allow
            .insert(key, exception.bits(), 0)
            .map_err(|err| anyhow::anyhow!("insert exception: {err}. Refusing to attach"))?;
        probe.allow_held.push(file);
        log::info!(
            "exception path={path:?} names={}",
            exception.names.join(",")
        );
    }
    Ok(())
}

/// An `O_PATH` descriptor on the directory `path` names, with no symlink
/// anywhere in it.
fn open_without_links(path: &str) -> std::io::Result<File> {
    let path = CString::new(path)?;
    // SAFETY: `open_how` is plain integers, and zero is its default.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: a NUL-terminated path, and `how` with its own size.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path.as_ptr(),
            &how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a new descriptor that nothing else owns.
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

/// Result of one `INODE_RULES` fill.
pub struct InodeFill {
    pub inserted: usize,
    pub skipped: usize,
    pub dropped: usize,
    /// Keys removed because no pin produces them and the file is gone.
    pub removed: usize,
    /// Keys kept for a file that was renamed away from its pinned path.
    pub retained: usize,
    /// btrfs pins keyed without a subvolume ID. Each can also refuse a file
    /// with the same inode number in another subvolume.
    pub ambiguous: usize,
    pub sha256: String,
}

fn read_btrfs_offsets() -> Option<BtrfsOffsets> {
    let found = std::fs::read("/sys/kernel/btf/vmlinux")
        .map_err(|err| format!("read vmlinux BTF: {err}"))
        .and_then(|btf| {
            // The second file exists only when btrfs is a loaded module.
            btrfs_offsets(&btf, None).or_else(|err| {
                let module = std::fs::read("/sys/kernel/btf/btrfs").map_err(|_| err)?;
                btrfs_offsets(&btf, Some(&module))
            })
        });
    match found {
        Ok(offsets) => Some(offsets),
        Err(err) => {
            log::debug!("btrfs offsets: {err}");
            None
        }
    }
}

struct Identity {
    ino: u64,
    subvol: u64,
    btrfs: bool,
}

/// Inode number, subvolume ID, and whether the filesystem is btrfs.
/// Follows symlinks. `subvol` is 0 off btrfs or when `statx` has none.
fn identity(path: &Path) -> std::io::Result<Identity> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: both structs are plain integers, and both calls get a
    // NUL-terminated path and a buffer of the right type.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(path.as_ptr(), &mut fs) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut stat: libc::statx = unsafe { std::mem::zeroed() };
    let mask = libc::STATX_INO | libc::STATX_SUBVOL;
    if unsafe { libc::statx(libc::AT_FDCWD, path.as_ptr(), 0, mask, &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let btrfs = fs.f_type as u64 == BTRFS_SUPER_MAGIC;
    let subvol = if btrfs && stat.stx_mask & libc::STATX_SUBVOL != 0 {
        stat.stx_subvol
    } else {
        0
    };
    Ok(Identity {
        ino: stat.stx_ino,
        subvol,
        btrfs,
    })
}

/// The key the probe would build for `path`, whether it is ambiguous, and a
/// descriptor on that inode. The descriptor is opened first and the key is
/// read through it, so both name the same file.
fn inode_key(mountinfo: &str, path: &str, subvol_keys: bool) -> Option<(InodeKey, bool, File)> {
    let real = std::fs::canonicalize(path).ok()?;
    let dev = superblock_dev(mountinfo, real.to_str()?)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(&real)
        .ok()?;
    let through = format!("/proc/self/fd/{}", file.as_raw_fd());
    let found = identity(through.as_ref()).ok()?;
    let subvol = if subvol_keys { found.subvol } else { 0 };
    let key = InodeKey {
        dev,
        _pad: 0,
        ino: found.ino,
        subvol,
    };
    Some((key, found.btrfs && subvol == 0, file))
}

/// Make `INODE_RULES` match `report.insert`, plus as many of the files that
/// were pinned before and have since been renamed as still fit: remove the
/// other keys, then insert. A metadata miss is a race after `present_pins` and
/// counts as a skip. An error returns here and does not name the path. The
/// caller refuses to attach on startup. A refresh logs and keeps running.
pub fn fill_inodes(probe: &mut Probe, report: &PinReport) -> anyhow::Result<InodeFill> {
    let mut skipped = report.skipped;
    let mut ambiguous = 0usize;
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|err| anyhow::anyhow!("read /proc/self/mountinfo: {err}. Refusing to attach"))?;
    let listed: HashSet<&Path> = report.insert.iter().map(Path::new).collect();
    let mut firm = Vec::with_capacity(report.insert.len());
    let mut linked = Vec::new();
    let mut pinned = StdHashMap::new();
    let mut opened = StdHashMap::new();
    for path in &report.insert {
        let Some((key, unsure, file)) = inode_key(&mountinfo, path, probe.subvol_keys) else {
            skipped += 1;
            continue;
        };
        ambiguous += usize::from(unsure);
        let path_ref = Path::new(path);
        let child = path_ref.parent().is_some_and(|dir| listed.contains(dir));
        if child && path_ref.is_symlink() {
            linked.push(key);
        } else {
            firm.push(key);
        }
        pinned.entry(key).or_insert_with(|| path.clone());
        opened.insert(key, file);
    }
    let held: HashSet<InodeKey> = probe.held.keys().copied().collect();
    let link_only = link_only_keys(&linked, &firm, &held, &probe.link_only);
    held_first(&mut linked, &held);
    let planned: HashSet<InodeKey> = firm.iter().chain(&linked).copied().collect();
    let links: Vec<(InodeKey, u64)> = probe
        .held
        .iter()
        .map(|(key, file)| (*key, file.metadata().map_or(0, |meta| meta.nlink())))
        .collect();
    let mut retained = retained_keys(&links, &planned, &probe.link_only);
    let (order, over) = insert_order(&firm, &retained, &linked, MAX_DENY_INODES as usize);
    let keep: HashSet<InodeKey> = order.iter().copied().collect();
    retained.retain(|key| keep.contains(key));
    let in_map = probe
        .inodes
        .keys()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| anyhow::anyhow!("list deny inodes: {err}"))?;
    // Removal first, so a full map has room. Kept keys are never removed.
    let stale = stale_keys(&in_map, &keep);
    for key in &stale {
        probe
            .inodes
            .remove(key)
            .map_err(|err| anyhow::anyhow!("remove stale deny inode: {err}"))?;
        // Absent when the key was never refused.
        let _ = probe.inode_hits.remove(key);
        probe.hits_seen.remove(key);
    }
    for key in &order {
        probe
            .inodes
            .insert(key, 1u8, 0)
            .map_err(|err| anyhow::anyhow!("insert deny inode: {err}. Refusing to attach"))?;
    }
    // A key that did not fit is not held, so it cannot come back as renamed.
    opened.retain(|key, _| keep.contains(key));
    pinned.retain(|key, _| keep.contains(key));
    for key in &retained {
        if let Some(file) = probe.held.remove(key) {
            opened.insert(*key, file);
        }
        if let Some(path) = probe.pinned.get(key) {
            pinned.insert(*key, path.clone());
        }
    }
    probe.link_only = link_only;
    probe.held = opened;
    probe.pinned = pinned;
    probe.moved = retained.iter().copied().collect();
    Ok(InodeFill {
        inserted: order.len(),
        skipped,
        dropped: report.dropped + over,
        removed: stale.len(),
        retained: retained.len(),
        ambiguous,
        sha256: pin_list_sha256(&report.insert),
    })
}

/// Inode-rule refusals since the last call, with the pinned path of each.
pub fn inode_denials(probe: &mut Probe) -> anyhow::Result<Vec<(InodeKey, u64, String)>> {
    let mut totals = Vec::new();
    for entry in probe.inode_hits.iter() {
        let (key, per_cpu) = entry?;
        totals.push((key, per_cpu.iter().sum()));
    }
    Ok(new_hits(&mut probe.hits_seen, &totals)
        .into_iter()
        .map(|(key, count)| {
            let path = probe.pinned.get(&key).cloned().unwrap_or_default();
            (key, count, path)
        })
        .collect())
}

/// `stat` each path from a thread that is tracked for the length of the
/// call, so the hooks judge it as they would an agent. Returns the errors in
/// path order. The thread does nothing but those calls.
pub fn probe_as_tracked(
    probe: &mut Probe,
    paths: &[String],
) -> anyhow::Result<Vec<Option<std::io::Error>>> {
    run_as_tracked(
        &mut probe.tracked,
        |tracked, tid| {
            let entry = TrackedProc {
                root_tgid: tid,
                ppid: 0,
                starttime: 0,
                degraded: 0,
                _pad: [0; 7],
            };
            Ok(tracked.insert(tid, entry, 0)?)
        },
        // The exit probe removes the key too.
        |tracked, tid| {
            let _ = tracked.remove(&tid);
        },
        || {
            paths
                .iter()
                .map(|path| std::fs::metadata(path).err())
                .collect()
        },
    )
}

/// Run `work` on its own thread between `register` and `unregister` of its
/// thread id. When `register` fails, `work` does not run and the error is
/// returned.
fn run_as_tracked<M, T: Send>(
    table: &mut M,
    register: impl FnOnce(&mut M, u32) -> anyhow::Result<()>,
    unregister: impl FnOnce(&mut M, u32),
    work: impl FnOnce() -> T + Send,
) -> anyhow::Result<T> {
    use std::sync::mpsc::channel;
    std::thread::scope(|scope| {
        let (tid_out, tid_in) = channel();
        // Owned by this closure, so an early return drops it and the worker
        // stops waiting. The scope joins the worker before it returns.
        let (go_out, go_in) = channel::<()>();
        let worker = scope.spawn(move || {
            // SAFETY: gettid has no arguments and cannot fail.
            let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
            if tid_out.send(tid).is_err() || go_in.recv().is_err() {
                return None;
            }
            Some(work())
        });
        let tid = tid_in.recv()?;
        register(table, tid)?;
        let sent = go_out.send(());
        let out = worker.join();
        unregister(table, tid);
        sent?;
        out.map_err(|_| anyhow::anyhow!("self-check thread panicked"))?
            .ok_or_else(|| anyhow::anyhow!("self-check thread did not run"))
    })
}

/// Copy the planned paths, then append one level of children of directories.
/// A child is not required and is not walked. A path already in the list is
/// not appended again. Explicit paths stay ahead of that tail.
pub fn expand_pin_dirs(candidates: &[PinCandidate]) -> Vec<PinCandidate> {
    let mut expanded = candidates.to_vec();
    let mut seen: std::collections::HashSet<String> = candidates
        .iter()
        .map(|candidate| candidate.path.clone())
        .collect();
    // Appended last, so the cap drops these before any real child.
    let mut links = Vec::new();
    for candidate in candidates {
        let path = std::path::Path::new(&candidate.path);
        let Ok(meta) = std::fs::metadata(path) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(path) else {
            continue;
        };
        for entry in entries.flatten() {
            let child_path = entry.path();
            let Some(child) = child_path.to_str() else {
                continue;
            };
            let owned = child.to_string();
            if !seen.insert(owned.clone()) {
                continue;
            }
            let into = if entry.file_type().is_ok_and(|kind| kind.is_symlink()) {
                &mut links
            } else {
                &mut expanded
            };
            into.push(PinCandidate {
                path: owned,
                required: false,
            });
        }
    }
    expanded.append(&mut links);
    expanded
}

/// Paths whose `metadata` succeeds, in candidate order.
pub fn present_pins(candidates: &[PinCandidate]) -> Vec<String> {
    candidates
        .iter()
        .filter(|candidate| std::fs::metadata(&candidate.path).is_ok())
        .map(|candidate| candidate.path.clone())
        .collect()
}

fn require_bpf_lsm() -> anyhow::Result<()> {
    let text = std::fs::read_to_string("/sys/kernel/security/lsm").map_err(|err| {
        anyhow::anyhow!(
            "read /sys/kernel/security/lsm: {err}. BPF LSM `bpf` is required to deny a path. Refusing to attach"
        )
    })?;
    let present = text.split(',').any(|entry| entry.trim() == "bpf");
    if !present {
        anyhow::bail!("BPF LSM `bpf` is not in /sys/kernel/security/lsm. Refusing to attach");
    }
    Ok(())
}

pub fn sum_counters(stats: &PerCpuArray<MapData, Counters>) -> anyhow::Result<Counters> {
    let values = stats.get(&0, 0)?;
    let mut total = Counters {
        emitted: 0,
        dropped: 0,
        map_full: 0,
        walk_cap: 0,
        path_fault: 0,
        read_denied: 0,
    };
    for cpu in values.iter() {
        total.emitted = total.emitted.wrapping_add(cpu.emitted);
        total.dropped = total.dropped.wrapping_add(cpu.dropped);
        total.map_full = total.map_full.wrapping_add(cpu.map_full);
        total.walk_cap = total.walk_cap.wrapping_add(cpu.walk_cap);
        total.path_fault = total.path_fault.wrapping_add(cpu.path_fault);
        total.read_denied = total.read_denied.wrapping_add(cpu.read_denied);
    }
    Ok(total)
}

/// One descriptor per pinned inode needs more than the usual soft limit.
fn bump_nofile() {
    const WANT: libc::rlim_t = 8192;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: both calls get a valid pointer to one `rlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 || limit.rlim_cur >= WANT {
        return;
    }
    limit.rlim_cur = WANT;
    limit.rlim_max = limit.rlim_max.max(WANT);
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
        log::warn!(
            "setrlimit(RLIMIT_NOFILE) failed: {}",
            std::io::Error::last_os_error()
        );
    }
}

fn bump_memlock() {
    let limit = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) };
    if rc != 0 {
        log::debug!(
            "setrlimit(RLIMIT_MEMLOCK) failed: {}",
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(test)]
mod btrfs_tests {
    use super::*;

    /// Plan `path` alone. Returns the keys in the map and how many of them are
    /// retained.
    fn pin(probe: &mut Probe, path: &str) -> (usize, usize) {
        let report = PinReport {
            insert: vec![path.to_string()],
            skipped: 0,
            dropped: 0,
            missing_required: false,
        };
        let fill = fill_inodes(probe, &report).unwrap();
        (fill.inserted, fill.retained)
    }

    /// Whether a tracked thread is refused each path.
    fn refused(probe: &mut Probe, paths: &[&String]) -> Vec<bool> {
        let paths: Vec<String> = paths.iter().map(|path| path.to_string()).collect();
        probe_as_tracked(probe, &paths)
            .unwrap()
            .iter()
            .map(Option::is_some)
            .collect()
    }

    /// Needs root, BPF LSM, and two btrfs subvolumes holding a file with the
    /// same inode number. `scripts/btrfs-subvol-test.sh` makes them.
    #[test]
    #[ignore = "run scripts/btrfs-subvol-test.sh"]
    fn a_pin_does_not_reach_into_another_subvolume() {
        let var = |name: &str| std::env::var(name).expect(name);
        let pinned = var("ASPREY_PINNED");
        let other = var("ASPREY_OTHER");
        let parent = |path: &String| {
            let dir = Path::new(path).parent().unwrap();
            dir.to_str().unwrap().to_string()
        };
        let cases = [(&pinned, &other), (&parent(&pinned), &parent(&other))];
        for (pinned, other) in cases {
            let (a, b) = (identity(pinned.as_ref()), identity(other.as_ref()));
            let (a, b) = (a.unwrap(), b.unwrap());
            assert_eq!(a.ino, b.ino, "the fixture needs equal inode numbers");
            assert_ne!(a.subvol, b.subvol);

            // Without subvolume IDs the other file is refused too: the bug.
            let mut probe = load_with(true, None, MAX_TRACKED).unwrap();
            assert_eq!(pin(&mut probe, pinned), (1, 0));
            assert_eq!(refused(&mut probe, &[pinned, other]), [true, true]);
            drop(probe);

            let mut probe = load(true).unwrap();
            assert!(probe.subvol_keys, "no btrfs offsets in vmlinux BTF");
            assert_eq!(pin(&mut probe, pinned), (1, 0));
            assert_eq!(refused(&mut probe, &[pinned, other]), [true, false]);
            let denials = inode_denials(&mut probe).unwrap();
            assert_eq!(denials.len(), 1);
            assert_eq!(&denials[0].2, pinned);

            // A file that still exists stays refused when its pin goes away.
            assert_eq!(pin(&mut probe, other), (2, 1));
            assert_eq!(refused(&mut probe, &[pinned, other]), [true, true]);
        }
    }
}

#[cfg(test)]
mod tracked_thread_tests {
    use super::run_as_tracked;

    /// A full task map refuses the insert. That must be an error, not a wait.
    #[test]
    fn a_refused_registration_returns_instead_of_hanging() {
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let out = run_as_tracked(&mut (), |_, _| anyhow::bail!("map full"), |_, _| {}, || ());
            done.send(out.map_err(|err| err.to_string()))
        });
        let out = wait.recv_timeout(std::time::Duration::from_secs(5));
        assert_eq!(out, Ok(Err("map full".to_string())));
    }
}

#[cfg(test)]
mod expand_tests {
    use super::*;

    /// Anyone who can write a pinned directory chooses where its links point,
    /// so they must not push real files past the cap.
    #[test]
    fn symlinked_children_come_after_every_real_child() {
        let root = std::env::temp_dir().join(format!("asprey-expand-{}", std::process::id()));
        let (first, second) = (root.join("first"), root.join("second"));
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        std::fs::write(root.join("target"), "").unwrap();
        std::os::unix::fs::symlink(root.join("target"), first.join("link")).unwrap();
        std::fs::write(second.join("real"), "").unwrap();
        let candidates: Vec<PinCandidate> = [&first, &second]
            .iter()
            .map(|dir| PinCandidate {
                path: dir.to_str().unwrap().to_string(),
                required: false,
            })
            .collect();
        let paths: Vec<String> = expand_pin_dirs(&candidates)
            .into_iter()
            .map(|candidate| candidate.path)
            .collect();
        std::fs::remove_dir_all(&root).unwrap();
        let at = |end: &str| paths.iter().position(|path| path.ends_with(end)).unwrap();
        assert!(at("second/real") < at("first/link"), "{paths:?}");
    }
}

#[cfg(test)]
mod rename_tests {
    use super::*;

    fn fill(probe: &mut Probe, paths: &[&str]) -> InodeFill {
        let report = PinReport {
            insert: paths.iter().map(|path| path.to_string()).collect(),
            skipped: 0,
            dropped: 0,
            missing_required: false,
        };
        fill_inodes(probe, &report).unwrap()
    }

    /// Run `work` on a thread that the hooks treat as an agent.
    fn as_tracked<T: Send>(probe: &mut Probe, work: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|scope| {
            let (tid_out, tid_in) = std::sync::mpsc::channel();
            let (go_out, go_in) = std::sync::mpsc::channel::<()>();
            let worker = scope.spawn(move || {
                // SAFETY: gettid has no arguments and cannot fail.
                let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
                tid_out.send(tid).unwrap();
                go_in.recv().unwrap();
                work()
            });
            let tid = tid_in.recv().unwrap();
            let entry = TrackedProc {
                root_tgid: tid,
                ppid: 0,
                starttime: 0,
                degraded: 0,
                _pad: [0; 7],
            };
            probe.tracked.insert(tid, entry, 0).unwrap();
            go_out.send(()).unwrap();
            let out = worker.join().unwrap();
            let _ = probe.tracked.remove(&tid);
            out
        })
    }

    /// Needs root and BPF LSM. A name too long for a rule key still has the
    /// prefix.
    #[test]
    #[ignore = "needs root and BPF LSM"]
    fn a_long_env_name_is_refused() {
        let dir = std::env::temp_dir().join(format!("asprey-env-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let long = dir.join(".env.production.local.backup-2026-12-17");
        let other = dir.join(".environment.production.local.backup-2026");
        std::fs::write(&long, b"x").unwrap();
        std::fs::write(&other, b"x").unwrap();

        let mut probe = load(true).unwrap();
        set_env_prefix_deny(&mut probe, true).unwrap();
        let refused = as_tracked(&mut probe, || {
            [&long, &other].map(|path| std::fs::File::open(path).is_err())
        });
        assert_eq!(refused, [true, false]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Needs root and BPF LSM. A map of two: the agent and one child.
    #[test]
    #[ignore = "needs root and BPF LSM"]
    fn a_full_map_fails_the_fork_and_not_the_hooks() {
        let mut probe = load_with(true, None, 2).unwrap();
        let (first, second) = as_tracked(&mut probe, || {
            let (stop, wait) = std::sync::mpsc::channel::<()>();
            let child = std::thread::Builder::new().spawn(move || wait.recv());
            let second = std::thread::Builder::new().spawn(|| ()).map(|_| ());
            let first = child.map(|child| {
                let _ = stop.send(());
                let _ = child.join();
            });
            (first, second)
        });
        assert!(first.is_ok(), "{first:?}");
        assert_eq!(second.unwrap_err().raw_os_error(), Some(libc::EAGAIN));
        assert!(sum_counters(&probe.stats).unwrap().map_full > 0);
    }

    /// Needs root and BPF LSM. Stealth hooks only, as on an observe-only run.
    #[test]
    #[ignore = "needs root and BPF LSM"]
    fn a_degraded_task_keeps_its_files_when_nothing_is_denied() {
        for (attach_lsm, refused) in [(false, false), (true, true)] {
            let mut probe = load(attach_lsm).unwrap();
            let out = run_as_tracked(
                &mut probe.tracked,
                |tracked, tid| {
                    let entry = TrackedProc {
                        root_tgid: tid,
                        ppid: 0,
                        starttime: 0,
                        degraded: 1,
                        _pad: [0; 7],
                    };
                    Ok(tracked.insert(tid, entry, 0)?)
                },
                |tracked, tid| {
                    let _ = tracked.remove(&tid);
                },
                || std::fs::File::open("/etc/hostname").is_err(),
            );
            assert_eq!(out.unwrap(), refused, "attach_lsm={attach_lsm}");
        }
    }

    /// Every way to change `path` without opening an existing file, then
    /// whether each was refused.
    fn changes(dir: &Path, file: &str, subdir: &str, new: &str) -> [bool; 7] {
        use std::os::unix::fs::PermissionsExt;
        let c_path = |name: &str| CString::new(dir.join(name).as_os_str().as_bytes()).unwrap();
        [
            // SAFETY: NUL-terminated paths and plain arguments.
            unsafe { libc::truncate(c_path(file).as_ptr(), 0) } != 0,
            std::fs::set_permissions(dir.join(file), std::fs::Permissions::from_mode(0o644))
                .is_err(),
            std::fs::remove_file(dir.join(file)).is_err(),
            std::fs::remove_dir(dir.join(subdir)).is_err(),
            std::fs::File::create(dir.join(new)).is_err(),
            std::fs::create_dir(dir.join(format!("{new}.d"))).is_err(),
            // SAFETY: as above.
            unsafe { libc::mkfifo(c_path(&format!("{new}.pipe")).as_ptr(), 0o600) } != 0,
        ]
    }

    /// Needs root and BPF LSM. `app` is excepted for `.env`, `other` is not.
    #[test]
    #[ignore = "needs root and BPF LSM"]
    fn an_exception_opens_env_files_in_one_project_only() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("asprey-allow-{}", std::process::id()));
        let dir = dir.as_path();
        let at = |name: &str| dir.join(name);
        for name in ["app/.ssh", "app/sub", "other/proj"] {
            std::fs::create_dir_all(at(name)).unwrap();
        }
        for name in [
            "app/.ssh/.env",
            "other/.env",
            "other/proj/.env",
            "app/credentials",
        ] {
            std::fs::write(at(name), b"x").unwrap();
        }
        symlink(at("other/.env"), at("app/sub/.env")).unwrap();

        let mut probe = load(true).unwrap();
        set_env_prefix_deny(&mut probe, true).unwrap();
        let names = [".ssh", ".envrc", "credentials"].map(str::to_string);
        fill_deny(&mut probe, &names).unwrap();
        let exception = ProjectException {
            path: at("app").to_str().unwrap().to_string(),
            names: vec![".env".to_string()],
        };
        fill_exceptions(&mut probe, &[exception]).unwrap();

        let results = as_tracked(&mut probe, || {
            let write = |name: &str| std::fs::write(at(name), b"x").is_ok();
            let read = |name: &str| std::fs::read(at(name)).is_ok();
            let rename = |from: &str, to: &str| std::fs::rename(at(from), at(to)).is_ok();
            let link = |from: &str, to: &str| std::fs::hard_link(at(from), at(to)).is_ok();
            let allowed = [
                ("create", write("app/.env")),
                ("read", read("app/.env")),
                ("nested", write("app/sub/.env.local")),
                (
                    "atomic write",
                    write("app/tmp") && rename("app/tmp", "app/.env"),
                ),
            ];
            let refused = [
                ("outside", read("other/.env")),
                ("create outside", write("other/.env.new")),
                ("ssh inside", read("app/.ssh/.env")),
                ("credential inside", read("app/credentials")),
                ("envrc", write("app/.envrc")),
                ("symlink out", read("app/sub/.env")),
                ("rename out", rename("app/.env", "other/leak")),
                ("rename to plain", rename("app/.env", "app/plain")),
                ("link to plain", link("app/.env", "other/leak2")),
                ("link in", link("other/.env", "app/.env.stolen")),
                ("rename in", rename("other/.env", "app/.env.stolen")),
                ("directory in", rename("other/proj", "app/proj")),
                ("move project", rename("app", "moved")),
            ];
            let deleted = std::fs::remove_file(at("app/.env")).is_ok();
            (allowed, refused, deleted)
        });
        let (allowed, refused, deleted) = results;
        for (what, ok) in allowed {
            assert!(ok, "should be allowed: {what}");
        }
        for (what, ok) in refused {
            assert!(!ok, "should be refused: {what}");
        }
        assert!(deleted);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Needs root and BPF LSM.
    #[test]
    #[ignore = "needs root and BPF LSM"]
    fn a_protected_entry_cannot_be_changed_deleted_or_created() {
        let dir = std::env::temp_dir().join(format!("asprey-change-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("vault")).unwrap();
        for name in [".env", "plain"] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        for name in [".env.dir", "plain.dir"] {
            std::fs::create_dir(dir.join(name)).unwrap();
        }
        let vault = dir.join("vault");

        let mut probe = load(true).unwrap();
        set_env_prefix_deny(&mut probe, true).unwrap();
        fill(&mut probe, &[vault.to_str().unwrap()]);

        let (protected, ordinary, pinned) = as_tracked(&mut probe, || {
            (
                changes(&dir, ".env", ".env.dir", ".env.new"),
                changes(&dir, "plain", "plain.dir", "plain.new"),
                std::fs::File::create(vault.join("added")).is_err(),
            )
        });
        assert_eq!(protected, [true; 7]);
        assert_eq!(ordinary, [false; 7]);
        assert!(pinned);
        // Refused before it was made, not after.
        assert!(!dir.join(".env.new").exists() && !vault.join("added").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Needs root and BPF LSM. The thread itself is not tracked, as one
    /// without a key is not after its leader has exited.
    #[test]
    #[ignore = "needs root and BPF LSM"]
    fn an_exiting_thread_frees_its_reservation_although_untracked() {
        let mut probe = load(true).unwrap();
        let reserved = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    // SAFETY: gettid has no arguments and cannot fail.
                    let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
                    let reserved = tid | asprey_common::PENDING_FORK_BIT;
                    let entry = TrackedProc {
                        root_tgid: tid,
                        ppid: 0,
                        starttime: 0,
                        degraded: 0,
                        _pad: [0; 7],
                    };
                    probe.tracked.insert(reserved, entry, 0).unwrap();
                    reserved
                })
                .join()
                .unwrap()
        });
        // `join` can return just before the exit tracepoint has run.
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(probe.tracked.get(&reserved, 0).is_err());
    }

    /// Needs root and BPF LSM.
    #[test]
    #[ignore = "needs root and BPF LSM"]
    fn a_protected_file_cannot_be_renamed_into_reach() {
        let dir = std::env::temp_dir().join(format!("asprey-rename-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("vault")).unwrap();
        let at = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let (secret, env, plain) = (at("vault/secret"), at(".env"), at("plain"));
        for path in [&secret, &env, &plain] {
            std::fs::write(path, b"x").unwrap();
        }

        let mut probe = load(true).unwrap();
        set_env_prefix_deny(&mut probe, true).unwrap();
        fill(&mut probe, &[&secret]);

        let moved = at("moved");
        let results = as_tracked(&mut probe, || {
            [
                std::fs::rename(&secret, &moved).is_err(),
                std::fs::hard_link(&secret, &moved).is_err(),
                std::fs::rename(&env, at("env-copy")).is_err(),
                std::fs::hard_link(&env, at("env-link")).is_err(),
                std::fs::rename(&plain, at("plain-moved")).is_err(),
            ]
        });
        assert_eq!(results, [true, true, true, true, false]);

        // Nor may the agent's own file take a protected name.
        std::fs::write(&plain, b"x").unwrap();
        let results = as_tracked(&mut probe, || {
            [
                std::fs::rename(&plain, &secret).is_err(),
                std::fs::rename(&plain, &env).is_err(),
                std::fs::hard_link(&plain, at(".env.new")).is_err(),
                std::os::unix::fs::symlink(&plain, at(".env.link")).is_err(),
                std::os::unix::fs::symlink(&plain, at("plain-link")).is_err(),
            ]
        });
        assert_eq!(results, [true, true, true, true, false]);

        // Someone untracked moves the parent directory. The pin follows.
        std::fs::rename(at("vault"), at("elsewhere")).unwrap();
        assert_eq!(fill(&mut probe, &[]).retained, 1);
        let renamed = at("elsewhere/secret");
        assert!(as_tracked(&mut probe, || std::fs::File::open(&renamed).is_err()));

        // A deleted file loses its key.
        std::fs::remove_file(&renamed).unwrap();
        let after = fill(&mut probe, &[]);
        assert_eq!((after.retained, after.removed), (0, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A directory with a `.env` and an ordinary file, `.env` denied by prefix.
    fn env_dir(tag: &str) -> (std::path::PathBuf, Probe) {
        let dir = std::env::temp_dir().join(format!("asprey-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".env"), b"secret").unwrap();
        std::fs::write(dir.join("plain"), b"plain").unwrap();
        let mut probe = load(true).unwrap();
        set_env_prefix_deny(&mut probe, true).unwrap();
        (dir, probe)
    }

    /// Needs root and BPF LSM. The descriptor was opened before the task was
    /// tracked, so `file_open` never judged it.
    #[test]
    #[ignore = "needs root and BPF LSM"]
    fn an_inherited_descriptor_is_refused_when_read() {
        use std::io::Read;
        use std::os::unix::process::CommandExt;
        let (dir, mut probe) = env_dir("fd-inherit");
        let before = sum_counters(&probe.stats).unwrap().read_denied;
        let secret = std::fs::File::open(dir.join(".env")).unwrap();
        let plain = std::fs::File::open(dir.join("plain")).unwrap();

        let read = |mut file: &std::fs::File| {
            let mut text = String::new();
            file.read_to_string(&mut text).map(|_| text)
        };
        // Untracked: the same descriptor reads.
        assert_eq!(read(&secret).unwrap(), "secret");
        std::io::Seek::rewind(&mut &secret).unwrap();

        let (tracked_secret, tracked_plain) =
            as_tracked(&mut probe, || (read(&secret), read(&plain)));
        assert!(tracked_secret.is_err(), "{tracked_secret:?}");
        assert_eq!(tracked_plain.unwrap(), "plain");

        // Across exec: a tracked child inherits the descriptor as fd 3.
        let raw = std::os::fd::AsRawFd::as_raw_fd(&secret);
        let status = as_tracked(&mut probe, || {
            let mut command = std::process::Command::new("/bin/sh");
            command.args(["-c", "cat <&3 >/dev/null"]);
            // SAFETY: dup2 is async-signal-safe.
            unsafe {
                command.pre_exec(move || {
                    if libc::dup2(raw, 3) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            command.status().unwrap()
        });
        assert!(!status.success(), "the child read the secret");
        assert!(sum_counters(&probe.stats).unwrap().read_denied > before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Needs root and BPF LSM. An untracked process opens the file and hands
    /// the descriptor over a unix socket.
    #[test]
    #[ignore = "needs root and BPF LSM"]
    fn a_descriptor_passed_over_a_socket_is_refused() {
        use std::io::Read;
        use std::os::fd::{AsRawFd, FromRawFd};
        let (dir, mut probe) = env_dir("fd-pass");
        let secret = std::fs::File::open(dir.join(".env")).unwrap();
        let (left, right) = std::os::unix::net::UnixStream::pair().unwrap();

        // SAFETY: a one-byte payload and one descriptor in the control data.
        unsafe {
            let mut byte = 0u8;
            let mut iov = libc::iovec {
                iov_base: (&mut byte as *mut u8).cast(),
                iov_len: 1,
            };
            let mut control = [0u8; 64];
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(4) as _;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(4) as _;
            *(libc::CMSG_DATA(cmsg) as *mut i32) = secret.as_raw_fd();
            assert_eq!(libc::sendmsg(left.as_raw_fd(), &msg, 0), 1);
        }

        let refused = as_tracked(&mut probe, || {
            // SAFETY: as above, receiving into a zeroed header.
            let received = unsafe {
                let mut byte = 0u8;
                let mut iov = libc::iovec {
                    iov_base: (&mut byte as *mut u8).cast(),
                    iov_len: 1,
                };
                let mut control = [0u8; 64];
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_iov = &mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = control.as_mut_ptr().cast();
                msg.msg_controllen = control.len() as _;
                assert_eq!(libc::recvmsg(right.as_raw_fd(), &mut msg, 0), 1);
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                assert!(!cmsg.is_null());
                std::fs::File::from_raw_fd(*(libc::CMSG_DATA(cmsg) as *const i32))
            };
            let mut text = String::new();
            (&received).read_to_string(&mut text).is_err()
        });
        assert!(refused);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Needs root and BPF LSM. The cost of the hook on a tracked `read` loop,
    /// printed and not asserted. Run with `--nocapture`.
    #[test]
    #[ignore = "needs root and BPF LSM, prints a timing"]
    fn bench_tracked_read_loop() {
        use std::os::unix::fs::FileExt;
        const N: u32 = 200_000;
        let (dir, mut probe) = env_dir("fd-bench");
        let file = std::fs::File::open(dir.join("plain")).unwrap();
        let spin = || {
            let mut byte = [0u8; 1];
            let start = std::time::Instant::now();
            for _ in 0..N {
                file.read_at(&mut byte, 0).unwrap();
            }
            start.elapsed().as_nanos() / u128::from(N)
        };
        let untracked = spin();
        let tracked = as_tracked(&mut probe, spin);
        println!("read ns/call: untracked={untracked} tracked={tracked}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
