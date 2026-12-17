//! Load the embedded eBPF object and attach the tracepoints.
//!
//! The LSM programs are loaded when a deny name will be inserted, or when the
//! `.env` prefix compare is armed. A flag-only run, and a run whose actions
//! are only `kill` or `log`, does not need BPF LSM. The programs stay in the
//! object either way; `Ebpf::load` does not verify a program until that
//! program's `load` is called.

use std::collections::{HashMap as StdHashMap, HashSet};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use asprey_common::{
    BTRFS_SUPER_MAGIC, Counters, DENY_KEY_LEN, InodeKey, StealthConfig, TrackedProc,
};
use asprey_core::{
    BtrfsOffsets, PinCandidate, PinReport, btrfs_offsets, new_hits, pin_list_sha256, stale_keys,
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
    /// The probe reads btrfs subvolume IDs, so the keys carry them.
    pub subvol_keys: bool,
    /// The pinned path behind each key, for the denial report.
    pub pinned: StdHashMap<InodeKey, String>,
    hits_seen: StdHashMap<InodeKey, u64>,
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
    ("lsm_getattr", "inode_getattr"),
    ("lsm_exec", "bprm_check_security"),
    ("lsm_conn", "socket_connect"),
    ("lsm_ptrace", "ptrace_access_check"),
];

const STEALTH_LSM_PROBES: &[(&str, &str)] = &[
    ("lsm_open", "file_open"),
    ("lsm_getattr", "inode_getattr"),
    ("lsm_ptrace", "ptrace_access_check"),
];

pub fn load(attach_lsm: bool) -> anyhow::Result<Probe> {
    load_with(attach_lsm, read_btrfs_offsets())
}

/// [`load`] with the btrfs offsets chosen by the caller. `None` keys every
/// inode with subvolume 0.
fn load_with(attach_lsm: bool, offsets: Option<BtrfsOffsets>) -> anyhow::Result<Probe> {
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
    let mut loader = EbpfLoader::new();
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

/// Result of one `INODE_RULES` fill.
pub struct InodeFill {
    pub inserted: usize,
    pub skipped: usize,
    pub dropped: usize,
    /// Keys removed because no pin produces them now.
    pub removed: usize,
    /// btrfs pins keyed without a subvolume ID. Each can also refuse a file
    /// with the same inode number in another subvolume.
    pub ambiguous: usize,
    pub sha256: String,
}

fn read_btrfs_offsets() -> Option<BtrfsOffsets> {
    let found = std::fs::read("/sys/kernel/btf/vmlinux")
        .map_err(|err| format!("read vmlinux BTF: {err}"))
        .and_then(|btf| btrfs_offsets(&btf));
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

/// The key the probe would build for `path`, and whether it is ambiguous.
fn inode_key(mountinfo: &str, path: &str, subvol_keys: bool) -> Option<(InodeKey, bool)> {
    let real = std::fs::canonicalize(path).ok()?;
    let dev = superblock_dev(mountinfo, real.to_str()?)?;
    let found = identity(&real).ok()?;
    let subvol = if subvol_keys { found.subvol } else { 0 };
    let key = InodeKey {
        dev,
        _pad: 0,
        ino: found.ino,
        subvol,
    };
    Some((key, found.btrfs && subvol == 0))
}

/// Make `INODE_RULES` match `report.insert`: remove keys that are no longer
/// pinned, then insert. A metadata miss is a race after `present_pins` and
/// counts as a skip. An error returns here and does not name the path. The
/// caller refuses to attach on startup. A refresh logs and keeps running.
pub fn fill_inodes(probe: &mut Probe, report: &PinReport) -> anyhow::Result<InodeFill> {
    let mut skipped = report.skipped;
    let mut ambiguous = 0usize;
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|err| anyhow::anyhow!("read /proc/self/mountinfo: {err}. Refusing to attach"))?;
    let mut wanted = Vec::with_capacity(report.insert.len());
    let mut pinned = StdHashMap::new();
    for path in &report.insert {
        let Some((key, unsure)) = inode_key(&mountinfo, path, probe.subvol_keys) else {
            skipped += 1;
            continue;
        };
        ambiguous += usize::from(unsure);
        wanted.push(key);
        pinned.entry(key).or_insert_with(|| path.clone());
    }
    let keep: HashSet<InodeKey> = wanted.iter().copied().collect();
    let in_map = probe
        .inodes
        .keys()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| anyhow::anyhow!("list deny inodes: {err}"))?;
    // Removal first, so a full map has room. Wanted keys are never removed.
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
    for key in &wanted {
        probe
            .inodes
            .insert(key, 1u8, 0)
            .map_err(|err| anyhow::anyhow!("insert deny inode: {err}. Refusing to attach"))?;
    }
    probe.pinned = pinned;
    Ok(InodeFill {
        inserted: wanted.len(),
        skipped,
        dropped: report.dropped,
        removed: stale.len(),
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
    use std::sync::mpsc::channel;
    let (tid_out, tid_in) = channel();
    let (go_out, go_in) = channel::<()>();
    std::thread::scope(|scope| {
        let worker = scope.spawn(move || {
            // SAFETY: gettid has no arguments and cannot fail.
            let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
            if tid_out.send(tid).is_err() || go_in.recv().is_err() {
                return Vec::new();
            }
            paths
                .iter()
                .map(|path| std::fs::metadata(path).err())
                .collect()
        });
        let tid = tid_in.recv()?;
        let entry = TrackedProc {
            root_tgid: tid,
            ppid: 0,
            starttime: 0,
            degraded: 0,
            _pad: [0; 7],
        };
        probe.tracked.insert(tid, entry, 0)?;
        let sent = go_out.send(());
        let results = worker.join();
        // The exit probe removes the key too.
        let _ = probe.tracked.remove(&tid);
        sent?;
        results.map_err(|_| anyhow::anyhow!("self-check thread panicked"))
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
            expanded.push(PinCandidate {
                path: owned,
                required: false,
            });
        }
    }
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
    };
    for cpu in values.iter() {
        total.emitted = total.emitted.wrapping_add(cpu.emitted);
        total.dropped = total.dropped.wrapping_add(cpu.dropped);
        total.map_full = total.map_full.wrapping_add(cpu.map_full);
        total.walk_cap = total.walk_cap.wrapping_add(cpu.walk_cap);
        total.path_fault = total.path_fault.wrapping_add(cpu.path_fault);
    }
    Ok(total)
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

    fn pin(probe: &mut Probe, path: &str) {
        let report = PinReport {
            insert: vec![path.to_string()],
            skipped: 0,
            dropped: 0,
            missing_required: false,
        };
        assert_eq!(fill_inodes(probe, &report).unwrap().inserted, 1);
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
            let mut probe = load_with(true, None).unwrap();
            pin(&mut probe, pinned);
            assert_eq!(refused(&mut probe, &[pinned, other]), [true, true]);
            drop(probe);

            let mut probe = load(true).unwrap();
            assert!(probe.subvol_keys, "no btrfs offsets in vmlinux BTF");
            pin(&mut probe, pinned);
            assert_eq!(refused(&mut probe, &[pinned, other]), [true, false]);
            let denials = inode_denials(&mut probe).unwrap();
            assert_eq!(denials.len(), 1);
            assert_eq!(&denials[0].2, pinned);

            // A pin that goes away stops refusing.
            pin(&mut probe, other);
            assert_eq!(refused(&mut probe, &[pinned, other]), [false, true]);
        }
    }
}
