//! Load the embedded eBPF object and attach the tracepoints.
//!
//! The LSM programs are loaded when a deny name will be inserted, or when the
//! `.env` prefix compare is armed. A flag-only run, and a run whose actions
//! are only `kill` or `log`, does not need BPF LSM. The programs stay in the
//! object either way; `Ebpf::load` does not verify a program until that
//! program's `load` is called.

use asprey_common::{Counters, DENY_KEY_LEN, InodeKey, StealthConfig, TrackedProc};
use asprey_core::{validate_deny_layout, validate_extended_layout};
use aya::Ebpf;
use aya::maps::{Array, HashMap, MapData, PerCpuArray, RingBuf};
use aya::programs::{Lsm, TracePoint};

pub struct Probe {
    _ebpf: Ebpf,
    _links: Vec<aya::programs::trace_point::TracePointLinkId>,
    _lsm: Vec<aya::programs::lsm::LsmLinkId>,
    pub tracked: HashMap<MapData, u32, TrackedProc>,
    pub deny: HashMap<MapData, [u8; DENY_KEY_LEN], u8>,
    pub prefix_on: Array<MapData, u8>,
    pub inodes: HashMap<MapData, InodeKey, u8>,
    pub stealth: Array<MapData, StealthConfig>,
    pub stats: PerCpuArray<MapData, Counters>,
    pub events: RingBuf<MapData>,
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
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/asprey"
    )))
    .map_err(|err| {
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

    for (name, category, tracepoint) in OPTIONAL_PROBES {
        if let Some(prog) = ebpf.program_mut(name) {
            if let Ok(program) = <&mut TracePoint>::try_from(prog) {
                if program.load().is_ok() {
                    if let Ok(link) = program.attach(category, tracepoint) {
                        links.push(link);
                    }
                }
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
        if let Ok(btf) = aya::Btf::from_sys_fs() {
            for (name, hook) in STEALTH_LSM_PROBES {
                if let Some(prog) = ebpf.program_mut(name) {
                    if let Ok(program) = <&mut Lsm>::try_from(prog) {
                        if program.load(hook, &btf).is_ok() {
                            if let Ok(link) = program.attach() {
                                lsm_links.push(link);
                            }
                        }
                    }
                }
            }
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
        stealth,
        stats,
        events,
    })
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
        _pad: [0u8; 7],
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

/// Insert `(s_dev, i_ino)` keys for existing protected paths so
/// `open_by_handle_at` and bind mounts cannot bypass `PATH_RULES`.
pub fn fill_inodes(probe: &mut Probe, paths: &[std::path::PathBuf]) -> anyhow::Result<usize> {
    use std::os::unix::fs::MetadataExt;
    let mut inserted = 0usize;
    for path in paths {
        let Ok(meta) = std::fs::metadata(path) else {
            continue;
        };
        let dev = meta.dev();
        let major = libc::major(dev);
        let minor = libc::minor(dev);
        let kdev = (major << 20) | minor;
        let key = InodeKey {
            dev: kdev,
            _pad: 0,
            ino: meta.ino(),
        };
        probe.inodes.insert(key, 1u8, 0).map_err(|err| {
            anyhow::anyhow!(
                "insert deny inode for `{}`: {err}. Refusing to attach",
                path.display()
            )
        })?;
        inserted += 1;
    }
    Ok(inserted)
}

/// Resolve existing files/directories matching `deny_names` (plus stealth
/// Asprey paths) so `INODE_RULES` covers `open_by_handle_at` and bind mounts.
pub fn collect_deny_inode_paths(
    deny_names: &[String],
    home: Option<&std::path::Path>,
) -> Vec<std::path::PathBuf> {
    let mut paths = vec![
        std::path::PathBuf::from("/etc/asprey"),
        std::path::PathBuf::from("/var/log/asprey"),
    ];
    if deny_names.is_empty() {
        return paths;
    }
    paths.push(std::path::PathBuf::from("/etc/ld.so.preload"));
    let mut bases = vec![
        std::path::PathBuf::from("/etc"),
        std::path::PathBuf::from("/root"),
    ];
    if let Some(home) = home {
        bases.push(home.to_path_buf());
    }
    for name in deny_names {
        for base in &bases {
            let candidate = base.join(name);
            if candidate.exists() {
                if candidate.is_dir() {
                    if let Ok(entries) = std::fs::read_dir(&candidate) {
                        for entry in entries.flatten() {
                            paths.push(entry.path());
                        }
                    }
                }
                paths.push(candidate);
            }
        }
    }
    paths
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
    };
    for cpu in values.iter() {
        total.emitted = total.emitted.wrapping_add(cpu.emitted);
        total.dropped = total.dropped.wrapping_add(cpu.dropped);
        total.map_full = total.map_full.wrapping_add(cpu.map_full);
        total.walk_cap = total.walk_cap.wrapping_add(cpu.walk_cap);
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
