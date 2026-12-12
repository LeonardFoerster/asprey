//! Load the embedded eBPF object and attach the tracepoints.
//!
//! The three LSM programs are loaded only when a rule denies a component.
//! A flag-only run, and a run whose rules are only `kill` or `log`, does not
//! need BPF LSM. The programs stay in the object either way; `Ebpf::load`
//! does not verify a program until that program's `load` is called.

use asprey_common::{Counters, DENY_KEY_LEN, TrackedProc};
use asprey_core::{ComponentRule, RuleAction, validate_deny_layout};
use aya::Ebpf;
use aya::maps::{HashMap, MapData, PerCpuArray, RingBuf};
use aya::programs::{Lsm, TracePoint};

pub struct Probe {
    _ebpf: Ebpf,
    _links: Vec<aya::programs::trace_point::TracePointLinkId>,
    _lsm: Vec<aya::programs::lsm::LsmLinkId>,
    pub tracked: HashMap<MapData, u32, TrackedProc>,
    pub deny: HashMap<MapData, [u8; DENY_KEY_LEN], u8>,
    pub stats: PerCpuArray<MapData, Counters>,
    pub events: RingBuf<MapData>,
}

const PROBES: &[(&str, &str, &str)] = &[
    ("on_fork", "sched", "sched_process_fork"),
    ("on_exit", "sched", "sched_process_exit"),
    ("on_exec", "syscalls", "sys_enter_execve"),
    ("on_execat", "syscalls", "sys_enter_execveat"),
    ("on_open", "syscalls", "sys_enter_openat"),
    ("on_open2", "syscalls", "sys_enter_openat2"),
    ("on_connect", "syscalls", "sys_enter_connect"),
];

const LSM_PROBES: &[(&str, &str)] = &[
    ("lsm_file_open", "file_open"),
    ("lsm_bprm_check", "bprm_check_security"),
    ("lsm_sk_connect", "socket_connect"),
];

pub fn load(attach_lsm: bool) -> anyhow::Result<Probe> {
    if attach_lsm {
        require_bpf_lsm()?;
        let btf = std::fs::read("/sys/kernel/btf/vmlinux").map_err(|err| {
            anyhow::anyhow!(
                "read /sys/kernel/btf/vmlinux: {err}. Refusing to attach the deny hooks"
            )
        })?;
        validate_deny_layout(&btf).map_err(anyhow::Error::msg)?;
    }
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
    }

    let tracked = HashMap::try_from(
        ebpf.take_map("TRACKED")
            .ok_or_else(|| anyhow::anyhow!("TRACKED map missing"))?,
    )?;
    let deny = HashMap::try_from(
        ebpf.take_map("DENY_COMP")
            .ok_or_else(|| anyhow::anyhow!("DENY_COMP map missing"))?,
    )?;
    let stats = PerCpuArray::try_from(
        ebpf.take_map("STATS")
            .ok_or_else(|| anyhow::anyhow!("STATS map missing"))?,
    )?;
    let events = RingBuf::try_from(
        ebpf.take_map("EVENTS")
            .ok_or_else(|| anyhow::anyhow!("EVENTS map missing"))?,
    )?;

    Ok(Probe {
        _ebpf: ebpf,
        _links: links,
        _lsm: lsm_links,
        tracked,
        deny,
        stats,
        events,
    })
}

/// Insert deny components only. A failed insert refuses to attach; the caller
/// drops `Probe` before the `/proc` scan, so the map is never used half-filled.
pub fn fill_deny(probe: &mut Probe, rules: &[ComponentRule]) -> anyhow::Result<()> {
    for rule in rules {
        if rule.action != RuleAction::Deny {
            continue;
        }
        let bytes = rule.path.as_bytes();
        if bytes.len() >= DENY_KEY_LEN {
            anyhow::bail!(
                "deny component `{}` does not fit the map key. Refusing to attach",
                rule.path
            );
        }
        let mut key = [0u8; DENY_KEY_LEN];
        key[..bytes.len()].copy_from_slice(bytes);
        probe.deny.insert(key, 1u8, 0).map_err(|err| {
            anyhow::anyhow!(
                "insert deny component `{}`: {err}. Refusing to attach",
                rule.path
            )
        })?;
    }
    Ok(())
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
    };
    for cpu in values.iter() {
        total.emitted = total.emitted.wrapping_add(cpu.emitted);
        total.dropped = total.dropped.wrapping_add(cpu.dropped);
        total.map_full = total.map_full.wrapping_add(cpu.map_full);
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
