//! Load the embedded eBPF object and attach the tracepoints.

use asprey_common::{Counters, TrackedProc};
use aya::Ebpf;
use aya::maps::{HashMap, MapData, PerCpuArray, RingBuf};
use aya::programs::TracePoint;

pub struct Probe {
    _ebpf: Ebpf,
    _links: Vec<aya::programs::trace_point::TracePointLinkId>,
    pub tracked: HashMap<MapData, u32, TrackedProc>,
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

pub fn load() -> anyhow::Result<Probe> {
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

    let tracked = HashMap::try_from(
        ebpf.take_map("TRACKED")
            .ok_or_else(|| anyhow::anyhow!("TRACKED map missing"))?,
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
        tracked,
        stats,
        events,
    })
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
