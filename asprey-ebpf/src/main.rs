//! Tracepoints for the agent process tree.
//!
//! The miss path is one or two hash lookups and a return. User memory is
//! copied only after the current task is known to be tracked. Program names
//! stay within the 15-character BPF object-name limit.
//!
//! Syscall argument offsets are the x86_64 per-syscall `sys_enter_*` record:
//! an 8-byte header, a 4-byte `nr`, then `unsigned long` slots at byte 16.
//! `on_open` reads `filename` at byte 24 and `flags` at byte 32.
//! `sched_process_fork` on kernels that store comm with `__string` puts
//! `child_pid` at byte 20. Both numbers live in `asprey_common`. Userspace
//! checks `filename` and `flags` in the openat format file, and `child_pid`
//! in the fork format file, before attach.

#![no_std]
#![no_main]

use aya_ebpf::helpers::{
    bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
    bpf_probe_read_user, bpf_probe_read_user_str_bytes,
};
use aya_ebpf::macros::{map, tracepoint};
use aya_ebpf::maps::{HashMap, PerCpuArray, RingBuf};
use aya_ebpf::programs::TracePointContext;
use asprey_common::{
    Counters, Event, FORK_CHILD_PID_OFF, KIND_CONNECT, KIND_EXEC, KIND_EXIT, KIND_FORK, KIND_OPEN,
    MAX_TRACKED, RING_BUF_BYTES, SYSCALL_ARGS_OFF, TrackedProc,
};

const ARG0: usize = SYSCALL_ARGS_OFF;
const ARG1: usize = SYSCALL_ARGS_OFF + 8;
const ARG2: usize = SYSCALL_ARGS_OFF + 16;
const ARG4: usize = SYSCALL_ARGS_OFF + 32;

const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

#[map]
static TRACKED: HashMap<u32, TrackedProc> = HashMap::with_max_entries(MAX_TRACKED, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(RING_BUF_BYTES, 0);

#[map]
static STATS: PerCpuArray<Counters> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn bump(which: Stat) {
    let Some(ptr) = STATS.get_ptr_mut(0) else {
        return;
    };
    unsafe {
        let counters = &mut *ptr;
        match which {
            Stat::Emitted => counters.emitted = counters.emitted.wrapping_add(1),
            Stat::Dropped => counters.dropped = counters.dropped.wrapping_add(1),
            Stat::MapFull => counters.map_full = counters.map_full.wrapping_add(1),
        }
    }
}

enum Stat {
    Emitted,
    Dropped,
    MapFull,
}

#[inline(always)]
fn tracked_for_current() -> Option<TrackedProc> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let tid = pid_tgid as u32;
    let tgid = (pid_tgid >> 32) as u32;
    // Copy the value out before any later helper. A map pointer is not
    // valid across helper calls.
    if let Some(info) = unsafe { TRACKED.get(&tid) } {
        return Some(*info);
    }
    if tid != tgid {
        if let Some(info) = unsafe { TRACKED.get(&tgid) } {
            return Some(*info);
        }
    }
    None
}

#[inline(always)]
fn prepare(event: &mut Event, info: &TrackedProc, kind: u32) {
    let pid_tgid = bpf_get_current_pid_tgid();
    event.ts_ns = unsafe { bpf_ktime_get_ns() };
    event.tid = pid_tgid as u32;
    event.pid = (pid_tgid >> 32) as u32;
    event.ppid = info.ppid;
    event.root_pid = info.root_tgid;
    event.uid = bpf_get_current_uid_gid() as u32;
    event.kind = kind;
    event.comm = bpf_get_current_comm().unwrap_or([0; 16]);
}

#[inline(always)]
fn emit(event: &Event) {
    if EVENTS.output::<Event>(event, 0).is_err() {
        bump(Stat::Dropped);
    } else {
        bump(Stat::Emitted);
    }
}

#[inline(always)]
fn read_u64(ctx: &TracePointContext, offset: usize) -> Option<u64> {
    unsafe { ctx.read_at(offset).ok() }
}

#[inline(always)]
fn read_user_path(ctx: &TracePointContext, offset: usize, dest: &mut [u8]) -> bool {
    let Some(ptr) = read_u64(ctx, offset) else {
        return false;
    };
    if ptr == 0 {
        return false;
    }
    unsafe { bpf_probe_read_user_str_bytes(ptr as *const u8, dest).is_ok() }
}

// A separate function is rejected on this kernel. LLVM splits `&TrackedProc`
// into two registers and spills `flags` at `r11 - 8`. The verifier counts
// incoming stack arguments from BTF, which still lists five register
// arguments, and rejects the spill (`invalid read from stack arg`).
#[inline(always)]
fn emit_path(
    ctx: TracePointContext,
    info: &TrackedProc,
    kind: u32,
    path_off: usize,
    flags: u32,
) -> u32 {
    let mut event = Event::new();
    prepare(&mut event, info, kind);
    event.flags = flags;
    if !read_user_path(&ctx, path_off, &mut event.target) {
        return 0;
    }
    emit(&event);
    0
}

#[tracepoint]
pub fn on_fork(ctx: TracePointContext) -> u32 {
    // The tracepoint runs in the parent, before the child is woken.
    // `child->comm` is still a copy of the forking thread, so the event
    // keeps `bpf_get_current_comm`. Exec, then the /proc rescan, replace it.
    let Some(info) = tracked_for_current() else {
        return 0;
    };
    // Kernel pid of the new task (a thread id). For fork/clone without
    // CLONE_THREAD this equals the new process id. The map is keyed by
    // thread id; syscall probes also match the thread-group id, so a thread
    // that was already running at attach still hits on its leader.
    let Ok(child_pid) = (unsafe { ctx.read_at::<i32>(FORK_CHILD_PID_OFF) }) else {
        return 0;
    };
    if child_pid <= 0 {
        return 0;
    }
    let child_pid = child_pid as u32;
    let pid_tgid = bpf_get_current_pid_tgid();
    let parent_tid = pid_tgid as u32;
    let parent_tgid = (pid_tgid >> 32) as u32;
    let child = TrackedProc {
        // A new process's userspace parent is the forking thread's tgid,
        // not that thread's tid. A new thread stores the same tgid.
        root_tgid: info.root_tgid,
        ppid: parent_tgid,
        starttime: 0,
    };
    if TRACKED.insert(&child_pid, &child, 0).is_err() {
        bump(Stat::MapFull);
    }

    let mut event = Event::new();
    prepare(&mut event, &info, KIND_FORK);
    event.pid = child_pid;
    event.tid = child_pid;
    event.ppid = parent_tgid;
    event.aux = parent_tid;
    emit(&event);
    0
}

#[tracepoint]
pub fn on_exit(ctx: TracePointContext) -> u32 {
    let _ = ctx;
    let tid = bpf_get_current_pid_tgid() as u32;
    let Some(info) = (unsafe { TRACKED.get(&tid) }.copied()) else {
        return 0;
    };
    // Drop only this thread id. `prepare` still records the thread-group id
    // in `pid` and this task in `tid`. Userspace marks `tid` dead, so a
    // sibling thread exiting does not retire the whole process.
    let _ = TRACKED.remove(&tid);
    let mut event = Event::new();
    prepare(&mut event, &info, KIND_EXIT);
    emit(&event);
    0
}

#[tracepoint]
pub fn on_exec(ctx: TracePointContext) -> u32 {
    let Some(info) = tracked_for_current() else {
        return 0;
    };
    emit_path(ctx, &info, KIND_EXEC, ARG0, 0)
}

#[tracepoint]
pub fn on_execat(ctx: TracePointContext) -> u32 {
    let Some(info) = tracked_for_current() else {
        return 0;
    };
    let flags = read_u64(&ctx, ARG4).unwrap_or(0) as u32;
    emit_path(ctx, &info, KIND_EXEC, ARG1, flags)
}

#[tracepoint]
pub fn on_open(ctx: TracePointContext) -> u32 {
    let Some(info) = tracked_for_current() else {
        return 0;
    };
    let flags = read_u64(&ctx, ARG2).unwrap_or(0) as u32;
    emit_path(ctx, &info, KIND_OPEN, ARG1, flags)
}

#[tracepoint]
pub fn on_open2(ctx: TracePointContext) -> u32 {
    let Some(info) = tracked_for_current() else {
        return 0;
    };
    let flags = openat2_flags(&ctx);
    emit_path(ctx, &info, KIND_OPEN, ARG1, flags)
}

#[tracepoint]
pub fn on_connect(ctx: TracePointContext) -> u32 {
    let Some(info) = tracked_for_current() else {
        return 0;
    };
    let Some(ptr) = read_u64(&ctx, ARG1) else {
        return 0;
    };
    if ptr == 0 {
        return 0;
    }
    let Ok(family) = (unsafe { bpf_probe_read_user::<u16>(ptr as *const u16) }) else {
        return 0;
    };

    let mut event = Event::new();
    prepare(&mut event, &info, KIND_CONNECT);
    event.flags = u32::from(family);
    event.aux = read_u64(&ctx, ARG2).unwrap_or(0) as u32;
    copy_sockaddr(ptr, family, &mut event.target);
    emit(&event);
    0
}

#[inline(always)]
fn openat2_flags(ctx: &TracePointContext) -> u32 {
    let Some(how) = read_u64(ctx, ARG2) else {
        return 0;
    };
    if how == 0 {
        return 0;
    }
    // `struct open_how` starts with a u64 flags field.
    unsafe { bpf_probe_read_user::<u64>(how as *const u64) }
        .map(|flags| flags as u32)
        .unwrap_or(0)
}

#[inline(always)]
fn copy_sockaddr(ptr: u64, family: u16, dest: &mut [u8]) {
    match family {
        AF_INET => {
            if let Ok(raw) = unsafe { bpf_probe_read_user::<[u8; 16]>(ptr as *const [u8; 16]) } {
                dest[..16].copy_from_slice(&raw);
            }
        }
        AF_INET6 => {
            if let Ok(raw) = unsafe { bpf_probe_read_user::<[u8; 28]>(ptr as *const [u8; 28]) } {
                dest[..28].copy_from_slice(&raw);
            }
        }
        AF_UNIX => {
            // 2-byte family plus 62 bytes of path. Longer paths are truncated.
            if let Ok(raw) = unsafe { bpf_probe_read_user::<[u8; 64]>(ptr as *const [u8; 64]) } {
                dest[..64].copy_from_slice(&raw);
            }
        }
        _ => {
            dest[0] = family as u8;
            dest[1] = (family >> 8) as u8;
        }
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
