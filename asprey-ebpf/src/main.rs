//! Tracepoints for the agent process tree, and LSM hooks that deny a
//! component in `DENY_COMP`.
//!
//! The miss path is one or two hash lookups and a return. User memory is
//! copied only after the current task is known to be tracked. The deny hooks
//! read kernel memory only after that hit, and only with
//! `bpf_probe_read_kernel`. Program names stay within the 15-character BPF
//! object-name limit.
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
#![cfg_attr(target_arch = "bpf", feature(asm_experimental_arch))]

use asprey_common::{
    ALLOW_ENV, ALLOW_ENVRC, BINPRM_FILE_OFF, BTRFS_SUPER_MAGIC, Counters, DENTRY_INODE_OFF,
    DENTRY_NAME_OFF, DENTRY_PARENT_OFF, DENY_KEY_LEN, Event, FILE_F_INODE_OFF, FILE_F_PATH_OFF,
    FORK_CHILD_PID_OFF, INODE_I_INO_OFF, INODE_I_MODE_OFF, INODE_I_SB_OFF, InodeKey, KIND_CONNECT,
    KIND_EXEC, KIND_EXIT, KIND_FORK, KIND_OPEN, MAX_ALLOW_DIRS, MAX_DENY_COMPONENTS,
    MAX_DENY_INODES, MAX_TRACKED, MOUNT_MNT_OFF, MOUNT_MOUNTPOINT_OFF, MOUNT_PARENT_OFF,
    PATH_DENTRY_OFF, PATH_MNT_OFF, PENDING_FORK_BIT, QSTR_NAME_OFF, RING_BUF_BYTES, SB_S_DEV_OFF,
    STEALTH_DIR_PARENTS, STEALTH_PRELOAD_PARENT, SYSCALL_ARGS_OFF, StealthConfig, TASK_PID_OFF,
    TASK_TGID_OFF, TrackedProc, VFSMOUNT_ROOT_OFF, exempt_bits, membership_denies,
};
use aya_ebpf::cty::c_void;
use aya_ebpf::helpers::{
    bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
    bpf_loop, bpf_probe_read_kernel, bpf_probe_read_kernel_buf, bpf_probe_read_kernel_str_bytes,
    bpf_probe_read_user, bpf_probe_read_user_str_bytes,
};
use aya_ebpf::macros::{lsm, map, tracepoint};
use aya_ebpf::maps::{Array, HashMap, PerCpuArray, PerCpuHashMap, RingBuf};
use aya_ebpf::programs::{LsmContext, TracePointContext};

const ARG0: usize = SYSCALL_ARGS_OFF;
const ARG1: usize = SYSCALL_ARGS_OFF + 8;
const ARG2: usize = SYSCALL_ARGS_OFF + 16;
const ARG4: usize = SYSCALL_ARGS_OFF + 32;

const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

#[map]
static PROC_STATE: HashMap<u32, TrackedProc> = HashMap::with_max_entries(MAX_TRACKED, 0);

/// Component text plus a trailing NUL. Value `1` means deny. Kill and log
/// components are not inserted. `.env` is not a key; `PREFIX_ON` arms that
/// prefix compare.
#[map]
static PATH_RULES: HashMap<[u8; DENY_KEY_LEN], u8> =
    HashMap::with_max_entries(MAX_DENY_COMPONENTS, 0);

/// One byte. Value `1` compares a component against the `.env` prefix.
/// Missing or `0` does not. Exact names stay in `PATH_RULES`.
#[map]
static PREFIX_ON: Array<u8> = Array::with_max_entries(1, 0);

/// Offsets for the btrfs subvolume ID, from vmlinux BTF. The loader sets
/// them before the object is loaded. `BTRFS_VFS_INODE_OFF == 0` means they
/// were not found, and every key then carries subvolume 0.
#[unsafe(no_mangle)]
static SB_S_MAGIC_OFF: u64 = 0;
#[unsafe(no_mangle)]
static BTRFS_VFS_INODE_OFF: u64 = 0;
#[unsafe(no_mangle)]
static BTRFS_ROOT_OFF: u64 = 0;
#[unsafe(no_mangle)]
static BTRFS_ROOT_ID_OFF: u64 = 0;

/// Set by the loader when the run denies something. Stealth alone also
/// attaches hooks, and a lost insert must not make those refuse anything.
#[unsafe(no_mangle)]
static DENY_ARMED: u8 = 0;

/// Refused lookups per inode rule. Userspace names the pinned path.
#[map]
static INODE_HITS: PerCpuHashMap<InodeKey, u64> =
    PerCpuHashMap::with_max_entries(MAX_DENY_INODES, 0);

/// Inode `(s_dev, subvolume, i_ino)` rules so `open_by_handle_at` and bind mounts
/// cannot bypass component rules.
#[map]
static INODE_RULES: HashMap<InodeKey, u8> = HashMap::with_max_entries(MAX_DENY_INODES, 0);

/// Project directories with an exception, by inode. The value is the
/// `ALLOW_*` bits forgiven below that directory.
#[map]
static ALLOW_DIRS: HashMap<InodeKey, u8> = HashMap::with_max_entries(MAX_ALLOW_DIRS, 0);

/// Runtime stealth config (slot 0: daemon PID, slot 1: TUI client PID).
#[map]
static STEALTH_CFG: Array<StealthConfig> = Array::with_max_entries(2, 0);

/// Stop at the root, or deny the call if the walk cannot finish.
/// `WALK_EXHAUSTED_DENIES` is the direction. Deep tracked paths that are
/// not secrets fail closed.
const WALK_MAX: u32 = 40;
const WALK_ALLOW: u8 = 0;
const WALK_DENY: u8 = 1;
const WALK_CAP: u8 = 2;
/// Allowed, but only because of an exception.
const WALK_EXCEPTED: u8 = 3;
/// A denied name that no exception forgives. Other non-zero results of
/// `name_denied` are `ALLOW_*` bits.
const NAME_HARD: u8 = 0x80;
/// `sun_path` in `sockaddr_un`. The hook copies this many bytes once.
const UNIX_PATH_MAX: u32 = 108;

#[map]
static RING_EV: RingBuf = RingBuf::with_byte_size(RING_BUF_BYTES, 0);

#[map]
static CPU_STATS: PerCpuArray<Counters> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn bump(which: Stat) {
    let Some(ptr) = CPU_STATS.get_ptr_mut(0) else {
        return;
    };
    unsafe {
        let counters = &mut *ptr;
        match which {
            Stat::Emitted => counters.emitted = counters.emitted.wrapping_add(1),
            Stat::Dropped => counters.dropped = counters.dropped.wrapping_add(1),
            Stat::MapFull => counters.map_full = counters.map_full.wrapping_add(1),
            Stat::WalkCap => counters.walk_cap = counters.walk_cap.wrapping_add(1),
            Stat::PathFault => counters.path_fault = counters.path_fault.wrapping_add(1),
            Stat::ReadDenied => counters.read_denied = counters.read_denied.wrapping_add(1),
        }
    }
}

enum Stat {
    Emitted,
    Dropped,
    MapFull,
    WalkCap,
    PathFault,
    ReadDenied,
}

#[inline(always)]
fn tracked_for_current() -> Option<TrackedProc> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let tid = pid_tgid as u32;
    let tgid = (pid_tgid >> 32) as u32;
    // Copy the value out before any later helper. A map pointer is not
    // valid across helper calls.
    if let Some(info) = unsafe { PROC_STATE.get(&tid) } {
        return Some(*info);
    }
    if tid != tgid {
        if let Some(info) = unsafe { PROC_STATE.get(&tgid) } {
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
    if RING_EV.output::<Event>(event, 0).is_err() {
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
        bump(Stat::PathFault);
        return 0;
    }
    emit(&event);
    0
}

#[tracepoint]
pub fn tp_fork(ctx: TracePointContext) -> u32 {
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
    // Free the slot `lsm_task_alloc` reserved, just before the child takes it.
    let _ = PROC_STATE.remove(&(parent_tid | PENDING_FORK_BIT));
    let child = TrackedProc {
        // A new process's userspace parent is the forking thread's tgid,
        // not that thread's tid. A new thread stores the same tgid.
        root_tgid: info.root_tgid,
        ppid: parent_tgid,
        starttime: 0,
        degraded: 0,
        _pad: [0; 7],
    };
    if PROC_STATE.insert(&child_pid, &child, 0).is_err() {
        bump(Stat::MapFull);
        mark_degraded(parent_tid);
        if parent_tid != parent_tgid {
            mark_degraded(parent_tgid);
        }
        if info.root_tgid != 0 && info.root_tgid != parent_tid && info.root_tgid != parent_tgid {
            mark_degraded(info.root_tgid);
        }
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

// A failed insert does not create a key for the child. The bit denies the
// root that is already tracked. That child stays untracked, and an untracked
// caller is still allowed, until a later scan inserts it.
fn mark_degraded(key: u32) {
    let Some(mut info) = unsafe { PROC_STATE.get(&key) }.copied() else {
        return;
    };
    info.degraded = 1;
    let _ = PROC_STATE.insert(&key, &info, 0);
}

#[tracepoint]
pub fn tp_exit(ctx: TracePointContext) -> u32 {
    let _ = ctx;
    let tid = bpf_get_current_pid_tgid() as u32;
    // A `fork` that failed after `lsm_task_alloc` leaves its reservation.
    // Not gated on the thread being tracked: once its leader has exited, a
    // thread without a key of its own no longer is.
    let pending = tid | PENDING_FORK_BIT;
    if unsafe { PROC_STATE.get(&pending) }.is_some() {
        let _ = PROC_STATE.remove(&pending);
    }
    let Some(info) = (unsafe { PROC_STATE.get(&tid) }.copied()) else {
        return 0;
    };
    // Drop only this thread id. `prepare` still records the thread-group id
    // in `pid` and this task in `tid`. Userspace marks `tid` dead, so a
    // sibling thread exiting does not retire the whole process.
    let _ = PROC_STATE.remove(&tid);
    let mut event = Event::new();
    prepare(&mut event, &info, KIND_EXIT);
    emit(&event);
    0
}

#[tracepoint]
pub fn tp_exec(ctx: TracePointContext) -> u32 {
    let Some(info) = tracked_for_current() else {
        return 0;
    };
    emit_path(ctx, &info, KIND_EXEC, ARG0, 0)
}

#[tracepoint]
pub fn tp_execat(ctx: TracePointContext) -> u32 {
    let Some(info) = tracked_for_current() else {
        return 0;
    };
    let flags = read_u64(&ctx, ARG4).unwrap_or(0) as u32;
    emit_path(ctx, &info, KIND_EXEC, ARG1, flags)
}

#[tracepoint]
pub fn tp_open(ctx: TracePointContext) -> u32 {
    let Some(info) = tracked_for_current() else {
        return 0;
    };
    let flags = read_u64(&ctx, ARG2).unwrap_or(0) as u32;
    emit_path(ctx, &info, KIND_OPEN, ARG1, flags)
}

#[tracepoint]
pub fn tp_open2(ctx: TracePointContext) -> u32 {
    let Some(info) = tracked_for_current() else {
        return 0;
    };
    let flags = openat2_flags(&ctx);
    emit_path(ctx, &info, KIND_OPEN, ARG1, flags)
}

#[tracepoint]
pub fn tp_open_legacy(ctx: TracePointContext) -> u32 {
    let Some(info) = tracked_for_current() else {
        return 0;
    };
    let flags = read_u64(&ctx, ARG1).unwrap_or(0) as u32;
    emit_path(ctx, &info, KIND_OPEN, ARG0, flags)
}

#[tracepoint]
pub fn tp_open_handle(ctx: TracePointContext) -> u32 {
    let Some(info) = tracked_for_current() else {
        return 0;
    };
    let mut event = Event::new();
    prepare(&mut event, &info, KIND_OPEN);
    event.flags = read_u64(&ctx, ARG2).unwrap_or(0) as u32;
    let marker = b"<open_by_handle_at>";
    event.target[..marker.len()].copy_from_slice(marker);
    emit(&event);
    0
}

#[tracepoint]
pub fn tp_connect(ctx: TracePointContext) -> u32 {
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
        bump(Stat::PathFault);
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

/// A non-zero previous return is another LSM's decision. Returning 0 here
/// would allow the call. The slot is read as `i64` so a negative errno stays
/// signed. `ctx.arg::<i32>` zero-extends it, and the verifier then rejects
/// the program. Do not shift this register: a shift drops that signed range.
fn prior_or_untracked(prior: i64) -> Option<i32> {
    if prior != 0 {
        if (-4095..=0).contains(&prior) {
            return Some(prior as i32);
        }
        return Some(0);
    }
    let Some(info) = tracked_for_current() else {
        return Some(0);
    };
    let root_degraded = if info.root_tgid != 0 {
        unsafe { PROC_STATE.get(&info.root_tgid) }
            .map(|root| root.degraded)
            .unwrap_or(0)
    } else {
        0
    };
    // Volatile: the loader rewrites this after the object is compiled.
    let armed = unsafe { core::ptr::read_volatile(&DENY_ARMED) };
    if membership_denies(armed, info.degraded, root_degraded) {
        return Some(enoent());
    }
    None
}

/// Sign-extend a 32-bit negative errno into `[-4095, 0]`.
/// An `i32` constant is materialized as a zero-extended `lddw`.
/// A plain shift is constant-folded back into that zero-extended form.
#[inline(always)]
fn neg_errno(low32: u64) -> i32 {
    let mut bits: u64 = low32;
    unsafe {
        core::arch::asm!(
            "{bits} <<= 32",
            "{bits} s>>= 32",
            bits = inout(reg) bits,
            options(nomem, nostack, preserves_flags),
        );
    }
    bits as i32
}

/// `-ENOENT` (`-2`). The only errno a tracked caller gets from Asprey, so
/// the errno does not tell it which rule or which hook refused the call.
#[inline(always)]
fn enoent() -> i32 {
    neg_errno(0xffff_fffe)
}

fn finish_walk(code: u8) -> i32 {
    if code == WALK_CAP {
        bump(Stat::WalkCap);
    }
    if code == WALK_ALLOW || code == WALK_EXCEPTED {
        0
    } else {
        enoent()
    }
}

const S_IFMT: u16 = 0o170000;
const S_IFBLK: u16 = 0o060000;
const S_IFDIR: u16 = 0o040000;

#[inline(always)]
fn inode_is_block_dev(inode: *const u8) -> bool {
    if inode.is_null() {
        return false;
    }
    let Ok(mode) = (unsafe { bpf_probe_read_kernel::<u16>(inode.add(INODE_I_MODE_OFF).cast()) })
    else {
        return false;
    };
    (mode & S_IFMT) == S_IFBLK
}

#[inline(always)]
fn inode_key(inode: *const u8) -> Option<InodeKey> {
    if inode.is_null() {
        return None;
    }
    let ino = unsafe { bpf_probe_read_kernel::<u64>(inode.add(INODE_I_INO_OFF).cast()) }.ok()?;
    let sb = read_ptr(inode, INODE_I_SB_OFF)?;
    let dev = unsafe { bpf_probe_read_kernel::<u32>(sb.add(SB_S_DEV_OFF).cast()) }.ok()?;
    let subvol = btrfs_subvol(inode, sb)?;
    Some(InodeKey {
        dev,
        _pad: 0,
        ino,
        subvol,
    })
}

/// The `ALLOW_*` bits of this directory entry. 0 when it has no exception.
#[inline(always)]
fn allowed_bits(dentry: *const u8) -> u8 {
    let Some(inode) = read_ptr(dentry, DENTRY_INODE_OFF) else {
        return 0;
    };
    let Some(key) = inode_key(inode) else {
        return 0;
    };
    unsafe { ALLOW_DIRS.get(&key).copied() }.unwrap_or(0)
}

/// The parent of `dentry`, crossing to the mountpoint at the root of `mnt`.
/// `None` at the top.
#[inline(always)]
fn step_up(dentry: *const u8, mnt: &mut Option<*const u8>) -> Option<*const u8> {
    if let Some(cur_mnt) = *mnt {
        if let Some(mnt_root) = read_ptr(cur_mnt, VFSMOUNT_ROOT_OFF) {
            if dentry == mnt_root {
                let mount = cur_mnt.wrapping_sub(MOUNT_MNT_OFF);
                let parent_mount = read_ptr(mount, MOUNT_PARENT_OFF)?;
                if parent_mount == mount {
                    return None;
                }
                let mountpoint = read_ptr(mount, MOUNT_MOUNTPOINT_OFF)?;
                *mnt = Some(parent_mount.wrapping_add(MOUNT_MNT_OFF));
                return Some(mountpoint);
            }
        }
    }
    let parent = read_ptr(dentry, DENTRY_PARENT_OFF)?;
    // `dentry == d_parent` is the root.
    if parent == dentry {
        return None;
    }
    Some(parent)
}

/// The `bpf_loop` context of `exceptions_above`.
#[repr(C)]
struct Above {
    dentry: u64,
    /// 0 when the walk has no mount.
    mnt: u64,
    env: u32,
    envrc: u32,
}

/// For each `ALLOW_*` bit, how many steps above `start` the highest directory
/// with that exception is. 0 when there is none, so a directory does not
/// except itself. `ALLOW_ENV` is in the low byte, `ALLOW_ENVRC` in the next.
#[inline(never)]
fn exceptions_above(start: *const u8, mnt: u64) -> u32 {
    let mut above = Above {
        dentry: start as u64,
        mnt,
        env: 0,
        envrc: 0,
    };
    let step: fn(u64, *mut c_void) -> i64 = above_step;
    unsafe {
        bpf_loop(
            WALK_MAX,
            step as *mut c_void,
            core::ptr::addr_of_mut!(above).cast(),
            0,
        );
    }
    (above.env & 0xff) | ((above.envrc & 0xff) << 8)
}

#[inline(never)]
fn above_step(index: u64, ctx: *mut c_void) -> i64 {
    let above = unsafe { &mut *ctx.cast::<Above>() };
    let mut mnt = (above.mnt != 0).then_some(above.mnt as *const u8);
    let Some(parent) = step_up(above.dentry as *const u8, &mut mnt) else {
        return 1;
    };
    above.dentry = parent as u64;
    above.mnt = mnt.map_or(0, |mnt| mnt as u64);
    let bits = allowed_bits(parent);
    if bits & ALLOW_ENV != 0 {
        above.env = index as u32 + 1;
    }
    if bits & ALLOW_ENVRC != 0 {
        above.envrc = index as u32 + 1;
    }
    0
}

/// Whether an exception above covers the name `found`, seen `steps` up.
#[inline(always)]
fn excepted_at(found: u8, steps: usize, exceptions: u32) -> bool {
    let top = if found == ALLOW_ENV {
        exceptions & 0xff
    } else if found == ALLOW_ENVRC {
        (exceptions >> 8) & 0xff
    } else {
        0
    };
    steps < top as usize
}

#[inline(always)]
fn is_directory(dentry: *const u8) -> bool {
    let Some(inode) = read_ptr(dentry, DENTRY_INODE_OFF) else {
        return false;
    };
    let mode = unsafe { bpf_probe_read_kernel::<u16>(inode.add(INODE_I_MODE_OFF).cast()) };
    mode.is_ok_and(|mode| mode & S_IFMT == S_IFDIR)
}

#[inline(always)]
fn inode_denied(inode: *const u8) -> bool {
    let Some(key) = inode_key(inode) else {
        return false;
    };
    let value = unsafe { INODE_RULES.get(&key).copied() };
    if value != Some(1) {
        return false;
    }
    count_hit(&key);
    true
}

/// `btrfs_inode.root->root_key.objectid`, which is what `statx` reports as
/// `stx_subvol`. 0 off btrfs. `None` when a read fails.
#[inline(always)]
fn btrfs_subvol(inode: *const u8, sb: *const u8) -> Option<u64> {
    // Volatile: the loader rewrites these after the object is compiled.
    let (magic_off, vfs_off, root_off, id_off) = unsafe {
        (
            core::ptr::read_volatile(&SB_S_MAGIC_OFF) as usize,
            core::ptr::read_volatile(&BTRFS_VFS_INODE_OFF) as usize,
            core::ptr::read_volatile(&BTRFS_ROOT_OFF) as usize,
            core::ptr::read_volatile(&BTRFS_ROOT_ID_OFF) as usize,
        )
    };
    if vfs_off == 0 {
        return Some(0);
    }
    let magic = unsafe { bpf_probe_read_kernel::<u64>(sb.wrapping_add(magic_off).cast()) }.ok()?;
    if magic != BTRFS_SUPER_MAGIC {
        return Some(0);
    }
    let btrfs_inode = inode.wrapping_sub(vfs_off);
    let root = read_ptr(btrfs_inode, root_off)?;
    unsafe { bpf_probe_read_kernel::<u64>(root.wrapping_add(id_off).cast()) }.ok()
}

#[inline(always)]
fn count_hit(key: &InodeKey) {
    if let Some(count) = INODE_HITS.get_ptr_mut(key) {
        unsafe { *count = (*count).wrapping_add(1) };
    } else {
        // A full map loses the count, never the refusal.
        let _ = INODE_HITS.insert(key, &1, 0);
    }
}

#[lsm(hook = "file_open")]
pub fn lsm_open(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(1);
    if let Some(code) = prior_or_untracked(prior) {
        return code;
    }
    let file: *const u8 = ctx.arg(0);
    if let Some(inode) = read_ptr(file, FILE_F_INODE_OFF) {
        if inode_is_block_dev(inode) {
            return enoent();
        }
        if inode_denied(inode) {
            return enoent();
        }
    }
    finish_walk(file_denied(file, true))
}

/// `MAY_READ` in the `mask` of `file_permission`.
const MAY_READ: i32 = 4;

/// A descriptor that `file_open` never saw: opened before attach, inherited
/// across `exec`, or passed with `SCM_RIGHTS`. Only a read is judged, and the
/// refusal is counted without a path.
#[lsm(hook = "file_permission")]
pub fn lsm_perm(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(2);
    if let Some(code) = prior_or_untracked(prior) {
        return code;
    }
    let mask: i32 = ctx.arg(1);
    if mask & MAY_READ == 0 {
        return 0;
    }
    let file: *const u8 = ctx.arg(0);
    let mut code = 0;
    if let Some(inode) = read_ptr(file, FILE_F_INODE_OFF) {
        if inode_is_block_dev(inode) || inode_denied(inode) {
            code = enoent();
        }
    }
    if code == 0 {
        code = finish_walk(file_denied(file, true));
    }
    if code != 0 {
        bump(Stat::ReadDenied);
    }
    code
}

#[lsm(hook = "inode_getattr")]
pub fn lsm_getattr(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(1);
    if let Some(code) = prior_or_untracked(prior) {
        return code;
    }
    let path: *const u8 = ctx.arg(0);
    if let Some(dentry) = read_ptr(path, PATH_DENTRY_OFF) {
        if let Some(inode) = read_ptr(dentry, DENTRY_INODE_OFF) {
            if inode_denied(inode) {
                return enoent();
            }
        }
    }
    finish_walk(path_denied(path, true))
}

#[lsm(hook = "bprm_check_security")]
pub fn lsm_exec(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(1);
    if let Some(code) = prior_or_untracked(prior) {
        return code;
    }
    let bprm: *const u8 = ctx.arg(0);
    let Some(file) = read_ptr(bprm, BINPRM_FILE_OFF) else {
        return 0;
    };
    if let Some(inode) = read_ptr(file, FILE_F_INODE_OFF) {
        if inode_denied(inode) {
            return enoent();
        }
    }
    finish_walk(file_denied(file, false))
}

#[lsm(hook = "socket_connect")]
pub fn lsm_conn(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(3);
    if let Some(code) = prior_or_untracked(prior) {
        return code;
    }
    let addr: *const u8 = ctx.arg(1);
    let addrlen: i32 = ctx.arg(2);
    if unix_denied(addr, addrlen) {
        enoent()
    } else {
        0
    }
}

#[lsm(hook = "ptrace_access_check")]
pub fn lsm_ptrace(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(2);
    if let Some(code) = prior_or_untracked(prior) {
        return code;
    }
    let child: *const u8 = ctx.arg(0);
    if child.is_null() {
        return 0;
    }
    let Ok(tid) = (unsafe { bpf_probe_read_kernel::<u32>(child.add(TASK_PID_OFF).cast()) }) else {
        return enoent();
    };
    if unsafe { PROC_STATE.get(&tid) }.is_some() {
        return 0;
    }
    let Ok(tgid) = (unsafe { bpf_probe_read_kernel::<u32>(child.add(TASK_TGID_OFF).cast()) })
    else {
        return enoent();
    };
    if tid != tgid && unsafe { PROC_STATE.get(&tgid) }.is_some() {
        return 0;
    }
    enoent()
}

/// A second name for a protected object would open it under a name no rule
/// matches, so a tracked task may not rename or link one. Nor may it put its
/// own file in a protected place, so the new name is checked too. That
/// refuses an atomic write onto a denied name.
#[lsm(hook = "inode_rename")]
pub fn lsm_rename(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(4);
    if let Some(code) = prior_or_untracked(prior) {
        return code;
    }
    let old_dentry: *const u8 = ctx.arg(1);
    let new_dentry: *const u8 = ctx.arg(3);
    // The listed directory is where the operator put it, so neither move it
    // nor put something else in its place. And a directory from outside
    // would bring its env files under the exception.
    if allowed_bits(old_dentry) != 0 || allowed_bits(new_dentry) != 0 {
        return enoent();
    }
    if is_directory(old_dentry)
        && exceptions_above(new_dentry, 0) != 0
        && exceptions_above(old_dentry, 0) == 0
    {
        return enoent();
    }
    move_denied(old_dentry, new_dentry)
}

#[lsm(hook = "inode_link")]
pub fn lsm_link(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(3);
    if let Some(code) = prior_or_untracked(prior) {
        return code;
    }
    let old_dentry: *const u8 = ctx.arg(0);
    let new_dentry: *const u8 = ctx.arg(2);
    move_denied(old_dentry, new_dentry)
}

/// A link at a protected name sends whoever reads it to the agent's file.
#[lsm(hook = "inode_symlink")]
pub fn lsm_symlink(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(3);
    if let Some(code) = prior_or_untracked(prior) {
        return code;
    }
    let new_dentry: *const u8 = ctx.arg(1);
    entry_denied(new_dentry)
}

#[lsm(hook = "inode_unlink")]
pub fn lsm_unlink(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(2);
    if let Some(code) = prior_or_untracked(prior) {
        return code;
    }
    let dentry: *const u8 = ctx.arg(1);
    entry_denied(dentry)
}

#[lsm(hook = "inode_rmdir")]
pub fn lsm_rmdir(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(2);
    if let Some(code) = prior_or_untracked(prior) {
        return code;
    }
    let dentry: *const u8 = ctx.arg(1);
    entry_denied(dentry)
}

/// `file_open` refuses too late to stop a creation: by then the empty file
/// exists.
#[lsm(hook = "inode_create")]
pub fn lsm_create(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(3);
    if let Some(code) = prior_or_untracked(prior) {
        return code;
    }
    let dentry: *const u8 = ctx.arg(1);
    entry_denied(dentry)
}

#[lsm(hook = "inode_mknod")]
pub fn lsm_mknod(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(4);
    if let Some(code) = prior_or_untracked(prior) {
        return code;
    }
    let dentry: *const u8 = ctx.arg(1);
    entry_denied(dentry)
}

#[lsm(hook = "inode_mkdir")]
pub fn lsm_mkdir(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(3);
    if let Some(code) = prior_or_untracked(prior) {
        return code;
    }
    let dentry: *const u8 = ctx.arg(1);
    entry_denied(dentry)
}

/// `truncate` by path, `chmod`, and `chown` change a file without opening it.
/// The dentry is the second argument since Linux 5.12.
#[lsm(hook = "inode_setattr")]
pub fn lsm_setattr(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(3);
    if let Some(code) = prior_or_untracked(prior) {
        return code;
    }
    let dentry: *const u8 = ctx.arg(1);
    entry_denied(dentry)
}

/// `tp_fork` runs when the child already exists and cannot refuse it, and a
/// child with no key is allowed everything. So reserve its key here, and fail
/// the `fork` of a tracked task when the map has no room.
#[lsm(hook = "task_alloc")]
pub fn lsm_task_alloc(ctx: LsmContext) -> i32 {
    let prior: i64 = ctx.arg(2);
    if prior != 0 {
        if (-4095..=0).contains(&prior) {
            return prior as i32;
        }
        return 0;
    }
    let Some(info) = tracked_for_current() else {
        return 0;
    };
    let pending = bpf_get_current_pid_tgid() as u32 | PENDING_FORK_BIT;
    if PROC_STATE.insert(&pending, &info, 0).is_err() {
        bump(Stat::MapFull);
        return eagain();
    }
    0
}

/// `-EAGAIN` (`-11`), what `fork` returns at a task limit.
#[inline(always)]
fn eagain() -> i32 {
    neg_errno(0xffff_fff5)
}

#[inline(always)]
fn entry_denied(dentry: *const u8) -> i32 {
    finish_walk(entry_walk(dentry))
}

/// Both names of a rename or link. A name let through by an exception may
/// only take another such name, so it cannot be moved out.
#[inline(always)]
fn move_denied(old_dentry: *const u8, new_dentry: *const u8) -> i32 {
    let from = entry_walk(old_dentry);
    if finish_walk(from) != 0 {
        return enoent();
    }
    let to = entry_walk(new_dentry);
    if finish_walk(to) != 0 || (from == WALK_EXCEPTED && to != WALK_EXCEPTED) {
        return enoent();
    }
    0
}

#[inline(always)]
fn entry_walk(dentry: *const u8) -> u8 {
    if let Some(inode) = read_ptr(dentry, DENTRY_INODE_OFF) {
        if inode_denied(inode) {
            return WALK_DENY;
        }
    }
    // A new entry has no inode yet, so a pinned directory is checked too.
    if let Some(parent) = read_ptr(dentry, DENTRY_PARENT_OFF) {
        if let Some(inode) = read_ptr(parent, DENTRY_INODE_OFF) {
            if inode_denied(inode) {
                return WALK_DENY;
            }
        }
    }
    dentry_denied(dentry)
}

/// The name walk for a hook that gets a dentry and no mount. It stops at the
/// root of that filesystem.
#[inline(always)]
fn dentry_denied(start: *const u8) -> u8 {
    if start.is_null() {
        return WALK_ALLOW;
    }
    name_walk(start, 0, exceptions_above(start, 0))
}

fn file_denied(file: *const u8, exempt: bool) -> u8 {
    if file.is_null() {
        return WALK_ALLOW;
    }
    path_denied(file.wrapping_add(FILE_F_PATH_OFF), exempt)
}

/// Walks both `d_parent` and `vfsmount` boundaries.
#[inline(always)]
fn path_denied(path: *const u8, exempt: bool) -> u8 {
    let Some(dentry) = read_ptr(path, PATH_DENTRY_OFF) else {
        return WALK_ALLOW;
    };
    let mnt = read_ptr(path, PATH_MNT_OFF).map_or(0, |mnt| mnt as u64);
    let exceptions = if exempt {
        exceptions_above(dentry, mnt)
    } else {
        0
    };
    name_walk(dentry, mnt, exceptions)
}

/// The `bpf_loop` context of `name_walk`.
#[repr(C)]
struct NameWalk {
    dentry: u64,
    /// 0 when the walk has no mount.
    mnt: u64,
    exceptions: u32,
    env_prefix: u32,
    excepted: u32,
    code: u32,
}

/// Checks every name from `start` to the top.
///
/// `bpf_loop` and not a `while`: the verifier checks a loop body once per
/// iteration, and 40 of `name_denied` pass its 1,000,000 instruction limit.
///
/// Not inlined, so the 512-byte stack is not shared with the unix path buffer.
#[inline(never)]
fn name_walk(start: *const u8, mnt: u64, exceptions: u32) -> u8 {
    let mut walk = NameWalk {
        dentry: start as u64,
        mnt,
        exceptions,
        env_prefix: u32::from(prefix_env_armed()),
        excepted: 0,
        // Stays when the steps run out, or if `bpf_loop` fails.
        code: u32::from(WALK_CAP),
    };
    let step: fn(u64, *mut c_void) -> i64 = name_step;
    unsafe {
        bpf_loop(
            WALK_MAX,
            step as *mut c_void,
            core::ptr::addr_of_mut!(walk).cast(),
            0,
        );
    }
    let code = walk.code as u8;
    if code == WALK_CAP && !asprey_common::WALK_EXHAUSTED_DENIES {
        WALK_ALLOW
    } else {
        code
    }
}

/// One name. Return 0 to go up, 1 to stop.
#[inline(never)]
fn name_step(index: u64, ctx: *mut c_void) -> i64 {
    let walk = unsafe { &mut *ctx.cast::<NameWalk>() };
    let dentry = walk.dentry as *const u8;
    let found = name_denied(dentry, walk.env_prefix != 0);
    if found != 0 {
        if !excepted_at(found, index as usize, walk.exceptions) {
            walk.code = u32::from(WALK_DENY);
            return 1;
        }
        walk.excepted = 1;
    }
    let mut mnt = (walk.mnt != 0).then_some(walk.mnt as *const u8);
    let Some(parent) = step_up(dentry, &mut mnt) else {
        walk.code = u32::from(if walk.excepted != 0 {
            WALK_EXCEPTED
        } else {
            WALK_ALLOW
        });
        return 1;
    };
    walk.dentry = parent as u64;
    walk.mnt = mnt.map_or(0, |mnt| mnt as u64);
    0
}

fn name_denied(dentry: *const u8, env_prefix: bool) -> u8 {
    let Some(name_ptr) = read_ptr(dentry, DENTRY_NAME_OFF + QSTR_NAME_OFF) else {
        return 0;
    };
    // One extra byte so a 31-byte name (a key) is distinct from a longer one.
    let mut buf = [0u8; DENY_KEY_LEN + 1];
    let len = match unsafe { bpf_probe_read_kernel_str_bytes(name_ptr, &mut buf) } {
        Ok(bytes) => bytes.len(),
        Err(_) => return 0,
    };
    if len == 0 {
        return 0;
    }
    // Too long to be a key. The prefix needs only the first five bytes, which
    // a truncated read still has.
    if len > DENY_KEY_LEN - 1 {
        if env_prefix && env_component_denied(&buf, len) {
            return forgivable(exempt_bits(&buf, len));
        }
        return 0;
    }
    let mut key = [0u8; DENY_KEY_LEN];
    clear_key(&mut key);
    key[..DENY_KEY_LEN - 1].copy_from_slice(&buf[..DENY_KEY_LEN - 1]);
    if deny_hit(&key) || (env_prefix && env_component_denied(&buf, len)) {
        return forgivable(exempt_bits(&buf, len));
    }
    if is_stealth_dentry(dentry, &buf, len) {
        return NAME_HARD;
    }
    0
}

#[inline(always)]
fn forgivable(bits: u8) -> u8 {
    if bits == 0 { NAME_HARD } else { bits }
}

/// `.env`, or `.env.` plus a suffix. `.envrc` has `buf[4] == b'r'`.
/// `environment` does not start with `.env`. `len` may be a truncated length.
fn env_component_denied(buf: &[u8], len: usize) -> bool {
    if len < 4 {
        return false;
    }
    if buf[0] != b'.' || buf[1] != b'e' || buf[2] != b'n' || buf[3] != b'v' {
        return false;
    }
    len == 4 || buf[4] == b'.'
}

fn prefix_env_armed() -> bool {
    PREFIX_ON.get(0).copied() == Some(1)
}

fn is_stealth_dentry(dentry: *const u8, buf: &[u8; DENY_KEY_LEN + 1], len: usize) -> bool {
    if len == 6
        && buf[0] == b'a'
        && buf[1] == b's'
        && buf[2] == b'p'
        && buf[3] == b'r'
        && buf[4] == b'e'
        && buf[5] == b'y'
    {
        if let Some(parent) = read_ptr(dentry, DENTRY_PARENT_OFF) {
            if parent != dentry
                && (dentry_name_is(parent, STEALTH_DIR_PARENTS[0])
                    || dentry_name_is(parent, STEALTH_DIR_PARENTS[1]))
            {
                return true;
            }
        }
    }
    if len == 13 && buf[..13] == *b"ld.so.preload" {
        if let Some(parent) = read_ptr(dentry, DENTRY_PARENT_OFF) {
            if parent != dentry && dentry_name_is(parent, STEALTH_PRELOAD_PARENT) {
                return true;
            }
        }
    }
    let matched = STEALTH_CFG
        .get(0)
        .filter(|cfg| matches_stealth_pid(cfg, buf, len))
        .or_else(|| {
            STEALTH_CFG
                .get(1)
                .filter(|cfg| matches_stealth_pid(cfg, buf, len))
        });
    let Some(cfg) = matched else {
        return false;
    };
    // A direct child of the root of the `/proc` filesystem.
    let Some(parent) = read_ptr(dentry, DENTRY_PARENT_OFF) else {
        return false;
    };
    if parent == dentry || read_ptr(parent, DENTRY_PARENT_OFF) != Some(parent) {
        return false;
    }
    let Some(inode) = read_ptr(parent, DENTRY_INODE_OFF) else {
        return false;
    };
    let Some(sb) = read_ptr(inode, INODE_I_SB_OFF) else {
        return false;
    };
    let dev = unsafe { bpf_probe_read_kernel::<u32>(sb.add(SB_S_DEV_OFF).cast()) };
    dev == Ok(cfg.proc_dev)
}

#[inline(always)]
fn matches_stealth_pid(cfg: &StealthConfig, buf: &[u8; DENY_KEY_LEN + 1], len: usize) -> bool {
    let pid_len = cfg.pid_len as usize;
    if pid_len == 0 || pid_len > 15 || len != pid_len {
        return false;
    }
    let mut i = 0;
    while i < 15 {
        if i >= pid_len {
            break;
        }
        if buf[i] != cfg.pid_ascii[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn dentry_name_is(dentry: *const u8, expected: &[u8]) -> bool {
    let Some(name_ptr) = read_ptr(dentry, DENTRY_NAME_OFF + QSTR_NAME_OFF) else {
        return false;
    };
    let mut buf = [0u8; 16];
    let len = match unsafe { bpf_probe_read_kernel_str_bytes(name_ptr, &mut buf) } {
        Ok(bytes) => bytes.len(),
        Err(_) => return false,
    };
    if len != expected.len() {
        return false;
    }
    let mut i = 0;
    while i < 16 {
        if i >= expected.len() {
            break;
        }
        if buf[i] != expected[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Bytes of one unix path, plus the component being matched.
///
/// Lives on the stack and is the `bpf_loop` context. `name` is first so it
/// is 8-byte aligned: the callback clears it with four `u64` stores, and
/// that prefix is the `DENY_COMP` key. The verifier repeats `unix_step`
/// until this state stops changing. A byte-wise zero or a match on each
/// slot does not settle before the 1,000,000-instruction cap, and
/// `lsm_sk_connect` then fails to load.
#[repr(C, align(8))]
struct UnixScan {
    name: [u8; DENY_KEY_LEN],
    max: u32,
    len: u32,
    denied: u8,
    env_prefix: u8,
    _pad: [u8; 6],
    path: [u8; UNIX_PATH_MAX as usize],
}

const _: () = assert!(core::mem::size_of::<UnixScan>() == 160);
const _: () = assert!(core::mem::align_of::<UnixScan>() == 8);
const _: () = assert!(core::mem::offset_of!(UnixScan, name) == 0);
const _: () = assert!(core::mem::offset_of!(UnixScan, max) == 32);
const _: () = assert!(core::mem::offset_of!(UnixScan, len) == 36);
const _: () = assert!(core::mem::offset_of!(UnixScan, denied) == 40);
const _: () = assert!(core::mem::offset_of!(UnixScan, env_prefix) == 41);
const _: () = assert!(core::mem::offset_of!(UnixScan, path) == 48);
const _: () = assert!(DENY_KEY_LEN == 32);

fn unix_denied(addr: *const u8, addrlen: i32) -> bool {
    // Family is 2 bytes. A shorter sockaddr has no path.
    if addr.is_null() || addrlen < 3 {
        return false;
    }
    // `socket_connect` runs after the kernel has copied the user sockaddr.
    // The pointer is kernel memory. A user read fails and would never match.
    let Ok(family) = (unsafe { bpf_probe_read_kernel::<u16>(addr.cast()) }) else {
        return false;
    };
    if family != AF_UNIX {
        return false;
    }
    let mut max = (addrlen as u32).saturating_sub(2);
    if max > UNIX_PATH_MAX {
        max = UNIX_PATH_MAX;
    }
    if max == 0 {
        return false;
    }
    // No `[0; N]` fill. That lowers to `memset`, which the verifier unrolls
    // once per callback state. `path` is filled by the probe read below.
    let env_prefix = u8::from(prefix_env_armed());
    let mut raw = core::mem::MaybeUninit::<UnixScan>::uninit();
    let scan = raw.as_mut_ptr();
    unsafe {
        core::ptr::addr_of_mut!((*scan).max).write(max);
        core::ptr::addr_of_mut!((*scan).len).write(0);
        core::ptr::addr_of_mut!((*scan).denied).write(0);
        core::ptr::addr_of_mut!((*scan).env_prefix).write(env_prefix);
        clear_name(core::ptr::addr_of_mut!((*scan).name).cast());
        let path = core::ptr::addr_of_mut!((*scan).path);
        // One copy of all 108 bytes. `unix_step` does not read past `max`.
        // A fault (short kernel object) allows the call.
        if bpf_probe_read_kernel_buf(addr.wrapping_add(2), &mut *path).is_err() {
            return false;
        }
        // Abstract sockets start with a NUL and do not match.
        if (*path)[0] == 0 {
            return false;
        }
        let step: fn(u64, *mut c_void) -> i64 = unix_step;
        bpf_loop(UNIX_PATH_MAX, step as *mut c_void, scan.cast(), 0);
        (*scan).denied != 0
    }
}

/// One path byte. Return 0 to keep walking, 1 to stop.
///
/// `index` is the `bpf_loop` counter, in `0..UNIX_PATH_MAX`.
#[inline(never)]
fn unix_step(index: u64, ctx: *mut c_void) -> i64 {
    if index >= u64::from(UNIX_PATH_MAX) {
        return 1;
    }
    let scan = unsafe { &mut *ctx.cast::<UnixScan>() };
    if scan.denied != 0 {
        return 1;
    }
    let max = scan.max;
    if max == 0 || max > UNIX_PATH_MAX || index >= u64::from(max) {
        return 1;
    }
    let byte = scan.path[index as usize];
    if byte == 0 || byte == b'/' {
        if component_key_denied(&scan.name, scan.len) {
            scan.denied = 1;
            return 1;
        }
        if unix_env_prefix_denied(scan) {
            scan.denied = 1;
            return 1;
        }
        clear_name(scan.name.as_mut_ptr());
        scan.len = 0;
        if byte == 0 {
            return 1;
        }
    } else {
        push_name(scan, byte);
    }
    // Last byte the caller passed. The component has no trailing slash.
    if index + 1 >= u64::from(max) && component_key_denied(&scan.name, scan.len) {
        scan.denied = 1;
        return 1;
    }
    if index + 1 >= u64::from(max) && unix_env_prefix_denied(scan) {
        scan.denied = 1;
        return 1;
    }
    if index + 1 >= u64::from(max) {
        return 1;
    }
    0
}

/// `.env` or `.env.` on `scan.name`. Five fixed bytes, no walk of `scan.len`.
/// A per-slot loop does not settle inside `bpf_loop`.
#[inline(never)]
fn unix_env_prefix_denied(scan: &UnixScan) -> bool {
    if scan.env_prefix == 0 {
        return false;
    }
    let len = scan.len;
    // 32 marks a longer component. `name` still holds its first 31 bytes.
    if !(4..=32).contains(&len) {
        return false;
    }
    let name = &scan.name;
    if name[0] != b'.' || name[1] != b'e' || name[2] != b'n' || name[3] != b'v' {
        return false;
    }
    len == 4 || name[4] == b'.'
}

/// A rule key holds at most 31 bytes. A longer component cannot match.
#[inline(always)]
fn push_name(scan: &mut UnixScan, byte: u8) {
    let len = scan.len;
    if len >= 31 {
        scan.len = 32;
        return;
    }
    // One store at a bounded offset. A per-slot match makes the verifier
    // track every name byte, and the callback state never settles.
    let slot = (len & 31) as usize;
    unsafe {
        scan.name.as_mut_ptr().add(slot).write_volatile(byte);
    }
    scan.len = len + 1;
}

/// Zero the 32-byte component. Four aligned stores, so this does not become
/// a `memset` the verifier unrolls inside `unix_step`.
#[inline(always)]
fn clear_name(name: *mut u8) {
    let p = name.cast::<u64>();
    unsafe {
        p.write_volatile(0);
        p.add(1).write_volatile(0);
        p.add(2).write_volatile(0);
        p.add(3).write_volatile(0);
    }
}

#[inline(always)]
fn component_key_denied(name: &[u8; DENY_KEY_LEN], len: u32) -> bool {
    if !(1..=31).contains(&len) {
        return false;
    }
    // `name` is the key. Copying it onto a fresh array is a 32-byte walk,
    // and that walk is repeated for every callback state.
    let value = unsafe {
        PATH_RULES
            .get(&*name.as_ptr().cast::<[u8; DENY_KEY_LEN]>())
            .copied()
    };
    value == Some(1)
}

fn deny_hit(key: &[u8; DENY_KEY_LEN]) -> bool {
    // Copy the value out before the next helper. A map pointer is not valid
    // across helper calls. The `unsafe` block is a statement of its own: an
    // `unsafe { ... } == Some(1)` does not parse in this crate.
    let value = unsafe { PATH_RULES.get(key).copied() };
    value == Some(1)
}

/// Four volatile stores. An ordinary write, or `key = [0u8; N]`, becomes a
/// `memset` the verifier re-explores on every dentry in the walk.
fn clear_key(key: &mut [u8; DENY_KEY_LEN]) {
    const _: () = assert!(DENY_KEY_LEN == 32);
    let words = key.as_mut_ptr().cast::<u64>();
    unsafe {
        core::ptr::write_volatile(words, 0u64);
        core::ptr::write_volatile(words.add(1), 0u64);
        core::ptr::write_volatile(words.add(2), 0u64);
        core::ptr::write_volatile(words.add(3), 0u64);
    }
}

fn read_ptr(base: *const u8, offset: usize) -> Option<*const u8> {
    if base.is_null() {
        return None;
    }
    let slot = unsafe { base.add(offset).cast::<*const u8>() };
    let ptr = unsafe { bpf_probe_read_kernel(slot).ok()? };
    if ptr.is_null() { None } else { Some(ptr) }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
