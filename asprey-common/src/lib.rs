//! Shared plain-old-data records for the eBPF programs and the daemon.
//!
//! Every type here is `repr(C)`, has no pointers, and has no padding. The
//! size and field offsets are asserted so a kernel write and a userspace
//! read cannot drift apart silently.

#![no_std]

/// Task comm, including the trailing NUL. Matches `TASK_COMM_LEN`.
pub const COMM_LEN: usize = 16;

/// Masked process name (`comm` and `argv[0]`). 15 bytes + trailing NUL.
pub const MASKED_NAME: &[u8; COMM_LEN] = b"systemd-service\0";

/// Bytes of path or sockaddr copied into an event. Kept small so one event
/// fits in the 512-byte eBPF stack together with a short scratch buffer.
pub const TARGET_LEN: usize = 200;

/// Cap on tracked thread ids. One entry per task in the agent tree.
pub const MAX_TRACKED: u32 = 16_384;

/// `PROC_STATE` also holds one of these keys for a tracked task that is
/// inside `fork`: its thread id with this bit set. It reserves the slot the
/// child will need. Thread ids stop far below this bit.
pub const PENDING_FORK_BIT: u32 = 1 << 31;

/// `path_denied` returns deny when the dentry walk hits `WALK_MAX`.
/// The probe copies this direction. Do not flip it to allow.
pub const WALK_EXHAUSTED_DENIES: bool = true;

/// Ring buffer capacity. Must be a multiple of the page size.
pub const RING_BUF_BYTES: u32 = 256 * 1024;

pub const KIND_FORK: u32 = 1;
pub const KIND_EXEC: u32 = 2;
pub const KIND_EXIT: u32 = 3;
pub const KIND_OPEN: u32 = 4;
pub const KIND_CONNECT: u32 = 5;

/// `sched_process_fork` field `child_pid` when comm is a `__string`
/// (`__data_loc`), which is the layout on this kernel. The fixed record is
/// 8-byte `trace_entry`, then parent comm loc, parent pid, child comm loc,
/// child pid. Userspace compares the tracefs format file to these constants
/// and refuses to attach if they differ. This is not CO-RE.
pub const FORK_CHILD_PID_OFF: usize = 20;
pub const FORK_CHILD_PID_SIZE: usize = 4;

/// First per-syscall argument on x86_64. The record is an 8-byte `trace_entry`,
/// a 4-byte `nr`, then padding, so argument 0 is at byte 16. `sys_enter_openat`
/// names the slots (`filename` at 24, `flags` at 32). It has no field called `args`.
pub const SYSCALL_ARGS_OFF: usize = 16;
/// Six argument slots starting at `SYSCALL_ARGS_OFF`. Not one format-file field.
pub const SYSCALL_ARGS_SIZE: usize = 48;

/// `DENY_COMP` key. Component text plus a trailing NUL, so the text is at
/// most 31 bytes. A longer name cannot be a key.
pub const DENY_KEY_LEN: usize = 32;

/// Cap on `DENY_COMP` entries. The shipped file inserts the deny
/// components and the slash-free file denies, one slot per distinct name.
/// A few dozen names are enough; the map is not a general path index.
pub const MAX_DENY_COMPONENTS: u32 = 64;

/// Byte offsets of the kernel objects the deny hooks walk. Not CO-RE.
/// Userspace compares vmlinux BTF to these constants and refuses to attach
/// the LSM programs when they differ. `f_path` and `d_name` sit in anonymous
/// unions on current kernels; the offsets are of those unions.
pub const FILE_F_INODE_OFF: usize = 32;
pub const FILE_F_PATH_OFF: usize = 64;
pub const PATH_MNT_OFF: usize = 0;
pub const PATH_DENTRY_OFF: usize = 8;
pub const DENTRY_PARENT_OFF: usize = 24;
pub const DENTRY_NAME_OFF: usize = 32;
pub const DENTRY_INODE_OFF: usize = 48;
pub const QSTR_NAME_OFF: usize = 8;
pub const INODE_I_MODE_OFF: usize = 0;
pub const INODE_I_SB_OFF: usize = 40;
pub const INODE_I_INO_OFF: usize = 64;
pub const SB_S_DEV_OFF: usize = 16;
pub const BINPRM_FILE_OFF: usize = 88;
pub const TASK_PID_OFF: usize = 2936;
pub const TASK_TGID_OFF: usize = 2940;
pub const MOUNT_PARENT_OFF: usize = 16;
pub const MOUNT_MOUNTPOINT_OFF: usize = 24;
pub const MOUNT_MNT_OFF: usize = 32;
pub const VFSMOUNT_ROOT_OFF: usize = 0;

pub const fn kind_name(kind: u32) -> &'static str {
    match kind {
        KIND_FORK => "fork",
        KIND_EXEC => "exec",
        KIND_EXIT => "exit",
        KIND_OPEN => "open",
        KIND_CONNECT => "connect",
        _ => "other",
    }
}

/// One observation shipped from the kernel. 256 bytes, 8-byte aligned.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub ts_ns: u64,
    pub pid: u32,
    pub tid: u32,
    pub ppid: u32,
    pub root_pid: u32,
    pub uid: u32,
    pub kind: u32,
    pub flags: u32,
    pub aux: u32,
    pub comm: [u8; COMM_LEN],
    pub target: [u8; TARGET_LEN],
}

impl Default for Event {
    fn default() -> Self {
        Self::new()
    }
}

impl Event {
    pub const fn new() -> Self {
        Self {
            ts_ns: 0,
            pid: 0,
            tid: 0,
            ppid: 0,
            root_pid: 0,
            uid: 0,
            kind: 0,
            flags: 0,
            aux: 0,
            comm: [0; COMM_LEN],
            target: [0; TARGET_LEN],
        }
    }
}

/// Value stored in the `TRACKED` map. Keyed by thread id.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TrackedProc {
    /// Thread-group id of the agent this task belongs to.
    pub root_tgid: u32,
    /// Parent thread-group id recorded at fork. Zero for a root inserted
    /// before its parent was known.
    pub ppid: u32,
    /// `/proc/<pid>/stat` starttime. Zero until userspace fills it in.
    /// Used to detect pid reuse.
    pub starttime: u64,
    /// Non-zero means this root lost a child insert. Hooks deny the root.
    pub degraded: u8,
    pub _pad: [u8; 7],
}

/// True when the run denies something and this task or its root lost a child
/// insert. `armed` is zero on a run that only observes or kills: its hooks
/// are there for stealth, and must not take the agent's files away.
pub const fn membership_denies(armed: u8, own_degraded: u8, root_degraded: u8) -> bool {
    armed != 0 && (own_degraded != 0 || root_degraded != 0)
}

/// Per-CPU counters. Userspace sums them.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Counters {
    pub emitted: u64,
    pub dropped: u64,
    pub map_full: u64,
    pub walk_cap: u64,
    /// A tracked syscall whose path or address could not be copied. No
    /// event was written for it. The LSM decision does not use that copy.
    pub path_fault: u64,
    /// A `read` on an already-open descriptor that `file_permission` refused.
    pub read_denied: u64,
}

/// Directory name stealth hides, and the only parents it is hidden under.
/// A checkout named `asprey` elsewhere stays visible to a tracked agent.
pub const STEALTH_DIR_NAME: &[u8] = b"asprey";
pub const STEALTH_DIR_PARENTS: [&[u8]; 2] = [b"etc", b"log"];
/// The one stealth file, hidden only under its parent.
pub const STEALTH_PRELOAD_NAME: &[u8] = b"ld.so.preload";
pub const STEALTH_PRELOAD_PARENT: &[u8] = b"etc";

/// The name-and-parent table the probe follows. The `/proc/<pid>` arm is
/// runtime state and is not part of it.
pub fn stealth_hides(name: &[u8], parent: &[u8]) -> bool {
    (name == STEALTH_DIR_NAME && STEALTH_DIR_PARENTS.contains(&parent))
        || (name == STEALTH_PRELOAD_NAME && parent == STEALTH_PRELOAD_PARENT)
}

/// Runtime stealth configuration shared with the eBPF `lsm_open` hook.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StealthConfig {
    /// Daemon PID formatted as NUL-terminated ASCII decimal.
    pub pid_ascii: [u8; 16],
    /// Length of `pid_ascii` excluding the trailing NUL (0 when unset).
    pub pid_len: u8,
    pub _pad: [u8; 3],
    /// `s_dev` of `/proc`, as `major << 20 | minor`.
    pub proc_dev: u32,
}

/// Inode identity key `(s_dev, subvolume, i_ino)` for `INODE_RULES`.
///
/// Every btrfs subvolume shares the superblock's `s_dev` and numbers its
/// inodes from the same start, so the subvolume ID is part of the identity.
/// `subvol` is 0 off btrfs, and on a kernel where it cannot be read.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InodeKey {
    pub dev: u32,
    pub _pad: u32,
    pub ino: u64,
    pub subvol: u64,
}

/// `statfs` and `super_block.s_magic` value for btrfs.
pub const BTRFS_SUPER_MAGIC: u64 = 0x9123_683E;

pub const MAX_DENY_INODES: u32 = 1024;

/// Cap on `ALLOW_DIRS`, the project directories with an exception.
pub const MAX_ALLOW_DIRS: u32 = 64;
/// `ALLOW_DIRS` value bits: `.env` and `.env.*`, and `.envrc`.
pub const ALLOW_ENV: u8 = 1;
pub const ALLOW_ENVRC: u8 = 2;

/// The exception bit that can forgive a denied component, or 0 when none can.
/// `name` holds at least the first six bytes, and `len` may be a truncated
/// length.
#[inline(always)]
pub const fn exempt_bits(name: &[u8], len: usize) -> u8 {
    if len < 4 || name.len() < 4 {
        return 0;
    }
    if name[0] != b'.' || name[1] != b'e' || name[2] != b'n' || name[3] != b'v' {
        return 0;
    }
    if len == 4 || (name.len() > 4 && name[4] == b'.') {
        return ALLOW_ENV;
    }
    if len == 6 && name.len() >= 6 && name[4] == b'r' && name[5] == b'c' {
        return ALLOW_ENVRC;
    }
    0
}

const _: () = assert!(core::mem::size_of::<Event>() == 256);
const _: () = assert!(core::mem::align_of::<Event>() == 8);
const _: () = assert!(core::mem::offset_of!(Event, comm) == 40);
const _: () = assert!(core::mem::offset_of!(Event, target) == 56);
const _: () = assert!(core::mem::size_of::<TrackedProc>() == 24);
const _: () = assert!(core::mem::align_of::<TrackedProc>() == 8);
const _: () = assert!(core::mem::offset_of!(TrackedProc, degraded) == 16);
const _: () = assert!(core::mem::size_of::<Counters>() == 48);
const _: () = assert!(core::mem::size_of::<StealthConfig>() == 24);
const _: () = assert!(core::mem::size_of::<[u8; DENY_KEY_LEN]>() == 32);
const _: () = assert!(core::mem::size_of::<InodeKey>() == 24);
const _: () = assert!(core::mem::align_of::<InodeKey>() == 8);
const _: () = assert!(MAX_DENY_COMPONENTS == 64);

// Safety: these types are repr(C), contain only integers and byte arrays,
// and the asserts above pin their layout. Any bit pattern is a valid value.
#[cfg(feature = "user")]
unsafe impl aya::Pod for Event {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for TrackedProc {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for Counters {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for StealthConfig {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for InodeKey {}
