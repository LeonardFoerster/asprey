//! Check the running kernel's tracepoint record against the offsets the
//! probe was compiled with. A mismatched `child_pid` would poison `TRACKED`,
//! and a mismatched `filename` slot would read the wrong pointer, so the
//! daemon refuses to attach.

use asprey_common::{
    BINPRM_FILE_OFF, DENTRY_INODE_OFF, DENTRY_NAME_OFF, DENTRY_PARENT_OFF, FILE_F_INODE_OFF,
    FILE_F_PATH_OFF, FORK_CHILD_PID_OFF, FORK_CHILD_PID_SIZE, INODE_I_INO_OFF, INODE_I_MODE_OFF,
    INODE_I_SB_OFF, MOUNT_MNT_OFF, MOUNT_MOUNTPOINT_OFF, MOUNT_PARENT_OFF, PATH_DENTRY_OFF,
    PATH_MNT_OFF, QSTR_NAME_OFF, SB_S_DEV_OFF, SYSCALL_ARGS_OFF, TASK_PID_OFF, TASK_TGID_OFF,
    VFSMOUNT_ROOT_OFF,
};

/// Width of one per-syscall argument. `on_open` reads slot 1 (`filename`) and slot 2 (`flags`).
const ARG_SLOT: usize = 8;

#[derive(Debug, PartialEq, Eq)]
struct TraceField {
    name: String,
    offset: usize,
    size: usize,
}

pub fn validate_trace_formats(fork_format: &str, sys_enter_format: &str) -> Result<(), String> {
    let fork = parse_event_format(fork_format);
    require(
        &fork,
        "child_pid",
        FORK_CHILD_PID_OFF,
        FORK_CHILD_PID_SIZE,
        "sched_process_fork",
    )?;
    let enter = parse_event_format(sys_enter_format);
    // `sys_enter_openat` names each argument. A field called `args` is the
    // raw_syscalls record, which these probes do not attach to.
    require(
        &enter,
        "filename",
        SYSCALL_ARGS_OFF + ARG_SLOT,
        ARG_SLOT,
        "sys_enter",
    )?;
    require(
        &enter,
        "flags",
        SYSCALL_ARGS_OFF + (2 * ARG_SLOT),
        ARG_SLOT,
        "sys_enter",
    )?;
    Ok(())
}

fn require(
    fields: &[TraceField],
    name: &str,
    offset: usize,
    size: usize,
    event: &str,
) -> Result<(), String> {
    match fields.iter().find(|field| field.name == name) {
        Some(field) if field.offset == offset && field.size == size => Ok(()),
        Some(field) => Err(format!(
            "{event} field {name} is at offset {} size {}, the probe expects offset {offset} size {size}. Refusing to attach",
            field.offset, field.size
        )),
        None => Err(format!(
            "{event} format has no field `{name}`. Refusing to attach"
        )),
    }
}

fn parse_event_format(text: &str) -> Vec<TraceField> {
    text.lines().filter_map(parse_field_line).collect()
}

fn parse_field_line(line: &str) -> Option<TraceField> {
    let line = line.trim();
    if !line.starts_with("field:") {
        return None;
    }
    let mut parts = line.split(';');
    let decl = parts.next()?.trim().strip_prefix("field:")?.trim();
    let name = decl.rsplit_once(|ch: char| ch.is_whitespace())?.1;
    let name = name.split('[').next()?.trim();
    if name.is_empty() {
        return None;
    }
    let mut offset = None;
    let mut size = None;
    for part in parts {
        let part = part.trim();
        if let Some(rest) = part.strip_prefix("offset:") {
            offset = rest.trim().parse().ok();
        } else if let Some(rest) = part.strip_prefix("size:") {
            size = rest.trim().parse().ok();
        }
    }
    Some(TraceField {
        name: name.to_string(),
        offset: offset?,
        size: size?,
    })
}

const BTF_MAGIC_LE: u16 = 0xeb9f;
const BTF_MAGIC_BE: u16 = 0x9feb;
const KIND_INT: u8 = 1;
const KIND_PTR: u8 = 2;
const KIND_ARRAY: u8 = 3;
const KIND_STRUCT: u8 = 4;
const KIND_UNION: u8 = 5;
const KIND_ENUM: u8 = 6;
const KIND_FWD: u8 = 7;
const KIND_TYPEDEF: u8 = 8;
const KIND_VOLATILE: u8 = 9;
const KIND_CONST: u8 = 10;
const KIND_RESTRICT: u8 = 11;
const KIND_FUNC: u8 = 12;
const KIND_FUNC_PROTO: u8 = 13;
const KIND_VAR: u8 = 14;
const KIND_DATASEC: u8 = 15;
const KIND_FLOAT: u8 = 16;
const KIND_DECL_TAG: u8 = 17;
const KIND_TYPE_TAG: u8 = 18;
const KIND_ENUM64: u8 = 19;
const WALK_DEPTH: u8 = 8;

struct Member {
    name_off: u32,
    type_id: u32,
    bit_off: u32,
    bit_size: u32,
}

struct TypeRec {
    kind: u8,
    name_off: u32,
    type_id: u32,
    members: Vec<Member>,
}

struct FieldHit {
    byte_off: usize,
    type_id: u32,
}

struct ParsedBtf {
    strings: Vec<u8>,
    types: Vec<TypeRec>,
}

/// Refuse to attach the deny hooks when `file`, `dentry`, `qstr`, or
/// `linux_binprm` disagree with the offsets compiled into the probes.
/// A wrong `d_name` offset would miss a credential directory or deny the
/// wrong one. The offsets are not CO-RE.
pub fn validate_deny_layout(btf: &[u8]) -> Result<(), String> {
    let parsed = parse_btf(btf)?;
    let file = parsed.find_struct("file")?;
    let f_path = parsed.expect_field("file", file, &["f_path", "__f_path"], FILE_F_PATH_OFF)?;
    let path = parsed.resolve_modifiers(f_path.type_id)?;
    parsed.expect_field("path", path, &["dentry"], PATH_DENTRY_OFF)?;

    let dentry = parsed.find_struct("dentry")?;
    parsed.expect_field("dentry", dentry, &["d_parent"], DENTRY_PARENT_OFF)?;
    let d_name = parsed.expect_field("dentry", dentry, &["d_name", "__d_name"], DENTRY_NAME_OFF)?;
    let qstr = parsed.resolve_modifiers(d_name.type_id)?;
    parsed.expect_field("qstr", qstr, &["name"], QSTR_NAME_OFF)?;

    let binprm = parsed.find_struct("linux_binprm")?;
    parsed.expect_field("linux_binprm", binprm, &["file"], BINPRM_FILE_OFF)?;
    Ok(())
}

/// Validate extended kernel struct offsets used by block-device, inode,
/// mount-aware path walking, and `ptrace` LSM hooks.
pub fn validate_extended_layout(btf: &[u8]) -> Result<(), String> {
    let parsed = parse_btf(btf)?;
    let file = parsed.find_struct("file")?;
    parsed.expect_field("file", file, &["f_inode"], FILE_F_INODE_OFF)?;
    let f_path = parsed.expect_field("file", file, &["f_path", "__f_path"], FILE_F_PATH_OFF)?;
    let path = parsed.resolve_modifiers(f_path.type_id)?;
    parsed.expect_field("path", path, &["mnt"], PATH_MNT_OFF)?;

    let dentry = parsed.find_struct("dentry")?;
    parsed.expect_field("dentry", dentry, &["d_inode"], DENTRY_INODE_OFF)?;

    let inode = parsed.find_struct("inode")?;
    parsed.expect_field("inode", inode, &["i_mode"], INODE_I_MODE_OFF)?;
    parsed.expect_field("inode", inode, &["i_sb"], INODE_I_SB_OFF)?;
    parsed.expect_field("inode", inode, &["i_ino"], INODE_I_INO_OFF)?;

    let sb = parsed.find_struct("super_block")?;
    parsed.expect_field("super_block", sb, &["s_dev"], SB_S_DEV_OFF)?;

    let task = parsed.find_struct("task_struct")?;
    parsed.expect_field("task_struct", task, &["pid"], TASK_PID_OFF)?;
    parsed.expect_field("task_struct", task, &["tgid"], TASK_TGID_OFF)?;

    let mount = parsed.find_struct("mount")?;
    parsed.expect_field("mount", mount, &["mnt_parent"], MOUNT_PARENT_OFF)?;
    parsed.expect_field("mount", mount, &["mnt_mountpoint"], MOUNT_MOUNTPOINT_OFF)?;
    parsed.expect_field("mount", mount, &["mnt"], MOUNT_MNT_OFF)?;

    let vfsmount = parsed.find_struct("vfsmount")?;
    parsed.expect_field("vfsmount", vfsmount, &["mnt_root"], VFSMOUNT_ROOT_OFF)?;
    Ok(())
}

/// Byte offsets the probe needs to read a btrfs inode's subvolume ID.
/// Unlike the offsets above they are not compiled in: btrfs structs move
/// with the kernel config, so the loader hands these to the probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtrfsOffsets {
    pub s_magic: u64,
    pub vfs_inode: u64,
    pub root: u64,
    pub root_id: u64,
}

/// `module` is `/sys/kernel/btf/btrfs`, for a kernel where btrfs is a module
/// and vmlinux BTF does not describe it. `Err` when neither blob does.
pub fn btrfs_offsets(btf: &[u8], module: Option<&[u8]>) -> Result<BtrfsOffsets, String> {
    let mut parsed = parse_btf(btf)?;
    if let Some(module) = module {
        parsed.append_split(module)?;
    }
    let field = |type_id: u32, owner: &str, name: &str| {
        parsed
            .find_field(type_id, &[name], 0, 0)?
            .ok_or_else(|| format!("vmlinux BTF has no field {owner}.{name}"))
    };
    let sb = parsed.find_struct("super_block")?;
    let s_magic = field(sb, "super_block", "s_magic")?;
    let inode = parsed.find_struct("btrfs_inode")?;
    let vfs_inode = field(inode, "btrfs_inode", "vfs_inode")?;
    let root = field(inode, "btrfs_inode", "root")?;
    let btrfs_root = parsed.find_struct("btrfs_root")?;
    let root_key = field(btrfs_root, "btrfs_root", "root_key")?;
    let key_type = parsed.resolve_modifiers(root_key.type_id)?;
    let objectid = field(key_type, "btrfs_key", "objectid")?;
    Ok(BtrfsOffsets {
        s_magic: s_magic.byte_off as u64,
        vfs_inode: vfs_inode.byte_off as u64,
        root: root.byte_off as u64,
        root_id: (root_key.byte_off + objectid.byte_off) as u64,
    })
}

fn parse_btf(data: &[u8]) -> Result<ParsedBtf, String> {
    let (types, strings) = btf_sections(data)?;
    if strings.first() != Some(&0) {
        return Err(
            "vmlinux BTF string section is missing its leading NUL. Refusing to attach".to_string(),
        );
    }
    Ok(ParsedBtf {
        strings: strings.to_vec(),
        types: parse_types(types)?,
    })
}

/// The type and string sections of one BTF blob.
fn btf_sections(data: &[u8]) -> Result<(&[u8], &[u8]), String> {
    if data.len() < 24 {
        return Err("vmlinux BTF is truncated. Refusing to attach".to_string());
    }
    let magic = u16::from_le_bytes([data[0], data[1]]);
    if magic == BTF_MAGIC_BE {
        return Err("vmlinux BTF is not little-endian. Refusing to attach".to_string());
    }
    if magic != BTF_MAGIC_LE {
        return Err("vmlinux BTF magic is not recognized. Refusing to attach".to_string());
    }
    if data[2] != 1 {
        return Err(format!(
            "vmlinux BTF version {} is unsupported. Refusing to attach",
            data[2]
        ));
    }
    let hdr_len = read_u32(data, 4)?;
    if hdr_len < 24 {
        return Err("vmlinux BTF header is truncated. Refusing to attach".to_string());
    }
    let hdr_len = usize::try_from(hdr_len).map_err(|_| refuse("vmlinux BTF header"))?;
    if hdr_len > data.len() {
        return Err("vmlinux BTF is truncated. Refusing to attach".to_string());
    }
    let type_off = u32_as_usize(read_u32(data, 8)?)?;
    let type_len = u32_as_usize(read_u32(data, 12)?)?;
    let str_off = u32_as_usize(read_u32(data, 16)?)?;
    let str_len = u32_as_usize(read_u32(data, 20)?)?;
    let type_start = hdr_len
        .checked_add(type_off)
        .ok_or_else(|| refuse("vmlinux BTF type section"))?;
    let type_end = type_start
        .checked_add(type_len)
        .ok_or_else(|| refuse("vmlinux BTF type section"))?;
    let str_start = hdr_len
        .checked_add(str_off)
        .ok_or_else(|| refuse("vmlinux BTF string section"))?;
    let str_end = str_start
        .checked_add(str_len)
        .ok_or_else(|| refuse("vmlinux BTF string section"))?;
    if type_end > data.len() || str_end > data.len() {
        return Err("vmlinux BTF is truncated. Refusing to attach".to_string());
    }
    Ok((&data[type_start..type_end], &data[str_start..str_end]))
}

fn parse_types(raw: &[u8]) -> Result<Vec<TypeRec>, String> {
    let mut types = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        if raw.len() - pos < 12 {
            return Err("vmlinux BTF type section is truncated. Refusing to attach".to_string());
        }
        let name_off = read_u32(raw, pos)?;
        let info = read_u32(raw, pos + 4)?;
        let type_id = read_u32(raw, pos + 8)?;
        let kind = u8::try_from((info >> 24) & 0x1f).unwrap_or(0);
        let vlen = usize::from(u16::try_from(info & 0xffff).unwrap_or(0));
        let kflag = info >> 31 != 0;
        pos += 12;
        let extra = extra_len(kind, vlen)?;
        if raw.len() - pos < extra {
            return Err("vmlinux BTF type section is truncated. Refusing to attach".to_string());
        }
        let members = if kind == KIND_STRUCT || kind == KIND_UNION {
            parse_members(&raw[pos..pos + extra], kflag)?
        } else {
            Vec::new()
        };
        types.push(TypeRec {
            kind,
            name_off,
            type_id,
            members,
        });
        pos += extra;
    }
    Ok(types)
}

fn extra_len(kind: u8, vlen: usize) -> Result<usize, String> {
    let bytes = match kind {
        KIND_INT | KIND_VAR | KIND_DECL_TAG => Some(4),
        KIND_ARRAY => Some(12),
        KIND_STRUCT | KIND_UNION | KIND_DATASEC | KIND_ENUM64 => vlen.checked_mul(12),
        KIND_ENUM | KIND_FUNC_PROTO => vlen.checked_mul(8),
        KIND_PTR | KIND_FWD | KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT
        | KIND_FUNC | KIND_FLOAT | KIND_TYPE_TAG => Some(0),
        _ => {
            return Err(format!(
                "vmlinux BTF kind {kind} is unsupported. Refusing to attach"
            ));
        }
    };
    bytes.ok_or_else(|| "vmlinux BTF type is too large. Refusing to attach".to_string())
}

fn parse_members(raw: &[u8], kflag: bool) -> Result<Vec<Member>, String> {
    let mut members = Vec::with_capacity(raw.len() / 12);
    let mut pos = 0;
    while pos + 12 <= raw.len() {
        let raw_off = read_u32(raw, pos + 8)?;
        let (bit_off, bit_size) = if kflag {
            (raw_off & 0x00ff_ffff, raw_off >> 24)
        } else {
            (raw_off, 0)
        };
        members.push(Member {
            name_off: read_u32(raw, pos)?,
            type_id: read_u32(raw, pos + 4)?,
            bit_off,
            bit_size,
        });
        pos += 12;
    }
    Ok(members)
}

impl ParsedBtf {
    /// Add a module's split BTF. Its type ids and string offsets continue
    /// after the base ones, so appending both sections resolves them.
    fn append_split(&mut self, data: &[u8]) -> Result<(), String> {
        let (types, strings) = btf_sections(data)?;
        self.types.extend(parse_types(types)?);
        self.strings.extend_from_slice(strings);
        Ok(())
    }

    fn string(&self, off: u32) -> Result<&str, String> {
        let off = u32_as_usize(off)?;
        let rest = self
            .strings
            .get(off..)
            .ok_or_else(|| refuse("vmlinux BTF string offset"))?;
        let end = rest
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| refuse("vmlinux BTF string"))?;
        std::str::from_utf8(&rest[..end])
            .map_err(|_| "vmlinux BTF string is not utf-8. Refusing to attach".to_string())
    }

    fn type_rec(&self, id: u32) -> Result<&TypeRec, String> {
        if id == 0 {
            return Err("vmlinux BTF type id 0 has no record. Refusing to attach".to_string());
        }
        let index = u32_as_usize(id - 1)?;
        self.types
            .get(index)
            .ok_or_else(|| refuse("vmlinux BTF type id"))
    }

    fn resolve_modifiers(&self, mut id: u32) -> Result<u32, String> {
        for _ in 0..WALK_DEPTH {
            let kind = self.type_rec(id)?.kind;
            match kind {
                KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG => {
                    id = self.type_rec(id)?.type_id;
                }
                _ => return Ok(id),
            }
        }
        Err("vmlinux BTF type modifiers are nested too deeply. Refusing to attach".to_string())
    }

    fn find_struct(&self, name: &str) -> Result<u32, String> {
        for (index, ty) in self.types.iter().enumerate() {
            if ty.kind == KIND_STRUCT && self.string(ty.name_off)? == name {
                let id = u32::try_from(index + 1).map_err(|_| refuse("vmlinux BTF type id"))?;
                return Ok(id);
            }
        }
        Err(format!(
            "vmlinux BTF has no struct `{name}`. Refusing to attach"
        ))
    }

    fn find_field(
        &self,
        type_id: u32,
        names: &[&str],
        base: usize,
        depth: u8,
    ) -> Result<Option<FieldHit>, String> {
        if depth > WALK_DEPTH {
            return Ok(None);
        }
        let resolved = self.resolve_modifiers(type_id)?;
        let ty = self.type_rec(resolved)?;
        if ty.kind != KIND_STRUCT && ty.kind != KIND_UNION {
            return Ok(None);
        }
        for member in &ty.members {
            if member.bit_size != 0 || member.bit_off % 8 != 0 {
                continue;
            }
            let byte = base
                .checked_add(u32_as_usize(member.bit_off / 8)?)
                .ok_or_else(|| refuse("vmlinux BTF field offset"))?;
            let name = self.string(member.name_off)?;
            if names.contains(&name) {
                return Ok(Some(FieldHit {
                    byte_off: byte,
                    type_id: member.type_id,
                }));
            }
            if name.is_empty()
                && let Some(hit) = self.find_field(member.type_id, names, byte, depth + 1)?
            {
                return Ok(Some(hit));
            }
        }
        Ok(None)
    }

    fn expect_field(
        &self,
        root: &str,
        type_id: u32,
        names: &[&str],
        expected: usize,
    ) -> Result<FieldHit, String> {
        let label = names[0];
        match self.find_field(type_id, names, 0, 0)? {
            Some(hit) if hit.byte_off == expected => Ok(hit),
            Some(hit) => Err(format!(
                "vmlinux BTF field {root}.{label} is at offset {}, the probe expects offset {expected}. Refusing to attach",
                hit.byte_off
            )),
            None => Err(format!(
                "vmlinux BTF has no field {root}.{label}. Refusing to attach"
            )),
        }
    }
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, String> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or_else(|| refuse("vmlinux BTF"))?;
    let bytes: [u8; 4] = bytes.try_into().map_err(|_| refuse("vmlinux BTF"))?;
    Ok(u32::from_le_bytes(bytes))
}

fn u32_as_usize(value: u32) -> Result<usize, String> {
    usize::try_from(value).map_err(|_| refuse("vmlinux BTF offset"))
}

fn refuse(what: &str) -> String {
    format!("{what} is not usable. Refusing to attach")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Layout from Linux 7.3 (`__string` comm fields, BTF size 24).
    const FORK_DATA_LOC: &str = "\
name: sched_process_fork
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
	field:int common_pid;	offset:4;	size:4;	signed:1;

	field:__data_loc char[] parent_comm;	offset:8;	size:4;	signed:0;
	field:pid_t parent_pid;	offset:12;	size:4;	signed:1;
	field:__data_loc char[] child_comm;	offset:16;	size:4;	signed:0;
	field:pid_t child_pid;	offset:20;	size:4;	signed:1;

print fmt: \"comm=%s pid=%d child_comm=%s child_pid=%d\"
";

    /// `syscalls/sys_enter_openat`: named argument slots, not `args[6]`.
    /// A later `__data_loc` for the copied path is ignored.
    const OPENAT_NAMED: &str = "\
name: sys_enter_openat
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
	field:int common_pid;	offset:4;	size:4;	signed:1;

	field:int nr;	offset:8;	size:4;	signed:1;
	field:int dfd;	offset:16;	size:8;	signed:0;
	field:const char * filename;	offset:24;	size:8;	signed:0;
	field:int flags;	offset:32;	size:8;	signed:0;
	field:umode_t mode;	offset:40;	size:8;	signed:0;
	field:__data_loc char[] __filename_val;	offset:48;	size:4;	signed:0;
";

    /// `raw_syscalls/sys_enter`. The probes do not attach to this event.
    const RAW_SYS_ENTER: &str = "\
	field:long id;	offset:8;	size:8;	signed:1;
	field:unsigned long args[6];	offset:16;	size:48;	signed:0;
";

    /// Older kernels inlined `char comm[16]`, which pushed `child_pid` to 44.
    const FORK_INLINE_COMM: &str = "\
	field:char parent_comm[16];	offset:8;	size:16;	signed:0;
	field:pid_t parent_pid;	offset:24;	size:4;	signed:1;
	field:char child_comm[16];	offset:28;	size:16;	signed:0;
	field:pid_t child_pid;	offset:44;	size:4;	signed:1;
";

    #[test]
    fn accepts_the_data_loc_layout() {
        assert!(validate_trace_formats(FORK_DATA_LOC, OPENAT_NAMED).is_ok());
    }

    #[test]
    fn rejects_the_inlined_comm_layout() {
        let err = validate_trace_formats(FORK_INLINE_COMM, OPENAT_NAMED).unwrap_err();
        assert!(err.contains("offset 44"), "{err}");
        assert!(err.contains("offset 20"), "{err}");
    }

    #[test]
    fn rejects_the_raw_sys_enter_args_array() {
        let err = validate_trace_formats(FORK_DATA_LOC, RAW_SYS_ENTER).unwrap_err();
        assert!(err.contains("filename"), "{err}");
        assert!(err.contains("no field"), "{err}");
    }

    #[test]
    fn rejects_openat_when_filename_moves() {
        let moved = OPENAT_NAMED.replace(
            "field:const char * filename;\toffset:24;\tsize:8;",
            "field:const char * filename;\toffset:32;\tsize:8;",
        );
        assert_ne!(moved, OPENAT_NAMED);
        let err = validate_trace_formats(FORK_DATA_LOC, &moved).unwrap_err();
        assert!(err.contains("filename"), "{err}");
        assert!(err.contains("offset 32"), "{err}");
        assert!(err.contains("offset 24"), "{err}");
    }

    struct BtfBuilder {
        strings: Vec<u8>,
        types: Vec<u8>,
        /// Length of the base strings, for a module's split BTF.
        str_base: u32,
    }

    impl BtfBuilder {
        fn new() -> Self {
            Self {
                strings: vec![0],
                types: Vec::new(),
                str_base: 0,
            }
        }

        fn split(base: &BtfBuilder) -> Self {
            Self {
                strings: Vec::new(),
                types: Vec::new(),
                str_base: u32::try_from(base.strings.len()).unwrap(),
            }
        }

        fn intern(&mut self, text: &str) -> u32 {
            if text.is_empty() {
                return 0;
            }
            let off = self.str_base + u32::try_from(self.strings.len()).unwrap();
            self.strings.extend(text.as_bytes());
            self.strings.push(0);
            off
        }

        fn add(
            &mut self,
            name: &str,
            kind: u8,
            vlen: u32,
            kflag: bool,
            type_or_size: u32,
            extra: &[u8],
        ) {
            let name_off = self.intern(name);
            let mut info = vlen | (u32::from(kind) << 24);
            if kflag {
                info |= 1 << 31;
            }
            self.types.extend(name_off.to_le_bytes());
            self.types.extend(info.to_le_bytes());
            self.types.extend(type_or_size.to_le_bytes());
            self.types.extend(extra);
        }

        fn finish(self) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend(0xeb9fu16.to_le_bytes());
            out.push(1);
            out.push(0);
            out.extend(24u32.to_le_bytes());
            out.extend(0u32.to_le_bytes());
            let type_len = u32::try_from(self.types.len()).unwrap();
            out.extend(type_len.to_le_bytes());
            out.extend(type_len.to_le_bytes());
            let str_len = u32::try_from(self.strings.len()).unwrap();
            out.extend(str_len.to_le_bytes());
            out.extend(self.types);
            out.extend(self.strings);
            out
        }
    }

    fn member(name_off: u32, type_id: u32, byte_off: u32, bit_size: u32, kflag: bool) -> [u8; 12] {
        let bit_off = byte_off.saturating_mul(8);
        let raw = if kflag {
            (bit_off & 0x00ff_ffff) | (bit_size << 24)
        } else {
            bit_off
        };
        let mut bytes = [0u8; 12];
        bytes[0..4].copy_from_slice(&name_off.to_le_bytes());
        bytes[4..8].copy_from_slice(&type_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&raw.to_le_bytes());
        bytes
    }

    /// Minimal vmlinux-shaped blob. `file_union_at` is the byte offset of the
    /// anonymous union that holds `f_path`.
    fn credential_btf(file_union_at: u32) -> Vec<u8> {
        let mut btf = BtfBuilder::new();
        let name_name = btf.intern("name");
        let d_parent = btf.intern("d_parent");
        let d_name = btf.intern("d_name");
        let d_name_alt = btf.intern("__d_name");
        let dentry_name = btf.intern("dentry");
        let f_path = btf.intern("f_path");
        let f_path_alt = btf.intern("__f_path");
        let file_name = btf.intern("file");
        let have_execfd = btf.intern("have_execfd");

        // 1 int, 2 char*, 3 qstr, 4 const qstr, 5 dentry*, 6 dentry,
        // 7 name union, 8 path, 9 const path, 10 f_path union, 11 file,
        // 12 file*, 13 linux_binprm.
        btf.add("byte", super::KIND_INT, 0, false, 1, &[0, 0, 0, 0]);
        btf.add("", super::KIND_PTR, 0, false, 1, &[]);
        let qstr_members = member(name_name, 2, 8, 0, false);
        btf.add("qstr", super::KIND_STRUCT, 1, false, 16, &qstr_members);
        btf.add("", super::KIND_CONST, 0, false, 3, &[]);
        btf.add("", super::KIND_PTR, 0, false, 6, &[]);
        let mut dentry_members = Vec::new();
        dentry_members.extend(member(d_parent, 5, 24, 0, false));
        dentry_members.extend(member(0, 7, 32, 0, false));
        btf.add("dentry", super::KIND_STRUCT, 2, false, 64, &dentry_members);
        let mut name_union = Vec::new();
        name_union.extend(member(d_name, 4, 0, 0, false));
        name_union.extend(member(d_name_alt, 3, 0, 0, false));
        btf.add("", super::KIND_UNION, 2, false, 16, &name_union);
        let path_members = member(dentry_name, 5, 8, 0, false);
        btf.add("path", super::KIND_STRUCT, 1, false, 16, &path_members);
        btf.add("", super::KIND_CONST, 0, false, 8, &[]);
        let mut path_union = Vec::new();
        path_union.extend(member(f_path, 9, 0, 0, false));
        path_union.extend(member(f_path_alt, 8, 0, 0, false));
        btf.add("", super::KIND_UNION, 2, false, 16, &path_union);
        let file_members = member(0, 10, file_union_at, 0, false);
        btf.add("file", super::KIND_STRUCT, 1, false, 256, &file_members);
        btf.add("", super::KIND_PTR, 0, false, 11, &[]);
        let mut binprm = Vec::new();
        binprm.extend(member(have_execfd, 1, 56, 1, true));
        binprm.extend(member(file_name, 12, 88, 0, true));
        btf.add("linux_binprm", super::KIND_STRUCT, 2, true, 256, &binprm);
        btf.finish()
    }

    #[test]
    fn btrfs_offsets_come_from_the_module_when_vmlinux_has_none() {
        // Base: 1 int, 2 super_block.
        let mut base = BtfBuilder::new();
        let s_magic = base.intern("s_magic");
        base.add("u64", super::KIND_INT, 0, false, 8, &[0, 0, 0, 0]);
        let sb = member(s_magic, 1, 96, 0, false);
        base.add("super_block", super::KIND_STRUCT, 1, false, 128, &sb);

        // Module: 3 btrfs_key, 4 btrfs_root, 5 btrfs_inode.
        let mut module = BtfBuilder::split(&base);
        let objectid = module.intern("objectid");
        let root_key = module.intern("root_key");
        let root = module.intern("root");
        let vfs_inode = module.intern("vfs_inode");
        let key = member(objectid, 1, 0, 0, false);
        module.add("btrfs_key", super::KIND_STRUCT, 1, false, 17, &key);
        let fields = member(root_key, 3, 40, 0, false);
        module.add("btrfs_root", super::KIND_STRUCT, 1, false, 64, &fields);
        let mut inode = Vec::new();
        inode.extend(member(root, 1, 0, 0, false));
        inode.extend(member(vfs_inode, 1, 320, 0, false));
        module.add("btrfs_inode", super::KIND_STRUCT, 2, false, 512, &inode);

        let (base, module) = (base.finish(), module.finish());
        assert!(super::btrfs_offsets(&base, None).is_err());
        assert_eq!(
            super::btrfs_offsets(&base, Some(&module)),
            Ok(super::BtrfsOffsets {
                s_magic: 96,
                vfs_inode: 320,
                root: 0,
                root_id: 40,
            })
        );
    }

    #[test]
    fn deny_layout_accepts_the_compiled_offsets() {
        assert!(validate_deny_layout(&credential_btf(64)).is_ok());
    }

    #[test]
    fn deny_layout_rejects_a_moved_f_path() {
        let err = validate_deny_layout(&credential_btf(72)).unwrap_err();
        assert!(err.contains("file.f_path"), "{err}");
        assert!(err.contains("offset 72"), "{err}");
        assert!(err.contains("offset 64"), "{err}");
        assert!(err.contains("Refusing to attach"), "{err}");
    }

    #[test]
    fn deny_layout_rejects_big_endian_magic() {
        let mut bytes = credential_btf(64);
        // Big-endian encoding of the BTF magic. A little-endian read is 0x9feb.
        bytes[0] = 0xeb;
        bytes[1] = 0x9f;
        let err = validate_deny_layout(&bytes).unwrap_err();
        assert!(err.contains("little-endian"), "{err}");
        assert!(err.contains("Refusing to attach"), "{err}");
    }

    #[test]
    #[ignore = "reads the host vmlinux and is not part of check.sh"]
    fn host_vmlinux_matches_deny_offsets() {
        let bytes = std::fs::read("/sys/kernel/btf/vmlinux").expect("vmlinux BTF");
        validate_deny_layout(&bytes).unwrap();
    }

    #[test]
    #[ignore = "reads the host vmlinux and is not part of check.sh"]
    fn host_vmlinux_matches_extended_offsets() {
        let bytes = std::fs::read("/sys/kernel/btf/vmlinux").expect("vmlinux BTF");
        validate_extended_layout(&bytes).unwrap();
    }
}
