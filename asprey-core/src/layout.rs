//! Check the running kernel's tracepoint record against the offsets the
//! probe was compiled with. A mismatched `child_pid` would poison `TRACKED`,
//! and a mismatched `filename` slot would read the wrong pointer, so the
//! daemon refuses to attach.

use asprey_common::{FORK_CHILD_PID_OFF, FORK_CHILD_PID_SIZE, SYSCALL_ARGS_OFF};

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
}
