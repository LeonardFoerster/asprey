//! asprey daemon: attach the probes, follow an agent process tree, log events.
//!
//! Asprey's prototype binary. JSON events go to stdout (or `--log-file`).
//! Detections, tree updates, and counters go to stderr. `--status` draws one
//! line on `/dev/tty`.

mod load;
mod log_out;
mod notify;
mod status_out;
mod ui_log;

use std::io::{self, BufWriter, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use asprey_common::{PENDING_FORK_BIT, TrackedProc, kind_name};
use asprey_core::{
    AGENTS_CONFIG_PATH, AgentBoard, AgentFile, BOOT_CONFIG_PATH, BoardEvent, EmitMode,
    EnforceAction, EnforceGate, FlagSet, INTEREST_NOISE, InstallEntry, PathPins, Policy,
    PolicySource, ProcSnapshot, ProcTree, ReconcilePlan, RuleAction, SeedEdit, Selector, Severity,
    StatusCursor, StatusEvent, StatusTracker, TrackedSeed, TreeUpdate, agent_presence,
    agents_to_json, alerts_include_medium, apply_agent_file, boot_policy, check_config,
    counter_advanced, deny_names, deny_rules_from_policy, enabled_agent_ids, enforce_gate,
    enforcement_action, env_prefix_deny_enabled, event_from_bytes, event_start_ticks,
    format_denied_line, format_detection_line, format_enforced_fallback_line, format_enforced_line,
    format_identity_line, gnu_build_id, include_known_agents, install_boot_file, installed_agents,
    interpret, known_agent_ids, list_briefs_for, load_boot_config, merge_installed,
    open_private_event_log, parse_agents, parse_config, parse_proc_stat, plan_pin_candidates,
    plan_reconcile, plan_sync_seed, read_cwd, read_info_with, read_install_entries, read_lossy,
    record_component_match, resolve, resolve_event, seed_agents, select_pins, select_tree,
    soften_excepted, task_dir, to_json_line, unblocked_path_classes, validate_trace_formats,
};
use aya::maps::MapError;
use clap::Parser;

use crate::log_out::Session;
use crate::status_out::{StatusOut, StatusRefresh};

use crate::load::{Probe, sum_counters};

#[derive(Debug, Parser)]
#[command(
    name = "asprey",
    version,
    about = "Asprey: observe file, process, and network activity of an AI coding agent"
)]
struct Opt {
    /// Thread-group id to follow. Repeatable.
    #[arg(long = "pid")]
    pids: Vec<u32>,

    /// Match `/proc/<pid>/comm` or the executable basename. Repeatable.
    #[arg(long = "name")]
    names: Vec<String>,

    /// Match when `/proc/<pid>/cgroup` contains this text. Repeatable.
    #[arg(long = "cgroup")]
    cgroups: Vec<String>,

    /// Also follow the built-in agent catalog. Off unless set.
    #[arg(long)]
    auto: bool,

    /// JSON policy file. Replaces the built-in rules.
    #[arg(long)]
    policy: Option<PathBuf>,

    /// Append JSON events to this file instead of stdout.
    #[arg(long)]
    log_file: Option<PathBuf>,

    /// Log only events that raise a policy alert.
    #[arg(long)]
    alerts_only: bool,

    /// Also log noisy opens (libraries, /proc, /sys, /dev). Hidden by default.
    #[arg(long)]
    all_events: bool,

    /// How often to rescan `/proc`, in milliseconds.
    #[arg(long)]
    discover_ms: Option<u64>,

    /// How often to print counters on stderr, in milliseconds. 0 disables them.
    #[arg(long)]
    stats_ms: Option<u64>,

    /// Draw a one-line status on the controlling terminal.
    #[arg(long)]
    status: bool,

    /// How often to refresh the status clock, in milliseconds.
    #[arg(long)]
    status_ms: Option<u64>,

    /// Quiet time before the status returns to idle, in milliseconds.
    #[arg(long)]
    status_idle_ms: Option<u64>,

    /// How long an alert reason stays on the status line, in milliseconds.
    #[arg(long)]
    status_hold_ms: Option<u64>,

    /// Terminate a process that opens, execs, or connects to a sensitive path.
    /// Off unless set. A failed kill leaves that event as an alert.
    #[arg(long)]
    enforce: bool,

    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Debug, clap::Subcommand)]
enum Cmd {
    /// Attach the live TUI to a running asprey daemon.
    Tui {
        #[arg(long, default_value = ui_log::UI_SOCK_NAME)]
        socket: String,
    },

    /// Parse a boot file and write it to /etc/asprey/config.yml. Does not attach.
    InstallBoot {
        /// YAML to parse before any write.
        path: PathBuf,
    },
    /// Show what a boot file would block. Loads nothing. Exits 1 when that is
    /// less than the built-in lists, and 2 when the daemon would refuse it.
    CheckConfig {
        /// The boot file. Defaults to /etc/asprey/config.yml.
        path: Option<PathBuf>,
    },
}

fn flag_set(opt: &Opt) -> FlagSet {
    FlagSet {
        selector_present: opt.auto
            || !opt.pids.is_empty()
            || !opt.names.is_empty()
            || !opt.cgroups.is_empty(),
        pids: opt.pids.clone(),
        names: opt.names.clone(),
        cgroups: opt.cgroups.clone(),
        auto: opt.auto,
        enforce: opt.enforce,
        status: opt.status,
        alerts_only: opt.alerts_only,
        all_events: opt.all_events,
        log_file: opt.log_file.clone(),
        policy_path: opt.policy.clone(),
        discover_ms: opt.discover_ms,
        stats_ms: opt.stats_ms,
        status_ms: opt.status_ms,
        status_idle_ms: opt.status_idle_ms,
        status_hold_ms: opt.status_hold_ms,
    }
}

static ARGV_CAPTURE: AtomicBool = AtomicBool::new(false);
static mut CAPTURED_ARGC: libc::c_int = 0;
static mut CAPTURED_ARGV: *mut *mut libc::c_char = std::ptr::null_mut();

#[used]
#[unsafe(link_section = ".init_array")]
static INIT_ARRAY: extern "C" fn(libc::c_int, *mut *mut libc::c_char, *mut *mut libc::c_char) =
    capture_argv;

extern "C" fn capture_argv(
    argc: libc::c_int,
    argv: *mut *mut libc::c_char,
    _envp: *mut *mut libc::c_char,
) {
    unsafe {
        CAPTURED_ARGC = argc;
        CAPTURED_ARGV = argv;
    }
    ARGV_CAPTURE.store(true, Ordering::Release);
}

fn mask_process_identity() {
    let name = asprey_common::MASKED_NAME;
    unsafe {
        libc::prctl(libc::PR_SET_NAME, name.as_ptr(), 0, 0, 0);
    }
    if !ARGV_CAPTURE.load(Ordering::Acquire) {
        return;
    }
    unsafe {
        let argc = CAPTURED_ARGC;
        let argv = CAPTURED_ARGV;
        if argc <= 0 || argv.is_null() {
            return;
        }
        let start = *argv;
        let last = *argv.offset((argc - 1) as isize);
        if start.is_null() || last.is_null() {
            return;
        }
        let last_len = libc::strlen(last);
        let end = last.add(last_len + 1);
        let total = end.offset_from(start);
        if total <= 0 {
            return;
        }
        let total = total as usize;
        std::ptr::write_bytes(start, 0, total);
        let copy_len = (name.len() - 1).min(total.saturating_sub(1));
        std::ptr::copy_nonoverlapping(name.as_ptr(), start.cast::<u8>(), copy_len);
    }
}

fn ensure_private_parent(path: &Path) {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            let _ = std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent);
        }
    }
}

fn write_private_file(path: &Path, body: &str) -> io::Result<()> {
    ensure_private_parent(path);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(body.as_bytes())
}

/// Print the report on stdout and return the exit status.
fn check_config_command(path: Option<&Path>) -> i32 {
    // A named file must exist. A missing default file is what the daemon
    // replaces with the compiled example.
    let file = path.unwrap_or(Path::new(BOOT_CONFIG_PATH));
    let read = std::fs::read_to_string(file);
    let loaded = match (path, read) {
        (Some(_), Err(err)) => Err(format!("read {}: {err}", file.display())),
        (Some(_), Ok(text)) => {
            parse_config(&text).map_err(|err| format!("parse {}: {err}", file.display()))
        }
        (None, read) => load_boot_config(read).map(|boot| {
            if boot.from_example {
                println!("{BOOT_CONFIG_PATH} is missing; checking the compiled example");
            }
            boot.config
        }),
    };
    match loaded.and_then(check_config) {
        Ok(report) => {
            for line in report.lines() {
                println!("{line}");
            }
            i32::from(report.exit_status())
        }
        Err(err) => {
            eprintln!("error: {err}");
            2
        }
    }
}

fn main() -> anyhow::Result<()> {
    let opt = Opt::parse();
    mask_process_identity();
    match opt.cmd {
        Some(Cmd::Tui { socket }) => return ui_log::run_tui(&socket),
        Some(Cmd::InstallBoot { path }) => {
            let text = std::fs::read_to_string(&path)
                .map_err(|err| anyhow::anyhow!("read {}: {err}", path.display()))?;
            install_boot_file(&text, Path::new("/etc/asprey")).map_err(anyhow::Error::msg)?;
            return Ok(());
        }
        Some(Cmd::CheckConfig { path }) => process::exit(check_config_command(path.as_deref())),
        None => {}
    }
    let flags = flag_set(&opt);
    // A selector flag is a one-off run and skips the boot file and the
    // example, including when either would turn enforcement on. That run
    // keeps the built-in component list. A boot-file run does not.
    let from_boot = !flags.selector_present;
    let boot = if flags.selector_present {
        None
    } else {
        Some(
            load_boot_config(std::fs::read_to_string(BOOT_CONFIG_PATH))
                .map_err(anyhow::Error::msg)?,
        )
    };
    let boot_sha256 = match &boot {
        Some(loaded) => loaded.boot_sha256.clone(),
        None => "none".to_string(),
    };
    let from_example = boot.as_ref().is_some_and(|loaded| loaded.from_example);
    let file = boot.map(|loaded| loaded.config);
    let mut run = resolve(file, flags).map_err(anyhow::Error::msg)?;
    let mut selector = Selector {
        pids: run.pids.clone(),
        names: run.names.clone(),
        cgroups: run.cgroups.clone(),
        ..Selector::default()
    };
    // The agents file is a boot-file feature. A selector flag, including
    // `--auto`, keeps the compiled catalog and does not read or write the file.
    let boot_agents = if from_boot && run.auto {
        Some(prepare_boot_agents()?)
    } else {
        None
    };
    if let Some(agents) = &boot_agents {
        apply_agent_file(&mut selector, &agents.file);
    } else if run.auto {
        include_known_agents(&mut selector);
    }
    // Open the tty before the logger so a missing terminal fails before
    // attach. The frame, when stderr is a wide terminal, is entered by the
    // logger and then pinned to this tty so the last-line row is not drawn.
    let status_out = if run.status {
        Some(StatusOut::open().map_err(|err| {
            anyhow::anyhow!("open /dev/tty: {err}; --status needs a controlling terminal")
        })?)
    } else {
        None
    };
    let session = log_out::install()?;
    let _restore = log_out::Restore(session.clone());
    if !session.is_frame() {
        match ui_log::UiHub::bind(ui_log::UI_SOCK_NAME) {
            Ok(hub) => session.attach_ui_hub(Arc::new(hub)),
            Err(err) => log::warn!("bind {}: {err}", ui_log::UI_SOCK_NAME),
        }
    }
    let status = status_out.map(|out| {
        let shared = Arc::new(Mutex::new(out));
        session.attach_status(Arc::clone(&shared));
        shared
    });
    let discover_every = Duration::from_millis(run.discover_ms.max(200));
    let stats_every = (run.stats_ms > 0).then(|| Duration::from_millis(run.stats_ms));
    let status_refresh_ms = run.status_ms.max(50);
    let status_idle_ms = run.status_idle_ms.max(200);
    let status_hold_ms = run.status_hold_ms.max(200);
    let ring_wait_ms = if run.status {
        i32::try_from(status_refresh_ms.min(200)).unwrap_or(200)
    } else {
        200
    };
    let emit_mode = run.emit;

    let mut policy = match &run.policy {
        PolicySource::Path(path) => Policy::load(path).map_err(anyhow::Error::msg)?,
        PolicySource::Inline(policy) => policy.clone(),
        PolicySource::Builtin => Policy::builtin(),
    };
    // Without `actions`, neither a `policy:` section nor `--policy` can put
    // the component list back beside the file's `rules`.
    if from_boot {
        policy = boot_policy(policy, run.actions.as_ref());
    }
    if !from_boot {
        if run.enforce {
            run.rules = deny_rules_from_policy(&policy);
            if run.rules.is_empty() {
                anyhow::bail!(
                    "enforce requires a policy that names a component. Refusing to attach"
                );
            }
        } else {
            log::warn!("prevention=off reason=selector");
        }
    }
    if from_example {
        log::info!("config source=example");
    }
    log::info!(
        "policy components={} basenames={} exec_names={} metadata_addrs={} unusual_ports={} emit_mode={}",
        policy.sensitive_components.len(),
        policy.sensitive_basenames.len(),
        policy.alert_exec_basenames.len(),
        policy.metadata_addrs.len(),
        policy.unusual_ports.len(),
        emit_mode_name(emit_mode)
    );
    if status.is_some() {
        log::info!(
            "status tty idle_ms={status_idle_ms} hold_ms={status_hold_ms} refresh_ms={status_refresh_ms}"
        );
    }
    log::info!("enforce={}", if run.enforce { "on" } else { "off" });
    if let Some(actions) = &run.actions {
        for (class, action) in actions.classes() {
            log::info!("action class={class} action={}", action.as_str());
        }
    } else if !run.rules.is_empty() {
        for rule in &run.rules {
            log::info!(
                "rule path={} action={}",
                flat(&rule.path),
                rule.action.as_str()
            );
        }
    }
    for file in &run.files {
        log::info!(
            "file path={} action={}",
            flat(&file.path),
            file.action.as_str()
        );
    }
    if let Some(agents) = &boot_agents {
        if agents.write {
            let body = agents_to_json(&agents.file);
            if let Err(err) = write_private_file(Path::new(AGENTS_CONFIG_PATH), &body) {
                log::warn!("write {AGENTS_CONFIG_PATH}: {err}");
            }
        }
        log::info!("auto agents={}", enabled_agent_ids(&agents.file));
    } else if run.auto {
        log::info!("auto agents={}", known_agent_ids());
    }
    log_installed_agents();

    ensure_trace_layout()?;
    // A mode error returns before load, so the probes never attach.
    let mut output = EventOut::open(run.log_file.as_deref())?;
    let deny_names = deny_names(&policy, run.actions.as_ref(), &run.rules, &run.files)
        .map_err(|err| anyhow::anyhow!("{err}. Refusing to attach"))?;
    let env_prefix =
        env_prefix_deny_enabled(run.actions.as_ref(), &policy.sensitive_component_prefixes)
            .map_err(|err| anyhow::anyhow!("{err}. Refusing to attach"))?;
    // The prefix compare lives in the LSM hooks. Arming the map without
    // those programs would leave a prefix-only deny as a no-op.
    let denies_names = !deny_names.is_empty() || env_prefix;
    let path_pins = PathPins::for_run(run.actions.as_ref(), denies_names);
    if let Some(actions) = &run.actions {
        for (class, action) in unblocked_path_classes(actions) {
            log::warn!(
                "actions.{class} is {}: its paths are no longer blocked. Set it to deny to block them",
                action.as_str()
            );
        }
    }
    let mut probe = load::load(denies_names || path_pins.any())?;
    load::set_env_prefix_deny(&mut probe, env_prefix)?;
    let path_rules = load::fill_deny(&mut probe, &deny_names)?;
    if probe.hooks_attached() {
        load::fill_exceptions(&mut probe, &run.exceptions)?;
    }
    let home = std::env::var("HOME").ok();
    let report = prepare_pin_report(home.as_deref(), &deny_names, &policy, path_pins);
    if report.missing_required {
        anyhow::bail!("required deny inode was not pinned. Refusing to attach");
    }
    let fill = load::fill_inodes(&mut probe, &report)?;
    log_inode_fill(&fill);
    let mut last_inodes = fill_counts(&fill);
    let our_pid = process::id();
    load::set_stealth_pid(&mut probe, our_pid)?;
    self_check(&mut probe, home.as_deref());
    let mut tree = ProcTree::new();
    let running = Arc::new(AtomicBool::new(true));
    session.attach_running(Arc::clone(&running));
    {
        let running = Arc::clone(&running);
        ctrlc::set_handler(move || running.store(false, Ordering::SeqCst))?;
    }

    let proc_root = Path::new("/proc");
    sync_targets(&mut probe, &mut tree, proc_root, &selector, our_pid)?;

    let mut next_discover = Instant::now() + discover_every;
    let mut next_stats = stats_every.map(|every| Instant::now() + every);
    let mut next_board_publish = Instant::now();
    let mut next_board_age = Instant::now() + Duration::from_secs(1);
    let mut metrics = Metrics::default();
    let mut last_map_full = 0u64;
    let mut next_full_report = Instant::now();
    let mut last_walk_cap = 0u64;
    let mut last_read_denied = 0u64;
    let mut last_lost = (0u64, 0u64);
    let mut next_lost_report = Instant::now();
    let mut tracker = (status.is_some() || !session.is_frame()).then(|| {
        StatusTracker::new(
            Duration::from_millis(status_idle_ms),
            Duration::from_millis(status_hold_ms),
        )
    });
    let mut ui_status_cursor = StatusCursor::default();
    let mut stealth_tui_pid: Option<u32> = None;
    let mode = dashboard_mode(&run, denies_names || path_pins.any());
    let mut board = AgentBoard::with_mode(Duration::from_millis(status_hold_ms), mode);
    let mut status_refresh = status
        .as_ref()
        .map(|_| StatusRefresh::new(Duration::from_millis(status_refresh_ms)));
    let build_id = std::fs::read("/proc/self/exe")
        .ok()
        .and_then(|bytes| gnu_build_id(&bytes))
        .unwrap_or_else(|| "unknown".to_string());
    log::info!(
        "{}",
        format_identity_line(
            &build_id,
            env!("ASPREY_GIT_DESCRIBE"),
            &boot_sha256,
            path_rules,
            fill.inserted,
        )
    );
    log::info!(
        "optional_probes attached={} missing={}",
        probe_list(&probe.optional_attached),
        probe_list(&probe.optional_missing)
    );
    let (mut last_seen, gap) = notify::LastSeen::open(run.log_file.as_deref());
    if let Some(ms) = gap {
        log::info!("gap since_last_seen_ms={ms}");
    }
    log::info!("attached; watching for agent activity");
    notify::ready();
    if tree.is_empty() {
        log::warn!("no process matched the selector yet; rescanning");
    }
    publish_agents(&mut board, &tree, &session);
    let finish_status = FinishStatus(status.as_deref());
    touch_status(
        &mut tracker,
        &mut status_refresh,
        status.as_deref(),
        &mut ui_status_cursor,
        &session,
        false,
    );

    while running.load(Ordering::SeqCst) {
        if let Some(stamp) = last_seen.as_mut() {
            stamp.touch(Instant::now());
        }
        let mut drained = false;
        let mut board_dirty = false;
        let mut board_urgent = false;
        // Copy each record out of the ring before touching `TRACKED`. The
        // ring item borrows `probe`, and enforcement reads the map on that
        // same probe.
        loop {
            let record = {
                let Some(item) = probe.events.next() else {
                    break;
                };
                match event_from_bytes(&item) {
                    Some(event) => Ok(event),
                    None => Err(item.len()),
                }
            };
            drained = true;
            let event = match record {
                Ok(event) => event,
                Err(len) => {
                    metrics.malformed = metrics.malformed.wrapping_add(1);
                    log::warn!("dropped a short ring-buffer record ({len} bytes)");
                    continue;
                }
            };
            {
                metrics.received = metrics.received.wrapping_add(1);
                let mut observation = interpret(&mut tree, &policy, &event, emit_mode);
                log_updates(&observation.updates);
                // `deny` already returned ENOENT from the LSM hook. `kill` is
                // applied here because the tracepoint cannot fail the syscall.
                // With no `actions` map, only a rule whose action is `kill`
                // signals, and a built-in sensitive path stays `log`. With
                // `actions`, the class action is the decision. `enforce` does
                // not change it. A `files` entry still applies, and the
                // stricter action wins.
                let hit = policy.detection_hit(event.kind, &observation.target);
                let mut decision = resolve_event(
                    event.kind,
                    &observation.target,
                    hit,
                    run.actions.as_ref(),
                    &run.rules,
                    &run.files,
                );
                soften_excepted(
                    &mut decision,
                    event.kind,
                    &observation.target,
                    hit,
                    &run.exceptions,
                );
                if decision.component_hit || decision.file_hit {
                    record_component_match(&mut observation);
                }
                let rule = rule_field(&decision.rule);
                let mut enforced = "";
                let blocked = match enforcement_action(decision.action) {
                    Some(EnforceAction::Terminate) => {
                        match terminate_group(
                            &mut probe,
                            proc_root,
                            event.pid,
                            our_pid,
                            event.ts_ns,
                        ) {
                            Ok(()) => {
                                enforced = "kill";
                                metrics.enforced = metrics.enforced.wrapping_add(1);
                                log::warn!(
                                    "{}",
                                    format_enforced_line(
                                        event.pid,
                                        event.tid,
                                        event.ppid,
                                        &flat(&observation.comm),
                                        event.ts_ns,
                                    )
                                );
                                true
                            }
                            Err(reason) => {
                                enforced = "skipped";
                                log::warn!(
                                    "{}",
                                    format_enforced_fallback_line(
                                        &flat(&reason),
                                        event.pid,
                                        event.tid,
                                        event.ppid,
                                        &flat(&observation.comm),
                                        event.ts_ns,
                                    )
                                );
                                false
                            }
                        }
                    }
                    None if decision.action == Some(RuleAction::Deny) => {
                        log::warn!(
                            "{}",
                            format_denied_line(
                                &rule,
                                event.pid,
                                event.tid,
                                event.ppid,
                                &flat(&observation.comm),
                                event.ts_ns,
                            )
                        );
                        true
                    }
                    None => false,
                };
                let board_rule = if !decision.rule.is_empty() {
                    decision.rule.as_str()
                } else {
                    observation.alerts.first().copied().unwrap_or("")
                };
                board.observe(
                    Instant::now(),
                    BoardEvent {
                        root_pid: event.root_pid,
                        kind: event.kind,
                        target: &observation.target,
                        comm: &observation.comm,
                        rule: board_rule,
                        severity: observation.severity,
                        blocked,
                        denied: blocked && decision.action == Some(RuleAction::Deny),
                        high: observation.severity == Some(Severity::High),
                        medium: observation.severity == Some(Severity::Medium)
                            || alerts_include_medium(&observation.alerts),
                    },
                );
                board_dirty = true;
                if blocked || observation.severity.is_some() {
                    board_urgent = true;
                }
                if let Some(tracker) = tracker.as_mut() {
                    tracker.observe(
                        Instant::now(),
                        StatusEvent {
                            kind: event.kind,
                            access: observation.access,
                            target: &observation.target,
                            comm: &observation.comm,
                            noise: observation.interest == INTEREST_NOISE,
                            severity: observation.severity,
                            alerts: &observation.alerts,
                            blocked,
                        },
                    );
                }
                touch_status(
                    &mut tracker,
                    &mut status_refresh,
                    status.as_deref(),
                    &mut ui_status_cursor,
                    &session,
                    true,
                );
                if !observation.alerts.is_empty() {
                    match observation.severity {
                        Some(Severity::High) => {
                            metrics.alerts_high = metrics.alerts_high.wrapping_add(1);
                        }
                        Some(Severity::Medium) => {
                            metrics.alerts_medium = metrics.alerts_medium.wrapping_add(1);
                        }
                        None => {}
                    }
                    log::warn!(
                        "{}",
                        format_detection_line(
                            observation.severity.map(Severity::as_str).unwrap_or("none"),
                            &observation.alerts.join(","),
                            kind_name(event.kind),
                            observation.access,
                            event.pid,
                            event.ppid,
                            &flat(&observation.comm),
                            event.ts_ns,
                        )
                    );
                }
                if observation.emit {
                    metrics.logged = metrics.logged.wrapping_add(1);
                    if let Err(err) = output.write_line(
                        &to_json_line(&event, &observation, enforced),
                        status.as_deref(),
                        &session,
                    ) {
                        if err.kind() == io::ErrorKind::BrokenPipe {
                            log::info!("event log closed; stopping");
                            running.store(false, Ordering::SeqCst);
                            break;
                        }
                        return Err(err.into());
                    }
                } else {
                    metrics.suppressed = metrics.suppressed.wrapping_add(1);
                }
            }
        }

        // Before the discover scan. A stats miss keeps the last counts.
        // A full task map does not stop the daemon: stopping would detach
        // every hook. The hooks fail the agent's `fork` instead.
        match sum_counters(&probe.stats) {
            Ok(counters) => {
                if counter_advanced(last_map_full, counters.map_full)
                    && Instant::now() >= next_full_report
                {
                    log::error!("map_full count={}", counters.map_full);
                    if let Some(tracker) = tracker.as_mut() {
                        tracker.degrade(Instant::now(), format!("map_full={}", counters.map_full));
                    }
                    touch_status(
                        &mut tracker,
                        &mut status_refresh,
                        status.as_deref(),
                        &mut ui_status_cursor,
                        &session,
                        true,
                    );
                    last_map_full = counters.map_full;
                    next_full_report = Instant::now() + Duration::from_secs(1);
                }
                if counter_advanced(last_walk_cap, counters.walk_cap) {
                    log::error!("walk_cap count={}", counters.walk_cap);
                    last_walk_cap = counters.walk_cap;
                }
                // A count only. The read was on a descriptor, so no path.
                if counter_advanced(last_read_denied, counters.read_denied) {
                    log::warn!("read_denied count={}", counters.read_denied);
                    last_read_denied = counters.read_denied;
                }
                // At most once a second. Counts only: a path that failed to
                // copy is still a secret.
                if (counter_advanced(last_lost.0, counters.dropped)
                    || counter_advanced(last_lost.1, counters.path_fault))
                    && Instant::now() >= next_lost_report
                {
                    let detail = format!(
                        "dropped={} path_fault={}",
                        counters.dropped, counters.path_fault
                    );
                    log::warn!("degraded {detail}");
                    if let Some(tracker) = tracker.as_mut() {
                        tracker.degrade(Instant::now(), detail);
                    }
                    last_lost = (counters.dropped, counters.path_fault);
                    next_lost_report = Instant::now() + Duration::from_secs(1);
                }
            }
            Err(err) => log::warn!("stats read failed: {err}"),
        }

        if Instant::now() >= next_discover {
            sync_targets(&mut probe, &mut tree, proc_root, &selector, our_pid)?;
            // Before the refresh, which forgets the paths of removed keys.
            report_inode_denials(&mut probe, run.log_file.as_deref());
            refresh_inode_pins(
                &mut probe,
                home.as_deref(),
                &deny_names,
                &policy,
                path_pins,
                &mut last_inodes,
            );
            next_discover = Instant::now() + discover_every;
            board_dirty = true;
        }
        if let Some(due) = next_stats
            && Instant::now() >= due
        {
            print_stats(&probe, &tree, &metrics);
            next_stats = stats_every.map(|every| Instant::now() + every);
        }

        touch_status(
            &mut tracker,
            &mut status_refresh,
            status.as_deref(),
            &mut ui_status_cursor,
            &session,
            false,
        );
        if session.wants_board() {
            let now = Instant::now();
            if session.take_new_ui_client()
                || board_urgent
                || (board_dirty && now >= next_board_publish)
                || now >= next_board_age
            {
                publish_agents(&mut board, &tree, &session);
                next_board_publish = now + Duration::from_millis(100);
                next_board_age = now + Duration::from_secs(1);
            }
        }
        let next_tui_pid = session.tui_pid();
        if next_tui_pid != stealth_tui_pid {
            stealth_tui_pid = next_tui_pid;
            let _ = load::set_stealth_tui_pid(&mut probe, stealth_tui_pid);
        }
        if !running.load(Ordering::SeqCst) {
            break;
        }
        if !drained {
            wait_for_ring(probe.events.as_raw_fd(), ring_wait_ms);
        }
    }

    if let Some(stamp) = last_seen.as_mut() {
        stamp.flush();
    }
    drop(finish_status);
    // Counters and `detaching` print on the primary screen. The sheen
    // thread is joined before that restore.
    session.restore_screen(true);
    report_inode_denials(&mut probe, run.log_file.as_deref());
    print_stats(&probe, &tree, &metrics);
    log::info!("detaching");
    Ok(())
}

/// Ends the status row on drop, including when the loop returns an error.
struct FinishStatus<'a>(Option<&'a Mutex<StatusOut>>);

impl Drop for FinishStatus<'_> {
    fn drop(&mut self) {
        if let Some(out) = self.0 {
            out.lock().unwrap_or_else(|err| err.into_inner()).finish();
        }
    }
}

fn dashboard_mode(run: &asprey_core::ResolvedRun, has_deny: bool) -> &'static str {
    let has_kill = run.enforce
        || run.rules.iter().any(|r| r.action == RuleAction::Kill)
        || run.files.iter().any(|f| f.action == RuleAction::Kill)
        || run.actions.as_ref().is_some_and(|actions| {
            actions
                .classes()
                .iter()
                .any(|(_, action)| *action == RuleAction::Kill)
        });
    match (has_deny, has_kill) {
        (true, true) => "ENFORCE",
        (true, false) => "DENY",
        (false, true) => "KILL",
        (false, false) => "OBSERVE",
    }
}

fn publish_agents(board: &mut AgentBoard, tree: &ProcTree, session: &Session) {
    if !session.wants_board() {
        return;
    }
    let present = agent_presence(tree.tasks());
    let snapshot = board.sample_snapshot(Instant::now(), &present);
    session.show_board(snapshot);
}

fn touch_status(
    tracker: &mut Option<StatusTracker>,
    refresh: &mut Option<StatusRefresh>,
    out: Option<&Mutex<StatusOut>>,
    ui_cursor: &mut StatusCursor,
    session: &Session,
    from_event: bool,
) {
    let Some(tracker) = tracker.as_mut() else {
        return;
    };
    if let (Some(refresh), Some(out)) = (refresh.as_mut(), out) {
        if from_event {
            refresh.on_event(tracker, out);
        } else {
            refresh.on_tick(tracker, out);
        }
        return;
    }
    if session.has_ui_clients() {
        let sample = tracker.sample(Instant::now());
        if ui_cursor.push(&sample) {
            session.publish_status(sample.phase.label(), &sample.detail);
        }
    }
}

fn emit_mode_name(mode: EmitMode) -> &'static str {
    match mode {
        EmitMode::Default => "default",
        EmitMode::All => "all",
        EmitMode::AlertsOnly => "alerts-only",
    }
}

fn prepare_pin_report(
    home: Option<&str>,
    deny_names: &[String],
    policy: &Policy,
    path_pins: PathPins,
) -> asprey_core::PinReport {
    let candidates = plan_pin_candidates(
        home,
        &operator_homes(),
        deny_names,
        &policy.sensitive_suffixes,
        &policy.sensitive_component_paths,
        path_pins,
    );
    let expanded = load::expand_pin_dirs(&candidates);
    let present = load::present_pins(&expanded);
    let present_refs: Vec<&str> = present.iter().map(String::as_str).collect();
    select_pins(&expanded, &present_refs)
}

/// The directories directly under `/home`. Listed again on every refresh.
/// A home somewhere else is not pinned.
fn operator_homes() -> Vec<String> {
    let Ok(entries) = std::fs::read_dir("/home") else {
        return Vec::new();
    };
    let mut homes: Vec<String> = entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| entry.path().to_str().map(str::to_string))
        .collect();
    homes.sort();
    homes
}

fn log_inode_fill(fill: &load::InodeFill) {
    log::info!(
        "inodes inserted={} skipped={} dropped={} removed={} retained={} sha256={}",
        fill.inserted,
        fill.skipped,
        fill.dropped,
        fill.removed,
        fill.retained,
        fill.sha256
    );
    if fill.ambiguous > 0 {
        log::warn!(
            "btrfs subvolume ID unavailable for {} inode pins. Each can also refuse an unrelated file, including a home directory, with the same inode number in another subvolume",
            fill.ambiguous
        );
    }
}

/// A change in any of these logs the fill and runs the self-check again.
fn fill_counts(fill: &load::InodeFill) -> (usize, usize, usize, usize, usize) {
    (
        fill.inserted,
        fill.skipped,
        fill.dropped,
        fill.removed,
        fill.retained,
    )
}

/// Where the pinned paths of refusals go. The journal gets the key alone,
/// because a tracked agent may be able to read it.
const INODE_DENIALS_PATH: &str = "/var/log/asprey/inode-denials.log";

/// Log each inode rule that refused something since the last call. The path
/// is written next to `log_file`, or to [`INODE_DENIALS_PATH`], mode `0600`.
fn report_inode_denials(probe: &mut Probe, log_file: Option<&Path>) {
    let denials = match load::inode_denials(probe) {
        Ok(denials) => denials,
        Err(err) => {
            log::warn!("inode denial read failed: {err}");
            return;
        }
    };
    if denials.is_empty() {
        return;
    }
    let path = log_file.map_or_else(
        || PathBuf::from(INODE_DENIALS_PATH),
        |log| log.with_file_name("inode-denials.log"),
    );
    let mut file = open_private_event_log(&path)
        .map_err(|err| log::warn!("inode denial paths not written: {err}"))
        .ok();
    for (key, count, pinned) in denials {
        let line = format!(
            "inode_deny dev={}:{} subvol={} ino={} count={count}",
            key.dev >> 20,
            key.dev & 0xf_ffff,
            key.subvol,
            key.ino
        );
        log::warn!("{line}");
        if let Some(file) = file.as_mut()
            && let Err(err) = writeln!(file, "{line} pin={pinned:?}")
        {
            log::warn!("inode denial paths not written: {err}");
        }
    }
}

/// Run the hooks against a tracked thread: `/` and the homes must be found,
/// and every pinned inode must be refused by its inode rule. Reports, and
/// does not stop the daemon.
fn self_check(probe: &mut Probe, home: Option<&str>) {
    if !probe.hooks_attached() {
        return;
    }
    let mut open = vec!["/".to_string(), "/root".to_string()];
    open.extend(home.map(str::to_string));
    open.extend(operator_homes());
    open.sort();
    open.dedup();
    open.retain(|path| std::fs::metadata(path).is_ok());
    match load::probe_as_tracked(probe, &open) {
        Ok(results) => {
            for (path, err) in open.iter().zip(results) {
                if let Some(err) = err {
                    log::error!(
                        "self-check FAILED: a tracked process cannot look up {path}: {err}"
                    );
                }
            }
        }
        Err(err) => log::error!("self-check did not run: {err}"),
    }

    let pinned: Vec<(asprey_common::InodeKey, String)> = probe
        .pinned
        .iter()
        // A renamed file is not at its pinned path any more.
        .filter(|(key, _)| !probe.moved.contains(key))
        .map(|(key, path)| (*key, path.clone()))
        .collect();
    let paths: Vec<String> = pinned.iter().map(|(_, path)| path.clone()).collect();
    let hit = load::probe_as_tracked(probe, &paths).and_then(|_| load::inode_denials(probe));
    match hit {
        Ok(hit) => {
            let missed = pinned
                .iter()
                .filter(|(key, _)| !hit.iter().any(|(other, _, _)| other == key))
                .count();
            if missed > 0 {
                log::error!(
                    "self-check FAILED: {missed} of {} inode rules did not match their pinned path",
                    pinned.len()
                );
            } else {
                log::info!(
                    "self-check ok lookups={} inode_rules={}",
                    open.len(),
                    pinned.len()
                );
            }
        }
        Err(err) => log::error!("self-check did not run: {err}"),
    }
}

fn refresh_inode_pins(
    probe: &mut Probe,
    home: Option<&str>,
    deny_names: &[String],
    policy: &Policy,
    path_pins: PathPins,
    last: &mut (usize, usize, usize, usize, usize),
) {
    let report = prepare_pin_report(home, deny_names, policy, path_pins);
    if report.missing_required {
        log::error!("inode pin required path missing");
    }
    match load::fill_inodes(probe, &report) {
        Ok(fill) => {
            let counts = fill_counts(&fill);
            if counts != *last {
                log_inode_fill(&fill);
                *last = counts;
                self_check(probe, home);
            }
        }
        Err(_) => log::error!("inode insert failed"),
    }
}

fn sync_targets(
    probe: &mut Probe,
    tree: &mut ProcTree,
    proc_root: &Path,
    selector: &Selector,
    our_pid: u32,
) -> anyhow::Result<()> {
    reconcile(probe, tree, proc_root)?;
    let briefs = list_briefs_for(proc_root, selector);
    for mut seed in select_tree(&briefs, selector, our_pid) {
        if seed.pid == seed.root_pid && seed.cwd.is_empty() {
            seed.cwd = read_cwd(proc_root, seed.pid);
        }
        if sync_seed(&mut probe.tracked, tree, &seed)? {
            log::info!(
                "tree track pid={} ppid={} root={} comm={} exe={}",
                seed.pid,
                seed.ppid,
                seed.root_pid,
                flat(&seed.comm),
                flat(&seed.exe_base)
            );
        }
    }
    Ok(())
}

fn reconcile(probe: &mut Probe, tree: &mut ProcTree, proc_root: &Path) -> anyhow::Result<()> {
    let mut keys = Vec::new();
    for key in probe.tracked.keys() {
        let key = key?;
        // A reservation is not a task. The probes remove it.
        if key & PENDING_FORK_BIT == 0 {
            keys.push(key);
        }
    }
    for pid in keys {
        let Ok(existing) = probe.tracked.get(&pid, 0) else {
            continue;
        };
        // Non-leader threads have no `/proc/<tid>` directory. The fork
        // probe stored the parent's tgid as `ppid`, so the thread is at
        // `/proc/<ppid>/task/<tid>`. Deleting those keys here would drop
        // threads the leader-id fallback does not cover once the leader exits.
        let seen = match task_dir(proc_root, pid, existing.ppid) {
            None => ProcSnapshot::Absent,
            Some(dir) => match read_info_with(&dir, pid, false, false) {
                Some(info) => ProcSnapshot::Live {
                    starttime: info.starttime,
                },
                None => ProcSnapshot::Unreadable,
            },
        };
        match plan_reconcile(existing, seen) {
            ReconcilePlan::RemoveGone => {
                let _ = probe.tracked.remove(&pid);
                // The task is gone from `/proc`. Stamp death with the monotonic
                // clock the probes use, so a reused pid's later events still
                // compare as a new life.
                log_updates(&tree.observe_exit(
                    mono_ns(),
                    pid,
                    existing.ppid,
                    existing.root_tgid,
                    "",
                ));
            }
            ReconcilePlan::Keep => {}
            ReconcilePlan::Stamp(edit) => {
                probe.tracked.insert(pid, TrackedProc::from(edit), 0)?;
            }
            ReconcilePlan::RemoveReused => {
                let _ = probe.tracked.remove(&pid);
                log_updates(&tree.discard(pid));
            }
        }
    }
    Ok(())
}

/// Returns true when the pid was newly inserted or replaced after reuse.
fn sync_seed(
    tracked: &mut aya::maps::HashMap<aya::maps::MapData, u32, TrackedProc>,
    tree: &mut ProcTree,
    seed: &TrackedSeed,
) -> anyhow::Result<bool> {
    let existing = match tracked.get(&seed.pid, 0) {
        Ok(value) => Some(value),
        Err(MapError::KeyNotFound) => None,
        Err(err) => return Err(err.into()),
    };
    let plan = plan_sync_seed(existing, seed);
    if let SeedEdit::Write(edit) = plan.edit
        && let Err(err) = tracked.insert(seed.pid, TrackedProc::from(edit), 0)
    {
        // Full, as far as an insert can tell. Deny its root, which has a
        // key, rather than stop and detach every hook.
        log::error!("tree track failed pid={}: {err}", seed.pid);
        if let Ok(mut root) = tracked.get(&seed.root_pid, 0) {
            root.degraded = 1;
            tracked.insert(seed.root_pid, root, 0)?;
        }
        return Ok(false);
    }
    if plan.discard {
        log_updates(&tree.discard(seed.pid));
    }
    // Always refresh. A fork event names the child with the parent's comm
    // until exec; the next scan replaces that with `/proc/<pid>/comm`.
    log_updates(&remember_tree(tree, seed));
    Ok(plan.fresh)
}

fn remember_tree(tree: &mut ProcTree, seed: &TrackedSeed) -> Vec<TreeUpdate> {
    // Roots have no syscall path yet; the basename is the best label.
    // Children keep an exec path recorded earlier. `/proc` only knows the
    // basename, and a later scan must not replace `/usr/bin/git` with `git`.
    let exe = if seed.root_pid == seed.pid {
        seed.exe_base.as_str()
    } else {
        ""
    };
    let updates = tree.note_task(seed.pid, seed.ppid, seed.root_pid, &seed.comm, exe);
    if seed.pid == seed.root_pid {
        tree.set_session_cwd(seed.pid, &seed.cwd);
    }
    updates
}

/// Send `SIGKILL` to the thread group that touched a sensitive path.
/// Returns the reason enforcement was not applied.
fn terminate_group(
    probe: &mut Probe,
    proc_root: &Path,
    pid: u32,
    our_pid: u32,
    event_ns: u64,
) -> Result<(), String> {
    let expected = match probe.tracked.get(&pid, 0) {
        Ok(info) => info.starttime,
        // The exit probe removes the key.
        Err(aya::maps::MapError::KeyNotFound) => {
            return Err("process already exited".to_string());
        }
        Err(_) => return Err("map-read".to_string()),
    };
    // Opened before the checks, so the signal goes to the process they saw.
    // SAFETY: plain integer arguments. The result is checked.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(format!("pidfd_open: {}", io::Error::last_os_error()));
    }
    // SAFETY: `fd` is a new descriptor that nothing else owns.
    let pidfd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let live = live_starttime(proc_root, pid);
    // SAFETY: takes no arguments that could be invalid.
    let ticks = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).unwrap_or(100);
    let happened = event_start_ticks(event_ns, mono_ns(), clock_ns(libc::CLOCK_BOOTTIME), ticks);
    if let EnforceGate::Skip(reason) = enforce_gate(pid, our_pid, expected, live, happened) {
        return Err(reason.to_string());
    }
    // SAFETY: a live pidfd, a signal number, no siginfo, no flags.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if rc != 0 {
        return Err(format!("kill: {}", io::Error::last_os_error()));
    }
    Ok(())
}

fn live_starttime(proc_root: &Path, pid: u32) -> Option<u64> {
    let stat = read_lossy(&proc_root.join(pid.to_string()).join("stat"))?;
    parse_proc_stat(&stat).map(|(_, starttime)| starttime)
}

#[derive(Default)]
struct Metrics {
    received: u64,
    malformed: u64,
    logged: u64,
    suppressed: u64,
    alerts_high: u64,
    alerts_medium: u64,
    enforced: u64,
}

fn print_stats(probe: &Probe, tree: &ProcTree, metrics: &Metrics) {
    match sum_counters(&probe.stats) {
        Ok(counters) => log::info!(
            "events_received={} events_logged={} events_suppressed={} events_malformed={} alerts_high={} alerts_medium={} events_enforced={} tracked_tasks={} tree_nodes={} tree_alive={} emitted={} dropped={} map_full={} walk_cap={} path_fault={} read_denied={}",
            metrics.received,
            metrics.logged,
            metrics.suppressed,
            metrics.malformed,
            metrics.alerts_high,
            metrics.alerts_medium,
            metrics.enforced,
            probe
                .tracked
                .keys()
                .filter(|key| key.as_ref().is_ok_and(|key| key & PENDING_FORK_BIT == 0))
                .count(),
            tree.len(),
            tree.alive_len(),
            counters.emitted,
            counters.dropped,
            counters.map_full,
            counters.walk_cap,
            counters.path_fault,
            counters.read_denied
        ),
        Err(err) => log::warn!("stats read failed: {err}"),
    }
}

fn log_updates(updates: &[TreeUpdate]) {
    for update in updates {
        match update {
            TreeUpdate::Fork {
                pid,
                ppid,
                root_pid,
                comm,
            } => log::info!(
                "tree fork pid={pid} ppid={ppid} root={root_pid} comm={}",
                flat(comm)
            ),
            TreeUpdate::Exec {
                pid,
                ppid,
                root_pid,
                comm,
                exe,
            } => log::info!(
                "tree exec pid={pid} ppid={ppid} root={root_pid} comm={} exe={}",
                flat(comm),
                flat(exe)
            ),
            TreeUpdate::Exit { pid } => log::info!("tree exit pid={pid}"),
            TreeUpdate::Reparent {
                pid,
                lineage_ppid,
                current_ppid,
            } => log::info!(
                "tree reparent pid={pid} lineage_ppid={lineage_ppid} current_ppid={current_ppid}"
            ),
            TreeUpdate::Reuse { pid } => log::info!("tree reuse pid={pid}"),
            TreeUpdate::Comm { pid, comm } => {
                log::info!("tree comm pid={pid} comm={}", flat(comm));
            }
            TreeUpdate::Seen {
                pid,
                ppid,
                root_pid,
                comm,
            } => log::debug!(
                "tree seen pid={pid} ppid={ppid} root={root_pid} comm={}",
                flat(comm)
            ),
            TreeUpdate::Pruned { pid } => log::debug!("tree prune pid={pid}"),
        }
    }
}

struct BootAgents {
    file: AgentFile,
    write: bool,
}

fn prepare_boot_agents() -> anyhow::Result<BootAgents> {
    let entries = install_entries();
    match std::fs::read_to_string(AGENTS_CONFIG_PATH) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(BootAgents {
            file: seed_agents(&entries),
            write: true,
        }),
        Err(err) => Err(anyhow::anyhow!(
            "read {AGENTS_CONFIG_PATH}: {err}. Refusing to attach"
        )),
        Ok(text) => {
            let file = parse_agents(&text).map_err(|err| {
                anyhow::anyhow!("parse {AGENTS_CONFIG_PATH}: {err}. Refusing to attach")
            })?;
            let (merged, changed) = merge_installed(&file, &installed_agents(&entries));
            Ok(BootAgents {
                file: merged,
                write: changed,
            })
        }
    }
}

fn install_entries() -> Vec<InstallEntry> {
    let mut entries = Vec::new();
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            entries.extend(read_install_entries(&dir));
        }
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        entries.extend(read_install_entries(&Path::new(&home).join(".local/bin")));
    }
    entries
}

fn log_installed_agents() {
    for agent in installed_agents(&install_entries()) {
        log::info!("agent installed id={} path={}", agent.id, flat(&agent.path));
    }
}

fn probe_list(names: &[&str]) -> String {
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(",")
    }
}

fn rule_field(rule: &str) -> String {
    if rule.is_empty() {
        String::new()
    } else {
        format!(" rule={}", flat(rule))
    }
}

fn flat(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_whitespace() { '_' } else { ch })
        .collect()
}

fn mono_ns() -> u64 {
    clock_ns(libc::CLOCK_MONOTONIC)
}

fn clock_ns(clock: libc::clockid_t) -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

fn ensure_trace_layout() -> anyhow::Result<()> {
    let fork = read_trace_format("events/sched/sched_process_fork/format")?;
    let sys_enter = read_trace_format("events/syscalls/sys_enter_openat/format")?;
    validate_trace_formats(&fork, &sys_enter).map_err(anyhow::Error::msg)
}

fn read_trace_format(relative: &str) -> anyhow::Result<String> {
    let mut last_err = None;
    for root in ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"] {
        let path = Path::new(root).join(relative);
        match std::fs::read_to_string(&path) {
            Ok(text) => return Ok(text),
            Err(err) => last_err = Some((path, err)),
        }
    }
    let (path, err) = last_err.expect("at least one tracefs root was tried");
    anyhow::bail!(
        "read {}: {err}. asprey checks tracepoint field offsets before it attaches, and that file is root-readable",
        path.display()
    )
}

fn wait_for_ring(fd: i32, timeout_ms: i32) {
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    unsafe {
        libc::poll(&mut pollfd, 1, timeout_ms);
    }
}

struct EventOut {
    inner: BufWriter<Box<dyn Write>>,
}

impl EventOut {
    fn open(path: Option<&Path>) -> io::Result<Self> {
        let inner: Box<dyn Write> = if let Some(path) = path {
            let file = open_private_event_log(path).map_err(io::Error::other)?;
            Box::new(file)
        } else {
            Box::new(io::stdout())
        };
        Ok(Self {
            inner: BufWriter::new(inner),
        })
    }

    fn write_line(
        &mut self,
        line: &str,
        status: Option<&Mutex<StatusOut>>,
        session: &Session,
    ) -> io::Result<()> {
        // JSON on this tty would be written into the alternate screen.
        if session.json_shares_frame() {
            let result = write_record(&mut self.inner, line);
            session.repaint_if_frame();
            return result;
        }
        if let Some(status) = status {
            let mut guard = status.lock().unwrap_or_else(|err| err.into_inner());
            if guard.shares_stdout() && !guard.frame_pinned() {
                guard.suspend();
                let result = write_record(&mut self.inner, line);
                guard.repaint();
                return result;
            }
        }
        write_record(&mut self.inner, line)
    }
}

fn write_record(out: &mut BufWriter<Box<dyn Write>>, line: &str) -> io::Result<()> {
    out.write_all(line.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
}

#[cfg(test)]
mod starttime_tests {
    use super::*;

    #[test]
    fn a_comm_that_is_not_utf8_still_has_a_starttime() {
        let root = std::env::temp_dir().join(format!("asprey-start-{}", std::process::id()));
        std::fs::create_dir_all(root.join("7")).unwrap();
        std::fs::write(
            root.join("7/stat"),
            b"7 (a\xff) S 1 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 4242 0 0\n",
        )
        .unwrap();
        let live = live_starttime(&root, 7);
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(live, Some(4242));
    }
}
