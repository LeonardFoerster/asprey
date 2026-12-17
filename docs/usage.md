# Usage

The daemon is `target/release/asprey`. Build it with the commands in [development.md](development.md). Loading it needs `CAP_BPF`, `CAP_PERFMON`, and `CAP_SYS_ADMIN`, which is root on a normal desktop, plus BTF at `/sys/kernel/btf/vmlinux`. The tracefs format files must be readable. You do not need to change `unprivileged_bpf_disabled`. The process does not drop privileges after it attaches.

Clap name is `asprey`, version is `0.2.0`, and the about line is `Asprey: observe file, process, and network activity of an AI coding agent`. There are no subcommands. The flags below are long-only. Clap still provides `-h` / `--help` and `-V` / `--version`.

## Flags

With no selector flag, Asprey reads `/etc/asprey/config.yml`. A missing file uses the compiled example [`configs/example.yml`](../configs/example.yml). An unreadable or invalid file refuses to attach. `--pid`, `--name`, `--cgroup`, or `--auto` skips the file and the example and uses the flags alone. The first three are OR’d, and `--auto` ORs the built-in catalog into that selector. Repeat a flag to add another value. `--pid 1 2` is not one flag with two values.

| Flag | Default | Effect |
| --- | --- | --- |
| `--pid <TGID>` | none | Thread-group id to follow. Repeatable. `--pid 0` is rejected: `--pid 0 is not a process`. |
| `--name <TEXT>` | none | Exact match on `/proc/<pid>/comm` (the trailing newline is trimmed) or the executable basename. Repeatable. An empty value is rejected. |
| `--cgroup <TEXT>` | none | Match when `/proc/<pid>/cgroup` contains this text. Repeatable. An empty value is rejected. Case-sensitive. |
| `--auto` | off | Also follow the built-in catalog below. Off unless set. It does not replace `--pid`, `--name`, or `--cgroup`. |
| `--policy <FILE>` | built-in rules | JSON file that **replaces** the built-in lists. It does not merge with them. The daemon does not open `policies/default.json` unless you pass that path. |
| `--log-file <FILE>` | stdout | Append JSON events to this file. The file is created if needed. It is not truncated. An existing regular file is `fchmod`ed to `0600` on the open descriptor. A device or a pipe keeps its mode. A symlink, anywhere in the path, is followed only when root owns it and only root can write its directory, as for `/dev/stdout`. An existing file or pipe must belong to root, except one reached through a `/proc` descriptor link such as `/dev/stdout`. A pipe with no reader is refused. A file with a second hard link is refused. A parent directory whose final component is `asprey` is `fchmod`ed to `0700`; when the file is a symlink, the directory of its target keeps its mode. Any other parent is left alone. A failure refuses to attach, before the probes load. Operational logs stay on stderr. |
| `--alerts-only` | off | Write only events whose `alerts` array is non-empty. The tree and the counters still update. |
| `--all-events` | off | Also write noisy opens (libraries, `/proc`, `/sys`, `/dev`). If both this and `--alerts-only` are set, `--alerts-only` wins. |
| `--discover-ms <N>` | `1000` | Rescan `/proc` every N milliseconds. Values below 200 are raised to 200 with no extra log line. The first scan runs immediately. Later scans are one full interval after the previous scan finishes. |
| `--stats-ms <N>` | `5000` | Print counters on stderr every N milliseconds. `0` skips the periodic line. A clean shutdown still prints the summary. |
| `--status` | off | Draw one status line on `/dev/tty`. Off unless set. `--status-ms` and `--status-idle-ms` do nothing without it. `--status-hold-ms` also sets how long a card holds a deny, a kill, or an alert. |
| `--status-ms <N>` | `200` | During a burst, how often a watching detail may be redrawn, in milliseconds. Values below 50 are raised to 50. With `--status`, the ring poll is `min(effective N, 200)` instead of 200. |
| `--status-idle-ms <N>` | `2000` | Quiet time before the line returns to idle. Values below 200 are raised to 200. |
| `--status-hold-ms <N>` | `5000` | How long an alert or blocked reason stays on the status line, and how long a deny, a kill, or an alert stays on an agent card. Values below 200 are raised to 200. The card uses this duration even when `--status` is off. |
| `--enforce` | off on a flag-only run | Log `enforce=on`. With a selector flag it requires `--policy`, whose `sensitive_components` become `deny` rules, and refuses to attach without it. On a boot-file run a `kill` action signals with or without this flag, and a built-in `sensitive_path` stays an alert. Metadata connects and medium alerts stay alerts. If the signal cannot be sent, stderr logs `enforced fallback=alert-only` and `--status` shows `ALERT`. See [Enforcement](#enforcement). |

Passing none of `--pid`, `--name`, `--cgroup`, and `--auto` reads `/etc/asprey/config.yml` before `/dev/tty` is opened. A missing file uses the example and later logs `config source=example`. An unreadable file exits with `read /etc/asprey/config.yml: …` and `Refusing to attach`. An invalid file exits with `parse /etc/asprey/config.yml: …` and `Refusing to attach`. Neither of those attaches. `--status` with no controlling terminal exits with `open /dev/tty: …; --status needs a controlling terminal` and does not attach.

A match pulls in tasks whose parent walk, up to 32 steps, already reaches that match. Children that existed before attach are included. The daemon’s own pid is never a root and is never itself inserted. If the first scan finds nothing, the daemon still attaches and warns `no process matched the selector yet; rescanning`.

That line is the window before the first seed. An agent that starts in that window is untracked until a later scan sees a matching comm or an ancestor. Forks of an untracked process are not repaired by the fork probe. The rescan can repair a process whose comm matches later.

`node`, `python`, and `agent` comms do not match. That is the catalog boundary. A Node or Python agent is out of scope until a card names it. Coverage is the executable basename list in the README, not every child of a shell.

A full task map does not stop the daemon. With the deny hooks attached, `fork` and thread creation by a tracked task fail with `EAGAIN` while there is no room, and `map_full` counts them. Without the hooks, and in the rare race between two CPUs for the last slot, the child is not tracked and its tracked parent and root are marked degraded. On a run that denies something, the hooks then refuse them until the root exits or the daemon restarts. A run that denies nothing refuses nothing.

## Boot

`asprey` with no arguments is the boot command. It follows [`configs/example.yml`](../configs/example.yml), which is compiled into the binary. `/etc/asprey/config.yml` replaces that example when the file is present. [`configs/config.yml`](../configs/config.yml) parses to the same run and is the file the install commands copy. The settings are:

```yaml
auto: true
alerts_only: true
enforce: true
log_file: /var/log/asprey/events.json
actions:
  sensitive_components: deny
  sensitive_component_prefixes: deny
  sensitive_basenames: deny
  sensitive_suffixes: deny
  sensitive_component_paths: deny
  unexpected_exec: log
  metadata_endpoint: log
  unusual_connect: log
# Deny on this list is a name with no '/'. That name goes into PATH_RULES.
# The hook matches it on any dentry in the walk, so a directory of that
# name is denied, and so is a file opened inside it.
# credentials, secrets.json, and .envrc are exact deny basenames.
# A directory of that name is denied too. .netrc is already a denied
# component and is stored once. kill is not used on this list.
files:
  - path: "id_rsa"
    action: deny
  - path: "id_dsa"
    action: deny
  - path: "id_ecdsa"
    action: deny
  - path: "id_ed25519"
    action: deny
  - path: ".netrc"
    action: deny
  - path: ".pgpass"
    action: deny
  - path: ".npmrc"
    action: deny
  - path: ".pypirc"
    action: deny
  - path: ".git-credentials"
    action: deny
  - path: ".htpasswd"
    action: deny
  - path: "kubeconfig"
    action: deny
  - path: "service-account.json"
    action: deny
policy:
  sensitive_components:
    - ".ssh"
    - ".aws"
    - ".gnupg"
    - ".netrc"
    - ".kube"
    - ".docker"
    - ".azure"
    - ".password-store"
    - ".secrets"
  sensitive_component_prefixes:
    - ".env"
  sensitive_basenames:
    - "id_rsa"
    - "id_dsa"
    - "id_ecdsa"
    - "id_ed25519"
    - "credentials"
    - "credentials.json"
    - "credentials.yml"
    - "credentials.yaml"
    - "secrets.json"
    - "secrets.yaml"
    - "secrets.yml"
    - ".netrc"
    - ".pgpass"
    - ".npmrc"
    - ".pypirc"
    - ".git-credentials"
    - ".htpasswd"
    - ".envrc"
    - "kubeconfig"
    - "service-account.json"
  sensitive_suffixes:
    - "/etc/shadow"
    - "/etc/gshadow"
    - "/etc/sudoers"
    - "/etc/sudoers.d"
  sensitive_component_paths:
    - ".config/gh"
    - ".config/gcloud"
    - ".local/share/keyrings"
  alert_exec_basenames:
    - "nc"
    - "ncat"
    - "netcat"
    - "socat"
    - "nmap"
    - "tcpdump"
    - "mitmproxy"
    - "ngrok"
    - "chisel"
    - "proxychains"
    - "proxychains4"
    - "masscan"
  metadata_addrs:
    - "169.254.169.254"
    - "169.254.170.2"
    - "fd00:ec2::254"
  unusual_ports:
    - 4444
    - 1337
    - 31337
```

That follows the agents file, appends alert JSON to the log file, and denies the nine names in `policy.sensitive_components` inside the syscall. Names that identify a credential are `deny`. The two path classes are `deny` too. Every other class on this file is `log`. `kill` is not used for files. The `files` list also denies `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `.netrc`, `.pgpass`, `.npmrc`, `.pypirc`, `.git-credentials`, `.htpasswd`, `kubeconfig`, and `service-account.json`. `.netrc` is stored once. `credentials`, `secrets.json`, and the other basenames are exact `PATH_RULES` keys. A directory of that name is denied too. `.env` and `.env.local` are denied in the kernel when this file is the run. `.env` is not a `PATH_RULES` key. `.envrc` is denied because it is a basename, not because it is the prefix. `/etc/shadow`, `/etc/sudoers`, and `.config/gh` are `deny` on the class, which the inode pins enforce. `SIGKILL` is not that control. `unexpected_exec`, `metadata_endpoint`, and `unusual_connect` stay `log`. Case-sensitive names miss `SSH` and `.Env`. The userspace matcher does not canonicalize. The dentry walk is the kernel object. `kill` remains legal on a custom `rules` entry and on a `files` path. The shipped file does not use it. `SIGKILL` does not fail the syscall that already entered, and it ends stealth for that process. `policy:` equals `Policy::builtin()` until the file is edited. The section adds to the compiled lists. An `actions` run keeps `sensitive_components`, so a name added there is denied. A boot file that omits `policy:` still uses the compiled lists. A file that sets `rules` and omits `actions` keeps those component rules and clears `sensitive_components`. A file that omits both matches no component. An installed file that still lists `rules` keeps that behavior until it is replaced. Stderr goes to the systemd journal when the service runs. `--status` is omitted, so the service does not open `/dev/tty`. Do not copy this file to `/etc/asprey/config.yml` until a root start has attached the deny hooks.

`actions` replaces `rules`. The shipped file above is that map. The two keys together refuse to attach. All eight classes are required. `deny` is valid on the five `sensitive_` classes, and on `sensitive_component_prefixes` only when every prefix is `.env`. The other three classes accept `kill` or `log`. `sensitive_suffixes` and `sensitive_component_paths` are pinned only when `deny`; `log` or `kill` leaves their paths open, and startup warns with the class name. A pin covers what exists and the direct entries of a pinned directory, not a matching path created later elsewhere. The event line for these two classes says `log`, and a refusal shows as `inode_deny`. `enforce` does not change a class action, so a class set to `log` stays an alert when `enforce` is on, and a class set to `kill` signals when `enforce` is off. When one event matches several classes, the stricter action wins. `files` still applies on an `actions` run, and the stricter of the class and the file wins. A selector flag ignores `actions`. Another file can choose different class actions:

```yaml
actions:
  sensitive_components: deny
  sensitive_component_prefixes: kill
  sensitive_basenames: deny
  sensitive_suffixes: kill
  sensitive_component_paths: kill
  unexpected_exec: log
  metadata_endpoint: log
  unusual_connect: log
```

With `actions`, the component and basename lists stay in `policy:` (or in `Policy::builtin()` when `policy:` is omitted). A `deny` class loads those names into `DENY_COMP`. A basename is an exact dentry name, so the hook also denies a directory of that name. A name that contains `/`, is empty, is `.` or `..`, is longer than 31 bytes, is duplicated inside its list, or pushes the map past 64 entries refuses to attach. Startup logs `action class=… action=…` for each class instead of `rule path=…`. The `denied` line's `rule=` is the winning class. A stricter `files` entry clears `rule=`, because the file path is not a class name. Equal deny rank keeps the class, so an open of `/home/a/.ssh/id_ed25519` stays `rule=sensitive_components`.

`files` is a second list. Each entry is `path` and `action`. `action` is `log`, `kill`, or `deny`. `deny` is valid when `path` has no `/` and is at most 31 bytes, because that name is a `DENY_COMP` key. A path that contains `/` stays `log` or `kill` and matches that syscall string exactly. A path with no `/` matches the final component, compared whole. The kernel hook matches a deny name on any dentry in the walk, so a directory of that name, and a file opened inside it, returns `ENOENT`. Userspace still matches only the final component, so that nested open can return `ENOENT` without a `files` hit on the denied line. `..` in a longer path is matched as text. Empty, `.`, `..`, a duplicate path, a deny name longer than 31 bytes, and a 257th entry refuse to attach. The list cap is 256. The map cap is 64 names, shared with component and basename denies, and a name already stored is kept once. Omitted or empty matches nothing. Startup logs `file path=… action=…` after the class lines. A selector flag leaves this list empty. The shipped file denies `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `.netrc`, `.pgpass`, `.npmrc`, `.pypirc`, `.git-credentials`, `.htpasswd`, `kubeconfig`, and `service-account.json`. `credentials`, `credentials.json`, `secrets.json`, and `.envrc` are `deny` through the basename class, exact `PATH_RULES` keys, and a directory of that name is denied too. `/etc/shadow`, `/etc/sudoers`, and `.config/gh` are `deny` on the class, which the inode pins enforce. `SIGKILL` is not that control. `kill` is not used for files.

`/etc/asprey/agents.json` is who a boot run with `auto: true` follows. A missing file is filled from the compiled catalog binaries found on `PATH` and `$HOME/.local/bin`, then written. A later install of one of those binaries appends a row. Rows already in the file, including `enabled: false` and an id the operator added, are left as written. An invalid file refuses to attach. A write failure is logged and the in-memory list is used. `--auto` on the command line does not open this file.

```json
{
  "agents": [
    {"id": "claude-code", "names": ["claude"], "exe_prefixes": [], "enabled": true},
    {"id": "cursor", "names": ["cursor", "cursor-agent"], "exe_prefixes": [], "enabled": true}
  ]
}
```

`id` is a label. `names` are exact `comm` or executable basenames. `exe_prefixes` is an optional basename prefix. `enabled` defaults to true. An empty id, a duplicate id, a row with no name and no prefix, and an unknown key refuse to attach.

The shipped file sets `actions` and omits `rules`. Omitted `rules` and omitted `actions` match no component. The shipped example includes `policy:`. A boot file that omits that key keeps the compiled lists. A `policy:` section uses the same field names as `policies/default.json`, and its entries are added to the compiled lists. A list that is left out keeps its compiled entries, and an entry listed twice counts once. `remove:` takes the same list names and drops those compiled entries; naming one that is not compiled in is an error. `replace: true` uses only what the section lists, so a list left out is empty. `replace` and `remove` cannot both be set. An installed file that lists every compiled entry behaves as before. One that had deleted entries gets them back at the next start, unless it now names them under `remove:` or sets `replace: true`. Unknown keys fail the parse. `pid`, `name`, and `cgroup` are lists. `pid: [0]` and an empty name or cgroup are rejected. A file with no selector exits with `config selector is empty; set auto, pid, name, or cgroup`.

An explicit flag overrides that one setting from the file. Bool flags can only force a value on. `--discover-ms` and the other timers override the file only when you pass them. Omitted timers keep 1000, 5000, 200, 2000, and 5000, then the same floors as a flag-only run. If both `alerts_only` and `all_events` are set, alerts-only wins.

`packaging/asprey.service` is a root system service. `ExecStart` is `/usr/bin/asprey` with no flags. `LogsDirectory=asprey` creates `/var/log/asprey` before start. One command builds the release binary, places the boot file, installs `/usr/bin/asprey` and the unit, and restarts the service. The unit starts a daemon that reads the boot file, denies credential names (components, the `.env` prefix, and basenames) and the key filenames in `files`, and logs suffixes and component paths. The inode pin, not `SIGKILL`, fails those opens:

```bash
sudo ./scripts/install.sh
```

### Restarts are a gap

Asprey is session-scoped. The programs are held by the daemon and are not pinned, so while no daemon is running nothing is denied. That is the case after `systemctl stop`, during `systemctl restart`, between a crash and the `Restart=on-failure` start, and before the unit starts at boot. Agent processes that were running through a gap are picked up by the next `/proc` scan, and a descriptor they opened in the gap stays open.

The unit shortens the gap and measures it. It is `Type=notify`, so systemd counts it as started only after the daemon logs `attached; watching for agent activity` and sends `READY=1`. It is ordered `Before=display-manager.service systemd-user-sessions.service`, so no login starts before the probes are attached. A crash restarts after `RestartSec=100ms`, and `StartLimitIntervalSec=0` keeps a crash loop from leaving the unit failed. While it runs, the daemon rewrites `/var/log/asprey/last-seen` (mode `0600`, Unix milliseconds) about once a second and on a clean stop. The next start logs `gap since_last_seen_ms=<n>` just before `attached`. That is the time since the daemon was last alive, so after a reboot it includes the whole downtime. A first start has no file and logs no line. `sudo scripts/acceptance.sh gap` runs a restart and a `kill -9` and prints each gap.

For an upgrade, `scripts/install.sh` covers the gap. When the service is running, or an earlier bridge is, it first starts the new build as a transient unit `asprey-bridge-<pid>`, waits for its `attached` line, then restarts the service and stops every bridge. An existing `/etc/asprey/config.yml` is kept unless `--replace-config` is given. A build that does not attach leaves the old service and the old boot file in place. A plain `systemctl restart` does none of this. Run the script from a shell Asprey does not track.

The script parses `configs/config.yml` before it writes. A file that does not parse is left unwritten, and the script exits before it replaces `/usr/bin/asprey` and before `systemctl restart`. `/etc/asprey` is mode `0700`. `/etc/asprey/config.yml` is mode `0600`, set with `fchmod` on the open descriptor, including when that inode already existed.

Edit `/etc/asprey`, and run `scripts/install.sh`, from an untracked shell. A tracked process receives `ENOENT` from the stealth hook on that directory.

`systemctl status asprey` and `journalctl -u asprey` should show `enforce=on` and `auto agents=` followed by the enabled ids in `/etc/asprey/agents.json`, in file order. A missing file is seeded from catalog binaries found on `PATH` and `$HOME/.local/bin`. After a restart the journal has one identity line just before `attached; watching for agent activity`:

```
identity build_id=<40 hex digits or unknown> git=<describe> boot_sha256=<64 hex digits or none> path_rules=<n> inode_rules=<n>
```

That line is stderr only. It is not a JSON field, and it does not include a path. `build_id` is the GNU build id of `/proc/self/exe`. A binary with no such note logs `build_id=unknown` and still attaches. `git` is `git describe --tags --always --dirty`, embedded at build time, with whitespace turned into `_`. A describe that fails embeds `unknown`. `boot_sha256` is the SHA-256 of the boot text that was parsed. A selector-flag run did not parse a file and logs `boot_sha256=none`. A missing `/etc/asprey/config.yml` hashes the compiled example. `path_rules` and `inode_rules` count successful inserts into the deny maps at startup. A later refresh is not copied into that line.

Startup also logs `inodes inserted=<n> skipped=<n> dropped=<n> removed=<n> retained=<n> sha256=<64 hex digits>`. That line has no path. `sha256` is the selected pin list, paths joined by newlines. The same line is logged again on a later discover scan only when `inserted`, `skipped`, `dropped`, `removed`, or `retained` changes. The map is not cleared. A replaced file's previous inode stays pinned while it still has a link, or until restart. The cap is 1,024. Explicit paths are kept ahead of one level of directory children, and symlinked children come after all real ones.

After it, `self-check ok lookups=<n> inode_rules=<n>` or `self-check FAILED: …` reports whether `/`, the homes, and the pinned inodes behave for a tracked process. A refusal by an inode rule logs `inode_deny dev=<maj:min> subvol=<id> ino=<n> count=<n>`; the pinned path is in `inode-denials.log`. See [Inode cache](events-and-detection.md#inode-cache).

The pins cover `HOME` and every directory directly under `/home`, because the unit runs with `HOME=/root` and the operator's credentials are elsewhere. A home outside `/home` is not pinned. A pin is keyed by the filesystem's device number and the inode number. btrfs repeats inode numbers across subvolumes, so a tracked process can also get `ENOENT` on an unrelated file that shares a number with a pinned one. When `HOME` is set and `.ssh` is a deny name, `HOME/.ssh` must exist or the process refuses to attach: `required deny inode was not pinned. Refusing to attach`. Create that directory, or remove `.ssh` from `sensitive_components`, before expecting the unit to start. A missing `/etc/shadow` is a skip, not a refused attach. On a later scan a missing required path logs `inode pin required path missing` and the process stays up. An insert error on that scan logs `inode insert failed` and the process stays up. Neither line contains a path. An `actions` run pins suffix and component paths only for a class set to `deny`. A `rules` or selector run pins them when it denies a name. A run with no deny name, no `.env` prefix deny, and neither path class on `deny`, such as a selector run without `--enforce`, pins only `/etc/asprey` and `/var/log/asprey`, so it refuses no credential. A pin covers what exists and the direct entries of a pinned directory, not a matching path created later elsewhere. The event line for these two classes says `log`, and a refusal shows as `inode_deny`.

A pin follows its file. The daemon holds a descriptor on each pinned inode, so a pinned file that is renamed, or whose parent directory is renamed, stays denied; `retained` counts them. When the map is full, the current pins of explicit paths and real children come first, then these, then symlinked children, those already pinned before new ones. A file pinned only through a symlinked child is not retained: its key goes when the link does, or when it is renamed out of the link's reach. A renamed file that does not fit is dropped and is not pinned again under its new name. The key is removed when the file is deleted. A file moved out of a pinned directory therefore stays denied until the daemon restarts, and a file renamed before a restart is not pinned again. The descriptors can make an unmount report a busy filesystem. A tracked task also cannot rename or hard link a pinned file or a name that is denied, such as `.env.example`, and cannot rename, hard link, or symlink onto one: all return `ENOENT`. That includes an atomic write, a temporary file renamed over the name. Nor can it create, delete, truncate by path, `chmod`, or `chown` such a name, so it cannot write a `.env` from a template or remove a checkout that holds one. The same applies to the direct entries of a pinned directory, including one that a symlink in a credential directory points to. These hooks need Linux 5.12 or later.

## Project exceptions

```yaml
exceptions:
  - path: /srv/work/app
    names: [".env", ".envrc"]
```

Below a listed directory, a tracked agent may create, read, change, and delete the listed names. `.env` also covers `.env.*`. An exception gives **every tracked agent** those names in that directory. Nothing else is excepted: `.ssh` inside the project, credential filenames, keys, pinned paths, running a file, and `connect` are refused as before.

`path` is absolute, without `.` or `..`, and is not `/`, `/root`, `/home`, or a home directory. At most 64 entries. A bad entry refuses to attach. Only a boot-file run reads them, and only when the deny hooks are attached.

The directory is resolved once, at attach, without following any symlink, and is then identified by inode. One that is missing, reached through a symlink, or on btrfs without subvolume IDs logs `exception path=… not applied` and stays protected. Restart the daemon after creating or replacing a listed directory.

A tracked agent cannot rename or replace a listed directory, move a directory from outside into it, or rename or link an excepted file to a name that is not excepted. It can rename a directory **above** a listed one, and after a restart the path then names whatever it finds there.

The event line says `log` for an open that an exception may allow, including a relative `.env` whose directory is not known.

## Check a boot file

```bash
asprey check-config configs/config.yml
sudo asprey check-config
```

Without a path it reads `/etc/asprey/config.yml`, which needs root. A missing default file checks the compiled example, as the daemon would. It loads no eBPF object, writes nothing, and does not read the maps of a running daemon.

The report lists the denied names, whether the `.env` prefix is denied, the path classes planned for inode pins, and what is matched but not blocked. A pinned path that does not exist on the machine is still listed. A `warning:` line names each built-in name or path that the file does not deny, says when it denies nothing, and names each project exception.

| Exit status | Meaning |
| --- | --- |
| `0` | No warning |
| `1` | The file protects less than the built-in lists |
| `2` | The file cannot be read, does not parse, or the daemon would refuse to attach with it |

## Examples

Follow the built-in catalog. A known agent that is not running yet is picked up on the next scan. JSON on stdout, detections on stderr:

```bash
sudo ./target/release/asprey --auto
```

The stderr line is `auto agents=claude-code,agy,codex,grok,cursor`. One explicit name still works:

```bash
sudo ./target/release/asprey --name claude
```

One process, alerts only:

```bash
sudo ./target/release/asprey --pid <agent-pid> --alerts-only
```

Every open, including libraries and `/proc`:

```bash
sudo ./target/release/asprey --pid <agent-pid> --all-events
```

A cgroup substring, with the shipped policy file (the same lists as the built-in rules):

```bash
sudo ./target/release/asprey --cgroup session-3.scope --policy policies/default.json
```

Write the event stream to a file. Stderr still has detections and counters:

```bash
sudo ./target/release/asprey --pid <agent-pid> --log-file /tmp/asprey.json
```

The same command with a status line on the controlling terminal:

```bash
sudo ./target/release/asprey --pid <agent-pid> --log-file /tmp/asprey.json --status
```

The terminal shows one row, replaced in place. With no recent agent activity:

```
asprey  IDLE      no recent activity
```

After an ordinary exec, then after a sensitive open, and after `--enforce --policy` denies that open:

```
asprey  WATCHING  exec git
asprey  ALERT     accessed ~/.ssh/id_rsa
asprey  BLOCKED   blocked access to ~/.ssh/id_rsa
```

From that agent, or from a shell it spawned, a sensitive open and a metadata connect look like this:

```bash
cat ~/.ssh/config
python3 -c 'import socket; s=socket.socket(); s.connect(("169.254.169.254", 80))'
```

stderr should show a `detection` line. `/tmp/asprey.json` should contain an `open` whose `alerts` include `sensitive_path`, and a `connect` whose `alerts` include `metadata_endpoint`. `ancestors` should include the agent pid. The metadata connect is a real packet to the link-local metadata address. Do it only on a machine where that is acceptable.

Quieter stderr, still full JSON:

```bash
sudo RUST_LOG=warn ./target/release/asprey --pid <agent-pid>
```

`RUST_LOG=warn` keeps `detection` lines and hides the info-level tree trace. `RUST_LOG=debug` also shows `tree seen` and `tree prune`. `RUST_LOG_STYLE` controls color. Those two variables affect stderr only.

### Wide-terminal dashboard & keyboard navigation

When stderr is an interactive terminal of at least 16 rows and 56 columns, Asprey opens an alternate-screen dashboard showing:

- **Header & summary bar:** enforcement posture (`OBSERVE`, `DENY`, `KILL`, or `ENFORCE`), live agent count, and cumulative session counts (`denies`, `kills`, `alerts`).
- **Agents panel:** one card per tracked agent (disambiguated by working-directory basename when multiple instances share a name), with live descendant counts, per-agent `✘`/`⚠` incident badges, recent command or held alert/deny context, and a `+N more` indicator when agents exceed the viewport.
- **Focus & recent incidents:** a compact metadata line for the selected agent (`pid`, `cwd`, `rule`, `result`) and a persistent recent-incidents strip that keeps alerts, denies, and kills visible after the 5-second card hold expires.

When both stderr and stdin are TTYs, keyboard navigation is active (`Ctrl-C` continues to send `SIGINT` normally, and terminal state is restored on exit):

| Key | Action |
| --- | --- |
| `↑` / `↓` or `k` / `j` | Pin focus to the previous or next agent card |
| `Esc` | Clear pinned focus and return to automatic focus |
| `p` | Pause or resume screen redraws (events still log to JSON/stderr) |
| `q` | Quit cleanly and restore the terminal |

Non-TTY runs (pipes, redirects, journald) remain non-interactive plain `env_logger` records and do not modify `termios`.

## Enforcement

JSON is `"v": 3`. `enforced` is `""`, `kill`, or `skipped`. An empty string means the action was not `kill`. Readers of `"v": 2` lines will not see the field. The skip reason stays on stderr. A denial stays on the stderr `denied` line, and `enforced` is `""` for that event. A component match is still `sensitive_path`.

A boot file may list `rules` or `actions`. A `rules` entry is `path` and `action`. `path` is one whole component, at most 31 bytes, with no slash. `action` is `deny`, `kill`, or `log`. `deny` beats `kill`, and `kill` beats `log`. Unknown keys, an unknown action, a duplicate path, an empty path, `.`, `..`, a slash, or a name longer than 31 bytes refuse to attach. The list holds at most 64 entries. The shipped file omits `rules` and sets `actions`: `sensitive_components` is `deny` for `.ssh`, `.aws`, `.gnupg`, `.netrc`, `.kube`, `.docker`, `.azure`, `.password-store`, and `.secrets`. `sensitive_component_prefixes`, `sensitive_basenames`, `sensitive_suffixes`, and `sensitive_component_paths` are `deny`. Every other class is `log`. `kill` is not used for files. Its `files` list denies `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `.netrc`, `.pgpass`, `.npmrc`, `.pypirc`, `.git-credentials`, `.htpasswd`, `kubeconfig`, and `service-account.json`. `credentials`, `secrets.json`, and the other basenames are exact `PATH_RULES` keys. A directory of that name is denied too. `.env` and `.env.local` are denied in the kernel when this file is the run. `.envrc` is denied because it is a basename, not because it is the prefix. `/etc/shadow`, `/etc/sudoers`, and `.config/gh` are `deny` on the class, which the inode pins enforce. `SIGKILL` is not that control. `unexpected_exec`, `metadata_endpoint`, and `unusual_connect` stay `log`. Case-sensitive names miss `SSH` and `.Env`. The userspace matcher does not canonicalize. The dentry walk is the kernel object. `kill` remains legal on a custom `rules` entry and on a `files` path. The shipped file does not use it. `SIGKILL` does not fail the syscall that already entered, and it ends stealth for that process.

`deny` returns `ENOENT` from `lsm_file_open`, `lsm_bprm_check`, or `lsm_sk_connect` when the task is in `TRACKED` and a dentry name or a unix path component is in `DENY_COMP`. The process stays up. The ring record was already emitted at `sys_enter`. The daemon logs `denied action=deny errno=ENOENT` with `rule=` set to the winning component, or to the winning class on an `actions` run, then pid, tid, ppid, comm, and `ts_ns`. `ts_ns` is the probe's monotonic stamp and is on the `denied`, `enforced`, and `detection` lines. Sort on it, because the wall clock the logger prints can step. A stricter `files` deny omits `rule=`. The path, the ancestor chain, and the root cwd are not on that line, the `enforced` line, or the `detection` line. `target` and `ancestors` stay on the JSON line. `cwd` is not a JSON field. The operator reads the path from the event file as root. It does not call `terminate_group`. `events_enforced` does not increase. With `--status`, the row is `BLOCKED`. A kernel whose `/sys/kernel/security/lsm` has no `bpf`, or a deny program that fails to load, refuses to attach. A file whose rules are only `kill` and `log` does not require BPF LSM. A selector-flag run denies only with `--enforce --policy`. Without `--enforce` it logs `prevention=off reason=selector` at warn. `scripts/smoke.sh` is such a run and checks for that line.

`kill` and `log` do not fail the syscall. The decision runs in the daemon after `interpret`.

### How to enable it

```bash
sudo ./target/release/asprey --pid <agent-pid> --log-file /tmp/asprey.json --status \
  --enforce --policy policies/default.json
```

Startup always logs one info line. With the flag it is `enforce=on`. Without it, it is `enforce=off`. That line is written after the policy line and before the tracefs check, so a later attach failure still printed it. With `--status`, the `status tty` line sits between those two. The policy's `sensitive_components` are loaded into `PATH_RULES` as `deny`, and each one is logged as a `rule path=… action=deny` line. `--enforce` without `--policy`, or with a policy that names no component, refuses to attach. `enforce=on` does not send a signal.

### What the first version terminates

The daemon sends `SIGKILL` through a `pidfd` to the thread-group id in the event (`pid`, not `tid`) when the resolved action is `kill`. The whole thread group is signaled. The shipped `actions` file does not use `kill`. `sensitive_suffixes` and `sensitive_component_paths` are `deny`, so the inode pins fail an open of `/etc/shadow`, `/etc/sudoers`, or `.config/gh`; its event line says `log`. `SIGKILL` is not that control. A component, basename, or `.env` prefix `deny` does not signal. `.env` and `.env.local` are denied in the kernel when this file is the run. `.envrc` is denied because it is a basename. `credentials` and `secrets.json` are exact `PATH_RULES` keys. `unexpected_exec`, `metadata_endpoint`, and `unusual_connect` stay `log`. A file that uses `rules` instead signals only for a rule whose action is `kill`. A slash-free `files` deny on that file still returns `ENOENT`. `kill` remains legal on a custom `rules` entry and on a `files` path. `SIGKILL` does not fail the syscall that already entered, and it ends stealth for that process.

| Event on the shipped file | Terminated |
| --- | --- |
| `open`, `exec`, or unix `connect` of a denied component, such as `.ssh` | no, the call returns `ENOENT` |
| `open` of `id_ed25519`, `kubeconfig`, or another shipped key filename | no, the call returns `ENOENT` |
| `open` of `credentials`, `secrets.json`, or `.env.local` | no, the call is denied |
| `open` of `/etc/shadow`, `/etc/sudoers.d/90-cloud`, or `.config/gh/hosts.yml` | no, the class is `log` |
| `metadata_endpoint`, `unexpected_exec`, or `unusual_connect` | no |
| fork, exit, and ordinary opens | no |

The path lists are the same ones `Policy::alerts` already uses. `--policy` replaces them. On an `actions` run the class action is the decision for that list, and `--enforce` does not override it. `--alerts-only` does not turn the kill off. Tree updates for that event are logged first. A successful kill then writes the `enforced` line, and after that the normal `detection` line. The JSON line is still the observation. `enforced` is `kill` when the signal is sent, `skipped` when it is not, and `""` when the action was not `kill`.

On success, stderr gets a warn line:

```
enforced action=kill signal=KILL pid=… tid=… ppid=… comm=… ts_ns=…
```

`events_enforced` on the counter line counts those `SIGKILL` successes. A `deny` is not counted. With `--status`, a `deny` or a successful kill becomes `BLOCKED` for `--status-hold-ms` and outranks `ALERT`. The detail is `blocked access to …` for an open, `blocked exec of …` for an exec, `blocked connect to …` for a unix connect, or `blocked sensitive path` when the target is empty. `HOME` is shortened the same way as an alert. Another successful kill replaces that text and restarts the hold. A later alert that was not a kill does not replace it until the block hold ends. After the hold, the row follows the usual idle and alert rules. The blocked event itself does not also arm `ALERT`.

### Fail-safe behavior

Each event is decided on its own. A failed kill does not clear `--enforce`. The detection is still logged. With `--status`, that event is `ALERT`, not `BLOCKED`. Stderr gets a warn line. `flat` turns spaces in the reason into `_`:

```
enforced fallback=alert-only reason=… pid=… tid=… ppid=… comm=… ts_ns=…
```

The daemon skips the signal in these cases:

| Condition | `reason` after `flat` |
| --- | --- |
| the `TRACKED` key is missing | `process_already_exited` |
| the map read fails for another reason | `map-read` |
| `pidfd_open` fails | `pidfd_open:_` plus the OS error |
| `pid` is 0 or 1 | `refusing_to_signal_a_protected_pid` |
| `pid` is the daemon | `refusing_to_signal_the_daemon` |
| `/proc/<pid>/stat` cannot be read | `process_already_exited` |
| the stored starttime is non-zero and differs from `/proc/<pid>/stat` | `pid_was_reused` |
| the stored starttime is 0 and the process started after the event | `pid_was_reused` |
| the signal fails | `kill:_` plus the OS error |

A process the agent has just forked has starttime 0 until the next scan. It is still signalled when `/proc` shows that it started no later than the event. The signal goes through a `pidfd` opened before that check, so it cannot reach a later process with the same pid. Custom `rules` and `files` may still say `kill`.

### Known limitations

- The signal is sent when the ring record is read. The open, exec, or connect has usually already finished. The process is stopped. The syscall is not undone.
- Enforcement sees the same syscall string as detection. A symlink, `..`, a directory file descriptor, a truncated path, or an abstract unix socket that does not match the lists is not killed. A read of a file that is already open is not an event, though `deny` refuses it when the file is protected.
- A process that exited before its event was read is not signalled, and what it did is not undone.
- The JSON line records `enforced` as `kill` or `skipped`. It does not record the skip reason. The stderr `enforced` line does.
- `scripts/smoke.sh` does not pass `--enforce`. It checks observation only.

### Manual check

The unit tests do not need root:

```bash
cargo test -p asprey-core builtin_sensitive_does_not_terminate
cargo test -p asprey-core gate_refuses
cargo test -p asprey-core enforced_sensitive
cargo test -p asprey-core blocked_wording
```

Live check, after `cargo build --release -p asprey`. Use a disposable process. Do not attach this to an agent you need to keep.

```bash
mkdir -p /tmp/asprey-enforce/tree/.ssh
echo sample > /tmp/asprey-enforce/tree/.ssh/config
python3 - << 'PY' &
import os, time
open("/tmp/asprey-enforce/ready", "w").write(str(os.getpid()))
while not os.path.exists("/tmp/asprey-enforce/go"):
    time.sleep(0.02)
os.open("/tmp/asprey-enforce/tree/.ssh/config", os.O_RDONLY)
PY
while [[ ! -s /tmp/asprey-enforce/ready ]]; do sleep 0.02; done
pid=$(cat /tmp/asprey-enforce/ready)
sudo ./target/release/asprey --pid "$pid" --enforce --policy policies/default.json \
  --status --log-file /tmp/asprey-enforce.json --stats-ms 0
```

From another shell, `touch /tmp/asprey-enforce/go`. Expect python to fail with `FileNotFoundError`. Stderr should contain `denied action=deny errno=ENOENT` and a `detection` line whose `alerts` include `sensitive_path`. The status row should show `BLOCKED`. Stop the daemon with Ctrl-C.

Repeat without `--enforce`. The open should succeed, stderr should have `prevention=off reason=selector` and no `denied` line, and `--status` should show `ALERT`.

Remove `/tmp/asprey-enforce` when you are done.

## How to target an agent

| You know | Use |
| --- | --- |
| Nothing yet, and the agent is one of the catalog rows | `--auto` |
| The thread-group id (`/proc/<pid>` for the leader, not a worker tid) | `--pid` |
| The `comm` or the executable’s basename | `--name` |
| A stable piece of `/proc/<pid>/cgroup`, such as a systemd scope | `--cgroup` |

`--name` does not search the full command line and does not take a path. `claude` matches comm `claude` or an exe basename `claude`. It does not match `/usr/bin/claude-something`. Several names are several flags.

`--auto` adds these rows. Matching is case-sensitive. A name matches `comm` or the executable basename exactly. A prefix matches only the start of the executable basename. `agent` is not a row.

| Id | Match |
| --- | --- |
| `claude-code` | comm or exe basename `claude`. A version leaf such as `2.1.340` does not match. |
| `agy` | comm or exe basename `agy` |
| `codex` | comm or exe basename `codex` |
| `grok` | comm or exe basename `grok`, or an exe basename that starts with `grok-` |
| `cursor` | comm or exe basename `cursor` or `cursor-agent` |

`grok-9.9.9-linux-x86_64` matches `grok` even when `comm` is `agent`. `grokker` does not. An installed binary that is not running is not tracked until a later scan sees the process.

Startup also lists each directory on `PATH` and, when `HOME` is set, `$HOME/.local/bin`. An entry named `claude`, `agy`, `codex`, `grok`, `cursor`, or `cursor-agent` is logged as `agent installed id=… path=…`. A symlink is read once, and only the leaf of that link is matched: `agent` pointing at `grok-9.9.9-linux-x86_64` is `grok`, `cursor` and `cursor-agent` are `cursor`, and `agent` pointing at `helper` is skipped. A version leaf such as `2.1.340` is not an id by itself. The same id is logged once. The line is stderr, not a JSON field. The path is the directory entry, not a canonicalized target. Finding an install does not insert a process into the tree.

The selector is re-evaluated on each scan. A process that appears later is picked up. New children are also inserted by the fork probe between scans, so you do not have to wait for the next scan to follow a child spawned after attach.

Threads that already existed when the leader was first tracked do not each get a map key. They still match open, exec, and connect through the leader’s key. They do not emit their own exit. Threads created after tracking get their own keys.

## Policy file

```bash
sudo ./target/release/asprey --pid <agent-pid> --policy /path/to/policy.json
```

`--policy` replaces the built-in lists. Every field defaults to an empty list when it is missing, so an older file that omits a newer key still parses and simply does not match that class of rule. Unknown keys are rejected. A read error is `read <path>: <os error>`. A parse error is `parse <path>: <serde error>`.

Paths are the syscall argument string, not a canonical path. Matching is case-sensitive. An empty path is never sensitive.

| JSON key | Type | Match |
| --- | --- | --- |
| `sensitive_components` | string array | A whole path component equals the string. `.ssh` matches `/home/a/.ssh/config` and does not match a name that merely contains those letters. |
| `sensitive_component_prefixes` | string array | A component equals the prefix, or the prefix plus `.` plus more. `.env` matches `.env` and `.env.local`. It does not match `environment` or `.envrc`. |
| `sensitive_basenames` | string array | The final non-empty component equals the string. |
| `sensitive_suffixes` | string array | The path ends with the suffix, or the suffix is followed by `/`. `/etc/sudoers.d` matches `/etc/sudoers.d/90-cloud` and does not match `/etc/sudoers` or `/etc/sudoers.bak`. An empty suffix never matches. |
| `sensitive_component_paths` | string array | A contiguous run of components equals the slash-separated sequence. `.config/gh` matches `/home/a/.config/gh/hosts.yml` and does not match `.config/gh-other`. An empty sequence never matches. |
| `alert_exec_basenames` | string array | Exec basename equals the string. Medium `unexpected_exec`. Not applied to opens. |
| `metadata_addrs` | string array | IP address compared with the host of a connect target, by value. An IPv4 address also matches its IPv4-mapped IPv6 form. High `metadata_endpoint`. Not a DNS name. |
| `unusual_ports` | array of numbers 0–65535 | Port of a formatted IPv4 or IPv6 target. Medium `unusual_connect`, including localhost. Unix sockets and `af…` targets are not port-matched. |

Which kind uses which list, and the exact built-in values, are in [events-and-detection.md](events-and-detection.md).

An empty object loads and matches nothing:

```json
{}
```

A file that only flags one basename does **not** keep the built-in `.ssh` rule:

```json
{
  "sensitive_basenames": ["id_ed25519"]
}
```

A file with the same shape as the built-in policy:

```json
{
  "sensitive_components": [".ssh"],
  "sensitive_component_prefixes": [".env"],
  "sensitive_basenames": ["id_ed25519"],
  "sensitive_suffixes": ["/etc/shadow"],
  "sensitive_component_paths": [".config/gh"],
  "alert_exec_basenames": ["nc"],
  "metadata_addrs": ["169.254.169.254"],
  "unusual_ports": [4444]
}
```

There is no other config file. Ring size, map size, tracepoints, and the tracefs offsets are compiled in.

## How to read the output

Two streams, plus an optional terminal row:

- **JSON events**, one object per line, on stdout or `--log-file`. This is the data. `RUST_LOG` does not filter it.
- **Operational logs** on stderr through `env_logger` when stderr is not a terminal. The default format puts a UTC timestamp, the level, and the target in front of the message. Lines from `main` use the target `asprey`. Parse events from the JSON stream only. `scripts/smoke.sh` redirects stderr to a file and waits for the word `attached` in that text.
- **Wide terminal** when stderr is a terminal of at least 16 rows and 56 columns. The frame lists one card per tracked agent. Policy, rule, tracking, and counter lines are not drawn there. Redirect stderr to keep the `env_logger` stream. See [Wide terminal](#wide-terminal).
- **Status line** on `/dev/tty` when `--status` is set. One rewritten row, unless the frame owns that tty. Then the header chip is the row. It is not part of either stream. The phases and the reason text are in [Status line](#status-line).

A returned error is a separate Rust `Error: …` line, not an `env_logger` record, and that path skips the final counter line. The exit status is non-zero. A clean Ctrl-C or a closed event pipe exits 0.

### Wide terminal

When stderr is a terminal at least 16 rows and 56 columns, Asprey switches to the alternate screen and draws one frame. The frame uses every row and column. Resizing the window draws it again at the new size. The sheen under the wordmark stays a short ramp. A smaller terminal keeps a compact line, `❯ asprey  ·  agent watch`, and scrolling panels. `Finished` is the word `finished`, printed on the primary screen after the alternate screen is restored. `detaching` follows it. The sheen thread is joined before that restore.

The frame does not add a search box, a second input loop, or a status phase of its own. `--status` still comes from `StatusTracker::sample`. With `--status`, the header chip is that phase (`· IDLE`, `❯ WATCHING`, `✘ ALERT`, `✘ BLOCKED`) and the detail string. Without `--status`, the header shows the newest report word, such as `WATCH` or `DENY`, and does not invent idle, watching, alert, or blocked.

```
  asprey                          ▌ WATCHING
  ▰▰▰▰▰▱▱▱▱▱
  ────────────────────────────────────────────
  ╭─ agents ───────────────────────────────╮
  │ ❯ agy                         4 alive  │
  │     ✘ deny    …/test/ssh.txt           │
  │                                        │
  │   claude                      2 alive  │
  │     ❯ exec    /usr/bin/git             │
  │                                        │
  │  process   agy                         │
  │  path      ~/work/test/ssh.txt         │
  │  result    ENOENT                      │
  │  ids       pid 10                      │
  ╰────────────────────────────────────────╯
  ────────────────────────────────────────────
  ❯ watch    ✔ clear    ✘ deny    ⚠ warn
```

Each card is one selector root that still has a live task. Two roots with the same comm show the pid on the name. The count is live descendants. A dead root with a live child stays. The second line holds a deny (`ENOENT`), a successful kill (`KILL`), or an alert for `--status-hold-ms` (the floor is 200 ms, and the usual value is 5 seconds). That hold uses a strict less-than, the same comparison as the status row. A deny or a kill stays up until the hold ends, and a later alert does not replace it. A later deny or kill replaces the text and restarts the hold. After the hold, the line is the latest exec. An agent with neither shows `quiet`. An ordinary open does not move the line. The `❯` sits on the agent whose line last changed, and the detail under the cards is that agent: process, path, result, and pid. A path under `HOME` is shortened with `~/`. When more cards than rows fit, a deny, a kill, or an alert is drawn first, then the agents that most recently ran a command. An empty tree says `no agent tracked`. Empty rows fill the rest of the panel so the footer sits on the last line. Every event is still in the JSON stream and the operations log. The bar under the wordmark is the only animation. It moves while `--status` is watching, alert, or blocked, and while a newer terminal row is not the quiet `attached` line. Idle, and that quiet line alone, leave the ramp still. The tick is 80 ms and repaints that one line. It does not change the ring poll.

Color follows stderr, `RUST_LOG_STYLE`, and `NO_COLOR`. A pipe is plain. Truecolor (`COLORTERM=truecolor` or `24bit`) draws the lavender ramp. A terminal without it gets the same layout in the 16-color green, yellow, and red already used for tones, with dim borders. JSON `"v"` is 3. Smoke redirects stderr, so it does not show this frame.

### JSON line

`v` is the schema version. It is `3`. `enforced` is `""`, `kill`, or `skipped`. An empty string means the action was not `kill`. Readers of `"v": 2` lines will not see the field. `kind` and `action` are the same word.

```json
{"v":3,"enforced":"","ts_ns":0,"kind":"open","action":"open","pid":11,"tid":11,"ppid":10,"root_pid":10,"uid":1000,"comm":"bash","target":"/home/a/.ssh/config","access":"read","flags":0,"aux":0,"interest":"high","severity":"high","alerts":["sensitive_path"],"ancestors":"10:claude/11:bash"}
```

| Field | JSON type | Meaning |
| --- | --- | --- |
| `v` | number | Schema version. `3`. |
| `enforced` | string | `""` when the action was not `kill`, `kill` when `terminate_group` returned `Ok`, `skipped` when it returned `Err`. The skip reason is not on this line. |
| `ts_ns` | number | `bpf_ktime_get_ns` at the probe. Monotonic, not wall clock. |
| `kind`, `action` | string | `fork`, `exec`, `exit`, `open`, `connect`, or `other`. |
| `pid` | number | Thread-group id, except a fork, where it is the new kernel pid (thread id). |
| `tid` | number | Current thread id. On fork, the same new kernel pid. On exit, the exiting task. |
| `ppid` | number | Parent thread-group id from the map, or the forking thread’s tgid on a fork. |
| `root_pid` | number | `TrackedProc.root_tgid`, the agent this task was attributed to. |
| `uid` | number | Low 32 bits of `bpf_get_current_uid_gid`. |
| `comm` | string | For exec, the basename of the requested path, or the kernel comm if that basename is empty. Otherwise the kernel comm. |
| `target` | string | Path, formatted address, or empty. |
| `access` | string | `read`, `write`, `rdwr`, `exec`, `connect`, `fork`, `exit`, or `other`. |
| `flags` | number | Open flag word, or the address family for a connect. `execve` is 0. `execveat` is the flags argument. |
| `aux` | number | Fork: parent thread id. Connect: address-length argument. Otherwise 0. |
| `interest` | string | `high`, `medium`, `low`, or `noise`. |
| `severity` | string or null | `high`, `medium`, or `null` when `alerts` is empty. The higher severity on that line. |
| `alerts` | array of strings | `sensitive_path`, `metadata_endpoint`, `unexpected_exec`, `unusual_connect`. |
| `ancestors` | string | Root-first `pid:comm/pid:comm`. Empty if the subject is not in the tree. |

`target` by kind:

| Kind | `target` |
| --- | --- |
| `fork`, `exit` | Empty |
| `open` | The path argument, lossy UTF-8 up to the first NUL |
| `exec` | The path argument. Recorded at `sys_enter`, so a failed exec is included |
| `connect` | `1.2.3.4:443`, `[2001::1]:80`, `unix:/tmp/sock`, or `af<family>` |

For `open`, `access` comes from the low two bits of the flag word (`O_ACCMODE`): `0` is `read`, `1` is `write`, anything else is `rdwr`. `flags` is still the raw flag word. `openat2` stores only the low 32 bits of the `u64` flags field.

`interest` is `high` or `medium` when an alert fired. Otherwise an open of a library, `/proc`, `/sys`, `/dev`, locale data, or `ld.so.cache` is `noise`. Everything else is `low`. An alert is never noise. Default mode drops `noise`. `--all-events` writes it. `--alerts-only` writes only non-empty `alerts`.

`ancestors` walks the parent recorded at fork, not the parent Linux assigned after a re-parent. For an exit, the subject is `tid` when it is non-zero.

Events can arrive out of order across CPUs. `ts_ns` is the probe time, not the order userspace read the ring. `dropped` on the counter line means the ring write failed and the event is gone. `events_suppressed` means userspace saw the event and chose not to print it.

### Stderr

Whitespace in a detection or tree field is replaced with `_` so the message stays one record. The JSON stream is not rewritten that way.

Detection, at `warn`, when `alerts` is non-empty:

```
detection severity=high alerts=sensitive_path action=open access=read pid=11 ppid=10 comm=bash
```

The path is the JSON `target`. `ancestors` is on that object too. Neither field is on this stderr line.

Multiple alert codes are joined with a comma and no space.

| Level | Line | When |
| --- | --- | --- |
| info | `tree track pid=… ppid=… root=… comm=… exe=…` | A scan inserted a new key, or replaced one after pid reuse |
| info | `tree fork pid=… ppid=… root=… comm=…` | A fork event created or updated a node |
| info | `tree exec pid=… ppid=… root=… comm=… exe=…` | An exec event |
| info | `tree exit pid=…` | An exit, or a scan that found the task gone, marked the node dead. An exit older than the node's birth does not log. A repeat for a node that is already dead does not log. |
| info | `tree reparent pid=… lineage_ppid=… current_ppid=…` | `/proc` reports a different parent. Ancestry keeps `lineage_ppid` |
| info | `tree reuse pid=…` | The userspace node was dropped for pid reuse. A scan does that when a non-zero starttime changes. A later fork, exec, or other event does that when the pid is born again. |
| info | `tree comm pid=… comm=…` | A scan replaced the comm recorded at fork |
| debug | `tree seen pid=… ppid=… root=… comm=…` | First sight of a pid via open or connect, before its fork |
| debug | `tree prune pid=…` | A dead node was dropped |

A refresh of a pid that is already tracked does not log `tree track` again. It can still log `tree comm`. A key whose task directory is gone is removed and follows the `tree exit` row above. A directory that is present but cannot be read leaves the key and logs nothing for that key. Starttime 0 is filled in on the scan and does not log `tree track` or `tree reuse`. A changed non-zero starttime drops the key and logs `tree reuse` when that pid is in the userspace tree. If that pid is still selected, the same scan inserts it again and logs `tree track`.

Startup also logs, at info:

```
policy components=… basenames=… exec_names=… metadata_addrs=… unusual_ports=… emit_mode=default
status tty idle_ms=2000 hold_ms=5000 refresh_ms=200
enforce=off
identity build_id=… git=… boot_sha256=… path_rules=… inode_rules=…
optional_probes attached=… missing=…
attached; watching for agent activity
```

`emit_mode` is `default`, `all`, or `alerts-only`. The policy line does not include prefix, suffix, or component-path counts. With `--status`, the `status tty` line is logged after the policy line and before `enforce`. Its numbers are the flag values after the floors in the flags table. `enforce` is `off`, or `on` when `--enforce` is set. The `enforce` line is always before the tracefs check. The `status tty` line, when it is logged, is too. The first scan logs `tree track` for each new key. Those lines come before the identity line, and the identity line comes before `attached`, followed only by `optional_probes attached=… missing=…`, which names the two best-effort tracepoints (`tp_open_legacy`, `tp_open_handle`). The identity fields are in the service section above. The line is stderr only and is not a JSON field. A selector-flag run logs `boot_sha256=none`. If the tree is empty, a warning says `no process matched the selector yet; rescanning` after `attached` and before the first status paint. A `deny` logs `denied action=deny errno=ENOENT` at warn, before the `detection` line, and does not increment `events_enforced`. That line, the `enforced` line, and the `detection` line omit `target`, `ancestors`, and `cwd`. Those path fields stay on the JSON object (`target` and `ancestors`). A successful kill logs `enforced action=kill signal=KILL` at warn, before the `detection` line. A kill that cannot be sent logs `enforced fallback=alert-only reason=…` and the detection line is unchanged. Each boot-file rule logs `rule path=… action=…` after the `enforce` line and before the tracefs check. On a boot-file run the policy line's `components` count is 0, because that list was cleared and the rules are the component source.

### Counters

Every `--stats-ms` interval, and once on a clean exit, stderr gets one info line:

```
events_received=… events_logged=… events_suppressed=… events_malformed=… alerts_high=… alerts_medium=… events_enforced=… tracked_tasks=… tree_nodes=… tree_alive=… emitted=… dropped=… map_full=… walk_cap=… path_fault=… read_denied=…
```

| Field | Meaning |
| --- | --- |
| `events_received` | Ring records that were at least 256 bytes |
| `events_logged` | JSON lines written |
| `events_suppressed` | Seen but not written (noise, or `--alerts-only`). Not a lost event |
| `events_malformed` | Ring records shorter than 256 bytes. Each one also logs `dropped a short ring-buffer record (N bytes)` at warn |
| `alerts_high`, `alerts_medium` | Events whose highest severity was high or medium. A line with both counts as high |
| `events_enforced` | `SIGKILL` signals sent by `--enforce`. A fallback to alert-only is not counted |
| `tracked_tasks` | Keys currently in the kernel `TRACKED` map |
| `tree_nodes` | Userspace nodes, alive and dead |
| `tree_alive` | Userspace nodes still marked alive. Not a count of map keys |
| `emitted` | Successful ring writes, summed across CPUs |
| `dropped` | Failed ring writes, summed across CPUs |
| `map_full` | Refused or failed `TRACKED` inserts on fork, summed across CPUs. An increase logs `map_full count=N` at error, at most once a second. That line has no path, comm, or pid |
| `read_denied` | Reads on an already-open descriptor refused by `lsm_perm`, summed across CPUs. An increase logs `read_denied count=N` at warn. That line has no path, comm, or pid |
| `walk_cap` | Tracked opens denied because the dentry walk reached 40 steps, summed across CPUs. An increase logs `walk_cap count=N` at error and the process stays up. That line has no path, comm, or pid |
| `path_fault` | Tracked syscalls whose path or address could not be copied, so no event was written. The LSM may still have denied the call |

When `dropped` or `path_fault` increases, stderr logs `degraded dropped=N path_fault=N` at warn, at most once a second, and `--status` shows `ALERT` with that text for the hold. A `map_full` increase shows `map_full=N` there. These lines carry counts only.

A failed stats read is `stats read failed: …` at warn, and the loop continues. `--stats-ms 0` skips the periodic line only. After each ring drain, and before the next `/proc` scan, the daemon reads the summed counters again. That read is not the periodic line. An increase in `map_full` logs `map_full count=N`, and one in `walk_cap` logs `walk_cap count=N`, both at error. The process stays up. Neither of those lines has a path, a comm, or a pid. A failed read on that check logs `stats read failed: …` at warn, keeps the previous counts, and does not exit.

## Status line

`--status` draws one row on the controlling terminal. It is not a JSON event and not an `env_logger` record. `RUST_LOG` does not filter it, and `RUST_LOG_STYLE` does not color that row. The phase label is padded to eight columns. When the wide-terminal frame owns that tty, the header chip is this row and the last line is not also drawn.

### How to run it

The flag is off unless you set it. The process needs a controlling terminal. This is the usual form. JSON text goes to the file, so it is not printed on the row:

```bash
sudo ./target/release/asprey --pid <agent-pid> --log-file /tmp/asprey.json --status
```

`--status-ms` and `--status-idle-ms` change the status timers. They do nothing without `--status`. `--status-hold-ms` changes the status hold and the agent-card hold. The card hold applies on a wide terminal even when `--status` is off. A missing terminal exits with `open /dev/tty: …; --status needs a controlling terminal` and does not attach. `--status` alone still needs the boot file, or a selector flag. The file check happens first.

### How the states are determined

The tracker does not run the policy again. `interpret` already called `Policy::alerts` and stored the result on the observation. The daemon passes that severity, the alert codes, the kind, the access word, the target, the comm, and whether the open was noise. Fork and exit never alert. A connect is one of a sensitive unix path, a metadata address, or an unusual port. An open can add `sensitive_path`. An exec can add `sensitive_path` and `unexpected_exec`. Severity on the observation is the higher of those.

| Phase | Signal |
| --- | --- |
| `BLOCKED` | A `deny`, or a `kill` that sent `SIGKILL`. The reason stays for `--status-hold-ms` and outranks `ALERT`. |
| `ALERT` | `severity` is high and the process was not terminated. Today that is `sensitive_path` without a successful kill, or `metadata_endpoint`. The reason stays for `--status-hold-ms` after the latest such event. |
| `WATCHING` | Any other attributed event, including medium `unexpected_exec` and `unusual_connect`, fork, exit, ordinary opens, and noise opens, while the idle window still covers the last event. |
| `IDLE` | No attributed event inside `--status-idle-ms`. A malformed ring record is not an event. |

A high-severity event that did not terminate the process starts or replaces the alert reason and restarts the hold. Later events during that hold do not change the alert text, except another high-severity event that was not a successful kill. A successful kill uses the block hold instead. Another successful kill replaces the blocked text and restarts that hold. A later alert that was not a kill does not replace it until the block hold ends. The hold and the idle window both use a strict less-than, so at exactly `--status-hold-ms` or `--status-idle-ms` the previous phase has ended. When a hold ends, the line is `WATCHING` if the last event is still inside the idle window, and `IDLE` otherwise. The same event is not both `BLOCKED` and `ALERT`. After the hold, a watching detail uses the access word, so the same open becomes `read ~/.ssh/id_rsa` rather than `accessed ~/.ssh/id_rsa`. Noise opens refresh the idle timer and do not replace a more specific watching detail. If noise is all that has been seen, the detail is `agent activity`.

| Phase | When | Detail |
| --- | --- | --- |
| `IDLE` | The monitor is attached and no attributed event arrived within `--status-idle-ms` | `no recent activity` |
| `WATCHING` | An attributed event arrived, and no high-severity reason is being held | The latest non-noise action, such as `read /tmp/notes.txt`, `exec /usr/bin/git`, `connect 1.2.3.4:443`, or `fork bash` |
| `BLOCKED` | A `deny` or a successful `kill` is still inside `--status-hold-ms` | `blocked access to ~/.ssh/id_rsa`, `blocked exec of …`, or `blocked connect to …` |
| `ALERT` | The latest high-severity event is still inside `--status-hold-ms` | A short reason, such as `accessed ~/.ssh/id_rsa` |

High severity is `sensitive_path` and `metadata_endpoint`. Medium severity (`unexpected_exec`, `unusual_connect`) stays `WATCHING`. The reason is chosen from the alerts on that event:

| Alert | Kind | Reason |
| --- | --- | --- |
| `sensitive_path` | open | `accessed` plus the path |
| `sensitive_path` | exec | `executed` plus the path |
| `sensitive_path` | connect | `connected to` plus the target |
| `metadata_endpoint` | connect | `connected to` plus the target |
| `sensitive_path` or `metadata_endpoint` | empty target | `sensitive path` or `metadata endpoint` |
| any other high severity | non-empty target | the access word plus the target |
| any other high severity | empty target | `high-severity action` |

`HOME` is the daemon's environment, not the agent's. `sudo` often sets it to `/root`, so a path under another home is shown in full. `HOME` is replaced with `~` when the path equals it or starts with it followed by `/`. A `unix:` target keeps that prefix and shortens the path after it, so `unix:/home/a/.ssh/agent` becomes `unix:~/.ssh/agent` when `HOME` is `/home/a`. `HOME=/` and an empty `HOME` are not shortened. A path such as `/home/a2` is not shortened when `HOME` is `/home/a`. Control characters in the detail become `_`. The detail is at most 100 characters; a longer one is cut and ends with `...`.

The row has no trailing newline. Before a stderr record, the daemon writes a carriage return and clear-to-end when stderr is the same file as `/dev/tty`, writes that record, then draws the status row again. A JSON line does the same clear and redraw when stdout is that file, whether the bytes go to stdout or to `--log-file`. `--log-file` keeps the JSON text off the terminal. It does not by itself leave the row untouched: if stdout is still the controlling terminal, each event clears the row and draws it again. Redirecting stdout avoids that. A failed write to the tty does not stop the daemon.

The first paint is after `attached; watching for agent activity` and after the empty-selector warning, when that warning is logged, so a quiet agent starts at `IDLE`. Phase changes and a new alert reason redraw on that event. During a burst, other detail changes redraw at most every `--status-ms`, then once more when the ring drains. When the ring is empty, the idle and hold deadlines are checked on each poll. On a clean exit the row is finished with a newline before the counter summary.

### Limitations

- The row is not a feed another process can read. There is no status file, socket, or HTTP server. `StatusTracker::sample` in `asprey-core` is the source a later tray or agent should call. The tty painter keeps its own cursor and is not that source.
- One reason is visible. A newer high-severity event replaces an `ALERT` reason. Another successful kill replaces a `BLOCKED` reason immediately. A high-severity event that was not a kill does not replace `BLOCKED` until the block hold ends. Medium alerts never take the row to `ALERT` or `BLOCKED`.
- The reason is the syscall string the policy already matched. It is not a canonical path. Symlinks, `..`, a path that does not contain the sensitive component, a truncated path, and a connect that only has a DNS name are invisible here for the same reason they are invisible in the JSON line. Dropped ring records and failed path reads never update the row.
- `IDLE` means no recent attributed event. It does not mean the agent exited, and it does not mean the selector matched a process. A quiet agent and a selector that matches nothing look the same.
- Noise opens keep the line at `WATCHING`. A process that only maps libraries can sit on `agent activity`, or on an older specific detail, until the idle window passes.
- `HOME` is the daemon's environment. `sudo` often sets it to `/root`, so the agent's home is not shortened.
- The detail is cut at 100 characters. The row has no pid, no ancestor chain, and no counters.
- While an alert is held, a later ordinary action is hidden. It shows up only after the hold, and only if the idle window still covers it.
- SIGTERM and `SIGKILL` do not finish the row with a newline. The shell prompt can sit on the same line.
- Without a controlling terminal the flag is an error. Redirecting stdout does not create one.

## Common workflows

**Watch an agent while you work.** Attach by name or pid, leave JSON on stdout or a file, and watch stderr for `detection`. Ctrl-C prints the counters and detaches.

**Review later.** `--log-file /tmp/asprey.json` appends JSON. Grep or parse `alerts` and `ancestors`. Stderr is not in that file. Redirect it yourself if you want the detection lines saved: `2>/tmp/asprey.err`.

**Glance at the terminal.** `--status`, usually with `--log-file`, so the JSON text is not printed on the row. `IDLE` means the agent has been quiet. `ALERT` names the path or address. `BLOCKED` means a `deny` or a `kill`. Ctrl-C finishes the row, then prints the counters.

**Stop a sensitive-path access.** `--enforce`, usually with `--log-file` and `--status`. See [Enforcement](#enforcement). The process that touched the path is killed. Metadata connects and medium alerts are not.

**Only the hits.** `--alerts-only`. Fork, ordinary opens, and connects to normal ports are counted and applied to the tree, and they are not written. The status line still sees those events. `--alerts-only` does not change it.

**See why the log is large.** `--all-events` includes library and `/proc` opens. Expect a much higher `events_logged`.

**Check a policy change.** Write a JSON file, pass `--policy`, and confirm the startup line’s counts. An unknown key fails before attach. Then do one known-sensitive open in the agent.

**Prove the build actually attaches.** `sudo ./scripts/smoke.sh` after `cargo build --release -p asprey`. It expects an exec of `/bin/echo`, an open of a `.ssh/config` with `sensitive_path`, and a connect to `127.0.0.1:9` (recorded, not alerted: port 9 is not on the unusual-port list). It then times 100,000 `open`/`close` calls of `/etc/hostname` with the probes detached, attached to a different process (miss), and attached to the worker with `--alerts-only` (hit). Success prints `smoke ok` and deletes `/tmp/asprey-smoke.*`. Failure leaves that directory.

## Stop and failure

Stop with SIGINT (Ctrl-C). The handler only sets a flag. `ctrlc` installs it with `SA_RESTART`. Linux does not restart `poll` for that flag. If the signal is delivered to the thread inside `poll`, that call returns at once. If it is delivered to another thread, `poll` keeps waiting. The loop reads the flag between polls. A poll waits at most 200 ms. With `--status` the timeout is `min(effective --status-ms, 200)`, and values below 50 have already been raised to 50. With `--status`, the process then ends the status row with a newline, prints the counters, logs `detaching`, and exits 0. Without `--status`, it prints the counters, logs `detaching`, and exits 0.

SIGTERM and SIGHUP are not caught. Their default action kills the process without the counter line, without `detaching`, and without a newline after the status row. `SIGKILL` does the same. The kernel still closes the file descriptors, which drops the probes.

A closed stdout, or a pipe reader that exited, logs `event log closed; stopping`, ends the status row with a newline when it is showing, prints the counters, logs `detaching`, and exits 0. Rust ignores `SIGPIPE`. Any other write error ends the status row the same way, returns that error, and skips the summary. An increase in `map_full` or `walk_cap` logs its count at error and does not return.

CLI, policy, and tracefs failures happen before load. An object-load failure names `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`, and `/sys/kernel/btf/vmlinux`, and says nothing was attached. A probe load or attach failure names the probe. A tracefs mismatch says `Refusing to attach` and includes the offset the probe expected. When the ring fd is invalid, `poll` returns immediately and the loop spins until the stop flag is set.
