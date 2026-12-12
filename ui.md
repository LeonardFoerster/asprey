# Asprey terminal in Torlink’s visual scheme

A foreground terminal gets Torlink’s lavender chrome, one focused panel, and a slow sheen. It stays a monitor. There is no search, no sidebar of categories, and no keyboard browsing.

The operations log, the JSON stream, and stderr that is not a terminal stay as they are. `scripts/smoke.sh` redirects stderr to a file and waits for the substring `attached`. That path must keep printing that word as ordinary text.

## What “like Torlink” means here

Taken from Torlink’s scheme, not from its screens:

- One violet family for chrome and focus. Three status hues only: mint, gold, rose.
- A stable frame: wordmark, a dim rule, one round panel, a one-line footer.
- The newest row is the cursor: accent, bold, `❯`. Older rows are dim.
- A short indeterminate sheen on the wordmark bar while the monitor is active.
- Round corners (`╭─` / `╮`). No `corners` setting.

Left out on purpose: snow, a half-block logo, source-tag colors, a spinner loop, 25 fps, progress that encodes a percentage, and any second input loop beside the ring poll.

## Three surfaces

| Surface | When | What it draws |
| --- | --- | --- |
| Operations log | Always | Unchanged. `format_report_line`, one plain record, no mark, no box, no color. |
| Pipe, journal, smoke | stderr is not a terminal | Unchanged boxes from `terminal_panel`. `Watching` still contains `attached; watching for agent activity`. No cursor addressing and no timer. |
| Frame | stderr is a terminal, at least 16 rows and 56 columns | The new screen, on the alternate screen that already exists. |

A smaller terminal keeps today’s compact line `❯ asprey  ·  agent watch` and scrolling boxes, painted in the new palette when color is on. `Finished` and `Detached` still print after the alternate screen is restored, on the primary screen.

`--status` is unchanged as data. `StatusTracker::sample` stays the only phase source. When the frame owns that tty, the phase chip in the header is the status row, and the old last-line row is not also drawn. Without the frame, `format_status_line` stays the one rewritten line it is today. Without `--status`, the frame does not invent idle / watching / alert / blocked. The header then shows the newest report word.

Which lines reach the terminal does not change. `ReportKind::shows_on_terminal` stays Logging, Enforce, Watching, Warning, Alert, Blocked, Denied, Finished, Detached. Policy, rules, tracking, and periodic counters stay in the file.

## The frame

Newest event at the top. The panel holds a bounded history (32 rows) in the daemon painter. The log file is the full record.

```
  asprey                          ▌ WATCHING
  ▰▰▰▰▰▱▱▱▱▱
  ────────────────────────────────────────────
  ╭─ activity ─────────────────────────────╮
  │ ❯ ✘  agy     deny    …/test/ssh.txt   │
  │   ⚠  agy     alert   high             │
  │   ❯  —       watch   attached         │
  │                                        │
  │  process   agy                         │
  │  path      /home/a/work/test/ssh.txt   │
  │  result    EPERM                       │
  │  ids       pid 1   tid 2   ppid 3      │
  ╰────────────────────────────────────────╯
  ────────────────────────────────────────────
  ❯ watch    ✔ clear    ✘ deny    ⚠ warn
```

- Wordmark is the word `asprey` in bold accent, with a per-letter ramp from `#7c5cd6` through `#a78bfa` to `#d8b4fe`. No half-block art.
- The bar under it is the only animation: filled cells `▰` with a cosine sheen toward `#f4efff`, empty cells in `#6b6577`. It runs while the newest tone is green, gold, or rose, and while a `--status` phase is watching, alert, or blocked. Idle, and a quiet `Watching` row with no later event, leaves the ramp static. Tick is 80 ms and repaints that one line. It does not wake the ring loop. It stops before `RESTORE_TTY`.
- The phase chip (`· IDLE`, `❯ WATCHING`, `✘ ALERT`, `✘ BLOCKED`) is drawn only when `--status` is on. `▌` sits on that chip in bright violet. The words and the detail string still come from `StatusTracker`.
- Activity rows: gutter `❯` on the newest line only, then the existing mark (`❯` `✔` `✘` `⚠`), a short kind (`deny`, `alert`, `watch`, `block`, `warn`, `clear`), then the process and a shortened path when the message has `comm` and `target`. A sentence such as Watching is one dim row whose text is the message, so `attached` is on screen.
- Under the rows, the newest field record keeps today’s label/value body (process, path, level, access, result, signal, ids, lineage). Enforce stays a compact row (`components deny`, `basenames deny`, or `off`), not an eight-line table inside the list.
- Footer is the legend, dim rule color, marks in their status hues. Same marks as now.
- Resize clears and redraws, the way a shrink already has to avoid leftover cells. Lines that scroll off the panel remain in the operations log.

## Color

Hex lives in `asprey/src/log_out.rs` only. `asprey-core` stays free of ANSI. `ReportTone` stays Green / Yellow / Red. The painter maps them.

| Token | Hex | Asprey use |
| --- | --- | --- |
| accent | `#a78bfa` | Newest row, panel title when the frame is live, pointer |
| bright | `#d8b4fe` | Sheen end, phase bar |
| deep | `#7c5cd6` | Sheen start, left of the wordmark |
| text | `#e9e4f5` | Detail values |
| alt | `#b9a7e6` | Footer words beside the marks |
| good | `#86d6a2` | Green tone: Logging, Enforce, Watching, Finished, Detached |
| warn | `#f0c560` | Yellow tone: Warning, medium Alert |
| bad | `#ee7d92` | Red tone: high Alert, Denied, Blocked |
| rule | `#6b6577` | Borders, rules, empty bar, older rows via dim |
| peak | `#f4efff` | Sheen highlight |

Color still follows stderr, `RUST_LOG_STYLE`, and `NO_COLOR`. A pipe is plain even when the strings are the new rows. Truecolor is required for the lavender frame. A terminal that cannot show it still gets the layout, in the 16-color fallback already used for green / yellow / red, with dim borders.

## Code

Tests first in `asprey-core`, then the painter.

1. `asprey-core/src/report.rs`
   - Add `terminal_activity_row` and `terminal_frame` (banner lines, panel chrome, footer). Plain strings, same width rules as `terminal_width`.
   - Reuse `panel_body` for the detail block of the newest field record.
   - Keep `terminal_panel` for the non-tty path.
   - Tests: the operations-log line is still one record and contains no box drawing; a Watching frame or row contains `attached`; a deny row contains the process and the path and does not contain `target=`; banner width is stable. No ANSI in any core string.
   - Export new symbols from `asprey-core/src/lib.rs`.

2. `asprey/src/log_out.rs`
   - Palette, truecolor helpers, history buffer, full repaint of the body when the frame is up.
   - Sheen thread, started in `enter` and joined from `restore_screen`, painting one bar line.
   - Non-tty `write_terminal` keeps calling `terminal_panel`.

3. `asprey/src/status_out.rs`
   - A way for the frame to read the latest `StatusSample` without scraping the tty. When the frame is pinned to that tty, skip the separate status row.

4. Docs in the same change: `docs/usage.md` (the header sample and the “wide terminal” paragraph), `README.md` (the sample window), `AGENT.md` (startup step 2), `docs/architecture.md` (the stderr paragraph). Wording stays aligned with the source. JSON `"v"` stays 2.

`asprey/src/main.rs` does not grow a second matcher or a tick. The ring loop stays the ring loop.

## Checks

- `./scripts/check.sh` (fmt, clippy, `cargo test -p asprey-core`).
- `cargo check -p asprey` so the painter typechecks. That compiles the eBPF object. It does not attach.
- Do not install `/usr/local/bin/asprey`.
- Do not claim the window looks right until someone runs the new binary in a terminal. Smoke is a pipe and will not show the frame.

## Non-goals

- Changing deny, kill, policy, or which events alert.
- A navigable UI, mouse, help overlay, or prompts.
- Putting the frame on the systemd journal.
- A new boot-file key for colors or corners.
- Bumping the JSON line or raising ring and map sizes.
