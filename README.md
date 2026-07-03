# GhostHunter Agent

GhostHunter is an ultra-lightweight Linux daemon that watches for resource
anomalies, captures forensic state, attempts safe self-healing, and records all
actions in a local SQLite audit log.

The default posture is safe:

- Process healing is disabled unless explicitly enabled.
- Disk cleanup runs in dry-run mode unless explicitly disabled.
- Whitelisted system processes are never killed.
- Files modified in the last 24 hours are never deleted.
- Files currently open by a running process are never deleted.

## Features

- **Process watchdog**: scans `/proc` on a configurable interval and tracks CPU,
  RSS memory, command line, and open file counts.
- **Graduated recovery**: for eligible anomalies, captures a black-box dump,
  sends `SIGTERM`, waits, verifies liveness, then sends `SIGKILL` only if the
  process is still stuck.
- **Memory leak heuristic**: keeps per-PID memory history and can restart
  services during a configurable low-traffic window after repeated leak trends.
- **Disk janitor**: scans configured temp/log/cache paths, skips recent and open
  files, reports reclaimable bytes in dry-run mode, and deletes only when
  configured to do so.
- **Black-box dumps**: best-effort `/proc` state, `lsof`, `ss`, and `gdb`
  stack traces are written before destructive process actions.
- **Audit log**: SQLite tables record process events, cleanup events, and
  alerts.
- **Webhook alerts**: optional JSON webhook delivery via `curl`.

## Build

```bash
cargo build --release
```

The binary is written to:

```text
target/release/ghosthunter
```

## Run locally

Print a starter configuration:

```bash
cargo run -- --print-default-config
```

Run one safe dry-run iteration:

```bash
cargo run -- --config examples/config.toml --once --dry-run
```

Run continuously:

```bash
cargo run -- --config examples/config.toml
```

## Configuration

See [`examples/config.toml`](examples/config.toml) for local dry-run usage and
[`deploy/config.toml`](deploy/config.toml) for a root/systemd deployment
template.

Important switches:

```toml
[actions]
dry_run = true
enable_process_healing = false
enable_memory_leak_restart = false
```

To allow real process healing, set:

```toml
dry_run = false
enable_process_healing = true
```

To allow memory-leak restarts during the configured low-traffic window, set:

```toml
enable_memory_leak_restart = true
low_traffic_window_start = "02:00"
low_traffic_window_end = "05:00"
```

## Audit database

By default, GhostHunter stores audit data in:

```text
/var/lib/ghosthunter/ghosthunter.sqlite3
```

Tables:

- `process_events`: anomalies, actions, signals, metrics, and dump paths.
- `cleanup_events`: janitor dry-run/deletion summaries.
- `alerts`: locally recorded alert messages.

## Black-box dumps

Before an enabled process kill/restart action, GhostHunter writes a dump under:

```text
/var/lib/ghosthunter/ghost_hunter_dumps/
```

Each dump includes:

- `/proc/<pid>/status`
- `/proc/<pid>/stat`
- `/proc/<pid>/limits`
- `/proc/<pid>/io`
- `lsof -p <pid>` output if available
- `ss -tunap` output if available
- `gdb -p <pid> -batch -ex "thread apply all bt"` output if available

External forensic commands are best-effort and time-bounded.

## Systemd deployment

Install the binary and config:

```bash
sudo install -m 0755 target/release/ghosthunter /usr/local/bin/ghosthunter
sudo install -d -m 0755 /etc/ghosthunter
sudo install -m 0644 deploy/config.toml /etc/ghosthunter/config.toml
sudo install -m 0644 deploy/systemd/ghosthunter.service /etc/systemd/system/ghosthunter.service
sudo systemctl daemon-reload
sudo systemctl enable ghosthunter
sudo systemctl start ghosthunter
```

Review status:

```bash
systemctl status ghosthunter
journalctl -u ghosthunter -f
```

## Safety checklist before enabling destructive actions

1. Run with `dry_run = true` for at least one normal traffic cycle.
2. Confirm `safe_names` and `safe_pids` protect critical processes.
3. Confirm `cleanup_paths` do not include application data directories.
4. Verify webhook delivery and local SQLite audit writes.
5. Enable one destructive capability at a time.
