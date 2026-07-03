# GhostHunter Agent

GhostHunter is an ultra-lightweight Rust daemon that detects process and disk anomalies, attempts safe self-healing, and logs every decision to SQLite for auditing.

## Core capabilities

- **Graduated process recovery**
  - Detects sustained CPU pressure (`> threshold for 5 minutes` by default), rapid memory growth (`MB/min`), or hard max memory breaches.
  - Captures a forensic dump before intervention.
  - Sends `SIGTERM`, waits configurable seconds, then escalates to `SIGKILL` only if needed.
- **Memory leak heuristic**
  - Tracks hourly memory trend per PID.
  - If memory rises by threshold for **3 consecutive hours**, triggers a restart action in configured low-traffic hours.
- **Disk janitor with safety checks**
  - Scans configured directories (`/tmp`, `/var/log`, etc.).
  - Skips files that are currently open.
  - Skips files newer than configured age (24h default).
  - Supports **dry-run mode** first.
  - Alerts on critical disk usage.
- **Forensic black box dumps**
  - Captures `/proc/<pid>/status`, `/proc/<pid>/stack`, `lsof`, `ss -tunap`, and best-effort `gdb` backtrace.
  - Stores dumps under `ghost_hunter_dumps/`.
- **Audit log**
  - Persists events and dump metadata in `ghosthunter.db` (SQLite).
- **Webhook alerts**
  - Sends JSON notifications to Slack/Discord/PagerDuty-compatible webhook endpoints.

## Build and run

```bash
cargo build --release
./target/release/ghosthunter config.toml
```

If no argument is passed, it defaults to `config.toml` in the current directory.

## Configuration

Use `config.toml` to tune thresholds and behavior:

- `monitoring.scan_interval_sec`
- `monitoring.cpu_threshold_percent`
- `monitoring.memory_growth_threshold_mb_per_min`
- `monitoring.memory_leak_threshold_mb_per_hour`
- `monitoring.max_memory_mb`
- `monitoring.low_traffic_hours`
- `actions.graceful_wait_sec`
- `actions.enable_disk_cleanup`
- `actions.disk_clean_threshold_percent`
- `actions.disk_critical_threshold_percent`
- `actions.max_file_age_hours`
- `actions.dry_run_cleanup`
- `actions.cleanup_paths`
- `actions.dump_dir`
- `whitelist.safe_names` / `whitelist.safe_pids`

## Database schema

`ghosthunter.db` contains:

- `events`: action log entries (with timestamp, PID/name, details)
- `dumps`: dump metadata (`pid`, dump file path, reason)

## Deploy as a systemd service

Example unit:

```ini
[Unit]
Description=GhostHunter Self-Healing Agent
After=network.target

[Service]
ExecStart=/usr/local/bin/ghosthunter /etc/ghosthunter/config.toml
Restart=always
User=root
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

Then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable ghosthunter
sudo systemctl start ghosthunter
```
