# GhostHunter Agent

> An ultra-lightweight, self-healing system daemon written in Rust.  
> Detects resource anomalies, applies a graduated recovery protocol, and logs every action — preventing 90% of "midnight outage" calls.

---

## Features

| Feature | Description |
|---|---|
| **Graduated Kill Sequence** | SIGTERM → wait → SIGKILL.  Never jumps straight to force-kill. |
| **Memory Leak Heuristic** | Linear-regression slope test over a rolling window; auto-restarts during low-traffic hours. |
| **Disk Janitor** | Cleans `/tmp`, `/var/log` and configured dirs. Skips open files and files modified in the last 24 h. Dry-run by default. |
| **Forensic Black Box** | Captures `/proc/<pid>/*`, `lsof`, `ss`, and a GDB stack trace before killing. |
| **SQLite Audit Log** | Every action is persisted locally.  Query with `ghosthunter --audit 50`. |
| **Webhook Alerting** | Sends JSON to Slack / Discord / PagerDuty.  Configurable per event type. |
| **Whitelist** | Named processes and specific PIDs are never touched. |
| **Zero Runtime Dependencies** | Single static binary; no JVM, no Python, no Node. |

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        GhostHunter Daemon                       │
│                                                                 │
│  ┌──────────┐   ┌──────────────┐   ┌──────────┐   ┌────────┐  │
│  │ Watchdog │──▶│MemoryTracker │──▶│  Healer  │──▶│Forensic│  │
│  │ (procfs) │   │  (regression)│   │(signals) │   │ Dump   │  │
│  └──────────┘   └──────────────┘   └──────────┘   └────────┘  │
│       │                                  │                      │
│       ▼                                  ▼                      │
│  ┌──────────┐                      ┌──────────┐                 │
│  │ Janitor  │                      │  Logger  │                 │
│  │  (disk)  │                      │ (SQLite) │                 │
│  └──────────┘                      └──────────┘                 │
│                                         │                       │
│                                         ▼                       │
│                                    ┌──────────┐                 │
│                                    │ Alerter  │                 │
│                                    │(webhook) │                 │
│                                    └──────────┘                 │
└─────────────────────────────────────────────────────────────────┘
```

| Component | Technology | Role |
|---|---|---|
| Core Agent | Rust | Orchestrates all subsystems |
| OS Interface | `procfs` crate | Reads `/proc` without shelling out |
| Data Store | SQLite (`rusqlite`) | Local audit log |
| Alerting | HTTP webhook | Slack / Discord / PagerDuty |
| Config | TOML | Human-readable, no recompile needed |

---

## Getting Started

### Prerequisites

- Rust toolchain ≥ 1.70 (`curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`)
- Linux (reads `/proc` directly)
- Root or `CAP_KILL` capability to send signals to arbitrary processes

### Build

```bash
# Debug build (fast compile)
cargo build

# Optimised release binary (recommended for production)
cargo build --release

# The binary ends up at:
./target/release/ghosthunter
```

### Install

```bash
# 1. Copy binary
sudo install -m 755 target/release/ghosthunter /usr/local/bin/ghosthunter

# 2. Create config directory and copy template
sudo mkdir -p /etc/ghosthunter
sudo cp config/config.toml /etc/ghosthunter/config.toml

# 3. Create data directories
sudo mkdir -p /var/lib/ghosthunter/dumps

# 4. Install systemd unit
sudo cp systemd/ghosthunter.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable ghosthunter
sudo systemctl start ghosthunter

# 5. Check status
sudo systemctl status ghosthunter
sudo journalctl -u ghosthunter -f
```

### Run directly (for testing)

```bash
# Dry-run mode: nothing is deleted or killed (safe to test)
sudo ./target/release/ghosthunter \
    --config config/config.toml \
    --dump-dir ./ghost_hunter_dumps \
    --db ./ghosthunter.db \
    --dry-run

# View the last 20 audit events
./target/release/ghosthunter --db ./ghosthunter.db --audit 20
```

---

## Configuration Reference (`config/config.toml`)

```toml
[monitoring]
scan_interval_sec              = 30     # How often to scan (seconds)
cpu_threshold_percent          = 90.0  # CPU % that triggers the healer
memory_leak_threshold_mb_per_hour = 50.0  # Growth rate indicating a leak
max_memory_mb                  = 4096  # Absolute per-process memory ceiling
memory_leak_consecutive_hours  = 3     # Hours of sustained growth before action
low_traffic_window_start       = 2     # Hour (24h) when restarts are allowed to start
low_traffic_window_end         = 5     # Hour (24h) when the window closes

[actions]
graceful_wait_sec              = 10    # Seconds between SIGTERM and SIGKILL
enable_disk_cleanup            = true
disk_clean_threshold_percent   = 90    # Janitor activates above this %
disk_alert_threshold_percent   = 95    # Admin alert fires above this %
max_log_age_days               = 7     # Delete files older than this
dry_run                        = false # true = only report, never delete/kill
clean_dirs                     = ["/tmp", "/var/log"]

[alerting]
webhook_url   = ""              # Leave empty to disable
channel       = "#ops-alerts"
notify_on_kill       = true
notify_on_clean      = true
notify_on_leak       = true
notify_on_disk_alert = true

[whitelist]
safe_names = ["systemd", "docker", "sshd", "nginx", "postgres", "ghosthunter"]
safe_pids  = []
```

---

## Graduated Kill Sequence

```
Detect ──▶ CPU > threshold for 5+ min OR memory ceiling breached
     │
     ▼
Forensic dump (/proc, lsof, ss, gdb stack trace) saved to ghost_hunter_dumps/
     │
     ▼
SIGTERM ──▶ wait graceful_wait_sec (default 10 s)
     │
     ├─▶ Process gone? ──▶ ✅ Log "Graceful stop"
     │
     └─▶ Still alive? ──▶ SIGKILL ──▶ 💀 Log "Forced kill"
```

---

## Memory Leak Heuristic

1. Every scan cycle, the RSS (resident set size) for every process is sampled.
2. A **linear regression** over the last 6 samples computes the growth slope (MB/hour).
3. If the slope exceeds `memory_leak_threshold_mb_per_hour` for `memory_leak_consecutive_hours` consecutive cycles, a restart is scheduled.
4. The restart is deferred until the configured **low-traffic window** (default 02:00–05:00 local time).
5. GhostHunter tries `systemctl restart <process-name>` first; if that fails it falls back to a graceful kill.

---

## Forensic Dumps

Before killing any process, GhostHunter writes a dump file to `ghost_hunter_dumps/`:

```
pid_12345_nginx_20240101_030000_dump.txt
```

Contents:
- `/proc/<pid>/status`  – memory limits, thread counts, capabilities
- `/proc/<pid>/maps`    – virtual memory layout
- `/proc/<pid>/stack`   – kernel stack (requires root)
- `lsof -p <pid>`       – open file descriptors
- `ss -tunap pid=<pid>` – active network connections
- GDB backtrace (if `gdb` is installed and debug symbols exist)

---

## Disk Janitor Safety Rules

The janitor **never**:
- Deletes a file currently held open by any running process (`lsof` check).
- Deletes a file modified in the last 24 hours.
- Operates outside the configured `clean_dirs`.
- Deletes directories.

---

## Audit Log

```bash
# Last 50 events
ghosthunter --db /var/lib/ghosthunter/audit.db --audit 50

# Raw SQL via sqlite3
sqlite3 /var/lib/ghosthunter/audit.db \
  "SELECT * FROM events ORDER BY id DESC LIMIT 20;"
```

Event types: `KILL`, `RESTART`, `DISK_CLEAN`, `DISK_ALERT`, `LEAK_DETECTED`, `ALERT`.

---

## Webhook Payload Example (Slack)

```json
{
  "text": "💀 *GhostHunter | Process Killed* — PID 9821 (stress) killed. CPU was 98.4%.",
  "channel": "#ops-alerts",
  "username": "GhostHunter",
  "icon_emoji": ":ghost:"
}
```

---

## Why Rust?

- **Zero runtime** – single binary, no interpreter, no GC pauses.
- **Memory safety** – impossible to introduce use-after-free or buffer overflows.
- **Low footprint** – the daemon itself is capped at 64 MB RAM and 5% CPU via systemd.
- **Direct OS access** – the `procfs` crate reads `/proc` with zero external process invocations for the hot path.

---

## License

MIT
