use crate::models::{ActionOutcome, AnomalyKind, CleanupReport, DumpRecord, ProcessStats};
use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use std::fs;
use std::path::Path;

pub struct AuditLog {
    conn: Connection,
}

impl AuditLog {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }

        let conn = Connection::open(path)
            .with_context(|| format!("failed to open audit database {}", path.display()))?;
        let log = Self { conn };
        log.init()?;
        Ok(log)
    }

    fn init(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS process_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                pid INTEGER NOT NULL,
                name TEXT NOT NULL,
                cmdline TEXT NOT NULL,
                anomaly_kind TEXT NOT NULL,
                cpu_percent REAL NOT NULL,
                mem_mb REAL NOT NULL,
                open_files INTEGER,
                action TEXT NOT NULL,
                detail TEXT,
                dump_path TEXT
            );

            CREATE TABLE IF NOT EXISTS cleanup_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                scanned_files INTEGER NOT NULL,
                skipped_recent INTEGER NOT NULL,
                skipped_open INTEGER NOT NULL,
                candidates INTEGER NOT NULL,
                deleted INTEGER NOT NULL,
                bytes_reclaimable INTEGER NOT NULL,
                bytes_deleted INTEGER NOT NULL,
                dry_run INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                severity TEXT NOT NULL,
                message TEXT NOT NULL
            );
            "#,
        )?;
        Ok(())
    }

    pub fn log_process_event(
        &self,
        stats: &ProcessStats,
        kind: &AnomalyKind,
        outcome: &ActionOutcome,
        dump: Option<&DumpRecord>,
    ) -> Result<()> {
        let dump_path = dump.map(|record| record.path.to_string_lossy().to_string());
        self.conn.execute(
            r#"
            INSERT INTO process_events (
                pid, name, cmdline, anomaly_kind, cpu_percent, mem_mb, open_files,
                action, detail, dump_path
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
            params![
                stats.pid,
                stats.name,
                stats.cmdline,
                kind.as_str(),
                stats.cpu_percent,
                stats.mem_mb,
                stats.open_files.map(|value| value as i64),
                outcome.as_str(),
                outcome.detail(),
                dump_path,
            ],
        )?;
        Ok(())
    }

    pub fn log_cleanup(&self, report: &CleanupReport) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT INTO cleanup_events (
                scanned_files, skipped_recent, skipped_open, candidates, deleted,
                bytes_reclaimable, bytes_deleted, dry_run
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            "#,
            params![
                report.scanned_files as i64,
                report.skipped_recent as i64,
                report.skipped_open as i64,
                report.candidates as i64,
                report.deleted as i64,
                report.bytes_reclaimable as i64,
                report.bytes_deleted as i64,
                if report.dry_run { 1_i64 } else { 0_i64 },
            ],
        )?;
        Ok(())
    }

    pub fn log_alert(&self, severity: &str, message: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO alerts (severity, message) VALUES (?, ?)",
            params![severity, message],
        )?;
        Ok(())
    }
}
