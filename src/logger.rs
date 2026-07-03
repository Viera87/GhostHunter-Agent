//! Persistent audit log backed by SQLite.
//!
//! Every action GhostHunter takes – kills, restarts, disk cleanups, alerts –
//! is written to a local SQLite database so admins can audit the agent's
//! behaviour after the fact.

use anyhow::Result;
use chrono::Utc;
use log::debug;
use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    Kill,
    Restart,
    DiskClean,
    LeakDetected,
    DiskAlert,
}

impl EventKind {
    fn as_str(self) -> &'static str {
        match self {
            EventKind::Kill => "KILL",
            EventKind::Restart => "RESTART",
            EventKind::DiskClean => "DISK_CLEAN",
            EventKind::LeakDetected => "LEAK_DETECTED",
            EventKind::DiskAlert => "DISK_ALERT",
        }
    }
}

pub struct Logger {
    conn: Mutex<Connection>,
}

impl Logger {
    /// Open (or create) the SQLite database at `db_path`.
    pub fn open(db_path: &Path) -> Result<Self> {
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS events (
                 id          INTEGER PRIMARY KEY AUTOINCREMENT,
                 kind        TEXT    NOT NULL,
                 pid         INTEGER NOT NULL,
                 process     TEXT    NOT NULL,
                 detail      TEXT    NOT NULL,
                 recorded_at TEXT    NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_events_pid ON events (pid);
             CREATE INDEX IF NOT EXISTS idx_events_kind ON events (kind);",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Write one event to the database.
    pub fn log(&self, kind: EventKind, pid: i32, process: &str, detail: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("logger mutex poisoned");
        conn.execute(
            "INSERT INTO events (kind, pid, process, detail, recorded_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![kind.as_str(), pid, process, detail, now],
        )?;
        debug!(
            "DB event: {} | pid={} | process={} | {}",
            kind.as_str(), pid, process, detail
        );
        Ok(())
    }

    /// Return the last `limit` events from the database in reverse-chronological order.
    pub fn recent_events(&self, limit: usize) -> Result<Vec<EventRecord>> {
        let conn = self.conn.lock().expect("logger mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, kind, pid, process, detail, recorded_at
             FROM events
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(EventRecord {
                id: row.get(0)?,
                kind: row.get(1)?,
                pid: row.get(2)?,
                process: row.get(3)?,
                detail: row.get(4)?,
                recorded_at: row.get(5)?,
            })
        })?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        Ok(records)
    }
}

#[derive(Debug)]
pub struct EventRecord {
    pub id: i64,
    pub kind: String,
    pub pid: i32,
    pub process: String,
    pub detail: String,
    pub recorded_at: String,
}
