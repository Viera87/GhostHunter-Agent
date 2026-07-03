use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection};
use std::path::Path;

pub struct EventStore {
    conn: Connection,
}

impl EventStore {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open sqlite db at {}", path.display()))?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS events (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts TEXT NOT NULL,
              event_type TEXT NOT NULL,
              pid INTEGER,
              process_name TEXT,
              detail TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS dumps (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts TEXT NOT NULL,
              pid INTEGER NOT NULL,
              process_name TEXT,
              path TEXT NOT NULL,
              reason TEXT NOT NULL
            );
            ",
        )?;
        Ok(())
    }

    pub fn log_event(
        &self,
        event_type: &str,
        pid: Option<i32>,
        process_name: Option<&str>,
        detail: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO events(ts, event_type, pid, process_name, detail) VALUES(?1, ?2, ?3, ?4, ?5)",
            params![Utc::now().to_rfc3339(), event_type, pid, process_name, detail],
        )?;
        Ok(())
    }

    pub fn log_dump(&self, pid: i32, process_name: &str, path: &str, reason: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO dumps(ts, pid, process_name, path, reason) VALUES(?1, ?2, ?3, ?4, ?5)",
            params![Utc::now().to_rfc3339(), pid, process_name, path, reason],
        )?;
        Ok(())
    }
}
