//! SQLite storage: scans, their event streams, final snapshots and settings.

use adrenaline_core::diff::Snapshot;
use adrenaline_core::model::{Severity, Stamped};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::path::Path;
use std::sync::Mutex;

pub struct Db(Mutex<Connection>);

#[derive(Debug, Clone, Serialize)]
pub struct ScanRow {
    pub id: i64,
    pub target: String,
    pub status: String,
    pub options: serde_json::Value,
    pub started: String,
    pub finished: Option<String>,
    pub counts: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
pub struct TargetRow {
    pub target: String,
    pub scans: i64,
    pub last: ScanRow,
}

#[derive(Debug, Serialize)]
pub struct Triage {
    pub status: String,
    pub note: String,
    pub revision: i64,
    pub updated: Option<String>,
}

impl Default for Triage {
    fn default() -> Self {
        Self {
            status: "open".into(),
            note: String::new(),
            revision: 0,
            updated: None,
        }
    }
}

fn triage_row(row: &rusqlite::Row) -> rusqlite::Result<Triage> {
    Ok(Triage {
        status: row.get(0)?,
        note: row.get(1)?,
        revision: row.get(2)?,
        updated: row.get(3)?,
    })
}

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    target TEXT NOT NULL,
    options TEXT NOT NULL,
    status TEXT NOT NULL,
    started TEXT NOT NULL,
    finished TEXT,
    counts TEXT
);
CREATE INDEX IF NOT EXISTS scans_target ON scans(target, id);
CREATE TABLE IF NOT EXISTS events (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (scan_id, seq)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS snapshots (
    scan_id INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS finding_triage (
    finding_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    note TEXT NOT NULL,
    revision INTEGER NOT NULL,
    updated TEXT NOT NULL
) WITHOUT ROWID;
";

fn row(r: &rusqlite::Row) -> rusqlite::Result<ScanRow> {
    let json = |s: Option<String>| s.and_then(|s| serde_json::from_str(&s).ok());
    Ok(ScanRow {
        id: r.get(0)?,
        target: r.get(1)?,
        options: json(r.get(2)?).unwrap_or_default(),
        status: r.get(3)?,
        started: r.get(4)?,
        finished: r.get(5)?,
        counts: json(r.get(6)?),
    })
}

const COLS: &str = "id, target, options, status, started, finished, counts";

/// Findings per severity and the asset count, as stored with a finished scan.
pub fn counts(s: &Snapshot) -> serde_json::Value {
    let n = |sev| s.findings.iter().filter(|f| f.severity == sev).count();
    serde_json::json!({
        "assets": s.assets.len(),
        "findings": s.findings.len(),
        "critical": n(Severity::Critical),
        "high": n(Severity::High),
        "medium": n(Severity::Medium),
        "low": n(Severity::Low),
        "info": n(Severity::Info),
    })
}

fn now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let c = Connection::open(path)?;
        c.execute_batch(SCHEMA)?;
        // A scan that was running when the server stopped will never finish.
        c.execute(
            "UPDATE scans SET status = 'interrupted', finished = ?1 WHERE status = 'running'",
            [now()],
        )?;
        Ok(Self(Mutex::new(c)))
    }

    #[cfg(test)]
    pub fn memory() -> Result<Self> {
        let c = Connection::open_in_memory()?;
        c.execute_batch(SCHEMA)?;
        Ok(Self(Mutex::new(c)))
    }

    fn c(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.0.lock().expect("db lock")
    }

    pub fn create_scan(&self, target: &str, options: &serde_json::Value) -> Result<i64> {
        let c = self.c();
        c.execute(
            "INSERT INTO scans (target, options, status, started) VALUES (?1, ?2, 'running', ?3)",
            params![target, options.to_string(), now()],
        )?;
        Ok(c.last_insert_rowid())
    }

    pub fn add_event(&self, scan: i64, e: &Stamped) -> Result<()> {
        self.c().execute(
            "INSERT OR IGNORE INTO events (scan_id, seq, body) VALUES (?1, ?2, ?3)",
            params![scan, e.seq as i64, serde_json::to_string(e)?],
        )?;
        Ok(())
    }

    pub fn finish_scan(&self, scan: i64, status: &str, snap: &Snapshot) -> Result<()> {
        let mut c = self.c();
        let tx = c.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO snapshots (scan_id, body) VALUES (?1, ?2)",
            params![scan, serde_json::to_string(snap)?],
        )?;
        tx.execute(
            "UPDATE scans SET status = ?2, finished = ?3, counts = ?4 WHERE id = ?1",
            params![scan, status, now(), counts(snap).to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn events_after(&self, scan: i64, after: u64) -> Result<Vec<String>> {
        let c = self.c();
        let mut st =
            c.prepare("SELECT body FROM events WHERE scan_id = ?1 AND seq > ?2 ORDER BY seq")?;
        let v = st
            .query_map(params![scan, after as i64], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(v)
    }

    pub fn scan(&self, id: i64) -> Result<Option<ScanRow>> {
        Ok(self
            .c()
            .query_row(
                &format!("SELECT {COLS} FROM scans WHERE id = ?1"),
                [id],
                row,
            )
            .optional()?)
    }

    pub fn scans(&self, target: Option<&str>, limit: i64) -> Result<Vec<ScanRow>> {
        let c = self.c();
        let mut st = c.prepare(&format!(
            "SELECT {COLS} FROM scans WHERE (?1 IS NULL OR target = ?1) ORDER BY id DESC LIMIT ?2"
        ))?;
        let v = st
            .query_map(params![target, limit], row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    pub fn targets(&self) -> Result<Vec<TargetRow>> {
        let c = self.c();
        let mut st = c.prepare(&format!(
            "SELECT {COLS}, (SELECT COUNT(*) FROM scans s2 WHERE s2.target = s.target) FROM scans s
             WHERE id = (SELECT MAX(id) FROM scans s3 WHERE s3.target = s.target) ORDER BY id DESC"
        ))?;
        let v = st
            .query_map([], |r| {
                Ok(TargetRow {
                    target: r.get(1)?,
                    scans: r.get(7)?,
                    last: row(r)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    pub fn snapshot(&self, id: i64) -> Result<Option<Snapshot>> {
        let saved: Option<(String, String)> = self.c().query_row(
            "SELECT f.body, s.status FROM snapshots f JOIN scans s ON s.id = f.scan_id WHERE f.scan_id = ?1",
            [id], |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        let Some((body, status)) = saved else {
            return Ok(None);
        };
        let mut snapshot: Snapshot = serde_json::from_str(&body)?;
        snapshot.completed = Some(status == "done");
        Ok(Some(snapshot))
    }

    pub fn snapshot_history(&self, id: i64, limit: usize) -> Result<Vec<(i64, bool)>> {
        let conn = self.c();
        let mut query = conn.prepare(
            "SELECT p.id, p.status = 'done' FROM scans p
             JOIN scans s ON s.id = ?1 AND p.target = s.target
             JOIN snapshots f ON f.scan_id = p.id
             WHERE p.id <= s.id ORDER BY p.id DESC LIMIT ?2",
        )?;
        Ok(query
            .query_map(rusqlite::params![id, limit as i64], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// The latest finished scan of the same target before `id`.
    pub fn previous(&self, id: i64) -> Result<Option<i64>> {
        Ok(self
            .c()
            .query_row(
                "SELECT p.id FROM scans p JOIN scans s ON s.id = ?1
                 WHERE p.target = s.target AND p.id < s.id AND p.status = 'done' ORDER BY p.id DESC LIMIT 1",
                [id],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn delete_scan(&self, id: i64) -> Result<bool> {
        Ok(self.c().execute(
            "DELETE FROM scans WHERE id = ?1 AND status != 'running'",
            [id],
        )? > 0)
    }

    pub fn triage_statuses(
        &self,
        target: &str,
        snapshot: &Snapshot,
    ) -> Result<std::collections::BTreeMap<i64, String>> {
        let ids = snapshot
            .findings
            .iter()
            .map(|finding| adrenaline_core::history::finding_id(target, finding))
            .collect::<Vec<_>>();
        let ids = serde_json::to_string(&ids)?;
        let conn = self.c();
        let mut query = conn.prepare(
            "SELECT item.key, triage.status FROM json_each(?1) item
             JOIN finding_triage triage ON triage.finding_id = item.value",
        )?;
        Ok(query
            .query_map([ids], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Manual reviews of the snapshot's findings, keyed by stable finding id. Findings without a
    /// review are absent.
    pub fn finding_reviews(
        &self,
        target: &str,
        snapshot: &Snapshot,
    ) -> Result<std::collections::BTreeMap<String, adrenaline_core::export::Review>> {
        let ids = snapshot
            .findings
            .iter()
            .map(|finding| adrenaline_core::history::finding_id(target, finding))
            .collect::<Vec<_>>();
        let ids = serde_json::to_string(&ids)?;
        let conn = self.c();
        let mut query = conn.prepare(
            "SELECT triage.finding_id, triage.status, triage.note FROM json_each(?1) item
             JOIN finding_triage triage ON triage.finding_id = item.value",
        )?;
        Ok(query
            .query_map([ids], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    adrenaline_core::export::Review {
                        status: row.get(1)?,
                        note: row.get(2)?,
                    },
                ))
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn finding_triage(&self, finding_id: &str) -> Result<Triage> {
        Ok(self
            .c()
            .query_row(
                "SELECT status, note, revision, updated FROM finding_triage WHERE finding_id = ?1",
                [finding_id],
                triage_row,
            )
            .optional()?
            .unwrap_or_default())
    }

    pub fn update_finding_triage(
        &self,
        finding_id: &str,
        status: &str,
        note: &str,
        revision: i64,
    ) -> Result<Option<Triage>> {
        Ok(self
            .c()
            .query_row(
                "INSERT INTO finding_triage (finding_id, status, note, revision, updated)
             SELECT ?1, ?2, ?3, 1, ?4
             WHERE ?5 = 0 OR EXISTS (SELECT 1 FROM finding_triage WHERE finding_id = ?1)
             ON CONFLICT(finding_id) DO UPDATE SET
                 status = excluded.status, note = excluded.note,
                 revision = finding_triage.revision + 1, updated = excluded.updated
             WHERE finding_triage.revision = ?5
             RETURNING status, note, revision, updated",
                params![finding_id, status, note, now(), revision],
                triage_row,
            )
            .optional()?)
    }

    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .c()
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: Option<&str>) -> Result<()> {
        let c = self.c();
        match value {
            Some(v) if !v.is_empty() => c.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)",
                params![key, v],
            )?,
            _ => c.execute("DELETE FROM settings WHERE key = ?1", [key])?,
        };
        Ok(())
    }
}
