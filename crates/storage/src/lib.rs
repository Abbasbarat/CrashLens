use core_domain::{
    AppSettings, DiagnosticSnapshot, DiskHealthReport, FixReport, LearnedSolution, PendingAlert,
    ResolvedMarker, RetentionConfig, TelemetrySample,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};
use thiserror::Error;

const MAX_SNAPSHOT_ROWS: i64 = 30;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Default local SQLite path for the SYSTEM background service (`%ProgramData%\CrashLens\crashlens.db`).
pub fn default_db_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(program_data) = std::env::var("ProgramData") {
            return PathBuf::from(program_data)
                .join("CrashLens")
                .join("crashlens.db");
        }
    }
    PathBuf::from("crashlens.db")
}

/// Fallback per-user SQLite path when the desktop GUI runs without the service (avoids PermissionDenied).
pub fn user_fallback_db_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local_app_data)
                .join("CrashLens")
                .join("crashlens-user.db");
        }
    }
    PathBuf::from("crashlens-user.db")
}

/// SQLite (WAL mode) store with hybrid 90-day / 300 MB retention including WAL/SHM accounting.
pub struct CrashLensStore {
    conn: Connection,
    db_path: Option<PathBuf>,
}

impl CrashLensStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let p = path.as_ref().to_path_buf();
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(&p)?;
        let store = Self {
            conn,
            db_path: Some(p),
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn,
            db_path: None,
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), StorageError> {
        self.conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA auto_vacuum = INCREMENTAL;
            PRAGMA busy_timeout = 3000;

            CREATE TABLE IF NOT EXISTS kv_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS telemetry_samples (
                ts_epoch_ms INTEGER PRIMARY KEY,
                cpu_pct REAL NOT NULL,
                ram_pct REAL NOT NULL,
                disk_queue_pct REAL NOT NULL,
                gpu_load_pct REAL,
                gpu_temp_c REAL,
                nvme_temp_c REAL,
                acpi_temp_c REAL,
                sample_interval_ms INTEGER NOT NULL,
                is_burst INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                generated_at_ms INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_alerts (
                id TEXT PRIMARY KEY,
                created_at_ms INTEGER NOT NULL,
                delivered INTEGER NOT NULL DEFAULT 0,
                payload_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS resolved_issues (
                target_key TEXT PRIMARY KEY,
                fixed_at_ms INTEGER NOT NULL,
                label TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS fix_reports (
                id TEXT PRIMARY KEY,
                fixed_at_ms INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS learned_solutions (
                target_key TEXT PRIMARY KEY,
                problem_title TEXT NOT NULL,
                user_context TEXT NOT NULL,
                solution_text TEXT NOT NULL,
                steps_json TEXT NOT NULL,
                times_used INTEGER NOT NULL DEFAULT 1,
                saved_at_ms INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_telemetry_ts ON telemetry_samples(ts_epoch_ms);
            CREATE INDEX IF NOT EXISTS idx_snapshots_ts ON snapshots(generated_at_ms);
            CREATE INDEX IF NOT EXISTS idx_fix_reports_ts ON fix_reports(fixed_at_ms);
            ",
        )?;
        Ok(())
    }

    pub fn insert_telemetry(&self, sample: &TelemetrySample) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO telemetry_samples (
                ts_epoch_ms, cpu_pct, ram_pct, disk_queue_pct,
                gpu_load_pct, gpu_temp_c, nvme_temp_c, acpi_temp_c,
                sample_interval_ms, is_burst
            ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                sample.ts_epoch_ms,
                sample.cpu_pct,
                sample.ram_pct,
                sample.disk_queue_pct,
                sample.gpu_load_pct,
                sample.gpu_temp_c,
                sample.nvme_temp_c,
                sample.acpi_temp_c,
                sample.sample_interval_ms,
                if sample.is_burst { 1 } else { 0 }
            ],
        )?;
        Ok(())
    }

    /// Queries the **newest** `limit` telemetry samples in `[start_ms, end_ms]` and returns them
    /// sorted ascending chronologically (fixing B10: never drops the most recent pre-crash window).
    pub fn telemetry_window(
        &self,
        start_ms: i64,
        end_ms: i64,
        limit: usize,
    ) -> Result<Vec<TelemetrySample>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT ts_epoch_ms, cpu_pct, ram_pct, disk_queue_pct,
                    gpu_load_pct, gpu_temp_c, nvme_temp_c, acpi_temp_c,
                    sample_interval_ms, is_burst
             FROM telemetry_samples
             WHERE ts_epoch_ms BETWEEN ?1 AND ?2
             ORDER BY ts_epoch_ms DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![start_ms, end_ms, limit as i64], |r| {
            Ok(TelemetrySample {
                ts_epoch_ms: r.get(0)?,
                cpu_pct: r.get(1)?,
                ram_pct: r.get(2)?,
                disk_queue_pct: r.get(3)?,
                gpu_load_pct: r.get(4)?,
                gpu_temp_c: r.get(5)?,
                nvme_temp_c: r.get(6)?,
                acpi_temp_c: r.get(7)?,
                sample_interval_ms: r.get(8)?,
                is_burst: r.get::<_, i64>(9)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        out.reverse();
        Ok(out)
    }

    /// Counts real `false -> true` burst transitions and total burst seconds since `since_ms` (fixing B24).
    pub fn burst_stats_since(&self, since_ms: i64) -> Result<(u32, u32), StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT is_burst, sample_interval_ms
             FROM telemetry_samples
             WHERE ts_epoch_ms >= ?1
             ORDER BY ts_epoch_ms ASC",
        )?;
        let rows = stmt.query_map(params![since_ms], |r| {
            Ok((r.get::<_, i64>(0)? != 0, r.get::<_, u32>(1)?))
        })?;

        let mut prev_burst = false;
        let mut transitions: u32 = 0;
        let mut burst_ms: u64 = 0;
        for row in rows {
            let (is_burst, interval_ms) = row?;
            if is_burst && !prev_burst {
                transitions = transitions.saturating_add(1);
            }
            if is_burst {
                burst_ms = burst_ms.saturating_add(interval_ms as u64);
            }
            prev_burst = is_burst;
        }
        Ok((transitions, (burst_ms / 1000) as u32))
    }

    pub fn save_snapshot(&self, snapshot: &DiagnosticSnapshot) -> Result<(), StorageError> {
        let json = serde_json::to_string(snapshot)?;
        self.conn.execute(
            "INSERT INTO snapshots (generated_at_ms, payload_json) VALUES (?1, ?2)",
            params![snapshot.generated_at_ms, json],
        )?;
        // Cap snapshot history inside 90d so repeated Quick Scans don't bloat SQLite (fixing B24).
        self.conn.execute(
            "DELETE FROM snapshots WHERE id NOT IN (
                SELECT id FROM snapshots ORDER BY generated_at_ms DESC LIMIT ?1
            )",
            params![MAX_SNAPSHOT_ROWS],
        )?;
        Ok(())
    }

    pub fn latest_snapshot(&self) -> Result<Option<DiagnosticSnapshot>, StorageError> {
        let raw: Option<(i64, String)> = self
            .conn
            .query_row(
                "SELECT id, payload_json FROM snapshots ORDER BY generated_at_ms DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match raw {
            Some((id, s)) => match serde_json::from_str::<DiagnosticSnapshot>(&s) {
                Ok(snap) => Ok(Some(snap)),
                Err(_) => {
                    // Gracefully discard incompatible legacy snapshots instead of bricking startup.
                    let _ = self
                        .conn
                        .execute("DELETE FROM snapshots WHERE id = ?1", params![id]);
                    Ok(None)
                }
            },
            None => Ok(None),
        }
    }

    pub fn save_settings(&self, settings: &AppSettings, now_ms: i64) -> Result<(), StorageError> {
        self.set_kv("settings", &serde_json::to_string(settings)?, now_ms)
    }

    pub fn load_settings(&self) -> Result<AppSettings, StorageError> {
        match self.get_kv("settings")? {
            Some(s) => Ok(serde_json::from_str(&s).unwrap_or_default()),
            None => Ok(AppSettings::default()),
        }
    }

    pub fn save_boot_cursor(&self, boot_ms: i64, now_ms: i64) -> Result<(), StorageError> {
        self.set_kv("last_boot_cursor_ms", &boot_ms.to_string(), now_ms)
    }

    pub fn load_boot_cursor(&self) -> Result<Option<i64>, StorageError> {
        Ok(self
            .get_kv("last_boot_cursor_ms")?
            .and_then(|s| s.parse::<i64>().ok()))
    }

    pub fn save_disk_report(
        &self,
        report: &DiskHealthReport,
        now_ms: i64,
    ) -> Result<(), StorageError> {
        self.set_kv("disk_smart_cache", &serde_json::to_string(report)?, now_ms)
    }

    pub fn load_disk_report(&self) -> Result<Option<DiskHealthReport>, StorageError> {
        match self.get_kv("disk_smart_cache")? {
            Some(s) => Ok(serde_json::from_str::<DiskHealthReport>(&s).ok()),
            None => Ok(None),
        }
    }

    pub fn enqueue_alert(&self, alert: &PendingAlert) -> Result<(), StorageError> {
        let json = serde_json::to_string(alert)?;
        self.conn.execute(
            "INSERT OR IGNORE INTO pending_alerts (id, created_at_ms, delivered, payload_json)
             VALUES (?1, ?2, 0, ?3)",
            params![alert.id, alert.created_at_ms, json],
        )?;
        Ok(())
    }

    pub fn pop_undelivered_alerts(&self, limit: usize) -> Result<Vec<PendingAlert>, StorageError> {
        let tx = self.conn.unchecked_transaction()?;
        let rows = {
            let mut stmt = tx.prepare(
                "SELECT id, payload_json FROM pending_alerts WHERE delivered = 0 ORDER BY created_at_ms ASC LIMIT ?1",
            )?;
            let mapped = stmt.query_map(params![limit as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        let mut alerts = Vec::with_capacity(rows.len());
        for (id, json) in rows {
            if let Ok(a) = serde_json::from_str::<PendingAlert>(&json) {
                alerts.push(a);
            }
            tx.execute(
                "UPDATE pending_alerts SET delivered = 1 WHERE id = ?1",
                params![id],
            )?;
        }
        tx.commit()?;
        Ok(alerts)
    }

    /// Hybrid retention: deletes records older than `max_days`, checkpoints WAL, and trims oldest
    /// rows if total DB + WAL + SHM bytes exceed `max_mb` (default 90d / 300MB).
    pub fn enforce_retention(
        &self,
        cfg: &RetentionConfig,
        now_ms: i64,
    ) -> Result<u64, StorageError> {
        let cutoff_ms = now_ms.saturating_sub((cfg.max_days as i64) * 86_400_000);
        let mut removed: u64 = 0;

        removed += self.conn.execute(
            "DELETE FROM telemetry_samples WHERE ts_epoch_ms < ?1",
            params![cutoff_ms],
        )? as u64;
        removed += self.conn.execute(
            "DELETE FROM pending_alerts WHERE created_at_ms < ?1 AND delivered = 1",
            params![cutoff_ms],
        )? as u64;
        removed += self.conn.execute(
            "DELETE FROM snapshots WHERE generated_at_ms < ?1 AND id NOT IN (SELECT id FROM snapshots ORDER BY generated_at_ms DESC LIMIT 1)",
            params![cutoff_ms],
        )? as u64;

        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");

        let max_bytes = (cfg.max_mb as u64).saturating_mul(1024 * 1024);
        let mut guard = 0;
        while self.db_size_bytes() > max_bytes && guard < 10 {
            guard += 1;
            let del_t = self.conn.execute(
                "DELETE FROM telemetry_samples WHERE ts_epoch_ms IN (
                    SELECT ts_epoch_ms FROM telemetry_samples ORDER BY ts_epoch_ms ASC LIMIT 10000
                )",
                [],
            )? as u64;
            let del_s = self.conn.execute(
                "DELETE FROM snapshots WHERE id IN (
                    SELECT id FROM snapshots ORDER BY generated_at_ms ASC LIMIT 5
                ) AND id NOT IN (
                    SELECT id FROM snapshots ORDER BY generated_at_ms DESC LIMIT 1
                )",
                [],
            )? as u64;
            removed += del_t + del_s;
            let _ = self
                .conn
                .execute_batch("PRAGMA incremental_vacuum(200); PRAGMA wal_checkpoint(TRUNCATE);");
            if del_t == 0 && del_s == 0 {
                break;
            }
        }
        Ok(removed)
    }

    pub fn clear_history(&self) -> Result<(), StorageError> {
        self.conn.execute_batch(
            "DELETE FROM telemetry_samples; DELETE FROM snapshots; DELETE FROM pending_alerts; DELETE FROM resolved_issues; DELETE FROM fix_reports; VACUUM; PRAGMA wal_checkpoint(TRUNCATE);",
        )?;
        Ok(())
    }

    pub fn unresolve(&self, target_key: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "DELETE FROM resolved_issues WHERE target_key = ?1",
            params![target_key],
        )?;
        Ok(())
    }

    pub fn clear_resolved(&self) -> Result<(), StorageError> {
        self.conn.execute("DELETE FROM resolved_issues", [])?;
        Ok(())
    }

    pub fn mark_resolved(&self, marker: &ResolvedMarker) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO resolved_issues (target_key, fixed_at_ms, label) VALUES (?1, ?2, ?3)",
            params![marker.target_key, marker.fixed_at_ms, marker.label],
        )?;
        Ok(())
    }

    pub fn list_resolved(&self) -> Result<Vec<ResolvedMarker>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT target_key, fixed_at_ms, label FROM resolved_issues ORDER BY fixed_at_ms DESC")?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ResolvedMarker {
                    target_key: r.get(0)?,
                    fixed_at_ms: r.get(1)?,
                    label: r.get(2)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn save_fix_report(&self, report: &FixReport) -> Result<(), StorageError> {
        let json = serde_json::to_string(report)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO fix_reports (id, fixed_at_ms, payload_json) VALUES (?1, ?2, ?3)",
            params![report.id, report.fixed_at_ms, json],
        )?;
        // Keep newest 60 reports.
        self.conn.execute(
            "DELETE FROM fix_reports WHERE id NOT IN (SELECT id FROM fix_reports ORDER BY fixed_at_ms DESC LIMIT 60)",
            [],
        )?;
        Ok(())
    }

    pub fn list_fix_reports(&self, limit: usize) -> Result<Vec<FixReport>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload_json FROM fix_reports ORDER BY fixed_at_ms DESC LIMIT ?1")?;
        let rows = stmt
            .query_map(params![limit as i64], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows
            .into_iter()
            .filter_map(|s| serde_json::from_str::<FixReport>(&s).ok())
            .collect())
    }

    pub fn save_learned_solution(&self, sol: &LearnedSolution) -> Result<(), StorageError> {
        let steps_json = serde_json::to_string(&sol.steps)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO learned_solutions (
                target_key, problem_title, user_context, solution_text, steps_json, times_used, saved_at_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                sol.target_key,
                sol.problem_title,
                sol.user_context,
                sol.solution_text,
                steps_json,
                sol.times_used.max(1) as i64,
                sol.saved_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn list_learned_solutions(&self) -> Result<Vec<LearnedSolution>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT target_key, problem_title, user_context, solution_text, steps_json, times_used, saved_at_ms
             FROM learned_solutions ORDER BY saved_at_ms DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let steps_json: String = r.get(4)?;
                let steps: Vec<String> = serde_json::from_str(&steps_json).unwrap_or_default();
                Ok(LearnedSolution {
                    target_key: r.get(0)?,
                    problem_title: r.get(1)?,
                    user_context: r.get(2)?,
                    solution_text: r.get(3)?,
                    steps,
                    times_used: (r.get::<_, i64>(5)?).max(1) as u32,
                    saved_at_ms: r.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn increment_learned_use(&self, target_key: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE learned_solutions SET times_used = times_used + 1 WHERE target_key = ?1",
            params![target_key],
        )?;
        Ok(())
    }

    pub fn delete_learned_solution(&self, target_key: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "DELETE FROM learned_solutions WHERE target_key = ?1",
            params![target_key],
        )?;
        Ok(())
    }

    /// Total disk footprint including SQLite WAL & SHM sidecars (fixing B11).
    pub fn db_size_bytes(&self) -> u64 {
        let Some(p) = &self.db_path else { return 0 };
        let base = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        let wal = std::fs::metadata(format!("{}-wal", p.display()))
            .map(|m| m.len())
            .unwrap_or(0);
        let shm = std::fs::metadata(format!("{}-shm", p.display()))
            .map(|m| m.len())
            .unwrap_or(0);
        base + wal + shm
    }

    fn set_kv(&self, key: &str, value: &str, now_ms: i64) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO kv_state (key, value, updated_at_ms) VALUES (?1, ?2, ?3)",
            params![key, value, now_ms],
        )?;
        Ok(())
    }

    fn get_kv(&self, key: &str) -> Result<Option<String>, StorageError> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM kv_state WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_sample(ts: i64, cpu: f32, is_burst: bool) -> TelemetrySample {
        TelemetrySample {
            ts_epoch_ms: ts,
            cpu_pct: cpu,
            ram_pct: 40.0,
            disk_queue_pct: 5.0,
            gpu_load_pct: None,
            gpu_temp_c: None,
            nvme_temp_c: None,
            acpi_temp_c: None,
            sample_interval_ms: if is_burst { 1000 } else { 5000 },
            is_burst,
        }
    }

    #[test]
    fn telemetry_window_keeps_newest_and_sorts_asc() {
        let store = CrashLensStore::open_in_memory().unwrap();
        for i in 0..5 {
            store.insert_telemetry(&mk_sample(i * 1000, i as f32, i >= 3)).unwrap();
        }
        let win = store.telemetry_window(0, 10_000, 2).unwrap();
        assert_eq!(win.len(), 2);
        assert_eq!(win[0].ts_epoch_ms, 3000);
        assert_eq!(win[1].ts_epoch_ms, 4000);
    }

    #[test]
    fn counts_real_burst_transitions() {
        let store = CrashLensStore::open_in_memory().unwrap();
        store.insert_telemetry(&mk_sample(1000, 10.0, false)).unwrap();
        store.insert_telemetry(&mk_sample(2000, 95.0, true)).unwrap();
        store.insert_telemetry(&mk_sample(3000, 96.0, true)).unwrap();
        store.insert_telemetry(&mk_sample(4000, 20.0, false)).unwrap();
        store.insert_telemetry(&mk_sample(5000, 98.0, true)).unwrap();

        let (transitions, secs) = store.burst_stats_since(0).unwrap();
        assert_eq!(transitions, 2);
        assert_eq!(secs, 3);
    }

    #[test]
    fn stores_queries_and_prunes_telemetry() {
        let store = CrashLensStore::open_in_memory().unwrap();
        let now = 100 * 86_400_000i64;
        store.insert_telemetry(&mk_sample(1_000, 10.0, false)).unwrap();
        store.insert_telemetry(&mk_sample(now - 5_000, 95.0, true)).unwrap();

        let removed = store
            .enforce_retention(&RetentionConfig::default(), now)
            .unwrap();
        assert_eq!(removed, 1);

        let window = store.telemetry_window(0, now, 10).unwrap();
        assert_eq!(window.len(), 1);
        assert!(window[0].is_burst);
    }

    #[test]
    fn unresolve_and_clear_history_clean_markers() {
        let store = CrashLensStore::open_in_memory().unwrap();
        store
            .mark_resolved(&ResolvedMarker {
                target_key: "net:stability".into(),
                fixed_at_ms: 1000,
                label: "net".into(),
            })
            .unwrap();
        store
            .mark_resolved(&ResolvedMarker {
                target_key: "app:check.exe".into(),
                fixed_at_ms: 2000,
                label: "check".into(),
            })
            .unwrap();
        assert_eq!(store.list_resolved().unwrap().len(), 2);
        store.unresolve("net:stability").unwrap();
        assert_eq!(store.list_resolved().unwrap().len(), 1);
        store.clear_history().unwrap();
        assert_eq!(store.list_resolved().unwrap().len(), 0);
    }

    #[test]
    fn caches_and_loads_disk_health_report() {
        let store = CrashLensStore::open_in_memory().unwrap();
        let report = DiskHealthReport {
            checked_at_ms: 123456,
            is_admin: true,
            used_cache: false,
            drives: vec![],
            partitions: vec![],
        };
        store.save_disk_report(&report, 123456).unwrap();
        let loaded = store.load_disk_report().unwrap().unwrap();
        assert_eq!(loaded.checked_at_ms, 123456);
        assert!(loaded.is_admin);
    }

    #[test]
    fn saves_increments_and_deletes_learned_solutions() {
        let store = CrashLensStore::open_in_memory().unwrap();
        let sol = LearnedSolution {
            target_key: "rule:WIN-CUSTOM-01".into(),
            problem_title: "Custom Audio Freeze".into(),
            user_context: "Happened after plugging USB headset".into(),
            solution_text: "Disable Exclusive Mode in sound properties".into(),
            steps: vec!["Open Sound Settings".into(), "Disable Exclusive Mode".into()],
            times_used: 1,
            saved_at_ms: 5000,
        };
        store.save_learned_solution(&sol).unwrap();
        assert_eq!(store.list_learned_solutions().unwrap().len(), 1);
        store.increment_learned_use("rule:WIN-CUSTOM-01").unwrap();
        assert_eq!(store.list_learned_solutions().unwrap()[0].times_used, 2);
        // Clearing log history preserves user-taught knowledge!
        store.clear_history().unwrap();
        assert_eq!(store.list_learned_solutions().unwrap().len(), 1);
        store.delete_learned_solution("rule:WIN-CUSTOM-01").unwrap();
        assert_eq!(store.list_learned_solutions().unwrap().len(), 0);
    }
}
