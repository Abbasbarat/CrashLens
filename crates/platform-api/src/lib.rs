use core_domain::{
    BootPhase, DiskSmartInfo, DriverInfo, DumpSummary, LocalizedText, NetworkEvent,
    RawCollectionBundle, RawEvent, SensorReading, StartupApp, SystemSummary, TelemetrySample,
    UpdateEvent,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CollectorError {
    #[error("platform API error: {0}")]
    Api(String),
    #[error("permission denied: {0}")]
    AccessDenied(String),
    #[error("unsupported on this platform: {0}")]
    Unsupported(&'static str),
}

/// Cross-platform OS identity & metadata collector.
pub trait SystemProbe: Send + Sync {
    fn system_summary(&self) -> Result<SystemSummary, CollectorError>;
}

/// OS crash/hang/stability event log collector.
pub trait EventCollector: Send + Sync {
    fn collect_events(&self, since_epoch_ms: i64, limit: usize)
        -> Result<Vec<RawEvent>, CollectorError>;
}

/// OS crash dump / panic report locator (read-only).
pub trait DumpCollector: Send + Sync {
    fn discover_dump_paths(&self, since_epoch_ms: i64) -> Result<Vec<String>, CollectorError>;
    fn parse_dump(&self, path: &str) -> Result<DumpSummary, CollectorError>;
}

/// Official, driver-free hardware sensor and SMART storage collector.
pub trait HardwareProbe: Send + Sync {
    fn read_sensors(&self) -> Result<Vec<SensorReading>, CollectorError>;
    fn read_disks(&self) -> Result<Vec<DiskSmartInfo>, CollectorError>;
    fn read_ram_diag_status(&self) -> LocalizedText;
    fn sample_telemetry(&self, sample_interval_ms: u32, is_burst: bool) -> TelemetrySample;
}

/// Driver inventory and OS update history collector.
pub trait DriverProbe: Send + Sync {
    fn list_drivers(&self) -> Result<Vec<DriverInfo>, CollectorError>;
    fn list_recent_updates(&self, days: u32) -> Result<Vec<UpdateEvent>, CollectorError>;
}

/// Boot timing and startup impact collector.
pub trait PerformanceProbe: Send + Sync {
    fn boot_breakdown(&self) -> Result<Vec<BootPhase>, CollectorError>;
    fn startup_apps(&self) -> Result<Vec<StartupApp>, CollectorError>;
}

/// Network adapter, link drop, and DNS stability collector.
pub trait NetworkProbe: Send + Sync {
    fn collect_network_events(&self, since_epoch_ms: i64)
        -> Result<Vec<NetworkEvent>, CollectorError>;
}

/// Aggregated read-only OS collector bundle (Windows today, Linux/macOS tomorrow).
pub trait PlatformBundle:
    SystemProbe
    + EventCollector
    + DumpCollector
    + HardwareProbe
    + DriverProbe
    + PerformanceProbe
    + NetworkProbe
{
    fn platform_id(&self) -> &'static str;

    /// Collects all 6 read-only diagnostic scopes into a normalized bundle.
    /// Individual probe errors are captured as warnings instead of failing the full scan.
    fn collect_all(&self, since_epoch_ms: i64, now_epoch_ms: i64) -> RawCollectionBundle {
        let mut bundle = RawCollectionBundle {
            collected_at_ms: now_epoch_ms,
            ram_diag_status: self.read_ram_diag_status(),
            ..Default::default()
        };

        match self.system_summary() {
            Ok(sys) => bundle.system = Some(sys),
            Err(e) => bundle.warnings.push(format!("system_summary: {e}")),
        }
        match self.collect_events(since_epoch_ms, 600) {
            Ok(ev) => bundle.events = ev,
            Err(e) => bundle.warnings.push(format!("events: {e}")),
        }
        match self.discover_dump_paths(since_epoch_ms) {
            Ok(paths) => {
                for p in paths.into_iter().take(25) {
                    match self.parse_dump(&p) {
                        Ok(d) => bundle.dumps.push(d),
                        Err(e) => bundle.warnings.push(format!("dump({p}): {e}")),
                    }
                }
            }
            Err(e) => bundle.warnings.push(format!("dumps: {e}")),
        }
        match self.read_sensors() {
            Ok(s) => bundle.sensors = s,
            Err(e) => bundle.warnings.push(format!("sensors: {e}")),
        }
        match self.read_disks() {
            Ok(d) => bundle.disks = d,
            Err(e) => bundle.warnings.push(format!("disks: {e}")),
        }
        match self.list_drivers() {
            Ok(d) => bundle.drivers = d,
            Err(e) => bundle.warnings.push(format!("drivers: {e}")),
        }
        match self.list_recent_updates(30) {
            Ok(u) => bundle.updates = u,
            Err(e) => bundle.warnings.push(format!("updates: {e}")),
        }
        match self.boot_breakdown() {
            Ok(b) => bundle.boot_phases = b,
            Err(e) => bundle.warnings.push(format!("boot: {e}")),
        }
        match self.startup_apps() {
            Ok(s) => bundle.startup_apps = s,
            Err(e) => bundle.warnings.push(format!("startup: {e}")),
        }
        match self.collect_network_events(since_epoch_ms) {
            Ok(n) => bundle.network_events = n,
            Err(e) => bundle.warnings.push(format!("network: {e}")),
        }

        bundle
    }
}
