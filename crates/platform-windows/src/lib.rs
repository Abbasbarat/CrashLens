pub mod fast_events;
pub mod native_telemetry;

use chrono::Utc;
use core_domain::{
    BootPhase, DiskSmartInfo, DriverInfo, DumpSummary, LiveEventEntry, LiveTelemetryFrame,
    LocalizedText, NetworkEvent, RawEvent, SensorReading, Severity, StartupApp, SystemSummary,
    TelemetrySample, UpdateEvent,
};
use platform_api::{
    CollectorError, DriverProbe, DumpCollector, EventCollector, HardwareProbe, NetworkProbe,
    PerformanceProbe, PlatformBundle, SystemProbe,
};
use serde_json::Value;
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
#[cfg(target_os = "windows")]
use std::process::Command;

/// Prevents Windows from flashing ANY console window when spawning hidden helpers.
#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Read-only Windows 10/11 collector bundle using strictly official OS interfaces.
/// Zero console flashes (`CREATE_NO_WINDOW`) and zero third-party kernel drivers.
#[derive(Debug, Default)]
pub struct WindowsPlatform;

impl WindowsPlatform {
    pub fn new() -> Self {
        Self
    }

    pub fn capture_live_frame(&self, sample_interval_ms: u32, is_burst: bool) -> LiveTelemetryFrame {
        native_telemetry::capture_live_frame(sample_interval_ms, is_burst)
    }

    /// Ultra-fast (< 0.5s) native bundle with zero PowerShell: real events, WER, AppCrash,
    /// Network, Minidumps, GPU sensor (`nvml.dll`), and live top/hung processes.
    pub fn collect_instant_bundle(&self, now_epoch_ms: i64) -> core_domain::RawCollectionBundle {
        let (events, live_events, network_events) = fast_events::query_fast_correlation_events();
        let (gpu_load, gpu_temp) = native_telemetry::read_nvml_gpu();
        let sensors = vec![
            SensorReading {
                id: "gpu-temp-nvml".into(),
                label: LocalizedText::new("دمای کارت گرافیک (GPU)", "GPU Temperature (NVML)"),
                value: gpu_temp,
                unit: "°C".into(),
                source_api: "nvml.dll (cached dynamic)".into(),
                available: gpu_temp.is_some(),
                status: match gpu_temp {
                    Some(t) if t >= 85.0 => Severity::Critical,
                    Some(t) if t >= 78.0 => Severity::Warning,
                    _ => Severity::Info,
                },
                note: if let Some(l) = gpu_load {
                    LocalizedText::new(format!("بار فعلی GPU: {l:.0}%"), format!("Current GPU load: {l:.0}%"))
                } else {
                    LocalizedText::new("در حال پایش زنده...", "Live monitoring...")
                },
            },
            SensorReading {
                id: "cpu-core-temp".into(),
                label: LocalizedText::new("دمای تک‌هسته CPU و مادربرد", "Per-Core CPU & Motherboard Temp"),
                value: None,
                unit: "°C".into(),
                source_api: "Blocked by design (zero kernel driver policy)".into(),
                available: false,
                status: Severity::Info,
                note: LocalizedText::new(
                    "در دسترس نیست (بدون درایور کرنل جانبی؛ ایمن در برابر آنتی‌ویروس و Anti-Cheat).",
                    "Unavailable without a kernel driver (safe for AV & Anti-Cheat).",
                ),
            },
        ];

        let mut dumps = Vec::new();
        let since = now_epoch_ms.saturating_sub(30 * 86_400_000);
        if let Ok(paths) = self.discover_dump_paths(since) {
            for p in paths.into_iter().take(12) {
                if let Ok(d) = self.parse_dump(&p) {
                    dumps.push(d);
                }
            }
        }

        core_domain::RawCollectionBundle {
            collected_at_ms: now_epoch_ms,
            system: None,
            events,
            live_events,
            top_processes: native_telemetry::list_top_processes(12),
            dumps,
            sensors,
            network_events,
            ram_diag_status: LocalizedText::new(
                "در حال تکمیل جزئیات سخت‌افزار و دیسک...",
                "Loading full SMART and hardware details...",
            ),
            ..Default::default()
        }
    }

    #[cfg(target_os = "windows")]
    fn run_powershell_json(script: &str) -> Result<Value, CollectorError> {
        let wrapped = format!(
            "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; {script}"
        );
        let output = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                &wrapped,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| CollectorError::Api(format!("powershell launch failed: {e}")))?;

        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(CollectorError::Api(format!(
                "powershell exit {}: {err}",
                output.status
            )));
        }
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if stdout.is_empty() {
            return Ok(Value::Array(Vec::new()));
        }
        serde_json::from_str(&stdout)
            .map_err(|e| CollectorError::Api(format!("invalid JSON from Windows query: {e}")))
    }

    #[cfg(not(target_os = "windows"))]
    fn run_powershell_json(_script: &str) -> Result<Value, CollectorError> {
        Err(CollectorError::Unsupported(
            "Windows PowerShell/CIM is only available on Windows",
        ))
    }

    /// Queries newest Warning/Error/Critical (and optional Info) events via fast native `wevtutil` (~180ms!).
    pub fn query_live_events_since(
        &self,
        since_epoch_ms: i64,
        include_info: bool,
        max_events: usize,
    ) -> Result<Vec<LiveEventEntry>, CollectorError> {
        let mut items = fast_events::query_fast_live_events(include_info, max_events.clamp(30, 120));
        if since_epoch_ms > 0 {
            items.retain(|e| e.ts_epoch_ms >= since_epoch_ms);
        }
        Ok(items)
    }

    fn as_array(val: Value) -> Vec<Value> {
        match val {
            Value::Array(arr) => arr,
            Value::Null => Vec::new(),
            other => vec![other],
        }
    }

    fn parse_windows_date_ms(val: Option<&Value>) -> i64 {
        let Some(v) = val else {
            return Utc::now().timestamp_millis();
        };
        if let Some(n) = v.as_i64() {
            return n;
        }
        if let Some(s) = v.as_str() {
            if let Some(rest) = s.strip_prefix("/Date(") {
                if let Some(end) = rest.find(')') {
                    let digits: String = rest[..end]
                        .chars()
                        .take_while(|c| c.is_ascii_digit() || *c == '-')
                        .collect();
                    if let Ok(ms) = digits.parse::<i64>() {
                        return ms;
                    }
                }
            }
            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
                return dt.timestamp_millis();
            }
        }
        Utc::now().timestamp_millis()
    }

    pub(crate) fn query_acpi_temp() -> Option<f32> {
        Self::run_powershell_json(
            r#"$z = Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue | Select-Object -First 1; if ($z) { [math]::Round(($z.CurrentTemperature / 10) - 273.15, 1) } else { $null }"#,
        )
        .ok()
        .and_then(|v| v.as_f64())
        .map(|f| f as f32)
        .filter(|&t| t > 0.0 && t < 130.0)
    }

    pub(crate) fn query_nvme_max_temp() -> Option<f32> {
        Self::run_powershell_json(
            r#"$t = (Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object { ($_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue).Temperature } | Where-Object { $_ -gt 0 } | Measure-Object -Maximum).Maximum; if ($t) { $t } else { $null }"#,
        )
        .ok()
        .and_then(|v| v.as_f64())
        .map(|f| f as f32)
        .filter(|&t| t > 0.0 && t < 120.0)
    }

    /// Single-shot hidden PowerShell batch collector (dramatically faster than 9 separate spawns!).
    pub fn collect_fast_bundle(
        &self,
        since_epoch_ms: i64,
        now_epoch_ms: i64,
    ) -> core_domain::RawCollectionBundle {
        let mut bundle = core_domain::RawCollectionBundle {
            collected_at_ms: now_epoch_ms,
            top_processes: native_telemetry::list_top_processes(12),
            ..Default::default()
        };

        // Native sensors (no PowerShell!)
        if let Ok(sensors) = self.read_sensors() {
            bundle.sensors = sensors;
        }
        // Native dump discovery (no PowerShell!)
        if let Ok(paths) = self.discover_dump_paths(since_epoch_ms) {
            for p in paths.into_iter().take(25) {
                match self.parse_dump(&p) {
                    Ok(d) => bundle.dumps.push(d),
                    Err(e) => bundle.warnings.push(format!("dump({p}): {e}")),
                }
            }
        }

        let days = ((now_epoch_ms.saturating_sub(since_epoch_ms)) / 86_400_000).clamp(1, 30);
        let script = format!(
            r#"
            $start = (Get-Date).AddDays(-{days})
            $os = Get-CimInstance Win32_OperatingSystem
            $cs = Get-CimInstance Win32_ComputerSystem
            $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
            $gpu = Get-CimInstance Win32_VideoController | Select-Object -First 1
            $ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {{ $_.InterfaceAlias -notlike '*Loopback*' -and $_.IPAddress -notlike '169.254.*' }} | Select-Object -First 1).IPAddress
            $bootMs = [DateTimeOffset]$os.LastBootUpTime
            $sys = @{{
              os_name = $os.Caption
              os_version = $os.Version
              os_build = $os.BuildNumber
              hostname = $env:COMPUTERNAME
              username = $env:USERNAME
              cpu_model = $cpu.Name
              total_ram_gb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
              gpu_model = $gpu.Name
              local_ip = $ip
              last_boot_ms = $bootMs.ToUnixTimeMilliseconds()
              uptime_sec = [int64]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $bootMs.ToUnixTimeSeconds())
            }}

            # Key System + Application + WER (Event 1001 BlueScreen / LiveKernelEvent / AppTermFailureEvent!)
            $events = @()
            try {{
              $events += Get-WinEvent -FilterHashtable @{{LogName='System'; StartTime=$start; Id=41,1001,6008,18,19,20,47,4101,129,153,51,7,14,50,55,137,140,7000,7001,7023,7024,7031,7034,2004}} -MaxEvents 250 -ErrorAction SilentlyContinue
            }} catch {{}}
            try {{
              $events += Get-WinEvent -FilterHashtable @{{LogName='Application'; StartTime=$start; Id=1000,1002,1026}} -MaxEvents 120 -ErrorAction SilentlyContinue
            }} catch {{}}
            try {{
              $events += Get-WinEvent -FilterHashtable @{{LogName='Application'; ProviderName='Windows Error Reporting'; StartTime=$start; Id=1001}} -MaxEvents 100 -ErrorAction SilentlyContinue
            }} catch {{}}
            $eventsOut = @($events | Sort-Object TimeCreated -Descending | Select-Object -First 320 | ForEach-Object {{
              $msg = (([string]$_.Message) -replace '\r?\n', ' ').Trim()
              if ($msg.Length -gt 700) {{ $msg = $msg.Substring(0,700) }}
              @{{
                id = "$($_.LogName)-$($_.RecordId)"
                source = $_.LogName
                provider = $_.ProviderName
                event_id = $_.Id
                level = $_.Level
                ts_epoch_ms = ([DateTimeOffset]$_.TimeCreated).ToUnixTimeMilliseconds()
                message = $msg
              }}
            }})

            # Recent Live Feed (last 7 days Critical/Error/Warning)
            $liveStart = (Get-Date).AddDays(-7)
            $live = @()
            try {{ $live += Get-WinEvent -FilterHashtable @{{LogName='System'; StartTime=$liveStart; Level=1,2,3}} -MaxEvents 90 -ErrorAction SilentlyContinue }} catch {{}}
            try {{ $live += Get-WinEvent -FilterHashtable @{{LogName='Application'; StartTime=$liveStart; Level=1,2,3}} -MaxEvents 90 -ErrorAction SilentlyContinue }} catch {{}}
            try {{ $live += Get-WinEvent -FilterHashtable @{{LogName='Application'; ProviderName='Windows Error Reporting'; StartTime=$liveStart; Id=1001}} -MaxEvents 40 -ErrorAction SilentlyContinue }} catch {{}}
            $seenLive = @{{}}
            $liveOut = @($live | Sort-Object TimeCreated -Descending | ForEach-Object {{
              $k = "$($_.LogName)-$($_.RecordId)"
              if (-not $seenLive.ContainsKey($k)) {{
                $seenLive[$k] = $true
                $m = (([string]$_.Message) -replace '\r?\n', ' ').Trim()
                if ($m.Length -gt 650) {{ $m = $m.Substring(0,650) }}
                @{{
                  id = $k
                  log_name = $_.LogName
                  provider = $_.ProviderName
                  event_id = $_.Id
                  level = $_.Level
                  ts_epoch_ms = ([DateTimeOffset]$_.TimeCreated).ToUnixTimeMilliseconds()
                  message = $m
                }}
              }}
            }} | Select-Object -First 150)

            $disksOut = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {{
              $rel = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
              @{{
                device_name = $_.DeviceId
                model = $_.FriendlyName
                bus_type = "$($_.BusType)"
                wear = $rel.Wear
                temp_c = $rel.Temperature
                errors = $rel.ReadErrorsUncorrected
                hours = $rel.PowerOnHours
                health = "$($_.HealthStatus)"
              }}
            }})

            $errMap = @{{}}
            $svcDevIdMap = @{{}}
            $svcDevNameMap = @{{}}
            $missingDevs = [System.Collections.Generic.List[object]]::new()
            Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | ForEach-Object {{
              $code = if ($null -ne $_.ConfigManagerErrorCode) {{ [int]$_.ConfigManagerErrorCode }} else {{ 0 }}
              if ($_.Service) {{
                $sk = $_.Service.ToLower()
                # Preserve non-zero error code when multiple PnP devices share one service.
                if (-not $errMap.ContainsKey($sk) -or $code -ne 0) {{ $errMap[$sk] = $code }}
                if ($_.DeviceID -and -not $svcDevIdMap.ContainsKey($sk)) {{ $svcDevIdMap[$sk] = $_.DeviceID.ToLower() }}
                if ($_.Name -and -not $svcDevNameMap.ContainsKey($sk)) {{ $svcDevNameMap[$sk] = $_.Name.ToLower() }}
              }}
              if ($code -eq 28) {{
                $missingDevs.Add($_)
              }}
            }}
            $pnpByDevId = @{{}}
            $pnpByName = @{{}}
            Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue | ForEach-Object {{
              $hasSig = ($null -ne $_.IsSigned)
              if ($_.DeviceID) {{
                $dk = $_.DeviceID.ToLower()
                if (-not $pnpByDevId.ContainsKey($dk) -or $hasSig) {{ $pnpByDevId[$dk] = $_ }}
              }}
              foreach ($nm in @($_.DeviceName, $_.FriendlyName, $_.Description)) {{
                if ($nm) {{
                  $nk = ([string]$nm).ToLower()
                  if (-not $pnpByName.ContainsKey($nk) -or $hasSig) {{ $pnpByName[$nk] = $_ }}
                }}
              }}
            }}
            $drvList = [System.Collections.Generic.List[object]]::new()
            $seenMissingSvc = @{{}}
            Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | ForEach-Object {{
              $mod = "$($_.Name).sys"
              if ($_.PathName) {{
                try {{
                  $rawPath = ([string]$_.PathName).Trim().Trim('"')
                  $rawPath = ($rawPath -split '\s+-|\s+/')[0].Trim('"')
                  if ($rawPath) {{ $mod = [System.IO.Path]::GetFileName($rawPath) }}
                }} catch {{}}
              }}
              $sk = if ($_.Name) {{ $_.Name.ToLower() }} else {{ "" }}
              $code = if ($errMap.ContainsKey($sk)) {{ $errMap[$sk] }} else {{ 0 }}
              if ($code -eq 28 -and $sk) {{ $seenMissingSvc[$sk] = $true }}
              $pnp = $null
              if ($svcDevIdMap.ContainsKey($sk) -and $pnpByDevId.ContainsKey($svcDevIdMap[$sk])) {{
                $pnp = $pnpByDevId[$svcDevIdMap[$sk]]
              }} elseif ($svcDevNameMap.ContainsKey($sk) -and $pnpByName.ContainsKey($svcDevNameMap[$sk])) {{
                $pnp = $pnpByName[$svcDevNameMap[$sk]]
              }} elseif ($_.DisplayName -and $pnpByName.ContainsKey($_.DisplayName.ToLower())) {{
                $pnp = $pnpByName[$_.DisplayName.ToLower()]
              }} elseif ($_.Description -and $pnpByName.ContainsKey($_.Description.ToLower())) {{
                $pnp = $pnpByName[$_.Description.ToLower()]
              }} elseif ($_.Name -and $pnpByName.ContainsKey($_.Name.ToLower())) {{
                $pnp = $pnpByName[$_.Name.ToLower()]
              }}
              $sigKnown = ($null -ne $pnp -and $null -ne $pnp.IsSigned)
              $drvDate = $null
              if ($pnp -and $pnp.DriverDate -is [datetime]) {{ $drvDate = $pnp.DriverDate.ToString("yyyy-MM-dd") }}
              $st = switch ([string]$_.State) {{
                'Running' {{ 'running' }}
                'Stopped' {{ 'stopped' }}
                default {{ 'unknown' }}
              }}
              $drvList.Add(@{{
                display_name = if ($_.DisplayName) {{ $_.DisplayName }} else {{ $_.Name }}
                module_name = $mod
                version = if ($pnp -and $pnp.DriverVersion) {{ $pnp.DriverVersion }} else {{ "" }}
                provider = if ($pnp -and $pnp.DriverProviderName) {{ $pnp.DriverProviderName }} else {{ "Microsoft / OEM" }}
                driver_date = $drvDate
                is_signed = if ($sigKnown) {{ [bool]$pnp.IsSigned }} else {{ $false }}
                signature_known = $sigKnown
                status_code = $code
                state = $st
                is_missing_driver = ($code -eq 28)
              }})
            }}
            foreach ($md in $missingDevs) {{
              $msk = if ($md.Service) {{ $md.Service.ToLower() }} else {{ "" }}
              if ($msk -and $seenMissingSvc.ContainsKey($msk)) {{ continue }}
              $drvList.Add(@{{
                display_name = if ($md.Name) {{ [string]$md.Name }} elseif ($md.Description) {{ [string]$md.Description }} else {{ [string]$md.DeviceID }}
                module_name = ""
                version = ""
                provider = if ($md.Manufacturer) {{ [string]$md.Manufacturer }} else {{ "Unknown" }}
                driver_date = $null
                is_signed = $false
                signature_known = $false
                status_code = 28
                state = "missing"
                is_missing_driver = $true
              }})
            }}
            $drvOut = @($drvList)

            $updOut = @()
            try {{
              $updOut = @(Get-HotFix -ErrorAction SilentlyContinue | Where-Object {{ $_.InstalledOn -and $_.InstalledOn -ge $start }} | Sort-Object InstalledOn -Descending | Select-Object -First 20 | ForEach-Object {{
                @{{
                  kb_id = $_.HotFixID
                  title = if ($_.Description) {{ "$($_.Description) ($($_.HotFixID))" }} else {{ $_.HotFixID }}
                  installed_at_ms = ([DateTimeOffset]$_.InstalledOn).ToUnixTimeMilliseconds()
                  source = "Windows Update"
                  success = $true
                }}
              }})
            }} catch {{}}

            $bootOut = @()
            try {{
              $bev = Get-WinEvent -FilterHashtable @{{LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=100}} -MaxEvents 1 -ErrorAction SilentlyContinue
              if ($bev) {{
                [xml]$bx = $bev.ToXml()
                $bm = @{{}}
                foreach ($d in $bx.Event.EventData.Data) {{ $bm[$d.Name] = $d.'#text' }}
                $bootOut += @{{ main_ms = [int64]($bm['MainPathBootTime']); post_ms = [int64]($bm['BootPostBootTime']); total_ms = [int64]($bm['BootTime']) }}
              }}
            }} catch {{}}

            $startOut = @(Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue | Select-Object -First 25 | ForEach-Object {{
              @{{ name = $_.Name; command = $_.Command; location = $_.Location }}
            }})

            $netOut = @()
            try {{
              $netEvs = Get-WinEvent -FilterHashtable @{{LogName='System'; StartTime=$start; Id=27,1014,10400,4003,8002,8003,10001}} -MaxEvents 80 -ErrorAction SilentlyContinue | Where-Object {{
                $_.ProviderName -ne 'Microsoft-Windows-Kernel-Boot' -and -not ($_.ProviderName -eq 'Microsoft-Windows-WLAN-AutoConfig' -and ($_.Id -in 4003,10001) -and $_.Level -eq 4)
              }}
              $netOut = @($netEvs | Sort-Object TimeCreated -Descending | Select-Object -First 50 | ForEach-Object {{
                @{{
                  adapter = $_.ProviderName
                  event_id = $_.Id
                  provider = $_.ProviderName
                  level = $_.Level
                  ts_epoch_ms = ([DateTimeOffset]$_.TimeCreated).ToUnixTimeMilliseconds()
                  raw_message = (([string]$_.Message) -replace '\r?\n', ' ' | ForEach-Object {{ if ($_.Length -gt 300) {{ $_.Substring(0,300) }} else {{ $_ }} }})
                }}
              }})
            }} catch {{}}

            $ramMsg = ""
            try {{
              $rev = Get-WinEvent -FilterHashtable @{{LogName='System'; ProviderName='Microsoft-Windows-MemoryDiagnostics-Results'}} -MaxEvents 1 -ErrorAction SilentlyContinue
              if ($rev) {{ $ramMsg = [string]$rev.Message }}
            }} catch {{}}

            @{{
              system = $sys
              events = $eventsOut
              live = $liveOut
              disks = $disksOut
              drivers = $drvOut
              updates = $updOut
              boot = $bootOut
              startup = $startOut
              network = $netOut
              ram_msg = $ramMsg
            }} | ConvertTo-Json -Compress -Depth 5
            "#
        );

        let val = match Self::run_powershell_json(&script) {
            Ok(v) => v,
            Err(e) => {
                bundle.warnings.push(format!("batch_collect: {e}"));
                return bundle;
            }
        };

        // Parse system
        if val["system"].is_object() {
            let v = &val["system"];
            bundle.system = Some(SystemSummary {
                os_name: v["os_name"].as_str().unwrap_or("Windows").to_string(),
                os_version: v["os_version"].as_str().unwrap_or("").to_string(),
                os_build: v["os_build"].as_str().unwrap_or("").to_string(),
                hostname: v["hostname"].as_str().unwrap_or("unknown").to_string(),
                username: v["username"].as_str().unwrap_or("unknown").to_string(),
                cpu_model: v["cpu_model"].as_str().unwrap_or("unknown").trim().to_string(),
                total_ram_gb: v["total_ram_gb"].as_f64().unwrap_or(0.0) as f32,
                gpu_model: v["gpu_model"].as_str().unwrap_or("unknown").to_string(),
                local_ip: v["local_ip"].as_str().map(|s| s.to_string()),
                last_boot_ms: v["last_boot_ms"].as_i64().unwrap_or(0),
                uptime_sec: v["uptime_sec"].as_u64().unwrap_or(0),
            });
        }

        // Parse key events (System + Application + WER 1001!)
        for item in Self::as_array(val["events"].clone()) {
            let provider = item["provider"].as_str().unwrap_or("").to_string();
            let event_id = item["event_id"].as_u64().unwrap_or(0) as u32;
            let message = item["message"].as_str().unwrap_or("").to_string();
            let lvl = match item["level"].as_i64().unwrap_or(4) {
                1 | 2 => Severity::Critical,
                3 => Severity::Warning,
                _ => {
                    if provider.contains("Windows Error Reporting")
                        && (message.contains("BlueScreen") || message.contains("LiveKernelEvent"))
                    {
                        Severity::Critical
                    } else {
                        Severity::Info
                    }
                }
            };
            bundle.events.push(RawEvent {
                id: item["id"].as_str().unwrap_or("").to_string(),
                source: item["source"].as_str().unwrap_or("System").to_string(),
                provider,
                event_id,
                level: lvl,
                ts_epoch_ms: Self::parse_windows_date_ms(item.get("ts_epoch_ms")),
                message,
                extra: Value::Null,
            });
        }

        // Parse live feed
        for item in Self::as_array(val["live"].clone()) {
            let provider = item["provider"].as_str().unwrap_or("").to_string();
            let event_id = item["event_id"].as_u64().unwrap_or(0) as u32;
            let message = item["message"].as_str().unwrap_or("").to_string();
            let lvl = match item["level"].as_i64().unwrap_or(4) {
                1 | 2 => Severity::Critical,
                3 => Severity::Warning,
                _ => {
                    if message.contains("BlueScreen") || message.contains("LiveKernelEvent") {
                        Severity::Critical
                    } else if message.contains("AppTermFailureEvent") {
                        Severity::Warning
                    } else {
                        Severity::Info
                    }
                }
            };
            bundle.live_events.push(LiveEventEntry {
                id: item["id"].as_str().unwrap_or("").to_string(),
                log_name: item["log_name"].as_str().unwrap_or("System").to_string(),
                title: summarize_event_title(&provider, event_id, &message),
                provider,
                event_id,
                level: lvl,
                ts_epoch_ms: Self::parse_windows_date_ms(item.get("ts_epoch_ms")),
                message,
            });
        }

        // Parse disks
        for item in Self::as_array(val["disks"].clone()) {
            let wear = item["wear"].as_u64().map(|w| w.min(100) as u8);
            let health_pct = wear.map(|w| 100u8.saturating_sub(w));
            let errors = item["errors"].as_u64();
            let health_bad = item["health"]
                .as_str()
                .is_some_and(|h| !h.eq_ignore_ascii_case("Healthy") && !h.is_empty());
            let status = if health_bad
                || health_pct.is_some_and(|h| h < 70)
                || errors.is_some_and(|e| e > 0)
            {
                Severity::Critical
            } else if health_pct.is_some_and(|h| h < 85) {
                Severity::Warning
            } else {
                Severity::Info
            };
            bundle.disks.push(DiskSmartInfo {
                device_name: item["device_name"].as_str().unwrap_or("0").to_string(),
                model: item["model"].as_str().unwrap_or("Unknown Disk").to_string(),
                bus_type: item["bus_type"].as_str().unwrap_or("Unknown").to_string(),
                health_pct,
                temp_c: item["temp_c"]
                    .as_f64()
                    .map(|f| f as f32)
                    .filter(|&t| t > 0.0),
                media_errors: errors,
                power_on_hours: item["hours"].as_u64(),
                free_space_pct: None,
                status,
            });
        }

        // Parse drivers
        for item in Self::as_array(val["drivers"].clone()) {
            let status_code = item["status_code"].as_u64().unwrap_or(0) as u32;
            let is_missing_driver = item["is_missing_driver"].as_bool().unwrap_or(status_code == 28);
            let signature_known = item["signature_known"].as_bool().unwrap_or(false);
            let state = item["state"].as_str().unwrap_or("unknown").to_string();
            let date_str = item["driver_date"].as_str().map(|s| s.to_string());
            let recently_updated = date_str
                .as_deref()
                .and_then(|d| chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
                .and_then(|nd| nd.and_hms_opt(0, 0, 0))
                .map(|dt| (now_epoch_ms - dt.and_utc().timestamp_millis()) <= 14 * 86_400_000)
                .unwrap_or(false);
            bundle.drivers.push(DriverInfo {
                display_name: item["display_name"].as_str().unwrap_or("Driver").to_string(),
                module_name: item["module_name"].as_str().unwrap_or("").to_string(),
                version: item["version"].as_str().unwrap_or("").to_string(),
                provider: item["provider"].as_str().unwrap_or("").to_string(),
                driver_date: date_str,
                installed_at_ms: None,
                is_signed: signature_known && item["is_signed"].as_bool().unwrap_or(false),
                status_code,
                has_error: status_code != 0,
                recently_updated,
                linked_incident_ids: Vec::new(),
                state,
                is_missing_driver,
                signature_known,
            });
        }

        // Parse updates
        for item in Self::as_array(val["updates"].clone()) {
            bundle.updates.push(UpdateEvent {
                kb_id: item["kb_id"].as_str().unwrap_or("KB").to_string(),
                title: item["title"].as_str().unwrap_or("Windows Update").to_string(),
                installed_at_ms: Self::parse_windows_date_ms(item.get("installed_at_ms")),
                source: item["source"].as_str().unwrap_or("Windows Update").to_string(),
                success: item["success"].as_bool().unwrap_or(true),
            });
        }

        // Parse boot phases
        if let Some(b) = Self::as_array(val["boot"].clone()).into_iter().next() {
            let main = b["main_ms"].as_f64().unwrap_or(0.0) as f32 / 1000.0;
            let post = b["post_ms"].as_f64().unwrap_or(0.0) as f32 / 1000.0;
            if main + post > 0.0 {
                bundle.boot_phases = vec![
                    BootPhase {
                        name: LocalizedText::new("هسته و سرویس‌های اصلی", "Kernel & Main Path"),
                        duration_sec: (main * 10.0).round() / 10.0,
                    },
                    BootPhase {
                        name: LocalizedText::new("برنامه‌های پس از بوت / استارتاپ", "Post-Boot & Startup Apps"),
                        duration_sec: (post * 10.0).round() / 10.0,
                    },
                ];
            }
        }

        // Parse startup apps
        for item in Self::as_array(val["startup"].clone()) {
            let cmd = item["command"].as_str().unwrap_or("").to_string();
            let impact = if cmd.to_lowercase().contains("launcher")
                || cmd.to_lowercase().contains("sync")
                || cmd.to_lowercase().contains("teams")
                || cmd.to_lowercase().contains("update")
            {
                "high"
            } else {
                "low"
            };
            bundle.startup_apps.push(StartupApp {
                name: item["name"].as_str().unwrap_or("App").to_string(),
                command: cmd,
                location: item["location"].as_str().unwrap_or("").to_string(),
                impact: impact.to_string(),
                est_delay_sec: if impact == "high" { 1.8 } else { 0.4 },
            });
        }

        // Parse network events (excluding Kernel-Boot #27 and normal WLAN Info #4003/#10001).
        for item in Self::as_array(val["network"].clone()) {
            let id = item["event_id"].as_u64().unwrap_or(0) as u32;
            let provider = item["provider"].as_str().unwrap_or("").to_string();
            let raw_lvl = match item["level"].as_i64().unwrap_or(4) {
                1 | 2 => Severity::Critical,
                3 => Severity::Warning,
                _ => Severity::Info,
            };
            if !is_real_network_event(&provider, id, raw_lvl) {
                continue;
            }
            let summary = match id {
                1014 => LocalizedText::new("تایم‌اوت در پاسخ DNS", "DNS name resolution timed out"),
                27 => LocalizedText::new("قطع کوتاه لینک کارت شبکه", "Network adapter link disconnected"),
                10400 => LocalizedText::new("ریست موقت کارت شبکه", "Network interface reset"),
                8002 | 8003 => LocalizedText::new("قطع/تلاش مجدد اتصال Wi-Fi", "WLAN disconnect / reconnect"),
                _ => LocalizedText::new("رخداد شبکه", "Network stability event"),
            };
            bundle.network_events.push(NetworkEvent {
                adapter: item["adapter"].as_str().unwrap_or("NIC").to_string(),
                event_id: id,
                provider,
                ts_epoch_ms: Self::parse_windows_date_ms(item.get("ts_epoch_ms")),
                severity: if matches!(id, 10400 | 27 | 8002 | 8003) || raw_lvl != Severity::Info {
                    Severity::Warning
                } else {
                    Severity::Info
                },
                summary,
                raw_message: item["raw_message"].as_str().unwrap_or("").to_string(),
            });
        }

        let ram_msg = val["ram_msg"].as_str().unwrap_or("").trim().to_string();
        bundle.ram_diag_status = if !ram_msg.is_empty() {
            LocalizedText::new(ram_msg.clone(), ram_msg)
        } else {
            LocalizedText::new(
                "گزارش تست حافظه (RAM) ثبت نشده — در صورت خطای WHEA یا 0x1A می‌توانید Windows Memory Diagnostic را اجرا کنید.",
                "No Windows Memory Diagnostic result logged yet — recommended if WHEA or 0x1A occurs.",
            )
        };

        bundle
    }
}

pub(crate) fn is_real_network_event(provider: &str, event_id: u32, level: Severity) -> bool {
    let prov = provider.to_lowercase();
    // EventID 27 from Kernel-Boot is the normal boot type (0x0), NOT a NIC link drop!
    if prov.contains("kernel-boot") {
        return false;
    }
    // WLAN-AutoConfig #10001 / #4003 at Info level are routine startup/autoconfig logs.
    if prov.contains("wlan-autoconfig") && matches!(event_id, 4003 | 10001) && level == Severity::Info {
        return false;
    }
    matches!(event_id, 1014 | 10400 | 8002 | 8003) || level != Severity::Info
}

pub(crate) fn summarize_event_title(provider: &str, event_id: u32, message: &str) -> String {
    if provider.contains("Windows Error Reporting") && event_id == 1001 {
        if message.contains("BlueScreen") {
            return "WER • BlueScreen Report".to_string();
        }
        if message.contains("LiveKernelEvent") {
            return "WER • LiveKernelEvent (GPU / Driver Hang)".to_string();
        }
        if message.contains("AppTermFailureEvent") {
            return "WER • AppTermFailureEvent".to_string();
        }
        return "WER • Problem Report (1001)".to_string();
    }
    if event_id == 1000 {
        if let Some(app) = message.split("Faulting application name:").nth(1) {
            let name = app.split(',').next().unwrap_or("").trim();
            if !name.is_empty() {
                return format!("AppCrash • {name}");
            }
        }
    }
    format!("{provider} • #{event_id}")
}

fn file_modified_ms(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl SystemProbe for WindowsPlatform {
    fn system_summary(&self) -> Result<SystemSummary, CollectorError> {
        let bundle = self.collect_fast_bundle(
            Utc::now().timestamp_millis().saturating_sub(86_400_000),
            Utc::now().timestamp_millis(),
        );
        bundle
            .system
            .ok_or_else(|| CollectorError::Api("system_summary unavailable".into()))
    }
}

impl EventCollector for WindowsPlatform {
    fn collect_events(&self, since_epoch_ms: i64, limit: usize) -> Result<Vec<RawEvent>, CollectorError> {
        let live = self.query_live_events_since(since_epoch_ms, false, limit)?;
        Ok(live
            .into_iter()
            .map(|e| RawEvent {
                id: e.id,
                source: e.log_name,
                provider: e.provider,
                event_id: e.event_id,
                level: e.level,
                ts_epoch_ms: e.ts_epoch_ms,
                message: e.message,
                extra: Value::Null,
            })
            .collect())
    }
}

impl DumpCollector for WindowsPlatform {
    fn discover_dump_paths(&self, since_epoch_ms: i64) -> Result<Vec<String>, CollectorError> {
        let mut paths = Vec::new();
        for dir in [
            PathBuf::from(r"C:\Windows\Minidump"),
            PathBuf::from(r"C:\Windows\LiveKernelReports"),
            PathBuf::from(r"C:\Windows\LiveKernelReports\WATCHDOG"),
        ] {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("dmp")) {
                        if let Ok(meta) = entry.metadata() {
                            if file_modified_ms(&meta) >= since_epoch_ms {
                                paths.push(p.to_string_lossy().to_string());
                            }
                        }
                    }
                }
            }
        }
        let mem_dmp = Path::new(r"C:\Windows\MEMORY.DMP");
        if mem_dmp.exists() {
            if let Ok(meta) = std::fs::metadata(mem_dmp) {
                if file_modified_ms(&meta) >= since_epoch_ms {
                    paths.push(mem_dmp.to_string_lossy().to_string());
                }
            }
        }
        Ok(paths)
    }

    fn parse_dump(&self, path: &str) -> Result<DumpSummary, CollectorError> {
        dump_parser::parse_dump_file(path).map_err(|e| CollectorError::Api(e.to_string()))
    }
}

impl HardwareProbe for WindowsPlatform {
    fn read_sensors(&self) -> Result<Vec<SensorReading>, CollectorError> {
        let mut sensors = Vec::new();
        let (gpu_load, gpu_temp) = native_telemetry::read_nvml_gpu();
        sensors.push(SensorReading {
            id: "gpu-temp-nvml".into(),
            label: LocalizedText::new("دمای کارت گرافیک (GPU)", "GPU Temperature (NVML)"),
            value: gpu_temp,
            unit: "°C".into(),
            source_api: "nvml.dll (dynamic vendor read-only)".into(),
            available: gpu_temp.is_some(),
            status: match gpu_temp {
                Some(t) if t >= 85.0 => Severity::Critical,
                Some(t) if t >= 78.0 => Severity::Warning,
                _ => Severity::Info,
            },
            note: if let Some(l) = gpu_load {
                LocalizedText::new(
                    format!("بار فعلی GPU: {l:.0}%"),
                    format!("Current GPU load: {l:.0}%"),
                )
            } else {
                LocalizedText::new(
                    "سنسور NVML در دسترس نیست (کارت غیر-NVIDIA یا درایور نصب نشده).",
                    "NVML sensor unavailable (non-NVIDIA GPU or missing driver).",
                )
            },
        });

        let acpi_temp = Self::query_acpi_temp();
        sensors.push(SensorReading {
            id: "acpi-thermal".into(),
            label: LocalizedText::new("ناحیه حرارتی رسمی ACPI", "ACPI Thermal Zone"),
            value: acpi_temp,
            unit: "°C".into(),
            source_api: "MSAcpi_ThermalZoneTemperature (WMI)".into(),
            available: acpi_temp.is_some(),
            status: match acpi_temp {
                Some(t) if t >= 85.0 => Severity::Critical,
                Some(t) if t >= 75.0 => Severity::Warning,
                _ => Severity::Info,
            },
            note: if acpi_temp.is_some() {
                LocalizedText::new("حسگر رسمی سیستم‌عامل", "Official OS thermal zone")
            } else {
                LocalizedText::new(
                    "توسط بایوس این سیستم ارائه نشده است.",
                    "Not exposed by this system's ACPI firmware.",
                )
            },
        });

        sensors.push(SensorReading {
            id: "cpu-core-temp".into(),
            label: LocalizedText::new("دمای تک‌هسته CPU و مادربرد", "Per-Core CPU & Motherboard Temp"),
            value: None,
            unit: "°C".into(),
            source_api: "Blocked by design (zero kernel driver policy)".into(),
            available: false,
            status: Severity::Info,
            note: LocalizedText::new(
                "در دسترس نیست (بدون درایور کرنل جانبی؛ ایمن در برابر آنتی‌ویروس و Anti-Cheat).",
                "Unavailable without a kernel driver (kept disabled for AV & Anti-Cheat safety).",
            ),
        });
        Ok(sensors)
    }

    fn read_disks(&self) -> Result<Vec<DiskSmartInfo>, CollectorError> {
        Ok(self
            .collect_fast_bundle(
                Utc::now().timestamp_millis().saturating_sub(86_400_000),
                Utc::now().timestamp_millis(),
            )
            .disks)
    }

    fn read_ram_diag_status(&self) -> LocalizedText {
        LocalizedText::new(
            "گزارش تست حافظه (RAM) ثبت نشده است.",
            "No Windows Memory Diagnostic result logged yet.",
        )
    }

    fn sample_telemetry(&self, sample_interval_ms: u32, is_burst: bool) -> TelemetrySample {
        native_telemetry::sample_native_telemetry(sample_interval_ms, is_burst)
    }
}

impl DriverProbe for WindowsPlatform {
    fn list_drivers(&self) -> Result<Vec<DriverInfo>, CollectorError> {
        Ok(Vec::new())
    }
    fn list_recent_updates(&self, _days: u32) -> Result<Vec<UpdateEvent>, CollectorError> {
        Ok(Vec::new())
    }
}

impl PerformanceProbe for WindowsPlatform {
    fn boot_breakdown(&self) -> Result<Vec<BootPhase>, CollectorError> {
        Ok(Vec::new())
    }
    fn startup_apps(&self) -> Result<Vec<StartupApp>, CollectorError> {
        Ok(Vec::new())
    }
}

impl NetworkProbe for WindowsPlatform {
    fn collect_network_events(&self, _since_epoch_ms: i64) -> Result<Vec<NetworkEvent>, CollectorError> {
        Ok(Vec::new())
    }
}

impl PlatformBundle for WindowsPlatform {
    fn platform_id(&self) -> &'static str {
        "windows"
    }

    fn collect_all(&self, since_epoch_ms: i64, now_epoch_ms: i64) -> core_domain::RawCollectionBundle {
        self.collect_fast_bundle(since_epoch_ms, now_epoch_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::is_real_network_event;
    use core_domain::Severity;

    #[test]
    fn filters_kernel_boot_27_and_routine_wlan_info() {
        assert!(!is_real_network_event("Microsoft-Windows-Kernel-Boot", 27, Severity::Warning));
        assert!(!is_real_network_event("Microsoft-Windows-WLAN-AutoConfig", 10001, Severity::Info));
        assert!(!is_real_network_event("Microsoft-Windows-WLAN-AutoConfig", 4003, Severity::Info));
        assert!(is_real_network_event("Microsoft-Windows-DNS-Client", 1014, Severity::Warning));
        assert!(is_real_network_event("e1dexpress", 27, Severity::Warning));
        assert!(is_real_network_event("Microsoft-Windows-NDIS", 10400, Severity::Warning));
    }
}
