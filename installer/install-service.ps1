#Requires -RunAsAdministrator
param(
  [Parameter(Mandatory = $true)]
  [string]$BinaryPath
)

$ErrorActionPreference = "Stop"
$ServiceName = "CrashLensService"

if (-not (Test-Path $BinaryPath)) {
  throw "Service binary not found: $BinaryPath"
}

$FullPath = (Resolve-Path $BinaryPath).Path

$Existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($Existing) {
  Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
  sc.exe delete $ServiceName | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw "Failed to delete existing service $ServiceName (exit $LASTEXITCODE)"
  }
  Start-Sleep -Seconds 1
}

sc.exe create $ServiceName binPath= "`"$FullPath`" --service" start= auto DisplayName= "CrashLens Read-Only Diagnostic Service" | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "sc.exe create failed with exit code $LASTEXITCODE"
}

sc.exe description $ServiceName "Observes Windows crash logs, Minidumps, official sensors, and adaptive Flight Recorder telemetry strictly read-only." | Out-Null
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/""/0 | Out-Null
if ($LASTEXITCODE -ne 0) {
  Write-Warning "Failed to configure SCM auto-recovery (exit $LASTEXITCODE)"
}

Start-Service -Name $ServiceName
Write-Host "Installed and started $ServiceName ($FullPath)."
