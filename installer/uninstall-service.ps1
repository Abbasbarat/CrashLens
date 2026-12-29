#Requires -RunAsAdministrator
param(
  [switch]$RemoveData
)

$ErrorActionPreference = "Stop"
$ServiceName = "CrashLensService"

$Existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($Existing) {
  Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
  sc.exe delete $ServiceName | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw "sc.exe delete failed with exit code $LASTEXITCODE"
  }
  Write-Host "Removed $ServiceName."
} else {
  Write-Host "$ServiceName is not installed."
}

if ($RemoveData) {
  $DataDir = Join-Path $env:ProgramData "CrashLens"
  if (Test-Path $DataDir) {
    Remove-Item -Recurse -Force $DataDir
    Write-Host "Removed local data directory: $DataDir"
  }
}
