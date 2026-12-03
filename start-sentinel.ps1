<#
.SYNOPSIS
    One-command local launcher for Sentinel Security Analyzer on Windows.
.DESCRIPTION
    Starts, stops, checks status, or backs up Sentinel as a local single-user
    application bound strictly to 127.0.0.1 with local SQLite WAL storage.
    Never kills unrelated processes on port conflicts and requires no cloud services.
.EXAMPLE
    .\start-sentinel.ps1
    .\start-sentinel.ps1 -Mode dev -Port 3000
    .\start-sentinel.ps1 -Offline
    .\start-sentinel.ps1 -Status
    .\start-sentinel.ps1 -Stop
    .\start-sentinel.ps1 -Backup
    .\start-sentinel.ps1 -Restore sentinel-backup-2026-11-30T00-00-00-000Z.sqlite
#>
[CmdletBinding()]
param(
    [ValidateSet("prod", "dev")]
    [string]$Mode = "prod",
    [int]$Port = 3000,
    [string]$HostAddr = "127.0.0.1",
    [switch]$Offline,
    [switch]$Stop,
    [switch]$Restart,
    [switch]$Status,
    [switch]$Backup,
    [switch]$ListBackups,
    [string]$Restore = "",
    [switch]$Foreground,
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$CtlScript = Join-Path $RepoRoot "scripts\sentinel-ctl.mjs"

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Error "Node.js 22.5+ is required to run Sentinel locally. Install Node.js 22 LTS from https://nodejs.org/ and retry."
    exit 1
}

$nodeVersionRaw = (& node -v).Trim()
if ($nodeVersionRaw -match '^v(\d+)\.(\d+)\.') {
    $major = [int]$Matches[1]
    $minor = [int]$Matches[2]
    if ($major -lt 22 -or ($major -eq 22 -and $minor -lt 5)) {
        Write-Error "Sentinel requires Node.js v22.5+ for built-in node:sqlite (found $nodeVersionRaw)."
        exit 1
    }
}

if (-not (Test-Path $CtlScript)) {
    Write-Error "Sentinel control script not found at $CtlScript."
    exit 1
}

$cliArgs = @($CtlScript)

if ($Stop) {
    $cliArgs += @("stop", "--host", $HostAddr, "--port", "$Port")
} elseif ($Restart) {
    $cliArgs += @("restart", "--host", $HostAddr, "--port", "$Port")
    if ($Mode -eq "dev") { $cliArgs += "--dev" }
    if ($Offline) { $cliArgs += "--offline" }
} elseif ($Status) {
    $cliArgs += @("status", "--host", $HostAddr, "--port", "$Port")
} elseif ($Backup) {
    $cliArgs += @("backup")
} elseif ($ListBackups) {
    $cliArgs += @("backups")
} elseif (-not [string]::IsNullOrWhiteSpace($Restore)) {
    $cliArgs += @("restore", $Restore)
} else {
    $cliArgs += @($Mode, "--host", $HostAddr, "--port", "$Port")
    if ($Offline) { $cliArgs += "--offline" }
    if ($Foreground) { $cliArgs += "--foreground" }
}

# Native tools may write expected diagnostics to stderr on non-zero exits (for example, port
# conflict returns exit code 2). Windows PowerShell 5.1 promotes native stderr to NativeCommandError
# when ErrorActionPreference=Stop, so capture the process result under Continue and propagate the
# exact exit code explicitly instead of aborting before callers can inspect it.
$previousErrorActionPreference = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    & node @cliArgs
    $exitCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $previousErrorActionPreference
}

if ($exitCode -ne 0) {
    exit $exitCode
}

$isStartCommand = (-not $Stop) -and (-not $Status) -and (-not $Backup) -and (-not $ListBackups) -and ([string]::IsNullOrWhiteSpace($Restore)) -and (-not $Foreground)
if ($isStartCommand -and (-not $NoBrowser)) {
    $targetUrl = "http://${HostAddr}:${Port}"
    Write-Host "[sentinel] Opening $targetUrl in your default browser..."
    Start-Process $targetUrl
}
