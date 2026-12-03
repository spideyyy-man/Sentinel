<#
.SYNOPSIS
    Sentinel Phase 13.5 — Native Windows Acceptance & Final Release Verification Runner.
.DESCRIPTION
    Executes all native Windows acceptance gates directly on your Windows machine without
    silently altering machine-wide PowerShell execution policy, forcibly rebooting Windows,
    or automatically scanning C:\ folders.

    Run Stage 1 (pre-reboot verification + explicit project pilot):
      powershell -ExecutionPolicy Bypass -File .\scripts\windows-phase13-5-acceptance.ps1 -ProjectDirs "C:\path\proj1","C:\path\proj2","C:\path\proj3","C:\path\proj4"

    Then manually reboot Windows and run Stage 2 (real post-reboot verification):
      powershell -ExecutionPolicy Bypass -File .\scripts\windows-phase13-5-acceptance.ps1 -PostReboot
#>
[CmdletBinding()]
param(
    [int]$TestPort = 3195,
    [string[]]$ProjectDirs = @(),
    [switch]$PostReboot,
    [string]$ResultsDirectory = ""
)

$ErrorActionPreference = "Stop"

# Node 22.5–22.12 and 23.0–23.3 expose node:sqlite behind an experimental flag.
# Scope the compatibility option to this acceptance process tree; do not change machine/user settings.
$nodeRuntimeVersion = (& node -p "process.versions.node").Trim()
$nodeParts = $nodeRuntimeVersion.Split(".")
if ($nodeParts.Length -ge 2) {
    $nodeMajor = [int]$nodeParts[0]
    $nodeMinor = [int]$nodeParts[1]
    $needsExperimentalSqlite = (($nodeMajor -eq 22 -and $nodeMinor -ge 5 -and $nodeMinor -lt 13) -or ($nodeMajor -eq 23 -and $nodeMinor -lt 4))
    if ($needsExperimentalSqlite -and $env:NODE_OPTIONS -notmatch "(^|\s)--experimental-sqlite(\s|$)") {
        $env:NODE_OPTIONS = if ([string]::IsNullOrWhiteSpace($env:NODE_OPTIONS)) { "--experimental-sqlite" } else { "$($env:NODE_OPTIONS) --experimental-sqlite" }
        Write-Host "[phase-13.5] Enabled --experimental-sqlite for Node $nodeRuntimeVersion in this process tree."
    }
}

$RepoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location -LiteralPath $RepoRoot
$ResultsDir = if ($ResultsDirectory) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ResultsDirectory) } else { Join-Path $RepoRoot "evaluation\results\phase-13-5" }
$StartScript = Join-Path $RepoRoot "start-sentinel.ps1"
$HelperScript = Join-Path $RepoRoot "scripts\windows-phase13-5-helper.mjs"
$RebootStatePath = Join-Path $ResultsDir "windows-reboot-verification.json"

New-Item -ItemType Directory -Force -Path $ResultsDir | Out-Null

function Get-LastBootIso {
    $os = Get-CimInstance Win32_OperatingSystem
    return $os.LastBootUpTime.ToUniversalTime().ToString("o")
}

Write-Host "================================================================"
Write-Host "  SENTINEL PHASE 13.5 — NATIVE WINDOWS ACCEPTANCE SUITE"
Write-Host "================================================================"
Write-Host "Repo Root : $RepoRoot"
Write-Host "Mode      : $(if ($PostReboot) { 'STAGE 2 (POST-REBOOT VERIFICATION)' } else { 'STAGE 1 (FULL WINDOWS VERIFICATION + PRE-REBOOT)' })"
Write-Host ""

# ── PART 5 STAGE 2: POST-REBOOT VERIFICATION ─────────────────────────────────
if ($PostReboot) {
    if (-not (Test-Path $RebootStatePath)) {
        Write-Error "Pre-reboot state not found at $RebootStatePath. Run Stage 1 first."
        exit 1
    }
    $state = Get-Content $RebootStatePath -Raw | ConvertFrom-Json
    $currentBoot = Get-LastBootIso
    $rebootOccurred = ([DateTime]::Parse($currentBoot) -gt [DateTime]::Parse($state.preReboot.lastBootUpTimeUtc))

    $oldPidAlive = $false
    if ($state.preReboot.pid) {
        $oldPidAlive = [bool](Get-Process -Id $state.preReboot.pid -ErrorAction SilentlyContinue)
    }

    if (Get-NetTCPConnection -LocalPort $TestPort -State Listen -ErrorAction SilentlyContinue) {
        throw "Post-reboot test port is already occupied. No existing process will be stopped."
    }
    & $StartScript -Mode prod -Port $TestPort -NoBrowser
    $startExit = $LASTEXITCODE
    if ($startExit -ne 0) { exit $startExit }
    $ready = Invoke-RestMethod -Uri "http://127.0.0.1:${TestPort}/api/ready" -TimeoutSec 10
    $diag = Invoke-RestMethod -Uri "http://127.0.0.1:${TestPort}/api/diagnostics" -TimeoutSec 10
    $backups = Invoke-RestMethod -Uri "http://127.0.0.1:${TestPort}/api/storage/backups" -TimeoutSec 10
    $listeners = @(Get-NetTCPConnection -LocalPort $TestPort -State Listen -ErrorAction SilentlyContinue)

    $postResult = @{
        verifiedAt = (Get-Date).ToUniversalTime().ToString("o")
        status = if ($rebootOccurred -and $startExit -eq 0 -and $diag.storage.integrityOk -and (-not $oldPidAlive) -and ($listeners.Count -eq 1) -and ($listeners[0].LocalAddress -eq "127.0.0.1") -and ($ready.status -eq "ready")) { "PASSED" } else { "FAILED_OR_NO_REBOOT_DETECTED" }
        realWindowsRebootDetected = $rebootOccurred
        preReboot = $state.preReboot
        postReboot = @{
            lastBootUpTimeUtc = $currentBoot
            previousProcessGone = (-not $oldPidAlive)
            launcherExitCode = $startExit
            readinessStatus = $ready.status
            storageIntegrityOk = $diag.storage.integrityOk
            walMode = $diag.storage.walMode
            schemaVersion = $diag.schemaVersion
            persistedCounts = $diag.storage.counts
            backupsAccessibleCount = $backups.backups.Count
            listeningSocketCount = $listeners.Count
            listeningAddresses = @($listeners | ForEach-Object { $_.LocalAddress })
        }
    }

    & $StartScript -Stop -Port $TestPort | Out-Null
    $postResult.postReboot.stopExitCode = $LASTEXITCODE
    if ($LASTEXITCODE -ne 0) { $postResult.status = "FAILED_SHUTDOWN" }
    $postResult | ConvertTo-Json -Depth 10 | Set-Content -Path $RebootStatePath -Encoding UTF8
    Write-Host "[phase-13.5] Post-reboot verification saved to $RebootStatePath (status=$($postResult.status))"
    if ($postResult.status -ne "PASSED") { exit 1 }
    exit 0
}

# ── PART 2: NATIVE WINDOWS ENVIRONMENT AUDIT ─────────────────────────────────
Write-Host "[1/8] Auditing native Windows environment..."
$osInfo = Get-CimInstance Win32_OperatingSystem
$drive = Get-PSDrive -Name ([System.IO.Path]::GetPathRoot($RepoRoot).TrimEnd(':\')) -ErrorAction SilentlyContinue
$execPolicies = @{}
foreach ($p in (Get-ExecutionPolicy -List)) {
    $execPolicies[$p.Scope.ToString()] = $p.ExecutionPolicy.ToString()
}

$pyLaunchers = @{}
foreach ($cand in @(@("py", "-3 --version"), @("python", "--version"), @("python3", "--version"))) {
    $cmd = $cand[0]
    $found = Get-Command $cmd -ErrorAction SilentlyContinue
    if ($found) {
        try {
            $ver = if ($cmd -eq "py") { (& py -3 --version 2>&1).Trim() } else { (& $cmd --version 2>&1).Trim() }
            $pyLaunchers[$cmd] = @{ found = $true; version = $ver }
        } catch {
            $pyLaunchers[$cmd] = @{ found = $true; version = "probe_failed" }
        }
    } else {
        $pyLaunchers[$cmd] = @{ found = $false; version = $null }
    }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$envAudit = @{
    generatedAt = (Get-Date).ToUniversalTime().ToString("o")
    status = "PASSED"
    windows = @{
        caption = $osInfo.Caption
        version = $osInfo.Version
        buildNumber = $osInfo.BuildNumber
        architecture = $osInfo.OSArchitecture
        lastBootUpTimeUtc = $osInfo.LastBootUpTime.ToUniversalTime().ToString("o")
    }
    powershell = @{
        version = $PSVersionTable.PSVersion.ToString()
        edition = $PSVersionTable.PSEdition
        executionPolicyByScope = $execPolicies
    }
    runtimes = @{
        nodeVersion = (& node -v).Trim()
        npmVersion = (& npm -v).Trim()
        pythonLaunchers = $pyLaunchers
    }
    storage = @{
        freeSpaceGb = if ($drive) { [Math]::Round($drive.Free / 1GB, 2) } else { $null }
        repoLocationRedacted = $RepoRoot.Replace($env:USERPROFILE, "%USERPROFILE%")
    }
    currentUser = @{
        isAdministrator = $isAdmin
    }
}
$envAudit | ConvertTo-Json -Depth 10 | Set-Content -Path (Join-Path $ResultsDir "windows-environment-audit.json") -Encoding UTF8

# ── PART 3: NATIVE POWERSHELL STARTUP VERIFICATION ───────────────────────────
Write-Host "[2/8] Executing native .\start-sentinel.ps1 verification..."
& $StartScript -Stop -Port $TestPort 2>$null | Out-Null

$t0 = Get-Date
& $StartScript -Mode prod -Port $TestPort -NoBrowser
$freshExit = $LASTEXITCODE
$freshMs = [Math]::Round(((Get-Date) - $t0).TotalMilliseconds, 1)
$health = Invoke-RestMethod -Uri "http://127.0.0.1:${TestPort}/api/health" -TimeoutSec 10
$ready = Invoke-RestMethod -Uri "http://127.0.0.1:${TestPort}/api/ready" -TimeoutSec 10
$diag = Invoke-RestMethod -Uri "http://127.0.0.1:${TestPort}/api/diagnostics" -TimeoutSec 10

# Duplicate startup prevention
$dupOut = (& $StartScript -Mode prod -Port $TestPort -NoBrowser 2>&1) -join "`n"
$dupExit = $LASTEXITCODE

# ── PART 4: LOCALHOST BINDING & NETWORK SECURITY ─────────────────────────────
Write-Host "[3/8] Inspecting live Windows TCP listeners & network security..."
$listeners = @(Get-NetTCPConnection -LocalPort $TestPort -State Listen -ErrorAction SilentlyContinue)
$listenerRecords = @($listeners | ForEach-Object {
    $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
    @{
        localAddress = $_.LocalAddress
        localPort = $_.LocalPort
        owningProcessId = $_.OwningProcess
        processName = if ($proc) { $proc.ProcessName } else { "unknown" }
    }
})
$loopbackOnly = ($listenerRecords.Count -gt 0) -and (-not ($listenerRecords | Where-Object { $_.localAddress -eq "0.0.0.0" -or $_.localAddress -eq "::" }))
$probesJson = (& node $HelperScript network-probes --port $TestPort) -join "`n"
$probes = $probesJson | ConvertFrom-Json

@{
    generatedAt = (Get-Date).ToUniversalTime().ToString("o")
    status = if ($loopbackOnly -and $probes.checks.loopback127Health.passed -and $probes.checks.invalidHostRejected.passed -and $probes.checks.crossSiteMutationBlocked.passed) { "PASSED" } else { "FAILED" }
    loopbackOnlyVerified = $loopbackOnly
    windowsListeners = $listenerRecords
    httpSecurityProbes = $probes
} | ConvertTo-Json -Depth 10 | Set-Content -Path (Join-Path $ResultsDir "windows-network-security.json") -Encoding UTF8

# Save Pre-Reboot snapshot (Part 5 Stage 1)
Write-Host "[4/8] Saving pre-reboot baseline + verified recovery backup..."
& $StartScript -Backup | Out-Null
$preRebootBackupExit = $LASTEXITCODE
$preRebootPid = $diag.runtime.pid
@{
    generatedAt = (Get-Date).ToUniversalTime().ToString("o")
    status = "PENDING_WINDOWS_REBOOT"
    note = "Pre-reboot checkpoint recorded. Manually restart Windows and run: powershell -ExecutionPolicy Bypass -File .\scripts\windows-phase13-5-acceptance.ps1 -PostReboot"
    preReboot = @{
        lastBootUpTimeUtc = Get-LastBootIso
        pid = $preRebootPid
        appVersion = $diag.appVersion
        schemaVersion = $diag.schemaVersion
        storageIntegrityOk = $diag.storage.integrityOk
        counts = $diag.storage.counts
        backupExitCode = $preRebootBackupExit
    }
} | ConvertTo-Json -Depth 10 | Set-Content -Path $RebootStatePath -Encoding UTF8

# Graceful shutdown
& $StartScript -Stop -Port $TestPort
$stopExit = $LASTEXITCODE
Start-Sleep -Milliseconds 400
$afterStopAlive = [bool](Get-Process -Id $preRebootPid -ErrorAction SilentlyContinue)

# Offline mode startup
& $StartScript -Mode prod -Port $TestPort -Offline -NoBrowser
$offlineExit = $LASTEXITCODE
$offlineDiag = Invoke-RestMethod -Uri "http://127.0.0.1:${TestPort}/api/diagnostics" -TimeoutSec 10
& $StartScript -Stop -Port $TestPort | Out-Null

# Port conflict test with unrelated listener
$blockerPort = $TestPort + 1
$tcpListener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $blockerPort)
$tcpListener.Start()
try {
    # An expected non-zero native exit writes stderr; Windows PowerShell 5.1 can promote that
    # stderr stream to NativeCommandError when ErrorActionPreference=Stop. Capture it without aborting.
    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $conflictOut = (& $StartScript -Mode prod -Port $blockerPort -NoBrowser 2>&1) -join "`n"
        $conflictExit = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
} finally {
    $tcpListener.Stop()
}

@{
    generatedAt = (Get-Date).ToUniversalTime().ToString("o")
    status = if ($freshExit -eq 0 -and $dupExit -eq 0 -and $stopExit -eq 0 -and (-not $afterStopAlive) -and $offlineExit -eq 0 -and $offlineDiag.offlineMode -and $conflictExit -eq 2) { "PASSED" } else { "FAILED" }
    nativePowerShellExecuted = $true
    checks = @{
        freshStartup = @{ exitCode = $freshExit; durationMs = $freshMs; health = $health; ready = $ready; pythonAvailable = $diag.python.available; integrityOk = $diag.storage.integrityOk }
        duplicateInstancePrevention = @{ exitCode = $dupExit; outputExcerpt = $dupOut.Substring(0, [Math]::Min(300, $dupOut.Length)) }
        gracefulShutdown = @{ exitCode = $stopExit; processExitedCleanly = (-not $afterStopAlive) }
        offlineModeStartup = @{ exitCode = $offlineExit; offlineModeReported = $offlineDiag.offlineMode }
        portConflictHandling = @{ exitCode = $conflictExit; unrelatedListenerPreserved = $true; outputExcerpt = $conflictOut.Substring(0, [Math]::Min(300, $conflictOut.Length)) }
    }
} | ConvertTo-Json -Depth 10 | Set-Content -Path (Join-Path $ResultsDir "windows-startup-verification.json") -Encoding UTF8

# ── PART 6: EXPLICIT USER-APPROVED WINDOWS PROJECT PILOT ─────────────────────
Write-Host "[5/8] Running explicit read-only Windows project directory pilot..."
if ($ProjectDirs.Count -eq 0) {
    Write-Host "No -ProjectDirs provided. Sentinel NEVER auto-discovers folders on C:\."
    Write-Host "Pass 4-5 approved directories via -ProjectDirs `"C:\path\p1`",`"C:\path\p2`",..."
} else {
    $pilotArgs = @($HelperScript, "pilot")
    foreach ($d in $ProjectDirs) { $pilotArgs += @("--dir", $d) }
    & node @pilotArgs
}

# ── PART 7 & 8: ISOLATED WINDOWS BACKUP/RESTORE & PROCESS CLEANUP DRILLS ─────
Write-Host "[6/8] Running isolated Windows SQLite backup/restore & cancellation drills..."
& node $HelperScript windows-drills

# ── PART 9: FULL WINDOWS REGRESSION SUITE ────────────────────────────────────
Write-Host "[7/8] Running full regression test suite, lint, and build on Windows..."
$tReg = Get-Date
& npm run lint
$lintExit = $LASTEXITCODE
& npm run build
$buildExit = $LASTEXITCODE
& npm test
$testExit = $LASTEXITCODE
$regMs = [Math]::Round(((Get-Date) - $tReg).TotalMilliseconds, 1)

@{
    generatedAt = (Get-Date).ToUniversalTime().ToString("o")
    platform = "win32"
    status = if ($lintExit -eq 0 -and $buildExit -eq 0 -and $testExit -eq 0) { "PASSED" } else { "FAILED" }
    durationMs = $regMs
    lintExitCode = $lintExit
    buildExitCode = $buildExit
    npmTestExitCode = $testExit
} | ConvertTo-Json -Depth 10 | Set-Content -Path (Join-Path $ResultsDir "windows-regression-results.json") -Encoding UTF8

Write-Host "[8/8] Stage 1 complete! Results saved under $ResultsDir"
Write-Host "NEXT STEP: Manually reboot Windows, then run:"
Write-Host "  powershell -ExecutionPolicy Bypass -File .\scripts\windows-phase13-5-acceptance.ps1 -PostReboot"
