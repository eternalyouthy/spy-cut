<#
.SYNOPSIS
    Shows StealerTrap's state: mode, watcher heartbeat and counters, armed targets, tasks,
    audit policy and the most recent reports. Read-only. Needs an elevated prompt (the install
    folder is readable only by SYSTEM and Administrators).
#>
[CmdletBinding()]
param([int]$Reports = 5)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
foreach ($m in 'Common', 'Arming', 'Engine') { Import-Module (Join-Path $PSScriptRoot "src\$m.psm1") -Force -DisableNameChecking }
if (-not (Test-STAdmin)) { throw 'status.ps1 needs an elevated prompt.' }

$paths = Get-STPaths
$cfg = Read-STJson $paths.Config
if (-not $cfg) { Write-Host 'StealerTrap is not installed.'; return }
$state = Read-STJson $paths.State
$hb = Read-STJson (Get-STHeartbeatPath)

Write-Host "StealerTrap $($cfg.version)  mode: $($cfg.mode)  core: $($cfg.core.loadMode)" -ForegroundColor Cyan
foreach ($t in 'Watcher', 'Watchdog', 'Rediscover') {
    $task = Get-STTask $t
    $st = if (-not $task) { 'MISSING' } else { @{ 0 = 'unknown'; 1 = 'disabled'; 2 = 'queued'; 3 = 'ready'; 4 = 'running' }[[int]$task.State] }
    Write-Host ("  task {0,-11} {1}" -f $t, $st)
}
Write-Host ("  File System auditing: {0}" -f $(if (Test-STAuditPolicy) { 'on' } else { 'OFF' }))
Write-Host ("  Security log max size: {0} MB" -f [math]::Round((Get-STSecurityLogMaxBytes) / 1MB))
if ($state) {
    Write-Host ("  armed targets: {0}" -f @($state.armed).Count)
    if ($state.PSObject.Properties['saclLosses'] -and $state.saclLosses) {
        $lost = @($state.saclLosses.PSObject.Properties | Sort-Object Value -Descending | Select-Object -First 5)
        foreach ($l in $lost) { Write-Host ("    re-armed {0}x: {1}" -f $l.Value, $l.Name) }
    }
}
if ($hb) {
    $age = ([datetime]::UtcNow - [datetime]::Parse($hb.utc, $null, 'RoundtripKind')).TotalSeconds
    $up = ([datetime]::UtcNow - [datetime]::Parse($hb.startedUtc, $null, 'RoundtripKind'))
    Write-Host ("Watcher PID {0}: heartbeat {1:N0} s ago, up {2:N1} h, {3} MB private, {4} handles" -f $hb.pid, $age, $up.TotalHours, $hb.privateMB, $hb.handles) -ForegroundColor Cyan
    Write-Host ("  events received {0}: dropped {1}, allowed {2}, queued {3}, overflow {4}, errors {5}" -f $hb.received, $hb.dropped, $hb.allowed, $hb.enqueued, $hb.overflow, $hb.errors)
    if ($up.TotalMinutes -gt 1) { Write-Host ("  average rate: {0:N1} events/min" -f ($hb.received / $up.TotalMinutes)) }
    Write-Host ("  suspend->verify: {0} suspended, {1} verified, {2} failed; signature cache {3}; {4} folder(s) watched for updates ({5} warmed)" -f $hb.suspends, $hb.verified, $hb.verifyFailed, $hb.sigCache, $hb.warmRoots, $hb.warmed)
    if ($hb.lastError) { Write-Host "  last error: $($hb.lastError)" -ForegroundColor Yellow }
} else { Write-Host 'No watcher heartbeat yet.' -ForegroundColor Yellow }

$rep = @(Get-ChildItem -LiteralPath $paths.Reports -Filter 'StealerTrap_ALERT_*.txt' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First $Reports)
Write-Host "Recent reports ($($rep.Count)):" -ForegroundColor Cyan
foreach ($r in $rep) {
    $line = (Get-Content -LiteralPath $r.FullName -TotalCount 5 | Select-Object -Last 1).Trim()
    Write-Host "  $($r.Name)"
    Write-Host "    $line"
}
