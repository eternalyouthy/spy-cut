<#
.SYNOPSIS
    Re-runs discovery (new apps, new profiles, changed install paths, updated executables),
    rewrites config.json and re-arms SACLs. Scheduled at logon and daily; the running watcher
    notices the new config within ~10 s. Must run elevated (or as SYSTEM). Settings and user
    decisions in config.json are kept.
#>
[CmdletBinding()]
param([ValidateRange(0, 300)][int]$SearchBudgetSec = 20)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

foreach ($m in 'Common', 'Discovery', 'Setup', 'Arming') {
    Import-Module (Join-Path $PSScriptRoot "src\$m.psm1") -Force -DisableNameChecking
}

if (-not (Test-STAdmin)) { throw 'rediscover.ps1 needs an elevated prompt.' }
$paths = Get-STPaths
$previous = Read-STJson $paths.Config
if (-not $previous) { throw "StealerTrap is not installed ($($paths.Config) missing). Run install.ps1 first." }
Enable-STFileLog

$core = $previous.core
if ($core -and $core.loadMode -eq 'dll') { Import-STCore -DllPath $core.dll -ExpectedSha256 $core.sha256 } else { Import-STCore }

# Discovery is slow (signature checks), so it runs outside the lock on a private copy of the cache.
$cache = Import-STSigCache -Path $paths.SigCache
$cfg = Invoke-STDiscoveryPass -Previous $previous -SigCache $cache -SearchBudgetSec $SearchBudgetSec
$cfg.core = $core
$cfg | Add-Member -NotePropertyName installedUtc -NotePropertyValue $previous.installedUtc

$stats = Invoke-STLocked {
    # Merge: keep entries the watcher verified meanwhile.
    $onDisk = Import-STSigCache -Path $paths.SigCache
    foreach ($k in $onDisk.Keys) { if (-not $cache.ContainsKey($k)) { $cache[$k] = $onDisk[$k] } }
    Export-STSigCache -Cache $cache -Path $paths.SigCache
    Save-STJson -InputObject $cfg -Path $paths.Config

    $state = Read-STJson $paths.State
    if (-not $state) { return $null }        # discovery-only install (no arming state yet)
    $losses = @{}
    if ($state.PSObject.Properties['saclLosses'] -and $state.saclLosses) { foreach ($p in $state.saclLosses.PSObject.Properties) { $losses[$p.Name] = [int]$p.Value } }
    $r = Sync-STSacls -Config $cfg -Armed @($state.armed) -Losses $losses
    $state.armed = $r.Armed
    $state | Add-Member -NotePropertyName saclLosses -NotePropertyValue ([pscustomobject]$r.Losses) -Force
    Save-STJson -InputObject $state -Path $paths.State
    $r.Stats
}
$ready = @($cfg.discovery.apps | Where-Object { $_.status -eq 'ready' }).Count
if ($stats) {
    Write-STLog INFO ("rediscovery: {0} app instance(s) ready; SACLs armed={1} rearmed={2} removed={3} failed={4}" -f $ready, $stats.armed, $stats.rearmed, $stats.removed, $stats.failed)
} else { Write-STLog INFO "rediscovery: $ready app instance(s) ready" }
Write-Host (Format-STDiscoverySummary $cfg.discovery)
if ($stats) { Write-Host ("SACLs: {0} newly armed, {1} re-armed, {2} removed, {3} failed." -f $stats.armed, $stats.rearmed, $stats.removed, $stats.failed) }
