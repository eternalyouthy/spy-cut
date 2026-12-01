<#
.SYNOPSIS
    StealerTrap watcher: the long-running detection core (scheduled task, SYSTEM, at boot).

.DESCRIPTION
    Subscribes to Security event 4663 through the C# pump (StealerTrap.Core.Pump), which filters
    in the event callback and hands only relevant items to this loop. Writes a heartbeat every
    60 s, persists newly verified signatures, reloads the filter when config.json changes, and
    turns alerts into incident reports.

.PARAMETER Console
    Elevated foreground run for testing: prints every item. The scheduled task must not be
    running at the same time (Stop it first: status.ps1 shows its state).
.PARAMETER RunSeconds
    Stop after this many seconds (tests).
#>
[CmdletBinding()]
param([switch]$Console, [int]$RunSeconds = 0)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

foreach ($m in 'Common', 'Discovery', 'Engine', 'Response') {
    Import-Module (Join-Path $PSScriptRoot "$m.psm1") -Force -DisableNameChecking
}

$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if (-not $Console -and $me -ne (Get-STSid System)) { Write-Error 'The watcher runs as SYSTEM from its scheduled task. Use -Console (elevated) for a foreground test.'; exit 2 }
if ($Console -and -not (Test-STAdmin)) { throw 'Watcher -Console needs an elevated prompt.' }
if ($Console) {
    Import-Module (Join-Path $PSScriptRoot 'Arming.psm1') -Force -DisableNameChecking
    $t = Get-STTask 'Watcher'
    if ($t -and $t.State -eq 4) { throw 'The scheduled watcher is running. Stop it first (Task Scheduler > StealerTrap > Watcher > End), then run -Console.' }
}

$paths = Get-STPaths
Enable-STFileLog
$cfg = Read-STJson $paths.Config
if (-not $cfg) { Write-STLog ERROR 'watcher: config.json missing, exiting'; exit 3 }
$mode = [string]$cfg.mode

function Write-Out([string]$Level, [string]$Text) {
    Write-STLog $Level $Text
    if ($Console) { Write-Host "$((Get-Date).ToString('HH:mm:ss.fff')) [$Level] $Text" }
}

try {
    if ($cfg.core -and $cfg.core.loadMode -eq 'dll') { Import-STCore -DllPath $cfg.core.dll -ExpectedSha256 $cfg.core.sha256 }
    else { Import-STCore }
} catch { Write-STLog ERROR "watcher: cannot load core: $_"; exit 4 }

function New-Filter {
    $sig = Import-STSigCache -Path $paths.SigCache
    return New-STFilter -Config $cfg -SigCache $sig
}

function Save-DirtySignatures($Pump) {
    $dirty = @($Pump.Filter.Cache.TakeDirty())
    if ($dirty.Count -eq 0) { return }
    Invoke-STLocked {
        $sig = Import-STSigCache -Path $paths.SigCache
        foreach ($p in $dirty) {
            $s = $Pump.Filter.Cache.Get($p)
            if (-not $s) { continue }
            $sig[$p.ToLowerInvariant()] = [pscustomobject]@{
                path = $p; lastWriteTicks = $s.Ticks; length = $s.Length; status = $s.Status; kind = $null; signer = $s.Signer
                subject = $null; thumbprint = $null; code = $null; verifiedUtc = $s.VerifiedUtc.ToString('o'); ms = $null; userWritable = $s.UserWritable
            }
        }
        Export-STSigCache -Cache $sig -Path $paths.SigCache
    }
    Write-STLog INFO "persisted $($dirty.Count) newly verified signature(s)"
}

$started = [datetime]::UtcNow
$filter = New-Filter
$ledger = Join-Path $paths.Data 'suspended.txt'
$pump = New-Object StealerTrap.Core.Pump($filter, $ledger, (Get-STMachineFolders).SystemRoot)
$resumed = $pump.ResumeFromLedger()
if ($resumed -gt 0) { Write-Out WARN "resumed $resumed process(es) left suspended by a previous watcher run" }

$hbPath = Get-STHeartbeatPath
$hb = Read-STJson $hbPath
$after = if ($hb -and $hb.PSObject.Properties['lastRecordId']) { [int64]$hb.lastRecordId } else { 0 }
$xpath = New-STWatcherXPath -EventIds @(4663) -ExcludeProcess (Get-STXPathExclusions $cfg) -AfterRecordId $after -MaxAgeMs $(if ($after -gt 0) { 600000 } else { 0 })
try { $pump.Start($xpath, ($after -gt 0)) }
catch { Write-STLog ERROR "watcher: event subscription failed ($xpath): $_"; exit 5 }

$warmer = New-Object StealerTrap.Core.CacheWarmer($pump)
$warmer.Start([StealerTrap.Core.CacheWarmer]::RootsFromPatterns($filter.Patterns))
Write-Out INFO ("watcher started (mode {0}, pid {1}): {2} target(s), {3} principal(s), {4} cached signature(s), {5} folder(s) watched for updates{6}" -f
    $mode, $PID, $filter.TargetCount, $filter.PrincipalCount, $filter.Cache.Count, $warmer.WatchCount, $(if ($after -gt 0) { ", replaying backlog after record $after" } else { '' }))

$cfgStamp = (New-Object IO.FileInfo $paths.Config).LastWriteTimeUtc
$nextBeat = [datetime]::MinValue; $nextCfgCheck = [datetime]::UtcNow.AddSeconds(10); $nextFlush = [datetime]::UtcNow

try {
    while ($true) {
        $item = $null
        if ($pump.Queue.TryTake([ref]$item, 500)) {
            try {
                switch ($item.Type) {
                    'verified' { Write-Out INFO "verified + resumed: $($item.Decision.Image) (PID $($item.Event.ProcessId)) -> $($item.Decision.MatchedPrincipal)" }
                    'error'    { Write-Out WARN "pump: $($item.Message)" }
                    default {
                        $inc = Add-STIncidentItem -Item $item -Mode $mode
                        if ($inc.isNew) {
                            Write-Out ALERT "[$($inc.severity)] $($inc.verdict)"
                            Write-STIncidentReport $inc       # first write immediately
                        } elseif ($Console) {
                            Write-Host "    + $($item.Type) $($item.Event.ObjectName)"
                        }
                    }
                }
            } catch { Write-STLog ERROR "item handling failed: $_" }
        }

        $now = [datetime]::UtcNow
        if ($now -ge $nextFlush) { Sync-STIncidentReports; $nextFlush = $now.AddSeconds(1) }

        if ($now -ge $nextCfgCheck) {
            $nextCfgCheck = $now.AddSeconds(10)
            $st = (New-Object IO.FileInfo $paths.Config).LastWriteTimeUtc
            if ($st -ne $cfgStamp) {
                try {
                    $cfgStamp = $st
                    $cfg = Read-STJson $paths.Config
                    $mode = [string]$cfg.mode
                    Save-DirtySignatures $pump
                    $pump.Filter = New-Filter
                    $warmer.Dispose()
                    $warmer = New-Object StealerTrap.Core.CacheWarmer($pump)
                    $warmer.Start([StealerTrap.Core.CacheWarmer]::RootsFromPatterns($pump.Filter.Patterns))
                    Write-Out INFO "config changed: filter reloaded ($($pump.Filter.TargetCount) targets, $($pump.Filter.PrincipalCount) principals)"
                } catch { Write-STLog ERROR "config reload failed (keeping the old filter): $_" }
            }
        }

        if ($now -ge $nextBeat) {
            $nextBeat = $now.AddSeconds(60)
            try {
                Save-DirtySignatures $pump
                Save-STJson -InputObject (New-STHeartbeat -Pump $pump -Warmer $warmer -Mode $mode -StartedUtc $started) -Path $hbPath
            } catch { Write-STLog ERROR "heartbeat failed: $_" }
        }

        if ($RunSeconds -gt 0 -and ($now - $started).TotalSeconds -ge $RunSeconds) { break }
    }
} finally {
    try { $warmer.Dispose() } catch { }
    try { $pump.Dispose() } catch { }
    try { Sync-STIncidentReports } catch { }
    try { Save-DirtySignatures $pump; Save-STJson -InputObject (New-STHeartbeat -Pump $pump -Warmer $null -Mode $mode -StartedUtc $started) -Path $hbPath } catch { }
    Write-STLog INFO "watcher stopped (received $($pump.Received), alerts/queued $($pump.Enqueued))"
}
