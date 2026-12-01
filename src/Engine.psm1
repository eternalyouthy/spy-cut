#Requires -Version 5.1
<#
    StealerTrap - glue between config.json and the C# core: builds the in-callback filter,
    the event-log XPath query, and the watcher heartbeat.
#>
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking

function Get-Prop($o, [string]$n, $d = $null) { if ($null -ne $o -and $o.PSObject.Properties[$n]) { return $o.$n }; return $d }

function New-STFilter {
    <#
        TargetFilter from config.json: one principal per armed app instance (its executable
        patterns + expected signers, owner of its targets), plus global principals for system
        readers, confirmed third-party readers and user whitelist entries.
    #>
    param([Parameter(Mandatory)]$Config, [hashtable]$SigCache = @{})
    $cache = New-Object StealerTrap.Core.SigCache
    foreach ($k in $SigCache.Keys) {
        $e = $SigCache[$k]
        $uw = [bool](Get-Prop $e 'userWritable' $true)          # unknown -> no path-only trust
        $signer = [string](Get-Prop $e 'signer' '')
        if (-not $signer) { $signer = [NullString]::Value }
        $cache.Set([string]$e.path, [int64]$e.lastWriteTicks, [int64]$e.length, [string]$e.status, $signer, $uw)
    }
    $f = New-Object StealerTrap.Core.TargetFilter($cache)

    foreach ($a in @($Config.discovery.apps)) {
        if ($a.status -ne 'ready') { continue }
        $key = "$($a.id)|$($a.user)"
        $name = if ($a.account) { "$($a.name) ($($a.account))" } else { $a.name }
        $p = $f.AddPrincipal($key, 'app', $a.id, $name, [string[]]@($a.signers))
        foreach ($pat in @($a.executables.patterns)) { if ($pat) { $f.AddPattern($p, [string]$pat) } }
        foreach ($t in @($a.targets)) {
            $items = (@($t.items) -join ', ')
            if ($t.kind -eq 'file') { $f.AddFileTarget([string]$t.path, $p, $key, $items) }
            else {
                $match = if ($null -ne $t.match -and @($t.match).Count -gt 0) { [string[]]@($t.match) } else { $null }
                $f.AddDirTarget([string]$t.path, [string]$t.inherit, $match, $p, $key, $items)
            }
        }
    }
    foreach ($r in @($Config.discovery.readers)) {
        if (-not $r.accepted) { continue }
        $p = $f.AddPrincipal("reader:$($r.id)", 'reader', $r.id, $r.name, [string[]]@($r.signers))
        foreach ($pat in @($r.patterns)) { if ($pat) { $f.AddPattern($p, [string]$pat) } }
    }
    $i = 0
    foreach ($u in @(Get-Prop $Config.whitelist 'user' @())) {
        if (-not $u -or -not (Get-Prop $u 'image')) { continue }
        $p = $f.AddPrincipal("user:$i", 'user', 'user', [string](Get-Prop $u 'name' $u.image), [string[]]@(Get-Prop $u 'signers' @()))
        $f.AddPattern($p, [string]$u.image); $i++
    }
    return $f
}

function Get-STXPathExclusions {
    <#
        Up to 5 exact image paths dropped already in the XPath query (cheapest possible filter):
        verified system readers in admin-only folders (Defender, Windows Search). Never anything
        user-writable - excluding by path in XPath skips the signature check.
    #>
    param([Parameter(Mandatory)]$Config)
    $out = @()
    foreach ($r in @($Config.discovery.readers)) {
        if ($r.source -ne 'system' -or $r.id -eq 'onedrive') { continue }
        foreach ($x in @($r.found)) {
            if ($x.trust -eq 'signature' -and $x.userWritable -eq $false -and $x.path -match '(?i)(MsMpEng|SearchProtocolHost|SearchIndexer|SearchFilterHost)\.exe$') { $out += [string]$x.path }
        }
    }
    return , @($out | Select-Object -Unique | Select-Object -First 5)
}

function New-STWatcherXPath {
    <#
        Event-log XPath is a restricted XPath 1.0 subset (no wildcards, contains(), starts-with();
        breaks after ~20-30 clauses). Keep it to event IDs, optional record-id/age bounds for the
        start-up backlog, and a few exact process exclusions; all real filtering is in C#.
    #>
    param([int[]]$EventIds = @(4663), [string[]]$ExcludeProcess = @(), [int64]$AfterRecordId = 0, [int]$MaxAgeMs = 0)
    $ids = ($EventIds | ForEach-Object { "EventID=$([int]$_)" }) -join ' or '
    $sys = "($ids)"
    if ($AfterRecordId -gt 0) { $sys += " and (EventRecordID > $AfterRecordId)" }
    if ($MaxAgeMs -gt 0) { $sys += " and TimeCreated[timediff(@SystemTime) <= $MaxAgeMs]" }
    $q = "*[System[$sys]"
    $n = 0
    foreach ($p in @($ExcludeProcess)) {
        if (-not $p -or $n -ge 5) { continue }
        if ($p.Contains("'") -and $p.Contains('"')) { continue }     # no escaping in XPath 1.0 literals
        $lit = if ($p.Contains("'")) { '"' + $p + '"' } else { "'" + $p + "'" }
        $q += " and EventData[Data[@Name='ProcessName']!=$lit]"
        $n++
    }
    return $q + ']'
}

function Get-STHeartbeatPath { Join-Path (Get-STPaths).Data 'heartbeat.json' }

function New-STHeartbeat {
    param([Parameter(Mandatory)]$Pump, $Warmer, [string]$Mode, [datetime]$StartedUtc)
    $p = [Diagnostics.Process]::GetCurrentProcess()
    [pscustomobject][ordered]@{
        pid = $PID; mode = $Mode
        startedUtc = $StartedUtc.ToString('o'); utc = [datetime]::UtcNow.ToString('o')
        workingSetMB = [math]::Round($p.WorkingSet64 / 1MB, 1); privateMB = [math]::Round($p.PrivateMemorySize64 / 1MB, 1)
        handles = $p.HandleCount; threads = $p.Threads.Count
        received = $Pump.Received; dropped = $Pump.Dropped; allowed = $Pump.Allowed; enqueued = $Pump.Enqueued
        overflow = $Pump.Overflow; errors = $Pump.Errors; verified = $Pump.Verified; verifyFailed = $Pump.VerifyFailed
        suspends = $Pump.Suspends; pending = $Pump.PendingVerifications; queue = $Pump.Queue.Count
        lastRecordId = $Pump.LastRecordId; lastError = $Pump.LastError
        targets = $Pump.Filter.TargetCount; principals = $Pump.Filter.PrincipalCount; sigCache = $Pump.Filter.Cache.Count
        warmRoots = $(if ($Warmer) { $Warmer.WatchCount } else { 0 }); warmed = $(if ($Warmer) { $Warmer.Warmed } else { 0 })
    }
}

Export-ModuleMember -Function New-STFilter, Get-STXPathExclusions, New-STWatcherXPath, Get-STHeartbeatPath, New-STHeartbeat
