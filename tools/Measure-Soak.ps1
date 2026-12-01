<#
.SYNOPSIS
    Soak measurement: samples the watcher heartbeat (memory, handles, event counters) and
    summarizes it for the README measurements table.

.DESCRIPTION
    Run elevated (the heartbeat lives in the admin-only install folder) while SpyCut runs and
    you use the PC normally. Every -IntervalMinutes it appends one row to a CSV (default
    %TEMP%, never the repository). -Summarize prints, from that CSV:
      * watcher private memory: first / last / max, and growth per hour
      * handle count first / last
      * 4663 and 4688 events per minute (summed per watcher process, so restarts don't skew it)
      * watcher restarts (the watchdog's planned 24 h restart shows up here)
    The summary contains numbers only, no paths or names, so it can go into the README.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\tools\Measure-Soak.ps1 -Hours 48
    powershell -ExecutionPolicy Bypass -File .\tools\Measure-Soak.ps1 -Summarize
#>
[CmdletBinding()]
param(
    [ValidateRange(0.01, 336)][double]$Hours = 48,
    [ValidateRange(0.1, 120)][double]$IntervalMinutes = 5,
    [string]$Csv = (Join-Path ([IO.Path]::GetTempPath()) 'spycut-soak.csv'),
    [switch]$Summarize
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:Columns = 'utc', 'pid', 'privateMB', 'workingSetMB', 'handles', 'threads', 'received', 'received4663', 'received4688', 'dropped', 'queue', 'errors'

function ConvertTo-SoakRow($Heartbeat) {
    $o = [ordered]@{}
    foreach ($c in $script:Columns) { $o[$c] = if ($Heartbeat.PSObject.Properties[$c]) { $Heartbeat.$c } else { $null } }
    return [pscustomobject]$o
}

function Get-SoakSummary {
    <# Pure: rows (utc, pid, privateMB, handles, received4663, received4688, ...) -> summary numbers. #>
    param([object[]]$Rows)
    $r = @($Rows | Where-Object { $_ -and $_.utc } | Sort-Object { [datetime]::Parse([string]$_.utc, $null, 'RoundtripKind') })
    if ($r.Count -lt 2) { return $null }
    $t0 = [datetime]::Parse([string]$r[0].utc, $null, 'RoundtripKind'); $t1 = [datetime]::Parse([string]$r[-1].utc, $null, 'RoundtripKind')
    $hours = ($t1 - $t0).TotalHours
    $mem = @($r | ForEach-Object { [double]$_.privateMB })
    # Event rates: counters restart with each watcher process, so sum the growth per pid.
    $e63 = 0.0; $e88 = 0.0; $restarts = 0
    for ($i = 1; $i -lt $r.Count; $i++) {
        if ([string]$r[$i].pid -ne [string]$r[$i - 1].pid) { $restarts++; $e63 += [double]$r[$i].received4663; $e88 += [double]$r[$i].received4688; continue }
        $e63 += [math]::Max(0, [double]$r[$i].received4663 - [double]$r[$i - 1].received4663)
        $e88 += [math]::Max(0, [double]$r[$i].received4688 - [double]$r[$i - 1].received4688)
    }
    # Memory growth: least-squares slope over the samples of the LAST watcher process (a restart resets memory).
    $lastPid = [string]$r[-1].pid
    $seg = @($r | Where-Object { [string]$_.pid -eq $lastPid })
    $slope = $null
    if ($seg.Count -ge 3) {
        $xs = @($seg | ForEach-Object { ([datetime]::Parse([string]$_.utc, $null, 'RoundtripKind') - $t0).TotalHours }); $ys = @($seg | ForEach-Object { [double]$_.privateMB })
        $mx = ($xs | Measure-Object -Average).Average; $my = ($ys | Measure-Object -Average).Average
        $num = 0.0; $den = 0.0
        for ($i = 0; $i -lt $xs.Count; $i++) { $num += ($xs[$i] - $mx) * ($ys[$i] - $my); $den += ($xs[$i] - $mx) * ($xs[$i] - $mx) }
        if ($den -gt 0) { $slope = [math]::Round($num / $den, 2) }
    }
    $minutes = [math]::Max(1e-9, ($t1 - $t0).TotalMinutes)
    [pscustomobject][ordered]@{
        hours = [math]::Round($hours, 1); samples = $r.Count; restarts = $restarts
        privateMBFirst = $mem[0]; privateMBLast = $mem[-1]; privateMBMax = ($mem | Measure-Object -Maximum).Maximum
        privateMBPerHour = $slope
        handlesFirst = [int]$r[0].handles; handlesLast = [int]$r[-1].handles
        events4663PerMin = [math]::Round($e63 / $minutes, 2); events4688PerMin = [math]::Round($e88 / $minutes, 2)
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }      # dot-sourced by tests

if ($Summarize) {
    if (-not (Test-Path -LiteralPath $Csv)) { throw "No samples yet: $Csv" }
    $s = Get-SoakSummary -Rows @(Import-Csv -LiteralPath $Csv)
    if (-not $s) { throw 'Need at least two samples.' }
    $s | Format-List
    Write-Host ("README: watcher RAM {0} -> {1} MB over {2} h (max {3} MB, last process {4} MB/h); 4663 {5}/min, 4688 {6}/min" -f
        $s.privateMBFirst, $s.privateMBLast, $s.hours, $s.privateMBMax, $s.privateMBPerHour, $s.events4663PerMin, $s.events4688PerMin)
    return
}

$p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $p.IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544')) { throw 'Run elevated: the heartbeat is in the admin-only install folder.' }
$pd = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$hbPath = Join-Path $pd 'SpyCut\data\heartbeat.json'
if (-not (Test-Path -LiteralPath $hbPath)) { throw 'No watcher heartbeat: is SpyCut installed and running?' }
$repo = Split-Path -Parent $PSScriptRoot
if ([IO.Path]::GetFullPath($Csv).StartsWith([IO.Path]::GetFullPath($repo) + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Refusing to write measurements into the repository.' }

$end = [datetime]::UtcNow.AddHours($Hours)
Write-Host "Sampling every $IntervalMinutes min until $($end.ToLocalTime()) into $Csv (Ctrl+C stops; -Summarize any time)."
$lastUtc = $null
while ([datetime]::UtcNow -lt $end) {
    try {
        $hb = [IO.File]::ReadAllText($hbPath) | ConvertFrom-Json
        if ([string]$hb.utc -ne $lastUtc) {
            ConvertTo-SoakRow $hb | Export-Csv -LiteralPath $Csv -Append -NoTypeInformation
            $lastUtc = [string]$hb.utc
            Write-Host ("{0:HH:mm}  pid {1}  {2} MB private  {3} handles  4663 {4}" -f (Get-Date), $hb.pid, $hb.privateMB, $hb.handles, $hb.received4663)
        }
    } catch { Write-Host "  sample failed: $($_.Exception.Message)" -ForegroundColor Yellow }
    Start-Sleep -Seconds ([int]($IntervalMinutes * 60))
}
Write-Host 'Done. Summary:'
Get-SoakSummary -Rows @(Import-Csv -LiteralPath $Csv) | Format-List
