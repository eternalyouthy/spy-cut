<#
.SYNOPSIS
    Sandbox only: every 30 s, writes a NEW small file with the watcher's state, so an online sandbox
    (which keeps files as they are created, not later rewrites) shows whether SpyCut was alive and what it
    saw while the sample ran. Registered by sandbox-install.ps1 as a SYSTEM task; never part of a real install.

    Output: %ProgramData%\SpyCut-sandbox\diag\diag-<yyyyMMdd-HHmmss>.txt
#>
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$root = Join-Path $env:ProgramData 'SpyCut'
$out = Join-Path $env:ProgramData 'SpyCut-sandbox\diag'
if (-not (Test-Path -LiteralPath $out)) { New-Item -ItemType Directory -Path $out -Force | Out-Null }

function Get-Json([string]$p) { try { if (Test-Path -LiteralPath $p) { return (Get-Content -LiteralPath $p -Raw -ErrorAction Stop | ConvertFrom-Json) } } catch { } return $null }
function Get-P($o, [string]$n) { if ($o -and $o.PSObject.Properties[$n]) { return $o.$n } return $null }

$seq = 0
while ($true) {
    $seq++
    $now = [datetime]::UtcNow
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("utc        $($now.ToString('o'))   sample $seq")
    try {
        $t = Get-ScheduledTask -TaskPath '\SpyCut\' -ErrorAction Stop | ForEach-Object { "$($_.TaskName)=$($_.State)" }
        $lines.Add("tasks      $($t -join ' ')")
    } catch { $lines.Add("tasks      error: $($_.Exception.Message)") }

    $hb = Get-Json (Join-Path $root 'data\heartbeat.json')
    if ($hb) {
        $hbPid = Get-P $hb 'pid'
        $alive = $false
        try { $alive = [bool](Get-Process -Id ([int]$hbPid) -ErrorAction Stop) } catch { }
        $age = $null
        try { $age = [math]::Round(($now - [datetime]::Parse([string](Get-P $hb 'utc'), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()).TotalSeconds) } catch { }
        $lines.Add("watcher    pid $hbPid alive=$alive mode=$(Get-P $hb 'mode') started=$(Get-P $hb 'startedUtc') heartbeatAge=${age}s privateMB=$(Get-P $hb 'privateMB')")
        $lines.Add("events     received=$(Get-P $hb 'received') 4663=$(Get-P $hb 'received4663') 4688=$(Get-P $hb 'received4688') dropped=$(Get-P $hb 'dropped') allowed=$(Get-P $hb 'allowed') enqueued=$(Get-P $hb 'enqueued') overflow=$(Get-P $hb 'overflow') errors=$(Get-P $hb 'errors') lastRecordId=$(Get-P $hb 'lastRecordId')")
        $lines.Add("response   responses=$(Get-P $hb 'responses') kills=$(Get-P $hb 'kills') lockdown=$(Get-P $hb 'lockdownActive') hotlist=$(Get-P $hb 'hotlist') relaunches=$(Get-P $hb 'relaunches') suspends=$(Get-P $hb 'suspends') verified=$(Get-P $hb 'verified') verifyFailed=$(Get-P $hb 'verifyFailed')")
        $lines.Add("config     targets=$(Get-P $hb 'targets') principals=$(Get-P $hb 'principals') procMap=$(Get-P $hb 'procMap') lastError=$(Get-P $hb 'lastError') backlogError=$(Get-P $hb 'backlogError')")
    } else { $lines.Add('watcher    no heartbeat.json') }

    try {
        $ps = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction Stop | ForEach-Object { if ([string]$_.CommandLine -match 'SpyCut\\app\\src\\(Watcher|Watchdog)\.ps1') { "$($Matches[1])=$($_.ProcessId)" } })
        $lines.Add("processes  $($ps -join ' ')")
    } catch { }

    $reports = @(Get-ChildItem -LiteralPath (Join-Path $root 'reports') -Recurse -File -Filter '*.txt' -ErrorAction SilentlyContinue)
    $lines.Add("reports    $($reports.Count)$(if ($reports.Count) { ': ' + (($reports | Sort-Object LastWriteTimeUtc | Select-Object -Last 3 | ForEach-Object Name) -join ', ') })")
    try {
        $tail = @(Get-Content -LiteralPath (Join-Path $root 'logs\spycut.log') -Tail 8 -ErrorAction Stop)
        $lines.Add('log tail:'); foreach ($l in $tail) { $lines.Add("  $l") }
    } catch { $lines.Add("log        unreadable: $($_.Exception.Message)") }

    try { [IO.File]::WriteAllLines((Join-Path $out ('diag-{0}.txt' -f $now.ToString('yyyyMMdd-HHmmss'))), $lines.ToArray()) } catch { }
    Start-Sleep -Seconds 30
}
