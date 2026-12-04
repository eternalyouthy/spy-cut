<#
.SYNOPSIS
    Sandbox only: records the VM's network traffic with the built-in pktmon from before SpyCut is installed
    and, after every SpyCut incident, writes what left the machine between the first credential read and
    the network lockdown (per second, per connection, per process). Registered by sandbox-install.ps1 as a
    SYSTEM task; never part of a real install.

.DESCRIPTION
    Output in %ProgramData%\SpyCut-sandbox\netcap. Online sandboxes keep files as they are created (not later
    rewrites), so everything is written as NEW files:
      capture-<n>-<stamp>.pcapng   raw traffic of one capture segment (Wireshark)
      netsummary-<stamp>-<why>.txt analysis over all segments so far (incident windows, timeline, connections)
      netcap-<stamp>.log           this script's own log

    pktmon has one session and its file is readable only after `pktmon stop`, so the capture is cut into
    segments: 15 s after each lockdown (to also catch what happens right after the cut) and every
    -RotateSeconds. Each cut leaves a gap of well under a second; gaps are listed in the summary.
    A TCP/UDP table poller (every -PollMs) maps connections to processes, also for processes SpyCut kills.
    TLS is not decrypted: commodity stealers (Go, WinHTTP) do not honour SSLKEYLOGFILE. Byte counts are
    enough to tell whether a file of a given size can have left.
#>
[CmdletBinding()]
param([int]$RotateSeconds = 90, [int]$AfterLockdownSeconds = 15, [int]$PollMs = 200)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$out = Join-Path $env:ProgramData 'SpyCut-sandbox\netcap'
$reportsDir = Join-Path $env:ProgramData 'SpyCut\reports'
$stateFile = Join-Path $env:ProgramData 'SpyCut\data\state.json'
$pktmon = Join-Path $env:SystemRoot 'System32\PktMon.exe'
if (-not (Test-Path -LiteralPath $out)) { New-Item -ItemType Directory -Path $out -Force | Out-Null }
$logFile = Join-Path $out ('netcap-{0}.log' -f [datetime]::Now.ToString('yyyyMMdd-HHmmss'))
function Write-Log([string]$m) { try { [IO.File]::AppendAllText($logFile, ('{0}  {1}{2}' -f [datetime]::Now.ToString('yyyy-MM-dd HH:mm:ss.fff'), $m, [Environment]::NewLine)) } catch { } }
function Get-Stamp { [datetime]::Now.ToString('yyyyMMdd-HHmmss') }

try { Add-Type -Path (Join-Path $PSScriptRoot 'NetCap.cs') -ReferencedAssemblies System.Core -ErrorAction Stop }
catch { Write-Log "compile failed: $($_.Exception.Message)"; throw }

function Invoke-Pktmon([string[]]$Arguments) {
    $o = (& $pktmon @Arguments 2>&1 | Out-String).Trim()
    return [pscustomobject]@{ Code = $LASTEXITCODE; Out = $o }
}

# ------------------------------------------------------------------ capture segments
$script:segIndex = @(Get-ChildItem -LiteralPath $out -Filter 'capture-*.pcapng' -File -ErrorAction SilentlyContinue).Count
$script:segFile = $null
$gaps = New-Object 'System.Collections.Generic.List[SpyCutSandbox.Gap]'
$startFile = Join-Path $out 'capture-start.txt'

function Start-Segment {
    $script:segIndex++
    $f = Join-Path $out ('seg-{0:D4}-{1}.etl' -f $script:segIndex, (Get-Stamp))
    # Newest syntax first; older Windows 10 builds lack --type.
    $variants = @(
        @('start', '--capture', '--comp', 'nics', '--type', 'flow', '--pkt-size', '0', '--file-name', $f, '--file-size', '1024', '--log-mode', 'circular'),
        @('start', '--capture', '--comp', 'nics', '--pkt-size', '0', '--file-name', $f, '--file-size', '1024', '--log-mode', 'circular'),
        @('start', '--etw', '--comp', 'nics', '--pkt-size', '0', '--file-name', $f, '--file-size', '1024'))
    foreach ($v in $variants) {
        $r = Invoke-Pktmon $v
        if ($r.Code -eq 0) { $script:segFile = $f; Write-Log "capture started: $([IO.Path]::GetFileName($f)) ($($v -join ' '))"; return $true }
        Write-Log "pktmon $($v[1]) failed ($($r.Code)): $($r.Out)"
    }
    $script:segFile = $null
    return $false
}

function Convert-Etl([string]$Etl) {
    if (-not $Etl -or -not (Test-Path -LiteralPath $Etl)) { return }
    $name = [IO.Path]::GetFileNameWithoutExtension($Etl) -replace '^seg-', 'capture-'
    $pcap = Join-Path $out "$name.pcapng"
    $r = Invoke-Pktmon @('etl2pcap', $Etl, '--out', $pcap)
    if ($r.Code -eq 0 -and (Test-Path -LiteralPath $pcap)) {
        Write-Log "converted $([IO.Path]::GetFileName($Etl)) -> $([IO.Path]::GetFileName($pcap)) ($((Get-Item -LiteralPath $pcap).Length) bytes)"
        Remove-Item -LiteralPath $Etl -Force -ErrorAction SilentlyContinue
    } else { Write-Log "etl2pcap failed ($($r.Code)) for $([IO.Path]::GetFileName($Etl)): $($r.Out)" }
}

# ------------------------------------------------------------------ SpyCut incidents -> markers
$script:reportCache = @{}
function ConvertTo-Utc($v) {
    if ($null -eq $v -or "$v" -eq '') { return $null }
    if ($v -is [datetime]) { return $v.ToUniversalTime() }
    try { return [datetime]::Parse([string]$v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } catch { return $null }
}
function Get-P($o, [string]$n) { if ($o -and $o.PSObject.Properties[$n]) { return $o.$n } return $null }

function Get-Markers {
    $markers = New-Object 'System.Collections.Generic.List[SpyCutSandbox.Marker]'
    $files = New-Object 'System.Collections.Generic.List[string]'
    $add = { param($utc, $kind, $text, $inc) if ($utc) { $m = New-Object SpyCutSandbox.Marker; $m.Utc = $utc; $m.Kind = $kind; $m.Text = $text; $m.Incident = $inc; $markers.Add($m) } }
    $locked = @{}
    foreach ($j in @(Get-ChildItem -LiteralPath $reportsDir -Filter 'SpyCut_ALERT_*.json' -File -ErrorAction SilentlyContinue)) {
        $c = $script:reportCache[$j.FullName]
        if (-not $c -or $c.Stamp -ne $j.LastWriteTimeUtc) {
            try { $c = @{ Stamp = $j.LastWriteTimeUtc; Data = ([IO.File]::ReadAllText($j.FullName) | ConvertFrom-Json) } } catch { continue }
            $script:reportCache[$j.FullName] = $c
        }
        $i = $c.Data
        $id = [string](Get-P $i 'id'); if (-not $id) { $id = $j.BaseName }
        $proc = Get-P $i 'process'
        $img = [string](Get-P $proc 'image'); $leaf = if ($img) { [IO.Path]::GetFileName($img) } else { '?' }
        foreach ($e in @(Get-P $i 'events')) {
            if (-not $e) { continue }
            $obj = [string](Get-P $e 'object')
            & $add (ConvertTo-Utc (Get-P $e 'timeUtc')) 'read' "PID $(Get-P $e 'pid') ($leaf) read $obj" $id
            if ($obj -and -not $files.Contains($obj) -and (Test-Path -LiteralPath $obj -PathType Leaf)) { $files.Add($obj) }
        }
        foreach ($x in @(Get-P $i 'relaunches')) { if ($x) { & $add (ConvertTo-Utc (Get-P $x 'timeUtc')) 'relaunch' "PID $(Get-P $x 'pid') $(Get-P $x 'image')" $id } }
        foreach ($a in @(Get-P $i 'actions')) {
            if (-not $a) { continue }
            $act = [string](Get-P $a 'action'); $res = [string](Get-P $a 'result')
            $isLock = ($act -eq 'lock down network' -or $act -eq 'disable adapters') -and $res -like 'ok*'
            if ($isLock) { $locked[$id] = $true }
            & $add (ConvertTo-Utc (Get-P $a 'utc')) $(if ($isLock) { 'lockdown' } else { 'action' }) "$act`: $res" $id
        }
    }
    # Fallback: the lockdown recorded in state.json, if no report carries it.
    try {
        if (Test-Path -LiteralPath $stateFile) {
            $st = [IO.File]::ReadAllText($stateFile) | ConvertFrom-Json
            $ld = Get-P $st 'lockdown'
            if ($ld -and (Get-P $ld 'active')) {
                $inc = [string](Get-P $ld 'incidentId')
                if ($inc -and -not $locked[$inc]) { & $add (ConvertTo-Utc (Get-P $ld 'startedUtc')) 'lockdown' "state.json lockdown ($(Get-P $ld 'method'))" $inc }
            }
        }
    } catch { }
    return [pscustomobject]@{ Markers = $markers; Files = $files }
}

# ------------------------------------------------------------------ summary
$localSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
function Update-LocalAddresses {
    try {
        foreach ($n in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($n.NetworkInterfaceType -eq 'Loopback') { continue }
            foreach ($u in $n.GetIPProperties().UnicastAddresses) { [void]$localSet.Add($u.Address.ToString() -replace '%\d+$', '') }
        }
    } catch { }
}

function Write-Summary([string]$Why) {
    try {
        $a = New-Object SpyCutSandbox.Analyzer
        foreach ($l in $localSet) { [void]$a.LocalAddresses.Add($l) }
        foreach ($p in @(Get-ChildItem -LiteralPath $out -Filter 'capture-*.pcapng' -File | Sort-Object Name)) { $a.AddPcap($p.FullName) }
        $m = Get-Markers
        $a.Markers.AddRange($m.Markers); $a.Files.AddRange($m.Files); $a.Gaps.AddRange($gaps)
        $a.Owners = $poller
        try { $a.CaptureStartUtc = (ConvertTo-Utc ([IO.File]::ReadAllText($startFile).Trim())) } catch { }
        $f = Join-Path $out ('netsummary-{0}-{1}.txt' -f (Get-Stamp), $Why)
        [IO.File]::WriteAllText($f, $a.Report())
        Write-Log "summary $([IO.Path]::GetFileName($f)): $($a.Packets) packets, $($a.Connections) connections"
    } catch { Write-Log "summary failed: $($_.Exception.Message)" }
    try { $poller.Save((Join-Path $out 'owners.tsv')) } catch { }
}

function Invoke-Checkpoint([string]$Why) {
    $t0 = [datetime]::UtcNow
    [void](Invoke-Pktmon @('stop'))
    $prev = $script:segFile
    $ok = Start-Segment
    $g = New-Object SpyCutSandbox.Gap; $g.FromUtc = $t0; $g.ToUtc = [datetime]::UtcNow; $gaps.Add($g)
    Write-Log "checkpoint ($Why): gap $([math]::Round(($g.ToUtc - $g.FromUtc).TotalMilliseconds)) ms, capture running: $ok"
    Convert-Etl $prev
    Write-Summary $Why
}

# ------------------------------------------------------------------ main
Write-Log "netcap starting (PID $PID, rotate ${RotateSeconds}s, after-lockdown ${AfterLockdownSeconds}s)"
$poller = New-Object SpyCutSandbox.Poller
try { $poller.Load((Join-Path $out 'owners.tsv')) } catch { }
Update-LocalAddresses

# A previous run (before a reboot) may have left a session and unconverted segments.
[void](Invoke-Pktmon @('stop'))
[void](Invoke-Pktmon @('filter', 'remove'))
foreach ($e in @(Get-ChildItem -LiteralPath $out -Filter 'seg-*.etl' -File -ErrorAction SilentlyContinue)) { Convert-Etl $e.FullName }

$started = Start-Segment
if ($started -and -not (Test-Path -LiteralPath $startFile)) { [IO.File]::WriteAllText($startFile, [datetime]::UtcNow.ToString('o')) }
# Tells sandbox-install.ps1 that the capture runs (a new file per start).
[IO.File]::WriteAllText((Join-Path $out ('started-{0}.txt' -f (Get-Stamp))), $(if ($started) { "capture running: $([IO.Path]::GetFileName($script:segFile))" } else { 'CAPTURE FAILED: see the netcap log' }))

$lastRotate = [datetime]::UtcNow
$lastCheck = [datetime]::MinValue
$lastAddr = [datetime]::UtcNow
$done = @{}
while ($true) {
    $poller.Poll()
    $now = [datetime]::UtcNow
    if (($now - $lastAddr).TotalSeconds -ge 5) { Update-LocalAddresses; $lastAddr = $now }
    if (($now - $lastCheck).TotalSeconds -ge 1) {
        $lastCheck = $now
        $why = $null
        $m = (Get-Markers).Markers
        $readOpen = $false
        foreach ($g in @($m | Where-Object { $_.Incident } | Group-Object Incident)) {
            $lock = @($g.Group | Where-Object { $_.Kind -eq 'lockdown' } | Sort-Object Utc | Select-Object -First 1)
            $key = $g.Name + $(if ($lock.Count) { '|L' } else { '|R' })
            $at = if ($lock.Count) { $lock[0].Utc } else { ($g.Group | Sort-Object Utc | Select-Object -First 1).Utc }
            if ($done[$key]) { continue }
            if ($now -ge $at.AddSeconds($AfterLockdownSeconds)) { $done[$key] = $true; $why = 'incident' }
            elseif (-not $lock.Count) { $readOpen = $true }
        }
        # Never cut the capture while an incident without lockdown is still inside its window.
        if (-not $why -and -not $readOpen -and ($now - $lastRotate).TotalSeconds -ge $RotateSeconds) { $why = 'periodic' }
        if ($why) {
            Invoke-Checkpoint $why
            $lastRotate = [datetime]::UtcNow
            if (-not $script:segFile) { Start-Sleep -Seconds 5; [void](Start-Segment) }
        }
    }
    Start-Sleep -Milliseconds $PollMs
}
