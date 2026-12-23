<#
.SYNOPSIS
    Field test: SpyCut on your own PC, in Test mode, for about 48 hours of normal use. Collects
    health samples, runs a harmless self-check ("probe") every few hours, and writes a report
    that lists every problem it found.

.DESCRIPTION
    Test mode means SpyCut only REPORTS: nothing is killed, the network is never cut, nothing is
    quarantined. What you will see: a report behind the 'SpyCut reports' Desktop shortcut and a message box for every detection,
    including the probes (they are named "spycut-probe.exe"). Everything else you notice is a
    finding: write it down.

    -Start    (elevated, after install.ps1 in Test mode)
              * creates %ProgramData%\SpyCut-FieldTest (SYSTEM + Administrators only); everything
                this test collects stays there, never in the repository;
              * builds the probe (a tiny unsigned program, like tests\sim uses) in the logged-on
                user's temp folder;
              * registers two tasks in \SpyCut-FieldTest\:
                  Sample  SYSTEM, every -SampleMinutes and at startup: one health sample;
                  Probe   the logged-on user, at logon (+5 min) and every -ProbeEveryHours: the probe
                          reads 4 KB of one armed file (e.g. Chrome "Login Data") once, locally, like a
                          stealer would, and notes the time. SpyCut must report it;
              * runs the first probe right away and checks that it was detected.
    -Sample   (the task) one sample: watcher alive?, memory, CPU, handles, event counters, audit
              policy, armed targets, Security log size and history, the Security-log flush, new
              reports, new WARN/ERROR lines of the SpyCut log, the probe's last read.
    -Report   (elevated) takes a last sample and writes the report (text + JSON) into the data
              folder, then prints it: FAIL items, items to look at, and the numbers for the README.
    -Stop     removes the tasks and the probe; keeps the data for -Report. -Purge deletes the data.

    During the 48 h, just use the PC: browsers (an update if one comes), Telegram, Discord,
    WhatsApp, Steam, password managers, backups, Windows Update, sleep, at least one restart.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Mode Test
    powershell -ExecutionPolicy Bypass -File .\tools\FieldTest.ps1 -Start
    # ... two days later
    powershell -ExecutionPolicy Bypass -File .\tools\FieldTest.ps1 -Report
    powershell -ExecutionPolicy Bypass -File .\tools\FieldTest.ps1 -Stop
#>
[CmdletBinding(DefaultParameterSetName = 'None')]
param(
    [Parameter(ParameterSetName = 'Start', Mandatory)][switch]$Start,
    [Parameter(ParameterSetName = 'Sample', Mandatory)][switch]$Sample,
    [Parameter(ParameterSetName = 'Report', Mandatory)][switch]$Report,
    [Parameter(ParameterSetName = 'Stop', Mandatory)][switch]$Stop,
    [Parameter(ParameterSetName = 'Stop')][switch]$Purge,
    [Parameter(ParameterSetName = 'Start')][ValidateRange(1, 24)][int]$ProbeEveryHours = 8,
    [Parameter(ParameterSetName = 'Start')][ValidateRange(2, 60)][int]$SampleMinutes = 10,
    [Parameter(ParameterSetName = 'Start')][string]$ProbeTarget,
    [Parameter(ParameterSetName = 'Start')][switch]$AllowArmed,
    # CI only: no one is logged on at the console of a runner, so run the probe through an S4U logon.
    [Parameter(ParameterSetName = 'Start')][switch]$ProbeAsService
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:TaskFolder = 'SpyCut-FieldTest'
$script:ProbeName = 'spycut-probe.exe'

# ====================================================================== small helpers (pure)
function Get-FTProp($Object, [string]$Name, $Default = $null) {
    if ($null -eq $Object) { return $Default }
    if ($Object -is [hashtable]) { if ($Object.ContainsKey($Name)) { return $Object[$Name] }; return $Default }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $Default
}

function ConvertTo-FTUtc($Value) {
    if ($null -eq $Value -or [string]$Value -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    return [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
}

function Get-FTPercentile([double[]]$Values, [double]$P) {
    if (-not $Values -or $Values.Count -eq 0) { return $null }
    $s = @($Values | Sort-Object)
    return $s[[math]::Max(0.0, [int][math]::Ceiling($P * $s.Count) - 1)]
}

function ConvertTo-FTMessageKey([string]$Message) {
    <# Groups log lines that differ only in numbers, PIDs, hex values or paths in quotes. #>
    $m = $Message -replace '0x[0-9A-Fa-f]+', '0x#' -replace '\d+', '#'
    if ($m.Length -gt 160) { $m = $m.Substring(0, 160) + '...' }
    return $m
}

function Split-FTLogLines {
    <# SpyCut log lines "<time> [LEVEL] message" -> objects. Unparseable lines are skipped. #>
    param([string[]]$Lines)
    foreach ($l in $Lines) {
        if ($l -match '^(\S+) \[(DEBUG|INFO|WARN|ERROR|ALERT)\] (.*)$') {
            [pscustomobject]@{ time = $Matches[1]; level = $Matches[2]; message = $Matches[3] }
        }
    }
}

function ConvertTo-FTIncident {
    <# One SpyCut report (parsed JSON) -> the few fields the field test needs. #>
    param([Parameter(Mandatory)]$ReportJson, [string]$ProbeExe)
    $p = Get-FTProp $ReportJson 'process'
    $r = Get-FTProp $ReportJson 'response'
    $img = [string](Get-FTProp $p 'image')
    [pscustomobject][ordered]@{
        id = [string](Get-FTProp $ReportJson 'id')
        firstUtc = [string](Get-FTProp $ReportJson 'firstUtc'); detectedUtc = [string](Get-FTProp $ReportJson 'detectedUtc')
        severity = [string](Get-FTProp $ReportJson 'severity'); kind = [string](Get-FTProp $ReportJson 'kind'); mode = [string](Get-FTProp $ReportJson 'mode')
        verdict = [string](Get-FTProp $ReportJson 'verdict')
        image = $img; signature = [string](Get-FTProp $p 'signature'); parentImage = [string](Get-FTProp $p 'parentImage')
        targets = @(Get-FTProp $ReportJson 'targets' @()); eventCount = [int](Get-FTProp $ReportJson 'eventCount' 0)
        isProbe = [bool]($ProbeExe -and [string]::Equals($img, $ProbeExe, [StringComparison]::OrdinalIgnoreCase))
        eventUtc = [string](Get-FTProp $r 'eventUtc'); startUtc = [string](Get-FTProp $r 'startUtc')
        eventToReceiveMs = Get-FTProp $r 'eventToReceiveMs'; receiveToStartMs = Get-FTProp $r 'receiveToStartMs'
        live = [bool](Get-FTProp $ReportJson 'liveDetection' $true)
        desktopCopies = @(@(Get-FTProp $ReportJson 'desktopCopies' @()) | ForEach-Object { [string](Get-FTProp $_ 'path') } | Where-Object { $_ })
    }
}

function ConvertFrom-FTProbeLog {
    <# Probe log text -> UTC ticks (Int64), sorted, unique; anything that is not a plausible tick count is ignored. #>
    param([AllowNull()][string]$Text)
    if (-not $Text) { return @() }
    $min = [datetime]::new(2020, 1, 1).Ticks; $max = [datetime]::new(2100, 1, 1).Ticks
    $out = foreach ($l in ($Text -split "`r?`n")) {
        $v = 0L
        if ([int64]::TryParse($l.Trim(), [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$v) -and $v -gt $min -and $v -lt $max) { $v }
    }
    return @($out | Sort-Object -Unique)
}

function Read-FTSmallText([string]$Path, [int]$MaxBytes) {
    $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try { $n = [int][math]::Min($fs.Length, $MaxBytes); $b = New-Object byte[] $n; $r = $fs.Read($b, 0, $n); return [Text.Encoding]::ASCII.GetString($b, 0, $r) }
    finally { $fs.Dispose() }
}

function Test-FTReparseChain([string]$Path) {
    <# True if the path or any of its parents is a junction / symbolic link (never delete through one). #>
    $p = $Path
    while ($p) {
        try { if (([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint)) { return $true } } catch { }
        $parent = [IO.Path]::GetDirectoryName($p); if ($parent -eq $p) { break }; $p = $parent
    }
    return $false
}

function Remove-FTProbeDir([string]$Dir) {
    <# Deletes only the probe's own files, then the folder if it is empty; never recurses, never through a junction. #>
    if (-not $Dir -or -not ([IO.Path]::GetFileName($Dir)).Equals('spycut-probe', [StringComparison]::OrdinalIgnoreCase)) { return }
    if (-not [IO.Directory]::Exists($Dir)) { return }
    if (Test-FTReparseChain $Dir) { Write-Host "Not deleting $Dir`: it is (or lies behind) a junction or symbolic link." -ForegroundColor Yellow; return }
    foreach ($n in $script:ProbeName, 'last-read.txt', 'reads.log') {
        $f = Join-Path $Dir $n
        if ([IO.File]::Exists($f) -and -not ([IO.File]::GetAttributes($f) -band [IO.FileAttributes]::ReparsePoint)) { [IO.File]::Delete($f) }
    }
    try { [IO.Directory]::Delete($Dir, $false) } catch { Write-Host "Left $Dir (it holds other files)." -ForegroundColor Yellow }
}

function Get-FTMemorySlope {
    <# Least-squares MB/hour over samples of one watcher process. $null with fewer than 3 samples or < 1 h. #>
    param([object[]]$Rows)
    $r = @($Rows | Where-Object { $null -ne (Get-FTProp $_ 'privateMB') })
    if ($r.Count -lt 3) { return $null }
    $t0 = ConvertTo-FTUtc $r[0].utc
    $xs = @($r | ForEach-Object { ((ConvertTo-FTUtc $_.utc) - $t0).TotalHours }); $ys = @($r | ForEach-Object { [double]$_.privateMB })
    if (($xs[-1] - $xs[0]) -lt 1) { return $null }
    $mx = ($xs | Measure-Object -Average).Average; $my = ($ys | Measure-Object -Average).Average
    $num = 0.0; $den = 0.0
    for ($i = 0; $i -lt $xs.Count; $i++) { $num += ($xs[$i] - $mx) * ($ys[$i] - $my); $den += ($xs[$i] - $mx) * ($xs[$i] - $mx) }
    if ($den -le 0) { return $null }
    return [math]::Round($num / $den, 3)
}

function Get-FTSummary {
    <#
        Pure: samples, probe reads, incidents and log lines -> numbers, FAIL items and items to look
        at. Everything the report prints comes from here, so tests can feed it synthetic data.
    #>
    param([object[]]$Samples = @(), [object[]]$Probes = @(), [object[]]$Incidents = @(), [object[]]$LogLines = @(),
          [int]$SampleMinutes = 10, [datetime]$NowUtc = [datetime]::UtcNow)
    $fail = New-Object Collections.Generic.List[string]
    $look = New-Object Collections.Generic.List[string]
    $S = @($Samples | Where-Object { $_ -and (Get-FTProp $_ 'utc') } | Sort-Object { ConvertTo-FTUtc $_.utc })
    $n = [ordered]@{}
    if ($S.Count -eq 0) {
        $fail.Add('No samples at all: the Sample task never ran (check Task Scheduler > SpyCut-FieldTest).')
        return [pscustomobject]@{ numbers = [pscustomobject]$n; fail = @($fail); look = @($look); falsePositives = @(); probes = @(); logGroups = @() }
    }
    $t0 = ConvertTo-FTUtc $S[0].utc; $t1 = ConvertTo-FTUtc $S[-1].utc
    $n.hours = [math]::Round(($t1 - $t0).TotalHours, 1)
    $n.samples = $S.Count
    $n.expectedSamples = [int][math]::Floor(($t1 - $t0).TotalMinutes / [math]::Max(1, $SampleMinutes)) + 1
    $boots = @($S | ForEach-Object { [string](Get-FTProp $_ 'bootUtc') } | Where-Object { $_ } | Select-Object -Unique)
    $n.restartsOfWindows = [math]::Max(0.0, $boots.Count - 1)

    $inst = @($S | Where-Object { Get-FTProp $_ 'installed' $true })
    $notInst = $S.Count - $inst.Count
    if ($notInst -gt 0) { $look.Add("$notInst sample(s) found SpyCut not installed (uninstalled during the test?).") }

    # ---- watcher alive, restarts
    $dead = @($inst | Where-Object { -not (Get-FTProp $_ 'watcherAlive' $false) })
    $n.watcherDownSamples = $dead.Count
    if ($dead.Count) { $fail.Add("Watcher not running in $($dead.Count) of $($inst.Count) sample(s) (first at $([string]$dead[0].utc)).") }
    # A gap much longer than the sample interval means the PC slept or was off (the task did not run).
    $gapSec = 3 * [math]::Max(1, $SampleMinutes) * 60
    $wr = 0; $unexpected = 0; $afterGap = 0
    for ($i = 1; $i -lt $inst.Count; $i++) {
        $a = $inst[$i - 1]; $b = $inst[$i]
        if (-not (Get-FTProp $a 'pid') -or -not (Get-FTProp $b 'pid')) { continue }
        if ([string]$a.pid -ne [string]$b.pid) {
            $wr++
            $sameBoot = [string](Get-FTProp $a 'bootUtc') -eq [string](Get-FTProp $b 'bootUtc')
            $upHours = [double](Get-FTProp $a 'watcherUpHours' 0)
            $gap = ((ConvertTo-FTUtc $b.utc) - (ConvertTo-FTUtc $a.utc)).TotalSeconds -gt $gapSec
            if ($sameBoot -and $upHours -lt 23) { if ($gap) { $afterGap++ } else { $unexpected++ } }
        }
    }
    $n.watcherRestarts = $wr; $n.watcherRestartsUnexpected = $unexpected; $n.watcherRestartsAfterSleep = $afterGap
    if ($unexpected) { $look.Add("$unexpected watcher restart(s) before the planned 24 h restart and without a Windows restart: look for ERROR lines and tamper reports around then.") }
    if ($afterGap) { $look.Add("$afterGap watcher restart(s) right after the PC slept or was off: the watchdog restarted a watcher whose heartbeat was old after the resume (fixed in later builds; check the SpyCut log).") }

    # ---- memory / handles / CPU, per watcher process
    $alive = @($inst | Where-Object { (Get-FTProp $_ 'watcherAlive' $false) -and $null -ne (Get-FTProp $_ 'privateMB') })
    if ($alive.Count) {
        $mem = @($alive | ForEach-Object { [double]$_.privateMB })
        $n.privateMBFirst = $mem[0]; $n.privateMBLast = $mem[-1]; $n.privateMBMax = ($mem | Measure-Object -Maximum).Maximum
        $byPid = @($alive | Group-Object { [string]$_.pid })
        $longest = @($byPid | Sort-Object Count -Descending)[0]
        $seg = @($longest.Group)
        $n.longestWatcherHours = [math]::Round(((ConvertTo-FTUtc $seg[-1].utc) - (ConvertTo-FTUtc $seg[0].utc)).TotalHours, 1)
        $n.privateMBPerHour = Get-FTMemorySlope -Rows $seg
        $n.handlesFirst = [int](Get-FTProp $seg[0] 'handles' 0); $n.handlesLast = [int](Get-FTProp $seg[-1] 'handles' 0)
        $n.handlesMax = (@($alive | ForEach-Object { [int](Get-FTProp $_ 'handles' 0) }) | Measure-Object -Maximum).Maximum
        if ($null -ne $n.privateMBPerHour -and $n.longestWatcherHours -ge 6 -and $n.privateMBPerHour -gt 1) {
            $look.Add("Watcher memory grows $($n.privateMBPerHour) MB/h over $($n.longestWatcherHours) h (possible leak).")
        }
        if ($n.handlesLast -gt [math]::Max(2000, 2 * [math]::Max(1, $n.handlesFirst)) -and $n.longestWatcherHours -ge 6) {
            $look.Add("Watcher handle count grew from $($n.handlesFirst) to $($n.handlesLast) (possible handle leak).")
        }
        # CPU: % of one core between consecutive samples of the same process
        $cpu = New-Object Collections.Generic.List[double]
        $e63 = 0.0; $e88 = 0.0; $mins = 0.0; $over = 0.0; $errs = 0.0
        for ($i = 1; $i -lt $alive.Count; $i++) {
            $a = $alive[$i - 1]; $b = $alive[$i]
            if ([string]$a.pid -ne [string]$b.pid) { continue }
            $dt = ((ConvertTo-FTUtc $b.utc) - (ConvertTo-FTUtc $a.utc)).TotalSeconds
            if ($dt -le 0) { continue }
            $over += [math]::Max(0.0, [double](Get-FTProp $b 'overflow' 0) - [double](Get-FTProp $a 'overflow' 0))
            $errs += [math]::Max(0.0, [double](Get-FTProp $b 'errors' 0) - [double](Get-FTProp $a 'errors' 0))
            if ($dt -gt $gapSec) { continue }          # slept in between: wall time is not active time
            $ca = Get-FTProp $a 'cpuSec'; $cb = Get-FTProp $b 'cpuSec'
            if ($null -ne $ca -and $null -ne $cb) { $cpu.Add([math]::Max(0.0, ([double]$cb - [double]$ca) / $dt * 100)) }
            $e63 += [math]::Max(0.0, [double](Get-FTProp $b 'received4663' 0) - [double](Get-FTProp $a 'received4663' 0))
            $e88 += [math]::Max(0.0, [double](Get-FTProp $b 'received4688' 0) - [double](Get-FTProp $a 'received4688' 0))
            $mins += $dt / 60
        }
        if ($cpu.Count) { $n.cpuPercentAvg = [math]::Round(($cpu | Measure-Object -Average).Average, 2); $n.cpuPercentMax = [math]::Round(($cpu | Measure-Object -Maximum).Maximum, 2) }
        # Event Log service (svchost) CPU, same intervals rule (same service process, no sleep gap)
        $ecpu = New-Object Collections.Generic.List[double]
        for ($i = 1; $i -lt $inst.Count; $i++) {
            $a = $inst[$i - 1]; $b = $inst[$i]
            if ([string](Get-FTProp $a 'eventLogPid') -ne [string](Get-FTProp $b 'eventLogPid') -or -not (Get-FTProp $a 'eventLogPid')) { continue }
            $dt = ((ConvertTo-FTUtc $b.utc) - (ConvertTo-FTUtc $a.utc)).TotalSeconds
            if ($dt -le 0 -or $dt -gt $gapSec) { continue }
            $ecpu.Add([math]::Max(0.0, ([double](Get-FTProp $b 'eventLogCpuSec' 0) - [double](Get-FTProp $a 'eventLogCpuSec' 0)) / $dt * 100))
        }
        if ($ecpu.Count) { $n.eventLogCpuPercentAvg = [math]::Round(($ecpu | Measure-Object -Average).Average, 2); $n.eventLogCpuPercentMax = [math]::Round(($ecpu | Measure-Object -Maximum).Maximum, 2) }
        # The session's loss counters are cumulative since boot: what matters is growth during the test.
        $lostGrowth = 0.0
        for ($i = 1; $i -lt $alive.Count; $i++) {
            $a = $alive[$i - 1]; $b = $alive[$i]
            if ([string](Get-FTProp $a 'bootUtc') -ne [string](Get-FTProp $b 'bootUtc')) { continue }
            $la = [double](Get-FTProp $a 'eventsLost' 0) + [double](Get-FTProp $a 'realTimeBuffersLost' 0)
            $lb = [double](Get-FTProp $b 'eventsLost' 0) + [double](Get-FTProp $b 'realTimeBuffersLost' 0)
            $lostGrowth += [math]::Max(0.0, $lb - $la)
        }
        $n.securityEventsLostDuringTest = $lostGrowth
        if ($lostGrowth -gt 0) { $fail.Add("The Security log's ETW session lost $lostGrowth event(s) or buffer(s) during the test: SpyCut may have missed reads.") }
        if ($mins -gt 0) { $n.events4663PerMin = [math]::Round($e63 / $mins, 2); $n.events4688PerMin = [math]::Round($e88 / $mins, 2) }
        $n.queueOverflows = [int]$over; $n.pumpErrors = [int]$errs
        if ($over -gt 0) { $fail.Add("$([int]$over) event(s) were dropped because a queue was full.") }
        if ($errs -gt 0) { $look.Add("$([int]$errs) event-pump error(s) (see lastError in the samples).") }
        if ($n.Contains('cpuPercentAvg') -and $n.cpuPercentAvg -gt 2) { $look.Add("Watcher CPU averages $($n.cpuPercentAvg) % of one core (expected well under 1 %).") }
    }

    # ---- audit policy, flush, Security log, SACLs, mode, lockdown
    $auditOff = @($inst | Where-Object { (Get-FTProp $_ 'auditFileSystem' $true) -eq $false -or (Get-FTProp $_ 'auditProcessCreation' $true) -eq $false })
    $n.auditOffSamples = $auditOff.Count
    if ($auditOff.Count) { $fail.Add("Audit policy found off in $($auditOff.Count) sample(s): something turned it off (the watchdog should have restored it and written a tamper report).") }
    $flushOff = @($alive | Where-Object { (Get-FTProp $_ 'flushRunning' $true) -eq $false })
    $n.flushOffSamples = $flushOff.Count
    if ($flushOff.Count) { $fail.Add("Security-log flush not running in $($flushOff.Count) sample(s): $([string](Get-FTProp $flushOff[-1] 'flushStopped' 'no reason given'))") }
    $withHist = @($inst | Where-Object { $null -ne (Get-FTProp $_ 'secLogHistoryHours') })
    if ($withHist.Count) {
        $n.securityLogMaxMB = (@($withHist | ForEach-Object { [double](Get-FTProp $_ 'secLogMaxMB' 0) }) | Measure-Object -Maximum).Maximum
        # Only meaningful once the log has filled (a log that was cleared or is still filling says nothing
        # about how much history it can hold): judge the samples taken while it was full.
        $full = @($withHist | Where-Object { [double](Get-FTProp $_ 'secLogFileMB' 0) -ge 0.9 * [double](Get-FTProp $_ 'secLogMaxMB' 1) })
        $n.securityLogFull = [bool]$full.Count
        $pool = if ($full.Count) { $full } else { $withHist }
        $n.securityLogHistoryHoursMin = [math]::Round((@($pool | ForEach-Object { [double]$_.secLogHistoryHours }) | Measure-Object -Minimum).Minimum, 1)
        if ($full.Count -and $n.securityLogHistoryHoursMin -lt 24) { $look.Add("The Security log keeps only $($n.securityLogHistoryHoursMin) h of history at $($n.securityLogMaxMB) MB: consider a larger size.") }
    }
    $loss = @($inst | ForEach-Object { [int](Get-FTProp $_ 'saclLossTotal' 0) })
    if ($loss.Count) { $n.saclReArms = [math]::Max(0.0, $loss[-1] - $loss[0]) }
    $armed = @($inst | ForEach-Object { [int](Get-FTProp $_ 'armedTargets' 0) })
    if ($armed.Count) { $n.armedTargetsFirst = $armed[0]; $n.armedTargetsLast = $armed[-1] }
    if ($armed.Count -and $armed[-1] -lt $armed[0]) { $look.Add("Armed targets dropped from $($armed[0]) to $($armed[-1]) (an app uninstalled, or arming lost?).") }
    $lock = @($inst | Where-Object { Get-FTProp $_ 'lockdownActive' $false })
    if ($lock.Count) { $fail.Add("A network lockdown was active in $($lock.Count) sample(s) although this is a Test-mode run.") }
    $modes = @($inst | ForEach-Object { [string](Get-FTProp $_ 'mode') } | Where-Object { $_ } | Select-Object -Unique)
    $n.modes = ($modes -join ', ')
    $tamper = 0; foreach ($s in $inst) { $tamper += [int](Get-FTProp $s 'newTamperReports' 0) }
    $n.tamperReports = $tamper
    if ($tamper) { $look.Add("$tamper tamper / health report(s) from the watchdog: read them (install folder, reports).") }
    $verified = 0; foreach ($s in $inst) { $verified += [int](Get-FTProp $s 'logVerifiedResumed' 0) }
    $n.updatesVerifiedAndResumed = $verified

    # ---- probes: every probe read must have a probe incident shortly after it
    $probeInc = @($Incidents | Where-Object { Get-FTProp $_ 'isProbe' $false })
    $reads = @($Probes | ForEach-Object { ConvertTo-FTUtc (Get-FTProp $_ 'readUtc') } | Where-Object { $_ } | Sort-Object -Unique)
    $prows = New-Object Collections.Generic.List[object]
    $lat = New-Object Collections.Generic.List[double]
    $used = @{}
    foreach ($rd in $reads) {
        $match = $null
        $late = $null
        foreach ($inc in $probeInc) {
            if ($used.ContainsKey($inc.id)) { continue }
            $ev = ConvertTo-FTUtc $(if (Get-FTProp $inc 'eventUtc') { $inc.eventUtc } else { $inc.firstUtc })
            if (-not $ev -or $ev -lt $rd.AddSeconds(-10) -or $ev -gt $rd.AddSeconds(120)) { continue }
            # Reported from the backlog after a watcher restart (no live response): the tripwire was blind then.
            if (-not (Get-FTProp $inc 'startUtc') -or (Get-FTProp $inc 'live' $true) -eq $false) { if (-not $late) { $late = $inc }; continue }
            $match = $inc; break
        }
        $row = [ordered]@{ readUtc = $rd.ToString('o'); detected = $false; readToDetectMs = $null; eventToReceiveMs = $null; incident = $null; note = $null }
        if (-not $match -and $late) { $used[$late.id] = 1; $row.incident = $late.id; $row.note = 'reported only later from the event backlog: the watcher was not running' }
        if ($match) {
            $used[$match.id] = 1
            $row.detected = $true; $row.incident = $match.id; $row.eventToReceiveMs = Get-FTProp $match 'eventToReceiveMs'
            $st = ConvertTo-FTUtc (Get-FTProp $match 'startUtc')
            if ($st) { $row.readToDetectMs = [math]::Round(($st - $rd).TotalMilliseconds, 1); $lat.Add([double]$row.readToDetectMs) }
        } elseif (($NowUtc - $rd).TotalMinutes -lt 15) {
            $row.detected = $null          # too recent to judge
        }
        $prows.Add([pscustomobject]$row)
    }
    $n.probes = $reads.Count
    $n.probesDetected = @($prows | Where-Object { $_.detected -eq $true }).Count
    $missed = @($prows | Where-Object { $_.detected -eq $false })
    $n.probesMissed = $missed.Count
    if ($lat.Count) {
        $n.probeReadToDetectMsMedian = Get-FTPercentile $lat.ToArray() 0.5
        $n.probeReadToDetectMsP95 = Get-FTPercentile $lat.ToArray() 0.95
        $n.probeReadToDetectMsMax = ($lat | Measure-Object -Maximum).Maximum
        if ($n.probeReadToDetectMsP95 -gt 1000) { $look.Add("Probe detection p95 is $($n.probeReadToDetectMsP95) ms (target: under 1 s).") }
    }
    if ($missed.Count) { $fail.Add("$($missed.Count) probe read(s) were NOT detected (first at $($missed[0].readUtc)): the tripwire was blind then.") }
    if ($reads.Count -eq 0) { $fail.Add('No probe ran: check the Probe task (it runs only while the user is logged on).') }
    elseif ($n.hours -ge 12 -and $n.restartsOfWindows -gt 0) {
        # A probe after each logon shows detection survived the restart.
        $bootTimes = @($boots | ForEach-Object { ConvertTo-FTUtc $_ } | Sort-Object)
        foreach ($b in @($bootTimes | Select-Object -Skip 1)) {
            $after = @($prows | Where-Object { $_.detected -eq $true -and (ConvertTo-FTUtc $_.readUtc) -gt $b })
            if (-not $after.Count) { $look.Add("No detected probe after the Windows restart at $($b.ToString('o')).") }
        }
    }

    # ---- real detections: every non-probe incident is a candidate false positive
    $fp = @($Incidents | Where-Object { -not (Get-FTProp $_ 'isProbe' $false) })
    $groups = @($fp | Group-Object { "$([string](Get-FTProp $_ 'kind'))|$([string](Get-FTProp $_ 'image'))".ToLowerInvariant() } | ForEach-Object {
        $g = @($_.Group); $f = $g[0]
        [pscustomobject][ordered]@{
            count = $g.Count; severity = [string](Get-FTProp $f 'severity'); kind = [string](Get-FTProp $f 'kind')
            image = [string](Get-FTProp $f 'image'); signature = [string](Get-FTProp $f 'signature'); parent = [string](Get-FTProp $f 'parentImage')
            targets = (@($g | ForEach-Object { @(Get-FTProp $_ 'targets' @()) } | Select-Object -Unique) -join '; ')
            first = [string](Get-FTProp $f 'firstUtc'); last = [string](Get-FTProp $g[-1] 'firstUtc'); example = [string](Get-FTProp $f 'id')
        } } | Sort-Object @{ Expression = { if ($_.severity -eq 'high') { 0 } else { 1 } } }, @{ Expression = 'count'; Descending = $true })
    $n.detectionsOtherThanProbes = $fp.Count
    $n.detectionsHigh = @($fp | Where-Object { (Get-FTProp $_ 'severity') -eq 'high' }).Count
    if ($n.detectionsHigh) { $look.Add("$($n.detectionsHigh) high-severity detection(s) that are not probes: each one is a false positive unless you know otherwise (list below).") }
    if ($fp.Count -gt $n.detectionsHigh) { $look.Add("$($fp.Count - $n.detectionsHigh) low-severity detection(s) (one app reading another app's data): check they are expected.") }

    # ---- SpyCut log
    $L = @($LogLines | Where-Object { $_ })
    $n.logWarn = @($L | Where-Object { $_.level -eq 'WARN' }).Count
    $n.logError = @($L | Where-Object { $_.level -eq 'ERROR' }).Count
    $lg = @($L | Where-Object { $_.level -in 'WARN', 'ERROR' } | Group-Object { "$($_.level) $(ConvertTo-FTMessageKey $_.message)" } |
            Sort-Object Count -Descending | ForEach-Object { [pscustomobject]@{ count = $_.Count; line = $_.Name; example = [string]$_.Group[0].message } })
    if ($n.logError) { $look.Add("$($n.logError) ERROR line(s) in the SpyCut log ($(@($lg | Where-Object { $_.line -like 'ERROR*' }).Count) distinct).") }

    if ($n.hours -lt 40) { $look.Add("The test ran $($n.hours) h; 48 h with at least one restart is the goal.") }
    if ($n.samples -lt 0.8 * $n.expectedSamples) { $look.Add("Only $($n.samples) of about $($n.expectedSamples) samples (the PC was asleep or off part of the time; that is fine if so).") }

    return [pscustomobject]@{ numbers = [pscustomobject]$n; fail = @($fail); look = @($look); falsePositives = $groups; probes = $prows.ToArray(); logGroups = $lg }
}

function Format-FTReport {
    <# Summary -> text lines. Paths appear in it: the report stays in the admin-only data folder. #>
    param([Parameter(Mandatory)]$Summary, [string]$Title = 'SpyCut field test')
    $o = New-Object Collections.Generic.List[string]
    $n = $Summary.numbers
    $o.Add($Title); $o.Add(('=' * 78))
    $verdict = if (@($Summary.fail).Count) { 'FAIL' } elseif (@($Summary.look).Count) { 'PASS with items to look at' } else { 'PASS' }
    $o.Add("Result: $verdict"); $o.Add('')
    if (@($Summary.fail).Count) { $o.Add('FAIL:'); foreach ($x in $Summary.fail) { $o.Add("  - $x") }; $o.Add('') }
    if (@($Summary.look).Count) { $o.Add('Look at:'); foreach ($x in $Summary.look) { $o.Add("  - $x") }; $o.Add('') }
    $o.Add('Numbers:')
    foreach ($p in $n.PSObject.Properties) { $o.Add(("  {0,-32} {1}" -f $p.Name, $p.Value)) }
    $o.Add('')
    if (@($Summary.falsePositives).Count) {
        $o.Add('Detections that are not probes (false positives unless you know otherwise):')
        foreach ($g in $Summary.falsePositives) {
            $o.Add(("  [{0}] x{1} {2}  {3}" -f $g.severity, $g.count, $g.kind, $g.image))
            $o.Add("        signature: $($g.signature); parent: $($g.parent)")
            $o.Add("        read: $($g.targets)")
            $o.Add("        first $($g.first), last $($g.last); report $($g.example)")
        }
        $o.Add('')
    }
    if (@($Summary.probes).Count) {
        $o.Add('Probes:')
        foreach ($p in $Summary.probes) {
            $st = if ($p.detected -eq $true) { "detected after $($p.readToDetectMs) ms (delivery $($p.eventToReceiveMs) ms)" } elseif ($null -eq $p.detected) { 'pending' } else { 'NOT DETECTED' + $(if (Get-FTProp $p 'note') { " ($($p.note))" } else { '' }) }
            $o.Add("  $($p.readUtc)  $st")
        }
        $o.Add('')
    }
    if (@($Summary.logGroups).Count) {
        $o.Add('SpyCut log, WARN and ERROR (grouped):')
        foreach ($g in @($Summary.logGroups) | Select-Object -First 30) { $o.Add(("  x{0,-4} {1}" -f $g.count, $g.example)) }
        $o.Add('')
    }
    $readme = @()
    foreach ($k in 'hours', 'privateMBFirst', 'privateMBLast', 'privateMBPerHour', 'cpuPercentAvg', 'eventLogCpuPercentAvg', 'events4663PerMin', 'events4688PerMin', 'probeReadToDetectMsMedian', 'probeReadToDetectMsP95', 'detectionsOtherThanProbes') {
        if ($n.PSObject.Properties[$k] -and $null -ne $n.$k -and [string]$n.$k -ne '') { $readme += "$k=$($n.$k)" }
    }
    $o.Add('For the README (numbers only): ' + ($readme -join ', '))
    return $o.ToArray()
}

function Get-FTRootDistrust {
    <#
        Why the install folder may be somebody else's, or $null. %ProgramData% lets every user create a folder "SpyCut"; its
        modules would run here with full rights. Same rule as Get-STRootDistrust, which lives in those very modules.
    #>
    param([string]$Path = $SC)
    if (-not [IO.Directory]::Exists($Path)) { return $null }
    for ($p = $Path; $p; $p = [IO.Path]::GetDirectoryName($p)) { if ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) { return 'it is a junction or symbolic link, or lies behind one' } }
    $admins = 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-19', 'S-1-5-20', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    try { $acl = [IO.Directory]::GetAccessControl($Path) } catch { return 'its permissions cannot be read' }
    if ($admins -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { return 'it belongs to somebody else' }
    foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -ne 'Allow' -or ($admins + 'S-1-3-0') -contains $ace.IdentityReference.Value) { continue }
        if (([int]$ace.FileSystemRights) -band 0x500D0046) { return 'somebody else can write to it' }
    }
    return $null
}

if ($MyInvocation.InvocationName -eq '.') { return }        # dot-sourced by tests: functions only
if ($PSCmdlet.ParameterSetName -eq 'None') { Get-Help $MyInvocation.MyCommand.Path -Detailed; return }

# ====================================================================== machine side
$pd = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$FT = [pscustomobject]@{
    Root = Join-Path $pd 'SpyCut-FieldTest'
    Bin = Join-Path $pd 'SpyCut-FieldTest\bin'
    Data = Join-Path $pd 'SpyCut-FieldTest\data'
    Settings = Join-Path $pd 'SpyCut-FieldTest\data\fieldtest.json'
    Samples = Join-Path $pd 'SpyCut-FieldTest\data\samples.jsonl'
    Probes = Join-Path $pd 'SpyCut-FieldTest\data\probes.jsonl'
    Incidents = Join-Path $pd 'SpyCut-FieldTest\data\incidents.jsonl'
    Log = Join-Path $pd 'SpyCut-FieldTest\data\log.jsonl'
}
$SC = Join-Path $pd 'SpyCut'
$scApp = Join-Path $SC 'app\src'

function Test-FTAdmin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
}

function Import-FTSpyCut {
    <# The installed SpyCut modules (protected folder), never the repository copy: Sample runs as SYSTEM. #>
    if (Get-FTRootDistrust) { return $false }
    foreach ($m in 'Common', 'Arming', 'Engine') {
        $f = Join-Path $scApp "$m.psm1"
        if (-not (Test-Path -LiteralPath $f)) { return $false }
        Import-Module $f -Force -DisableNameChecking
    }
    return $true
}

function Add-FTLine([string]$Path, $Object) {
    [IO.File]::AppendAllText($Path, (ConvertTo-Json -InputObject $Object -Compress -Depth 6) + "`n", (New-Object Text.UTF8Encoding($false)))
}

function Read-FTLines([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    $out = New-Object Collections.Generic.List[object]
    foreach ($l in [IO.File]::ReadAllLines($Path)) { if ($l.Trim()) { try { $out.Add(($l | ConvertFrom-Json)) } catch { } } }
    return $out.ToArray()
}

function Save-FTSettings($Object) {
    $tmp = "$($FT.Settings).tmp"
    [IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $Object -Depth 6), (New-Object Text.UTF8Encoding($false)))
    if (Test-Path -LiteralPath $FT.Settings) { [IO.File]::Replace($tmp, $FT.Settings, [NullString]::Value) } else { [IO.File]::Move($tmp, $FT.Settings) }
}

function Read-FTSettings {
    if (-not (Test-Path -LiteralPath $FT.Settings)) { return $null }
    return ([IO.File]::ReadAllText($FT.Settings) | ConvertFrom-Json)
}

function Get-FTTaskService { $s = New-Object -ComObject Schedule.Service; $s.Connect(); return $s }

function Get-FTTaskFolder([switch]$Create) {
    $root = (Get-FTTaskService).GetFolder('\')
    try { return $root.GetFolder($script:TaskFolder) } catch { if ($Create) { return $root.CreateFolder($script:TaskFolder, $null) }; return $null }
}

function ConvertTo-FTXml([string]$s) { return [Security.SecurityElement]::Escape($s) }

function New-FTSampleTaskXml([string]$Script, [int]$Minutes) {
    $ps = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
    $arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Script`" -Sample"
@"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>SpyCut field test</Author><Description>SpyCut field test: one health sample (removed by FieldTest.ps1 -Stop).</Description></RegistrationInfo>
  <Triggers>
    <TimeTrigger><Repetition><Interval>PT${Minutes}M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition><StartBoundary>2020-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger>
    <BootTrigger><Enabled>true</Enabled><Delay>PT3M</Delay></BootTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit><Priority>7</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>$(ConvertTo-FTXml $ps)</Command><Arguments>$(ConvertTo-FTXml $arguments)</Arguments></Exec></Actions>
</Task>
"@
}

function New-FTProbeTaskXml([string]$UserSid, [string]$Exe, [string]$Target, [string]$Mark, [int]$Hours, [switch]$S4U) {
    foreach ($v in $Exe, $Target, $Mark) { if ($v.Contains('"')) { throw "Path must not contain quotes: $v" } }
    $arguments = "readlog `"$Target`" `"$Mark`" 2"
    $start = (Get-Date).AddMinutes(30).ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
@"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>SpyCut field test</Author><Description>SpyCut field test probe: a harmless test program reads 4 KB of one monitored file, locally (removed by FieldTest.ps1 -Stop).</Description></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>$(ConvertTo-FTXml $UserSid)</UserId><Delay>PT5M</Delay></LogonTrigger>
    <TimeTrigger><Repetition><Interval>PT${Hours}H</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition><StartBoundary>$start</StartBoundary><Enabled>true</Enabled></TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>$(ConvertTo-FTXml $UserSid)</UserId><LogonType>$(if ($S4U) { 'S4U' } else { 'InteractiveToken' })</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT2M</ExecutionTimeLimit><Priority>7</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>$(ConvertTo-FTXml $Exe)</Command><Arguments>$(ConvertTo-FTXml $arguments)</Arguments></Exec></Actions>
</Task>
"@
}

function Get-FTSecurityLogInfo {
    $r = [ordered]@{ secLogFileMB = $null; secLogRecords = $null; secLogHistoryHours = $null }
    $session = New-Object Diagnostics.Eventing.Reader.EventLogSession
    try {
        $li = $session.GetLogInformation('Security', [Diagnostics.Eventing.Reader.PathType]::LogName)
        $r.secLogFileMB = [math]::Round([double]$li.FileSize / 1MB, 1); $r.secLogRecords = $li.RecordCount
        $q = New-Object Diagnostics.Eventing.Reader.EventLogQuery('Security', [Diagnostics.Eventing.Reader.PathType]::LogName)
        $rd = New-Object Diagnostics.Eventing.Reader.EventLogReader($q)
        try { $e = $rd.ReadEvent(); if ($e) { try { $r.secLogHistoryHours = [math]::Round(([datetime]::UtcNow - $e.TimeCreated.ToUniversalTime()).TotalHours, 1) } finally { $e.Dispose() } } }
        finally { $rd.Dispose() }
    } finally { $session.Dispose() }
    return $r
}

function Invoke-FTSample {
    <# One health sample. Every section is independent: a failing one is recorded, the rest still runs. #>
    $set = Read-FTSettings
    if (-not $set) { throw 'Field test not started (no settings).' }
    $s = [ordered]@{ utc = [datetime]::UtcNow.ToString('o'); bootUtc = $null; installed = $false; mode = $null; problems = @() }
    $prob = New-Object Collections.Generic.List[string]
    try { $s.bootUtc = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { $prob.Add("boot: $_") }

    $cfgPath = Join-Path $SC 'data\config.json'
    $foreign = Get-FTRootDistrust
    if ($foreign) { $prob.Add("the folder $SC cannot be trusted: $foreign") }
    elseif ((Test-Path -LiteralPath $cfgPath) -and (Import-FTSpyCut)) {
        $s.installed = $true
        $cfg = $null; try { $cfg = Read-STJson $cfgPath; $s.mode = [string]$cfg.mode } catch { $prob.Add("config: $_") }
        try { if ($cfg -and $cfg.core -and $cfg.core.loadMode -eq 'dll') { Import-STCore -DllPath $cfg.core.dll -ExpectedSha256 $cfg.core.sha256 } else { Import-STCore } } catch { $prob.Add("core: $_") }
        # ---- watcher heartbeat (written every 60 s); right after a resume from sleep it can be old: re-check once
        try {
            $hbPath = Get-STHeartbeatPath
            $hb = Read-STJson $hbPath
            $age = if ($hb) { ([datetime]::UtcNow - (ConvertTo-FTUtc $hb.utc)).TotalSeconds } else { 1e9 }
            if ($age -gt 150) { Start-Sleep -Seconds 75; $hb = Read-STJson $hbPath; $age = if ($hb) { ([datetime]::UtcNow - (ConvertTo-FTUtc $hb.utc)).TotalSeconds } else { 1e9 } }
            $s.heartbeatAgeSec = [math]::Round([math]::Min($age, 1e7), 0)
            $proc = $null
            if ($hb) { try { $proc = [Diagnostics.Process]::GetProcessById([int]$hb.pid) } catch { } }
            $s.watcherAlive = [bool]($hb -and $age -le 150 -and $proc)
            if ($hb) {
                foreach ($k in 'pid', 'privateMB', 'workingSetMB', 'handles', 'threads', 'received', 'received4663', 'received4688', 'dropped', 'allowed', 'enqueued',
                               'overflow', 'errors', 'queue', 'pendingResponses', 'verified', 'verifyFailed', 'suspends', 'responses', 'procMap', 'hotlist', 'lastError', 'lockdownActive') {
                    $s[$k] = Get-FTProp $hb $k
                }
                $s.watcherUpHours = [math]::Round(([datetime]::UtcNow - (ConvertTo-FTUtc $hb.startedUtc)).TotalHours, 2)
                $fl = Get-FTProp $hb 'securityLogFlush'
                $s.flushRunning = Get-FTProp $fl 'running'; $s.flushes = Get-FTProp $fl 'flushes'; $s.flushFailures = Get-FTProp $fl 'failures'; $s.flushStopped = Get-FTProp $fl 'stopped'
                $s.eventsLost = Get-FTProp $fl 'eventsLost'; $s.realTimeBuffersLost = Get-FTProp $fl 'realTimeBuffersLost'
            }
            if ($proc) { try { $s.cpuSec = [math]::Round($proc.TotalProcessorTime.TotalSeconds, 2) } catch { } ; $proc.Dispose() }
        } catch { $prob.Add("heartbeat: $_") }
        try { $t = Get-STTask 'Watcher'; $s.watcherTaskState = if ($t) { [int]$t.State } else { $null } } catch { $prob.Add("task: $_") }
        # The Event Log service does the work of the 100 ms flush: its CPU is part of SpyCut's cost.
        try {
            $svc = Get-CimInstance Win32_Service -Filter "Name='EventLog'"
            if ($svc -and $svc.ProcessId) { $ep = [Diagnostics.Process]::GetProcessById([int]$svc.ProcessId); $s.eventLogPid = $ep.Id; $s.eventLogCpuSec = [math]::Round($ep.TotalProcessorTime.TotalSeconds, 2); $ep.Dispose() }
        } catch { $prob.Add("eventlog cpu: $_") }
        try { Enable-STSecurityPrivilege; $a = Get-STAuditStatus; $s.auditFileSystem = [bool]$a.FileSystem; $s.auditProcessCreation = [bool]$a.ProcessCreation; $s.auditCommandLine = [bool]$a.CommandLine } catch { $prob.Add("audit: $_") }
        try {
            $state = Read-STJson (Join-Path $SC 'data\state.json')
            $s.armedTargets = if ($state) { @(Get-FTProp $state 'armed' @()).Count } else { 0 }
            $tot = 0; $sl = Get-FTProp $state 'saclLosses'
            if ($sl) { foreach ($p in $sl.PSObject.Properties) { $tot += [int]$p.Value } }
            $s.saclLossTotal = $tot
        } catch { $prob.Add("state: $_") }
        try { $s.secLogMaxMB = [math]::Round((Get-STSecurityLogMaxBytes) / 1MB) } catch { $prob.Add("seclog max: $_") }
        try { foreach ($kv in (Get-FTSecurityLogInfo).GetEnumerator()) { $s[$kv.Key] = $kv.Value } } catch { $prob.Add("seclog: $_") }

        # ---- new reports (JSON) and new tamper reports (TXT only)
        $seen = @{}; foreach ($x in @(Get-FTProp $set 'seenReports' @())) { $seen[[string]$x] = 1 }
        $newTamper = 0
        try {
            $rd = Join-Path $SC 'reports'
            if (Test-Path -LiteralPath $rd) {
                foreach ($f in @(Get-ChildItem -LiteralPath $rd -Filter 'SpyCut_ALERT_*' -File -ErrorAction SilentlyContinue | Sort-Object Name)) {
                    $id = [IO.Path]::GetFileNameWithoutExtension($f.Name)
                    if ($seen.ContainsKey($id)) { continue }
                    $json = Join-Path $rd "$id.json"
                    if ($f.Extension -eq '.txt' -and (Test-Path -LiteralPath $json)) { continue }   # handled with its JSON
                    if ($f.Extension -eq '.txt') {
                        # A .txt without .json is a tamper / health report, or an incident whose JSON is not written
                        # yet: decide only once the file is settled, and by its header.
                        if (([datetime]::UtcNow - $f.LastWriteTimeUtc).TotalSeconds -lt 30) { continue }
                        $head = ''; try { $head = @(Get-Content -LiteralPath $f.FullName -TotalCount 1 -ErrorAction Stop)[0] } catch { continue }
                        if ([string]$head -like 'SpyCut ALERT  (tamper / health)*') { $newTamper++ } else { $prob.Add("report ${id}: text without JSON") }
                        $seen[$id] = 1; continue
                    }
                    if ($f.Extension -ne '.json') { continue }
                    # A report is rewritten for a few seconds after the detection: take it once it is 30 s old.
                    if (([datetime]::UtcNow - $f.LastWriteTimeUtc).TotalSeconds -lt 30) { continue }
                    try { $j = Read-STText $f.FullName | ConvertFrom-Json; Add-FTLine $FT.Incidents (ConvertTo-FTIncident -ReportJson $j -ProbeExe ([string]$set.probeExe)) }
                    catch { $prob.Add("report ${id}: $($_.Exception.Message)") }
                    $seen[$id] = 1
                }
            }
        } catch { $prob.Add("reports: $_") }
        $s.newTamperReports = $newTamper
        $set | Add-Member -NotePropertyName seenReports -NotePropertyValue @($seen.Keys) -Force

        # ---- SpyCut log: new WARN / ERROR / ALERT lines, and how many updates were verified + resumed
        try {
            $log = Join-Path $SC 'logs\spycut.log'
            $off = [int64](Get-FTProp $set 'logOffset' 0)
            if (Test-Path -LiteralPath $log) {
                $fs = New-Object IO.FileStream($log, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                try {
                    if ($fs.Length -lt $off) { $off = 0 }                      # rotated
                    $len = [int][math]::Min($fs.Length - $off, 4MB)
                    $buf = New-Object byte[] $len
                    [void]$fs.Seek($off, 'Begin'); $read = $fs.Read($buf, 0, $len)
                    $text = [Text.Encoding]::UTF8.GetString($buf, 0, $read)
                    $cut = $text.LastIndexOf("`n")
                    if ($cut -ge 0) {
                        $off += [Text.Encoding]::UTF8.GetByteCount($text.Substring(0, $cut + 1))
                        $lines = @(Split-FTLogLines -Lines ($text.Substring(0, $cut + 1) -split "`r?`n"))
                        foreach ($l in $lines) {
                            if ($l.level -in 'WARN', 'ERROR', 'ALERT') {
                                $m = $l.message; if ($m.Length -gt 400) { $m = $m.Substring(0, 400) + '...' }
                                Add-FTLine $FT.Log ([pscustomobject]@{ time = $l.time; level = $l.level; message = $m })
                            }
                        }
                        $s.logVerifiedResumed = @($lines | Where-Object { $_.message -like 'verified + resumed*' }).Count
                        $s.logWarn = @($lines | Where-Object { $_.level -eq 'WARN' }).Count
                        $s.logError = @($lines | Where-Object { $_.level -eq 'ERROR' }).Count
                    }
                } finally { $fs.Dispose() }
            }
            $set | Add-Member -NotePropertyName logOffset -NotePropertyValue $off -Force
        } catch { $prob.Add("log: $_") }
    }

    # ---- probe reads: UTC ticks, one per line, appended by the probe
    try {
        $mark = [string]$set.markPath
        $fi = if ($mark) { New-Object IO.FileInfo $mark } else { $null }
        if ($fi -and $fi.Exists) {
            if (($fi.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $fi.Length -gt 64KB) { $prob.Add('probe log: not a small regular file; ignored') }
            else {
                $last = [int64](Get-FTProp $set 'lastMarkTicks' 0)
                foreach ($line in (ConvertFrom-FTProbeLog -Text (Read-FTSmallText -Path $mark -MaxBytes 64KB))) {
                    if ($line -le $last) { continue }
                    Add-FTLine $FT.Probes ([pscustomobject]@{ readUtc = (New-Object DateTime($line, [DateTimeKind]::Utc)).ToString('o') })
                    $last = $line
                }
                $set | Add-Member -NotePropertyName lastMarkTicks -NotePropertyValue $last -Force
            }
        }
        $pt = $null; $f = Get-FTTaskFolder; if ($f) { try { $pt = $f.GetTask('Probe') } catch { } }
        if ($pt) { $s.probeTaskLastResult = ('0x{0:X8}' -f [int64]$pt.LastTaskResult); $s.probeTaskLastRun = $pt.LastRunTime.ToUniversalTime().ToString('o') }
    } catch { $prob.Add("probe: $_") }

    $s.problems = @($prob)
    Add-FTLine $FT.Samples ([pscustomobject]$s)
    Save-FTSettings $set
    return [pscustomobject]$s
}

function Invoke-FTSampleLocked {
    $m = $null
    try {
        $sec = New-Object Security.AccessControl.MutexSecurity
        foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
            $sec.AddAccessRule((New-Object Security.AccessControl.MutexAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), [Security.AccessControl.MutexRights]::FullControl, 'Allow')))
        }
        $created = $false
        $m = New-Object Threading.Mutex($false, 'Global\SpyCut.FieldTest', [ref]$created, $sec)
    } catch { return Invoke-FTSample }     # cannot open: run unlocked
    $got = $false
    try { try { $got = $m.WaitOne(120000) } catch [Threading.AbandonedMutexException] { $got = $true }
          if (-not $got) { throw 'Another sample is still running.' }
          return Invoke-FTSample }
    finally { if ($got) { $m.ReleaseMutex() }; $m.Dispose() }
}

function Get-FTConsoleUser {
    <# The user logged on at the console (the probe must run as that user, in that session). #>
    $name = $null
    try { $name = (Get-CimInstance Win32_ComputerSystem).UserName } catch { }
    if ($name) { try { return (New-Object Security.Principal.NTAccount($name)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { } }
    Write-Host 'Note: no user is logged on at the console (Remote Desktop?). The probe runs as the account running this script.' -ForegroundColor Yellow
    return [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
}

# ====================================================================== commands
$repo = Split-Path -Parent $PSScriptRoot
switch ($PSCmdlet.ParameterSetName) {
    'Sample' {
        if (-not (Test-Path -LiteralPath $FT.Settings)) { exit 0 }
        [void](Invoke-FTSampleLocked)
        exit 0
    }

    'Start' {
        if (-not (Test-FTAdmin)) { throw 'Run elevated.' }
        $foreign = Get-FTRootDistrust
        if ($foreign) { throw "The folder $SC cannot be trusted: $foreign. Run install.ps1 again." }
        if (-not (Test-Path -LiteralPath (Join-Path $SC 'data\config.json'))) { throw 'SpyCut is not installed. Run: install.ps1 -Mode Test' }
        if (-not (Import-FTSpyCut)) { throw "SpyCut's installed modules are missing in $scApp. Reinstall." }
        $cfg = Read-STJson (Join-Path $SC 'data\config.json')
        if ([string]$cfg.mode -ne 'Test' -and -not $AllowArmed) { throw "SpyCut is in $($cfg.mode) mode. The field test is meant for Test mode (nothing is killed, the network is never cut). Reinstall with -Mode Test, or pass -AllowArmed if you really mean it." }
        $hb = Read-STJson (Get-STHeartbeatPath)
        if (-not $hb -or ([datetime]::UtcNow - (ConvertTo-FTUtc $hb.utc)).TotalSeconds -gt 150) { throw 'The watcher is not running (no fresh heartbeat). Check status.ps1.' }
        if (-not (Get-FTProp $hb 'securityLogFlush')) { Write-Host 'Note: this SpyCut build has no Security-log flush; probe latency will be near 1 s.' -ForegroundColor Yellow }

        # --- folders (admin only) and the protected copy of this script for the SYSTEM task
        Set-STProtectedAcl -Path $FT.Root
        foreach ($d in $FT.Bin, $FT.Data) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d | Out-Null } }
        Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $FT.Bin 'FieldTest.ps1') -Force
        Set-STProtectedAcl -Path $FT.Root

        # --- the user, the target, the probe
        $sid = if ($ProbeAsService) { [Security.Principal.WindowsIdentity]::GetCurrent().User.Value } else { Get-FTConsoleUser }
        $u = @(Get-STUserProfiles | Where-Object { $_.Sid -eq $sid })
        if (-not $u.Count) { throw "No local profile for the console user ($sid)." }
        $folders = Get-STUserFolders -User $u[0]
        $state = Read-STJson (Join-Path $SC 'data\state.json')
        $target = $ProbeTarget
        if (-not $target) {
            $files = @(@(Get-FTProp $state 'armed' @()) | Where-Object { $_.kind -eq 'file' -and (Test-STPathUnder ([string]$_.path) $u[0].ProfilePath) -and [IO.File]::Exists([string]$_.path) })
            $pick = @($files | Where-Object { ([string]$_.path).EndsWith('\Login Data', [StringComparison]::OrdinalIgnoreCase) }) + $files
            if ($pick.Count) { $target = [string]$pick[0].path }
        }
        if (-not $target -or -not [IO.File]::Exists($target)) { throw 'No armed file of the console user to probe. Pass -ProbeTarget <path of a monitored file>.' }
        $probeDir = Join-Path $folders.LocalAppData 'Temp\spycut-probe'
        Remove-FTProbeDir $probeDir
        if (Test-FTReparseChain (Split-Path -Parent $probeDir)) { throw "The user's temp folder is behind a junction or symbolic link; refusing to place the probe there." }
        # A Windows (not console) program: no window flashes when the task runs it in the user's session.
        $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $probeDir -Name $script:ProbeName -NoConsole
        $mark = Join-Path $probeDir 'reads.log'

        $prev = Read-FTSettings
        $set = [pscustomobject][ordered]@{
            version = 1; startedUtc = $(if ($prev) { $prev.startedUtc } else { [datetime]::UtcNow.ToString('o') })
            userSid = $sid; probeExe = $exe; probeDir = $probeDir; markPath = $mark; target = $target
            sampleMinutes = $SampleMinutes; probeEveryHours = $ProbeEveryHours
            logOffset = $(if ($prev) { Get-FTProp $prev 'logOffset' 0 } else { 0 })
            seenReports = $(if ($prev) { @(Get-FTProp $prev 'seenReports' @()) } else { @() })
            lastMarkTicks = $(if ($prev) { [int64](Get-FTProp $prev 'lastMarkTicks' 0) } else { 0 })
        }
        if (-not $prev) {
            # Start counting from now: reports and log lines from before the test are not findings of it.
            $set.seenReports = @(Get-ChildItem -LiteralPath (Join-Path $SC 'reports') -Filter 'SpyCut_ALERT_*' -File -ErrorAction SilentlyContinue | ForEach-Object { [IO.Path]::GetFileNameWithoutExtension($_.Name) } | Select-Object -Unique)
            $lp = Join-Path $SC 'logs\spycut.log'
            $set.logOffset = if (Test-Path -LiteralPath $lp) { (Get-Item -LiteralPath $lp).Length } else { 0 }
        }
        Save-FTSettings $set

        # --- tasks
        $f = Get-FTTaskFolder -Create
        [void]$f.RegisterTask('Sample', (New-FTSampleTaskXml -Script (Join-Path $FT.Bin 'FieldTest.ps1') -Minutes $SampleMinutes), 6, 'S-1-5-18', $null, 5)
        # 3 = TASK_LOGON_INTERACTIVE_TOKEN (the user's own session), 2 = TASK_LOGON_S4U (CI)
        [void]$f.RegisterTask('Probe', (New-FTProbeTaskXml -UserSid $sid -Exe $exe -Target $target -Mark $mark -Hours $ProbeEveryHours -S4U:$ProbeAsService), 6, $sid, $null, $(if ($ProbeAsService) { 2 } else { 3 }))
        Write-Host "Field test set up. Data: $($FT.Data) (Administrators only)." -ForegroundColor Cyan
        Write-Host "  probe target: $target"
        Write-Host "  samples every $SampleMinutes min; probe at each logon (+5 min) and every $ProbeEveryHours h"

        # --- first probe now: SpyCut must report it
        Write-Host 'Running the first probe. A SpyCut message box (Test mode) for spycut-probe.exe is expected.' -ForegroundColor Cyan
        [void]$f.GetTask('Probe').Run($null)
        $sw = [Diagnostics.Stopwatch]::StartNew(); $hit = $null; $firstProbeFailed = $false
        while ($sw.Elapsed.TotalSeconds -lt 90 -and -not $hit) {
            Start-Sleep -Seconds 2
            $hit = @(Get-ChildItem -LiteralPath (Join-Path $SC 'reports') -Filter 'SpyCut_ALERT_*.json' -File -ErrorAction SilentlyContinue |
                     Where-Object { $_.LastWriteTimeUtc -gt [datetime]::UtcNow.AddMinutes(-3) } |
                     Where-Object { try { [string]::Equals([string](Read-STText $_.FullName | ConvertFrom-Json).process.image, $exe, 'OrdinalIgnoreCase') } catch { $false } }) | Select-Object -First 1
        }
        if ($hit) {
            $j = Read-STText $hit.FullName | ConvertFrom-Json
            $ticks = @(if (Test-Path -LiteralPath $mark) { ConvertFrom-FTProbeLog -Text (Read-FTSmallText -Path $mark -MaxBytes 64KB) })
            $readUtc = if ($ticks.Count) { New-Object DateTime([int64]$ticks[-1], [DateTimeKind]::Utc) } else { $null }
            $ms = if ($readUtc -and $j.response) { [math]::Round(((ConvertTo-FTUtc $j.response.startUtc) - $readUtc).TotalMilliseconds) } else { '?' }
            Write-Host "  PASS: the probe was detected ($ms ms from the read). Report: $($hit.Name)" -ForegroundColor Green
        } else {
            Write-Host '  FAIL: no report for the probe within 90 s. Check status.ps1 and the SpyCut log before leaving the test running.' -ForegroundColor Red
            $firstProbeFailed = $true
        }
        Start-Sleep -Seconds 35          # let the report settle so the first sample records it
        $smp = Invoke-FTSampleLocked
        Write-Host ("First sample: watcher alive {0}, {1} MB, audit File System {2}, flush running {3}, {4} armed targets." -f (Get-FTProp $smp 'watcherAlive'), (Get-FTProp $smp 'privateMB'), (Get-FTProp $smp 'auditFileSystem'), (Get-FTProp $smp 'flushRunning'), (Get-FTProp $smp 'armedTargets'))
        Write-Host ''
        Write-Host 'Now use the PC normally for about 48 hours, with at least one restart. Then, elevated:' -ForegroundColor Cyan
        Write-Host "  powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Report"
        if ($firstProbeFailed) { exit 1 }
    }

    'Report' {
        if (-not (Test-FTAdmin)) { throw 'Run elevated (the data folder is Administrators only).' }
        $set = Read-FTSettings
        if (-not $set) { throw 'No field test data.' }
        if (Get-FTTaskFolder) { try { [void](Invoke-FTSampleLocked) } catch { Write-Host "last sample failed: $_" -ForegroundColor Yellow } }
        $sum = Get-FTSummary -Samples (Read-FTLines $FT.Samples) -Probes (Read-FTLines $FT.Probes) -Incidents (Read-FTLines $FT.Incidents) `
                             -LogLines (Read-FTLines $FT.Log) -SampleMinutes ([int]$set.sampleMinutes)
        $lines = Format-FTReport -Summary $sum
        $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
        $txt = Join-Path $FT.Data "fieldtest-report-$stamp.txt"
        [IO.File]::WriteAllLines($txt, $lines, (New-Object Text.UTF8Encoding($true)))
        [IO.File]::WriteAllText((Join-Path $FT.Data "fieldtest-report-$stamp.json"), (ConvertTo-Json -InputObject $sum -Depth 6), (New-Object Text.UTF8Encoding($false)))
        $lines | ForEach-Object { Write-Host $_ }
        Write-Host ''
        Write-Host "Saved: $txt" -ForegroundColor Cyan
        Write-Host 'It contains paths and program names from this PC: share it privately, never commit it.'
    }

    'Stop' {
        if (-not (Test-FTAdmin)) { throw 'Run elevated.' }
        $set = Read-FTSettings
        $f = Get-FTTaskFolder
        if ($f) {
            foreach ($t in @($f.GetTasks(1))) { try { if ($t.State -eq 4) { $t.Stop(0) } } catch { }; $f.DeleteTask($t.Name, 0) }
            try { (Get-FTTaskService).GetFolder('\').DeleteFolder($script:TaskFolder, 0) } catch { }
            Write-Host 'Field-test tasks removed.'
        }
        if ($set -and $set.probeDir) { Remove-FTProbeDir ([string]$set.probeDir); if (-not [IO.Directory]::Exists([string]$set.probeDir)) { Write-Host 'Probe removed.' } }
        # The probes' copies in the users' report folders (user-reports\<SID>; the rest of the install folder goes with uninstall.ps1).
        $gone = 0
        foreach ($inc in @(Read-FTLines $FT.Incidents | Where-Object { Get-FTProp $_ 'isProbe' $false })) {
            foreach ($c in @(Get-FTProp $inc 'desktopCopies' @())) {
                foreach ($f in @([string]$c, [IO.Path]::ChangeExtension([string]$c, '.json'))) {
                    if ([IO.Path]::GetFileName($f) -notmatch '^SpyCut_ALERT_\d{8}-\d{6}(_\d+)?\.(txt|json)$') { continue }
                    if ([IO.File]::Exists($f) -and -not (Test-FTReparseChain $f)) { [IO.File]::Delete($f); $gone++ }
                }
            }
        }
        if ($gone) { Write-Host "Removed $gone probe report file(s) from the users' report folders." }
        if ($Purge) {
            if (Test-Path -LiteralPath $FT.Root) { Remove-Item -LiteralPath $FT.Root -Recurse -Force; Write-Host "Deleted $($FT.Root)." }
        } elseif (Test-Path -LiteralPath $FT.Data) {
            Write-Host "Data kept in $($FT.Data) (-Report still works; -Stop -Purge deletes it)."
        }
        Write-Host 'SpyCut itself is still installed: uninstall.ps1 removes it.'
    }
}
