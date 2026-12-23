# Field test (tools/FieldTest.ps1): the summary and verdict logic, on synthetic data only.
$repo = Split-Path -Parent $PSScriptRoot
. (Join-Path $repo 'tools\FieldTest.ps1')

$T0 = [datetime]::Parse('2026-12-01T08:00:00Z', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
$Boot1 = '2026-12-01T07:55:00Z'; $Boot2 = '2026-12-02T09:00:00Z'
$Probe = 'C:\Users\alice\AppData\Local\Temp\spycut-probe\spycut-probe.exe'

function New-Sample([double]$Min, [int]$ProcId = 4242, [double]$Mb = 60, [string]$Boot = $Boot1, [hashtable]$Extra = @{}) {
    $h = [ordered]@{
        utc = $T0.AddMinutes($Min).ToString('o'); bootUtc = $Boot; installed = $true; mode = 'Test'
        watcherAlive = $true; pid = $ProcId; privateMB = $Mb; handles = 800; cpuSec = [math]::Round($Min * 60 * 0.002, 3)
        received4663 = [int]($Min * 30); received4688 = [int]($Min * 5); overflow = 0; errors = 0; watcherUpHours = $Min / 60
        auditFileSystem = $true; auditProcessCreation = $true; flushRunning = $true; flushStopped = $null
        secLogMaxMB = 256; secLogFileMB = 40; secLogHistoryHours = 300; saclLossTotal = 0; armedTargets = 30
        lockdownActive = $false; newTamperReports = 0; logVerifiedResumed = 0
    }
    foreach ($k in $Extra.Keys) { $h[$k] = $Extra[$k] }
    return [pscustomobject]$h
}

function New-Healthy([double]$Hours = 48, [int]$Step = 10) {
    $s = @()
    for ($m = 0; $m -le $Hours * 60; $m += $Step) {
        $boot = if ($m -ge 25 * 60) { $Boot2 } else { $Boot1 }
        $procId = if ($m -ge 25 * 60) { 5151 } else { 4242 }
        $up = if ($m -ge 25 * 60) { ($m - 25 * 60) / 60 } else { $m / 60 }
        $s += New-Sample -Min $m -ProcId $procId -Boot $boot -Extra @{ watcherUpHours = $up }
    }
    return $s
}

function New-ProbeIncident([datetime]$ReadUtc, [int]$DelayMs, [string]$Id) {
    [pscustomobject]@{ id = $Id; isProbe = $true; image = $Probe; severity = 'high'; kind = 'alert'
                       firstUtc = $ReadUtc.AddMilliseconds(-1).ToString('o'); eventUtc = $ReadUtc.AddMilliseconds(-1).ToString('o')
                       startUtc = $ReadUtc.AddMilliseconds($DelayMs).ToString('o'); eventToReceiveMs = $DelayMs - 5; targets = @('Chrome: Login Data') }
}

Describe 'Field test summary' {
    $now = $T0.AddHours(48.5)

    It 'passes a healthy 48 h run with detected probes across a restart' {
        $reads = @($T0.AddHours(1), $T0.AddHours(9), $T0.AddHours(26))
        $inc = @(); $i = 0; foreach ($r in $reads) { $i++; $inc += New-ProbeIncident $r (60 + $i) "P$i" }
        $s = Get-FTSummary -Samples (New-Healthy) -Probes @($reads | ForEach-Object { [pscustomobject]@{ readUtc = $_.ToString('o') } }) -Incidents $inc -NowUtc $now
        @($s.fail).Count | Should Be 0
        @($s.look).Count | Should Be 0
        $s.numbers.probes | Should Be 3
        $s.numbers.probesDetected | Should Be 3
        $s.numbers.restartsOfWindows | Should Be 1
        $s.numbers.watcherRestartsUnexpected | Should Be 0
        $s.numbers.probeReadToDetectMsMedian | Should Be 62
        $s.numbers.events4663PerMin | Should Be 30
        $s.numbers.cpuPercentAvg | Should Be 0.2
    }

    It 'fails when a probe read was not detected, and leaves a fresh one pending' {
        $old = $T0.AddHours(5); $fresh = $now.AddMinutes(-3)
        $s = Get-FTSummary -Samples (New-Healthy) -Probes @([pscustomobject]@{ readUtc = $old.ToString('o') }, [pscustomobject]@{ readUtc = $fresh.ToString('o') }) -NowUtc $now
        $s.numbers.probesMissed | Should Be 1
        @($s.fail | Where-Object { $_ -match 'NOT detected' }).Count | Should Be 1
        @($s.probes | Where-Object { $null -eq $_.detected }).Count | Should Be 1
    }

    It 'does not match one probe incident to two reads' {
        $r1 = $T0.AddHours(2); $r2 = $r1.AddSeconds(30)
        $s = Get-FTSummary -Samples (New-Healthy) -Probes @([pscustomobject]@{ readUtc = $r1.ToString('o') }, [pscustomobject]@{ readUtc = $r2.ToString('o') }) `
                           -Incidents @(New-ProbeIncident $r1 80 'P1') -NowUtc $now
        $s.numbers.probesDetected | Should Be 1
        $s.numbers.probesMissed | Should Be 1
    }

    It 'fails on a dead watcher, audit policy off, dropped events, a stopped flush and a lockdown in Test mode' {
        $smp = @(New-Healthy -Hours 4)
        $smp[3].watcherAlive = $false
        $smp[5].auditFileSystem = $false
        $smp[7].overflow = 0; $smp[8].overflow = 12; $smp[9].overflow = 12
        $smp[10].flushRunning = $false; $smp[10].flushStopped = 'ControlTrace(FLUSH) on EventLog-Security failed with error 5'
        $smp[11].lockdownActive = $true
        $s = Get-FTSummary -Samples $smp -NowUtc $T0.AddHours(4)
        ($s.fail -join "`n") | Should Match 'Watcher not running in 1'
        ($s.fail -join "`n") | Should Match 'Audit policy found off'
        ($s.fail -join "`n") | Should Match '12 event\(s\) were dropped'
        ($s.fail -join "`n") | Should Match 'error 5'
        ($s.fail -join "`n") | Should Match 'lockdown was active'
        ($s.fail -join "`n") | Should Match 'No probe ran'
    }

    It 'flags memory growth only on a long enough watcher run' {
        $smp = @(); for ($m = 0; $m -le 12 * 60; $m += 10) { $smp += New-Sample -Min $m -Mb (60 + $m / 60 * 3) }
        $s = Get-FTSummary -Samples $smp -NowUtc $T0.AddHours(12)
        $s.numbers.privateMBPerHour | Should Be 3
        ($s.look -join "`n") | Should Match 'possible leak'
        $short = @(); for ($m = 0; $m -le 3 * 60; $m += 10) { $short += New-Sample -Min $m -Mb (60 + $m / 60 * 3) }
        ((Get-FTSummary -Samples $short -NowUtc $T0.AddHours(3)).look -join "`n") | Should Not Match 'possible leak'
    }

    It 'tells an unexpected watcher restart from a planned one and from a Windows restart' {
        $smp = @((New-Sample -Min 0 -ProcId 1 -Extra @{ watcherUpHours = 2 }), (New-Sample -Min 10 -ProcId 2 -Extra @{ watcherUpHours = 0.1 }),
                 (New-Sample -Min 20 -ProcId 2 -Extra @{ watcherUpHours = 23.9 }), (New-Sample -Min 30 -ProcId 3 -Extra @{ watcherUpHours = 0.1 }),
                 (New-Sample -Min 40 -ProcId 3 -Extra @{ watcherUpHours = 5 }), (New-Sample -Min 50 -ProcId 4 -Boot $Boot2 -Extra @{ watcherUpHours = 0.1 }))
        $s = Get-FTSummary -Samples $smp -NowUtc $T0.AddHours(1)
        $s.numbers.watcherRestarts | Should Be 3
        $s.numbers.watcherRestartsUnexpected | Should Be 1
    }

    It 'groups detections that are not probes as false-positive candidates, high severity first' {
        $mk = { param($id, $sev, $kind, $img) [pscustomobject]@{ id = $id; isProbe = $false; severity = $sev; kind = $kind; image = $img; signature = 'Valid (Vendor)'
                                                                  parentImage = 'C:\Windows\explorer.exe'; targets = @('Chrome: Login Data'); firstUtc = $T0.ToString('o') } }
        $inc = @((& $mk 'A' 'low' 'crossapp' 'C:\Program Files\Edge\msedge.exe'), (& $mk 'B' 'high' 'alert' 'C:\Users\alice\AppData\Local\Tool\tool.exe'),
                 (& $mk 'C' 'high' 'alert' 'C:\Users\alice\AppData\Local\Tool\tool.exe'))
        $s = Get-FTSummary -Samples (New-Healthy -Hours 2) -Incidents $inc -NowUtc $T0.AddHours(2)
        @($s.falsePositives).Count | Should Be 2
        $s.falsePositives[0].severity | Should Be 'high'
        $s.falsePositives[0].count | Should Be 2
        $s.numbers.detectionsHigh | Should Be 2
        ($s.look -join "`n") | Should Match '2 high-severity'
        ($s.look -join "`n") | Should Match '1 low-severity'
    }

    It 'warns about a Security log that wraps in under a day, but only once it is full' {
        $smp = @(New-Healthy -Hours 2 | ForEach-Object { $_.secLogHistoryHours = 6; $_ })
        ((Get-FTSummary -Samples $smp -NowUtc $T0.AddHours(2)).look -join "`n") | Should Not Match 'Security log keeps only'
        $smp = @(New-Healthy -Hours 2 | ForEach-Object { $_.secLogHistoryHours = 6; $_.secLogFileMB = 255; $_ })
        ((Get-FTSummary -Samples $smp -NowUtc $T0.AddHours(2)).look -join "`n") | Should Match 'Security log keeps only 6 h'
    }

    It 'groups log lines that differ only in numbers' {
        $l = @(Split-FTLogLines -Lines @('2026-12-01T10:00:00.000+01:00 [ERROR] item handling failed: PID 1234 at 0x1F',
                                         '2026-12-01T10:05:00.000+01:00 [ERROR] item handling failed: PID 99 at 0xAB',
                                         '2026-12-01T10:06:00.000+01:00 [WARN] something else', 'garbage line'))
        $l.Count | Should Be 3
        $s = Get-FTSummary -Samples (New-Healthy -Hours 1) -LogLines $l -NowUtc $T0.AddHours(1)
        $s.numbers.logError | Should Be 2
        @($s.logGroups).Count | Should Be 2
        $s.logGroups[0].count | Should Be 2
    }

    It 'counts a probe reported only from the backlog (no live response) as missed' {
        $rd = $T0.AddHours(3)
        $late = [pscustomobject]@{ id = 'L1'; isProbe = $true; image = $Probe; severity = 'high'; kind = 'alert'; live = $false
                                   firstUtc = $rd.ToString('o'); eventUtc = ''; startUtc = ''; eventToReceiveMs = $null; targets = @() }
        $s = Get-FTSummary -Samples (New-Healthy) -Probes @([pscustomobject]@{ readUtc = $rd.ToString('o') }) -Incidents @($late) -NowUtc $now
        $s.numbers.probesMissed | Should Be 1
        $s.probes[0].note | Should Match 'backlog'
        $s.numbers.detectionsOtherThanProbes | Should Be 0
    }

    It 'does not count sleep as active time, nor a restart right after it as unexpected' {
        $smp = @((New-Sample -Min 0 -ProcId 1 -Extra @{ watcherUpHours = 1 }), (New-Sample -Min 10 -ProcId 1 -Extra @{ watcherUpHours = 1.2 }),
                 (New-Sample -Min 490 -ProcId 2 -Extra @{ watcherUpHours = 0.1; received4663 = 0; cpuSec = 0 }),
                 (New-Sample -Min 500 -ProcId 2 -Extra @{ watcherUpHours = 0.3; received4663 = 300; cpuSec = 1.2 }))
        $s = Get-FTSummary -Samples $smp -NowUtc $T0.AddHours(9)
        $s.numbers.watcherRestartsUnexpected | Should Be 0
        $s.numbers.watcherRestartsAfterSleep | Should Be 1
        $s.numbers.events4663PerMin | Should Be 30
        $s.numbers.cpuPercentAvg | Should Be 0.2
    }

    It 'judges the Security log history only on samples taken while the log was full' {
        $smp = @(New-Healthy -Hours 4)
        $smp[0].secLogHistoryHours = 2          # just cleared, not full: no verdict from this one
        foreach ($x in $smp[10..($smp.Count - 1)]) { $x.secLogFileMB = 255; $x.secLogHistoryHours = 80 }
        $s = Get-FTSummary -Samples $smp -NowUtc $T0.AddHours(4)
        $s.numbers.securityLogHistoryHoursMin | Should Be 80
        ($s.look -join "`n") | Should Not Match 'Security log keeps only'
    }

    It 'reports no samples as a failure instead of throwing' {
        $s = Get-FTSummary -Samples @()
        ($s.fail -join '') | Should Match 'No samples'
    }

    It 'formats a report with the verdict and the README line' {
        $reads = @($T0.AddHours(1))
        $s = Get-FTSummary -Samples (New-Healthy) -Probes @([pscustomobject]@{ readUtc = $reads[0].ToString('o') }) -Incidents @(New-ProbeIncident $reads[0] 70 'P1') -NowUtc $now
        $txt = (Format-FTReport -Summary $s) -join "`n"
        $txt | Should Match 'Result: PASS'
        $txt | Should Match 'For the README \(numbers only\): hours=48'
        $txt | Should Match 'detected after 70 ms'
    }
}

Describe 'Field test probe log' {
    It 'reads plausible tick values only, sorted and unique' {
        $a = [datetime]::new(2026, 12, 1, 8, 0, 0, [DateTimeKind]::Utc).Ticks; $b = $a + 10000000
        $t = "$b`r`n$a`r`n$a`r`ngarbage`r`n-5`r`n99`r`n"
        $r = @(ConvertFrom-FTProbeLog -Text $t)
        $r.Count | Should Be 2
        $r[0] | Should Be $a
        @(ConvertFrom-FTProbeLog -Text $null).Count | Should Be 0
    }
    It 'refuses to delete a probe folder with another name' {
        $d = Join-Path $TestDrive 'not-the-probe'; New-Item -ItemType Directory $d | Out-Null
        Remove-FTProbeDir $d
        Test-Path $d | Should Be $true
    }
    It 'deletes only the probe files and keeps a folder that holds anything else' {
        $d = Join-Path $TestDrive 'x\spycut-probe'; New-Item -ItemType Directory $d -Force | Out-Null
        Set-Content (Join-Path $d 'reads.log') '1'; Set-Content (Join-Path $d 'keep.txt') 'k'
        Remove-FTProbeDir $d
        Test-Path (Join-Path $d 'reads.log') | Should Be $false
        Test-Path (Join-Path $d 'keep.txt') | Should Be $true
        Remove-Item (Join-Path $d 'keep.txt'); Remove-FTProbeDir $d
        Test-Path $d | Should Be $false
    }
}

Describe 'Field test and the install folder' {
    It 'does not load modules from a folder somebody else could have made, by the same rule as SpyCut' {
        Import-Module (Join-Path $repo 'src\Common.psm1') -Force -DisableNameChecking
        $d = Join-Path $TestDrive 'pre'; [void][IO.Directory]::CreateDirectory($d)
        Get-FTRootDistrust $d | Should Match 'belongs to|can write to it'
        Get-FTRootDistrust (Join-Path $TestDrive 'none') | Should BeNullOrEmpty
        foreach ($x in $d, $env:ProgramData, $env:ProgramFiles, "$env:SystemRoot\System32", $env:USERPROFILE) { [bool](Get-FTRootDistrust $x) | Should Be ([bool](Get-STRootDistrust $x)) }
        $j = Join-Path $TestDrive 'pre-link'; $null = & cmd.exe /c mklink /J "$j" "$d"
        try { Get-FTRootDistrust $j | Should Match 'junction' } finally { [IO.Directory]::Delete($j, $false) }
    }
}

Describe 'Field test report parsing' {
    It 'turns a SpyCut report into an incident and recognises the probe by its path' {
        $j = [pscustomobject]@{ id = 'SpyCut_ALERT_20261201-100000'; firstUtc = $T0.ToString('o'); severity = 'high'; kind = 'alert'; mode = 'Test'; verdict = 'x'
                                process = [pscustomobject]@{ image = $Probe.ToUpperInvariant(); signature = 'NotSigned' }; targets = @('Chrome: Login Data'); eventCount = 1
                                response = [pscustomobject]@{ eventUtc = $T0.ToString('o'); startUtc = $T0.AddMilliseconds(50).ToString('o'); eventToReceiveMs = 40; receiveToStartMs = 0 } }
        $i = ConvertTo-FTIncident -ReportJson $j -ProbeExe $Probe
        $i.isProbe | Should Be $true
        $i.eventToReceiveMs | Should Be 40
        (ConvertTo-FTIncident -ReportJson $j -ProbeExe 'C:\other.exe').isProbe | Should Be $false
    }
    It 'copes with a report without a response section' {
        $i = ConvertTo-FTIncident -ReportJson ([pscustomobject]@{ id = 'x'; process = $null }) -ProbeExe $Probe
        $i.isProbe | Should Be $false
        $i.startUtc | Should Be ''
    }
}

Describe 'Field test: flush cost and losses' {
    It 'reports the Event Log service CPU and fails on lost events only when they grow during the test' {
        $smp = @()
        for ($m = 0; $m -le 120; $m += 10) { $smp += New-Sample -Min $m -Extra @{ eventLogPid = 900; eventLogCpuSec = [math]::Round($m * 60 * 0.003, 3); eventsLost = 7; realTimeBuffersLost = 0 } }
        $s = Get-FTSummary -Samples $smp -NowUtc $T0.AddHours(2)
        $s.numbers.eventLogCpuPercentAvg | Should Be 0.3
        $s.numbers.securityEventsLostDuringTest | Should Be 0
        ($s.fail -join "`n") | Should Not Match 'lost'
        $smp[-1].eventsLost = 9
        ((Get-FTSummary -Samples $smp -NowUtc $T0.AddHours(2)).fail -join "`n") | Should Match 'lost 2 event'
    }
}
