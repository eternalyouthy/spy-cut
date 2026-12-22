#Requires -Version 5.1
<#
    SpyCut - never blinded silently (D62):
      * why did the last run of the watcher end? A stop nobody announced is an alert
      * signs of tampering close together, or a stop that repeats: the network is cut (Armed mode)
      * the sensors are tested end to end every 10-20 minutes
      * config.json changed by anyone but SpyCut: reported and undone
      * one honest status line: when were the sensors last seen working?
    The decisions are plain functions of their arguments, so they can be tested without a running SpyCut.
#>
Set-StrictMode -Version 2.0
foreach ($m in 'Common', 'Engine', 'Arming', 'Lockdown', 'Response') { Import-Module (Join-Path $PSScriptRoot "$m.psm1") -DisableNameChecking }

function Get-Prop($o, [string]$n, $d = $null) { if ($null -ne $o -and $o -isnot [string] -and $o.PSObject.Properties[$n]) { return $o.$n }; return $d }
function Format-Time($Utc) { if (-not $Utc) { return 'unknown' }; return ([datetime]$Utc).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') }

$script:StaleSeconds = 180                # no heartbeat for this long (one is written every 60 s)
$script:RepeatMinutes = 30
$script:CoreKinds = 'tamper-stopped', 'tamper-frozen', 'tamper-blind', 'tamper-restart'
$script:SensorNames = [ordered]@{ files = 'file reads'; processes = 'process starts'; network = 'network accounting'; names = 'DNS names' }

# ------------------------------------------------------------------ runs of the watcher
function Get-STRunPath { Join-Path (Get-STPaths).Data 'watcher-run.json' }
function Get-STCrashPath { Join-Path (Get-STPaths).Data 'crash.json' }
function Get-STWatchdogBeatPath { Join-Path (Get-STPaths).Data 'watchdog.json' }

function Get-STClock {
    <# Time since boot with and without sleep, for a heartbeat. #>
    try { return [pscustomobject]@{ awakeMs = [SpyCut.Core.AwakeClock]::AwakeMs; upMs = [SpyCut.Core.AwakeClock]::UpMs } }
    catch { return $null }          # core not loaded
}

function New-STRunRecord {
    param([datetime]$StartedUtc = [datetime]::UtcNow)
    $c = Get-STClock
    [pscustomobject][ordered]@{ pid = $PID; startedUtc = $StartedUtc.ToString('o'); utc = [datetime]::UtcNow.ToString('o'); awakeMs = (Get-Prop $c 'awakeMs'); upMs = (Get-Prop $c 'upMs') }
}

function Get-STLastRun {
    <#
        The newest run of the watcher and its last sign of life: the heartbeat, or the note written at the very start of a
        run that has not come to its first heartbeat yet. $null if there never was one.
    #>
    param($Heartbeat, $Start)
    $h = ConvertTo-STUtcDate (Get-Prop $Heartbeat 'startedUtc'); $s = ConvertTo-STUtcDate (Get-Prop $Start 'startedUtc')
    if (-not $h) { return $(if ($s) { $Start } else { $null }) }
    if ($s -and ($s - $h).TotalSeconds -gt 1) { return $Start }
    return $Heartbeat
}

function Get-STRunKey { param($Run) return "$(Get-Prop $Run 'pid')|$((ConvertTo-STUtcDate (Get-Prop $Run 'startedUtc')).ToString('yyyyMMddHHmmss'))" }

function Test-STRebootedSince {
    <# Was Windows started again after this sign of life? By the time since boot, so a corrected clock hardly matters. #>
    param($Run, [long]$UpMs, [datetime]$Now)
    $then = Get-Prop $Run 'upMs'
    if ($null -ne $then -and $UpMs -lt [long]$then) { return $true }
    $u = ConvertTo-STUtcDate (Get-Prop $Run 'utc')
    return [bool]($u -and $Now.AddMilliseconds(-$UpMs) -gt $u.AddSeconds(5))
}

function Get-STRunAge {
    <# Seconds since the last sign of life. Sleep does not count (if the run recorded it and there was no reboot). #>
    param($Run, $Clock, [datetime]$Now)
    $u = ConvertTo-STUtcDate (Get-Prop $Run 'utc')
    if (-not $u) { return [double]::MaxValue }
    $a = Get-Prop $Run 'awakeMs'
    if ($null -ne $a -and $Clock -and -not (Test-STRebootedSince -Run $Run -UpMs $Clock.upMs -Now $Now) -and $Clock.awakeMs -ge [long]$a) { return ($Clock.awakeMs - [long]$a) / 1000 }
    return [math]::Max(0, ($Now - $u).TotalSeconds)
}

function Test-STRunAlive {
    <# Does the process of this run still exist? Its PID may belong to someone else by now, so the start time must fit too. #>
    param($Run, [scriptblock]$GetStartUtc = { param($id) [SpyCut.Core.Proc]::GetCreationUtc($id) })
    $id = Get-Prop $Run 'pid'; $s = ConvertTo-STUtcDate (Get-Prop $Run 'startedUtc')
    if (-not $id -or -not $s) { return $false }
    $c = & $GetStartUtc ([int]$id)
    return [bool]($c -and [datetime]$c -le $s.AddSeconds(5) -and [datetime]$c -gt $s.AddMinutes(-10))
}

function Get-STWatcherCondition {
    <# ok | starting (a new process, no sign of life yet) | stale (it exists, but is silent) | gone #>
    param([bool]$Alive, [bool]$TaskRunning, [double]$AgeSeconds)
    if ($Alive) { return $(if ($AgeSeconds -gt $script:StaleSeconds) { 'stale' } else { 'ok' }) }
    return $(if ($TaskRunning) { 'starting' } else { 'gone' })
}

function ConvertTo-STPowerKind {
    param([string]$Provider, [int]$Id)
    switch -Regex ("$Provider|$Id") {
        'Kernel-General\|13$'       { return 'shutdown' }
        'EventLog\|6006$'           { return 'shutdown' }
        'Kernel-Power\|109$'        { return 'shutdown' }
        'User32\|1074$'             { return 'request' }       # asked for; it may still be cancelled
        'Kernel-Power\|(42|506)$'   { return 'sleep' }
        'Kernel-Power\|(107|507)$'  { return 'resume' }
        'Kernel-Power\|41$'         { return 'unclean' }
        'EventLog\|6008$'           { return 'unclean' }
        'Kernel-General\|12$'       { return 'boot' }
        'EventLog\|6005$'           { return 'boot' }
    }
    return $null
}

function Get-STPowerEvents {
    <# Shutdowns, starts, sleep and resume from the System log since then: [{ Utc; Kind }], oldest first; $null if unreadable. #>
    param([Parameter(Mandatory)][datetime]$FromUtc)
    $ids = (12, 13, 41, 42, 107, 109, 506, 507, 1074, 6005, 6006, 6008 | ForEach-Object { "EventID=$_" }) -join ' or '
    $x = "*[System[($ids) and TimeCreated[@SystemTime>='$($FromUtc.ToUniversalTime().ToString('o'))']]]"
    $out = @()
    try { $ev = @(Get-WinEvent -LogName System -FilterXPath $x -MaxEvents 500 -ErrorAction Stop) }
    catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return , @() }; Write-STLog WARN "System log not read: $($_.Exception.Message)"; return $null }
    foreach ($e in $ev) { $k = ConvertTo-STPowerKind $e.ProviderName $e.Id; if ($k) { $out += [pscustomobject]@{ Utc = $e.TimeCreated.ToUniversalTime(); Kind = $k } } }
    return , @($out | Sort-Object Utc)
}

function Get-STRunEnd {
    <#
        Why did this run of the watcher end? { Kind; Text }. Kind: planned | install | uninstall | watchdog | finished
        (announced), crash, shutdown, or unexpected: nobody announced it.
        -Stop / -Crash: the last announced stop and the last crash note. They count only if the run really ended then.
        -Power: Get-STPowerEvents, $null if the System log could not be read.
    #>
    param([Parameter(Mandatory)]$Run, $Stop, $Crash, [bool]$Rebooted, $Power)
    $started = ConvertTo-STUtcDate (Get-Prop $Run 'startedUtc'); $seen = ConvertTo-STUtcDate (Get-Prop $Run 'utc')
    $at = ConvertTo-STUtcDate (Get-Prop $Stop 'utc')
    # The last heartbeat is at most 60 s old when a run ends. A run that went on well after the note was not ended by it.
    if ($at -and $at -ge $started -and $seen -le $at.AddSeconds(90)) {
        $r = [string](Get-Prop $Stop 'reason')
        return [pscustomobject]@{ Kind = $(if ($r) { $r } else { 'planned' }); Text = [string](Get-Prop $Stop 'detail') }
    }
    $at = ConvertTo-STUtcDate (Get-Prop $Crash 'utc')
    if ($at -and $at -ge $started -and [string](Get-Prop $Crash 'pid') -eq [string](Get-Prop $Run 'pid')) { return [pscustomobject]@{ Kind = 'crash'; Text = [string](Get-Prop $Crash 'error') } }

    $after = @($Power | Where-Object { $_ -and $_.Utc -ge $seen.AddSeconds(-10) })
    # Sleep between the last sign of life and the shutdown is no gap: count from the last resume.
    $limit = { param($down) $from = $seen; foreach ($p in $after) { if ($p.Utc -le $down -and $p.Kind -eq 'resume') { $from = $p.Utc } }; ($down - $from).TotalMinutes }
    if ($Rebooted) {
        if ($null -eq $Power) { return [pscustomobject]@{ Kind = 'shutdown'; Text = 'Windows was restarted (the System log could not be read)' } }
        # A shutdown can take long (updates), and programs end early in it: from the request on, everything belongs to it.
        $down = @($after | Where-Object { $_.Kind -in 'shutdown', 'request', 'sleep' }) | Select-Object -First 1
        $asked = @($Power | Where-Object { $_.Kind -eq 'request' -and $_.Utc -lt $seen -and $_.Utc -gt $seen.AddHours(-2) }).Count
        if (-not $down -or $asked -or (& $limit $down.Utc) -le 5) { return [pscustomobject]@{ Kind = 'shutdown'; Text = 'Windows was shut down or restarted' } }
        return [pscustomobject]@{ Kind = 'unexpected'; Text = "it had been gone for a while when Windows was shut down at $(Format-Time $down.Utc)" }
    }
    # "Shut down" with Fast Startup is no reboot: Windows hibernates and comes back with the same time since boot.
    $down = @($after | Where-Object { $_.Kind -eq 'shutdown' }) | Select-Object -First 1
    if (-not $down) { $q = @($after | Where-Object { $_.Kind -eq 'request' }) | Select-Object -First 1; if ($q) { $down = @($after | Where-Object { $_.Kind -eq 'sleep' -and $_.Utc -ge $q.Utc }) | Select-Object -First 1 } }
    if ($down -and (& $limit $down.Utc) -le 5) { return [pscustomobject]@{ Kind = 'shutdown'; Text = 'Windows was shut down' } }
    return [pscustomobject]@{ Kind = 'unexpected'; Text = 'nobody announced it' }
}

function Resolve-STRunEnd {
    <#
        Judges the end of a run once: watchdog and watcher both look, whoever comes first gets the verdict, the other
        one $null. The verdict of Get-STRunEnd plus Run.
    #>
    param([Parameter(Mandatory)]$Run, $Clock = (Get-STClock), [datetime]$Now = [datetime]::UtcNow, [scriptblock]$PowerEvents = { param($from) Get-STPowerEvents -FromUtc $from })
    $paths = Get-STPaths
    $key = Get-STRunKey $Run
    $stop = Invoke-STLocked {
        $s = Open-STState
        if ([string](Get-Prop $s 'watcherJudged') -eq $key) { return 'judged' }
        $s | Add-Member -NotePropertyName watcherJudged -NotePropertyValue $key -Force
        Save-STJson -InputObject $s -Path $paths.State
        return (Get-Prop $s 'watcherStop')
    }
    if ($stop -is [string]) { return $null }
    $crash = $null; try { $crash = Read-STJson (Get-STCrashPath) } catch { }
    $power = & $PowerEvents (ConvertTo-STUtcDate $Run.utc).AddHours(-2)
    $e = Get-STRunEnd -Run $Run -Stop $stop -Crash $crash -Rebooted (Test-STRebootedSince -Run $Run -UpMs $Clock.upMs -Now $Now) -Power $power
    $e | Add-Member -NotePropertyName Run -NotePropertyValue $Run
    return $e
}

# ------------------------------------------------------------------ what was going on at that moment
function Select-STStopSuspects {
    <#
        From the process starts around the stop: commands that end programs, tasks or logs, and programs outside Windows
        and Program Files. Event data is untrusted text: it is only printed, on one line, cut to length.
    #>
    param([object[]]$Starts = @(), [string[]]$NormalRoots = @(), [string]$OwnFolder)
    $cmd = '(?i)taskkill|Stop-Process|\bspps\b|Stop-ScheduledTask|Disable-ScheduledTask|Unregister-ScheduledTask|Stop-Service|NtSuspendProcess|pssuspend|pskill|schtasks\S*\s.*/(end|change|delete)|\bsc(\.exe)?"?\s+(stop|config|delete)|\bnet1?(\.exe)?"?\s+stop|logman\S*\s+(stop|delete)|wevtutil\S*\s+(cl|clear-log|sl)|Clear-EventLog|auditpol|wmic\S*\s.*(terminate|delete)'
    $a = @(); $b = @{}
    foreach ($s in $Starts) {
        if (-not $s -or -not $s.Image) { continue }
        $line = [string]$s.CommandLine
        if ($OwnFolder -and $line.IndexOf($OwnFolder, [StringComparison]::OrdinalIgnoreCase) -ge 0) { continue }
        $text = Format-STOneLine -Max 400 "$(Format-Time $s.Utc)  $($s.Image)$(if ($line) { "  [$line]" })$(if ($s.ParentImage) { "  started by $($s.ParentImage)" })"
        if ("$($s.Image) $line" -match $cmd) { $a += $text; continue }
        $normal = @($NormalRoots | Where-Object { $_ -and ([string]$s.Image).StartsWith($_.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) }).Count
        if (-not $normal) { $b[[string]$s.Image] = $text }
    }
    return [pscustomobject]@{ Commands = @($a | Select-Object -Last 10); Programs = @($b.Values | Sort-Object | Select-Object -Last 10) }
}

function Get-STProcessStarts {
    <# Process creations (4688) from the Security log in a time window, at most 3000. #>
    param([datetime]$FromUtc, [datetime]$ToUtc)
    $x = "*[System[(EventID=4688) and TimeCreated[@SystemTime>='$($FromUtc.ToUniversalTime().ToString('o'))' and @SystemTime<='$($ToUtc.ToUniversalTime().ToString('o'))']]]"
    $out = New-Object Collections.Generic.List[object]
    try {
        foreach ($e in @(Get-WinEvent -LogName Security -FilterXPath $x -MaxEvents 3000 -ErrorAction Stop)) {
            $p = $e.Properties
            if ($p.Count -lt 14) { continue }
            $out.Add([pscustomobject]@{ Utc = $e.TimeCreated.ToUniversalTime(); Image = [string]$p[5].Value; CommandLine = [string]$p[8].Value; ParentImage = [string]$p[13].Value })
        }
    } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { Write-STLog WARN "process starts around the stop not read: $($_.Exception.Message)" } }
    return @($out | Sort-Object Utc)
}

function Get-STStopContext {
    <# The report lines about what ran around the last sign of life. #>
    param([Parameter(Mandatory)][datetime]$SeenUtc)
    $to = $SeenUtc.AddMinutes(6); if ($to -gt [datetime]::UtcNow) { $to = [datetime]::UtcNow }
    $m = Get-STMachineFolders
    $s = Select-STStopSuspects -Starts (Get-STProcessStarts -FromUtc $SeenUtc.AddMinutes(-3) -ToUtc $to) -NormalRoots @($m.SystemRoot, $m.ProgramFiles, $m.ProgramFilesX86) -OwnFolder (Get-STPaths).App
    $l = @()
    if ($s.Commands.Count) { $l += 'Commands around that time that can stop programs, tasks or logs:'; $l += @($s.Commands | ForEach-Object { "    $_" }) }
    if ($s.Programs.Count) { $l += 'Programs outside Windows and Program Files started around that time (not necessarily bad):'; $l += @($s.Programs | ForEach-Object { "    $_" }) }
    if (-not $l.Count) { $l += 'The Security log shows no suspicious process start around that time.' }
    return $l
}

# ------------------------------------------------------------------ alerts and the preventive lockdown
function Get-STSelfDefenseOptions {
    param($Config)
    $v = [string](Get-Prop (Get-Prop $Config 'selfDefense') 'lockdownOnStop' 'repeat')
    [pscustomobject]@{ lockdownOnStop = $(if ($v -in 'repeat', 'always', 'never') { $v } else { 'repeat' }) }
}

function Test-STTamperLockdown {
    <#
        Cut the network? { Lock; Why }. Only in Armed mode, and only if SpyCut itself was stopped, frozen or blinded and
          * that happened again within 30 minutes, or came together with another sign of tampering, or
          * the watcher could not be started again (kind tamper-restart), or
          * the setting says 'always'.
        One stop alone is an alert, not a lockdown. Nothing from before the last restore counts.
    #>
    param([object[]]$Signals = @(), [string]$Setting = 'repeat', [string]$Mode, [bool]$LockActive, $EndedUtc, [datetime]$Now = [datetime]::UtcNow)
    $no = [pscustomobject]@{ Lock = $false; Why = '' }
    if ($Mode -ne 'Armed' -or $LockActive -or $Setting -eq 'never') { return $no }
    $ended = ConvertTo-STUtcDate $EndedUtc
    $list = @()
    foreach ($s in @($Signals | Where-Object { $_ } | Sort-Object { ConvertTo-STUtcDate $_.utc })) {
        $t = ConvertTo-STUtcDate $s.utc
        if (-not $t -or $t -gt $Now.AddMinutes(1) -or ($Now - $t).TotalMinutes -gt $script:RepeatMinutes -or ($ended -and $t -le $ended)) { continue }
        # Watchdog and self-test may both notice the same thing: one event.
        if (@($list | Where-Object { $_.Cause -eq [string]$s.cause -and ($t - $_.Utc).TotalMinutes -lt 2 }).Count) { continue }
        $list += [pscustomobject]@{ Utc = $t; Kind = [string]$s.kind; Cause = [string]$s.cause }
    }
    $core = @($list | Where-Object { $script:CoreKinds -contains $_.Kind })
    if (-not $core.Count) { return $no }
    if (@($core | Where-Object { $_.Kind -eq 'tamper-restart' }).Count) { return [pscustomobject]@{ Lock = $true; Why = 'SpyCut was stopped and its watcher could not be started again' } }
    if ($list.Count -ge 2) { return [pscustomobject]@{ Lock = $true; Why = "$($list.Count) signs of tampering with SpyCut within $($script:RepeatMinutes) minutes" } }
    if ($Setting -eq 'always') { return [pscustomobject]@{ Lock = $true; Why = 'SpyCut was stopped or blinded (setting: always cut the network then)' } }
    return $no
}

function Invoke-STPreventiveLockdown {
    <# Cuts the network without a detected theft and records it like any lockdown (Restore lifts it). -Pump: the running watcher. #>
    param([Parameter(Mandatory)]$Options, $Pump)
    $paths = Get-STPaths
    $ld = if ($Pump) { $Pump.Responder.Lockdown } else { New-STLayeredLockdown $Options }
    $r = $ld.Apply()
    $ad = @()
    if (-not $r.Ok) { try { $ad = @(Invoke-STAdapterLockdown) } catch { Write-STLog ERROR "adapters not disabled: $_" } }
    $off = @($ad | Where-Object { $_.ok })
    $rules = [string[]]@($r.RulesEnabled)
    if ($r.Ok -or $off.Count -or $rules.Count) {
        $method = if ($r.Ok) { [string]$r.Method } else { @(@(if ($off.Count) { 'adapters' }) + @(if ($rules.Count) { 'firewall' })) -join '+' }
        Invoke-STLocked {
            $s = Open-STState
            [void](Set-STLockdownRecord -State $s -Method $method -Rules $rules -ProfilesTurnedOn ([int[]]@($r.ProfilesTurnedOn)) -Adapters $ad -Wfp:([bool]$r.WfpOk))
            Save-STJson -InputObject $s -Path $paths.State -Depth 12
        }
        if ($Pump) {
            $Pump.Responder.LockdownActive = $true
            if ($Pump.Responder.Guard) { $Pump.Responder.Guard.Arm([bool]$r.WfpOk, $rules, [string[]]@($off | ForEach-Object { $_.interfaceGuid })) }
        }
    }
    return [pscustomobject]@{ Ok = [bool]($r.Ok -or $off.Count); Error = [string]$r.Error; Method = $(if ($r.Ok) { [string]$r.Method } else { 'adapters' }) }
}

function Get-STTamperAdvice {
    return @('What to do now:',
             '  1. Run a Microsoft Defender Offline scan (Windows Security > Virus & threat protection > Scan options).',
             '  2. Change your passwords from ANOTHER device, and end the other sessions of your messengers and accounts.',
             '  3. If the scan finds something, or this happens again: consider reinstalling Windows.')
}

function Invoke-STTamperCheck {
    <# After any sign of tampering: cut the network if the rule says so. Returns { Lock; Why; Result }. #>
    param([Parameter(Mandatory)]$Config, $Pump)
    $state = $null; try { $state = Read-STJson (Get-STPaths).State } catch { }
    $d = Test-STTamperLockdown -Signals (Get-STTamperSignals) -Setting (Get-STSelfDefenseOptions $Config).lockdownOnStop -Mode ([string]$Config.mode) `
            -LockActive (Test-STLockdownActive $state) -EndedUtc (Get-Prop (Get-Prop $state 'lockdown') 'endedUtc')
    $d | Add-Member -NotePropertyName Result -NotePropertyValue $null
    if ($d.Lock) {
        $d.Result = Invoke-STPreventiveLockdown -Options (Get-STResponseOptions $Config) -Pump $Pump
        Write-STLog ALERT "preventive lockdown: $($d.Why): $(if ($d.Result.Ok) { "network blocked ($($d.Result.Method))" } else { "FAILED: $($d.Result.Error)" })"
    }
    return $d
}

function Send-STTamperAlert {
    <#
        SpyCut was stopped, frozen, blinded, or its settings were changed: remembers the sign, cuts the network if the rule
        says so, then report + message box + event log. Returns { Report; Lock }.
    #>
    param([Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Title, [string[]]$Details = @(), [string]$Cause = '', [Parameter(Mandatory)]$Config, $Pump)
    Add-STTamperSignal -Kind $Kind -Cause $Cause
    $d = Invoke-STTamperCheck -Config $Config -Pump $Pump
    $net = Get-STLockLines $d $Config
    $f = Write-STSystemAlert -Title $(if ($d.Lock -and $d.Result.Ok) { "$Title Your network is now off." } else { $Title }) -Details ($Details + $net.Details) -Kind $Kind -Advice (Get-STTamperAdvice) -BoxExtra $net.Box -BoxMinutes 5
    if ($d.Lock -and $d.Result.Ok) { Add-STLockdownIncident ([IO.Path]::GetFileNameWithoutExtension($f)) }
    return [pscustomobject]@{ Report = $f; Lock = [bool]($d.Lock -and $d.Result.Ok) }
}

function Send-STTamperLockdown {
    <# For the alerts that only remember a sign (audit policy, log, tasks, ...): cuts the network if they add up. Returns $true if it did. #>
    param([Parameter(Mandatory)]$Config, $Pump)
    $d = Invoke-STTamperCheck -Config $Config -Pump $Pump
    if (-not $d.Lock) { return $false }
    $net = Get-STLockLines $d $Config
    $f = Write-STSystemAlert -Title $(if ($d.Result.Ok) { 'SpyCut cut the network as a precaution.' } else { 'SpyCut is being tampered with and could not cut the network.' }) -Details $net.Details -Kind 'tamper-lockdown' -Advice (Get-STTamperAdvice) -BoxExtra $net.Box -BoxMinutes 5
    if ($d.Result.Ok) { Add-STLockdownIncident ([IO.Path]::GetFileNameWithoutExtension($f)) }
    return [bool]$d.Result.Ok
}

function Get-STLockLines($Decision, $Config) {
    if (-not $Decision.Lock) { return [pscustomobject]@{ Details = @('The network was not cut: that happens in Armed mode if it repeats within 30 minutes or comes together with other tampering.'); Box = '' } }
    if (-not $Decision.Result.Ok) { return [pscustomobject]@{ Details = @("The network should have been cut ($($Decision.Why)), but that FAILED: $($Decision.Result.Error)", 'Disconnect the PC from the network yourself.'); Box = 'SpyCut could NOT cut the network: disconnect this PC yourself.' } }
    $sc = (Get-STResponseOptions $Config).restoreShortcut
    return [pscustomobject]@{
        Details = @("The network was cut as a precaution: $($Decision.Why). SpyCut has not seen a theft, but it may have been blind.", "To get it back: $(if ($sc) { "double-click the '$sc' shortcut on your Desktop" } else { 'run emergency-restore.cmd' }).")
        Box = "The network is off as a precaution. To get it back: $(if ($sc) { "the '$sc' shortcut on your Desktop" } else { 'emergency-restore.cmd' })."
    }
}

function Add-STLockdownIncident([string]$Id) {
    try {
        Invoke-STLocked {
            $s = Open-STState
            if (Test-STLockdownActive $s) { [void](Set-STLockdownRecord -State $s -IncidentId $Id); if (-not $s.lockdown.incidentId) { $s.lockdown.incidentId = $Id }; Save-STJson -InputObject $s -Path (Get-STPaths).State -Depth 12 }
        }
    } catch { Write-STLog WARN "lockdown record not linked to its report: $_" }
}

function Send-STRunEndAlert {
    <# What to do about the end of a run (Resolve-STRunEnd). Nothing for an announced stop, a log line for one crash. Returns what it did. #>
    param([Parameter(Mandatory)]$End, [Parameter(Mandatory)]$Config, $Pump, [string]$NowText = 'It has been started again.')
    $seen = ConvertTo-STUtcDate $End.Run.utc
    if ($End.Kind -eq 'crash') {
        $again = @(Get-STTamperSignals | Where-Object { $_.kind -eq 'crash' -and ([datetime]::UtcNow - (ConvertTo-STUtcDate $_.utc)).TotalMinutes -le $script:RepeatMinutes }).Count
        Add-STTamperSignal -Kind crash
        Write-STLog WARN "the watcher had stopped because of an error of its own: $($End.Text)"
        # An attacker can provoke errors, too: a series is worth a word, but no lockdown.
        if ($again) { [void](Write-STSystemAlert -Health -Title 'SpyCut crashed more than once within 30 minutes.' -Details @("Last sign of life: $(Format-Time $seen)", "Error: $(Format-STOneLine $End.Text)", $NowText, 'If this goes on, please report it on GitHub (without personal data).')) }
        return 'crash'
    }
    if ($End.Kind -ne 'unexpected') { Write-STLog INFO "the previous watcher run ended: $($End.Kind)$(if ($End.Text) { " ($($End.Text))" })"; return 'explained' }
    [void](Send-STTamperAlert -Kind 'tamper-stopped' -Config $Config -Pump $Pump -Title 'Something other than SpyCut stopped SpyCut.' -Details (@(
        'This usually means that malware on this PC knows about SpyCut. If you ended it yourself (Task Manager, Task Scheduler), nothing is wrong.',
        "How: its process was ended ($($End.Text)). Last sign of life: $(Format-Time $seen).", $NowText) + @(Get-STStopContext -SeenUtc $seen)))
    return 'alert'
}

function Send-STFrozenAlert {
    param([Parameter(Mandatory)]$Run, [bool]$Suspended, [Parameter(Mandatory)]$Config, [string]$NowText)
    $seen = ConvertTo-STUtcDate $Run.utc
    [void](Send-STTamperAlert -Kind 'tamper-frozen' -Config $Config -Title $(if ($Suspended) { 'Something froze SpyCut.' } else { 'SpyCut stopped responding.' }) -Details (@(
        $(if ($Suspended) { 'All its threads were suspended. Programs do not do that to each other by accident: this usually means that malware on this PC knows about SpyCut.' }
          else { 'Its process was there, but gave no sign of life. Malware that knows about SpyCut can cause this; so can a very overloaded PC.' }),
        "Last sign of life: $(Format-Time $seen).", $NowText) + @(Get-STStopContext -SeenUtc $seen)))
}

function Test-STAllThreadsSuspended {
    param([int]$ProcessId)
    try {
        $t = @((Get-Process -Id $ProcessId -ErrorAction Stop).Threads)
        return [bool]($t.Count -and -not @($t | Where-Object { -not ($_.ThreadState -eq 'Wait' -and $_.WaitReason -eq 'Suspended') }).Count)
    } catch { return $false }
}

# ------------------------------------------------------------------ is the watchdog alive? (asked by the watcher)
function Get-STWatchdogCondition {
    <# ok | missing | disabled | late (no run for 3 intervals of 5 minutes; sleep does not count) #>
    param([bool]$Exists, [bool]$Enabled, [double]$AgeSeconds, [double]$WatcherAgeSeconds)
    if (-not $Exists) { return 'missing' }
    if (-not $Enabled) { return 'disabled' }
    if ([math]::Min($AgeSeconds, $WatcherAgeSeconds) -gt 960) { return 'late' }
    return 'ok'
}

# ------------------------------------------------------------------ config.json
function Get-STFlatConfig($Object, [string]$Prefix, [hashtable]$Out, [int]$Depth = 0) {
    if ($Depth -gt 16) { return }
    if ($Object -is [Management.Automation.PSCustomObject]) {
        foreach ($p in $Object.PSObject.Properties) { Get-STFlatConfig $p.Value $(if ($Prefix) { "$Prefix.$($p.Name)" } else { $p.Name }) $Out ($Depth + 1) }
    } elseif ($Object -is [Array]) {
        $i = 0
        foreach ($x in $Object) {
            $label = "$i"
            foreach ($n in 'image', 'path', 'id', 'sid') { if ($x -is [Management.Automation.PSCustomObject] -and $x.PSObject.Properties[$n] -and $x.$n) { $label = [string]$x.$n; if ($x.PSObject.Properties['user'] -and $x.user) { $label += "/$($x.user)" }; break } }
            if ($x -is [string]) { $label = $x }
            $key = "$Prefix[$label]"; $k = 2; while ($Out.ContainsKey($key)) { $key = "$Prefix[$label#$k]"; $k++ }
            if ($x -is [Management.Automation.PSCustomObject]) { $Out[$key] = '' }
            if ($x -is [string]) { $Out[$key] = '' } else { Get-STFlatConfig $x $key $Out ($Depth + 1) }
            $i++
        }
    } else { $Out[$Prefix] = [string]$Object }
}

function Compare-STConfig {
    <# What differs between the approved config.json and the one found, in words, the important parts first. #>
    param([string]$Approved, [string]$Found, [int]$Max = 12)
    if (-not $Found) { return @('config.json was deleted') }
    try { $n = $Found | ConvertFrom-Json } catch { $n = $null }
    if ($n -isnot [Management.Automation.PSCustomObject]) { return @('config.json was damaged (no valid JSON)') }
    $a = @{}; $b = @{}
    Get-STFlatConfig ($Approved | ConvertFrom-Json) '' $a; Get-STFlatConfig $n '' $b
    $l = @()
    foreach ($k in $b.Keys) { if (-not $a.ContainsKey($k)) { $l += [pscustomobject]@{ Key = $k; Text = "added: $k$(if ($b[$k]) { " = $($b[$k])" })" } } elseif ($a[$k] -cne $b[$k]) { $l += [pscustomobject]@{ Key = $k; Text = "changed: $k from '$($a[$k])' to '$($b[$k])'" } } }
    foreach ($k in $a.Keys) { if (-not $b.ContainsKey($k)) { $l += [pscustomobject]@{ Key = $k; Text = "removed: $k" } } }
    # A new list entry is one line, not one per field.
    $l = @($l | Where-Object { $e = $_; $verb = ($e.Text -split ':')[0]; $verb -eq 'changed' -or -not @($l | Where-Object { $_.Key.Length -lt $e.Key.Length -and $e.Key.StartsWith("$($_.Key).", [StringComparison]::Ordinal) -and $_.Text.StartsWith($verb) }).Count })
    $l = @($l | Sort-Object @{ e = { if ($_.Key -match '^mode$') { 0 } elseif ($_.Key -match '^whitelist') { 1 } elseif ($_.Key -match '^(response|selfDefense|core)') { 2 } else { 3 } } }, Key)
    $out = @($l | Select-Object -First $Max | ForEach-Object { Format-STOneLine -Max 300 $_.Text })
    if ($l.Count -gt $Max) { $out += "... and $($l.Count - $Max) more" }
    if (-not $out.Count) { $out = @('only the formatting of the file') }
    return $out
}

function Confirm-STConfig {
    <#
        Is config.json the version SpyCut wrote itself? If not, the approved version is put back.
        { Status; Text; Diff }. Status: ok | baseline (first run of a version that checks) | completed (a write of ours that
        was cut off) | reverted | kept (changed, but there is no approved copy to go back to) | missing.
        -KnownText: the version the running watcher holds in memory, in case the copy on disk is gone too.
    #>
    param([string]$KnownText)
    $paths = Get-STPaths
    # The usual case costs one read and no lock. An announced change always has another text.
    if ($KnownText) { $t = Read-STText $paths.Config; if ($t -and $t -ceq $KnownText) { return [pscustomobject]@{ Status = 'ok'; Text = $t; Diff = @() } } }
    return Invoke-STLocked {
        $ap = Get-STApprovedConfigPath
        $r = [pscustomobject]@{ Status = 'ok'; Text = (Read-STText $paths.Config); Diff = @() }
        $h = if ($r.Text) { Get-STTextHash $r.Text } else { '' }
        $copy = Read-STText $ap; $ah = if ($copy) { Get-STTextHash $copy } else { '' }
        $state = $null; try { $state = Read-STJson $paths.State } catch { }
        $chg = Get-Prop $state 'configChange'
        $want = [string](Get-Prop $chg 'sha256')
        if (-not $want) { $want = $ah }
        if (-not $want -and $KnownText) { $want = Get-STTextHash $KnownText }
        $approve = {
            param([string]$Text)
            Write-STAtomicText -Path $ap -Text $Text
            if ($state -is [Management.Automation.PSCustomObject]) {
                $state | Add-Member -NotePropertyName configChange -NotePropertyValue ([pscustomobject][ordered]@{ utc = [datetime]::UtcNow.ToString('o'); by = 'check'; sha256 = (Get-STTextHash $Text); previousSha256 = $null }) -Force
                Save-STJson -InputObject $state -Path $paths.State
            }
        }
        if (-not $want) {
            if (-not $r.Text) { $r.Status = 'missing'; return $r }
            & $approve $r.Text
            $r.Status = 'baseline'; return $r
        }
        if ($h -eq $want) { if ($ah -ne $h) { Write-STAtomicText -Path $ap -Text $r.Text }; return $r }
        # Our own write, cut off by a crash or a power failure: announced, but the files are still the old ones ...
        $before = [string](Get-Prop $chg 'previousSha256')
        if ($h -and $h -eq $ah -and $h -eq $before) { & $approve $r.Text; $r.Status = 'completed'; return $r }
        # ... or the copy is new and config.json is still the version before.
        $when = ConvertTo-STUtcDate (Get-Prop $chg 'utc')
        if ($h -and $ah -eq $want -and $h -eq $before -and $when -and [math]::Abs(([datetime]::UtcNow - $when).TotalMinutes) -lt 10) {
            Write-STAtomicText -Path $paths.Config -Text $copy
            $r.Text = $copy; $r.Status = 'completed'; return $r
        }
        $good = if ($ah -eq $want) { $copy } elseif ($KnownText) { $KnownText } elseif ($copy -and $ah -ne $h) { $copy } else { $null }
        if ($good) { try { if (($good | ConvertFrom-Json) -isnot [Management.Automation.PSCustomObject]) { $good = $null } } catch { $good = $null } }
        if (-not $good) {
            if (-not $r.Text) { $r.Status = 'missing'; return $r }
            $r.Status = 'kept'; $r.Diff = @('the approved copy is gone or was changed as well, so SpyCut cannot tell what was changed')
            & $approve $r.Text
            return $r
        }
        $r.Diff = @(Compare-STConfig -Approved $good -Found $r.Text)
        Write-STAtomicText -Path $paths.Config -Text $good
        if ((Get-STTextHash $good) -ne $want -or $ah -ne $want) { & $approve $good }
        $r.Text = $good; $r.Status = 'reverted'
        return $r
    }
}

function Send-STConfigAlert {
    <# Reports what Confirm-STConfig found. Returns $true if there was something to report. #>
    param([Parameter(Mandatory)]$Check, $Pump)
    if ($Check.Status -eq 'completed') { Write-STLog WARN 'config.json: a write of SpyCut that had been cut off was completed'; return $false }
    if ($Check.Status -notin 'reverted', 'kept') { return $false }
    $cfg = $Check.Text | ConvertFrom-Json
    $done = if ($Check.Status -eq 'reverted') { 'SpyCut put its own version back.' } else { 'It could not be undone: check the mode and the trusted programs in the Restore window, or reinstall SpyCut.' }
    [void](Send-STTamperAlert -Kind 'tamper-config' -Config $cfg -Pump $Pump -Title "SpyCut's settings were changed from outside SpyCut. $done" -Details (@(
        'The file is config.json: the mode and the list of trusted programs. Only administrators can write it.',
        'To change settings, use the Restore window or run install.ps1 again; edits by hand are always undone.') + @($Check.Diff)))
    return $true
}

# ------------------------------------------------------------------ self-test of the sensors
function New-STSelfTestState {
    <# -Previous: heartbeat.sensors of the last run: a sensor that worked before and now does not is an alert. #>
    param($Previous, [long]$NowMs = 0, [long]$FirstDelayMs = 20000)
    $v = [ordered]@{}
    foreach ($s in $script:SensorNames.Keys) { $v[$s] = [string](Get-Prop $Previous $s '') }
    [pscustomobject]@{ Verified = $v; Failed = @(); Known = @(); Attempt = 1; DueMs = $NowMs + $FirstDelayMs; Inconclusive = 0; Problem = ''; LastTestUtc = ''; Tests = 0 }
}

function Step-STSelfTest {
    <#
        Takes one test result and says what to do now:
          none | passed | repair (two failed in a row: repair, then test again) | recovered (works again after the repair)
          | blind (still not) | unsupported (never worked on this PC) | unverified (the test itself keeps failing)
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Result, [long]$NowMs, [long]$IntervalMs)
    $State.Tests++
    $State.LastTestUtc = [datetime]::UtcNow.ToString('o')
    $seen = @{ files = $Result.Files; processes = $Result.Processes; network = $Result.Network; names = $Result.Names }
    $known = @($State.Verified.Keys | Where-Object { $State.Verified[$_] })
    foreach ($s in $seen.Keys) { if ($seen[$s]) { $State.Verified[$s] = $State.LastTestUtc } }
    if (-not $Result.Conclusive) {
        # The test process could not run properly (a busy PC right after boot, sleep): says nothing about the sensors.
        $State.Inconclusive++; $State.Problem = [string]$Result.Problem
        $State.DueMs = $NowMs + $(if ($State.Inconclusive -le 3) { 120000 } else { $IntervalMs })
        return $(if ($State.Inconclusive -eq 5) { 'unverified' } else { 'none' })
    }
    $State.Inconclusive = 0; $State.Problem = ''
    $failed = @($script:SensorNames.Keys | Where-Object { -not $seen[$_] })
    if (-not $failed.Count) {
        $was = $State.Attempt
        $State.Attempt = 1; $State.DueMs = $NowMs + $IntervalMs
        if ($was -ge 3) { return 'recovered' }          # .Failed still says what it was
        $State.Failed = @(); $State.Known = @()
        return 'passed'
    }
    $State.Failed = $failed
    $State.Known = @($failed | Where-Object { $known -contains $_ })          # worked before on this PC
    if ($State.Attempt -eq 1) { $State.Attempt = 2; $State.DueMs = $NowMs + 30000; return 'none' }
    if ($State.Attempt -eq 2) { $State.Attempt = 3; $State.DueMs = $NowMs + 10000; return 'repair' }
    $State.Attempt = 2; $State.DueMs = $NowMs + $IntervalMs
    return $(if ($State.Known.Count) { 'blind' } else { 'unsupported' })
}

function Get-STSelfTestInterval { return [long](Get-Random -Minimum 600 -Maximum 1201) * 1000 }

function Get-STSensorRecord {
    <# For the heartbeat: when each sensor was last seen working, and what does not work now. #>
    param([Parameter(Mandatory)]$State)
    $o = [ordered]@{}
    foreach ($s in $State.Verified.Keys) { $o[$s] = $State.Verified[$s] }
    $o.failed = @($(if ($State.Attempt -ge 2) { $State.Failed })); $o.problem = $State.Problem; $o.lastTestUtc = $State.LastTestUtc; $o.tests = $State.Tests
    return [pscustomobject]$o
}

function Format-STSensors([string[]]$Names) { return (@($Names | ForEach-Object { $script:SensorNames[$_] }) -join ', ') }

function Initialize-STCanary {
    <# The file the self-test reads, with our audit entry on it. Returns { Path; Error; Rearmed }. #>
    $p = Join-Path (Get-STPaths).Data 'selftest.bin'
    $r = [pscustomobject]@{ Path = $p; Error = $null; Rearmed = $false }
    try {
        Assert-STRuntimePath $p
        if (-not [IO.File]::Exists($p)) { [IO.File]::WriteAllText($p, 'SpyCut reads this file itself to check that it can still see file reads.') }
        Enable-STSecurityPrivilege
        $s = Set-STTargetSacl ([pscustomobject]@{ path = $p; kind = 'file'; inherit = 'none' })
        if (-not $s.ok) { $r.Error = $s.error }
        $r.Rearmed = [bool]($s.ok -and -not $s.preexisting)
    } catch { $r.Error = $_.Exception.Message }
    return $r
}

function Start-STSelfTest {
    param([Parameter(Mandatory)]$Test, [Parameter(Mandatory)][string]$Canary, [string]$Dll, [int]$EventTimeoutMs)
    $ps = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
    $line = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Canary "{1}"' -f (Join-Path $PSScriptRoot 'SelfTestProbe.ps1'), $Canary
    if ($Dll) { $line += ' -Dll "{0}"' -f $Dll }
    $Test.Begin($ps, $line, $EventTimeoutMs)
}

function Repair-STSensors {
    <# Looks for the cause of what the self-test missed and repairs what can be repaired: { Cause; Lines[] }. #>
    param([string[]]$Failed, [Parameter(Mandatory)]$Pump, $Net, [Parameter(Mandatory)][string]$Query)
    $l = @(); $cause = 'sensors'
    if (@($Failed | Where-Object { $_ -in 'files', 'processes' }).Count) {
        try {
            if ([SpyCut.Core.Svc]::State('EventLog') -ne 4) { $e = [SpyCut.Core.Svc]::Start('EventLog', 10000); $cause = 'eventlog'; $l += "The Windows event log service was stopped. $(if ($e) { "Starting it failed: $e" } else { 'It was started again.' })" }
        } catch { $l += "event log service: $($_.Exception.Message)" }
        try {
            $a = Get-STAuditStatus
            foreach ($n in 'FileSystem', 'ProcessCreation') {
                if ($a.$n) { continue }
                $cause = 'audit'
                Set-STAuditSetting (Get-STAuditGuid $n) ([int](Get-STAuditSetting (Get-STAuditGuid $n)) -bor 1)
                $l += "Windows auditing ($n) was turned off. It was turned on again."
            }
        } catch { $l += "audit policy: $($_.Exception.Message)" }
        $c = Initialize-STCanary
        if ($c.Error) { $l += "the test file could not be audited: $($c.Error)" } elseif ($c.Rearmed) { $l += 'The audit entry of the test file was missing. It was put back.' }
        try { $Pump.Resubscribe($Query); $l += 'The subscription to the Security log was renewed.' } catch { $l += "subscription: $($_.Exception.Message)" }
    }
    if (@($Failed | Where-Object { $_ -in 'network', 'names' }).Count) {
        if ($cause -eq 'sensors') { $cause = 'network' }
        if ($Net) { $l += $(if ($Net.Running) { 'The trace session for network accounting ran, but recorded nothing. It was restarted.' } else { "The trace session for network accounting was not running ($($Net.LastError)). It is being started again." }); $Net.Renew() }
    }
    if ($cause -eq 'sensors') { $l += 'No setting was found changed. The Windows event log service can also be blinded from inside while it still seems to run.' }
    return [pscustomobject]@{ Cause = $cause; Lines = $l }
}

# ------------------------------------------------------------------ the status line
function Get-STSensorStatus {
    <#
        { Level; Text; Detail }. Level: ok | stale | failed | unknown. Says only when the sensors were last seen working:
        silence never means that nothing is there, so it never says so.
    #>
    param($Heartbeat, [datetime]$Now = [datetime]::UtcNow, [double]$HeartbeatAgeSeconds = -1)
    $time = { param($u) $t = $u.ToLocalTime(); $t.ToString($(if ($t.Date -eq $Now.ToLocalTime().Date) { 'HH:mm' } else { 'yyyy-MM-dd HH:mm' }), [Globalization.CultureInfo]::InvariantCulture) }
    $hb = ConvertTo-STUtcDate (Get-Prop $Heartbeat 'utc')
    if (-not $hb) { return [pscustomobject]@{ Level = 'failed'; Text = 'SpyCut''s watcher has never reported'; Detail = 'Nothing is being watched. Reinstall SpyCut if this stays.' } }
    if ($HeartbeatAgeSeconds -lt 0) { $HeartbeatAgeSeconds = ($Now - $hb).TotalSeconds }
    if ($HeartbeatAgeSeconds -gt $script:StaleSeconds) { return [pscustomobject]@{ Level = 'failed'; Text = "SpyCut's watcher has not reported since $(& $time $hb)"; Detail = 'It may be stopped. The watchdog looks every 5 minutes and starts it again.' } }
    $s = Get-Prop $Heartbeat 'sensors'
    $core = @(); $never = @(); $all = @()
    foreach ($n in $script:SensorNames.Keys) { $u = ConvertTo-STUtcDate (Get-Prop $s $n); if ($u) { $all += $u } elseif ($n -ne 'names') { $never += $n } }
    $failed = @(Get-Prop $s 'failed' @() | Where-Object { $_ -and $script:SensorNames.Contains([string]$_) })
    $oldest = @($all | Sort-Object)[0]
    if ($failed.Count) { return [pscustomobject]@{ Level = 'failed'; Text = "SpyCut cannot see: $(Format-STSensors $failed)"; Detail = "It is running, but its last test failed.$(if ($oldest) { " All sensors last worked at $(& $time $oldest)." })" } }
    if (@($never | Where-Object { $_ -in 'files', 'processes' }).Count) { return [pscustomobject]@{ Level = 'unknown'; Text = 'Sensors not verified yet'; Detail = $(if (Get-Prop $s 'problem') { "The last test could not be completed: $($s.problem)" } else { 'The first test runs shortly after SpyCut starts.' }) } }
    $names = Format-STSensors @('files', 'processes', 'network' | Where-Object { $never -notcontains $_ })
    if (($Now - $oldest).TotalMinutes -gt 60) { return [pscustomobject]@{ Level = 'stale'; Text = "Sensors not verified since $(& $time $oldest)"; Detail = $(if (Get-Prop $s 'problem') { "The last test could not be completed: $($s.problem)" } else { 'SpyCut tests them every 10 to 20 minutes while the PC is on.' }) } }
    if ($never.Count) { return [pscustomobject]@{ Level = 'stale'; Text = "Sensors verified at $(& $time $oldest): $names"; Detail = "Not verified on this PC: $(Format-STSensors $never)." } }
    return [pscustomobject]@{ Level = 'ok'; Text = "Sensors verified at $(& $time $oldest): $names"; Detail = 'SpyCut tests them every 10 to 20 minutes.' }
}

function Read-STSensorStatus {
    <# Get-STSensorStatus for the installed SpyCut. Sleep does not count as silence if the core is loaded. #>
    $hb = $null; try { $hb = Read-STJson (Get-STHeartbeatPath) } catch { }
    $age = -1.0
    if ($hb) { try { $age = Get-STRunAge -Run $hb -Clock (Get-STClock) -Now ([datetime]::UtcNow) } catch { } }
    return Get-STSensorStatus -Heartbeat $hb -HeartbeatAgeSeconds $age
}

# ------------------------------------------------------------------ the watcher's own round (called from its loop)
function New-STSelfDefenseState {
    <# Everything the watcher remembers between two rounds. -Sensors: heartbeat.sensors of the run before. #>
    param([Parameter(Mandatory)]$Pump, $Net, $Sensors, [Parameter(Mandatory)][datetime]$StartedUtc)
    $c = Get-STClock
    # Right after boot everything is slow: the first test waits until Windows has been up for 3 minutes.
    $first = [math]::Max(20000, 180000 - $c.upMs)
    $canary = Initialize-STCanary
    if ($canary.Error) { Write-STLog WARN "self-test file not ready: $($canary.Error)" }
    $Pump.Canary.Path = $canary.Path
    [pscustomobject]@{
        Test = New-Object SpyCut.Core.SelfTest($Pump, $Net); Sensors = (New-STSelfTestState -Previous $Sensors -NowMs $c.awakeMs -FirstDelayMs $first)
        Canary = $canary.Path; StartedUtc = $StartedUtc; StartedMs = $c.awakeMs; AwakeMs = $c.awakeMs; Utc = [datetime]::UtcNow
        Repair = $null; Reported = ''; Interruptions = 0; CutAt = 0; NextWatchdogMs = $c.awakeMs + 120000; Watchdog = 'ok'; WatchdogReported = $false
    }
}

function Invoke-STSelfDefenseRound {
    <#
        One round of the watcher's loop, cheap when nothing is due: resume from sleep, the self-test, the trace session,
        the watchdog. -Dll: the core the watcher runs, for the test process. Returns $true if the heartbeat should be written now.
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Pump, $Net, [Parameter(Mandatory)]$Config, [Parameter(Mandatory)][string]$Query, [string]$Dll)
    $ms = [SpyCut.Core.AwakeClock]::AwakeMs; $utc = [datetime]::UtcNow
    $beat = $false
    # Slept (or the clock was set)? Test soon, but let Windows settle first.
    if (($utc - $State.Utc).TotalMilliseconds - ($ms - $State.AwakeMs) -gt 30000) { $State.Sensors.DueMs = [math]::Min($State.Sensors.DueMs, $ms + 30000) }
    $State.AwakeMs = $ms; $State.Utc = $utc

    if ($Net -and $Net.Interruptions -ne $State.Interruptions) {
        $State.Interruptions = $Net.Interruptions; $State.CutAt = $ms + 5000          # Windows itself ends it while shutting down: then this process ends, too
        Write-STLog WARN 'the trace session for network accounting was ended by something else'
    }
    if ($State.CutAt -and $ms -ge $State.CutAt) {
        $State.CutAt = 0; $State.Sensors.DueMs = $ms + 10000
        [void](Send-STTamperAlert -Kind 'tamper-blind' -Cause 'network' -Config $Config -Pump $Pump -Title 'Something stopped SpyCut''s network accounting.' -Details @(
            'Without it, reports cannot say whether stolen data left this PC. Detection and response do not depend on it.',
            "SpyCut's trace session was ended from outside. $(if ($Net.Running) { 'It has been started again.' } else { "It could not be started again yet: $($Net.LastError)" })"))
    }

    $r = $State.Test.Take()
    if ($r) { $beat = $true; Complete-STSelfTest -State $State -Result $r -Pump $Pump -Net $Net -Config $Config -Query $Query -NowMs $ms }
    elseif (-not $State.Test.Busy -and $ms -ge $State.Sensors.DueMs) {
        try { Start-STSelfTest -Test $State.Test -Canary $State.Canary -Dll $Dll -EventTimeoutMs 10000 }
        catch { $State.Sensors.DueMs = $ms + 120000; Write-STLog WARN "self-test not started: $_" }
    }

    if ($ms -ge $State.NextWatchdogMs) { $State.NextWatchdogMs = $ms + 60000; Test-STWatchdogRound -State $State -Config $Config -Pump $Pump -NowMs $ms }
    return $beat
}

function Complete-STSelfTest {
    param($State, $Result, $Pump, $Net, $Config, [string]$Query, [long]$NowMs)
    $s = $State.Sensors
    $step = Step-STSelfTest -State $s -Result $Result -NowMs $NowMs -IntervalMs (Get-STSelfTestInterval)
    $what = Format-STSensors $s.Failed
    if ($s.Failed.Count -and $Result.Conclusive) { Write-STLog WARN "self-test: not seen: $what ($step)" }
    elseif (-not $Result.Conclusive) { Write-STLog INFO "self-test inconclusive: $($Result.Problem)" }
    switch ($step) {
        'passed' { $State.Reported = ''; $State.Repair = $null }
        'repair' { $State.Repair = Repair-STSensors -Failed $s.Failed -Pump $Pump -Net $Net -Query $Query }
        'unsupported' {
            if ($State.Reported -ne $what) { $State.Reported = $what; [void](Write-STSystemAlert -Health -Title "SpyCut could not verify a part of its sensors on this PC: $what." -Details (@('It never worked here so far, so this is no sign of tampering. Everything else goes on.') + @(Get-Prop $State.Repair 'Lines' @()))) }
        }
        'unverified' { [void](Write-STSystemAlert -Health -Title 'SpyCut has not been able to test its sensors for a while.' -Details @("The test itself fails: $($Result.Problem)", 'SpyCut keeps watching, but cannot prove at the moment that it sees everything. A very busy PC can cause this.')) }
        { $_ -in 'recovered', 'blind' } {
            $ok = $_ -eq 'recovered'
            $lines = @(Get-Prop $State.Repair 'Lines' @()); $cause = [string](Get-Prop $State.Repair 'Cause' 'sensors')
            $serious = @($s.Known | Where-Object { $_ -ne 'names' }).Count
            $new = $State.Reported -ne $what
            $State.Reported = if ($ok) { '' } else { $what }
            if (-not $serious) { if ($new) { [void](Write-STSystemAlert -Health -Title "SpyCut $(if ($ok) { 'could not see for a while' } else { 'can no longer see' }): $what." -Details $lines) } }
            elseif ($new) {
                [void](Send-STTamperAlert -Kind 'tamper-blind' -Cause $cause -Config $Config -Pump $Pump `
                    -Title "SpyCut $(if ($ok) { "could not see for a while: $what. It has been repaired." } else { "is running but can no longer see: $what." })" -Details (@(
                    'SpyCut tests its sensors every 10 to 20 minutes with a harmless process of its own. The last tests were not seen.') + $lines + @(
                    $(if ($ok) { 'After the repair the test passed again.' } else { 'The repair did not help. Until it works again, a theft may go unnoticed: restart Windows, then look at the status in the Restore window.' }))))
            }
            if ($ok) { $s.Failed = @(); $s.Known = @(); $State.Repair = $null }
        }
    }
}

function Test-STWatchdogRound {
    <# The watchdog restarts the watcher; the watcher makes sure there is a watchdog. #>
    param($State, $Config, $Pump, [long]$NowMs)
    $installing = Join-Path (Get-STPaths).Data 'installing.json'
    if (Test-Path -LiteralPath $installing) { return }
    $t = Get-STTask 'Watchdog'
    $beat = $null; try { $beat = Read-STJson (Get-STWatchdogBeatPath) } catch { }
    $age = if ($beat) { Get-STRunAge -Run $beat -Clock (Get-STClock) -Now ([datetime]::UtcNow) } else { [double]::MaxValue }
    $c = Get-STWatchdogCondition -Exists ([bool]$t) -Enabled ([bool]($t -and $t.Enabled)) -AgeSeconds $age -WatcherAgeSeconds (($NowMs - $State.StartedMs) / 1000)
    if ($c -eq 'ok') { $State.Watchdog = 'ok'; $State.WatchdogReported = $false; return }
    # Look twice: an uninstall removes the tasks one by one, and a late run may only need a push.
    if ($State.Watchdog -ne $c) {
        $State.Watchdog = $c
        if ($c -eq 'late') { Write-STLog WARN 'the watchdog has not run for more than 16 minutes: starting it'; try { Start-STTask 'Watchdog' } catch { Write-STLog WARN "watchdog not started: $_" } }
        $State.NextWatchdogMs = $NowMs + $(if ($c -eq 'late') { 90000 } else { 30000 })
        return
    }
    $fix = 'It has been put back and started.'
    try {
        if ($c -eq 'missing') { Register-STTasks -AppDir (Get-STPaths).App } elseif ($c -eq 'disabled') { $t.Enabled = $true }
        Start-STTask 'Watchdog'
    } catch { $fix = "It could not be repaired: $($_.Exception.Message)" }
    if ($State.WatchdogReported) { return }
    $State.WatchdogReported = $true
    [void](Send-STTamperAlert -Kind 'tamper-watchdog' -Cause 'tasks' -Config $Config -Pump $Pump -Title "SpyCut's watchdog $(@{ missing = 'was deleted'; disabled = 'was turned off'; late = 'does not run any more' }[$c])." -Details @(
        'The watchdog is a scheduled task that checks every 5 minutes whether SpyCut is still there and complete.', $(if ($c -eq 'late') { 'Starting it did not help.' } else { $fix })))
}

Export-ModuleMember -Function Get-STRunPath, Get-STCrashPath, Get-STWatchdogBeatPath, Get-STClock, New-STRunRecord, Get-STLastRun, Get-STRunKey,
    Test-STRebootedSince, Get-STRunAge, Test-STRunAlive, Get-STWatcherCondition, ConvertTo-STPowerKind, Get-STPowerEvents, Get-STRunEnd, Resolve-STRunEnd,
    Select-STStopSuspects, Get-STStopContext, Get-STSelfDefenseOptions, Test-STTamperLockdown, Invoke-STPreventiveLockdown, Invoke-STTamperCheck,
    Send-STTamperAlert, Send-STTamperLockdown, Send-STRunEndAlert, Send-STFrozenAlert, Test-STAllThreadsSuspended, Get-STWatchdogCondition,
    Compare-STConfig, Confirm-STConfig, Send-STConfigAlert, New-STSelfTestState, Step-STSelfTest, Get-STSelfTestInterval, Get-STSensorRecord,
    Initialize-STCanary, Start-STSelfTest, Repair-STSensors, Get-STSensorStatus, Read-STSensorStatus, New-STSelfDefenseState, Invoke-STSelfDefenseRound
