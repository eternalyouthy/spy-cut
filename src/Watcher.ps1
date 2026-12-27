<#
.SYNOPSIS
    SpyCut watcher: the long-running detection and response core (scheduled task, SYSTEM, at boot).

.DESCRIPTION
    Subscribes to Security events 4663 (file read) and 4688 (process creation) through the C# pump
    (SpyCut.Core.Pump). The pump filters in the event callback, keeps the PID map and the relaunch
    hotlist, and runs the response (freeze -> snapshot -> kill -> network lockdown) on its own thread
    in C#, before anything reaches this loop. This loop then does what may take seconds: state, reports
    (install folder + Desktop), message boxes, the Application log, enrichment and quarantine.
    It also writes a heartbeat every 60 s, persists newly verified signatures and reloads the filter
    and the response options when config.json changes.
    Self-defence (D62, SelfDefense.psm1): judges how its previous run ended, tests its own sensors every 10-20 minutes,
    undoes changes of config.json that did not come from SpyCut, and makes sure the watchdog runs.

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

$started = [datetime]::UtcNow
foreach ($m in 'Common', 'Discovery', 'Engine', 'Arming', 'Lockdown', 'Quarantine', 'Response', 'Learning', 'SelfDefense', 'Tray') {
    Import-Module (Join-Path $PSScriptRoot "$m.psm1") -Force -DisableNameChecking
}

$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if (-not $Console -and $me -ne (Get-STSid System)) { Write-Error 'The watcher runs as SYSTEM from its scheduled task. Use -Console (elevated) for a foreground test.'; exit 2 }
if ($Console -and -not (Test-STAdmin)) { throw 'Watcher -Console needs an elevated prompt.' }
if ($Console) {
    $t = Get-STTask 'Watcher'
    if ($t -and $t.State -eq 4) { throw 'The scheduled watcher is running. Stop it first (Task Scheduler > SpyCut > Watcher > End), then run -Console.' }
}

$paths = Get-STPaths
Enable-STFileLog
# An error of our own must leave its reason behind, or the next run would take it for an attack.
trap {
    $err = "$_ $($_.ScriptStackTrace)"
    try { Write-STLog ERROR "watcher stopped by an error: $err"; Set-STStopReason crash $err } catch { }
    break
}
$hbPath = Get-STHeartbeatPath
$hb = $null; try { $hb = Read-STJson $hbPath } catch { Write-STLog WARN "previous heartbeat unreadable: $_" }
$runNote = $null; try { $runNote = Read-STJson (Get-STRunPath) } catch { }
$lastRun = Get-STLastRun -Heartbeat $hb -Start $runNote
$cfgCheck = Confirm-STConfig
$cfgText = $cfgCheck.Text
$cfg = if ($cfgText) { $cfgText | ConvertFrom-Json } else { $null }
if (-not $cfg) { Write-STLog ERROR 'watcher: config.json missing, exiting'; Set-STStopReason failed 'config.json missing'; exit 3 }
$mode = [string]$cfg.mode

function Write-Out([string]$Level, [string]$Text) {
    Write-STLog $Level $Text
    if ($Console) { Write-Host "$((Get-Date).ToString('HH:mm:ss.fff')) [$Level] $Text" }
}

try {
    if ($cfg.core -and $cfg.core.loadMode -eq 'dll') { Import-STCore -DllPath $cfg.core.dll -ExpectedSha256 $cfg.core.sha256 }
    else { Import-STCore }
} catch { Write-STLog ERROR "watcher: cannot load core: $_"; Set-STStopReason failed "core not loaded: $_"; exit 4 }
Save-STJson -InputObject (New-STRunRecord -StartedUtc $started) -Path (Get-STRunPath)          # first sign of life
[SpyCut.Core.CrashNote]::Install((Get-STCrashPath))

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
                stamp = $s.Stamp; sha256 = $s.Sha256
            }
        }
        Export-STSigCache -Cache $sig -Path $paths.SigCache
    }
    Write-STLog INFO "persisted $($dirty.Count) newly verified signature(s)"
}

function Sync-LockdownState($Pump, [switch]$Startup) {
    <#
        Lockdown + hotlist from state.json. A restore (Restore UI, emergency-restore, uninstall) ends the
        lockdown: forget the hotlist and stand the guard down. An active record at start arms the guard,
        which re-applies whatever was undone while the watcher was not running (D51: no "human override"
        exception; only our own restore paths end a lockdown).
    #>
    $state = Read-STJson $paths.State
    $active = Test-STLockdownActive $state
    if ($active -and ($Startup -or -not $Pump.Responder.LockdownActive)) {          # the latter: the watchdog cut the network (D62)
        $Pump.Responder.LockdownActive = $true
        $hot = if ($Startup -and $state.PSObject.Properties['hotlist']) { @($state.hotlist) } else { @() }
        foreach ($h in $hot) { if ($h -and $h.image) { $Pump.Hot.Add((ConvertTo-STHotEntry $h)) } }
        $g = Get-STGuardArming $state.lockdown
        $Pump.Responder.Guard.Arm([bool]$g.Wfp, [string[]]@($g.Rules), [string[]]@($g.AdapterGuids))
        Write-Out WARN "network lockdown is active (since $($state.lockdown.startedUtc)); $($Pump.Hot.Count) hotlisted image(s) loaded; guarding $(@(@(if ($g.Wfp) { 'WFP filters' }) + @(if (@($g.Rules).Count) { "$(@($g.Rules).Count) firewall rule(s)" }) + @(if (@($g.AdapterGuids).Count) { "$(@($g.AdapterGuids).Count) disabled adapter(s)" })) -join ', ')"
    } elseif (-not $active -and ($Pump.Responder.LockdownActive -or $Pump.Responder.Guard.Armed)) {
        # The record of a lockdown that started a moment ago may not be written yet: only a record that ended
        # after the guard was armed ends it (the guard decides, under its lock).
        $by = $null
        if (-not $Pump.Responder.Guard.StandDownIfEnded((Read-STText $paths.State), [ref]$by)) { return }
        $Pump.Responder.LockdownActive = $false
        $n = $Pump.Hot.Count; $Pump.Hot.Clear(); $Pump.ClearKeys()
        Write-Out INFO "lockdown ended (restored); relaunch hotlist cleared ($n entr$(if ($n -eq 1) { 'y' } else { 'ies' })); lockdown guard stood down"
    }
}

$filter = New-Filter
$ledger = Join-Path $paths.Data 'suspended.txt'
$sysRoot = (Get-STMachineFolders).SystemRoot
$pump = New-Object SpyCut.Core.Pump($filter, $ledger, $sysRoot)
$guard = New-Object SpyCut.Core.LockdownGuard($pump)
$guard.StatePath = $paths.State
$guard.MessageBoxes = $true             # never in tests (D25)
$pump.Responder.Guard = $guard
$options = Set-STPumpOptions -Pump $pump -Config $cfg -SystemRoot $sysRoot
# Something that overloads the PC must not buy a thief time: before normal programs, with memory of our own (D50).
if (-not [SpyCut.Core.OwnPriority]::RaiseProcess(64)) { Write-Out WARN "priority or memory not raised: $([SpyCut.Core.OwnPriority]::Error)" }
$pump.RaisePriority = $true
[void][SpyCut.Core.OwnPriority]::Prepare([type[]]@([SpyCut.Core.Responder], [SpyCut.Core.Proc], [SpyCut.Core.Policy], [SpyCut.Core.LayeredLockdown], [SpyCut.Core.FirewallLockdown], [SpyCut.Core.Wfp], [SpyCut.Core.TcpTable], [SpyCut.Core.Acl]))
$guard.Start()
foreach ($w in @($guard.SubscriptionError, $guard.FirewallLogError, $guard.InterfaceError) | Where-Object { $_ }) { Write-Out WARN "lockdown guard: $w (it still checks every second)" }
if ($options.lockdownTestNetOnly) { Write-Out WARN 'config response.lockdownTestNetOnly is set: a lockdown blocks only TEST-NET addresses (end-to-end tests). Reinstall to protect this PC.' }
$resumed = $pump.ResumeFromLedger()
if ($resumed -gt 0) { Write-Out WARN "resumed $resumed process(es) left suspended by a previous watcher run" }
$seeded = $pump.Map.Seed()
Enable-STIncidentOutputs -Desktop -EventLog -MessageBox
# A damaged state.json must neither stop the watcher nor hide a lockdown that is in place.
try {
    $why = Repair-STState
    if ($why) { Write-STSystemAlert "SpyCut's state file was lost: $why." @('A new one was written; monitoring goes on.', 'Without the old one, uninstalling cannot restore the original audit settings of Windows.') -Signal state | Out-Null }
} catch { Write-STLog ERROR "state repair failed: $_" }
try { Sync-LockdownState $pump -Startup } catch { Write-STLog ERROR "state check at start failed: $_" }

$after = if ($hb -and $hb.PSObject.Properties['lastRecordId']) { [int64]$hb.lastRecordId } else { 0 }
# A cleared Security log starts again at record 1: a filter "after record N" would then hide every new event
# until the log reached N again. Replay only if the remembered record can still exist.
if ($after -gt 0) {
    try {
        $newest = [SpyCut.Core.Pump]::NewestRecordId('Security')
        if ($newest -lt $after) {
            Write-Out WARN "the Security log was cleared or reset (newest record $newest < remembered $after): no backlog replay"
            $after = 0
        }
    } catch { Write-STLog WARN "could not read the newest Security record: $_"; $after = 0 }
}
# Who sends how much, last 60 s, in memory: for "did anything leak?" in a report. Started before the first event is
# taken. Never needed for detection or response: if it does not start, reports say so and it is tried again.
$net = New-Object SpyCut.Core.NetAccounting([SpyCut.Core.NetTrace]::DefaultSessionName)
if (-not $net.Start()) { Write-Out WARN "network accounting is not running ($($net.LastError)); reports cannot say what was sent" }
$pump.Responder.Net = $net
$netRestarts = 0

# The live subscription always uses the plain query: combined with a record / age bound, the 4663 part
# delivered nothing on a real Windows 11 (4688 still arrived), so every restart left SpyCut blind to reads.
# The backlog since the last run is read separately with an ordinary reader; live events up to the newest
# record at start are skipped (the reader has them).
$query = New-STWatcherQuery -Tampering -ExcludeProcess (Get-STXPathExclusions $cfg)
$pump.WatchTampering = $true
if ($after -gt 0) { try { $pump.SkipLiveUpToRecordId = [SpyCut.Core.Pump]::NewestRecordId('Security') } catch { $pump.SkipLiveUpToRecordId = 0 } }
try { $pump.Start($query, $false) }
catch { Write-STLog ERROR "watcher: event subscription failed ($query): $_"; Set-STStopReason failed "event subscription failed: $_"; exit 5 }
if ($after -gt 0 -and $pump.SkipLiveUpToRecordId -gt 0) {
    # The remembered record is up to 60 s old: what was already reported since then must not be reported again.
    try {
        $known = Get-STReportedReads
        $pump.Reported = $known
        # The previous watcher read protected files itself (session-copy check): not a thief, whatever its PID was.
        if ($hb.PSObject.Properties['pid'] -and $hb.PSObject.Properties['startedUtc']) {
            $known.SetPreviousWatcher([int]$hb.pid, [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName, $me, [datetime]::Parse([string]$hb.startedUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime())
        }
    } catch { Write-STLog WARN "recent reports not read, some reads may be reported twice: $_" }
    $backlogQuery = New-STWatcherQuery -ExcludeProcess (Get-STXPathExclusions $cfg) -AfterRecordId $after -MaxAgeMs 600000
    $pump.ReplayBacklog($backlogQuery, [int64]$pump.SkipLiveUpToRecordId)
}

$pump.StartBrowserSensors()
$tray = if ($me -eq (Get-STSid System)) { New-Object SpyCut.Core.TrayKeeper((Get-STTrayExe)) } else { $null }      # only SYSTEM can start it in the users' sessions
$warmer = New-Object SpyCut.Core.CacheWarmer($pump)
$warmer.Start([SpyCut.Core.CacheWarmer]::RootsFromPatterns($filter.Patterns))
$flusher = New-Object SpyCut.Core.SecurityLogFlusher
function Start-Flusher {
    $flusher.Stop()
    $flusher.IntervalMs = [int]$options.securityLogFlushMs
    if ($flusher.IntervalMs -gt 0) { $flusher.Start() }
    $pump.Lag.UsualMs = if ($flusher.IntervalMs -gt 0) { $flusher.IntervalMs } else { 1000 }        # Windows hands events over once a second by itself
}
Start-Flusher
$flushWarned = $false
Write-Out INFO ("watcher started (mode {0}, pid {1}): {2} target(s), {3} principal(s), {4} cached signature(s), {5} folder(s) watched for updates, {6} running process(es) mapped, firewall rules {7}{8}" -f
    $mode, $PID, $filter.TargetCount, $filter.PrincipalCount, $filter.Cache.Count, $warmer.WatchCount, $seeded, @($options.firewallRules).Count,
    $(if ($after -gt 0) { ", replaying backlog after record $after" } else { '' }))
Write-Out INFO "browser sensors: $($pump.Browsers.Count) browser(s); launches, $($pump.BrowserSensors)$(if ($options.developerMode) { '; developer mode' })"
if ((Test-STRespondingMode $mode) -and @($options.firewallRules).Count -eq 0) { Write-Out WARN 'No pre-created firewall rules: a lockdown falls back to disabling network adapters. Re-run install.ps1.' }

# Watching again: now look back. How did the previous run end, and was config.json changed meanwhile?
try { [void](Send-STConfigAlert -Check $cfgCheck -Pump $pump) } catch { Write-STLog ERROR "config check at start failed: $_" }
try {
    $end = if ($lastRun) { Resolve-STRunEnd -Run $lastRun } else { $null }
    if ($end) { [void](Send-STRunEndAlert -End $end -Config $cfg -Pump $pump) }
} catch { Write-STLog ERROR "end of the previous run not judged: $_" }
$defense = New-STSelfDefenseState -Pump $pump -Net $net -Sensors $(if ($hb -and $hb.PSObject.Properties['sensors']) { $hb.sensors } else { $null }) -StartedUtc $started
$coreDll = if ($cfg.core -and $cfg.core.loadMode -eq 'dll') { [string]$cfg.core.dll } else { '' }

if ($mode -eq 'Learn') { try { [void](Start-STLearning) } catch { Write-STLog ERROR "learning log: $_" } }
$nextLearnCheck = [datetime]::UtcNow.AddMinutes(5)
$nextBeat = [datetime]::MinValue; $nextCfgCheck = [datetime]::UtcNow.AddSeconds(3); $nextFlush = [datetime]::UtcNow; $nextPrune = [datetime]::UtcNow.AddSeconds(60)

try {
    while ($true) {
        $item = $null
        if ($pump.Queue.TryTake([ref]$item, 500)) {
            try {
                switch ($item.Type) {
                    'verified' { Write-Out INFO "verified + resumed: $($item.Decision.Image) (PID $($item.Event.ProcessId)) -> $($item.Decision.MatchedPrincipal)" }
                    'candidate' {
                        $c = Add-STLearningItem -Item $item
                        if ($c) { Write-Out INFO "learning: $c" } elseif ($Console) { Write-Host "    ~ candidate $($item.Decision.Image) -> $($item.Decision.ObjectName)" }
                    }
                    'error'    { Write-Out WARN "pump: $($item.Message)" }
                    'lockdown-undo' { [void](Add-STLockdownAttempt -Attempt $item.Guard -Pump $pump); if ($Console) { Write-Host "    lockdown undo #$($item.Guard.Number): $($item.Message)" } }
                    'audit-off'   { Invoke-STAuditOffItem -State $defense -Item $item -Config $cfg -Pump $pump }
                    'log-cleared' { Invoke-STLogClearedItem -State $defense -Item $item -Config $cfg -Pump $pump }
                    'sacl'        { Invoke-STSaclItem -State $defense -Item $item -Pump $pump }
                    'starved'     { Invoke-STStarvedItem -State $defense -Item $item -Config $cfg -Pump $pump }
                    'lockdown-ended' { Write-Out INFO "lockdown guard stood down: the lockdown was ended by $($item.Guard.Disarmed) ($($item.Message))" }
                    default {
                        if ($item.Response) {
                            $r = $item.Response
                            Write-Out ALERT ("[{0}] {1} PID {2}: {3}" -f $item.Type, $(if (-not $r.Armed) { 'Test' } elseif ($mode -eq 'Learn') { 'Learn' } else { 'Armed' }), $r.Offender.Pid, (@($r.Actions | ForEach-Object { "$($_.Action)=$(if ($_.Ok) { 'ok' } else { 'FAILED' })" }) -join ', '))
                        }
                        $inc = Invoke-STIncidentPipeline -Item $item -Mode $mode -Pump $pump -Options $options
                        if ($inc.isNew) { Write-Out ALERT "[$($inc.severity)] $($inc.verdict)"; Invoke-STTrayRound -Mode $mode }
                        elseif ($Console) { Write-Host "    + $($item.Type) $($item.Event.ObjectName)" }
                    }
                }
            } catch { Write-STLog ERROR "item handling failed: $_ $($_.ScriptStackTrace)" }
        }

        $now = [datetime]::UtcNow
        if ($now -ge $nextFlush) { Sync-STIncidentReports; $nextFlush = $now.AddSeconds(1) }

        if ($now -ge $nextCfgCheck) {
            $nextCfgCheck = $now.AddSeconds(10)
            try { Sync-LockdownState $pump } catch { Write-STLog ERROR "state check failed: $_" }
            Invoke-STTrayRound -Mode $mode -Keeper $tray
            # Security log cleared while running? The subscription may filter "after record N": resubscribe for
            # live events, and report it (clearing the Security log is a classic way to hide tracks).
            try {
                $seen = [int64]$pump.LastRecordId
                if ($seen -gt 0) {
                    $newest = [SpyCut.Core.Pump]::NewestRecordId('Security')
                    if ($newest -ge 0 -and $newest -lt $seen) {
                        $pump.Resubscribe((New-STWatcherQuery -Tampering -ExcludeProcess (Get-STXPathExclusions $cfg)))
                        Write-Out WARN "the Security log was cleared (newest record $newest < $seen seen): subscription renewed"
                        Invoke-STLogClearedItem -State $defense -Config $cfg -Pump $pump
                    }
                }
            } catch { Write-STLog WARN "Security log check failed: $_" }
            # A change that SpyCut did not announce is undone before it can take effect.
            $newText = $cfgText
            try { $chk = Confirm-STConfig -KnownText $cfgText; [void](Send-STConfigAlert -Check $chk -Pump $pump); if ($chk.Text) { $newText = $chk.Text } } catch { Write-STLog ERROR "config check failed: $_" }
            if ($newText -cne $cfgText) {
                try {
                    $cfgText = $newText
                    $cfg = $newText | ConvertFrom-Json
                    $mode = [string]$cfg.mode
                    if ($mode -eq 'Learn') { [void](Start-STLearning) } else { Stop-STLearning }
                    Save-DirtySignatures $pump
                    $pump.Filter = New-Filter
                    $options = Set-STPumpOptions -Pump $pump -Config $cfg -SystemRoot $sysRoot
                    # Programs the event query leaves out altogether: one no longer trusted must be seen from now on.
                    $q = New-STWatcherQuery -Tampering -ExcludeProcess (Get-STXPathExclusions $cfg)
                    if ($q -cne $query) { $pump.ReplaceQuery($q); $query = $q }
                    if ($flusher.IntervalMs -ne [int]$options.securityLogFlushMs) { Start-Flusher; $flushWarned = $false }
                    $warmer.Dispose()
                    $warmer = New-Object SpyCut.Core.CacheWarmer($pump)
                    $warmer.Start([SpyCut.Core.CacheWarmer]::RootsFromPatterns($pump.Filter.Patterns))
                    Write-Out INFO "config changed: mode $mode; filter reloaded ($($pump.Filter.TargetCount) targets, $($pump.Filter.PrincipalCount) principals)"
                    $nextBeat = [datetime]::MinValue          # heartbeat right away: emergency-restore waits for the new mode
                } catch { Write-STLog ERROR "config reload failed (keeping the old filter): $_" }
            }
        }

        if ($now -ge $nextPrune) {
            $nextPrune = $now.AddSeconds(60)
            try { [void]$pump.Map.Prune() } catch { Write-STLog WARN "PID map prune failed: $_" }
        }

        # The learning period is over: ask for the review and name the time (reminders also at logon, from rediscover.ps1),
        # then switch to Armed mode; at once if nothing was recorded. A candidate may still wait in the queue.
        if ($now -ge $nextLearnCheck) {
            $nextLearnCheck = $now.AddMinutes(10)
            if ($mode -eq 'Learn') {
                try {
                    if ($pump.Queue.Count) { $nextLearnCheck = $now.AddSeconds(30) }
                    elseif (Complete-STLearningByItself -ShortcutName ([string]$options.restoreShortcut)) { $nextCfgCheck = $now; Write-Out INFO 'learning: period over, switched to Armed mode' }
                    elseif (Send-STLearningProposal -Daily -ShortcutName ([string]$options.restoreShortcut)) { Write-Out INFO 'learning: review proposed to the user' }
                } catch { Write-STLog WARN "learning review check failed: $_" }
            }
        }

        if (-not $flushWarned -and $flusher.StoppedReason) {
            $flushWarned = $true; $pump.Lag.UsualMs = 1000
            Write-Out WARN "Security log flush is off ($($flusher.StoppedReason)): events reach the watcher with the default delay of up to about 1 s"
        }

        if ($net.Restarts -ne $netRestarts) {
            $netRestarts = $net.Restarts
            Write-Out WARN "network accounting was started again ($netRestarts time(s) so far): $($net.LastError)"
        }

        try { if (Invoke-STSelfDefenseRound -State $defense -Pump $pump -Net $net -Config $cfg -Query $query -Dll $coreDll) { $nextBeat = [datetime]::MinValue } }
        catch { Write-STLog ERROR "self-defence round failed: $_ $($_.ScriptStackTrace)"; $defense.Sensors.DueMs = [math]::Max($defense.Sensors.DueMs, [SpyCut.Core.AwakeClock]::AwakeMs + 60000) }

        if ($now -ge $nextBeat) {
            $nextBeat = $now.AddSeconds(60)
            try {
                Save-DirtySignatures $pump
                Save-STJson -InputObject (New-STHeartbeat -Pump $pump -Warmer $warmer -Mode $mode -StartedUtc $started -Flusher $flusher -Guard $guard -Net $net -Sensors (Get-STSensorRecord $defense.Sensors)) -Path $hbPath
            } catch { Write-STLog ERROR "heartbeat failed: $_" }
        }

        if ($RunSeconds -gt 0 -and ($now - $started).TotalSeconds -ge $RunSeconds) { Set-STStopReason finished; break }
    }
} finally {
    if ($Console) { Set-STStopReason finished 'console run' }
    try { $warmer.Dispose() } catch { }
    try { $flusher.Dispose() } catch { }
    try { $guard.Dispose() } catch { }
    try { $pump.Dispose() } catch { }
    try { $net.Dispose() } catch { }
    try { Sync-STIncidentReports } catch { }
    try { Save-DirtySignatures $pump; Save-STJson -InputObject (New-STHeartbeat -Pump $pump -Warmer $null -Mode $mode -StartedUtc $started -Flusher $flusher -Sensors (Get-STSensorRecord $defense.Sensors)) -Path $hbPath } catch { }
    Write-STLog INFO "watcher stopped (received $($pump.Received): 4663 $($pump.Received4663), 4688 $($pump.Received4688); queued $($pump.Enqueued); responses $($pump.Responder.Responses))"
}
