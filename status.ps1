<#
.SYNOPSIS
    Shows SpyCut's state: mode, watcher heartbeat and counters, armed targets, tasks,
    audit policy and the most recent reports. Read-only. Needs an elevated prompt (the install
    folder is readable only by SYSTEM and Administrators).
#>
[CmdletBinding()]
param([int]$Reports = 5)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
foreach ($m in 'Common', 'Arming', 'Engine', 'Lockdown', 'Learning', 'SelfDefense', 'Restore') { Import-Module (Join-Path $PSScriptRoot "src\$m.psm1") -Force -DisableNameChecking }
if (-not (Test-STAdmin)) { throw 'status.ps1 needs an elevated prompt.' }

$paths = Get-STPaths
Assert-STOwnRoot
# Paths and names below were chosen by the programs they belong to.
function Show([string]$Text, [int]$Max = 400) { return ((ConvertTo-STDisplayText $Text $Max) -replace '[\r\n\t]+', ' ') }
$cfg = Read-STJson $paths.Config
if (-not $cfg) { Write-Host 'SpyCut is not installed.'; return }
$state = $null
try { $state = Read-STJson $paths.State } catch { Write-Host "state.json is damaged ($($_.Exception.Message)); the watchdog replaces it within 5 minutes." -ForegroundColor Yellow }
$hb = Read-STJson (Get-STHeartbeatPath)

Write-Host "SpyCut $($cfg.version)  mode: $($cfg.mode)  core: $($cfg.core.loadMode)" -ForegroundColor Cyan
foreach ($t in 'Watcher', 'Watchdog', 'Rediscover') {
    $task = Get-STTask $t
    $st = if (-not $task) { 'MISSING' } else { @{ 0 = 'unknown'; 1 = 'disabled'; 2 = 'queued'; 3 = 'ready'; 4 = 'running' }[[int]$task.State] }
    Write-Host ("  task {0,-11} {1}" -f $t, $st)
}
try { if ($cfg.core -and $cfg.core.loadMode -eq 'dll') { Import-STCore -DllPath $cfg.core.dll -ExpectedSha256 $cfg.core.sha256 } else { Import-STCore } } catch { }
# Only what is known: when SpyCut last saw its own test. Silence is never shown as "all clear".
$sensors = Read-STSensorStatus
Write-Host "  $($sensors.Text)" -ForegroundColor $(switch ($sensors.Level) { 'ok' { 'Green' } 'failed' { 'Red' } default { 'Yellow' } })
Write-Host "    $($sensors.Detail)"
if ($sensors.Level -ne 'ok' -and $hb -and $hb.PSObject.Properties['sensors'] -and $hb.sensors) {
    foreach ($n in 'files', 'processes', 'network', 'names') { $u = ConvertTo-STUtcDate $hb.sensors.$n; Write-Host ("    {0,-10} {1}" -f $n, $(if ($u) { "last seen working $($u.ToLocalTime().ToString('yyyy-MM-dd HH:mm'))" } else { 'never verified' })) }
}
$learn = Read-STLearning
if ($learn) {
    $lp = Get-STLearningProgress $learn
    if ([string]$cfg.mode -eq 'Learn') { Write-Host ("  learning: day {0:N1}, {1} program(s) waiting for your review{2}" -f $lp.Days, $lp.Open, $(if ($lp.Due) { ": REVIEW DUE (Restore window > Review learned programs)$(if ($lp.ArmUtc) { "; Armed by itself on $(Format-STArmTime $lp.ArmUtc)" })" } else { " ($($lp.Reason))" })) -ForegroundColor $(if ($lp.Due) { 'Yellow' } else { 'Gray' }) }
    elseif ($lp.Open) { Write-Host "  learning: ended; $($lp.Open) recorded program(s) were never reviewed (Restore window > Review learned programs)" -ForegroundColor Yellow }
    if ($learn.PSObject.Properties['dropped'] -and $learn.dropped) { Write-Host '  learning: the list is full; further programs that read your data were not recorded. Review it to make room.' -ForegroundColor Yellow }
    foreach ($c in @($learn.candidates | Where-Object { -not $_.skippedUtc } | Select-Object -First 10)) { Write-Host "    $(Show $c.image)  [$(Show $c.signer)]  reads $(@($c.apps | ForEach-Object { $_.name }) -join ', ') ($($c.count)x)" }
}
$au = Get-STAuditStatus
Write-Host ("  auditing: File System {0}, Process Creation {1}, command lines {2}" -f $(if ($au.FileSystem) { 'on' } else { 'OFF' }), $(if ($au.ProcessCreation) { 'on' } else { 'OFF' }), $(if ($au.CommandLine) { 'on' } else { 'OFF' }))
try {
    $rules = @(Get-STFirewallRules)
    Write-Host ("  lockdown firewall rules: {0} ({1} enabled)" -f $rules.Count, @($rules | Where-Object { $_.Enabled }).Count)
} catch { Write-Host "  lockdown firewall rules: cannot read ($($_.Exception.Message))" -ForegroundColor Yellow }
try {
    $wq = [SpyCut.Core.Wfp]::Query((New-STWfpOptions (Get-STResponseOptions $cfg)))
    if ($wq.Ok) {
        Write-Host ("  lockdown WFP filters: base {0}, {1} block/permit filter(s) present{2}" -f $(if ($wq.ProviderPresent -and $wq.SubLayerPresent) { 'in place' } else { 'MISSING (reinstall)' }),
            [SpyCut.Core.Wfp]::CountPresent(), $(if ((Get-STResponseOptions $cfg).wfp) { '' } else { ' (WFP layer off: install could not create it)' }))
    } else { Write-Host "  lockdown WFP filters: cannot read ($($wq.Error))" -ForegroundColor Yellow }
} catch { Write-Host "  lockdown WFP filters: cannot read ($($_.Exception.Message))" -ForegroundColor Yellow }
if ($hb -and $hb.PSObject.Properties['lockdownGuard'] -and $hb.lockdownGuard) {
    $g = $hb.lockdownGuard
    Write-Host ("  lockdown guard: {0}, {1}; undo attempts blocked since watcher start: {2}" -f $(if ($g.running) { 'running' } else { 'NOT running' }), $(if ($g.armed) { 'guarding a lockdown' } else { 'idle' }), $g.undoAttempts)
}
if (Test-STLockdownActive $state) {
    Write-Host ("  NETWORK LOCKDOWN ACTIVE since {0} (method {1}, incident {2})" -f $state.lockdown.startedUtc, $state.lockdown.method, $state.lockdown.incidentId) -ForegroundColor Red
    if ($state.PSObject.Properties['hotlist']) { foreach ($h in @($state.hotlist)) { Write-Host "    hotlisted: $(Show $h.image) (relaunches: $($h.relaunches))" } }
}
if ($state -and $state.PSObject.Properties['quarantine'] -and @($state.quarantine).Count) {
    Write-Host ("  quarantined files: {0}" -f @($state.quarantine).Count)
    foreach ($q in @($state.quarantine) | Select-Object -Last 5) { Write-Host "    $($q.status): $(Show $q.originalPath)" }
}
Write-Host ("  Security log max size: {0} MB" -f [math]::Round((Get-STSecurityLogMaxBytes) / 1MB))
if ($state) {
    Write-Host ("  armed targets: {0}" -f @($state.armed).Count)
    if ($state.PSObject.Properties['saclLosses'] -and $state.saclLosses) {
        $lost = @($state.saclLosses.PSObject.Properties | Sort-Object Value -Descending | Select-Object -First 5)
        foreach ($l in $lost) { Write-Host ("    re-armed {0}x: {1}" -f $l.Value, $l.Name) }
    }
}
if ($hb) {
    $age = ([datetime]::UtcNow - [datetime]::Parse($hb.utc, $null, 'RoundtripKind')).TotalSeconds
    $up = ([datetime]::UtcNow - [datetime]::Parse($hb.startedUtc, $null, 'RoundtripKind'))
    Write-Host ("Watcher PID {0}: heartbeat {1:N0} s ago, up {2:N1} h, {3} MB private, {4} handles" -f $hb.pid, $age, $up.TotalHours, $hb.privateMB, $hb.handles) -ForegroundColor Cyan
    Write-Host ("  events received {0}: dropped {1}, allowed {2}, queued {3}, overflow {4}, errors {5}" -f $hb.received, $hb.dropped, $hb.allowed, $hb.enqueued, $hb.overflow, $hb.errors)
    if ($hb.PSObject.Properties['received4688']) {
        Write-Host ("  4663 file reads {0}, 4688 process starts {1}; PID map {2}; responses {3}, kills {4}, relaunches {5}, hotlist {6}" -f $hb.received4663, $hb.received4688, $hb.procMap, $hb.responses, $hb.kills, $hb.relaunches, $hb.hotlist)
    }
    if ($up.TotalMinutes -gt 1) { Write-Host ("  average rate: {0:N1} events/min" -f ($hb.received / $up.TotalMinutes)) }
    Write-Host ("  suspend->verify: {0} suspended, {1} verified, {2} failed; signature cache {3}; {4} folder(s) watched for updates ({5} warmed)" -f $hb.suspends, $hb.verified, $hb.verifyFailed, $hb.sigCache, $hb.warmRoots, $hb.warmed)
    if ($hb.PSObject.Properties['netAccounting'] -and $hb.netAccounting) {
        $na = $hb.netAccounting
        if ($na.running) { Write-Host ("  network accounting: running, {0} sends and {1} names seen, {2} event(s) lost, restarted {3}x" -f $na.sends, $na.names, $na.eventsLost, $na.restarts) }
        else { Write-Host "  network accounting: NOT running ($($na.lastError)); reports cannot say what was sent" -ForegroundColor Yellow }
    }
    if ($hb.lastError) { Write-Host "  last error: $($hb.lastError)" -ForegroundColor Yellow }
} else { Write-Host 'No watcher heartbeat yet.' -ForegroundColor Yellow }

$rep = @(Get-STAlertHistory -Max $Reports)
Write-Host "Recent reports ($($rep.Count)):" -ForegroundColor Cyan
foreach ($r in $rep) {
    Write-Host "  $($r.id).txt"
    Write-Host "    $(Show $(if ($r.error) { $r.error } else { $r.verdict }) 1000)"
}
