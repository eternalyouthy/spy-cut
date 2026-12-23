<#
.SYNOPSIS
    SpyCut watchdog (scheduled task, SYSTEM, every 5 minutes and at boot).

.DESCRIPTION
    Keeps the moving parts in place and raises a tamper alert when something was removed:
      * install folder ACL, core DLL hash
      * audit policy: File System, Process Creation, command-line logging (re-enabled + alert)
      * SACLs on every armed target (re-armed; losses counted per path, alert on mass removal)
      * the pre-created lockdown firewall rules and the WFP base (recreated + alert if deleted); during a
        lockdown, whatever was undone is re-applied + alert (D51: only our restore paths end a lockdown)
      * scheduled tasks (re-registered + alert if deleted)
      * config.json: a change that SpyCut did not make is undone + alert (D62)
      * watcher liveness: stopped or frozen without an announced reason -> restart + alert (D62); planned restart every 24 h
      * several signs of tampering within 30 minutes: the network is cut (Armed mode only)
#>
[CmdletBinding()]
param([switch]$Console)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

foreach ($m in 'Common', 'Engine', 'Arming', 'Lockdown', 'Quarantine', 'Response', 'SelfDefense') {
    Import-Module (Join-Path $PSScriptRoot "$m.psm1") -Force -DisableNameChecking
}
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if (-not $Console -and $me -ne (Get-STSid System)) { Write-Error 'The watchdog runs as SYSTEM from its scheduled task (or elevated with -Console).'; exit 2 }
if (-not (Test-STAdmin)) { throw 'Watchdog needs elevation.' }

$paths = Get-STPaths
Enable-STFileLog
Enable-STIncidentOutputs -Desktop -EventLog -MessageBox      # it writes system alerts only; one box per kind and hour (D55)
# install.ps1 is replacing files right now (new DLL, old hash in config.json for a moment): skip this run.
# The marker counts only while the installer that wrote it is still running, and for 30 minutes at most:
# an install that was closed or crashed half-way may have stopped the watcher, which this run restarts.
$marker = Join-Path $paths.Data 'installing.json'
if (Test-Path -LiteralPath $marker) {
    $age = ([datetime]::UtcNow - (Get-Item -LiteralPath $marker).LastWriteTimeUtc).TotalMinutes
    $installer = $null
    try { $installer = Read-STJson $marker } catch { }
    if ($age -lt 30 -and (Test-STInstallerAlive $installer)) { Write-STLog INFO ("watchdog: install in progress ({0:N0} min); this run skipped" -f $age); exit 0 }
    Write-STLog WARN ("watchdog: stale install marker ({0:N0} min, installer no longer running); checking anyway" -f $age)
    Remove-Item -LiteralPath $marker -Force -ErrorAction SilentlyContinue
}
$cfgCheck = Confirm-STConfig
$cfg = if ($cfgCheck.Text) { $cfgCheck.Text | ConvertFrom-Json } else { $null }
if (-not $cfg) { Write-STLog ERROR 'watchdog: config.json missing'; exit 3 }
$notes = New-Object System.Collections.Generic.List[string]
function Note([string]$s) { $notes.Add($s); if ($Console) { Write-Host $s } }

# The alerts below need the core (sessions, message boxes). A modified or missing DLL is never loaded; its sources
# lie in the same protected folder as this script, so compile them in memory: that case must not go unnoticed.
try {
    if ($cfg.core -and $cfg.core.loadMode -eq 'dll') {
        try { Import-STCore -DllPath $cfg.core.dll -ExpectedSha256 $cfg.core.sha256 }
        catch { Note "core DLL not loaded: $_"; Import-STCore }
    } else { Import-STCore }
} catch { Note "core not loaded: $_" }
try { Save-STJson -InputObject (New-STRunRecord) -Path (Get-STWatchdogBeatPath) } catch { Note "watchdog heartbeat: $_" }      # the watcher checks it
$tampered = $false
try { $tampered = Send-STConfigAlert -Check $cfgCheck } catch { Note "config alert failed: $_" }

# 1. install folder ACL
try {
    $aclProblems = @(Get-STInstallAclProblems -Path $paths.Root)
    if ($aclProblems.Count) {
        $what = @($aclProblems | Select-Object -First 10 | ForEach-Object { "$($_.Path): $($_.Problem)" })
        Set-STInstallAcl -Path $paths.Root
        if (@($aclProblems | Where-Object { $_.Danger }).Count) {
            Write-STSystemAlert 'The permissions of the SpyCut folder were changed so that someone else could change it; they have been reset.' (@($paths.Root) + $what) -Signal folder | Out-Null
        } else {
            # e.g. Explorer's "Continue" button gave a user read access to a closed folder: repair quietly
            Write-STLog WARN "install folder permissions repaired: $($what -join '; ')"
        }
    }
} catch { Note "ACL check failed: $_" }

# 2. core DLL
try {
    if ($cfg.core -and $cfg.core.loadMode -eq 'dll') {
        $h = if (Test-Path -LiteralPath $cfg.core.dll) { (Get-FileHash -LiteralPath $cfg.core.dll -Algorithm SHA256).Hash } else { 'missing' }
        if ($h -ne $cfg.core.sha256) { Write-STSystemAlert 'The SpyCut core DLL was modified or deleted. The watcher will refuse to load it; reinstall SpyCut.' @("expected $($cfg.core.sha256)", "found $h") -Signal dll | Out-Null }
    }
} catch { Note "DLL check failed: $_" }

# 3. audit policy (read through the Win32 audit API of the core; auditpol.exe only as a fallback)
try {
    $a = Get-STAuditStatus
    if (-not $a.FileSystem) {
        $v = Get-STAuditSetting (Get-STAuditGuid FileSystem)
        Set-STAuditSetting (Get-STAuditGuid FileSystem) ([int]$v -bor 1)
        Write-STSystemAlert 'File System auditing was turned off (e.g. with auditpol). It has been turned back on.' @('Without it SpyCut is blind to file reads.') -Signal audit | Out-Null
    }
    if (-not $a.ProcessCreation) {
        $v = Get-STAuditSetting (Get-STAuditGuid ProcessCreation)
        Set-STAuditSetting (Get-STAuditGuid ProcessCreation) ([int]$v -bor 1)
        Write-STSystemAlert 'Process Creation auditing was turned off (e.g. with auditpol). It has been turned back on.' @('Without it SpyCut cannot see a killed stealer being restarted.') -Signal audit | Out-Null
    }
    if (-not $a.CommandLine) {
        Set-STCmdLineLogging 1
        Write-STSystemAlert 'Command-line logging for process creation was turned off. It has been turned back on.' @() -Signal audit | Out-Null
    }
    # Without "force subcategory settings", a legacy category policy (GPO, secpol) silently overrides the
    # subcategories: 4663/4688 stop although the subcategory settings above still read as on.
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $sce = Get-ItemProperty -LiteralPath $lsa -Name SCENoApplyLegacyAuditPolicy -ErrorAction SilentlyContinue
    if (-not $sce -or [int]$sce.SCENoApplyLegacyAuditPolicy -ne 1) {
        Set-ItemProperty -LiteralPath $lsa -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord
        Write-STSystemAlert 'The "force audit policy subcategory settings" option was turned off. It has been turned back on.' @('Without it a legacy audit policy can silently stop the events SpyCut relies on.') -Signal audit | Out-Null
    }
} catch { Note "audit policy check failed: $_" }

# 3a. state.json: missing or damaged -> a new one (keeping a lockdown that is in place)
try {
    $why = Repair-STState
    if ($why) { Write-STSystemAlert "SpyCut's state file was lost: $why." @('A new one was written; monitoring goes on.', 'Without the old one, uninstalling cannot restore the original audit settings of Windows.') -Signal state | Out-Null }
} catch { Note "state repair failed: $_" }

# 3b. lockdown layers: the pre-created firewall rules and our WFP provider/sublayer exist; while a lockdown is
#     active, everything it applied is in place again (D51: no "lifted by hand, left as it is" any more; only our
#     own restore paths end a lockdown, and they mark it ended in state.json first). The watcher's guard does this
#     within milliseconds; this is the backstop for a watcher that was stopped.
try {
    $opt = Get-STResponseOptions $cfg
    if ($cfg.core -and $cfg.core.loadMode -eq 'dll') { Import-STCore -DllPath $cfg.core.dll -ExpectedSha256 $cfg.core.sha256 } else { Import-STCore }
    $state0 = Read-STJson $paths.State
    $active = Test-STLockdownActive $state0
    if (@($opt.firewallRules).Count) {
        $q = [SpyCut.Core.FirewallLockdown]::Query([string[]]@($opt.firewallRules))
        $missing = @($opt.firewallRules | Where-Object { -not $q.ContainsKey($_) })
        if ($missing.Count) {
            [void](Install-STFirewallRules -Specs (Get-STRuleSpecsFor $opt) -Enabled:$active)
            Write-STSystemAlert "SpyCut lockdown firewall rule(s) were deleted: $($missing -join ', '). They have been recreated$(if ($active) { ' (enabled: a lockdown is active)' } else { ' (disabled)' })." @() -Signal lockdown-rules | Out-Null
        }
    }
    if ($opt.wfp -and -not $active) {
        $wq = [SpyCut.Core.Wfp]::Query((New-STWfpOptions $opt))
        if ($wq.Ok -and (-not $wq.ProviderPresent -or -not $wq.SubLayerPresent)) {
            $b = Install-STWfpBase
            Write-STSystemAlert "SpyCut's network-lockdown filter base (WFP provider / sublayer) was deleted. $(if ($b.Ok) { 'It has been recreated.' } else { "It could not be recreated: $($b.Error)" })" @('Nothing was blocked: the filters themselves exist only during a lockdown.') -Signal lockdown-rules | Out-Null
        }
    }
    if ($active) {
        $g = Get-STGuardArming $state0.lockdown
        $changed = New-Object Collections.Generic.List[string]; $fixed = New-Object Collections.Generic.List[string]
        if ($g.Wfp -and $opt.wfp) {
            $wo = New-STWfpOptions $opt
            $wq = [SpyCut.Core.Wfp]::Query($wo)
            if (-not $wq.Ok -or $wq.Missing.Count -or -not $wq.SubLayerPresent -or -not $wq.ProviderPresent) {
                $changed.Add($(if ($wq.Ok) { "WFP filter(s) missing: $($wq.Missing -join ', ')" } else { "WFP unreadable: $($wq.Error)" }))
                if ([SpyCut.Core.Svc]::State('BFE') -ne 4) { $e = [SpyCut.Core.Svc]::Start('BFE', 10000); $fixed.Add($(if ($e) { "BFE: $e" } else { 'BFE service started again' })) }
                $w = [SpyCut.Core.Wfp]::Apply($wo)
                $fixed.Add($(if ($w.Ok) { "WFP filters re-applied ($($w.Added) added)" } else { "WFP FAILED: $($w.Error)" }))
            }
        }
        if (@($g.Rules).Count) {
            $fi = [SpyCut.Core.FirewallRules]::Inspect([string[]]@($g.Rules), $true)
            if ($fi.Error -or $fi.Missing.Count -or $fi.Disabled.Count -or $fi.ProfilesOff.Count) {
                $changed.Add("firewall: missing $($fi.Missing.Count), disabled $($fi.Disabled.Count), profiles off $($fi.ProfilesOff.Count)$(if ($fi.Error) { " ($($fi.Error))" })")
                if ($fi.Missing.Count) { [void](Install-STFirewallRules -Specs (Get-STRuleSpecsFor $opt) -Enabled) }
                $fw = New-Object SpyCut.Core.FirewallLockdown
                $fw.RuleNames = [string[]]@($g.Rules)
                $lr = $fw.Apply()
                $fixed.Add($(if ($lr.Ok) { 'firewall rules enabled, profiles on' } else { "firewall FAILED: $($lr.Error)" }))
            }
        }
        foreach ($guid in @($g.AdapterGuids)) {
            $a = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { [string]$_.InterfaceGuid -eq $guid -and [string]$_.AdminStatus -ne 'Down' }) | Select-Object -First 1
            if (-not $a) { continue }
            $changed.Add("adapter enabled again: $($a.Name)")
            try { Disable-NetAdapter -InputObject $a -Confirm:$false -ErrorAction Stop; $fixed.Add("adapter disabled again: $($a.Name)") } catch { $fixed.Add("adapter $($a.Name) FAILED: $($_.Exception.Message)") }
        }
        if ($changed.Count) {
            Write-STSystemAlert 'Something lifted (part of) the SpyCut network lockdown while the watcher was not guarding it. It has been blocked again.' (@($changed) + @($fixed) + @('To get the network back, use the Restore shortcut (or uninstall SpyCut); the network is not returned any other way.')) | Out-Null
        }
    }
} catch { Note "lockdown check failed: $_" }

# 4. SACLs (under the data lock: rediscover may be updating state at the same time)
try {
    Invoke-STLocked {
        $state = Read-STJson $paths.State
        if (-not $state) { Note 'state.json missing'; return }
        $losses = @{}
        if ($state.PSObject.Properties['saclLosses'] -and $state.saclLosses) { foreach ($p in $state.saclLosses.PSObject.Properties) { $losses[$p.Name] = [int]$p.Value } }
        $before = @($state.armed).Count
        $r = Sync-STSacls -Config $cfg -Armed @($state.armed) -Losses $losses -Recovered (Test-STStateRecovered $state)
        $state.armed = $r.Armed
        $state | Add-Member -NotePropertyName saclLosses -NotePropertyValue ([pscustomobject]$r.Losses) -Force
        $state | Add-Member -NotePropertyName lastWatchdogUtc -NotePropertyValue ([datetime]::UtcNow.ToString('o')) -Force
        Save-STJson -InputObject $state -Path $paths.State
        $s = $r.Stats
        if ($s.rearmed -gt 0) { Write-STLog INFO "watchdog: re-armed $($s.rearmed) target(s) whose SACL was gone (app rewrote the file or something removed it)" }
        if ($s.armed -gt 0) { Write-STLog INFO "watchdog: armed $($s.armed) new target(s)" }
        if ($s.failed -gt 0) { Write-STLog WARN "watchdog: $($s.failed) target(s) could not be armed: $(($s.errors | Select-Object -First 5) -join '; ')" }
        if ($before -ge 3 -and $s.rearmed -ge [math]::Max(3, [math]::Ceiling($before / 2))) {
            Write-STSystemAlert "Audit settings (SACLs) were missing on $($s.rearmed) of $before monitored files at once. They have been restored." @('Apps rewriting a file lose one SACL at a time; many at once suggests deliberate removal.') -Signal sacl | Out-Null
        }
    }
} catch { Note "SACL check failed: $_" }

# 5. tasks
try {
    $missing = @('Watcher', 'Watchdog', 'Rediscover' | Where-Object { -not (Get-STTask $_) })
    if ($missing.Count -gt 0) {
        Register-STTasks -AppDir $paths.App
        Write-STSystemAlert "SpyCut scheduled task(s) were deleted: $($missing -join ', '). They have been recreated." @() -Signal tasks | Out-Null
    }
    $off = @('Watcher', 'Watchdog', 'Rediscover' | Where-Object { $t = Get-STTask $_; $t -and -not $t.Enabled })
    if ($off.Count -gt 0) {
        foreach ($n in $off) { (Get-STTask $n).Enabled = $true }
        Write-STSystemAlert "SpyCut scheduled task(s) were turned off: $($off -join ', '). They have been turned on again." @('A task that is turned off does not run after the next restart of Windows.') -Signal tasks | Out-Null
    }
} catch { Note "task check failed: $_" }

# 5b. quarantine: files that were locked at detection (Deny Execute in place) are moved once they can be
try {
    Invoke-STLocked {
        $st = Read-STJson $paths.State
        if ($st) {
            $n = Invoke-STQuarantineRetry -State $st
            if ($n -gt 0) { Save-STJson -InputObject $st -Path $paths.State -Depth 12; Write-STLog INFO "watchdog: moved $n file(s) into quarantine that were locked at detection" }
        }
    }
} catch { Note "quarantine retry failed: $_" }

# 6. watcher liveness (D62). Restart first, ask later: every second without a watcher counts.
try {
    $look = {
        $h = $null; $s = $null
        try { $h = Read-STJson (Get-STHeartbeatPath) } catch { }
        try { $s = Read-STJson (Get-STRunPath) } catch { }
        $t = Get-STTask 'Watcher'
        $r = Get-STLastRun -Heartbeat $h -Start $s
        $age = if ($r) { Get-STRunAge -Run $r -Clock (Get-STClock) -Now ([datetime]::UtcNow) } else { [double]::MaxValue }
        [pscustomobject]@{ Heartbeat = $h; Run = $r; Age = $age
            Condition = (Get-STWatcherCondition -Alive ([bool]($r -and (Test-STRunAlive $r))) -TaskRunning ([bool]($t -and $t.State -eq 4)) -AgeSeconds $age) }
    }
    $restart = {
        # Returns $true once a new run has given a sign of life.
        param([string]$Reason, [string]$Detail)
        $from = [datetime]::UtcNow
        Set-STStopReason $Reason $Detail
        Stop-STTask 'Watcher'
        for ($i = 0; $i -lt 40 -and (Get-STTask 'Watcher').State -eq 4; $i++) { Start-Sleep -Milliseconds 250 }
        Start-STTask 'Watcher'
        for ($i = 0; $i -lt 90; $i++) {
            Start-Sleep -Seconds 1
            $n = & $look
            if ($n.Run -and (ConvertTo-STUtcDate $n.Run.startedUtc) -gt $from -and $n.Condition -eq 'ok') { return $true }
        }
        return $false
    }
    $fresh = & $look
    if ($fresh.Condition -in 'starting', 'stale') {
        # It may be starting, or everything was just slow. A watcher that works gives a sign every 60 s.
        Start-Sleep -Seconds 75
        $fresh = & $look
    }
    $hb = $fresh.Heartbeat
    $uptimeH = if ($fresh.Run) { ([datetime]::UtcNow - (ConvertTo-STUtcDate $fresh.Run.startedUtc)).TotalHours } else { 0 }
    # The watcher restarts its trace session by itself; one that stays down is worth a line in the log.
    if ($fresh.Condition -eq 'ok' -and $hb -and $hb.PSObject.Properties['netAccounting'] -and $hb.netAccounting -and -not $hb.netAccounting.running) { Note "network accounting is not running: $($hb.netAccounting.lastError)" }
    $failed = 'It could NOT be started again. This PC is not being watched: restart Windows or reinstall SpyCut.'
    $again = 'It has been started again.'
    switch ($fresh.Condition) {
        'ok' {
            if ($uptimeH -ge 24) {
                Write-STLog INFO ("watchdog: planned watcher restart after {0:N1} h{1}" -f $uptimeH, $(if ($hb) { " (memory $($hb.privateMB) MB)" }))
                if (-not (& $restart 'planned' 'restart after 24 h')) { [void](Write-STSystemAlert -Health -Title 'SpyCut''s watcher did not start again after its daily restart.' -Details @($failed)) }
            }
        }
        'starting' {
            $c = Get-STClock
            if ($c -and $c.upMs -lt 600000) { Write-STLog INFO 'watchdog: the watcher is still starting (Windows started a few minutes ago)' }
            else {
                Write-STLog WARN 'watchdog: the watcher process gives no sign of life since its start; restarting'
                if (-not (& $restart 'watchdog' 'no sign of life after its start')) { [void](Write-STSystemAlert -Health -Title 'SpyCut''s watcher does not start.' -Details @($failed)) }
            }
        }
        'stale' {
            $suspended = Test-STAllThreadsSuspended -ProcessId ([int]$fresh.Run.pid)
            Write-STLog WARN ("watchdog: watcher {0} (silent for {1:N0} s); restarting" -f $(if ($suspended) { 'frozen' } else { 'not responding' }), $fresh.Age)
            # Never resumed: whoever froze it can do so again.
            $ok = & $restart 'watchdog' 'frozen or not responding'
            if (-not $ok) { Add-STTamperSignal -Kind 'tamper-restart' -Cause 'restart' }
            Send-STFrozenAlert -Run $fresh.Run -Suspended $suspended -Config $cfg -NowText $(if ($ok) { "SpyCut ended that process. $again" } else { $failed })
            $tampered = $true
        }
        'gone' {
            # Windows may be shutting down right now: then this process ends during the wait, and the next start judges.
            $asked = @(Get-STPowerEvents -FromUtc ([datetime]::UtcNow.AddMinutes(-10)) | Where-Object { $_ -and $_.Kind -eq 'request' }).Count
            if ($asked) { Start-Sleep -Seconds 60 }
            $end = if ($fresh.Run) { Resolve-STRunEnd -Run $fresh.Run } else { $null }          # before the restart: the new run would judge it, too
            Write-STLog WARN ("watchdog: watcher not running ({0}, last sign of life {1:N0} s ago); starting it" -f $(if ($end) { $end.Kind } else { 'already looked at, or it never ran' }), $fresh.Age)
            $ok = & $restart 'watchdog' 'it was not running'
            if ($end -and $end.Kind -eq 'unexpected') {
                if (-not $ok) { Add-STTamperSignal -Kind 'tamper-restart' -Cause 'restart' }
                [void](Send-STRunEndAlert -End $end -Config $cfg -NowText $(if ($ok) { $again } else { $failed }))
                $tampered = $true
            } else {
                if ($end) { [void](Send-STRunEndAlert -End $end -Config $cfg) }
                if (-not $ok) { [void](Write-STSystemAlert -Health -Title 'SpyCut''s watcher does not start.' -Details @($failed)) }
            }
        }
    }
} catch { Note "watcher check failed: $_" }

# 6a. the window ended without closing its recording (killed): the trace would go on for nobody
try {
    # Not the mutex of the window: any program can create one of that name (D70). The mark is in a folder only administrators can write to.
    if ([SpyCut.Core.RecordTrace]::Query([SpyCut.Core.RecordTrace]::DefaultSessionName) -eq 0) {
        $mark = Join-Path $paths.Data 'recording.json'; $by = $null
        try { $by = Read-STJson $mark } catch { }
        if (-not (Test-STInstallerAlive $by)) {
            [void][SpyCut.Core.RecordTrace]::StopSession([SpyCut.Core.RecordTrace]::DefaultSessionName)
            try { [IO.File]::Delete($mark) } catch { }
            Note 'an abandoned recording was stopped'
        }
    }
} catch { Note "recording check failed: $_" }

# 7. do the signs of this run and the last half hour add up? (the alerts of the liveness check have asked already)
try { if (-not $tampered) { [void](Send-STTamperLockdown -Config $cfg) } } catch { Note "tamper check failed: $_" }

foreach ($n in $notes) { Write-STLog WARN "watchdog: $n" }
