<#
.SYNOPSIS
    SpyCut watchdog (scheduled task, SYSTEM, every 5 minutes and at boot).

.DESCRIPTION
    Keeps the moving parts in place and raises a tamper alert when something was removed:
      * install folder ACL, core DLL hash
      * audit policy: File System, Process Creation, command-line logging (re-enabled + alert)
      * SACLs on every armed target (re-armed; losses counted per path, alert on mass removal)
      * the pre-created lockdown firewall rules (recreated + alert if deleted; never re-enabled:
        a lockdown lifted by hand is a human decision)
      * scheduled tasks (re-registered + alert if deleted)
      * watcher liveness (heartbeat older than 3 min -> restart) and planned restart every 24 h
#>
[CmdletBinding()]
param([switch]$Console)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

foreach ($m in 'Common', 'Engine', 'Arming', 'Lockdown', 'Quarantine', 'Response') {
    Import-Module (Join-Path $PSScriptRoot "$m.psm1") -Force -DisableNameChecking
}
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if (-not $Console -and $me -ne (Get-STSid System)) { Write-Error 'The watchdog runs as SYSTEM from its scheduled task (or elevated with -Console).'; exit 2 }
if (-not (Test-STAdmin)) { throw 'Watchdog needs elevation.' }

$paths = Get-STPaths
Enable-STFileLog
Enable-STIncidentOutputs -EventLog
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
$cfg = Read-STJson $paths.Config
if (-not $cfg) { Write-STLog ERROR 'watchdog: config.json missing'; exit 3 }
$notes = New-Object System.Collections.Generic.List[string]
function Note([string]$s) { $notes.Add($s); if ($Console) { Write-Host $s } }

# 1. install folder ACL
try {
    $aclProblems = @(Get-STInstallAclProblems -Path $paths.Root)
    if ($aclProblems.Count) {
        $what = @($aclProblems | Select-Object -First 10 | ForEach-Object { "$($_.Path): $($_.Problem)" })
        Set-STInstallAcl -Path $paths.Root
        if (@($aclProblems | Where-Object { $_.Danger }).Count) {
            Write-STSystemAlert 'The permissions of the SpyCut folder were changed so that someone else could change it; they have been reset.' (@($paths.Root) + $what) | Out-Null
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
        if ($h -ne $cfg.core.sha256) { Write-STSystemAlert 'The SpyCut core DLL was modified or deleted. The watcher will refuse to load it; reinstall SpyCut.' @("expected $($cfg.core.sha256)", "found $h") | Out-Null }
    }
} catch { Note "DLL check failed: $_" }

# 3. audit policy (read through the Win32 audit API of the core; auditpol.exe only as a fallback)
try { if ($cfg.core -and $cfg.core.loadMode -eq 'dll') { Import-STCore -DllPath $cfg.core.dll -ExpectedSha256 $cfg.core.sha256 } else { Import-STCore } } catch { Note "core not loaded: $_" }
try {
    $a = Get-STAuditStatus
    if (-not $a.FileSystem) {
        $v = Get-STAuditSetting (Get-STAuditGuid FileSystem)
        Set-STAuditSetting (Get-STAuditGuid FileSystem) ([int]$v -bor 1)
        Write-STSystemAlert 'File System auditing was turned off (e.g. with auditpol). It has been turned back on.' @('Without it SpyCut is blind to file reads.') | Out-Null
    }
    if (-not $a.ProcessCreation) {
        $v = Get-STAuditSetting (Get-STAuditGuid ProcessCreation)
        Set-STAuditSetting (Get-STAuditGuid ProcessCreation) ([int]$v -bor 1)
        Write-STSystemAlert 'Process Creation auditing was turned off (e.g. with auditpol). It has been turned back on.' @('Without it SpyCut cannot see a killed stealer being restarted.') | Out-Null
    }
    if (-not $a.CommandLine) {
        Set-STCmdLineLogging 1
        Write-STSystemAlert 'Command-line logging for process creation was turned off. It has been turned back on.' @() | Out-Null
    }
    # Without "force subcategory settings", a legacy category policy (GPO, secpol) silently overrides the
    # subcategories: 4663/4688 stop although the subcategory settings above still read as on.
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $sce = Get-ItemProperty -LiteralPath $lsa -Name SCENoApplyLegacyAuditPolicy -ErrorAction SilentlyContinue
    if (-not $sce -or [int]$sce.SCENoApplyLegacyAuditPolicy -ne 1) {
        Set-ItemProperty -LiteralPath $lsa -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord
        Write-STSystemAlert 'The "force audit policy subcategory settings" option was turned off. It has been turned back on.' @('Without it a legacy audit policy can silently stop the events SpyCut relies on.') | Out-Null
    }
} catch { Note "audit policy check failed: $_" }

# 3b. lockdown firewall rules
try {
    $opt = Get-STResponseOptions $cfg
    if (@($opt.firewallRules).Count) {
        if ($cfg.core -and $cfg.core.loadMode -eq 'dll') { Import-STCore -DllPath $cfg.core.dll -ExpectedSha256 $cfg.core.sha256 } else { Import-STCore }
        $q =[SpyCut.Core.FirewallLockdown]::Query([string[]]@($opt.firewallRules))
        $missing = @($opt.firewallRules | Where-Object { -not $q.ContainsKey($_) })
        $state0 = Read-STJson $paths.State
        $active = Test-STLockdownActive $state0
        if ($missing.Count) {
            [void](Install-STFirewallRules -Specs (Get-STFirewallRuleSpecs -KeepRdpFromLan:([bool]$opt.keepRdpFromLan)) -Enabled:$active)
            Write-STSystemAlert "SpyCut lockdown firewall rule(s) were deleted: $($missing -join ', '). They have been recreated$(if ($active) { ' (enabled: a lockdown is active)' } else { ' (disabled)' })." @() | Out-Null
        } elseif ($active -and [string]$state0.lockdown.method -like 'firewall*') {
            $off = @($opt.firewallRules | Where-Object { $q.ContainsKey($_) -and -not $q[$_] })
            if ($off.Count) { Write-STLog WARN "watchdog: lockdown recorded as active but $($off.Count) rule(s) are disabled (lifted by hand); left as they are" }
        }
    }
} catch { Note "firewall rule check failed: $_" }

# 4. SACLs (under the data lock: rediscover may be updating state at the same time)
try {
    Invoke-STLocked {
        $state = Read-STJson $paths.State
        if (-not $state) { Note 'state.json missing: nothing armed yet'; return }
        $losses = @{}
        if ($state.PSObject.Properties['saclLosses'] -and $state.saclLosses) { foreach ($p in $state.saclLosses.PSObject.Properties) { $losses[$p.Name] = [int]$p.Value } }
        $before = @($state.armed).Count
        $r = Sync-STSacls -Config $cfg -Armed @($state.armed) -Losses $losses
        $state.armed = $r.Armed
        $state | Add-Member -NotePropertyName saclLosses -NotePropertyValue ([pscustomobject]$r.Losses) -Force
        $state | Add-Member -NotePropertyName lastWatchdogUtc -NotePropertyValue ([datetime]::UtcNow.ToString('o')) -Force
        Save-STJson -InputObject $state -Path $paths.State
        $s = $r.Stats
        if ($s.rearmed -gt 0) { Write-STLog INFO "watchdog: re-armed $($s.rearmed) target(s) whose SACL was gone (app rewrote the file or something removed it)" }
        if ($s.armed -gt 0) { Write-STLog INFO "watchdog: armed $($s.armed) new target(s)" }
        if ($s.failed -gt 0) { Write-STLog WARN "watchdog: $($s.failed) target(s) could not be armed: $(($s.errors | Select-Object -First 5) -join '; ')" }
        if ($before -ge 3 -and $s.rearmed -ge [math]::Max(3, [math]::Ceiling($before / 2))) {
            Write-STSystemAlert "Audit settings (SACLs) were missing on $($s.rearmed) of $before monitored files at once. They have been restored." @('Apps rewriting a file lose one SACL at a time; many at once suggests deliberate removal.') | Out-Null
        }
    }
} catch { Note "SACL check failed: $_" }

# 5. tasks
try {
    $missing = @('Watcher', 'Watchdog', 'Rediscover' | Where-Object { -not (Get-STTask $_) })
    if ($missing.Count -gt 0) {
        Register-STTasks -AppDir $paths.App
        Write-STSystemAlert "SpyCut scheduled task(s) were deleted: $($missing -join ', '). They have been recreated." @() | Out-Null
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

# 6. watcher liveness
try {
    $hb = Read-STJson (Get-STHeartbeatPath)
    $task = Get-STTask 'Watcher'
    $running = $task -and $task.State -eq 4
    $age = if ($hb) { ([datetime]::UtcNow - [datetime]::Parse($hb.utc, $null, 'RoundtripKind')).TotalSeconds } else { [double]::MaxValue }
    $uptimeH = if ($hb) { ([datetime]::UtcNow - [datetime]::Parse($hb.startedUtc, $null, 'RoundtripKind')).TotalHours } else { 0 }
    if ($running -and $age -gt 180) {
        # Right after a resume from sleep the heartbeat is old although the watcher is fine (this task has
        # StartWhenAvailable and runs at once). The watcher writes one every 60 s: look again before killing it.
        Start-Sleep -Seconds 75
        $hb = Read-STJson (Get-STHeartbeatPath)
        $age = if ($hb) { ([datetime]::UtcNow - [datetime]::Parse($hb.utc, $null, 'RoundtripKind')).TotalSeconds } else { [double]::MaxValue }
        $task = Get-STTask 'Watcher'; $running = $task -and $task.State -eq 4
        $uptimeH = if ($hb) { ([datetime]::UtcNow - [datetime]::Parse($hb.startedUtc, $null, 'RoundtripKind')).TotalHours } else { 0 }
    }
    if (-not $running -or $age -gt 180) {
        Write-STLog WARN ("watchdog: watcher {0} (heartbeat age {1:N0} s); restarting" -f $(if ($running) { 'hung' } else { 'not running' }), $age)
        Stop-STTask 'Watcher'; Start-Sleep -Seconds 2; Start-STTask 'Watcher'
    } elseif ($uptimeH -ge 24) {
        Write-STLog INFO ("watchdog: planned watcher restart after {0:N1} h (memory {1} MB)" -f $uptimeH, $hb.privateMB)
        Stop-STTask 'Watcher'; Start-Sleep -Seconds 2; Start-STTask 'Watcher'
    }
} catch { Note "watcher check failed: $_" }

foreach ($n in $notes) { Write-STLog WARN "watchdog: $n" }
