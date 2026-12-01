<#
.SYNOPSIS
    StealerTrap watchdog (scheduled task, SYSTEM, every 5 minutes and at boot).

.DESCRIPTION
    Keeps the moving parts in place and raises a tamper alert when something was removed:
      * install folder ACL, core DLL hash
      * File System audit policy (re-enabled + alert if turned off)
      * SACLs on every armed target (re-armed; losses counted per path, alert on mass removal)
      * scheduled tasks (re-registered + alert if deleted)
      * watcher liveness (heartbeat older than 3 min -> restart) and planned restart every 24 h
#>
[CmdletBinding()]
param([switch]$Console)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

foreach ($m in 'Common', 'Engine', 'Arming', 'Response') {
    Import-Module (Join-Path $PSScriptRoot "$m.psm1") -Force -DisableNameChecking
}
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if (-not $Console -and $me -ne (Get-STSid System)) { Write-Error 'The watchdog runs as SYSTEM from its scheduled task (or elevated with -Console).'; exit 2 }
if (-not (Test-STAdmin)) { throw 'Watchdog needs elevation.' }

$paths = Get-STPaths
Enable-STFileLog
$cfg = Read-STJson $paths.Config
if (-not $cfg) { Write-STLog ERROR 'watchdog: config.json missing'; exit 3 }
$notes = New-Object System.Collections.Generic.List[string]
function Note([string]$s) { $notes.Add($s); if ($Console) { Write-Host $s } }

# 1. install folder ACL
try {
    if (-not (Test-STProtectedAcl -Path $paths.Root)) {
        Set-STProtectedAcl -Path $paths.Root
        Write-STSystemAlert 'The permissions of the StealerTrap folder were changed; they have been reset.' @($paths.Root) | Out-Null
    }
} catch { Note "ACL check failed: $_" }

# 2. core DLL
try {
    if ($cfg.core -and $cfg.core.loadMode -eq 'dll') {
        $h = if (Test-Path -LiteralPath $cfg.core.dll) { (Get-FileHash -LiteralPath $cfg.core.dll -Algorithm SHA256).Hash } else { 'missing' }
        if ($h -ne $cfg.core.sha256) { Write-STSystemAlert 'The StealerTrap core DLL was modified or deleted. The watcher will refuse to load it; reinstall StealerTrap.' @("expected $($cfg.core.sha256)", "found $h") | Out-Null }
    }
} catch { Note "DLL check failed: $_" }

# 3. audit policy
try {
    if (-not (Test-STAuditPolicy)) {
        $v = Get-STAuditSetting (Get-STAuditGuid FileSystem)
        Set-STAuditSetting (Get-STAuditGuid FileSystem) ([int]$v -bor 1)
        Write-STSystemAlert 'File System auditing was turned off (e.g. with auditpol). It has been turned back on.' @('Without it StealerTrap is blind to file reads.') | Out-Null
    }
} catch { Note "audit policy check failed: $_" }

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
        Write-STSystemAlert "StealerTrap scheduled task(s) were deleted: $($missing -join ', '). They have been recreated." @() | Out-Null
    }
} catch { Note "task check failed: $_" }

# 6. watcher liveness
try {
    $hb = Read-STJson (Get-STHeartbeatPath)
    $task = Get-STTask 'Watcher'
    $running = $task -and $task.State -eq 4
    $age = if ($hb) { ([datetime]::UtcNow - [datetime]::Parse($hb.utc, $null, 'RoundtripKind')).TotalSeconds } else { [double]::MaxValue }
    $uptimeH = if ($hb) { ([datetime]::UtcNow - [datetime]::Parse($hb.startedUtc, $null, 'RoundtripKind')).TotalHours } else { 0 }
    if (-not $running -or $age -gt 180) {
        Write-STLog WARN ("watchdog: watcher {0} (heartbeat age {1:N0} s); restarting" -f $(if ($running) { 'hung' } else { 'not running' }), $age)
        Stop-STTask 'Watcher'; Start-Sleep -Seconds 2; Start-STTask 'Watcher'
    } elseif ($uptimeH -ge 24) {
        Write-STLog INFO ("watchdog: planned watcher restart after {0:N1} h (memory {1} MB)" -f $uptimeH, $hb.privateMB)
        Stop-STTask 'Watcher'; Start-Sleep -Seconds 2; Start-STTask 'Watcher'
    }
} catch { Note "watcher check failed: $_" }

foreach ($n in $notes) { Write-STLog WARN "watchdog: $n" }
