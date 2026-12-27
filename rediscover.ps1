<#
.SYNOPSIS
    Re-runs discovery (new apps, new profiles, changed install paths, updated executables),
    rewrites config.json and re-arms SACLs. Scheduled at logon and daily; the running watcher
    notices the new config within ~10 s. Must run elevated (or as SYSTEM). Settings and user
    decisions in config.json are kept.
#>
[CmdletBinding()]
param([ValidateRange(0, 300)][int]$SearchBudgetSec = 20)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

foreach ($m in 'Common', 'Discovery', 'Setup', 'Arming') {
    Import-Module (Join-Path $PSScriptRoot "src\$m.psm1") -Force -DisableNameChecking
}

if (-not (Test-STAdmin)) { throw 'rediscover.ps1 needs an elevated prompt.' }
$paths = Get-STPaths
Assert-STOwnRoot
$previous = Read-STJson $paths.Config
if (-not $previous) { throw "SpyCut is not installed ($($paths.Config) missing). Run install.ps1 first." }
Enable-STFileLog

$core = $previous.core
if ($core -and $core.loadMode -eq 'dll') { Import-STCore -DllPath $core.dll -ExpectedSha256 $core.sha256 } else { Import-STCore }

# Discovery is slow (signature checks), so it runs outside the lock on a private copy of the cache.
$cache = Import-STSigCache -Path $paths.SigCache
$cfg = Invoke-STDiscoveryPass -Previous $previous -SigCache $cache -SearchBudgetSec $SearchBudgetSec
$cfg.core = $core
$cfg | Add-Member -NotePropertyName installedUtc -NotePropertyValue $previous.installedUtc

$stats = Invoke-STLocked {
    # Merge: keep entries the watcher verified meanwhile.
    $onDisk = Import-STSigCache -Path $paths.SigCache
    foreach ($k in $onDisk.Keys) { if (-not $cache.ContainsKey($k)) { $cache[$k] = $onDisk[$k] } }
    Export-STSigCache -Cache $cache -Path $paths.SigCache
    # Discovery ran outside the lock for up to a minute: user decisions made meanwhile (Restore window
    # whitelist, emergency-restore's switch to Test mode, accepted readers) are taken from disk now.
    $latest = Read-STJson $paths.Config
    if ($latest) {
        foreach ($k in 'mode', 'response', 'selfDefense', 'core', 'whitelist') { if ($latest.PSObject.Properties[$k]) { $cfg | Add-Member -NotePropertyName $k -NotePropertyValue $latest.$k -Force } }
        $acc = @(); if ($latest.PSObject.Properties['whitelist'] -and $latest.whitelist -and $latest.whitelist.PSObject.Properties['acceptedReaders']) { $acc = @($latest.whitelist.acceptedReaders) }
        # System readers stay trusted: acceptedReaders lists only the user's third-party choices.
        if ($cfg.discovery -and $cfg.discovery.PSObject.Properties['readers']) { Set-STReaderAcceptance -Readers @($cfg.discovery.readers) -Accepted $acc }
    }
    Save-STConfig -Config $cfg -By 'rediscover'

    if (-not [IO.File]::Exists($paths.State)) { return $null }        # discovery-only install, or lost: the watchdog writes a new one
    $state = Open-STState
    $losses = @{}
    if ($state.PSObject.Properties['saclLosses'] -and $state.saclLosses) { foreach ($p in $state.saclLosses.PSObject.Properties) { $losses[$p.Name] = [int]$p.Value } }
    $r = Sync-STSacls -Config $cfg -Armed @($state.armed) -Losses $losses -Recovered (Test-STStateRecovered $state)
    $state.armed = $r.Armed
    $state | Add-Member -NotePropertyName saclLosses -NotePropertyValue ([pscustomobject]$r.Losses) -Force
    Save-STJson -InputObject $state -Path $paths.State
    $r.Stats
}
$ready = @($cfg.discovery.apps | Where-Object { $_.status -eq 'ready' }).Count
if ($stats) {
    Write-STLog INFO ("rediscovery: {0} app instance(s) ready; SACLs armed={1} rearmed={2} removed={3} failed={4}" -f $ready, $stats.armed, $stats.rearmed, $stats.removed, $stats.failed)
} else { Write-STLog INFO "rediscovery: $ready app instance(s) ready" }
Write-Host (Format-STDiscoverySummary $cfg.discovery)
# Apps this pass would have dropped although their data is still there: they stay protected (Merge-STDiscovery).
foreach ($k in @($cfg.discovery.carriedOver)) { if ($k) { Write-STLog WARN "rediscovery: $($k.name) stays protected from the last discovery (this one said $($k.status): $($k.reason))" } }
# None of its program files can be verified any more: an update by a new publisher, or something replaced them.
$odd = @(@($cfg.discovery.carriedOver) | Where-Object { $_ -and $_.isNew -and $_.status -eq 'unverifiable' })
if ($odd.Count) {
    try {
        Import-Module (Join-Path $PSScriptRoot 'src\Response.psm1') -Force -DisableNameChecking
        if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq (Get-STSid System)) { Enable-STIncidentOutputs -Desktop -EventLog -MessageBox } else { Enable-STIncidentOutputs -EventLog }
        Write-STSystemAlert "SpyCut can no longer verify the program files of: $((@($odd | ForEach-Object { $_.name }) | Select-Object -Unique) -join ', ')." (@($odd | ForEach-Object { "$($_.name): $($_.reason)" }) +
            @('Its data stays protected, so the app itself may now be stopped when it opens its own data.', 'If you did not just update or reinstall it, its files may have been replaced: reinstall it from the vendor''s site.')) -Health | Out-Null
    } catch { Write-STLog WARN "alert not written: $_" }
}
if ($stats) { Write-Host ("SACLs: {0} newly armed, {1} re-armed, {2} removed, {3} failed." -f $stats.armed, $stats.rearmed, $stats.removed, $stats.failed) }

# What starts by itself: noted at every logon and once a day, so that the window can say since when an entry is there (D79).
try {
    Import-Module (Join-Path $PSScriptRoot 'src\Autostart.psm1') -DisableNameChecking
    $al = Update-STAutostart -Threads 2
    Write-STLog INFO "autostart: $(@($al.items).Count) entries, $(@($al.items | Where-Object { $_.state -ne 'signed' }).Count) not signed or not known"
} catch { Write-STLog WARN "autostart list not updated: $_" }

# Learning mode: remind of the review once it is due (this script runs at every logon; at most one box per 8 h).
if ([string]$cfg.mode -eq 'Learn' -and [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq (Get-STSid System)) {
    try {
        foreach ($m in 'Response', 'Learning') { Import-Module (Join-Path $PSScriptRoot "src\$m.psm1") -DisableNameChecking }
        Enable-STIncidentOutputs -Desktop -EventLog -MessageBox
        $sc = if ($cfg.response -and $cfg.response.PSObject.Properties['restoreShortcut']) { [string]$cfg.response.restoreShortcut } else { '' }
        if (Send-STLearningProposal -ShortcutName $sc) { Write-STLog INFO 'learning: reminded the user of the review' }
    } catch { Write-STLog WARN "learning reminder failed: $_" }
}

# Restore shortcut for logged-on users who do not have it (new profile, deleted by mistake).
# Written as the user, never as SYSTEM into a user folder. Only meaningful as SYSTEM (logon task).
try {
    $name = if ($cfg.response -and $cfg.response.PSObject.Properties['restoreShortcut']) { [string]$cfg.response.restoreShortcut } else { '' }
    if ($name -and [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq (Get-STSid System)) {
        foreach ($m in 'Response', 'Restore') { Import-Module (Join-Path $PSScriptRoot "src\$m.psm1") -Force -DisableNameChecking }
        $made = @(Sync-STRestoreShortcutsForSessions -Name $name -Sessions @(Get-STSessionDesktops))
        foreach ($s in $made) { if ($s.ok) { Write-STLog INFO "restore shortcut created for $($s.user)" } else { Write-STLog WARN "restore shortcut for $($s.user) not created: $($s.error)" } }
        $ok = @($made | Where-Object { $_.ok })
        if ($ok.Count) {
            Invoke-STLocked {
                $st = Read-STJson $paths.State
                if ($st) {
                    $old = if ($st.PSObject.Properties['restoreShortcuts']) { @($st.restoreShortcuts) } else { @() }
                    $st | Add-Member -NotePropertyName restoreShortcuts -NotePropertyValue @($old + @($ok | ForEach-Object { [pscustomobject]@{ userSid = $_.userSid; path = $_.path } })) -Force
                    Save-STJson -InputObject $st -Path $paths.State
                }
            }
        }
    }
} catch { Write-STLog WARN "restore shortcut sync failed: $_" }

# Report folder + "SpyCut reports" shortcut for logged-on users who do not have it yet (new profile).
try {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq (Get-STSid System)) {
        foreach ($m in 'Response', 'Restore') { Import-Module (Join-Path $PSScriptRoot "src\$m.psm1") -Force -DisableNameChecking }
        $made = @(Sync-STReportShortcutsForSessions -Sessions @(Get-STSessionDesktops))
        foreach ($s in $made) { if ($s.ok) { Write-STLog INFO "reports shortcut created for $($s.user)" } else { Write-STLog WARN "reports shortcut for $($s.user) not created: $($s.error)" } }
        $ok = @($made | Where-Object { $_.ok })
        if ($ok.Count) {
            Invoke-STLocked {
                $st = Read-STJson $paths.State
                if ($st) {
                    $old = if ($st.PSObject.Properties['reportShortcuts']) { @($st.reportShortcuts) } else { @() }
                    $st | Add-Member -NotePropertyName reportShortcuts -NotePropertyValue @($old + @($ok | ForEach-Object { [pscustomobject]@{ userSid = $_.userSid; path = $_.path } })) -Force
                    Save-STJson -InputObject $st -Path $paths.State
                }
            }
        }
    }
} catch { Write-STLog WARN "reports shortcut sync failed: $_" }
