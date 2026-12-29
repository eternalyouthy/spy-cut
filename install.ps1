<#
.SYNOPSIS
    Installs SpyCut: detection, response, learning mode and the Restore window.

.DESCRIPTION
    Run from an elevated Windows PowerShell 5.1 prompt in the repository folder. It:
      * creates %ProgramData%\SpyCut (SYSTEM + Administrators only) and copies the code there
      * compiles the C# core once (SpyCut.Core.dll) and records its SHA-256
      * draws the application icon (spycut.ico) from src\LogoGeometry.psd1
      * discovers apps for every user profile and verifies their executables' signatures
      * turns on File System and Process Creation success auditing and command-line logging,
        and adds audit SACLs to the discovered files
      * offers to enlarge the Security log (only with your consent; restored on uninstall)
      * pre-creates the network lockdown firewall rules (DISABLED until a detection in Armed mode)
      * creates the WFP provider + sublayer for the lockdown filters (no filters until a lockdown)
      * registers the event source "SpyCut" in the Application log
      * puts a "SpyCut" Restore shortcut on every user's Desktop (it opens the elevated Restore
        window after a lockdown; -RandomRestoreShortcut gives it a random innocuous name instead)
      * registers three SYSTEM tasks (Watcher, Watchdog, Rediscover) and starts the watcher
      * lists unsigned programs that already start with Windows and recent Microsoft Defender
        detections (read-only: nothing is removed)
    Everything is undone by uninstall.ps1.

.PARAMETER Mode
    Learn = the default for a first install. Unsigned programs, scripts and script hosts that read your
            credentials get the full response, exactly as in Armed mode. Unknown programs with a valid
            signature are only recorded. When the time is up SpyCut asks you to review them in the Restore
            window; you decide which to trust. Two days later it switches to Armed by itself, or at once if
            it recorded none.
    Armed = full response to everything that is not trusted: freeze + kill the offender (and an unsigned
            parent in a user-writable folder), block the network, quarantine the unsigned image.
    Test  = detect, report, alert; no kill, no lockdown, no quarantine. Learns nothing.
    A reinstall keeps the current mode. A first install without -Mode asks how long to learn, and offers to
    skip learning and start in Armed mode.
.PARAMETER SecurityLogFlushMs
    How often the watcher asks Windows to hand over new Security events (default 100 ms; 0 = never, then a reaction
    takes up to a second longer).
.PARAMETER LockdownOnStop
    When SpyCut itself is stopped or blinded in Armed mode: 'repeat' (default) cuts the network if that happens again within
    30 minutes, comes with other tampering, or the watcher cannot be started again; 'always' at the first time; 'never' only
    alerts. A reinstall without this parameter keeps the setting.
.PARAMETER LearnDays
    How long Learn mode runs before SpyCut asks for the review (Armed follows two days later): 1 to 60 days, or 0 = automatic (7 days if
    the last 3 brought nothing new, at most 14). Means -Mode Learn. Without it a reinstall keeps the length.
.PARAMETER KeepRdpFromLan
    Lockdown rules leave TCP/UDP 3389 from private address ranges open, so an RDP session from the
    LAN survives a lockdown. Other remote-access tools are cut off in any case.
.PARAMETER NoQuarantine
    Never move the offender's file into quarantine (kill + lockdown only).
.PARAMETER DeveloperMode
    You debug browsers yourself: a debugging switch or port on your own browser profile, used by a signed tool, is
    only reported (or not at all) instead of stopped. A copy of your profile is still stopped. A reinstall keeps
    the setting; -DeveloperMode:$false turns it off.
.PARAMETER MaxAncestorKill
    How many parent levels may be killed when they are unsigned and in a user-writable folder, or new in
    Program Files or Windows (0 = never kill a parent; default 1; max 3). Script hosts in between do not count.
.PARAMETER DryRun
    Discovery + summary only; writes nothing and needs no elevation. Without elevation only the
    current user is scanned (other users' registry hives cannot be loaded).
.PARAMETER Describe
    Writes one JSON object about this PC (installed version and settings, detected third-party readers,
    Remote Desktop, Security log size) and changes nothing. SpyCut-Setup.exe fills its window from it.
.PARAMETER AcceptReaders
    Ids of detected third-party readers (antivirus/backup/sync) to whitelist without asking.
.PARAMETER SecurityLogSizeMB
    Security log maximum size to set. 0 (default) = ask if the current size is below 128 MB;
    -1 = never change it.
.PARAMETER NonInteractive
    Never prompt: third-party readers only via -AcceptReaders, Security log only via -SecurityLogSizeMB.
.PARAMETER SearchBudgetSec
    Time budget for the bounded search for portable apps (default 20 s).
.PARAMETER RandomRestoreShortcut
    Give the Restore shortcut a random, innocuous name (e.g. "Maple Harbor 47") instead of "SpyCut".
    An existing random name is kept.
.PARAMETER NewRestoreShortcut
    Like -RandomRestoreShortcut, but always a new random name (the old shortcuts are removed).
#>
[CmdletBinding()]
param(
    [ValidateSet('Learn', 'Armed', 'Test')][string]$Mode,
    [ValidateRange(0, 60)][int]$LearnDays,
    [switch]$KeepRdpFromLan,
    [switch]$NoQuarantine,
    [switch]$DeveloperMode,
    [ValidateSet('repeat', 'always', 'never')][string]$LockdownOnStop,
    [ValidateRange(-1, 60000)][int]$SecurityLogFlushMs = -1,
    [ValidateRange(0, 3)][int]$MaxAncestorKill = -1,
    [switch]$DryRun,
    [switch]$Describe,
    [string[]]$AcceptReaders = @(),
    [ValidateRange(-1, 4096)][int]$SecurityLogSizeMB = 0,
    [switch]$NonInteractive,
    [ValidateRange(0, 300)][int]$SearchBudgetSec = 20,
    [switch]$RandomRestoreShortcut,
    [switch]$NewRestoreShortcut
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$watcherStopped = $false      # read by the trap below, which also catches errors from before it
$setLearnDays = $PSBoundParameters.ContainsKey('LearnDays')
if ($setLearnDays) {
    if ($Mode -and $Mode -ne 'Learn') { throw "-LearnDays only makes sense with -Mode Learn, not with -Mode $Mode." }
    $Mode = 'Learn'
}

if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Run this with Windows PowerShell 5.1 (powershell.exe), not PowerShell 7.'
}
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    throw 'Run this from 64-bit Windows PowerShell (not the x86 one).'
}

$repo = $PSScriptRoot
foreach ($m in 'Common', 'Discovery', 'Setup', 'Arming', 'Engine', 'Lockdown', 'Response', 'Restore', 'Learning', 'Hygiene', 'Tray') {
    Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking
}

$admin = Test-STAdmin
if ($Describe) {
    $rdp = Get-STRdpStatus
    $info = [ordered]@{ version = Get-STVersion; installed = $null
        readers = @(Get-STDetectedReaders -Catalog (Get-STCatalog -Path (Join-Path $repo 'src\targets.json')) -Users (Get-STUserContexts -CurrentUserOnly:(-not $admin)))
        rdpEnabled = [bool]$rdp.Enabled; overRdp = [bool]$rdp.OverRdp; remoteTools = @(Get-STRemoteAccessTools); securityLogMB = [int]((Get-STSecurityLogMaxBytes) / 1MB) }
    $c = $null
    # Closed to normal users, damaged, or in a folder that is not SpyCut's own: treated as "not known"
    try { if (-not (Get-STRootDistrust (Get-STPaths).Root)) { $c = Read-STJson (Get-STPaths).Config } } catch { }
    if ($c -and $c.PSObject.Properties['mode']) {
        $r = if ($c.PSObject.Properties['response']) { $c.response } else { $null }
        $get = { param($n, $d) if ($r -and $r.PSObject.Properties[$n]) { $r.$n } else { $d } }
        $l = Read-STLearning
        $t = Get-STTask 'Watcher'
        $sc = [string](& $get 'restoreShortcut' '')
        $info.installed = [ordered]@{ version = [string]$c.version; mode = [string]$c.mode; learnDays = $(if ($l) { [int]$l.days } else { 0 })
            keepRdpFromLan = [bool](& $get 'keepRdpFromLan' $false); quarantine = [bool](& $get 'quarantine' $true)
            restoreShortcut = $sc; randomShortcut = [bool]($sc -and $sc -ne (Get-STDefaultShortcutName))
            acceptedReaders = @($c.whitelist.acceptedReaders); watcherRunning = [bool]($t -and $t.State -eq 4) }
    }
    return ([pscustomobject]$info | ConvertTo-Json -Depth 5)
}
if (-not $DryRun -and -not $admin) { throw 'Installation needs an elevated prompt (Run as administrator). Use -DryRun to only see what would be monitored.' }

function Write-Step([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Write-Warn([string]$m) { Write-Host "  WARNING: $m" -ForegroundColor Yellow }

if ($DryRun) {
    Write-Step 'Dry run: discovery only, nothing is written.'
    Import-STCore
    $cache = @{}
    $cfg = Invoke-STDiscoveryPass -SigCache $cache -CurrentUserOnly:(-not $admin) -SearchBudgetSec $SearchBudgetSec -Mode $(if ($Mode) { $Mode } else { 'Learn' })
    if (-not $admin) { Write-Host 'Not elevated: only the current user was scanned.' -ForegroundColor Yellow }
    Write-Host (Format-STDiscoverySummary $cfg.discovery)
    $n = (Get-STDesiredTargets $cfg).Count
    Write-Host "A real install would arm $n audit target(s)." -ForegroundColor Green
    foreach ($av in $cfg.unknownAntivirus) { Write-Host "Warning: antivirus '$av' is not in the catalog; its scans may raise alerts." -ForegroundColor Yellow }
    return
}

$paths = Get-STPaths
# First of all: a folder of that name that somebody else made is moved aside before anything in it is read.
[void](Initialize-STInstallRoot -Path $paths.Root)
# While files, the core DLL and config.json are being replaced, the watchdog would see half of it (a new DLL
# with the old hash) and raise a false tamper alert: it skips its run while this marker is fresh (30 min).
$installMarker = Join-Path $paths.Data 'installing.json'
function Set-InstallMarker { if (Test-Path -LiteralPath $paths.Data) { try { Save-STJson -InputObject ([pscustomobject]@{ utc = [datetime]::UtcNow.ToString('o'); pid = $PID }) -Path $installMarker } catch { } } }

# Two installs at once (a second window, a double double-click) stop each other's watcher and fight over the files.
$otherInstall = $null
try { $otherInstall = Read-STJson $installMarker } catch { }
if ($otherInstall -and [string]$otherInstall.pid -ne [string]$PID -and (Test-STInstallerAlive $otherInstall)) {
    throw "Another SpyCut install is running (PID $($otherInstall.pid)). Wait for it to finish; run this again afterwards only if you need to."
}
# A plain second run over a healthy install of the same version is usually a mistake, and it stops the watcher
# for a minute for nothing. Any parameter (a mode, -NonInteractive, ...) means the rerun is meant.
if ($PSBoundParameters.Count -eq 0) {
    $installed = $null
    try { $installed = Read-STJson $paths.Config } catch { }
    $running = Get-STTask 'Watcher'
    if ($installed -and $installed.PSObject.Properties['version'] -and [string]$installed.version -eq (Get-STVersion) -and $running -and $running.State -eq 4) {
        $ans = Read-Host "SpyCut $(Get-STVersion) is already installed and its watcher is running. Install it again anyway? [y/N]"
        if ($ans -notmatch '^(y|yes|j|ja)$') { Write-Host 'Nothing changed. SpyCut keeps running.' -ForegroundColor Green; return }
    }
}
Set-InstallMarker

# If anything below fails after the running watcher was stopped, start it again before giving up: a failed
# reinstall must not leave the PC unwatched until the watchdog notices. (A closed window or Ctrl+C skips
# this; the watchdog then ignores the marker of the dead installer and restarts the watcher at its next run.)
trap {
    if ($watcherStopped) {
        Remove-Item -LiteralPath $installMarker -Force -ErrorAction SilentlyContinue
        try { Start-STTask 'Watcher'; Write-Host 'Install failed: the previous watcher was started again.' -ForegroundColor Yellow }
        catch { Write-Host "Install failed and the watcher could not be started again: $_" -ForegroundColor Red }
        try { Write-STLog ERROR "install failed after stopping the watcher; watcher restart requested: $_" } catch { }
    }
    break
}

# ---------------------------------------------------------------- stop a running copy before replacing files
$runningWatcher = Get-STTask 'Watcher'
if ($runningWatcher) {
    Write-Step 'Stopping the running watcher (upgrade / reinstall)'
    $watcherStopped = ($runningWatcher.State -eq 4)
    Set-STStopReason install          # a stop nobody announced is reported as an attack (D62)
    Stop-STTask 'Watcher'
    for ($i = 0; $i -lt 40 -and (Get-STTask 'Watcher').State -eq 4; $i++) { Start-Sleep -Milliseconds 250 }
}

[void](Stop-STTray)                   # the running icon locks its file; the new watcher starts the new one

# ---------------------------------------------------------------- install folder
Write-Step "Preparing $($paths.Root) (changed only by SYSTEM and Administrators; data, logs, reports and quarantine closed to users)"
foreach ($d in $paths.App, $paths.Data, $paths.Logs, $paths.Reports, $paths.Quarantine) {
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}
Set-STInstallAcl -Path $paths.Root
Set-InstallMarker
$aclProblems = @(Get-STInstallAclProblems -Path $paths.Root)
if ($aclProblems.Count) { throw "Could not set the permissions of $($paths.Root): $(($aclProblems | Select-Object -First 3 | ForEach-Object { "$($_.Path): $($_.Problem)" }) -join '; ')" }
Enable-STFileLog
$previous = Read-STJson $paths.Config
if (-not $Mode -and -not $previous -and -not $NonInteractive) {
    Write-Host ''
    Write-Host 'How should SpyCut start?' -ForegroundColor Cyan
    Write-Host '  It can first learn which signed programs on this PC read your browser and messenger data (backup,'
    Write-Host '  antivirus, sync tools). You then decide which to trust. Unknown unsigned programs and scripts are'
    Write-Host '  stopped from the first minute either way.'
    Write-Host '    Enter   learn, automatic length (7 to 14 days; recommended)'
    Write-Host '    1-60    learn for that many days (programs that run weekly need at least 7)'
    Write-Host '    A       skip learning: Armed now. Also stops unknown SIGNED programs, so expect more false alarms'
    for ($i = 0; $i -lt 3 -and -not $Mode; $i++) {
        $pick = ConvertFrom-STLearnAnswer (Read-Host '  Your choice [Enter / 1-60 / A]')
        if ($pick.Ok) { $Mode = $pick.Mode; if ($Mode -eq 'Learn') { $LearnDays = $pick.Days; $setLearnDays = $true } }
        else { Write-Host '  Please press Enter, or type a number from 1 to 60, or A.' -ForegroundColor Yellow }
    }
}
if (-not $Mode) { $Mode = if ($previous -and $previous.PSObject.Properties['mode']) { [string]$previous.mode } else { 'Learn' } }
Write-STLog INFO "install started (version $(Get-STVersion), mode $Mode)"
if ($previous -and (Test-STIconWasForced ([string]$previous.version))) { try { Remove-STTraySettings } catch { Write-STLog WARN "status icon: place not given back: $_" } }

Write-Step 'Copying code'
Copy-STAppFiles -RepoRoot $repo -AppDir $paths.App

Write-Step 'Compiling the C# core once (SpyCut.Core.dll)'
$core = [ordered]@{ dll = $paths.CoreDll; sha256 = $null; loadMode = 'dll'; note = $null }
try {
    $core.sha256 = New-STCoreAssembly -OutputAssembly $paths.CoreDll -SourceDir (Join-Path $paths.App 'src\Core')
    # Load it in a child process: proves the DLL is loadable (e.g. not blocked by Smart App Control)
    # without pinning this session to it.
    $ps = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
    $probe = & $ps -NoProfile -NonInteractive -Command "[void][Reflection.Assembly]::LoadFrom('$($paths.CoreDll -replace "'", "''")'); [SpyCut.Core.Pump].FullName" 2>&1
    if ("$probe" -notmatch 'SpyCut\.Core\.Pump') { throw "the compiled DLL could not be loaded: $probe" }
} catch {
    Write-STLog WARN "core DLL not usable, falling back to in-memory compile: $_"
    Write-Warn 'A part of SpyCut could not be prepared in advance. Protection works, it only starts a few seconds later. Running this setup again usually fixes it.'
    Write-Host "  Reason: $(ConvertTo-STDisplayText $_.Exception.Message 300)"
    $core.loadMode = 'inmemory'; $core.note = $_.Exception.Message
}
if (@([IO.Directory]::GetFiles((Split-Path -Parent $paths.CoreDll), 'SpyCut.Core.old-*.dll')).Count) { Write-Warn 'The SpyCut window was open during the update and still shows the old version. Close it and open it again.' }
Set-STConfigCore $core      # an update cut off from here on still starts
Import-STCore      # in-memory copy for this installer session

Write-Step 'Drawing the application icon (spycut.ico)'
try {
    Import-Module (Join-Path $repo 'src\Logo.psm1') -Force -DisableNameChecking
    [void](Save-STLogoIcon -Path $paths.Icon)
    Write-Host "  $($paths.Icon) (readable by users: Explorer draws the shortcut's icon as the user)"
} catch {
    Write-Warn "could not draw the icon ($($_.Exception.Message)); the Restore window and shortcut use a Windows icon."
    Write-STLog WARN "icon not drawn: $_"
}
Write-Step 'Building the status icon next to the clock (SpyCut.Tray.exe)'
$noTray = New-STTrayExe -SourceDir (Join-Path $paths.App 'src')
if ($noTray) { Write-Warn "no status icon: $noTray. Protection does not depend on it; open SpyCut with the Desktop shortcut."; Write-STLog WARN "status icon: $noTray" }
else { Write-Host '  Green: works. Yellow: needs you. Red: alert, or SpyCut is not working. A click opens SpyCut.' }

# ---------------------------------------------------------------- discovery
Write-Step 'Discovering apps for every user profile (this verifies signatures, may take a minute)'
$cache = Import-STSigCache -Path $paths.SigCache
$cfg = Invoke-STDiscoveryPass -Previous $previous -SigCache $cache -SearchBudgetSec $SearchBudgetSec -Mode $Mode
$cfg.mode = $Mode
$cfg.core = [pscustomobject]$core

$accepted = @($cfg.whitelist.acceptedReaders)
foreach ($r in @($cfg.discovery.readers | Where-Object { $_.source -eq 'thirdParty' -and -not $_.accepted })) {
    $yes = $AcceptReaders -contains $r.id
    if (-not $yes -and -not $NonInteractive) {
        $ans = Read-Host "Detected $($r.kind) '$($r.name)'. It may scan browser/messenger files. Whitelist it (path + signature)? [y/N]"
        $yes = $ans -match '^(y|yes|j|ja)$'
    }
    if ($yes) { $r.accepted = $true; $accepted += $r.id }
}
$cfg.whitelist.acceptedReaders = @($accepted | Select-Object -Unique)
$cfg | Add-Member -NotePropertyName installedUtc -NotePropertyValue $(if ($previous -and $previous.PSObject.Properties['installedUtc']) { $previous.installedUtc } else { [datetime]::UtcNow.ToString('o') })

# ---------------------------------------------------------------- response options
$resp = $cfg.response
if ($PSBoundParameters.ContainsKey('KeepRdpFromLan')) { $resp.keepRdpFromLan = [bool]$KeepRdpFromLan }
if ($PSBoundParameters.ContainsKey('NoQuarantine')) { $resp.quarantine = -not $NoQuarantine }
if ($PSBoundParameters.ContainsKey('DeveloperMode')) { $resp | Add-Member -NotePropertyName developerMode -NotePropertyValue ([bool]$DeveloperMode) -Force }
if ($SecurityLogFlushMs -ge 0) { $resp | Add-Member -NotePropertyName securityLogFlushMs -NotePropertyValue $SecurityLogFlushMs -Force }
if ($LockdownOnStop) { $cfg | Add-Member -NotePropertyName selfDefense -NotePropertyValue ([pscustomobject]@{ lockdownOnStop = $LockdownOnStop }) -Force }
if ($MaxAncestorKill -ge 0) { $resp.maxAncestorKill = $MaxAncestorKill; $resp.killAncestors = $MaxAncestorKill -gt 0 }

Write-Step 'Remote access check (a lockdown cuts the network)'
$rdp = Get-STRdpStatus
if ($rdp.OverRdp -and -not $resp.keepRdpFromLan) {
    Write-Warn 'You are connected over RDP. A lockdown would cut this session and you could not restore remotely.'
    if (-not $NonInteractive) {
        $ans = Read-Host '  Keep RDP (TCP/UDP 3389) reachable from the local network during a lockdown? [Y/n]'
        if ($ans -notmatch '^(n|no|nein)$') { $resp.keepRdpFromLan = $true }
    }
}
if ($rdp.Enabled -and -not $resp.keepRdpFromLan) { Write-Warn 'Remote Desktop is enabled. A lockdown blocks it too (use -KeepRdpFromLan to keep it from the LAN).' }
if ($resp.keepRdpFromLan) { Write-Host '  RDP from private address ranges stays reachable during a lockdown (-KeepRdpFromLan).' }
$tools = @(Get-STRemoteAccessTools)
if ($tools.Count) { Write-Warn "remote-access tools found: $($tools -join ', '). A lockdown cuts them off; there is no exemption for them." }
Write-Host '  If the firewall cannot be used, the fallback disables network adapters: then NO exemption works, -KeepRdpFromLan included.'

Write-Step 'Pre-creating the lockdown firewall rules (disabled)'
$state0 = $null
try { $state0 = Read-STJson $paths.State } catch { Write-Warn "state.json is damaged ($($_.Exception.Message)); a new one will be written." }
$lockActive = if ($state0) { Test-STLockdownActive $state0 } else { Test-STLockdownInPlace $null }
try {
    $specs = Get-STFirewallRuleSpecs -KeepRdpFromLan:([bool]$resp.keepRdpFromLan)
    $resp.firewallRules = @(Install-STFirewallRules -Specs $specs -Enabled:$lockActive)
    Write-Host "  $(@($resp.firewallRules).Count) rule(s) in group '$(Get-STFirewallGroup)'$(if ($lockActive) { ' (ENABLED: a lockdown is active)' } else { ', disabled' })."
    foreach ($w in @(Test-STFirewallUsable)) { Write-Warn $w }
} catch {
    $resp.firewallRules = @()
    Write-Warn "could not create firewall rules ($($_.Exception.Message)). A lockdown will disable network adapters instead."
    Write-STLog WARN "firewall rules not created: $_"
}

Write-Step 'Preparing the lockdown filters (Windows Filtering Platform; nothing is blocked now)'
# The end-to-end test switch is never carried over by an install.
if ($resp.PSObject.Properties['lockdownTestNetOnly']) { $resp.PSObject.Properties.Remove('lockdownTestNetOnly') }
try {
    $b = Install-STWfpBase
    if (-not $b.Ok) { throw $b.Error }
    $resp | Add-Member -NotePropertyName wfp -NotePropertyValue $true -Force
    Write-Host '  WFP provider and sublayer in place. During a lockdown SpyCut adds its own block filters there: turning'
    Write-Host '  Windows Firewall off or resetting it does not lift them, and SpyCut blocks again any other undo.'
    if ($lockActive) {
        $w = [SpyCut.Core.Wfp]::Apply((New-STWfpOptions (Get-STResponseOptions $cfg)))
        Write-Host "  A lockdown is active: WFP block filters $(if ($w.Ok) { 'in place' } else { "could NOT be added ($($w.Error))" })."
    }
} catch {
    $resp | Add-Member -NotePropertyName wfp -NotePropertyValue $false -Force
    Write-Warn "could not prepare the WFP lockdown filters ($($_.Exception.Message)). A lockdown uses only the firewall rules, which turning the firewall off would lift."
    Write-STLog WARN "WFP base not created: $_"
}

Write-Step 'Event log source'
$sourceCreated = $false
try {
    if (-not [Diagnostics.EventLog]::SourceExists('SpyCut')) { [Diagnostics.EventLog]::CreateEventSource('SpyCut', 'Application'); $sourceCreated = $true }
    Write-Host '  Application log, source SpyCut.'
} catch { Write-Warn "could not register the event source: $($_.Exception.Message)" }

Write-Step "Restore shortcut on every user's Desktop"
$oldName = if ($resp.PSObject.Properties['restoreShortcut']) { [string]$resp.restoreShortcut } else { '' }
$default = Get-STDefaultShortcutName
$newName = if ($NewRestoreShortcut) { New-STShortcutName }
           elseif ($RandomRestoreShortcut) { if ((Test-STShortcutName $oldName) -and $oldName -ne $default) { $oldName } else { New-STShortcutName } }
           else { $default }
$resp | Add-Member -NotePropertyName restoreShortcut -NotePropertyValue $newName -Force
$oldLinks = if ($state0 -and $state0.PSObject.Properties['restoreShortcuts']) { @($state0.restoreShortcuts) } else { @() }
if ($oldName -and $oldName -ne $newName) { foreach ($l in @(Remove-STRestoreShortcuts -Records $oldLinks -Name $oldName)) { Write-Host "  $l" } }
$shortcuts = @()
try {
    $shortcuts = @(Install-STRestoreShortcuts -Name $newName)
    foreach ($s in $shortcuts) {
        if ($s.ok) { Write-Host "  $($s.user): $(if ($s.kept) { 'already there' } else { 'created' })" } else { Write-Warn "$($s.user): no shortcut ($($s.error))" }
    }
} catch {
    Write-Warn "could not create the Restore shortcut ($($_.Exception.Message)). Use emergency-restore.cmd after a lockdown."
    Write-STLog WARN "restore shortcut not created: $_"
}

Write-Step "Report folders ($($paths.UserReports)\<user>) and a '$(Get-STReportsShortcutName)' shortcut on every user's Desktop"
$reportLinks = @()
try {
    $reportLinks = @(Install-STReportShortcuts)
    foreach ($s in $reportLinks) {
        if ($s.ok) { Write-Host "  $($s.user): $(if ($s.kept) { 'already there' } else { 'created' })" } else { Write-Warn "$($s.user): no reports shortcut ($($s.error))" }
    }
} catch {
    Write-Warn "could not create the report folders ($($_.Exception.Message)). Reports stay in $($paths.Reports) (administrators only)."
    Write-STLog WARN "report folders not created: $_"
}

# ---------------------------------------------------------------- arming
$armResult = Invoke-STLocked {
    Save-STConfig -Config $cfg -By 'install'
    Export-STSigCache -Cache $cache -Path $paths.SigCache

    if ($previous -or [IO.File]::Exists($paths.State)) { [void](Repair-STState); $state = Open-STState }      # lost or damaged: a new one that knows it
    else { $state = [pscustomobject]@{ schemaVersion = 1; armed = @(); saclLosses = [pscustomobject]@{} } }
    if ($sourceCreated) { $state | Add-Member -NotePropertyName eventSourceCreated -NotePropertyValue $true -Force }

    Write-Step 'Turning on File System + Process Creation auditing and command-line logging'
    $ap = Enable-STAuditPolicy
    # Keep the ORIGINAL values from the first install, so uninstall restores what the user had.
    $existing = if ($state.PSObject.Properties['auditPolicy']) { $state.auditPolicy } else { $null }
    $state | Add-Member -NotePropertyName auditPolicy -NotePropertyValue (Merge-STAuditPolicyRecord -Existing $existing -Current $ap) -Force

    Write-Step 'Security log size'
    $cur = Get-STSecurityLogMaxBytes
    $want = 0L
    if ($SecurityLogSizeMB -gt 0) { $want = [int64]$SecurityLogSizeMB * 1MB }
    elseif ($SecurityLogSizeMB -eq 0 -and $cur -lt 128MB -and -not $NonInteractive) {
        Write-Host ("  The Security log is {0} MB. File-read and process-creation auditing add events; at this size older audit history is overwritten quickly." -f [math]::Round($cur / 1MB))
        $ans = Read-Host '  Raise it to 256 MB? (restored on uninstall) [Y/n]'
        if ($ans -notmatch '^(n|no|nein)$') { $want = 256MB }
    }
    if ($want -gt $cur) {
        Set-STSecurityLogMaxBytes $want
        if (-not ($state.PSObject.Properties['securityLog'] -and $state.securityLog)) {
            $state | Add-Member -NotePropertyName securityLog -NotePropertyValue ([pscustomobject]@{ previousBytes = $cur; setBytes = $want }) -Force
        } else { $state.securityLog.setBytes = $want }
        Write-Host ("  Security log: {0} MB -> {1} MB" -f [math]::Round($cur / 1MB), [math]::Round($want / 1MB))
    } else { Write-Host ("  Security log stays at {0} MB." -f [math]::Round($cur / 1MB)) }

    Write-Step 'Adding audit SACLs to the discovered files and folders'
    $losses = @{}
    $r = Sync-STSacls -Config $cfg -Armed @($state.armed) -Losses $losses -Recovered (Test-STStateRecovered $state)
    $state.armed = $r.Armed
    $state | Add-Member -NotePropertyName installedUtc -NotePropertyValue $cfg.installedUtc -Force
    $state | Add-Member -NotePropertyName restoreShortcuts -NotePropertyValue @($shortcuts | Where-Object { $_.ok } | ForEach-Object { [pscustomobject]@{ userSid = $_.userSid; path = $_.path } }) -Force
    $state | Add-Member -NotePropertyName reportShortcuts -NotePropertyValue @($reportLinks | Where-Object { $_.ok } | ForEach-Object { [pscustomobject]@{ userSid = $_.userSid; path = $_.path } }) -Force
    Save-STJson -InputObject $state -Path $paths.State
    $r.Stats
}
$s = $armResult
Write-Host ("  armed {0} new, {1} already in place, {2} failed, {3} removed (no longer discovered)" -f $s.armed, $s.already, $s.failed, $s.removed)
foreach ($e in @($s.errors | Select-Object -First 10)) { Write-Host "  could not arm: $e" -ForegroundColor Yellow }
Write-STLog INFO ("install: SACLs armed={0} already={1} failed={2}; firewall rules={3}" -f $s.armed, $s.already, $s.failed, @($resp.firewallRules).Count)

# ---------------------------------------------------------------- tasks
Write-Step 'Registering scheduled tasks (Watcher, Watchdog, Rediscover) and starting the watcher'
Register-STTasks -AppDir $paths.App
$learning = $null
try { if ($Mode -eq 'Learn') { if ($setLearnDays) { Set-STLearningDays $LearnDays }; $learning = Start-STLearning } else { Stop-STLearning; $learning = Read-STLearning } } catch { Write-Warn "learning log: $($_.Exception.Message)" }
# What an earlier installation remembered about tampering must not cut the network of the new one.
foreach ($f in 'tamper.json', 'crash.json') { Remove-Item -LiteralPath (Join-Path $paths.Data $f) -Force -ErrorAction SilentlyContinue }
$startRequested = [datetime]::UtcNow.AddSeconds(-2)       # only a watcher started from here on counts (not one from before a reinstall)
Start-STTask 'Watcher'
$hbPath = Get-STHeartbeatPath
$ok = $false
for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Milliseconds 500
    $hb = Read-STJson $hbPath
    if ($hb -and $hb.pid -and [datetime]::Parse($hb.startedUtc, $null, 'RoundtripKind').ToUniversalTime() -ge $startRequested) { $ok = $true; break }
}
Remove-Item -LiteralPath $installMarker -Force -ErrorAction SilentlyContinue      # everything is in place: the watchdog may check again

Write-Host (Format-STDiscoverySummary $cfg.discovery)
foreach ($av in $cfg.unknownAntivirus) { Write-Host "Warning: antivirus '$av' is not in the catalog; its scans may raise alerts." -ForegroundColor Yellow }
Write-Host ''
if ($ok) {
    Write-Host ("Watcher running (PID {0}): {1} target(s), {2} trusted principal(s), {3} cached signature(s)." -f $hb.pid, $hb.targets, $hb.principals, $hb.sigCache) -ForegroundColor Green
} else {
    Write-Host 'The watcher did not report a heartbeat within 30 s. Check status.ps1 and the log in %ProgramData%\SpyCut\logs.' -ForegroundColor Yellow
}
if ($Mode -eq 'Armed') {
    Write-Host "Mode: Armed. A detection KILLS the process, BLOCKS the network$(if ($resp.quarantine) { ' and QUARANTINES the unsigned file' })." -ForegroundColor Green
    $open = if ($learning) { (Get-STLearningProgress $learning).Open } else { 0 }
    if ($open) { Write-Warn "$open signed program(s) recorded while learning were never reviewed. Armed mode stops them too. Open the Restore window and choose 'Review learned programs' first if you use them." }
} elseif ($Mode -eq 'Learn') {
    Write-Host "Mode: Learn. SpyCut gets to know this PC first; length: $(Format-STLearningDays $(if ($learning) { $learning.days } else { 0 }))." -ForegroundColor Green
    Write-Host "  An unsigned program or a script that reads your passwords is KILLED and the network BLOCKED$(if ($resp.quarantine) { ', its file QUARANTINED' }): as in Armed mode."
    Write-Host '  An unknown program with a valid signature is only recorded. Nothing is trusted without you.'
    Write-Host '  Then SpyCut asks you to review the list in the Restore window. Two days later it switches to Armed by itself,'
    Write-Host '  or at once if the list is empty. In that window you can also change the length or switch now. Skip learning: install.ps1 -Mode Armed'
    Write-Host '  Only want to watch? install.ps1 -Mode Test (reports only, nothing is killed or blocked).'
} else {
    Write-Host "Mode: Test. Detections are reported (report behind the 'SpyCut reports' Desktop shortcut + message box), nothing is killed or blocked. Protect this PC with: install.ps1 -Mode Learn (or -Mode Armed)" -ForegroundColor Green
}

# ---------------------------------------------------------------- what was here before (after the watcher is up: it takes a few seconds)
Write-Host ''
Write-Step 'Looking at what already starts with Windows (read-only: nothing is removed or disabled)'
try {
    $auto = @(Get-STAutostartAudit)
    if ($auto.Count) {
        Write-Warn "$($auto.Count) autostart entr$(if ($auto.Count -eq 1) { 'y starts' } else { 'ies start' }) an unsigned file from a folder any program can write to. Small tools do this, and so does malware. Do you know them?"
        foreach ($a in @($auto | Select-Object -First 25)) { Write-Host "    [$($a.type)] $(ConvertTo-STDisplayText $a.name 120)  ->  $(ConvertTo-STDisplayText $a.file 300)  ($($a.signature))" }
        if ($auto.Count -gt 25) { Write-Host "    ... and $($auto.Count - 25) more" }
    } else { Write-Host '  No unsigned program in a user-writable folder starts with Windows.' }
    # From now on the window can say since when an entry is there (D79).
    Import-Module (Join-Path $repo 'src\Autostart.psm1') -DisableNameChecking
    [void](Update-STAutostart)
} catch { Write-Warn "autostart check failed: $($_.Exception.Message)" }
$def = Get-STDefenderDetections
if (@($def.Items).Count) {
    Write-Warn 'What Microsoft Defender has stopped in the last 30 days:'
    foreach ($l in @(Format-STDefenderDetections $def.Items)) { Write-Host "    $l" }
    Write-Host '    If one of them was a password stealer, change your passwords from another device.'
} elseif ($def.Available) { Write-Host '  Microsoft Defender reported no detection in the last 30 days.' }
Write-Host '  Recommended once, before you rely on SpyCut: a Microsoft Defender Offline scan (Windows Security >' -ForegroundColor Cyan
Write-Host '  Virus & threat protection > Scan options). It restarts the PC. SpyCut cannot check whether you did it.' -ForegroundColor Cyan
Write-Host ''
if (Test-Path -LiteralPath (Join-Path $repo 'tests\sim')) {
    Write-Host 'Try it: powershell -File tests\sim\sim-copy-login-data.ps1   then   powershell -File status.ps1' -ForegroundColor Green
    Write-Host ''
}
if (@($shortcuts | Where-Object { $_.ok }).Count) {
    Write-Host "RESTORE SHORTCUT: after a lockdown, double-click  '$newName'  on your Desktop (it asks for administrator rights)." -ForegroundColor Cyan
    if ($newName -ne $default) { Write-Host '  Its name is random on purpose and is shown only now. A new name: install.ps1 -NewRestoreShortcut' -ForegroundColor Cyan }
}
Write-Host 'EMERGENCY (false positive, no Restore shortcut): double-click' -ForegroundColor Yellow
Write-Host "  $(Join-Path $paths.App 'emergency-restore.cmd')" -ForegroundColor Yellow
Write-Host '(Turning the firewall off or resetting it does not lift a lockdown: SpyCut blocks again at once. Only these ways do.)' -ForegroundColor Yellow
