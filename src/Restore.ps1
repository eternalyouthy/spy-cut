<#
.SYNOPSIS
    SpyCut Restore window: read the alert, then turn the network back on, mark a false positive,
    or stay offline.

.DESCRIPTION
    Started from the "SpyCut" Desktop shortcut that install.ps1 creates. It runs elevated:
    the Windows (UAC) prompt on the secure desktop is the gate a stealer cannot click through.

      * "Restore network" reverts exactly what the lockdown changed (firewall rules, network
        adapters, firewall profiles), marks the lockdown ended and clears the relaunch watch list.
        Quarantined files stay in quarantine.
      * "False positive" puts a quarantined file back (original permissions and Mark-of-the-Web),
        whitelists the program (path + signer; an unsigned program only in exactly this version,
        after typing a confirmation word) and restores the network.
      * "Keep offline" only records the decision.
      * "Review learned programs" ends the learning phase: decide which of the recorded signed programs
        to trust, and switch to Armed mode, at any time. The learning page also sets how long to learn.

    Every decision is appended to the report and logged. Nothing read from a report or from
    state.json is ever executed; it is only shown as plain text.

    No shortcut? emergency-restore.cmd in %ProgramData%\SpyCut\app does the network part.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
function Show-Box([string]$Text, [string]$Title = 'SpyCut', [string]$Icon = 'Information', [string]$Buttons = 'OK') {
    return [Windows.Forms.MessageBox]::Show($Text, $Title, [Windows.Forms.MessageBoxButtons]$Buttons, [Windows.Forms.MessageBoxIcon]$Icon)
}

$startTitle = 'SpyCut Restore'          # messages before the window exists; a second start looks for this title
$emergency = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\emergency-restore.cmd'))

function Show-RunningWindow {
    <# Brings the window (or message) of the copy that is already open to the front. $false: it shows nothing yet. #>
    $p = @(Get-Process -Name powershell -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $PID -and $_.MainWindowTitle -in 'SpyCut - Restore', $startTitle }) | Select-Object -First 1
    if (-not $p) { return $false }
    try {
        Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, Microsoft.VisualBasic
        $w = $null
        $el = [Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
        if ($el.TryGetCurrentPattern([Windows.Automation.WindowPattern]::Pattern, [ref]$w) -and $w.Current.WindowVisualState -eq 'Minimized') { $w.SetWindowVisualState('Normal') }
        [Microsoft.VisualBasic.Interaction]::AppActivate($p.Id)
    } catch { }          # it is open; only the focus could not be moved
    return $true
}

# ------------------------------------------------------------------ elevation (UAC is the gate)
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544')) {
    $ps = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
    try { Start-Process -FilePath $ps -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-WindowStyle', 'Hidden', '-File', "`"$PSCommandPath`"") -Verb RunAs | Out-Null }
    catch { [void](Show-Box 'SpyCut Restore needs administrator rights. Confirm the Windows prompt to continue.' 'SpyCut' 'Warning') }
    exit 0
}

# One window at a time. The mutex is for SYSTEM and Administrators only: a normal process (a surviving
# stealer) holding a mutex of that name must not be able to keep the Restore window from opening. If the
# name is taken by someone else's object, the window opens anyway.
$single = $null; $owned = $false
try {
    $sec = New-Object Security.AccessControl.MutexSecurity
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $sec.AddAccessRule((New-Object Security.AccessControl.MutexAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), [Security.AccessControl.MutexRights]::FullControl, 'Allow')))
    }
    $created = $false
    $single = New-Object Threading.Mutex($false, 'Global\SpyCut.RestoreUI', [ref]$created, $sec)
    $owner = $single.GetAccessControl().GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin 'S-1-5-18', 'S-1-5-32-544' -and -not $created) { $single.Dispose(); $single = $null; $owned = $true }     # not ours: ignore it
} catch { $single = $null; $owned = $true }
if ($single) { try { $owned = $single.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true } }
# Clicked twice: show the window that is there instead of one more message per click. It may still be loading.
for ($i = 0; $i -lt 40 -and -not $owned; $i++) {
    if (Show-RunningWindow) { exit 0 }
    try { $owned = $single.WaitOne(250) } catch [Threading.AbandonedMutexException] { $owned = $true }
}
if (-not $owned) { [void](Show-Box "SpyCut Restore is already starting. If no window appears, restart the PC, or run`n$emergency`nto get the network back." 'SpyCut'); exit 0 }

$installing = "SpyCut is being installed or updated right now. Open this window again when that is finished.`n`nNetwork off and the installer does not finish? Run`n$emergency"
try {
    Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -Force -DisableNameChecking
    # Files and settings are being replaced: what is saved here would be overwritten.
    if (Test-STInstallRunning) { [void](Show-Box $installing $startTitle); exit 0 }
    foreach ($m in 'RestoreActions', 'RestoreWindow') { Import-Module (Join-Path $PSScriptRoot "$m.psm1") -DisableNameChecking }
    $paths = Get-STPaths
    if (-not (Test-Path -LiteralPath $paths.Root)) { [void](Show-Box 'SpyCut is not installed on this PC.' 'SpyCut' 'Warning'); exit 1 }
    Assert-STOwnRoot                     # started from a downloaded copy, the folder may be anybody's
    Initialize-STRestoreActions          # SpyCut log and Application log: no Desktop copies, no message boxes
    $cfg = Read-STJson $paths.Config
    if ($cfg -and $cfg.PSObject.Properties['core'] -and $cfg.core -and $cfg.core.loadMode -eq 'dll') {
        # A DLL that does not match is never loaded, but it must not keep the user offline either: like the watchdog (which
        # raises the alert), compile the sources from the same protected folder.
        try { Import-STCore -DllPath $cfg.core.dll -ExpectedSha256 $cfg.core.sha256 }
        catch { Write-STLog WARN "restore window: core DLL not loaded, compiling in memory: $($_.Exception.Message)"; Import-STCore }
    } else { Import-STCore }
} catch {
    $why = $_.Exception.Message
    $busy = $false; try { $busy = Test-STInstallRunning } catch { }          # started while the code was being copied
    if ($busy) { [void](Show-Box $installing $startTitle); exit 0 }
    [void](Show-Box "SpyCut Restore could not start:`n$why`n`nTo get the network back, run`n$emergency" $startTitle 'Error')
    exit 1
}
$who = [Security.Principal.WindowsIdentity]::GetCurrent().Name
Write-STLog INFO "restore window opened by $who"

# ------------------------------------------------------------------ the window (RestoreWindow.psm1)
try {
    try {
        [void][SpyCut.Core.Taskbar]::SetAppId('SpyCut.Restore')          # else the taskbar shows the icon of PowerShell
        $theme = Read-STWindowTheme
        [void](New-STRestoreWindow -Theme $theme -Emergency $emergency -Icon $paths.Icon -Start)
        Show-STRestoreWindow
    } catch {
        # The user may be offline: whatever breaks here, say how to get the network back.
        Write-STLog ERROR "restore window: $($_.Exception.Message) $($_.ScriptStackTrace)"
        [void](Show-Box "SpyCut Restore could not show its window:`n$($_.Exception.Message)`n`nTo get the network back, run`n$emergency" $startTitle 'Error')
        exit 1
    }
}
finally {
    Write-STLog INFO 'restore window closed'
    if ($single) { if ($owned) { try { $single.ReleaseMutex() } catch { } }; $single.Dispose() }
}
