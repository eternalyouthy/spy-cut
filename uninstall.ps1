<#
.SYNOPSIS
    Removes SpyCut completely and restores what it changed.

.DESCRIPTION
    In order: stops and deletes the scheduled tasks, resumes any process the watcher left
    suspended, stops the network accounting trace session, lifts an active network lockdown (WFP filters, adapters, firewall profiles; the
    lockdown is first marked ended by "uninstall") and removes the SpyCut WFP provider and the
    SpyCut firewall rules, removes the Restore shortcut from the Desktops (only links that
    start SpyCut's Restore.ps1), removes SpyCut's own audit ACEs (never ACEs that were there
    before), restores the audit settings (File System, Process Creation, command-line logging)
    and the Security log size, removes the event source, and deletes %ProgramData%\SpyCut
    (quarantined files included). Works on a partial install.

.PARAMETER KeepReports
    Keep the alert reports (%ProgramData%\SpyCut\reports and user-reports) and the recordings of programs (recordings);
    everything else is removed.
#>
[CmdletBinding()]
param([switch]$KeepReports)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

foreach ($m in 'Common', 'Arming', 'Lockdown', 'Quarantine', 'Restore', 'Tray') { Import-Module (Join-Path $PSScriptRoot "src\$m.psm1") -Force -DisableNameChecking }
if (-not (Test-STAdmin)) { throw 'uninstall.ps1 needs an elevated prompt.' }

$paths = Get-STPaths
$problems = New-Object System.Collections.Generic.List[string]
function Step([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }

$here = Get-STFullPath $PSScriptRoot
if ((Test-Path -LiteralPath $paths.Root) -and (Test-STPathUnder $here $paths.Root)) {
    throw "Run uninstall.ps1 from the repository checkout, not from $($paths.Root)."
}

# A folder somebody else could write to: what it says about adapters, files and audit settings must not be acted on.
$distrust = Get-STRootDistrust $paths.Root
$known = -not $distrust
if (-not $known) {
    Write-Host "The folder $($paths.Root) cannot be trusted: $distrust. Nothing in it is read, and it is not deleted." -ForegroundColor Yellow
    $problems.Add("$($paths.Root) cannot be trusted ($distrust): it was left as it is. What SpyCut had changed according to its notes there (audit settings, network adapters turned off by a lockdown, blocked files) was NOT put back. If SpyCut was installed, run install.ps1 and then uninstall.ps1 again; delete the folder yourself if you do not need it.")
}

Step 'Stopping and removing scheduled tasks'
if ($known) { Set-STStopReason uninstall }
try { Unregister-STTasks } catch { $problems.Add("tasks: $_") }
Start-Sleep -Seconds 1

Step 'Removing the status icon'
try { if (Stop-STRestoreWindow) { Write-Host '  the open SpyCut window was closed' } } catch { $problems.Add("SpyCut window: $_") }
try { [void](Stop-STTray); Remove-STTraySettings } catch { $problems.Add("status icon: $_") }

$state = $null
if ($known -and (Test-Path -LiteralPath $paths.State)) { try { $state = Read-STJson $paths.State } catch { $problems.Add("state.json unreadable: $_") } }

Step 'Resuming processes a watcher may have left suspended'
try {
    Import-STCore
    if ($known) {
        $ledger = Join-Path $paths.Data 'suspended.txt'
        $p = New-Object SpyCut.Core.Pump($null, $ledger, (Get-STMachineFolders).SystemRoot)
        $n = $p.ResumeFromLedger()
        if ($n) { Write-Host "  resumed $n process(es)" }
    }
} catch { $problems.Add("ledger: $_") }

Step 'Stopping the network accounting trace'
try {
    # The watcher was ended by force, which leaves its trace session behind. 4201: there is none.
    Import-STCore
    $rc = [SpyCut.Core.NetTrace]::StopSession([SpyCut.Core.NetTrace]::DefaultSessionName)
    if ($rc -notin 0, 4201) { $problems.Add("trace session: error $rc") }
    [void][SpyCut.Core.RecordTrace]::StopSession([SpyCut.Core.RecordTrace]::DefaultSessionName)
} catch { $problems.Add("trace session: $_") }

Step 'Lifting any network lockdown and removing the SpyCut WFP filters and firewall rules'
if (Test-STLockdownActive $state) {
    # Record the end first (D51): anything still guarding the lockdown stands down instead of re-applying it.
    try {
        Invoke-STLocked {
            $s = Read-STJson $paths.State
            if ($s) { [void](Set-STStateRestored -State $s -By 'uninstall'); Save-STJson -InputObject $s -Path $paths.State -Depth 12 }
        }
    } catch { $problems.Add("state.json: $_") }
}
try {
    Import-STCore
    $w = Remove-STWfpLockdown -Uninstall
    if ($w.Ok) { Write-Host "  removed $($w.Removed) WFP filter(s), the SpyCut WFP sublayer and provider" } else { $problems.Add("WFP: $($w.Error)") }
} catch { $problems.Add("WFP: $_") }
try {
    if (Test-STLockdownActive $state) {
        foreach ($l in @(Restore-STAdapters -Records @($state.lockdown.disabledAdapters))) { Write-Host "  $l" }
        foreach ($l in @(Restore-STFirewallProfiles -Profiles ([int[]]@($state.lockdown.profilesTurnedOn)))) { Write-Host "  $l" }
    }
    # The list of adapters a lockdown turned off is lost with state.json: SpyCut must not leave with the PC offline.
    if ($state -or ($known -and (Test-Path -LiteralPath $paths.Root))) {
        foreach ($l in @(Restore-STAdapters -Records @(Get-STLostAdapters -State $state))) { Write-Host "  $l (the list of what a lockdown had turned off was lost, so every adapter that was off is on again)" }
    }
    $n = Remove-STFirewallRules
    Write-Host "  removed $n firewall rule(s)"
} catch {
    $problems.Add("firewall: $_")
    $out = & netsh.exe advfirewall firewall delete rule "name=all" "group=$(Get-STFirewallGroup)" 2>&1
    if ($LASTEXITCODE -ne 0) { $problems.Add("netsh: $out") }
}

Step 'Removing the Restore shortcut from the Desktops'
try {
    $cfg = $null; if ($known) { try { $cfg = Read-STJson $paths.Config } catch { } }
    $name = if ($cfg -and $cfg.PSObject.Properties['response'] -and $cfg.response -and $cfg.response.PSObject.Properties['restoreShortcut']) { [string]$cfg.response.restoreShortcut } else { $null }
    $recs = if ($state -and $state.PSObject.Properties['restoreShortcuts']) { @($state.restoreShortcuts) } else { @() }
    $out = @(Remove-STRestoreShortcuts -Records $recs -Name $(if (Test-STShortcutName $name) { $name } else { $null }))
    if ($out.Count) { $out | ForEach-Object { Write-Host "  $_"; if ($_ -like 'could not*') { $problems.Add("shortcut: $_") } } } else { Write-Host '  none found' }
} catch { $problems.Add("shortcut: $_") }

Step "Removing the '$(Get-STReportsShortcutName)' shortcut from the Desktops"
try {
    $recs = if ($state -and $state.PSObject.Properties['reportShortcuts']) { @($state.reportShortcuts) } else { @() }
    $out = @(Remove-STReportShortcuts -Records $recs)
    if ($out.Count) { $out | ForEach-Object { Write-Host "  $_"; if ($_ -like 'could not*') { $problems.Add("reports shortcut: $_") } } } else { Write-Host '  none found' }
} catch { $problems.Add("reports shortcut: $_") }

# Files that were in use when they were quarantined stay where they are with Deny Execute: try the move once more,
# so they go with the folder like the others. SpyCut never makes such a file startable again on its own.
if ($state) {
    try {
        [void](Invoke-STQuarantineRetry -State $state)
        foreach ($q in @(if ($state.PSObject.Properties['quarantine']) { $state.quarantine })) {
            if (-not $q -or [string]$q.status -ne 'locked' -or -not [IO.File]::Exists([string]$q.originalPath)) { continue }
            Write-Host "  note: this suspicious file is still in use and stays blocked (Deny Execute): $(ConvertTo-STDisplayText ([string]$q.originalPath) 400). Delete it after a restart." -ForegroundColor Yellow
        }
    } catch { $problems.Add("quarantine: $_") }
}
if ($state -and $state.PSObject.Properties['quarantine'] -and @($state.quarantine).Count) {
    Write-Host "  note: $(@($state.quarantine).Count) quarantined file(s) are deleted with the install folder (use -KeepReports to keep only the reports)." -ForegroundColor Yellow
}

# The list of armed files was lost (now or once before): everything discovery would arm counts as armed by us.
$armed = @(if ($state -and $state.PSObject.Properties['armed']) { $state.armed })
if ($known -and (-not $state -or (Test-STStateRecovered $state))) {
    try {
        $c = Read-STJson $paths.Config
        if ($c -and $c.discovery) { foreach ($t in (Get-STDesiredTargets $c)) { $t | Add-Member -NotePropertyName preexisting -NotePropertyValue $false; $armed += $t } }
    } catch { $problems.Add("config.json: $_") }
    if (Test-Path -LiteralPath $paths.Root) { $problems.Add('state.json was lost: the audit policy, command-line logging and Security log size from before SpyCut are not known and stay as they are') }
}
if ($armed.Count) {
    Step 'Removing audit SACLs'
    try {
        $r = Clear-STSacls -Armed $armed
        Write-Host "  removed $($r.Removed) SACL entr$(if ($r.Removed -eq 1) { 'y' } else { 'ies' })"
        foreach ($e in $r.Errors) { $problems.Add("SACL: $e") }
    } catch { $problems.Add("SACLs: $_") }
}

if ($state) {
    if ($state.PSObject.Properties['auditPolicy'] -and $state.auditPolicy) {
        Step 'Restoring the audit settings (File System, Process Creation, command-line logging)'
        try { Restore-STAuditPolicy $state.auditPolicy } catch { $problems.Add("audit policy: $_") }
    }
    if ($state.PSObject.Properties['eventSourceCreated'] -and $state.eventSourceCreated) {
        Step 'Removing the SpyCut event source (the Application log entries stay)'
        try { if ([Diagnostics.EventLog]::SourceExists('SpyCut')) { [Diagnostics.EventLog]::DeleteEventSource('SpyCut') } } catch { $problems.Add("event source: $_") }
    }
    if ($state.PSObject.Properties['securityLog'] -and $state.securityLog) {
        Step 'Restoring the Security log size'
        try {
            $cur = Get-STSecurityLogMaxBytes
            if ($cur -eq [int64]$state.securityLog.setBytes) { Set-STSecurityLogMaxBytes ([int64]$state.securityLog.previousBytes) }
            else { Write-Host '  left as is (it was changed after SpyCut set it)' }
        } catch { $problems.Add("Security log: $_") }
    }
}

if ($known -and (Test-Path -LiteralPath $paths.Root)) {
    Step "Deleting $($paths.Root)$(if ($KeepReports) { ' (keeping reports)' })"
    if (Test-STReparseChain $paths.Root) { throw "Refusing to delete: $($paths.Root) is a junction/symlink." }
    for ($try = 0; $try -lt 5; $try++) {
        try {
            foreach ($child in Get-ChildItem -LiteralPath $paths.Root -Force) {
                if ($KeepReports -and $child.Name -in 'reports', 'user-reports', 'recordings') { continue }
                # Directory.Delete does not follow junctions inside the tree (it removes the link itself).
                if ($child.PSIsContainer) { [IO.Directory]::Delete($child.FullName, $true) } else { [IO.File]::Delete($child.FullName) }
            }
            if (-not $KeepReports) { [IO.Directory]::Delete($paths.Root, $false) }
            break
        } catch {
            if ($try -eq 4) { $problems.Add("delete: $_") } else { Start-Sleep -Seconds 2 }   # watcher may still be exiting
        }
    }
}

if ($problems.Count) {
    Write-Host 'Finished with problems:' -ForegroundColor Yellow
    $problems | ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow }
    exit 1
}
Write-Host "SpyCut removed$(if ($KeepReports) { " (reports kept in $($paths.Reports))" })." -ForegroundColor Green
