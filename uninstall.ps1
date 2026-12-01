<#
.SYNOPSIS
    Removes StealerTrap completely and restores what it changed.

.DESCRIPTION
    In order: stops and deletes the scheduled tasks, resumes any process the watcher left
    suspended, removes StealerTrap's own audit ACEs (never ACEs that were there before),
    restores the File System audit setting and the Security log size, and deletes
    %ProgramData%\StealerTrap. Works on a partial install. Later milestones add firewall rules,
    network lockdown and the restore shortcut here.

.PARAMETER KeepReports
    Keep %ProgramData%\StealerTrap\reports (alert reports); everything else is removed.
#>
[CmdletBinding()]
param([switch]$KeepReports)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

foreach ($m in 'Common', 'Arming') { Import-Module (Join-Path $PSScriptRoot "src\$m.psm1") -Force -DisableNameChecking }
if (-not (Test-STAdmin)) { throw 'uninstall.ps1 needs an elevated prompt.' }

$paths = Get-STPaths
$problems = New-Object System.Collections.Generic.List[string]
function Step([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }

$here = Get-STFullPath $PSScriptRoot
if ((Test-Path -LiteralPath $paths.Root) -and (Test-STPathUnder $here $paths.Root)) {
    throw "Run uninstall.ps1 from the repository checkout, not from $($paths.Root)."
}

Step 'Stopping and removing scheduled tasks'
try { Unregister-STTasks } catch { $problems.Add("tasks: $_") }
Start-Sleep -Seconds 1

$state = $null
if (Test-Path -LiteralPath $paths.State) { try { $state = Read-STJson $paths.State } catch { $problems.Add("state.json unreadable: $_") } }

Step 'Resuming processes a watcher may have left suspended'
try {
    Import-STCore
    $ledger = Join-Path $paths.Data 'suspended.txt'
    $p = New-Object StealerTrap.Core.Pump($null, $ledger, (Get-STMachineFolders).SystemRoot)
    $n = $p.ResumeFromLedger()
    if ($n) { Write-Host "  resumed $n process(es)" }
} catch { $problems.Add("ledger: $_") }

if ($state) {
    Step 'Removing audit SACLs'
    try {
        $r = Clear-STSacls -Armed @($state.armed)
        Write-Host "  removed $($r.Removed) SACL entr$(if ($r.Removed -eq 1) { 'y' } else { 'ies' })"
        foreach ($e in $r.Errors) { $problems.Add("SACL: $e") }
    } catch { $problems.Add("SACLs: $_") }

    if ($state.PSObject.Properties['auditPolicy'] -and $state.auditPolicy) {
        Step 'Restoring the File System audit setting'
        try { Restore-STAuditPolicy $state.auditPolicy } catch { $problems.Add("audit policy: $_") }
    }
    if ($state.PSObject.Properties['securityLog'] -and $state.securityLog) {
        Step 'Restoring the Security log size'
        try {
            $cur = Get-STSecurityLogMaxBytes
            if ($cur -eq [int64]$state.securityLog.setBytes) { Set-STSecurityLogMaxBytes ([int64]$state.securityLog.previousBytes) }
            else { Write-Host '  left as is (it was changed after StealerTrap set it)' }
        } catch { $problems.Add("Security log: $_") }
    }
}

if (Test-Path -LiteralPath $paths.Root) {
    Step "Deleting $($paths.Root)$(if ($KeepReports) { ' (keeping reports)' })"
    if (Test-STReparseChain $paths.Root) { throw "Refusing to delete: $($paths.Root) is a junction/symlink." }
    for ($try = 0; $try -lt 5; $try++) {
        try {
            foreach ($child in Get-ChildItem -LiteralPath $paths.Root -Force) {
                if ($KeepReports -and $child.Name -eq 'reports') { continue }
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
Write-Host "StealerTrap removed$(if ($KeepReports) { " (reports kept in $($paths.Reports))" })." -ForegroundColor Green
