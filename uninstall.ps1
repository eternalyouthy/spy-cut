<#
.SYNOPSIS
    Removes StealerTrap completely.

.DESCRIPTION
    Milestone 1 only created %ProgramData%\StealerTrap, so that is all there is to remove.
    Later milestones extend this script (tasks, SACLs, audit policy, firewall rules, lockdown,
    Security log size, restore shortcut). It is written to work on a partial install.

.PARAMETER KeepReports
    Keep %ProgramData%\StealerTrap\reports (alert reports); everything else is removed.
#>
[CmdletBinding()]
param([switch]$KeepReports)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'src\Common.psm1') -Force -DisableNameChecking
if (-not (Test-STAdmin)) { throw 'uninstall.ps1 needs an elevated prompt.' }

$paths = Get-STPaths
if (-not (Test-Path -LiteralPath $paths.Root)) { Write-Host 'StealerTrap is not installed.'; return }
if (Test-STReparseChain $paths.Root) { throw "Refusing to delete: $($paths.Root) is a junction/symlink." }

# Running from inside the install folder would lock it; copy-out is not needed for milestone 1
# because uninstall.ps1 is normally run from the checkout.
$here = Get-STFullPath $PSScriptRoot
if (Test-STPathUnder $here $paths.Root) {
    Write-Host 'Note: running from the installed copy; the app folder is removed last.' -ForegroundColor Yellow
}

foreach ($child in Get-ChildItem -LiteralPath $paths.Root -Force) {
    if ($KeepReports -and $child.Name -eq 'reports') { continue }
    # Directory.Delete does not follow junctions inside the tree (it removes the link itself).
    if ($child.PSIsContainer) { [IO.Directory]::Delete($child.FullName, $true) }
    else { [IO.File]::Delete($child.FullName) }
}
if (-not $KeepReports) { [IO.Directory]::Delete($paths.Root, $false) }
Write-Host "StealerTrap removed$(if ($KeepReports) { " (reports kept in $($paths.Reports))" })." -ForegroundColor Green
