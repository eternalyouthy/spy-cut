<#
.SYNOPSIS
    Installs StealerTrap (milestone 1: discovery, signature cache and config only).

.DESCRIPTION
    Run from an elevated Windows PowerShell 5.1 prompt in the repository folder.
    Milestone 1 does NOT change audit policy, SACLs, scheduled tasks or the firewall yet.
    It creates %ProgramData%\StealerTrap (SYSTEM + Administrators only), copies the code there,
    compiles the C# core once, discovers apps for every user profile, verifies the signatures
    of their executables and writes config.json. All runtime data stays in that folder.

.PARAMETER Mode
    Test  = detect and report only (no kill, no network lockdown). Default until v1.0.
    Armed = full response (available from milestone 3).
.PARAMETER DryRun
    Discovery + summary only; writes nothing and needs no elevation. Without elevation only the
    current user is scanned (other users' registry hives cannot be loaded).
.PARAMETER AcceptReaders
    Ids of detected third-party readers (antivirus/backup/sync) to whitelist without asking,
    e.g. -AcceptReaders eset,veeam.
.PARAMETER NonInteractive
    Never prompt. Detected third-party readers are whitelisted only if listed in -AcceptReaders.
.PARAMETER SearchBudgetSec
    Time budget for the bounded search for portable apps (default 20 s).
#>
[CmdletBinding()]
param(
    [ValidateSet('Test', 'Armed')][string]$Mode = 'Test',
    [switch]$DryRun,
    [string[]]$AcceptReaders = @(),
    [switch]$NonInteractive,
    [ValidateRange(0, 300)][int]$SearchBudgetSec = 20
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Run this with Windows PowerShell 5.1 (powershell.exe), not PowerShell 7.'
}
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    throw 'Run this from 64-bit Windows PowerShell (not the x86 one).'
}

$repo = $PSScriptRoot
Import-Module (Join-Path $repo 'src\Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $repo 'src\Discovery.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $repo 'src\Setup.psm1') -Force -DisableNameChecking

$admin = Test-STAdmin
if (-not $DryRun -and -not $admin) { throw 'Installation needs an elevated prompt (Run as administrator). Use -DryRun to only see what would be monitored.' }

function Write-Step([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }

if ($DryRun) {
    Write-Step 'Dry run: discovery only, nothing is written.'
    Import-STCore
    $cache = @{}
    $cfg = Invoke-STDiscoveryPass -SigCache $cache -CurrentUserOnly:(-not $admin) -SearchBudgetSec $SearchBudgetSec -Mode $Mode
    if (-not $admin) { Write-Host 'Not elevated: only the current user was scanned.' -ForegroundColor Yellow }
    Write-Host (Format-STDiscoverySummary $cfg.discovery)
    foreach ($av in $cfg.unknownAntivirus) { Write-Host "Warning: antivirus '$av' is not in the catalog; its scans may raise alerts. Whitelist it from the Restore UI if that happens." -ForegroundColor Yellow }
    return
}

# ---------------------------------------------------------------- install folder
$paths = Get-STPaths
Write-Step "Preparing $($paths.Root) (SYSTEM and Administrators only)"
Set-STProtectedAcl -Path $paths.Root
foreach ($d in $paths.App, $paths.Data, $paths.Logs, $paths.Reports) {
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}
if (-not (Test-STProtectedAcl -Path $paths.Root)) { throw "Could not lock down $($paths.Root)." }
Enable-STFileLog
Write-STLog INFO "install started (version $(Get-STVersion), mode $Mode)"

Write-Step 'Copying code'
Copy-STAppFiles -RepoRoot $repo -AppDir $paths.App

Write-Step 'Compiling the C# core once (StealerTrap.Core.dll)'
$core = [ordered]@{ dll = $paths.CoreDll; sha256 = $null; loadMode = 'dll'; note = $null }
try {
    $core.sha256 = New-STCoreAssembly -OutputAssembly $paths.CoreDll -SourceDir (Join-Path $paths.App 'src\Core')
    Import-STCore -DllPath $paths.CoreDll -ExpectedSha256 $core.sha256
} catch {
    # e.g. Smart App Control refusing an unsigned DLL: fall back to in-memory compilation.
    Write-STLog WARN "core DLL not usable, falling back to in-memory compile: $_"
    Write-Host "Warning: the compiled core could not be loaded ($($_.Exception.Message)); using in-memory compilation." -ForegroundColor Yellow
    $core.loadMode = 'inmemory'; $core.note = $_.Exception.Message
    Import-STCore
}

# ---------------------------------------------------------------- discovery
Write-Step 'Discovering apps for every user profile (this verifies signatures, may take a minute)'
$previous = Read-STJson $paths.Config
$cache = Import-STSigCache -Path $paths.SigCache
$cfg = Invoke-STDiscoveryPass -Previous $previous -SigCache $cache -SearchBudgetSec $SearchBudgetSec -Mode $Mode
$cfg.mode = $Mode
$cfg.core = [pscustomobject]$core

# Third-party readers need explicit confirmation.
$accepted = @($cfg.whitelist.acceptedReaders)
foreach ($r in @($cfg.discovery.readers | Where-Object { $_.source -eq 'thirdParty' -and -not $_.accepted })) {
    $yes = $AcceptReaders -contains $r.id
    if (-not $yes -and -not $NonInteractive) {
        $ans = Read-Host "Detected $($r.kind) '$($r.name)'. It may scan browser/messenger files. Whitelist it (path + signature)? [y/N]"
        $yes = $ans -match '^(y|yes)$'
    }
    if ($yes) { $r.accepted = $true; $accepted += $r.id }
}
$cfg.whitelist.acceptedReaders = @($accepted | Select-Object -Unique)
$cfg | Add-Member -NotePropertyName installedUtc -NotePropertyValue $(if ($previous -and $previous.PSObject.Properties['installedUtc']) { $previous.installedUtc } else { [datetime]::UtcNow.ToString('o') })

Save-STJson -InputObject $cfg -Path $paths.Config
Export-STSigCache -Cache $cache -Path $paths.SigCache
Write-STLog INFO ("discovery done: {0} app instance(s) ready, {1} signature(s) cached" -f @($cfg.discovery.apps | Where-Object { $_.status -eq 'ready' }).Count, $cache.Count)

Write-Host (Format-STDiscoverySummary $cfg.discovery)
foreach ($av in $cfg.unknownAntivirus) { Write-Host "Warning: antivirus '$av' is not in the catalog; its scans may raise alerts." -ForegroundColor Yellow }
Write-Host ''
Write-Host "Config written to $($paths.Config)" -ForegroundColor Green
Write-Host 'Milestone 1: nothing is armed yet (no audit policy, SACLs, tasks or firewall rules were changed).' -ForegroundColor Green
