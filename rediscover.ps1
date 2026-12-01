<#
.SYNOPSIS
    Re-runs discovery (new apps, new profiles, changed install paths, updated executables) and
    rewrites config.json. Scheduled at logon and daily from milestone 2, where it also re-arms SACLs.
    Must run elevated (or as SYSTEM). Settings and user decisions in config.json are kept.
#>
[CmdletBinding()]
param([ValidateRange(0, 300)][int]$SearchBudgetSec = 20)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'src\Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'src\Discovery.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'src\Setup.psm1') -Force -DisableNameChecking

if (-not (Test-STAdmin)) { throw 'rediscover.ps1 needs an elevated prompt.' }
$paths = Get-STPaths
$previous = Read-STJson $paths.Config
if (-not $previous) { throw "StealerTrap is not installed ($($paths.Config) missing). Run install.ps1 first." }
Enable-STFileLog

$core = $previous.core
if ($core -and $core.loadMode -eq 'dll') { Import-STCore -DllPath $core.dll -ExpectedSha256 $core.sha256 } else { Import-STCore }

$cache = Import-STSigCache -Path $paths.SigCache
$cfg = Invoke-STDiscoveryPass -Previous $previous -SigCache $cache -SearchBudgetSec $SearchBudgetSec
$cfg.core = $core
$cfg | Add-Member -NotePropertyName installedUtc -NotePropertyValue $previous.installedUtc
Save-STJson -InputObject $cfg -Path $paths.Config
Export-STSigCache -Cache $cache -Path $paths.SigCache
Write-STLog INFO ("rediscovery done: {0} app instance(s) ready" -f @($cfg.discovery.apps | Where-Object { $_.status -eq 'ready' }).Count)
Write-Host (Format-STDiscoverySummary $cfg.discovery)
