<#
.SYNOPSIS
    What SpyCut-Setup.exe runs: describe this PC, install, or uninstall. Not meant to be started by hand.

.DESCRIPTION
    The exe unpacks SpyCut into a new folder that only SYSTEM and Administrators can change and starts this
    script there. It holds no installer logic: install.ps1 and uninstall.ps1 do the work, exactly as without the exe.
      describe   writes describe.json (what is installed, which tools were found)
      install    reads settings.json, runs install.ps1, writes result.json
      uninstall  runs uninstall.ps1
#>
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('describe', 'install', 'uninstall')][string]$Action, [switch]$KeepReports)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false          # the window reads UTF-8
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$utf8 = New-Object Text.UTF8Encoding $false
trap { Write-Host "ERROR: $($_.Exception.Message)"; exit 1 }

switch ($Action) {
    'describe' {
        $json = & (Join-Path $root 'install.ps1') -Describe
        [IO.File]::WriteAllText((Join-Path $root 'describe.json'), [string]$json, $utf8)
    }
    'install' {
        Import-Module (Join-Path $PSScriptRoot 'SetupParams.psm1') -DisableNameChecking
        $p = ConvertTo-SetupParameters ([IO.File]::ReadAllText((Join-Path $root 'settings.json')) | ConvertFrom-Json)
        & (Join-Path $root 'install.ps1') @p
        $json = & (Join-Path $root 'install.ps1') -Describe
        [IO.File]::WriteAllText((Join-Path $root 'result.json'), [string]$json, $utf8)
    }
    'uninstall' {
        $global:LASTEXITCODE = 0
        & (Join-Path $root 'uninstall.ps1') -KeepReports:$KeepReports
        exit $LASTEXITCODE          # 1 = finished with problems (listed in the output)
    }
}
exit 0
