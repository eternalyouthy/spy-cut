<#
.SYNOPSIS
    Compiles src\Core\*.cs into StealerTrap.Core.dll. Called by install.ps1 in a child process
    (New-STCoreAssembly); not meant to be run by hand, but harmless if you do.
#>
param(
    [Parameter(Mandatory)][string]$SourceDir,
    [Parameter(Mandatory)][string]$OutputAssembly
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$src = (Get-ChildItem -LiteralPath $SourceDir -Filter '*.cs' | Sort-Object Name |
        ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`r`n"
if (Test-Path -LiteralPath $OutputAssembly) { Remove-Item -LiteralPath $OutputAssembly -Force }
Add-Type -TypeDefinition $src -Language CSharp -OutputAssembly $OutputAssembly -OutputType Library
