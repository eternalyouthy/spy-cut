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
$files = @(Get-ChildItem -LiteralPath $SourceDir -Filter '*.cs' | Sort-Object Name | ForEach-Object { $_.FullName })
if ($files.Count -eq 0) { throw "No C# sources in $SourceDir" }
if (Test-Path -LiteralPath $OutputAssembly) { Remove-Item -LiteralPath $OutputAssembly -Force }
# Several files: Add-Type -Path keeps each file's using directives valid.
Add-Type -Path $files -ReferencedAssemblies System.Core -OutputAssembly $OutputAssembly -OutputType Library
