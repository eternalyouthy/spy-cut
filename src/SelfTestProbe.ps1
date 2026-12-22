<#
    The test process of SpyCut's self-test (D62), started by the watcher every 10-20 minutes: reads SpyCut's own test
    file, sends 16 bytes from this PC to itself and asks for a name without using the network. The watcher then checks
    that its sensors saw all of it.
#>
param([Parameter(Mandatory)][string]$Canary, [string]$Dll)
$ErrorActionPreference = 'Stop'
try {
    if ($Dll) { [void][Reflection.Assembly]::LoadFrom($Dll) }
    else { Add-Type -Path (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'Core') -Filter '*.cs' | ForEach-Object { $_.FullName }) -ReferencedAssemblies System.Core }
} catch { exit 8 }
exit [SpyCut.Core.SelfProbe]::Run($Canary)
