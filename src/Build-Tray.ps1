<#
.SYNOPSIS
    Compiles src\Tray\Tray.cs into SpyCut.Tray.exe, the icon next to the clock. Called by install.ps1; harmless by hand.
#>
param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$OutputAssembly,
    [string]$Icon
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$cp = New-Object CodeDom.Compiler.CompilerParameters
$cp.GenerateExecutable = $true; $cp.GenerateInMemory = $false; $cp.OutputAssembly = $OutputAssembly
$cp.CompilerOptions = '/target:winexe /optimize+' + $(if ($Icon -and [IO.File]::Exists($Icon)) { " /win32icon:`"$Icon`"" })
[void]$cp.ReferencedAssemblies.AddRange(@('System.dll', 'System.Core.dll', 'System.Drawing.dll', 'System.Windows.Forms.dll'))
$cs = New-Object Microsoft.CSharp.CSharpCodeProvider
$r = $cs.CompileAssemblyFromFile($cp, $Source)
if ($r.Errors.HasErrors) { throw (@($r.Errors | ForEach-Object { "$($_.Line): $($_.ErrorText)" }) -join '; ') }
