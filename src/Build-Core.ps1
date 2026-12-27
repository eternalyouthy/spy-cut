<#
.SYNOPSIS
    Compiles src\Core\*.cs into SpyCut.Core.dll. Called by install.ps1 in a child process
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
# An open SpyCut window holds the old file: Windows does not delete it then, but it can be renamed, and the window goes on with it.
$dir = Split-Path -Parent $OutputAssembly; $base = [IO.Path]::GetFileNameWithoutExtension($OutputAssembly)
function Remove-Old { foreach ($f in @([IO.Directory]::GetFiles($dir, "$base.old-*.dll"))) { try { [IO.File]::Delete($f) } catch { } } }
Remove-Old
if ([IO.File]::Exists($OutputAssembly)) { [IO.File]::Move($OutputAssembly, (Join-Path $dir "$base.old-$([guid]::NewGuid().ToString('N')).dll")) }
# Several files: Add-Type -Path keeps each file's using directives valid.
Add-Type -Path $files -ReferencedAssemblies System.Core -OutputAssembly $OutputAssembly -OutputType Library
Remove-Old
