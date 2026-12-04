<#
.SYNOPSIS
    Builds dist\SpyCut-Sandbox.exe: a self-extracting, elevated installer for a throw-away sandbox VM.

.DESCRIPTION
    The payload is `git archive HEAD` of the shipped scripts (src, root *.ps1/*.cmd, tests\sim,
    tools\sandbox) plus the working-tree copy of tools\sandbox, so only tracked, committed code ends
    up in the exe (no runtime data, no private files). Compiled with the .NET Framework csc.exe.
#>
[CmdletBinding()]
param([string]$OutFile)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $OutFile) { $OutFile = Join-Path $repo 'dist\SpyCut-Sandbox.exe' }
$csc = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
if (-not (Test-Path -LiteralPath $csc)) { throw "csc.exe not found: $csc" }

$work = Join-Path ([IO.Path]::GetTempPath()) ('spycut-sbx-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $stage = Join-Path $work 'stage'
    New-Item -ItemType Directory -Path $stage | Out-Null
    $tar = Join-Path $work 'head.tar'
    $paths = @(git -C $repo ls-files -- 'src' '*.ps1' '*.cmd' 'tests/sim') | Where-Object { $_ -notmatch '/' -or $_ -match '^(src|tests/sim)/' }
    if (-not $paths.Count) { throw 'git ls-files returned nothing' }
    & git -C $repo archive --format=tar -o $tar HEAD -- $paths
    if ($LASTEXITCODE) { throw 'git archive failed' }
    & tar.exe -xf $tar -C $stage
    if ($LASTEXITCODE) { throw 'tar extract failed' }
    # tools\sandbox may be uncommitted while it is being developed: take the working copy.
    $sb = Join-Path $stage 'tools\sandbox'
    New-Item -ItemType Directory -Path $sb -Force | Out-Null
    $sbFiles = 'sandbox-install.ps1', 'sandbox-diag.ps1', 'sandbox-netcap.ps1', 'NetCap.cs'
    foreach ($f in $sbFiles) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $f) -Destination $sb }

    # Privacy check on everything that goes into the exe (repo-relative paths: the temp folder name
    # itself would contain the local user name). The archive is HEAD, so refuse uncommitted changes.
    $files = @(Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object { $_.FullName })
    if (@(git -C $repo status --porcelain -- $paths).Count) { throw 'shipped files have uncommitted changes: commit them first (the exe is built from HEAD)' }
    $global:LASTEXITCODE = 0
    Push-Location $repo
    try { & (Join-Path $repo 'tools\check-privacy.ps1') -Path (@($paths) + @($sbFiles | ForEach-Object { "tools/sandbox/$_" })) } finally { Pop-Location }
    if ($LASTEXITCODE) { throw 'privacy check failed' }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = Join-Path $work 'payload.zip'
    [IO.Compression.ZipFile]::CreateFromDirectory($stage, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)

    $outDir = Split-Path -Parent $OutFile
    if (-not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Path $outDir | Out-Null }
    $fw = [Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()
    $icon = $null
    foreach ($c in (Join-Path $repo 'assets\logo\spycut.ico'), (Join-Path $repo 'assets\spycut.ico')) { if (Test-Path -LiteralPath $c) { $icon = $c; break } }
    $cscArgs = @('/nologo', '/target:exe', '/platform:anycpu', '/optimize+',
        "/out:$OutFile",
        "/win32manifest:$(Join-Path $PSScriptRoot 'Launcher.manifest')",
        "/reference:$(Join-Path $fw 'System.IO.Compression.dll')",
        "/reference:$(Join-Path $fw 'System.IO.Compression.FileSystem.dll')",
        "/resource:$zip,payload.zip")
    if ($icon) { $cscArgs += "/win32icon:$icon" }
    $cscArgs += (Join-Path $PSScriptRoot 'Launcher.cs')
    & $csc @cscArgs
    if ($LASTEXITCODE) { throw "csc failed ($LASTEXITCODE)" }
    $h = (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash
    Write-Host "Built $OutFile ($([math]::Round((Get-Item $OutFile).Length / 1KB)) KB), $($files.Count) files in the payload" -ForegroundColor Green
    Write-Host "SHA-256 $h"
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
