<#
.SYNOPSIS
    Builds SpyCut-Setup.exe in the repository folder: the setup window with SpyCut's scripts inside.

.DESCRIPTION
    Uses only what Windows has: git archive for the payload and the .NET Framework C# compiler. The payload is the
    committed code (HEAD): src, the scripts in the root folder, LICENSE and the setup wrapper; nothing untracked,
    no runtime data. The exe is not code-signed and never committed (.gitignore).

.PARAMETER OutFile
    Where to write the exe (default: SpyCut-Setup.exe in the repository folder).
.PARAMETER WorkingTree
    Development only: pack the files as they are now, uncommitted changes included. The version then says so.
#>
[CmdletBinding()]
param([string]$OutFile, [switch]$WorkingTree)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $OutFile) { $OutFile = Join-Path $repo 'SpyCut-Setup.exe' }
$OutFile = [IO.Path]::GetFullPath($OutFile)
$fw = [Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()
$csc = Join-Path $fw 'csc.exe'
if (-not (Test-Path -LiteralPath $csc)) { throw "csc.exe not found: $csc" }

$work = Join-Path ([IO.Path]::GetTempPath()) ('spycut-build-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $gitArgs = @('-C', $repo, 'ls-files') + $(if ($WorkingTree) { '--cached', '--others', '--exclude-standard' } else { @() })
    $files = @(git @gitArgs) | Where-Object { $_ -match '^src/' -or $_ -match '^[^/]+\.(ps1|cmd)$' -or $_ -eq 'LICENSE' -or $_ -in 'tools/installer/run-setup.ps1', 'tools/installer/SetupParams.psm1' }
    foreach ($need in 'install.ps1', 'uninstall.ps1', 'src/targets.json', 'src/Theme.xaml', 'src/RestoreWindow.xaml', 'src/Review.xaml', 'tools/installer/run-setup.ps1', 'tools/installer/SetupParams.psm1') { if ($files -notcontains $need) { throw "not in git: $need (commit it first, or use -WorkingTree)" } }
    $dirty = @(git -C $repo status --porcelain -- $files tools/installer).Count -gt 0
    if ($dirty -and -not $WorkingTree) { throw 'uncommitted changes in the shipped files: commit them first (the exe is built from HEAD), or use -WorkingTree' }

    # Nothing from the machine that builds it may end up in the exe.
    $global:LASTEXITCODE = 0
    Push-Location $repo
    try { & (Join-Path $repo 'tools\check-privacy.ps1') -Path $files } finally { Pop-Location }
    if ($LASTEXITCODE) { throw 'privacy check failed' }

    $stage = Join-Path $work 'stage'
    New-Item -ItemType Directory -Path $stage | Out-Null
    if ($WorkingTree) {
        foreach ($f in $files) { $to = Join-Path $stage $f; $d = Split-Path -Parent $to; if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d | Out-Null }; Copy-Item -LiteralPath (Join-Path $repo $f) -Destination $to }
    } else {
        $zip0 = Join-Path $work 'head.zip'
        & git -C $repo archive --format=zip -o $zip0 HEAD -- $files
        if ($LASTEXITCODE) { throw 'git archive failed' }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::ExtractToDirectory($zip0, $stage)
    }
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    # Entry names with '/', as the format asks (CreateFromDirectory of older .NET versions writes '\').
    $zip = Join-Path $work 'payload.zip'
    $z = [IO.Compression.ZipFile]::Open($zip, 'Create')
    try { foreach ($f in ($files | Sort-Object)) { [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z, (Join-Path $stage $f), $f, 'Optimal') } } finally { $z.Dispose() }

    foreach ($m in 'Setup', 'Logo') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
    $icon = Save-STLogoIcon -Path (Join-Path $work 'spycut.ico')
    $version = Get-STVersion
    # Windows wants four numbers in the file properties: 1.2.2 -> 1.2.2.0.
    $number = ((@([regex]::Match($version, '^\d+(\.\d+)*').Value -split '\.') + '0', '0', '0', '0') | Select-Object -First 4) -join '.'
    $commit = (git -C $repo rev-parse --short=7 HEAD)
    $info = "$version ($commit$(if ($dirty) { ', modified' }))"
    $asm = Join-Path $work 'AssemblyInfo.cs'
    [IO.File]::WriteAllText($asm, "using System.Reflection;`r`n[assembly: AssemblyTitle(`"SpyCut Setup`")]`r`n[assembly: AssemblyProduct(`"SpyCut`")]`r`n[assembly: AssemblyCompany(`"SpyCut, open source`")]`r`n[assembly: AssemblyDescription(`"Installs, updates and removes SpyCut. Source code: https://github.com/eternalyouthy/spy-cut`")]`r`n[assembly: AssemblyCopyright(`"GNU AGPL 3.0`")]`r`n[assembly: AssemblyVersion(`"$number`")]`r`n[assembly: AssemblyFileVersion(`"$number`")]`r`n[assembly: AssemblyInformationalVersion(`"$info`")]`r`n")

    $outDir = Split-Path -Parent $OutFile
    if (-not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Path $outDir | Out-Null }
    $refs = 'System.dll', 'System.Core.dll', 'System.Xaml.dll', 'System.Web.Extensions.dll', 'System.IO.Compression.dll', 'System.IO.Compression.FileSystem.dll', 'WPF\WindowsBase.dll', 'WPF\PresentationCore.dll', 'WPF\PresentationFramework.dll', 'WPF\UIAutomationTypes.dll'
    $cscArgs = @('/nologo', '/target:winexe', '/platform:anycpu', '/optimize+', '/warnaserror+', "/out:$OutFile", "/win32icon:$icon", "/win32manifest:$(Join-Path $PSScriptRoot 'Setup.manifest')",
        "/resource:$zip,payload.zip", "/resource:$(Join-Path $PSScriptRoot 'Setup.xaml'),Setup.xaml", "/resource:$(Join-Path $repo 'src\Theme.xaml'),Theme.xaml", "/resource:$icon,spycut.ico") + @($refs | ForEach-Object { "/reference:$(Join-Path $fw $_)" }) + @((Join-Path $PSScriptRoot 'Setup.cs'), (Join-Path $repo 'src\Core\MaxWindow.cs'), $asm)
    & $csc @cscArgs
    if ($LASTEXITCODE) { throw "csc failed ($LASTEXITCODE)" }
    Write-Host "Built $OutFile ($([math]::Round((Get-Item -LiteralPath $OutFile).Length / 1KB)) KB, version $info, $($files.Count) files inside)" -ForegroundColor Green
    Write-Host "SHA-256 $((Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash)"
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
