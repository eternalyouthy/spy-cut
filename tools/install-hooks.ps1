<#
.SYNOPSIS
    Opt-in: installs a git pre-commit hook that runs tools\check-privacy.ps1 on staged files.
.PARAMETER Uninstall
    Removes the hook again (only if it is the one this script installed).
#>
param([switch]$Uninstall)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$gitDir = (& git rev-parse --git-path hooks 2>$null)
if (-not $gitDir) { throw 'Not inside a git repository.' }
$hooks = [IO.Path]::GetFullPath($gitDir.Trim())
$hook  = Join-Path $hooks 'pre-commit'
$marker = '# StealerTrap privacy hook'

if ($Uninstall) {
    if ((Test-Path -LiteralPath $hook) -and ((Get-Content -LiteralPath $hook -Raw) -match [regex]::Escape($marker))) {
        Remove-Item -LiteralPath $hook -Force
        Write-Host 'pre-commit hook removed.'
    } else { Write-Host 'No StealerTrap pre-commit hook installed.' }
    return
}

if ((Test-Path -LiteralPath $hook) -and -not ((Get-Content -LiteralPath $hook -Raw) -match [regex]::Escape($marker))) {
    throw "A different pre-commit hook already exists at $hook. Merge it manually."
}

# Git for Windows runs hooks through its bundled sh.
$body = @"
#!/bin/sh
$marker
root="`$(git rev-parse --show-toplevel)"
exec powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "`$root/tools/check-privacy.ps1" -Staged
"@
New-Item -ItemType Directory -Force -Path $hooks | Out-Null
[IO.File]::WriteAllText($hook, ($body -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding($false)))
Write-Host "pre-commit hook installed: $hook"
