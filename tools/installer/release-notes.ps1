<#
.SYNOPSIS
    The text of a release: the section of that version in CHANGELOG.md, how to install, and how to check the file.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^\d+(\.\d+)+$')][string]$Version, [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$Sha256 = ('0' * 64),
      [string]$Changelog)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not $Changelog) { $Changelog = Join-Path $PSScriptRoot '..\..\CHANGELOG.md' }
$all = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $Changelog).Path) -replace "`r`n", "`n"
$m = [regex]::Match($all, "(?ms)^## $([regex]::Escape($Version))[ \t]*\n(.*?)(?=^## |\z)")
if (-not $m.Success -or -not $m.Groups[1].Value.Trim()) { throw "CHANGELOG.md has no section '## $Version'" }
# One line per paragraph: a release page shows every line break of the file.
$text = [regex]::Replace($m.Groups[1].Value.Trim(), '(?<!\n)\n(?![ \t]*(\*|\n|#|$))[ \t]*', ' ')
return @"
$text

## Install

Windows 10 (22H2) or Windows 11. Download **SpyCut-Setup.exe** below, start it and confirm the Windows prompt. It also updates an older SpyCut and uninstalls it.

The file is not code-signed, so SmartScreen may warn: **More info** > **Run anyway**. If Smart App Control blocks it, install with the scripts, see the [README](https://github.com/eternalyouthy/spy-cut#readme).

## Check the file

SHA-256: ``$($Sha256.ToUpperInvariant())``

GitHub built it from the source code of this version and signed a statement about that: ``gh attestation verify SpyCut-Setup.exe --repo eternalyouthy/spy-cut``
"@ -replace "`r`n", "`n"
