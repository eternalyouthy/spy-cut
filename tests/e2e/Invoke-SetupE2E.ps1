<#
.SYNOPSIS
    The finished SpyCut-Setup.exe on a throw-away PC: install without a window (Test mode), look, uninstall, look.
    Only for a virtual machine: needs an elevated prompt and SPYCUT_E2E=1.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Exe)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
foreach ($m in 'Common', 'Setup', 'Arming', 'Tray') { Import-Module (Join-Path $repo "src\$m.psm1") -DisableNameChecking }
if ($env:SPYCUT_E2E -ne '1' -or -not (Test-STAdmin)) { throw 'Only on a throw-away PC: set SPYCUT_E2E=1 and run elevated.' }
$root = (Get-STPaths).Root
if (Test-Path -LiteralPath $root) { throw "$root exists already" }
$Exe = (Resolve-Path -LiteralPath $Exe).Path
$failed = 0
function Check([bool]$Ok, [string]$What) { if ($Ok) { Write-Host "  ok    $What" } else { $script:failed++; Write-Host "  FAIL  $What" -ForegroundColor Red; if ($env:CI) { Write-Host "::error::setup: $What" } } }
function Invoke-Setup([string[]]$With, [string]$Name) {
    $log = Join-Path ([IO.Path]::GetTempPath()) "spycut-setup-$Name.log"
    $p = Start-Process -FilePath $Exe -ArgumentList ($With + '/quiet', "/log:$log") -PassThru
    $null = $p.Handle          # or the exit code is lost
    if (-not $p.WaitForExit(480000)) { $p.Kill(); $code = -1 } else { $code = $p.ExitCode }
    Check ($code -eq 0) "${Name}: exit code $code"
    if ($code -ne 0 -and (Test-Path -LiteralPath $log)) { Get-Content -LiteralPath $log -Tail 40 | Write-Host }
}

Write-Host "==> Install $((Get-Item -LiteralPath $Exe).VersionInfo.ProductVersion)"
Invoke-Setup '/mode:test' 'install'
$c = $null; try { $c = Read-STJson (Get-STPaths).Config } catch { }
Check ($c -and [string]$c.version -eq (Get-STVersion) -and [string]$c.mode -eq 'Test') "installed version $(if ($c) { "$($c.version), mode $($c.mode)" } else { 'none' })"
$t = $null; for ($i = 0; $i -lt 40; $i++) { $t = Get-STTask 'Watcher'; if ($t -and $t.State -eq 4) { break }; Start-Sleep -Milliseconds 500 }
Check ($t -and $t.State -eq 4) 'the watcher runs'
Check (Test-Path -LiteralPath (Get-STTrayExe)) 'the icon program was built'

Write-Host '==> Uninstall'
Invoke-Setup '/uninstall' 'uninstall'
Check (-not (Get-STTask 'Watcher') -and -not (Get-STTask 'Watchdog')) 'no task left'
Check (-not (Test-Path -LiteralPath $root)) 'no folder left'
Check (@(Get-ChildItem -LiteralPath $env:ProgramData -Filter 'SpyCut-setup-*' -Force).Count -eq 0) 'no unpacked files left'
if ($failed) { Write-Host "$failed check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host 'All checks passed.' -ForegroundColor Green
exit 0
