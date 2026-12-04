<#
.SYNOPSIS
    One-shot SpyCut install for a throw-away sandbox VM (run by SpyCut-Sandbox.exe).

.DESCRIPTION
    * creates a decoy Chrome profile (Local State, Default\Login Data with random bytes) when the
      VM has none, so there is something for a stealer to read and for SpyCut to arm;
    * installs SpyCut non-interactively (default Armed) with a 256 MB Security log;
    * shows the status and leaves a log on the Desktop.
    Never use this on a real PC: it skips every question install.ps1 would ask.
#>
[CmdletBinding()]
param([ValidateSet('Test', 'Armed')][string]$Mode = 'Armed', [switch]$NoDecoy)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$desktop = [Environment]::GetFolderPath('Desktop')
$log = Join-Path $desktop 'SpyCut-setup.log'
try { Start-Transcript -Path $log -Force | Out-Null } catch { }

function Step([string]$m) { Write-Host "`n==> $m" -ForegroundColor Cyan }
$ok = $false
try {
    Write-Host 'SpyCut sandbox setup' -ForegroundColor Green
    Write-Host "Mode: $Mode   (only for a throw-away VM)"

    if (-not $NoDecoy) {
        Step 'Decoy Chrome profile'
        $ud = Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data'
        $made = 0
        foreach ($d in $ud, (Join-Path $ud 'Default')) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null } }
        $files = [ordered]@{
            (Join-Path $ud 'Local State')            = '{"os_crypt":{"encrypted_key":"RFBBUEk="}}'
            (Join-Path $ud 'Default\Preferences')    = '{}'
            (Join-Path $ud 'Default\Login Data')     = $null
            (Join-Path $ud 'Default\Web Data')       = $null
        }
        foreach ($f in $files.Keys) {
            if (Test-Path -LiteralPath $f) { continue }
            if ($null -eq $files[$f]) { $b = New-Object byte[] 32768; (New-Object Random).NextBytes($b); [IO.File]::WriteAllBytes($f, $b) }
            else { [IO.File]::WriteAllText($f, $files[$f]) }
            $made++
        }
        Write-Host $(if ($made) { "  created $made file(s) (random content)" } else { '  a Chrome profile already exists; nothing created' })
    }

    Step 'Installing SpyCut'
    & (Join-Path $root 'install.ps1') -Mode $Mode -NonInteractive -SecurityLogSizeMB 256

    Step 'Waiting for the watcher'
    Start-Sleep -Seconds 5
    & (Join-Path $root 'status.ps1')
    $ok = $true
} catch {
    Write-Host "`nSETUP FAILED: $_" -ForegroundColor Red
    Write-Host $_.ScriptStackTrace
} finally {
    try { Stop-Transcript | Out-Null } catch { }
}

if ($ok) {
    Write-Host "`nREADY. SpyCut is running in $Mode mode. Now start the sample." -ForegroundColor Green
    Write-Host "Reports: Desktop\SpyCut reports  (and %ProgramData%\SpyCut\reports). Setup log: $log"
}
Write-Host 'This window closes in 60 s (or press Enter).'
$t = [DateTime]::UtcNow.AddSeconds(60)
while ([DateTime]::UtcNow -lt $t) {
    try { if ([Console]::KeyAvailable -and [Console]::ReadKey($true).Key -eq 'Enter') { break } } catch { break }
    Start-Sleep -Milliseconds 200
}
if (-not $ok) { exit 1 }
