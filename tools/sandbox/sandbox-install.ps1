<#
.SYNOPSIS
    One-shot SpyCut install for a throw-away sandbox VM (run by SpyCut-Sandbox.exe).

.DESCRIPTION
    * if SpyCut is already installed and its watcher runs, changes nothing (a second run of the exe
      would otherwise stop the watcher for the reinstall);
    * creates a decoy Chrome profile (Local State, Default\Login Data with random bytes) when the
      VM has none, so there is something for a stealer to read and for SpyCut to arm;
    * installs SpyCut non-interactively (default Armed) with a 256 MB Security log;
    * registers a sandbox-only diagnostics task: every 30 s a new file in
      %ProgramData%\SpyCut-sandbox\diag with the watcher's state (sandboxes keep created files);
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
try { Start-Transcript -Path $log -Append -Force | Out-Null } catch { }

function Step([string]$m) { Write-Host "`n==> $m" -ForegroundColor Cyan }

function Test-WatcherRunning {
    try { return ((Get-ScheduledTask -TaskPath '\SpyCut\' -TaskName 'Watcher' -ErrorAction Stop).State -eq 'Running') } catch { return $false }
}

function Install-SandboxDiag {
    $dir = Join-Path $env:ProgramData 'SpyCut-sandbox'
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    # Runs as SYSTEM: only SYSTEM and Administrators may change it.
    $null = & icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' 2>&1
    $script = Join-Path $dir 'sandbox-diag.ps1'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'sandbox-diag.ps1') -Destination $script -Force
    $name = 'SpyCut sandbox diag'
    $existing = Get-ScheduledTask -TaskPath '\' -TaskName $name -ErrorAction SilentlyContinue
    if ($existing -and $existing.State -eq 'Running') { Write-Host "  already running ($dir\diag)"; return }
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`""
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskPath '\' -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskPath '\' -TaskName $name
    Write-Host "  a new state file every 30 s in $dir\diag"
}

$ok = $false
try {
    Write-Host 'SpyCut sandbox setup' -ForegroundColor Green
    Write-Host "Mode: $Mode   (only for a throw-away VM)"

    if ((Test-Path -LiteralPath (Join-Path $env:ProgramData 'SpyCut\data\config.json')) -and (Test-WatcherRunning)) {
        Write-Host "`nSpyCut is already installed and its watcher is running. Nothing is reinstalled" -ForegroundColor Yellow
        Write-Host '(a reinstall would stop the watcher for a while).' -ForegroundColor Yellow
        Step 'Sandbox diagnostics'
        Install-SandboxDiag
        Step 'Status'
        & (Join-Path $root 'status.ps1')
        $ok = $true
    } else {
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

        Step 'Sandbox diagnostics'
        Install-SandboxDiag

        Step 'Waiting for the watcher'
        Start-Sleep -Seconds 5
        & (Join-Path $root 'status.ps1')
        $ok = Test-WatcherRunning
        if (-not $ok) { Write-Host 'The watcher task is not running.' -ForegroundColor Red }
    }
} catch {
    Write-Host "`nSETUP FAILED: $_" -ForegroundColor Red
    Write-Host $_.ScriptStackTrace
} finally {
    try { Stop-Transcript | Out-Null } catch { }
}

if ($ok) {
    Write-Host "`nREADY. SpyCut is running. Now start the sample (do not run this setup again)." -ForegroundColor Green
    Write-Host "Reports: Desktop\SpyCut reports  (and %ProgramData%\SpyCut\reports). Diagnostics: %ProgramData%\SpyCut-sandbox\diag. Setup log: $log"
}
Write-Host 'This window closes in 60 s (or press Enter).'
$t = [DateTime]::UtcNow.AddSeconds(60)
while ([DateTime]::UtcNow -lt $t) {
    try { if ([Console]::KeyAvailable -and [Console]::ReadKey($true).Key -eq 'Enter') { break } } catch { break }
    Start-Sleep -Milliseconds 200
}
if (-not $ok) { exit 1 }
