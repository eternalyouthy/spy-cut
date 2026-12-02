<#
.SYNOPSIS
    Harmless simulator: a per-user scheduled task that (re)starts an unsigned program which reads a
    credential file - persistence through Task Scheduler.

.DESCRIPTION
    Builds the unsigned test program (tests\sim\New-SuspectExe.ps1) in a fresh %TEMP% folder, registers a
    temporary task for the CURRENT user that runs "suspect.exe read <target> 30", runs it, waits, runs it
    a second time, then removes the task and the folder. Nothing leaves the machine.

    Expected with SpyCut in ARMED mode:
      * first run: the program is killed, the network is LOCKED DOWN, and the file is quarantined
        (unsigned, user-writable). The report lists the task under "AUTOSTART ENTRIES";
      * second run: the task cannot start the program any more (the file is gone), or - with
        quarantine off (-NoQuarantine at install) - the relaunch is killed at once, Task Scheduler
        itself is left alone, and the report shows "RELAUNCH ... automatic restart via Task Scheduler".
    Restore the network with emergency-restore.cmd afterwards. In Test mode nothing is killed.
.PARAMETER Target
    File to read. Default: the current user's Chrome "Login Data".
#>
param([string]$Target, [int]$WaitSeconds = 8)
$ErrorActionPreference = 'Stop'
if (-not $Target) { $Target = & (Join-Path $PSScriptRoot 'Find-LoginData.ps1') }
if (-not $Target -or -not (Test-Path -LiteralPath $Target)) { throw "Target not found: $Target (use -Target with a monitored file)" }
$exe = & (Join-Path $PSScriptRoot 'New-SuspectExe.ps1')
$dir = Split-Path -Parent $exe
$name = 'SpyCut-sim-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
Write-Host "Test program: $exe (unsigned); task: \$name (current user)"
try {
    $action = New-ScheduledTaskAction -Execute $exe -Argument "read `"$Target`" 30"
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
    $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -Principal $principal | Out-Null
    foreach ($run in 1, 2) {
        Write-Host ("[{0:HH:mm:ss.fff}] run {1}: starting the task" -f (Get-Date), $run)
        Start-ScheduledTask -TaskName $name
        Start-Sleep -Seconds $WaitSeconds
        $info = Get-ScheduledTaskInfo -TaskName $name
        $alive = @(Get-Process -Name suspect -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($dir, [StringComparison]::OrdinalIgnoreCase) }).Count
        Write-Host ("    last result 0x{0:X8}; program file exists: {1}; test processes running: {2}" -f $info.LastTaskResult, (Test-Path -LiteralPath $exe), $alive)
    }
    Write-Host 'Look at the report: process killed, task named under AUTOSTART ENTRIES, quarantine / relaunch lines.' -ForegroundColor Green
} finally {
    try { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction Stop } catch { }
    Get-Process -Name suspect -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($dir, [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}
