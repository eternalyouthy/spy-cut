<#
.SYNOPSIS
    Harmless simulator: a loader + worker pair where the loader restarts the worker as soon as it dies
    (the "watchdog pair" pattern some stealers use).

.DESCRIPTION
    Builds the unsigned test program (tests\sim\New-SuspectExe.ps1) in a fresh %TEMP% folder and starts:
        loader  = suspect.exe respawn <sec> read <target> <sec>
        worker  = suspect.exe read <target> <sec>       (started by the loader, restarted when it dies)
    The worker reads the first 4 KB of the target file once (locally; nothing leaves the machine).

    Expected with SpyCut in ARMED mode: the worker's read raises an alert; the loader (unsigned,
    user-writable, started before the worker) is frozen together with it and both are killed. No third
    generation appears. The network is LOCKED DOWN: restore it with emergency-restore.cmd afterwards.
    In Test mode nothing is killed; the report says what would have been done.

    Run it as your normal user. Everything is deleted at the end (-Keep keeps the folder).
.PARAMETER Target
    File to read. Default: the current user's Chrome "Login Data".
.PARAMETER Seconds
    How long the pair lives without SpyCut (default 60).
#>
param([string]$Target, [int]$Seconds = 60, [switch]$Keep)
$ErrorActionPreference = 'Stop'
if (-not $Target) { $Target = & (Join-Path $PSScriptRoot 'Find-LoginData.ps1') }
if (-not $Target -or -not (Test-Path -LiteralPath $Target)) { throw "Target not found: $Target (use -Target with a monitored file)" }
$exe = & (Join-Path $PSScriptRoot 'New-SuspectExe.ps1')
$dir = Split-Path -Parent $exe
Write-Host "Test program: $exe (unsigned)"
try {
    $loader = Start-Process -FilePath $exe -ArgumentList @('respawn', "$Seconds", 'read', "`"$Target`"", "$Seconds") -WindowStyle Hidden -PassThru
    Write-Host ("[{0:HH:mm:ss.fff}] loader started, PID {1}" -f (Get-Date), $loader.Id)
    $seen = @{}
    for ($i = 0; $i -lt ($Seconds * 2); $i++) {
        Start-Sleep -Milliseconds 500
        $kids = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($loader.Id) AND Name='suspect.exe'" -ErrorAction SilentlyContinue)
        foreach ($k in $kids) { if (-not $seen.ContainsKey([int]$k.ProcessId)) { $seen[[int]$k.ProcessId] = 1; Write-Host ("[{0:HH:mm:ss.fff}] worker generation {1}: PID {2}" -f (Get-Date), $seen.Count, $k.ProcessId) } }
        if ($loader.HasExited) { Write-Host ("[{0:HH:mm:ss.fff}] loader is gone (exit code {1})" -f (Get-Date), $loader.ExitCode); break }
    }
    Start-Sleep -Seconds 2
    $left = @(Get-Process -Name suspect -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($dir, [StringComparison]::OrdinalIgnoreCase) })
    Write-Host ("Result: {0} worker generation(s) seen; {1} test process(es) still running." -f $seen.Count, $left.Count)
    if ($left.Count -eq 0 -and $seen.Count -le 1) { Write-Host 'PASS: the pair was stopped together, no respawn.' -ForegroundColor Green }
    elseif ($left.Count -gt 0) { Write-Host 'The pair is still running (Test mode, or SpyCut not installed / not Armed).' -ForegroundColor Yellow }
    else { Write-Host 'Stopped, but the worker was respawned before the loader died: check the report.' -ForegroundColor Yellow }
} finally {
    Get-Process -Name suspect -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($dir, [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force -ErrorAction SilentlyContinue
    if (-not $Keep) { Start-Sleep -Milliseconds 500; Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
}
