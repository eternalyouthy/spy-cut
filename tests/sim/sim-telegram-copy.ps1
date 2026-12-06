<#
.SYNOPSIS
    Harmless simulator: a program started on a COPY of your Telegram Desktop session, the way a thief
    uses a copied tdata. Copies only the key file (tdata\key_datas, no account data) into a temp
    folder, puts a harmless test program named Telegram.exe next to it (portable mode) and starts it
    for a few seconds. The real Telegram is never started, nothing is sent anywhere, and the temp
    folder is deleted at the end.

.DESCRIPTION
    Use Test mode (install.ps1 -Mode Test): the copy step itself reads your key file from
    powershell.exe, which is a credential read in its own right; in Armed mode that first alert
    already kills this script and blocks the network.
    Expected, in Test mode: two reports. First "powershell.exe read Telegram Desktop: tdata ...",
    then "... was started on a COPY of your Telegram session ... in '<temp folder>'".
    -Workdir starts the test program from its own folder with "-workdir <copy>" instead, as when
    the real Telegram.exe is pointed at a copy.
#>
param([string]$TdataPath = (Join-Path $env:APPDATA 'Telegram Desktop\tdata'), [int]$RunSeconds = 15, [switch]$Workdir)
$ErrorActionPreference = 'Stop'
$key = Join-Path $TdataPath 'key_datas'
if (-not (Test-Path -LiteralPath $key)) { throw 'No Telegram key file at the given tdata path.' }
$top = Join-Path ([IO.Path]::GetTempPath()) ('st-sim-tg-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
try {
    $copy = Join-Path $top 'copy'
    New-Item -ItemType Directory -Path (Join-Path $copy 'tdata') -Force | Out-Null
    Copy-Item -LiteralPath $key -Destination (Join-Path $copy 'tdata\key_datas')
    $exe = & (Join-Path $PSScriptRoot 'New-SuspectExe.ps1') -Directory (Join-Path $top 'bin')
    if ($Workdir) {
        $tg = Join-Path $top 'bin\Telegram.exe'
        Copy-Item -LiteralPath $exe -Destination $tg
        $arguments = "sleep $RunSeconds -workdir `"$copy`""          # the test program reads its mode first; Telegram takes options in any order
    } else {
        $tg = Join-Path $copy 'Telegram.exe'
        Copy-Item -LiteralPath $exe -Destination $tg
        $arguments = "sleep $RunSeconds"
    }
    $psi = New-Object Diagnostics.ProcessStartInfo($tg, $arguments); $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $p = [Diagnostics.Process]::Start($psi)
    Write-Host ("[{0:HH:mm:ss.fff}] started {1} (PID {2}) on the copy in {3}" -f (Get-Date), $tg, $p.Id, $copy)
    if ($p.WaitForExit(($RunSeconds + 10) * 1000)) { Write-Host ("[{0:HH:mm:ss.fff}] it exited (code {1})" -f (Get-Date), $p.ExitCode) }
    else { $p.Kill(); Write-Host 'still running at the end; stopped it' }
} finally {
    Start-Sleep -Seconds 1
    Remove-Item -LiteralPath $top -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $top) { Write-Host "Could not delete $top (a file is in use or quarantined); delete it by hand." -ForegroundColor Yellow }
    else { Write-Host 'Temp folder with the copied key file deleted.' }
}
