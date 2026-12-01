<#
.SYNOPSIS
    Harmless simulator: reads Telegram Desktop's key file (tdata\key_datas) into memory from
    powershell.exe, like a stealer's Telegram module. Nothing is written or sent anywhere.

.DESCRIPTION
    Run as your normal user while StealerTrap is installed. Uses the installer location
    (%APPDATA%\Telegram Desktop) unless -TdataPath points to a portable install's tdata folder.
    Expected: an alert report naming powershell.exe and Telegram Desktop.
#>
param([string]$TdataPath = (Join-Path $env:APPDATA 'Telegram Desktop\tdata'), [int]$HoldSeconds = 5)
$ErrorActionPreference = 'Stop'
$key = Join-Path $TdataPath 'key_datas'
if (-not (Test-Path -LiteralPath $key)) { throw "No Telegram key file at the given tdata path." }
$t0 = Get-Date
$fs = [IO.File]::Open($key, 'Open', 'Read', 'ReadWrite, Delete')
try { $buf = New-Object byte[] 4096; $n = $fs.Read($buf, 0, $buf.Length) } finally { $fs.Dispose() }
Write-Host ("[{0:HH:mm:ss.fff}] read {1} bytes of key_datas from PID {2}" -f $t0, $n, $PID)
for ($i = 0; $i -lt $HoldSeconds; $i++) { Start-Sleep -Seconds 1; Write-Host ("[{0:HH:mm:ss.fff}] still alive" -f (Get-Date)) }
