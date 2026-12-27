<#
.SYNOPSIS
    Harmless simulator: reads an SSH private key into memory from powershell.exe, like a stealer's file grabber.
    The key is a new one that is made for this run and deleted at the end; your own keys are never opened.

.DESCRIPTION
    Run as your normal user while SpyCut is installed and your .ssh folder is watched (it must have existed at the last
    discovery; rediscover.ps1 looks again). Nothing is sent anywhere. Steps:
      1. ssh-keygen (Windows' own) makes the key "spycut-test-<random>" in your .ssh folder and reads it once.
         Expected: nothing.
      2. powershell.exe reads the public half. Expected: nothing.
      3. powershell.exe reads the private key. Expected in Test mode: a report naming powershell.exe and "SSH keys".
         In Learn and Armed mode this window is killed and the network is LOCKED DOWN; then delete the two
         "spycut-test-..." files yourself.
#>
param([int]$HoldSeconds = 5)
$ErrorActionPreference = 'Stop'
$gen = Join-Path ([Environment]::GetFolderPath('System')) 'OpenSSH\ssh-keygen.exe'
if (-not (Test-Path -LiteralPath $gen)) { throw "The Windows feature 'OpenSSH Client' is not installed." }
$dir = Join-Path $env:USERPROFILE '.ssh'
if (-not (Test-Path -LiteralPath $dir)) { throw "You have no .ssh folder, so there is nothing SpyCut could watch." }
$key = Join-Path $dir ('spycut-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
function Read-All([string]$Path) {
    $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try { $b = New-Object byte[] 4096; return $fs.Read($b, 0, $b.Length) } finally { $fs.Dispose() }
}
try {
    foreach ($a in "-q -t ed25519 -N `"`" -C spycut-test -f `"$key`"", "-y -f `"$key`"") {
        $p = Start-Process -FilePath $gen -ArgumentList $a -WindowStyle Hidden -Wait -PassThru
        if ($p.ExitCode) { throw "ssh-keygen failed ($($p.ExitCode))" }
    }
    Write-Host ("[{0:HH:mm:ss.fff}] ssh-keygen made and read a test key: no alert expected" -f (Get-Date))
    $n = Read-All "$key.pub"
    Write-Host ("[{0:HH:mm:ss.fff}] read {1} bytes of the public half: no alert expected" -f (Get-Date), $n)
    Start-Sleep -Seconds 3
    $n = Read-All $key
    Write-Host ("[{0:HH:mm:ss.fff}] read {1} bytes of the private key from PID {2}: alert expected" -f (Get-Date), $n, $PID)
    for ($i = 0; $i -lt $HoldSeconds; $i++) { Start-Sleep -Seconds 1; Write-Host ("[{0:HH:mm:ss.fff}] still alive" -f (Get-Date)) }
} finally {
    foreach ($f in $key, "$key.pub") { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }
}
