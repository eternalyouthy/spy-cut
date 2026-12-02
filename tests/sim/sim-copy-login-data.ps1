<#
.SYNOPSIS
    Harmless simulator: behaves like a stealer's first step by copying a browser's "Login Data"
    (and "Local State") to a temporary folder from powershell.exe, which is not whitelisted.

.DESCRIPTION
    Run it as your normal user (not elevated) while SpyCut is installed. Nothing leaves the
    machine: the copies go to a fresh folder under %TEMP% and are deleted at the end (unless
    -Keep). The script prints the time of the read so you can compare it with the report.
    Expected in Test mode: a report (open the 'SpyCut reports' shortcut on your Desktop) naming powershell.exe, and a message box.
    Expected in ARMED mode: this PowerShell window is killed within a second and the network is
    LOCKED DOWN (restore it with emergency-restore.cmd). powershell.exe is signed, so it is never
    quarantined. Run it from a separate PowerShell window you do not mind losing.

.PARAMETER Browser
    chrome (default), edge or brave.
.PARAMETER HoldSeconds
    Keep the process alive this long after the read (Armed mode kills it before that).
#>
param([ValidateSet('chrome', 'edge', 'brave')][string]$Browser = 'chrome', [int]$HoldSeconds = 5, [switch]$Keep)
$ErrorActionPreference = 'Stop'
$rel = @{ chrome = 'Google\Chrome\User Data'; edge = 'Microsoft\Edge\User Data'; brave = 'BraveSoftware\Brave-Browser\User Data' }[$Browser]
$ud = Join-Path $env:LOCALAPPDATA $rel
$src = & (Join-Path $PSScriptRoot 'Find-LoginData.ps1') -Browser $Browser          # Default, then Profile 1, 2, ...
if (-not $src) { throw "No $Browser profile with Login Data for this user." }
Write-Host "Using $src"

$dst = Join-Path ([IO.Path]::GetTempPath()) ('st-sim-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $dst | Out-Null
try {
    $t0 = Get-Date
    # FileShare.ReadWrite: the browser keeps the database open.
    foreach ($f in @((Join-Path $ud 'Local State'), $src)) {
        $in = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite, Delete')
        try { $out = [IO.File]::Create((Join-Path $dst ([IO.Path]::GetFileName($f)))); try { $in.CopyTo($out) } finally { $out.Dispose() } }
        finally { $in.Dispose() }
    }
    Write-Host ("[{0:HH:mm:ss.fff}] copied Local State + Login Data from PID {1} ({2})" -f $t0, $PID, (Get-Process -Id $PID).Path)
    for ($i = 0; $i -lt $HoldSeconds; $i++) { Start-Sleep -Seconds 1; Write-Host ("[{0:HH:mm:ss.fff}] still alive" -f (Get-Date)) }
} finally {
    if (-not $Keep) { Remove-Item -LiteralPath $dst -Recurse -Force -ErrorAction SilentlyContinue }
}
