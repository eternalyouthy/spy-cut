<#
.SYNOPSIS
    Harmless simulator: Chrome on a COPY of your profile with a debugging port, the way current stealers get at cookies
    (Chrome 136 and later refuse debugging on the real profile). Copies only "Local State" (the key file, no passwords or
    cookies), starts Chrome invisibly on the copy, asks its local debugging port for the version and deletes the copy.
    Nothing is sent anywhere: the only connection goes to 127.0.0.1.

.DESCRIPTION
    Use Test mode (install.ps1 -Mode Test): the copy step reads your key file from powershell.exe, which is an alert of its
    own; in Armed mode that first alert already kills this script and blocks the network.
    Expected, in Test mode: a report "powershell.exe read Google Chrome ...", then one about a browser started on a copy
    of your profile. The two name each other.
#>
param([string]$UserData = (Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data'), [string]$Browser, [int]$Port = 9333, [int]$RunSeconds = 8)
$ErrorActionPreference = 'Stop'
if (-not $Browser) { $Browser = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe", "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1 }
if (-not $Browser) { throw 'Chrome not found. Use -Browser <path> and -UserData <folder> for another Chromium browser.' }
$src = Join-Path $UserData 'Local State'
if (-not (Test-Path -LiteralPath $src)) { throw 'No "Local State" in the given User Data folder.' }
$copy = Join-Path ([IO.Path]::GetTempPath()) ('st-sim-br-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$p = $null
try {
    New-Item -ItemType Directory -Path $copy | Out-Null
    Copy-Item -LiteralPath $src -Destination (Join-Path $copy 'Local State')
    $p = Start-Process -FilePath $Browser -ArgumentList "--user-data-dir=`"$copy`"", '--headless', "--remote-debugging-port=$Port", 'about:blank' -PassThru
    Write-Host ("[{0:HH:mm:ss.fff}] started the browser (PID {1}) on the copy in {2}" -f (Get-Date), $p.Id, $copy)
    $end = (Get-Date).AddSeconds($RunSeconds); $seen = $false
    while ((Get-Date) -lt $end) {
        if (-not $seen) { try { $v = (New-Object Net.WebClient).DownloadString("http://127.0.0.1:$Port/json/version") | ConvertFrom-Json; $seen = $true; Write-Host "the debugging port answers: $($v.Browser)" } catch { } }
        Start-Sleep -Milliseconds 300
    }
    if ($p.HasExited) { Write-Host 'the browser was stopped' }
} finally {
    if ($p -and -not $p.HasExited) { $null = & "$env:SystemRoot\System32\taskkill.exe" /PID $p.Id /T /F 2>&1 }
    Start-Sleep -Seconds 1
    if (Test-Path -LiteralPath $copy) { Remove-Item -LiteralPath $copy -Recurse -Force -ErrorAction SilentlyContinue }
}
