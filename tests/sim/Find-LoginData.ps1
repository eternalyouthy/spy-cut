<#
.SYNOPSIS
    Returns the current user's "Login Data" file of a Chromium browser, or $null.

.DESCRIPTION
    Used by the simulators. Looks at the "Default" profile first, then "Profile 1", "Profile 2", ...
    (people who added a second profile, or whose first profile was removed, have no Default one).
#>
param([ValidateSet('chrome', 'edge', 'brave')][string]$Browser = 'chrome')
$rel = @{ chrome = 'Google\Chrome\User Data'; edge = 'Microsoft\Edge\User Data'; brave = 'BraveSoftware\Brave-Browser\User Data' }[$Browser]
$ud = Join-Path $env:LOCALAPPDATA $rel
if (-not (Test-Path -LiteralPath $ud)) { return $null }
$dirs = @('Default') + @(Get-ChildItem -LiteralPath $ud -Directory -Filter 'Profile *' -ErrorAction SilentlyContinue |
    Sort-Object { $n = 0; [void][int]::TryParse(($_.Name -replace '^Profile ', ''), [ref]$n); $n } | ForEach-Object { $_.Name })
foreach ($d in $dirs) {
    $p = Join-Path $ud "$d\Login Data"
    if (Test-Path -LiteralPath $p) { return $p }
}
return $null
