<#
.SYNOPSIS
    Renders the SpyCut icon at every size on a light and a dark background, for a visual check.

.DESCRIPTION
    Writes PNG files to %TEMP%\spycut-logo-preview (never into the repository):
      icon-<size>.png            each icon image as stored in spycut.ico
      sheet-light.png / -dark    all sizes at 1:1 and enlarged 8x (nearest neighbour) on a
                                 light / dark taskbar-like background, plus the window header lockup
    Run with Windows PowerShell 5.1:  powershell -NoProfile -File tools\render-logo-preview.ps1
#>
[CmdletBinding()]
param([string]$OutDir = (Join-Path ([IO.Path]::GetTempPath()) 'spycut-logo-preview'))
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\src\Logo.psm1') -Force -DisableNameChecking

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path.TrimEnd('\') + '\'
$full = [IO.Path]::GetFullPath($OutDir).TrimEnd('\') + '\'
if ($full.StartsWith($repo, [StringComparison]::OrdinalIgnoreCase)) { throw "Write the preview outside the repository: $OutDir" }
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }

$sizes = Get-STIconSizes
$icons = @{}
foreach ($s in $sizes) {
    $icons[$s] = New-STIconBitmap -Size $s
    $icons[$s].Save((Join-Path $OutDir "icon-$s.png"), [Drawing.Imaging.ImageFormat]::Png)
    $l = Get-STIconLayout -Size $s
    '{0,4} px: {1,-7} scale {2:N3}  cut {3:N2} px' -f $s, $l.Variant, $l.Scale, $l.GapPx
}

foreach ($theme in @(@{ Name = 'light'; Bg = '#F3F3F3' }, @{ Name = 'dark'; Bg = '#202020' })) {
    $small = @($sizes | Where-Object { $_ -le 64 })
    $w = 40 + ($small | ForEach-Object { $_ * 8 + 24 } | Measure-Object -Sum).Sum + 256 + 24
    $h = 40 + 64 + 24 + 64 * 8 + 40 + 64
    $bmp = New-Object Drawing.Bitmap([int]$w, [int]$h)
    $g = [Drawing.Graphics]::FromImage($bmp)
    try {
        $g.Clear((ConvertTo-STColor $theme.Bg))
        $x = 20
        foreach ($s in $small) { $g.DrawImageUnscaled($icons[$s], $x, 20); $x += $s + 16 }
        $g.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::NearestNeighbor
        $g.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::Half
        $x = 20
        foreach ($s in $small) { $g.DrawImage($icons[$s], $x, 108, $s * 8, $s * 8); $x += $s * 8 + 24 }
        $g.DrawImageUnscaled($icons[256], $x, 108)
        if ($theme.Name -eq 'light') { [void](Write-STLogoLockup -Graphics $g -MarkPx 28 -X 20 -Y ($h - 52)) }
        else { Write-STLogoMark -Graphics $g -Size 28 -X 20 -Y ($h - 52) -OnDark }
        $out = Join-Path $OutDir "sheet-$($theme.Name).png"
        $bmp.Save($out, [Drawing.Imaging.ImageFormat]::Png)
        $out
    } finally { $g.Dispose(); $bmp.Dispose() }
}
foreach ($b in $icons.Values) { $b.Dispose() }
