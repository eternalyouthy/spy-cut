#Requires -Version 5.1
<#
    SpyCut - the logo, drawn from src\LogoGeometry.psd1 with System.Drawing.

    The repository holds no binaries: install.ps1 draws the application icon (spycut.ico) on the
    target machine, like it compiles SpyCut.Core.dll there. The icon is a rounded ink tile with the
    cut shield on it (paper on top, blue below), so it reads on light and dark taskbars alike.
    ICO = ICONDIR + one PNG per size (Windows Vista and later), written by hand.
#>
Set-StrictMode -Version 2.0
Add-Type -AssemblyName System.Drawing

$script:IconSizes = @(16, 20, 24, 32, 40, 48, 64, 256)
$script:Geometry = $null
$script:LogoSourceRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path     # never write generated files below this

function Get-STLogoGeometry {
    <# The geometry data (cached). Two variants: Regular, and Small (wider cut) for icons of 20 px and less. #>
    if (-not $script:Geometry) { $script:Geometry = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'LogoGeometry.psd1') }
    return $script:Geometry
}

function Get-STIconSizes { return $script:IconSizes }

function ConvertTo-STColor([string]$Hex) {
    $h = $Hex.TrimStart('#')
    return [Drawing.Color]::FromArgb(255, [Convert]::ToInt32($h.Substring(0, 2), 16), [Convert]::ToInt32($h.Substring(2, 2), 16), [Convert]::ToInt32($h.Substring(4, 2), 16))
}

function New-STLogoPath {
    <# GraphicsPath of one part (Upper / Lower), mapped by x' = X + x * Scale, y' = Y + y * Scale. #>
    param([Parameter(Mandatory)][object[]]$Segments, [double]$Scale = 1, [double]$X = 0, [double]$Y = 0)
    $p = New-Object Drawing.Drawing2D.GraphicsPath
    $pt = { param($i, $a) New-Object Drawing.PointF([single]($X + $a[$i] * $Scale), [single]($Y + $a[$i + 1] * $Scale)) }
    $cur = $null
    foreach ($s in $Segments) {
        $a = @($s.P)
        switch ($s.Op) {
            'M' { $p.StartFigure(); $cur = & $pt 0 $a }
            'L' { $n = & $pt 0 $a; $p.AddLine($cur, $n); $cur = $n }
            'C' { $c1 = & $pt 0 $a; $c2 = & $pt 2 $a; $n = & $pt 4 $a; $p.AddBezier($cur, $c1, $c2, $n); $cur = $n }
            'Z' { $p.CloseFigure() }
            default { throw "unknown logo path op '$($s.Op)'" }
        }
    }
    return $p
}

function Get-STIconLayout {
    <#
        Where the shield goes in a Size x Size icon: margin ~12 %, and the shield's width rounded down
        to whole pixels and its left and top edges put on the pixel grid, so the straight sides stay
        crisp at 16-24 px. Icons of 20 px and less use the Small geometry (8-unit cut instead of 6).
    #>
    param([Parameter(Mandatory)][int]$Size)
    $variant = if ($Size -le 20) { 'Small' } else { 'Regular' }
    $inner = $Size * (1 - 2 * 0.12)
    $s = $inner / 54.0                                  # shield is 46 x 54 units (x 9..55, y 5..59)
    $w = [math]::Floor(46 * $s)
    if ($w -ge 1) { $s = $w / 46.0 }
    $x = [math]::Round(($Size - 46 * $s) / 2) - 9 * $s
    $y = [math]::Round(($Size - 54 * $s) / 2) - 5 * $s
    $gap = (Get-STLogoGeometry)[$variant].Gap
    [pscustomobject]@{ Size = $Size; Variant = $variant; Scale = $s; X = $x; Y = $y; GapPx = $gap * $s; Radius = $Size * 0.22 }
}

function New-STRoundedRectPath([single]$X, [single]$Y, [single]$W, [single]$H, [single]$R) {
    $p = New-Object Drawing.Drawing2D.GraphicsPath
    $d = 2 * $R
    $p.AddArc($X, $Y, $d, $d, 180, 90); $p.AddArc($X + $W - $d, $Y, $d, $d, 270, 90)
    $p.AddArc($X + $W - $d, $Y + $H - $d, $d, $d, 0, 90); $p.AddArc($X, $Y + $H - $d, $d, $d, 90, 90)
    $p.CloseFigure()
    return $p
}

function Set-STGraphicsQuality($G) {
    $G.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $G.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $G.CompositingQuality = [Drawing.Drawing2D.CompositingQuality]::HighQuality
}

function Write-STLogoMark {
    <# Draws the mark (no tile) on a Graphics: the shield fills Size x Size units' box at (X, Y). OnDark = paper on top. #>
    param([Parameter(Mandatory)]$Graphics, [Parameter(Mandatory)][double]$Size, [double]$X = 0, [double]$Y = 0, [switch]$OnDark, [ValidateSet('Regular', 'Small')][string]$Variant = 'Regular')
    $geo = Get-STLogoGeometry
    $s = $Size / 64.0
    $top = if ($OnDark) { $geo.Colors.Paper } else { $geo.Colors.Ink }
    foreach ($part in @(@('Upper', $top), @('Lower', $geo.Colors.Accent))) {
        $p = New-STLogoPath -Segments $geo[$Variant][$part[0]] -Scale $s -X $X -Y $Y
        $b = New-Object Drawing.SolidBrush (ConvertTo-STColor $part[1])
        try { $Graphics.FillPath($b, $p) } finally { $b.Dispose(); $p.Dispose() }
    }
}

function New-STIconBitmap {
    <# One icon image: transparent canvas, rounded ink tile, the shield (paper top, blue bottom). 32-bit ARGB. #>
    param([Parameter(Mandatory)][int]$Size)
    $geo = Get-STLogoGeometry
    $l = Get-STIconLayout -Size $Size
    $bmp = New-Object Drawing.Bitmap($Size, $Size, [Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [Drawing.Graphics]::FromImage($bmp)
    try {
        Set-STGraphicsQuality $g
        $g.Clear([Drawing.Color]::Transparent)
        $tile = New-STRoundedRectPath 0 0 $Size $Size $l.Radius
        $b = New-Object Drawing.SolidBrush (ConvertTo-STColor $geo.Colors.Ink)
        try { $g.FillPath($b, $tile) } finally { $b.Dispose(); $tile.Dispose() }
        foreach ($part in @(@('Upper', $geo.Colors.Paper), @('Lower', $geo.Colors.Accent))) {
            $p = New-STLogoPath -Segments $geo[$l.Variant][$part[0]] -Scale $l.Scale -X $l.X -Y $l.Y
            $b = New-Object Drawing.SolidBrush (ConvertTo-STColor $part[1])
            try { $g.FillPath($b, $p) } finally { $b.Dispose(); $p.Dispose() }
        }
    } finally { $g.Dispose() }
    return $bmp
}

function ConvertTo-STPngBytes($Bitmap) {
    $ms = New-Object IO.MemoryStream
    try { $Bitmap.Save($ms, [Drawing.Imaging.ImageFormat]::Png); return , $ms.ToArray() } finally { $ms.Dispose() }
}

function New-STIconBytes {
    <# The .ico file in memory: ICONDIR, one 16-byte entry per size, then the PNG images. #>
    param([int[]]$Sizes = $script:IconSizes)
    $images = @()
    foreach ($sz in $Sizes) {
        $bmp = New-STIconBitmap -Size $sz
        try { $images += , (ConvertTo-STPngBytes $bmp) } finally { $bmp.Dispose() }
    }
    $ms = New-Object IO.MemoryStream
    $w = New-Object IO.BinaryWriter($ms)
    try {
        $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$Sizes.Count)      # reserved, type 1 = icon, count
        $offset = 6 + 16 * $Sizes.Count
        for ($i = 0; $i -lt $Sizes.Count; $i++) {
            $dim = if ($Sizes[$i] -ge 256) { 0 } else { $Sizes[$i] }                    # 0 means 256
            $w.Write([byte]$dim); $w.Write([byte]$dim); $w.Write([byte]0); $w.Write([byte]0)
            $w.Write([uint16]1); $w.Write([uint16]32)                                    # planes, bits per pixel
            $w.Write([uint32]$images[$i].Length); $w.Write([uint32]$offset)
            $offset += $images[$i].Length
        }
        foreach ($img in $images) { $w.Write([byte[]]$img) }
        $w.Flush()
        return , $ms.ToArray()
    } finally { $w.Dispose(); $ms.Dispose() }
}

function Save-STLogoIcon {
    <#
        Writes the icon (temp file + rename). Generated files never go into the code folder (a git
        checkout): the installer writes it into the protected install folder.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $full = [IO.Path]::GetFullPath($Path)
    $src = $script:LogoSourceRoot.TrimEnd('\') + '\'
    if ($full.StartsWith($src, [StringComparison]::OrdinalIgnoreCase)) { throw "Refusing to write the icon under the code folder: $full" }
    $bytes = New-STIconBytes
    $tmp = "$full.tmp"
    [IO.File]::WriteAllBytes($tmp, $bytes)
    if ([IO.File]::Exists($full)) { [IO.File]::Delete($full) }
    [IO.File]::Move($tmp, $full)
    return $full
}

function Get-STLockupFontFamily {
    <# Space Grotesk if it is installed (never installed by SpyCut), else Segoe UI Semibold. #>
    $fc = New-Object Drawing.Text.InstalledFontCollection
    try {
        foreach ($n in 'Space Grotesk SemiBold', 'Space Grotesk', 'Segoe UI Semibold', 'Segoe UI') {
            if (@($fc.Families | Where-Object { $_.Name -eq $n }).Count) { return $n }
        }
    } finally { $fc.Dispose() }
    return [Drawing.FontFamily]::GenericSansSerif.Name
}

function Write-STLogoLockup {
    <# Mark + "SpyCut" for a window header, MarkPx tall, at (X, Y) on a light background. Returns the drawn width. #>
    param([Parameter(Mandatory)]$Graphics, [Parameter(Mandatory)][double]$MarkPx, [double]$X = 0, [double]$Y = 0, [string]$FontFamily = (Get-STLockupFontFamily))
    $geo = Get-STLogoGeometry
    Set-STGraphicsQuality $Graphics
    $Graphics.TextRenderingHint = [Drawing.Text.TextRenderingHint]::AntiAliasGridFit
    Write-STLogoMark -Graphics $Graphics -Size $MarkPx -X $X -Y $Y
    $style = if ($FontFamily -like '*Semibold*' -or $FontFamily -like '*SemiBold*') { [Drawing.FontStyle]::Regular } else { [Drawing.FontStyle]::Bold }
    $font = New-Object Drawing.Font($FontFamily, [single]($MarkPx * 0.56), $style, [Drawing.GraphicsUnit]::Pixel)
    $brush = New-Object Drawing.SolidBrush (ConvertTo-STColor $geo.Colors.Ink)
    try {
        $fmt = [Drawing.StringFormat]::GenericTypographic
        $sz = $Graphics.MeasureString('SpyCut', $font, 1000, $fmt)
        $tx = $X + $MarkPx * 1.15
        $ty = $Y + ($MarkPx - $sz.Height) / 2
        $Graphics.DrawString('SpyCut', $font, $brush, [single]$tx, [single]$ty, $fmt)
        return ($tx - $X) + $sz.Width
    } finally { $font.Dispose(); $brush.Dispose() }
}

Export-ModuleMember -Function Get-STLogoGeometry, Get-STIconSizes, Get-STIconLayout, New-STLogoPath, New-STIconBitmap, New-STIconBytes,
    Save-STLogoIcon, Write-STLogoMark, Write-STLogoLockup, Get-STLockupFontFamily, ConvertTo-STColor
