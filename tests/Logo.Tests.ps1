# The logo: geometry data and the icon generator. Writes only to $TestDrive.
$repo = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $repo 'src\Logo.psm1') -Force -DisableNameChecking

function Get-U16([byte[]]$b, [int]$o) { [BitConverter]::ToUInt16($b, $o) }
function Get-U32([byte[]]$b, [int]$o) { [BitConverter]::ToUInt32($b, $o) }
function Get-BE32([byte[]]$b, [int]$o) { ([int]$b[$o] -shl 24) -bor ([int]$b[$o + 1] -shl 16) -bor ([int]$b[$o + 2] -shl 8) -bor [int]$b[$o + 3] }

Describe 'Logo geometry' {
    $geo = Get-STLogoGeometry
    foreach ($variant in 'Regular', 'Small') {
        It "$variant`: both parts are closed, non-empty paths" {
            foreach ($part in 'Upper', 'Lower') {
                $segs = @($geo[$variant][$part])
                $segs.Count | Should BeGreaterThan 3
                $segs[0].Op | Should Be 'M'
                $segs[-1].Op | Should Be 'Z'
                $p = New-STLogoPath -Segments $segs
                try { $p.GetBounds().Width * $p.GetBounds().Height | Should BeGreaterThan 100 } finally { $p.Dispose() }
            }
        }
        It "$variant`: the parts do not touch (every point and control point is on its side of the cut)" {
            # Bezier curves lie inside the hull of their control points, so checking all points is enough.
            $gap = [double]$geo[$variant].Gap
            $eps = 0.001
            foreach ($s in @($geo[$variant].Upper)) { for ($i = 0; $i -lt @($s.P).Count; $i += 2) { ($s.P[$i + 1] + $s.P[$i] / 2) | Should Not BeGreaterThan (50 - $gap / 2 + $eps) } }
            foreach ($s in @($geo[$variant].Lower)) { for ($i = 0; $i -lt @($s.P).Count; $i += 2) { ($s.P[$i + 1] + $s.P[$i] / 2) | Should Not BeLessThan (50 + $gap / 2 - $eps) } }
        }
    }
    It 'keeps the reference cut: 6 units, and 8 in the small variant' {
        $geo.Regular.Gap | Should Be 6
        $geo.Small.Gap | Should Be 8
    }
    It 'uses no red anywhere' {
        (Get-Content -Raw (Join-Path $repo 'src\LogoGeometry.psd1')) | Should Not Match '(?i)E5484D'
        foreach ($f in Get-ChildItem (Join-Path $repo 'assets\logo') -Filter *.svg) { (Get-Content -Raw $f.FullName) | Should Not Match '(?i)E5484D' }
    }
    It 'keeps the cut at least 1.5 px wide in the small icons' {
        foreach ($s in 16, 20, 24) { (Get-STIconLayout -Size $s).GapPx | Should Not BeLessThan 1.5 }
    }
}

Describe 'Logo SVG sources' {
    It 'are plain paths without clipPath, mask, text or embedded images' {
        $files = @(Get-ChildItem (Join-Path $repo 'assets\logo') -Filter *.svg)
        $files.Count | Should Be 4
        foreach ($f in $files) {
            $t = Get-Content -Raw $f.FullName
            ([xml]$t).svg | Should Not BeNullOrEmpty
            $t | Should Not Match '(?i)<clipPath|<mask|<text|<image|href='
        }
    }
}

Describe 'Icon generator' {
    $bytes = New-STIconBytes
    $sizes = Get-STIconSizes
    It 'writes a valid ICONDIR with exactly the 8 sizes' {
        Get-U16 $bytes 0 | Should Be 0
        Get-U16 $bytes 2 | Should Be 1
        Get-U16 $bytes 4 | Should Be 8
        ($sizes -join ',') | Should Be '16,20,24,32,40,48,64,256'
        for ($i = 0; $i -lt 8; $i++) {
            $e = 6 + 16 * $i
            $dim = if ($bytes[$e] -eq 0) { 256 } else { [int]$bytes[$e] }
            $dim | Should Be $sizes[$i]
            $bytes[$e + 1] | Should Be $bytes[$e]
            Get-U16 $bytes ($e + 6) | Should Be 32
        }
    }
    It 'stores every image as a PNG with an alpha channel, of the size its entry says' {
        $sig = [byte[]](0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        for ($i = 0; $i -lt 8; $i++) {
            $e = 6 + 16 * $i
            $len = Get-U32 $bytes ($e + 8); $off = Get-U32 $bytes ($e + 12)
            ($off + $len) | Should Not BeGreaterThan $bytes.Length
            for ($k = 0; $k -lt 8; $k++) { $bytes[$off + $k] | Should Be $sig[$k] }
            Get-BE32 $bytes ($off + 16) | Should Be $sizes[$i]          # IHDR width
            Get-BE32 $bytes ($off + 20) | Should Be $sizes[$i]          # IHDR height
            $bytes[$off + 24] | Should Be 8                              # bit depth
            $bytes[$off + 25] | Should Be 6                              # colour type 6 = RGBA
        }
    }
    It 'leaves the corners transparent and draws the tile, paper and blue' {
        $bmp = New-STIconBitmap -Size 64
        try {
            $bmp.GetPixel(0, 0).A | Should Be 0
            $bmp.GetPixel(32, 4).ToArgb() | Should Be (ConvertTo-STColor '#141414').ToArgb()       # tile above the shield
            $bmp.GetPixel(32, 20).ToArgb() | Should Be (ConvertTo-STColor '#F4F4F2').ToArgb()      # upper part
            $bmp.GetPixel(32, 48).ToArgb() | Should Be (ConvertTo-STColor '#0090FF').ToArgb()      # lower part
        } finally { $bmp.Dispose() }
    }
    It 'loads as a Windows icon and is written outside the repository only' {
        $p = Save-STLogoIcon -Path (Join-Path $TestDrive 'spycut.ico')
        $ico = New-Object Drawing.Icon($p, 32, 32)
        try { $ico.Width | Should Be 32 } finally { $ico.Dispose() }
        { Save-STLogoIcon -Path (Join-Path $repo 'spycut.ico') } | Should Throw
        Test-Path (Join-Path $repo 'spycut.ico') | Should Be $false
        @(Get-ChildItem $repo -Recurse -Force -Include *.ico, *.png -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '\\\.git\\' }).Count | Should Be 0
    }
}
