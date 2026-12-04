# The sandbox traffic analyzer (tools\sandbox\NetCap.cs), fed with a synthetic pcapng (documentation
# address ranges only; no capture from a real machine).
$repo = Split-Path -Parent $PSScriptRoot
if (-not ('SpyCutSandbox.Analyzer' -as [type])) { Add-Type -Path (Join-Path $repo 'tools\sandbox\NetCap.cs') -ReferencedAssemblies System.Core }

function Get-BE16([int]$v) { ,[byte[]]@((($v -shr 8) -band 0xFF), ($v -band 0xFF)) }
function Get-BE32([long]$v) { ,[byte[]]@((($v -shr 24) -band 0xFF), (($v -shr 16) -band 0xFF), (($v -shr 8) -band 0xFF), ($v -band 0xFF)) }
function Get-LE32([long]$v) { ,[byte[]]@(($v -band 0xFF), (($v -shr 8) -band 0xFF), (($v -shr 16) -band 0xFF), (($v -shr 24) -band 0xFF)) }
function Get-IPBytes([string]$ip) { ,[Net.IPAddress]::Parse($ip).GetAddressBytes() }

function New-Frame([string]$Src, [string]$Dst, [int]$Proto, [int]$SPort, [int]$DPort, [long]$Seq, [int]$Flags, [byte[]]$Payload) {
    if (-not $Payload) { $Payload = [byte[]]@() }
    $l4 = New-Object Collections.Generic.List[byte]
    if ($Proto -eq 6) {
        $l4.AddRange((Get-BE16 $SPort)); $l4.AddRange((Get-BE16 $DPort)); $l4.AddRange((Get-BE32 $Seq)); $l4.AddRange((Get-BE32 0))
        $l4.Add(0x50); $l4.Add([byte]$Flags); $l4.AddRange((Get-BE16 65535)); $l4.AddRange([byte[]]@(0, 0, 0, 0))
    } else {
        $l4.AddRange((Get-BE16 $SPort)); $l4.AddRange((Get-BE16 $DPort)); $l4.AddRange((Get-BE16 (8 + $Payload.Length))); $l4.AddRange([byte[]]@(0, 0))
    }
    $l4.AddRange($Payload)
    $ip = New-Object Collections.Generic.List[byte]
    $ip.Add(0x45); $ip.Add(0); $ip.AddRange((Get-BE16 (20 + $l4.Count))); $ip.AddRange([byte[]]@(0, 1, 0x40, 0, 64, [byte]$Proto, 0, 0))
    $ip.AddRange((Get-IPBytes $Src)); $ip.AddRange((Get-IPBytes $Dst)); $ip.AddRange($l4)
    $eth = New-Object Collections.Generic.List[byte]
    $eth.AddRange((New-Object byte[] 12)); $eth.AddRange([byte[]]@(0x08, 0x00)); $eth.AddRange($ip)
    return ,$eth.ToArray()
}

function New-Pcapng([object[]]$Frames) {   # each: @{ Utc; Bytes }
    $b = New-Object Collections.Generic.List[byte]
    $b.AddRange((Get-LE32 0x0A0D0D0A)); $b.AddRange((Get-LE32 28)); $b.AddRange((Get-LE32 0x1A2B3C4D)); $b.AddRange([byte[]]@(1, 0, 0, 0))
    $b.AddRange([byte[]]@(0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF)); $b.AddRange((Get-LE32 28))
    $b.AddRange((Get-LE32 1)); $b.AddRange((Get-LE32 20)); $b.AddRange([byte[]]@(1, 0, 0, 0)); $b.AddRange((Get-LE32 0)); $b.AddRange((Get-LE32 20))
    $epoch = New-Object DateTime 1970, 1, 1, 0, 0, 0, ([DateTimeKind]::Utc)
    foreach ($f in $Frames) {
        $us = [long](($f.Utc - $epoch).Ticks / 10)
        $data = [byte[]]$f.Bytes; $pad = (4 - ($data.Length % 4)) % 4
        $len = 32 + $data.Length + $pad
        $b.AddRange((Get-LE32 6)); $b.AddRange((Get-LE32 $len)); $b.AddRange((Get-LE32 0))
        $b.AddRange((Get-LE32 ([long][math]::Floor($us / 4294967296)))); $b.AddRange((Get-LE32 ($us % 4294967296)))
        $b.AddRange((Get-LE32 $data.Length)); $b.AddRange((Get-LE32 $data.Length)); $b.AddRange($data)
        $b.AddRange((New-Object byte[] $pad)); $b.AddRange((Get-LE32 $len))
    }
    return ,$b.ToArray()
}

function New-ClientHello([string]$HostName) {
    $name = [Text.Encoding]::ASCII.GetBytes($HostName)
    $sni = New-Object Collections.Generic.List[byte]
    $sni.AddRange((Get-BE16 0)); $sni.AddRange((Get-BE16 ($name.Length + 5))); $sni.AddRange((Get-BE16 ($name.Length + 3))); $sni.Add(0); $sni.AddRange((Get-BE16 $name.Length)); $sni.AddRange($name)
    $body = New-Object Collections.Generic.List[byte]
    $body.AddRange([byte[]]@(3, 3)); $body.AddRange((New-Object byte[] 32)); $body.Add(0)
    $body.AddRange((Get-BE16 2)); $body.AddRange([byte[]]@(0x13, 0x01)); $body.AddRange([byte[]]@(1, 0))
    $body.AddRange((Get-BE16 $sni.Count)); $body.AddRange($sni)
    $hs = New-Object Collections.Generic.List[byte]
    $hs.Add(1); $hs.Add(0); $hs.AddRange((Get-BE16 $body.Count)); $hs.AddRange($body)
    $rec = New-Object Collections.Generic.List[byte]
    $rec.AddRange([byte[]]@(0x16, 3, 1)); $rec.AddRange((Get-BE16 $hs.Count)); $rec.AddRange($hs)
    return ,$rec.ToArray()
}
function New-AppData([int]$Size) { $r = New-Object Collections.Generic.List[byte]; $r.AddRange([byte[]]@(0x17, 3, 3)); $r.AddRange((Get-BE16 $Size)); $r.AddRange((New-Object byte[] $Size)); return ,$r.ToArray() }

function New-DnsAnswer([string]$Name, [string]$Ip) {
    $q = New-Object Collections.Generic.List[byte]
    foreach ($part in $Name.Split('.')) { $q.Add([byte]$part.Length); $q.AddRange([Text.Encoding]::ASCII.GetBytes($part)) }
    $q.Add(0)
    $m = New-Object Collections.Generic.List[byte]
    $m.AddRange([byte[]]@(0x12, 0x34, 0x81, 0x80)); $m.AddRange((Get-BE16 1)); $m.AddRange((Get-BE16 1)); $m.AddRange((Get-BE16 0)); $m.AddRange((Get-BE16 0))
    $m.AddRange($q); $m.AddRange((Get-BE16 1)); $m.AddRange((Get-BE16 1))
    $m.AddRange([byte[]]@(0xC0, 12)); $m.AddRange((Get-BE16 1)); $m.AddRange((Get-BE16 1)); $m.AddRange((Get-BE32 60)); $m.AddRange((Get-BE16 4)); $m.AddRange((Get-IPBytes $Ip))
    return ,$m.ToArray()
}

Describe 'Sandbox traffic analyzer' {
    $me = '192.0.2.10'; $c2 = '203.0.113.7'; $quic = '203.0.113.8'; $dnsSrv = '198.51.100.53'
    $t0 = [datetime]::UtcNow.AddMinutes(-5)
    $hello = New-ClientHello 'c.example.test'
    $app1 = New-AppData 2000
    $app2 = New-AppData 500
    $s0 = 1000; $s1 = $s0 + 1 + $hello.Length; $s2 = $s1 + $app1.Length
    $frames = @(
        @{ Utc = $t0; Bytes = (New-Frame $me $c2 6 50000 443 $s0 0x02 $null) }
        @{ Utc = $t0.AddMilliseconds(100); Bytes = (New-Frame $me $c2 6 50000 443 ($s0 + 1) 0x18 $hello) }
        @{ Utc = $t0.AddMilliseconds(150); Bytes = (New-Frame $me $c2 6 50000 443 ($s0 + 1) 0x18 $hello) }      # same packet seen twice by pktmon
        @{ Utc = $t0.AddMilliseconds(200); Bytes = (New-Frame $c2 $me 6 443 50000 7000 0x18 (New-Object byte[] 300)) }
        @{ Utc = $t0.AddMilliseconds(300); Bytes = (New-Frame $dnsSrv $me 17 53 53000 0 0 (New-DnsAnswer 'q.example.test' $quic)) }
        @{ Utc = $t0.AddMilliseconds(1000); Bytes = (New-Frame $me $c2 6 50000 443 $s1 0x18 $app1) }
        @{ Utc = $t0.AddMilliseconds(1600); Bytes = (New-Frame $me $c2 6 50000 443 $s1 0x18 $app1) }         # retransmission
        @{ Utc = $t0.AddMilliseconds(1700); Bytes = (New-Frame $me $quic 17 51000 443 0 0 (New-Object byte[] 100)) }
        @{ Utc = $t0.AddMilliseconds(3000); Bytes = (New-Frame $me $c2 6 50000 443 $s2 0x18 $app2) }         # after the lockdown
    )
    $pcap = Join-Path $TestDrive 'capture-0001.pcapng'
    [IO.File]::WriteAllBytes($pcap, (New-Pcapng $frames))
    $big = Join-Path $TestDrive 'Login Data'; $rnd = New-Object byte[] 32768; (New-Object Random 7).NextBytes($rnd); [IO.File]::WriteAllBytes($big, $rnd)
    $small = Join-Path $TestDrive 'Local State'; [IO.File]::WriteAllText($small, ('{"os_crypt":{"encrypted_key":"' + ('A' * 300) + '"}}'))

    $a = New-Object SpyCutSandbox.Analyzer
    [void]$a.LocalAddresses.Add($me)
    $a.AddPcap($pcap)
    $mk = { param($ms, $kind, $text) $m = New-Object SpyCutSandbox.Marker; $m.Utc = $t0.AddMilliseconds($ms); $m.Kind = $kind; $m.Text = $text; $m.Incident = 'SpyCut_ALERT_TEST'; $a.Markers.Add($m) }
    & $mk 500 'read' 'PID 4242 (sample.exe) read Login Data'
    & $mk 2000 'lockdown' 'lock down network: ok - firewall'
    $a.Files.Add($big); $a.Files.Add($small)
    $report = $a.Report()

    It 'reads every packet and drops the duplicate copy' {
        $a.Packets | Should Be 9
        $a.Duplicates | Should Be 1
        $a.Connections | Should Be 3      # TLS, QUIC, DNS
    }
    It 'names the server from the TLS ClientHello and from DNS' {
        $report | Should Match 'c\.example\.test'
        $report | Should Match 'q\.example\.test \(DNS\)'
    }
    It 'counts only what left between the first read and the lockdown, retransmissions once' {
        $report | Should Match 'TOTAL out in the window: 2,105 B  \(TLS application data 2,000 B\)'
    }
    It 'says which read files cannot have left in full' {
        $report | Should Match '(?s)Login Data\s+32,768 B on disk, ~[\d,]+ B compressed  ->  NO'
        $report | Should Match '(?s)Local State\s+[\d,]+ B on disk, ~[\d,]+ B compressed  ->  POSSIBLE'
    }
    It 'flags traffic that still left after the lockdown' {
        $report | Should Match 'outbound payload on the wire 505 B  -> LEAK AFTER THE CUT'
    }
    It 'marks the lockdown in the per-second timeline' {
        $report | Should Match '<<< \d\d:\d\d:\d\d\.\d{3} NETWORK LOCKED'
    }
    It 'reports a capture gap that falls inside the window' {
        $g = New-Object SpyCutSandbox.Gap; $g.FromUtc = $t0.AddMilliseconds(1200); $g.ToUtc = $t0.AddMilliseconds(1400)
        $a.Gaps.Add($g)
        $a.Report() | Should Match 'WARNING: capture gap .* falls inside this window'
    }
}
