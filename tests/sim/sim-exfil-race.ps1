<#
.SYNOPSIS
    Exfiltration race test: how many bytes get out between a stealer's read and SpyCut's
    kill / network block? Harmless: only dummy bytes (zeros) are ever sent, and only to a sink on
    your own LAN or a second VM. Never to the internet.

.DESCRIPTION
    Two parts:

    1. On a SECOND machine on the same LAN (or a second VM), start the sink:
           powershell -ExecutionPolicy Bypass -File .\sim-exfil-race.ps1 -Listen [-Port 47123]
       It accepts any number of connections at once and prints, per connection, the bytes
       received in total and after the READ marker, and when the last byte arrived.

    2. On the machine with SpyCut (Armed mode), as the normal user, in a window you do not mind
       losing:
           powershell -ExecutionPolicy Bypass -File .\sim-exfil-race.ps1 -Sink <LAN address> [-Mode Read]
       Modes:
         Read      connect first, then read Chrome's Login Data (into memory, never sent), send a READ
                   marker with the time, then stream dummy bytes as fast as possible.
         Child     a child process holds the socket and streams; this process does the read. Shows
                   whether killing the tree also stops the child's upload.
         Stream    only stream dummy bytes, no read: start this first in another window as a
                   "bystander", then run Read. Shows whether enabling the block rule cuts already
                   established connections of OTHER processes.

    The sink's clock and this machine's clock differ, so compare bytes, not times, unless both
    are synced (w32tm). The SpyCut report has the exact kill and lockdown times.

    The -Sink address must be private (10/8, 172.16/12, 192.168/16, link-local, fc00::/7) or loopback
    (loopback is never blocked by Windows Firewall, so it only tests the kill). Public addresses are refused.
#>
[CmdletBinding(DefaultParameterSetName = 'Client')]
param(
    [Parameter(ParameterSetName = 'Sink', Mandatory)][switch]$Listen,
    [Parameter(ParameterSetName = 'Client', Mandatory)][string]$Sink,
    [ValidateRange(1024, 65535)][int]$Port = 47123,
    [Parameter(ParameterSetName = 'Client')][ValidateSet('Read', 'Child', 'Stream')][string]$Mode = 'Read',
    [Parameter(ParameterSetName = 'Client')][ValidateSet('chrome', 'edge', 'brave')][string]$Browser = 'chrome',
    [Parameter(ParameterSetName = 'Client')][int]$Seconds = 30
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Test-LocalAddress {
    <# Pure: true for loopback, RFC 1918, link-local and unique-local addresses. #>
    param([Parameter(Mandatory)][Net.IPAddress]$Address)
    if ([Net.IPAddress]::IsLoopback($Address)) { return $true }
    if ($Address.AddressFamily -eq 'InterNetworkV6') {
        if ($Address.IsIPv6LinkLocal) { return $true }
        $b = $Address.GetAddressBytes()
        if ($Address.IsIPv4MappedToIPv6) { return Test-LocalAddress $Address.MapToIPv4() }
        return (($b[0] -band 0xFE) -eq 0xFC)                         # fc00::/7
    }
    $b = $Address.GetAddressBytes()
    return ($b[0] -eq 10) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254)
}

function Resolve-SinkAddress([string]$Name) {
    $ips = @()
    $ip = $null
    if ([Net.IPAddress]::TryParse($Name, [ref]$ip)) { $ips = @($ip) } else { $ips = @([Net.Dns]::GetHostAddresses($Name)) }
    if (-not $ips.Count) { throw "cannot resolve $Name" }
    foreach ($a in $ips) { if (-not (Test-LocalAddress $a)) { throw "Refusing: $a is not a LAN / loopback address. The sink must be on your own network." } }
    return $ips[0]
}

if ($MyInvocation.InvocationName -eq '.') { return }      # dot-sourced by tests

# ------------------------------------------------------------------ sink
if ($Listen) {
    $l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::IPv6Any, $Port)
    $l.Server.DualMode = $true
    $l.Start()
    Write-Host "Sink listening on port $Port (Ctrl+C to stop). Allow it in this machine's firewall if needed."
    $conns = New-Object Collections.Generic.List[object]
    $buf = New-Object byte[] 65536
    while ($true) {
        while ($l.Pending()) {
            $c = $l.AcceptTcpClient()
            $conns.Add([pscustomobject]@{ Client = $c; Stream = $c.GetStream(); From = [string]$c.Client.RemoteEndPoint; Header = ''; Label = '?'
                                          Total = 0L; AfterRead = 0L; ReadSeen = $false; Last = $null; Open = $true })
            Write-Host "$((Get-Date).ToString('HH:mm:ss.fff'))  connection from $($c.Client.RemoteEndPoint)"
        }
        foreach ($x in $conns) {
            if (-not $x.Open) { continue }
            try {
                while ($x.Client.Available -gt 0) {
                    $n = $x.Stream.Read($buf, 0, $buf.Length)
                    if ($n -le 0) { break }
                    $x.Total += $n; $x.Last = Get-Date
                    if ($x.Header.Length -lt 200) {
                        $before = $x.Header.Length
                        $x.Header += [Text.Encoding]::ASCII.GetString($buf, 0, [math]::Min($n, 200))
                        if ($x.Header -match 'SPYCUT-SIM (\w+)') { $x.Label = $Matches[1] }
                        $mr = [regex]::Match($x.Header, 'READ (\d+)\n')
                        if (-not $x.ReadSeen -and $mr.Success) {
                            # Count what followed the READ line in this same chunk (the upload starts right after it).
                            $x.ReadSeen = $true
                            $x.AfterRead = [math]::Max(0, $n - (($mr.Index + $mr.Length) - $before))
                            continue
                        }
                    }
                    if ($x.ReadSeen) { $x.AfterRead += $n }
                }
                $closed = $x.Client.Client.Poll(0, 'SelectRead') -and $x.Client.Available -eq 0
                if ($closed) { throw 'closed' }
            } catch {
                $x.Open = $false
                Write-Host ("{0}  {1} [{2}] ended: {3:N0} bytes total, {4:N0} bytes after the READ marker, last byte at {5}" -f
                    (Get-Date).ToString('HH:mm:ss.fff'), $x.From, $x.Label, $x.Total, $x.AfterRead, $(if ($x.Last) { $x.Last.ToString('HH:mm:ss.fff') } else { '-' })) -ForegroundColor Cyan
                try { $x.Client.Close() } catch { }
            }
        }
        # A connection that just goes silent (blocked by a firewall, no FIN/RST) is reported after 10 s.
        foreach ($x in $conns) {
            if ($x.Open -and $x.Last -and ((Get-Date) - $x.Last).TotalSeconds -gt 10) {
                $x.Open = $false
                Write-Host ("{0}  {1} [{2}] silent for 10 s: {3:N0} bytes total, {4:N0} after READ, last byte at {5}" -f
                    (Get-Date).ToString('HH:mm:ss.fff'), $x.From, $x.Label, $x.Total, $x.AfterRead, $x.Last.ToString('HH:mm:ss.fff')) -ForegroundColor Cyan
                try { $x.Client.Close() } catch { }
            }
        }
        Start-Sleep -Milliseconds 1
    }
}

# ------------------------------------------------------------------ client
$addr = Resolve-SinkAddress $Sink
if ([Net.IPAddress]::IsLoopback($addr)) { Write-Host 'Note: loopback is never blocked by Windows Firewall; this only measures the kill.' -ForegroundColor Yellow }

function Send-Stream($Stream, [int]$Sec) {
    $zeros = New-Object byte[] 65536
    $sent = 0L; $sw = [Diagnostics.Stopwatch]::StartNew()
    try { while ($sw.Elapsed.TotalSeconds -lt $Sec) { $Stream.Write($zeros, 0, $zeros.Length); $sent += $zeros.Length } }
    catch { Write-Host "stream stopped after $sent bytes: $($_.Exception.Message)" }
    return $sent
}

$c = New-Object Net.Sockets.TcpClient($addr.AddressFamily)
$c.NoDelay = $true
$c.Connect($addr, $Port)
$s = $c.GetStream()
$hello = [Text.Encoding]::ASCII.GetBytes("SPYCUT-SIM $Mode $PID`n")
$s.Write($hello, 0, $hello.Length)
Write-Host "connected to ${addr}:$Port as $Mode (PID $PID)"

if ($Mode -eq 'Stream') {
    $n = Send-Stream $s $Seconds
    Write-Host "bystander sent $n bytes"
    $c.Close(); return
}

if ($Mode -eq 'Child') {
    $c.Close()
    $ps = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
    $child = Start-Process -FilePath $ps -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Sink', $Sink, '-Port', $Port, '-Mode', 'Stream', '-Seconds', $Seconds) -PassThru -WindowStyle Minimized
    Write-Host "child PID $($child.Id) streams; reading in 2 s"
    Start-Sleep -Seconds 2
}

$rel = @{ chrome = 'Google\Chrome\User Data'; edge = 'Microsoft\Edge\User Data'; brave = 'BraveSoftware\Brave-Browser\User Data' }[$Browser]
$src = Join-Path $env:LOCALAPPDATA "$rel\Default\Login Data"
if (-not (Test-Path -LiteralPath $src)) { throw "No $Browser Login Data for this user." }
$fs = New-Object IO.FileStream($src, 'Open', 'Read', 'ReadWrite, Delete')
try { $b = New-Object byte[] 4096; [void]$fs.Read($b, 0, $b.Length) } finally { $fs.Dispose() }     # read, keep nothing
$t = [datetime]::UtcNow
Write-Host "READ at $($t.ToLocalTime().ToString('HH:mm:ss.fff'))"
if ($Mode -eq 'Read') {
    $m = [Text.Encoding]::ASCII.GetBytes("READ $($t.Ticks)`n")
    $s.Write($m, 0, $m.Length)
    $n = Send-Stream $s $Seconds
    Write-Host "sent $n bytes after the read (not killed?)"
    $c.Close()
} else {
    Start-Sleep -Seconds $Seconds
}
