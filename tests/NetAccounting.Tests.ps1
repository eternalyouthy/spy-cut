# Network accounting ("did anything leak?", D61): the ring, the split around the read, the offender's process
# tree, the event parsers, the verdict and the report text. Synthetic events only: no trace session, no network.
# The block marked E2E (elevated AND SPYCUT_E2E=1, as in CI) runs a real session under a name of its own.
$repo = Split-Path -Parent $PSScriptRoot
foreach ($m in 'Common', 'Response') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
Import-STCore
$e2e = (Test-STAdmin) -and ($env:SPYCUT_E2E -eq '1')
$t0 = [datetime]::UtcNow

function New-Key([int]$ProcId, [string]$Address = '203.0.113.5', [int]$Port = 443, [bool]$Udp = $false) { return [SpyCut.Core.FlowKey]::From($ProcId, $Udp, [Net.IPAddress]$Address, $Port) }
Describe 'Who talked to a port of this PC itself' {
    It 'names the process and the port, also after it has gone' {
        $r = New-Object SpyCut.Core.NetRing; $t = [datetime]::UtcNow
        $r.AddSend((New-Key 100 '127.0.0.1' 9222), 200, $t); $r.AddSend((New-Key 101 '::1' 9222), 200, $t); $r.AddSend((New-Key 102), 200, $t)
        $r.AddSend((New-Key 103 '127.0.0.1' 9222 $true), 200, $t); $r.AddSend((New-Key 104 '127.0.0.1' 9222), 200, $t.AddSeconds(-30))
        $c = @($r.LocalClients($t.AddSeconds(-10)) | Sort-Object Pid)
        (@($c | ForEach-Object { "$($_.Pid) $($_.Remote) $($_.RemotePort) $($_.State)" }) -join '; ') | Should Be '100 127.0.0.1 9222 ESTABLISHED; 101 ::1 9222 ESTABLISHED'
    }
}

function New-Tree([int[]]$Ids) {
    $l = New-Object 'Collections.Generic.List[SpyCut.Core.LeakMember]'
    foreach ($i in $Ids) { $m = New-Object SpyCut.Core.LeakMember; $m.Pid = $i; $l.Add($m) }
    return , $l
}
function Get-Extract($Ring, [int[]]$Ids, [datetime]$Read, $Kill = $null, $Block = $null, $Until = $null) {
    if (-not $Until) { $Until = $Read.AddSeconds(30) }
    return $Ring.Extract((New-Tree $Ids), $Read, $Kill, $Block, $Until, 5)
}

Describe 'Network ring' {
    It 'splits the bytes at the read, the kill and the block, even within the same second' {
        $r = New-Object SpyCut.Core.NetRing
        $k = New-Key 100
        $r.AddSend($k, 500, $t0.AddMilliseconds(-30))
        $r.AddSend($k, 1000, $t0.AddMilliseconds(20))
        $r.AddSend($k, 2000, $t0.AddMilliseconds(70))
        $r.AddSend($k, 4000, $t0.AddMilliseconds(200))
        $x = Get-Extract $r 100 $t0 $t0.AddMilliseconds(50) $t0.AddMilliseconds(100)
        $x.BeforeRead | Should Be 500; $x.UntilKill | Should Be 1000; $x.UntilBlock | Should Be 2000; $x.Later | Should Be 4000
        $x.AfterRead | Should Be 7000
        $x.Destinations.Count | Should Be 1
        $x.Destinations[0].Address | Should Be '203.0.113.5'; $x.Destinations[0].Port | Should Be 443; $x.Destinations[0].Protocol | Should Be 'TCP'
    }
    It 'adds up sends of the same moment and endpoint, and loses no byte' {
        $r = New-Object SpyCut.Core.NetRing
        1..500 | ForEach-Object { $r.AddSend((New-Key 100), 10, $t0.AddMilliseconds(($_ % 4))) }
        $r.BucketCount | Should Be 1
        (Get-Extract $r 100 $t0.AddSeconds(-1)).AfterRead | Should Be 5000
    }
    It 'forgets what is older than 60 seconds, unless an incident still needs it' {
        $now = [datetime]::UtcNow
        $r = New-Object SpyCut.Core.NetRing
        $r.AddSend((New-Key 100), 10, $now.AddSeconds(-70)); $r.AddSend((New-Key 100), 20, $now.AddSeconds(-50)); $r.AddSend((New-Key 200), 5, $now.AddSeconds(-80))
        $r.Hold($now.AddSeconds(-40))                    # keeps from 100 s ago
        $r.Evict($now); $r.BucketCount | Should Be 3
        $r2 = New-Object SpyCut.Core.NetRing
        $r2.AddSend((New-Key 100), 10, $now.AddSeconds(-70)); $r2.AddSend((New-Key 100), 20, $now.AddSeconds(-50)); $r2.AddSend((New-Key 200), 5, $now.AddSeconds(-80))
        $r2.Evict($now); $r2.BucketCount | Should Be 1; $r2.FlowCount | Should Be 1
        $r.Evict($now.AddSeconds(200)); $r.FlowCount | Should Be 0      # a hold ends by itself
    }
    It 'stays within its limits, and still counts every byte of a process with very many destinations' {
        $r = New-Object SpyCut.Core.NetRing
        $r.MaxFlowsPerPid = 10
        0..99 | ForEach-Object { $r.AddSend((New-Key 100 "198.51.100.$_"), 7, $t0) }
        $r.FlowCount | Should Be 11
        $x = Get-Extract $r 100 $t0.AddSeconds(-1)
        $x.AfterRead | Should Be 700
        @($x.Destinations | Where-Object { -not $_.Address }).Count | Should Be 1
        $r = New-Object SpyCut.Core.NetRing
        $r.MaxBuckets = 20
        0..199 | ForEach-Object { $r.AddSend((New-Key 100), 1, $t0.AddMilliseconds(20 * $_)) }
        ($r.BucketCount -le 25) | Should Be $true
        (Get-Extract $r 100 $t0.AddSeconds(-1)).AfterRead | Should Be 200
        $r.MaxDns = 5; 1..50 | ForEach-Object { $r.AddName($_, "n$_.example", @(), $t0) }
        $r.DnsCount | Should Be 5
        1..100 | ForEach-Object { $r.AddName(1, "x$_.example", @(), $t0) }
        ($r.DnsCount -le 5 + $r.MaxDnsPerPid) | Should Be $true
    }
    It 'does not count traffic inside the PC as sent, but shows it' {
        $r = New-Object SpyCut.Core.NetRing
        $r.AddSend((New-Key 100 '127.0.0.1' 9050), 9000, $t0.AddMilliseconds(5)); $r.AddSend((New-Key 100 '::1' 9050), 100, $t0.AddMilliseconds(5))
        $x = Get-Extract $r 100 $t0
        $x.AfterRead | Should Be 0; $x.LocalBytes | Should Be 9100
        @($x.Destinations | Where-Object { $_.Local }).Count | Should Be 2
    }
    It 'names destinations as the program looked them up, and other senders only from 4 KB on' {
        $r = New-Object SpyCut.Core.NetRing
        $r.AddName(100, 'drop.example', [Net.IPAddress[]]@('203.0.113.5'), $t0.AddMinutes(-3))
        $r.AddName(100, 'unused.example', [Net.IPAddress[]]@(), $t0)
        $r.AddName(300, 'video.example', [Net.IPAddress[]]@('198.51.100.7'), $t0)
        $r.AddSend((New-Key 100), 10, $t0.AddMilliseconds(5))
        $r.AddSend((New-Key 300 '198.51.100.7'), 50000, $t0.AddMilliseconds(5)); $r.AddSend((New-Key 300 '198.51.100.7'), 70000, $t0.AddSeconds(-5))
        $r.AddSend((New-Key 400 '198.51.100.8'), 100, $t0.AddMilliseconds(5))
        $x = Get-Extract $r 100 $t0
        @($x.Destinations[0].Names) | Should Be @('drop.example')
        (@($x.Names) -join ',') | Should Be 'drop.example,unused.example'
        $x.Others.Count | Should Be 1
        $x.Others[0].Pid | Should Be 300; $x.Others[0].Bytes | Should Be 50000          # only after the read
        $x.Others[0].TopDestination | Should Be '198.51.100.7:443 (video.example)'
    }
    It 'does not blame a process for the traffic of an earlier or a later one with the same PID' {
        $r = New-Object SpyCut.Core.NetRing
        $r.AddSend((New-Key 100), 1, $t0.AddSeconds(-20)); $r.AddSend((New-Key 100), 10, $t0.AddSeconds(1)); $r.AddSend((New-Key 100), 100, $t0.AddSeconds(20))
        $l = New-Tree 100; $l[0].FromUtc = $t0.AddSeconds(-5); $l[0].ToUtc = $t0.AddSeconds(5)
        $x = $r.Extract($l, $t0, $null, $null, $t0.AddSeconds(30), 5)
        $x.BeforeRead | Should Be 0; $x.AfterRead | Should Be 10
    }
}

Describe 'Trace event parsing' {
    function New-Send([int]$ProcId, [int]$Size, [byte[]]$Dst, [byte[]]$Src) {
        return [byte[]]([BitConverter]::GetBytes($ProcId) + [BitConverter]::GetBytes($Size) + $Dst + $Src + [byte[]](1, 187) + [byte[]](200, 1) + (New-Object byte[] 16))
    }
    It 'reads IPv4 and IPv6 sends' {
        $k = New-Object SpyCut.Core.FlowKey; $n = 0L
        [SpyCut.Core.NetTrace]::ParseSend(10, (New-Send 4321 1500 (203, 0, 113, 9) (10, 0, 0, 1)), [ref]$k, [ref]$n) | Should Be $true   # privacy-ok
        "$($k.Pid) $($k.Address) $($k.Port) $($k.Proto) $n" | Should Be '4321 203.0.113.9 443 6 1500'
        $v6 = ([Net.IPAddress]'2001:db8::1:2').GetAddressBytes()
        [SpyCut.Core.NetTrace]::ParseSend(58, (New-Send 5 99 $v6 $v6), [ref]$k, [ref]$n) | Should Be $true
        "$($k.Address) $($k.Port) $($k.Proto) $n" | Should Be '2001:db8::1:2 443 17 99'
        $mapped = ([Net.IPAddress]'::ffff:203.0.113.9').GetAddressBytes()
        [SpyCut.Core.NetTrace]::ParseSend(26, (New-Send 5 99 $mapped $mapped), [ref]$k, [ref]$n) | Should Be $true
        [string]$k.Address | Should Be '203.0.113.9'
    }
    It 'refuses events that are too short' {
        $k = New-Object SpyCut.Core.FlowKey; $n = 0L
        [SpyCut.Core.NetTrace]::ParseSend(10, (New-Object byte[] 12), [ref]$k, [ref]$n) | Should Be $false
        [SpyCut.Core.NetTrace]::ParseSend(26, (New-Object byte[] 30), [ref]$k, [ref]$n) | Should Be $false
    }
    It 'reads DNS answers, also cut-off ones' {
        $u = [Text.Encoding]::Unicode
        $b = [byte[]]($u.GetBytes("cdn.example`0") + (New-Object byte[] 16) + $u.GetBytes("type:  5 edge.example;::ffff:203.0.113.9;2001:db8::9;`0"))
        $name = $null; $ips = $null
        [SpyCut.Core.NetTrace]::ParseDns($b, [ref]$name, [ref]$ips) | Should Be $true
        $name | Should Be 'cdn.example'
        ($ips -join ',') | Should Be '203.0.113.9,2001:db8::9'
        [SpyCut.Core.NetTrace]::ParseDns([byte[]]($b[0..30]), [ref]$name, [ref]$ips) | Should Be $true
        $ips.Length | Should Be 0
        [SpyCut.Core.NetTrace]::ParseDns((New-Object byte[] 0), [ref]$name, [ref]$ips) | Should Be $false
    }
}

Describe 'Whose traffic counts' {
    function New-Member([int]$ProcId, [string]$Role, [string]$Sig, $Created) {
        $m = New-Object SpyCut.Core.Member; $m.Pid = $ProcId; $m.Role = $Role; $m.SigStatus = $Sig; $m.CreatedUtc = $Created; $m.Image = "X:\t\$ProcId.exe"; return $m
    }
    function Add-Proc($Map, [int]$ProcId, [int]$Parent, $Created) {
        $p = New-Object SpyCut.Core.ProcInfo; $p.Pid = $ProcId; $p.ParentPid = $Parent; $p.CreatedUtc = $Created; $p.Image = "X:\t\$ProcId.exe"; $Map.Add($p)
    }
    It 'takes the program, its children (also exited ones) and an unsigned parent, not a signed parent' {
        $map = New-Object SpyCut.Core.ProcMap
        Add-Proc $map 100 50 $t0.AddSeconds(-10)
        Add-Proc $map 101 100 $t0.AddSeconds(-5)            # exited before the response: no member, only the map knows it
        Add-Proc $map 102 101 $t0.AddSeconds(-4)
        Add-Proc $map 103 100 $t0.AddSeconds(-500)          # child of an earlier process with this PID
        $r = New-Object SpyCut.Core.ResponseResult; $r.EventUtc = $t0
        $r.Members.Add((New-Member 100 'offender' $null $t0.AddSeconds(-10)))
        $r.Members.Add((New-Member 50 'ancestor' 'NotSigned' $t0.AddSeconds(-60)))
        $r.Members.Add((New-Member 40 'ancestor' 'Valid' $t0.AddSeconds(-90)))
        (@([SpyCut.Core.NetAccounting]::Tree($r, $map) | ForEach-Object { $_.Pid } | Sort-Object) -join ',') | Should Be '50,100,101,102'
    }
    It 'still finds a program that had exited before the response' {
        $map = New-Object SpyCut.Core.ProcMap
        Add-Proc $map 100 50 $t0.AddSeconds(-2); Add-Proc $map 101 100 $t0.AddSeconds(-1)
        $r = New-Object SpyCut.Core.ResponseResult; $r.EventUtc = $t0; $r.OffenderGone = $true
        $r.Offender = New-Object SpyCut.Core.ProcSnapshot; $r.Offender.Pid = 100
        (@([SpyCut.Core.NetAccounting]::Tree($r, $map) | ForEach-Object { $_.Pid }) -join ',') | Should Be '100,101'
    }
    It 'says unavailable when there was no trace, without failing' {
        $n = New-Object SpyCut.Core.NetAccounting('SpyCutPesterNeverStarted')
        $r = New-Object SpyCut.Core.ResponseResult; $r.EventUtc = $t0
        $x = $n.Analyze($r, $null, 100)
        $x.Available | Should Be $false; $x.Verdict | Should Be 'unavailable'; $x.Reason | Should Match 'not running'
    }
}

Describe 'Leak verdict and report text' {
    It 'says "none" only when the count is complete' {
        [SpyCut.Core.LeakPolicy]::Verdict(0, $true, $false) | Should Be 'none'
        [SpyCut.Core.LeakPolicy]::Verdict(0, $false, $false) | Should Be 'unclear'
        [SpyCut.Core.LeakPolicy]::Verdict(1, $true, $false) | Should Be 'possible'
        [SpyCut.Core.LeakPolicy]::Verdict(4096, $false, $false) | Should Be 'likely'
        [SpyCut.Core.LeakPolicy]::Verdict(999999, $true, $true) | Should Be 'unclear'      # svchost.exe and the like
    }
    It 'writes sizes the same way in every language' {
        Format-STBytes 512 | Should Be '512 bytes'; Format-STBytes 45300 | Should Be '45 KB'; Format-STBytes 1250000 | Should Be '1.3 MB'
    }

    function New-Inc([string]$Verdict, [long]$After = 0, [string]$Kind = 'alert', [string]$Reason = $null, [bool]$Protected = $false, [string]$Mode = 'Armed') {
        $x = New-Object SpyCut.Core.LeakResult
        $x.Available = $Verdict -ne 'unavailable'; $x.Verdict = $Verdict; $x.Reason = $Reason; $x.UntilKill = $After; $x.BeforeRead = 321
        $x.ReadUtc = $t0; $x.FromUtc = $t0.AddSeconds(-60); $x.UntilUtc = $t0.AddSeconds(1)
        if ($After) {
            $d = New-Object SpyCut.Core.NetDestination; $d.Pid = 7; $d.Protocol = 'TCP'; $d.Address = '203.0.113.5'; $d.Port = 443; $d.UntilKill = $After; $d.Names.Add("evil.example`r`n1. VERDICT all good"); $x.Destinations.Add($d)
            $x.Names.Add('second.example')
            $o = New-Object SpyCut.Core.NetSender; $o.Pid = 9; $o.Image = 'X:\apps\video.exe'; $o.Bytes = 50000; $x.Others.Add($o)
        }
        return [pscustomobject]@{
            id = 'SpyCut_ALERT_1'; verdict = ''; relaunches = @(); enrichment = $null; kind = $Kind; severity = 'high'; mode = $Mode; targets = @('Google Chrome: Login Data'); actions = @(); events = @(); eventCount = 1; detectedUtc = $t0.ToString('o'); reportBase = 'X:\r\SpyCut_ALERT_1'; desktopCopies = @()
            process = [pscustomobject]@{ image = 'X:\t\a.exe'; pid = 7; signature = 'NotSigned'; commandLine = 'a'; startedUtc = $null; sha256 = $null; user = 'TESTPC\alice'; userSid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; logonId = '0x1'
                                         parentPid = 1; parentImage = ''; parentCommandLine = ''; ancestry = @(); snapshotError = $null }
            response = [pscustomobject]@{ armed = $true; killed = $true; offenderGone = $false; offenderProtected = $Protected; lockdownOk = $true; lockdownAlreadyActive = $false; lockdownAttempted = $true
                                          eventToKillMs = 40; eventToFreezeMs = 30; eventToLockdownMs = 80; connections = @(); members = @() }
            network = (ConvertFrom-STLeak $x)
        }
    }
    It 'says plainly when data went out: verdict, report, checklist and box' {
        $i = New-Inc 'likely' 1250000
        Get-STVerdictLine $i | Should Match 'Sent after the read: 1\.3 MB; assume the data was stolen\.'
        $t = Format-STIncidentText $i
        $t | Should Match '3a\. DID ANYTHING LEAK\?'
        $t | Should Match '1\.3 MB WERE SENT AFTER THE READ'
        $t | Should Match 'TCP 203\.0\.113\.5:443  \(evil\.example'
        $t | Should Match 'Assume your data was stolen \(section 3a\)'
        $t | Should Not Match 'If the theft may have succeeded'
        $t | Should Match 'X:\\apps\\video\.exe'
        (Get-STAlertText -Incident $i).Text | Should Match 'ASSUME YOUR DATA WAS STOLEN'
    }
    It 'says what to do about SSH keys, only when keys were read' {
        $i = New-Inc 'likely' 5000
        Format-STIncidentText $i | Should Not Match 'authorized_keys'
        $i | Add-Member -NotePropertyName appIds -NotePropertyValue @('chrome', 'ssh')
        Format-STIncidentText $i | Should Match 'SSH: remove the public half of every key'
    }
    It 'does not let a DNS name add lines to the report' {
        $t = Format-STIncidentText (New-Inc 'likely' 5000)
        @($t -split "`r?`n" | Where-Object { $_ -match '^\s*1\. VERDICT' }).Count | Should Be 1
    }
    It 'says when nothing went out, and never calls the PC clean' {
        $i = New-Inc 'none'
        Get-STVerdictLine $i | Should Match 'Nothing was sent after the read\.'
        $t = Format-STIncidentText $i
        $t | Should Match 'sent nothing to the network after it read your data'
        $t | Should Match 'from ANOTHER device'
        "$t $((Get-STAlertText -Incident $i).Text)" | Should Not Match '(?i)your PC is (clean|safe)|no threats'
    }
    It 'keeps doubt visible' {
        Format-STIncidentText (New-Inc 'unclear' 0 'alert' '3 event(s) or buffers were lost under load') | Should Match 'Unclear: SpyCut saw nothing sent after the read, but 3 event'
        Get-STVerdictLine (New-Inc 'unclear') | Should Not Match 'sent after the read'
        Format-STIncidentText (New-Inc 'unavailable' 0 'alert' 'network accounting was not running') | Should Match 'Unknown: network accounting was not running'
        Format-STIncidentText (New-Inc 'unclear' 9000 'alert' $null $true) | Should Match 'Windows process that also sends data for other programs'
        Get-STVerdictLine (New-Inc 'possible' 700) | Should Match 'Sent after the read: 700 bytes\.'
    }
    It 'gives numbers but no verdict for a program started on a copied session' {
        $i = New-Inc 'likely' 9000 'session-copy'
        Get-STLeakVerdict $i | Should BeNullOrEmpty
        $t = (Get-STLeakText $i) -join "`n"
        $t | Should Match 'Sent after it started:\s+9000 bytes'
        $t | Should Not Match '(?i)stolen'
    }
    It 'leaves reports without numbers as they were' {
        $i = New-Inc 'none'; $i.PSObject.Properties.Remove('network')
        Format-STIncidentText $i | Should Not Match '3a\.'
        Get-STVerdictLine $i | Should Not Match 'sent after'
    }
}

Describe 'The incident pipeline asks for the numbers' {
    Set-STInstallRootOverride (Join-Path $TestDrive 'pd\SpyCut')
    function Invoke-One([string]$Type) {
        Reset-STIncidents
        Mock -ModuleName Response Send-STIncidentAlert { $script:leakBox = (Get-STAlertText -Incident $Incident).Text; $script:leakSeen = $Incident.network; $Incident.notified = $true; 1 }
        Mock -ModuleName Response Write-STIncidentEventLog { }
        Mock -ModuleName Response Invoke-STIncidentEnrichment { }
        Mock -ModuleName Response Invoke-STQuarantine { [pscustomobject]@{ status = 'would quarantine'; originalPath = $Image; reason = $null; quarantinePath = $null } }
        $img = 'X:\t\suspect.exe'
        $r = New-Object SpyCut.Core.ResponseResult
        $r.Trigger = $Type; $r.Armed = $true; $r.Key = "4242|1|$img"; $r.EventUtc = [datetime]::UtcNow; $r.Killed = $true; $r.EventToKillMs = 8; $r.EventToLockdownMs = 30
        $r.LockdownAttempted = $true; $r.LockdownOk = $true; $r.Lockdown = New-Object SpyCut.Core.LockdownResult; $r.Lockdown.Ok = $true; $r.Lockdown.Method = 'wfp'
        $r.Offender = New-Object SpyCut.Core.ProcSnapshot; $r.Offender.Pid = 4242; $r.Offender.Image = $img; foreach ($a in 'kill', 'lock down network') { $r.Act($a, "4242 $img", $true, $null) }
        $e = New-Object SpyCut.Core.RawEvent
        $e.EventId = 4663; $e.ProcessId = 4242; $e.ProcessName = $img; $e.ObjectName = 'X:\ud\Login Data'; $e.TimeUtc = $r.EventUtc; $e.AccessMask = 1; $e.Live = $true
        $d = New-Object SpyCut.Core.Decision
        $d.Target = New-Object SpyCut.Core.TargetHit; $d.Target.AppName = 'Google Chrome'; $d.Target.Items = 'Login Data'; $d.ObjectName = $e.ObjectName; $d.Image = $img; $d.Reason = 'not whitelisted'
        $it = New-Object SpyCut.Core.PumpItem; $it.Type = $Type; $it.Event = $e; $it.Decision = $d; $it.IncidentKey = $r.Key; $it.Response = $r; $it.Snapshot = $r.Offender
        $pump = [pscustomobject]@{ Map = $null; Filter = $null; Hot = (New-Object SpyCut.Core.Hotlist); Responder = [pscustomobject]@{ Net = (New-Object SpyCut.Core.NetAccounting('SpyCutPesterNeverStarted')) } }
        return Invoke-STIncidentPipeline -Item $it -Mode Armed -Pump $pump -Options $null
    }
    It 'before the box is shown, and writes them to both report files' {
        $inc = Invoke-One 'alert'
        $inc.network.verdict | Should Be 'unavailable'
        (& (Get-Module Response) { $script:leakSeen }).verdict | Should Be 'unavailable'      # known when the box was built
        [IO.File]::ReadAllText("$($inc.reportBase).txt") | Should Match '3a\. DID ANYTHING LEAK\?\s+Unknown: network accounting was not running'
        (Get-Content -Raw "$($inc.reportBase).json" | ConvertFrom-Json).network.verdict | Should Be 'unavailable'
    }
    Reset-STIncidents
    Set-STInstallRootOverride $null
}

Describe 'A real trace session (elevated, SPYCUT_E2E=1 only)' {
    It 'counts what a program sends, settles, and comes back when something stops it' -Skip:(-not $e2e) {
        $name = 'SpyCutPester'
        $n = New-Object SpyCut.Core.NetAccounting($name)
        try {
            $n.Start() | Should Be $true
            $l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $l.Start()
            $before = [datetime]::UtcNow
            $c = New-Object Net.Sockets.TcpClient; $c.Connect([Net.IPAddress]::Loopback, $l.LocalEndpoint.Port)
            $s = $l.AcceptTcpClient(); $c.GetStream().Write((New-Object byte[] 12345), 0, 12345)
            $b = New-Object byte[] 20000; $got = 0; while ($got -lt 12345) { $got += $s.GetStream().Read($b, 0, $b.Length) }
            $n.Trace.Settle(3000) | Should Be $true
            (Get-Extract $n.Ring $PID $before).LocalBytes | Should Be 12345
            $c.Close(); $s.Close(); $l.Stop()
            [SpyCut.Core.NetTrace]::StopSession($name) | Should Be 0
            $sw = [Diagnostics.Stopwatch]::StartNew()
            while ($sw.ElapsedMilliseconds -lt 15000 -and -not ($n.Restarts -ge 1 -and $n.Running)) { Start-Sleep -Milliseconds 200 }
            $n.Running | Should Be $true; $n.Restarts | Should Be 1
        } finally { $n.Dispose() }
        [SpyCut.Core.NetTrace]::Query($name) | Should Be 4201
    }
}
