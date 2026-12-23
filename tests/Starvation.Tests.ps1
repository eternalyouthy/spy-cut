# Overloading the PC must not buy a thief time (D50): who counts as a sibling of the thief and when it is killed, when late
# events are a sign of an attack, our own priority. Harmless test processes only; no lockdown, no message boxes, no Desktop.
$repo = Split-Path -Parent $PSScriptRoot
foreach ($m in 'Common', 'Engine', 'Arming', 'Lockdown', 'Response', 'SelfDefense') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
Import-STCore
$win = 'X:\Windows'
$T0 = [datetime]::new(2026, 12, 1, 10, 0, 0, [DateTimeKind]::Utc)
$P = [SpyCut.Core.SiblingPolicy]
function New-Facts([string]$Image, [double]$At = 0, [string]$Sig = 'NotSigned', [bool]$Writable = $true, [bool]$Listed = $false) {
    $f = New-Object SpyCut.Core.ImageFacts; $f.Image = $Image; $f.CreatedUtc = $T0.AddSeconds($At); $f.SigStatus = $Sig; $f.UserWritable = $Writable; $f.Whitelisted = $Listed; return $f
}

Describe 'Who is a sibling of the thief?' {
    $loader = New-Facts 'X:\Users\alice\AppData\Local\Temp\q\loader.exe' -5
    $explorer = New-Facts 'X:\Windows\explorer.exe' -5000 'Valid' $false
    function Veto($S, $Parent = $loader, [string]$Link = [NullString]::Value) { $P::Veto($S, $Parent, $T0, $Link, $win) }
    It 'an unsigned program of the same loader, started at about the same time' {
        Veto (New-Facts 'X:\Users\alice\up.exe' 3) | Should BeNullOrEmpty
        Veto (New-Facts 'X:\Users\alice\up.exe' -3) | Should BeNullOrEmpty
        Veto (New-Facts 'X:\Users\alice\up.exe' 3 'Invalid') | Should BeNullOrEmpty
    }
    It 'not one started more than a minute before or after' {
        Veto (New-Facts 'X:\Users\alice\up.exe' 61) | Should Match 'another time'
        $old = New-Facts 'X:\Users\alice\loader.exe' -500
        Veto (New-Facts 'X:\Users\alice\up.exe' -61) $old | Should Match 'another time'
    }
    It 'not a signed, a whitelisted or an installed program, nor one whose signature is unknown' {
        Veto (New-Facts 'X:\Users\alice\up.exe' 3 'Valid') | Should Match 'signed'
        Veto (New-Facts 'X:\Users\alice\up.exe' 3 'NotSigned' $true $true) | Should Match 'whitelisted'
        Veto (New-Facts 'X:\Program Files\a\up.exe' 3 'NotSigned' $false) | Should Match 'user-writable'
        Veto (New-Facts 'X:\Users\alice\up.exe' 3 'Error') | Should Match 'could not be checked'
    }
    It 'not one that is older than the parent (its number was used again)' { Veto (New-Facts 'X:\Users\alice\up.exe' -10) | Should Match 'PID reused' }
    It 'started from Explorer or by an unknown parent: only with something else in common' {
        Veto (New-Facts 'X:\Users\alice\up.exe' 3) $explorer | Should Match 'only Windows'
        Veto (New-Facts 'X:\Users\alice\up.exe' 3) $null | Should Match 'only Windows'
        Veto (New-Facts 'X:\Users\alice\up.exe' 3) $explorer 'in the same folder' | Should BeNullOrEmpty
        # A renamed explorer.exe in a user folder is no part of Windows.
        Veto (New-Facts 'X:\Users\alice\up.exe' 3) (New-Facts 'X:\Users\alice\explorer.exe' -5) | Should BeNullOrEmpty
    }
}

Describe 'What ties a sibling to the thief?' {
    $shared = [string[]]@('X:\Users\alice\Downloads', 'X:\Users\alice\AppData\Local\Temp')
    function Link([string]$A, [string]$B, $UrlA = [NullString]::Value, $UrlB = [NullString]::Value) { $P::Link($A, $B, $shared, $UrlA, $UrlB) }
    It 'the same program, or the same folder of its own' {
        Link 'X:\Users\alice\Downloads\a.exe' 'X:\users\alice\downloads\A.exe' | Should Match 'same program'
        Link 'X:\Users\alice\AppData\Local\Temp\q\a.exe' 'X:\Users\alice\AppData\Local\Temp\q\b.exe' | Should Match 'same folder'
    }
    It 'not lying side by side in Downloads, Temp or the root of a drive' {
        Link 'X:\Users\alice\Downloads\a.exe' 'X:\Users\alice\Downloads\b.exe' | Should BeNullOrEmpty
        Link 'X:\Users\alice\AppData\Local\Temp\a.exe' 'X:\Users\alice\AppData\Local\Temp\b.exe' | Should BeNullOrEmpty
        Link 'X:\a.exe' 'X:\b.exe' | Should BeNullOrEmpty
    }
    It 'the same download address, but not the placeholder of a private window' {
        Link 'X:\Users\alice\Downloads\a.exe' 'X:\Users\alice\Downloads\b.exe' 'https://files.example/x' 'https://files.example/x' | Should Match 'same address'
        Link 'X:\Users\alice\Downloads\a.exe' 'X:\Users\alice\Downloads\b.exe' 'https://files.example/x' 'https://files.example/y' | Should BeNullOrEmpty
        Link 'X:\Users\alice\Downloads\a.exe' 'X:\Users\alice\Downloads\b.exe' 'about:internet' 'about:internet' | Should BeNullOrEmpty
    }
    It 'reads the download address of a file' {
        $f = Join-Path $TestDrive 'marked.txt'; Set-Content -LiteralPath $f -Value 'x'
        [SpyCut.Core.DownloadMark]::HostUrl($f) | Should BeNullOrEmpty
        Set-Content -LiteralPath $f -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://files.example/x"
        [SpyCut.Core.DownloadMark]::HostUrl($f) | Should Be 'https://files.example/x'
    }
    It 'the shared folders of this PC are found and none ends with a backslash' {
        $s = @(Get-STSharedFolders); $s.Count | Should BeGreaterThan 5
        @($s | Where-Object { $_.EndsWith('\') }).Count | Should Be 0
        @($s | Where-Object { $_ -eq [IO.Path]::GetTempPath().TrimEnd('\') }).Count | Should Be 1
    }
}

Describe 'When is a sibling killed?' {
    $no = [NullString]::Value
    It 'with a tie, traffic, or a busy processor' {
        $P::Amplifier(0, 0, 5000, 'in the same folder') | Should Match 'same folder'
        $P::Amplifier(1, 0, 5000, $no) | Should Match 'sending'
        $P::Amplifier(0, 4000, 5000, $no) | Should Match 'processor'
        $P::Amplifier(0, 40000, 5000, $no) | Should Match '40 s'
    }
    It 'not otherwise: a quiet one, one that is merely starting, unknown processor time' {
        $P::Amplifier(0, 100, 5000, $no) | Should BeNullOrEmpty
        $P::Amplifier(0, 400, 450, $no) | Should BeNullOrEmpty
        $P::Amplifier(0, -1, 5000, $no) | Should BeNullOrEmpty
    }
}

Describe 'Siblings: harmless test processes, no lockdown' {
    $sim = Join-Path $repo 'tests\sim\New-SuspectExe.ps1'
    $loader = & $sim -Directory (Join-Path $TestDrive 'l') -Name 'loader.exe'
    $thief = & $sim -Directory (Join-Path $TestDrive 'a') -Name 'thief.exe'
    # Same source, but another file: the hash must not tie them together. The added bytes do not disturb Windows.
    $other = & $sim -Directory (Join-Path $TestDrive 'b') -Name 'other.exe'
    $fs = [IO.File]::Open($other, 'Append'); $fs.Write((New-Object byte[] 512), 0, 512); $fs.Dispose()
    $dirs = @('l', 'a', 'b', 'c' | ForEach-Object { (Join-Path $TestDrive $_) + '\' })
    function Get-Ours { @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $q = $null; try { $q = $_.Path } catch { }; $q -and @($dirs | Where-Object { $q.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count }) }
    function Stop-Ours { foreach ($x in Get-Ours) { try { $x.Kill(); [void]$x.WaitForExit(3000) } catch { } } }
    # The first start of a new file can take seconds (virus scan): wait for what the test needs, not for a time.
    function Start-Pair([string]$SecondExe, [string]$SecondArgs, [switch]$Busy) {
        $null = Start-Process -FilePath $loader -ArgumentList 'start2', '60', "`"$thief`"", '"sleep 60"', "`"$SecondExe`"", "`"$SecondArgs`"" -WindowStyle Hidden -PassThru
        for ($i = 0; $i -lt 200 -and @(Get-Ours).Count -lt 3; $i++) { Start-Sleep -Milliseconds 100 }
        Start-Sleep -Milliseconds 500
        $q = @(Get-Ours | Where-Object { $_.Path -eq $SecondExe })[0]
        for ($i = 0; $Busy -and $i -lt 200; $i++) { $q.Refresh(); if ($q.TotalProcessorTime.TotalSeconds -gt 0.8 -and $q.TotalProcessorTime.TotalSeconds -gt 0.7 * ([datetime]::Now - $q.StartTime).TotalSeconds) { break }; Start-Sleep -Milliseconds 100 }
        return [pscustomobject]@{ Thief = @(Get-Ours | Where-Object { $_.Path -eq $thief })[0].Id; Second = @(Get-Ours | Where-Object { $_.Path -eq $SecondExe -and $_.Path -ne $thief })[0].Id }
    }
    function New-Responder([bool]$Armed = $true) {
        $r = New-Object SpyCut.Core.Responder($env:SystemRoot, $null, $null, $null)
        $r.Armed = $Armed; $r.LockdownEnabled = $false; $r.KillAncestors = $false; return $r
    }
    function Alive([int]$Id) { [bool](Get-Process -Id $Id -ErrorAction SilentlyContinue) }

    It 'a quiet one is held during the response, listed, and runs on afterwards' {
        $x = Start-Pair $other 'sleep 60'
        try {
            $r = (New-Responder).Respond('alert', $x.Thief, $thief, [datetime]::UtcNow, $false)
            $r.Killed | Should Be $true
            $s = @($r.Members | Where-Object { $_.Role -eq 'sibling' })
            $s.Count | Should Be 1; $s[0].Pid | Should Be $x.Second; $s[0].Belongs | Should Be $false; $s[0].Killed | Should Be $false; $s[0].Frozen | Should Be $false
            $s[0].Note | Should Match 'not killed'
            Alive $x.Second | Should Be $true
            @((Get-Process -Id $x.Second).Threads | Where-Object { $_.ThreadState -ne 'Wait' -or $_.WaitReason -ne 'Suspended' }).Count | Should BeGreaterThan 0
        } finally { Stop-Ours }
    }
    It 'a held one is noted meanwhile, so that the next watcher wakes it up if this one dies' {
        $x = Start-Pair $other 'sleep 60'
        try {
            $noted = New-Object Collections.ArrayList; $gone = New-Object Collections.ArrayList
            $r0 = New-Responder
            $r0.Remember = { param($l) $o = New-Object 'Collections.Generic.List[int]'; foreach ($h in $l) { [void]$noted.Add($h.Pid); $o.Add($h.Pid) }; return , $o }
            $r0.Forget = { param($l) foreach ($i in $l) { [void]$gone.Add($i) } }
            [void]$r0.Respond('alert', $x.Thief, $thief, [datetime]::UtcNow, $false)
            ($noted -join ',') | Should Be "$($x.Second)"; ($gone -join ',') | Should Be "$($x.Second)"
        } finally { Stop-Ours }
    }
    It 'one that loads the processor is killed and may not start again' {
        $x = Start-Pair $other 'spin 60 1' -Busy
        try {
            $r = (New-Responder).Respond('alert', $x.Thief, $thief, [datetime]::UtcNow, $false)
            $s = @($r.Members | Where-Object { $_.Role -eq 'sibling' })
            $s.Count | Should Be 1; $s[0].Belongs | Should Be $true; $s[0].Killed | Should Be $true; $s[0].Note | Should Match 'processor'
            @($r.Hotlisted | Where-Object { $_.Image -eq $other }).Count | Should Be 1
        } finally { Stop-Ours }
    }
    It 'a copy of the thief is killed, whatever its name and folder' {
        New-Item -ItemType Directory -Path (Join-Path $TestDrive 'c') -Force | Out-Null
        $copy = Join-Path $TestDrive 'c\renamed.exe'; Copy-Item -LiteralPath $thief -Destination $copy -Force
        $x = Start-Pair $copy 'sleep 60'
        try {
            $r = (New-Responder).Respond('alert', $x.Thief, $thief, [datetime]::UtcNow, $false)
            $s = @($r.Members | Where-Object { $_.Role -eq 'sibling' })
            $s.Count | Should Be 1; $s[0].Killed | Should Be $true; $s[0].Note | Should Match 'copy of the same program'
        } finally { Stop-Ours }
    }
    It 'Test mode names it and touches nothing' {
        $x = Start-Pair $other 'spin 60 1' -Busy
        try {
            $r = (New-Responder $false).Respond('alert', $x.Thief, $thief, [datetime]::UtcNow, $false)
            @($r.Actions | Where-Object { $_.Action -eq 'would kill' -and $_.Target -match 'other\.exe' }).Count | Should Be 1
            Alive $x.Second | Should Be $true; Alive $x.Thief | Should Be $true
        } finally { Stop-Ours }
    }
    It 'found also if the thief has already gone' {
        $x = Start-Pair $other 'spin 60 1' -Busy
        try {
            $rs = New-Responder; [void]$rs.Map.Seed()
            $p = Get-Process -Id $x.Thief; $p.Kill(); [void]$p.WaitForExit(3000)
            $r = $rs.Respond('alert', $x.Thief, $thief, [datetime]::UtcNow, $false)
            $r.OffenderGone | Should Be $true
            @($r.Members | Where-Object { $_.Role -eq 'sibling' -and $_.Killed }).Count | Should Be 1
        } finally { Stop-Ours }
    }
    It 'not looked for after a relaunch, or if turned off' {
        $x = Start-Pair $other 'sleep 60'
        try {
            $rs = New-Responder; $rs.Siblings = $false
            @($rs.Respond('alert', $x.Thief, $thief, [datetime]::UtcNow, $false).Members | Where-Object { $_.Role -eq 'sibling' }).Count | Should Be 0
        } finally { Stop-Ours }
    }
    It 'two programs started from the same shell have only Windows in common' {
        $a = Start-Process -FilePath $thief -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        $b = Start-Process -FilePath $other -ArgumentList 'spin', '60', '1' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 1500
            $r = (New-Responder).Respond('alert', $a.Id, $thief, [datetime]::UtcNow, $false)
            $r.Killed | Should Be $true
            @($r.Members | Where-Object { $_.Role -eq 'sibling' }).Count | Should Be 0
            $b.HasExited | Should Be $false
        } finally { Stop-Ours }
    }
    Stop-Ours
}

Describe 'Late events' {
    # A meter with a clock of its own: 10 minutes after boot, the quiet first minute over.
    $script:awake = 600000L
    function New-Meter {
        $script:awake = 600000L
        $m = New-Object SpyCut.Core.LagMeter
        $m.AwakeMs = [Func[long]]{ $script:awake }; $m.UpMs = [Func[long]]{ $script:awake }
        [void]$m.NoteDelivery($T0, $T0); $script:awake += 61000
        return $m
    }
    # One event that arrives now, this late. The clock on the wall and the time since boot go on together.
    function Late($Meter, [double]$Ms, [int]$StepMs = 300) { $script:awake += $StepMs; $now = $T0.AddMilliseconds($script:awake - 600000); return $Meter.NoteDelivery($now.AddMilliseconds(-$Ms), $now) }

    It 'normal delays and a single slow event are nothing' {
        $m = New-Meter
        foreach ($d in 5, 90, 300, 700, 80, 600, 600, 40) { Late $m $d | Should BeNullOrEmpty }
    }
    It 'three late ones in a row, over half a second, or one very late' {
        $m = New-Meter
        Late $m 700 | Should BeNullOrEmpty; Late $m 900 | Should BeNullOrEmpty
        $r = Late $m 800; $r | Should Not BeNullOrEmpty; $r.LagMs | Should Be 900; $r.Events | Should Be 3; $r.Where | Should Be 'delivery'
        $m = New-Meter; (Late $m 2500).LagMs | Should Be 2500
    }
    It 'one hiccup that delays many events at once is one, not many' {
        $m = New-Meter
        1..20 | ForEach-Object { Late $m 800 5 | Should BeNullOrEmpty }
    }
    It 'reports once a minute at most' {
        $m = New-Meter
        Late $m 2500 | Should Not BeNullOrEmpty; Late $m 2500 | Should BeNullOrEmpty
        $script:awake += 61000; Late $m 2500 | Should Not BeNullOrEmpty
    }
    It 'not in the first minute, not right after boot, not after sleep' {
        $script:awake = 600000L; $m = New-Object SpyCut.Core.LagMeter; $m.AwakeMs = [Func[long]]{ $script:awake }; $m.UpMs = [Func[long]]{ $script:awake }
        Late $m 5000 | Should BeNullOrEmpty; Late $m 5000 | Should BeNullOrEmpty
        $m = New-Meter; $m.UpMs = [Func[long]]{ 100000L }; Late $m 5000 | Should BeNullOrEmpty
        $m = New-Meter; [void](Late $m 10)
        $now = $T0.AddMilliseconds($script:awake - 600000).AddHours(3); $script:awake += 1000          # three hours on the wall, one second awake
        $m.NoteDelivery($now.AddHours(-3), $now) | Should BeNullOrEmpty
    }
    It 'knows how late events normally are on this PC' { $m = New-Meter; $m.UsualMs = 1000; Late $m 1400 | Should BeNullOrEmpty; Late $m 2900 | Should BeNullOrEmpty; Late $m 3100 | Should Not BeNullOrEmpty }
    It 'a read that waited for an idle responder' { $m = New-Meter; $script:awake += 100; (($m.NoteQueue(2500, $T0.AddMilliseconds($script:awake - 600000)))).Where | Should Be 'queue' }
    It 'percentiles for the heartbeat' {
        $m = New-Meter; $m.Percentile(0.5) | Should Be -1
        1..100 | ForEach-Object { [void](Late $m $_) }
        $m.Percentile(0.5) | Should Be 50; $m.Percentile(0.95) | Should Be 95; $m.Max | Should Be 100
    }
}

Describe 'Late events: report and lockdown' {
    function Sig([string]$Kind, [double]$Minutes) { [pscustomobject]@{ utc = $T0.AddMinutes($Minutes).ToString('o'); kind = $Kind; cause = $Kind } }
    function Lock($Signals, [string]$Setting = 'repeat') { (Test-STTamperLockdown -Signals $Signals -Setting $Setting -Mode 'Armed' -Now $T0).Lock }
    It 'a busy PC alone never cuts the network, however often' {
        Lock @((Sig 'tamper-starved' -20), (Sig 'tamper-starved' -10), (Sig 'tamper-starved' 0)) | Should Be $false
        Lock @((Sig 'tamper-starved' 0)) 'always' | Should Be $false
    }
    It 'together with another sign it does' {
        Lock @((Sig 'tamper-log' -10), (Sig 'tamper-starved' 0)) | Should Be $true
        Lock @((Sig 'tamper-starved' -10), (Sig 'tamper-stopped' 0)) | Should Be $true
        Lock @((Sig 'tamper-log' -40), (Sig 'tamper-starved' 0)) | Should Be $false
    }
    InModuleScope SelfDefense {
        Mock Write-STSystemAlert { $script:shown += [pscustomobject]@{ Title = $Title; NoBox = [bool]$NoBox; Details = $Details -join "`n" }; return 'X:\r\SpyCut_ALERT_1.txt' }
        Mock Invoke-STPreventiveLockdown { $script:cuts++; [pscustomobject]@{ Ok = $true; Error = ''; Method = 'wfp' } }
        Mock Get-STTopCpu { return @('97 % of one processor core: X:\t\busy.exe (PID 7)') }
        Mock Add-STLockdownIncident { }
        function New-Item2([bool]$Pending) { $l = New-Object SpyCut.Core.LagReport; $l.LagMs = 2600; $l.Events = 4; $l.Where = 'delivery'; $l.ReadPending = $Pending; [pscustomobject]@{ Lag = $l } }
        $pump = [pscustomobject]@{ Responder = [pscustomobject]@{ LockdownActive = $false } }
        function Use-Fresh([string]$Name) {
            Set-STInstallRootOverride (Join-Path $TestDrive "$Name\SpyCut"); New-Item -ItemType Directory -Path (Get-STPaths).Data -Force | Out-Null
            $script:shown = @(); $script:cuts = 0; return [pscustomobject]@{ Seen = @{} }
        }
        $armed = [pscustomobject]@{ mode = 'Armed' }
        try {
            It 'the first time a report without a message box, then nothing for ten minutes' {
                $s = Use-Fresh 'one'
                Invoke-STStarvedItem -State $s -Item (New-Item2 $false) -Config $armed -Pump $pump
                Invoke-STStarvedItem -State $s -Item (New-Item2 $false) -Config $armed -Pump $pump
                $script:shown.Count | Should Be 1; $script:shown[0].NoBox | Should Be $true; $script:shown[0].Details | Should Match 'busy\.exe'; $script:shown[0].Title | Should Match '2\.6 s'
                $script:cuts | Should Be 0
            }
            It 'a theft was being answered and the network is still open: cut at once (Armed only)' {
                $s = Use-Fresh 'two'
                Invoke-STStarvedItem -State $s -Item (New-Item2 $true) -Config ([pscustomobject]@{ mode = 'Learn' }) -Pump $pump
                $script:cuts | Should Be 0
                Invoke-STStarvedItem -State $s -Item (New-Item2 $true) -Config $armed -Pump $pump
                $script:cuts | Should Be 1; $script:shown[-1].NoBox | Should Be $false; $script:shown[-1].Details | Should Match 'reading protected data'
                Invoke-STStarvedItem -State (Use-Fresh 'three') -Item (New-Item2 $true) -Config $armed -Pump ([pscustomobject]@{ Responder = [pscustomobject]@{ LockdownActive = $true } })
                $script:cuts | Should Be 0
            }
        } finally { Set-STInstallRootOverride $null }
    }
    It 'the busiest programs are found by their real use' {
        $spin = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory (Join-Path $TestDrive 'busy') -Name 'spinner.exe'
        $p = Start-Process -FilePath $spin -ArgumentList 'spin', '20', '1' -WindowStyle Hidden -PassThru
        try { Start-Sleep -Milliseconds 500; (@(Get-STTopCpu) -join "`n") | Should Match 'spinner\.exe' } finally { if (-not $p.HasExited) { $p.Kill(); [void]$p.WaitForExit(3000) } }
    }
}

Describe 'Our own priority' {
    It 'high, never realtime, with memory of its own; a program started from here gets the normal one' {
        # In a process of its own: the test host keeps its priority.

        $code = "`$ErrorActionPreference='Stop'; . { Import-Module '$repo\src\Common.psm1' -DisableNameChecking; Import-STCore }; `$ok = [SpyCut.Core.OwnPriority]::RaiseProcess(64); `$t = [SpyCut.Core.OwnPriority]::RaiseThisThread(); `$c = Start-Process ping.exe -ArgumentList '-n 5 127.0.0.1' -WindowStyle Hidden -PassThru; (`$ok, `$t, [Diagnostics.Process]::GetCurrentProcess().PriorityClass, `$c.PriorityClass) -join ' '; `$c.Kill()"
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command $code
        ($out | Select-Object -Last 1) | Should Be 'True True High Normal'
    }
    It 'compiles the response beforehand' { [SpyCut.Core.OwnPriority]::Prepare([type[]]@([SpyCut.Core.Responder], [SpyCut.Core.Proc])) | Should BeGreaterThan 20 }
}
