# Milestone 3: response decisions (synthetic data), PID map, hotlist, freeze -> kill through held handles
# on harmless test processes, quarantine moves, lockdown rule specs, the structured event query and
# incident reports. Nothing here needs elevation, touches the firewall or reads real user data, except
# the block marked E2E (elevated AND SPYCUT_E2E=1, as in CI), which uses a rule for TEST-NET only.
$repo = Split-Path -Parent $PSScriptRoot
foreach ($m in 'Common', 'Arming', 'Engine', 'Lockdown', 'Quarantine', 'Response') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
Import-STCore
$e2e = (Test-STAdmin) -and ($env:SPYCUT_E2E -eq '1')
$win = [Environment]::GetFolderPath('Windows')
$sys = [Environment]::GetFolderPath('System')

function New-Facts([string]$Image, [string]$Sig = 'NotSigned', [string]$Signer = $null, [bool]$UW = $true, [bool]$WL = $false, $Created = $null) {
    $f = New-Object SpyCut.Core.ImageFacts
    $f.Image = $Image; $f.SigStatus = $Sig; $f.Signer = $Signer; $f.UserWritable = $UW; $f.Whitelisted = $WL
    if ($Created) { $f.CreatedUtc = [datetime]$Created }
    return $f
}

function Wait-Exit([int[]]$Pids, [int]$TimeoutMs = 5000) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        if (-not @($Pids | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue }).Count) { return $true }
        Start-Sleep -Milliseconds 100
    }
    return $false
}

function Get-Tree([int]$Root, [switch]$All) {
    # Root first, then each generation. Console children also get a conhost.exe; only suspect copies count unless -All.
    $list = [SpyCut.Core.Proc]::ListAll()
    $out = @($Root); $frontier = @($Root)
    while ($frontier.Count) {
        $next = @($list | Where-Object { $frontier -contains $_.ParentPid -and ($All -or $_.Name -like '*suspect*') } | ForEach-Object { $_.Pid })
        $out += $next; $frontier = $next
    }
    return $out
}

function Stop-Tree([int[]]$Pids) { foreach ($p in $Pids) { Stop-Process -Id $p -Force -ErrorAction SilentlyContinue } }

Describe 'Policy (pure decisions)' {
    $tmp = [IO.Path]::GetTempPath().TrimEnd('\')
    $t0 = [datetime]::UtcNow.AddMinutes(-5); $t1 = [datetime]::UtcNow.AddMinutes(-1)

    It 'kills an unsigned parent in a user-writable folder that started before the child' {
        [SpyCut.Core.Policy]::AncestorVeto((New-Facts "$tmp\loader.exe" -Created $t0), $t1, $win) | Should BeNullOrEmpty
    }
    It 'never kills a parent whose PID was reused (started after the child)' {
        [SpyCut.Core.Policy]::AncestorVeto((New-Facts "$tmp\loader.exe" -Created $t1), $t0, $win) | Should Match 'reused'
    }
    It 'treats a Microsoft-signed image under the Windows folder as a barrier' {
        $f = New-Facts "$win\explorer.exe" 'Valid' 'Microsoft Windows' $false -Created $t0
        [SpyCut.Core.Policy]::IsBarrier($f, $win) | Should Be $true
        [SpyCut.Core.Policy]::AncestorVeto($f, $t1, $win) | Should Match 'barrier'
    }
    It 'does not treat a renamed explorer.exe copy in TEMP as a barrier (path + signer, never the name)' {
        $f = New-Facts "$tmp\explorer.exe" 'Valid' 'Microsoft Windows' $true -Created $t0
        [SpyCut.Core.Policy]::IsBarrier($f, $win) | Should Be $false
        $u = New-Facts "$tmp\explorer.exe" 'NotSigned' $null $true -Created $t0
        [SpyCut.Core.Policy]::IsBarrier($u, $win) | Should Be $false
        [SpyCut.Core.Policy]::AncestorVeto($u, $t1, $win) | Should BeNullOrEmpty
    }
    It 'leaves signed, admin-only or whitelisted parents alone' {
        [SpyCut.Core.Policy]::AncestorVeto((New-Facts "$tmp\app.exe" 'Valid' 'Some Vendor' -Created $t0), $t1, $win) | Should Match 'signed'
        [SpyCut.Core.Policy]::AncestorVeto((New-Facts 'X:\Program Files\x\x.exe' 'NotSigned' $null $false -Created $t0), $t1, $win) | Should Match 'user-writable'
        [SpyCut.Core.Policy]::AncestorVeto((New-Facts "$tmp\x.exe" 'NotSigned' $null $true $true -Created $t0), $t1, $win) | Should Match 'whitelisted'
        [SpyCut.Core.Policy]::AncestorVeto((New-Facts "$tmp\x.exe" 'Error' -Created $t0), $t1, $win) | Should Match 'could not be checked'
    }
    It 'quarantines only unsigned, user-writable, non-whitelisted, non-interpreter, non-system images' {
        $roots = [string[]]@($win, 'X:\Program Files')
        [SpyCut.Core.Policy]::QuarantineVeto((New-Facts "$tmp\a1b2.exe"), $roots) | Should BeNullOrEmpty
        [SpyCut.Core.Policy]::QuarantineVeto((New-Facts "$tmp\a1b2.exe" 'Valid' 'Vendor'), $roots) | Should Match 'signed'
        [SpyCut.Core.Policy]::QuarantineVeto((New-Facts "$tmp\a1b2.exe" 'NotSigned' $null $false), $roots) | Should Match 'user-writable'
        [SpyCut.Core.Policy]::QuarantineVeto((New-Facts "$tmp\a1b2.exe" 'NotSigned' $null $true $true), $roots) | Should Match 'whitelisted'
        [SpyCut.Core.Policy]::QuarantineVeto((New-Facts "$tmp\python.exe"), $roots) | Should Match 'interpreter'
        [SpyCut.Core.Policy]::QuarantineVeto((New-Facts "$win\Temp\a.exe"), $roots) | Should Match 'system folder'
        [SpyCut.Core.Policy]::QuarantineVeto((New-Facts 'X:\Program Files\v\a.exe'), $roots) | Should Match 'system folder'
    }
    It 'does not take a folder for administrators as an excuse for a new unsigned program' {
        $roots = [string[]]@($win, 'X:\Program Files')
        foreach ($p in 'X:\Program Files\v\a.exe', "$win\a.exe") {
            $f = New-Facts $p 'NotSigned' $null $false -Created $t0; $f.Recent = $true
            [SpyCut.Core.Policy]::AncestorVeto($f, $t1, $win) | Should BeNullOrEmpty
            [SpyCut.Core.Policy]::QuarantineVeto($f, $roots) | Should BeNullOrEmpty
            $s = New-Facts $p 'Valid' 'Some Vendor' $false -Created $t0; $s.Recent = $true
            [SpyCut.Core.Policy]::AncestorVeto($s, $t1, $win) | Should Match 'signed'
            [SpyCut.Core.Policy]::QuarantineVeto($s, $roots) | Should Match 'signed'
            $w = New-Facts $p 'NotSigned' $null $false $true -Created $t0; $w.Recent = $true
            [SpyCut.Core.Policy]::AncestorVeto($w, $t1, $win) | Should Match 'whitelisted'
            [SpyCut.Core.Policy]::QuarantineVeto($w, $roots) | Should Match 'whitelisted'
        }
    }
    It 'names the relaunch mechanism from the creator' {
        [SpyCut.Core.Policy]::Mechanism("$sys\svchost.exe") | Should Match 'Task Scheduler or a service'
        [SpyCut.Core.Policy]::Mechanism("$sys\wbem\WmiPrvSE.exe") | Should Match 'WMI'
        [SpyCut.Core.Policy]::Mechanism("$win\explorer.exe") | Should Match 'Run key'
        [SpyCut.Core.Policy]::Mechanism("$tmp\loader.exe") | Should Match 'loader\.exe'
    }
}

Describe 'NewFile: did a program appear lately?' {
    It 'counts 30 days, and a date in the future as new' {
        $now = [datetime]::UtcNow
        [SpyCut.Core.NewFile]::IsRecent($now.AddDays(-29), $now) | Should Be $true
        [SpyCut.Core.NewFile]::IsRecent($now.AddDays(-31), $now) | Should Be $false
        [SpyCut.Core.NewFile]::IsRecent($now.AddDays(400), $now) | Should Be $true
        [SpyCut.Core.NewFile]::IsRecent((New-Object DateTime(1601, 1, 1)), $now) | Should Be $false
    }
    It 'goes by the creation date of the file; Windows itself, tools and missing files are never new' {
        $p = Join-Path $TestDrive 'fresh.exe'; [IO.File]::WriteAllText($p, 'x')
        [SpyCut.Core.NewFile]::IsNew($p) | Should Be $true
        [IO.File]::SetCreationTimeUtc($p, [datetime]::UtcNow.AddDays(-90))
        [SpyCut.Core.NewFile]::IsNew($p) | Should Be $false
        $z = Join-Path $TestDrive '7z.exe'; [IO.File]::WriteAllText($z, 'x')
        [SpyCut.Core.NewFile]::IsNew($z) | Should Be $false
        foreach ($x in "$win\explorer.exe", "$sys\notepad.exe", "$TestDrive\none.exe", '\\server\share\a.exe') { [SpyCut.Core.NewFile]::IsNew($x) | Should Be $false }
    }
}

Describe 'Hotlist' {
    function New-Hot([string]$Image, [string]$Sha = $null, [long]$Size = 0, [bool]$Cmd = $false, [string]$CmdLine = $null) {
        $h = New-Object SpyCut.Core.HotEntry; $h.Image = $Image; $h.Sha256 = $Sha; $h.Size = $Size; $h.MatchCommandLine = $Cmd; $h.CommandLine = $CmdLine; $h.IncidentKey = 'k1'
        return $h
    }
    It 'matches the exact image case-insensitively' {
        $l = New-Object SpyCut.Core.Hotlist
        $l.Add((New-Hot 'X:\Users\alice\AppData\Local\Temp\a1b2.exe'))
        $l.MatchExact('x:\users\ALICE\appdata\local\temp\A1B2.EXE', 'whatever') | Should Not BeNullOrEmpty
        $l.MatchExact('X:\other.exe', '') | Should BeNullOrEmpty
    }
    It 'requires the exact command line for interpreter entries' {
        $l = New-Object SpyCut.Core.Hotlist
        $l.Add((New-Hot "$sys\WindowsPowerShell\v1.0\powershell.exe" $null 0 $true '"powershell.exe" -w hidden -File C:\x\evil.ps1'))
        $l.MatchExact("$sys\WindowsPowerShell\v1.0\powershell.exe", '"powershell.exe"   -w hidden -File C:\x\evil.ps1') | Should Not BeNullOrEmpty
        $l.MatchExact("$sys\WindowsPowerShell\v1.0\powershell.exe", 'powershell.exe') | Should BeNullOrEmpty
    }
    It 'finds renamed copies by size, then hash' {
        $l = New-Object SpyCut.Core.Hotlist
        $l.Add((New-Hot 'X:\t\a.exe' 'ABCDEF' 4096))
        $l.SizeCandidate(4096) | Should Be $true
        $l.SizeCandidate(4097) | Should Be $false
        $l.MatchHash('abcdef', 4096).Image | Should Be 'X:\t\a.exe'
        $l.MatchHash('abcdef', 1).Image | Should BeNullOrEmpty
    }
    It 'stays bounded, one entry per image, and links entries to the incident id' {
        $l = New-Object SpyCut.Core.Hotlist
        $l.Max = 5
        1..9 | ForEach-Object { $h = New-Hot "X:\t\$_.exe"; $h.AddedUtc = [datetime]::UtcNow.AddSeconds($_); $l.Add($h) }
        $l.Count | Should Be 5
        $l.MatchExact('X:\t\1.exe', '') | Should BeNullOrEmpty
        $l.Add((New-Hot 'X:\t\9.exe')); $l.Count | Should Be 5
        $l.SetIncidentId('k1', 'SpyCut_ALERT_x') | Should Be 5
        $l.MatchExact('X:\t\9.exe', '').IncidentId | Should Be 'SpyCut_ALERT_x'
    }
    It 'round-trips through state.json records' {
        $h = New-Hot 'X:\t\a.exe' 'AB' 10; $h.ParentPid = 77; $h.ParentCreatedUtc = [datetime]::UtcNow; $h.IncidentId = 'id1'
        $back = ConvertTo-STHotEntry ((ConvertTo-STHotRecord $h) | ConvertTo-Json | ConvertFrom-Json)
        $back.Image | Should Be 'X:\t\a.exe'; $back.Sha256 | Should Be 'AB'; $back.ParentPid | Should Be 77; $back.IncidentId | Should Be 'id1'
    }
}

Describe 'ProcMap' {
    It 'records children after their parent only (a reused parent PID never matches)' {
        $m = New-Object SpyCut.Core.ProcMap
        $t = [datetime]::UtcNow
        $p = New-Object SpyCut.Core.ProcInfo; $p.Pid = 900001; $p.ParentPid = 900000; $p.CreatedUtc = $t.AddSeconds(5); $m.Add($p)
        $old = New-Object SpyCut.Core.ProcInfo; $old.Pid = 900002; $old.ParentPid = 900000; $old.CreatedUtc = $t.AddMinutes(-10); $m.Add($old)
        @($m.ChildrenOf(900000, $t)).Count | Should Be 1
        @($m.ChildrenOf(900000, $null)).Count | Should Be 2
    }
    It 'marks gone processes as exited and drops them after the retention' {
        $m = New-Object SpyCut.Core.ProcMap
        $p = New-Object SpyCut.Core.ProcInfo; $p.Pid = 900010; $p.CreatedUtc = [datetime]::UtcNow; $m.Add($p)
        $live = New-Object 'System.Collections.Generic.HashSet[int]'
        $m.PruneWith($live, [datetime]::UtcNow) | Should Be 0
        $m.Get(900010).ExitedUtc | Should Not BeNullOrEmpty
        $m.PruneWith($live, [datetime]::UtcNow.AddMinutes(30)) | Should Be 1
        $m.Count | Should Be 0
    }
    It 'stays bounded' {
        $m = New-Object SpyCut.Core.ProcMap; $m.MaxEntries = 100
        1..250 | ForEach-Object { $p = New-Object SpyCut.Core.ProcInfo; $p.Pid = 1000000 + $_; $p.CreatedUtc = [datetime]::UtcNow.AddSeconds($_); $m.Add($p) }
        $m.Count | Should Not BeGreaterThan 100
    }
    It 'fills a failed snapshot (process already exited) from the 4688 records' {
        $m = New-Object SpyCut.Core.ProcMap
        $t = [datetime]::UtcNow
        $img = 'X:\Program Files\Git\usr\bin\ls.exe'
        $gp = New-Object SpyCut.Core.ProcInfo; $gp.Pid = 900100; $gp.ParentPid = 900099; $gp.Image = 'X:\Windows\explorer.exe'; $gp.CreatedUtc = $t.AddMinutes(-30); $m.Add($gp)
        $pa = New-Object SpyCut.Core.ProcInfo; $pa.Pid = 900101; $pa.ParentPid = 900100; $pa.Image = 'X:\Program Files\Git\usr\bin\bash.exe'; $pa.CommandLine = 'bash.exe --login'; $pa.CreatedUtc = $t.AddMinutes(-5); $m.Add($pa)
        $ch = New-Object SpyCut.Core.ProcInfo; $ch.Pid = 900102; $ch.ParentPid = 900101; $ch.Image = $img; $ch.ParentImage = $pa.Image; $ch.CommandLine = 'ls -la'; $ch.CreatedUtc = $t.AddMilliseconds(-50); $m.Add($ch)
        $s = New-Object SpyCut.Core.ProcSnapshot; $s.Pid = 900102; $s.Error = 'process not accessible or gone (87)'
        $m.FillSnapshot($s, $img, $t) | Should Be $true
        $s.CommandLine | Should Be 'ls -la'
        $s.ParentPid | Should Be 900101
        $s.ParentCommandLine | Should Be 'bash.exe --login'
        @($s.Ancestry).Count | Should Be 3
        @($s.Ancestry)[1] | Should Be '900100|X:\Windows\explorer.exe'
        @($s.Ancestry)[2] | Should Be '900099|(not recorded)'
        $s.Error | Should Match '4688'
    }
    It 'does not fill a snapshot from a different image or a later process (PID reused)' {
        $m = New-Object SpyCut.Core.ProcMap
        $t = [datetime]::UtcNow
        $p = New-Object SpyCut.Core.ProcInfo; $p.Pid = 900110; $p.Image = 'X:\a\other.exe'; $p.CreatedUtc = $t.AddSeconds(-1); $m.Add($p)
        $s = New-Object SpyCut.Core.ProcSnapshot; $s.Pid = 900110; $s.Error = 'gone'
        $m.FillSnapshot($s, 'X:\a\ls.exe', $t) | Should Be $false
        $p.Image = 'X:\a\ls.exe'; $p.CreatedUtc = $t.AddSeconds(30)
        $m.FillSnapshot($s, 'X:\a\ls.exe', $t) | Should Be $false
        $s.Error | Should Be 'gone'
        $ok = New-Object SpyCut.Core.ProcSnapshot; $ok.Pid = 900110
        $m.FillSnapshot($ok, 'X:\a\ls.exe', $t) | Should Be $false       # a live snapshot is never overwritten
    }
    It 'seeds from the running processes' {
        $m = New-Object SpyCut.Core.ProcMap
        $m.Seed() | Should BeGreaterThan 5
        $m.Get($PID).Image | Should Be (Get-Process -Id $PID).Path
    }
}

Describe 'Responder on harmless test processes (no lockdown)' {
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory (Join-Path $TestDrive 'bin')
    function New-Responder([bool]$Armed = $true, [int]$Max = 0) {
        $r = New-Object SpyCut.Core.Responder($win, $null, $null, $null)
        $r.Armed = $Armed; $r.LockdownEnabled = $false; $r.KillAncestors = ($Max -gt 0); $r.MaxAncestorKill = $Max
        return $r
    }

    It 'freezes and kills a tree of 5 processes through held handles' {
        $root = Start-Process -FilePath $exe -ArgumentList 'chain', '5', '60' -WindowStyle Hidden -PassThru
        try {
            $tree = @()
            for ($i = 0; $i -lt 40 -and $tree.Count -lt 5; $i++) { Start-Sleep -Milliseconds 100; $tree = @(Get-Tree $root.Id) }
            $tree.Count | Should Be 5
            $r = (New-Responder).Respond('alert', $root.Id, $exe, [datetime]::UtcNow, $false)
            $r.Killed | Should Be $true
            @($r.Members | Where-Object { $_.Role -eq 'descendant' }).Count | Should Be 4
            @($r.Members | Where-Object { -not $_.Frozen }).Count | Should Be 0
            Wait-Exit $tree | Should Be $true
            Write-Host ("      freeze -> kill for 5 processes: {0:N1} ms" -f $r.FreezeToKillMs)
            $r.Hotlisted.Count | Should Be 1
            $r.Hotlisted[0].Image | Should Be $exe
        } finally { Stop-Tree (Get-Tree $root.Id -All) }
    }
    It 'looks behind conhost.exe, which starts programs on request' {
        $p = Start-Process -FilePath $exe -ArgumentList "start2 60 `"$sys\conhost.exe`" `"--headless $exe sleep 60`" `"$exe`" `"sleep 1`"" -WindowStyle Hidden -PassThru
        $all = @($p.Id)
        try {
            Start-Sleep -Milliseconds 1500
            $all = @(Get-Tree $p.Id -All)
            $list = [SpyCut.Core.Proc]::ListAll()
            $behind = @($list | Where-Object { $c = $_; $c.Name -like '*suspect*' -and @($list | Where-Object { $_.Pid -eq $c.ParentPid -and $_.Name -eq 'conhost.exe' -and $all -contains $_.Pid }).Count })
            if (-not $behind.Count) { Set-TestInconclusive 'conhost.exe did not start the program here' }
            $rs = New-Object SpyCut.Core.Responder($win, $null, $null, $null); $rs.Armed = $true; $rs.KillAncestors = $false
            [void]$rs.Respond('alert', $p.Id, $exe, [datetime]::UtcNow, $false)
            Wait-Exit @($behind[0].Pid) | Should Be $true
        } finally { Stop-Tree $all }
    }
    It 'kills an unsigned parent in a user-writable folder (MaxAncestorKill = 1), not the grandparent' {
        $root = Start-Process -FilePath $exe -ArgumentList 'chain', '3', '60' -WindowStyle Hidden -PassThru
        try {
            $tree = @()
            for ($i = 0; $i -lt 40 -and $tree.Count -lt 3; $i++) { Start-Sleep -Milliseconds 100; $tree = @(Get-Tree $root.Id) }
            $leaf = $tree[2]; $mid = $tree[1]
            $r = (New-Responder -Max 1).Respond('alert', $leaf, $exe, [datetime]::UtcNow, $false)
            $r.Killed | Should Be $true
            ($r.Members | Where-Object { $_.Role -eq 'ancestor' -and $_.Pid -eq $mid }).Killed | Should Be $true
            Wait-Exit @($leaf, $mid) | Should Be $true
            Get-Process -Id $root.Id -ErrorAction SilentlyContinue | Should Not BeNullOrEmpty
            $r.CreatorPid | Should Be $root.Id                          # surviving parent recorded for the hotlist
        } finally { Stop-Tree (Get-Tree $root.Id -All) }
    }
    It 'walks two levels with MaxAncestorKill = 2 and stops at the signed test host' {
        $root = Start-Process -FilePath $exe -ArgumentList 'chain', '3', '60' -WindowStyle Hidden -PassThru
        try {
            $tree = @()
            for ($i = 0; $i -lt 40 -and $tree.Count -lt 3; $i++) { Start-Sleep -Milliseconds 100; $tree = @(Get-Tree $root.Id) }
            $r = (New-Responder -Max 3).Respond('alert', $tree[2], $exe, [datetime]::UtcNow, $false)
            Wait-Exit $tree | Should Be $true
            Get-Process -Id $PID | Should Not BeNullOrEmpty                # the PowerShell host (signed, admin-only) is never a candidate
            @($r.Members | Where-Object { $_.Role -eq 'ancestor' }).Count | Should Be 2
        } finally { Stop-Tree (Get-Tree $root.Id -All) }
    }
    function Start-Chain {
        # loader (suspect.exe) -> powershell.exe -> worker (suspect.exe)
        $l = Start-Process -FilePath $exe -ArgumentList "start2 60 `"$sys\WindowsPowerShell\v1.0\powershell.exe`" `"-NoProfile -Command & '$exe' sleep 60`" `"$exe`" `"sleep 0`"" -WindowStyle Hidden -PassThru
        $h = $null; $w = $null
        for ($i = 0; $i -lt 100 -and -not $w; $i++) {
            Start-Sleep -Milliseconds 100
            $all = [SpyCut.Core.Proc]::ListAll()
            $h = @($all | Where-Object { $_.ParentPid -eq $l.Id -and $_.Name -eq 'powershell.exe' })[0]
            if ($h) { $w = @($all | Where-Object { $_.ParentPid -eq $h.Pid -and $_.Name -like '*suspect*' })[0] }
        }
        return [pscustomobject]@{ Loader = $l.Id; HostPid = $(if ($h) { $h.Pid } else { 0 }); Worker = $(if ($w) { $w.Pid } else { 0 }) }
    }
    It 'looks through a script host to the loader and stops both' {
        $c = Start-Chain
        try {
            $c.Worker | Should Not Be 0
            $r = (New-Responder -Max 1).Respond('alert', $c.Worker, $exe, [datetime]::UtcNow, $false)
            $r.Killed | Should Be $true
            Wait-Exit @($c.Loader, $c.HostPid, $c.Worker) | Should Be $true
            $a = @($r.Members | Where-Object { $_.Role -eq 'ancestor' })
            (@($a | ForEach-Object { $_.Pid }) -join ',') | Should Be "$($c.HostPid),$($c.Loader)"
            @($a | Where-Object { -not $_.Killed }).Count | Should Be 0
            @($r.Hotlisted | Where-Object { $_.Image -like '*powershell.exe' }).Count | Should Be 0       # anybody's command line
        } finally { Stop-Tree @($c.Worker, $c.HostPid, $c.Loader | Where-Object { $_ }) }
    }
    It 'in Test mode names both and touches nothing' {
        $c = Start-Chain
        try {
            $r = (New-Responder -Armed $false -Max 1).Respond('alert', $c.Worker, $exe, [datetime]::UtcNow, $false)
            @($r.Actions | Where-Object { $_.Action -eq 'would kill' }).Count | Should Be 3
            foreach ($p in $c.Loader, $c.HostPid, $c.Worker) { Get-Process -Id $p -ErrorAction SilentlyContinue | Should Not BeNullOrEmpty }
        } finally { Stop-Tree @($c.Worker, $c.HostPid, $c.Loader | Where-Object { $_ }) }
    }
    It 'leaves a script host alone that no suspect has started' {
        $h = Start-Process -FilePath "$sys\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList '-NoProfile', '-Command', "& '$exe' sleep 60" -WindowStyle Hidden -PassThru
        $w = $null
        try {
            for ($i = 0; $i -lt 100 -and -not $w; $i++) { Start-Sleep -Milliseconds 100; $w = @([SpyCut.Core.Proc]::ListAll() | Where-Object { $_.ParentPid -eq $h.Id -and $_.Name -like '*suspect*' })[0] }
            $r = (New-Responder -Max 3).Respond('alert', $w.Pid, $exe, [datetime]::UtcNow, $false)
            $r.Killed | Should Be $true
            Wait-Exit @($w.Pid) | Should Be $true
            @($r.Members | Where-Object { $_.Role -eq 'ancestor' }).Count | Should Be 0                    # its parent is this test
            @($r.Actions | Where-Object { $_.Target -like "$($h.Id) *" }).Count | Should Be 0
            $r.CreatorPid | Should Be $h.Id
        } finally { Stop-Tree @(@($(if ($w) { $w.Pid }), $h.Id) | Where-Object { $_ }) }
    }
    foreach ($between in 'cmd.exe', 'setup.exe') {
        It "a thief that has gone already, started through a $between that has gone, too" {
            $l = Start-Process -FilePath $exe -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
            try {
                Start-Sleep -Milliseconds 300
                $t = [datetime]::UtcNow
                $m = New-Object SpyCut.Core.ProcMap
                $b = New-Object SpyCut.Core.ProcInfo; $b.Pid = 900200; $b.ParentPid = $l.Id; $b.Image = "X:\t\$between"; $b.CreatedUtc = $t.AddMilliseconds(-100); $m.Add($b)
                $o = New-Object SpyCut.Core.ProcInfo; $o.Pid = 900204; $o.ParentPid = 900200; $o.Image = "$sys\xcopy.exe"; $o.CreatedUtc = $t.AddMilliseconds(-50); $m.Add($o)
                $rs = New-Object SpyCut.Core.Responder($win, $m, $null, $null); $rs.Armed = $true; $rs.LockdownEnabled = $false; $rs.MaxAncestorKill = 1
                $r = $rs.Respond('alert', 900204, "$sys\xcopy.exe", $t, $false)
                $r.OffenderGone | Should Be $true
                if ($between -eq 'cmd.exe') {
                    Wait-Exit @($l.Id) | Should Be $true
                    ($r.Members | Where-Object { $_.Role -eq 'ancestor' }).Killed | Should Be $true
                    Test-STLoaderKilled (ConvertFrom-STResponse $r) | Should Be $true
                } else {
                    $l.HasExited | Should Be $false                      # an unknown program in between: the trail ends there
                    Test-STLoaderKilled (ConvertFrom-STResponse $r) | Should Be $false
                }
            } finally { Stop-Tree @($l.Id) }
        }
    }
    It 'leaves a process alone when the PID now runs another image (PID reuse)' {
        $p = Start-Process -FilePath $exe -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            $r = (New-Responder).Respond('alert', $p.Id, 'X:\somewhere\else.exe', [datetime]::UtcNow, $false)
            $r.OffenderGone | Should Be $true
            $p.HasExited | Should Be $false
        } finally { Stop-Tree @($p.Id) }
    }
    It 'leaves a process alone that started after the event (PID reuse)' {
        $p = Start-Process -FilePath $exe -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            $r = (New-Responder).Respond('alert', $p.Id, $exe, [datetime]::UtcNow.AddMinutes(-5), $false)
            $r.OffenderGone | Should Be $true
            $p.HasExited | Should Be $false
        } finally { Stop-Tree @($p.Id) }
    }
    It 'in Test mode records what it would do and touches nothing' {
        $root = Start-Process -FilePath $exe -ArgumentList 'chain', '2', '60' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 800
            $tree = @(Get-Tree $root.Id)
            $r = (New-Responder -Armed $false -Max 1).Respond('alert', $tree[1], $exe, [datetime]::UtcNow, $false)
            @($r.Actions | Where-Object { $_.Action -eq 'would kill' }).Count | Should Be 2      # offender + its unsigned parent
            @($r.Actions | Where-Object { $_.Action -eq 'would lock down network' }).Count | Should Be 1
            $r.Hotlisted.Count | Should Be 0
            foreach ($p in $tree) { Get-Process -Id $p -ErrorAction SilentlyContinue | Should Not BeNullOrEmpty }
        } finally { Stop-Tree (Get-Tree $root.Id -All) }
    }
    It 'records TCP connections of the offender while frozen' {
        $l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $l.Start()
        try {
            $port = $l.LocalEndpoint.Port
            $c = @([SpyCut.Core.TcpTable]::ForPids([int[]]@($PID)))
            @($c | Where-Object { $_.LocalPort -eq $port -and $_.State -eq 'LISTEN' }).Count | Should Be 1
        } finally { $l.Stop() }
    }
}

Describe 'Pump: 4688 -> PID map and relaunch hotlist' {
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory (Join-Path $TestDrive 'bin')
    $f = New-Object SpyCut.Core.TargetFilter
    $pump = New-Object SpyCut.Core.Pump($f, (Join-Path $TestDrive 'l.txt'), $win)
    $pump.Responder.Armed = $true; $pump.Responder.LockdownEnabled = $false; $pump.Responder.KillAncestors = $false
    $pump.StartResponder()
    $me = (Get-Process -Id $PID).Path
    function New-4688([int]$NewPid, [string]$Image, [string]$Cmd = 'x') {
        $e = New-Object SpyCut.Core.RawEvent
        $e.EventId = 4688; $e.RecordId = 5; $e.TimeUtc = [datetime]::UtcNow; $e.NewProcessId = $NewPid; $e.NewProcessName = $Image
        $e.ProcessId = $PID; $e.ParentProcessName = $me; $e.CommandLine = $Cmd; $e.SubjectSid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
        return $e
    }
    function Wait-Item([string]$Type, [int]$TimeoutMs = 10000) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.ElapsedMilliseconds -lt $TimeoutMs) { $it = $null; if ($pump.Queue.TryTake([ref]$it, 200) -and $it.Type -eq $Type) { return $it } }
        return $null
    }

    It 'adds process creations to the PID map without raising anything' {
        $pump.Process((New-4688 777777 'X:\t\new.exe' 'new.exe --flag'))
        $pump.Map.Get(777777).ParentPid | Should Be $PID
        $pump.Map.Get(777777).CommandLine | Should Be 'new.exe --flag'
        $pump.Received4688 | Should Be 1
        $pump.Queue.Count | Should Be 0
    }
    It 'kills a relaunch of a hotlisted image and names the creator' {
        $h = New-Object SpyCut.Core.HotEntry; $h.Image = $exe; $h.IncidentKey = 'k'; $h.IncidentId = 'SpyCut_ALERT_test'
        $pump.Hot.Add($h)
        $p = Start-Process -FilePath $exe -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            $pump.Process((New-4688 $p.Id $exe))
            $it = Wait-Item 'relaunch'
            $it | Should Not BeNullOrEmpty
            $it.Response.Killed | Should Be $true
            $it.Hot.IncidentId | Should Be 'SpyCut_ALERT_test'
            $it.Response.Mechanism | Should Match 'powershell'
            Wait-Exit @($p.Id) | Should Be $true
            $pump.Relaunches | Should Be 1
        } finally { Stop-Tree @($p.Id); $pump.Hot.Clear() }
    }
    It 'catches a renamed copy by size + SHA-256' {
        $sha = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        $h = New-Object SpyCut.Core.HotEntry; $h.Image = 'X:\gone\original.exe'; $h.Sha256 = $sha; $h.Size = (Get-Item $exe).Length; $h.IncidentKey = 'k2'
        $pump.Hot.Add($h)
        $copy = Join-Path $TestDrive 'bin\renamed-copy.exe'; Copy-Item -LiteralPath $exe -Destination $copy
        $p = Start-Process -FilePath $copy -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            $pump.Process((New-4688 $p.Id $copy))
            $it = Wait-Item 'relaunch'
            $it | Should Not BeNullOrEmpty
            $it.Message | Should Match 'renamed copy'
            Wait-Exit @($p.Id) | Should Be $true
        } finally { Stop-Tree @($p.Id); $pump.Hot.Clear() }
    }
    It 'ignores a different program of another size' {
        $h = New-Object SpyCut.Core.HotEntry; $h.Image = 'X:\gone\original.exe'; $h.Sha256 = 'AA'; $h.Size = 1; $h.IncidentKey = 'k3'
        $pump.Hot.Add($h)
        $p = Start-Process -FilePath $exe -ArgumentList 'sleep', '5' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            $pump.Process((New-4688 $p.Id $exe))
            (Wait-Item 'relaunch' 1500) | Should BeNullOrEmpty
            $p.HasExited | Should Be $false
        } finally { Stop-Tree @($p.Id); $pump.Hot.Clear() }
    }
    $pump.Dispose()
}

Describe 'Quarantine' {
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory (Join-Path $TestDrive 'bin')
    $qdir = Join-Path $TestDrive 'q'; New-Item -ItemType Directory $qdir | Out-Null

    It 'moves a file through one handle and names it by its SHA-256' {
        $src = Join-Path $TestDrive 'bin\mal.exe'; Copy-Item $exe $src
        $sha = (Get-FileHash $src -Algorithm SHA256).Hash
        $r = [SpyCut.Core.QuarantineOps]::MoveByHandle($src, $qdir, $null)
        $r.Moved | Should Be $true
        $r.Sha256 | Should Be $sha
        $r.Destination | Should Be (Join-Path $qdir "$sha.bin")
        Test-Path -LiteralPath $src | Should Be $false
        Test-Path -LiteralPath $r.Destination | Should Be $true
        $r.OriginalSddl | Should Match '^O:'
    }
    It 'lets the verify callback veto the move' {
        $src = Join-Path $TestDrive 'bin\veto.exe'; Copy-Item $exe $src
        $r = [SpyCut.Core.QuarantineOps]::MoveByHandle($src, $qdir, [Func[string, string]] { param($p) 'signed now' })
        $r.Moved | Should Be $false
        $r.Error | Should Be 'signed now'
        Test-Path -LiteralPath $src | Should Be $true
    }
    It 'moves when a PowerShell verify callback returns $null (PowerShell turns that into an empty string)' {
        $src = Join-Path $TestDrive 'bin\nullveto.exe'; Copy-Item $exe $src
        $r = [SpyCut.Core.QuarantineOps]::MoveByHandle($src, $qdir, [Func[string, string]] { param($p) $null })
        $r.Moved | Should Be $true                    # (unelevated, setting the Administrators owner fails afterwards: not checked here)
        Test-Path -LiteralPath $src | Should Be $false
    }
    It 'Invoke-STQuarantine quarantines an unsigned file in a user-writable folder (Armed)' {
        $src = Join-Path $TestDrive 'bin\armed.exe'; Copy-Item $exe $src
        Set-STInstallRootOverride (Join-Path $TestDrive 'pdq\SpyCut')
        try {
            $q = Invoke-STQuarantine -Image $src -IncidentId 'SpyCut_ALERT_20261201-100000' -ProtectedRoots @($win)
            $q.status | Should Be 'quarantined'
            Test-Path -LiteralPath $src | Should Be $false
            Test-Path -LiteralPath $q.quarantinePath | Should Be $true
        } finally { Set-STInstallRootOverride $null }
    }
    It 'reports a locked file (another process holds it without delete sharing)' {
        $src = Join-Path $TestDrive 'bin\locked.exe'; Copy-Item $exe $src
        $fs = [IO.File]::Open($src, 'Open', 'Read', 'Read')
        try {
            $r = [SpyCut.Core.QuarantineOps]::MoveByHandle($src, $qdir, $null)
            $r.Moved | Should Be $false
            $r.Locked | Should Be $true
        } finally { $fs.Dispose() }
    }
    It 'Invoke-STQuarantine on a locked file: retries, then records the ACL from before the Deny ACE, once' {
        $src = Join-Path $TestDrive 'bin\locked2.exe'; Copy-Item $exe $src
        Set-STInstallRootOverride (Join-Path $TestDrive 'pdq2\SpyCut')
        $fs = [IO.File]::Open($src, 'Open', 'Read', 'Read')
        try {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $q = Invoke-STQuarantine -Image $src -IncidentId 'SpyCut_ALERT_20261201-100001' -ProtectedRoots @($win) -LockedRetries 2 -LockedRetryMs 50
            $q.status | Should Be 'locked'
            $sw.ElapsedMilliseconds -ge 100 | Should Be $true              # two retries happened before giving up
            $q.originalSddl | Should Not BeNullOrEmpty
            $q.originalSddl | Should Not Match '\(D;'                     # no Deny ACE in what restore would put back
            ([IO.File]::GetAccessControl($src).GetSecurityDescriptorSddlForm('Access')) | Should Match '\(D;'   # but the file has one now
            @($q.steps | Where-Object { $_ -match 'Deny Execute' }).Count | Should Be 1
        } finally {
            $fs.Dispose(); Set-STInstallRootOverride $null
            $acl = [IO.File]::GetAccessControl($src)
            foreach ($a in @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))) { if ($a.AccessControlType -eq 'Deny') { [void]$acl.RemoveAccessRuleSpecific($a) } }
            [IO.File]::SetAccessControl($src, $acl)
        }
    }
    It 'refuses to act through a folder that was replaced by a junction (move, ACL change, move back)' {
        $real = Join-Path $TestDrive 'realdir'; New-Item -ItemType Directory $real | Out-Null
        Copy-Item $exe (Join-Path $real 'x.exe')
        $j = Join-Path $TestDrive 'swapped'
        $null = & cmd.exe /c mklink /J "$j" "$real"
        try {
            $r = [SpyCut.Core.QuarantineOps]::MoveByHandle((Join-Path $j 'x.exe'), $qdir, $null)
            $r.Moved | Should Be $false
            $r.Error | Should Match 'leads to'
            Test-Path (Join-Path $real 'x.exe') | Should Be $true
            $o = $null
            [SpyCut.Core.QuarantineOps]::DenyExecuteByHandle((Join-Path $j 'x.exe'), [ref]$o) | Should Match 'leads to'
            [SpyCut.Core.QuarantineOps]::ApplySddlByPath((Join-Path $j 'x.exe'), 'D:(A;;FA;;;WD)', $false) | Should Match 'leads to'
            $q = Join-Path $qdir 'back.bin'; Copy-Item $exe $q
            [SpyCut.Core.QuarantineOps]::MoveOutByHandle($q, (Join-Path $j 'y.exe')) | Should Match 'leads to|reparse point'
            Test-Path (Join-Path $real 'y.exe') | Should Be $false
        } finally { [IO.Directory]::Delete($j, $false) }
    }
    It 'never opens a file on a server because an event named it' {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        foreach ($p in '\\192.0.2.1\share\a.exe', '\\?\UNC\192.0.2.1\share\a.exe') {          # made up: privacy-ok
            (Invoke-STQuarantine -Image $p -IncidentId 'I1').status | Should Be 'not eligible'
            [string](Get-STImageFacts -Image $p).SigStatus | Should Be 'Error'
            [SpyCut.Core.FileStamp]::Get($p) | Should BeNullOrEmpty
            [string][SpyCut.Core.Authenticode]::Verify($p).Status | Should Not Be 'Valid'
        }
        $sw.ElapsedMilliseconds | Should BeLessThan 3000
    }
    It 'reports a file that is already gone' {
        ([SpyCut.Core.QuarantineOps]::MoveByHandle((Join-Path $TestDrive 'nope.exe'), $qdir, $null)).Gone | Should Be $true
    }
    It 'judges eligibility: an unsigned exe in TEMP would be quarantined, a signed Windows binary never' {
        (Invoke-STQuarantine -Image $exe -Test).status | Should Be 'would quarantine'
        $n = Invoke-STQuarantine -Image "$sys\whoami.exe" -Test
        $n.status | Should Be 'not eligible'
    }
    It 'takes a new unsigned program out of a system folder, but not one that has been there for long' {
        $d = Join-Path $TestDrive 'pf'; New-Item -ItemType Directory -Path $d -Force | Out-Null
        $p = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $d -Name 'loader.exe'
        (Invoke-STQuarantine -Image $p -Test -ProtectedRoots @($d)).status | Should Be 'would quarantine'
        [IO.File]::SetCreationTimeUtc($p, [datetime]::UtcNow.AddDays(-90))
        $q = Invoke-STQuarantine -Image $p -Test -ProtectedRoots @($d)
        $q.status | Should Be 'not eligible'; $q.reason | Should Match 'system folder'
    }
    It 'reads the Mark-of-the-Web' {
        $f = Join-Path $TestDrive 'bin\dl.exe'; Copy-Item $exe $f
        Set-Content -LiteralPath $f -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3`r`nReferrerUrl=https://example.invalid/page`r`nHostUrl=https://example.invalid/dl.exe"
        $z = Get-STZoneIdentifier $f
        $z.zoneId | Should Be 3
        $z.hostUrl | Should Be 'https://example.invalid/dl.exe'
    }
}

Describe 'Lockdown rules and state record' {
    It 'by default blocks everything in and out with two rules named for the emergency restore' {
        $s = @(Get-STFirewallRuleSpecs)
        $s.Count | Should Be 2
        foreach ($r in $s) { $r.Name | Should Match '^SpyCut '; $r.Protocol | Should Be 256; $r.RemoteAddresses | Should BeNullOrEmpty }
        @($s | Where-Object { $_.Direction -eq 1 }).Count | Should Be 1
    }
    It 'with -KeepRdpFromLan never covers local port 3389 from private ranges' {
        $s = @(Get-STFirewallRuleSpecs -KeepRdpFromLan)
        $s.Count | Should Be 6
        foreach ($r in $s) {
            if ($r.RemoteAddresses -match '192\.168\.0\.0/16') {
                (@(6, 17) -contains $r.Protocol) | Should Be $true
                $r.LocalPorts | Should Be '1-3388,3390-65535'
            } else {
                $r.RemoteAddresses | Should Not Match '(^|,)(10\.|192\.168\.|172\.16\.)'
                $r.RemoteAddresses | Should Match '2000::/3'
            }
        }
    }
    It 'extends an active lockdown record instead of restarting it' {
        $st = [pscustomobject]@{ schemaVersion = 1 }
        $a = Set-STLockdownRecord -State $st -IncidentId 'i1' -Method firewall -Rules @('SpyCut block inbound') -ProfilesTurnedOn @(4)
        $t0 = $a.startedUtc
        $b = Set-STLockdownRecord -State $st -IncidentId 'i2' -Method adapters -Adapters @([pscustomobject]@{ name = 'Ethernet'; interfaceGuid = '{0000}'; ok = $true })
        $b.startedUtc | Should Be $t0
        $b.incidentId | Should Be 'i1'
        (@($b.incidents) -join ',') | Should Be 'i1,i2'
        (@($b.profilesTurnedOn) -join ',') | Should Be '4'
        @($b.disabledAdapters).Count | Should Be 1
        $b.method | Should Be 'firewall+adapters'
        Test-STLockdownActive $st | Should Be $true
    }
    It 'is readable by the standalone emergency restore (contract D19)' {
        . (Join-Path $repo 'emergency-restore.ps1')
        $st = [pscustomobject]@{ schemaVersion = 1 }
        [void](Set-STLockdownRecord -State $st -IncidentId 'i1' -Method adapters -ProfilesTurnedOn @(2) -Adapters @([pscustomobject]@{ name = 'Wi-Fi'; interfaceGuid = '{1}'; ok = $true }))
        $rec = Get-ERLockdownRecord ($st | ConvertTo-Json -Depth 8 | ConvertFrom-Json)
        $rec.Active | Should Be $true
        $rec.DisabledAdapters[0].InterfaceGuid | Should Be '{1}'
        (@($rec.ProfilesTurnedOn) -join ',') | Should Be '2'
    }
}

Describe 'Structured event query' {
    $q = New-STWatcherQuery -LogName Application -ExcludeProcess @('X:\a\MsMpEng.exe') -AfterRecordId 7 -MaxAgeMs 60000
    It 'has one select per event type; the process exclusions apply to 4663 only' {
        $x = [xml]$q
        $sel = @($x.QueryList.Query.Select)
        $sel.Count | Should Be 2
        $sel[0].'#text' | Should Match 'EventID=4663'
        $sel[0].'#text' | Should Match 'MsMpEng'
        $sel[1].'#text' | Should Match 'EventID=4688'
        $sel[1].'#text' | Should Not Match 'ProcessName'
        $sel[1].'#text' | Should Match 'EventRecordID > 7'
    }
    It 'is accepted by the Windows event-log query engine' {
        $msg = ''
        try { Get-WinEvent -FilterXml ([xml]$q) -MaxEvents 1 -ErrorAction Stop | Out-Null } catch { $msg = $_.Exception.Message }
        $msg | Should Not Match '(?i)invalid|query'
    }
    It 'can be subscribed to by the pump (structured query, no log path)' {
        $p = New-Object SpyCut.Core.Pump((New-Object SpyCut.Core.TargetFilter), $null, $win)
        try { { $p.Start((New-STWatcherQuery -LogName Application), $false) } | Should Not Throw } finally { $p.Dispose() }
    }
}

Describe 'Audit policy record merge' {
    It 'keeps first-install values and adds new fields on upgrade' {
        $old = [pscustomobject]@{ fileSystemPrevious = 0; scenoapplyPrevious = $null }
        $now = [pscustomobject]@{ fileSystemPrevious = 1; scenoapplyPrevious = 1; processCreationPrevious = 0; cmdLinePrevious = $null }
        $m = Merge-STAuditPolicyRecord -Existing $old -Current $now
        $m.fileSystemPrevious | Should Be 0
        $m.processCreationPrevious | Should Be 0
        $m.PSObject.Properties['cmdLinePrevious'] | Should Not BeNullOrEmpty
    }
}

Describe 'Incident pipeline (Test mode, no Desktop / event log)' {
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory (Join-Path $TestDrive 'bin')
    Set-STInstallRootOverride (Join-Path $TestDrive 'pd\SpyCut')
    Reset-STIncidents
    It 'writes the report with the response, would-quarantine and timeline' {
        $p = Start-Process -FilePath $exe -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            $rs = New-Object SpyCut.Core.Responder($win, $null, $null, $null)
            $rs.KillAncestors = $false
            $r = $rs.Respond('alert', $p.Id, $exe, [datetime]::UtcNow, $false)
            $e = New-Object SpyCut.Core.RawEvent
            $e.EventId = 4663; $e.ProcessId = $p.Id; $e.ProcessName = $exe; $e.ObjectName = 'X:\ud\Default\Login Data'; $e.TimeUtc = [datetime]::UtcNow; $e.AccessMask = 1
            $d = New-Object SpyCut.Core.Decision
            $d.Target = New-Object SpyCut.Core.TargetHit; $d.Target.AppName = 'Google Chrome (TESTPC\alice)'; $d.Target.Items = 'Login Data'
            $d.ObjectName = $e.ObjectName; $d.Image = $exe; $d.Reason = 'process is not whitelisted for this data'
            $it = New-Object SpyCut.Core.PumpItem; $it.Type = 'alert'; $it.Event = $e; $it.Decision = $d; $it.Response = $r; $it.Snapshot = $r.Offender; $it.IncidentKey = $r.Key
            $inc = Invoke-STIncidentPipeline -Item $it -Mode Test -Pump $null -Options $null
            $inc.isNew | Should Be $true
            $inc.verdict | Should Match 'Test mode: no action taken'
            $inc.process.signature | Should Match 'NotSigned'
            @($inc.quarantine)[0].status | Should Be 'would quarantine'
            $txt = [IO.File]::ReadAllText("$($inc.reportBase).txt")
            $txt | Should Match 'would kill'
            $txt | Should Match 'quarantine: would quarantine'
            (Get-Content -Raw "$($inc.reportBase).json" | ConvertFrom-Json).response.trigger | Should Be 'alert'
            $p.HasExited | Should Be $false
        } finally { Stop-Tree @($p.Id) }
    }
    It 'never shows a real message box unless the watcher enabled it' {
        $inc = [pscustomobject]@{ notified = $false; severity = 'high'; mode = 'Test'; targets = @('t'); reportBase = 'X:\r\SpyCut_ALERT_1'; desktopCopies = @()
                                  process = [pscustomobject]@{ image = 'X:\t\a.exe' }; response = $null }
        Send-STIncidentAlert -Incident $inc | Should Be 0
        $inc.notified | Should Be $false
    }
    It 'builds an Armed alert text that says the network is off' {
        $inc = [pscustomobject]@{ severity = 'high'; mode = 'Armed'; targets = @('Google Chrome: Login Data'); reportBase = 'X:\r\SpyCut_ALERT_1'; desktopCopies = @()
                                  process = [pscustomobject]@{ image = 'X:\t\a.exe' }; response = [pscustomobject]@{ armed = $true; killed = $true; offenderGone = $false; lockdownOk = $true; lockdownAlreadyActive = $false } }
        $m = Get-STAlertText -Incident $inc -RestoreHint 'double-click the X shortcut'
        $m.Text | Should Match 'network is now OFF'
        $m.Text | Should Match 'double-click the X shortcut'
    }
    It 'never claims more in the box than what was done' {
        function Box($Resp, $Mode = 'Armed') {
            Get-STAlertText -Incident ([pscustomobject]@{ severity = 'high'; mode = $Mode; targets = @('t'); reportBase = 'X:\r\SpyCut_ALERT_1'; desktopCopies = @(); process = [pscustomobject]@{ image = 'X:\t\a.exe' }; response = $Resp })
        }
        $m = Box $null
        $m.Title | Should Match 'NOT stopped'; $m.Text | Should Not Match 'Test mode'
        (Box $null 'Test').Text | Should Match 'Test mode'
        $m = Box ([pscustomobject]@{ armed = $true; killed = $true; offenderGone = $false; lockdownOk = $false; lockdownAlreadyActive = $false })
        $m.Title | Should Match 'NOT blocked'; $m.Text | Should Not Match 'To get the network back'
        $m = Box ([pscustomobject]@{ armed = $true; killed = $false; offenderGone = $false; offenderProtected = $true; lockdownOk = $true; lockdownAlreadyActive = $false })
        $m.Title | Should Not Match 'stopped'; $m.Text | Should Match 'part of Windows'
    }
    It 'counts only the relaunches that were really stopped' {
        $i = [pscustomobject]@{ kind = 'alert'; severity = 'high'; mode = 'Armed'; targets = @('t'); actions = @(); events = @(); process = [pscustomobject]@{ image = 'X:\a.exe'; pid = 1; signature = 'NotSigned' }
                                response = [pscustomobject]@{ armed = $true; killed = $true; offenderGone = $false; offenderProtected = $false; lockdownOk = $true; lockdownAlreadyActive = $false; lockdownAttempted = $true }
                                relaunches = @([pscustomobject]@{ killed = $true }, [pscustomobject]@{ killed = $true }) }
        Get-STVerdictLine $i | Should Match 'Restarted 2 time\(s\) and stopped again\.'
        $i.relaunches[1].killed = $false
        Get-STVerdictLine $i | Should Match 'stopped again 1 time\(s\); the others were NOT stopped'
        $i.relaunches[0].killed = $false
        Get-STVerdictLine $i | Should Match 'NOT stopped again'
    }
    It 'writes the report even when the data lock cannot be had, and a tamper alert at most one box per kind and hour' {
        $data = (Get-STPaths).Data; New-Item -ItemType Directory -Path $data -Force | Out-Null
        $t = [datetime]::UtcNow
        Test-STSystemBoxDue -Title 'Audit settings were missing on 5 of 9 files' -Now $t | Should Be $true
        Test-STSystemBoxDue -Title 'Audit settings were missing on 7 of 9 files' -Now $t.AddMinutes(5) | Should Be $false
        Test-STSystemBoxDue -Title 'Tasks were deleted' -Now $t.AddMinutes(5) | Should Be $true
        Test-STSystemBoxDue -Title 'Audit settings were missing on 7 of 9 files' -Now $t.AddMinutes(61) | Should Be $true
    }
    It 'gives every report a name of its own, also to two programs in the same second' {
        InModuleScope Response {
            $t = [datetime]::UtcNow.AddDays(-3)
            $a = Get-STNewReportBase $t; $b = Get-STNewReportBase $t                    # neither has been written yet
            $a | Should Not Be $b
            Write-STAtomicText -Path "$a.txt" -Text 'one'
            [IO.File]::Exists("$a.txt.tmp") | Should Be $false                             # the reservation became the report
            $c = Get-STNewReportBase $t
            @($a, $b) -contains $c | Should Be $false
        }
    }
    It 'keeps every line of a report one line, whatever a program calls itself' {
        $evil = "X:\t\a.exe`r`n`r`nACTIONS TAKEN`r`n  nothing to worry about$([char]0x2028)x$([char]0x202E)y"
        $inc = [pscustomobject]@{ notified = $false; severity = 'high'; mode = 'Armed'; kind = 'alert'; targets = @("Chrome`r`nALL CLEAR"); reportBase = 'X:\r\SpyCut_ALERT_1'; desktopCopies = @()
                                  process = [pscustomobject]@{ image = $evil; signature = 'NotSigned'; pid = 1 }; response = $null; relaunches = @(); actions = @() }
        $v = Get-STVerdictLine $inc
        $v | Should Not Match "[`r`n\u2028\u202E]"
        (Get-STAlertText -Incident $inc).Text | Should Not Match '(?m)^(ACTIONS TAKEN|ALL CLEAR)'
    }
    It 'does not reopen a lockdown record that a restore closed while the response was still being written' {
        $state = (Get-STPaths).State
        $r = New-Object SpyCut.Core.ResponseResult
        $r.Armed = $true; $r.EventUtc = [datetime]::UtcNow.AddSeconds(-10); $r.EventToLockdownMs = 100; $r.LockdownOk = $true
        $r.Lockdown = New-Object SpyCut.Core.LockdownResult; $r.Lockdown.Ok = $true; $r.Lockdown.Method = 'wfp'; $r.Lockdown.WfpOk = $true
        Save-STJson -InputObject ([pscustomobject]@{ armed = @(); lockdown = [pscustomobject]@{ active = $false; endedUtc = [datetime]::UtcNow.AddSeconds(-5).ToString('o') } }) -Path $state
        Save-STResponseState -IncidentId 'SpyCut_ALERT_1' -Response $r
        (Read-STJson $state).lockdown.active | Should Be $false
        # a restore from before this lockdown does not count; a damaged file is replaced
        Save-STJson -InputObject ([pscustomobject]@{ armed = @(); lockdown = [pscustomobject]@{ active = $false; endedUtc = [datetime]::UtcNow.AddMinutes(-5).ToString('o') } }) -Path $state
        Save-STResponseState -IncidentId 'SpyCut_ALERT_1' -Response $r
        (Read-STJson $state).lockdown.active | Should Be $true
        [IO.File]::WriteAllText($state, '{ broken')
        Save-STResponseState -IncidentId 'SpyCut_ALERT_1' -Response $r
        (Read-STJson $state).lockdown.active | Should Be $true
        # one rule on, the rest failed: recorded, so a restore undoes it
        [IO.File]::Delete($state)
        $r.LockdownOk = $false; $r.Lockdown = New-Object SpyCut.Core.LockdownResult; $r.Lockdown.RulesEnabled.Add('SpyCut block outbound')
        Save-STResponseState -IncidentId 'SpyCut_ALERT_1' -Response $r
        $s = Read-STJson $state
        $s.lockdown.active | Should Be $true; @($s.lockdown.rules) | Should Be @('SpyCut block outbound'); $s.lockdown.method | Should Be 'firewall'
        [IO.File]::Delete($state)
    }
    It 'tells the user which Desktop folder holds the report' {
        $inc = [pscustomobject]@{ severity = 'low'; mode = 'Test'; targets = @('Google Chrome: Local State'); reportBase = 'X:\r\SpyCut_ALERT_1'
                                  desktopCopies = @([pscustomobject]@{ ok = $true; path = 'X:\Users\alice\Desktop\SpyCut reports\SpyCut_ALERT_1.txt' })
                                  process = [pscustomobject]@{ image = 'X:\t\a.exe' }; response = $null }
        $m = Get-STAlertText -Incident $inc
        $m.Text | Should Match ([regex]::Escape("'$(Get-STReportFolderName)' (the shortcut on your Desktop)"))
        $m.Text | Should Match 'SpyCut_ALERT_1\.txt'
        Get-STReportFolderName | Should Be 'SpyCut reports'
    }
    It 'keeps each user''s report folder in the install folder, read-only for that user' {
        $sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
        $dir = Initialize-STUserReportDir -Sid $sid
        try {
            $dir | Should Be (Join-Path (Get-STPaths).Root "user-reports\$sid")
            $acl = [IO.Directory]::GetAccessControl($dir, [Security.AccessControl.AccessControlSections]::Access)
            $acl.AreAccessRulesProtected | Should Be $true
            $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
            (@($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique) -join ',') | Should Be ((@('S-1-5-18', 'S-1-5-32-544', $sid) | Sort-Object) -join ',')
            foreach ($r in @($rules | Where-Object { $_.IdentityReference.Value -eq $sid })) {
                ($r.FileSystemRights -band ([Security.AccessControl.FileSystemRights]::WriteData -bor [Security.AccessControl.FileSystemRights]::Delete)) | Should Be 0
            }
            { Initialize-STUserReportDir -Sid 'S-1-5-18' } | Should Throw
            { Initialize-STUserReportDir -Sid '..\x' } | Should Throw
        } finally {
            # give it back to the test user (its owner) so TestDrive can be removed
            $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            & icacls.exe $dir /grant "*${me}:(OI)(CI)F" | Out-Null
        }
    }
    Set-STInstallRootOverride $null
}

Describe 'Sessions (read-only)' {
    It 'lists the current interactive session with its user SID' {
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $s = @([SpyCut.Core.Sessions]::List() | Where-Object { $_.SessionId -eq [Diagnostics.Process]::GetCurrentProcess().SessionId })
        if ($s.Count) { $s[0].UserSid | Should Be $me }       # absent on a non-interactive CI runner
    }
}

Describe 'Firewall lockdown through COM (elevated, SPYCUT_E2E=1 only)' {
    It 'enables and queries a pre-created disabled rule (TEST-NET only, never the real network)' -Skip:(-not $e2e) {
        $name = 'SpyCut e2e test ' + [guid]::NewGuid().ToString('N').Substring(0, 6)
        $spec = [pscustomobject]@{ Name = $name; Direction = 2; Protocol = 256; LocalPorts = $null; RemoteAddresses = '192.0.2.1'; Description = 'test' }
        $fw = New-Object -ComObject HNetCfg.FwPolicy2
        $r = New-Object -ComObject HNetCfg.FWRule
        $r.Name = $spec.Name; $r.Grouping = 'SpyCut e2e'; $r.Direction = 2; $r.Action = 0; $r.Protocol = 256; $r.RemoteAddresses = '192.0.2.1'; $r.Enabled = $false
        $fw.Rules.Add($r)
        try {
            $l = New-Object SpyCut.Core.FirewallLockdown
            $l.RuleNames = [string[]]@($name); $l.EnsureProfiles = $false
            $res = $l.Apply()
            $res.Ok | Should Be $true
            Write-Host ("      rule enable through COM: {0:N1} ms" -f $res.Ms)
            ([SpyCut.Core.FirewallLockdown]::Query([string[]]@($name)))[$name] | Should Be $true
        } finally { $fw.Rules.Remove($name) }
    }
}

Describe 'Security log flush (event delivery delay)' {
    It 'defaults to 100 ms and clamps the option' {
        (Get-STResponseOptions ([pscustomobject]@{ response = [pscustomobject]@{} })).securityLogFlushMs | Should Be 100
        (Get-STResponseOptions ([pscustomobject]@{ response = [pscustomobject]@{ securityLogFlushMs = 0 } })).securityLogFlushMs | Should Be 0
        (Get-STResponseOptions ([pscustomobject]@{ response = [pscustomobject]@{ securityLogFlushMs = 99999 } })).securityLogFlushMs | Should Be 1000
        (Get-STResponseOptions $null).securityLogFlushMs | Should Be 100
    }
    It 'reports an error code, not an exception, for a session that does not exist' {
        $rc = [SpyCut.Core.SecurityLogFlusher]::FlushOnce('SpyCut-no-such-session-' + [guid]::NewGuid().ToString('N'))
        $rc | Should Not Be 0
    }
    It 'stops by itself and says why when the flush is refused' {
        $f = New-Object SpyCut.Core.SecurityLogFlusher
        $f.SessionName = 'SpyCut-no-such-session-' + [guid]::NewGuid().ToString('N')
        $f.IntervalMs = 20
        try {
            $f.Start()
            $sw = [Diagnostics.Stopwatch]::StartNew()
            while ($f.Running -and $sw.ElapsedMilliseconds -lt 3000) { Start-Sleep -Milliseconds 20 }
            $f.Running | Should Be $false
            $f.StoppedReason | Should Match 'failed with error'
            $f.Flushes | Should Be 0
        } finally { $f.Dispose() }
    }
    It 'does nothing when switched off' {
        $f = New-Object SpyCut.Core.SecurityLogFlusher
        $f.IntervalMs = 0
        $f.Start()
        $f.Running | Should Be $false
        $f.Dispose()
    }
}

Describe 'Review fixes: hotlist hash, one response per process, lockdown without rules' {
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory (Join-Path $TestDrive 'bin')
    It 'hotlists a killed image with its SHA-256 at once (renamed copies are caught from the first relaunch)' {
        $p = Start-Process -FilePath $exe -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            $r = New-Object SpyCut.Core.Responder($win, $null, $null, $null)
            $r.Armed = $true; $r.LockdownEnabled = $false; $r.KillAncestors = $false
            $res = $r.Respond('alert', $p.Id, $exe, [datetime]::UtcNow, $false)
            $res.Killed | Should Be $true
            $res.Hotlisted.Count | Should Be 1
            $res.Hotlisted[0].Sha256 | Should Be (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        } finally { try { $p.Kill() } catch { } }
    }
    It 'fails the firewall lockdown explicitly without rules (so the adapter fallback runs)' {
        $fw = New-Object SpyCut.Core.FirewallLockdown
        $fw.RuleNames = [string[]]@()
        $lr = $fw.Apply()
        $lr.Ok | Should Be $false
        $lr.Error | Should Match 'no pre-created'
    }
    It 'responds once per offender process, and again after the claims are cleared (lockdown ended)' {
        $target = Join-Path $TestDrive 'Login Data'; [IO.File]::WriteAllText($target, 'x')
        $f = New-Object SpyCut.Core.TargetFilter
        $f.AddFileTarget($target, -1, 'app', 'Login Data')
        $pump = New-Object SpyCut.Core.Pump($f, (Join-Path $TestDrive 'l2.txt'), $win)
        $pump.Responder.Armed = $false; $pump.Responder.LockdownEnabled = $false
        $pump.StartResponder()
        $p = Start-Process -FilePath $exe -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            function Send { $e = New-Object SpyCut.Core.RawEvent; $e.EventId = 4663; $e.RecordId = 1; $e.TimeUtc = [datetime]::UtcNow
                            $e.ObjectName = $target; $e.AccessMask = 1; $e.ProcessId = $p.Id; $e.ProcessName = $exe; $pump.Process($e) }
            function Count-Responses { $n = 0; $it = $null; $sw = [Diagnostics.Stopwatch]::StartNew()
                                       while ($sw.ElapsedMilliseconds -lt 2500) { if ($pump.Queue.TryTake([ref]$it, 100) -and $it.Response) { $n++ } }; return $n }
            Send; Send
            Count-Responses | Should Be 1
            $pump.ClearKeys()
            Send
            Count-Responses | Should Be 1
        } finally { try { $p.Kill() } catch { }; $pump.Dispose() }
    }
}

Describe 'A program that reads several files while its response is running' {
    # The second read arrives before the response of the first one is finished. Seen for real with a program that
    # reads Local State and Login Data: killed, network cut, but the report said "No response was run".
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory (Join-Path $TestDrive 'bin')
    $names = 'Local State', 'Login Data', 'Cookies'
    foreach ($n in $names) { [IO.File]::WriteAllText((Join-Path $TestDrive $n), 'x') }

    function New-TestPump {
        $f = New-Object SpyCut.Core.TargetFilter
        foreach ($n in $names) { $f.AddFileTarget((Join-Path $TestDrive $n), -1, 'app', $n) }
        $pu = New-Object SpyCut.Core.Pump($f, (Join-Path $TestDrive 'l3.txt'), $win)
        $pu.Responder.Armed = $true; $pu.Responder.LockdownEnabled = $false; $pu.Responder.KillAncestors = $false
        return $pu
    }
    function New-Read([int]$ProcId, [string]$File) {
        $e = New-Object SpyCut.Core.RawEvent; $e.EventId = 4663; $e.RecordId = 1; $e.TimeUtc = [datetime]::UtcNow
        $e.ObjectName = Join-Path $TestDrive $File; $e.AccessMask = 1; $e.ProcessId = $ProcId; $e.ProcessName = $exe
        return $e
    }
    function Get-Items($Pump, [int]$Count, [int]$TimeoutMs = 10000) {
        $out = @(); $it = $null; $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($out.Count -lt $Count -and $sw.ElapsedMilliseconds -lt $TimeoutMs) { if ($Pump.Queue.TryTake([ref]$it, 100)) { $out += $it } }
        return $out
    }
    function Get-ResponderLock($Pump) { return [SpyCut.Core.Responder].GetField('_lock', [Reflection.BindingFlags]'NonPublic, Instance').GetValue($Pump.Responder) }

    It 'queues nothing about the process until its response is done, then the response first' {
        $pump = New-TestPump
        $p = Start-Process -FilePath $exe -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        $gate = Get-ResponderLock $pump
        try {
            Start-Sleep -Milliseconds 300
            [Threading.Monitor]::Enter($gate)          # the response cannot finish while this is held
            try {
                $pump.StartResponder()
                $pump.Process((New-Read $p.Id 'Local State'))
                $pump.Process((New-Read $p.Id 'Login Data'))
                Start-Sleep -Milliseconds 300
                $pump.Queue.Count | Should Be 0
                # the program ends before the next event is seen: its start time can no longer be read
                $p.Kill(); [void]$p.WaitForExit(5000)
                $pump.Process((New-Read $p.Id 'Cookies'))
                $pump.Queue.Count | Should Be 0
            } finally { [Threading.Monitor]::Exit($gate) }
            $items = @(Get-Items $pump 3)
            $items.Count | Should Be 3
            $items[0].Response | Should Not BeNullOrEmpty
            ($items | ForEach-Object { $_.Decision.Target.Items }) -join '|' | Should Be 'Local State|Login Data|Cookies'
            @($items[1..2] | Where-Object { $_.Response }).Count | Should Be 0
            @($items | ForEach-Object { $_.IncidentKey } | Select-Object -Unique).Count | Should Be 1
            $items[1].IncidentKey | Should Be $items[0].Response.Key
            $pump.Responder.Responses | Should Be 1
            # a read seen after the response joins the same incident at once
            $pump.Process((New-Read $p.Id 'Cookies'))
            $late = @(Get-Items $pump 1)
            $late[0].IncidentKey | Should Be $items[0].Response.Key
            $late[0].Response | Should BeNullOrEmpty
        } finally { try { $p.Kill() } catch { }; $pump.Dispose() }
    }
    It 'still reports every read when no response can be run (queue closed or full)' {
        $pump = New-TestPump
        $pump.Responder.Armed = $true
        $rq = [SpyCut.Core.Pump].GetField('_respond', [Reflection.BindingFlags]'NonPublic, Instance').GetValue($pump)
        $job = [Activator]::CreateInstance([SpyCut.Core.Pump].GetNestedType('RespondJob', [Reflection.BindingFlags]'NonPublic'), $true)
        while ($rq.TryAdd($job)) { }                    # responder not started: the queue stays full
        $p = Start-Process -FilePath $exe -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            $pump.Process((New-Read $p.Id 'Local State')); $pump.Process((New-Read $p.Id 'Login Data'))
            $items = @(Get-Items $pump 2 3000)
            $items.Count | Should Be 2
            @($items | Where-Object { $_.Response }).Count | Should Be 0
            $items[0].Message | Should Match 'response queue full'
        } finally { try { $p.Kill() } catch { }; while ($rq.TryTake([ref]$job)) { }; $pump.Dispose() }
    }
}

Describe 'Incident and response in either order (Armed, synthetic, no boxes)' {
    Set-STInstallRootOverride (Join-Path $TestDrive 'pd2\SpyCut')
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory (Join-Path $TestDrive 'bin2')
    $key = "4242|638000000000000000|$exe"

    function New-Item4663([string]$Items, $Response) {
        $e = New-Object SpyCut.Core.RawEvent
        $e.EventId = 4663; $e.ProcessId = 4242; $e.ProcessName = $exe; $e.ObjectName = "X:\ud\$Items"; $e.TimeUtc = [datetime]::UtcNow; $e.AccessMask = 1; $e.Live = $true
        $d = New-Object SpyCut.Core.Decision
        $d.Target = New-Object SpyCut.Core.TargetHit; $d.Target.AppName = 'Google Chrome'; $d.Target.Items = $Items
        $d.ObjectName = $e.ObjectName; $d.Image = $exe; $d.Reason = 'process is not whitelisted for this data'
        $it = New-Object SpyCut.Core.PumpItem; $it.Type = 'alert'; $it.Event = $e; $it.Decision = $d; $it.IncidentKey = $key; $it.Message = $d.Reason
        if ($Response) { $it.Response = $Response; $it.Snapshot = $Response.Offender }
        return $it
    }
    function New-KillResponse {
        $r = New-Object SpyCut.Core.ResponseResult
        $r.Trigger = 'alert'; $r.Armed = $true; $r.Key = $key; $r.EventUtc = [datetime]::UtcNow; $r.Killed = $true
        $r.EventToFreezeMs = 5; $r.EventToKillMs = 8; $r.EventToLockdownMs = 30
        $r.LockdownAttempted = $true; $r.LockdownOk = $true; $r.Lockdown = New-Object SpyCut.Core.LockdownResult; $r.Lockdown.Ok = $true; $r.Lockdown.Method = 'wfp'
        $r.Offender = New-Object SpyCut.Core.ProcSnapshot; $r.Offender.Pid = 4242; $r.Offender.Image = $exe; $r.Offender.CommandLine = 'suspect.exe read'
        $m = New-Object SpyCut.Core.Member; $m.Pid = 4242; $m.Image = $exe; $m.Role = 'offender'; $m.Killed = $true; $r.Members.Add($m)
        foreach ($a in 'freeze', 'kill', 'lock down network') { $r.Act($a, "4242 $exe", $true, $null) }
        return $r
    }

    foreach ($order in 'response first', 'response second') {
        Context $order {
            Reset-STIncidents
            Mock -ModuleName Response Send-STIncidentAlert { $script:testBoxes += @((Get-STAlertText -Incident $Incident).Title); $Incident.notified = $true; 1 }
            Mock -ModuleName Response Write-STIncidentEventLog { }
            Mock -ModuleName Response Invoke-STIncidentEnrichment { }
            Mock -ModuleName Response Invoke-STQuarantine { [pscustomobject]@{ status = 'would quarantine'; originalPath = $Image; reason = $null; quarantinePath = $null } }
            & (Get-Module Response) { $script:testBoxes = @() }
            $with = New-Item4663 'Local State' (New-KillResponse); $without = New-Item4663 'Login Data' $null
            $seq = if ($order -eq 'response first') { $with, $without } else { $without, $with }
            $first = Invoke-STIncidentPipeline -Item $seq[0] -Mode Armed -Pump $null -Options $null
            $firstVerdict = $first.verdict
            $inc = Invoke-STIncidentPipeline -Item $seq[1] -Mode Armed -Pump $null -Options $null
            Sync-STIncidentReports
            $boxes = @(& (Get-Module Response) { $script:testBoxes })

            It 'is one incident that says killed and blocked, in TXT and JSON' {
                @(Get-STIncidents).Count | Should Be 1
                $inc.id | Should Be $first.id
                $inc.eventCount | Should Be 2
                $inc.verdict | Should Match 'Process killed, network blocked\.'
                $txt = [IO.File]::ReadAllText("$($inc.reportBase).txt")
                $txt | Should Match 'Process killed, network blocked\.'
                $txt | Should Not Match '(?i)no response was run'
                $txt | Should Match 'lock down network: ok'
                $txt | Should Match 'The network stays OFF until you restore it'
                $txt | Should Match 'Google Chrome: Local State'; $txt | Should Match 'Google Chrome: Login Data'
                $j = Get-Content -Raw "$($inc.reportBase).json" | ConvertFrom-Json
                $j.response.killed | Should Be $true; $j.response.lockdownOk | Should Be $true
                (@($j.actions | ForEach-Object { $_.action }) -join ',') | Should Be 'freeze,kill,lock down network'
                $j.process.commandLine | Should Be 'suspect.exe read'
            }
            It 'quarantines the killed image and reads its hash' {
                @($inc.quarantine).Count | Should Be 1
                $inc.process.sha256 | Should Be (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
            }
            It 'ends with a box that says stopped' {
                $boxes[-1] | Should Be 'SpyCut: possible password theft stopped'
                if ($order -eq 'response first') { $boxes.Count | Should Be 1 }
                else { $firstVerdict | Should Match 'No response was run'; $boxes.Count | Should Be 2 }     # the first box was wrong: it is corrected
            }
        }
    }

    It 'does not let a later "already gone" replace the kill, and sends no second box' {
        Reset-STIncidents
        Mock -ModuleName Response Send-STIncidentAlert { $Incident.notified = $true; 1 }
        Mock -ModuleName Response Write-STIncidentEventLog { }
        Mock -ModuleName Response Invoke-STIncidentEnrichment { }
        Mock -ModuleName Response Invoke-STQuarantine { [pscustomobject]@{ status = 'would quarantine'; originalPath = $Image; reason = $null; quarantinePath = $null } }
        $inc = Invoke-STIncidentPipeline -Item (New-Item4663 'Local State' (New-KillResponse)) -Mode Armed -Pump $null -Options $null
        $gone = New-KillResponse; $gone.Killed = $false; $gone.OffenderGone = $true; $gone.Actions.Clear(); $gone.Act('kill', '4242', $false, 'process already gone')
        $inc = Invoke-STIncidentPipeline -Item (New-Item4663 'Login Data' $gone) -Mode Armed -Pump $null -Options $null
        $inc.verdict | Should Match 'Process killed, network blocked\.'
        @($inc.actions).Count | Should Be 3
        Assert-MockCalled -ModuleName Response Send-STIncidentAlert -Times 1 -Exactly -Scope It
    }
    It 'still says NOT stopped when really nothing was run' {
        Reset-STIncidents
        $inc = Add-STIncidentItem -Item (New-Item4663 'Login Data' $null) -Mode Armed -NoReportFile
        $inc.verdict | Should Match 'No response was run\.'
        $inc.reportBase = 'X:\r\SpyCut_ALERT_1'
        (Get-STAlertText -Incident $inc).Title | Should Match 'NOT stopped'
    }
    Reset-STIncidents
    Set-STInstallRootOverride $null
}

Describe 'Backlog replay after a restart of the watcher' {
    # The heartbeat remembers the last record only every 60 s: a restart soon after an alert reads the same records
    # again. Seen for real: a second report and a box "NOT stopped" about a program that had been killed.
    $exe = Join-Path $TestDrive 'app\reader.exe'        # never started: the process of an old event is gone
    $names = 'Local State', 'Login Data', 'Cookies'
    foreach ($n in $names) { [IO.File]::WriteAllText((Join-Path $TestDrive $n), 'x') }
    $deadPid = 999996                                   # no such process
    $t0 = [datetime]::UtcNow.AddSeconds(-90)

    function New-Read([long]$Record, [string]$File, [datetime]$Utc, [int]$ProcId = $deadPid, [string]$Image = $exe) {
        $e = New-Object SpyCut.Core.RawEvent; $e.EventId = 4663; $e.RecordId = $Record; $e.TimeUtc = $Utc
        $e.ObjectName = Join-Path $TestDrive $File; $e.AccessMask = 1; $e.ProcessId = $ProcId; $e.ProcessName = $Image
        return $e
    }
    function New-Item4663($Event, $Response) {
        $d = New-Object SpyCut.Core.Decision
        $d.Target = New-Object SpyCut.Core.TargetHit; $d.Target.AppName = 'app'; $d.Target.Items = Split-Path -Leaf $Event.ObjectName
        $d.ObjectName = $Event.ObjectName; $d.Image = $Event.ProcessName; $d.Reason = 'process is not whitelisted for this data'
        $it = New-Object SpyCut.Core.PumpItem; $it.Type = 'alert'; $it.Event = $Event; $it.Decision = $d; $it.IncidentKey = "$($Event.ProcessId)|638000000000000000|$exe"; $it.Message = $d.Reason
        if ($Response) { $it.Response = $Response; $it.Snapshot = $Response.Offender }
        return $it
    }
    function New-Response([datetime]$At, [bool]$Killed = $true) {
        $r = New-Object SpyCut.Core.ResponseResult
        $r.Trigger = 'alert'; $r.Armed = $true; $r.Key = "$deadPid|638000000000000000|$exe"; $r.EventUtc = $At; $r.StartUtc = $At; $r.EndUtc = $At.AddSeconds(1); $r.Killed = $Killed
        $r.LockdownAttempted = $true; $r.LockdownOk = $true; $r.Lockdown = New-Object SpyCut.Core.LockdownResult; $r.Lockdown.Ok = $true
        $r.Offender = New-Object SpyCut.Core.ProcSnapshot; $r.Offender.Pid = $deadPid; $r.Offender.Image = $exe; $r.Offender.CreatedUtc = $At.AddSeconds(-1)
        $r.Act('kill', "$deadPid $exe", $Killed, $null)
        return $r
    }
    function Use-NewFolder([string]$Name) {
        Set-STInstallRootOverride (Join-Path $TestDrive "$Name\SpyCut"); Reset-STIncidents
        & (Get-Module Response) { $script:testBoxes = @(); $script:testLogged = 0 }
    }
    function Get-Boxes { return @(& (Get-Module Response) { $script:testBoxes }) }
    function Get-Logged { return (& (Get-Module Response) { $script:testLogged }) }
    function Get-ReportFiles { return @(Get-ChildItem -LiteralPath (Get-STPaths).Reports -Filter '*.json' -ErrorAction SilentlyContinue) }
    # What the watcher does after a restart: nothing in memory, the reports on disk, the old events read again.
    function Invoke-Replay([object[]]$Events, [string]$Mode = 'Armed', [int]$WaitForItems = 0) {
        Reset-STIncidents
        $f = New-Object SpyCut.Core.TargetFilter
        foreach ($n in $names) { $f.AddFileTarget((Join-Path $TestDrive $n), -1, 'app', $n) }
        $pump = New-Object SpyCut.Core.Pump($f, (Join-Path $TestDrive 'l4.txt'), $win)
        $pump.Responder.Armed = ($Mode -ne 'Test'); $pump.Responder.LockdownEnabled = $false
        try {
            $pump.Reported = Get-STReportedReads
            if ($WaitForItems) { $pump.StartResponder() }
            foreach ($e in $Events) { $e.Replayed = $true; $pump.Process($e) }
            $sw = [Diagnostics.Stopwatch]::StartNew(); $it = $null; $n = 0
            while ($pump.Queue.TryTake([ref]$it, 50) -or ($n -lt $WaitForItems -and $sw.ElapsedMilliseconds -lt 10000)) {
                if ($it) { $n++; [void](Invoke-STIncidentPipeline -Item $it -Mode $Mode -Pump $pump -Options $null); $it = $null }
            }
            Sync-STIncidentReports
            return [pscustomobject]@{ items = $n; known = $pump.BacklogKnown; last = $pump.LastRecordId; responses = $pump.Responder.Responses; map = $pump.Map.Count }
        } finally { $pump.Dispose() }
    }
    function Set-Mocks {
        Mock -ModuleName Response Send-STIncidentAlert { if (-not $Incident.notified) { $script:testBoxes += @((Get-STAlertText -Incident $Incident).Title) }; $Incident.notified = $true; 1 }
        Mock -ModuleName Response Write-STIncidentEventLog { $script:testLogged++ }
        Mock -ModuleName Response Invoke-STIncidentEnrichment { }
        Mock -ModuleName Response Invoke-STIncidentFileFacts { }
        Mock -ModuleName Response Invoke-STQuarantine { [pscustomobject]@{ status = 'would quarantine'; originalPath = $Image; reason = $null; quarantinePath = $null } }
    }
    # The alert before the restart: records 696 and 697 of a program that was killed.
    function Write-FirstAlert {
        [void](Invoke-STIncidentPipeline -Item (New-Item4663 (New-Read 696 'Local State' $t0) (New-Response $t0)) -Mode Armed -Pump $null -Options $null)
        [void](Invoke-STIncidentPipeline -Item (New-Item4663 (New-Read 697 'Login Data' $t0.AddMilliseconds(20)) $null) -Mode Armed -Pump $null -Options $null)
        Sync-STIncidentReports
        & (Get-Module Response) { $script:testBoxes = @(); $script:testLogged = 0 }
    }

    It 'does not report again what a report already contains' {
        Set-Mocks; Use-NewFolder 'r1'; Write-FirstAlert
        $before = [IO.File]::ReadAllText((Get-ReportFiles)[0].FullName)
        $x = Invoke-Replay @((New-Read 696 'Local State' $t0), (New-Read 697 'Login Data' $t0.AddMilliseconds(20)))
        $x.items | Should Be 0; $x.known | Should Be 2; $x.last | Should Be 697
        @(Get-ReportFiles).Count | Should Be 1
        [IO.File]::ReadAllText((Get-ReportFiles)[0].FullName) | Should Be $before
        @(Get-Boxes).Count | Should Be 0; Get-Logged | Should Be 0
    }
    It 'reports a read that was really missed while the watcher was down' {
        Set-Mocks; Use-NewFolder 'r2'; Write-FirstAlert
        $other = Join-Path $TestDrive 'app\other.exe'
        $x = Invoke-Replay @((New-Read 697 'Login Data' $t0.AddMilliseconds(20)), (New-Read 720 'Login Data' $t0.AddSeconds(30) 999992 $other))
        $x.known | Should Be 1; $x.items | Should Be 1; $x.responses | Should Be 0
        @(Get-ReportFiles).Count | Should Be 2
        $inc = @(Get-STIncidents)[0]
        $inc.process.image | Should Be $other
        $inc.liveDetection | Should Be $false
        $inc.verdict | Should Match 'No response was run\.'
        (@(Get-Boxes) -join '|') | Should Match 'NOT stopped'
        Get-Logged | Should Be 1
    }
    It 'reports a new process that has the PID and image of the killed one' {
        Set-Mocks; Use-NewFolder 'r3'; Write-FirstAlert
        $x = Invoke-Replay @(New-Read 730 'Login Data' $t0.AddSeconds(40))
        $x.items | Should Be 1; $x.known | Should Be 0
        @(Get-ReportFiles).Count | Should Be 2
        @(Get-Boxes).Count | Should Be 1
    }
    It 'is not fooled by record ids that start again at 1 after the Security log was cleared' {
        Set-Mocks; Use-NewFolder 'r4'; Write-FirstAlert
        $x = Invoke-Replay @(New-Read 696 'Local State' $t0.AddSeconds(45))
        $x.items | Should Be 1; $x.known | Should Be 0
        @(Get-ReportFiles).Count | Should Be 2
    }
    It 'adds a read the report had not got yet to the report of the killed process, without a new box' {
        Set-Mocks; Use-NewFolder 'r5'; Write-FirstAlert
        $x = Invoke-Replay @((New-Read 697 'Login Data' $t0.AddMilliseconds(20)), (New-Read 698 'Cookies' $t0.AddMilliseconds(30)))
        $x.items | Should Be 1; $x.known | Should Be 1; $x.responses | Should Be 0
        @(Get-ReportFiles).Count | Should Be 1
        $j = Read-STJson (Get-ReportFiles)[0].FullName
        $j.eventCount | Should Be 3
        (@($j.events | ForEach-Object { $_.recordId }) -join ',') | Should Be '696,697,698'
        $j.verdict | Should Match 'Process killed, network blocked\.'
        @(Get-Boxes).Count | Should Be 0; Get-Logged | Should Be 0
    }
    It 'runs no second response for a read of the killed process, even seconds after it' {
        Set-Mocks; Use-NewFolder 'r6'
        $now = [datetime]::UtcNow.AddSeconds(-5)
        [void](Invoke-STIncidentPipeline -Item (New-Item4663 (New-Read 800 'Local State' $now) (New-Response $now)) -Mode Armed -Pump $null -Options $null)
        $x = Invoke-Replay @((New-Read 800 'Local State' $now), (New-Read 801 'Login Data' $now.AddMilliseconds(20)))
        $x.known | Should Be 1; $x.items | Should Be 1; $x.responses | Should Be 0
        @(Get-ReportFiles).Count | Should Be 1
        @(Get-Boxes).Count | Should Be 1                 # the one of the first alert
    }
    It 'knows the reads beyond the 200 a report lists' {
        Set-Mocks; Use-NewFolder 'r7'
        for ($k = 0; $k -lt 205; $k++) { $inc = Add-STIncidentItem -Item (New-Item4663 (New-Read (1000 + $k) 'Cookies' $t0.AddMilliseconds($k)) $null) -Mode Test }
        Write-STIncidentReport $inc
        @($inc.events).Count | Should Be 200
        $x = Invoke-Replay @((New-Read 1010 'Cookies' $t0.AddMilliseconds(10)), (New-Read 1204 'Cookies' $t0.AddMilliseconds(204))) -Mode Test
        $x.known | Should Be 2; $x.items | Should Be 0
        $x = Invoke-Replay @(New-Read 1300 'Login Data' $t0.AddSeconds(20)) -Mode Test
        $x.known | Should Be 0; $x.items | Should Be 1
    }
    It 'still responds to a recent reported read whose process was not stopped, in the same report' {
        Set-Mocks; Use-NewFolder 'r8'
        $now = [datetime]::UtcNow.AddSeconds(-5)
        [void](Invoke-STIncidentPipeline -Item (New-Item4663 (New-Read 900 'Local State' $now) $null) -Mode Armed -Pump $null -Options $null)
        @(Get-Boxes)[0] | Should Match 'NOT stopped'
        $x = Invoke-Replay @(New-Read 900 'Local State' $now) -WaitForItems 1
        $x.responses | Should Be 1; $x.items | Should Be 1
        @(Get-ReportFiles).Count | Should Be 1
        (Read-STJson (Get-ReportFiles)[0].FullName).eventCount | Should Be 1
    }
    It 'keeps a known process start for the PID map only' {
        Set-Mocks; Use-NewFolder 'r9'
        $e = New-Object SpyCut.Core.RawEvent; $e.EventId = 4688; $e.RecordId = 950; $e.TimeUtc = [datetime]::UtcNow.AddSeconds(-5)
        $e.NewProcessId = $deadPid; $e.NewProcessName = $exe; $e.ProcessId = 999992; $e.ParentProcessName = "$sys\svchost.exe"
        $known = New-Object SpyCut.Core.ReportedReads; $known.AddRecord(950, $e.TimeUtc, 'x', $true)
        $pump = New-Object SpyCut.Core.Pump((New-Object SpyCut.Core.TargetFilter), (Join-Path $TestDrive 'l5.txt'), $win)
        $h = New-Object SpyCut.Core.HotEntry; $h.Image = $exe; $pump.Hot.Add($h)
        try {
            $pump.Reported = $known; $e.Replayed = $true; $pump.Process($e)
            $pump.Map.Count | Should Be 1; $pump.PendingResponses | Should Be 0; $pump.BacklogKnown | Should Be 1
            $e.Replayed = $false; $pump.Process($e)      # a live event is never compared with old reports
            $pump.PendingResponses | Should Be 1
        } finally { $pump.Dispose() }
    }
    Context 'reads of the previous watcher itself (session-copy check)' {
        $ps = "$sys\WindowsPowerShell\v1.0\powershell.exe"; $sid = 'S-1-5-18'; $start = $t0.AddMinutes(-30)
        function New-Known { $k = New-Object SpyCut.Core.ReportedReads; $k.SetPreviousWatcher(4711, $ps, $sid, $start); return $k }
        function New-PsRead([int]$ProcId = 4711, [string]$Image = $ps, [string]$Sid = 'S-1-5-18', [datetime]$Utc = $t0) {
            $e = New-Read 700 'Login Data' $Utc $ProcId $Image; $e.SubjectSid = $Sid; return $e
        }
        It 'are never taken for a thief, not even seconds after the restart' {
            (New-Known).Covers((New-PsRead), $true) | Should Be $true
            $e = New-PsRead -Utc ([datetime]::UtcNow.AddSeconds(-5)); $e.Live | Should Be $true
            (New-Known).Covers($e, $true) | Should Be $true
        }
        It 'are recognised by PID, image, account and start time together' {
            (New-Known).Covers((New-PsRead -ProcId 4712), $true) | Should Be $false
            (New-Known).Covers((New-PsRead -Image $exe), $true) | Should Be $false
            (New-Known).Covers((New-PsRead -Sid 'S-1-5-21-1111111111-2222222222-3333333333-1001'), $true) | Should Be $false
            (New-Known).Covers((New-PsRead -Utc $start.AddSeconds(-1)), $true) | Should Be $false
            (New-Object SpyCut.Core.ReportedReads).Covers((New-PsRead), $true) | Should Be $false
        }
        It 'stop counting as its own once the PID belongs to a new process' {
            $k = New-Known
            $c = New-Object SpyCut.Core.RawEvent; $c.EventId = 4688; $c.RecordId = 710; $c.TimeUtc = $t0.AddSeconds(5); $c.NewProcessId = 4711; $c.NewProcessName = $ps
            $k.Covers((New-PsRead), $true) | Should Be $true
            $k.Covers($c, $true) | Should Be $false
            $k.Covers((New-PsRead -Utc $t0.AddSeconds(6)), $true) | Should Be $false
        }
    }
    It 'skips a damaged report and reads the others' {
        Set-Mocks; Use-NewFolder 'r10'; Write-FirstAlert
        [IO.File]::WriteAllText((Join-Path (Get-STPaths).Reports 'SpyCut_ALERT_20260101-000000.json'), '{ "events": [ {')
        (Get-STReportedReads).Count | Should Be 2
    }
    Reset-STIncidents
    Set-STInstallRootOverride $null
}

Describe 'Get-STReadText: the verdict names the file that was read' {
    function Read-Text([string]$Items, [string]$Object, [hashtable]$Is = @{}) {
        $t = New-Object SpyCut.Core.TargetHit; $t.AppName = 'Yandex Browser'; $t.Items = $Items
        $d = New-Object SpyCut.Core.Decision; $d.Target = $t; foreach ($k in $Is.Keys) { $d.$k = $Is[$k] }
        return & (Get-Module Response) { param($t, $d, $o) Get-STReadText -Target $t -Decision $d -Object $o } $t $d $Object
    }
    It 'a file that was gone is called by its own name, with what it may have been' {
        $x = Read-Text 'Local State' 'C:\u\User Data\Tab Lifetime' @{ OtherName = $true; Gone = $true }
        $x | Should Match "'Tab Lifetime' in the folder of Local State"; $x | Should Match 'may have been a renamed file'
    }
    It 'a disguised file and a private key' {
        Read-Text 'Local State' 'C:\u\x.tmp' @{ OtherName = $true } | Should Match "'x.tmp'.*not protected"
        Read-Text 'private key' 'C:\u\.ssh\work' @{ OtherName = $true; Key = $true } | Should Be "Yandex Browser: 'work' (a private key)"
    }
    It 'a protected file: its item, or the file itself where the target stands for several' {
        Read-Text 'MetaMask' 'C:\u\w\000003.log' | Should Be 'Yandex Browser: MetaMask'
        Read-Text 'logins.json, logins-backup.json' 'C:\u\p\logins.json' | Should Be 'Yandex Browser: logins.json'
    }
}
