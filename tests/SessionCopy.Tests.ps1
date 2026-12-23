# D52: Telegram Desktop started on a COPY of the user's session (-workdir pointing at a copied tdata, or a
# Telegram.exe dropped next to one). Synthetic folders in TestDrive with random key_datas bytes; a harmless test
# program stands in for Telegram. Nothing here needs elevation, starts Telegram or touches real user data.
$repo = Split-Path -Parent $PSScriptRoot
foreach ($m in 'Common', 'Engine', 'Lockdown', 'Quarantine', 'Response') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
Import-STCore
$win = [Environment]::GetFolderPath('Windows')

function New-Tdata([string]$Root, [byte[]]$Bytes) {
    New-Item -ItemType Directory -Force -Path (Join-Path $Root 'tdata') | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $Root 'tdata\key_datas'), $Bytes)
    return $Root
}
function New-Bytes([int]$Seed) { $b = New-Object byte[] 300; (New-Object Random($Seed)).NextBytes($b); return , $b }

Describe 'Telegram data folder of a new process (pure)' {
    It 'reads -workdir in every spelling Telegram accepts, with spaces and quotes' {
        [SpyCut.Core.SessionCopyWatch]::WorkdirArg('"X:\a b\Telegram.exe" -workdir "X:\copy here" -noupdate') | Should Be 'X:\copy here'
        [SpyCut.Core.SessionCopyWatch]::WorkdirArg('Telegram.exe --workdir X:\c') | Should Be 'X:\c'
        [SpyCut.Core.SessionCopyWatch]::WorkdirArg('Telegram.exe -WORKDIR=X:\c') | Should Be 'X:\c'
        [SpyCut.Core.SessionCopyWatch]::WorkdirArg('Telegram.exe -autostart') | Should Be $null
        [SpyCut.Core.SessionCopyWatch]::WorkdirArg('"X:\-workdir\Telegram.exe"') | Should Be $null      # the program name is never an option
        [SpyCut.Core.SessionCopyWatch]::WorkdirArg('') | Should Be $null
    }
    It 'checks the -workdir folder and the program''s own folder, never a folder under Windows' {
        $c = @([SpyCut.Core.SessionCopyWatch]::CandidateRoots('X:\t\Telegram.exe', 'X:\t\Telegram.exe -workdir X:\copy\', $win, $null))
        $c.Count | Should Be 2
        $c[0].Key | Should Be 'X:\copy'
        $c[0].Value | Should Be '-workdir'
        $c[1].Key | Should Be 'X:\t'
        $c[1].Value | Should Match 'portable'
        @([SpyCut.Core.SessionCopyWatch]::CandidateRoots("$win\System32\cmd.exe", 'cmd.exe /c x', $win, $null)).Count | Should Be 0
        $r = @([SpyCut.Core.SessionCopyWatch]::CandidateRoots('X:\t\Telegram.exe', 'Telegram.exe -workdir sub', $win, $null))
        $r[0].Key | Should Be 'X:\t\sub'                                                                   # relative: against the program's folder
        $r = @([SpyCut.Core.SessionCopyWatch]::CandidateRoots('X:\t\Telegram.exe', 'Telegram.exe -workdir sub', $win, 'X:\where it was started\'))
        $r[0].Key | Should Be 'X:\where it was started\sub'                                                # and first against its current folder, if known
        $r[1].Key | Should Be 'X:\t\sub'
    }
    It 'never looks at a folder on a server, however it is spelled' {
        foreach ($p in '\\192.0.2.1\share\c', '//192.0.2.1/share/c', '\\?\UNC\192.0.2.1\share\c', '\\.\UNC\192.0.2.1\share\c', '\\?\GLOBALROOT\Device\Mup\192.0.2.1\share\c') {          # made up: privacy-ok
            $c = @([SpyCut.Core.SessionCopyWatch]::CandidateRoots('X:\t\Telegram.exe', "Telegram.exe -workdir $p", $win, $null))
            $c.Count | Should Be 1; $c[0].Key | Should Be 'X:\t'
            @([SpyCut.Core.SessionCopyWatch]::CandidateRoots("$p\Telegram.exe", 'Telegram.exe', $win, $null)).Count | Should Be 0
            @([SpyCut.Core.SessionCopyWatch]::CandidateRoots('X:\t\Telegram.exe', 'Telegram.exe -workdir sub', $win, $p)).Count | Should Be 2
        }
    }
}

Describe 'Session copy check (synthetic tdata folders)' {
    $real = New-Tdata (Join-Path $TestDrive 'AppData\Telegram Desktop') (New-Bytes 1)
    $copy = New-Tdata (Join-Path $TestDrive 'Temp\x1') (New-Bytes 1)
    $other = New-Tdata (Join-Path $TestDrive 'Portable Telegram') (New-Bytes 2)
    $w = New-Object SpyCut.Core.SessionCopyWatch
    $w.SystemRoot = $win
    It 'finds nothing without known folders' {
        $w.Check((Join-Path $copy 'Telegram.exe'), 'Telegram.exe') | Should Be $null
    }
    It 'recognizes the start on a byte-identical copy, by -workdir and in portable mode' {
        $w.AddRoot('Telegram Desktop (TESTPC\alice)', $real)
        $h = $w.Check((Join-Path $real 'Telegram.exe'), ('"' + (Join-Path $real 'Telegram.exe') + '" -workdir "' + $copy + '"'))
        $h | Should Not Be $null
        $h.AppName | Should Be 'Telegram Desktop (TESTPC\alice)'
        $h.CopyRoot | Should Be $copy
        $h.RealRoot | Should Be $real
        $h.How | Should Be '-workdir'
        $p = $w.Check((Join-Path $copy 'tg.exe'), 'tg.exe')
        $p.How | Should Match 'portable'
    }
    It 'finds a copy named relative to the folder the program was started in' {
        $ps = Start-Process -FilePath (Join-Path $win 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList '-NoProfile', '-Command', 'Start-Sleep 60' -WorkingDirectory (Split-Path $copy) -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 1500
            $cmd = 'x.exe -workdir ' + (Split-Path $copy -Leaf)
            $h = $w.Check($ps.Path, $cmd, $ps.Id)
            $h | Should Not Be $null
            $h.CopyRoot | Should Be $copy
            $w.Check($ps.Path, $cmd) | Should Be $null                                                        # nobody to ask
        } finally { $ps.Kill() }
    }
    It 'leaves the real folder and someone''s own separate Telegram alone' {
        $w.Check((Join-Path $real 'Telegram.exe'), 'Telegram.exe -autostart') | Should Be $null
        $w.Check((Join-Path $real 'Telegram.exe'), ('Telegram.exe -workdir "' + $real + '\"')) | Should Be $null
        $w.Check((Join-Path $other 'Telegram.exe'), 'Telegram.exe') | Should Be $null
        $w.IsKnownRoot($real + '\') | Should Be $true
    }
    It 'notices a later change of the real key (cache keyed by size and time)' {
        [IO.File]::WriteAllBytes((Join-Path $real 'tdata\key_datas'), (New-Bytes 3))
        (Get-Item (Join-Path $real 'tdata\key_datas')).LastWriteTimeUtc = [datetime]::UtcNow.AddMinutes(1)
        $w.Check((Join-Path $copy 'Telegram.exe'), 'Telegram.exe') | Should Be $null
    }
    It 'still recognizes a copy that rediscovery took for a portable install (older key file wins)' {
        $r2 = New-Tdata (Join-Path $TestDrive 'r2\Telegram Desktop') (New-Bytes 5)
        (Get-Item (Join-Path $r2 'tdata\key_datas')).CreationTimeUtc = [datetime]::UtcNow.AddDays(-300)
        $c2 = New-Tdata (Join-Path $TestDrive 'Temp\x2') (New-Bytes 5)
        $w3 = New-Object SpyCut.Core.SessionCopyWatch
        $w3.AddRoot('Telegram Desktop (TESTPC\alice)', $r2)
        $w3.AddRoot('Telegram Desktop (portable) (TESTPC\alice)', $c2)
        $h = $w3.Check((Join-Path $c2 'Telegram.exe'), 'Telegram.exe')
        $h | Should Not Be $null
        $h.RealRoot | Should Be $r2
        $h.How | Should Match 'taken for a portable install'
        $w3.Check((Join-Path $r2 'Telegram.exe'), 'Telegram.exe') | Should Be $null                   # the real one stays quiet
    }
    It 'keeps Set-STPumpOptions returning one options object (the watcher reads it under StrictMode)' {
        $p = New-Object SpyCut.Core.Pump($null, (Join-Path $TestDrive 'lo.txt'), $win)
        try {
            $cfg = [pscustomobject]@{ mode = 'Test'; response = [pscustomobject]@{}; discovery = [pscustomobject]@{ apps = @(
                [pscustomobject]@{ id = 'telegram'; name = 'Telegram Desktop'; account = 'TESTPC\alice'; status = 'ready'; roots = @($real) }) } }
            $o = @(Set-STPumpOptions -Pump $p -Config $cfg -SystemRoot $win)
            $o.Count | Should Be 1
            $o[0].securityLogFlushMs | Should Be 100
            $p.Sessions.Count | Should Be 1
        } finally { $p.Dispose() }
    }
    It 'takes the real folders from discovery (ready Telegram apps only)' {
        $cfg = [pscustomobject]@{ discovery = [pscustomobject]@{ apps = @(
            [pscustomobject]@{ id = 'telegram'; name = 'Telegram Desktop'; account = 'TESTPC\alice'; status = 'ready'; roots = @($real) },
            [pscustomobject]@{ id = 'telegram-portable'; name = 'Telegram Desktop (portable)'; account = 'TESTPC\alice'; status = 'not_installed'; roots = @('X:\nope') },
            [pscustomobject]@{ id = 'chrome'; name = 'Google Chrome'; account = 'TESTPC\alice'; status = 'ready'; roots = @('X:\ud') }) } }
        $w2 = New-Object SpyCut.Core.SessionCopyWatch
        Set-STSessionCopyRoots -Watch $w2 -Config $cfg | Should Be 1
        $w2.IsKnownRoot($real) | Should Be $true
    }
}

Describe 'Session copy through the pump, the responder and the report (Test mode)' {
    $real = New-Tdata (Join-Path $TestDrive 'AppData\Telegram Desktop') (New-Bytes 7)
    $copy = New-Tdata (Join-Path $TestDrive 'Temp\st-copy') (New-Bytes 7)
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory (Join-Path $TestDrive 'bin')
    $tg = Join-Path $copy 'Telegram.exe'
    Copy-Item -LiteralPath $exe -Destination $tg
    $pump = New-Object SpyCut.Core.Pump($null, (Join-Path $TestDrive 'l.txt'), $win)
    $pump.Responder.Armed = $false; $pump.Responder.LockdownEnabled = $false
    $pump.Sessions.AddRoot('Telegram Desktop (TESTPC\alice)', $real)
    $pump.StartResponder()
    function New-4688([int]$NewPid, [string]$Image, [string]$Cmd) {
        $e = New-Object SpyCut.Core.RawEvent
        $e.EventId = 4688; $e.RecordId = 9; $e.TimeUtc = [datetime]::UtcNow; $e.NewProcessId = $NewPid; $e.NewProcessName = $Image
        $e.ProcessId = $PID; $e.ParentProcessName = (Get-Process -Id $PID).Path; $e.CommandLine = $Cmd; $e.SubjectSid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
        return $e
    }
    It 'drops audited reads of its own process (the real key_datas is hashed by the watcher itself)' {
        $e = New-Object SpyCut.Core.RawEvent
        $e.EventId = 4663; $e.RecordId = 8; $e.TimeUtc = [datetime]::UtcNow; $e.ObjectName = (Join-Path $real 'tdata\key_datas'); $e.AccessMask = 1
        $e.ProcessId = $PID; $e.ProcessName = (Get-Process -Id $PID).Path
        $before = $pump.SelfReads
        $pump.Process($e)
        $pump.SelfReads | Should Be ($before + 1)
        $pump.Received4663 | Should Be 0
    }
    It 'responds to the start, reports it and names the copy' {
        $p = Start-Process -FilePath $tg -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            $pump.Process((New-4688 $p.Id $tg "`"$tg`" sleep 60"))
            $it = $null; $sw = [Diagnostics.Stopwatch]::StartNew()
            while ($sw.ElapsedMilliseconds -lt 10000) { $x = $null; if ($pump.Queue.TryTake([ref]$x, 200) -and $x.Type -eq 'session-copy') { $it = $x; break } }
            $it | Should Not Be $null
            $it.Response.Trigger | Should Be 'session-copy'
            $it.Response.Offender.Pid | Should Be $p.Id
            $it.Decision.Target.AppName | Should Be 'Telegram Desktop (TESTPC\alice)'
            $it.Decision.ObjectName | Should Be $copy
            $pump.SessionCopies | Should Be 1
            $p.HasExited | Should Be $false                                                         # Test mode: nothing killed

            Reset-STIncidents
            $inc = Add-STIncidentItem -Item $it -Mode Test -NoReportFile
            $inc.severity | Should Be 'high'
            $inc.process.pid | Should Be $p.Id
            $inc.verdict | Should Match 'started on a COPY of your Telegram session'
            $txt = Format-STIncidentText $inc
            $txt | Should Match ([regex]::Escape("Delete the folder '$copy'"))
            $txt | Should Match 'terminate the session of this PC'
            $inc.reportBase = 'X:\r\SpyCut_ALERT_1'
            (Get-STAlertText -Incident $inc).Text | Should Match 'COPY of your Telegram session'
            Reset-STIncidents
        } finally { try { $p.Kill() } catch { } }
    }
    It 'ignores a normal start of the real Telegram' {
        $pump.Process((New-4688 999999 (Join-Path $real 'Telegram.exe') 'Telegram.exe -autostart'))
        Start-Sleep -Milliseconds 500
        $x = $null; $found = $false
        while ($pump.Queue.TryTake([ref]$x, 100)) { if ($x.Type -eq 'session-copy') { $found = $true } }
        $found | Should Be $false
    }
    $pump.Dispose()
}

Describe 'A Telegram.exe stopped for a session copy is watched by its command line only' {
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory (Join-Path $TestDrive 'bin2')
    It 'never hotlists the program itself (it may be the user''s own Telegram)' {
        $p = Start-Process -FilePath $exe -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            $r = New-Object SpyCut.Core.Responder($win, $null, $null, $null)
            $r.Armed = $true; $r.LockdownEnabled = $false; $r.KillAncestors = $false
            $res = $r.Respond('session-copy', $p.Id, $exe, [datetime]::UtcNow, $false, $true)
            $res.Killed | Should Be $true
            $res.Hotlisted.Count | Should Be 1
            $res.Hotlisted[0].MatchCommandLine | Should Be $true
            $res.Hotlisted[0].CommandLine | Should Match 'sleep 60'
        } finally { try { $p.Kill() } catch { } }
    }
}
