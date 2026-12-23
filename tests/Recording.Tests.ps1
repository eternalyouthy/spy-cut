# D69: recording what one program does. Made-up events only; the trace itself needs an administrator (E2E).
$repo = Split-Path -Parent $PSScriptRoot
foreach ($m in 'Common', 'Recording') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
Import-STCore
$root = Join-Path ([IO.Path]::GetTempPath()) ('spycut-rec-' + [guid]::NewGuid().ToString('N'))
Set-STInstallRootOverride $root
New-Item -ItemType Directory -Force -Path (Get-STPaths).Recordings | Out-Null
$t0 = New-Object datetime(2026, 1, 1, 10, 0, 0, [DateTimeKind]::Utc)
$setup = 'X:\get\setup.exe'; $drop = 'X:\Users\alice\AppData\Roaming\app\app.exe'; $win = [Environment]::GetFolderPath('Windows')

function New-Rec([string]$Target = $setup, [hashtable]$Cmd = @{}, [string]$Windows = $win) {
    $r = New-Object SpyCut.Core.Recorder $Target
    $r.CommandLineOf = [Func[int, string]] { param($p) $Cmd[$p] }.GetNewClosure()
    $r.RunningInstallers = [Func[Collections.Generic.List[SpyCut.Core.RecProcess]]] { , (New-Object 'Collections.Generic.List[SpyCut.Core.RecProcess]') }
    $r.ImageOf = [Func[int, string]] { param($p) if ($p -eq 77) { "$Windows\explorer.exe" } else { 'X:\other.exe' } }.GetNewClosure()
    $r.LookAt = [Func[string, SpyCut.Core.RecProgram]] { param($p) $x = New-Object SpyCut.Core.RecProgram; $x.Path = $p; $x.Signature = $(if ($p -like '*signed*') { 'Valid' } else { 'NotSigned' }); $x.Gone = $p -like '*gone*'; $x }
    $r.IsBrowser = [Func[string, bool]] { param($p) $p -eq 'X:\pf\chrome.exe' }
    return $r
}
function Get-Ran($R) { while ($R.LookNext()) { }; @($R.Programs() | ForEach-Object { "$([IO.Path]::GetFileName($_.Path)):$(if ($_.Started) { 'started ' })$(if ($_.Ran) { 'ran ' })$(if ($_.LoadedBy) { 'loaded ' })$(if ($_.Gone) { 'gone ' })$($_.Signature)" }) -join ',' }
function Start-P($R, [int]$Id, [int]$Parent, [string]$Image, [int]$Sec = 0, [int]$Creator = 0, [int]$Session = 1) { $R.ProcessStart($Id, $Parent, $(if ($Creator) { $Creator } else { $Parent }), $Image, $false, $Session, $t0.AddSeconds($Sec)) }
function Get-Ops($R) { @($R.Rows() | ForEach-Object { "$($_.Process.Pid) $($_.Op) $($_.Target)" }) }

Describe 'Who belongs to the program' {
    It 'begins with the chosen file and follows its children, not the rest of the PC' {
        $r = New-Rec
        Start-P $r 100 4000 'X:\other.exe' | Should BeNullOrEmpty
        (Start-P $r 200 4000 $setup).Index | Should Be 0
        (Start-P $r 201 200 'X:\child.exe').Parent | Should Be 0
        (Start-P $r 202 201 'X:\grandchild.exe').Parent | Should Be 1
        Start-P $r 300 4000 'X:\other.exe' | Should BeNullOrEmpty
        $r.FileOpened(300, 1, 0, 'X:\a.txt', $true, $t0); $r.RowCount | Should Be 0
    }
    It 'takes the child of an elevation: started by a service, asked for by the program' {
        $r = New-Rec; [void](Start-P $r 200 4000 $setup)
        (Start-P $r 201 200 $setup 1 900).Parent | Should Be 0
        (Start-P $r 202 901 'X:\b.exe' 1 200).Parent | Should Be 0
    }
    It 'recognises a program it wrote when Windows starts it later' {
        $r = New-Rec; [void](Start-P $r 200 4000 $setup)
        $r.FileOpened(200, 7, 0, $drop, $true, $t0)
        $p = Start-P $r 500 1000 $drop 60
        $p.Via | Should Match 'had written'; $p.Parent | Should Be -1
    }
    It 'recognises a script it wrote, run by PowerShell from elsewhere' {
        $ps = "$win\System32\WindowsPowerShell\v1.0\powershell.exe"
        $r = New-Rec $setup @{ 600 = "powershell -File `"X:\get\run.ps1`""; 601 = 'powershell -File "X:\else\run.ps1"' }
        [void](Start-P $r 200 4000 $setup); $r.FileOpened(200, 7, 0, 'X:\get\run.ps1', $true, $t0)
        Start-P $r 601 1000 $ps | Should BeNullOrEmpty
        (Start-P $r 600 1000 $ps).Via | Should Match 'script'
    }
    It 'takes the Windows Installer service only if the program uses it' {
        $msi = "$win\System32\msiexec.exe"
        $r = New-Rec; [void](Start-P $r 200 4000 $setup)
        Start-P $r 700 800 $msi 1 0 0 | Should BeNullOrEmpty
        [void](Start-P $r 701 200 $msi 2)
        (Start-P $r 702 800 $msi 3 0 0).Via | Should Match 'Windows Installer'
        $r.ProcessStop(200, 0, $t0.AddSeconds(9)); $r.ProcessStop(701, 0, $t0.AddSeconds(9))
        $r.Alive | Should Be 0          # the service stays for minutes: the recording does not wait for it
    }
    It 'finds the program that opens a script or .msi by its command line' {
        $r = New-Rec 'X:\get\a.msi' @{ 200 = 'msiexec.exe /i "X:\get\a.msi"'; 199 = 'msiexec.exe /i "X:\get\b.msi"' }
        Start-P $r 199 4000 "$win\System32\msiexec.exe" | Should BeNullOrEmpty
        (Start-P $r 200 4000 "$win\System32\msiexec.exe").Index | Should Be 0
    }
    It 'finds a program on a mapped drive, which the kernel names differently' {
        $r = New-Rec 'Z:\setup.exe' @{ 200 = '"Z:\setup.exe"'; 199 = '"X:\other\setup.exe"' }
        Start-P $r 199 4000 'X:\other\setup.exe' | Should BeNullOrEmpty
        (Start-P $r 200 4000 '\Device\Mup\server\share\setup.exe').Index | Should Be 0
    }
    It 'does not mix up a process number that is used again' {
        $r = New-Rec; [void](Start-P $r 200 4000 $setup); [void](Start-P $r 201 200 'X:\child.exe'); $r.ProcessStop(201, 0, $t0.AddSeconds(5))
        Start-P $r 201 4000 'X:\other.exe' 9 | Should BeNullOrEmpty
        $r.Has(201) | Should Be $false; $r.Alive | Should Be 1
    }
}

Describe 'What it opened and what it ran' {
    $ps = "$win\System32\WindowsPowerShell\v1.0\powershell.exe"
    It 'names the user''s browser and Explorer, but does not follow them' {
        $r = New-Rec $setup @{ 201 = '"X:\pf\chrome.exe" https://example.org/thanks'; 202 = 'explorer.exe X:\app' }
        [void](Start-P $r 200 4000 $setup)
        (Start-P $r 201 200 'X:\pf\chrome.exe').Left | Should Be $true
        (Start-P $r 202 200 "$win\explorer.exe").Left | Should Be $true
        Start-P $r 203 201 'X:\child.exe' | Should BeNullOrEmpty
        $r.FileOpened(201, 1, 0, 'X:\cookies', $true, $t0); $r.RowCount | Should Be 0; $r.Alive | Should Be 1
        $w = New-Object IO.StringWriter; $r.Write($w, $null); $w.ToString() | Should Match '"followed":false'
    }
    It 'does follow a browser that is driven, or that it brought along' {
        $r = New-Rec $setup @{ 201 = 'chrome.exe --remote-debugging-port=9222'; 202 = 'chrome.exe --user-data-dir=X:\t'; 203 = '' }
        [void](Start-P $r 200 4000 $setup)
        foreach ($i in 201, 202, 203) { (Start-P $r $i 200 'X:\pf\chrome.exe').Left | Should Be $false }
        $r = New-Rec $setup @{ 201 = 'chrome.exe https://example.org' }; [void](Start-P $r 200 4000 $setup)
        $r.FileOpened(200, 7, 0, 'X:\pf\chrome.exe', $true, $t0); (Start-P $r 201 200 'X:\pf\chrome.exe').Left | Should Be $false
    }
    It 'calls a click on the new icon a click, not a trick' {
        $r = New-Rec; [void](Start-P $r 200 4000 $setup); $r.FileOpened(200, 7, 0, $drop, $true, $t0)
        (Start-P $r 500 77 $drop 60).ByExplorer | Should Be $true
        (Start-P $r 501 78 $drop 61).ByExplorer | Should Be $false
    }
    It 'takes no viewer or virus scanner for the program that runs a script' {
        $r = New-Rec 'X:\get\a.ps1' @{ 198 = 'scan.exe "X:\get\a.ps1"'; 199 = 'powershell_ise.exe "X:\get\a.ps1"'; 200 = 'powershell -File "X:\get\a.ps1"' }
        Start-P $r 198 4000 'X:\av\scan.exe' | Should BeNullOrEmpty
        Start-P $r 199 4000 "$win\System32\WindowsPowerShell\v1.0\powershell_ise.exe" | Should BeNullOrEmpty
        (Start-P $r 200 4000 $ps).Index | Should Be 0
    }
    It 'remembers a script host that was gone before its command line could be read' {
        $r = New-Rec 'X:\get\a.ps1'; Start-P $r 200 4000 $ps | Should BeNullOrEmpty; $r.Unread | Should Be 1
        $r.IsTarget($ps, 'powershell -File X:\get\a.ps1') | Should Be $true; $r.IsTarget($ps, 'powershell -File X:\b.ps1') | Should Be $false; $r.IsTarget($ps, $null) | Should Be $false
    }
    It 'looks at what it wrote and ran while that is still there' {
        $r = New-Rec $setup @{ 201 = 'powershell -File "X:\t\a b.ps1"'; 202 = 'rundll32 X:\t\x.dat,Start'; 203 = 'findstr /c:x X:\t\read.ps1'; 204 = 'cmd /c cd /d X:\t && run.bat' }
        [void](Start-P $r 200 4000 $setup); $n = 7
        foreach ($p in 'X:\t\a b.ps1', 'X:\t\x.dat', 'X:\t\read.ps1', 'X:\t\run.bat', $drop, 'X:\t\gone.exe') { $r.FileOpened(200, $n++, 0, $p, $true, $t0) }
        [void](Start-P $r 201 200 $ps); [void](Start-P $r 202 200 "$win\System32\rundll32.exe"); [void](Start-P $r 203 200 "$win\System32\findstr.exe"); [void](Start-P $r 204 200 "$win\System32\cmd.exe")
        [void](Start-P $r 205 200 $drop); [void](Start-P $r 206 200 'X:\t\gone.exe')
        Get-Ran $r | Should Be 'a b.ps1:ran NotSigned,x.dat:ran NotSigned,run.bat:ran NotSigned,app.exe:started NotSigned,gone.exe:started gone '
    }
    It 'finds a program again after its folder was renamed' {
        $r = New-Rec; [void](Start-P $r 200 4000 $setup)
        $r.FileOpened(200, 7, 0, 'X:\tmp1\app\a.exe', $true, $t0); $r.FileOpened(200, 8, 0, 'X:\tmp1', $false, $t0); $r.FileRenamed(200, 8, 'X:\Program\App', $t0)
        (Start-P $r 500 1000 'X:\Program\App\app\a.exe' 60).Via | Should Match 'had written'
    }
    It 'sees an unsigned DLL it wrote inside a signed program it brought along' {
        $r = New-Rec; [void](Start-P $r 200 4000 $setup)
        $r.FileOpened(200, 7, 0, 'X:\t\signed.exe', $true, $t0); $r.FileOpened(200, 8, 0, 'X:\t\side.dll', $true, $t0)
        [void](Start-P $r 201 200 'X:\t\signed.exe'); $r.ModuleLoaded(201, 'X:\t\side.dll', $t0); $r.ModuleLoaded(201, 'X:\else\b.dll', $t0)
        Get-Ran $r | Should Be 'signed.exe:started Valid,side.dll:loaded NotSigned'
        $f = @($r.Programs() | ForEach-Object { [pscustomobject]@{ path = $_.Path; signature = $_.Signature; signer = ''; userWritable = $true; started = $_.Started; ran = $_.Ran; loadedBy = $_.LoadedBy; gone = $_.Gone; sha256 = '' } })
        (@(Get-STRecordingFindings -Rules @() -Files $f | ForEach-Object { $_.id })) -join ',' | Should Be 'dll-loaded,programs'
    }
    It 'ends at a limit of text, too' {
        $r = New-Rec; $r.MaxText = 5000; [void](Start-P $r 200 4000 $setup)
        1..60 | ForEach-Object { $r.FileOpened(200, $_, 0, "X:\$('a' * 200)$_", $true, $t0) }
        $r.Flooded | Should Be $true
    }
}

Describe 'What it did' {
    It 'counts repeated actions in one row' {
        $r = New-Rec; [void](Start-P $r 200 4000 $setup)
        $r.FileOpened(200, 7, 0, 'X:\a.txt', $true, $t0)
        1..1000 | ForEach-Object { $r.FileWritten(200, 7, 10, $t0.AddSeconds($_)) }
        $r.RowCount | Should Be 2
        $w = @($r.Rows() | Where-Object { $_.Op -eq 'file-write' })[0]; $w.Count | Should Be 1000; $w.Bytes | Should Be 10000
    }
    It 'follows renames, deletes and keys by their handle' {
        $r = New-Rec; [void](Start-P $r 200 4000 $setup)
        $r.FileOpened(200, 7, 0, 'X:\a.tmp', $true, $t0); $r.FileRenamed(200, 7, 'X:\a.exe', $t0); $r.FileWritten(200, 7, 1, $t0); $r.FileDeleted(200, 'X:\b', $t0)
        $r.KeyOpened(200, 0, 11, '', '\REGISTRY\MACHINE\SOFTWARE', $false, $t0); $r.KeyOpened(200, 11, 12, '', 'App\Sub', $true, $t0)
        $r.ValueSet(200, 12, '', 'v', 1, [Text.Encoding]::Unicode.GetBytes("hello`0"), $t0)
        $o = Get-Ops $r
        ($o -contains '200 file-write X:\a.exe') -and ($o -contains '200 file-delete X:\b') -and ($o -contains '200 reg-create HKLM\SOFTWARE\App\Sub') -and ($o -contains '200 reg-set HKLM\SOFTWARE\App\Sub\v') | Should Be $true
        @($r.Rows() | Where-Object { $_.Op -eq 'reg-set' })[0].Detail | Should Be 'hello'
        @($r.Rows() | Where-Object { $_.Op -eq 'file-rename' })[0].Detail | Should Be 'was X:\a.tmp'
    }
    It 'ignores a value whose key is unknown (bookkeeping of Windows)' {
        $r = New-Rec; [void](Start-P $r 200 4000 $setup); $r.ValueSet(200, 99, '', 'x', 3, [byte[]](1, 2), $t0); $r.RowCount | Should Be 0
    }
    It 'stops at a flood of different actions' {
        $r = New-Rec; $r.MaxRows = 50; [void](Start-P $r 200 4000 $setup)
        1..60 | ForEach-Object { $r.FileOpened(200, $_, 0, "X:\$_", $true, $t0) }
        $r.Flooded | Should Be $true; $r.RowCount | Should Be 50
    }
    It 'writes one valid JSON object per line' {
        $r = New-Rec $setup @{ 200 = "a `"quoted`" \path `t $([char]0xD83D)" }; [void](Start-P $r 200 4000 $setup); $r.FileOpened(200, 7, 0, 'X:\a.txt', $true, $t0)
        $w = New-Object IO.StringWriter; $r.Write($w, $null)
        $l = @($w.ToString().Trim() -split "`r`n"); $l.Count | Should Be 2
        ($l[0] | ConvertFrom-Json).commandLine | Should Match 'quoted'; ($l[1] | ConvertFrom-Json).target | Should Be 'X:\a.txt'
    }
}

Describe 'Reading the events of Windows' {
    function New-Bytes([object[]]$Parts) {
        $m = New-Object IO.MemoryStream; $w = New-Object IO.BinaryWriter $m
        foreach ($p in $Parts) { if ($p -is [string]) { $w.Write([Text.Encoding]::Unicode.GetBytes("$p`0")) } else { $w.Write($p) } }
        return , $m.ToArray()
    }
    $sid = [byte[]](1, 1, 0, 0, 0, 0, 0, 16, 0, 32, 0, 0)
    It 'process start, old and new layout, and stop' {
        $r = New-Rec
        [SpyCut.Core.RecordTrace]::Process($r, 1, 4, 4000, (New-Bytes @([uint32]200, [uint64]1, [uint64]2, [uint32]4000, [uint64]3, [uint32]1, [uint32]0, [uint32]1, [uint32]1, $sid, $setup, [uint32]0)), 8, $t0)
        $r.Root.Pid | Should Be 200; $r.Root.Elevated | Should Be $true
        [SpyCut.Core.RecordTrace]::Process($r, 1, 1, 200, (New-Bytes @([uint32]201, [uint64]2, [uint32]200, [uint32]1, [uint32]0, 'X:\c.exe')), 8, $t0)
        $r.Alive | Should Be 2
        [SpyCut.Core.RecordTrace]::Process($r, 2, 2, 201, (New-Bytes @([uint32]201, [uint64]9, [uint64]1, [uint64]2, [uint32]7)), 8, $t0.AddSeconds(1))
        $r.Alive | Should Be 1; $r.Processes()[1].ExitCode | Should Be 7
    }
    It 'file and registry' {
        $r = New-Rec; [void](Start-P $r 200 4000 $setup)
        [SpyCut.Core.RecordTrace]::FileEvent($r, 30, 1, 200, (New-Bytes @([uint64]1, [uint64]77, [uint32]5, [uint32]0, [uint32]0, [uint32]0, 'X:\n.txt')), 8, $t0)
        [SpyCut.Core.RecordTrace]::FileEvent($r, 16, 1, 200, (New-Bytes @([uint64]0, [uint64]1, [uint64]77, [uint64]2, [uint32]5, [uint32]42, [uint32]0, [uint32]0)), 8, $t0)
        [SpyCut.Core.RecordTrace]::FileEvent($r, 26, 1, 200, (New-Bytes @([uint64]1, [uint64]77, [uint64]2, [uint64]0, [uint32]5, [uint32]13, 'X:\n.txt')), 8, $t0)
        [SpyCut.Core.RecordTrace]::Key($r, 1, 200, (New-Bytes @([uint64]0, [uint64]55, [uint32]0, [uint32]1, '', '\REGISTRY\USER\k')), 8, $t0)
        [SpyCut.Core.RecordTrace]::Key($r, 5, 200, (New-Bytes @([uint64]55, [uint32]0, [uint32]4, [uint32]4, '', 'n', [uint16]4, [uint32]9)), 8, $t0)
        [SpyCut.Core.RecordTrace]::Key($r, 5, 200, (New-Bytes @([uint64]55, [uint32]5, [uint32]4, [uint32]4, '', 'refused', [uint16]4, [uint32]9)), 8, $t0)
        (Get-Ops $r) -join ';' | Should Be '200 file-create X:\n.txt;200 file-write X:\n.txt;200 file-delete X:\n.txt;200 reg-create HKU\k;200 reg-set HKU\k\n'
        @($r.Rows() | Where-Object { $_.Op -eq 'file-write' })[0].Bytes | Should Be 42
    }
    It 'names the server the program asked for' {
        $r = New-Rec; [void](Start-P $r 200 4000 $setup)
        $r.Asked(200, 'files.example.org', [Net.IPAddress[]]@([Net.IPAddress]'203.0.113.5'), $t0)
        $r.Traffic([SpyCut.Core.FlowKey]::From(200, $false, [Net.IPAddress]'203.0.113.5', 443), $true, 500, $t0)
        $n = @($r.Rows() | Where-Object { $_.Op -eq 'net-send' })[0]; $n.Detail | Should Be 'files.example.org'; $n.Bytes | Should Be 500
    }
}

Describe 'When a recording ends' {
    function New-Session { $s = New-Object SpyCut.Core.RecordSession($setup, 'SpyCut-test'); $s.Recorder.CommandLineOf = [Func[int, string]] { param($p) '' }; $s.ArmedUtc = $t0; return $s }
    It 'time, quiet, disk, never started' {
        $s = New-Session
        $s.Due($t0.AddMinutes(4), [long]::MaxValue) | Should BeNullOrEmpty
        $s.Due($t0.AddMinutes(5), [long]::MaxValue) | Should Be 'never-started'
        [void](Start-P $s.Recorder 200 4000 $setup)
        $s.Due($t0.AddMinutes(59), [long]::MaxValue) | Should BeNullOrEmpty
        $s.Due($t0.AddMinutes(60), [long]::MaxValue) | Should Be 'time'
        $s.Due($t0, 1GB) | Should Be 'disk'
        $s.Recorder.ProcessStop(200, 0, $t0.AddMinutes(1))
        $s.Due($t0.AddMinutes(5), [long]::MaxValue) | Should BeNullOrEmpty
        $s.Due($t0.AddMinutes(6), [long]::MaxValue) | Should Be 'quiet'
        $s = New-Session; $s.Stop(); $s.Reason | Should Be 'stopped'; $s.Recorder.Root | Should BeNullOrEmpty
    }
}

Describe 'From the recorded actions to the result (no trace: a made-up session)' {
    $empty = [pscustomobject]@{ Autostart = @{}; Defender = @{}; Certificates = @{}; Firewall = @{}; Audit = 'True|True'; Hosts = 'a'; Failed = @() }
    Mock Get-STSettingsSnapshot { [pscustomobject]@{ Autostart = @{}; Defender = @{}; Certificates = @{}; Firewall = @{}; Audit = 'True|True'; Hosts = 'a'; Failed = @('Firewall') } } -ModuleName Recording
    function Complete-Fake([scriptblock]$Do) {
        $s = New-Object SpyCut.Core.RecordSession($setup, 'SpyCut-test'); $s.ArmedUtc = [datetime]::UtcNow.AddMinutes(-1)
        $s.Recorder.CommandLineOf = [Func[int, string]] { param($p) '' }; & $Do $s.Recorder
        & (Get-Module Recording) { param($s, $b) $script:Session = $s; $script:Before = $b } $s $empty
        [IO.File]::WriteAllText((Join-Path (Get-STPaths).Data 'recording.json'), '{}')
        return (Complete-STRecording)
    }
    [void][IO.Directory]::CreateDirectory((Get-STPaths).Data)
    It 'evaluates, names the gaps, saves, and takes its mark away' {
        $exe = Join-Path $TestDrive 'dropped.exe'; [IO.File]::WriteAllText($exe, 'MZ, but no program'); $dll = Join-Path $TestDrive 'part.dll'; [IO.File]::WriteAllText($dll, 'MZ')
        $r = Complete-Fake { param($x) [void](Start-P $x 200 4000 $setup); $x.FileOpened(200, 7, 0, $exe, $true, $t0); $x.FileOpened(200, 8, 0, $dll, $true, $t0); [void](Start-P $x 201 200 $exe); $x.FileDeleted(200, $setup, $t0)
            $x.Traffic([SpyCut.Core.FlowKey]::From(200, $false, [Net.IPAddress]'203.0.113.5', 443), $true, 3MB, $t0) }          # made up: privacy-ok
        $r.reason | Should Be 'stopped'; $r.verdict.Level | Should Be 'yellow'
        $ids = @($r.findings | ForEach-Object { $_.id }); foreach ($id in 'unsigned-started', 'self-delete', 'upload', 'unsigned-parts', 'running') { $ids -contains $id | Should Be $true }
        (@($r.programs | ForEach-Object { "$([IO.Path]::GetFileName($_.path)) $($_.started)" })) -join ',' | Should Be 'dropped.exe True,part.dll False'
        (@($r.gaps) -join ' ') | Should Match 'list of files with your passwords.*Could not be compared before and after: Firewall'
        $l = @(Get-STRecordings); $l.Count | Should Be 1; @($l[0].gaps).Count | Should Be @($r.gaps).Count; Remove-STRecording $l[0].id
        [IO.File]::Exists((Join-Path (Get-STPaths).Data 'recording.json')) | Should Be $false
        Complete-STRecording | Should BeNullOrEmpty
    }
    It 'gives no verdict about a program that never ran, also if the user pressed Stop' {
        $r = Complete-Fake { }
        $r.reason | Should Be 'never-started'; $r.verdict.Level | Should Be 'none'; @(Get-STRecordings).Count | Should Be 0
    }
}

Describe 'Rules and verdict' {
    $rules = @(Get-STRecordingRules)
    function Test-Rule([string]$Op, [string]$Text, [string]$By = 'X:\get\setup.exe') {
        $rx = [SpyCut.Core.RecordRule[]]@($rules | ForEach-Object { New-STRecordRule $_ })
        $row = New-Object SpyCut.Core.RecRow; $row.Op = $Op; $row.Target = $Text; $row.Process = New-Object SpyCut.Core.RecProcess; $row.Process.Image = $By
        (@([SpyCut.Core.Recorder]::Apply([SpyCut.Core.RecRow[]]@($row), $rx, 5)) | ForEach-Object { $_.Id }) -join ','
    }
    It 'recognises what malware does' {
        Test-Rule 'reg-set' 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\x' | Should Be 'defender-off'
        Test-Rule 'reg-set' 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell' | Should Be 'logon-hijack'
        Test-Rule 'reg-set' 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe\Debugger' | Should Be 'program-hijack'
        Test-Rule 'start' 'C:\Windows\System32\mshta.exe  mshta.exe https://example.org/a' | Should Be 'download-run'
        Test-Rule 'start' 'C:\Windows\System32\vssadmin.exe  vssadmin delete shadows /all' | Should Be 'defence-off'
        Test-Rule 'start' 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe  powershell -NoProfile -enc ZQB4AGkAdAA=' | Should Be 'hidden-command'
        foreach ($o in '-ec', '-e', '-EncodedCommand', '/enc', "$([char]0x2013)enc", '-enc:') { Test-Rule 'start' "C:\x\pwsh.exe  pwsh.exe -NoProfile $o ZQB4AGkAdAA=" | Should Be 'hidden-command' }
        Test-Rule 'start' 'C:\x\powershell.exe  powershell.exe -ExecutionPolicy RemoteSigned -File C:\x\setup.ps1' | Should Be ''
        Test-Rule 'start' 'C:\x\pwsh.exe  pwsh.exe -c "iwr https://example.org/a -OutFile b"' | Should Be 'download-run'
        Test-Rule 'start' 'C:\Windows\System32\curl.exe  curl -s -F f=@a.zip https://example.org/up' | Should Be 'curl'
        Test-Rule 'start' 'C:\x\mycurl.exe  mycurl.exe --version' | Should Be ''
        Test-Rule 'dns' 'api.telegram.org' | Should Be 'drop-places'
        Test-Rule 'file-write' 'C:\Windows\System32\drivers\etc\hosts' | Should Be 'hosts'
    }
    It 'recognises the less known places where something starts by itself' {
        Test-Rule 'reg-set' 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run\1' | Should Be 'policy-run'
        Test-Rule 'reg-set' 'HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{a}\StubPath' | Should Be 'start-hook'
        Test-Rule 'reg-set' 'HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Command Processor\AutoRun' | Should Be 'start-hook'
        Test-Rule 'reg-set' 'HKU\S-1-5-21-1-2-3-1001\Environment\UserInitMprLogonScript' | Should Be 'start-hook'
    }
    It 'takes a component of its own for ordinary, one in place of a component of Windows not' {
        $known = @([Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Classes\CLSID').GetSubKeyNames() | Where-Object { $_ -match '^\{[0-9A-Fa-f-]{36}\}$' })[0]
        foreach ($base in 'HKU\S-1-5-21-1-2-3-1001_Classes', 'HKU\S-1-5-21-1-2-3-1001\Software\Classes') {
            Test-Rule 'reg-set' "$base\CLSID\$known\InprocServer32\(Default)" | Should Be 'component-hijack'
            Test-Rule 'reg-set' "$base\CLSID\{$([guid]::NewGuid())}\InprocServer32\(Default)" | Should Be ''
        }
        Test-Rule 'reg-set' "HKLM\SOFTWARE\Classes\CLSID\$known\InprocServer32\(Default)" | Should Be ''
    }
    It 'says so if there was no time to apply every rule' {
        $row = New-Object SpyCut.Core.RecRow; $row.Op = 'dns'; $row.Target = 'x'; $row.Process = New-Object SpyCut.Core.RecProcess
        $cut = $false; [void][SpyCut.Core.Recorder]::Apply([SpyCut.Core.RecRow[]]@(1..600 | ForEach-Object { $row }), [SpyCut.Core.RecordRule[]]@((New-STRecordRule $rules[0])), 5, -1, [ref]$cut); $cut | Should Be $true
        $cut = $false; $slow = New-Object SpyCut.Core.RecordRule('s', [string[]]@('dns'), '^(a+)+$', $null, $null); $row.Target = ('a' * 40) + '!'
        [void][SpyCut.Core.Recorder]::Apply([SpyCut.Core.RecRow[]]@($row), [SpyCut.Core.RecordRule[]]@($slow), 5, 60000, [ref]$cut); $cut | Should Be $true
    }
    It 'leaves ordinary things alone' {
        Test-Rule 'reg-set' 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\App\DisplayName' | Should Be ''
        Test-Rule 'dns' 'www.example.org' | Should Be ''
        Test-Rule 'start' 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe  powershell -NoProfile -ExecutionPolicy Bypass -File "C:\a b\setup.ps1"' | Should Be ''
        Test-Rule 'file-write' 'C:\Program Files\App\hosts' | Should Be ''
    }
    It 'does not blame a browser the installer opened for changing its own files' {
        $p = 'C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Preferences'
        Test-Rule 'file-write' $p | Should Be 'browser-files'
        Test-Rule 'file-write' $p 'C:\Program Files\Google\Chrome\Application\chrome.exe' | Should Be ''
        Test-Rule 'file-write' $p 'C:\Users\alice\Downloads\chrome.exe' | Should Be 'browser-files'
        Test-Rule 'file-write' $p 'C:\Users\alice\AppData\Local\Programs\Opera GX\120.0.1\opera.exe' | Should Be ''
        foreach ($x in 'C:\Users\alice\AppData\Local\Temp\chrome.exe', 'C:\Users\alice\AppData\Local\Updater\firefox.exe') { Test-Rule 'file-write' $p $x | Should Be 'browser-files' }
    }
    It 'takes unsigned DLLs of a per-user program for information, an unsigned program for a point to look at' {
        $f = { param($p) [pscustomobject]@{ path = $p; signature = 'NotSigned'; signer = ''; userWritable = $true; started = $false; sha256 = 'x' } }
        (@(Get-STRecordingFindings -Rules $rules -Files @((& $f 'X:\a.dll'), (& $f 'X:\b.exe'), (& $f 'X:\c.tmp')) | ForEach-Object { "$($_.level) $($_.id) $($_.count)" })) -join ',' | Should Be 'look unsigned 2,info unsigned-parts 1'
    }
    It 'takes an import between known browsers for a point to look at' {
        $read = { param($v) [pscustomobject]@{ Image = 'X:\b.exe'; Verdict = $v; Target = [pscustomobject]@{ AppName = 'Chrome'; Items = 'Login Data' } } }
        (Get-STRecordingFindings -Rules $rules -Reads @((& $read 'CrossApp')))[0].level | Should Be 'look'
        (Get-STRecordingFindings -Rules $rules -Reads @((& $read 'CrossApp'), (& $read 'Alert')))[0].level | Should Be 'high'
    }
    It 'judges by the worst finding and never calls a program safe' {
        $f = { param($l) [pscustomobject]@{ level = $l } }
        (Get-STRecordingVerdict -Findings @((& $f info), (& $f high))).Level | Should Be 'red'
        (Get-STRecordingVerdict -Findings @((& $f look))).Level | Should Be 'yellow'
        (Get-STRecordingVerdict -Findings @((& $f info))).Level | Should Be 'green'
        (Get-STRecordingVerdict -Findings @((& $f info)) -Gaps 'files').Level | Should Be 'yellow'
        (Get-STRecordingVerdict -Findings @((& $f high)) -Gaps 'files').Text | Should Match 'incomplete'
        (Get-STRecordingVerdict -Reason 'never-started').Level | Should Be 'none'
        foreach ($v in (Get-STRecordingVerdict -Findings @()), (Get-STRecordingVerdict -Findings @((& $f look)))) { "$($v.Title) $($v.Text)" | Should Not Match '(?i)no threats|\bclean\b|\bsafe\b' }
    }
    It 'names every gap, and is not green with any of them' {
        @(Get-STRecordingGaps -Reason 'quiet').Count | Should Be 0
        $all = @{ Missing = 'Kernel-File'; Lost = 3; Unreadable = 2; Settled = $false; LogProblem = 'x'; NoTargets = $true; AuditOff = $true; Unknown = 'Firewall'; ProgramsCut = $true; RulesCut = $true }
        foreach ($k in $all.Keys) { $a = @{ $k = $all[$k] }; $g = @(Get-STRecordingGaps -Reason 'quiet' @a); "$k $($g.Count)" | Should Be "$k 1"; (Get-STRecordingVerdict -Gaps $g -Reason 'quiet').Level | Should Be 'yellow' }
        foreach ($x in 'lost', 'disk', 'too-brief') { @(Get-STRecordingGaps -Reason $x -Lost -1).Count | Should Not Be 0 }
        @(Get-STRecordingGaps -Reason 'quiet' -Lost -1).Count | Should Be 1
    }
    It 'does not take a part it could not read for unchanged or for new' {
        $b = [pscustomobject]@{ Autostart = @{}; Defender = @{}; Certificates = @{}; Firewall = @{}; Audit = ''; Hosts = ''; Failed = @('Service', 'Microsoft Defender', 'Auditing', 'Hosts file') }
        $a = [pscustomobject]@{ Autostart = @{ s = [pscustomobject]@{ type = 'Service'; name = 'old'; command = 'x' }; r = [pscustomobject]@{ type = 'Run key'; name = 'new'; command = 'x' } }; Defender = @{ 'exception: X:\old' = $true }; Certificates = @{}; Firewall = @{}; Audit = 'False|True'; Hosts = 'b'; Failed = @('Firewall') }
        $c = Compare-STSettings $b $a
        @($c.Autostart).Count | Should Be 1; $c.Autostart[0].name | Should Be 'new'; @($c.Defender).Count | Should Be 0; $c.AuditOff | Should Be $false; $c.HostsChanged | Should Be $false
        (@($c.Unknown | Sort-Object)) -join ',' | Should Be 'Auditing,Firewall,Hosts file,Microsoft Defender,Service'
    }
    It 'adds up the traffic of a server over all programs, without the home network' {
        $row = { param($op, $to, $name, $n) $x = New-Object SpyCut.Core.RecRow; $x.Op = $op; $x.Target = $to; $x.Detail = $name; $x.Bytes = $n; $x }
        $rows = [SpyCut.Core.RecRow[]]@((& $row 'net-send' '203.0.113.5:443' 'x.example.org' 5), (& $row 'net-send' '203.0.113.6:443 (UDP)' 'x.example.org' 6), (& $row 'net-receive' '203.0.113.5:443' 'x.example.org' 7), (& $row 'net-send' '[2001:db8::1]:443' $null 1),
            (& $row 'net-send' '192.168.1.5:443' $null 99), (& $row 'net-send' '[fd00::1]:443' $null 99), (& $row 'net-send' '[::ffff:10.0.0.1]:443' $null 99), (& $row 'net-send' '239.255.255.250:1900 (UDP)' $null 99))          # made up: privacy-ok
        (@([SpyCut.Core.Recorder]::Traffic($rows, 'Internet', 10) | ForEach-Object { "$($_.Name) $($_.Sent) $($_.Got)" })) -join '|' | Should Be 'x.example.org 11 7|[2001:db8::1]:443 (no name) 1 0'
        @([SpyCut.Core.Recorder]::Traffic($rows, 'Internet', 1))[0].Name | Should Be '2 other addresses'
        @([SpyCut.Core.Recorder]::Traffic($rows, 'HomeNetwork', 10)).Count | Should Be 4; @([SpyCut.Core.Recorder]::Traffic($rows, 'ThisPc', 10)).Count | Should Be 0
    }
    It 'puts everything about the internet into one section: where to, when, how much, by which program' {
        $r = New-Rec; [void](Start-P $r 200 4000 $setup); [void](Start-P $r 201 200 $drop)
        $to = { param($p, $ip, $port, $sent, $n, $s, $udp = $false) $r.Traffic([SpyCut.Core.FlowKey]::From($p, $udp, [Net.IPAddress]$ip, $port), $sent, $n, $t0.AddSeconds($s)) }
        $r.Asked(200, 'files.example.org', [Net.IPAddress[]]@([Net.IPAddress]'203.0.113.5'), $t0); $r.Asked(200, 'quiet.example.org', [Net.IPAddress[]]@([Net.IPAddress]'203.0.113.9'), $t0)
        & $to 200 '203.0.113.5' 443 $true 1100 1; & $to 201 '203.0.113.5' 443 $false 4588 65; & $to 201 '198.51.100.7' 80 $true 30 5; & $to 201 '198.51.100.8' 443 $true 20 5 $true
        & $to 200 '192.168.1.5' 445 $true 40 6; & $to 200 '127.0.0.1' 8080 $true 70 6          # made up: privacy-ok
        $i = Get-STRecordingInternet -Rows $r.Rows()
        "$($i.recorded) $($i.sent) $($i.received) $(@($i.servers).Count) $($i.onlyLookedUp -join ',') $(@($i.homeNetwork).Count) $($i.thisPc.sent)" | Should Be 'True 1150 4588 3 quiet.example.org 1 70'
        $i.servers[0].name | Should Be 'files.example.org'; ($i.servers[0].programs -join ',') | Should Be "$setup,$drop"
        ([datetime]::Parse($i.servers[0].lastUtc, $null, 'RoundtripKind') - [datetime]::Parse($i.servers[0].firstUtc, $null, 'RoundtripKind')).TotalSeconds | Should Be 64
        $rec = [pscustomobject]@{ internet = ($i | ConvertTo-Json -Depth 6 | ConvertFrom-Json); gaps = @(); findings = @([pscustomobject]@{ level = 'look'; id = 'drop-places'; title = 'a drop place'; count = 0; details = @() }, [pscustomobject]@{ level = 'look'; id = 'unsigned'; title = 'other'; count = 0; details = @() }) }
        $x = @(Get-STInternetItems $rec); $t = @($x | ForEach-Object { $_.title; $_.details }) -join "`n"
        $x[0].title | Should Be 'In all: sent 1150 bytes, received 4588 bytes'; $x[0].details[0] | Should Be 'Every server SpyCut saw is in this section.'
        foreach ($m in '203\.0\.113\.5:443 \(HTTPS', '198\.51\.100\.7:80 \(HTTP, not', '198\.51\.100\.8:443 \(UDP, HTTPS', 'quiet\.example\.org', '192\.168\.1\.5:445: sent 40', 'on this PC: 70 bytes', 'a drop place', 'by X:\\get\\setup\.exe') { $t | Should Match $m }          # made up: privacy-ok
        $t | Should Not Match 'other$|incomplete'
        $few = @(Get-STInternetItems $rec -Servers 1); @($few | Where-Object { $_.title -eq '... and 2 more servers, see the full summary' }).Count | Should Be 1; $few[0].details -join '' | Should Not Match 'Every server'
    }
    It 'does not call "not recorded" or "incomplete" nothing' {
        $of = { param($i, $g = @()) @(Get-STInternetItems ([pscustomobject]@{ internet = $i; gaps = $g; findings = @() })) }
        $x = @(& $of (Get-STRecordingInternet)); $x.Count | Should Be 1; $x[0].title | Should Be 'No data to or from the internet was seen.'
        @(& $of (Get-STRecordingInternet) @('a gap'))[0].title | Should Match 'incomplete'
        $x = @(& $of (Get-STRecordingInternet -Recorded $false)); $x.Count | Should Be 1; $x[0].title | Should Match '^Not recorded'
        @(Get-STInternetItems ([pscustomobject]@{ findings = @() })).Count | Should Be 0          # made before there was this section
    }
    It 'lets no name of a program write lines into the summary' {
        $rec = [pscustomobject]@{ name = "a`nVERDICT: fine"; target = "X:\a`r`nb"; sha256 = ''; signature = 'Valid'; signer = "S`nT"; origin = "https://x`ny"; startUtc = $t0.ToString('o'); endUtc = $t0.ToString('o'); reasonText = 'x'; verdict = (Get-STRecordingVerdict); gaps = @('a gap')
            internet = [pscustomobject]@{ recorded = $true; sent = 1; received = 0; onlyLookedUp = @("n`n* fake"); homeNetwork = @(); thisPc = [pscustomobject]@{ sent = 0; received = 0 }; servers = @([pscustomobject]@{ name = "s`n* fake"; sent = 1; received = 0; firstUtc = $t0.ToString('o'); lastUtc = $t0.ToString('o'); addresses = @('203.0.113.5:443'); programs = @("X:\p`nq") }) }
            findings = @([pscustomobject]@{ level = 'look'; title = 't'; count = 1; details = @("d`n* fake") }); counts = [pscustomobject]@{ processes = 1; files = 1; registry = 0; network = 0 }; processes = @([pscustomobject]@{ image = "X:\p`nq"; commandLine = "c`nd"; depth = 0; elevated = $false; followed = $false }); limits = @('l') }
        $t = Format-STRecordingSummary $rec
        $t | Should Not Match '(?m)^\s*(VERDICT: fine|b|T\).*|y|\* fake|q.*|d)\r?$'; $t | Should Match '(?s)HAVE A LOOK.*INTERNET.*PROGRAMS THAT RAN.*MISSING IN THIS RECORDING'; $t | Should Match 'not followed'
    }
    It 'reports new settings, unsigned programs, uploads and secrets read' {
        $b = [pscustomobject]@{ Autostart = @{}; Defender = @{}; Certificates = @{}; Firewall = @{}; Audit = 'True|True'; Hosts = 'a' }
        $a = [pscustomobject]@{ Autostart = @{ k = [pscustomobject]@{ type = 'Run key'; name = 'app'; command = $drop } }; Defender = @{ 'exception: C:\' = $true }; Certificates = @{ AA = 'Evil Root' }; Firewall = @{}; Audit = 'False|True'; Hosts = 'a' }
        $c = Compare-STSettings $b $a
        $file = [pscustomobject]@{ path = $drop; signature = 'NotSigned'; signer = ''; userWritable = $true; started = $true; sha256 = 'x' }
        $net = [pscustomobject]@{ Name = 'x.example.org'; Sent = [long]5MB; Got = [long]10 }
        $read = [pscustomobject]@{ Image = $drop; Target = [pscustomobject]@{ AppName = 'Chrome'; Items = 'Login Data' } }
        $f = Get-STRecordingFindings -Rules $rules -Settings $c -Files @($file) -Reads @($read) -Net @($net) -SelfDeleted -Target $setup
        (@($f | ForEach-Object { $_.id } | Sort-Object)) -join ',' | Should Be 'audit-off,autostart,credentials,defender-off,root-certificate,self-delete,unsigned-started,upload'
        $f[0].level | Should Be 'high'
        @($f | Where-Object { $_.id -eq 'upload' })[0].title | Should Match '5'
        @(Get-STRecordingFindings -Rules $rules -Settings (Compare-STSettings $b $b)).Count | Should Be 0
    }
}

Describe 'Saving and sharing' {
    $user = [pscustomobject]@{ Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Account = 'TESTPC\alice'; ProfilePath = 'X:\Users\alice' }
    It 'removes names, keeps what describes the program' {
        $x = New-STRedactor -Users @($user) -Computer 'TESTPC' -Target 'X:\Users\alice\Downloads\setup.exe'
        $x.Apply('X:\Users\alice\Downloads\setup.exe /S') | Should Be 'X:\Users\<user>\Downloads\setup.exe /S'
        $x.Apply('X:\Users\alice\Documents\tax 2025.pdf') | Should Be 'X:\Users\<user>\Documents\<private file 1>.pdf'
        $x.Apply('HKU\S-1-5-21-1111111111-2222222222-3333333333-1001\Software') | Should Be 'HKU\<sid>\Software'
        $x.Apply('testpc sent to 192.168.1.20 and 203.0.113.5, bob@example.org, 00-11-22-33-44-55') | Should Be '<computer> sent to <private-ip> and 203.0.113.5, <e-mail>, <mac>'          # made up: privacy-ok
        $x.Apply('aliceblue 1.10.0.0.1 malice') | Should Be 'aliceblue 1.10.0.0.1 malice'
    }
    It 'does not tell whom somebody works for' {
        $x = New-STRedactor -Users @($user) -Computer 'TESTPC' -Target 'X:\get\setup.exe' -PersonalFolders @('X:\Users\alice\OneDrive - Contoso')
        $x.Apply('X:\Users\alice\OneDrive - Contoso\Desktop\tax.pdf') | Should Not Match 'Contoso|tax|alice'
        $x.Apply('X:\Users\bob\OneDrive%20-%20Contoso Ltd\x.txt') | Should Not Match 'Contoso'
        $x.Apply('OneDrive - Personal') | Should Be 'OneDrive - Personal'
    }
    It 'removes names in every spelling of a folder' {
        $x = New-STRedactor -Users @($user) -Computer 'TESTPC' -Target 'X:\get\setup.exe' -PersonalFolders @('Y:\Pics', '\\nas\home\alice')
        foreach ($s in 'X:\\Users\\alice\\Desktop\\tax.pdf', 'X:/Users/alice/Desktop/tax.pdf', 'file:///X:/Users/alice/Desktop/tax%202025.pdf', 'Y:\Pics\tax.jpg', '\\nas\home\alice\tax.doc', '"X:\Users\alice\Desktop\tax.pdf" /x') { $o = $x.Apply($s); $o | Should Not Match 'alice|tax'; $o | Should Match 'private file' }
        $x.Apply('\\fileserver\share\a.txt') | Should Not Match 'fileserver'
        $x.Apply('https://bob:secret@example.org/x') | Should Not Match 'bob|secret'
    }
    It 'keeps what the program itself put on the Desktop, but not what only begins with the same name' {
        $j = Join-Path $root 'k.jsonl'; [IO.File]::WriteAllText($j, '{"type":"action","op":"file-create","target":"X:\\Users\\alice\\Desktop\\App.lnk"}' + "`n")
        $x = New-STRedactor -Users @($user) -Computer 'TESTPC' -Target 'X:\Users\alice\Downloads\setup'; $x.KeepCreated($j)
        $x.Apply('X:\Users\alice\Desktop\App.lnk') | Should Be 'X:\Users\<user>\Desktop\App.lnk'
        $x.Apply('X:\Users\alice\Desktop\App.lnk.old') | Should Not Match 'App'
        $x.Apply('X:\Users\alice\Downloads\setup of my divorce.pdf') | Should Not Match 'divorce'
    }
    It 'saves, lists, exports a copy without names, and deletes' {
        $r = New-Rec $setup @{ 200 = 'X:\get\setup.exe "X:\Users\alice\x"' }; [void](Start-P $r 200 4000 $setup); $r.FileOpened(200, 7, 0, 'X:\Users\alice\Desktop\my "diary".txt'.Replace('"', "'"), $false, $t0); $r.FileWritten(200, 7, 1, $t0)
        $rec = [pscustomobject][ordered]@{ id = ''; name = 'se<t>up.exe'; target = $setup; sha256 = 'AB'; signature = 'NotSigned'; signer = $null; origin = 'https://example.org/setup.exe?token=abc'; startUtc = $t0.ToString('o'); endUtc = $t0.ToString('o'); reasonText = 'x'; verdict = (Get-STRecordingVerdict -Findings @())
            findings = @(); counts = [pscustomobject]@{ processes = 1; files = 1; registry = 0; network = 0 }; processes = @([pscustomobject]@{ image = $setup; commandLine = 'X:\Users\alice\x'; depth = 0; elevated = $false }); limits = @('l') }
        Save-STRecording -Record $rec -Recorder $r
        $l = @(Get-STRecordings); $l.Count | Should Be 1; $l[0].id | Should Match 'se_t_up\.exe$'
        Mock Get-STUserProfiles { [pscustomobject]@{ Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Account = 'TESTPC\alice'; ProfilePath = 'X:\Users\alice' } } -ModuleName Recording
        Mock Initialize-STUserReportDir { $d = Get-STUserReportDir $Sid; [void][IO.Directory]::CreateDirectory($d); $d } -ModuleName Recording
        $zip = Export-STRecording -Id $l[0].id -UserSid $user.Sid
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $z = [IO.Compression.ZipFile]::OpenRead($zip)
        try {
            @($z.Entries).Count | Should Be 3
            $all = @($z.Entries | ForEach-Object { $s = New-Object IO.StreamReader $_.Open(); $s.ReadToEnd(); $s.Dispose() })
            ($all -join "`n") | Should Not Match 'alice|diary|token=abc'
            [IO.Path]::GetFileName($zip) | Should Match '^SpyCut_RECORDING_\d{8}-\d{6}\.zip$'
            foreach ($line in ($all[1].Trim() -split "`r?`n")) { [void]($line | ConvertFrom-Json) }
            $all[1] | Should Match '<private file 1>'
        } finally { $z.Dispose() }
        Remove-STRecording $l[0].id; @(Get-STRecordings).Count | Should Be 0
    }
    It 'finds a folder for every name a program can have' {
        foreach ($n in 'a..b...exe', '..', ('a' * 59 + '. x.exe'), "  .$([char]0x202E)x. ") {
            $r = New-Rec; [void](Start-P $r 200 4000 $setup)
            $rec = [pscustomobject][ordered]@{ id = ''; name = $n; target = $setup; sha256 = ''; signature = 'NotSigned'; signer = $null; origin = $null; startUtc = $t0.ToString('o'); endUtc = $t0.ToString('o'); reasonText = 'x'; verdict = (Get-STRecordingVerdict); findings = @()
                counts = [pscustomobject]@{ processes = 1; files = 0; registry = 0; network = 0 }; processes = @(); limits = @() }
            Save-STRecording -Record $rec -Recorder $r
            $l = @(Get-STRecordings); $l.Count | Should Be 1; Remove-STRecording $l[0].id; @(Get-STRecordings).Count | Should Be 0
        }
    }
    It 'accepts no other folder as a recording' {
        { Remove-STRecording '..\data' } | Should Throw
        { Remove-STRecording '20260101-100000-..\..\data' } | Should Throw
        { Export-STRecording -Id 'x' -UserSid $user.Sid } | Should Throw
    }
}

Set-STInstallRootOverride $null
Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
