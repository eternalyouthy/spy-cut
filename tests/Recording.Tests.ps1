# D69: recording what one program does. Made-up events only; the trace itself needs an administrator (E2E).
$repo = Split-Path -Parent $PSScriptRoot
foreach ($m in 'Common', 'Recording') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
Import-STCore
$root = Join-Path ([IO.Path]::GetTempPath()) ('spycut-rec-' + [guid]::NewGuid().ToString('N'))
Set-STInstallRootOverride $root
New-Item -ItemType Directory -Force -Path (Get-STPaths).Recordings | Out-Null
$t0 = New-Object datetime(2026, 1, 1, 10, 0, 0, [DateTimeKind]::Utc)
$setup = 'X:\get\setup.exe'; $drop = 'X:\Users\alice\AppData\Roaming\app\app.exe'; $win = [Environment]::GetFolderPath('Windows')

function New-Rec([string]$Target = $setup, [hashtable]$Cmd = @{}) {
    $r = New-Object SpyCut.Core.Recorder $Target
    $r.CommandLineOf = [Func[int, string]] { param($p) $Cmd[$p] }.GetNewClosure()
    $r.RunningInstallers = [Func[Collections.Generic.List[SpyCut.Core.RecProcess]]] { , (New-Object 'Collections.Generic.List[SpyCut.Core.RecProcess]') }
    return $r
}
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
    }
}

Describe 'Rules and verdict' {
    $rules = @(Get-STRecordingRules)
    function Test-Rule([string]$Op, [string]$Text, [string]$By = 'X:\get\setup.exe') {
        $rx = [SpyCut.Core.RecordRule[]]@($rules | ForEach-Object { New-Object SpyCut.Core.RecordRule($_.id, [string[]]@($_.ops), $_.match, [string]$(if ($_.PSObject.Properties['except']) { $_.except }), [string]$(if ($_.PSObject.Properties['notBy']) { $_.notBy })) })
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
        Test-Rule 'dns' 'api.telegram.org' | Should Be 'drop-places'
        Test-Rule 'file-write' 'C:\Windows\System32\drivers\etc\hosts' | Should Be 'hosts'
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
        (Get-STRecordingVerdict -Findings @() -Missing 'files').Level | Should Be 'yellow'
        foreach ($v in (Get-STRecordingVerdict -Findings @()), (Get-STRecordingVerdict -Findings @((& $f look)))) { "$($v.Title) $($v.Text)" | Should Not Match '(?i)no threats|\bclean\b|\bsafe\b' }
    }
    It 'reports new settings, unsigned programs, uploads and secrets read' {
        $b = [pscustomobject]@{ Autostart = @{}; Defender = @{}; Certificates = @{}; Firewall = @{}; Audit = 'True|True'; Hosts = 'a' }
        $a = [pscustomobject]@{ Autostart = @{ k = [pscustomobject]@{ type = 'Run key'; name = 'app'; command = $drop } }; Defender = @{ 'exception: C:\' = $true }; Certificates = @{ AA = 'Evil Root' }; Firewall = @{}; Audit = 'False|True'; Hosts = 'a' }
        $c = Compare-STSettings $b $a
        $file = [pscustomobject]@{ path = $drop; signature = 'NotSigned'; signer = ''; userWritable = $true; started = $true; sha256 = 'x' }
        $row = [pscustomobject]@{ Op = 'net-send'; Target = '203.0.113.5:443'; Detail = 'x.example.org'; Bytes = [long]5MB }, [pscustomobject]@{ Op = 'net-send'; Target = '192.168.1.5:443'; Detail = $null; Bytes = [long]5MB }          # made up: privacy-ok
        $read = [pscustomobject]@{ Image = $drop; Target = [pscustomobject]@{ AppName = 'Chrome'; Items = 'Login Data' } }
        $f = Get-STRecordingFindings -Rules $rules -Settings $c -Files @($file) -Reads @($read) -Rows $row -Target $setup
        (@($f | ForEach-Object { $_.id } | Sort-Object)) -join ',' | Should Be 'audit-off,autostart,credentials,defender-off,root-certificate,unsigned-started,upload'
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
    It 'saves, lists, exports a copy without names, and deletes' {
        $r = New-Rec $setup @{ 200 = 'X:\get\setup.exe "X:\Users\alice\x"' }; [void](Start-P $r 200 4000 $setup); $r.FileOpened(200, 7, 0, 'X:\Users\alice\Desktop\my "diary".txt'.Replace('"', "'"), $false, $t0); $r.FileWritten(200, 7, 1, $t0)
        $rec = [pscustomobject][ordered]@{ id = ''; name = 'se<t>up.exe'; target = $setup; sha256 = 'AB'; signature = 'NotSigned'; signer = $null; origin = $null; startUtc = $t0.ToString('o'); endUtc = $t0.ToString('o'); reasonText = 'x'; verdict = (Get-STRecordingVerdict -Findings @())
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
            ($all -join "`n") | Should Not Match 'alice|diary'
            foreach ($line in ($all[1].Trim() -split "`r?`n")) { [void]($line | ConvertFrom-Json) }
            $all[1] | Should Match '<private file 1>'
        } finally { $z.Dispose() }
        Remove-STRecording $l[0].id; @(Get-STRecordings).Count | Should Be 0
    }
    It 'accepts no other folder as a recording' {
        { Remove-STRecording '..\data' } | Should Throw
        { Remove-STRecording '20260101-100000-..\..\data' } | Should Throw
        { Export-STRecording -Id 'x' -UserSid $user.Sid } | Should Throw
    }
}

Set-STInstallRootOverride $null
Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
