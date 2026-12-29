# D64 - D66: a browser used as the tool of a thief. Synthetic profiles in TestDrive with made-up keys; a harmless test
# program stands in for the browser. Nothing here needs elevation, starts a real browser or touches real user data.
$repo = Split-Path -Parent $PSScriptRoot
foreach ($m in 'Common', 'Engine', 'Lockdown', 'Quarantine', 'Response', 'Restore') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
Import-STCore
$win = [Environment]::GetFolderPath('Windows')
$sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
$W = [SpyCut.Core.BrowserWatch]
$P = [SpyCut.Core.ProfilePlace]; $K = [SpyCut.Core.LauncherKind]

function New-Profile([string]$Dir, [string]$Key, [string]$Extra = '') {
    New-Item -ItemType Directory -Force -Path (Join-Path $Dir 'Default') | Out-Null
    [IO.File]::WriteAllText((Join-Path $Dir 'Local State'), "{`"browser`":{},`"os_crypt`":{$Extra`"encrypted_key`":`"$Key`"}}")
    return $Dir
}
function New-Key([int]$Seed) { $b = New-Object byte[] 96; (New-Object Random($Seed)).NextBytes($b); return [Convert]::ToBase64String($b) }
function Judge($Place, [string]$Cmd, $Launcher = 'Normal', [bool]$Honoured = $true, [bool]$Running = $false, [bool]$Dev = $false) {
    return [string]$W::Judge($P::$Place, $W::Parse("x.exe $Cmd", $false), $Honoured, $Running, $K::$Launcher, $Dev)
}

Describe 'Browser command line (pure)' {
    It 'reads the switches the way Chromium does' {
        $f = $W::Parse('"X:\a b\chrome.exe" --user-data-dir="X:\my copy" --Remote-Debugging-Port=9222 --headless=new https://x', $false)
        $f.DataDir | Should Be 'X:\my copy'; $f.Debug | Should Be $true; $f.Headless | Should Be $true; $f.Child | Should Be $false
        $W::Parse('chrome.exe /remote-debugging-pipe', $false).Debug | Should Be $true
        $W::Parse('chrome.exe -user-data-dir=X:\1 --user-data-dir=X:\2', $false).DataDir | Should Be 'X:\2'         # the last one wins
        $W::Parse('chrome.exe -- --remote-debugging-port=1', $false).Any | Should Be $false                         # "--" ends the switches
        $W::Parse('chrome.exe --single-argument --remote-debugging-port=1', $false).Any | Should Be $false
        $W::Parse('chrome.exe --type=renderer --no-sandbox', $false).Child | Should Be $true
        $W::Parse('chrome.exe --type= --headless', $false).Child | Should Be $false                                # an empty type is no helper process
        $W::Parse('chrome.exe --window-position=-32000,-32000', $false).Hidden | Should Be $true
        $W::Parse('chrome.exe --window-position=-1900,0', $false).Hidden | Should Be $false                        # a second screen on the left
        $W::Parse('', $false).Any | Should Be $false
        $W::Parse($null, $false).Any | Should Be $false
    }
    It 'reads Firefox switches' {
        $f = $W::Parse('firefox.exe -marionette -profile X:\p', $true)
        $f.Debug | Should Be $true; $f.DataDir | Should Be 'X:\p'
        $W::Parse('firefox.exe -contentproc -x', $true).Child | Should Be $true
    }
    It 'finds the keys in a Local State file, escaped or not' {
        $k1 = New-Key 1
        @($W::KeysIn("{`"os_crypt`":{`"app_bound_encrypted_key`": `"$k1`"}}")) | Should Be $k1
        @($W::KeysIn("{`"os_crypt`":{`"encrypted\u005fkey`":`"$($k1 -replace '/', '\/')`"}}")) | Should Be $k1
        @($W::KeysIn('{"os_crypt":{}}')).Count | Should Be 0
        @($W::KeysIn($null)).Count | Should Be 0
    }
}

Describe 'What a start of a browser means (pure)' {
    It 'never minds a normal start, whoever starts it' {
        foreach ($l in 'Normal', 'Tool', 'Suspicious', 'Unknown') { Judge Real 'https://example.org' $l | Should Be 'None' }
    }
    It 'leaves throwaway profiles alone (Puppeteer, Playwright, screenshot tools)' {
        foreach ($l in 'Normal', 'Tool', 'Suspicious') { Judge Throwaway '--headless --remote-debugging-port=0 --no-sandbox' $l | Should Be 'None' }
    }
    It 'stops a browser driven on a copy of the profile, also in developer mode' {
        Judge Copy '--remote-debugging-port=9222 --headless' | Should Be 'High'
        Judge Copy '--load-extension=X:\e' | Should Be 'High'
        Judge Copy '--headless' Normal $true $false $true | Should Be 'High'
        Judge Copy '' | Should Be 'Quiet'
        Judge Copy '' Suspicious | Should Be 'High'
    }
    It 'stops debugging of the real profile where the browser obeys' {
        Judge Real '--remote-debugging-port=9222' | Should Be 'High'
        Judge Alias '--remote-debugging-pipe' | Should Be 'High'
        Judge Real '--remote-debugging-port=9222' Normal $false | Should Be 'Low'                  # Google Chrome refuses it
        Judge Real '--remote-debugging-port=9222' Normal $true $true | Should Be 'Low'             # runs already: ignored
        Judge Real '--remote-debugging-port=9222' Suspicious $false | Should Be 'High'
        Judge Real '--remote-debugging-port=9222' Tool $true $false $true | Should Be 'Low'        # developer mode
    }
    It 'only reports headless or an extension on the real profile' {
        Judge Real '--headless' | Should Be 'Low'
        Judge Real '--load-extension=X:\e' Suspicious | Should Be 'High'
        Judge Real '--no-sandbox' Suspicious | Should Be 'None'
        Judge Real '--headless --print-to-pdf=X:\a.pdf' Suspicious | Should Be 'Low'             # a small tool that makes a PDF
        Judge Real '--headless --screenshot' Suspicious | Should Be 'Low'
        Judge Real '--headless --print-to-pdf=X:\a.pdf --remote-debugging-port=1' Suspicious | Should Be 'High'
        Judge Real '--headless --print-to-pdf=X:\a.pdf --load-extension=X:\e' Suspicious | Should Be 'High'
        Judge Copy '--headless --print-to-pdf=X:\a.pdf' | Should Be 'High'
    }
    It 'rates who connects to the debugging port' {
        [string]$W::JudgeClient($K::Suspicious, $true) | Should Be 'High'
        [string]$W::JudgeClient($K::Tool, $false) | Should Be 'High'
        [string]$W::JudgeClient($K::Tool, $true) | Should Be 'None'
        [string]$W::JudgeClient($K::Normal, $false) | Should Be 'Low'
    }
    It 'takes only the refusal out of the messages of the browser service' {
        $W::RefusedCaller('[1:2:0101/120000.000:WARNING:elevator.cc(9)] Failed to authenticate caller process: X:\Temp\a b.exe') | Should Be 'X:\Temp\a b.exe'
        $W::RefusedCaller('Garbage collection for extensions') | Should Be $null
        $W::RefusedCaller($null) | Should Be $null
    }
}

Describe 'Whose profile a browser opens (synthetic profiles)' {
    $real = New-Profile (Join-Path $TestDrive 'Chrome\User Data') (New-Key 1)
    $copy = New-Profile (Join-Path $TestDrive 'Temp\c1') (New-Key 1) '"x":1,'
    $own = New-Profile (Join-Path $TestDrive 'Temp\puppeteer') (New-Key 2)
    $w = New-Object SpyCut.Core.BrowserWatch
    $w.AddApp('chrome', $sid, 'Google Chrome (TESTPC\alice)', 'chromium', @($real), @('chrome.exe'))
    $app = New-Object SpyCut.Core.BrowserApp; $app.AppId = 'chrome'; $app.Sid = $sid; $app.Roots.Add($real)
    function Place([string]$Cmd, $Self = $app) {
        $dir = $null; $owner = $null; $plain = $false
        $r = $w.Locate($Self, $W::Parse("chrome.exe $Cmd", $false), $false, [ref]$dir, [ref]$owner, [ref]$plain)
        return "$r|$plain"
    }
    It 'tells the real profile, a copy of it and a profile of its own apart' {
        Place '' | Should Be 'Real|True'
        Place "`"--user-data-dir=$real`"" | Should Be 'Real|True'
        Place "`"--user-data-dir=$copy`"" | Should Match '^Copy'
        Place "`"--user-data-dir=$own`"" | Should Match '^Throwaway'
        Place "--user-data-dir=$(Join-Path $TestDrive 'nothing here')".Replace(' here', '') | Should Match '^Throwaway'
        Place '--user-data-dir=sub\folder' | Should Match '^Unknown'
        Place '--user-data-dir=\\server\share\p' | Should Match '^Unknown'                        # never opened
        $sw = [Diagnostics.Stopwatch]::StartNew()
        foreach ($p in '\\?\UNC\192.0.2.1\share\p', '\\.\UNC\192.0.2.1\share\p', '\\?\GLOBALROOT\Device\Mup\192.0.2.1\share\p', '//192.0.2.1/share/p') { Place "--user-data-dir=$p" | Should Match '^Unknown' }          # made up: privacy-ok
        $sw.ElapsedMilliseconds | Should BeLessThan 2000
    }
    It 'does not take a profile it cannot read for a throwaway' {
        $locked = New-Profile (Join-Path $TestDrive 'Temp\locked') (New-Key 1)
        $h = [IO.File]::Open((Join-Path $locked 'Local State'), 'Open', 'Read', 'None')
        try { Place "`"--user-data-dir=$locked`"" | Should Match $(if ([SpyCut.Core.AnyFile]::ReadsEverything) { '^(Unknown|Copy)' } else { '^Unknown' }) } finally { $h.Dispose() }          # an administrator reads it like a backup program
        Place "`"--user-data-dir=$locked`"" | Should Match '^Copy'
        $big = New-Profile (Join-Path $TestDrive 'Temp\big') (New-Key 1); $s = [IO.File]::OpenWrite((Join-Path $big 'Local State')); $s.SetLength(200MB); $s.Dispose()
        Place "`"--user-data-dir=$big`"" | Should Match '^Unknown'
        $free = @('Q', 'R', 'V', 'W', 'Y' | Where-Object { -not [IO.Directory]::Exists("${_}:\") })[0]
        Place "--user-data-dir=${free}:\p" | Should Match '^Unknown'                                     # a drive only that user sees
        $h = [IO.File]::Open((Join-Path $real 'Local State'), 'Open', 'Read', 'None'); (Get-Item -LiteralPath (Join-Path $real 'Local State')).LastWriteTimeUtc | Out-Null
        try { $w2 = New-Object SpyCut.Core.BrowserWatch; $w2.AddApp('chrome', $sid, 'Google Chrome', 'chromium', @($real), @('chrome.exe')); $d = $null; $o = $null; $pl = $false
            [string]$w2.Locate($app, $W::Parse("chrome.exe `"--user-data-dir=$own`"", $false), $false, [ref]$d, [ref]$o, [ref]$pl) | Should Match $(if ([SpyCut.Core.AnyFile]::ReadsEverything) { '^(Unknown|Throwaway)$' } else { '^Unknown$' }) } finally { $h.Dispose() }
        # The user's own profile cannot be read, whatever the rights: too large.
        $w3 = New-Object SpyCut.Core.BrowserWatch; $w3.AddApp('chrome', $sid, 'Google Chrome', 'chromium', @($big), @('chrome.exe')); $d = $null; $o = $null; $pl = $false
        [string]$w3.Locate($app, $W::Parse("chrome.exe `"--user-data-dir=$own`"", $false), $false, [ref]$d, [ref]$o, [ref]$pl) | Should Be 'Unknown'
    }
    It 'sees through another spelling, a junction, and another browser on the same profile' {
        Place "`"--user-data-dir=$real\Default\..`"" | Should Be 'Real|False'
        $j = Join-Path $TestDrive 'link'
        cmd /c mklink /J "$j" "$real" | Out-Null
        try { Place "--user-data-dir=$j" | Should Match '^Alias' } finally { [IO.Directory]::Delete($j) }
        Place "`"--user-data-dir=$real`"" $null | Should Match '^Alias'
    }
}

Describe 'A browser start through the pump, the responder and the report (Test mode)' {
    $real = New-Profile (Join-Path $TestDrive 'B\User Data') (New-Key 5)
    $copy = New-Profile (Join-Path $TestDrive 'T\copy') (New-Key 5)
    $own = New-Profile (Join-Path $TestDrive 'T\own') (New-Key 6)
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory (Join-Path $TestDrive 'bin')
    $chrome = Join-Path $TestDrive 'bin\chrome.exe'; Copy-Item -LiteralPath $exe -Destination $chrome
    $cfg = [pscustomobject]@{ mode = 'Test'; whitelist = [pscustomobject]@{ acceptedReaders = @(); user = @() }; discovery = [pscustomobject]@{ readers = @(); apps = @([pscustomobject]@{
        id = 'brave'; name = 'Brave'; category = 'browser-chromium'; user = $sid; account = 'TESTPC\alice'; status = 'ready'; roots = @($real); browserImages = @('chrome.exe')
        targets = @(); signers = @('Nobody'); executables = [pscustomobject]@{ patterns = @((Join-Path $TestDrive 'bin\*.exe')); found = @() } }) } }
    $filter = New-STFilter -Config $cfg -SigCache @{}
    $pump = New-Object SpyCut.Core.Pump($filter, (Join-Path $TestDrive 'l.txt'), $win)
    $pump.Responder.Armed = $false; $pump.Responder.LockdownEnabled = $false
    It 'takes the browsers from the discovery' { Set-STBrowserApps -Watch $pump.Browsers -Config $cfg | Should Be 1 }
    $pump.StartResponder()
    function Start-Fake([string]$Cmd, [string]$Parent = (Join-Path $win 'explorer.exe'), [int]$ParentPid = 4) {
        $p = Start-Process -FilePath $chrome -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        Start-Sleep -Milliseconds 200
        $e = New-Object SpyCut.Core.RawEvent
        $e.EventId = 4688; $e.RecordId = 9; $e.TimeUtc = [datetime]::UtcNow; $e.NewProcessId = $p.Id; $e.NewProcessName = $chrome
        $e.ProcessId = $ParentPid; $e.ParentProcessName = $Parent; $e.CommandLine = "`"$chrome`" $Cmd"; $e.SubjectSid = $sid
        $pump.Process($e)
        return $p
    }
    function Wait-Item([int]$Ms = 8000) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.ElapsedMilliseconds -lt $Ms) { $x = $null; if ($pump.Queue.TryTake([ref]$x, 100) -and ($x.Type -like 'browser-*' -or $x.Type -eq 'error')) { return $x } }
        return $null
    }
    It 'answers a browser driven on a copy and names the launcher' {
        $p = Start-Fake "--user-data-dir=`"$copy`" --remote-debugging-port=9222 --headless"
        try {
            $it = Wait-Item
            $it | Should Not Be $null
            $it.Type | Should Be 'browser-launch'
            $it.Response.Offender.Pid | Should Be $p.Id
            $it.Decision.Target.AppId | Should Be 'brave'
            Reset-STIncidents
            $inc = Add-STIncidentItem -Item $it -Mode Test -NoReportFile
            $inc.severity | Should Be 'high'
            $inc.verdict | Should Match 'on a COPY of your Brave'
            $inc.browser.launcherImage | Should Match 'explorer\.exe$'
            @($inc.appIds) -contains 'brave' | Should Be $true
            $txt = Format-STIncidentText $inc
            $txt | Should Match 'Do NOT delete the browser'
            $txt | Should Match ([regex]::Escape("Delete the folder '$copy'"))
            $inc.reportBase = 'X:\r\SpyCut_ALERT_1'
            (Get-STAlertText -Incident $inc).Text | Should Match 'through your browser'
            Test-STBrowserBoxDue $inc | Should Be $true
        } finally { try { $p.Kill() } catch { } }
    }
    It 'sees Chrome under another name, and nothing in a program that only takes the same options' {
        # A version resource says what a program is; compiled here, nothing of Google in it.
        $src = Join-Path $TestDrive 'named.cs'
        $mk = { param($Name, $Out) [IO.File]::WriteAllText($src, 'class P { static void Main() { System.Threading.Thread.Sleep(60000); } }')
            $cp = New-Object CodeDom.Compiler.CompilerParameters; $cp.GenerateExecutable = $true; $cp.OutputAssembly = Join-Path $TestDrive $Name
            $r = (New-Object Microsoft.CSharp.CSharpCodeProvider).CompileAssemblyFromFile($cp, $src); if ($r.Errors.Count) { throw $r.Errors[0] }
            [IO.File]::Move((Join-Path $TestDrive $Name), $Out) }
        $hidden = Join-Path $TestDrive 'bin\update-helper.exe'; $app = Join-Path $TestDrive 'bin\editor.exe'
        & $mk 'chrome.exe' $hidden; & $mk 'editor-orig.exe' $app                 # the compiler notes the first name as OriginalFilename
        foreach ($case in @($hidden, $true), @($app, $false)) {
            $p = Start-Process -FilePath $case[0] -WindowStyle Hidden -PassThru
            try {
                Start-Sleep -Milliseconds 300
                $e = New-Object SpyCut.Core.RawEvent
                $e.EventId = 4688; $e.RecordId = 9; $e.TimeUtc = [datetime]::UtcNow; $e.NewProcessId = $p.Id; $e.NewProcessName = $case[0]
                $e.ProcessId = 4; $e.ParentProcessName = "$win\explorer.exe"; $e.CommandLine = "`"$($case[0])`" --user-data-dir=`"$copy`" --remote-debugging-port=9222 --headless"; $e.SubjectSid = $sid
                $pump.Process($e)
                $it = Wait-Item $(if ($case[1]) { 8000 } else { 1500 })
                if ($case[1]) { $it.Type | Should Be 'browser-launch'; $it.Response.Offender.Pid | Should Be $p.Id } else { $it | Should Be $null }
            } finally { try { $p.Kill() } catch { } }
        }
    }
    It 'answers the script host that started it, not the browser' {
        $ps = Start-Process -FilePath (Join-Path $win 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList '-NoProfile', '-Command', 'Start-Sleep 60' -WindowStyle Hidden -PassThru
        Start-Sleep -Milliseconds 300
        $p = Start-Fake "--user-data-dir=`"$copy`" --remote-debugging-pipe" $ps.Path $ps.Id
        try {
            $it = Wait-Item
            $it.Response.Offender.Pid | Should Be $ps.Id
            $it.Decision.Browser.SubjectIsBrowser | Should Be $false
            $it.Decision.Reason | Should Match '^started chrome\.exe'
        } finally { foreach ($x in $p, $ps) { try { $x.Kill() } catch { } } }
    }
    It 'says nothing about a throwaway profile or a normal start' {
        $n = $pump.Browsers.Throwaway
        $a = Start-Fake "--user-data-dir=`"$own`" --headless --remote-debugging-port=0"; $b = Start-Fake 'https://example.org'
        try { Wait-Item 1500 | Should Be $null; $pump.Browsers.Throwaway | Should Be ($n + 1) } finally { foreach ($x in $a, $b) { try { $x.Kill() } catch { } } }
    }
    It 'waits for the full path if the folder was given relative to another one' {
        $p = Start-Fake '--user-data-dir=copy --remote-debugging-port=9222'
        try {
            Wait-Item 800 | Should Be $null
            $e = New-Object SpyCut.Core.RawEvent
            $e.EventId = 4688; $e.TimeUtc = [datetime]::UtcNow; $e.NewProcessId = 999996; $e.NewProcessName = $chrome; $e.ProcessId = $p.Id; $e.ParentProcessName = $chrome
            $e.CommandLine = "`"$chrome`" --type=crashpad-handler --user-data-dir=`"$copy`""; $e.SubjectSid = $sid
            $pump.Process($e)
            (Wait-Item).Response.Offender.Pid | Should Be $p.Id
        } finally { try { $p.Kill() } catch { } }
    }
    It 'reports a port in the user''s own browser once, and answers its unsigned client' {
        $w = New-Object SpyCut.Core.BrowserWatch; $w.SystemRoot = $win
        [void](Set-STBrowserApps -Watch $w -Config $cfg)
        $b = Start-Process -FilePath $chrome -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        $c = Start-Process -FilePath $exe -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            $e = New-Object SpyCut.Core.RawEvent; $e.NewProcessId = $b.Id; $e.NewProcessName = $chrome; $e.CommandLine = 'chrome.exe'; $e.TimeUtc = [datetime]::UtcNow; $e.SubjectSid = $sid
            $w.CheckLaunch($e, $null, $filter) | Should Be $null
            $t = New-Object 'Collections.Generic.List[SpyCut.Core.TcpConn]'
            $l = New-Object SpyCut.Core.TcpConn; $l.Pid = $b.Id; $l.State = 'LISTEN'; $l.Local = '127.0.0.1'; $l.LocalPort = 9222; $t.Add($l)
            $f = @($w.CheckPorts($t, $filter)); $f.Count | Should Be 1; [string]$f[0].Level | Should Be 'Low'
            $x = New-Object SpyCut.Core.TcpConn; $x.Pid = $c.Id; $x.State = 'ESTABLISHED'; $x.Local = '127.0.0.1'; $x.LocalPort = 50000; $x.Remote = '127.0.0.1'; $x.RemotePort = 9222; $t.Add($x)
            $f = @($w.CheckPorts($t, $filter)); $f.Count | Should Be 1; $f[0].SubjectPid | Should Be $c.Id
            # the test program belongs to the "browser" folder here; what counts is that it is unsigned in a user folder
            [string]$f[0].Level | Should Be 'High'
            @($w.CheckPorts($t, $filter)).Count | Should Be 0
            # One that has ended already is known from its start (4688) and the network ring.
            $map = New-Object SpyCut.Core.ProcMap; $i = New-Object SpyCut.Core.ProcInfo; $i.Pid = 999996; $i.ParentPid = 4; $i.Image = $exe; $i.CreatedUtc = [datetime]::UtcNow; $map.Add($i)
            $x.Pid = 999996
            @($w.CheckPorts($t, $filter)).Count | Should Be 0
            $f = @($w.CheckPorts($t, $filter, $map)); $f.Count | Should Be 1; [string]$f[0].Level | Should Be 'High'; $f[0].SubjectImage | Should Be $exe
        } finally { foreach ($q in $b, $c) { try { $q.Kill() } catch { } } }
    }
    It 'believes a refused key request only from the browser''s own service' {
        $loader = Join-Path $TestDrive 'elsewhere\a.exe'; New-Item -ItemType Directory -Force -Path (Split-Path $loader) | Out-Null; Copy-Item -LiteralPath $exe -Destination $loader
        $w = $pump.Browsers
        $f = $w.KeyRefused('Brave-Browser', "Failed to authenticate caller process: $loader", (Join-Path $TestDrive 'elevation_service.exe'), [datetime]::UtcNow, $false, $null, $filter)
        [string]$f.Level | Should Be 'Quiet'                                                                        # a forged event
        $f.Text | Should Match 'made up'
        $w.KeyRefused('Brave-Browser', 'something else', $null, [datetime]::UtcNow, $false, $null, $filter) | Should Be $null
    }
    It 'opens nothing on a server because an event names it' {
        $w = $pump.Browsers; $sw = [Diagnostics.Stopwatch]::StartNew()
        foreach ($p in '\\192.0.2.1\share\a.exe', '\\?\UNC\192.0.2.1\share\a.exe', '//192.0.2.1/share/a.exe') {          # made up: privacy-ok
            [string]$w.KindOf($p, $true, $filter) | Should Be 'Unknown'
            [string]$w.KeyRefused('Brave-Browser', "Failed to authenticate caller process: $p", $p, [datetime]::UtcNow, $false, $null, $filter).Level | Should Be 'Quiet'
        }
        $sw.ElapsedMilliseconds | Should BeLessThan 2000
        foreach ($p in '\\?\C:\a.exe', '\\server\a.exe', 'a.exe', '\a.exe', 'C:a.exe', '', $null) { [SpyCut.Core.Policy]::IsLocalPath($p) | Should Be $false }
        [SpyCut.Core.Policy]::IsLocalPath('C:\a.exe') | Should Be $true
    }
    It 'knows whose browser is open: another user''s takes over nothing' {
        $w = New-Object SpyCut.Core.BrowserWatch; $w.SystemRoot = $win; $other = 'S-1-5-21-1111111111-2222222222-3333333333-1002'; $real2 = New-Profile (Join-Path $TestDrive 'B2\User Data') (New-Key 7)
        $w.AddApp('brave', $sid, 'Brave (alice)', 'chromium', @($real), @('chrome.exe')); $w.AddApp('brave', $other, 'Brave (bob)', 'chromium', @($real2), @('chrome.exe'))
        $b = Start-Process -FilePath $chrome -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru; $c = Start-Process -FilePath $chrome -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            $go = { param($p, $s, $cmd) $e = New-Object SpyCut.Core.RawEvent; $e.NewProcessId = $p; $e.NewProcessName = $chrome; $e.CommandLine = "chrome.exe $cmd"; $e.TimeUtc = [datetime]::UtcNow; $e.SubjectSid = $s; $e.ParentProcessName = "$win\explorer.exe"; $w.CheckLaunch($e, $null, $filter) }
            & $go $b.Id $other '' | Should Be $null
            [string](& $go $c.Id $sid '--remote-debugging-port=9222').Level | Should Be 'High'          # bob's browser is open, alice's is not
            & $go $b.Id $sid '' | Should Be $null
            [string](& $go $c.Id $sid '--remote-debugging-port=9222').Level | Should Be 'Low'
        } finally { foreach ($q in $b, $c) { try { $q.Kill() } catch { } } }
    }
    It 'notes a browser that was closed just before the read' {
        $w = New-Object SpyCut.Core.BrowserWatch; $w.SystemRoot = $win; [void](Set-STBrowserApps -Watch $w -Config $cfg)
        $b = Start-Process -FilePath $chrome -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        Start-Sleep -Milliseconds 300
        $e = New-Object SpyCut.Core.RawEvent; $e.NewProcessId = $b.Id; $e.NewProcessName = $chrome; $e.CommandLine = 'chrome.exe'; $e.TimeUtc = [datetime]::UtcNow.AddMinutes(-5); $e.SubjectSid = $sid
        [void]$w.CheckLaunch($e, $null, $filter)
        $w.ClosedBefore('brave', [datetime]::UtcNow, 60, $null) | Should Be $null                                # still running
        $b.Kill(); $b.WaitForExit()
        $w.ClosedBefore('brave', [datetime]::UtcNow, 60, $null) | Should Match 'chrome\.exe was closed about \d s before'
        $b = Start-Process -FilePath $chrome -ArgumentList 'sleep', '60' -WindowStyle Hidden -PassThru
        try {                                                                                                    # a script's browser on a folder of its own is not the user's
            Start-Sleep -Milliseconds 300
            $e.NewProcessId = $b.Id; $e.CommandLine = "chrome.exe --headless --user-data-dir=`"$own`""; $e.TimeUtc = [datetime]::UtcNow
            [void]$w.CheckLaunch($e, $null, $filter)
            $w.ClosedBefore('brave', [datetime]::UtcNow, 60, $null) | Should Match 'was closed about'
        } finally { $b.Kill() }
    }
    $pump.Dispose()
}

Describe 'Reports about browsers' {
    function New-Low([string]$Object, [int]$Id) {
        $e = New-Object SpyCut.Core.RawEvent; $e.ProcessId = $Id; $e.ProcessName = 'X:\Edge\msedge.exe'; $e.ObjectName = $Object; $e.TimeUtc = [datetime]::UtcNow
        $d = New-Object SpyCut.Core.Decision; $d.Target = New-Object SpyCut.Core.TargetHit; $d.Target.AppKey = "chrome|$sid"; $d.Target.AppName = 'Google Chrome'; $d.Target.Items = Split-Path $Object -Leaf
        $d.ObjectName = $Object; $d.Image = $e.ProcessName; $d.Reason = 'known browser'
        $i = New-Object SpyCut.Core.PumpItem; $i.Type = 'crossapp'; $i.Event = $e; $i.Decision = $d; $i.Message = $d.Reason; return $i
    }
    Set-STInstallRootOverride (Join-Path $TestDrive 'root')
    New-Item -ItemType Directory -Force -Path (Get-STPaths).Data, (Get-STPaths).Reports | Out-Null
    It 'shows no message box for a look at Local State, but one when passwords follow' {
        Reset-STIncidents
        $i = Add-STIncidentItem -Item (New-Low 'X:\ud\Local State' 501) -Mode Test
        Test-STBrowserBoxDue $i | Should Be $false
        Format-STIncidentText $i | Should Match 'It opened no passwords and no cookies'
        $i = Add-STIncidentItem -Item (New-Low 'X:\ud\Default\Login Data' 501) -Mode Test
        Test-STBrowserBoxDue $i | Should Be $true
        Format-STIncidentText $i | Should Match 'importing from Chrome'
    }
    It 'shows none for a file that was gone right after either, but one for a disguised store' {
        # Seen for real: Firefox read a short-lived file next to Chrome's "Local State".
        $gone = { param($Id) $x = New-Low 'X:\ud\Tab Lifetime' $Id; $x.Decision.Target.Items = 'Local State'; $x.Decision.OtherName = $true; $x.Decision.Gone = $true; $x }
        Reset-STIncidents
        $i = Add-STIncidentItem -Item (& $gone 511) -Mode Test
        Test-STBrowserBoxDue $i | Should Be $false
        $t = Format-STIncidentText $i; $t | Should Match 'could not look into it'; $t | Should Not Match 'It opened no passwords'; $t | Should Match 'Tab Lifetime'
        Test-STBrowserBoxDue ($i | ConvertTo-Json -Depth 12 | ConvertFrom-Json) | Should Be $false              # read again after a restart of the watcher
        # many of them do not crowd out the read that matters
        & (Get-Module Response) { $script:keepMax = $script:MaxEventsPerIncident; $script:MaxEventsPerIncident = 3 }
        try {
            1..4 | ForEach-Object { $i = Add-STIncidentItem -Item (& $gone 511) -Mode Test }
            @($i.events).Count | Should Be 3; Test-STBrowserBoxDue $i | Should Be $false
            1..2 | ForEach-Object { $i = Add-STIncidentItem -Item (New-Low 'X:\ud\Default\Login Data' 511) -Mode Test }
            @($i.events).Count | Should Be 4; Test-STBrowserBoxDue $i | Should Be $true
        } finally { & (Get-Module Response) { $script:MaxEventsPerIncident = $script:keepMax } }
        # there was a file to look into, and it held a credential store
        Reset-STIncidents
        $x = New-Low 'X:\ud2\x.tmp' 512; $x.Decision.Target.AppKey = "brave|$sid"; $x.Decision.Target.AppName = 'Brave'; $x.Decision.OtherName = $true
        Test-STBrowserBoxDue (Add-STIncidentItem -Item $x -Mode Test) | Should Be $true
    }
    It 'does not let a finding anybody can forge use up the message box of a real one' {
        $mk = { param($Level, $Id) $i = New-Low 'X:\ud\Local State' $Id; $i.Type = 'browser-key'; $i.Decision.Browser = New-Object SpyCut.Core.BrowserFinding; $i.Decision.Browser.Level = $Level; $i }
        $key = { param($i) & (Get-Module Response) { param($x) Get-STLowKey $x } $i }
        $q = & $key (& $mk 'Quiet' 601); $l = & $key (& $mk 'Low' 602)
        $q | Should Not Be $l; $q | Should Be (& $key (& $mk 'Quiet' 603))
    }
    It 'offers the launcher, never the browser, as a false positive' {
        $id = 'SpyCut_ALERT_20260101-100000'
        $j = [pscustomobject]@{ firstUtc = '2026-01-01T10:00:00Z'; severity = 'high'; kind = 'browser-launch'; verdict = 'v'; process = [pscustomobject]@{ image = 'X:\chrome.exe'; signature = 'Valid'; sha256 = 'AA' }
                                browser = [pscustomobject]@{ subjectIsBrowser = $true; launcherImage = 'X:\tool.exe' } }
        Save-STJson -InputObject $j -Path (Join-Path (Get-STPaths).Reports "$id.json")
        $a = @(Get-STAlertHistory | Where-Object { $_.id -eq $id })[0]
        $a.image | Should Be 'X:\tool.exe'; $a.sha256 | Should BeNullOrEmpty
    }
    Reset-STIncidents
    Set-STInstallRootOverride $null
}

Describe 'The script of a script host goes to quarantine' {
    $ps = Join-Path $win 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $dir = Join-Path $TestDrive 'scr'; New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $s = Join-Path $dir 'steal it.ps1'; $doc = Join-Path $dir 'my work.xlsx'; $s2 = Join-Path $dir 'b.py'
    foreach ($f in $s, $doc, $s2) { [IO.File]::WriteAllText($f, '#') }
    It 'takes the script, never a document named after it, never the script of a normal program' {
        Get-STScriptFile -CommandLine "`"$ps`" -File `"$s`" `"$doc`" $s2" -Image $ps | Should Be $s
        Get-STScriptFile -CommandLine "`"$ps`" -Command Get-Content `"$doc`"" -Image $ps | Should Be $null
        Get-STScriptFile -CommandLine "`"$ps`" -Command x" -Image $ps | Should Be $null
        Get-STScriptFile -CommandLine "app.exe `"$s`"" -Image 'X:\app.exe' | Should Be $null
        Get-STScriptFile -CommandLine $null -Image $ps | Should Be $null
    }
    Set-STInstallRootOverride (Join-Path $TestDrive 'root2')
    New-Item -ItemType Directory -Force -Path (Get-STPaths).Data, (Get-STPaths).Quarantine | Out-Null
    It 'moves an unsigned script from a user folder, and the window can only give it back' {
        Import-Module (Join-Path $repo 'src\RestoreActions.psm1') -Force -DisableNameChecking
        $q = Invoke-STQuarantine -Image $s -IncidentId 'I1'
        $q.status | Should Be 'quarantined'
        [IO.File]::Exists($s) | Should Be $false
        $a = [pscustomobject]@{ id = 'I1'; kind = 'alert'; image = $ps; sha256 = ''; appIds = @('chrome'); targets = @('Chrome: Login Data') }
        $rec = [pscustomobject]@{ originalPath = $s; incidentId = 'I1'; quarantinePath = $q.quarantinePath; inQuarantine = $true; record = $q }
        $c = Get-STFalsePositiveCase -Alert $a -Quarantine @($rec)
        $c.Policy.Allowed | Should Be $true; $c.Policy.Method | Should Be 'file'; $c.Policy.NeedsConfirmation | Should Be $true
        (Get-STFalsePositiveCase -Alert $a -Quarantine @()).Policy.Allowed | Should Be $false
        $b = [pscustomobject]@{ id = 'I2'; kind = 'browser-launch'; image = (Join-Path $win 'explorer.exe'); sha256 = ''; appIds = @('chrome'); targets = @() }
        (Get-STFalsePositiveCase -Alert $b -Quarantine @()).Policy.Allowed | Should Be $false
    }
    Set-STInstallRootOverride $null
}
