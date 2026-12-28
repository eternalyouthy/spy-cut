# Learning mode (D44, D56): who becomes a candidate, app-scoped trust, the learning log, the review.
# Synthetic data in $TestDrive; no elevation, no event log, no firewall, no message boxes, no shown window.
$repo = Split-Path -Parent $PSScriptRoot
foreach ($m in 'Common', 'Discovery', 'Engine', 'Lockdown', 'Response', 'Restore', 'Learning', 'Hygiene', 'ReviewDialog') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
Import-STCore
$win = [Environment]::GetFolderPath('Windows')
$sys = [Environment]::GetFolderPath('System')
$T0 = [datetime]::new(2026, 12, 1, 10, 0, 0, [DateTimeKind]::Utc)

function New-File([string]$Path, [string]$Content = 'x') {
    $d = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    [IO.File]::WriteAllText($Path, $Content)
}
function New-Ev([string]$Object, [string]$Image, [int]$ProcessId = 999999) {
    $e = New-Object SpyCut.Core.RawEvent
    $e.EventId = 4663; $e.RecordId = 1; $e.TimeUtc = [datetime]::UtcNow; $e.ObjectName = $Object; $e.ProcessName = $Image
    $e.ProcessId = $ProcessId; $e.AccessMask = 1; $e.SubjectUser = 'alice'; $e.SubjectDomain = 'TESTPC'; $e.SubjectSid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
    return $e
}
function Set-Cached($Filter, [string]$Path, [string]$Status, [string]$Signer, [bool]$UserWritable = $true) {
    $fi = New-Object IO.FileInfo $Path
    $Filter.Cache.Set($fi.FullName, $fi.LastWriteTimeUtc.Ticks, $fi.Length, $Status, $(if ($Signer) { $Signer } else { [NullString]::Value }), $UserWritable)
}
function New-Sig([string]$Status, [string]$Signer) { $s = New-Object SpyCut.Core.SigInfo; $s.Status = $Status; if ($Signer) { $s.Signer = $Signer }; return $s }

Describe 'Policy.LearnVeto: who may become a candidate' {
    It 'accepts only a valid signature with a named publisher' {
        [SpyCut.Core.Policy]::LearnVeto('C:\Program Files\Backup\agent.exe', (New-Sig 'Valid' 'Contoso Ltd'), 'agent.exe') | Should BeNullOrEmpty
        [SpyCut.Core.Policy]::LearnVeto('C:\Program Files\Backup\agent.exe', (New-Sig 'NotSigned' ''), '') | Should Match 'not signed'
        [SpyCut.Core.Policy]::LearnVeto('C:\x\agent.exe', (New-Sig 'Invalid' 'Contoso Ltd'), '') | Should Match 'Invalid'
        [SpyCut.Core.Policy]::LearnVeto('C:\x\agent.exe', (New-Sig 'Error' ''), '') | Should Not BeNullOrEmpty
        [SpyCut.Core.Policy]::LearnVeto('C:\x\agent.exe', (New-Sig 'Valid' ''), '') | Should Not BeNullOrEmpty
        [SpyCut.Core.Policy]::LearnVeto('C:\x\agent.exe', $null, '') | Should Not BeNullOrEmpty
        [SpyCut.Core.Policy]::LearnVeto('', (New-Sig 'Valid' 'Contoso Ltd'), '') | Should Not BeNullOrEmpty
    }
    It 'never accepts a script host, LOLBin or copy tool, renamed or not, however well signed' {
        foreach ($n in 'powershell.exe', 'python.exe', 'rundll32.exe', 'mshta.exe', 'regsvr32.exe', 'robocopy.exe') {
            [SpyCut.Core.Policy]::LearnVeto("C:\x\$n", (New-Sig 'Valid' 'Microsoft Windows'), '') | Should Match 'never learned'
        }
        [SpyCut.Core.Policy]::LearnVeto('C:\x\backup.exe', (New-Sig 'Valid' 'Microsoft Windows'), 'PowerShell.EXE.MUI') | Should Match 'never learned'
    }
}

Describe 'Policy.LearnVeto: tools of Windows under another name' {
    It 'learns no copy of one in a folder where every program can write, and none whose name is hidden' {
        $s = New-Sig 'Valid' 'Microsoft Windows'; $s.UserWritable = $true
        [SpyCut.Core.Policy]::LearnVeto('C:\Users\alice\x\sync.exe', $s, '') | Should Match 'copied into a folder'
        $s.UserWritable = $false; [SpyCut.Core.Policy]::LearnVeto('C:\Program Files\x\sync.exe', $s, '') | Should BeNullOrEmpty
        $o = New-Sig 'Valid' 'Microsoft Corporation'; $o.UserWritable = $true                       # OneDrive, Teams
        [SpyCut.Core.Policy]::LearnVeto('C:\Users\alice\x\OneDrive.exe', $o, 'OneDrive.exe') | Should BeNullOrEmpty
        [SpyCut.Core.Policy]::LearnVeto('C:\Users\alice\x\OneDrive.exe', $o, [SpyCut.Core.Policy]::NameHidden) | Should Match 'permissions hide'
    }
}

Describe 'TargetFilter: learnable alerts and app-scoped entries' {
    $chromeDb = "$TestDrive\c\Login Data"; $tg = "$TestDrive\t\tdata"
    New-File $chromeDb; New-File "$tg\key_datas"; New-File "$TestDrive\app\chrome.exe" 'c'; New-File "$TestDrive\disc\Discord.exe" 'd'
    New-File "$TestDrive\tools\agent.exe" 'agent'; New-File "$TestDrive\outside.dat"
    $f = New-Object SpyCut.Core.TargetFilter
    $chrome = $f.AddPrincipal('chrome|S-1', 'app', 'chrome', 'Google Chrome', [string[]]@('Google LLC')); $f.MarkBrowser($chrome); $f.AddPattern($chrome, "$TestDrive\app\chrome.exe")
    $tele = $f.AddPrincipal('telegram|S-1', 'app', 'telegram', 'Telegram', [string[]]@('Telegram FZ-LLC'))
    $disc = $f.AddPrincipal('discord|S-1', 'app', 'discord', 'Discord', [string[]]@('Discord Inc.')); $f.AddPattern($disc, "$TestDrive\disc\Discord.exe")
    $f.AddFileTarget($chromeDb, $chrome, 'chrome|S-1', 'Login Data')
    $f.AddDirTarget($tg, 'files', [string[]]@('key_datas'), $tele, 'telegram|S-1', 'tdata')
    $u = $f.AddPrincipal('user:0', 'user', 'user', 'Agent', [string[]]@('Contoso Ltd')); $f.AddPattern($u, "$TestDrive\tools\agent.exe"); $f.AddAppScope($u, 'chrome')
    Set-Cached $f "$TestDrive\tools\agent.exe" 'Valid' 'Contoso Ltd'
    Set-Cached $f "$TestDrive\disc\Discord.exe" 'Valid' 'Discord Inc.'
    Set-Cached $f "$TestDrive\app\chrome.exe" 'Valid' 'Someone Else'

    It 'marks a plain unknown reader learnable, with the app id of the data' {
        $d = $f.Evaluate((New-Ev $chromeDb "$TestDrive\x\unknown.exe"))
        [string]$d.Verdict | Should Be 'Alert'; $d.Learnable | Should Be $true; $d.Target.AppId | Should Be 'chrome'
    }
    It 'never learns a catalog app reading another app, a wrong signer, or an audited file outside every target' {
        $d = $f.Evaluate((New-Ev $chromeDb "$TestDrive\disc\Discord.exe")); [string]$d.Verdict | Should Be 'Alert'; $d.Learnable | Should Be $false
        $d = $f.Evaluate((New-Ev $chromeDb "$TestDrive\app\chrome.exe")); [string]$d.Verdict | Should Be 'Alert'; $d.Learnable | Should Be $false
        $d = $f.Evaluate((New-Ev "$TestDrive\outside.dat" "$TestDrive\x\unknown.exe")); [string]$d.Verdict | Should Be 'Alert'; $d.Learnable | Should Be $false
    }
    It 'never learns a disguised read (a store under another name)' {
        New-File "$tg\harmless.txt"
        $f.Probe = { param($p) 'a password database' }
        try { $d = $f.Evaluate((New-Ev "$tg\harmless.txt" "$TestDrive\x\unknown.exe")) } finally { $f.Probe = $null }
        [string]$d.Verdict | Should Be 'Alert'; $d.Learnable | Should Be $false
    }
    It 'trusts an app-scoped entry for its app only' {
        [string]$f.Evaluate((New-Ev $chromeDb "$TestDrive\tools\agent.exe")).Verdict | Should Be 'Allowed'
        $d = $f.Evaluate((New-Ev "$tg\key_datas" "$TestDrive\tools\agent.exe"))
        [string]$d.Verdict | Should Be 'Alert'; $d.Learnable | Should Be $true
        [string]$f.Evaluate((New-Ev "$TestDrive\outside.dat" "$TestDrive\tools\agent.exe")).Verdict | Should Be 'Alert'
    }
    It 'builds the scope from config.json: listed apps, no list = every app, empty list = nowhere' {
        function Verdicts($Apps, [switch]$NoField) {
            $e = [pscustomobject]@{ image = "$TestDrive\tools\agent.exe"; name = 'Agent'; signers = @('Contoso Ltd'); pin = $null }
            if (-not $NoField) { $e | Add-Member -NotePropertyName apps -NotePropertyValue @($Apps) }
            $app = { param($id, $path) [pscustomobject]@{ id = $id; name = $id; user = 'S-1'; account = $null; status = 'ready'; category = 'x'; signers = @('N'); executables = [pscustomobject]@{ patterns = @() }; readers = @(); targets = @([pscustomobject]@{ kind = 'file'; path = $path; inherit = 'none'; items = @('i'); match = $null }) } }
            $cfg = [pscustomobject]@{ discovery = [pscustomobject]@{ apps = @((& $app 'chrome' $chromeDb), (& $app 'telegram' "$tg\key_datas")); readers = @() }; whitelist = [pscustomobject]@{ acceptedReaders = @(); user = @($e) } }
            $cfg = $cfg | ConvertTo-Json -Depth 10 | ConvertFrom-Json
            $fi = New-Object IO.FileInfo "$TestDrive\tools\agent.exe"
            $g = New-STFilter -Config $cfg -SigCache @{ a = [pscustomobject]@{ path = $fi.FullName; lastWriteTicks = $fi.LastWriteTimeUtc.Ticks; length = $fi.Length; status = 'Valid'; signer = 'Contoso Ltd'; userWritable = $true; stamp = [SpyCut.Core.FileStamp]::Get($fi.FullName) } }
            return "$($g.Evaluate((New-Ev $chromeDb $fi.FullName)).Verdict) $($g.Evaluate((New-Ev "$tg\key_datas" $fi.FullName)).Verdict)"
        }
        Verdicts @('chrome') | Should Be 'Allowed Alert'
        Verdicts @('chrome', 'telegram') | Should Be 'Allowed Allowed'
        Verdicts @() | Should Be 'Alert Alert'
        Verdicts -NoField | Should Be 'Allowed Allowed'
    }
}

Describe 'Pump in learning mode' {
    $db = "$TestDrive\t\Login Data"; New-File $db; New-File "$TestDrive\t\Cookies"
    New-File "$TestDrive\u\unsigned.exe" 'MZ not really a program'
    [IO.File]::Copy("$sys\WindowsPowerShell\v1.0\powershell.exe", "$TestDrive\u\backup.exe")
    $f = New-Object SpyCut.Core.TargetFilter
    $owner = $f.AddPrincipal('app|1', 'app', 'app', 'Test App', [string[]]@('Nobody'))
    $f.AddFileTarget($db, $owner, 'app|1', 'Login Data'); $f.AddFileTarget("$TestDrive\t\Cookies", $owner, 'app|1', 'Cookies')
    $pump = New-Object SpyCut.Core.Pump($f, "$TestDrive\led.txt", $win)
    $pump.Responder.KillAncestors = $false; $pump.SelfPid = -1; $pump.Learning = $true
    $pump.StartVerifier(); $pump.StartResponder()
    function Next-Item([int]$TimeoutMs = 15000) { $it = $null; if ($pump.Queue.TryTake([ref]$it, $TimeoutMs)) { return $it }; return $null }
    function Clear-Items { $it = $null; while ($pump.Queue.TryTake([ref]$it, 0)) { } }

    It 'records a validly signed reader as a candidate, without a response' {
        $pump.Process((New-Ev $db "$sys\PING.EXE" 999971))
        $it = Next-Item
        $it.Type | Should Be 'candidate'; $it.Signature.Signer | Should Be 'Microsoft Windows'; $it.Response | Should BeNullOrEmpty; $it.Count | Should Be 1
        $pump.Responder.Responses | Should Be 0
    }
    It 'groups repeated reads of the same data by the same program, but not other data' {
        1..5 | ForEach-Object { $pump.Process((New-Ev $db "$sys\PING.EXE" 999971)) }
        Next-Item 500 | Should BeNullOrEmpty
        $pump.Process((New-Ev "$TestDrive\t\Cookies" "$sys\PING.EXE" 999971))
        (Next-Item 3000).Decision.Target.Items | Should Be 'Cookies'
        $pump.CandidateGroupSeconds = 0
        $pump.Process((New-Ev $db "$sys\PING.EXE" 999971))
        (Next-Item 3000).Count | Should Be 6
        $pump.CandidateGroupSeconds = 60
    }
    It 'gives an unsigned reader the full response path' {
        $pump.Process((New-Ev $db "$TestDrive\u\unsigned.exe" 999972))
        $it = Next-Item
        $it.Type | Should Be 'alert'; $it.Message | Should Match 'not signed'; $it.Response | Should Not BeNullOrEmpty
    }
    It 'gives a script host the full response path without a signature check, also a renamed copy' {
        $v = $pump.Verified
        $pump.Process((New-Ev $db "$sys\WindowsPowerShell\v1.0\powershell.exe" 999973))
        (Next-Item).Type | Should Be 'alert'; $pump.Verified | Should Be $v
        $pump.Process((New-Ev $db "$TestDrive\u\backup.exe" 999974))
        $it = Next-Item; $it.Type | Should Be 'alert'; $it.Message | Should Match 'never learned'
    }
    It 'records an installed, signed program whose file was gone right after, and stops any other' {
        # Yandex Browser reading its own short-lived "Tab Lifetime", taken for a renamed store.
        $f.AddDirTarget("$TestDrive\t", 'files', [string[]]@('Local State'), $owner, 'app|1', 'Local State')
        $pump.Process((New-Ev "$TestDrive\t\Tab Lifetime" "$sys\PING.EXE" 999981))
        $it = Next-Item; $it.Type | Should Be 'candidate'; $it.Decision.Gone | Should Be $true
        $pump.Process((New-Ev "$TestDrive\t\Tab Lifetime" "$sys\WindowsPowerShell\v1.0\powershell.exe" 999982))
        (Next-Item).Type | Should Be 'alert'                                                        # signed and installed, too
        $pump.Process((New-Ev "$TestDrive\t\Tab Lifetime" "$TestDrive\u\unsigned.exe" 999983))
        $it = Next-Item; $it.Type | Should Be 'alert'; $it.Message | Should Match 'gone right after.*not signed'
        # validly signed, but in a folder where every program can write
        $x = "$TestDrive\u\agent.exe"; New-File $x 'agent'; Set-Cached $f $x 'Valid' 'Contoso Ltd' $true
        $pump.Process((New-Ev "$TestDrive\t\Tab Lifetime" $x 999984))
        $it = Next-Item; $it.Type | Should Be 'alert'; $it.Message | Should Match 'every program can write'
        $pump.Process((New-Ev $db $x 999985)); (Next-Item).Type | Should Be 'candidate'            # reading the store by its own name: as before
        # a real disguise is never excused: there is a file, and it is a credential store
        New-File "$TestDrive\t\x.tmp" '{"os_crypt":{"encrypted_key":"QUJD"}}'
        $pump.Process((New-Ev "$TestDrive\t\x.tmp" "$sys\PING.EXE" 999986))
        $it = Next-Item; $it.Type | Should Be 'alert'; $it.Decision.Learnable | Should Be $false
    }
    It 'suspends an unknown live reader while its signature is checked, and lets a signed one go on' {
        $ping = Start-Process -FilePath "$sys\PING.EXE" -ArgumentList '-n', '30', '127.0.0.1' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            $f.Cache.Set("$sys\PING.EXE", 1, 1, 'Valid', 'x', $false); Clear-Items; $pump.CandidateGroupSeconds = 0
            $n = $pump.Suspends
            $pump.Process((New-Ev $db "$sys\PING.EXE" $ping.Id))
            $pump.Process((New-Ev "$TestDrive\t\Cookies" "$sys\PING.EXE" $ping.Id))       # arrives during the check (or just after it: then it is checked, too): not lost
            $got = @(Next-Item) + @(Next-Item)
            @($got | ForEach-Object { $_.Type }) | Should Be @('candidate', 'candidate')
            @($got | ForEach-Object { $_.Decision.Target.Items } | Sort-Object) | Should Be @('Cookies', 'Login Data')
            $s = $pump.Suspends - $n; ($s -ge 1 -and $s -le 2) | Should Be $true; $ping.HasExited | Should Be $false
            [SpyCut.Core.Proc]::Snapshot($ping.Id).ParentPid | Should Be $PID
        } finally { $pump.CandidateGroupSeconds = 60; if (-not $ping.HasExited) { $ping.Kill() } }
    }
    It 'learns nothing in the other modes' {
        $pump.Learning = $false
        $pump.Process((New-Ev $db "$sys\PING.EXE" 999975))
        (Next-Item).Type | Should Be 'alert'
    }
    It 'maps the modes: Learn responds like Armed and learns, Test does neither' {
        foreach ($c in @(@('Learn', $true, $true), @('Armed', $true, $false), @('Test', $false, $false))) {
            [void](Set-STPumpOptions -Pump $pump -Config ([pscustomobject]@{ mode = $c[0] }) -SystemRoot $win)
            $pump.Responder.Armed | Should Be $c[1]; $pump.HoldOnVerifyFailure | Should Be $c[1]; $pump.Learning | Should Be $c[2]
        }
    }
    $pump.Dispose()
}

Describe 'learning log' {
    function Cand($L, [string]$Image, [string]$App = 'chrome', [int]$Day = 0, [string]$Signer = 'Contoso Ltd', [string]$Items = 'Login Data', [int]$Count = 1) {
        Add-STLearningCandidate -Learning $L -Image $Image -Signer $Signer -Name 'Agent' -AppId $App -AppName $App -Items $Items -Count $Count -Utc $T0.AddDays($Day)
    }
    It 'merges reads per program and app, and says what was new' {
        $l = New-STLearning -Now $T0
        Cand $l 'C:\P\a.exe' | Should Be 'program'
        Cand $l 'c:\p\A.EXE' -Items 'Login Data, Cookies' -Count 4 | Should Be ''
        Cand $l 'C:\P\a.exe' 'telegram' 2 | Should Be 'app'
        @($l.candidates).Count | Should Be 1
        $c = $l.candidates[0]; $c.count | Should Be 6; @($c.apps).Count | Should Be 2; @($c.apps[0].items) | Should Be @('Login Data', 'Cookies')
        $l.lastNewUtc | Should Be $T0.AddDays(2).ToString('o')
    }
    It 'treats another publisher at the same path as another program' {
        $l = New-STLearning -Now $T0
        [void](Cand $l 'C:\P\a.exe'); [void](Cand $l 'C:\P\a.exe' 'telegram')
        Cand $l 'C:\P\a.exe' 'steam' -Signer 'Evil Corp' | Should Be 'program'
        @($l.candidates).Count | Should Be 1; @($l.candidates[0].apps | ForEach-Object { $_.id }) | Should Be @('steam')
    }
    It 'is bounded' {
        $l = New-STLearning -Now $T0
        1..305 | ForEach-Object { [void](Cand $l "C:\P\$_.exe") }
        @($l.candidates).Count | Should Be 300
        $l.dropped | Should Be 5                                                        # and says so
        Cand $l 'C:\P\1.exe' 'telegram' | Should Be 'app'                               # those on the list go on
        $l = New-STLearning -Now $T0; $said = @(1..305 | ForEach-Object { Cand $l "C:\P\$_.exe" } | Where-Object { $_ -eq 'full' }); $said.Count | Should Be 1
    }
    It 'proposes the review after 7 days with 3 quiet ones, at the latest after 14' {
        function Due([double]$Day, $LastNew, $Reviewed) {
            $l = New-STLearning -Now $T0
            if ($null -ne $LastNew) { $l.lastNewUtc = $T0.AddDays($LastNew).ToString('o') }
            if ($null -ne $Reviewed) { $l.reviewedUtc = $T0.AddDays($Reviewed).ToString('o') }
            (Get-STLearningProgress -Learning $l -Now $T0.AddDays($Day)).Due
        }
        Due 2 | Should Be $false; Due 6.9 | Should Be $false; Due 7 | Should Be $true
        Due 7 5 | Should Be $false; Due 8 5 | Should Be $true
        Due 13.9 13 | Should Be $false; Due 14 13.9 | Should Be $true
        Due 14 1 10 | Should Be $false; Due 17 1 10 | Should Be $true        # "keep learning" on day 10 starts over
    }
    It 'uses the length the user chose instead, exactly' {
        function Due([double]$Day, [int]$Days, $Reviewed) {
            $l = New-STLearning -Now $T0 -Days $Days; $l.lastNewUtc = $T0.AddDays($Day - 0.01).ToString('o')
            if ($null -ne $Reviewed) { $l.reviewedUtc = $T0.AddDays($Reviewed).ToString('o') }
            (Get-STLearningProgress -Learning $l -Now $T0.AddDays($Day)).Due
        }
        Due 0.9 1 | Should Be $false; Due 1 1 | Should Be $true
        Due 15 30 | Should Be $false; Due 30 30 | Should Be $true
        Due 31 30 20 | Should Be $false; Due 50 30 20 | Should Be $true
        (Get-STLearningProgress -Learning (New-STLearning -Now $T0 -Days 30) -Now $T0).Reason | Should Match '30 days'
    }
    It 'understands the answer to the installer question' {
        $a = ConvertFrom-STLearnAnswer ''; $a.Mode | Should Be 'Learn'; $a.Days | Should Be 0
        $a = ConvertFrom-STLearnAnswer ' 21 '; $a.Mode | Should Be 'Learn'; $a.Days | Should Be 21
        foreach ($x in 'a', 'A', 'armed') { (ConvertFrom-STLearnAnswer $x).Mode | Should Be 'Armed' }
        foreach ($x in '0', '61', '-3', '7.5', 'all', 'yes', '999999999999') { (ConvertFrom-STLearnAnswer $x).Ok | Should Be $false }
        Format-STLearningDays 0 | Should Be 'automatic (7 to 14 days)'; Format-STLearningDays 1 | Should Be '1 day'; Format-STLearningDays 9 | Should Be '9 days'
    }
    It 'reads the times back from JSON (also after ConvertFrom-Json made dates of them)' {
        $l = New-STLearning -Now $T0; [void](Cand $l 'C:\P\a.exe' -Day 6)
        $j = $l | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        (Get-STLearningProgress -Learning $j -Now $T0.AddDays(7)).Due | Should Be $false
        (Get-STLearningProgress -Learning $j -Now $T0.AddDays(9)).Due | Should Be $true
    }
}

Describe 'review and whitelist (synthetic install folder)' {
    Set-STInstallRootOverride (Join-Path $TestDrive 'pd\SpyCut')
    $paths = Get-STPaths
    New-Item -ItemType Directory -Path $paths.Data -Force | Out-Null
    $signed = "$TestDrive\vendor\agent.exe"; New-File "$TestDrive\vendor\x.txt"; [IO.File]::Copy("$sys\PING.EXE", $signed)
    $tool = "$TestDrive\vendor\helper.exe"; [IO.File]::Copy("$sys\cmd.exe", $tool)
    function Reset-Install([string]$Mode = 'Learn') {
        Save-STJson -InputObject ([pscustomobject]@{ mode = $Mode; whitelist = [pscustomobject]@{ acceptedReaders = @('x'); user = @() } }) -Path $paths.Config -Depth 8
        $l = New-STLearning -Now ([datetime]::UtcNow.AddDays(-8))
        [void](Add-STLearningCandidate -Learning $l -Image $signed -Signer 'Microsoft Windows' -Name 'Vendor Agent' -AppId 'chrome' -AppName 'Google Chrome' -Items 'Login Data' -Utc ([datetime]::UtcNow.AddDays(-7)))
        [void](Add-STLearningCandidate -Learning $l -Image $signed -Signer 'Microsoft Windows' -AppId 'steam' -AppName 'Steam' -Items 'loginusers.vdf' -Utc ([datetime]::UtcNow.AddDays(-7)))
        [void](Add-STLearningCandidate -Learning $l -Image "$TestDrive\vendor\gone.exe" -Signer 'Contoso Ltd' -AppId 'chrome' -AppName 'Google Chrome' -Items 'Cookies' -Utc ([datetime]::UtcNow.AddDays(-7)))
        Save-STLearning $l
    }
    try {
        It 'checks only signed programs in admin-only folders that are not part of Windows' {
            $l = New-STLearning
            $pf = [Environment]::GetFolderPath('ProgramFiles')
            $adminExe = @(Get-ChildItem -LiteralPath $pf -Filter *.exe -Recurse -Depth 3 -File -ErrorAction SilentlyContinue | Where-Object { -not [SpyCut.Core.Acl]::IsUserWritable($_.FullName) } | Select-Object -First 1)
            $adminExe.Count | Should Be 1
            foreach ($i in $adminExe[0].FullName, $signed, "$win\explorer.exe", "$TestDrive\vendor\gone.exe") { [void](Add-STLearningCandidate -Learning $l -Image $i -Signer 'S' -AppId 'chrome' -AppName 'Google Chrome' -Items 'Login Data') }
            $r = @(Get-STLearningReview $l)
            $by = @{}; foreach ($x in $r) { $by[$x.Image] = $x }
            $by[$adminExe[0].FullName].Checked | Should Be $true
            $by[$signed].Checked | Should Be $false; $by[$signed].Note | Should Match 'any program can write'
            $by["$win\explorer.exe"].Checked | Should Be $false; $by["$win\explorer.exe"].Note | Should Match 'Part of Windows'
            $by["$TestDrive\vendor\gone.exe"].Checked | Should Be $false; $by["$TestDrive\vendor\gone.exe"].Exists | Should Be $false
            $l.candidates[0].skippedUtc = 'x'; (@(Get-STLearningReview $l) | Where-Object { $_.Image -eq $adminExe[0].FullName }).Checked | Should Be $false
        }
        It 'trusts exactly the chosen program, for the apps it was seen reading, and switches to Armed' {
            Reset-Install
            $r = Complete-STLearningReview -Trust $signed -Arm
            @($r.Problems).Count | Should Be 0; $r.Armed | Should Be $true
            $cfg = Read-STJson $paths.Config
            $cfg.mode | Should Be 'Armed'; @($cfg.whitelist.acceptedReaders) | Should Be @('x')
            $e = @($cfg.whitelist.user); $e.Count | Should Be 1
            $e[0].image | Should Be $signed; $e[0].addedBy | Should Be 'learning'; @($e[0].signers) | Should Be @('Microsoft Windows'); @($e[0].apps) | Should Be @('chrome', 'steam'); $e[0].pin | Should BeNullOrEmpty
            (Import-STSigCache -Path $paths.SigCache)[$signed.ToLowerInvariant()].signer | Should Be 'Microsoft Windows'
            $l = Read-STLearning; $l.endedUtc | Should Not BeNullOrEmpty
            @($l.candidates).Count | Should Be 1; $l.candidates[0].skippedUtc | Should Not BeNullOrEmpty
            (Get-STLearningProgress $l).Open | Should Be 0
        }
        It 'does not arm if a chosen program cannot be trusted now' {
            Reset-Install
            $r = Complete-STLearningReview -Trust $signed, "$TestDrive\vendor\gone.exe" -Arm
            $r.Armed | Should Be $false; @($r.Problems).Count | Should Be 1; @($r.Trusted).Count | Should Be 1
            $cfg = Read-STJson $paths.Config; $cfg.mode | Should Be 'Learn'; @($cfg.whitelist.user).Count | Should Be 1
            (Read-STLearning).reviewedUtc | Should BeNullOrEmpty
        }
        It 'refuses a changed publisher, a script host and a program that was never recorded' {
            Reset-Install
            $l = Read-STLearning; $l.candidates[0].signer = 'Contoso Ltd'
            [void](Add-STLearningCandidate -Learning $l -Image $tool -Signer 'Microsoft Windows' -AppId 'chrome' -AppName 'Google Chrome' -Items 'Login Data'); Save-STLearning $l
            $r = Complete-STLearningReview -Trust $signed, $tool, "$sys\PING.EXE"
            @($r.Trusted).Count | Should Be 0; @($r.Problems).Count | Should Be 3
            ($r.Problems -join "`n") | Should Match 'now signed by'; ($r.Problems -join "`n") | Should Match 'script host'; ($r.Problems -join "`n") | Should Match 'not a learned program'
            @((Read-STJson $paths.Config).whitelist.user).Count | Should Be 0
        }
        It 'keeps learning without a mode change, and starts the 7 days over' {
            Reset-Install
            (Get-STLearningProgress (Read-STLearning)).Due | Should Be $true
            (Complete-STLearningReview -Trust @()).Armed | Should Be $false
            (Read-STJson $paths.Config).mode | Should Be 'Learn'
            $p = Get-STLearningProgress (Read-STLearning); $p.Due | Should Be $false; $p.Open | Should Be 0
        }
        It 'keeps a program found while the user was deciding' {
            Reset-Install
            $l = Read-STLearning
            $r = Complete-STLearningReview -Trust $signed
            $l2 = Read-STLearning; [void](Add-STLearningCandidate -Learning $l2 -Image 'C:\P\late.exe' -Signer 'S' -AppId 'chrome' -AppName 'C' -Items 'i'); Save-STLearning $l2
            (Get-STLearningProgress (Read-STLearning)).Open | Should Be 1
        }
        It 'starts, ends and restarts a period; a damaged log starts anew' {
            [IO.File]::Delete((Get-STLearningPath))
            $a = Start-STLearning; (Start-STLearning).startedUtc | Should Be $a.startedUtc
            Stop-STLearning; (Read-STLearning).endedUtc | Should Not BeNullOrEmpty
            Start-Sleep -Milliseconds 20
            $b = Start-STLearning; $b.endedUtc | Should BeNullOrEmpty; [string]$b.startedUtc | Should Not Be ([string]$a.startedUtc)
            [IO.File]::WriteAllText((Get-STLearningPath), '{ broken')
            Read-STLearning | Should BeNullOrEmpty
            (Start-STLearning).startedUtc | Should Not BeNullOrEmpty
        }
        It 'keeps the chosen length over a restart and proposes again after a change; ignores nonsense in the file' {
            [IO.File]::Delete((Get-STLearningPath))
            Set-STLearningDays 21; (Start-STLearning).days | Should Be 21
            $l = Read-STLearning; $l.proposedUtc = 'x'; Save-STLearning $l
            Set-STLearningDays 21; (Read-STLearning).proposedUtc | Should Be 'x'
            Set-STLearningDays 3; (Read-STLearning).proposedUtc | Should BeNullOrEmpty
            Stop-STLearning; (Start-STLearning).days | Should Be 3
            { Set-STLearningDays 61 } | Should Throw; { Set-STLearningDays -1 } | Should Throw
            foreach ($bad in 'soon', 5000, -2) { $l = Read-STLearning; $l.days = $bad; Save-STLearning $l; (Read-STLearning).days | Should Be 0 }
        }
        It 'proposes nothing unless a box could really be shown (outputs are off here)' {
            Reset-Install
            Send-STLearningProposal | Should Be $false
            (Read-STLearning).proposedUtc | Should BeNullOrEmpty
            $t = Get-STLearningProposalText -Open 2 -Days 8.3 -ShortcutName 'SpyCut' -ArmUtc $T0
            $t.Text | Should Match '2 signed program'; $t.Text | Should Match "double-click 'SpyCut'"; $t.Text | Should Match 'learning for 8 days'; $t.Text | Should Match ([regex]::Escape("On $(Format-STArmTime $T0) SpyCut switches"))
        }
        # ---- D85: the period ends by itself
        function Reset-Period([int]$Days, [double]$Ago, [string]$Mode = 'Learn', [switch]$Program) {
            Reset-Install $Mode
            if ([IO.Directory]::Exists($paths.Reports)) { [IO.Directory]::Delete($paths.Reports, $true) }
            $l = New-STLearning -Now ([datetime]::UtcNow.AddDays(-$Ago)) -Days $Days
            if ($Program) { [void](Add-STLearningCandidate -Learning $l -Image $signed -Signer 'Microsoft Windows' -AppId 'chrome' -AppName 'Google Chrome' -Items 'Login Data' -Utc ([datetime]::UtcNow.AddDays(-$Ago))) }
            Save-STLearning $l
        }
        function Get-Mode { return [string](Read-STJson $paths.Config).mode }
        function Complete-Now([double]$InHours = 0) { return Complete-STLearningByItself -UserPresent $true -Now ([datetime]::UtcNow.AddHours($InHours)) }
        It 'nothing recorded: switches to Armed exactly when the chosen days are over' {
            Mock -ModuleName Learning Send-STUserMessage { 1 }
            foreach ($d in 3, 7, 14, 21) {
                Reset-Period $d ($d - 0.1); Complete-Now | Should Be $false; Get-Mode | Should Be 'Learn'
                Reset-Period $d ($d + 0.1); Send-STLearningProposal | Should Be $false
                Complete-Now | Should Be $true; Get-Mode | Should Be 'Armed'
                (Read-STLearning).endedUtc | Should Not BeNullOrEmpty; @((Read-STJson $paths.Config).whitelist.acceptedReaders) | Should Be @('x')
                Complete-Now | Should Be $false
            }
            Reset-Period 0 6.9; Complete-Now | Should Be $false          # automatic: not before 7
            Reset-Period 0 7.1; Complete-Now | Should Be $true
            Reset-Period 14 4; Set-STLearningDays 3; Complete-Now | Should Be $true      # changed in the window
        }
        It 'something recorded: names the time, reminds, and switches two days later without trusting anything' {
            Mock -ModuleName Learning Send-STUserMessage { 1 }
            Reset-Period 3 2.9 -Program; Send-STLearningProposal -Daily | Should Be $false
            Reset-Period 3 40 -Program; $now = [datetime]::UtcNow           # forgotten long ago: the two days start with the message
            Complete-Now | Should Be $false
            Send-STLearningProposal -Daily -Now $now | Should Be $true
            [math]::Round(((Get-STLearningProgress (Read-STLearning)).ArmUtc - $now).TotalHours, 1) | Should Be 48
            Send-STLearningProposal -Now $now.AddHours(7) | Should Be $false; Send-STLearningProposal -Daily -Now $now.AddHours(23) | Should Be $false
            Send-STLearningProposal -Now $now.AddHours(9) | Should Be $true; Send-STLearningProposal -Daily -Now $now.AddHours(34) | Should Be $true
            [math]::Round(((Get-STLearningProgress (Read-STLearning)).ArmUtc - $now).TotalHours, 1) | Should Be 48
            Complete-Now 47 | Should Be $false; Get-Mode | Should Be 'Learn'
            Complete-Now 49 | Should Be $true; Get-Mode | Should Be 'Armed'
            @((Read-STJson $paths.Config).whitelist.user).Count | Should Be 0; (Get-STLearningProgress (Read-STLearning)).Open | Should Be 1
            (Start-STLearning).armUtc | Should BeNullOrEmpty                 # learning again: a new period, a new warning
        }
        It 'starts the two days only with a message that was shown, and drops them when the user acts' {
            Mock -ModuleName Learning Send-STUserMessage { 0 }                 # nobody saw it
            Reset-Period 3 4 -Program; Send-STLearningProposal | Should Be $false; (Read-STLearning).armUtc | Should BeNullOrEmpty
            Mock -ModuleName Learning Send-STUserMessage { 1 }
            Send-STLearningProposal | Should Be $true; Set-STLearningDays 14; (Read-STLearning).armUtc | Should BeNullOrEmpty; Complete-Now 72 | Should Be $false
            Reset-Period 3 4 -Program; [void](Send-STLearningProposal); [void](Complete-STLearningReview -Trust @())
            (Read-STLearning).armUtc | Should BeNullOrEmpty; Complete-Now 49 | Should Be $false
            Complete-Now 96 | Should Be $false                               # left unchecked is still recorded: warned again first
            (Get-STLearningProgress (Read-STLearning)).Recorded | Should Be 1; Get-Mode | Should Be 'Learn'
        }
        It 'keeps the named time in the automatic length, whatever is recorded meanwhile' {
            Mock -ModuleName Learning Send-STUserMessage { 1 }
            Reset-Period 0 8 -Program; Send-STLearningProposal | Should Be $true
            $l = Read-STLearning; [void](Add-STLearningCandidate -Learning $l -Image 'C:\P\late.exe' -Signer 'S' -AppId 'chrome' -AppName 'C' -Items 'i'); Save-STLearning $l
            (Get-STLearningProgress (Read-STLearning)).Due | Should Be $true; Complete-Now 49 | Should Be $true
        }
        It 'warns first if a signed program asked a browser for its key in this period' {
            foreach ($c in @(1, 'browser-key', $false), @(9, 'browser-key', $true), @(1, 'crossapp', $true)) {
                Reset-Period 3 4; New-Item -ItemType Directory -Path $paths.Reports -Force | Out-Null
                New-File "$($paths.Reports)\SpyCut_ALERT_20261201-100000.json" (ConvertTo-Json @{ kind = $c[1]; severity = 'low'; mode = 'Learn'; verdict = 'v'; firstUtc = [datetime]::UtcNow.AddDays(-$c[0]).ToString('o') })
                Complete-Now | Should Be $c[2]
            }
        }
        It 'does nothing without a user, in another mode, or with a damaged log' {
            Reset-Period 3 4; Complete-STLearningByItself -UserPresent $false | Should Be $false; Complete-STLearningByItself | Should Be $false; Get-Mode | Should Be 'Learn'
            foreach ($m in 'Test', 'Armed') { Reset-Period 3 4 $m; Complete-Now | Should Be $false; Get-Mode | Should Be $m }
            Reset-Period 3 4; [IO.File]::WriteAllText((Get-STLearningPath), '{ broken'); Complete-Now | Should Be $false; Get-Mode | Should Be 'Learn'
            (Get-STLearningDoneText -Days 3.2 -ShortcutName 'SpyCut').Text | Should Match 'learning for 3 days'
            (Get-STLearningDoneText -Open 2 -Days 3.2).Text | Should Match 'does not trust them'
        }
        It 'records a pump item end to end' {
            Reset-Install; [IO.File]::Delete((Get-STLearningPath))
            $it = New-Object SpyCut.Core.PumpItem; $it.Type = 'candidate'; $it.Event = New-Ev 'C:\u\Login Data' $signed
            $d = New-Object SpyCut.Core.Decision; $d.Image = $signed; $d.ObjectName = 'C:\u\Login Data'
            $d.Target = New-Object SpyCut.Core.TargetHit; $d.Target.AppKey = 'chrome|S-1'; $d.Target.AppName = 'Google Chrome (TESTPC\alice)'; $d.Target.Items = 'Login Data'
            $it.Decision = $d; $it.Count = 3; $it.Signature = New-Sig 'Valid' 'Microsoft Windows'
            Add-STLearningItem -Item $it | Should Match 'new candidate'
            Add-STLearningItem -Item $it | Should BeNullOrEmpty
            $c = (Read-STLearning).candidates[0]; $c.count | Should Be 6; $c.apps[0].name | Should Be 'Google Chrome'; $c.name | Should Not BeNullOrEmpty
            $it.Signature = New-Sig 'NotSigned' ''; Add-STLearningItem -Item $it | Should BeNullOrEmpty
        }
    } finally { Set-STInstallRootOverride $null }
}

Describe 'app scope of whitelist entries' {
    It 'writes no app list when none is given (every app) and keeps older scopes only for the same identity' {
        $e = New-STUserWhitelistEntry -Image 'C:\T\a.exe' -Method signer -Signer 'Contoso Ltd'
        $e.PSObject.Properties['apps'] | Should BeNullOrEmpty; $e.addedBy | Should Be 'restore-ui'
        function Merge($Old, $New) { $cfg = [pscustomobject]@{ whitelist = [pscustomobject]@{ acceptedReaders = @(); user = @($Old) } }; [void](Add-STUserWhitelistEntry -Config $cfg -Entry $New); return @($cfg.whitelist.user)[0] }
        $new = { New-STUserWhitelistEntry -Image 'C:\T\a.exe' -Method signer -Signer 'Contoso Ltd' -Apps 'steam', 'steam' }
        @((Merge (New-STUserWhitelistEntry -Image 'c:\t\A.exe' -Method signer -Signer 'Contoso Ltd' -Apps 'chrome') (& $new)).apps) | Should Be @('chrome', 'steam')
        @((Merge (New-STUserWhitelistEntry -Image 'C:\T\a.exe' -Method signer -Signer 'Other' -Apps 'chrome') (& $new)).apps) | Should Be @('steam')
        (Merge $e (& $new)).PSObject.Properties['apps'] | Should BeNullOrEmpty
        $p1 = New-STUserWhitelistEntry -Image 'C:\T\a.exe' -Method pin -LastWriteTicks 5 -Length 10 -Sha256 'AB' -Apps 'chrome'
        $p2 = New-STUserWhitelistEntry -Image 'C:\T\a.exe' -Method pin -LastWriteTicks 6 -Length 10 -Sha256 'CD' -Apps 'steam'
        @((Merge $p1 $p2).apps) | Should Be @('steam')
    }
}

Describe 'reports in learning mode' {
    function Inc([string]$Mode, [string]$Kind = 'alert') {
        $e = New-Ev 'C:\u\Login Data' 'X:\t\a.exe'
        $d = New-Object SpyCut.Core.Decision; $d.Image = 'X:\t\a.exe'; $d.ObjectName = 'C:\u\Login Data'
        $d.Target = New-Object SpyCut.Core.TargetHit; $d.Target.AppKey = 'chrome|S-1'; $d.Target.AppName = 'Google Chrome'; $d.Target.Items = 'Login Data'
        $it = New-Object SpyCut.Core.PumpItem; $it.Type = $Kind; $it.Event = $e; $it.Decision = $d; $it.Message = 'm'
        Reset-STIncidents
        return Add-STIncidentItem -Item $it -Mode $Mode -NoReportFile
    }
    It 'says first that the program may have been here before, then the checklist' {
        $t = Format-STIncidentText (Inc 'Learn')
        $t | Should Match 'SOMETHING ON THIS PC ALREADY READS YOUR CREDENTIALS'
        $t.IndexOf('change your passwords') | Should BeLessThan $t.IndexOf('Defender Offline scan')
        ([regex]::Matches($t, 'change your passwords')).Count | Should Be 1
        $a = Format-STIncidentText (Inc 'Armed')
        $a | Should Not Match 'ALREADY READS'; ([regex]::Matches($a, 'change your passwords')).Count | Should Be 1
        $a.IndexOf('change your passwords') | Should BeGreaterThan $a.IndexOf('Defender Offline scan')
    }
    It 'stores the app ids for the whitelist scope' { @((Inc 'Learn').appIds) | Should Be @('chrome') }
    It 'builds a Learn alert like an Armed one, never as Test mode' {
        $inc = Inc 'Learn'
        $inc.reportBase = 'X:\r\SpyCut_ALERT_1'
        (Get-STAlertText -Incident $inc).Title | Should Match 'NOT stopped'
        $inc.response = [pscustomobject]@{ armed = $true; killed = $true; offenderGone = $false; lockdownOk = $true; lockdownAlreadyActive = $false }
        $m = Get-STAlertText -Incident $inc; $m.Text | Should Match 'network is now OFF'; $m.Text | Should Match 'before that'; $m.Text | Should Not Match 'Test mode'
    }
}

Describe 'install-time look at what is already there' {
    New-File "$TestDrive\a b\tool.exe" 'MZ'; New-File "$TestDrive\s\run.ps1" '1'; New-File "$TestDrive\s\x.dll" 'MZ'; New-File "$TestDrive\s\note.txt"
    It 'finds the program and the script in an autostart command, quoted or not' {
        @(Get-STCommandTargets "`"$TestDrive\a b\tool.exe`" -x") | Should Be @("$TestDrive\a b\tool.exe")
        @(Get-STCommandTargets "$TestDrive\a b\tool.exe -x") | Should Be @("$TestDrive\a b\tool.exe")
        @(Get-STCommandTargets "$TestDrive\a b\tool /q") | Should Be @("$TestDrive\a b\tool.exe")
        @(Get-STCommandTargets "`"$sys\WindowsPowerShell\v1.0\powershell.exe`" -File `"$TestDrive\s\run.ps1`"").Count | Should Be 2
        @(Get-STCommandTargets "$sys\rundll32.exe $TestDrive\s\x.dll,Start")[1] | Should Be "$TestDrive\s\x.dll"
        @(Get-STCommandTargets '\SystemRoot\System32\svchost.exe -k x')[0] | Should Be "$win\System32\svchost.exe"
        @(Get-STCommandTargets '\\server\share\x.exe').Count | Should Be 0
        @(Get-STCommandTargets '').Count | Should Be 0
    }
    It 'lists only unsigned runnable files in user-writable folders' {
        $e = @(
            [pscustomobject]@{ type = 'Run key'; location = 'HKLM\x'; name = 'A'; command = "`"$TestDrive\a b\tool.exe`""; file = $null },
            [pscustomobject]@{ type = 'Scheduled task'; location = '\'; name = '\B'; command = "$sys\WindowsPowerShell\v1.0\powershell.exe -File $TestDrive\s\run.ps1"; file = $null },
            [pscustomobject]@{ type = 'Service'; location = 'S'; name = 'C'; command = "$sys\svchost.exe -k x"; file = $null },
            [pscustomobject]@{ type = 'Startup folder'; location = 'd'; name = 'note.txt'; command = 'x'; file = "$TestDrive\s\note.txt" })
        $r = @(Get-STAutostartAudit -Entries $e)
        @($r | ForEach-Object { $_.name }) | Should Be @('A', '\B')
        $r[1].file | Should Be "$TestDrive\s\run.ps1"; $r[0].signature | Should Be 'NotSigned'
    }
    It 'names each threat of Defender once, the latest first' {
        $i = @(1..13 | ForEach-Object { [pscustomobject]@{ utc = "2026-12-1$([Math]::Min(7, $_))T12:00:00.0000000Z"; name = 'HackTool:Win32/Example'; removed = $true } }) + [pscustomobject]@{ utc = '2026-12-20T12:00:00.0000000Z'; name = 'Trojan:Win32/Example'; removed = $false }
        $l = @(Format-STDefenderDetections $i); $l.Count | Should Be 2; $l[0] | Should Be 'Trojan:Win32/Example, 2026-12-20 (NOT completely removed)'; $l[1] | Should Be 'HackTool:Win32/Example, 13 times, last on 2026-12-17'
        @(Format-STDefenderDetections @()).Count | Should Be 0; @(Format-STDefenderDetections $i -Max 1)[1] | Should Be 'and 1 more'
    }
    It 'never fails without Defender' { (Get-STDefenderDetections).PSObject.Properties['Items'] | Should Not BeNullOrEmpty }
}

Describe 'review dialog' {
    $rows = @(
        [pscustomobject]@{ Image = 'C:\Program Files\Contoso\agent.exe'; Name = 'Contoso Backup'; Signer = 'Contoso Ltd'; UserWritable = $false; Windows = $false; Exists = $true; Checked = $true; Note = 'n'; Apps = @([pscustomobject]@{ name = 'Google Chrome'; items = @('Login Data'); count = 2 }); AppText = 'Google Chrome: Login Data'; Count = 2; FirstUtc = $T0.ToString('o'); LastUtc = $T0.ToString('o'); Parent = '' }
        [pscustomobject]@{ Image = 'C:\Users\<user>\AppData\Local\Notes\notes.exe'; Name = 'Notes'; Signer = 'Fabrikam'; UserWritable = $true; Windows = $false; Exists = $true; Checked = $false; Note = 'risky'; Apps = @(); AppText = 'x'; Count = 1; FirstUtc = $T0.ToString('o'); LastUtc = $T0.ToString('o'); Parent = '' }
        [pscustomobject]@{ Image = 'C:\gone.exe'; Name = ''; Signer = 'Fabrikam'; UserWritable = $true; Windows = $false; Exists = $false; Checked = $false; Note = 'gone'; Apps = @(); AppText = 'x'; Count = 1; FirstUtc = ''; LastUtc = ''; Parent = '' })
    It 'needs "I have read", returns the checked programs, and asks about risky ones' {
        $script:asked = 0; $script:answer = $false; $script:done = 0
        $ui = New-STReviewDialog -Rows $rows -Learning -Confirm { param($t) $script:asked++; $script:answer } -Done { $script:done++ }
        $ui.Arm.IsEnabled | Should Be $false; Submit-STReview $ui 'arm'; $ui.Result.Action | Should Be ''
        $ui.Read.IsChecked = $true; Update-STReviewButtons $ui; $ui.Arm.IsEnabled | Should Be $true
        Set-STReviewTick $ui 2 $true; $ui.List.Items[2].Checked | Should Be $false            # the file is gone
        Set-STReviewTick $ui 1 $true; $ui.List.Items[1].Checked | Should Be $true
        Submit-STReview $ui 'arm'; $script:asked | Should Be 1; $ui.Result.Action | Should Be ''; $script:done | Should Be 0
        $script:answer = $true
        Submit-STReview $ui 'arm'; $ui.Result.Action | Should Be 'arm'; @($ui.Result.Trust).Count | Should Be 2; $script:done | Should Be 1
    }
    It 'trusts no risky program when nobody can be asked, and nothing on "Decide later"' {
        $ui = New-STReviewDialog -Rows $rows -Learning
        $ui.Read.IsChecked = $true; Set-STReviewTick $ui 1 $true
        Submit-STReview $ui 'arm'; $ui.Result.Action | Should Be ''
        Close-STReview $ui; $ui.Result.Action | Should Be ''; @($ui.Result.Trust).Count | Should Be 0
    }
    It 'takes the defaults from the review, never a file that is gone' {
        $gone = $rows[2].PSObject.Copy(); $gone.Checked = $true
        $ui = New-STReviewDialog -Rows @($rows[0], $rows[1], $gone) -Learning
        @($ui.List.Items | ForEach-Object { $_.Checked }) -join ',' | Should Be 'True,False,False'
    }
    It 'offers no mode switch outside learning mode' {
        $ui = New-STReviewDialog -Rows $rows
        $ui.Arm.Visibility | Should Be 'Collapsed'; $ui.Keep.Content | Should Be 'Trust ticked programs'
    }
}
