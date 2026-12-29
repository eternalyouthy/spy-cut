# The in-callback filter and the pump, fed with synthetic events (no event log, no elevation).
$repo = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $repo 'src\Common.psm1') -Force -DisableNameChecking
Import-STCore

function New-File([string]$Path, [string]$Content = 'x') {
    $d = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    [IO.File]::WriteAllText($Path, $Content)
}
function New-Ev([string]$Object, [string]$Image, [long]$Mask = 1, [int]$ProcessId = 999999) {
    $e = New-Object SpyCut.Core.RawEvent
    $e.EventId = 4663; $e.RecordId = 1; $e.TimeUtc = [datetime]::UtcNow; $e.ObjectName = $Object; $e.ProcessName = $Image
    $e.ProcessId = $ProcessId; $e.AccessMask = $Mask; $e.SubjectUser = 'alice'; $e.SubjectDomain = 'TESTPC'
    $e.SubjectSid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
    return $e
}
function Set-Cached($Filter, [string]$Path, [string]$Status, [string]$Signer, [bool]$UserWritable = $true) {
    $fi = New-Object IO.FileInfo $Path
    $Filter.Cache.Set($fi.FullName, $fi.LastWriteTimeUtc.Ticks, $fi.Length, $Status, $Signer, $UserWritable)
}

Describe 'TargetFilter.Evaluate' {
    $ud = "$TestDrive\ud"
    New-File "$ud\Local State"; New-File "$ud\Last Version"; New-File "$ud\Default\Login Data"
    New-File "$ud\Default\Local Extension Settings\wallet\sub\000003.log"
    New-File "$TestDrive\app\chrome.exe" 'chrome'; New-File "$TestDrive\app\130\helper.exe" 'helper'
    New-File "$TestDrive\app\sub\deep\x.exe"; New-File "$TestDrive\evil\chrome.exe" 'evil'
    New-File "$TestDrive\edge\msedge.exe" 'edge'; New-File "$TestDrive\reader\scan.exe" 'scan'
    New-File "$TestDrive\other\file.dat"

    $f = New-Object SpyCut.Core.TargetFilter
    $chrome = $f.AddPrincipal('chrome|S-1', 'app', 'chrome', 'Google Chrome', [string[]]@('Google LLC'))
    $f.AddPattern($chrome, "$TestDrive\app\*.exe"); $f.AddPattern($chrome, "$TestDrive\app\*\*.exe")
    $edge = $f.AddPrincipal('edge|S-1', 'app', 'edge', 'Microsoft Edge', [string[]]@('Microsoft Corporation'))
    $f.AddPattern($edge, "$TestDrive\edge\msedge.exe")
    $f.MarkBrowser($chrome); $f.MarkBrowser($edge)
    $reader = $f.AddPrincipal('reader:scan', 'reader', 'scan', 'Scanner', [string[]]@('Scanner Inc'))
    $f.AddPattern($reader, "$TestDrive\reader\scan.exe")
    $f.AddFileTarget("$ud\Default\Login Data", $chrome, 'chrome|S-1', 'Login Data')
    $f.AddDirTarget($ud, 'files', [string[]]@('Local State'), $chrome, 'chrome|S-1', 'Local State')
    $f.AddDirTarget("$ud\Default\Local Extension Settings\wallet", 'all', $null, $chrome, 'chrome|S-1', 'MetaMask')
    Set-Cached $f "$TestDrive\app\chrome.exe" 'Valid' 'Google LLC'
    Set-Cached $f "$TestDrive\edge\msedge.exe" 'Valid' 'Microsoft Corporation'
    Set-Cached $f "$TestDrive\reader\scan.exe" 'Valid' 'Scanner Inc'
    $login = "$ud\Default\Login Data"

    It 'drops the owning app reading its own file (signed, cached)' {
        [string]$f.Evaluate((New-Ev $login "$TestDrive\app\chrome.exe")).Verdict | Should Be 'Allowed'
    }
    It 'alerts on an unknown process' {
        $d = $f.Evaluate((New-Ev $login "$TestDrive\other\stealer.exe"))
        [string]$d.Verdict | Should Be 'Alert'
        $d.Target.AppName | Should Be 'Google Chrome'
        $d.Target.Items | Should Be 'Login Data'
    }
    It 'alerts on a renamed chrome.exe outside the install folder' {
        [string]$f.Evaluate((New-Ev $login "$TestDrive\evil\chrome.exe")).Verdict | Should Be 'Alert'
    }
    It 'asks for verification when a whitelisted path has no cached signature (auto-update)' {
        [string]$f.Evaluate((New-Ev $login "$TestDrive\app\130\helper.exe")).Verdict | Should Be 'NeedsVerify'
    }
    It 'asks for verification when the cached entry is stale (file changed)' {
        $g = New-Object SpyCut.Core.TargetFilter
        $p = $g.AddPrincipal('a|1', 'app', 'a', 'A', [string[]]@('Google LLC')); $g.AddPattern($p, "$TestDrive\app\*.exe")
        $g.AddFileTarget($login, $p, 'a|1', 'Login Data')
        Set-Cached $g "$TestDrive\app\chrome.exe" 'Valid' 'Google LLC'
        [IO.File]::SetLastWriteTimeUtc("$TestDrive\app\chrome.exe", [datetime]::UtcNow.AddMinutes(1))
        [string]$g.Evaluate((New-Ev $login "$TestDrive\app\chrome.exe")).Verdict | Should Be 'NeedsVerify'
        Set-Cached $f "$TestDrive\app\chrome.exe" 'Valid' 'Google LLC'     # keep the shared filter consistent
    }
    It 'alerts when a whitelisted path carries the wrong signer' {
        $g = New-Object SpyCut.Core.TargetFilter
        $p = $g.AddPrincipal('a|1', 'app', 'a', 'A', [string[]]@('Google LLC')); $g.AddPattern($p, "$TestDrive\app\*.exe")
        $g.AddFileTarget($login, $p, 'a|1', 'Login Data')
        Set-Cached $g "$TestDrive\app\chrome.exe" 'Valid' 'Evil Ltd'
        $d = $g.Evaluate((New-Ev $login "$TestDrive\app\chrome.exe"))
        [string]$d.Verdict | Should Be 'Alert'
        $d.Reason | Should Match 'Evil Ltd'
    }
    It 'never trusts an unsigned binary in a user-writable folder, but does in an admin-only one' {
        $g = New-Object SpyCut.Core.TargetFilter
        $p = $g.AddPrincipal('a|1', 'app', 'a', 'A', [string[]]@()); $g.AddPattern($p, "$TestDrive\app\*.exe")
        $g.AddFileTarget($login, $p, 'a|1', 'Login Data')
        Set-Cached $g "$TestDrive\app\chrome.exe" 'NotSigned' $null $true
        [string]$g.Evaluate((New-Ev $login "$TestDrive\app\chrome.exe")).Verdict | Should Be 'Alert'
        Set-Cached $g "$TestDrive\app\chrome.exe" 'NotSigned' $null $false
        [string]$g.Evaluate((New-Ev $login "$TestDrive\app\chrome.exe")).Verdict | Should Be 'Allowed'
    }
    It 'never trusts an unsigned binary on the path of an app that names its signers, even in an admin-only folder' {
        # An administrator stealer dropped an unsigned copy into Chrome's Application folder.
        $g = New-Object SpyCut.Core.TargetFilter
        $p = $g.AddPrincipal('a|1', 'app', 'a', 'A', [string[]]@('Google LLC')); $g.AddPattern($p, "$TestDrive\app\*.exe")
        $g.AddFileTarget($login, $p, 'a|1', 'Login Data')
        Set-Cached $g "$TestDrive\app\chrome.exe" 'NotSigned' $null $false
        $d = $g.Evaluate((New-Ev $login "$TestDrive\app\chrome.exe"))
        [string]$d.Verdict | Should Be 'Alert'
        $d.Reason | Should Match 'NotSigned'
        $r = $g.AddPrincipal('reader:x', 'reader', 'x', 'X', [string[]]@('X Inc')); $g.AddPattern($r, "$TestDrive\reader\scan.exe")
        Set-Cached $g "$TestDrive\reader\scan.exe" 'NotSigned' $null $false
        [string]$g.Evaluate((New-Ev $login "$TestDrive\reader\scan.exe")).Verdict | Should Be 'Alert'
    }
    It 'trusts a user-whitelisted unsigned, user-writable image only in its pinned version' {
        $img = "$TestDrive\tool\mytool.exe"; New-File $img 'v1'
        $fi = New-Object IO.FileInfo $img
        $g = New-Object SpyCut.Core.TargetFilter
        $own = $g.AddPrincipal('a|1', 'app', 'a', 'A', [string[]]@('Google LLC')); $g.AddFileTarget($login, $own, 'a|1', 'Login Data')
        $u = $g.AddPrincipal('user:0', 'user', 'user', 'My tool', [string[]]@()); $g.AddPattern($u, $img)
        Set-Cached $g $img 'NotSigned' $null $true
        [string]$g.Evaluate((New-Ev $login $img)).Verdict | Should Be 'Alert'          # no pin: never path-only
        $g.AddPin($u, $fi.LastWriteTimeUtc.Ticks, $fi.Length)
        [string]$g.Evaluate((New-Ev $login $img)).Verdict | Should Be 'Allowed'
        $g.AddPin($own, $fi.LastWriteTimeUtc.Ticks, $fi.Length)                       # ignored: app principals take no pins
        $g.GetPrincipal($own).Pins.Count | Should Be 0
        # the file changes (same path): re-verified, still unsigned, pin no longer matches
        [IO.File]::WriteAllText($img, 'v2 longer'); (New-Object IO.FileInfo $img).LastWriteTimeUtc = $fi.LastWriteTimeUtc.AddMinutes(5)
        [string]$g.Evaluate((New-Ev $login $img)).Verdict | Should Be 'NeedsVerify'
        Set-Cached $g $img 'NotSigned' $null $true
        [string]$g.Evaluate((New-Ev $login $img)).Verdict | Should Be 'Alert'
        Set-Cached $g $img 'Invalid' $null $true
        [string]$g.Evaluate((New-Ev $login $img)).Verdict | Should Be 'Alert'
    }
    It 'reports another signed browser reading the store as cross-app (low severity)' {
        $d = $f.Evaluate((New-Ev $login "$TestDrive\edge\msedge.exe"))
        [string]$d.Verdict | Should Be 'CrossApp'
    }
    It 'gives the cross-app leniency only to a browser reading another browser''s data' {
        $g = New-Object SpyCut.Core.TargetFilter
        $c = $g.AddPrincipal('chrome|S-1', 'app', 'chrome', 'Google Chrome', [string[]]@('Google LLC')); $g.MarkBrowser($c)
        $g.AddPattern($c, "$TestDrive\app\chrome.exe")
        $e = $g.AddPrincipal('edge|S-1', 'app', 'edge', 'Microsoft Edge', [string[]]@('Microsoft Corporation')); $g.MarkBrowser($e)
        $g.AddPattern($e, "$TestDrive\edge\msedge.exe")
        $dc = $g.AddPrincipal('discord|S-1', 'app', 'discord', 'Discord', [string[]]@('Discord Inc.'))
        $g.AddPattern($dc, "$TestDrive\discord\Discord.exe")
        $tg = $g.AddPrincipal('telegram|S-1', 'app', 'telegram', 'Telegram', [string[]]@('Telegram FZ-LLC'))
        $g.AddPattern($tg, "$TestDrive\tg\Telegram.exe")
        $g.MarkBrowser($g.AddPrincipal('reader:r', 'reader', 'r', 'R', [string[]]@()))     # ignored: only app principals
        New-File "$TestDrive\discord\Discord.exe" 'dc'; New-File "$TestDrive\tg\Telegram.exe" 'tg'
        New-File "$TestDrive\dcdata\leveldb\000005.ldb"; New-File "$TestDrive\tdata\key_datas"
        $g.AddFileTarget($login, $c, 'chrome|S-1', 'Login Data')
        $g.AddDirTarget("$TestDrive\dcdata\leveldb", 'files', $null, $dc, 'discord|S-1', 'Local Storage')
        $g.AddFileTarget("$TestDrive\tdata\key_datas", $tg, 'telegram|S-1', 'tdata')
        foreach ($x in @(@("$TestDrive\app\chrome.exe", 'Google LLC'), @("$TestDrive\edge\msedge.exe", 'Microsoft Corporation'),
                         @("$TestDrive\discord\Discord.exe", 'Discord Inc.'), @("$TestDrive\tg\Telegram.exe", 'Telegram FZ-LLC'))) {
            Set-Cached $g $x[0] 'Valid' $x[1]
        }
        $ldb = "$TestDrive\dcdata\leveldb\000005.ldb"; $tdata = "$TestDrive\tdata\key_datas"

        # browser -> another browser's store: low severity, as before
        [string]$g.Evaluate((New-Ev $login "$TestDrive\edge\msedge.exe")).Verdict | Should Be 'CrossApp'
        # a signed messenger reading a browser's store (a grabber patched into its JS): full alert
        $d = $g.Evaluate((New-Ev $login "$TestDrive\discord\Discord.exe"))
        [string]$d.Verdict | Should Be 'Alert'
        $d.Reason | Should Match 'not whitelisted'
        # ...or another messenger's store
        [string]$g.Evaluate((New-Ev $tdata "$TestDrive\discord\Discord.exe")).Verdict | Should Be 'Alert'
        [string]$g.Evaluate((New-Ev $ldb "$TestDrive\tg\Telegram.exe")).Verdict | Should Be 'Alert'
        # a browser reading a messenger's store is no import: full alert
        [string]$g.Evaluate((New-Ev $tdata "$TestDrive\app\chrome.exe")).Verdict | Should Be 'Alert'
        [string]$g.Evaluate((New-Ev $ldb "$TestDrive\edge\msedge.exe")).Verdict | Should Be 'Alert'
        # a messenger without a cached signature is not suspended for verification: it gets no leniency anyway
        Set-Cached $g "$TestDrive\discord\Discord.exe" 'Valid' 'Discord Inc.'
        [IO.File]::SetLastWriteTimeUtc("$TestDrive\discord\Discord.exe", [datetime]::UtcNow.AddMinutes(2))
        [string]$g.Evaluate((New-Ev $login "$TestDrive\discord\Discord.exe")).Verdict | Should Be 'Alert'
        # each app still reads its own data
        [string]$g.Evaluate((New-Ev $tdata "$TestDrive\tg\Telegram.exe")).Verdict | Should Be 'Allowed'
        # an app not marked as a browser (config without a category) gets no leniency
        $h = New-Object SpyCut.Core.TargetFilter
        $hc = $h.AddPrincipal('chrome|S-1', 'app', 'chrome', 'Google Chrome', [string[]]@('Google LLC')); $h.AddFileTarget($login, $hc, 'chrome|S-1', 'Login Data')
        $he = $h.AddPrincipal('edge|S-1', 'app', 'edge', 'Microsoft Edge', [string[]]@('Microsoft Corporation')); $h.AddPattern($he, "$TestDrive\edge\msedge.exe")
        Set-Cached $h "$TestDrive\edge\msedge.exe" 'Valid' 'Microsoft Corporation'
        [string]$h.Evaluate((New-Ev $login "$TestDrive\edge\msedge.exe")).Verdict | Should Be 'Alert'
    }
    It 'lets a trusted global reader read any target' {
        [string]$f.Evaluate((New-Ev $login "$TestDrive\reader\scan.exe")).Verdict | Should Be 'Allowed'
        [string]$f.Evaluate((New-Ev "$ud\Local State" "$TestDrive\reader\scan.exe")).Verdict | Should Be 'Allowed'
    }
    It 'drops non-sensitive files in an armed folder (name filter)' {
        New-File "$ud\Last Version" '1'
        [string]$f.Evaluate((New-Ev "$ud\Last Version" "$TestDrive\other\stealer.exe")).Verdict | Should Be 'Drop'
        [string]$f.Evaluate((New-Ev "$ud\Local State" "$TestDrive\other\stealer.exe")).Verdict | Should Be 'Alert'
    }
    It 'alerts on a hard link to a protected file hidden under another name in an armed folder' {
        New-File "$TestDrive\store.db" 'secret'
        New-Item -ItemType HardLink -Path "$ud\x.tmp" -Target "$TestDrive\store.db" | Out-Null
        try {
            $d = $f.Evaluate((New-Ev "$ud\x.tmp" "$TestDrive\other\stealer.exe"))
            [string]$d.Verdict | Should Be 'Alert'
            $d.Reason | Should Match '2 names'
            $d.Target | Should Not BeNullOrEmpty
            # the folder's own app and the global readers are not checked (they touch such files all the time)
            [string]$f.Evaluate((New-Ev "$ud\x.tmp" "$TestDrive\app\chrome.exe")).Verdict | Should Be 'Drop'
            [string]$f.Evaluate((New-Ev "$ud\x.tmp" "$TestDrive\reader\scan.exe")).Verdict | Should Be 'Drop'
        } finally { Remove-Item -LiteralPath "$ud\x.tmp" -Force }
        # deleted again before the event was processed
        $d = $f.Evaluate((New-Ev "$ud\x.tmp" "$TestDrive\other\stealer.exe"))
        [string]$d.Verdict | Should Be 'Alert'
        $d.Reason | Should Match 'gone'
    }
    It 'judges the second time by what it saw the first time: the file may have been exchanged while the signature was checked' {
        $x = "$ud\y.tmp"; $exe = "$TestDrive\app\130\helper.exe"
        [IO.File]::WriteAllText($x, '{"os_crypt":{"encrypted_key":"QUJD"}}')
        $e = New-Ev $x $exe
        [string]$f.Evaluate($e).Verdict | Should Be 'NeedsVerify'
        [IO.File]::WriteAllText($x, 'harmless')
        Set-Cached $f $exe 'NotSigned' $null
        try { [string]$f.Evaluate($e).Verdict | Should Be 'Alert' } finally { $f.Cache.Set($exe, 0, 0, 'NotSigned', $null, $true, '', $null); [IO.File]::Delete($x) }
    }
    It 'alerts on a credential store read under another name (renamed inside the armed folder)' {
        $x = "$ud\x.tmp"
        [IO.File]::WriteAllText($x, '{"os_crypt":{"encrypted_key":"QUJD"}}')
        $d = $f.Evaluate((New-Ev $x "$TestDrive\other\stealer.exe"))
        [string]$d.Verdict | Should Be 'Alert'
        $d.Reason | Should Match 'Local State'
        $d.Target.AppName | Should Be 'Google Chrome'
        [string]$f.Evaluate((New-Ev $x "$TestDrive\app\chrome.exe")).Verdict | Should Be 'Drop'         # the owner's own temp files
        [string]$f.Evaluate((New-Ev $x "$TestDrive\reader\scan.exe")).Verdict | Should Be 'Drop'        # verified global reader
        [string]$f.Evaluate((New-Ev $x "$TestDrive\edge\msedge.exe")).Verdict | Should Be 'CrossApp'
        # the owner's path alone is not enough: not verified yet, or a file with the wrong signature
        [string]$f.Evaluate((New-Ev $x "$TestDrive\app\130\helper.exe")).Verdict | Should Be 'NeedsVerify'
        Set-Cached $f "$TestDrive\app\130\helper.exe" 'NotSigned' $null
        [string]$f.Evaluate((New-Ev $x "$TestDrive\app\130\helper.exe")).Verdict | Should Be 'Alert'
        $f.Cache.Set("$TestDrive\app\130\helper.exe", 0, 0, 'NotSigned', $null, $true, '', $null)      # stale again
        [IO.File]::Delete($x)
        # renamed back (or deleted) before anyone could look
        $d = $f.Evaluate((New-Ev $x "$TestDrive\other\stealer.exe"))
        [string]$d.Verdict | Should Be 'Alert'; $d.Reason | Should Match 'gone right after'
    }
    It 'says which file was read, and that it was gone, without calling it a protected one' {
        $d = $f.Evaluate((New-Ev "$ud\Tab Lifetime" "$TestDrive\other\stealer.exe"))
        [string]$d.Verdict | Should Be 'Alert'; $d.OtherName | Should Be $true; $d.Gone | Should Be $true; $d.Learnable | Should Be $true
        $d = $f.Evaluate((New-Ev "$ud\Local State" "$TestDrive\other\stealer.exe")); $d.OtherName | Should Be $false; $d.Gone | Should Be $false
    }
    It 'alerts on a file that was exchanged for a harmless one before anyone could look' {
        $x = "$ud\x.tmp"; New-File $x 'harmless'
        $old = $f.LastChange; $e = New-Ev $x "$TestDrive\other\stealer.exe"; $e.Live = $true
        $again = { $n = New-Ev $e.ObjectName $e.ProcessName; $n.Live = $e.Live; $n.TimeUtc = $e.TimeUtc; $n }       # every check is a read of its own
        $say = { param([string[]]$Changed) $at = $e.TimeUtc; $f.LastChange = [Func[string, Nullable[datetime]]]({ param($p) if ($Changed -contains $p) { $at.AddMilliseconds(50) } else { $at.AddMinutes(-1) } }.GetNewClosure()); $f.Evaluate((& $again)) }
        try {
            $d = & $say $x, "$ud\Local State"
            [string]$d.Verdict | Should Be 'Alert'; $d.Reason | Should Match 'exchanged'
            [string](& $say $x).Verdict | Should Be 'Drop'                                      # one file alone changes all the time
            [string](& $say "$ud\Local State").Verdict | Should Be 'Drop'
            $e.Live = $false; [string](& $say $x, "$ud\Local State").Verdict | Should Be 'Drop'     # read later from the log: everything has changed since
            $e.Live = $true; $f.LastChange = [Func[string, Nullable[datetime]]] { param($p) $null }
            [string]$f.Evaluate((& $again)).Verdict | Should Be 'Drop'                              # no change journal
            # the real thing, by the change journal of this drive
            $f.LastChange = $old
            if ([SpyCut.Core.FileStamp]::ChangedUtc($x)) {
                Start-Sleep -Milliseconds 60; $e.TimeUtc = [datetime]::UtcNow
                [string]$f.Evaluate((& $again)).Verdict | Should Be 'Drop'
                [IO.File]::Delete($x); [IO.File]::Move("$ud\Local State", $x); $null = [IO.File]::ReadAllText($x); [IO.File]::Move($x, "$ud\Local State"); New-File $x 'harmless'
                [string]$f.Evaluate((& $again)).Verdict | Should Be 'Alert'
            }
        } finally { $f.LastChange = $old; [IO.File]::Delete($x) }
    }
    It 'limits a reader with folders to those folders' {
        $g = New-Object SpyCut.Core.TargetFilter
        $p = $g.AddPrincipal('a|1', 'app', 'a', 'A', [string[]]@('Google LLC'))
        $g.AddFileTarget($login, $p, 'a|1', 'Login Data')
        New-File "$TestDrive\OneDrive - Contoso\tdata\key_datas"; $g.AddFileTarget("$TestDrive\OneDrive - Contoso\tdata\key_datas", $p, 'a|1', 'key')
        $r = $g.AddPrincipal('reader:sync', 'reader', 'sync', 'Sync', [string[]]@('Scanner Inc')); $g.AddPattern($r, "$TestDrive\reader\scan.exe")
        $g.AddScope($r, "$TestDrive\OneDrive*")
        Set-Cached $g "$TestDrive\reader\scan.exe" 'Valid' 'Scanner Inc'
        [string]$g.Evaluate((New-Ev "$TestDrive\OneDrive - Contoso\tdata\key_datas" "$TestDrive\reader\scan.exe")).Verdict | Should Be 'Allowed'
        [string]$g.Evaluate((New-Ev $login "$TestDrive\reader\scan.exe")).Verdict | Should Be 'Alert'
    }
    It 'does not trust a program that was overwritten and got its old timestamp and size back' {
        $img = "$TestDrive\swap\app.exe"; New-File $img 'good'; $t = (New-Object IO.FileInfo $img).LastWriteTimeUtc
        $g = New-Object SpyCut.Core.TargetFilter
        $p = $g.AddPrincipal('a|1', 'app', 'a', 'A', [string[]]@('Google LLC')); $g.AddPattern($p, $img); $g.AddFileTarget($login, $p, 'a|1', 'Login Data')
        Set-Cached $g $img 'Valid' 'Google LLC'
        [string]$g.Evaluate((New-Ev $login $img)).Verdict | Should Be 'Allowed'
        [IO.File]::WriteAllText($img, 'evil'); [IO.File]::SetLastWriteTimeUtc($img, $t)
        (New-Object IO.FileInfo $img).LastWriteTimeUtc.Ticks | Should Be $t.Ticks
        [string]$g.Evaluate((New-Ev $login $img)).Verdict | Should Be 'NeedsVerify'
        # an entry without a stamp (cache of an older version) is never fresh
        $fi = New-Object IO.FileInfo $img
        $g.Cache.Set($img, $fi.LastWriteTimeUtc.Ticks, $fi.Length, 'Valid', 'Google LLC', $true, '', $null)
        [string]$g.Evaluate((New-Ev $login $img)).Verdict | Should Be 'NeedsVerify'
    }
    It 'compares the hash of a pinned image when the pin has one' {
        $img = "$TestDrive\tool\pinned.exe"; New-File $img 'v1'; $fi = New-Object IO.FileInfo $img
        $g = New-Object SpyCut.Core.TargetFilter
        $own = $g.AddPrincipal('a|1', 'app', 'a', 'A', [string[]]@('Google LLC')); $g.AddFileTarget($login, $own, 'a|1', 'Login Data')
        $u = $g.AddPrincipal('user:0', 'user', 'user', 'My tool', [string[]]@()); $g.AddPattern($u, $img)
        $g.AddPin($u, $fi.LastWriteTimeUtc.Ticks, $fi.Length, (Get-FileHash -LiteralPath $img).Hash)
        Set-Cached $g $img 'NotSigned' $null $true
        [string]$g.Evaluate((New-Ev $login $img)).Verdict | Should Be 'NeedsVerify'      # no hash known yet
        [void]$g.Cache.VerifyAndStore($img)
        [string]$g.Evaluate((New-Ev $login $img)).Verdict | Should Be 'Allowed'
        [IO.File]::WriteAllText($img, 'v2'); [IO.File]::SetLastWriteTimeUtc($img, $fi.LastWriteTimeUtc)
        [void]$g.Cache.VerifyAndStore($img)
        [string]$g.Evaluate((New-Ev $login $img)).Verdict | Should Be 'Alert'
    }
    It 'matches files at any depth under an inherit=all folder' {
        $d = $f.Evaluate((New-Ev "$ud\Default\Local Extension Settings\wallet\sub\000003.log" "$TestDrive\other\stealer.exe"))
        [string]$d.Verdict | Should Be 'Alert'
        $d.Target.Items | Should Be 'MetaMask'
    }
    It 'drops accesses without ReadData' {
        [string]$f.Evaluate((New-Ev $login "$TestDrive\other\stealer.exe" 0x80)).Verdict | Should Be 'Drop'
    }
    It 'alerts on a read inside a shadow copy, but not on a look at the attributes (sim-shadow-read relies on that)' {
        $p = '\Device\HarddiskVolumeShadowCopy7\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data'
        [string]$f.Evaluate((New-Ev $p "$TestDrive\other\stealer.exe")).Verdict | Should Be 'Alert'
        [string]$f.Evaluate((New-Ev $p "$TestDrive\other\stealer.exe" 0x80)).Verdict | Should Be 'Drop'
    }
    It 'alerts on an audited file read through an unknown name (hardlink/alias)' {
        $d = $f.Evaluate((New-Ev "$TestDrive\other\file.dat" "$TestDrive\other\stealer.exe"))
        [string]$d.Verdict | Should Be 'Alert'
        $d.Target | Should BeNullOrEmpty
        # a known app is no longer trusted silently outside its own targets: reported, low severity
        [string]$f.Evaluate((New-Ev "$TestDrive\other\file.dat" "$TestDrive\app\chrome.exe")).Verdict | Should Be 'CrossApp'
        [string]$f.Evaluate((New-Ev "$TestDrive\other\file.dat" "$TestDrive\reader\scan.exe")).Verdict | Should Be 'Allowed'
    }
    It 'treats a file moved below the app''s own armed folder (audit entry travelled with it) as the app''s data' {
        $moved = "$ud\BrowserMetrics\BrowserMetrics-1A2B.pma"
        $d = $f.Evaluate((New-Ev $moved "$TestDrive\app\chrome.exe"))
        [string]$d.Verdict | Should Be 'Allowed'
        # nobody else gains anything from it
        [string]$f.Evaluate((New-Ev $moved "$TestDrive\other\stealer.exe")).Verdict | Should Be 'Alert'
        [string]$f.Evaluate((New-Ev $moved "$TestDrive\edge\msedge.exe")).Verdict | Should Be 'CrossApp'
        # the direct children of the folder still go through the name filter as before
        [string]$f.Evaluate((New-Ev "$ud\Last Version" "$TestDrive\other\stealer.exe")).Verdict | Should Be 'Drop'
    }
    It 'lets an app-scoped reader read only that app''s data, in every instance of the app' {
        $g = New-Object SpyCut.Core.TargetFilter
        $steam = $g.AddPrincipal('steam|', 'app', 'steam', 'Steam', [string[]]@('Valve'))
        $chromeA = $g.AddPrincipal('chrome|S-1', 'app', 'chrome', 'Chrome A', [string[]]@('Google LLC'))
        $chromeB = $g.AddPrincipal('chrome|S-2', 'app', 'chrome', 'Chrome B', [string[]]@('Google LLC'))
        $gpu = $g.AddPrincipal('appreader:gpu|steam|', 'appReader', 'steam', 'GPU tool', [string[]]@('GPU Corp'))
        $g.AddPattern($gpu, "$TestDrive\gpu\container.exe")
        $tool = $g.AddPrincipal('appreader:tool|chrome|S-1', 'appReader', 'chrome', 'Chrome tool', [string[]]@('Tool Inc'))
        $g.AddPattern($tool, "$TestDrive\tool\t.exe")
        New-File "$TestDrive\gpu\container.exe" 'gpu'; New-File "$TestDrive\tool\t.exe" 'tool'
        New-File "$TestDrive\steam\config\loginusers.vdf"; New-File "$TestDrive\b\Login Data"
        $g.AddDirTarget("$TestDrive\steam\config", 'files', [string[]]@('loginusers.vdf'), $steam, 'steam|', 'config\loginusers.vdf')
        $g.AddFileTarget($login, $chromeA, 'chrome|S-1', 'Login Data')
        $g.AddFileTarget("$TestDrive\b\Login Data", $chromeB, 'chrome|S-2', 'Login Data')
        $vdf = "$TestDrive\steam\config\loginusers.vdf"
        $gpuExe = "$TestDrive\gpu\container.exe"

        # not verified yet: suspend -> verify -> resume, as for the app itself
        [string]$g.Evaluate((New-Ev $vdf $gpuExe)).Verdict | Should Be 'NeedsVerify'
        Set-Cached $g $gpuExe 'Valid' 'GPU Corp' $false
        $d = $g.Evaluate((New-Ev $vdf $gpuExe))
        [string]$d.Verdict | Should Be 'Allowed'
        $d.MatchedPrincipal | Should Be 'appreader:gpu|steam|'
        # a non-sensitive file in the armed folder: dropped like for the app
        New-File "$TestDrive\steam\config\other.vdf"
        [string]$g.Evaluate((New-Ev "$TestDrive\steam\config\other.vdf" $gpuExe)).Verdict | Should Be 'Drop'
        # another app's data: a full alert, not the low-severity cross-app verdict
        $d = $g.Evaluate((New-Ev $login $gpuExe))
        [string]$d.Verdict | Should Be 'Alert'
        # wrong signer on the reader's path: alert
        Set-Cached $g $gpuExe 'Valid' 'Someone Else' $true
        [string]$g.Evaluate((New-Ev $vdf $gpuExe)).Verdict | Should Be 'Alert'
        # a reader for one app id covers that app in every user profile
        Set-Cached $g "$TestDrive\tool\t.exe" 'Valid' 'Tool Inc' $false
        [string]$g.Evaluate((New-Ev $login "$TestDrive\tool\t.exe")).Verdict | Should Be 'Allowed'
        [string]$g.Evaluate((New-Ev "$TestDrive\b\Login Data" "$TestDrive\tool\t.exe")).Verdict | Should Be 'Allowed'
        [string]$g.Evaluate((New-Ev $vdf "$TestDrive\tool\t.exe")).Verdict | Should Be 'Alert'
    }
    It 'is case-insensitive on paths' {
        [string]$f.Evaluate((New-Ev $login.ToUpperInvariant() "$TestDrive\APP\CHROME.EXE")).Verdict | Should Be 'Allowed'
    }
    It 'never lets * cross a backslash' {
        $g = New-Object SpyCut.Core.TargetFilter
        $p = $g.AddPrincipal('a|1', 'app', 'a', 'A', [string[]]@()); $g.AddPattern($p, "$TestDrive\app\*.exe")
        $g.MatchProcess("$TestDrive\app\chrome.exe").Count | Should Be 1
        $g.MatchProcess("$TestDrive\app\sub\deep\x.exe").Count | Should Be 0
    }
    It 'maps \??\ prefixes and 8.3 short names to the canonical path' {
        [SpyCut.Core.PathNorm]::Normalize('\??\C:\x\y') | Should Be 'C:\x\y'
        $short = (& cmd.exe /c "for %I in (""$login"") do @echo %~sI").Trim()
        if ($short -match '~') {
            $d = $f.Evaluate((New-Ev $short "$TestDrive\other\stealer.exe"))
            $d.Target.Items | Should Be 'Login Data'
        }
    }
}

Describe 'SSH keys in the filter' {
    $d = "$TestDrive\home\.ssh"
    $rsa = '-----BEGIN RSA ' + 'PRIVATE KEY-----'
    New-File "$d\id_ed25519" 'x'; New-File "$d\id_ed25519.pub" 'ssh-ed25519 AAAA alice'; New-File "$d\work" "$rsa`nAAAA"; New-File "$d\config" "Host x`n  IdentityFile ~/.ssh/work"
    New-File "$TestDrive\sshapp\ssh.exe" 'ssh'; New-File "$TestDrive\gitapp\ssh.exe" 'git ssh'
    $f = New-Object SpyCut.Core.TargetFilter
    $p = $f.AddPrincipal('ssh|S-1', 'app', 'ssh', 'SSH keys', [string[]]@('Microsoft Windows')); $f.AddPattern($p, "$TestDrive\sshapp\ssh.exe")
    $g = $f.AddPrincipal('appreader:git|ssh|S-1', 'appReader', 'ssh', 'Git', [string[]]@()); $f.AddPattern($g, "$TestDrive\gitapp\ssh.exe")
    $f.AddDirTarget($d, 'files', [string[]]@('id_rsa', 'id_ed25519', '*.ppk'), $p, 'ssh|S-1', 'private key')
    Set-Cached $f "$TestDrive\sshapp\ssh.exe" 'Valid' 'Microsoft Windows' $false
    Set-Cached $f "$TestDrive\gitapp\ssh.exe" 'NotSigned' $null $false
    $bad = "$TestDrive\other\stealer.exe"

    It 'alerts on a key with a usual name' { [string]$f.Evaluate((New-Ev "$d\id_ed25519" $bad)).Verdict | Should Be 'Alert' }
    It 'alerts on a key with any other name, as an ordinary read, not as a disguise' {
        $x = $f.Evaluate((New-Ev "$d\work" $bad))
        [string]$x.Verdict | Should Be 'Alert'
        $x.Reason | Should Be 'process is not whitelisted for this data'
        $x.Target.Items | Should Be 'private key'
        $x.Learnable | Should Be $true
    }
    It 'says nothing about public keys and settings' {
        [string]$f.Evaluate((New-Ev "$d\id_ed25519.pub" $bad)).Verdict | Should Be 'Drop'
        [string]$f.Evaluate((New-Ev "$d\config" $bad)).Verdict | Should Be 'Drop'
    }
    It 'lets ssh and the unsigned ssh of Git read every key' {
        foreach ($exe in "$TestDrive\sshapp\ssh.exe", "$TestDrive\gitapp\ssh.exe") {
            [string]$f.Evaluate((New-Ev "$d\id_ed25519" $exe)).Verdict | Should Be 'Allowed'
            [string]$f.Evaluate((New-Ev "$d\work" $exe)).Verdict | Should Be 'Drop'
        }
    }
    It 'does not trust that ssh of Git once a normal user could change it' {
        Set-Cached $f "$TestDrive\gitapp\ssh.exe" 'NotSigned' $null $true
        try { [string]$f.Evaluate((New-Ev "$d\id_ed25519" "$TestDrive\gitapp\ssh.exe")).Verdict | Should Be 'Alert' } finally { Set-Cached $f "$TestDrive\gitapp\ssh.exe" 'NotSigned' $null $false }
    }
    It 'looks for keys only among the SSH keys' {
        $o = New-Object SpyCut.Core.TargetFilter
        $c = $o.AddPrincipal('chrome|S-1', 'app', 'chrome', 'Google Chrome', [string[]]@('Google LLC'))
        $o.AddDirTarget($d, 'files', [string[]]@('Local State'), $c, 'chrome|S-1', 'Local State')
        [string]$o.Evaluate((New-Ev "$d\work" $bad)).Verdict | Should Be 'Drop'
    }
}

Describe 'ContentProbe (credential stores under a harmless name)' {
    function Id([string]$Text, [byte[]]$Tail) { $b = [Text.Encoding]::GetEncoding(28591).GetBytes($Text); [SpyCut.Core.ContentProbe]::Identify($b, $b.Length, $Tail) }
    It 'recognizes the stores by content' {
        Id "SQLite format 3`0 ... CREATE TABLE logins (origin_url" | Should Match 'browser database'
        Id "SQLite format 3`0 ... CREATE TABLE moz_cookies (id" | Should Match 'browser database'
        Id '{"x":1,"os_crypt":{"app_bound_encrypted_key":"A","encrypted_key":"B"}}' | Should Match 'Local State'
        Id '{"logins":[{"encryptedPassword":"x"}]}' | Should Match 'Firefox'
        Id "TDF$`0`0" | Should Match 'Telegram'
        Id 'whatever' ([BitConverter]::GetBytes([uint64]'0xdb4775248b80fb57')) | Should Match 'LevelDB'
    }
    It 'recognizes private keys of every format, not public ones' {
        foreach ($k in 'OPENSSH PRIVATE', 'RSA PRIVATE', 'EC PRIVATE', 'PRIVATE', 'ENCRYPTED PRIVATE') { Id "-----BEGIN $k KEY-----`nAAAA" | Should Be ([SpyCut.Core.ContentProbe]::PrivateKey) }
        Id "PuTTY-User-Key-File-3: ssh-ed25519`r`n" | Should Be ([SpyCut.Core.ContentProbe]::PrivateKey)
        Id "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----`n" | Should Be ([SpyCut.Core.ContentProbe]::PrivateKey)
        Id "Bag Attributes`r`n-----BEGIN PRIVATE KEY-----`r`n" | Should Be ([SpyCut.Core.ContentProbe]::PrivateKey)
        foreach ($t in "-----BEGIN PUBLIC KEY-----`n", "-----BEGIN CERTIFICATE-----`n", "---- BEGIN SSH2 PUBLIC KEY ----`n", 'ssh-ed25519 AAAA alice', '# put the -----BEGIN PRIVATE KEY----- file here') { Id $t | Should BeNullOrEmpty }
    }
    It 'recognizes what ssh-keygen really writes' -Skip:(-not (Test-Path "$([Environment]::GetFolderPath('System'))\OpenSSH\ssh-keygen.exe")) {
        $gen = "$([Environment]::GetFolderPath('System'))\OpenSSH\ssh-keygen.exe"
        New-Item -ItemType Directory -Path "$TestDrive\keys" -Force | Out-Null
        $sets = @{ ed = '-t ed25519 -N ""'; edpass = '-t ed25519 -N "synthetic"'; pem = '-t rsa -b 2048 -m PEM -N ""'; pempass = '-t rsa -b 2048 -m PEM -N "synthetic"'; pk8 = '-t ecdsa -m PKCS8 -N ""' }
        foreach ($s in $sets.Keys) {
            $x = Start-Process -FilePath $gen -ArgumentList "-q -C test $($sets[$s]) -f `"$TestDrive\keys\$s`"" -WindowStyle Hidden -Wait -PassThru
            $x.ExitCode | Should Be 0
            [SpyCut.Core.ContentProbe]::Look("$TestDrive\keys\$s") | Should Be ([SpyCut.Core.ContentProbe]::PrivateKey)
            [SpyCut.Core.ContentProbe]::Look("$TestDrive\keys\$s.pub") | Should BeNullOrEmpty
        }
    }
    It 'leaves ordinary files alone' {
        Id '130.0.1.2' | Should BeNullOrEmpty
        Id "SQLite format 3`0 ... CREATE TABLE urls (id" | Should BeNullOrEmpty
        Id "SQLite format 3`0 ... CREATE TABLE logins_stats (id" | Should BeNullOrEmpty
        Id '{"os_crypt":{}}' | Should BeNullOrEmpty
        [SpyCut.Core.ContentProbe]::Identify($null, 0, $null) | Should BeNullOrEmpty
    }
    It 'reports a file its reader keeps locked, and nothing for a missing one' {
        New-File "$TestDrive\probe\a.tmp"; [SpyCut.Core.ContentProbe]::Look("$TestDrive\probe\a.tmp") | Should BeNullOrEmpty
        [IO.File]::WriteAllText("$TestDrive\probe\a.tmp", "SQLite format 3`0 CREATE TABLE logins (x)")
        $h = [IO.File]::Open("$TestDrive\probe\a.tmp", 'Open', 'Read', 'None')
        # as an administrator SpyCut may read it like a backup program, lock or not
        try { [SpyCut.Core.ContentProbe]::Look("$TestDrive\probe\a.tmp") | Should Match $(if ([SpyCut.Core.AnyFile]::ReadsEverything) { 'locked|browser database' } else { 'locked' }) } finally { $h.Dispose() }
        [SpyCut.Core.ContentProbe]::Look("$TestDrive\probe\none.tmp") | Should BeNullOrEmpty
    }
    It 'a file whose owner locked everybody out is read anyway (administrator) or reported, never called harmless' {
        $f = "$TestDrive\probe\denied.tmp"; [IO.File]::WriteAllText($f, "SQLite format 3`0 CREATE TABLE logins (x)")
        $acl = [IO.File]::GetAccessControl($f); $old = $acl.GetSecurityDescriptorSddlForm('Access')
        $deny = New-Object Security.AccessControl.FileSecurity; $deny.SetSecurityDescriptorSddlForm('D:P(D;;FR;;;WD)', 'Access')
        [IO.File]::SetAccessControl($f, $deny)
        try {
            { [IO.File]::ReadAllText($f) } | Should Throw
            if ([SpyCut.Core.AnyFile]::ReadsEverything) { [SpyCut.Core.ContentProbe]::Look($f) | Should Match 'browser database'; [SpyCut.Core.AnyFile]::Sha256($f, 1MB).Length | Should Be 64 }
            else { [SpyCut.Core.ContentProbe]::Look($f) | Should Be ([SpyCut.Core.ContentProbe]::Closed) }
        } finally { $deny.SetSecurityDescriptorSddlForm($old, 'Access'); [IO.File]::SetAccessControl($f, $deny) }
    }
    It 'a folder is no file' {
        [SpyCut.Core.ContentProbe]::Look("$TestDrive\probe") | Should BeNullOrEmpty
        [SpyCut.Core.AnyFile]::Exists("$TestDrive\probe") | Should Be $false
        { [SpyCut.Core.AnyFile]::OpenRead("$TestDrive\probe") } | Should Throw
    }
    It 'knows a database log that was copied away under another name, and leaves one next to its database alone' {
        $wal = [byte[]](0x37, 0x7f, 0x06, 0x82) + (New-Object byte[] 60)
        foreach ($n in 'x.tmp', 'orphan.sqlite-wal', 'app.db', 'app.db-wal') { [IO.File]::WriteAllBytes("$TestDrive\probe\$n", $wal) }
        [SpyCut.Core.ContentProbe]::Look("$TestDrive\probe\x.tmp") | Should Match 'write-ahead log'
        [SpyCut.Core.ContentProbe]::Look("$TestDrive\probe\orphan.sqlite-wal") | Should Match 'write-ahead log'
        [SpyCut.Core.ContentProbe]::Look("$TestDrive\probe\app.db-wal") | Should BeNullOrEmpty
    }
    It 'sees through the other spelling of a file name' {
        [SpyCut.Core.PathNorm]::Normalize('C:\x\Login Data::$DATA') | Should Be 'C:\x\Login Data'
    }
}

Describe 'Pump (synthetic events)' {
    New-File "$TestDrive\t\Login Data"
    New-File "$TestDrive\fake\fake.exe" 'MZ not really a program'
    $sys = [Environment]::GetFolderPath('System')
    $f = New-Object SpyCut.Core.TargetFilter
    $owner = $f.AddPrincipal('app|1', 'app', 'app', 'Test App', [string[]]@('Nobody'))
    $win = $f.AddPrincipal('reader:win', 'reader', 'win', 'Windows', [string[]]@('Microsoft Windows'))
    $f.AddPattern($win, "$sys\PING.EXE"); $f.AddPattern($win, "$sys\cmd.exe")
    $fake = $f.AddPrincipal('reader:fake', 'reader', 'fake', 'Fake', [string[]]@('Fake Inc'))
    $f.AddPattern($fake, "$TestDrive\fake\*.exe")
    $f.AddFileTarget("$TestDrive\t\Login Data", $owner, 'app|1', 'Login Data')
    $ledger = "$TestDrive\suspended.txt"
    $pump = New-Object SpyCut.Core.Pump($f, $ledger, [Environment]::GetFolderPath('Windows'))
    $pump.Responder.KillAncestors = $false      # Test mode responder (default): snapshot only; no parent signature checks here
    $pump.SelfPid = -1                          # these tests use this very process as the offender
    $pump.StartVerifier()
    $pump.StartResponder()

    function Wait-Item([string]$Type, [int]$TimeoutMs = 15000) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
            $it = $null
            if ($pump.Queue.TryTake([ref]$it, 200) -and $it.Type -eq $Type) { return $it }
        }
        return $null
    }

    It 'queues an alert with a process snapshot for an unknown reader (through the Test-mode responder)' {
        $me = (Get-Process -Id $PID).Path
        $pump.Process((New-Ev "$TestDrive\t\Login Data" $me 1 $PID))
        $it = Wait-Item 'alert' 5000
        $it | Should Not BeNullOrEmpty
        $it.Snapshot.Pid | Should Be $PID
        $it.Snapshot.CommandLine | Should Not BeNullOrEmpty
        $it.Response.Armed | Should Be $false
        $it.IncidentKey | Should Match "^$PID\|\d+\|"
        @($it.Response.Actions | Where-Object { $_.Action -eq 'would kill' }).Count | Should Be 1
        Get-Process -Id $PID | Should Not BeNullOrEmpty
    }
    It 'collapses later events of the same offender into its incident key without a second response' {
        $me = (Get-Process -Id $PID).Path
        $before = $pump.Responder.Responses
        $pump.Process((New-Ev "$TestDrive\t\Login Data" $me 1 $PID))
        $it = Wait-Item 'alert' 3000
        $it.Response | Should BeNullOrEmpty
        $it.IncidentKey | Should Match "^$PID\|\d+\|"
        $pump.Responder.Responses | Should Be $before
    }
    It 'verifies a catalog-signed binary on a cache miss and reports it verified' {
        $pump.SuspendOnVerify = $false
        $pump.Process((New-Ev "$TestDrive\t\Login Data" "$sys\cmd.exe" 1 999991))
        (Wait-Item 'verified') | Should Not BeNullOrEmpty
        $f.Cache.GetFresh("$sys\cmd.exe").Signer | Should Be 'Microsoft Windows'
    }
    It 'does not take "a file of its own that does not matter" for a failed check of the signature' {
        # A file that looks like a credential store under another name, read by a trusted program whose signature is not cached (after an update, for example).
        $own = $f.AddPrincipal('app|2', 'app', 'app2', 'Second App', [string[]]@('Microsoft Windows')); $f.AddPattern($own, "$sys\where.exe")
        New-File "$TestDrive\two\x.tmp" '{"os_crypt":{"encrypted_key":"QUJD"}}'
        $f.AddDirTarget("$TestDrive\two", 'files', [string[]]@('Local State'), $own, 'app|2', 'Local State')
        $failed = $pump.VerifyFailed
        $pump.Process((New-Ev "$TestDrive\two\x.tmp" "$sys\where.exe" 1 999993))
        (Wait-Item 'verified' 8000) | Should Not BeNullOrEmpty
        $pump.VerifyFailed | Should Be $failed
    }
    It 'reports a verification failure for an unsigned binary on a whitelisted path' {
        $pump.Process((New-Ev "$TestDrive\t\Login Data" "$TestDrive\fake\fake.exe" 1 999992))
        $it = Wait-Item 'verify-failed'
        $it | Should Not BeNullOrEmpty
        $it.Held | Should Be $false
    }
    It 'suspends a live process during verification and resumes it afterwards' {
        $pump.SuspendOnVerify = $true
        $ping = Start-Process -FilePath "$sys\PING.EXE" -ArgumentList '-n', '30', '127.0.0.1' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            $before = $pump.Suspends
            $pump.Process((New-Ev "$TestDrive\t\Login Data" "$sys\PING.EXE" 1 $ping.Id))
            (Wait-Item 'verified') | Should Not BeNullOrEmpty
            $pump.Suspends | Should Be ($before + 1)
            $ping.HasExited | Should Be $false
            if (Test-Path $ledger) { (Get-Content $ledger | Where-Object { $_ }).Count | Should Be 0 }
        } finally { if (-not $ping.HasExited) { $ping.Kill() } }
    }
    It 'resumes processes left in the ledger by a crashed watcher' {
        $ping = Start-Process -FilePath "$sys\PING.EXE" -ArgumentList '-n', '30', '127.0.0.1' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            [SpyCut.Core.Proc]::Suspend($ping.Id) | Should Be $true
            $c = [SpyCut.Core.Proc]::GetCreationUtc($ping.Id)
            Set-Content -LiteralPath $ledger -Value "$($ping.Id)|$($c.Ticks)"
            $p2 = New-Object SpyCut.Core.Pump($null, $ledger, [Environment]::GetFolderPath('Windows'))
            $p2.ResumeFromLedger() | Should Be 1
            Test-Path $ledger | Should Be $false
        } finally { if (-not $ping.HasExited) { $ping.Kill() } }
    }
    It 'never suspends protected Windows processes' {
        $win = [Environment]::GetFolderPath('Windows')
        [SpyCut.Core.Proc]::IsProtected(1234, "$sys\svchost.exe", $win) | Should Be $true
        [SpyCut.Core.Proc]::IsProtected(1234, "$win\explorer.exe", $win) | Should Be $true
        [SpyCut.Core.Proc]::IsProtected(1234, "$TestDrive\svchost.exe", $win) | Should Be $false
        [SpyCut.Core.Proc]::IsProtected(4, $null, $win) | Should Be $true
    }
    $pump.Dispose()
}

Describe 'CacheWarmer roots' {
    New-Item -ItemType Directory "$TestDrive\w\Chrome\Application" -Force | Out-Null
    It 'derives the deepest wildcard-free existing folders and drops nested ones' {
        $r = [SpyCut.Core.CacheWarmer]::RootsFromPatterns([string[]]@(
            "$TestDrive\w\Chrome\Application\*.exe", "$TestDrive\w\Chrome\Application\*\*.exe",
            "$TestDrive\w\Chrome\*.exe", "$TestDrive\w\Missing\*.exe"))
        @($r).Count | Should Be 1
        $r[0] | Should Be "$TestDrive\w\Chrome"
    }
}

Describe 'An app installed in a folder the catalog does not know' {
    # Yandex Browser in Program Files, seen for real: its data was armed, the browser itself was a stranger and was killed.
    $ud = "$TestDrive\y\User Data"; $exe = "$TestDrive\odd\browser.exe"
    New-File "$ud\Local State"; New-File $exe 'browser'; New-File "$TestDrive\chrome\Login Data"
    function New-F([string]$Status, [string]$Signer, [bool]$UW, [string[]]$Signers = @('YANDEX LLC')) {
        $g = New-Object SpyCut.Core.TargetFilter
        $y = $g.AddPrincipal('yandex|S-1', 'app', 'yandex', 'Yandex Browser', $Signers); $g.MarkBrowser($y); $g.AddPattern($y, "$TestDrive\known\*.exe"); $g.AddName($y, 'browser.exe')
        $g.AddDirTarget($ud, 'files', [string[]]@('Local State'), $y, 'yandex|S-1', 'Local State')
        $c = $g.AddPrincipal('chrome|S-1', 'app', 'chrome', 'Google Chrome', [string[]]@('Google LLC')); $g.MarkBrowser($c)
        $g.AddFileTarget("$TestDrive\chrome\Login Data", $c, 'chrome|S-1', 'Login Data')
        $script:uw = $UW; $g.UserWritable = [Func[string, bool]] { param($p) $script:uw }
        if ($Status) { Set-Cached $g $exe $Status $Signer $UW }
        return $g
    }
    It 'is that app if its publisher signed it and only administrators can write there' {
        $g = New-F 'Valid' 'YANDEX LLC' $false
        [string]$g.Evaluate((New-Ev "$ud\Local State" $exe)).Verdict | Should Be 'Allowed'
        [string]$g.Evaluate((New-Ev "$ud\Tab Lifetime" $exe)).Verdict | Should Be 'Drop'                          # its own file, gone again
        [string]$g.Evaluate((New-Ev "$TestDrive\chrome\Login Data" $exe)).Verdict | Should Be 'CrossApp'         # and no more than that app
    }
    It 'waits for the signature first' {
        [string](New-F '' '' $false).Evaluate((New-Ev "$ud\Local State" $exe)).Verdict | Should Be 'NeedsVerify'
    }
    It 'is a stranger in a folder where every program can write, without a check, whatever the signature' {
        [string](New-F 'Valid' 'YANDEX LLC' $true).Evaluate((New-Ev "$ud\Local State" $exe)).Verdict | Should Be 'Alert'
        [string](New-F '' '' $true).Evaluate((New-Ev "$ud\Local State" $exe)).Verdict | Should Be 'Alert'
    }
    It 'is a stranger with another publisher, no signature, another name, or if the app names no publisher' {
        $d = (New-F 'Valid' 'Evil Ltd' $false).Evaluate((New-Ev "$ud\Local State" $exe)); [string]$d.Verdict | Should Be 'Alert'; $d.Learnable | Should Be $true
        [string](New-F 'NotSigned' $null $false).Evaluate((New-Ev "$ud\Local State" $exe)).Verdict | Should Be 'Alert'
        [string](New-F 'NotSigned' $null $false @()).Evaluate((New-Ev "$ud\Local State" $exe)).Verdict | Should Be 'Alert'
        New-File "$TestDrive\odd\other.exe" 'o'; $g = New-F '' '' $false; Set-Cached $g "$TestDrive\odd\other.exe" 'Valid' 'YANDEX LLC' $false
        [string]$g.Evaluate((New-Ev "$ud\Local State" "$TestDrive\odd\other.exe")).Verdict | Should Be 'Alert'
    }
    It 'never goes by the name of a script host or a pattern' {
        $g = New-Object SpyCut.Core.TargetFilter; $p = $g.AddPrincipal('a|1', 'app', 'a', 'A', [string[]]@('Microsoft Corporation')); $g.UserWritable = [Func[string, bool]] { param($x) $false }
        foreach ($n in 'pwsh.exe', 'ssh.exe', '*.exe', 'a.exe') { $g.AddName($p, $n) }
        $g.MatchProcess("$TestDrive\z\pwsh.exe").Count | Should Be 0; $g.MatchProcess("$TestDrive\z\ssh.exe").Count | Should Be 0
        $g.MatchProcess("$TestDrive\z\b.exe").Count | Should Be 0; $g.MatchProcess("$TestDrive\z\a.exe").Count | Should Be 1
    }
}
