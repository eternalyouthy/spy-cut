# SACL rules, audit policy parsing, XPath, task XML, config -> filter, reports.
# Tests that change the system run only elevated AND with SPYCUT_E2E=1 (set in CI, where the
# runner is a throw-away VM). They never touch real user data.
$repo = Split-Path -Parent $PSScriptRoot
foreach ($m in 'Common', 'Arming', 'Engine', 'Response') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
Import-STCore
$e2e = (Test-STAdmin) -and ($env:SPYCUT_E2E -eq '1')

Describe 'New-STAuditRule' {
    It 'audits ReadData successes for Everyone (by SID)' {
        $r = New-STAuditRule none
        $r.IdentityReference.Value | Should Be 'S-1-1-0'
        [int]$r.FileSystemRights -band 1 | Should Be 1
        [string]$r.AuditFlags | Should Be 'Success'
    }
    It 'uses inherit-only flags for folders so listing a folder never audits' {
        $f = New-STAuditRule files
        [string]$f.InheritanceFlags | Should Be 'ObjectInherit'
        ($f.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) | Should Be ([Security.AccessControl.PropagationFlags]::InheritOnly)
        ($f.PropagationFlags -band [Security.AccessControl.PropagationFlags]::NoPropagateInherit) | Should Be ([Security.AccessControl.PropagationFlags]::NoPropagateInherit)
        $a = New-STAuditRule all
        [string]$a.InheritanceFlags | Should Be 'ObjectInherit'
        [string]$a.PropagationFlags | Should Be 'InheritOnly'
    }
}

Describe 'ConvertFrom-STAuditpolCsv' {
    $g = '{0CCE921D-69AE-11D9-BED3-505054503030}'
    It 'reads the numeric setting value regardless of header language' {
        $en = @('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value',
                "TESTPC,System,File System,$g,Success,,1")
        ConvertFrom-STAuditpolCsv -Lines $en -Guid $g | Should Be 1
        $loc = @('Computername,Richtlinienziel,Unterkategorie,GUID der Unterkategorie,Einschlusseinstellung,Ausschlusseinstellung,Einstellungswert',
                 "TESTPC,System,Dateisystem,$g,Erfolg und Fehler,,3")
        ConvertFrom-STAuditpolCsv -Lines $loc -Guid $g | Should Be 3
    }
    It 'returns null when the subcategory is not in the output' {
        ConvertFrom-STAuditpolCsv -Lines @('x,y') -Guid $g | Should BeNullOrEmpty
    }
    It 'tolerates UTF-16 read as bytes, a GUID without braces, quotes and trailing empty columns' {
        $nul = [string][char]0
        $u16 = (("TESTPC,System,File System,$g,Success,,1").ToCharArray() | ForEach-Object { "$_$nul" }) -join ''
        ConvertFrom-STAuditpolCsv -Lines @($u16) -Guid $g | Should Be 1
        ConvertFrom-STAuditpolCsv -Lines @('"TESTPC","System","File System","0cce921d-69ae-11d9-bed3-505054503030","Success and Failure","","3",') -Guid $g | Should Be 3
        ConvertFrom-STAuditpolCsv -Lines @("TESTPC,System,File System,$g,Success,,banana") -Guid $g | Should BeNullOrEmpty
    }
}

Describe 'Audit policy through the Win32 API (elevated, SPYCUT_E2E=1 only)' {
    It 'reads the subcategory and sets exactly the requested value' -Skip:(-not $e2e) {
        $guid = Get-STAuditGuid FileSystem
        $api = [SpyCut.Core.AuditPolicy]::Query([guid]$guid)
        $api | Should BeGreaterThan -1
        try {
            [SpyCut.Core.AuditPolicy]::Set([guid]$guid, 3) | Should Be 0
            [SpyCut.Core.AuditPolicy]::Query([guid]$guid) | Should Be 3
            [SpyCut.Core.AuditPolicy]::Set([guid]$guid, 1) | Should Be 0
            [SpyCut.Core.AuditPolicy]::Query([guid]$guid) | Should Be 1             # failure flag cleared
        } finally { [void][SpyCut.Core.AuditPolicy]::Set([guid]$guid, $api) }
        [SpyCut.Core.AuditPolicy]::Query([guid]$guid) | Should Be $api
    }
}

Describe 'New-STWatcherXPath' {
    It 'builds the minimal query' {
        New-STWatcherXPath | Should Be '*[System[(EventID=4663)]]'
    }
    It 'adds backlog bounds and exact process exclusions' {
        $q = New-STWatcherXPath -EventIds 4663, 4688 -AfterRecordId 42 -MaxAgeMs 600000 -ExcludeProcess @('X:\a\MsMpEng.exe', "X:\it's\b.exe", 'X:\both''"\c.exe')
        $q | Should Match '\(EventID=4663 or EventID=4688\)'
        $q | Should Match 'EventRecordID > 42'
        $q | Should Match 'timediff\(@SystemTime\) <= 600000'
        $q | Should Match "Data\[@Name='ProcessName'\]!='X:\\a\\MsMpEng.exe'"
        $q | Should Match ([regex]::Escape("!=""X:\it's\b.exe"""))
        $q | Should Not Match 'both'
    }
    It 'caps exclusions at five' {
        $q = New-STWatcherXPath -ExcludeProcess (1..9 | ForEach-Object { "X:\p$_.exe" })
        ([regex]::Matches($q, '!=')).Count | Should Be 5
    }
    It 'is accepted by the Windows event-log query engine' {
        $q = New-STWatcherXPath -EventIds 4663 -AfterRecordId 1 -MaxAgeMs 60000 -ExcludeProcess @('X:\a\b.exe')
        $msg = ''
        try { Get-WinEvent -LogName Application -FilterXPath $q -MaxEvents 1 -ErrorAction Stop | Out-Null } catch { $msg = $_.Exception.Message }
        $msg | Should Not Match '(?i)invalid'
    }
}

Describe 'New-STTaskXml' {
    It 'produces well-formed XML with escaped values and a SYSTEM principal' {
        $x = [xml](New-STTaskXml -Kind Watcher -ScriptPath 'X:\odd & <dir>\Watcher.ps1' -Description 'a & b')
        $ns = @{ t = 'http://schemas.microsoft.com/windows/2004/02/mit/task' }
        (Select-Xml -Xml $x -XPath '//t:UserId' -Namespace $ns).Node.InnerText | Should Be 'S-1-5-18'
        (Select-Xml -Xml $x -XPath '//t:Arguments' -Namespace $ns).Node.InnerText | Should Match ([regex]::Escape('-File "X:\odd & <dir>\Watcher.ps1"'))
        (Select-Xml -Xml $x -XPath '//t:ExecutionTimeLimit' -Namespace $ns).Node.InnerText | Should Be 'PT0S'
        (Select-Xml -Xml $x -XPath '//t:RestartOnFailure' -Namespace $ns) | Should Not BeNullOrEmpty
    }
    It 'refuses a script path containing quotes' {
        { New-STTaskXml -Kind Watchdog -ScriptPath 'X:\a"b.ps1' } | Should Throw
    }
}

Describe 'New-STFilter (config -> filter)' {
    $ud = "$TestDrive\ud"; New-Item -ItemType Directory "$ud\Default" -Force | Out-Null
    [IO.File]::WriteAllText("$ud\Default\Login Data", 'x'); [IO.File]::WriteAllText("$ud\Local State", 'x')
    New-Item -ItemType Directory "$TestDrive\app" -Force | Out-Null; [IO.File]::WriteAllText("$TestDrive\app\chrome.exe", 'c')
    $fi = New-Object IO.FileInfo "$TestDrive\app\chrome.exe"
    $cfg = [pscustomobject]@{
        whitelist = [pscustomobject]@{ acceptedReaders = @(); user = @([pscustomobject]@{ image = "$TestDrive\tools\backup.exe"; signers = @('Backup Co'); name = 'Backup' }) }
        discovery = [pscustomobject]@{
            apps = @(
                [pscustomobject]@{ id = 'chrome'; name = 'Google Chrome'; user = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; account = 'TESTPC\alice'
                    status = 'ready'; signers = @('Google LLC'); executables = [pscustomobject]@{ patterns = @("$TestDrive\app\*.exe") }
                    readers = @([pscustomobject]@{ id = 'imp'; name = 'Importer'; signers = @('Imp Co'); patterns = @("$TestDrive\imp\imp.exe"); found = @() })
                    targets = @([pscustomobject]@{ path = "$ud\Default\Login Data"; kind = 'file'; inherit = 'none'; match = $null; items = @('Login Data') },
                                [pscustomobject]@{ path = $ud; kind = 'dir'; inherit = 'files'; match = @('Local State'); items = @('Local State') }) },
                [pscustomobject]@{ id = 'brave'; name = 'Brave'; user = 'S-1'; account = $null; status = 'not_installed'; signers = @(); executables = [pscustomobject]@{ patterns = @() }; targets = @() })
            readers = @([pscustomobject]@{ id = 'x'; name = 'X'; source = 'thirdParty'; accepted = $false; signers = @('X'); patterns = @("$TestDrive\x\*.exe"); found = @() })
        }
    }
    $sig = @{ ($fi.FullName.ToLowerInvariant()) = [pscustomobject]@{ path = $fi.FullName; lastWriteTicks = $fi.LastWriteTimeUtc.Ticks; length = $fi.Length; status = 'Valid'; signer = 'Google LLC'; userWritable = $true; stamp = [SpyCut.Core.FileStamp]::Get($fi.FullName) } }
    $f = New-STFilter -Config $cfg -SigCache $sig

    function New-Ev([string]$o, [string]$i) { $e = New-Object SpyCut.Core.RawEvent; $e.ObjectName = $o; $e.ProcessName = $i; $e.AccessMask = 1; $e.TimeUtc = [datetime]::UtcNow; $e }

    It 'creates principals only for ready apps (with their app readers), accepted readers and user entries' {
        $f.PrincipalCount | Should Be 3
        $f.GetPrincipal(1).Kind | Should Be 'appReader'
        $f.GetPrincipal(1).AppId | Should Be 'chrome'
        $f.MatchProcess("$TestDrive\imp\imp.exe") | Should Be 1
        $f.TargetCount | Should Be 2
    }
    It 'allows the owner from the cached signature and alerts on others' {
        [string]$f.Evaluate((New-Ev "$ud\Default\Login Data" "$TestDrive\app\chrome.exe")).Verdict | Should Be 'Allowed'
        [string]$f.Evaluate((New-Ev "$ud\Local State" "$TestDrive\x\scanner.exe")).Verdict | Should Be 'Alert'
        [string]$f.Evaluate((New-Ev "$ud\Local State" "$TestDrive\tools\backup.exe")).Verdict | Should Be 'NeedsVerify'
    }
    It 'ignores whitelist entries for interpreters, and readers limited to folders that are not known' {
        $c = $cfg | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        $c.whitelist.user = @([pscustomobject]@{ image = "$TestDrive\ps\powershell.exe"; signers = @('Microsoft Windows'); name = 'PowerShell' })
        $c.discovery.readers = @([pscustomobject]@{ id = 'sync'; name = 'Sync'; source = 'system'; accepted = $true; signers = @('S'); folders = @(); patterns = @("$TestDrive\s\*.exe"); found = @() })
        $g = New-STFilter -Config $c -SigCache $sig
        $g.PrincipalCount | Should Be 2
        $c.discovery.readers[0].folders = @("$TestDrive\Desktop")
        $g = New-STFilter -Config $c -SigCache $sig
        $g.PrincipalCount | Should Be 3
        $g.GetPrincipal(2).Scopes.Count | Should Be 1
    }
}

Describe 'Incidents and reports' {
    Set-STInstallRootOverride (Join-Path $TestDrive 'pd\SpyCut')
    Reset-STIncidents
    function New-Item2([string]$Type, [string]$Obj, [int]$ProcessId = 4242) {
        $e = New-Object SpyCut.Core.RawEvent
        $e.ProcessId = $ProcessId; $e.ProcessName = 'X:\Users\alice\AppData\Local\Temp\a1b2.exe'; $e.ObjectName = $Obj; $e.TimeUtc = [datetime]::UtcNow
        $e.SubjectUser = 'alice'; $e.SubjectDomain = 'TESTPC'; $e.AccessMask = 1
        $d = New-Object SpyCut.Core.Decision
        $d.Target = New-Object SpyCut.Core.TargetHit; $d.Target.AppName = 'Google Chrome (TESTPC\alice)'; $d.Target.Items = (Split-Path $Obj -Leaf)
        $d.ObjectName = $Obj; $d.Image = $e.ProcessName; $d.Reason = 'process is not whitelisted for this data'
        $it = New-Object SpyCut.Core.PumpItem; $it.Type = $Type; $it.Event = $e; $it.Decision = $d; $it.Message = $d.Reason
        return $it
    }
    It 'collapses events of one process into one incident and writes both report files' {
        $a = Add-STIncidentItem -Item (New-Item2 'alert' 'X:\ud\Default\Login Data') -Mode Test
        $a.isNew | Should Be $true
        $b = Add-STIncidentItem -Item (New-Item2 'alert' 'X:\ud\Local State') -Mode Test
        $b.isNew | Should Be $false
        $b.eventCount | Should Be 2
        @($b.targets).Count | Should Be 2
        $b.verdict | Should Match 'Test mode: no action taken'
        Sync-STIncidentReports
        Test-Path "$($b.reportBase).txt" | Should Be $true
        $txt = [IO.File]::ReadAllText("$($b.reportBase).txt")
        foreach ($s in '1. VERDICT', '2. WHAT WAS TARGETED', '3. OFFENDING PROCESS', '4. TIMELINE', '5. ACTIONS TAKEN', '6. WHAT TO DO NOW', '7. COULD THIS BE A FALSE POSITIVE') { $txt | Should Match ([regex]::Escape($s)) }
        (Get-Content -Raw "$($b.reportBase).json" | ConvertFrom-Json).eventCount | Should Be 2
        $txt | Should Match 'Delete the file shown above'
    }
    It 'does not tell the user to delete a validly signed program from an admin-only folder' {
        $c = Add-STIncidentItem -Item (New-Item2 'alert' 'X:\steam\config\config.vdf' 6262) -Mode Test
        $c.process | Add-Member -NotePropertyName signedProtected -NotePropertyValue $true -Force
        $txt = Format-STIncidentText -Incident $c
        $txt | Should Not Match 'Delete the file shown above'
        $txt | Should Match 'Read section 7 first'
    }
    It 'never tells the user to delete a shared Windows program or script host (powershell.exe)' {
        $c = Add-STIncidentItem -Item (New-Item2 'alert' 'X:\ud\Default\Web Data' 6363) -Mode Test
        $c.process | Add-Member -NotePropertyName sharedImage -NotePropertyValue $true -Force
        $c.enrichment = [pscustomobject]@{ persistence = @([pscustomobject]@{ type = 'Scheduled task'; location = '\'; name = '\Evil'; command = 'powershell.exe -File X:\Users\alice\AppData\Roaming\x.ps1'; match = 'path' })
            persistenceNote = 'matched by the file on its command line'; logon = $null; sessions = @(); spawned = @(); errors = @() }
        $txt = Format-STIncidentText -Incident $c
        $txt | Should Not Match 'Delete the file shown above'
        $txt | Should Not Match 'remove them'
        $txt | Should Match 'Do NOT delete a1b2\.exe'
        $txt | Should Match 'start the file on its command line \(check them\)'
        $txt | Should Match 'Autostart scan: matched by the file on its command line'
    }
    It 'treats Windows binaries and signed script hosts as shared, an unsigned look-alike as the suspect' {
        Test-STSharedImage (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') | Should Be $true
        Test-STSharedImage 'X:\Users\alice\AppData\Local\Temp\python.exe' | Should Be $false
        Test-STSharedImage 'X:\Users\alice\AppData\Local\Programs\Python\python.exe' $true | Should Be $true
        Test-STSharedImage 'X:\Users\alice\AppData\Local\Temp\a1b2.exe' $true | Should Be $false
    }
    It 'finds the script on an interpreter command line (absolute local paths that exist only)' {
        $dir = Join-Path $TestDrive 'scripts dir'; New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $a = Join-Path $dir 'a.ps1'; $b = Join-Path $TestDrive 'b.js'
        Set-Content -LiteralPath $a -Value '#'; Set-Content -LiteralPath $b -Value '//'
        $img = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $f = @(Get-STCommandLineFiles -CommandLine "`"$img`" -NoProfile -File `"$a`" -x $b .\rel.ps1 \\server\share\c.ps1 X:\nope\d.ps1" -Image $img)
        $f.Count | Should Be 2
        $f -contains $a | Should Be $true
        $f -contains $b | Should Be $true
        @(Get-STCommandLineFiles -CommandLine "wscript.exe /script:$b" -Image $null) | Should Be $b
        # however it is quoted (F8 of the audit of 1.2): a folder with a space, a command inside a command, slashes
        $s = Join-Path (New-Item -ItemType Directory -Force -Path (Join-Path $TestDrive 'with space')).FullName 'x y.ps1'; [IO.File]::WriteAllText($s, '1')
        foreach ($c in "powershell -File:`"$s`"", "powershell -File=`"$s`"", "powershell -c `"& '$s'`"", "powershell -c `"& { . '$s' }`"", "cmd /c `"`"$s`" `"", "cmd /c `"powershell -File $b`"", "powershell -File $($b -replace '\\', '/')", "rundll32 $b,Start") {
            $hit = @(Get-STCommandLineFiles -CommandLine $c -Image $null); "$c -> $($hit -join '|')" | Should Be "$c -> $(if ($c -match 'with space') { $s } else { $b })"
        }
        foreach ($c in ('"' * 32000), ("'" + ':\' * 16000), ('"a' * 16000)) { $sw = [Diagnostics.Stopwatch]::StartNew(); [void][SpyCut.Core.Policy]::PathsOn($c); $sw.ElapsedMilliseconds | Should BeLessThan 1500 }
        @(Get-STCommandLineFiles -CommandLine $null).Count | Should Be 0
    }
    It 'rates a cross-app read as low severity without planned kill' {
        $c = Add-STIncidentItem -Item (New-Item2 'crossapp' 'X:\ud\Default\Login Data' 5151) -Mode Armed
        $c.severity | Should Be 'low'
        (@($c.actions)[0].result) | Should Match 'no kill'
    }
    It 'groups low-severity reads of one (image, app) pair across processes and watcher restarts' {
        Remove-Item -LiteralPath (Join-Path (Get-STPaths).Data 'lowseen.json') -ErrorAction SilentlyContinue
        Reset-STIncidents
        $a = Add-STIncidentItem -Item (New-Item2 'crossapp' 'X:\ud\Local State' 6001) -Mode Test
        $a.isNew | Should Be $true
        $b = Add-STIncidentItem -Item (New-Item2 'crossapp' 'X:\ud\Local State' 6002) -Mode Test
        $b.isNew | Should Be $false
        $b.id | Should Be $a.id
        $b.quiet | Should Be $true
        Sync-STIncidentReports
        Reset-STIncidents                                  # watcher restart / idle incident forgotten
        $c = Add-STIncidentItem -Item (New-Item2 'crossapp' 'X:\ud\Local State' 6003) -Mode Test
        $c.isNew | Should Be $false
        $c.id | Should Be $a.id
        $c.eventCount | Should Be 3
        @($c.events | ForEach-Object { $_.pid }) -join ',' | Should Be '6001,6002,6003'
        # another app's data is its own incident
        $d = New-Item2 'crossapp' 'X:\tg\tdata\key_datas' 6004; $d.Decision.Target.AppName = 'Telegram (TESTPC\alice)'
        (Add-STIncidentItem -Item $d -Mode Test).isNew | Should Be $true
        # a high-severity read by the same image is never folded into the low incident
        (Add-STIncidentItem -Item (New-Item2 'alert' 'X:\ud\Local State' 6002) -Mode Test).isNew | Should Be $true
    }
    It 'opens a new low-severity incident once the quiet window is over' {
        Reset-STIncidents
        $a = Add-STIncidentItem -Item (New-Item2 'crossapp' 'X:\ud\Web Data' 7001) -Mode Test
        Sync-STIncidentReports
        $p = Join-Path (Get-STPaths).Data 'lowseen.json'
        $j = Get-Content -Raw $p | ConvertFrom-Json
        foreach ($n in $j.PSObject.Properties) { $n.Value.notifiedUtc = [datetime]::UtcNow.AddHours(-25).ToString('o') }
        [IO.File]::WriteAllText($p, ($j | ConvertTo-Json -Depth 4))
        Reset-STIncidents
        $b = Add-STIncidentItem -Item (New-Item2 'crossapp' 'X:\ud\Web Data' 7002) -Mode Test
        $b.isNew | Should Be $true
        $b.id | Should Not Be $a.id
    }
    Set-STInstallRootOverride $null
}

Describe 'SACL arming (elevated, SPYCUT_E2E=1 only)' {
    It 'adds, detects and removes only its own audit ACE' -Skip:(-not $e2e) {
        $file = Join-Path $TestDrive 'armed.dat'; [IO.File]::WriteAllText($file, 'x')
        $dir = Join-Path $TestDrive 'armeddir'; New-Item -ItemType Directory $dir | Out-Null
        $t = [pscustomobject]@{ path = $file; kind = 'file'; inherit = 'none' }
        $d = [pscustomobject]@{ path = $dir; kind = 'dir'; inherit = 'files' }
        Enable-STSecurityPrivilege
        (Set-STTargetSacl $t).ok | Should Be $true
        (Set-STTargetSacl $d).ok | Should Be $true
        Test-STTargetSacl $t | Should Be $true
        Test-STTargetSacl $d | Should Be $true
        (Set-STTargetSacl $t).preexisting | Should Be $true
        # a file created later in the folder inherits the ACE
        [IO.File]::WriteAllText("$dir\new.json", 'x')
        $sec = [IO.File]::GetAccessControl("$dir\new.json", 'Audit')
        @($sec.GetAuditRules($false, $true, [Security.Principal.SecurityIdentifier])).Count | Should BeGreaterThan 0
        Remove-STTargetSacl $t | Out-Null; Remove-STTargetSacl $d | Out-Null
        Test-STTargetSacl $t | Should Be $false
        Test-STTargetSacl $d | Should Be $false
    }
}

Describe 'End to end: audit event -> pump alert (elevated, SPYCUT_E2E=1 only)' {
    It 'raises an alert within seconds when another process reads an armed file' -Skip:(-not $e2e) {
        $guid = Get-STAuditGuid FileSystem
        $prev = Get-STAuditSetting $guid
        $file = Join-Path $TestDrive 'secret.db'; [IO.File]::WriteAllText($file, 'top secret')
        $t = [pscustomobject]@{ path = $file; kind = 'file'; inherit = 'none' }
        $f = New-Object SpyCut.Core.TargetFilter
        $p = $f.AddPrincipal('app|1', 'app', 'app', 'Test App', [string[]]@('Nobody'))
        $f.AddFileTarget($file, $p, 'app|1', 'secret.db')
        $pump = New-Object SpyCut.Core.Pump($f, (Join-Path $TestDrive 'l.txt'), [Environment]::GetFolderPath('Windows'))
        try {
            Set-STAuditSetting $guid ([int]$prev -bor 1)
            Enable-STSecurityPrivilege
            (Set-STTargetSacl $t).ok | Should Be $true
            $pump.Start((New-STWatcherXPath), $false)
            Start-Sleep -Milliseconds 500
            $ps = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $child = Start-Process -FilePath $ps -ArgumentList '-NoProfile', '-Command', "[IO.File]::ReadAllText('$file') | Out-Null; Start-Sleep 3" -WindowStyle Hidden -PassThru
            $item = $null; $got = $false
            while ($sw.ElapsedMilliseconds -lt 15000 -and -not $got) {
                if ($pump.Queue.TryTake([ref]$item, 200) -and $item.Type -eq 'alert' -and $item.Event.ObjectName -like '*secret.db') { $got = $true }
            }
            $got | Should Be $true
            $item.Event.ProcessId | Should Be $child.Id
            Write-Host ("      read->alert (incl. process start-up): {0} ms; event->queue: {1:N0} ms" -f $sw.ElapsedMilliseconds, ($item.QueuedUtc - $item.Event.TimeUtc).TotalMilliseconds)
        } finally {
            $pump.Dispose()
            try { Remove-STTargetSacl $t | Out-Null } catch { }
            Set-STAuditSetting $guid ([int]$prev)
        }
    }
}
