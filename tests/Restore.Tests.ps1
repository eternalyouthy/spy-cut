# Milestone 4: Restore UI logic and the Restore shortcut, on synthetic data in $TestDrive.
# Nothing here needs elevation, touches the firewall, writes to a real Desktop or shows a window.
$repo = Split-Path -Parent $PSScriptRoot
foreach ($m in 'Common', 'Discovery', 'Engine', 'Lockdown', 'Restore') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
Import-STCore
$sidA = 'S-1-5-21-1111111111-2222222222-3333333333-1001'

function New-File([string]$Path, [string]$Content = 'x') {
    $d = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    [IO.File]::WriteAllText($Path, $Content)
}

Describe 'Restore.ps1 source' {
    $files = 'Restore.ps1', 'Restore.psm1', 'RestoreActions.psm1', 'RestoreWindow.psm1', 'ReviewDialog.psm1' | ForEach-Object { Join-Path $repo "src\$_" }
    It 'parses without errors and is pure ASCII' {
        foreach ($file in $files) {
            $errs = $null
            [void][Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$errs)
            @($errs).Count | Should Be 0
            @([IO.File]::ReadAllBytes($file) | Where-Object { $_ -gt 127 }).Count | Should Be 0
        }
    }
    It 'never evaluates report or state content as code' {
        foreach ($file in $files) { (Get-Content -LiteralPath $file -Raw) -match 'Invoke-Expression|\biex\b|ScriptBlock\]::Create' | Should Be $false }
    }
    It 'builds XAML only from files next to it' {
        foreach ($file in $files) {
            foreach ($l in (Get-Content -LiteralPath $file | Where-Object { $_ -match 'XamlReader' })) { $l -match "XamlReader\]::Parse\(\[IO\.File\]::ReadAllText\(\(Join-Path \`$PSScriptRoot '\w+\.xaml'\)\)\)" | Should Be $true }
        }
    }
    It 'names the emergency script when the window cannot be shown' {
        $s = Get-Content -LiteralPath $files[0] -Raw
        $s.IndexOf('New-STRestoreWindow') | Should BeLessThan $s.IndexOf('could not show its window')
        $s | Should Match 'could not show its window[^\r\n]+run`n\$emergency'
        $s | Should Match "'RunAs|-Verb RunAs"; $s | Should Match 'Global\\SpyCut\.RestoreUI'; $s | Should Match 'ExpectedSha256 \$cfg\.core\.sha256'
    }
}
Describe 'Uninstall and the open window' {
    It 'ends the window of this install and no other PowerShell' {
        Set-STInstallRootOverride (Join-Path $TestDrive 'win\SpyCut')
        $mine = $other = $null
        try {
            $f = (Get-STRestoreCommand).Script; New-File $f 'Start-Sleep 60'; $o = Join-Path $TestDrive 'win\other.ps1'; New-File $o 'Start-Sleep 60'
            $mine = Start-Process powershell.exe -WindowStyle Hidden -PassThru -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$f`""
            $other = Start-Process powershell.exe -WindowStyle Hidden -PassThru -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$o`""
            Stop-STRestoreWindow -WaitMs 500 | Should Be 1
            $mine.HasExited | Should Be $true; $other.HasExited | Should Be $false
            Stop-STRestoreWindow -WaitMs 500 | Should Be 0
        } finally {
            foreach ($p in $mine, $other) { if ($p -and -not $p.HasExited) { $p.Kill() } }
            Set-STInstallRootOverride $null
        }
    }
}

Describe 'Shortcut name' {
    It 'is two different words plus two digits' {
        $rnd = New-Object Random 42
        for ($i = 0; $i -lt 200; $i++) {
            $n = New-STShortcutName -Random $rnd
            Test-STShortcutName $n | Should Be $true
            $w = $n.Split(' ')
            $w[0] | Should Not Be $w[1]
        }
    }
    It 'uses the system RNG by default and varies' {
        $names = 1..20 | ForEach-Object { New-STShortcutName }
        @($names | Select-Object -Unique).Count | Should BeGreaterThan 10
    }
    It 'rejects names that could escape the Desktop folder' {
        Test-STShortcutName '..\evil 12' | Should Be $false
        Test-STShortcutName 'Maple Harbor 4' | Should Be $false
        Test-STShortcutName '' | Should Be $false
    }
    It 'accepts the plain default name "SpyCut" and nothing like it' {
        Get-STDefaultShortcutName | Should Be 'SpyCut'
        Test-STShortcutName 'SpyCut' | Should Be $true
        Test-STShortcutName 'SpyCut2' | Should Be $false
        Test-STShortcutName 'SpyCut\..\x' | Should Be $false
    }
}

Describe 'Shortcut install never replaces a file of the user''s own' {
    Set-STInstallRootOverride (Join-Path $TestDrive 'pd\SpyCut')
    New-Item -ItemType Directory -Path (Join-Path $TestDrive 'pd\SpyCut\data') -Force | Out-Null
    $desk = Join-Path $TestDrive 'DeskOwn'; New-Item -ItemType Directory -Path $desk -Force | Out-Null
    $mine = Join-Path $desk 'SpyCut.lnk'
    $tg = @([pscustomobject]@{ userSid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; user = 'TESTPC\alice'; path = $mine; skip = $null })
    It 'skips the Desktop that already has a different SpyCut.lnk, and writes where there is none' {
        $sh = New-Object -ComObject WScript.Shell; $l = $sh.CreateShortcut($mine); $l.TargetPath = "$env:SystemRoot\notepad.exe"; $l.Save()
        $r = @(Install-STRestoreShortcuts -Name 'SpyCut' -Targets $tg)
        $r[0].ok | Should Be $false
        $r[0].error | Should Match 'already there'
        Test-STOurShortcut $mine | Should Be $false
        Remove-Item -LiteralPath $mine
        $r = @(Install-STRestoreShortcuts -Name 'SpyCut' -Targets $tg)
        $r[0].ok | Should Be $true
        Test-STOurShortcut $mine | Should Be $true
    }
    It 'an update leaves a shortcut that is right alone, and repairs one that is not' {
        $old = [datetime]'2020-01-02T03:04:05Z'
        [IO.File]::SetLastWriteTimeUtc($mine, $old)
        $r = @(Install-STRestoreShortcuts -Name 'SpyCut' -Targets $tg)
        $r[0].ok | Should Be $true; $r[0].kept | Should Be $true; $r[0].path | Should Be $mine      # still recorded, so uninstall finds it
        [IO.File]::GetLastWriteTimeUtc($mine) | Should Be $old.ToUniversalTime()
        # no longer asks for administrator rights
        $b = [IO.File]::ReadAllBytes($mine); $b[0x15] = $b[0x15] -band 0xDF; [IO.File]::WriteAllBytes($mine, $b)
        $r = @(Install-STRestoreShortcuts -Name 'SpyCut' -Targets $tg)
        $r[0].ok | Should Be $true; $r[0].kept | Should Be $false
        Test-STLinkRunAsFlag ([IO.File]::ReadAllBytes($mine)) | Should Be $true
        # starts something else first
        $sh = New-Object -ComObject WScript.Shell; $l = $sh.CreateShortcut($mine); $good = $l.TargetPath; $l.TargetPath = "$env:SystemRoot\notepad.exe"; $l.Save()
        (@(Install-STRestoreShortcuts -Name 'SpyCut' -Targets $tg))[0].kept | Should Be $false
        $sh.CreateShortcut($mine).TargetPath | Should Be $good
        @(Get-ChildItem (Join-Path $TestDrive 'pd\SpyCut\data') -Filter '*.lnk').Count | Should Be 0
    }
    It 'creates the report folder and a "SpyCut reports" shortcut to it, and removes only its own' {
        $sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
        $lnk = Join-Path $desk 'SpyCut reports.lnk'
        $dir = Get-STUserReportDir $sid
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        try {
        $r = @(Install-STReportShortcuts -Targets @([pscustomobject]@{ userSid = $sid; user = 'TESTPC\alice'; path = $lnk; skip = $null }))
        $r[0].ok | Should Be $true
        [IO.Directory]::Exists($dir) | Should Be $true
        Test-STOurReportsShortcut $lnk | Should Be $true
        Test-STOurShortcut $lnk | Should Be $false                                              # not mistaken for the Restore shortcut
        $sh = New-Object -ComObject WScript.Shell
        $sh.CreateShortcut($lnk).TargetPath | Should Be $dir
        $r[0].kept | Should Be $false
        Test-STSameLink -Path $lnk -Bytes (New-STFolderLinkBytes -Folder $dir) | Should Be $true       # an update leaves it alone
        Test-STSameLink -Path $lnk -Bytes (New-STFolderLinkBytes -Folder $desk) | Should Be $false
        # a different file of that name stays
        $other = Join-Path $desk 'x\SpyCut reports.lnk'; New-Item -ItemType Directory -Force (Split-Path $other) | Out-Null
        $l = $sh.CreateShortcut($other); $l.TargetPath = "$env:SystemRoot\notepad.exe"; $l.Save()
        $r = @(Install-STReportShortcuts -Targets @([pscustomobject]@{ userSid = $sid; user = 'TESTPC\alice'; path = $other; skip = $null }))
        $r[0].ok | Should Be $false
        # -Targets @(): without it the real Desktops of this PC are searched, and the shortcut of an installed SpyCut is deleted
        @(Remove-STReportShortcuts -Records @([pscustomobject]@{ path = $lnk }, [pscustomobject]@{ path = $other }) -Targets @()).Count | Should Be 1
        Test-Path -LiteralPath $lnk | Should Be $false
        Test-Path -LiteralPath $other | Should Be $true
        } finally { if ([IO.Directory]::Exists($dir)) { & icacls.exe $dir /grant "*${me}:(OI)(CI)F" | Out-Null } }      # TestDrive cleanup
    }
    Set-STInstallRootOverride $null
}

Describe 'Unit tests stay away from the real Desktops' {
    It 'no test calls a shortcut function that searches the user profiles by default' {
        $bad = @()
        foreach ($f in Get-ChildItem (Join-Path $repo 'tests') -Filter '*.Tests.ps1') {
            $ast = [Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            foreach ($c in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true)) {
                $n = $c.GetCommandName(); $p = @($c.CommandElements | Where-Object { $_ -is [Management.Automation.Language.CommandParameterAst] } | ForEach-Object { $_.ParameterName })
                if ($n -in 'Remove-STReportShortcuts', 'Install-STReportShortcuts', 'Install-STRestoreShortcuts' -and $p -notcontains 'Targets') { $bad += "$($f.Name):$($c.Extent.StartLineNumber) $n" }
                if ($n -eq 'Remove-STRestoreShortcuts' -and $p -contains 'Name') { $bad += "$($f.Name):$($c.Extent.StartLineNumber) $n -Name" }
                if ($n -eq 'Get-STShortcutTargets') { $bad += "$($f.Name):$($c.Extent.StartLineNumber) $n" }
            }
        }
        $bad -join '; ' | Should BeNullOrEmpty
    }
}

Describe 'Shortcut file' {
    Set-STInstallRootOverride (Join-Path $TestDrive 'pd\SpyCut')
    New-Item -ItemType Directory -Path (Join-Path $TestDrive 'pd\SpyCut\data') -Force | Out-Null
    It 'sets the run-as-administrator flag in the link header' {
        $b = New-Object byte[] 0x60; [BitConverter]::GetBytes([uint32]0x4C).CopyTo($b, 0)
        Test-STLinkRunAsFlag $b | Should Be $false
        $b = Set-STLinkRunAsFlag $b
        Test-STLinkRunAsFlag $b | Should Be $true
        { Set-STLinkRunAsFlag ([byte[]](1, 2, 3)) } | Should Throw
    }
    It 'builds an elevated link to the installed Restore.ps1 and recognizes only its own links' {
        $bytes = New-STRestoreLinkBytes
        Test-STLinkRunAsFlag $bytes | Should Be $true
        @(Get-ChildItem (Join-Path $TestDrive 'pd\SpyCut\data') -Filter '*.lnk').Count | Should Be 0     # temp file removed
        $desk = Join-Path $TestDrive 'Desktop'; New-Item -ItemType Directory -Path $desk -Force | Out-Null
        $lnk = Join-Path $desk 'Maple Harbor 47.lnk'
        Write-STShortcutFile -Path $lnk -Bytes $bytes | Should BeNullOrEmpty
        Test-STOurShortcut $lnk | Should Be $true
        Write-STShortcutFile -Path $lnk -Bytes $bytes | Should BeNullOrEmpty                           # replaces its own plain file
        $other = Join-Path $desk 'Other.lnk'
        $sh = New-Object -ComObject WScript.Shell; $l = $sh.CreateShortcut($other); $l.TargetPath = "$env:SystemRoot\notepad.exe"; $l.Save()
        Test-STOurShortcut $other | Should Be $false
        @(Remove-STRestoreShortcuts -Records @([pscustomobject]@{ path = $lnk }, [pscustomobject]@{ path = $other })).Count | Should Be 1
        Test-Path -LiteralPath $lnk | Should Be $false
        Test-Path -LiteralPath $other | Should Be $true
    }
    It 'writes and deletes through the open folder, and never through a link' {
        $F = [SpyCut.Core.FolderFile]; $d = Join-Path $TestDrive 'ff'; $away = Join-Path $TestDrive 'ff-away'; foreach ($x in $d, $away) { [void][IO.Directory]::CreateDirectory($x) }
        $b = [byte[]](1, 2, 3)
        $F::Write($d, 'a b.lnk', $b, $false) | Should BeNullOrEmpty
        ([IO.File]::ReadAllBytes("$d\a b.lnk") -join ',') | Should Be '1,2,3'
        $F::Write($d, 'a b.lnk', $b, $false) | Should Match 'already exists'
        $F::Write($d, 'A B.LNK', [byte[]](9), $true) | Should BeNullOrEmpty
        ([IO.File]::ReadAllBytes("$d\a b.lnk") -join ',') | Should Be '9'
        foreach ($n in '..\ff-away\x', '..', '.', '', 'x:y', 'a/b') { $F::Write($d, $n, $b, $true) | Should Match 'plain file name'; $F::Delete($d, $n) | Should Match 'plain file name' }
        @([IO.Directory]::GetFileSystemEntries($away)).Count | Should Be 0
        # the folder itself is a junction
        $j = Join-Path $TestDrive 'ff-link'; $null = & cmd.exe /c mklink /J "$j" "$away"
        [IO.File]::WriteAllText("$away\keep.lnk", 'x')
        try { $F::Write($j, 'x.lnk', $b, $true) | Should Not BeNullOrEmpty; $F::Delete($j, 'keep.lnk') | Should Not BeNullOrEmpty } finally { [IO.Directory]::Delete($j, $false) }
        (@([IO.Directory]::GetFiles($away) | ForEach-Object { Split-Path -Leaf $_ }) -join ',') | Should Be 'keep.lnk'
        # a link with the name of the shortcut; a junction, because a symbolic link needs administrator rights
        $null = & cmd.exe /c mklink /J "$d\s.lnk" "$away"
        try { $F::Write($d, 's.lnk', $b, $true) | Should Not BeNullOrEmpty; $F::Delete($d, 's.lnk') | Should Not BeNullOrEmpty; [IO.File]::Exists("$away\keep.lnk") | Should Be $true } finally { [IO.Directory]::Delete("$d\s.lnk", $false) }
        $F::Delete($d, 'a b.lnk') | Should BeNullOrEmpty
        $F::Delete($d, 'a b.lnk') | Should Not BeNullOrEmpty                                    # not there
        [IO.File]::Exists("$d\a b.lnk") | Should Be $false
    }
    It 'adds a missing shortcut for a logged-on user and leaves an existing one alone' {
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $desk = Join-Path $TestDrive 'Desktop2'; New-Item -ItemType Directory -Path $desk -Force | Out-Null
        $sess = @([pscustomobject]@{ SessionId = -1; UserSid = $me; User = 'TESTPC\alice'; Desktop = $desk }, [pscustomobject]@{ SessionId = -1; UserSid = $me; User = 'dup'; Desktop = $desk })
        $r = @(Sync-STRestoreShortcutsForSessions -Name 'Cedar River 12' -Sessions $sess)
        $r.Count | Should Be 1
        $r[0].ok | Should Be $true
        Test-STOurShortcut (Join-Path $desk 'Cedar River 12.lnk') | Should Be $true
        @(Sync-STRestoreShortcutsForSessions -Name 'Cedar River 12' -Sessions $sess).Count | Should Be 0
        @(Sync-STRestoreShortcutsForSessions -Name '..\x' -Sessions $sess).Count | Should Be 0
    }
    It 'runs Windows PowerShell with the script in the protected install folder' {
        $c = Get-STRestoreCommand
        $c.Target | Should Match 'WindowsPowerShell\\v1\.0\\powershell\.exe$'
        $c.Arguments | Should Match ([regex]::Escape((Join-Path $TestDrive 'pd\SpyCut\app\src\Restore.ps1')))
        $c.Arguments | Should Match '-STA'
    }
    Set-STInstallRootOverride $null
}

Describe 'Alert history and quarantine list' {
    $rep = Join-Path $TestDrive 'reports'
    New-File "$rep\SpyCut_ALERT_20261201-100000.json" (@{ firstUtc = '2026-12-01T09:00:00Z'; severity = 'high'; mode = 'Armed'; kind = 'alert'
        verdict = 'Unsigned process C:\Users\<user>\AppData\Local\Temp\a.exe read Chrome passwords'; response = @{ armed = $true }
        process = @{ image = 'C:\Users\<user>\AppData\Local\Temp\a.exe'; signature = 'NotSigned'; sha256 = 'AB' } } | ConvertTo-Json -Depth 5)
    New-File "$rep\SpyCut_ALERT_20261201-100000.txt" 'report'
    New-File "$rep\SpyCut_ALERT_20261201-110000.json" '{ not json'
    New-File "$rep\SpyCut_EMERGENCY_RESTORE_20261201-120000.txt" 'other'
    It 'lists alert reports newest first, keeps unreadable ones visible' {
        $h = @(Get-STAlertHistory -ReportsDir $rep)
        $h.Count | Should Be 2
        $h[0].id | Should Be 'SpyCut_ALERT_20261201-110000'
        $h[0].error | Should Match 'unreadable'
        $h[1].severity | Should Be 'high'
        $h[1].armed | Should Be $true
        $h[1].txt | Should Be "$rep\SpyCut_ALERT_20261201-100000.txt"
    }
    It 'lists tamper / health alerts (a .txt without a .json)' {
        $r2 = Join-Path $TestDrive 'reports2'
        New-File "$r2\SpyCut_ALERT_20261201-100000.json" '{ "severity": "high" }'; New-File "$r2\SpyCut_ALERT_20261201-100000.txt" 'report'
        New-File "$r2\SpyCut_ALERT_20261201-103000.txt" "SpyCut ALERT  (tamper / health)`r`n=====`r`n`r`nFile System auditing was turned off.`r`n"
        $h = @(Get-STAlertHistory -ReportsDir $r2)
        $h.Count | Should Be 2
        $h[0].kind | Should Be 'tamper'; $h[0].verdict | Should Be 'File System auditing was turned off.'
        $h[0].image | Should BeNullOrEmpty; $h[0].txt | Should Match '103000\.txt$'
        $h[1].kind | Should Not Be 'tamper'
    }
    It 'finds a report whose .json is just being replaced' {
        $r3 = Join-Path $TestDrive 'reports3'
        New-File "$r3\SpyCut_ALERT_20261201-100000.txt" 'report'
        New-File "$r3\SpyCut_ALERT_20261201-100000.json.tmp" '{ "severity": "high", "process": { "image": "X:\\a.exe" } }'
        $ps = [PowerShell]::Create()
        try {
            [void]$ps.AddScript({ param($p) Start-Sleep -Milliseconds 60; [IO.File]::Move("$p.tmp", $p) }).AddArgument("$r3\SpyCut_ALERT_20261201-100000.json")
            $a = $ps.BeginInvoke()
            $h = @(Get-STAlertHistory -ReportsDir $r3)
            [void]$ps.EndInvoke($a)
        } finally { $ps.Dispose() }
        $h.Count | Should Be 1; $h[0].kind | Should Not Be 'tamper'; $h[0].image | Should Be 'X:\a.exe'
    }
    It 'goes by when a report was made, not by the local time in its name' {
        $r4 = Join-Path $TestDrive 'reports4'
        foreach ($x in @('SpyCut_ALERT_20261025-025900', '2026-10-25T00:59:00Z'), @('SpyCut_ALERT_20261025-020100', '2026-10-25T01:01:00Z')) {          # the clock was set back in between
            foreach ($t in 'txt', 'json') { New-File "$r4\$($x[0]).$t" '{ "severity": "high" }'; [IO.File]::SetCreationTimeUtc("$r4\$($x[0]).$t", [datetime]::Parse($x[1]).ToUniversalTime()) }
        }
        @(Get-STAlertHistory -ReportsDir $r4)[0].id | Should Be 'SpyCut_ALERT_20261025-020100'
        Get-STNewestReportFile $r4 | Should Be "$r4\SpyCut_ALERT_20261025-020100.txt"
        Get-STNewestReportFile "$r4\none" | Should BeNullOrEmpty
    }
    It 'cleans untrusted text for display' {
        ConvertTo-STDisplayText "a$([char]0x202E)b$([char]0x200B)c$([char]0x2028)d$([char]0x85)e" | Should Be 'a?b?c?d?e'
        ConvertTo-STDisplayText "a`0b$([char]27)[31mc`r`nd" | Should Be "a?b?[31mc`r`nd"
        (ConvertTo-STDisplayText ('x' * 50) -Max 10).Length | Should Be 16
    }
    It 'lists the latest record per file and skips restored files' {
        $qd = Join-Path $TestDrive 'q'; New-File "$qd\AA.bin"
        $state = [pscustomobject]@{ quarantine = @(
            [pscustomobject]@{ status = 'quarantined'; originalPath = 'C:\Users\<user>\x.exe'; sha256 = 'AA'; quarantinePath = "$qd\AA.bin" },
            [pscustomobject]@{ status = 'quarantined'; originalPath = 'C:\Users\<user>\y.exe'; sha256 = 'BB'; quarantinePath = "$qd\BB.bin" },
            [pscustomobject]@{ status = 'restored'; originalPath = 'C:\Users\<user>\y.exe'; sha256 = 'BB'; quarantinePath = "$qd\BB.bin" },
            [pscustomobject]@{ status = 'locked'; originalPath = 'C:\Users\<user>\z.exe'; sha256 = 'CC'; quarantinePath = "$TestDrive\elsewhere\CC.bin" }) }
        $l = @(Get-STQuarantineList -State $state -QuarantineDir $qd)
        $l.Count | Should Be 2
        ($l | Where-Object { $_.sha256 -eq 'AA' }).inQuarantine | Should Be $true
        ($l | Where-Object { $_.sha256 -eq 'CC' }).inQuarantine | Should Be $false     # outside the quarantine folder: never trusted
        @(Get-STQuarantineList -State $null -QuarantineDir $qd).Count | Should Be 0
    }
}

Describe 'False-positive rules' {
    It 'whitelists a validly signed image by signer; asks for the word only in a user-writable folder' {
        $p = Get-STFalsePositivePolicy -SigStatus Valid -Signer 'Contoso Ltd' -UserWritable $false
        $p.Allowed | Should Be $true; $p.Method | Should Be 'signer'; $p.NeedsConfirmation | Should Be $false
        $p = Get-STFalsePositivePolicy -SigStatus Valid -Signer 'Contoso Ltd' -UserWritable $true
        $p.NeedsConfirmation | Should Be $true; $p.Warning | Should Match 'Contoso'
    }
    It 'pins an unsigned image and always asks for the word' {
        $p = Get-STFalsePositivePolicy -SigStatus NotSigned -UserWritable $true
        $p.Allowed | Should Be $true; $p.Method | Should Be 'pin'; $p.NeedsConfirmation | Should Be $true
        $p.Warning | Should Match 'NOT signed'
    }
    It 'refuses invalid / unverifiable signatures and missing files' {
        (Get-STFalsePositivePolicy -SigStatus Invalid -Signer 'X' -UserWritable $true).Allowed | Should Be $false
        (Get-STFalsePositivePolicy -SigStatus Error -UserWritable $false).Allowed | Should Be $false
        (Get-STFalsePositivePolicy -SigStatus Valid -Signer $null -UserWritable $false).Allowed | Should Be $false
        (Get-STFalsePositivePolicy -SigStatus Valid -Signer 'X' -UserWritable $false -FileMissing $true).Allowed | Should Be $false
    }
    It 'refuses interpreters, LOLBins and copy tools whatever their signature, also renamed' {
        $p = Get-STFalsePositivePolicy -SigStatus Valid -Signer 'Microsoft Windows' -UserWritable $false -RunsAnything $true
        $p.Allowed | Should Be $false; $p.Reason | Should Match 'does whatever it is told'
        foreach ($n in 'powershell.exe', 'pwsh.exe', 'python.exe', 'rundll32.exe', 'esentutl.exe', 'robocopy.exe', 'curl.exe') { Test-STRunsAnything -Image "$TestDrive\none\$n" | Should Be $true }
        foreach ($n in 'python3.12.exe', 'pythonw3.13t.exe', 'pypy3.exe', 'scp.exe', 'rclone.exe', '7z.exe', 'git.exe') { Test-STRunsAnything -Image "$TestDrive\none\$n" | Should Be $true }
        foreach ($n in 'pythonista.exe', 'python-backup.exe', '7zbackup.exe') { Test-STRunsAnything -Image "$TestDrive\none\$n" | Should Be $false }
        Test-STRunsAnything -Image "$TestDrive\none\backup.exe" | Should Be $false
        $ps = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
        Test-STRunsAnything -Image "$TestDrive\none\backup.exe" -File $ps | Should Be $true
        { Add-STFalsePositiveWhitelist -Image $ps -Confirmed } | Should Throw 'not whitelisted'
    }
    It 'always asks for the word when the file changed since the alert' {
        $p = Get-STFalsePositivePolicy -SigStatus Valid -Signer 'Contoso Ltd' -UserWritable $false -Changed $true
        $p.Allowed | Should Be $true; $p.NeedsConfirmation | Should Be $true; $p.Warning | Should Match 'CHANGED'
    }
    It 'accepts only the exact confirmation word' {
        Test-STConfirmationWord (Get-STConfirmWord) | Should Be $true
        Test-STConfirmationWord "  $(Get-STConfirmWord) " | Should Be $true
        Test-STConfirmationWord (Get-STConfirmWord).ToLowerInvariant() | Should Be $false
        Test-STConfirmationWord '' | Should Be $false
    }
    It 'builds whitelist entries and replaces an entry for the same image' {
        { New-STUserWhitelistEntry -Image 'C:\a.exe' -Method signer } | Should Throw
        { New-STUserWhitelistEntry -Image 'C:\a.exe' -Method pin } | Should Throw
        $e1 = New-STUserWhitelistEntry -Image 'C:\Tools\a.exe' -Method signer -Signer 'Contoso Ltd'
        @($e1.signers) | Should Be @('Contoso Ltd'); $e1.pin | Should BeNullOrEmpty
        $e2 = New-STUserWhitelistEntry -Image 'C:\tools\A.EXE' -Method pin -LastWriteTicks 5 -Length 10 -Sha256 'AB'
        @($e2.signers).Count | Should Be 0; $e2.pin.length | Should Be 10
        $cfg = [pscustomobject]@{ whitelist = [pscustomobject]@{ acceptedReaders = @('x'); user = @([pscustomobject]@{ image = 'C:\Other.exe' }) } }
        [void](Add-STUserWhitelistEntry -Config $cfg -Entry $e1)
        [void](Add-STUserWhitelistEntry -Config $cfg -Entry $e2)
        @($cfg.whitelist.user).Count | Should Be 2
        @($cfg.whitelist.user)[1].pin.sha256 | Should Be 'AB'
        @($cfg.whitelist.acceptedReaders) | Should Be @('x')
        $bare = [pscustomobject]@{ mode = 'Test' }
        @((Add-STUserWhitelistEntry -Config $bare -Entry $e1).whitelist.user).Count | Should Be 1
    }
    It 'the watcher filter trusts a pinned entry from config.json' {
        $img = "$TestDrive\tools\mytool.exe"; New-File $img 'tool'; $fi = New-Object IO.FileInfo $img
        $login = "$TestDrive\ud\Default\Login Data"; New-File $login
        $e = New-STUserWhitelistEntry -Image $fi.FullName -Method pin -LastWriteTicks $fi.LastWriteTimeUtc.Ticks -Length $fi.Length
        $cfg = [pscustomobject]@{ discovery = [pscustomobject]@{ apps = @(); readers = @() }; whitelist = [pscustomobject]@{ acceptedReaders = @(); user = @($e) } }
        $cfg = $cfg | ConvertTo-Json -Depth 8 | ConvertFrom-Json        # as read back from config.json
        $sig = @{ $fi.FullName.ToLowerInvariant() = [pscustomobject]@{ path = $fi.FullName; lastWriteTicks = $fi.LastWriteTimeUtc.Ticks; length = $fi.Length; status = 'NotSigned'; signer = $null; userWritable = $true; stamp = [SpyCut.Core.FileStamp]::Get($fi.FullName) } }
        $f = New-STFilter -Config $cfg -SigCache $sig
        $f.AddFileTarget($login, 0, 'user:0', 'Login Data')
        $ev = New-Object SpyCut.Core.RawEvent
        $ev.EventId = 4663; $ev.ObjectName = $login; $ev.ProcessName = $fi.FullName; $ev.AccessMask = 1; $ev.TimeUtc = [datetime]::UtcNow
        [string]$f.Evaluate($ev).Verdict | Should Be 'Allowed'
    }
}

Describe 'state.json transitions' {
    It 'marks the lockdown ended (D19 fields) and clears the hotlist' {
        $s = [pscustomobject]@{ lockdown = [pscustomobject]@{ active = $true; startedUtc = 'x'; rules = @('SpyCut block outbound') }; hotlist = @([pscustomobject]@{ image = 'C:\a.exe' }) }
        Set-STStateRestored -State $s -Utc '2026-12-01T10:00:00Z' | Should Be $true
        $s.lockdown.active | Should Be $false
        $s.lockdown.endedUtc | Should Be '2026-12-01T10:00:00Z'
        $s.lockdown.endedBy | Should Be 'restore-ui'
        @($s.hotlist).Count | Should Be 0
        $s.lockdown.rules | Should Be 'SpyCut block outbound'                 # the record stays for history
        Set-STStateRestored -State ([pscustomobject]@{ armed = @() }) | Should Be $false
    }
    It 'uses the same fields as emergency-restore' {
        . (Join-Path $repo 'emergency-restore.ps1')
        $a = [pscustomobject]@{ lockdown = [pscustomobject]@{ active = $true }; hotlist = @(1) }
        $b = [pscustomobject]@{ lockdown = [pscustomobject]@{ active = $true }; hotlist = @(1) }
        [void](Set-ERStateRestored -State $a -Utc 'u'); [void](Set-STStateRestored -State $b -Utc 'u')
        ($a.lockdown.PSObject.Properties.Name -join ',') | Should Be ($b.lockdown.PSObject.Properties.Name -join ',')
        $a.lockdown.endedBy | Should Be 'emergency-restore'
    }
    It 'marks quarantine records of one file as restored' {
        $s = [pscustomobject]@{ quarantine = @([pscustomobject]@{ originalPath = 'C:\T\a.exe'; sha256 = 'AA'; status = 'quarantined' },
                                               [pscustomobject]@{ originalPath = 'c:\t\A.exe'; sha256 = 'AA'; status = 'locked' },
                                               [pscustomobject]@{ originalPath = 'C:\T\a.exe'; sha256 = 'BB'; status = 'quarantined' }) }
        Set-STQuarantineRecordRestored -State $s -OriginalPath 'C:\T\a.exe' -Sha256 'AA' | Should Be 2
        @($s.quarantine | Where-Object { $_.status -eq 'restored' }).Count | Should Be 2
    }
    It 'keeps a bounded decision history' {
        $s = [pscustomobject]@{}
        1..205 | ForEach-Object { Add-STRestoreDecision -State $s -Decision ([pscustomobject]@{ n = $_ }) }
        @($s.decisions).Count | Should Be 200
        @($s.decisions)[-1].n | Should Be 205
    }
}

Describe 'Report decisions' {
    Set-STInstallRootOverride (Join-Path $TestDrive 'pd\SpyCut')
    $rep = Join-Path $TestDrive 'pd\SpyCut\reports'
    New-File "$rep\SpyCut_ALERT_20261201-100000.txt" "report`r`n"
    New-File "$rep\SpyCut_ALERT_20261201-100000.json" '{ "id": "SpyCut_ALERT_20261201-100000" }'
    It 'appends the decision to the TXT and JSON report' {
        $d = New-STRestoreDecision -Action 'keep offline' -IncidentId 'SpyCut_ALERT_20261201-100000' -Details @('user chose to stay offline') -User 'TESTPC\alice'
        Add-STReportDecision -IncidentId $d.incidentId -Decision $d -ReportsDir $rep | Should BeNullOrEmpty
        $t = [IO.File]::ReadAllText("$rep\SpyCut_ALERT_20261201-100000.txt")
        $t | Should Match 'DECISION \(Restore window\)'
        $t | Should Match 'keep offline'
        (Get-Content -Raw "$rep\SpyCut_ALERT_20261201-100000.json" | ConvertFrom-Json).restoreDecisions[0].by | Should Be 'TESTPC\alice'
    }
    It 'refuses ids that are not alert report names' {
        Add-STReportDecision -IncidentId '..\..\x' -Decision ([pscustomobject]@{}) -ReportsDir $rep | Should Match 'not an alert'
    }
    Set-STInstallRootOverride $null
}

Describe 'Restore from quarantine' {
    $qd = Join-Path $TestDrive 'q'
    $qroot = 'C:\ProgramData\SpyCut\quarantine'
    It 'cancels only the matching delayed move' {
        $e = [string[]]@('\??\C:\Users\<user>\a.exe', '!\??\C:\ProgramData\SpyCut\quarantine\AA.bin', '\??\C:\tmp\other', '')
        $r = Remove-STPendingRenamePair -Entries $e -Source 'c:\users\<user>\A.exe' -DestUnder $qroot
        $r.Removed | Should Be 1
        @($r.Entries).Count | Should Be 2
        ($r.Entries -join '|') | Should Be '\??\C:\tmp\other|'
    }
    It 'understands the "*1" source prefix of newer Windows builds and removes every pair of the file' {
        $e = [string[]]@('*1\??\C:\Users\<user>\a.exe', '!\??\C:\ProgramData\SpyCut\quarantine\AA.bin',
                         '\??\C:\tmp\other', '',
                         '*1\??\C:\Users\<user>\a.exe', '!\??\C:\ProgramData\SpyCut\quarantine\AA.bin')
        $r = Remove-STPendingRenamePair -Entries $e -Source 'C:\Users\<user>\a.exe' -DestUnder $qroot
        $r.Removed | Should Be 2
        ($r.Entries -join '|') | Should Be '\??\C:\tmp\other|'
    }
    It "leaves another program's operation on the same file alone (destination not in the quarantine)" {
        $e = [string[]]@('\??\C:\Users\<user>\a.exe', '', '\??\C:\Users\<user>\a.exe', '!\??\C:\Other\a.exe')
        $r = Remove-STPendingRenamePair -Entries $e -Source 'C:\Users\<user>\a.exe' -DestUnder $qroot
        $r.Removed | Should Be 0
        @($r.Entries).Count | Should Be 4
    }
    It 'refuses a list it cannot parse instead of shifting the pairs' {
        $odd = Remove-STPendingRenamePair -Entries ([string[]]@('\??\C:\a', '', '\??\C:\b')) -Source 'C:\a' -DestUnder $qroot
        $odd.Error | Should Match 'odd'
        $odd.Removed | Should Be 0
        $bad = Remove-STPendingRenamePair -Entries ([string[]]@('?C:\weird', '', '\??\C:\Users\<user>\a.exe', '!\??\C:\ProgramData\SpyCut\quarantine\AA.bin')) -Source 'C:\Users\<user>\a.exe' -DestUnder $qroot
        $bad.Error | Should Match 'unknown format'
        $bad.Removed | Should Be 0
        @($bad.Entries).Count | Should Be 4
    }
    It 'refuses unsafe or impossible plans' {
        (Get-STQuarantineRestorePlan -Record ([pscustomobject]@{ originalPath = 'relative\a.exe' }) -QuarantineDir $qd).Ok | Should Be $false
        (Get-STQuarantineRestorePlan -Record ([pscustomobject]@{ originalPath = 'C:\a\..\b.exe' }) -QuarantineDir $qd).Ok | Should Be $false
        $p = Get-STQuarantineRestorePlan -Record ([pscustomobject]@{ originalPath = "$TestDrive\a.exe"; quarantinePath = "$TestDrive\notq\x.bin" }) -QuarantineDir $qd
        $p.Ok | Should Be $false; $p.Problems[0] | Should Match 'outside'
        $p = Get-STQuarantineRestorePlan -Record ([pscustomobject]@{ originalPath = "$TestDrive\a.exe"; quarantinePath = "$qd\none.bin"; status = 'quarantined' }) -QuarantineDir $qd
        $p.Ok | Should Be $false; $p.Problems[0] | Should Match 'missing'
    }
    It 'moves the file back with its permissions and Mark-of-the-Web, after checking the hash' {
        $orig = "$TestDrive\dl\tool.exe"; New-File $orig 'payload'
        $sddl = [IO.File]::GetAccessControl($orig).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]'Access,Owner,Group')
        $sha = (Get-FileHash -LiteralPath $orig -Algorithm SHA256).Hash
        New-Item -ItemType Directory -Path $qd -Force | Out-Null
        Move-Item -LiteralPath $orig -Destination "$qd\$sha.bin"
        $rec = [pscustomobject]@{ status = 'quarantined'; originalPath = $orig; sha256 = $sha; quarantinePath = "$qd\$sha.bin"; originalSddl = $sddl
                                  zoneIdentifier = [pscustomobject]@{ raw = "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://example.invalid/tool.exe`r`n" } }
        # wrong hash: nothing happens
        $bad = $rec.PSObject.Copy(); $bad.sha256 = '00'
        $r = Restore-STQuarantinedFile -Record $bad -QuarantineDir $qd -NoState
        $r.Ok | Should Be $false; $r.Problems[0] | Should Match 'hash mismatch'
        Test-Path -LiteralPath "$qd\$sha.bin" | Should Be $true
        $r = Restore-STQuarantinedFile -Record $rec -QuarantineDir $qd -NoState
        $r.Ok | Should Be $true
        [IO.File]::ReadAllText($orig) | Should Be 'payload'
        Test-Path -LiteralPath "$qd\$sha.bin" | Should Be $false
        (Get-Content -LiteralPath $orig -Stream Zone.Identifier -Raw) | Should Match 'ZoneId=3'
        ($r.Steps -join ';') | Should Match 'permissions restored'
        # a second restore does not overwrite the file now in place
        New-File "$qd\$sha.bin" 'payload'
        $r = Restore-STQuarantinedFile -Record $rec -QuarantineDir $qd -NoState
        $r.Ok | Should Be $false; $r.Problems[0] | Should Match 'already exists'
    }
}

Describe 'False-positive whitelist into config.json' {
    Set-STInstallRootOverride (Join-Path $TestDrive 'pd\SpyCut')
    $paths = Get-STPaths
    New-Item -ItemType Directory -Path $paths.Data -Force | Out-Null
    Save-STJson -InputObject ([pscustomobject]@{ mode = 'Armed'; whitelist = [pscustomobject]@{ acceptedReaders = @(); user = @() } }) -Path $paths.Config
    $img = "$TestDrive\tools\mytool.exe"; New-File $img 'not a real program'
    It 'requires the typed confirmation for an unsigned file' {
        { Add-STFalsePositiveWhitelist -Image $img -IncidentId 'SpyCut_ALERT_20261201-100000' } | Should Throw
        @((Read-STJson $paths.Config).whitelist.user).Count | Should Be 0
    }
    It 'refuses a file that is not the one the user was asked about' {
        { Add-STFalsePositiveWhitelist -Image $img -Confirmed -ExpectedSha256 ('0' * 64) } | Should Throw 'replaced'
        @((Read-STJson $paths.Config).whitelist.user).Count | Should Be 0
    }
    It 'writes a pinned entry and the matching signature-cache entry' {
        $r = Add-STFalsePositiveWhitelist -Image $img -IncidentId 'SpyCut_ALERT_20261201-100000' -Confirmed
        $r.Policy.Method | Should Be 'pin'
        $u = @((Read-STJson $paths.Config).whitelist.user)
        $u.Count | Should Be 1
        $u[0].image | Should Be (New-Object IO.FileInfo $img).FullName
        $u[0].pin.length | Should Be (New-Object IO.FileInfo $img).Length
        $u[0].incidentId | Should Be 'SpyCut_ALERT_20261201-100000'
        $c = Import-STSigCache -Path $paths.SigCache
        $c[(New-Object IO.FileInfo $img).FullName.ToLowerInvariant()].status | Should Be 'NotSigned'
        (Read-STJson $paths.Config).mode | Should Be 'Armed'
    }
    Set-STInstallRootOverride $null
}
