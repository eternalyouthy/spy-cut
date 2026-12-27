# D68: the status icon next to the clock. Pure decisions, the compiled program without showing it, and the keeper's timing.
$repo = Split-Path -Parent $PSScriptRoot
# All that the icon's module uses, or it would keep an older copy that still looks at another folder.
foreach ($m in 'Common', 'Lockdown', 'Learning', 'SelfDefense', 'Restore', 'Tray') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
Import-STCore
$root = Join-Path ([IO.Path]::GetTempPath()) ('spycut-tray-' + [guid]::NewGuid().ToString('N'))
Set-STInstallRootOverride $root
$paths = Get-STPaths
New-Item -ItemType Directory -Force -Path $paths.Data, $paths.Reports, $paths.App | Out-Null
$now = [datetime]::UtcNow
$ok = [pscustomobject]@{ Level = 'ok'; Text = 'Sensors verified at 12:00' }

Describe 'What the icon shows (pure)' {
    It 'is green only if everything was seen working' {
        $s = Get-STTrayStatus -Mode Armed -Sensors $ok
        $s.light | Should Be 'green'; $s.title | Should Be 'Protection is on'; $s.text | Should Match 'verified'
        (Get-STTrayStatus -Mode Learn -Sensors $ok -Learning ([pscustomobject]@{ Due = $false; Days = 2.4 })).title | Should Be 'Learning, day 3'
        (Get-STTrayStatus -Mode Armed -Sensors ([pscustomobject]@{ Level = 'unknown'; Text = 'x' })).light | Should Be 'yellow'
        (Get-STTrayStatus -Mode Armed -Sensors ([pscustomobject]@{ Level = 'stale'; Text = 'x' })).light | Should Be 'yellow'
        (Get-STTrayStatus -Mode Armed -Sensors ([pscustomobject]@{ Level = 'failed'; Text = 'x' })).light | Should Be 'red'
    }
    It 'puts the most urgent thing first' {
        (Get-STTrayStatus -Mode Armed -LockActive $true -AlertUtc $now -Sensors $ok).title | Should Be 'Network is off'
        (Get-STTrayStatus -Mode Armed -AlertUtc $now -Sensors $ok).title | Should Be 'New alert'
        (Get-STTrayStatus -Mode Armed -AlertUtc $now -SeenUtc $now.AddMinutes(-1) -Sensors $ok).light | Should Be 'red'
        (Get-STTrayStatus -Mode Armed -AlertUtc $now -SeenUtc $now.AddMinutes(1) -Sensors $ok).light | Should Be 'green'
        (Get-STTrayStatus -Mode Test -Sensors $ok).light | Should Be 'yellow'
        (Get-STTrayStatus -Mode Learn -Sensors $ok -Learning ([pscustomobject]@{ Due = $true; Days = 8 })).light | Should Be 'yellow'
        $at = [datetime]::UtcNow; (Get-STTrayStatus -Mode Learn -Sensors $ok -Learning ([pscustomobject]@{ Due = $true; Days = 8; ArmUtc = $at })).text | Should Match ([regex]::Escape((Format-STArmTime $at)))
    }
    It 'never claims that the PC is clean' {
        foreach ($m in 'Armed', 'Learn', 'Test') { $s = Get-STTrayStatus -Mode $m -Sensors $ok -Learning ([pscustomobject]@{ Due = $false; Days = 1 }); "$($s.title) $($s.text)" | Should Not Match '(?i)no threats|clean|safe|no stealers' }
    }
}

Describe 'The public status file' {
    It 'turns red for a new alert until the window was opened, and names nothing' {
        Save-STJson -InputObject ([pscustomobject]@{ severity = 'high'; kind = 'alert'; verdict = 'secret thing'; firstUtc = $now.ToString('o'); process = [pscustomobject]@{ image = 'X:\Users\alice\a.exe' } }) -Path (Join-Path $paths.Reports 'SpyCut_ALERT_20260101-100000.json')
        [IO.File]::WriteAllText((Join-Path $paths.Reports 'SpyCut_ALERT_20260101-100000.txt'), 'x')
        Update-STTrayStatus -Mode Armed | Should Be $true
        $t = [IO.File]::ReadAllText((Get-STTrayStatusPath))
        ($t | ConvertFrom-Json).title | Should Be 'New alert'
        $t | Should Not Match 'alice|secret'
        Update-STTrayStatus -Mode Armed | Should Be $false                          # nothing new: not written again
        Start-Sleep -Milliseconds 20; Set-STAlertsSeen
        Update-STTrayStatus -Mode Armed | Should Be $true
        ((Get-Content -Raw (Get-STTrayStatusPath)) | ConvertFrom-Json).title | Should Not Be 'New alert'
    }
    It 'stays quiet about a report of low severity' {
        Save-STJson -InputObject ([pscustomobject]@{ severity = 'low'; kind = 'crossapp'; firstUtc = $now.ToString('o'); process = [pscustomobject]@{ image = 'x' } }) -Path (Join-Path $paths.Reports 'SpyCut_ALERT_20260101-110000.json')
        [IO.File]::WriteAllText((Join-Path $paths.Reports 'SpyCut_ALERT_20260101-110000.txt'), 'x')
        [void](Update-STTrayStatus -Mode Armed -Force)
        ((Get-Content -Raw (Get-STTrayStatusPath)) | ConvertFrom-Json).title | Should Not Be 'New alert'
    }
}

Describe 'Alerts and the light' {
    It 'finds a serious alert under any number of notes, until somebody has seen it' {
        1..30 | ForEach-Object { $n = "SpyCut_ALERT_20260102-1000$($_.ToString('00'))"
            Save-STJson -InputObject ([pscustomobject]@{ severity = $(if ($_ -eq 1) { 'high' } else { 'low' }); kind = 'alert'; firstUtc = $now.ToString('o'); process = [pscustomobject]@{ image = 'x' } }) -Path (Join-Path $paths.Reports "$n.json"); [IO.File]::WriteAllText((Join-Path $paths.Reports "$n.txt"), 'x') }
        $title = { [void](Update-STTrayStatus -Mode Armed -Force); ((Get-Content -Raw (Get-STTrayStatusPath)) | ConvertFrom-Json).title }
        & $title | Should Be 'New alert'
        Set-STAlertsSeen -Utc ([datetime]::UtcNow.AddMinutes(-10)); & $title | Should Be 'New alert'            # what the window showed was older
        Start-Sleep -Milliseconds 20; Set-STAlertsSeen; & $title | Should Not Be 'New alert'
    }
}

Describe 'The icon program' {
    $err = New-STTrayExe -SourceDir (Join-Path $repo 'src')
    It 'compiles here and starts' { $err | Should Be $null; [IO.File]::Exists((Get-STTrayExe)) | Should Be $true }
    [void][Reflection.Assembly]::Load([IO.File]::ReadAllBytes((Get-STTrayExe)))
    It 'turns red by itself when the watcher falls silent or its file is gone' {
        $j = [IO.File]::ReadAllText((Get-STTrayStatusPath))
        $a = [SpyCut.Tray.Status]::From($j, 10); [string]$a.Light | Should Not Be ''; $a.Title | Should Be ((ConvertFrom-Json $j).title)
        $b = [SpyCut.Tray.Status]::From($j, 200); [string]$b.Light | Should Be 'Red'; $b.Title | Should Match 'stopped reporting'
        [string][SpyCut.Tray.Status]::From($null, 0).Light | Should Be 'Red'
        [string][SpyCut.Tray.Status]::From('{"title":"x"}', 0).Light | Should Be 'Red'             # damaged: never green
    }
    It 'keeps the text at the icon within what Windows allows, and undoes JSON escapes' {
        $s = [SpyCut.Tray.Status]::From('{"light":"green","title":"' + ('a' * 90) + '","text":"SpyCut\u0027s \"x\"","utc":"1"}', 0)
        $s.Tip.Length | Should Not BeGreaterThan 63
        $s.Text | Should Be "SpyCut's `"x`""
    }
    It 'has no way to exit in its menu' {
        Add-Type -AssemblyName System.Windows.Forms
        $m = New-Object SpyCut.Tray.TrayMenu(([Action]{ }), ([Action]{ }))
        @($m.Items | Where-Object { $_ -is [Windows.Forms.ToolStripMenuItem] } | ForEach-Object { $_.Text }) -join ',' | Should Be 'Open SpyCut,Reports'
        $m.Dispose()
    }
}

Describe 'Keeping the icon there' {
    It 'starts it at once, again when it was ended, and slower if it dies right away' {
        $k = New-Object SpyCut.Core.TrayKeeper((Get-STTrayExe))
        $k.Due(1, 1000) | Should Be $true
        $k.Due(1, 2000) | Should Be $true                      # ended after a second: again, then a pause
        $k.Due(1, 3000) | Should Be $false
        $k.Due(1, 12001) | Should Be $true
        $k.Due(1, 25000) | Should Be $false                    # now 20 s
        $k.Due(2, 25000) | Should Be $true                     # another session has its own count
        $k.Due(1, 900000) | Should Be $true                    # ran for long: at once
        $k.Due(1, 901000) | Should Be $true
    }
    It 'recognises only the program in the install folder' {
        [SpyCut.Core.TrayKeeper]::RunningIn((Get-STTrayExe)).Count | Should Be 0
    }
    It 'is not kept away by a program that only took its name' {
        # A real start would put an icon on this desktop, so only the question behind it is asked.
        [SpyCut.Tray.Program]::OtherOne((Get-STTrayExe)) | Should Be $false
        $exe = Join-Path $root "other-$([guid]::NewGuid().ToString('N')).exe"; Copy-Item -LiteralPath "$env:SystemRoot\System32\ping.exe" -Destination $exe
        $p = Start-Process -FilePath $exe -ArgumentList '-n', '30', '127.0.0.1' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 300
            [SpyCut.Tray.Program]::OtherOne($exe) | Should Be $true
            [SpyCut.Tray.Program]::OtherOne((Join-Path $TestDrive (Split-Path -Leaf $exe))) | Should Be $false          # the same name in another folder
        } finally { $p.Kill(); [void]$p.WaitForExit(5000) }
    }
    It 'stays where Windows or the user puts it' {
        [IO.File]::ReadAllText((Join-Path $repo 'src\Tray\Tray.cs')) | Should Not Match 'IsPromoted|NotifyIconSettings|Registry'
        foreach ($v in '1.1 beta', '1.2 beta', '1.2', '1.2.1') { Test-STIconWasForced $v | Should Be $true }          # updating from these gives the place back once
        foreach ($v in '1.0 beta', '1.2.2', '1.3', '2.0.0', '', 'x') { Test-STIconWasForced $v | Should Be $false }
    }
    It 'gives back the switch it set, and touches no other icon' {
        $k = "Software\SpyCut-test-$([guid]::NewGuid().ToString('N'))"; $all = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($k)
        try {
            foreach ($x in @('1', (Get-STTrayExe).ToUpperInvariant()), @('2', 'X:\other.exe')) { $s = $all.CreateSubKey($x[0]); $s.SetValue('ExecutablePath', $x[1]); $s.SetValue('IsPromoted', 1); $s.Close() }
            Clear-STTrayPromotion -Settings $all | Should Be 1
            $a = $all.OpenSubKey('1'); $b = $all.OpenSubKey('2')
            $a.GetValue('IsPromoted') | Should BeNullOrEmpty; $a.GetValue('ExecutablePath') | Should Not BeNullOrEmpty; $b.GetValue('IsPromoted') | Should Be 1; $a.Close(); $b.Close()
        } finally { $all.Close(); [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($k) }
    }
}
Set-STInstallRootOverride $null
Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
