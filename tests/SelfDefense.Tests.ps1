# SpyCut must not be stopped or blinded silently, and must not cry wolf either (D62). Synthetic data in $TestDrive;
# no message boxes, no Desktop, no firewall. The tests at the end that need elevation run only with SPYCUT_E2E=1.
$repo = Split-Path -Parent $PSScriptRoot
foreach ($m in 'Common', 'Engine', 'Arming', 'Lockdown', 'Response', 'Setup', 'SelfDefense') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
Import-STCore
$T0 = [datetime]::new(2026, 12, 1, 10, 0, 0, [DateTimeKind]::Utc)
$min = 60000
function At([double]$Minutes) { return $T0.AddMinutes($Minutes) }
# A run that started at 0 and gave its last sign of life at minute 60.
function New-Run([double]$Seen = 60, [double]$Started = 0) { [pscustomobject]@{ pid = 4242; startedUtc = (At $Started).ToString('o'); utc = (At $Seen).ToString('o'); awakeMs = 1000000; upMs = 5000000 } }
function New-Stop([string]$Reason, [double]$Minutes) { [pscustomobject]@{ utc = (At $Minutes).ToString('o'); reason = $Reason; detail = 'd'; by = 1 } }
function Ev([string]$Kind, [double]$Minutes) { [pscustomobject]@{ Utc = (At $Minutes); Kind = $Kind } }
function Sig([string]$Kind, [double]$Minutes, [string]$Cause = $Kind) { [pscustomobject]@{ utc = (At $Minutes).ToString('o'); kind = $Kind; cause = $Cause } }
function Use-Root([string]$Name) {
    Set-STInstallRootOverride (Join-Path $TestDrive "$Name\SpyCut")
    $p = Get-STPaths
    foreach ($d in $p.Data, $p.Logs, $p.Reports) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    return $p
}
function Get-FunctionText([string]$File, [string]$Name) {
    $ast = [Management.Automation.Language.Parser]::ParseFile($File, [ref]$null, [ref]$null)
    return $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true).Extent.Text
}

Describe 'Why did the watcher stop?' {
    It 'an announced stop is no alert: planned restart, install, uninstall, watchdog' {
        foreach ($r in 'planned', 'install', 'uninstall', 'watchdog', 'finished', 'failed') { (Get-STRunEnd -Run (New-Run) -Stop (New-Stop $r 60.5) -Power @()).Kind | Should Be $r }
    }
    It 'accepts a last heartbeat written while the stop was under way' { (Get-STRunEnd -Run (New-Run 61) -Stop (New-Stop 'planned' 60.5) -Power @()).Kind | Should Be 'planned' }
    It 'an old reason excuses nothing: the run went on after it, or it belongs to the run before' {
        (Get-STRunEnd -Run (New-Run 60) -Stop (New-Stop 'planned' 30) -Power @()).Kind | Should Be 'unexpected'
        (Get-STRunEnd -Run (New-Run 0.5) -Stop (New-Stop 'planned' -0.1) -Power @()).Kind | Should Be 'unexpected'
    }
    It 'nobody announced it: unexpected' { (Get-STRunEnd -Run (New-Run) -Stop $null -Power @()).Kind | Should Be 'unexpected' }
    It 'a crash of our own: by the reason or by the crash note of the same process' {
        (Get-STRunEnd -Run (New-Run) -Stop (New-Stop 'crash' 60.1) -Power @()).Kind | Should Be 'crash'
        (Get-STRunEnd -Run (New-Run) -Crash ([pscustomobject]@{ utc = (At 60.2).ToString('o'); pid = 4242; error = 'boom' }) -Power @()).Kind | Should Be 'crash'
        (Get-STRunEnd -Run (New-Run) -Crash ([pscustomobject]@{ utc = (At 60.2).ToString('o'); pid = 17; error = 'boom' }) -Power @()).Kind | Should Be 'unexpected'
        (Get-STRunEnd -Run (New-Run) -Crash ([pscustomobject]@{ utc = (At -5).ToString('o'); pid = 4242; error = 'boom' }) -Power @()).Kind | Should Be 'unexpected'
    }
    It 'restart of Windows, also a slow one with updates' {
        (Get-STRunEnd -Run (New-Run) -Rebooted $true -Power @((Ev 'request' 60.2), (Ev 'shutdown' 60.6), (Ev 'boot' 61))).Kind | Should Be 'shutdown'
        (Get-STRunEnd -Run (New-Run) -Rebooted $true -Power @((Ev 'request' 58), (Ev 'shutdown' 75), (Ev 'boot' 76))).Kind | Should Be 'shutdown'
        (Get-STRunEnd -Run (New-Run) -Rebooted $true -Power @((Ev 'request' 60.5), (Ev 'shutdown' 90), (Ev 'boot' 91))).Kind | Should Be 'shutdown'
    }
    It 'power failure, blue screen, or an unreadable System log' {
        (Get-STRunEnd -Run (New-Run) -Rebooted $true -Power @((Ev 'boot' 300), (Ev 'unclean' 300))).Kind | Should Be 'shutdown'
        (Get-STRunEnd -Run (New-Run) -Rebooted $true -Power $null).Kind | Should Be 'shutdown'
    }
    It 'sleep before the shutdown is no gap' {
        (Get-STRunEnd -Run (New-Run) -Rebooted $true -Power @((Ev 'sleep' 60.5), (Ev 'resume' 600), (Ev 'request' 601), (Ev 'shutdown' 601.5), (Ev 'boot' 602))).Kind | Should Be 'shutdown'
        (Get-STRunEnd -Run (New-Run) -Rebooted $true -Power @((Ev 'sleep' 60.5), (Ev 'boot' 600), (Ev 'unclean' 600))).Kind | Should Be 'shutdown'
    }
    It 'shutdown with Fast Startup: the time since boot goes on' {
        (Get-STRunEnd -Run (New-Run) -Power @((Ev 'request' 60.3), (Ev 'sleep' 60.6), (Ev 'boot' 600))).Kind | Should Be 'shutdown'
        (Get-STRunEnd -Run (New-Run) -Power @((Ev 'shutdown' 60.6), (Ev 'boot' 600))).Kind | Should Be 'shutdown'
    }
    It 'killed long before the shutdown: still found after the restart' {
        $e = Get-STRunEnd -Run (New-Run) -Rebooted $true -Power @((Ev 'request' 180), (Ev 'shutdown' 181), (Ev 'boot' 182))
        $e.Kind | Should Be 'unexpected'; $e.Text | Should Match 'gone for a while'
    }
    It 'sleep alone does not end a program' { (Get-STRunEnd -Run (New-Run) -Power @((Ev 'sleep' 61), (Ev 'resume' 200))).Kind | Should Be 'unexpected' }
    It 'knows the events of Windows by provider and number' {
        ConvertTo-STPowerKind 'User32' 1074 | Should Be 'request'; ConvertTo-STPowerKind 'EventLog' 6006 | Should Be 'shutdown'; ConvertTo-STPowerKind 'Microsoft-Windows-Kernel-General' 13 | Should Be 'shutdown'
        ConvertTo-STPowerKind 'Microsoft-Windows-Kernel-Power' 42 | Should Be 'sleep'; ConvertTo-STPowerKind 'Microsoft-Windows-Kernel-Power' 107 | Should Be 'resume'; ConvertTo-STPowerKind 'EventLog' 6008 | Should Be 'unclean'
        ConvertTo-STPowerKind 'Something else' 13 | Should BeNullOrEmpty
    }
    It 'reads the System log of this PC without an error' { { Get-STPowerEvents -FromUtc ([datetime]::UtcNow.AddDays(-2)) } | Should Not Throw }
}

Describe 'Is the watcher alive?' {
    It 'sleep is not silence' {
        $r = New-Run 0; $clock = [pscustomobject]@{ awakeMs = 1000000 + 20000; upMs = 5000000 + 600 * $min }
        Get-STRunAge -Run $r -Clock $clock -Now (At 600) | Should Be 20
        Get-STRunAge -Run $r -Clock ([pscustomobject]@{ awakeMs = 1000000 + 5 * $min; upMs = 5000000 + 5 * $min }) -Now (At 5) | Should Be 300
    }
    It 'after a reboot, and for a heartbeat of an older version, the clock on the wall counts' {
        Get-STRunAge -Run (New-Run 0) -Clock ([pscustomobject]@{ awakeMs = 60000; upMs = 60000 }) -Now (At 10) | Should Be 600
        Get-STRunAge -Run ([pscustomobject]@{ pid = 1; startedUtc = $T0.ToString('o'); utc = $T0.ToString('o') }) -Clock ([pscustomobject]@{ awakeMs = 9e9; upMs = 9e9 }) -Now (At 2) | Should Be 120
    }
    It 'notices a reboot by the time since boot' {
        Test-STRebootedSince -Run (New-Run 0) -UpMs 60000 -Now (At 10) | Should Be $true
        Test-STRebootedSince -Run (New-Run 0) -UpMs (5000000 + 10 * $min) -Now (At 10) | Should Be $false
        $r = New-Run 0; $r.upMs = $min; Test-STRebootedSince -Run $r -UpMs (30 * $min) -Now (At 60) | Should Be $true          # longer up than then, but started after it
    }
    It 'tells its process from another one with the same number' {
        $r = New-Run
        Test-STRunAlive -Run $r -GetStartUtc { param($id) $T0.AddSeconds(-3) } | Should Be $true
        Test-STRunAlive -Run $r -GetStartUtc { param($id) $T0.AddMinutes(20) } | Should Be $false
        Test-STRunAlive -Run $r -GetStartUtc { param($id) $T0.AddDays(-1) } | Should Be $false
        Test-STRunAlive -Run $r -GetStartUtc { param($id) $null } | Should Be $false
        $me = New-STRunRecord; Test-STRunAlive -Run ([pscustomobject]@{ pid = $PID; startedUtc = (Get-Process -Id $PID).StartTime.ToUniversalTime().AddSeconds(2).ToString('o') }) | Should Be $true
    }
    It 'ok, starting, stale, gone' {
        Get-STWatcherCondition -Alive $true -TaskRunning $true -AgeSeconds 70 | Should Be 'ok'
        Get-STWatcherCondition -Alive $true -TaskRunning $true -AgeSeconds 181 | Should Be 'stale'
        Get-STWatcherCondition -Alive $false -TaskRunning $true -AgeSeconds 9999 | Should Be 'starting'
        Get-STWatcherCondition -Alive $false -TaskRunning $false -AgeSeconds 5 | Should Be 'gone'
    }
    It 'a run counts from its first note on, before its first heartbeat' {
        $old = New-Run 60; $new = New-Run 61 61
        (Get-STLastRun -Heartbeat $old -Start $new).startedUtc | Should Be $new.startedUtc
        (Get-STLastRun -Heartbeat $old -Start (New-Run 0)).utc | Should Be $old.utc
        Get-STLastRun -Heartbeat $null -Start $null | Should BeNullOrEmpty
    }
    It 'the watchdog: missing, disabled, late; not late right after the watcher started' {
        Get-STWatchdogCondition -Exists $false -Enabled $false -AgeSeconds 0 -WatcherAgeSeconds 9999 | Should Be 'missing'
        Get-STWatchdogCondition -Exists $true -Enabled $false -AgeSeconds 0 -WatcherAgeSeconds 9999 | Should Be 'disabled'
        Get-STWatchdogCondition -Exists $true -Enabled $true -AgeSeconds 1000 -WatcherAgeSeconds 9999 | Should Be 'late'
        Get-STWatchdogCondition -Exists $true -Enabled $true -AgeSeconds 1e9 -WatcherAgeSeconds 300 | Should Be 'ok'
    }
    It 'sees whether a process is frozen' {
        $p = Start-Process -FilePath (Join-Path ([Environment]::GetFolderPath('System')) 'ping.exe') -ArgumentList '-n 60 127.0.0.1' -WindowStyle Hidden -PassThru
        try {
            [void]$p.Handle; Start-Sleep -Milliseconds 500
            Test-STAllThreadsSuspended -ProcessId $p.Id | Should Be $false
            Add-Type -Namespace SpyCutTest -Name Nt -MemberDefinition '[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr h);' -ErrorAction SilentlyContinue
            [void][SpyCutTest.Nt]::NtSuspendProcess($p.Handle); Start-Sleep -Milliseconds 300
            Test-STAllThreadsSuspended -ProcessId $p.Id | Should Be $true
        } finally { $p.Kill() }
    }
}

Describe 'Judging the end of a run' {
    $paths = Use-Root 'judge'
    try {
        It 'gives the verdict once: watchdog and watcher do not both alert' {
            Save-STJson -InputObject ([pscustomobject]@{ armed = @() }) -Path $paths.State
            $clock = [pscustomobject]@{ awakeMs = 1000000 + 2 * $min; upMs = 5000000 + 2 * $min }
            $a = Resolve-STRunEnd -Run (New-Run) -Clock $clock -Now (At 62) -PowerEvents { param($f) , @() }
            $a.Kind | Should Be 'unexpected'
            Resolve-STRunEnd -Run (New-Run) -Clock $clock -Now (At 62) -PowerEvents { param($f) , @() } | Should BeNullOrEmpty
        }
        It 'reads the reason that Set-STStopReason left' {
            $run = [pscustomobject]@{ pid = 7; startedUtc = [datetime]::UtcNow.AddHours(-1).ToString('o'); utc = [datetime]::UtcNow.AddSeconds(-20).ToString('o') }
            Set-STStopReason planned 'daily'
            (Read-STJson $paths.State).watcherStop.reason | Should Be 'planned'
            (Resolve-STRunEnd -Run $run -PowerEvents { param($f) , @() }).Kind | Should Be 'planned'
        }
        It 'never creates a state file just for a reason' {
            Remove-Item -LiteralPath $paths.State; Set-STStopReason planned; Test-Path -LiteralPath $paths.State | Should Be $false
        }
        It 'one crash is only logged, a second within 30 minutes is a warning without a lockdown' {
            Save-STJson -InputObject ([pscustomobject]@{ armed = @() }) -Path $paths.State
            $cfg = [pscustomobject]@{ mode = 'Armed' }; $end = [pscustomobject]@{ Kind = 'crash'; Text = 'boom'; Run = (New-Run) }
            $n = { @(Get-ChildItem -LiteralPath $paths.Reports -Filter *.txt).Count }
            $before = & $n
            Send-STRunEndAlert -End $end -Config $cfg | Should Be 'crash'; (& $n) | Should Be $before
            Send-STRunEndAlert -End $end -Config $cfg | Should Be 'crash'; (& $n) | Should Be ($before + 1)
            [bool](Test-STLockdownActive (Read-STJson $paths.State)) | Should Be $false
        }
        It 'an announced stop raises nothing' {
            $before = @(Get-ChildItem -LiteralPath $paths.Reports).Count
            foreach ($k in 'planned', 'install', 'shutdown', 'watchdog') { Send-STRunEndAlert -End ([pscustomobject]@{ Kind = $k; Text = ''; Run = (New-Run) }) -Config ([pscustomobject]@{ mode = 'Armed' }) | Should Be 'explained' }
            @(Get-ChildItem -LiteralPath $paths.Reports).Count | Should Be $before
        }
    } finally { Set-STInstallRootOverride $null }
}

Describe 'Every stop of our own is announced first' {
    It 'install, uninstall and the watchdog leave a reason before they stop the watcher' {
        foreach ($c in @('install.ps1', 'Set-STStopReason install', "Stop-STTask 'Watcher'"), @('uninstall.ps1', 'Set-STStopReason uninstall', 'Unregister-STTasks }'), @('src\Watchdog.ps1', 'Set-STStopReason $Reason', "Stop-STTask 'Watcher'")) {
            $t = [IO.File]::ReadAllText((Join-Path $repo $c[0])); $a = $t.IndexOf($c[1]); $b = $t.IndexOf($c[2])
            ($a -gt 0 -and $b -gt $a) | Should Be $true
            ([regex]::Matches($t, [regex]::Escape($c[2]))).Count | Should Be 1
        }
    }
    It 'nothing writes config.json past Save-STConfig' {
        $files = @(Get-ChildItem -LiteralPath $repo -Filter *.ps1) + @(Get-ChildItem -LiteralPath (Join-Path $repo 'src') -File | Where-Object { $_.Extension -in '.ps1', '.psm1' })
        @($files | Select-String -Pattern 'Save-STJson.*\$(paths\.Config|p\b.*config)|Save-ERJson \$cfg').Count | Should Be 0
    }
}

Describe 'When is the network cut?' {
    function Lock([object[]]$S, [string]$Setting = 'repeat', [string]$Mode = 'Armed', $Ended = $null, [bool]$Active = $false) { (Test-STTamperLockdown -Signals $S -Setting $Setting -Mode $Mode -LockActive $Active -EndedUtc $Ended -Now (At 0)).Lock }
    It 'not for one stop alone, but if it repeats within 30 minutes' {
        Lock @(Sig 'tamper-stopped' 0) | Should Be $false
        Lock @((Sig 'tamper-stopped' -20), (Sig 'tamper-stopped' 0)) | Should Be $true
        Lock @((Sig 'tamper-stopped' -31), (Sig 'tamper-stopped' 0)) | Should Be $false
    }
    It 'together with any other sign, in either order' {
        Lock @((Sig 'tamper-audit' -10 'audit'), (Sig 'tamper-frozen' 0)) | Should Be $true
        Lock @((Sig 'tamper-blind' -10 'network'), (Sig 'tamper-config' 0)) | Should Be $true
    }
    It 'if the watcher does not come back' { Lock @((Sig 'tamper-restart' 0), (Sig 'tamper-stopped' 0)) | Should Be $true }
    It 'not for signs that do not touch the watcher itself, however many' { Lock @((Sig 'tamper-audit' -9 'audit'), (Sig 'tamper-log' -5 'log'), (Sig 'tamper-config' 0)) | Should Be $false }
    It 'the same thing noticed twice is one sign' { Lock @((Sig 'tamper-audit' -1 'audit'), (Sig 'tamper-blind' 0 'audit')) | Should Be $false }
    It 'crashes never count' { Lock @((Sig 'crash' -5), (Sig 'crash' 0)) | Should Be $false; Lock @((Sig 'crash' -5), (Sig 'tamper-stopped' 0)) -Setting 'never' | Should Be $false }
    It 'only in Armed mode, not twice, and nothing from before the last restore' {
        $two = @((Sig 'tamper-stopped' -20), (Sig 'tamper-stopped' 0))
        foreach ($m in 'Test', 'Learn', '') { Lock $two -Mode $m | Should Be $false }
        Lock $two -Active $true | Should Be $false
        Lock $two -Ended (At -10).ToString('o') | Should Be $false
    }
    It 'the setting: always, never, and nonsense means repeat' {
        Lock @(Sig 'tamper-stopped' 0) -Setting 'always' | Should Be $true
        Lock @((Sig 'tamper-stopped' -20), (Sig 'tamper-stopped' 0)) -Setting 'never' | Should Be $false
        (Get-STSelfDefenseOptions ([pscustomobject]@{ selfDefense = [pscustomobject]@{ lockdownOnStop = 'x' } })).lockdownOnStop | Should Be 'repeat'
        (Get-STSelfDefenseOptions ([pscustomobject]@{ mode = 'Armed' })).lockdownOnStop | Should Be 'repeat'
    }
}

Describe 'Tamper alert and preventive lockdown' {
    $paths = Use-Root 'alert'
    # A lockdown that touches nothing.
    function New-FakePump([bool]$Ok = $true) {
        $ld = New-Object PSObject -Property @{ Calls = 0; Ok = $Ok }
        $ld | Add-Member ScriptMethod Apply { $this.Calls++; [pscustomobject]@{ Ok = $this.Ok; WfpOk = $this.Ok; RulesEnabled = @(if ($this.Ok) { 'SpyCut test rule' }); ProfilesTurnedOn = @(); Method = 'wfp+firewall'; Error = 'fake' } }
        $g = New-Object PSObject -Property @{ Armed = $false }; $g | Add-Member ScriptMethod Arm { param($w, $r, $a) $this.Armed = $true }
        return [pscustomobject]@{ Responder = [pscustomobject]@{ Lockdown = $ld; Guard = $g; LockdownActive = $false } }
    }
    try {
        Save-STJson -InputObject ([pscustomobject]@{ armed = @() }) -Path $paths.State
        $cfg = [pscustomobject]@{ mode = 'Armed'; response = [pscustomobject]@{ firewallRules = @('SpyCut test rule'); restoreShortcut = 'blue lamp 7' } }
        $pump = New-FakePump
        It 'the first stop: report with advice, no lockdown' {
            $r = Send-STTamperAlert -Kind 'tamper-stopped' -Title 'Something other than SpyCut stopped SpyCut.' -Details @('x') -Config $cfg -Pump $pump
            $r.Lock | Should Be $false; $pump.Responder.Lockdown.Calls | Should Be 0
            $t = Read-STText $r.Report
            $t | Should Match 'Defender Offline scan'; $t | Should Match 'ANOTHER device'; $t | Should Match 'Kind: tamper-stopped'; $t | Should Match 'network was not cut'
            ($t -split "`r?`n")[0] | Should Be 'SpyCut ALERT  (tamper / health)'
        }
        It 'a second sign within 30 minutes: network cut, recorded, guarded, and the way back is in the report' {
            Save-STJson -InputObject ([pscustomobject]@{ signals = @([pscustomobject]@{ utc = [datetime]::UtcNow.AddMinutes(-10).ToString('o'); kind = 'tamper-stopped'; cause = 'tamper-stopped' }) }) -Path (Join-Path $paths.Data 'tamper.json')
            $r = Send-STTamperAlert -Kind 'tamper-stopped' -Title 'Something other than SpyCut stopped SpyCut.' -Config $cfg -Pump $pump
            $r.Lock | Should Be $true; $pump.Responder.Lockdown.Calls | Should Be 1; $pump.Responder.LockdownActive | Should Be $true; $pump.Responder.Guard.Armed | Should Be $true
            $s = Read-STJson $paths.State
            [bool](Test-STLockdownActive $s) | Should Be $true
            @($s.lockdown.incidents) -contains [IO.Path]::GetFileNameWithoutExtension($r.Report) | Should Be $true
            Read-STText $r.Report | Should Match "blue lamp 7"; Read-STText $r.Report | Should Match 'network is now off'
        }
        It 'no second lockdown while one is active' { (Send-STTamperAlert -Kind 'tamper-frozen' -Title 't' -Config $cfg -Pump $pump).Lock | Should Be $false; $pump.Responder.Lockdown.Calls | Should Be 1 }
        It 'names commands that can stop programs, and programs from user folders, on one line each' {
            $s = Select-STStopSuspects -OwnFolder 'C:\ProgramData\SpyCut\app' -NormalRoots @('C:\Windows', 'C:\Program Files') -Starts @(
                [pscustomobject]@{ Utc = $T0; Image = 'C:\Windows\System32\taskkill.exe'; CommandLine = "taskkill /f /pid 42`r`n  9. fake line"; ParentImage = 'C:\Windows\explorer.exe' }
                [pscustomobject]@{ Utc = $T0; Image = 'C:\Windows\System32\logman.exe'; CommandLine = 'logman stop SpyCut -ets'; ParentImage = '' }
                [pscustomobject]@{ Utc = $T0; Image = 'C:\Users\<user>\AppData\Local\Temp\a.exe'; CommandLine = 'a.exe'; ParentImage = '' }
                [pscustomobject]@{ Utc = $T0; Image = 'C:\Windows\System32\notepad.exe'; CommandLine = 'notepad'; ParentImage = '' }
                [pscustomobject]@{ Utc = $T0; Image = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; CommandLine = 'powershell -File "C:\ProgramData\SpyCut\app\src\Watchdog.ps1" auditpol'; ParentImage = '' })
            $s.Commands.Count | Should Be 2; $s.Programs.Count | Should Be 1; ($s.Commands -join '') -match "[`r`n]" | Should Be $false
        }
    } finally { Set-STInstallRootOverride $null }
}

Describe 'config.json: only SpyCut may change it' {
    $paths = Use-Root 'cfg'
    function New-Cfg([string]$Mode = 'Armed', [object[]]$User = @()) { [pscustomobject][ordered]@{ mode = $Mode; response = [pscustomobject]@{ quarantine = $true }; whitelist = [pscustomobject]@{ acceptedReaders = @('nvidia'); user = $User } } }
    function Set-Raw([scriptblock]$Change) { $c = Read-STJson $paths.Config; & $Change $c; Save-STJson -InputObject $c -Path $paths.Config -Depth 16 }
    try {
        Save-STJson -InputObject ([pscustomobject]@{ armed = @('keep') }) -Path $paths.State
        It 'accepts what SpyCut wrote itself, and keeps the rest of state.json' {
            Save-STConfig -Config (New-Cfg) -By 'test'
            $r = Confirm-STConfig; $r.Status | Should Be 'ok'; ($r.Text | ConvertFrom-Json).mode | Should Be 'Armed'
            $s = Read-STJson $paths.State; $s.configChange.by | Should Be 'test'; @($s.armed)[0] | Should Be 'keep'
        }
        It 'undoes a foreign change of the mode and the trusted programs, and says what it was' {
            Set-Raw { param($c) $c.mode = 'Test'; $c.whitelist.user = @([pscustomobject]@{ image = 'C:\Users\<user>\evil.exe'; name = 'evil'; method = 'pin' }) }
            $r = Confirm-STConfig
            $r.Status | Should Be 'reverted'; ($r.Diff -join "`n") | Should Match "mode from 'Armed' to 'Test'"; ($r.Diff -join "`n") | Should Match 'added: whitelist\.user\[C:\\Users\\<user>\\evil\.exe\]'
            @($r.Diff | Where-Object { $_ -match 'evil' }).Count | Should Be 1
            $c = Read-STJson $paths.Config; $c.mode | Should Be 'Armed'; @($c.whitelist.user).Count | Should Be 0
            (Confirm-STConfig).Status | Should Be 'ok'
        }
        It 'puts back a deleted or damaged file' {
            Remove-Item -LiteralPath $paths.Config; (Confirm-STConfig).Status | Should Be 'reverted'; (Read-STJson $paths.Config).mode | Should Be 'Armed'
            [IO.File]::WriteAllText($paths.Config, '{ broken'); $r = Confirm-STConfig; $r.Status | Should Be 'reverted'; $r.Diff[0] | Should Match 'damaged'
        }
        It 'also catches a change of config.json and its approved copy together' {
            foreach ($f in $paths.Config, (Get-STApprovedConfigPath)) { [IO.File]::WriteAllText($f, (ConvertTo-Json (New-Cfg 'Test') -Depth 16)) }
            $known = ConvertTo-Json (New-Cfg 'Armed') -Depth 16
            $r = Confirm-STConfig -KnownText $known
            $r.Status | Should Be 'reverted'; (Read-STJson $paths.Config).mode | Should Be 'Armed'; (Confirm-STConfig).Status | Should Be 'ok'
            # nobody has the old text any more (watcher not running): an alert, although it cannot be undone
            foreach ($f in $paths.Config, (Get-STApprovedConfigPath)) { [IO.File]::WriteAllText($f, (ConvertTo-Json (New-Cfg 'Test') -Depth 16)) }
            (Confirm-STConfig).Status | Should Be 'kept'
            Save-STConfig -Config (New-Cfg) -By 'test'
        }
        It 'an update from a version without the check is no alarm' {
            Save-STJson -InputObject ([pscustomobject]@{ armed = @() }) -Path $paths.State; Remove-Item -LiteralPath (Get-STApprovedConfigPath)
            (Confirm-STConfig).Status | Should Be 'baseline'; (Confirm-STConfig).Status | Should Be 'ok'
        }
        It 'our own write, cut off by a power failure at any point, is no alarm' {
            Save-STConfig -Config (New-Cfg 'Learn') -By 'test'
            $old = Read-STText $paths.Config; $oldState = Read-STText $paths.State
            Save-STConfig -Config (New-Cfg 'Armed') -By 'test'
            $new = Read-STText $paths.Config
            # announced only
            [IO.File]::WriteAllText($paths.Config, $old); [IO.File]::WriteAllText((Get-STApprovedConfigPath), $old)
            $r = Confirm-STConfig; $r.Status | Should Be 'completed'; $r.Text | Should Be $old; (Confirm-STConfig).Status | Should Be 'ok'
            # announced and copied
            [IO.File]::WriteAllText($paths.State, $oldState); Save-STConfig -Config (New-Cfg 'Armed') -By 'test'; [IO.File]::WriteAllText($paths.Config, $old)
            $r = Confirm-STConfig; $r.Status | Should Be 'completed'; $r.Text | Should Be $new; (Read-STJson $paths.Config).mode | Should Be 'Armed'
        }
        It 'a lost state.json does not matter as long as the copy is there' { Remove-Item -LiteralPath $paths.State; (Confirm-STConfig).Status | Should Be 'ok' }
        It 'nothing there at all' { Remove-Item -LiteralPath $paths.Config, (Get-STApprovedConfigPath); (Confirm-STConfig).Status | Should Be 'missing' }
        It 'reports a reverted change as tampering' {
            Save-STJson -InputObject ([pscustomobject]@{ armed = @() }) -Path $paths.State; Save-STConfig -Config (New-Cfg) -By 'test'; Set-Raw { param($c) $c.mode = 'Test' }
            Send-STConfigAlert -Check (Confirm-STConfig) | Should Be $true
            @(Get-STTamperSignals | Where-Object { $_.kind -eq 'tamper-config' }).Count | Should Be 1
            Send-STConfigAlert -Check (Confirm-STConfig) | Should Be $false
        }
        It 'emergency-restore.ps1 announces its change too, also with a damaged state.json' {
            foreach ($f in 'Get-ERProp', 'Read-ERJson', 'Save-ERJson', 'Save-ERConfig') { . ([scriptblock]::Create((Get-FunctionText (Join-Path $repo 'emergency-restore.ps1') $f))) }
            Save-STConfig -Config (New-Cfg) -By 'test'
            $c = Read-STJson $paths.Config; $c.mode = 'Test'; Save-ERConfig $c $paths
            (Confirm-STConfig).Status | Should Be 'ok'; (Read-STJson $paths.Config).mode | Should Be 'Test'; (Read-STJson $paths.State).configChange.by | Should Be 'emergency-restore'
            [IO.File]::WriteAllText($paths.State, 'broken'); $c.mode = 'Armed'; Save-ERConfig $c $paths; (Confirm-STConfig).Status | Should Be 'ok'
        }
        It 'the setting survives a rediscovery and is written by a first install' {
            $t = [IO.File]::ReadAllText((Join-Path $repo 'rediscover.ps1')); $t | Should Match "'selfDefense'"
            [IO.File]::ReadAllText((Join-Path $repo 'src\Setup.psm1')) | Should Match 'selfDefense   = \$selfDefense'
        }
    } finally { Set-STInstallRootOverride $null }
}

Describe 'Self-test of the sensors' {
    function Res([bool]$F = $true, [bool]$P = $true, [bool]$N = $true, [bool]$D = $true, [string]$Problem) { [pscustomobject]@{ Files = $F; Processes = $P; Network = $N; Names = $D; Conclusive = -not $Problem; Problem = $Problem } }
    function New-Known { New-STSelfTestState -Previous ([pscustomobject]@{ files = 'x'; processes = 'x'; network = 'x'; names = 'x' }) }
    It 'passes and comes back in 10 to 20 minutes' {
        $s = New-STSelfTestState; Step-STSelfTest $s (Res) 0 700000 | Should Be 'passed'; $s.DueMs | Should Be 700000
        1..50 | ForEach-Object { $i = Get-STSelfTestInterval; ($i -ge 600000 -and $i -le 1200000) | Should Be $true }
    }
    It 'one miss is no alarm' { $s = New-Known; Step-STSelfTest $s (Res -F $false) 0 700000 | Should Be 'none'; $s.DueMs | Should Be 30000; Step-STSelfTest $s (Res) 30000 700000 | Should Be 'passed' }
    It 'two misses: repair, then recovered or blind' {
        $s = New-Known; [void](Step-STSelfTest $s (Res -F $false) 0 1); Step-STSelfTest $s (Res -F $false) 0 1 | Should Be 'repair'; Step-STSelfTest $s (Res) 0 1 | Should Be 'recovered'; @($s.Known)[0] | Should Be 'files'
        $s = New-Known; [void](Step-STSelfTest $s (Res -N $false) 0 1); [void](Step-STSelfTest $s (Res -N $false) 0 1); Step-STSelfTest $s (Res -N $false) 0 1 | Should Be 'blind'
        Step-STSelfTest $s (Res -N $false) 0 1 | Should Be 'repair'          # goes on trying
    }
    It 'a sensor that never worked on this PC is no sign of tampering' { $s = New-STSelfTestState; [void](Step-STSelfTest $s (Res -D $false) 0 1); [void](Step-STSelfTest $s (Res -D $false) 0 1); Step-STSelfTest $s (Res -D $false) 0 1 | Should Be 'unsupported' }
    It 'a test that could not run says nothing about the sensors, but is mentioned if it goes on' {
        $s = New-Known; 1..4 | ForEach-Object { Step-STSelfTest $s (Res -F $false -Problem 'busy') 0 700000 | Should Be 'none' }; @($s.Failed).Count | Should Be 0
        Step-STSelfTest $s (Res -Problem 'busy') 0 700000 | Should Be 'unverified'; Step-STSelfTest $s (Res -Problem 'busy') 0 700000 | Should Be 'none'
    }
    It 'recognises its own reads by process number and time only' {
        $c = New-Object SpyCut.Core.CanaryReads; $c.Path = 'C:\ProgramData\SpyCut\data\selftest.bin'
        $e = New-Object SpyCut.Core.RawEvent; $e.EventId = 4663; $e.TimeUtc = $T0; $e.ProcessId = 77; $e.ObjectName = 'c:\programdata\spycut\data\SELFTEST.bin'; $e.AccessMask = 1
        $c.Note($e) | Should Be $true; $c.Seen(77, $T0.AddSeconds(-2)) | Should Be $true; $c.Seen(78, $T0.AddSeconds(-2)) | Should Be $false; $c.Seen(77, $T0.AddSeconds(5)) | Should Be $false
        $e.ObjectName = 'C:\Users\<user>\selftest.bin'; $c.Note($e) | Should Be $false
    }
    It 'the test process does its part and says so' {
        $f = Join-Path $TestDrive 'canary.bin'; [IO.File]::WriteAllText($f, 'x')
        [SpyCut.Core.SelfProbe]::Run($f) | Should Be 0
        [SpyCut.Core.SelfProbe]::Run("$f.missing") -band 1 | Should Be 1
    }
    It 'the network ring finds a send and a name by process' {
        $r = New-Object SpyCut.Core.NetRing
        $r.HasSend(5, $T0) | Should Be $false; $r.HasName(5, 'x') | Should Be $false
    }
}

Describe 'Noticed at once: auditing off, log cleared, auditing entry removed (D63)' {
    $audit = [SpyCut.Core.Pump]::FileSystemAudit; $create = [SpyCut.Core.Pump]::ProcessCreationAudit
    # A pump with a pretended audit policy: nothing of this PC is read or changed.
    function New-TamperPump {
        $script:policy = @{ $audit = 1; $create = 1 }; $script:sets = @(); $script:setResult = 0
        $f = New-Object SpyCut.Core.TargetFilter
        $f.AddFileTarget('X:\u\alice\Chrome\Default\Login Data', -1, 'chrome', 'passwords')
        $f.AddDirTarget('X:\u\alice\tdata', 'all', $null, -1, 'telegram', 'session')
        $p = New-Object SpyCut.Core.Pump($f, $null, 'X:\Windows'); $p.WatchTampering = $true
        $p.QueryAudit = [Func[guid, int]]{ param($g) $script:policy[$g] }
        $p.SetAudit = [Func[guid, int, int]]{ param($g, $v) $script:sets += $v; if ($script:setResult -eq 0) { $script:policy[$g] = $v }; $script:setResult }
        return $p
    }
    function New-Event([int]$Id, [string]$Object, [int]$By = 77) {
        $e = New-Object SpyCut.Core.RawEvent; $e.EventId = $Id; $e.TimeUtc = [datetime]::UtcNow; $e.RecordId = 5; $e.ObjectName = $Object
        $e.ProcessId = $By; $e.SubjectUser = 'alice'; $e.SubjectDomain = 'TESTPC'; $e.SubjectSid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
        return $e
    }
    function Take($Pump) { $i = $null; if ($Pump.Queue.TryTake([ref]$i, 0)) { return $i } }

    It 'auditing turned off: on again before anybody else is asked, the failure bit kept' {
        $p = New-TamperPump; $script:policy[$audit] = 2
        $p.Process((New-Event 4719))
        $script:policy[$audit] | Should Be 3; $script:sets.Count | Should Be 1
        $i = Take $p; $i.Type | Should Be 'audit-off'; $i.Message | Should Be 'FileSystem'; $p.AuditRepairs | Should Be 1
        $script:policy[$audit] = 0; $script:policy[$create] = 0; $p.Process((New-Event 4719)); (Take $p).Message | Should Be 'FileSystem,ProcessCreation'
    }
    It 'a change that leaves it on, or concerns other auditing, is nothing: our own repair, install, a policy refresh' {
        $p = New-TamperPump; $p.Process((New-Event 4719)); $script:policy[$create] = 3; $p.Process((New-Event 4719))
        Take $p | Should BeNullOrEmpty; $script:sets.Count | Should Be 0
    }
    It 'says so if it cannot be turned on again, and does nothing if the policy cannot be read' {
        $p = New-TamperPump; $script:policy[$audit] = 0; $script:setResult = 5; $p.Process((New-Event 4719)); (Take $p).Message | Should Be 'FileSystem!'
        $p = New-TamperPump; $script:policy[$audit] = -5; $p.Process((New-Event 4719)); Take $p | Should BeNullOrEmpty; $script:sets.Count | Should Be 0
    }
    It 'auditing entries: only of watched objects themselves, once until looked at, never our own change, no kill' {
        $p = New-TamperPump
        $p.Process((New-Event 4907 'X:\u\alice\other.txt')); $p.Process((New-Event 4907 'X:\u\alice\tdata\sub\x')); Take $p | Should BeNullOrEmpty
        $p.Process((New-Event 4907 'X:\u\alice\TDATA' ([SpyCut.Core.Proc]::CurrentPid))); Take $p | Should BeNullOrEmpty
        $p.Process((New-Event 4907 'X:\u\alice\TDATA')); $p.Process((New-Event 4907 'X:\u\alice\tdata'))
        $i = Take $p; $i.Type | Should Be 'sacl'; Take $p | Should BeNullOrEmpty
        $p.SaclTaken($i.Event.ObjectName); $p.Process((New-Event 4907 'X:\u\alice\tdata')); (Take $p).Type | Should Be 'sacl'
        $p.PendingResponses | Should Be 0; $p.Received4663 | Should Be 0
    }
    It 'the log cleared; nothing at all unless the watcher asked for it, nor from a replay' {
        $p = New-TamperPump; $p.Process((New-Event 1102)); (Take $p).Type | Should Be 'log-cleared'
        $e = New-Event 1102; $e.Replayed = $true; $p.Process($e); Take $p | Should BeNullOrEmpty
        $p.WatchTampering = $false; $script:policy[$audit] = 0; foreach ($id in 1102, 4719, 4907) { $p.Process((New-Event $id 'X:\u\alice\tdata')) }
        Take $p | Should BeNullOrEmpty; $script:policy[$audit] | Should Be 0
    }
    It 'reads who cleared the log from both versions of the event' {
        $e = New-Object SpyCut.Core.RawEvent
        [SpyCut.Core.Pump]::ReadLogCleared('<Event><UserData><LogFileCleared xmlns="x"><SubjectUserSid>S-1-5-18</SubjectUserSid><SubjectUserName>a&amp;b</SubjectUserName><SubjectDomainName>TESTPC</SubjectDomainName><SubjectLogonId>0x3e7</SubjectLogonId><ClientProcessId>77</ClientProcessId></LogFileCleared></UserData></Event>', $e)
        "$($e.SubjectDomain)\$($e.SubjectUser) $($e.ProcessId)" | Should Be 'TESTPC\a&b 77'
        [SpyCut.Core.Pump]::ReadLogCleared('<Event/>', $e); $e.SubjectUser | Should BeNullOrEmpty; $e.ProcessId | Should Be 0
    }
    It 'the live subscription asks for these events, the replay does not' {
        New-STWatcherQuery -Tampering | Should Match 'EventID=4719'
        New-STWatcherQuery -Tampering | Should Match 'EventID=1102'
        New-STWatcherQuery -AfterRecordId 7 | Should Not Match '4719'
        $w = Read-STText (Join-Path $repo 'src\Watcher.ps1')
        @([regex]::Matches($w, 'New-STWatcherQuery -Tampering')).Count | Should Be 3          # start, log cleared, changed whitelist
        $w | Should Match 'if \(\$q -cne \$query\) \{ \$pump\.ReplaceQuery\(\$q\)'
        $w | Should Match '\$backlogQuery = New-STWatcherQuery -ExcludeProcess'
    }
    It 'a loop fills neither the Desktop nor the report: the first at once, then one in ten minutes with the number' {
        $s = @{}
        Get-STReportDue -Seen $s -What 'a' -NowMs 1000 | Should Be 1
        1..30 | ForEach-Object { Get-STReportDue -Seen $s -What 'a' -NowMs (1000 + $_) | Should Be 0 }
        Get-STReportDue -Seen $s -What 'b' -NowMs 1005 | Should Be 1
        Get-STReportDue -Seen $s -What 'a' -NowMs 700000 | Should Be 31
    }
    InModuleScope SelfDefense {
        Mock Write-STSystemAlert { if ($Signal) { Add-STTamperSignal -Kind "tamper-$Signal" -Cause $Signal }; $script:shown += [pscustomobject]@{ Title = $Title; Kind = $Kind; Signal = $Signal; Details = $Details -join "`n" }; return 'X:\r\SpyCut_ALERT_1.txt' }
        Mock Invoke-STPreventiveLockdown { $script:cuts++; [pscustomobject]@{ Ok = $true; Error = ''; Method = 'wfp' } }
        Mock Add-STLockdownIncident { }
        $armed = [pscustomobject]@{ mode = 'Armed' }
        function Use-Fresh([string]$Name) {
            Set-STInstallRootOverride (Join-Path $TestDrive "$Name\SpyCut"); New-Item -ItemType Directory -Path (Get-STPaths).Data -Force | Out-Null
            $script:shown = @(); $script:cuts = 0; return [pscustomobject]@{ Seen = @{}; Sacl = @(); SaclDueMs = 0; LogClearedMs = 0 }
        }
        function New-By([string]$Object) { $e = New-Object SpyCut.Core.RawEvent; $e.ProcessId = 77; $e.ProcessName = 'X:\t\auditpol.exe'; $e.SubjectUser = 'alice'; $e.SubjectDomain = 'TESTPC'; $e.ObjectName = $Object; return $e }
        try {
            It 'reports who turned the auditing off, once, and remembers every time' {
                $s = Use-Fresh 'd63a'; $i = [pscustomobject]@{ Message = 'FileSystem'; Event = (New-By) }
                Invoke-STAuditOffItem -State $s -Item $i -Config $armed; Invoke-STAuditOffItem -State $s -Item $i -Config $armed
                $script:shown.Count | Should Be 1; $script:shown[0].Title | Should Match 'file reads'; $script:shown[0].Title | Should Match 'on again at once'; $script:shown[0].Details | Should Match 'auditpol\.exe \(PID 77\), account TESTPC\\alice'
                @(Get-STTamperSignals).Count | Should Be 2; $script:cuts | Should Be 0
                Invoke-STAuditOffItem -State (Use-Fresh 'd63b') -Item ([pscustomobject]@{ Message = 'FileSystem!'; Event = (New-By) }) -Config $armed
                $script:shown[0].Title | Should Match 'could NOT'
            }
            It 'after SpyCut was stopped it cuts the network' {
                $s = Use-Fresh 'd63c'; Add-STTamperSignal -Kind 'tamper-stopped' -Cause 'watcher'
                Invoke-STAuditOffItem -State $s -Item ([pscustomobject]@{ Message = 'FileSystem'; Event = (New-By) }) -Config $armed
                $script:cuts | Should Be 1
            }
            It 'a cleared log is reported once, by the event or by the record numbers' {
                $s = Use-Fresh 'd63d'
                Invoke-STLogClearedItem -State $s -Item ([pscustomobject]@{ Event = (New-By) }) -Config $armed; Invoke-STLogClearedItem -State $s -Config $armed
                $script:shown.Count | Should Be 1; $script:shown[0].Signal | Should Be 'log'; @(Get-STTamperSignals).Count | Should Be 1
                Invoke-STLogClearedItem -State (Use-Fresh 'd63e') -Config $armed; $script:shown.Count | Should Be 1
            }
            It 'a lost auditing entry is set again and reported, as no sign of an attack' {
                $s = Use-Fresh 'd63f'; $script:have = @{ 'X:\a' = $false; 'X:\b' = $true; 'X:\c' = $null; 'X:\d' = $false }; $script:set = @()
                Mock Get-STDesiredTargets { , @('X:\a', 'X:\b', 'X:\c' | ForEach-Object { [pscustomobject]@{ path = $_; kind = 'file'; inherit = 'none'; app = 'chrome' } }) }
                Mock Test-STTargetSacl { $script:have[$Target.path] }
                Mock Set-STTargetSacl { $script:set += $Target.path; [pscustomobject]@{ ok = $true; error = $null } }
                Save-STJson -InputObject $armed -Path (Get-STPaths).Config
                # b: ours is still there. c: the file is gone. d: rediscovery has given it up.
                foreach ($o in 'X:\a', 'X:\b', 'X:\c', 'X:\d') { Invoke-STSaclItem -State $s -Item ([pscustomobject]@{ Event = (New-By $o) }) }
                ($script:set -join ',') | Should Be 'X:\a'; $script:shown.Count | Should Be 0; $s.SaclDueMs | Should BeGreaterThan 0
                Send-STSaclAlert -State $s
                $script:shown.Count | Should Be 1; $script:shown[0].Kind | Should Be 'tamper-sacl'; $script:shown[0].Details | Should Match 'X:\\a'; $script:shown[0].Details | Should Not Match 'X:\\b'
                @(Get-STTamperSignals).Count | Should Be 0; $s.SaclDueMs | Should Be 0
            }
        } finally { Set-STInstallRootOverride $null }
    }
}

Describe 'Honest status' {
    function New-Beat([double]$Test = 595, [hashtable]$With = @{}) {
        $u = (At $Test).ToString('o'); $s = @{ files = $u; processes = $u; network = $u; names = $u; failed = @(); problem = ''; lastTestUtc = $u }; foreach ($k in $With.Keys) { $s[$k] = $With[$k] }
        [pscustomobject]@{ utc = (At 600).ToString('o'); sensors = [pscustomobject]$s }
    }
    $now = (At 600.5)
    It 'verified: with the time of the oldest sensor' {
        $r = Get-STSensorStatus (New-Beat) $now; $r.Level | Should Be 'ok'; $r.Text | Should Match ([regex]::Escape((At 595).ToLocalTime().ToString('HH:mm', [Globalization.CultureInfo]::InvariantCulture))); $r.Text | Should Match 'file reads, process starts, network accounting'
    }
    It 'older than an hour is a warning, a failed sensor an error' {
        (Get-STSensorStatus (New-Beat 530) $now).Level | Should Be 'stale'; (Get-STSensorStatus (New-Beat 530) $now).Text | Should Match 'not verified since'
        $r = Get-STSensorStatus (New-Beat 595 @{ failed = @('files') }) $now; $r.Level | Should Be 'failed'; $r.Text | Should Match 'cannot see: file reads'
    }
    It 'not tested yet, an old heartbeat, a silent watcher, none at all' {
        (Get-STSensorStatus (New-Beat 595 @{ files = ''; processes = ''; network = ''; names = '' }) $now).Level | Should Be 'unknown'
        (Get-STSensorStatus ([pscustomobject]@{ utc = (At 600).ToString('o') }) $now).Level | Should Be 'unknown'
        (Get-STSensorStatus (New-Beat) (At 610)).Level | Should Be 'failed'; (Get-STSensorStatus (New-Beat) (At 610) -HeartbeatAgeSeconds 30).Level | Should Be 'ok'
        (Get-STSensorStatus $null $now).Level | Should Be 'failed'
    }
    It 'without network accounting it names what was verified, in yellow' { $r = Get-STSensorStatus (New-Beat 595 @{ network = '' }) $now; $r.Level | Should Be 'stale'; $r.Text | Should Not Match 'network'; $r.Detail | Should Match 'network accounting' }
    It 'no text of SpyCut ever says that the PC is clean' {
        $files = @(Get-ChildItem -LiteralPath $repo -File | Where-Object { $_.Extension -in '.ps1', '.cmd' }) + @(Get-ChildItem -LiteralPath (Join-Path $repo 'src') -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1', '.xaml', '.cs' }) + @(Get-ChildItem -LiteralPath (Join-Path $repo 'tools\installer') -File)
        @($files | Select-String -Pattern '\bno (threats|stealers|malware)\b( (found|detected|here))?|\b(PC|computer|system) is (clean|safe|protected)\b|\ball clear\b(?!["\.])' | ForEach-Object { "$($_.Filename):$($_.LineNumber): $($_.Line.Trim())" }) -join "`n" | Should BeNullOrEmpty
    }
}

if ($env:SPYCUT_E2E -eq '1' -and (Test-STAdmin)) {
    Describe 'Self-test against the real sensors (elevated)' {
        $paths = Use-Root 'live'
        $before = @{}; foreach ($n in 'FileSystem', 'ProcessCreation') { $before[$n] = [int](Get-STAuditSetting (Get-STAuditGuid $n)); Set-STAuditSetting (Get-STAuditGuid $n) ($before[$n] -bor 1) }
        $pump = New-Object SpyCut.Core.Pump((New-Object SpyCut.Core.TargetFilter), (Join-Path $TestDrive 'ledger.txt'), $env:SystemRoot)
        $pump.RespondEnabled = $false
        $net = New-Object SpyCut.Core.NetAccounting('SpyCutSelfTest')
        try {
            [void]$net.Start()
            $c = Initialize-STCanary; $pump.Canary.Path = $c.Path
            $pump.Start((New-STWatcherQuery), $false)
            $test = New-Object SpyCut.Core.SelfTest($pump, $net)
            function Run-Test { Start-STSelfTest -Test $test -Canary $c.Path -EventTimeoutMs 10000; for ($i = 0; $i -lt 900; $i++) { $r = $test.Take(); if ($r) { return $r }; Start-Sleep -Milliseconds 100 } }
            It 'sees its own read, process start, send and question for a name' {
                $c.Error | Should BeNullOrEmpty
                $r = Run-Test; $r.Problem | Should BeNullOrEmpty
                "$($r.Files) $($r.Processes) $($r.Network) $($r.Names)" | Should Be 'True True True True'
            }
            It 'notices that file auditing is off, repairs it and sees again' {
                Set-STAuditSetting (Get-STAuditGuid FileSystem) 0
                $r = Run-Test; $r.Files | Should Be $false; $r.Processes | Should Be $true
                (Repair-STSensors -Failed @('files') -Pump $pump -Net $net -Query (New-STWatcherQuery)).Cause | Should Be 'audit'
                (Run-Test).Files | Should Be $true
            }
            It 'counts a trace session that somebody else stopped, and starts it again' {
                $n = $net.Interruptions; & logman.exe stop SpyCutSelfTest -ets | Out-Null
                for ($i = 0; $i -lt 150 -and -not ($net.Interruptions -gt $n -and $net.Running); $i++) { Start-Sleep -Milliseconds 100 }
                $net.Interruptions | Should Be ($n + 1); $net.Running | Should Be $true
            }
        } finally {
            $pump.Dispose(); $net.Dispose()
            foreach ($n in $before.Keys) { Set-STAuditSetting (Get-STAuditGuid $n) $before[$n] }
            Set-STInstallRootOverride $null
        }
    }
}
