# Milestone 3b (D51): the lockdown that a generic "turn the network back on" step does not lift.
# WFP filter plan, the guard's decisions (synthetic state.json), undo attempts in the report, the restore
# contract. Nothing here needs elevation or changes the network, except the block marked E2E (elevated AND
# SPYCUT_E2E=1, as in CI), which adds the TEST-NET-only filters and removes them again.
$repo = Split-Path -Parent $PSScriptRoot
foreach ($m in 'Common', 'Engine', 'Lockdown', 'Quarantine', 'Response') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
Import-STCore
$e2e = (Test-STAdmin) -and ($env:SPYCUT_E2E -eq '1')

function New-StateFile([string]$Path, [string]$Json) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    [IO.File]::WriteAllText($Path, $Json, (New-Object Text.UTF8Encoding($false)))
}

Describe 'WFP filter plan (pure)' {
    It 'lays the structs out as the SDK does' {
        if ([IntPtr]::Size -eq 8) {
            [SpyCut.Core.Wfp]::FilterStructSize | Should Be 200
            [SpyCut.Core.Wfp]::ConditionStructSize | Should Be 40
        }
    }
    It 'blocks everything in and out, IPv4 and IPv6, and lets loopback through' {
        $p = @([SpyCut.Core.Wfp]::Plan((New-Object SpyCut.Core.WfpOptions)))
        $p.Count | Should Be 8
        $blocks = @($p | Where-Object { -not $_.Permit })
        $blocks.Count | Should Be 4
        @($blocks | Where-Object { $_.Conditions.Count -ne 0 }).Count | Should Be 0           # unconditional
        (@($blocks | ForEach-Object { $_.Layer } | Sort-Object -Unique)).Count | Should Be 4    # connect + accept, v4 + v6
        $loop = @($p | Where-Object { $_.Permit })
        $loop.Count | Should Be 4
        foreach ($f in $loop) {
            $f.Weight | Should BeGreaterThan 1
            $f.Conditions.Count | Should Be 1
            $f.Conditions[0].Text | Should Be 'loopback'
        }
    }
    It 'adds the RDP-from-LAN permits only with KeepRdpFromLan, inbound only' {
        $o = New-Object SpyCut.Core.WfpOptions; $o.KeepRdpFromLan = $true
        $p = @([SpyCut.Core.Wfp]::Plan($o))
        $p.Count | Should Be 10
        $rdp = @($p | Where-Object { $_.Name -like '*RDP*' })
        $rdp.Count | Should Be 2
        foreach ($f in $rdp) {
            $f.Permit | Should Be $true
            (@([SpyCut.Core.WfpIds]::LayerAcceptV4, [SpyCut.Core.WfpIds]::LayerAcceptV6) -contains $f.Layer) | Should Be $true
            ($f.Conditions | ForEach-Object { $_.Text }) -join '|' | Should Match 'local port 3389\|TCP\|UDP\|remote'
        }
        (@($rdp | Where-Object { $_.Layer -eq [SpyCut.Core.WfpIds]::LayerAcceptV4 })[0].Conditions | Where-Object { $_.Type -eq 0x100 } | ForEach-Object { $_.Text }) -join ',' |
            Should Be 'remote 10.0.0.0/8,remote 172.16.0.0/12,remote 192.168.0.0/16,remote 169.254.0.0/16'      # privacy-ok: RFC 1918 / link-local range literals
    }
    It 'computes IPv4 masks in host order' {
        $o = New-Object SpyCut.Core.WfpOptions; $o.KeepRdpFromLan = $true
        $c = @(@([SpyCut.Core.Wfp]::Plan($o)) | Where-Object { $_.Name -like '*RDP*IPv4' })[0].Conditions | Where-Object { $_.Text -eq 'remote 172.16.0.0/12' }    # privacy-ok: RFC 1918 range literal
        $c.V4Mask | Should Be ([uint32]4293918720)     # 0xFFF00000
        $c.Value | Should Be ([uint32]2886729728)      # 0xAC100000
    }
    It 'scopes only the blocks to TEST-NET in the end-to-end test mode' {
        $o = New-Object SpyCut.Core.WfpOptions; $o.TestNetOnly = $true
        $p = @([SpyCut.Core.Wfp]::Plan($o))
        foreach ($f in @($p | Where-Object { -not $_.Permit })) {
            $f.Conditions.Count | Should Be 1
            $f.Conditions[0].Text | Should Match '192\.0\.2\.0/24|2001:db8::/32'
        }
    }
    It 'uses only known, unique keys, and emergency-restore deletes every one of them' {
        $all = @([SpyCut.Core.WfpIds]::AllFilters() | ForEach-Object { $_.ToString() })
        @($all | Select-Object -Unique).Count | Should Be $all.Count
        $o = New-Object SpyCut.Core.WfpOptions; $o.KeepRdpFromLan = $true
        foreach ($f in [SpyCut.Core.Wfp]::Plan($o)) { $all -contains $f.Key.ToString() | Should Be $true }
        . (Join-Path $repo 'emergency-restore.ps1')
        ((@($script:WfpFilterKeys) | Sort-Object) -join ',') | Should Be ((@($all) | Sort-Object) -join ',')
    }
    It 'names the E2E firewall rules exactly like the real ones' {
        ((Get-STFirewallRuleSpecs -TestNetOnly | ForEach-Object { $_.Name }) -join ',') | Should Be ((Get-STFirewallRuleSpecs | ForEach-Object { $_.Name }) -join ',')
        @(Get-STFirewallRuleSpecs -TestNetOnly | Where-Object { $_.RemoteAddresses -ne '192.0.2.0/24' }).Count | Should Be 0
    }
}

Describe 'Response options and the lockdown record' {
    It 'turns the WFP layer on by default and never the TEST-NET scope' {
        $o = Get-STResponseOptions ([pscustomobject]@{ response = [pscustomobject]@{} })
        $o.wfp | Should Be $true
        $o.lockdownTestNetOnly | Should Be $false
        (Get-STResponseOptions ([pscustomobject]@{ response = [pscustomobject]@{ wfp = $false } })).wfp | Should Be $false
    }
    It 'records the WFP layer and merges methods without repeats' {
        $s = [pscustomobject]@{}
        [void](Set-STLockdownRecord -State $s -IncidentId 'a' -Method 'wfp+firewall' -Rules @('SpyCut block outbound') -Wfp)
        [void](Set-STLockdownRecord -State $s -IncidentId 'b' -Method 'firewall' -Adapters @([pscustomobject]@{ ok = $true; name = 'Ethernet'; interfaceGuid = '{11111111-2222-3333-4444-555555555555}' }))
        [void](Set-STLockdownRecord -State $s -IncidentId 'c' -Method 'adapters')
        $s.lockdown.wfp | Should Be $true
        $s.lockdown.method | Should Be 'wfp+firewall+adapters'
        (@($s.lockdown.incidents) -join ',') | Should Be 'a,b,c'
        $g = Get-STGuardArming $s.lockdown
        $g.Wfp | Should Be $true
        (@($g.Rules) -join ',') | Should Be 'SpyCut block outbound'
        (@($g.AdapterGuids) -join ',') | Should Be '{11111111-2222-3333-4444-555555555555}'
    }
    It 'arms nothing from a pre-WFP record but its rules' {
        $g = Get-STGuardArming ([pscustomobject]@{ active = $true; method = 'firewall'; rules = @('SpyCut block inbound'); disabledAdapters = @() })
        $g.Wfp | Should Be $false
        @($g.Rules).Count | Should Be 1
    }
}

Describe 'Lockdown guard decisions (synthetic state.json)' {
    $armed = [datetime]::UtcNow
    It 'stays on while the record is active, missing, unreadable or ended before it was armed' {
        $by = $null
        [SpyCut.Core.LockdownGuard]::Wanted('{"lockdown":{"active":true}}', $armed, [ref]$by) | Should Be $true
        [SpyCut.Core.LockdownGuard]::Wanted('{"schemaVersion":1}', $armed, [ref]$by) | Should Be $true
        [SpyCut.Core.LockdownGuard]::Wanted('{"lockdown": {"active": false, "endedUtc": "', $armed, [ref]$by) | Should Be $true
        [SpyCut.Core.LockdownGuard]::Wanted('', $armed, [ref]$by) | Should Be $true
        [SpyCut.Core.LockdownGuard]::Wanted(('{"lockdown":{"active":false,"endedUtc":"' + $armed.AddMinutes(-5).ToString('o') + '","endedBy":"restore-ui"}}'), $armed, [ref]$by) | Should Be $true
        [SpyCut.Core.LockdownGuard]::Wanted('{"lockdown":{"active":false,"endedUtc":null}}', $armed, [ref]$by) | Should Be $true
    }
    It 'stands down only for a restore recorded after it was armed, and names who ended it' {
        $by = $null
        $json = '{"lockdown":{"active":false,"endedUtc":"' + $armed.AddSeconds(1).ToString('o') + '","endedBy":"emergency-restore"},"hotlist":[]}'
        [SpyCut.Core.LockdownGuard]::Wanted($json, $armed, [ref]$by) | Should Be $false
        $by | Should Be 'emergency-restore'
        $ms = ([DateTimeOffset]$armed.AddSeconds(2)).ToUnixTimeMilliseconds()
        [SpyCut.Core.LockdownGuard]::Wanted(('{"lockdown":{"active":false,"endedUtc":"\/Date(' + $ms + ')\/"}}'), $armed, [ref]$by) | Should Be $false
    }
    It 'goes by the id of the restore, not by the clock' {
        $by = $null; $W = [SpyCut.Core.LockdownGuard]
        $rec = { param($id, $utc) '{"lockdown":{"active":false,"endedUtc":"' + $utc.ToString('o') + '","endedBy":"restore-ui","endId":"' + $id + '"}}' }
        # clock put back an hour before the restore: still a new restore
        $W::Wanted((& $rec 'new' $armed.AddHours(-1)), $armed, 'old', [ref]$by) | Should Be $false; $by | Should Be 'restore-ui'
        $W::Wanted((& $rec 'new' $armed.AddHours(-1)), $armed, '', [ref]$by) | Should Be $false
        # the restore of the lockdown before this one, with a clock that ran ahead then
        $W::Wanted((& $rec 'old' $armed.AddHours(1)), $armed, 'old', [ref]$by) | Should Be $true
        # state.json could not be read when the guard was armed, or a record without an id: the time decides
        $W::Wanted((& $rec 'x' $armed.AddHours(-1)), $armed, $W::UnknownEnd, [ref]$by) | Should Be $true
        $W::Wanted((& $rec 'x' $armed.AddHours(1)), $armed, $W::UnknownEnd, [ref]$by) | Should Be $false
        $W::Wanted((& $rec '' $armed.AddHours(-1)), $armed, 'old', [ref]$by) | Should Be $true
        $W::EndIdOf((& $rec 'abc' $armed), $false) | Should Be 'abc'
        $W::EndIdOf([NullString]::Value, $true) | Should Be ''
        foreach ($t in '{ broken', '[]', '') { $W::EndIdOf($t, $false) | Should Be $W::UnknownEnd }
        $W::EndIdOf([NullString]::Value, $false) | Should Be $W::UnknownEnd
    }
    It 'the guard remembers the restore it found when it was armed' {
        $p0 = New-Object SpyCut.Core.Pump((New-Object SpyCut.Core.TargetFilter), "$TestDrive\led2.txt", [Environment]::GetFolderPath('Windows'))
        $g = New-Object SpyCut.Core.LockdownGuard($p0); $g.StatePath = Join-Path $TestDrive 'ids\state.json'
        Import-Module (Join-Path $repo 'src\Restore.psm1') -DisableNameChecking
        $s = [pscustomobject]@{ armed = @() }; [void](Set-STStateRestored -State $s -Always -Utc ([datetime]::UtcNow.AddHours(2).ToString('o')))
        New-StateFile $g.StatePath ($s | ConvertTo-Json -Depth 5)
        $g.Arm($true, [string[]]@(), [string[]]@()); $g.ArmedEndId | Should Be $s.lockdown.endId; $by = $null
        $g.StandDownIfEnded(($s | ConvertTo-Json -Depth 5), [ref]$by) | Should Be $false          # dated in the future, but the old one
        $s.lockdown.active = $true; [void](Set-STStateRestored -State $s -Utc ([datetime]::UtcNow.AddHours(-3).ToString('o')))
        $g.StandDownIfEnded(($s | ConvertTo-Json -Depth 5), [ref]$by) | Should Be $true
        $p0.Dispose()
    }
    It 'keeps the guard of a lockdown whose record is not written yet, or whose state.json was lost' {
        $by = $null
        $f = New-Object SpyCut.Core.TargetFilter
        $pump0 = New-Object SpyCut.Core.Pump($f, "$TestDrive\led0.txt", [Environment]::GetFolderPath('Windows'))
        $g = New-Object SpyCut.Core.LockdownGuard($pump0)
        $old = '{"lockdown":{"active":false,"endedUtc":"' + [datetime]::UtcNow.AddMinutes(-5).ToString('o') + '","endedBy":"restore-ui"}}'
        $g.Arm($true, [string[]]@(), [string[]]@())
        foreach ($t in $old, '{"armed":[]}', '{ broken', '') { $g.StandDownIfEnded($t, [ref]$by) | Should Be $false }
        $g.StandDownIfEnded([NullString]::Value, [ref]$by) | Should Be $false
        $g.Armed | Should Be $true
        Start-Sleep -Milliseconds 20
        # what the restore paths write when the record was lost
        $s = [pscustomobject]@{ armed = @() }
        Import-Module (Join-Path $repo 'src\Restore.psm1') -DisableNameChecking
        [void](Set-STStateRestored -State $s -Always)
        $g.StandDownIfEnded(($s | ConvertTo-Json -Depth 5), [ref]$by) | Should Be $true
        $by | Should Be 'restore-ui'
        $g.Armed | Should Be $false
        $pump0.Dispose()
    }
    It 'guards a lockdown of which only one rule came on' {
        $f = New-Object SpyCut.Core.TargetFilter
        $pump0 = New-Object SpyCut.Core.Pump($f, "$TestDrive\led1.txt", [Environment]::GetFolderPath('Windows'))
        $g = New-Object SpyCut.Core.LockdownGuard($pump0)
        $r = New-Object SpyCut.Core.LockdownResult
        $g.ArmFrom($r); $g.Armed | Should Be $false
        $r.RulesEnabled.Add('SpyCut block outbound')
        $g.ArmFrom($r); $g.Armed | Should Be $true
        $pump0.Dispose()
    }
    It 'parses the JSON our writers produce (BOM, escapes, nesting, numbers)' {
        $o = [SpyCut.Core.MiniJson]::Parse([char]0xFEFF + '{ "a": [1, 2.5e1, -3], "b": { "c": "x\"y\\z\u00e9" }, "d": null, "e": false }')
        $o['a'][1] | Should Be 25
        $o['b']['c'] | Should Be ('x"y\z' + [char]0xE9)
        $o.ContainsKey('d') | Should Be $true
        $o['e'] | Should Be $false
        { [SpyCut.Core.MiniJson]::Parse('{"a":1} x') } | Should Throw
    }

    $rule = 'SpyCut e2e guard test ' + [guid]::NewGuid().ToString('N').Substring(0, 6)     # never exists unless the elevated run recreates it (TEST-NET only)
    $statePath = Join-Path $TestDrive 'data\state.json'
    $pump = New-Object SpyCut.Core.Pump($null, (Join-Path $TestDrive 'ledger.txt'), [Environment]::GetFolderPath('Windows'))
    function New-Guard {
        $g = New-Object SpyCut.Core.LockdownGuard($pump)
        $g.StatePath = $statePath; $g.UseWfp = $false; $g.EnsureProfiles = $false; $g.MessageBoxes = $false
        $spec = New-Object SpyCut.Core.FirewallRuleSpec
        $spec.Name = $rule; $spec.Direction = 2; $spec.Protocol = 256; $spec.RemoteAddresses = '192.0.2.1'; $spec.Description = 'SpyCut test (TEST-NET only)'
        $g.RuleSpecs = [SpyCut.Core.FirewallRuleSpec[]]@($spec)
        return $g
    }
    function Clear-Queue { $x = $null; while ($pump.Queue.TryTake([ref]$x, 0)) { } }
    function Remove-TestRule { try { $fw = New-Object -ComObject HNetCfg.FwPolicy2; foreach ($i in 1..3) { $fw.Rules.Remove($rule) } } catch { } }

    It 'does nothing while not armed' {
        $g = New-Guard
        $g.CheckOnce($true, 'test') | Should Be $null
    }
    It 'notices a deleted rule, stands down for a restore recorded after arming, and reports that' {
        Clear-Queue
        $g = New-Guard
        $g.Arm($false, [string[]]@($rule), [string[]]@())
        New-StateFile $statePath ('{"lockdown":{"active":false,"endedUtc":"' + [datetime]::UtcNow.AddSeconds(1).ToString('o') + '","endedBy":"restore-ui"}}')
        $a = $g.CheckOnce($true, 'test')
        $a.Disarmed | Should Be 'restore-ui'
        $a.Changes -join ';' | Should Match 'deleted'
        $g.Armed | Should Be $false
        $it = $null; $pump.Queue.TryTake([ref]$it, 0) | Should Be $true
        $it.Type | Should Be 'lockdown-ended'
    }
    It 'counts every undo while the lockdown is recorded active and rate-limits the message box' {
        Clear-Queue
        $g = New-Guard
        $g.BoxIntervalMs = 600000
        New-StateFile $statePath '{"lockdown":{"active":true}}'
        $g.Arm($false, [string[]]@($rule), [string[]]@())
        try {
            $a1 = $g.CheckOnce($true, 'test')
            $a1.Number | Should Be 1
            $a1.BoxSent | Should Be $true                      # would show one (boxes are off in tests)
            $a1.BoxSessions | Should Be 0
            $a1.Changes -join ';' | Should Match ([regex]::Escape($rule))
            if ($a1.Ok) { Remove-TestRule }                    # elevated: the guard really recreated the TEST-NET rule
            $a2 = $g.CheckOnce($true, 'test')
            $a2.Number | Should Be 2
            $a2.BoxSent | Should Be $false
            if ($a2.Ok) { Remove-TestRule }
            $g.BoxIntervalMs = 0
            $a3 = $g.CheckOnce($true, 'test')
            $a3.BoxSent | Should Be $true
            $a3.AttemptsSinceLastBox | Should Be 1
            $g.Armed | Should Be $true
            $n = 0; $it = $null; while ($pump.Queue.TryTake([ref]$it, 0)) { if ($it.Type -eq 'lockdown-undo') { $n++ } }
            $n | Should Be 3
        } finally { Remove-TestRule }
    }
    It 'says in the box how often it was tried since the last one' {
        $g = New-Guard
        $g.RestoreHint = "double-click the 'SpyCut' shortcut on your Desktop"
        $t = $g.BoxText(4, [datetime]::UtcNow.AddSeconds(-20))
        $t | Should Match 'either you or a malicious program'
        $t | Should Match "double-click the 'SpyCut' shortcut"
        $t | Should Match '4 more attempts since'
        $g.BoxText(0, [datetime]::MinValue) | Should Not Match 'more attempt'
    }
    It 'moves "armed since" forward on every arming (a new lockdown after a restore is guarded again)' {
        $g = New-Guard
        $g.Arm($false, [string[]]@($rule), [string[]]@())
        $t1 = $g.ArmedUtc
        Start-Sleep -Milliseconds 20
        $g.Arm($false, [string[]]@(), [string[]]@())
        $g.ArmedUtc | Should BeGreaterThan $t1
    }
    $pump.Dispose()
}

Describe 'Network adapters when the list of them was lost (D71)' {
    $nics = { [pscustomobject]@{ Name = 'Ethernet'; InterfaceGuid = '{11111111-2222-3333-4444-555555555555}'; HardwareInterface = $true; AdminStatus = 'Down' }
              [pscustomobject]@{ Name = 'Wi-Fi'; InterfaceGuid = '{11111111-2222-3333-4444-555555555556}'; HardwareInterface = $true; AdminStatus = 'Up' }
              [pscustomobject]@{ Name = 'vEthernet'; InterfaceGuid = '{11111111-2222-3333-4444-555555555557}'; HardwareInterface = $false; AdminStatus = 'Down' } }
    function Names($s) { @(Get-STLostAdapters -State $s -List $nics | ForEach-Object { $_.name }) -join ',' }
    It 'turns on what is off only if state.json was lost' {
        Names $null | Should Be 'Ethernet'
        Names ([pscustomobject]@{ recoveredUtc = '2026-01-01T00:00:00Z' }) | Should Be 'Ethernet'
        Names ([pscustomobject]@{ recoveredUtc = '2026-01-01T00:00:00Z'; lockdown = [pscustomobject]@{ active = $true; disabledAdapters = @(); adaptersUnknown = $true } }) | Should Be 'Ethernet'
        Names ([pscustomobject]@{ armed = @() }) | Should Be ''                                                          # adapters the user turned off stay off
        Names ([pscustomobject]@{ lockdown = [pscustomobject]@{ active = $true; disabledAdapters = @() } }) | Should Be ''
        Names ([pscustomobject]@{ recoveredUtc = '2026-01-01T00:00:00Z'; lockdown = [pscustomobject]@{ active = $true; disabledAdapters = @() } }) | Should Be ''      # a lockdown after the loss
        Names ([pscustomobject]@{ recoveredUtc = '2026-01-01T00:00:00Z'; lockdown = [pscustomobject]@{ active = $true; adaptersUnknown = $true; disabledAdapters = @([pscustomobject]@{ name = 'Ethernet' }) } }) | Should Be ''
    }
}

Describe 'Undo attempts in the incident report' {
    Set-STInstallRootOverride (Join-Path $TestDrive 'pd\SpyCut')
    Reset-STIncidents
    $e = New-Object SpyCut.Core.RawEvent
    $e.EventId = 4663; $e.ProcessId = 4242; $e.ProcessName = 'X:\t\a.exe'; $e.ObjectName = 'X:\ud\Default\Login Data'; $e.TimeUtc = [datetime]::UtcNow; $e.AccessMask = 1
    $d = New-Object SpyCut.Core.Decision
    $d.Target = New-Object SpyCut.Core.TargetHit; $d.Target.AppName = 'Google Chrome (TESTPC\alice)'; $d.Target.Items = 'Login Data'
    $d.ObjectName = $e.ObjectName; $d.Image = $e.ProcessName
    $it = New-Object SpyCut.Core.PumpItem; $it.Type = 'alert'; $it.Event = $e; $it.Decision = $d
    $inc = Add-STIncidentItem -Item $it -Mode Armed -NoReportFile
    Save-STJson -InputObject ([pscustomobject]@{ lockdown = [pscustomobject]@{ active = $true; incidentId = $inc.id; incidents = @($inc.id) } }) -Path (Get-STPaths).State

    function New-Attempt([int]$N, [bool]$Box) {
        $a = New-Object SpyCut.Core.GuardAttempt
        $a.Number = $N; $a.Utc = [datetime]::UtcNow; $a.Trigger = 'firewall-event'; $a.Ok = $true; $a.DetectToRepairMs = 12.34; $a.BoxSent = $Box
        $a.Changes.Add('firewall turned off for profile(s): Public'); $a.Repairs.Add('firewall rules enabled')
        return $a
    }
    It 'lists one attempt and says it was blocked again' {
        $r = Add-STLockdownAttempt -Attempt (New-Attempt 1 $true)
        $r.id | Should Be $inc.id
        $inc.lockdownUndoCount | Should Be 1
        $inc.verdict | Should Match 'tried to turn the network back on \(1 time'
        $txt = Format-STIncidentText $inc
        $txt | Should Match '5a\. ATTEMPTS TO TURN THE NETWORK BACK ON: 1'
        $txt | Should Match 'firewall turned off for profile\(s\): Public'
        $txt | Should Match 're-applied after 12\.3 ms'
        $txt | Should Not Match 'likely still active malware'
    }
    It 'calls repeated attempts likely active malware' {
        [void](Add-STLockdownAttempt -Attempt (New-Attempt 2 $false))
        [void](Add-STLockdownAttempt -Attempt (New-Attempt 3 $false))
        $inc.lockdownUndoCount | Should Be 3
        $inc.verdict | Should Match 'keeps trying to turn the network back on \(3 times\): likely still active malware'
        Format-STIncidentText $inc | Should Match 'likely still active malware'
    }
    It 'no longer tells the user that a netsh command lifts the lockdown' {
        $inc.response = [pscustomobject]@{ armed = $true; killed = $true; offenderGone = $false; offenderProtected = $false; lockdownOk = $true; lockdownAlreadyActive = $false
                                           lockdownAttempted = $true; eventToKillMs = 1; eventToFreezeMs = 1; eventToLockdownMs = 2; members = @(); connections = @() }
        $txt = Format-STIncidentText $inc
        $txt | Should Not Match 'netsh advfirewall'
        $txt | Should Match 'does NOT bring the network back'
    }
    Reset-STIncidents
    Set-STInstallRootOverride $null
}

Describe 'WFP lockdown filters (elevated, SPYCUT_E2E=1 only; TEST-NET scope, never the real network)' {
    $skip = -not $e2e
    $busy = $false
    if ($e2e) {
        $st = $null; try { $st = Read-STJson (Get-STPaths).State } catch { }
        $busy = (Test-STLockdownActive $st) -or ([SpyCut.Core.Wfp]::CountPresent() -gt 0)     # never touch a real lockdown
    }
    $o = New-Object SpyCut.Core.WfpOptions; $o.TestNetOnly = $true
    It 'finds the four ALE layers on this Windows build' -Skip:$skip {
        foreach ($n in 'LayerConnectV4', 'LayerConnectV6', 'LayerAcceptV4', 'LayerAcceptV6') {
            $err = $null
            [SpyCut.Core.Wfp]::LayerExists([SpyCut.Core.WfpIds]::$n, [ref]$err) | Should Be $true
        }
    }
    It 'adds the filters in one transaction, re-adds a deleted one through the guard, and removes them' -Skip:($skip -or $busy) {
        $base = [SpyCut.Core.Wfp]::InstallBase()
        $base.Ok | Should Be $true
        $statePath = Join-Path $TestDrive 'data\state.json'
        New-StateFile $statePath '{"lockdown":{"active":true}}'
        $pump = New-Object SpyCut.Core.Pump($null, (Join-Path $TestDrive 'l.txt'), [Environment]::GetFolderPath('Windows'))
        $g = New-Object SpyCut.Core.LockdownGuard($pump)
        $g.StatePath = $statePath; $g.Wfp = $o; $g.EnsureProfiles = $false; $g.MessageBoxes = $false
        try {
            $a = [SpyCut.Core.Wfp]::Apply($o)
            $a.Ok | Should Be $true
            $a.Added | Should Be 8
            Write-Host ("      WFP filters added in {0:N1} ms" -f $a.Ms)
            ([SpyCut.Core.Wfp]::Query($o)).Missing.Count | Should Be 0
            $again = [SpyCut.Core.Wfp]::Apply($o)
            $again.Added | Should Be 0; $again.Present | Should Be 8
            $g.Start()
            $g.Arm($true, [string[]]@(), [string[]]@())
            $sw = [Diagnostics.Stopwatch]::StartNew()
            [SpyCut.Core.Wfp]::DeleteFilter([SpyCut.Core.WfpIds]::BlockOutV4) | Should Be $null
            while ($sw.ElapsedMilliseconds -lt 5000 -and ([SpyCut.Core.Wfp]::Query($o)).Missing.Count -gt 0) { Start-Sleep -Milliseconds 5 }
            $ms = $sw.ElapsedMilliseconds
            ([SpyCut.Core.Wfp]::Query($o)).Missing.Count | Should Be 0
            Write-Host ("      deleted filter back after {0} ms (subscription: {1})" -f $ms, $(if ($g.SubscriptionError) { $g.SubscriptionError } else { 'ok' }))
            $it = $null; $got = $false; $sw.Restart()
            while (-not $got -and $sw.ElapsedMilliseconds -lt 3000) { if ($pump.Queue.TryTake([ref]$it, 100) -and $it.Type -eq 'lockdown-undo') { $got = $true } }
            $got | Should Be $true
            $it.Guard.Changes -join ';' | Should Match 'WFP filter\(s\) deleted'
            # a restore: record first, then lift; the guard stands down instead of fighting it
            New-StateFile $statePath ('{"lockdown":{"active":false,"endedUtc":"' + [datetime]::UtcNow.ToString('o') + '","endedBy":"restore-ui"}}')
            $r = [SpyCut.Core.Wfp]::Remove($false)
            $r.Ok | Should Be $true
            Start-Sleep -Milliseconds 1500
            [SpyCut.Core.Wfp]::CountPresent() | Should Be 0
            $g.Armed | Should Be $false
        } finally {
            $g.Dispose(); $pump.Dispose()
            [void][SpyCut.Core.Wfp]::Remove($false)
        }
    }
}
