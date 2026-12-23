# emergency-restore.ps1: lockdown-record parsing, rule selection, state/config edits (synthetic data).
# The end-to-end test creates a harmless block rule (TEST-NET-1 only) and runs only elevated AND
# with SPYCUT_E2E=1 (CI, a throw-away VM).
$repo = Split-Path -Parent $PSScriptRoot
$script = Join-Path $repo 'emergency-restore.ps1'
. $script
$ErrorActionPreference = 'Continue'
$p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$e2e = $p.IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544') -and ($env:SPYCUT_E2E -eq '1')

function New-FakeRule($Name, $Group, $Action, $Enabled) {
    [pscustomobject]@{ Name = $Name; Grouping = $Group; Action = $Action; Enabled = $Enabled }
}

Describe 'emergency-restore.ps1 source' {
    It 'parses without errors' {
        $errs = $null
        [void][Management.Automation.Language.Parser]::ParseFile($script, [ref]$null, [ref]$errs)
        @($errs).Count | Should Be 0
    }
    It 'is pure ASCII (Windows PowerShell 5.1 reads BOM-less scripts in the ANSI code page)' {
        $bytes = [IO.File]::ReadAllBytes($script)
        @($bytes | Where-Object { $_ -gt 127 }).Count | Should Be 0
    }
    It 'imports no SpyCut module (must work with nothing else installed)' {
        (Get-Content -LiteralPath $script -Raw) -match 'Import-Module' | Should Be $false
    }
}

Describe 'Select-ERLockdownRules' {
    It 'selects enabled block rules in the SpyCut group' {
        $r = @(Select-ERLockdownRules @(
            (New-FakeRule 'SpyCut Lockdown Out' 'SpyCut' 0 $true),
            (New-FakeRule 'SpyCut Lockdown In' 'SpyCut' 0 $false),
            (New-FakeRule 'Some allow' 'SpyCut' 1 $true),
            (New-FakeRule 'Core Networking' '@FirewallAPI.dll,-25000' 0 $true)))
        $r.Count | Should Be 1
        $r[0].Name | Should Be 'SpyCut Lockdown Out'
    }
    It 'also catches our rules by name prefix if the group was changed' {
        @(Select-ERLockdownRules @((New-FakeRule 'SpyCut Lockdown Out' '' 0 $true))).Count | Should Be 1
    }
    It 'does not catch look-alike names of other software' {
        @(Select-ERLockdownRules @((New-FakeRule 'SpyCutper block' 'Other' 0 $true))).Count | Should Be 0
    }
    It 'tolerates null and empty input' {
        @(Select-ERLockdownRules @($null)).Count | Should Be 0
        @(Select-ERLockdownRules @()).Count | Should Be 0
    }
}

Describe 'Get-ERLockdownRecord' {
    It 'returns null without a lockdown section' {
        Get-ERLockdownRecord ([pscustomobject]@{ armed = @() }) | Should Be $null
        Get-ERLockdownRecord $null | Should Be $null
    }
    It 'reads adapters (objects or plain names) and valid profile values only' {
        $state = '{"lockdown":{"active":true,"disabledAdapters":[{"name":"Ethernet","interfaceGuid":"{11111111-2222-3333-4444-555555555555}"},"Wi-Fi"],"profilesTurnedOn":[1,4,8,"x"]}}' | ConvertFrom-Json
        $r = Get-ERLockdownRecord $state
        $r.Active | Should Be $true
        @($r.DisabledAdapters).Count | Should Be 2
        $r.DisabledAdapters[0].InterfaceGuid | Should Be '{11111111-2222-3333-4444-555555555555}'
        $r.DisabledAdapters[1].Name | Should Be 'Wi-Fi'
        ($r.ProfilesTurnedOn -join ',') | Should Be '1,4'
    }
    It 'tolerates a partial record' {
        $r = Get-ERLockdownRecord ('{"lockdown":{}}' | ConvertFrom-Json)
        $r.Active | Should Be $false
        @($r.DisabledAdapters).Count | Should Be 0
    }
}

Describe 'Get-ERDistrust (whose folder is it?)' {
    It 'takes orders only from a folder of administrators' {
        Get-ERDistrust ([Environment]::GetFolderPath('System')) | Should BeNullOrEmpty
        Get-ERDistrust (Join-Path $TestDrive 'not there') | Should BeNullOrEmpty
        $d = Join-Path $TestDrive 'planted'; [void][IO.Directory]::CreateDirectory($d)
        Get-ERDistrust ([Environment]::GetFolderPath('System')), $d | Should Match 'belongs to|can change'
        $j = Join-Path $TestDrive 'planted-link'; $null = & cmd.exe /c mklink /J "$j" "$d"
        try { Get-ERDistrust $j | Should Match 'junction' } finally { [IO.Directory]::Delete($j, $false) }
    }
}

Describe 'Set-ERStateRestored' {
    It 'ends the lockdown, clears the hotlist and keeps everything else' {
        $s = '{"schemaVersion":1,"armed":[{"path":"x"}],"lockdown":{"active":true,"startedUtc":"2026-01-01T00:00:00Z"},"hotlist":[{"image":"a"}]}' | ConvertFrom-Json
        Set-ERStateRestored -State $s -Utc '2026-01-01T00:05:00Z' | Should Be $true
        $s.lockdown.active | Should Be $false
        $s.lockdown.endedBy | Should Be 'emergency-restore'
        $s.lockdown.endId | Should Match '^[0-9a-f]{32}$'
        $s.lockdown.startedUtc | Should Be '2026-01-01T00:00:00Z'
        @($s.hotlist).Count | Should Be 0
        @($s.armed).Count | Should Be 1
    }
    It 'changes nothing when there is no lockdown and no hotlist' {
        Set-ERStateRestored -State ('{"armed":[]}' | ConvertFrom-Json) -Utc 'x' | Should Be $false
    }
    It 'writes an ended record even when the record or the whole file was lost, so the watcher stops blocking' {
        $dir = Join-Path $TestDrive 'er'; New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $p = Join-Path $dir 'state.json'
        foreach ($t in $null, '{ "lockdown": {"active": tr', '', '[]') {
            if ($null -ne $t) { [IO.File]::WriteAllText($p, $t) }
            $s = Get-ERStateForUpdate $p 'u'
            Set-ERStateRestored -State $s -Utc '2026-01-01T00:05:00Z' -Always | Should Be $true
            Save-ERJson $s $p
            $b = Read-ERJson $p
            $b.lockdown.active | Should Be $false; $b.lockdown.endedUtc | Should Be '2026-01-01T00:05:00Z'
            Remove-Item -LiteralPath $p
        }
        @(Get-ChildItem -LiteralPath $dir -Filter 'state.damaged-*.json').Count | Should Be 3
        [IO.File]::WriteAllText($p, '{"armed":[{"path":"x"}]}')
        @((Get-ERStateForUpdate $p 'u').armed).Count | Should Be 1                  # a good file is kept
    }
    It 'uses the lock file of Invoke-STLocked' {
        (Get-Content -LiteralPath (Join-Path $repo 'src\Common.psm1') -Raw) | Should Match ([regex]::Escape("(Join-Path $" + "dir '$($script:LockFile)')"))
    }
}

Describe 'Set-ERConfigTestMode and JSON round trip' {
    It 'switches Armed to Test and returns the old mode' {
        $c = '{"mode":"Armed","core":{"loadMode":"dll"}}' | ConvertFrom-Json
        Set-ERConfigTestMode $c | Should Be 'Armed'
        $c.mode | Should Be 'Test'
        $c.core.loadMode | Should Be 'dll'
    }
    It 'returns null for a config without a mode' {
        Set-ERConfigTestMode ('{"x":1}' | ConvertFrom-Json) | Should Be $null
    }
    It 'keeps deep structures and one-element arrays when saving' {
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ("st-er-" + [guid]::NewGuid().ToString('N') + '.json')
        try {
            $c = '{"mode":"Armed","discovery":{"apps":[{"users":[{"profiles":[{"items":[{"a":{"b":{"c":1}}}]}]}]}]},"one":["x"]}' | ConvertFrom-Json
            [void](Set-ERConfigTestMode $c)
            Save-ERJson $c $tmp
            $back = [IO.File]::ReadAllText($tmp) | ConvertFrom-Json
            $back.mode | Should Be 'Test'
            $back.discovery.apps[0].users[0].profiles[0].items[0].a.b.c | Should Be 1
            @($back.one).Count | Should Be 1
        } finally { Remove-Item -LiteralPath $tmp, "$tmp.tmp" -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'emergency restore end to end (elevated CI only)' {
    It 'disables an enabled SpyCut block rule' -Skip:(-not $e2e) {
        $fw = New-Object -ComObject HNetCfg.FwPolicy2
        $rule = New-Object -ComObject HNetCfg.FWRule
        $rule.Name = 'SpyCut E2E test'; $rule.Grouping = 'SpyCut'
        $rule.Direction = 2; $rule.Action = 0; $rule.Protocol = 256
        $rule.RemoteAddresses = '192.0.2.1'          # TEST-NET-1, never routed
        $rule.Enabled = $true
        $fw.Rules.Add($rule)
        try {
            $ps = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
            & $ps -NoProfile -ExecutionPolicy Bypass -File $script -NonInteractive -KeepProtection | Out-Null
            ($fw.Rules | Where-Object { $_.Name -eq 'SpyCut E2E test' }).Enabled | Should Be $false
        } finally { $fw.Rules.Remove('SpyCut E2E test') }
    }
}
