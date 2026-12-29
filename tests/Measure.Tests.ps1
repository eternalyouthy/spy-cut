# Milestone 5 measurement helpers, on synthetic samples only.
$repo = Split-Path -Parent $PSScriptRoot
. (Join-Path $repo 'tools\Measure-Soak.ps1')

function New-Row([int]$Min, [int]$ProcId, [double]$Mb, [int]$E63, [int]$E88, [int]$Handles = 500) {
    [pscustomobject]@{ utc = ([datetime]'2026-12-01T00:00:00Z').ToUniversalTime().AddMinutes($Min).ToString('o'); pid = $ProcId; privateMB = $Mb
                       handles = $Handles; received4663 = $E63; received4688 = $E88 }
}

Describe 'sim-exfil-race address guard' {
    . (Join-Path $repo 'tests\sim\sim-exfil-race.ps1') -Sink 'x'
    It 'accepts only loopback, private, link-local and unique-local addresses' {
        foreach ($a in '127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.254', '192.168.1.1', '169.254.1.1', '::1', 'fe80::1', 'fd00::1') {   # privacy-ok: range examples
            Test-LocalAddress ([Net.IPAddress]::Parse($a)) | Should Be $true
        }
        foreach ($a in '8.8.8.8', '172.32.0.1', '172.15.0.1', '192.169.0.1', '2001:db8::1', '192.0.2.1') {
            Test-LocalAddress ([Net.IPAddress]::Parse($a)) | Should Be $false
        }
    }
    It 'refuses a public sink' {
        { Resolve-SinkAddress '8.8.8.8' } | Should Throw
        (Resolve-SinkAddress '127.0.0.1').ToString() | Should Be '127.0.0.1'
    }
}

Describe 'sim-shadow-read decisions' {
    . (Join-Path $repo 'tests\sim\sim-shadow-read.ps1')
    function New-Case([string]$Case, [int]$Events, [string]$Problem) { [pscustomobject]@{ Case = $Case; Events = $Events; Error = $Problem } }
    It 'draws a conclusion only when the control case was audited and the copy could be opened' {
        (Get-ShadowVerdict @((New-Case 'control' 1), (New-Case 'shadow' 1), (New-Case 'older' 0))).Code | Should Be 0
        (Get-ShadowVerdict @((New-Case 'control' 1), (New-Case 'shadow' 0), (New-Case 'older' 0))).Code | Should Be 1
        (Get-ShadowVerdict @((New-Case 'control' 0), (New-Case 'shadow' 1))).Code | Should Be 2
        (Get-ShadowVerdict @((New-Case 'control' 1), (New-Case 'shadow' 0 'access denied'))).Code | Should Be 2
        (Get-ShadowVerdict @((New-Case 'control' 1))).Code | Should Be 2
    }
    It 'refuses when Windows might drop a restore point or the drive is nearly full' {
        Test-ShadowRoom -Existing 0 -Allocated 0 -Max 0 -Free 50GB | Should BeNullOrEmpty
        Test-ShadowRoom -Existing 2 -Allocated 3GB -Max 10GB -Free 50GB | Should BeNullOrEmpty
        Test-ShadowRoom -Existing 2 -Allocated 9.5GB -Max 10GB -Free 50GB | Should Match 'restore point'
        Test-ShadowRoom -Existing 0 -Allocated 0 -Max 0 -Free 1GB | Should Match 'free'
    }
}

Describe 'Get-SoakSummary' {
    It 'needs two samples' {
        Get-SoakSummary -Rows @((New-Row 0 1 50 0 0)) | Should BeNullOrEmpty
    }
    It 'computes rates across a watcher restart and the memory slope of the last process' {
        $rows = @(
            (New-Row 0 100 60 0 0), (New-Row 60 100 62 120 600),
            (New-Row 120 200 50 30 100),                                    # restart: counters start again
            (New-Row 180 200 51 90 400), (New-Row 240 200 52 150 700))
        $s = Get-SoakSummary -Rows $rows
        $s.hours | Should Be 4
        $s.restarts | Should Be 1
        $s.events4663PerMin | Should Be ([math]::Round((120 + 30 + 60 + 60) / 240, 2))
        $s.events4688PerMin | Should Be ([math]::Round((600 + 100 + 300 + 300) / 240, 2))
        $s.privateMBMax | Should Be 62
        $s.privateMBLast | Should Be 52
        $s.privateMBPerHour | Should Be 1
    }
    It 'sorts unordered samples and ignores counter drops inside one process' {
        $rows = @((New-Row 60 1 40 50 0), (New-Row 0 1 40 0 0), (New-Row 120 1 40 40 0))
        $s = Get-SoakSummary -Rows $rows
        $s.events4663PerMin | Should Be ([math]::Round(50 / 120, 2))
        $s.privateMBPerHour | Should Be 0
    }
}
