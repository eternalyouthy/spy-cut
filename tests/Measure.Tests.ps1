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

Describe 'Measure-RawDisk' {
    . (Join-Path $repo 'tools\Measure-RawDisk.ps1')
    # In a process of its own: a second copy of the core types would disturb the other tests.
    $child = {
        param($repo)
        $ErrorActionPreference = 'Stop'
        Import-Module "$repo\src\Common.psm1" -DisableNameChecking
        Add-Type -Path (@(Get-STCoreSourceFiles) + "$repo\tools\RawDiskTrace.cs") -ReferencedAssemblies System.Core
        $log = New-Object SpyCutTools.RawDiskLog
        $log.OwnPid = 7; $log.ImageOf = [Func[int, string]] { param($p) "C:\apps\p$p.exe" }
        $now = [datetime]::UtcNow
        function Join-Bytes([object[]]$Parts) { $m = New-Object IO.MemoryStream; foreach ($x in $Parts) { $b = if ($x -is [string]) { [Text.Encoding]::Unicode.GetBytes($x + [char]0) } else { [BitConverter]::GetBytes($x) }; $m.Write($b, 0, $b.Length) }; return , $m.ToArray() }
        function Send-Open([int]$V, [int]$ProcessId, [uint64]$File, [string]$Name, [int]$Cut = 0) {
            $b = if ($V) { Join-Bytes @([uint64]1, $File, [uint32]9, [uint32]0, [uint32]0, [uint32]0, $Name) } else { Join-Bytes @([uint64]1, [uint64]9, $File, [uint32]0, [uint32]0, [uint32]0, $Name) }
            $n = $b.Length; if ($Cut) { $b = [byte[]]$b[0..($Cut - 1)] }
            [SpyCutTools.RawDiskTrace]::Open($log, $V, $ProcessId, $b, 8, $n, $now)
        }
        function Send-Read([int]$V, [uint64]$File, [uint32]$Size) {
            $b = if ($V) { Join-Bytes @([uint64]0, [uint64]1, $File, [uint64]2, [uint32]9, $Size, [uint32]0, [uint32]0) } else { Join-Bytes @([uint64]0, [uint64]1, [uint64]9, $File, [uint64]2, $Size, [uint32]0) }
            [SpyCutTools.RawDiskTrace]::Read($log, $V, $b, 8, $now)
        }
        Send-Open 1 20 100 '\Device\HarddiskVolume3'; Send-Read 1 100 4096; Send-Read 1 100 4096
        Send-Open 1 20 101 '\Device\HarddiskVolume3'                                       # opened, never read
        Send-Open 0 21 102 '\Device\Harddisk0\DR0'; Send-Read 0 102 512
        Send-Open 1 22 103 '\Device\HarddiskVolume3\'; Send-Read 1 103 4096                 # the root folder
        Send-Open 1 22 100 '\Device\HarddiskVolume3\a.txt'; Send-Read 1 100 9999           # address used again for a file
        Send-Open 1 22 101 ('\Device\HarddiskVolume3\' + 'x' * 300) 40; Send-Read 1 101 9999  # long name, not copied
        Send-Open 1 7 104 '\Device\HarddiskVolume3'; Send-Read 1 104 4096                  # the probe itself
        [pscustomobject]@{
            Rows = @($log.Rows() | Sort-Object Image | ForEach-Object { "$($_.Image)|$($_.Kind)|$($_.Opens)|$($_.ReadOpens)|$($_.Reads)|$($_.Bytes)" })
            Own  = $log.Own('volume').ReadOpens
            Kinds = @('\Device\HarddiskVolume12', '\\.\C:', '\\.\PhysicalDrive1', '\Device\HarddiskVolumeShadowCopy4', '\Device\HarddiskVolume12\', '\Device\HarddiskVolume12\$MFT', '\Device\NamedPipe', '' | ForEach-Object { "$([SpyCutTools.RawDiskLog]::KindOf($_))" })
        } | ConvertTo-Json -Compress
    }
    $file = Join-Path $TestDrive 'raw.ps1'; [IO.File]::WriteAllText($file, [string]$child)
    $got = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $file $repo | Out-String) | ConvertFrom-Json

    It 'counts opens and reads of a whole drive, and nothing that belongs to a file' {
        ($got.Rows -join ' ') | Should Be 'C:\apps\p20.exe|volume|2|1|2|8192 C:\apps\p21.exe|disk|1|1|1|512'
        $got.Own | Should Be 1
    }
    It 'tells drives, disks and snapshots from files and folders' { ($got.Kinds -join ',') | Should Be 'volume,volume,disk,snapshot,,,,' }
    It 'sums up per program and names who would raise an alert' {
        function New-Raw($Image, $Kind, $Opens, $Read, $Bytes) { [pscustomobject]@{ Image = $Image; Kind = $Kind; Opens = $Opens; ReadOpens = $Read; Bytes = $Bytes } }
        $rows = (New-Raw 'C:\Windows\a.exe' 'volume' 3 1 1MB), (New-Raw 'C:\Windows\a.exe' 'disk' 1 1 1MB), (New-Raw 'C:\tools\b.exe' 'volume' 1 1 2MB), (New-Raw 'C:\tools\c.exe' 'volume' 5 0 0), (New-Raw 'System' 'volume' 1 1 10)
        $signer = { param($p) switch -Wildcard ($p) { '*a.exe' { [pscustomobject]@{ Status = 'Valid'; Signer = 'Microsoft Windows'; Microsoft = $true } } '*b.exe' { [pscustomobject]@{ Status = 'NotSigned'; Signer = $null; Microsoft = $false } } } }
        $p = @(Get-RawDiskSummary -Rows $rows -SignerOf $signer -Folders @{ Windows = 'C:\Windows' })
        (@($p | Sort-Object Program | ForEach-Object { "$($_.Program) $($_.Folder) $($_.SignedBy) $($_.Opened) $($_.Read) $($_.MB)" }) -join '; ') | Should Be 'a.exe Windows Microsoft 4 2 2; b.exe elsewhere UNSIGNED 1 1 2; c.exe elsewhere unknown 5 0 0; System Windows Windows 1 1 0'
        $v = (Get-RawDiskVerdict -Programs $p -Minutes 10 -Lost 0) -join ' '
        $v | Should Match '4 program\(s\).*3 of them read.*b\.exe \(UNSIGNED\)\.$'
        ((Get-RawDiskVerdict -Programs @($p | Where-Object { $_.Program -eq 'a.exe' }) -Minutes 1 -Lost 5) -join ' ') | Should Match 'stayed silent.*dropped 5'
        ((Get-RawDiskVerdict -Programs @() -Minutes 1 -Lost 0) -join ' ') | Should Match '^In 1 minutes 0 program'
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
