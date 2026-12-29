# Pester 3.4+ (the version that ships with Windows) - legacy "Should Be" syntax on purpose.
$repo = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $repo 'src\Common.psm1') -Force -DisableNameChecking

Describe 'Expand-STUserPath' {
    $vars = @{ USERPROFILE = 'X:\Profiles\alice'; OneDrive = 'X:\Profiles\alice\OneDrive' }

    It 'uses the target user''s profile, never the caller''s' {
        Expand-STUserPath -Value '%USERPROFILE%\Desktop' -UserVars $vars | Should Be 'X:\Profiles\alice\Desktop'
    }
    It 'expands user environment variables such as %OneDrive%' {
        Expand-STUserPath -Value '%OneDrive%\Desktop' -UserVars $vars | Should Be 'X:\Profiles\alice\OneDrive\Desktop'
    }
    It 'expands machine variables' {
        $exp = [Environment]::GetEnvironmentVariable('SystemRoot', 'Machine'); if (-not $exp) { $exp = $env:SystemRoot }
        Expand-STUserPath -Value '%SystemRoot%\x' -UserVars @{} | Should Be "$exp\x"
    }
    It 'returns null when a variable cannot be resolved' {
        Expand-STUserPath -Value '%NOPE_NOT_SET%\Desktop' -UserVars $vars | Should BeNullOrEmpty
    }
    It 'does not leak the caller''s APPDATA' {
        Expand-STUserPath -Value '%APPDATA%\x' -UserVars @{ USERPROFILE = 'X:\Profiles\alice' } | Should BeNullOrEmpty
    }
}

Describe 'Resolve-STShellFolder (Desktop resolution)' {
    $vars = @{ USERPROFILE = 'X:\Profiles\alice'; OneDrive = 'X:\Profiles\alice\OneDrive' }
    $default = 'X:\Profiles\alice\Desktop'

    It 'follows OneDrive redirection stored as an absolute path' {
        Resolve-STShellFolder -Raw 'X:\Profiles\alice\OneDrive\Desktop' -Default $default -UserVars $vars | Should Be 'X:\Profiles\alice\OneDrive\Desktop'
    }
    It 'follows redirection stored with a user variable' {
        Resolve-STShellFolder -Raw '%OneDrive%\Desktop' -Default $default -UserVars $vars | Should Be 'X:\Profiles\alice\OneDrive\Desktop'
    }
    It 'never sends SYSTEM to a server or a device because a user''s registry says so' {
        foreach ($v in '\\server\share\alice\Desktop', '//server/share/x', '\\?\C:\x', '\\.\pipe\x', 'C:x') { Resolve-STShellFolder -Raw $v -Default $default -UserVars $vars | Should Be $default }
    }
    It 'takes a folder on another drive, but none of Windows, of somebody else or above the profile' {
        $m = Get-STMachineFolders; $all = Split-Path -Parent $m.SystemRoot
        $me = Join-Path $all 'Profiles\alice'
        foreach ($v in (Join-Path $me 'OneDrive\Desktop'), 'X:\Moved\Desktop', (Join-Path $all 'MyDesktop')) { Test-STUserFolderAllowed $v $me | Should Be $true }
        foreach ($v in $m.SystemRoot, (Join-Path $m.SystemRoot 'System32'), (Join-Path $m.ProgramData 'x'), (Join-Path $m.ProgramFiles 'x'), (Join-Path $all 'Profiles\bob\Desktop'), (Join-Path $all 'Profiles'), $all, "$me\..\bob\Desktop", '\\server\x', '', $null) {
            Test-STUserFolderAllowed $v $me | Should Be $false
        }
    }
    It 'falls back to the default when the value is missing' {
        Resolve-STShellFolder -Raw $null -Default $default -UserVars $vars | Should Be $default
    }
    It 'falls back to the default for relative or unresolvable values' {
        Resolve-STShellFolder -Raw 'Desktop' -Default $default -UserVars $vars | Should Be $default
        Resolve-STShellFolder -Raw '%UNKNOWN%\Desktop' -Default $default -UserVars $vars | Should Be $default
    }
}

Describe 'Runtime write guard' {
    $root = Join-Path $TestDrive 'pd\SpyCut'
    Set-STInstallRootOverride $root
    $p = Get-STPaths

    It 'allows the data, logs and reports folders' {
        { Assert-STRuntimePath (Join-Path $p.Data 'config.json') } | Should Not Throw
        { Assert-STRuntimePath (Join-Path $p.Logs 'x.log') } | Should Not Throw
        { Assert-STRuntimePath (Join-Path $p.Reports 'r.txt') } | Should Not Throw
        { Assert-STRuntimePath (Join-Path $p.Root 'status.json') } | Should Not Throw
        { Assert-STRuntimePath (Join-Path $p.Root 'other.json') } | Should Throw
        { Assert-STRuntimePath (Join-Path $p.Root 'status.json\x.json') } | Should Throw
    }
    It 'refuses the code folder (e.g. a git checkout)' {
        { Assert-STRuntimePath (Join-Path $repo 'src\config.json') } | Should Throw
        { Assert-STRuntimePath (Join-Path $repo 'config.json') } | Should Throw
    }
    It 'refuses other folders, including look-alike prefixes' {
        { Assert-STRuntimePath (Join-Path $TestDrive 'elsewhere\config.json') } | Should Throw
        { Assert-STRuntimePath ($p.Data + '-evil\config.json') } | Should Throw
        { Assert-STRuntimePath (Join-Path $p.App 'config.json') } | Should Throw
    }
    It 'refuses path traversal out of the data folder' {
        { Assert-STRuntimePath (Join-Path $p.Data '..\app\x.json') } | Should Throw
    }
    It 'round-trips JSON atomically' {
        $f = Join-Path $p.Data 'state.json'
        Save-STJson -InputObject @{ a = 1; b = @('x', 'y') } -Path $f
        Save-STJson -InputObject @{ a = 2; b = @('z') } -Path $f
        $j = Read-STJson $f
        $j.a | Should Be 2
        @($j.b).Count | Should Be 1
        Test-Path "$f.tmp" | Should Be $false
    }
    It 'reads while another process holds the file open, and a reader never blocks the next write' {
        $f = Join-Path $p.Data 'state.json'
        Save-STJson -InputObject @{ a = 1 } -Path $f
        # a writer that keeps the file open (shares only Read): the read still works
        $w = New-Object IO.FileStream($f, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::Read)
        try { (Read-STJson $f).a | Should Be 1 } finally { $w.Dispose() }
        # a reader like Read-STText (ReadWrite + Delete sharing) does not block the atomic replace
        $r = New-Object IO.FileStream($f, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try { Save-STJson -InputObject @{ a = 2 } -Path $f } finally { $r.Dispose() }
        (Read-STJson $f).a | Should Be 2
    }
    Set-STInstallRootOverride $null
}

Describe 'Test-STPathUnder' {
    It 'is not fooled by a shared string prefix' {
        Test-STPathUnder 'X:\a\bc' 'X:\a\b' | Should Be $false
        Test-STPathUnder 'X:\a\b\c' 'X:\a\b' | Should Be $true
        Test-STPathUnder 'x:\A\B' 'X:\a\b' | Should Be $true
    }
}

Describe 'File-system safety helpers' {
    $dir = Join-Path $TestDrive 'real'
    New-Item -ItemType Directory -Path $dir | Out-Null
    $file = Join-Path $dir 'f.exe'
    Set-Content -LiteralPath $file -Value 'x'

    It 'reports a file in a user-created folder as user-writable' {
        Test-STUserWritable -Path $file | Should Be $true
    }
    It 'reports a system binary as not user-writable' {
        $cmd = Join-Path ([Environment]::GetFolderPath('System')) 'cmd.exe'
        Test-STUserWritable -Path $cmd | Should Be $false
    }
    It 'detects a junction anywhere in the chain' {
        $j = Join-Path $TestDrive 'junction'
        $null = & cmd.exe /c mklink /J "$j" "$dir"
        Test-STReparseChain -Path (Join-Path $j 'f.exe') | Should Be $true
        Test-STReparseChain -Path $file | Should Be $false
        [IO.Directory]::Delete($j, $false)
    }
}

Describe 'Core signature verifier' {
    Import-STCore
    It 'validates a catalog-signed Windows binary offline' {
        $r = [SpyCut.Core.Authenticode]::Verify((Join-Path ([Environment]::GetFolderPath('System')) 'cmd.exe'))
        [string]$r.Status | Should Be 'Valid'
        $r.SignerName | Should Be 'Microsoft Windows'
    }
    It 'reports an unsigned file as NotSigned' {
        $f = Join-Path $TestDrive 'unsigned.exe'
        [IO.File]::WriteAllBytes($f, [byte[]](0x4D, 0x5A) + (New-Object byte[] 64))
        [string]([SpyCut.Core.Authenticode]::Verify($f)).Status | Should Be 'NotSigned'
    }
    It 'reports a missing file as Error' {
        [string]([SpyCut.Core.Authenticode]::Verify((Join-Path $TestDrive 'missing.exe'))).Status | Should Be 'Error'
    }
    It 'reports a tampered signed file as Invalid' {
        $embedded = Get-ChildItem (Join-Path ([Environment]::GetFolderPath('Windows')) 'explorer.exe')
        $b = [IO.File]::ReadAllBytes($embedded.FullName)
        $b[4096] = $b[4096] -bxor 0xFF
        $f = Join-Path $TestDrive 'tampered.exe'
        [IO.File]::WriteAllBytes($f, $b)
        $r = [SpyCut.Core.Authenticode]::Verify($f)
        [string]$r.Status | Should Not Be 'Valid'
    }
}

Describe 'Find-STReparseInside' {
    It 'finds a junction anywhere below a folder without following it' {
        $root = Join-Path $TestDrive 'pre'; New-Item -ItemType Directory "$root\a\b" -Force | Out-Null
        Find-STReparseInside $root | Should BeNullOrEmpty
        $null = & cmd.exe /c mklink /J "$root\a\b\logs" "$env:SystemRoot"
        try { Find-STReparseInside $root | Should Match 'logs$' }
        finally { [IO.Directory]::Delete("$root\a\b\logs", $false) }
    }
}

Describe 'Find-STReparseInside' {
    It 'finds a junction anywhere below a folder without following it' {
        $root = Join-Path $TestDrive 'pre'; New-Item -ItemType Directory "$root\a\b" -Force | Out-Null
        Find-STReparseInside $root | Should BeNullOrEmpty
        $null = & cmd.exe /c mklink /J "$root\a\b\logs" "$env:SystemRoot"
        try { Find-STReparseInside $root | Should Match 'logs$' }
        finally { [IO.Directory]::Delete("$root\a\b\logs", $false) }
    }
}

Describe 'Get-STAclProblems (what the watchdog repairs, and when it alerts)' {
    # Runs unelevated: the test user owns the folder, so "owner" problems are ignored here. Only the
    # SIDs the test sets are looked at: other software (sandboxes, backup agents) may add its own
    # entries to new folders under %TEMP%.
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    function Get-Real($p, $read) { @(Get-STAclProblems -Path $p -ReadSids $read -Protected | Where-Object { $_.Problem -match '^(S-1-5-18|S-1-5-32-544|S-1-5-32-545) |^inherits' }) }
    function Set-Dacl($p, [string[]]$grants) { $null = & icacls.exe $p /inheritance:r /grant:r @($grants + "*${me}:(OI)(CI)F") 2>&1 }
    It 'accepts SYSTEM, Administrators and read-only for the listed SIDs' {
        $d = Join-Path $TestDrive 'ok'; [void][IO.Directory]::CreateDirectory($d)
        Set-Dacl $d @('*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)RX')
        @(Get-Real $d @('S-1-5-32-545', $me)).Count | Should Be 0
    }
    It 'reports extra read access (Explorer "Continue") as a problem, not a danger' {
        $d = Join-Path $TestDrive 'read'; [void][IO.Directory]::CreateDirectory($d)
        Set-Dacl $d @('*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)RX')
        $p = @(Get-Real $d @($me))
        @($p | Where-Object { $_.Problem -eq 'S-1-5-32-545 can read it' }).Count | Should Be 1
        @($p | Where-Object { $_.Danger }).Count | Should Be 0
    }
    It 'reports write access for users as a danger' {
        $d = Join-Path $TestDrive 'write'; [void][IO.Directory]::CreateDirectory($d)
        Set-Dacl $d @('*S-1-5-18:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)M')
        @(Get-Real $d @('S-1-5-32-545', $me) | Where-Object { $_.Danger -and $_.Problem -like 'S-1-5-32-545*' }).Count | Should Be 1
    }
    It 'reports a closed folder that inherits again as a danger' {
        $d = Join-Path $TestDrive 'inherit'; [void][IO.Directory]::CreateDirectory($d)
        @(Get-Real $d @() | Where-Object { $_.Problem -eq 'inherits permissions' -and $_.Danger }).Count | Should Be 1
    }
    It 'reports an explicit entry on an item that must only inherit' {
        $f = Join-Path $TestDrive 'inherit\f.txt'; [IO.File]::WriteAllText($f, 'x')
        $null = & icacls.exe $f /grant '*S-1-5-32-545:M' 2>&1
        $p = @(Get-STAclProblems -Path $f | Where-Object { $_.Problem -eq 'explicit entry for S-1-5-32-545' })
        $p.Count | Should BeGreaterThan 0
        @($p | Where-Object { $_.Danger }).Count | Should BeGreaterThan 0
    }
}

Describe 'Set-STInstallAcl (install folder layout, D42)' {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $e2e = $p.IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544') -and ($env:SPYCUT_E2E -eq '1')
    $sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
    function Get-Sids($path) { @((Get-Acl -LiteralPath $path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Allow' } | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique) -join ',' }
    function New-Layout($root) {
        foreach ($d in 'app\src', 'data', 'logs', 'reports', 'quarantine', "user-reports\$sid") { [void][IO.Directory]::CreateDirectory((Join-Path $root $d)) }
        foreach ($f in 'spycut.ico', 'app\src\Watcher.ps1', 'data\config.json', "user-reports\$sid\r.txt", 'quarantine\abc.bin') { [IO.File]::WriteAllText((Join-Path $root $f), 'x') }
    }
    It 'opens code and icon for reading, keeps data/logs/reports/quarantine closed, survives a repair' -Skip:(-not $e2e) {
        $root = Join-Path $TestDrive 'SpyCut'; New-Layout $root
        Set-STInstallAcl -Path $root
        @(Get-STInstallAclProblems -Path $root).Count | Should Be 0
        Get-Sids (Join-Path $root 'spycut.ico') | Should Be 'S-1-5-18,S-1-5-32-544,S-1-5-32-545'
        Get-Sids (Join-Path $root 'app\src\Watcher.ps1') | Should Be 'S-1-5-18,S-1-5-32-544,S-1-5-32-545'
        Get-Sids (Join-Path $root 'data\config.json') | Should Be 'S-1-5-18,S-1-5-32-544'
        Get-Sids (Join-Path $root "user-reports\$sid\r.txt") | Should Be ((@('S-1-5-18', 'S-1-5-32-544', $sid) | Sort-Object) -join ',')

        # What broke it before: a read entry on a closed folder (Explorer "Continue"), then the repair.
        $null = & icacls.exe (Join-Path $root 'data') /grant '*S-1-5-32-545:(OI)(CI)RX' 2>&1
        $bad = @(Get-STInstallAclProblems -Path $root)
        $bad.Count | Should BeGreaterThan 0
        @($bad | Where-Object { $_.Danger }).Count | Should Be 0
        Set-STInstallAcl -Path $root
        @(Get-STInstallAclProblems -Path $root).Count | Should Be 0
        Get-Sids (Join-Path $root 'spycut.ico') | Should Be 'S-1-5-18,S-1-5-32-544,S-1-5-32-545'
        Get-Sids (Join-Path $root "user-reports\$sid") | Should Be ((@('S-1-5-18', 'S-1-5-32-544', $sid) | Sort-Object) -join ',')
        $deny = @((Get-Acl -LiteralPath (Join-Path $root 'quarantine\abc.bin')).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Deny' -and $_.IdentityReference.Value -eq 'S-1-1-0' })
        $deny.Count | Should Be 1
    }
    It 'flags write access for users anywhere in the code as a danger' -Skip:(-not $e2e) {
        $root = Join-Path $TestDrive 'SpyCut2'; New-Layout $root
        Set-STInstallAcl -Path $root
        $null = & icacls.exe (Join-Path $root 'app\src\Watcher.ps1') /grant '*S-1-5-32-545:M' 2>&1
        @(Get-STInstallAclProblems -Path $root | Where-Object { $_.Danger -and $_.Path -like '*Watcher.ps1' }).Count | Should BeGreaterThan 0
        Set-STInstallAcl -Path $root
        @(Get-STInstallAclProblems -Path $root).Count | Should Be 0
    }
}

Describe 'A folder that was waiting before the first install (D71)' {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $e2e = $p.IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544') -and ($env:SPYCUT_E2E -eq '1')
    It 'trusts a folder of Windows, nothing, and no one else''s folder, file or link' {
        Get-STRootDistrust ([Environment]::GetFolderPath('System')) | Should BeNullOrEmpty
        Get-STRootDistrust (Join-Path $TestDrive 'not there') | Should BeNullOrEmpty
        $d = Join-Path $TestDrive 'waiting'; [void][IO.Directory]::CreateDirectory($d)
        Get-STRootDistrust $d | Should Match 'belongs to|can write to it'
        [IO.File]::WriteAllText("$d\f", 'x'); Get-STRootDistrust "$d\f" | Should Match 'is a file'
        $j = Join-Path $TestDrive 'waiting-link'; $null = & cmd.exe /c mklink /J "$j" "$d"
        try { Get-STRootDistrust $j | Should Match 'junction'; Get-STRootDistrust "$j\x" | Should Match 'junction' } finally { [IO.Directory]::Delete($j, $false) }
    }
    It 'stops a script before it reads anything' {
        $d = Join-Path $TestDrive 'waiting2'; [void][IO.Directory]::CreateDirectory($d)
        { Assert-STOwnRoot $d } | Should Throw 'cannot be trusted'
        { Assert-STOwnRoot (Join-Path $TestDrive 'not there') } | Should Not Throw
        # every script that somebody starts with administrator rights asks before its first look
        foreach ($s in @('status.ps1', 'Read-STJson'), @('rediscover.ps1', 'Read-STJson'), @('src\Restore.ps1', 'Read-STJson'), @('uninstall.ps1', '\$paths\.State\b')) {
            $t = [IO.File]::ReadAllText((Join-Path $repo $s[0])); $gate = [regex]::Match($t, '(?m)^\s*(\$distrust = Get-STRootDistrust|Assert-STOwnRoot)')
            $gate.Success | Should Be $true
            $gate.Index | Should BeLessThan ([regex]::Match($t, $s[1])).Index
        }
    }
    It 'keeps the closed folders closed while the permissions are set again' -Skip:(-not $e2e) {
        $root = Join-Path $TestDrive 'acl\SpyCut'; [void](Initialize-STInstallRoot -Path $root 3>$null); Set-STInstallAcl $root
        [IO.File]::WriteAllText("$root\data\config.json", '{}')
        $ps = [PowerShell]::Create(); $stop = [hashtable]::Synchronized(@{ On = $true; Open = 0; Looks = 0 })
        [void]$ps.AddScript({ param($d, $s) while ($s.On) { $s.Looks++; if ([IO.Directory]::GetAccessControl($d).GetSecurityDescriptorSddlForm('Access') -match ';BU\)') { $s.Open++ } } }).AddArgument("$root\data").AddArgument($stop)
        $a = $ps.BeginInvoke(); 1..3 | ForEach-Object { Set-STInstallAcl $root }; $stop.On = $false; [void]$ps.EndInvoke($a); $ps.Dispose()
        $stop.Looks | Should BeGreaterThan 10; $stop.Open | Should Be 0
        [IO.File]::ReadAllText("$root\data\config.json") | Should Be '{}'
    }
    It 'is moved aside unread; a new one is closed from the start' -Skip:(-not $e2e) {
        $root = Join-Path $TestDrive 'pre\SpyCut'; [void][IO.Directory]::CreateDirectory("$root\data"); [IO.File]::WriteAllText("$root\data\config.json", '{"mode":"Test"}')
        $null = & icacls.exe $root /grant '*S-1-5-32-545:(OI)(CI)M' 2>&1
        $aside = Initialize-STInstallRoot -Path $root 3>$null
        $aside | Should Match 'untrusted-[0-9a-f]{8}$'
        [IO.File]::Exists("$aside\data\config.json") | Should Be $true
        @([IO.Directory]::GetFileSystemEntries($root)).Count | Should Be 0
        Get-STRootDistrust $root | Should BeNullOrEmpty
        (Get-Acl -LiteralPath $root).GetOwner([Security.Principal.SecurityIdentifier]).Value | Should Be 'S-1-5-32-544'
        [IO.File]::WriteAllText("$root\mine.txt", 'x')
        Initialize-STInstallRoot -Path $root | Should BeNullOrEmpty                 # an update leaves it alone
        [IO.File]::Exists("$root\mine.txt") | Should Be $true
    }
    It 'compiles in a folder of administrators only, and cleans up' {
        $old = $env:TEMP
        $in = Invoke-STWithClosedTemp { $env:TEMP }
        $env:TEMP | Should Be $old
        if (Test-STAdmin) { $in | Should Match 'Temp\\SpyCut-[0-9a-f]{32}$'; [IO.Directory]::Exists($in) | Should Be $false } else { $in | Should Be $old }
        { Invoke-STWithClosedTemp { throw 'inner' } } | Should Throw 'inner'
        $env:TEMP | Should Be $old
    }
}

Describe 'Test-STInstallerAlive' {
    $written = [datetime]::new(2026, 1, 2, 10, 0, 0, [DateTimeKind]::Utc)
    $marker = [pscustomobject]@{ utc = $written.ToString('o'); pid = 4242 }

    It 'is alive when the PID exists and started before the marker was written' {
        Test-STInstallerAlive $marker -GetStartUtc { param($id) $written.AddMinutes(-1) } | Should Be $true
    }
    It 'is gone when the PID does not exist (window closed, crash)' {
        Test-STInstallerAlive $marker -GetStartUtc { param($id) $null } | Should Be $false
    }
    It 'is gone when the PID was reused by a process started after the marker' {
        Test-STInstallerAlive $marker -GetStartUtc { param($id) $written.AddMinutes(3) } | Should Be $false
    }
    It 'accepts a marker time already parsed as a date' {
        $m = [pscustomobject]@{ utc = $written; pid = 4242 }
        Test-STInstallerAlive $m -GetStartUtc { param($id) $written.AddSeconds(-30) } | Should Be $true
    }
    It 'treats a missing or malformed marker as gone' {
        Test-STInstallerAlive $null | Should Be $false
        Test-STInstallerAlive ([pscustomobject]@{ utc = $written.ToString('o') }) | Should Be $false
        Test-STInstallerAlive ([pscustomobject]@{ utc = 'not a date'; pid = 4242 }) -GetStartUtc { param($id) $written } | Should Be $false
        Test-STInstallerAlive ([pscustomobject]@{ utc = $written.ToString('o'); pid = 'x' }) | Should Be $false
    }
    It 'finds the current process alive' {
        $m = [pscustomobject]@{ utc = [datetime]::UtcNow.ToString('o'); pid = $PID }
        Test-STInstallerAlive $m | Should Be $true
    }
}

Describe 'Data lock and state.json recovery' {
    Set-STInstallRootOverride (Join-Path $TestDrive 'pd\SpyCut')
    $paths = Get-STPaths
    It 'just runs the script while there is no data folder' {
        Invoke-STLocked { 5 } | Should Be 5
        Test-Path -LiteralPath $paths.Data | Should Be $false
    }
    New-Item -ItemType Directory -Path $paths.Data -Force | Out-Null
    It 'excludes other holders, times out, allows nested calls and is released afterwards' {
        $lock = Join-Path $paths.Data '.lock'
        $h = New-Object IO.FileStream($lock, 'OpenOrCreate', 'ReadWrite', 'None')
        try { { Invoke-STLocked { 1 } -TimeoutMs 200 } | Should Throw 'Timed out' } finally { $h.Dispose() }
        Invoke-STLocked { Invoke-STLocked { 7 } -TimeoutMs 200 } -TimeoutMs 200 | Should Be 7
        { Invoke-STLocked { throw 'inner' } } | Should Throw 'inner'
        $h = New-Object IO.FileStream($lock, 'Open', 'ReadWrite', 'None'); $h.Dispose()          # free again
    }
    It 'cannot be blocked by a program that owns the old mutex name' {
        $m = $null
        try { $m = New-Object Threading.Mutex($true, 'Global\SpyCut.Data') } catch { }             # an installed older SpyCut may own it
        try { Invoke-STLocked { 1 } -TimeoutMs 200 | Should Be 1 } finally { if ($m) { $m.Dispose() } }
    }
    It 'a sign of tampering waits for the lock and is written even if it never comes' {
        $lock = Join-Path $paths.Data '.lock'
        Add-STTamperSignal -Kind 'tamper-one' -Cause 'a'
        $h = New-Object IO.FileStream($lock, 'OpenOrCreate', 'ReadWrite', 'None')
        try { Add-STTamperSignal -Kind 'tamper-two' -Cause 'b' } finally { $h.Dispose() }
        (@(Get-STTamperSignals | ForEach-Object { $_.kind }) -join ',') | Should Be 'tamper-one,tamper-two'
    }
    It 'two writers at once: the file is always whole, and one of the two' {
        $f = Join-Path $paths.Data 'two.txt'; $common = Join-Path $repo 'src\Common.psm1'
        $jobs = foreach ($c in 'a', 'b') {
            $ps = [PowerShell]::Create()
            [void]$ps.AddScript({ param($m, $f, $c, $root) Import-Module $m -DisableNameChecking; Set-STInstallRootOverride $root; foreach ($i in 1..60) { try { Write-STAtomicText -Path $f -Text ($c * 20000) } catch { } } }).AddArgument($common).AddArgument($f).AddArgument($c).AddArgument((Join-Path $TestDrive 'pd\SpyCut'))
            [pscustomobject]@{ Ps = $ps; Async = $ps.BeginInvoke() }
        }
        $bad = 0; $seen = 0
        while (@($jobs | Where-Object { -not $_.Async.IsCompleted }).Count) {
            try { $t = [IO.File]::ReadAllText($f) } catch { continue }
            $seen++; if ($t.Length -ne 20000 -or $t -cne ([string]$t[0] * 20000)) { $bad++ }
        }
        foreach ($j in $jobs) { [void]$j.Ps.EndInvoke($j.Async); $j.Ps.Dispose() }
        $seen | Should BeGreaterThan 0; $bad | Should Be 0
        ([IO.File]::ReadAllText($f)).Length | Should Be 20000
    }
    It 'sets a damaged state.json aside and hands out a new one that knows it was recovered' {
        [IO.File]::WriteAllText($paths.State, '{ "armed": [')
        $s = Open-STState
        @($s.armed).Count | Should Be 0
        Test-STStateRecovered $s | Should Be $true
        Test-Path -LiteralPath $paths.State | Should Be $false
        @(Get-ChildItem -LiteralPath $paths.Data -Filter 'state.damaged-*.json').Count | Should Be 1
        [IO.File]::WriteAllText($paths.State, '[]')                                                  # valid JSON, but no state
        Test-STStateRecovered (Open-STState) | Should Be $true
        Save-STJson -InputObject ([pscustomobject]@{ schemaVersion = 1; armed = @([pscustomobject]@{ path = 'x' }) }) -Path $paths.State
        $s = Open-STState
        Test-STStateRecovered $s | Should Be $false; @($s.armed).Count | Should Be 1
    }
    Set-STInstallRootOverride $null
}

Describe 'Invoke-STWithUserHive' {
    It 'skips a user whose registry cannot be loaded, also in a script that stops at every error (install.ps1)' {
        [IO.File]::WriteAllText("$TestDrive\NTUSER.DAT", 'not a registry file')
        $u = [pscustomobject]@{ Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1099'; Account = 'TESTPC\alice'; ProfilePath = "$TestDrive" }
        $keep = $global:ErrorActionPreference; $script:ran = $false
        try { $global:ErrorActionPreference = 'Stop'; $r = Invoke-STWithUserHive -User $u -Action { $script:ran = $true; 'x' } } finally { $global:ErrorActionPreference = $keep }
        $r | Should BeNullOrEmpty; $script:ran | Should Be $false
    }
}
