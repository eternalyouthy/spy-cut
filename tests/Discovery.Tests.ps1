# Discovery against a synthetic folder tree. Nothing here reads the real profile or registry:
# users, machine folders, registry hints and the signature verifier are all injected.
$repo = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $repo 'src\Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $repo 'src\Discovery.psm1') -Force -DisableNameChecking

function New-File([string]$Path, [string]$Content = 'x') {
    $d = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    [IO.File]::WriteAllText($Path, $Content)
}

function New-FakeMachine([string]$Root) {
    $m = [ordered]@{
        ProgramFiles = "$Root\PF"; ProgramFilesX86 = "$Root\PF86"; ProgramData = "$Root\PD"; SystemRoot = "$Root\Win"; SystemDrive = $null
    }
    foreach ($k in 'ProgramFiles', 'ProgramFilesX86', 'ProgramData', 'SystemRoot') { New-Item -ItemType Directory -Path $m[$k] -Force | Out-Null }
    return $m
}

function New-FakeUser([string]$Root, [string]$Name = 'alice') {
    $prof = "$Root\Users\$Name"
    $f = [pscustomobject]@{
        UserProfile = $prof; AppData = "$prof\AppData\Roaming"; LocalAppData = "$prof\AppData\Local"
        Desktop = "$prof\Desktop"; Documents = "$prof\Documents"; Downloads = "$prof\Downloads"; Source = 'test'
    }
    foreach ($p in $f.AppData, $f.LocalAppData, $f.Desktop, $f.Documents, $f.Downloads) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
    $u = [pscustomobject]@{ Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Account = "TESTPC\$Name"; ProfilePath = $prof; HiveLoaded = $false }
    return [pscustomobject]@{ User = $u; Folders = $f }
}

$noHints = @{ Machine = @{ Uninstall = @(); AppPaths = @{}; RegRoots = @{} }; Users = @{}; Packages = @{} }

# Stub verifier: files whose content starts with 'SIGNED:' are "signed" by the name after the colon.
$script:verifyCalls = 0
$stubVerifier = {
    param($p)
    $script:verifyCalls++
    $c = [IO.File]::ReadAllText($p)
    if ($c -match '^SIGNED:(.+)$') { return [pscustomobject]@{ Status = 'Valid'; Kind = 'Embedded'; SignerName = $Matches[1]; SignerSubject = "CN=$($Matches[1])"; Thumbprint = 'AB'; Message = '0x00000000'; ElapsedMs = 1 } }
    return [pscustomobject]@{ Status = 'NotSigned'; Kind = 'None'; SignerName = $null; SignerSubject = $null; Thumbprint = $null; Message = '0x800B0100'; ElapsedMs = 1 }
}

Describe 'targets.json' {
    $cat = Get-STCatalog -Path (Join-Path $repo 'src\targets.json')
    It 'passes schema validation' {
        $errs = Test-STCatalog $cat
        ($errs -join "`n") | Should BeNullOrEmpty
    }
    It 'contains no literal drive letters or user folders' {
        $raw = [IO.File]::ReadAllText((Join-Path $repo 'src\targets.json'))
        $raw | Should Not Match '[A-Za-z]:\\\\'
        $raw | Should Not Match '(?i)\\\\Users\\\\'
    }
    It 'rejects bad entries' {
        $bad = $cat | ConvertTo-Json -Depth 12 | ConvertFrom-Json
        $bad.apps[0].roots = @('X:\Literal\Path')
        $bad.apps[1].executables = @('{NoSuchToken}\a.exe')
        $bad.itemSets.chromium[0].PSObject.Properties.Remove('save')
        $bad.itemSets.gecko[0].path = '..\..\Windows\x'
        $errs = Test-STCatalog $bad
        ($errs -join "`n") | Should Match 'must start with a \{Token\}'
        ($errs -join "`n") | Should Match 'unknown token \{NoSuchToken\}'
        ($errs -join "`n") | Should Match 'needs save = inPlace\|replaced'
        ($errs -join "`n") | Should Match "'\.\.' not allowed"
    }
    It 'validates app-scoped readers' {
        $bad = $cat | ConvertTo-Json -Depth 12 | ConvertFrom-Json
        $bad.apps[0] | Add-Member -NotePropertyName readers -NotePropertyValue @(
            [pscustomobject]@{ id = 'Bad Id'; name = 'X'; executables = @('{Root}\x.exe'); signers = @() }) -Force
        $errs = (Test-STCatalog $bad) -join "`n"
        $errs | Should Match "reader 'Bad Id': needs an id"
        $errs | Should Match "reader 'Bad Id': needs signers"
        $errs | Should Match '\{Root\} only allowed in executables'
    }
    It 'allows a reader without a signature only as an exact file below Program Files' {
        $bad = $cat | ConvertTo-Json -Depth 12 | ConvertFrom-Json
        $mk = { param($exe, $signers) [pscustomobject]@{ id = 'x'; name = 'X'; unsigned = $true; executables = @($exe); signers = @($signers) } }
        $try = { param($r) $bad.apps[0] | Add-Member -NotePropertyName readers -NotePropertyValue @($r) -Force; (Test-STCatalog $bad) -join "`n" }
        & $try (& $mk '{ProgramFiles}\X\x.exe' @()) | Should BeNullOrEmpty
        & $try (& $mk '{ProgramFiles}\X\*.exe' @()) | Should Match 'exact paths below Program Files'
        & $try (& $mk '{LocalAppData}\X\x.exe' @()) | Should Match 'exact paths below Program Files'
        & $try (& $mk '{ProgramFiles}\X\x.exe' @('X Inc')) | Should Match 'exclude each other'
    }
}

Describe 'SSH keys' {
    $cat = Get-STCatalog -Path (Join-Path $repo 'src\targets.json')
    $cat.apps = @($cat.apps | Where-Object { $_.id -eq 'ssh' })
    $n = 0
    function Find-Ssh([scriptblock]$Fill) {
        $script:n++
        $root = "$TestDrive\ssh$($script:n)"
        $m = New-FakeMachine $root; $u = New-FakeUser $root
        New-File "$($m.SystemRoot)\System32\OpenSSH\ssh.exe" 'SIGNED:Microsoft Windows'
        New-File "$($m.ProgramFiles)\Git\usr\bin\ssh.exe" 'not signed'
        $null = & $Fill $u.Folders $m
        $pf = $m.ProgramFiles; $win = $m.SystemRoot
        $r = Invoke-STDiscovery -Catalog $cat -Machine $m -Users @($u) -Hints $noHints -SigCache @{} -Verifier $stubVerifier -NoSearch `
                -WritableTest ({ param($p) -not ($p.StartsWith($pf) -or $p.StartsWith($win)) }.GetNewClosure())
        return @($r.apps)[0]
    }
    It 'arms the .ssh folder, also while it holds no key yet, and never lists public files' {
        $a = Find-Ssh { param($f) New-File "$($f.UserProfile)\.ssh\known_hosts" }
        $a.status | Should Be 'ready'
        @($a.targets).Count | Should Be 1
        $t = $a.targets[0]
        $t.path | Should Match '\\\.ssh$'; $t.kind | Should Be 'dir'; $t.inherit | Should Be 'files'
        ($t.items -join ',') | Should Be 'private key'
        foreach ($k in 'id_rsa', 'id_ed25519', 'id_mldsa44_ed25519', '*.ppk') { $t.match -contains $k | Should Be $true }
        foreach ($p in 'id_rsa.pub', 'id_ed25519-cert.pub', 'config', 'known_hosts', 'authorized_keys') { @($t.match | Where-Object { $p -like $_ }).Count | Should Be 0 }
    }
    It 'does nothing without a .ssh folder' { (Find-Ssh { }).status | Should Be 'not_installed' }
    It 'trusts the unsigned ssh of Git for Windows by its path, in Program Files only' {
        $a = Find-Ssh { param($f) New-File "$($f.UserProfile)\.ssh\config" }
        $g = $a.readers | Where-Object { $_.id -eq 'git' }
        @($g.found).Count | Should Be 1
        @($g.found)[0].trust | Should Be 'path'
        @(($a.readers | Where-Object { $_.id -eq 'putty' }).found).Count | Should Be 0
    }
    It 'does not arm when Git lives in the user''s own folder: its ssh would be stopped' {
        $a = Find-Ssh { param($f) New-File "$($f.UserProfile)\.ssh\config"; New-File "$($f.LocalAppData)\Programs\Git\usr\bin\ssh.exe" }
        $a.status | Should Be 'unverifiable'
        $a.reason | Should Match 'for all users'
    }
}

Describe 'Set-STReaderAcceptance' {
    Import-Module (Join-Path $repo 'src\Setup.psm1') -Force -DisableNameChecking
    It 'keeps system readers trusted and third-party readers only when the user accepted them' {
        $r = @(
            [pscustomobject]@{ id = 'defender'; source = 'system'; accepted = $false },
            [pscustomobject]@{ id = 'eset'; source = 'thirdParty'; accepted = $true },
            [pscustomobject]@{ id = 'dropbox'; source = 'thirdParty'; accepted = $false })
        Set-STReaderAcceptance -Readers $r -Accepted @('dropbox')
        $r[0].accepted | Should Be $true
        $r[1].accepted | Should Be $false
        $r[2].accepted | Should Be $true
        # nothing accepted (the usual rediscovery case): system readers stay trusted
        Set-STReaderAcceptance -Readers $r -Accepted @()
        $r[0].accepted | Should Be $true
        $r[2].accepted | Should Be $false
    }
}

Describe 'Expand-STTokens / Resolve-STWildPath' {
    It 'expands tokens with digits and returns null for missing ones' {
        Expand-STTokens '{ProgramFilesX86}\a' @{ ProgramFilesX86 = 'X:\P86' } | Should Be 'X:\P86\a'
        Expand-STTokens '{LocalAppData}\a' @{ } | Should BeNullOrEmpty
    }
    It 'expands wildcards in any segment and applies the leaf regex' {
        New-File "$TestDrive\w\app-1.0\x.exe"; New-File "$TestDrive\w\app-2.0\x.exe"; New-File "$TestDrive\w\other\x.exe"
        (Resolve-STWildPath "$TestDrive\w\app-*\x.exe" -Type File).Count | Should Be 2
        (Resolve-STWildPath "$TestDrive\w\*" -Type Dir -Regex '^app-2').Count | Should Be 1
        (Resolve-STWildPath "$TestDrive\w\nope\*.exe" -Type File).Count | Should Be 0
    }
    It 'does not follow junctions' {
        $j = "$TestDrive\w\app-9.9"
        $null = & cmd.exe /c mklink /J "$j" "$TestDrive\w\other"
        (Resolve-STWildPath "$TestDrive\w\app-*\x.exe" -Type File).Count | Should Be 2
        [IO.Directory]::Delete($j, $false)
    }
}

Describe 'Arm-target computation' {
    $base = "$TestDrive\t"
    New-File "$base\Local State"; New-File "$base\Default\Login Data"; New-Item -ItemType Directory "$base\sub" -Force | Out-Null

    It 'arms the parent folder for replaced files and merges names' {
        $r = @(
            [pscustomobject]@{ Item = 'a'; Path = "$base\Local State"; Pattern = $null; Type = 'file'; Save = 'replaced'; Inherit = $null; Exists = $true },
            [pscustomobject]@{ Item = 'b'; Path = "$base\Other State"; Pattern = $null; Type = 'file'; Save = 'replaced'; Inherit = $null; Exists = $false },
            [pscustomobject]@{ Item = 'c'; Path = "$base\Default\Login Data"; Pattern = $null; Type = 'file'; Save = 'inPlace'; Inherit = $null; Exists = $true },
            [pscustomobject]@{ Item = 'd'; Path = "$base\Default\Missing"; Pattern = $null; Type = 'file'; Save = 'inPlace'; Inherit = $null; Exists = $false }
        )
        $t = ConvertTo-STArmTargets -Resolved $r
        $t.Count | Should Be 2
        $dir = $t | Where-Object { $_.kind -eq 'dir' }
        $dir.inherit | Should Be 'files'
        ($dir.match -join ',') | Should Be 'Local State,Other State'
        ($t | Where-Object { $_.kind -eq 'file' }).inherit | Should Be 'none'
    }
    It 'widens inheritance and drops the name filter when a whole folder is armed' {
        $r = @(
            [pscustomobject]@{ Item = 'a'; Path = "$base\Local State"; Pattern = $null; Type = 'file'; Save = 'replaced'; Inherit = $null; Exists = $true },
            [pscustomobject]@{ Item = 'b'; Path = $base; Pattern = $null; Type = 'dir'; Save = $null; Inherit = 'all'; Exists = $true }
        )
        $t = ConvertTo-STArmTargets -Resolved $r
        $t.Count | Should Be 1
        $t[0].inherit | Should Be 'all'
        $t[0].match | Should BeNullOrEmpty
    }
}

Describe 'Get-STTrust' {
    It 'trusts a valid signature only from an expected signer' {
        Get-STTrust -Sig ([pscustomobject]@{ status = 'Valid'; signer = 'Google LLC' }) -Signers @('Google LLC') -UserWritable $true | Should Be 'signature'
        Get-STTrust -Sig ([pscustomobject]@{ status = 'Valid'; signer = 'Evil Ltd' }) -Signers @('Google LLC') -UserWritable $false | Should Be 'unexpected-signer'
    }
    It 'never trusts an unsigned file in a user-writable folder' {
        Get-STTrust -Sig ([pscustomobject]@{ status = 'NotSigned'; signer = $null }) -Signers @() -UserWritable $true | Should Be 'untrusted'
    }
    It 'trusts an unsigned file by path only in an admin-only folder, and only for an app without a listed signer' {
        Get-STTrust -Sig ([pscustomobject]@{ status = 'NotSigned'; signer = $null }) -Signers @() -UserWritable $false | Should Be 'path'
        Get-STTrust -Sig ([pscustomobject]@{ status = 'NotSigned'; signer = $null }) -Signers @('Google LLC') -UserWritable $false | Should Be 'untrusted'
    }
    It 'never trusts an invalid signature' {
        Get-STTrust -Sig ([pscustomobject]@{ status = 'Invalid'; signer = 'Google LLC' }) -Signers @('Google LLC') -UserWritable $false | Should Be 'untrusted'
    }
}

Describe 'Invoke-STDiscovery on a synthetic machine' {
    $cat = Get-STCatalog -Path (Join-Path $repo 'src\targets.json')
    $m = New-FakeMachine "$TestDrive\m"
    $u = New-FakeUser "$TestDrive\m"
    $f = $u.Folders

    # Chrome: two profiles, one wallet extension, signed exe in Program Files, renamed copy in Temp
    $ud = "$($f.LocalAppData)\Google\Chrome\User Data"
    New-File "$ud\Local State"
    New-File "$ud\Default\Preferences"; New-File "$ud\Default\Login Data"; New-File "$ud\Default\Web Data"
    New-File "$ud\Default\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn\000003.log"
    New-File "$ud\Profile 1\Preferences"; New-File "$ud\Profile 1\Network\Cookies"
    New-File "$ud\NotAProfile\Login Data"
    New-File "$($m.ProgramFiles)\Google\Chrome\Application\chrome.exe" 'SIGNED:Google LLC'
    New-File "$($m.ProgramFiles)\Google\Chrome\Application\130.0.0.0\elevation_service.exe" 'SIGNED:Google LLC'

    # Firefox: one good relative profile, one absolute outside the user folder, one traversal
    $ff = "$($f.AppData)\Mozilla\Firefox"
    New-File "$ff\Profiles\abcd.default-release\logins.json"; New-File "$ff\Profiles\abcd.default-release\key4.db"
    New-File "$TestDrive\m\elsewhere\evil\logins.json"
    New-File "$ff\profiles.ini" ("[Profile0]`r`nName=default`r`nIsRelative=1`r`nPath=Profiles/abcd.default-release`r`n" +
        "[Profile1]`r`nIsRelative=0`r`nPath=$TestDrive\m\elsewhere\evil`r`n[Profile2]`r`nIsRelative=1`r`nPath=../../../elsewhere/evil`r`n")

    # Telegram (installer) and a portable copy on the Desktop
    New-File "$($f.AppData)\Telegram Desktop\tdata\key_datas"; New-File "$($f.AppData)\Telegram Desktop\tdata\D877F783D5D3EF8C\maps"
    New-File "$($f.AppData)\Telegram Desktop\tdata\emoji\x.webp"
    New-File "$($f.AppData)\Telegram Desktop\Telegram.exe" 'SIGNED:Telegram FZ-LLC'
    New-File "$($f.Desktop)\tools\tg\tdata\key_datas"; New-File "$($f.Desktop)\tools\tg\Telegram.exe" 'SIGNED:Telegram FZ-LLC'

    # Discord with only an unsigned exe in a user-writable place -> unverifiable
    New-File "$($f.AppData)\discord\Local State"; New-File "$($f.AppData)\discord\Local Storage\leveldb\000005.ldb"
    New-File "$($f.LocalAppData)\Discord\app-1.0.9\Discord.exe" 'not signed'

    $script:verifyCalls = 0
    $cache = @{}
    $res = Invoke-STDiscovery -Catalog $cat -Machine $m -Users @($u) -Hints $noHints -SigCache $cache `
              -Verifier $stubVerifier -WritableTest { param($p) $true } -SearchBudgetSec 10
    $app = @{}; foreach ($a in $res.apps) { $app["$($a.id)"] = $a }

    It 'finds Chrome with both profiles and computes the right targets' {
        $c = $app['chrome']
        $c.status | Should Be 'ready'
        @($c.profiles).Count | Should Be 2
        $t = @($c.targets)
        $root = $t | Where-Object { $_.path -eq (Get-STFullPath $ud) }
        $root.inherit | Should Be 'files'
        ($root.match -join ',') | Should Be 'Local State'
        @($t | Where-Object { $_.path -like '*\Default\Login Data' -and $_.kind -eq 'file' }).Count | Should Be 1
        @($t | Where-Object { $_.path -like '*\Profile 1\Network\Cookies' }).Count | Should Be 1
        @($t | Where-Object { $_.path -like '*nkbihfbeogaeaoehlefnkodbefgpgknn' -and $_.inherit -eq 'all' }).Count | Should Be 1
        @($t | Where-Object { $_.path -like '*NotAProfile*' }).Count | Should Be 0
    }
    It 'verifies Chrome executables and trusts them by signature' {
        $found = @($app['chrome'].executables.found)
        $found.Count | Should Be 2
        @($found | Where-Object { $_.trust -eq 'signature' }).Count | Should Be 2
    }
    It 'parses profiles.ini but ignores profiles outside the user folder or with traversal' {
        $fx = $app['firefox']
        @($fx.profiles).Count | Should Be 1
        @($fx.warnings | Where-Object { $_ -match 'outside' }).Count | Should Be 1
        @($fx.warnings | Where-Object { $_ -match 'suspicious' }).Count | Should Be 1
        @($fx.targets | Where-Object { $_.path -like '*elsewhere*' }).Count | Should Be 0
        $dir = $fx.targets | Where-Object { $_.kind -eq 'dir' }
        ($dir.match -join ',') | Should Be 'logins.json,logins-backup.json,cookies.sqlite-wal'
        @($fx.targets | Where-Object { $_.path -like '*key4.db' }).Count | Should Be 1
    }
    It 'arms Telegram tdata files and the 16-hex subfolder, not emoji' {
        $tg = $app['telegram']
        $tg.status | Should Be 'ready'
        ($tg.targets | Where-Object { $_.path -like '*\tdata' }).inherit | Should Be 'files'
        ($tg.targets | Where-Object { $_.path -like '*\D877F783D5D3EF8C' }).inherit | Should Be 'all'
        @($tg.targets | Where-Object { $_.path -like '*emoji*' }).Count | Should Be 0
    }
    It 'finds the portable Telegram by bounded search without re-claiming the installed one' {
        $p = $app['telegram-portable']
        $p.status | Should Be 'ready'
        @($p.roots).Count | Should Be 1
        $p.roots[0] | Should Match 'tools\\tg$'
        @($p.executables.found).Count | Should Be 1
    }
    It 'marks an app unverifiable when none of its executables can be trusted' {
        $app['discord'].status | Should Be 'unverifiable'
    }
    It 'records a reason for apps that are not installed' {
        $app['brave'].status | Should Be 'not_installed'
        $app['brave'].reason | Should Match 'no data folder'
    }
    It 'serves unchanged executables from the signature cache' {
        $first = $script:verifyCalls
        $first | Should BeGreaterThan 0
        $null = Invoke-STDiscovery -Catalog $cat -Machine $m -Users @($u) -Hints $noHints -SigCache $cache `
                   -Verifier $stubVerifier -WritableTest { param($p) $true } -NoSearch
        $script:verifyCalls | Should Be $first
    }
    It 're-verifies an executable whose timestamp or size changed' {
        $exe = "$($m.ProgramFiles)\Google\Chrome\Application\chrome.exe"
        [IO.File]::SetLastWriteTimeUtc($exe, [datetime]::UtcNow.AddMinutes(5))
        $before = $script:verifyCalls
        $null = Invoke-STDiscovery -Catalog $cat -Machine $m -Users @($u) -Hints $noHints -SigCache $cache `
                   -Verifier $stubVerifier -WritableTest { param($p) $true } -NoSearch
        $script:verifyCalls | Should Be ($before + 1)
    }
    It 'never returns paths outside the synthetic tree' {
        $json = $res | ConvertTo-Json -Depth 12
        $tdEsc = [regex]::Escape(($TestDrive -replace '\\', '\\'))
        foreach ($m2 in [regex]::Matches($json, '"[A-Za-z]:\\\\[^"]*"')) { $m2.Value | Should Match $tdEsc }
    }
    It 'knows Yandex Browser in Program Files, and says so if it finds only the data of a browser' {
        $yd = "$($f.LocalAppData)\Yandex\YandexBrowser\User Data"; New-File "$yd\Local State"; New-File "$yd\Default\Preferences"; New-File "$yd\Default\Login Data"
        $find = { param($h) (Invoke-STDiscovery -Catalog $cat -Machine $m -Users @($u) -Hints $h -SigCache @{} -Verifier $stubVerifier -WritableTest { param($p) $false } -NoSearch).apps | Where-Object { $_.id -eq 'yandex' } }
        $y = & $find $noHints
        $y.status | Should Be 'ready'; @($y.targets).Count | Should BeGreaterThan 0                # the data stays protected
        @($y.warnings | Where-Object { $_ -match 'not found in the usual folders' -and $_ -match 'YANDEX LLC' }).Count | Should Be 1
        foreach ($pf in $m.ProgramFiles, $m.ProgramFilesX86) {
            $x = "$pf\Yandex\YandexBrowser\Application\browser.exe"; New-File $x 'SIGNED:YANDEX LLC'
            $y = & $find $noHints; @($y.executables.found | Where-Object { $_.path -eq $x -and $_.trust -eq 'signature' }).Count | Should Be 1
            @($y.warnings | Where-Object { $_ -match 'usual folders' }).Count | Should Be 0
            Remove-Item -LiteralPath $x
        }
        # by the entry of its installation for all users, wherever that is
        New-File "$TestDrive\m\prog\ya\browser.exe" 'SIGNED:YANDEX LLC'
        $un = { param($n) @{ Machine = @{ Uninstall = @([pscustomobject]@{ DisplayName = $n; InstallLocation = "$TestDrive\m\prog\ya"; DisplayIcon = ''; Scope = 'machine' }); AppPaths = @{}; RegRoots = @{} }; Users = @{}; Packages = @{} } }
        foreach ($n in 'Yandex', 'Yandex Browser', "$([char]0x42F)$([char]0x43D)$([char]0x434)$([char]0x435)$([char]0x43A)$([char]0x441)") { @((& $find (& $un $n)).executables.found).Count | Should Be 1 }
        @((& $find (& $un 'Yandex.Disk')).executables.found).Count | Should Be 0
    }
    It 'every browser of the catalog has a program name and, if signed, a known place in Program Files or an installation entry' {
        foreach ($b in @($cat.apps | Where-Object { $_.category -like 'browser-*' })) {
            @($b.browserImages).Count | Should BeGreaterThan 0
            [bool](@($b.executables -match '^\{ProgramFiles').Count -or $b.PSObject.Properties['uninstall'] -or $b.PSObject.Properties['appPaths']) | Should Be $true
        }
    }
    It 'lets a user-hive hint widen the whitelist only inside the profile and only for per-user apps' {
        # A user writes HKCU App Paths: chrome.exe -> a folder outside the profile with a Google-signed tool,
        # and msedge.exe -> a folder with a Microsoft-signed shell (Edge installs per machine only).
        New-File "$TestDrive\m\outside\tool.exe" 'SIGNED:Google LLC'
        New-File "$TestDrive\m\shell\pwsh.exe" 'SIGNED:Microsoft Corporation'
        New-File "$($f.LocalAppData)\Chromium2\chrome.exe" 'SIGNED:Google LLC'
        New-File "$($f.LocalAppData)\Microsoft\Edge\User Data\Default\Preferences"; New-File "$($f.LocalAppData)\Microsoft\Edge\User Data\Default\Login Data"
        $uh = @{ Uninstall = @(); RegRoots = @{}; AppPaths = @{
            'chrome|a' = "$TestDrive\m\outside\tool.exe"; 'chrome|b' = "$($f.LocalAppData)\Chromium2\chrome.exe"; 'edge|a' = "$TestDrive\m\shell\pwsh.exe" } }
        $h = @{ Machine = $noHints.Machine; Users = @{ $u.User.Sid = $uh }; Packages = @{} }
        $r3 = Invoke-STDiscovery -Catalog $cat -Machine $m -Users @($u) -Hints $h -SigCache @{} -Verifier $stubVerifier -WritableTest { param($p) $true } -NoSearch
        $c3 = $r3.apps | Where-Object { $_.id -eq 'chrome' }
        @($c3.executables.patterns | Where-Object { $_ -like '*outside*' }).Count | Should Be 0
        @($c3.executables.patterns | Where-Object { $_ -like '*Chromium2*' }).Count | Should BeGreaterThan 0
        @($c3.warnings | Where-Object { $_ -match 'outside the profile' }).Count | Should Be 1
        $e3 = $r3.apps | Where-Object { $_.id -eq 'edge' }
        @($e3.executables.patterns | Where-Object { $_ -like '*shell*' }).Count | Should Be 0
    }
    It 'skips a profile folder that is a junction' {
        $real = "$TestDrive\m\realprofile"
        New-File "$real\Preferences"; New-File "$real\Login Data"
        $null = & cmd.exe /c mklink /J "$ud\Profile 2" "$real"
        $r2 = Invoke-STDiscovery -Catalog $cat -Machine $m -Users @($u) -Hints $noHints -SigCache @{} `
                 -Verifier $stubVerifier -WritableTest { param($p) $true } -NoSearch
        $c2 = $r2.apps | Where-Object { $_.id -eq 'chrome' }
        @($c2.targets | Where-Object { $_.path -like '*Profile 2*' }).Count | Should Be 0
        [IO.Directory]::Delete("$ud\Profile 2", $false)
    }
}

Describe 'Find-STMarkerRoots' {
    New-File "$TestDrive\s\a\b\c\tdata\key_datas"
    New-File "$TestDrive\s\x\tdata\key_datas"
    It 'respects the depth limit' {
        $r = Find-STMarkerRoots -SearchRoots @(@{ Path = "$TestDrive\s"; Depth = 1 }) -Markers @('tdata\key_datas') -Deadline ([datetime]::UtcNow.AddSeconds(10))
        @($r.Hits['tdata\key_datas']).Count | Should Be 1
        $r = Find-STMarkerRoots -SearchRoots @(@{ Path = "$TestDrive\s"; Depth = 3 }) -Markers @('tdata\key_datas') -Deadline ([datetime]::UtcNow.AddSeconds(10))
        @($r.Hits['tdata\key_datas']).Count | Should Be 2
    }
    It 'stops at the deadline' {
        $r = Find-STMarkerRoots -SearchRoots @(@{ Path = "$TestDrive\s"; Depth = 3 }) -Markers @('tdata\key_datas') -Deadline ([datetime]::UtcNow.AddSeconds(-1))
        $r.TimedOut | Should Be $true
    }
}

Describe 'Merge-STDiscovery (rediscovery never disarms an app silently)' {
    $root = "$TestDrive\md\tg"; New-File "$root\tdata\key_datas"
    function New-App($Status, $Reason, $Roots = @(), $Targets = @()) {
        [pscustomobject]@{ id = 'telegram-portable'; name = 'Telegram (portable)'; user = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; account = 'TESTPC\alice'; status = $Status; reason = $Reason
                           roots = $Roots; targets = $Targets; executables = [pscustomobject]@{ patterns = @("$root\*.exe"); found = @() }; warnings = @() }
    }
    $ok = New-App 'ready' $null @($root) @([pscustomobject]@{ path = "$root\tdata"; kind = 'dir'; inherit = 'files' }, [pscustomobject]@{ path = "$root\gone"; kind = 'dir'; inherit = 'files' })
    It 'keeps an app that the search missed or that became unverifiable, while its data exists' {
        foreach ($st in 'not_installed', 'unverifiable') {
            $cur = [pscustomobject]@{ apps = @((New-App $st 'why')) }
            $k = @(Merge-STDiscovery -Current $cur -Previous ([pscustomobject]@{ apps = @($ok) }))
            $k.Count | Should Be 1; $k[0].status | Should Be $st; $k[0].isNew | Should Be $true
            @($cur.apps).Count | Should Be 1
            $cur.apps[0].status | Should Be 'ready'
            @($cur.apps[0].targets).Count | Should Be 1                      # only what is still on disk
            ($cur.apps[0].warnings -join ';') | Should Match 'still protected.*why'
            # the next pass keeps it again, but does not call it new
            $again = [pscustomobject]@{ apps = @((New-App $st 'why')) }
            $k = @(Merge-STDiscovery -Current $again -Previous ($cur | ConvertTo-Json -Depth 8 | ConvertFrom-Json))
            $k[0].isNew | Should Be $false
            @($again.apps[0].warnings).Count | Should Be 1
        }
    }
    It 'adds a data folder that only the previous pass found' {
        $other = "$TestDrive\md\tg2"; New-File "$other\tdata\key_datas"
        $cur = [pscustomobject]@{ apps = @((New-App 'ready' $null @($other) @([pscustomobject]@{ path = "$other\tdata"; kind = 'dir'; inherit = 'files' }))) }
        @(Merge-STDiscovery -Current $cur -Previous ([pscustomobject]@{ apps = @($ok) })).Count | Should Be 1
        @($cur.apps[0].targets).Count | Should Be 2
    }
    It 'drops an app whose data is gone, and leaves everything alone on a first install or an unchanged PC' {
        $gone = New-App 'ready' $null @("$TestDrive\md\none") @([pscustomobject]@{ path = "$TestDrive\md\none\tdata"; kind = 'dir'; inherit = 'files' })
        $cur = [pscustomobject]@{ apps = @((New-App 'not_installed' 'x')) }
        @(Merge-STDiscovery -Current $cur -Previous ([pscustomobject]@{ apps = @($gone) })).Count | Should Be 0
        $cur.apps[0].status | Should Be 'not_installed'
        @(Merge-STDiscovery -Current $cur -Previous $null).Count | Should Be 0
        $same = [pscustomobject]@{ apps = @($ok) }
        @(Merge-STDiscovery -Current $same -Previous ([pscustomobject]@{ apps = @($ok) })).Count | Should Be 0
    }
}
