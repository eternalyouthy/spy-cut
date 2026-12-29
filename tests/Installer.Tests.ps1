# SpyCut-Setup.exe: the choices of the window -> settings.json -> install.ps1 parameters, and the built exe itself.
# The exe is built once into the temp folder and loaded as a library: nothing is installed. Synthetic data only.
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Import-Module (Join-Path $repo 'tools\installer\SetupParams.psm1') -Force -DisableNameChecking
$e2e = $env:SPYCUT_E2E -eq '1' -and (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

function New-Settings([string]$Json) { $Json | ConvertFrom-Json }

Describe 'Setup settings to install.ps1 parameters' {
    It 'passes only what was chosen: a reinstall keeps the rest' {
        $p = ConvertTo-SetupParameters (New-Settings '{}')
        ($p.Keys | Sort-Object) -join ',' | Should Be 'NonInteractive,SecurityLogSizeMB'
        $p.SecurityLogSizeMB | Should Be -1
    }
    It 'maps every setting' {
        $p = ConvertTo-SetupParameters (New-Settings '{"mode":"Learn","learnDays":21,"acceptReaders":["dropbox"],"raiseSecurityLog":true,"keepRdpFromLan":false,"quarantine":false,"randomShortcut":true}')
        $p.Mode | Should Be 'Learn'; $p.LearnDays | Should Be 21; @($p.AcceptReaders).Count | Should Be 1; $p.SecurityLogSizeMB | Should Be 256
        $p.KeepRdpFromLan | Should Be $false; $p.NoQuarantine | Should Be $true; $p.RandomRestoreShortcut | Should Be $true
    }
    It 'refuses anything unexpected' {
        foreach ($bad in '{"mode":"armed; calc"}', '{"mode":"learn"}', '{"learnDays":61}', '{"learnDays":"7"}', '{"learnDays":-1}', '{"acceptReaders":["a b"]}', '{"acceptReaders":["-Mode"," "]}',
            '{"keepRdpFromLan":"yes"}', '{"quarantine":1}', '{"file":"x"}', '{"mode":"Armed","learnDays":7}') {
            { ConvertTo-SetupParameters (New-Settings $bad) } | Should Throw
        }
    }
    It 'uses only parameters install.ps1 has' {
        $have = (Get-Command (Join-Path $repo 'install.ps1')).Parameters.Keys
        $p = ConvertTo-SetupParameters (New-Settings '{"mode":"Learn","learnDays":0,"acceptReaders":["dropbox"],"raiseSecurityLog":true,"keepRdpFromLan":true,"quarantine":true,"randomShortcut":true}')
        foreach ($k in $p.Keys) { $have -contains $k | Should Be $true }
    }
}

Describe 'Compiled core' {
    It 'is replaced while an open window still holds the old one' {
        $d = Join-Path $TestDrive 'core'; $src = Join-Path $d 'src'; [void](New-Item -ItemType Directory $src -Force); $dll = Join-Path $d 'Some.Core.dll'
        $build = { param($Value) [IO.File]::WriteAllText((Join-Path $src 'a.cs'), "public class CoreProbe { public const int V = $Value; }"); & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'src\Build-Core.ps1') -SourceDir $src -OutputAssembly $dll 2>&1 | Out-Null; $LASTEXITCODE }
        $version = { [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($dll)).GetType('CoreProbe').GetField('V').GetRawConstantValue() }
        & $build 1 | Should Be 0
        $ready = Join-Path $d 'ready'
        $p = Start-Process powershell.exe -WindowStyle Hidden -PassThru -ArgumentList "-NoProfile -Command `"[void][Reflection.Assembly]::LoadFrom('$dll'); [IO.File]::WriteAllText('$ready', ''); Start-Sleep 60`""
        try {
            for ($i = 0; $i -lt 100 -and -not (Test-Path $ready); $i++) { Start-Sleep -Milliseconds 100 }
            { [IO.File]::Delete($dll) } | Should Throw          # it really is held
            & $build 2 | Should Be 0; & $version | Should Be 2
            @(Get-ChildItem $d -Filter 'Some.Core.old-*.dll').Count | Should Be 1
        } finally { if (-not $p.HasExited) { $p.Kill() }; $p.WaitForExit() }
        & $build 3 | Should Be 0; & $version | Should Be 3
        @(Get-ChildItem $d -Filter 'Some.Core.old-*.dll').Count | Should Be 0          # the next build clears up
    }
}

Describe 'SpyCut-Setup.exe' {
    $exe = Join-Path ([IO.Path]::GetTempPath()) ('spycut-setup-test-' + [guid]::NewGuid().ToString('N') + '.exe')
    $build = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'tools\installer\build-installer.ps1') -WorkingTree -OutFile $exe 2>&1
    $asm = if (Test-Path -LiteralPath $exe) { [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($exe)) }
    Remove-Item -LiteralPath $exe -ErrorAction SilentlyContinue
    $parse = { param([string[]]$a) [SpyCut.Setup.Options]::Parse($a) }

    It 'builds with the compiler that is part of Windows' { if (-not $asm) { throw "$build" } }
    It 'carries exactly the files an install needs' {
        Add-Type -AssemblyName System.IO.Compression
        $z = New-Object IO.Compression.ZipArchive($asm.GetManifestResourceStream('payload.zip'))
        $names = @($z.Entries | ForEach-Object { $_.FullName }); $z.Dispose()
        foreach ($n in 'install.ps1', 'uninstall.ps1', 'emergency-restore.cmd', 'LICENSE', 'src/targets.json', 'tools/installer/run-setup.ps1', 'tools/installer/SetupParams.psm1') { $names -contains $n | Should Be $true }
        foreach ($f in Get-ChildItem (Join-Path $repo 'src') -Recurse -File) { $names -contains $f.FullName.Substring($repo.Length + 1).Replace('\', '/') | Should Be $true }
        @($names | Where-Object { $_ -match '^(tests|docs|dist)/|AGENTS|HANDOFF|\.local\.|\.\.|config\.json$' }).Count | Should Be 0
    }
    It 'says in its file properties who makes it and where the source is' {
        $a = { param([type]$t, $p) [Attribute]::GetCustomAttribute($asm, $t).$p }
        (& $a ([Reflection.AssemblyCompanyAttribute]) 'Company') | Should Match 'SpyCut'
        (& $a ([Reflection.AssemblyDescriptionAttribute]) 'Description') | Should Match 'https://github\.com/'
    }
    It 'asks for administrator rights' {
        [IO.File]::ReadAllText((Join-Path $repo 'tools\installer\Setup.manifest')) -match 'requireAdministrator' | Should Be $true
    }
    It 'reads the silent switches' {
        $o = & $parse @('/quiet', '/mode:learn', '/learndays:21', '/accept:dropbox,veeam', '/keeprdp', '/noquarantine')
        $o.Quiet | Should Be $true; $o.Mode | Should Be 'Learn'; $o.Quarantine | Should Be $false
        $p = ConvertTo-SetupParameters ($o.ToJson() | ConvertFrom-Json)
        $p.LearnDays | Should Be 21; @($p.AcceptReaders) -join ',' | Should Be 'dropbox,veeam'; $p.KeepRdpFromLan | Should Be $true; $p.NoQuarantine | Should Be $true
        $p.ContainsKey('RandomRestoreShortcut') | Should Be $false
    }
    It 'refuses wrong switches' {
        foreach ($bad in '/mode:max', '/mode', '/learndays:61', '/learndays:x', '/quiet:yes', '/format', 'install') { { & $parse @($bad) } | Should Throw }
        { & $parse @('/mode:armed', '/learndays:7') } | Should Throw
    }
    It 'reads the description of the PC, one or many entries' {
        $i = [SpyCut.Setup.PcInfo]::Parse('{"version":"1.2.3","installed":{"version":"1.2.2","mode":"Learn","learnDays":21,"keepRdpFromLan":true,"quarantine":false,"restoreShortcut":"SpyCut","randomShortcut":false,"acceptedReaders":"dropbox","watcherRunning":true},"readers":[{"id":"dropbox","name":"Dropbox","kind":"sync"}],"rdpEnabled":false,"overRdp":true,"remoteTools":"Anydesk","securityLogMB":20}')
        $i.Installed | Should Be $true; $i.LearnDays | Should Be 21; $i.Quarantine | Should Be $false; $i.Accepted[0] | Should Be 'dropbox'; $i.Readers[0].Id | Should Be 'dropbox'; $i.RemoteTools[0] | Should Be 'Anydesk'
        $n = [SpyCut.Setup.PcInfo]::Parse('{"version":"1.2.3","installed":null,"readers":[],"remoteTools":null}')
        $n.Installed | Should Be $false; $n.Readers.Count | Should Be 0; $n.SecurityLogMB | Should Be 256
    }
    It 'shows a warning with the lines that belong to it, not half of it' {
        $log = "==> Step`r`n  WARNING: first:`r`n    one`r`n    two`r`n  other text`r`n    not part of it`r`nWarning: second`r`n`r`n    neither`r`n  WARNING: long`r`n" + (@(1..9 | ForEach-Object { "    n$_`r`n" }) -join '')
        $w = [SpyCut.Setup.SetupWindow]::Warnings($log); $w.Count | Should Be 3
        $w[0] | Should Be "first:`n    one`n    two"; $w[1] | Should Be 'second'; $w[2] | Should Match 'n6\n    \.\.\. the rest'; $w[2] | Should Not Match 'n7'
    }
    It 'offers 3, 7 and 14 days, 7 preset, and keeps the mode of an installed copy' {
        if ([Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') { throw 'run the tests with powershell -STA (the default)' }
        Add-Type -AssemblyName PresentationFramework
        $new = { $w = New-Object SpyCut.Setup.SetupWindow((New-Object SpyCut.Setup.Options)); $w.Apply([SpyCut.Setup.PcInfo]::Parse($args[0])); $w }
        $w = & $new '{"version":"1.2.3","installed":null,"readers":[],"securityLogMB":20}'
        ($w.Read().ToJson() | ConvertFrom-Json).learnDays | Should Be 7
        foreach ($d in 3, 14) { $w.Window.FindName("Days$d").IsChecked = $true; $w.Read().LearnDays | Should Be $d }
        $w.Window.FindName('ModeArmed').IsChecked = $true
        $j = $w.Read().ToJson() | ConvertFrom-Json
        $j.mode | Should Be 'Armed'; $null -eq $j.PSObject.Properties['learnDays'] | Should Be $true
        $w = & $new '{"version":"1.2.3","installed":{"version":"1.2.2","mode":"Learn","learnDays":21,"quarantine":false},"readers":[],"securityLogMB":256}'
        $j = $w.Read().ToJson() | ConvertFrom-Json
        $null -eq $j.PSObject.Properties['mode'] | Should Be $true; $null -eq $j.PSObject.Properties['learnDays'] | Should Be $true; $j.quarantine | Should Be $false
    }
    It 'gives both themes the same colours to fill, readable text included' {
        Add-Type -AssemblyName PresentationCore
        Add-Type -AssemblyName PresentationFramework
        $res = [Windows.Markup.XamlReader]::Parse([IO.File]::ReadAllText((Join-Path $repo 'src\Theme.xaml')))
        @($res['Dark'].Keys | Sort-Object) -join ',' | Should Be (@($res['Light'].Keys | Sort-Object) -join ',')
        $lum = { param($k) $v = @($k.R, $k.G, $k.B | ForEach-Object { $x = $_ / 255; if ($x -le 0.03928) { $x / 12.92 } else { [Math]::Pow(($x + 0.055) / 1.055, 2.4) } }); 0.2126 * $v[0] + 0.7152 * $v[1] + 0.0722 * $v[2] }
        foreach ($t in 'Dark', 'Light') {
            $h = @{}; foreach ($k in 'Text', 'Muted', 'Accent', 'Ok', 'Warn', 'Err', 'Bg', 'Side', 'Card', 'CardHover') { $h[$k] = $res[$t][$k].Color }
            foreach ($fg in 'Text', 'Muted', 'Accent', 'Ok', 'Warn', 'Err') { foreach ($bg in 'Bg', 'Side', 'Card', 'CardHover') {
                $a = & $lum $h[$fg]; $b = & $lum $h[$bg]
                $ratio = ([Math]::Max($a, $b) + 0.05) / ([Math]::Min($a, $b) + 0.05)
                if ($ratio -lt 4.5) { throw "$fg on $bg, theme ${t}: contrast $([Math]::Round($ratio, 2))" }
            } }
        }
    }
    It 'unpacks into a folder closed to normal users and removes it' -Skip:(-not $e2e) {
        $p = New-Object SpyCut.Setup.Payload
        try {
            Test-Path -LiteralPath (Join-Path $p.Root 'install.ps1') | Should Be $true
            $p.Root.StartsWith([Environment]::GetFolderPath('CommonApplicationData')) | Should Be $true
            foreach ($f in $p.Root, (Join-Path $p.Root 'install.ps1'), (Join-Path $p.Root 'src\Setup.psm1')) {
                $rules = (Get-Acl -LiteralPath $f).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
                @($rules | Where-Object { $_.IdentityReference.Value -notin 'S-1-5-18', 'S-1-5-32-544' }).Count | Should Be 0
            }
        } finally { $p.Dispose() }
        Test-Path -LiteralPath $p.Root | Should Be $false
    }
}

Describe 'Release' {
    $notes = Join-Path $repo 'tools\installer\release-notes.ps1'
    It 'has something to say about this version, in the changelog and in the README' {
        Import-Module (Join-Path $repo 'src\Setup.psm1') -DisableNameChecking
        $v = Get-STVersion; $v | Should Match '^\d+(\.\d+)+$'          # no "beta": it becomes the tag
        $t = & $notes -Version $v -Sha256 ('ab' * 32)
        $t | Should Match ('AB' * 32); $t | Should Match 'SpyCut-Setup\.exe'
        [IO.File]::ReadAllText((Join-Path $repo 'README.md')) | Should Match "Status: version $([regex]::Escape($v))\."
    }
    It 'takes only the section of that version, and refuses one that has none' {
        $f = Join-Path $TestDrive 'c.md'; [IO.File]::WriteAllText($f, "# C`n`n## 1.2.3`n`n* new: long`n  line`n* two`n`n## 1.2`n`nancient`n`nlast`n")
        $t = & $notes -Version '1.2.3' -Changelog $f; $t | Should Match '\* new: long line\n\* two\n'; $t | Should Not Match 'ancient'
        (& $notes -Version '1.2' -Changelog $f) | Should Match '^ancient\n\nlast\n'
        { & $notes -Version '1.2.4' -Changelog $f } | Should Throw
    }
}

Describe 'A new core DLL while an update runs' {
    foreach ($m in 'Common', 'Setup') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
    Set-STInstallRootOverride (Join-Path $TestDrive 'pd\SpyCut')
    try {
        $paths = Get-STPaths
        New-Item -ItemType Directory -Path $paths.Data -Force | Out-Null
        $marker = Join-Path $paths.Data 'installing.json'
        It 'does nothing on a first install' {
            Set-STConfigCore ([ordered]@{ dll = 'x.dll'; sha256 = 'NEW'; loadMode = 'dll'; note = $null })
            Test-Path -LiteralPath $paths.Config | Should Be $false
        }
        It 'puts the new hash into the old config and keeps the rest' {
            Save-STJson -InputObject ([pscustomobject]@{ mode = 'Armed'; core = [pscustomobject]@{ dll = 'x.dll'; sha256 = 'OLD'; loadMode = 'dll' }; whitelist = [pscustomobject]@{ user = @([pscustomobject]@{ path = 'a.exe'; apps = @('chrome') }) } }) -Path $paths.Config -Depth 16
            Set-STConfigCore ([ordered]@{ dll = 'x.dll'; sha256 = 'NEW'; loadMode = 'dll'; note = $null })
            $c = Read-STJson $paths.Config
            $c.core.sha256 | Should Be 'NEW'; $c.mode | Should Be 'Armed'; @($c.whitelist.user)[0].apps[0] | Should Be 'chrome'
        }
        It 'install.ps1 does that before the slow discovery' {
            $t = [IO.File]::ReadAllText((Join-Path $repo 'install.ps1'))
            $a = $t.IndexOf('New-STCoreAssembly -OutputAssembly'); $b = $t.IndexOf('Set-STConfigCore $core'); $c = $t.IndexOf('Invoke-STDiscoveryPass -Previous')
            ($a -gt 0 -and $b -gt $a -and $c -gt $b) | Should Be $true
        }
        It 'knows whether an install is running' {
            Test-STInstallRunning | Should Be $false
            Save-STJson -InputObject ([pscustomobject]@{ utc = [datetime]::UtcNow.ToString('o'); pid = $PID }) -Path $marker
            Test-STInstallRunning | Should Be $true
            Save-STJson -InputObject ([pscustomobject]@{ utc = [datetime]::UtcNow.ToString('o'); pid = 999999 }) -Path $marker
            Test-STInstallRunning | Should Be $false
        }
    } finally { Set-STInstallRootOverride $null }
}

Describe 'install.ps1 -Describe' {
    It 'writes one JSON object and changes nothing' {
        $j = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'install.ps1') -Describe) -join "`n" | ConvertFrom-Json
        foreach ($k in 'version', 'installed', 'readers', 'rdpEnabled', 'overRdp', 'remoteTools', 'securityLogMB') { $null -ne $j.PSObject.Properties[$k] | Should Be $true }
    }
}
