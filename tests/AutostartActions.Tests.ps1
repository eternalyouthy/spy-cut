# What the Autostart page can do about an entry (D80). The programs are built here, unsigned and harmless (they only sleep); files stay in
# TestDrive. The switches of Windows itself (registry, Task Scheduler) are only touched with SPYCUT_E2E=1, for entries made here.
$repo = Split-Path -Parent $PSScriptRoot
# Modules left by an earlier test file have a Common of their own, which does not know the folder set below: they would use the real one.
Get-Module | Where-Object { "$($_.Path)" -like "$repo\src\*" } | Remove-Module -Force
foreach ($m in 'Common', 'Autostart', 'AutostartActions', 'Restore', 'Response') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
Import-STCore
$sys = [Environment]::GetFolderPath('System'); $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$run = "HKU\$me\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"

function New-I([string]$File, [hashtable]$With = @{}) {
    $i = @{ type = 'Sign-in'; title = 'tool'; name = 'tool'; location = 'HKLM\x'; command = "`"$File`""; file = $File; program = $File; sid = ''; state = 'unsigned'; signer = ''; windows = $false; firstUtc = '' }
    foreach ($k in $With.Keys) { $i[$k] = $With[$k] }; return [pscustomobject]$i
}
function Look($Item) { return (New-Object SpyCut.Core.RunningLook (, [SpyCut.Core.StartEntry[]]@(ConvertTo-STStartEntry $Item))).Look()[0] }
function Wait-Look($Item, [scriptblock]$Until) { $sw = [Diagnostics.Stopwatch]::StartNew(); do { $s = Look $Item; if (& $Until $s) { return $s }; Start-Sleep -Milliseconds 50 } while ($sw.ElapsedMilliseconds -lt 5000); return $s }

Describe 'Autostart actions: what is offered' {
    Set-STInstallRootOverride (Join-Path $TestDrive 'p\SpyCut')
    $exe = "$TestDrive\p x\tool.exe"; New-Item -ItemType Directory -Path "$TestDrive\p x" -Force | Out-Null; [IO.File]::WriteAllText($exe, 'MZ')
    It 'offers everything for an ordinary program' {
        $p = Get-STAutostartPolicy (New-I $exe @{ location = $run; sid = $me }); foreach ($x in 'Folder', 'Process', 'Freeze', 'Off', 'Delete') { $p.$x | Should Be $true }; $p.Why | Should Be ''
    }
    It 'offers only the folder for a part of Windows and for SpyCut itself, also if the list says otherwise' {
        $own = Join-Path (Get-STPaths).App 'x.exe'; New-Item -ItemType Directory -Path (Split-Path $own) -Force | Out-Null; [IO.File]::WriteAllText($own, 'MZ')
        foreach ($i in (New-I "$sys\notepad.exe" @{ windows = $true; state = 'signed' }), (New-I $own), (New-I $exe @{ signer = 'SpyCut' })) {
            $p = Get-STAutostartPolicy $i; $p.Folder | Should Be $true; foreach ($x in 'Process', 'Freeze', 'Off', 'Delete') { $p.$x | Should Be $false }; $p.Why | Should Not Be ''
        }
        foreach ($a in 'Freeze', 'End', 'Off', 'Delete') { $r = Invoke-STAutostartAction -Action $a -Item (New-I "$sys\notepad.exe" @{ location = $run; sid = $me }); $r.Ok | Should Be $false; $r.Problems[0] | Should Match 'part of Windows' }
        [IO.File]::Exists("$sys\notepad.exe") | Should Be $true
    }
    It 'never deletes a tool that others use, a file of the Windows folder or a Store app' {
        $py = "$TestDrive\p x\python.exe"; [IO.File]::WriteAllText($py, 'MZ')
        foreach ($i in (New-I "$sys\WindowsPowerShell\v1.0\powershell.exe" @{ state = 'command' }), (New-I "$sys\notepad.exe"), (New-I $py), (New-I $exe @{ type = 'Store app' }), (New-I "$TestDrive\gone.exe" @{ state = 'missing' })) { (Get-STAutostartPolicy $i).Delete | Should Be $false }
    }
    It 'knows the switch of Windows for each kind, and says when there is none' {
        $k = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
        (Get-STAutostartSwitch (New-I $exe @{ location = $run; sid = $me })).Key | Should Be "$me\$k\Run"
        (Get-STAutostartSwitch (New-I $exe @{ location = 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' })).Key | Should Be "$k\Run32"
        (Get-STAutostartSwitch (New-I $exe @{ type = 'Startup folder'; name = 'a.lnk' })).Key | Should Be "$k\StartupFolder"
        (Get-STAutostartSwitch (New-I $exe @{ type = 'Service' })).Kind | Should Be 'service'
        foreach ($i in (New-I $exe @{ location = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' }), (New-I $exe @{ type = 'WMI' }), (New-I $exe @{ location = $run; sid = '..\evil' }), (New-I $exe @{ type = 'Service'; name = '..\x' }), (New-I $exe @{ type = 'Store app'; sid = $me; name = 'a\b\c' })) { Get-STAutostartSwitch $i | Should BeNullOrEmpty }
    }
    It 'refuses a folder that is not on this PC' { (Invoke-STAutostartAction -Action Folder -Item (New-I '\\server\x\a.exe')).Ok | Should Be $false }
}

Describe 'Autostart actions: what is running' {
    It 'finds nothing for a missing file, and says so when it cannot know' {
        $s = Look (New-I 'C:\x\gone.exe' @{ state = 'missing' }); $s.Known | Should Be $true; $s.Running | Should Be $false
        (Look (New-I "$sys\x.dll" @{ type = 'Task'; command = 'COM class {00000000-0000-0000-0000-000000000001}'; windows = $true })).Known | Should Be $false
        (Look (New-I "$sys\cmd.exe" @{ state = 'command'; command = 'cmd.exe' })).Known | Should Be $false          # any window of cmd would fit
        (Look (New-I '' @{ type = 'Service'; name = 'NoSuchService-SpyCut' })).Running | Should Be $false
    }
    It 'asks the service manager about services' {
        $s = Look (New-I "$sys\x.dll" @{ type = 'Service'; name = 'EventLog' }); $s.Running | Should Be $true; $s.Shared | Should Be $true
        $r = New-Object SpyCut.Core.AutoRow; $r.Show($s); $r.Now | Should Be 'Running'; $r.Process | Should Match 'shared'
    }
    It 'finds a script by its path and a command by exactly its arguments' {
        $ps = "$sys\WindowsPowerShell\v1.0\powershell.exe"; $f = "$TestDrive\wait.ps1"; [IO.File]::WriteAllText($f, 'Start-Sleep 60'); $n = Get-Random -Minimum 100000 -Maximum 999999
        $a = Start-Process $ps "-NoProfile -File `"$f`"" -WindowStyle Hidden -PassThru; $b = Start-Process $ps "-NoProfile -Command Start-Sleep 60; $n" -WindowStyle Hidden -PassThru
        try {
            $script = New-I $f @{ program = $ps; command = "powershell.exe -NoProfile -File `"$f`"" }; $cmd = New-I $ps @{ state = 'command'; command = "powershell.exe  -NoProfile -Command `"Start-Sleep 60; $n`"" }
            $s = Wait-Look $script { param($x) $x.Running }; @($s.Processes | ForEach-Object { $_.Pid }) -join ',' | Should Be "$($a.Id)"
            $s = Wait-Look $cmd { param($x) $x.Running }; @($s.Processes | ForEach-Object { $_.Pid }) -join ',' | Should Be "$($b.Id)"
            (Look (New-I $ps @{ state = 'command'; command = "powershell.exe -Command Start-Sleep 60; $n" })).Running | Should Be $false
        } finally { foreach ($p in $a, $b) { try { $p.Kill() } catch { } } }
    }
}

Describe 'Autostart actions: freeze, end, delete, put back' {
    $root = Join-Path $TestDrive 'q\SpyCut'; Set-STInstallRootOverride $root
    foreach ($d in 'Data', 'Logs', 'Quarantine') { New-Item -ItemType Directory -Path (Get-STPaths).$d -Force | Out-Null }
    $name = "spycut-sleeper-$(Get-Random)"; $dir = "$TestDrive\app"; New-Item -ItemType Directory -Path $dir -Force | Out-Null; $exe = "$dir\$name.exe"
    Add-Type -TypeDefinition 'class P { static void Main() { System.Threading.Thread.Sleep(120000); } }' -OutputType ConsoleApplication -OutputAssembly $exe
    $item = New-I $exe @{ location = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' }          # a kind without a switch: nothing outside TestDrive changes
    $p1 = Start-Process $exe -WindowStyle Hidden -PassThru; $p2 = Start-Process $exe -WindowStyle Hidden -PassThru
    try {
        It 'freezes every process of it, shows that, and lets them go on' {
            (Wait-Look $item { param($x) $x.Processes.Count -eq 2 }).Frozen | Should Be $false
            (Invoke-STAutostartAction -Action Freeze -Item $item).Title | Should Be ''
            $s = Look $item; $s.Frozen | Should Be $true; $r = New-Object SpyCut.Core.AutoRow; $r.Show($s); $r.Now | Should Be 'Frozen'
            [void](Invoke-STAutostartAction -Action Thaw -Item $item); (Look $item).Frozen | Should Be $false
        }
        It 'ends all of them, also frozen ones' {
            [void](Invoke-STAutostartAction -Action Freeze -Item $item); (Invoke-STAutostartAction -Action End -Item $item).Ok | Should Be $true
            $p1.HasExited | Should Be $true; $p2.HasExited | Should Be $true; (Look $item).Running | Should Be $false
        }
        It 'does not touch a program of the same name in another folder' {
            $other = "$TestDrive\other\$name.exe"; New-Item -ItemType Directory -Path "$TestDrive\other" -Force | Out-Null; [IO.File]::Copy($exe, $other)
            $p3 = Start-Process $other -WindowStyle Hidden -PassThru
            try { Start-Sleep -Milliseconds 300; (Look $item).Running | Should Be $false; [void](Invoke-STAutostartAction -Action End -Item $item); $p3.HasExited | Should Be $false } finally { $p3.Kill() }
        }
        It 'deletes a running program: ended, in quarantine, noted; and puts it back unchanged' {
            $sha = (Get-FileHash $exe).Hash; $p4 = Start-Process $exe -WindowStyle Hidden -PassThru; [void](Wait-Look $item { param($x) $x.Running })
            $r = Invoke-STAutostartAction -Action Delete -Item $item
            "$($r.Title) $($r.Problems -join ' ')".Trim() | Should Be 'Deleted'; $p4.HasExited | Should Be $true; [IO.File]::Exists($exe) | Should Be $false
            $st = Read-STJson (Get-STPaths).State; $q = @(Get-STQuarantineList -State $st); $q.Count | Should Be 1; $q[0].inQuarantine | Should Be $true; $q[0].record.by | Should Be 'user'; @($st.decisions)[-1].action | Should Be 'autostart: delete'
            $b = Invoke-STAutostartReturn -Record $q[0].record; $b.Ok | Should Be $true
            (Get-FileHash $exe).Hash | Should Be $sha; @(Get-STQuarantineList -State (Read-STJson (Get-STPaths).State)).Count | Should Be 0
        }
        It 'does not give back a file that SpyCut took away because of an alert' { { Invoke-STAutostartReturn -Record ([pscustomobject]@{ originalPath = 'C:\x\a.exe'; incidentId = 'i' }) } | Should Throw }
        It 'says so when the file is in use' {
            $h = [IO.File]::Open($exe, 'Open', 'Read', 'Read')
            try { $r = Invoke-STAutostartAction -Action Delete -Item $item; $r.Ok | Should Be $false; $r.Problems -join ' ' | Should Match 'using the file'; [IO.File]::Exists($exe) | Should Be $true } finally { $h.Close() }
        }
    } finally { foreach ($p in $p1, $p2) { try { $p.Kill() } catch { } } }
}

Describe 'Autostart actions: I know this' {
    Set-STInstallRootOverride (Join-Path $TestDrive 'k\SpyCut'); foreach ($d in 'Data', 'Logs') { New-Item -ItemType Directory -Path (Get-STPaths).$d -Force | Out-Null }; Save-STJson -InputObject ([pscustomobject]@{ schemaVersion = 1 }) -Path (Get-STPaths).State
    $f = "$TestDrive\k\my tool.exe"; [IO.File]::WriteAllText($f, 'MZ one')
    $src = { param($cmd) [pscustomobject]@{ Failed = @(); Sids = @(); Entries = @([pscustomobject]@{ type = 'Sign-in'; location = 'HKLM\x'; name = 'tool'; title = 'tool'; command = $cmd; sid = ''; changedUtc = $null; files = @(); publisher = '' }) } }
    function See($Cmd = "`"$f`" /a") { @((Update-STAutostart -Sources (& $src $Cmd)).items)[0] }
    It 'holds over later looks, until the file or the command is another one' {
        $i = See; $i.known | Should Be ''; (Invoke-STAutostartAction -Action Know -Item $i).Ok | Should Be $true
        @((Read-STAutostart).items)[0].known | Should Be 'yes'; (See).known | Should Be 'yes'; (See "`"$f`" /b").known | Should Be ''
        [IO.File]::WriteAllText($f, 'MZ two'); $i = See; $i.known | Should Be 'changed'
        [void](Invoke-STAutostartAction -Action Know -Item $i); (See).known | Should Be 'yes'
        [void](Invoke-STAutostartAction -Action Forget -Item $i); (See).known | Should Be ''; @((Read-STJson (Get-STPaths).State).decisions)[-1].action | Should Be 'autostart: forget'
    }
    It 'also notices a file that was not there before' {
        $c = "`"$TestDrive\k\later.exe`""; $i = See $c; $i.state | Should Be 'missing'; [void](Invoke-STAutostartAction -Action Know -Item $i); (See $c).known | Should Be 'yes'
        [IO.File]::WriteAllText("$TestDrive\k\later.exe", 'MZ'); (See $c).known | Should Be 'changed'
    }
    It 'refuses a file it cannot read, and a signed one' {
        $i = See; $h = [IO.File]::Open($f, 'Open', 'ReadWrite', 'None'); try { $r = Invoke-STAutostartAction -Action Know -Item $i; $r.Ok | Should Be $false } finally { $h.Close() }
        (See).known | Should Be ''; (Invoke-STAutostartAction -Action Know -Item (New-I "$sys\notepad.exe" @{ state = 'signed'; windows = $true })).Ok | Should Be $false
    }
    It 'keeps the number of days next to it, and survives a damaged file' {
        [void](Invoke-STAutostartAction -Action Know -Item (See)); Read-STAutostartDays | Should Be 1; Save-STAutostartDays 14; Read-STAutostartDays | Should Be 14; (See).known | Should Be 'yes'
        [IO.File]::WriteAllText((Get-STAutostartChoicesPath), '{ broken'); Read-STAutostartDays | Should Be 1; (See).known | Should Be ''
    }
    It 'is no trust: nothing that protects the PC reads it' {
        @(Get-ChildItem (Join-Path $repo 'src') -Recurse -File | Where-Object { $_.Name -notin 'Autostart.psm1', 'AutostartActions.psm1', 'RestoreWindow.psm1' -and [IO.File]::ReadAllText($_.FullName) -match 'autostart-choices|AutostartKnown|AutostartChoices' }).Count | Should Be 0
    }
}

Describe 'Autostart actions: the switches of Windows' {
    $id = "SpyCutTest-$(Get-Random)"
    It 'turns a sign-in entry off and on the way the Task Manager does' -Skip:(-not $env:SPYCUT_E2E) {
        $i = New-I "$sys\x.exe" @{ location = $run; sid = $me; name = $id }; $k = "Registry::HKEY_USERS\$me\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
        try {
            $was = Set-STAutostartSwitch -Item $i; (Get-ItemProperty -LiteralPath $k).$id[0] | Should Be 3
            [void](Set-STAutostartSwitch -Item $i -Before $was); (Get-ItemProperty -LiteralPath $k).$id[0] | Should Be 2
        } finally { Remove-ItemProperty -LiteralPath $k -Name $id -ErrorAction SilentlyContinue }
    }
    It 'turns a scheduled task off and on' -Skip:(-not $env:SPYCUT_E2E) {
        $a = New-ScheduledTaskAction -Execute "$sys\whoami.exe"; [void](Register-ScheduledTask -TaskName $id -Action $a)
        try {
            $i = New-I "$sys\whoami.exe" @{ type = 'Task'; location = '\'; name = "\$id" }
            $was = Set-STAutostartSwitch -Item $i; (Get-ScheduledTask -TaskName $id).State | Should Be 'Disabled'
            [void](Set-STAutostartSwitch -Item $i -Before $was); (Get-ScheduledTask -TaskName $id).State | Should Be 'Ready'
        } finally { Unregister-ScheduledTask -TaskName $id -Confirm:$false }
    }
}
Set-STInstallRootOverride $null
