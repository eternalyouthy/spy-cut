#Requires -Version 5.1
<#
    SpyCut - what starts by itself on this PC (D79): sign-in entries, Startup folders, services, drivers (D84), scheduled tasks,
    Store apps and WMI subscriptions, each with its signature and the date it appeared. Read-only: nothing is removed or disabled.

    Everything read here may have been written by an attacker. Commands are taken apart as text; nothing is started or
    expanded by a shell. "Signed" is only said if every file that would run is signed: a signed powershell.exe says
    nothing about the script it is given.
#>
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
foreach ($m in 'Common', 'Response', 'Hygiene') { Import-Module (Join-Path $PSScriptRoot "$m.psm1") -DisableNameChecking }

$script:Raw = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
$script:UserSid = '^S-1-(5-21|12-1)-[\d-]+$'
# Switches that do not bring code of their own. Anything else after a script host is code nobody has signed.
$script:HarmlessSwitch = '(?i)^([/-](d|q|s|c|k|nop|noprofile|noni|noninteractive|nologo|sta|mta|f|file|ep|ex|exec|executionpolicy|w|windowstyle|b|nologo)|//(b|nologo)|bypass|remotesigned|allsigned|unrestricted|hidden|minimized|normal)$'

function Get-Prop($o, [string]$n, $d = $null) { if ($null -ne $o -and $o -isnot [string] -and $o.PSObject.Properties[$n]) { return $o.$n }; return $d }

# ------------------------------------------------------------------ what is there
function New-Entry([string]$Type, [string]$Where, [string]$Name, [string]$Command, [string]$Sid = '', $ChangedUtc = $null, [string]$Title = '', [string[]]$Files = @(), [string]$Publisher = '') {
    return [pscustomobject]@{ type = $Type; location = $Where; name = $Name; title = $(if ($Title) { $Title } else { $Name }); command = $Command; sid = $Sid
                              changedUtc = $ChangedUtc; files = @($Files | Where-Object { $_ }); publisher = $Publisher }
}

function Test-ApprovedOff($Bytes) { return ($Bytes -is [byte[]] -and $Bytes.Length -gt 0 -and ($Bytes[0] -band 1) -eq 1) }          # what Task Manager writes when the user turns an entry off

function Get-ApprovedOff($Root, [string]$Prefix) {
    <# Entries turned off in Task Manager or Settings: 'Run|name', 'Run32|name', 'StartupFolder|name'. #>
    $off = @{}
    foreach ($s in 'Run', 'Run32', 'StartupFolder') {
        $k = $null
        try { $k = $Root.OpenSubKey("${Prefix}SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\$s"); if ($k) { foreach ($n in $k.GetValueNames()) { if (Test-ApprovedOff $k.GetValue($n)) { $off["$s|$n"] = $true } } } } catch { } finally { if ($k) { $k.Close() } }
    }
    return $off
}

function Get-RunEntries($Root, [string]$Prefix, [string]$Label, [string]$Sid, [hashtable]$Off) {
    foreach ($x in @(@('SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'Run'), @('SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', ''), @('SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'Run32'),
                     @('SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce', ''), @('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', ''))) {
        $k = $Root.OpenSubKey("$Prefix$($x[0])"); if (-not $k) { continue }
        try {
            $t = [SpyCut.Core.RegistryTime]::LastWriteUtc($k)
            foreach ($v in $k.GetValueNames()) {
                $c = [string]$k.GetValue($v, $null, $script:Raw)
                if ($c -and -not ($x[1] -and $Off["$($x[1])|$v"])) { New-Entry 'Sign-in' "$Label\$($x[0])" $v $c $Sid $t }
            }
        } finally { $k.Close() }
    }
}

function Get-ServiceEntries {
    <# Services that start by themselves: with Windows, or on an event (TriggerInfo). #>
    $titles = @{}
    try { Add-Type -AssemblyName System.ServiceProcess; foreach ($s in [ServiceProcess.ServiceController]::GetServices()) { $titles[$s.ServiceName] = $s.DisplayName; $s.Dispose() } } catch { }
    $all = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services')
    try {
        foreach ($n in $all.GetSubKeyNames()) {
            $k = $null
            try {
                $k = $all.OpenSubKey($n); if (-not $k) { continue }
                $type = [int]$k.GetValue('Type', 0); $start = [int]$k.GetValue('Start', 4)
                if (-not ($type -band 0x30) -or ($type -band 0x80)) { continue }          # 0x80: the copy of a per-user service, with a new name at every logon
                if ($start -ne 2) { if ($start -ne 3) { continue }; $g = $k.OpenSubKey('TriggerInfo'); if (-not $g) { continue }; $g.Close() }
                $c = [string]$k.GetValue('ImagePath', '', $script:Raw)
                $dll = @(foreach ($sub in 'Parameters', '') { $p = $null; try { $p = if ($sub) { $k.OpenSubKey($sub) } else { $k }; if ($p) { [string]$p.GetValue('ServiceDll', '', $script:Raw) } } catch { } finally { if ($sub -and $p) { $p.Close() } } }) | Where-Object { $_ } | Select-Object -First 1
                if ($dll) { $c = "$c  [$dll]" }
                New-Entry 'Service' 'HKLM\SYSTEM\CurrentControlSet\Services' $n $c '' ([SpyCut.Core.RegistryTime]::LastWriteUtc($k)) $titles[$n] @($dll)
            } catch { } finally { if ($k) { $k.Close() } }          # one that keeps its key to itself must not hide the others
        }
    } finally { $all.Close() }
}

function ConvertTo-STAutostartDriverPath([string]$Path, [string]$Name) {
    <# The file of a driver. The kernel writes paths its own way: \SystemRoot\..., \??\C:\..., or from the Windows folder on; nothing = the usual place. #>
    $win = [Environment]::GetFolderPath('Windows'); $p = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"'))
    if (-not $p) { return "$win\System32\drivers\$Name.sys" }
    if ($p -match '^\\\?\?\\(.+)$') { $p = $Matches[1] }
    if ($p -match '^(?i)\\SystemRoot\\(.+)$') { $p = "$win\$($Matches[1])" } elseif ($p -notmatch '^([A-Za-z]:)?\\') { $p = "$win\$p" }
    if ($p -match '^[A-Za-z]:\\') { try { return [IO.Path]::GetFullPath($p) } catch { } }
    return $p
}

function Get-DriverEntries {
    <# Drivers are services to Windows. 0 - 2: loaded with Windows; 3: when a device or a program asks for it. 4 = turned off. #>
    $all = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services')
    try {
        foreach ($n in $all.GetSubKeyNames()) {
            $k = $null
            try {
                $k = $all.OpenSubKey($n); if (-not $k) { continue }
                $start = [int]$k.GetValue('Start', 4)
                if (-not ([int]$k.GetValue('Type', 0) -band 0xB) -or $start -gt 3) { continue }
                $c = [string]$k.GetValue('ImagePath', '', $script:Raw); $t = [string]$k.GetValue('DisplayName', '', $script:Raw)
                $t = if ($t -notlike '@*') { $t } elseif ($t -match '^@[^;]*;(.+)$') { $Matches[1] } else { '' }          # "@oem1.inf,%text%;The text"
                $e = New-Entry 'Driver' 'HKLM\SYSTEM\CurrentControlSet\Services' $n $c '' ([SpyCut.Core.RegistryTime]::LastWriteUtc($k)) $t @(ConvertTo-STAutostartDriverPath $c $n)
                $e | Add-Member -NotePropertyName start -NotePropertyValue $(if ($start -eq 3) { 'demand' } else { 'windows' }); $e
            } catch { } finally { if ($k) { $k.Close() } }
        }
    } finally { $all.Close() }
}

function Get-StartupFolderEntries([object[]]$Folders) {
    <# -Folders: { Path; Sid; Off } #>
    $shell = New-Object -ComObject WScript.Shell
    foreach ($d in $Folders) {
        if (-not $d.Path -or -not [IO.Directory]::Exists($d.Path)) { continue }
        foreach ($f in (New-Object IO.DirectoryInfo $d.Path).GetFiles()) {
            if ($f.Name -ieq 'desktop.ini' -or $d.Off["StartupFolder|$($f.Name)"]) { continue }
            $files = @($f.FullName); $c = $f.FullName
            if ($f.Extension -ieq '.lnk') { $files = @(); $c = ''; try { $l = $shell.CreateShortcut($f.FullName); $c = "`"$($l.TargetPath)`" $($l.Arguments)".Trim() } catch { } }
            New-Entry 'Startup folder' $d.Path $f.Name $c $d.Sid $f.CreationTimeUtc ([IO.Path]::GetFileNameWithoutExtension($f.Name)) $files
        }
    }
}

function Get-ComServer([string]$ClassId, [string]$Sid) {
    <# The files behind a COM class: what the user registered (it wins for a task of theirs) and what the PC has. #>
    if ($ClassId -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { return }
    # Parts of Windows that come as a package register their classes elsewhere (only administrators can write there).
    $found = $false; $pk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SOFTWARE\Classes\PackagedCom\ClassIndex\$ClassId")
    if ($pk) {
        foreach ($full in @($pk.GetSubKeyNames())) {
            if ($found -or $full -notmatch '^([^_\\]+)_[^\\]*_([^_\\]+)$') { continue }
            $family = "$($Matches[1])_$($Matches[2])"
            $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SOFTWARE\Classes\PackagedCom\Package\$full\Class\$ClassId"); if (-not $k) { continue }
            $dll = [string]$k.GetValue('DllPath', ''); $id = [string]$k.GetValue('ServerId', ''); $k.Close()
            # Not a DLL but a program of the package: noted under its number.
            if (-not $dll -and $id -match '^\d+$') { $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SOFTWARE\Classes\PackagedCom\Package\$full\Server\$id"); if ($k) { $dll = [string]$k.GetValue('Executable', ''); $k.Close() } }
            foreach ($root in (Join-Path ([Environment]::GetFolderPath('Windows')) "SystemApps\$family"), (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) "WindowsApps\$full")) { if ($dll -and -not $found -and [IO.File]::Exists("$root\$dll")) { $found = $true; "$root\$dll" } }
        }
        $pk.Close()
    }
    $places = @(, @([Microsoft.Win32.Registry]::LocalMachine, 'SOFTWARE\Classes')); if ($Sid) { $places += , @([Microsoft.Win32.Registry]::Users, "$Sid\Software\Classes") }
    foreach ($p in $places) {
        $app = ''
        foreach ($s in 'InprocServer32', 'LocalServer32') { $k = $p[0].OpenSubKey("$($p[1])\CLSID\$ClassId\$s"); if ($k) { [string]$k.GetValue('', '', $script:Raw); $k.Close() } }
        $k = $p[0].OpenSubKey("$($p[1])\CLSID\$ClassId"); if ($k) { $app = [string]$k.GetValue('AppID', ''); $k.Close() }
        if ($app -match '^\{[0-9A-Fa-f-]{36}\}$') {
            $k = $p[0].OpenSubKey("$($p[1])\AppID\$app"); $svc = ''; if ($k) { $svc = [string]$k.GetValue('LocalService', ''); $k.Close() }
            if ($svc -match '^[\w .-]+$') {
                foreach ($x in @("$svc\Parameters", 'ServiceDll'), @($svc, 'ImagePath')) { $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Services\$($x[0])"); if ($k) { [string]$k.GetValue($x[1], '', $script:Raw); $k.Close() } }
            }
        }
    }
}

function Get-TaskEntries {
    $ts = New-Object -ComObject Schedule.Service; $ts.Connect()
    $dir = Join-Path ([Environment]::GetFolderPath('System')) 'Tasks'; $sids = @{}
    $stack = New-Object Collections.Stack; $stack.Push($ts.GetFolder('\'))
    while ($stack.Count) {
        $fo = $stack.Pop()
        foreach ($sub in @($fo.GetFolders(0))) { $stack.Push($sub) }
        foreach ($t in @($fo.GetTasks(1))) {
            try {
                if (-not $t.Enabled) { continue }
                $d = $t.Definition; $path = [string]$t.Path
                $made = $null; $i = New-Object IO.FileInfo ($dir + $path); if ($i.Exists) { $made = $i.CreationTimeUtc }
                $who = [string]$d.Principal.UserId
                if ($who -and -not $sids.ContainsKey($who)) { $sids[$who] = if ($who -match '^S-1-') { $who } else { try { (New-Object Security.Principal.NTAccount $who).Translate([Security.Principal.SecurityIdentifier]).Value } catch { '' } } }
                $sid = if ($who -and $sids[$who] -match $script:UserSid) { $sids[$who] } else { '' }
                foreach ($a in @($d.Actions)) {
                    if ($a.Type -eq 0) { New-Entry 'Task' $fo.Path $path "$($a.Path) $($a.Arguments)".Trim() $sid $made $t.Name }
                    elseif ($a.Type -eq 5) {
                        $f = @(Get-ComServer ([string]$a.ClassId) $sid | Where-Object { $_ })
                        New-Entry 'Task' $fo.Path $path "COM class $($a.ClassId)$(if ($f.Count) { "  [$($f -join ', ')]" })" $sid $made $t.Name $f
                    }
                }
            } catch { }          # a task that is being deleted
        }
    }
}

function Get-StoreEntries([string]$Sid) {
    <# Store apps that are switched on under "Startup apps". Their package is signed; the program in it often is not. #>
    $b = 'Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel'
    $u = [Microsoft.Win32.Registry]::Users
    $apps = $u.OpenSubKey("$Sid\$b\SystemAppData"); if (-not $apps) { return }
    try {
        $roots = $null
        foreach ($family in $apps.GetSubKeyNames()) {
            $k = $apps.OpenSubKey($family); if (-not $k) { continue }
            try {
                foreach ($task in $k.GetSubKeyNames()) {
                    $s = $k.OpenSubKey($task); if (-not $s) { continue }
                    try {
                        if ($s.GetValue('State', $null) -notin 2, 4) { continue }          # 2 = on, 4 = on by policy
                        if ($null -eq $roots) {
                            $roots = @{}; $r = $u.OpenSubKey("$Sid\$b\Repository\Packages")
                            if ($r) { foreach ($full in $r.GetSubKeyNames()) { if ($full -match '^([^_]+)_[^_]*_[^_]*_[^_]*_([^_]+)$') { $f = "$($Matches[1])_$($Matches[2])"; $q = $r.OpenSubKey($full); if ($q) { $roots[$f] = @($roots[$f] | Where-Object { $_ }) + [string]$q.GetValue('PackageRootFolder', ''); $q.Close() } } }; $r.Close() }
                        }
                        $exe = ''; $pub = ''; $read = $false
                        foreach ($root in @($roots[$family] | Where-Object { $_ })) {
                            try {
                                $set = New-Object Xml.XmlReaderSettings; $set.DtdProcessing = 'Prohibit'; $set.XmlResolver = $null
                                $x = New-Object Xml.XmlDocument; $x.XmlResolver = $null; $rd = [Xml.XmlReader]::Create((Join-Path $root 'AppxManifest.xml'), $set); try { $x.Load($rd) } finally { $rd.Close() }; $read = $true
                                foreach ($n in @($x.SelectNodes("//*[local-name()='StartupTask']"))) {
                                    if ($n.GetAttribute('TaskId') -ne $task) { continue }
                                    $e = $n.ParentNode.GetAttribute('Executable'); if (-not $e) { $e = $n.SelectSingleNode("ancestor::*[local-name()='Application']").GetAttribute('Executable') }
                                    if ($e) { $exe = Join-Path $root $e; $pub = $x.DocumentElement.SelectSingleNode("*[local-name()='Identity']").GetAttribute('Publisher') }
                                }
                            } catch { }
                            if ($exe) { break }
                        }
                        # Left over: the app is gone, or its present version does not start by itself.
                        if (-not $exe -and ($read -or -not @($roots[$family] | Where-Object { $_ }).Count)) { continue }
                        New-Entry 'Store app' "HKU\$Sid\...\SystemAppData" "$family\$task" $exe $Sid ([SpyCut.Core.RegistryTime]::LastWriteUtc($s)) (($family -split '_')[0]) @($exe) $pub
                    } finally { $s.Close() }
                }
            } finally { $k.Close() }
        }
    } finally { $apps.Close() }
}

function Get-WmiEntries {
    foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction Stop)) { New-Entry 'WMI' 'root\subscription' $c.Name "$($c.ExecutablePath) $($c.CommandLineTemplate)".Trim() }
    foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer -ErrorAction Stop)) { New-Entry 'WMI' 'root\subscription' $c.Name "$($c.ScriptFileName) $($c.ScriptText)".Trim() }
}

function Get-STAutostartSources {
    <#
        Everything that starts by itself and is not turned off: { Entries; Failed (types that could not be read); Sids (users whose settings were readable) }.
        Unlike Get-STAutostartEntries (what a report compares an image with) it knows what is switched off, whose entry it is and when it was made.
    #>
    $failed = New-Object Collections.Generic.List[string]; $out = New-Object Collections.Generic.List[object]
    $read = { param([string]$Type, [scriptblock]$What) try { foreach ($e in @(& $What)) { if ($e) { $out.Add($e) } } } catch { Write-STLog WARN "autostart: $Type not read: $($_.Exception.Message)"; if (-not $failed.Contains($Type)) { $failed.Add($Type) } } }
    $lm = [Microsoft.Win32.Registry]::LocalMachine; $hu = [Microsoft.Win32.Registry]::Users
    $sids = @($hu.GetSubKeyNames() | Where-Object { $_ -match $script:UserSid })
    $offAll = Get-ApprovedOff $lm ''
    & $read 'Sign-in' { Get-RunEntries $lm '' 'HKLM' '' $offAll }
    $folders = @([pscustomobject]@{ Path = [Environment]::GetFolderPath('CommonStartup'); Sid = ''; Off = $offAll })
    foreach ($u in @(Get-STUserProfiles)) {
        $sid = $u.Sid; $off = if ($sids -contains $sid) { Get-ApprovedOff $hu "$sid\" } else { @{} }
        if ($sids -contains $sid) { & $read 'Sign-in' { Get-RunEntries $hu "$sid\" "HKU\$sid" $sid $off }; & $read 'Store app' { Get-StoreEntries $sid } }
        $ad = if ($u.HiveLoaded) { (Get-STUserFolders -User $u).AppData } else { Join-Path $u.ProfilePath 'AppData\Roaming' }
        $folders += [pscustomobject]@{ Path = (Join-Path $ad 'Microsoft\Windows\Start Menu\Programs\Startup'); Sid = $sid; Off = $off }
    }
    & $read 'Startup folder' { Get-StartupFolderEntries $folders }
    & $read 'Service' { Get-ServiceEntries }
    & $read 'Driver' { Get-DriverEntries }
    & $read 'Task' { Get-TaskEntries }
    & $read 'WMI' { Get-WmiEntries }
    return [pscustomobject]@{ Entries = $out.ToArray(); Failed = $failed.ToArray(); Sids = $sids }
}

# ------------------------------------------------------------------ which files run, and are they signed
function Resolve-STAutostartFiles {
    <#
        The files an entry runs: { Files; Program; Missing (what was named but is not there); Rest (the command without them) }.
        -Vars: that user's own %LOCALAPPDATA% etc. A bare name (rundll32 x.dll) is looked up in the Windows folders only.
    #>
    param([Parameter(Mandatory)]$Entry, [hashtable]$Vars = @{})
    if ($Entry.type -eq 'Driver') {
        $f = [string]@($Entry.files)[0]; $local = Test-STLocalPath $f; $there = $local -and [IO.File]::Exists($f)
        return [pscustomobject]@{ Files = @(if ($there) { $f }); Missing = $(if ($local -and -not $there) { $f } else { '' }); Rest = '' }
    }
    $win = [Environment]::GetFolderPath('Windows'); $sys = Join-Path $win 'System32'
    $expand = { param([string]$t) foreach ($v in $Vars.Keys) { $t = [regex]::Replace($t, "(?i)%$v%", $Vars[$v].Replace('$', '$$')) }; [Environment]::ExpandEnvironmentVariables($t) }
    $files = New-Object Collections.Generic.List[string]; $missing = ''; $rest = ''; $started = $false
    $add = { param($f) if ($f -and -not ($files | Where-Object { $_ -ieq $f })) { $files.Add($f) } }
    $cmd = if ($Entry.type -eq 'Service') { [string]$Entry.command -replace '  \[.*\]$', '' } elseif ($Entry.command -like 'COM class *' -or $Entry.type -eq 'Store app') { '' } else { [string]$Entry.command }
    if ($cmd) {
        $c = (& $expand $cmd).Trim()
        # "rundll32.exe x.dll,Start", "sc.exe start ...": bare names mean the Windows folder here.
        if ($c -match '^"?([\w.+-]+)"?(\s|$)') { $n = $Matches[1]; foreach ($d in $sys, $win, "$sys\WindowsPowerShell\v1.0") { foreach ($x in $n, "$n.exe") { if ($c -notmatch '^"?[A-Za-z]:' -and [IO.File]::Exists("$d\$x")) { $c = "$d\$x" + $c.Substring($c.IndexOf($n) + $n.Length).TrimStart('"'); break } } } }
        foreach ($f in @(Get-STCommandTargets -Command $c)) { & $add $f }
        # Is the first file the program? If that is gone, the first one found is only what it was given, perhaps the passwords of a browser.
        $head = $c.TrimStart('"') -replace '^\\\?\?\\', '' -replace '(?i)^\\SystemRoot\\', "$win\" -replace '(?i)^system32\\', "$sys\"
        $started = $files.Count -and $head.StartsWith(($files[0] -replace '(?i)\.exe$', ''), [StringComparison]::OrdinalIgnoreCase)
        if (-not $started) { $missing = if ($c -match '^"([^"]+)"') { $Matches[1] } elseif ($c -match '(?i)^(.+?\.(exe|com|bat|cmd|ps1|vbs|js|dll|scr))(\s|,|$)') { $Matches[1] } else { ($c -split '\s')[0] } }
        $rest = $c
        if ($files.Count -and [SpyCut.Core.Policy]::IsInterpreter($files[0])) {
            foreach ($m in [regex]::Matches($c, '(?i)(?<![\\\w])([\w.-]+\.(dll|cpl))(?=,|\s|$)')) { if ([IO.File]::Exists("$sys\$($m.Groups[1].Value)")) { & $add "$sys\$($m.Groups[1].Value)"; $rest = $rest.Replace($m.Value, '') } }
        }
        foreach ($f in $files) { $rest = [regex]::Replace($rest, '(?i)"?' + [regex]::Escape($f) + '"?', ' ') }
        if ($files.Count) { $rest = [regex]::Replace($rest, '(?i)^\s*"?' + [regex]::Escape(($files[0] -replace '\.exe$', '')) + '"?(?=\s|$)', ' ') }
    }
    $told = $files.Count          # from here on: files the entry names as its own
    foreach ($f in @($Entry.files)) {
        $p = (& $expand ([string]$f)).Trim().Trim('"')
        if ($p -notmatch '^[A-Za-z]:\\' -and $p -match '^[\w.+-]+$') { $p = "$sys\$p" }
        $hit = @(Get-STCommandTargets -Command "`"$p`"") + @(if ($p -match '^[A-Za-z]:\\') { Get-STCommandTargets -Command $p }) | Select-Object -First 1
        if ($hit) { & $add $hit } elseif (-not $missing) { $missing = $p }
    }
    if ($missing -notmatch "[\\/:]") { $missing = "" }          # a bare name: Windows may find it in a folder we do not know, so do not call it missing
    # A file that is only named (a settings file, a log) does not run. It is not opened either: the guard ends whoever reads a password file, SpyCut too.
    $run = @(for ($i = 0; $i -lt $files.Count; $i++) { if (($i -eq 0 -and $started) -or $i -ge $told -or $files[$i] -match '(?i)\.(exe|dll|com|scr|cpl|ocx|sys|ps1|psm1|vbs|vbe|js|jse|wsf|hta|bat|cmd|jar|py|pyw|ahk|au3|msi)$') { $files[$i] } })
    return [pscustomobject]@{ Files = $run; Missing = $missing; Rest = $rest.Trim() }
}

function Test-STOwnAutostart {
    <# Is it a task of SpyCut itself, started exactly as SpyCut registers it? Naming its folder is not enough. #>
    param($Resolved)
    $app = (Get-STPaths).App.TrimEnd('\') + '\'; $f = @($Resolved.Files)
    if (-not $f.Count) { return $false }
    if ($f.Count -eq 1) { return $f[0].StartsWith($app, [StringComparison]::OrdinalIgnoreCase) }
    $ps = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
    return ($f.Count -eq 2 -and $f[0] -ieq $ps -and $f[1].StartsWith($app, [StringComparison]::OrdinalIgnoreCase) -and -not @($Resolved.Rest -split '\s+' | Where-Object { $_ -and $_ -notmatch $script:HarmlessSwitch }).Count)
}

function Get-STAutostartVerdict {
    <#
        { state; signer; file } - state: signed | unsigned | broken | command (a script host or tool that is told what to do: no
        file to check) | missing | unchecked | loose (a signed driver where every program can write). -Signatures: path in lower case -> { Status; SignerName }.
    #>
    param([Parameter(Mandatory)]$Entry, [Parameter(Mandatory)]$Resolved, [Parameter(Mandatory)][hashtable]$Signatures)
    $files = @($Resolved.Files)
    $mk = { param($s, $w, $f) [pscustomobject]@{ state = $s; signer = [string]$w; file = [string]$f } }
    if (Test-STOwnAutostart $Resolved) { return (& $mk 'signed' 'SpyCut' $files[-1]) }
    $last = if ($files.Count) { $files[-1] } else { '' }          # the script or DLL rather than the host that runs it
    foreach ($f in $files) {
        $s = $Signatures[$f.ToLowerInvariant()]
        if ($s -and [string]$s.Status -eq 'Valid') { continue }
        # The program of a Store app need not be signed: its package is, and only Windows can write to that folder.
        if ($Entry.type -eq 'Store app' -and $s -and [string]$s.Status -eq 'NotSigned' -and [SpyCut.Core.Policy]::IsUnder($f, (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'WindowsApps')) -and -not [SpyCut.Core.Acl]::IsUserWritable($f)) {
            return (& $mk 'signed' $(if ([string]$Entry.publisher -match '^CN="?([^",]+)') { $Matches[1] } else { 'Store package' }) $f)
        }
        $st = if (-not $s) { 'unchecked' } else { switch ([string]$s.Status) { 'NotSigned' { 'unsigned' } 'Invalid' { 'broken' } default { 'unchecked' } } }
        return (& $mk $st $(if ($s) { $s.SignerName }) $f)
    }
    if ($Resolved.Missing) { return (& $mk 'missing' '' $Resolved.Missing) }
    if (-not $files.Count) { return (& $mk 'unchecked' '' '') }          # e.g. a COM class that a running service offers
    $name = $Signatures[$last.ToLowerInvariant()].SignerName
    # Malware brings a genuine driver with a hole and puts it where it may write. An installed driver is never there.
    if ($Entry.type -eq 'Driver' -and [SpyCut.Core.Acl]::IsUserWritable($last)) { return (& $mk 'loose' $name $last) }
    if ($Entry.type -in 'Service', 'Driver', 'Store app' -or $Entry.command -like 'COM class *') { return (& $mk 'signed' $name $last) }
    if ([SpyCut.Core.Policy]::RunsAnything($files[0], $null)) {
        # With a signed script or DLL it is known what runs, unless the command brings more. rundll32 and the like only name a function.
        $shell = $files[0] -match '(?i)\\(powershell|powershell_ise|pwsh|cmd|wscript|cscript|mshta|bash|wsl)\.exe$'
        if ($files.Count -eq 1 -or $Resolved.Rest -match '(?i)(https?|javascript|vbscript):' -or ($shell -and @($Resolved.Rest -split '\s+' | Where-Object { $_ -and $_ -notmatch $script:HarmlessSwitch }).Count)) { return (& $mk 'command' $name $files[0]) }
    }
    return (& $mk 'signed' $name $last)
}

function Test-WindowsPart($Verdict) {
    <# A part of Windows itself (or Defender), where no ordinary program can write. #>
    if ($Verdict.state -ne 'signed' -or -not $Verdict.file) { return $false }
    $in = [SpyCut.Core.Policy]::IsUnder($Verdict.file, [Environment]::GetFolderPath('Windows'))
    return [bool](([SpyCut.Core.Policy]::IsWindowsSigner($Verdict.signer) -or ($in -and $Verdict.signer -eq 'Microsoft Windows Hardware Abstraction Layer Publisher') -or ($in -and [SpyCut.Core.Policy]::IsMicrosoftSigner($Verdict.signer))) -and -not [SpyCut.Core.Acl]::IsUserWritable($Verdict.file))
}

function Get-DriverMaker($Verdict) {
    <# Microsoft signs the drivers of other makers in its own name. Who made it then only stands in the file. '' = the signature says it. #>
    if ($Verdict.signer -notlike 'Microsoft Windows *' -or $Verdict.state -notin 'signed', 'loose') { return '' }
    try { $m = ([string][Diagnostics.FileVersionInfo]::GetVersionInfo($Verdict.file).CompanyName).Trim() } catch { return '' }
    if ($m -match '(?i)microsoft') { return '' }          # anybody can write that into a file
    return $m
}

# ------------------------------------------------------------------ since when
function Get-STAutostartKey($Entry) {
    <# What makes an entry the same one next time. Version numbers in paths do not count: an update is not a new entry, another file is. #>
    $c = [string]$Entry.command
    if ($Entry.type -eq 'Startup folder') { $c = [regex]::Replace($c, '(?i)[a-z]:\\[^"]*\\', '') }          # SYSTEM and the user may see another path to the same place
    if ($Entry.type -eq 'Driver') { $c = [regex]::Replace($c, '(?i)(\\FileRepository\\[^\\]+_)[0-9a-f]{16}(?=\\)', '$1#') }          # the store of Windows names the folder after the content
    return ("$($Entry.type)|$($Entry.location)|$($Entry.name)|$c" -replace '\d+(\.\d+)+(-\d+)?', '#').ToLowerInvariant()
}

function Get-STAutostartSince {
    <#
        When an entry appeared. Known from an earlier look: that date. New since the last look: when Windows last changed the
        entry if that fits, else now; the date of a file, which its maker can set, does not count. Otherwise (first look, or a user
        whose settings were not readable before) an estimate: Windows does not note when a single entry was made, only when
        the whole key changed, and the program was there no earlier than its file. $null = not known.
    #>
    param($Entry, [string]$Key, $Known, [datetime]$NowUtc, $FileUtc)
    $first = Get-Prop (Get-Prop $Known 'entries') $Key
    if ($first) { $t = ConvertTo-STUtcDate $first; if ($t) { return $t } }
    $changed = $Entry.changedUtc; $last = ConvertTo-STUtcDate (Get-Prop $Known 'lastUtc')
    $unread = @(Get-Prop $Known 'failed' @()) -contains $Entry.type -or ($Entry.type -eq 'Driver' -and @(Get-Prop $Known 'seen' @()) -notcontains 'Driver')          # versions before 1.3.3 did not look at drivers
    if ($last -and $last -le $NowUtc -and -not $unread -and (-not $Entry.sid -or @(Get-Prop $Known 'sids' @()) -contains $Entry.sid)) {
        if ($changed -and $changed -ge $last -and $changed -le $NowUtc) { return $changed }
        return $NowUtc
    }
    if ($Entry.type -in 'Startup folder', 'Task' -and $changed) { return $changed }          # the entry is a file of its own
    $c = @($changed, $FileUtc | Where-Object { $_ -and $_ -gt [datetime]'1990-01-01' -and $_ -le $NowUtc } | Sort-Object)
    if ($c.Count) { return $c[0] }
    return $null
}

# ------------------------------------------------------------------ what the user chose on the page
function Get-STAutostartChoicesPath { return (Join-Path (Get-STPaths).Data 'autostart-choices.json') }

function Read-Choices {
    $j = $null; try { $j = Read-STJson (Get-STAutostartChoicesPath) } catch { Write-STLog WARN "autostart: choices unreadable: $($_.Exception.Message)" }
    if ((Get-Prop $j 'schemaVersion') -ne 1) { $j = $null }
    $known = [ordered]@{}; $k = Get-Prop $j 'known'; if ($k) { foreach ($p in $k.PSObject.Properties) { $known[$p.Name] = $p.Value } }
    $days = 0; if (-not [int]::TryParse([string](Get-Prop $j 'newDays'), [ref]$days) -or $days -lt 1 -or $days -gt 999) { $days = 1 }
    return [pscustomobject]@{ Days = $days; Known = $known }
}

function Save-Choices($Choices) { Save-STJson -InputObject ([pscustomobject][ordered]@{ schemaVersion = 1; newDays = $Choices.Days; known = [pscustomobject]$Choices.Known }) -Path (Get-STAutostartChoicesPath) }

function Read-STAutostartDays { return (Read-Choices).Days }

function Save-STAutostartDays {
    <# How many days an entry counts as new. #>
    param([Parameter(Mandatory)][ValidateRange(1, 999)][int]$Days)
    Invoke-STLocked { $c = Read-Choices; $c.Days = $Days; Save-Choices $c }
}

function Get-STAutostartPrint {
    <# What exactly the user knows: this command and the content of these files. $null = a file cannot be read, so nobody can say. #>
    param([string]$Type, [string]$Command, [string[]]$Files = @())
    if ($Type -eq 'Startup folder') { $Command = [regex]::Replace($Command, '(?i)[a-z]:\\[^"]*\\', '') }          # as in the key: the same place can have two paths
    $t = $Command
    foreach ($f in $Files) { if ($f) { $h = $null; try { $h = [SpyCut.Core.AnyFile]::Sha256($f, 4GB) } catch { }; if (-not $h) { return $null }; $t += "|$h" } }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($t))) -replace '-', '') } finally { $sha.Dispose() }
}

function Set-STAutostartKnown {
    <#
        "I know this" on the page, and back. It only sorts the list: no protection of SpyCut looks at it. It holds for exactly this command
        and these files; after an update, or if somebody swaps the file, the entry has to be looked at again.
    #>
    param([Parameter(Mandatory)]$Item, [Parameter(Mandatory)][bool]$Known)
    Invoke-STLocked {
        $c = Read-Choices; $key = Get-STAutostartKey $Item
        if ($Known) {
            $print = Get-STAutostartPrint $Item.type $Item.command @(Get-Prop $Item 'files' @($Item.file))
            if (-not $print) { throw 'Its file cannot be read at the moment, so SpyCut could not notice a change.' }
            $c.Known[$key] = [pscustomobject]@{ utc = [datetime]::UtcNow.ToString('o'); print = $print }
        } else { $c.Known.Remove($key) }
        Save-Choices $c
        # The saved list is what the page shows first the next time.
        $j = $null; try { $j = Read-STJson (Get-STAutostartPath) } catch { }
        $l = Get-Prop $j 'list'; $hit = $false
        foreach ($i in @(Get-Prop $l 'items' @())) { if ($i -and (Get-STAutostartKey $i) -ceq $key) { $i | Add-Member -NotePropertyName known -NotePropertyValue $(if ($Known) { 'yes' } else { '' }) -Force; $hit = $true } }
        if ($hit) { Save-STJson -InputObject $j -Path (Get-STAutostartPath) }
    }
}

function Get-STAutostartPath { return (Join-Path (Get-STPaths).Data 'autostart.json') }

function Read-STAutostart {
    <# The list as it was last checked, or $null: { utc; failed; since; items }. #>
    try { $j = Read-STJson (Get-STAutostartPath) } catch { Write-STLog WARN "autostart: saved list unreadable: $($_.Exception.Message)"; return $null }
    if (-not $j -or (Get-Prop $j 'schemaVersion') -ne 1) { return $null }
    return (Get-Prop $j 'list')
}

function Update-STAutostart {
    <#
        Looks at everything that starts by itself, checks the signatures, notes what is new, saves the list and returns it:
        { utc; since (first look ever); failed; windowsDrivers; items[{ type; title; name; location; command; file; program; files; sid; state; signer; windows; own; known; firstUtc; start; maker }] }.
        The drivers of Windows itself, some hundred, are only counted. start, maker: drivers only.
        known: yes (the user said so) | changed (since then) | ''.
        Runs at every logon, once a day (rediscover.ps1) and from the window. -Threads: 0 = as many as the PC takes easily.
    #>
    param([int]$Threads = 0, $Sources)
    $now = [datetime]::UtcNow
    if (-not $Sources) { $Sources = Get-STAutostartSources }
    $vars = @{}
    foreach ($u in @(Get-STUserProfiles)) { if (@($Sources.Sids) -contains $u.Sid) { try { $f = Get-STUserFolders -User $u; $vars[$u.Sid] = @{ LOCALAPPDATA = $f.LocalAppData; APPDATA = $f.AppData; USERPROFILE = $f.UserProfile; TEMP = "$($f.LocalAppData)\Temp"; TMP = "$($f.LocalAppData)\Temp" } } catch { } } }
    $all = @(foreach ($e in @($Sources.Entries)) { $v = if ($e.sid -and $vars[$e.sid]) { $vars[$e.sid] } else { @{} }; [pscustomobject]@{ E = $e; R = (Resolve-STAutostartFiles $e -Vars $v) } })
    $paths = [string[]]@($all | ForEach-Object { $_.R.Files } | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
    $n = if ($Threads -gt 0) { $Threads } else { [SpyCut.Core.SignatureBatch]::DefaultThreads }
    $res = (New-Object SpyCut.Core.SignatureBatch (, $paths)).Run($n)
    $sig = @{}; for ($i = 0; $i -lt $paths.Count; $i++) { $sig[$paths[$i]] = $res[$i] }

    return (Invoke-STLocked {
        $known = $null; try { $known = Read-STJson (Get-STAutostartPath) } catch { }
        if ($known -and (Get-Prop $known 'schemaVersion') -ne 1) { $known = $null }
        $entries = [ordered]@{}; $items = New-Object Collections.Generic.List[object]; $choices = Read-Choices; $ofWindows = 0
        foreach ($x in $all) {
            $e = $x.E; $v = Get-STAutostartVerdict $e $x.R $sig; $part = Test-WindowsPart $v
            if ($e.type -eq 'Driver' -and $part) { $ofWindows++; continue }
            $key = Get-STAutostartKey $e
            $made = $null; if ($v.file) { $ff = [SpyCut.Core.AnyFile]::Facts($v.file); if ($ff.Exists) { $made = $ff.CreatedUtc } }
            $since = Get-STAutostartSince $e $key $known $now $made
            if ($since) { $entries[$key] = $since.ToString('o') }
            $mark = Get-Prop $choices.Known[$key] 'print'
            $mark = if (-not $mark -or $v.state -eq 'signed') { '' } elseif ($mark -ceq (Get-STAutostartPrint $e.type $e.command @($x.R.Files))) { 'yes' } else { 'changed' }
            $items.Add([pscustomobject][ordered]@{ type = $e.type; title = ([string]$e.title -replace '[-_ ]*(S-1-5-21-[\d-]+|\{[0-9A-Fa-f-]{36}\})$', ''); name = $e.name; location = $e.location; command = $e.command; file = $v.file; program = $(if (@($x.R.Files).Count) { $x.R.Files[0] } else { '' }); files = @($x.R.Files); sid = [string]$e.sid; state = $v.state; signer = $v.signer
                windows = $part; own = (Test-STOwnAutostart $x.R); known = $mark; firstUtc = $(if ($since) { $since.ToString('o') } else { '' })
                start = [string](Get-Prop $e 'start' ''); maker = $(if ($e.type -eq 'Driver') { Get-DriverMaker $v } else { '' }) })
        }
        $sids = @(@(Get-Prop $known 'sids' @()) + @($Sources.Sids) | Where-Object { $_ } | Select-Object -Unique)
        # What could not be read this time (a type, or a user who is not logged on) is not gone.
        $old = Get-Prop $known 'entries'
        if ($old) {
            foreach ($p in $old.PSObject.Properties) {
                if ($entries.Contains($p.Name)) { continue }
                $type = ($p.Name -split '\|')[0]; $m = [regex]::Match($p.Name, '(?i)\|hku\\(s-1-[\d-]+)')
                if (@($Sources.Failed) -contains $type -or ($m.Success -and @($Sources.Sids) -notcontains $m.Groups[1].Value)) { $entries[$p.Name] = $p.Value }
            }
        }
        $began = [string](Get-Prop $known 'since'); if (-not $began) { $began = $now.ToString('o') }
        $list = [pscustomobject][ordered]@{ utc = $now.ToString('o'); since = $began; failed = @($Sources.Failed); windowsDrivers = $ofWindows; items = $items.ToArray() }
        $seen = @(if (@($Sources.Failed) -notcontains 'Driver' -or @(Get-Prop $known 'seen' @()) -contains 'Driver') { 'Driver' })
        try { Save-STJson -InputObject ([pscustomobject][ordered]@{ schemaVersion = 1; since = $began; lastUtc = $now.ToString('o'); failed = @($Sources.Failed); seen = $seen; sids = $sids; entries = [pscustomobject]$entries; list = $list }) -Path (Get-STAutostartPath) }
        catch { Write-STLog WARN "autostart: list not saved: $($_.Exception.Message)" }
        $list
    })
}

# ------------------------------------------------------------------ what runs, and what may be done about it
function ConvertTo-STStartEntry {
    <# What the look at the running processes (RunningLook) needs to know about an item of the list. #>
    param([Parameter(Mandatory)]$Item)
    $s = New-Object SpyCut.Core.StartEntry
    if ($Item.type -in 'Service', 'Driver') { $s.Service = [string]$Item.name; return $s }
    if ($Item.state -eq 'missing') { return $s }
    $s.Program = [string](Get-Prop $Item 'program' $Item.file); $file = [string]$Item.file; $c = [string]$Item.command
    if (-not $s.Program -or ($c -like 'COM class *' -and ($Item.windows -or $s.Program -notmatch '(?i)\.exe$'))) { $s.Unknown = $true; return $s }
    if ($file -and $file -ine $s.Program) {
        # "rundll32 x.dll,Start": the command has only the name, and so has the process.
        $s.Script = if ([Environment]::ExpandEnvironmentVariables($c).IndexOf($file, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or -not $Item.windows) { $file } else { @($file -split '\\')[-1] }
        return $s
    }
    if ($Item.state -eq 'command') { $s.Arguments = [Environment]::ExpandEnvironmentVariables([regex]::Replace($c, '^\s*("[^"]*"|(?i:.+?\.exe)(?=\s|$)|\S+)\s*', '')); if (-not $s.Arguments) { $s.Unknown = $true } }          # any window of that tool would fit
    if ($c -match '(?i)--processStart[ =]"?([\w .+-]+?\.exe)') { $s.Child = $Matches[1] }
    return $s
}

function Get-STAutostartSwitch {
    <# Where Windows keeps the on / off of an entry: { Kind; Root; Key; Value }, or $null if there is none (RunOnce, policies, WMI). #>
    param([Parameter(Mandatory)]$Item)
    $sid = [string](Get-Prop $Item 'sid'); $n = [string]$Item.name; $where = [string]$Item.location
    if ($sid -and $sid -notmatch $script:UserSid) { return $null }
    $mk = { param($k, $key, $v) [pscustomobject]@{ Kind = $k; Root = $(if ($sid) { 'HKU' } else { 'HKLM' }); Key = "$(if ($sid) { "$sid\" })$key"; Value = $v } }
    $ok = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
    switch ($Item.type) {
        'Sign-in' { if ($where -match '(?i)\\Microsoft\\Windows\\CurrentVersion\\Run$') { return (& $mk 'approved' "$ok\$(if ($where -match '(?i)\\WOW6432Node\\') { 'Run32' } else { 'Run' })" $n) } }
        'Startup folder' { return (& $mk 'approved' "$ok\StartupFolder" $n) }
        'Store app' { if ($sid -and $n -match '^[^\\]+\\[^\\]+$') { return (& $mk 'store' "Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\$n" 'State') } }
        'Task' { return [pscustomobject]@{ Kind = 'task'; Root = ''; Key = $n; Value = '' } }
        'Service' { if ($n -notmatch '[\\/]') { return [pscustomobject]@{ Kind = 'service'; Root = 'HKLM'; Key = "SYSTEM\CurrentControlSet\Services\$n"; Value = 'Start' } } }
    }
    return $null
}

function Get-STAutostartPolicy {
    <# What the window may offer for an item: { Folder; Process; Freeze; Off; Delete; Know; Why (what is not possible, and the reason) }. #>
    param([Parameter(Mandatory)]$Item)
    $f = [string]$Item.file; $prog = [string](Get-Prop $Item 'program' $f); $root = (Get-STPaths).Root; $why = @()
    $p = [pscustomobject][ordered]@{ Folder = [bool]($f -and (Test-STLocalPath $f) -and [IO.File]::Exists($f)); Process = $false; Freeze = $false; Off = $false; Delete = $false; Know = $false; Why = '' }
    if ($Item.signer -eq 'SpyCut' -or @($f, $prog | Where-Object { $_ -and [SpyCut.Core.Policy]::IsUnder($_, $root) }).Count) { $p.Why = 'This is SpyCut itself. To remove it, run uninstall.ps1.'; return $p }
    if ($Item.windows) { $p.Why = 'A part of Windows. Without it the PC may not start any more.'; return $p }
    $p.Know = $Item.state -ne 'signed'
    if ($Item.type -eq 'Driver') { $p.Why = 'A driver runs inside Windows. Without it a device, or Windows itself, may stop working, so SpyCut does not end or delete it. Uninstall the program it belongs to.'; return $p }
    $p.Process = $Item.state -ne 'missing'
    $p.Freeze = $p.Process
    $p.Off = [bool](Get-STAutostartSwitch $Item)
    if (-not $p.Off) { $why += 'Windows has no switch to turn off an entry of this kind.' }
    $win = [Environment]::GetFolderPath('Windows')
    $no = if (-not $p.Folder) { 'There is no file to delete.' }
          elseif ($Item.type -eq 'Store app') { 'A Store app can only be uninstalled in the Windows settings.' }
          elseif ([SpyCut.Core.Policy]::IsUnder($f, $win)) { 'The file is in the Windows folder, so it is not deleted.' }
          elseif ($Item.state -eq 'command' -or [SpyCut.Core.Policy]::RunsAnything($f, $null)) { 'The file is a tool that other programs use, too, so it is not deleted.' }
    if ($no) { $why += $no } else { $p.Delete = $true }
    $p.Why = $why -join ' '
    return $p
}

Export-ModuleMember -Function *-STAutostart*, Test-STOwnAutostart, ConvertTo-STStartEntry
