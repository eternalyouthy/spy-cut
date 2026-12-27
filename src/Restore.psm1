#Requires -Version 5.1
<#
    SpyCut - logic behind the Restore UI (milestone 4) and the Restore shortcut.

    * Restore network: mark the lockdown ended in state.json FIRST (contract D19, endedBy =
      restore-ui; the watcher's lockdown guard re-applies any undo it sees until that record says
      otherwise, D51), then revert exactly what the lockdown changed (our WFP filters, rules,
      adapters, firewall profiles) and clear the relaunch hotlist.
    * False positive: whitelist the image (path + signer; unsigned images only in the exact
      version the user confirmed, see the "pin") and, if it was quarantined, put it back with its
      original ACL and Mark-of-the-Web.
    * The Desktop shortcut: named "SpyCut" (or a random innocuous name on request), launches
      Restore.ps1 elevated.

    Everything read from reports and state.json is untrusted data: it is only displayed (as
    plain text) or compared, never executed.
#>
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Lockdown.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Discovery.psm1') -DisableNameChecking     # signature cache I/O

$script:ConfirmWord = 'TRUST'
$script:Words = @(
    'Amber', 'Anchor', 'Aspen', 'Basil', 'Birch', 'Breeze', 'Brook', 'Cedar', 'Clover', 'Cobalt',
    'Comet', 'Coral', 'Crest', 'Delta', 'Dune', 'Ember', 'Fern', 'Fjord', 'Flint', 'Garnet',
    'Glade', 'Granite', 'Harbor', 'Hazel', 'Heron', 'Indigo', 'Iris', 'Juniper', 'Lagoon', 'Lantern',
    'Laurel', 'Linen', 'Maple', 'Meadow', 'Mesa', 'Moss', 'Nectar', 'Oak', 'Orbit', 'Pebble',
    'Pine', 'Prairie', 'Quartz', 'Raven', 'Ridge', 'River', 'Saffron', 'Sage', 'Slate', 'Sparrow',
    'Spruce', 'Summit', 'Thistle', 'Timber', 'Tulip', 'Velvet', 'Walnut', 'Willow', 'Yarrow', 'Zephyr')

function Get-Prop($o, [string]$n, $d = $null) { if ($null -ne $o -and $o -isnot [string] -and $o.PSObject.Properties[$n]) { return $o.$n }; return $d }

function ConvertTo-STDisplayText {
    <# Untrusted text for the UI: control and text-direction characters (they can make "exe.txt" out of "txt.exe") removed, length capped. #>
    param([AllowNull()][string]$Text, [int]$Max = 2000)
    if ($null -eq $Text) { return '' }
    $t = [regex]::Replace($Text, '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\p{Cf}\p{Zl}\p{Zp}]', '?')
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) + ' [...]' }
    return $t
}

# ------------------------------------------------------------------ shortcut name
function New-STShortcutName {
    <# Two random words plus two digits, e.g. "Maple Harbor 47". $Random only for tests. #>
    param([Random]$Random)
    $pick = {
        param([int]$n)
        if ($Random) { return $Random.Next($n) }
        $b = New-Object byte[] 4
        $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
        try { $rng.GetBytes($b) } finally { $rng.Dispose() }
        return [int]([BitConverter]::ToUInt32($b, 0) % [uint32]$n)
    }
    $w1 = $script:Words[(& $pick $script:Words.Count)]
    do { $w2 = $script:Words[(& $pick $script:Words.Count)] } while ($w2 -eq $w1)
    return '{0} {1} {2:D2}' -f $w1, $w2, (10 + (& $pick 90))
}

$script:DefaultShortcutName = 'SpyCut'

function Get-STDefaultShortcutName { return $script:DefaultShortcutName }

function Test-STShortcutName {
    <# The plain default name, or a random one ("Maple Harbor 47"). Nothing else: the name becomes a file name. #>
    param([string]$Name)
    return [bool]($Name -and ($Name -ceq $script:DefaultShortcutName -or $Name -match '^[A-Za-z]+ [A-Za-z]+ \d{2}$'))
}

# ------------------------------------------------------------------ the .lnk file
function Get-STRestoreCommand {
    <# What the shortcut runs: Windows PowerShell with the protected, installed Restore.ps1. #>
    $ps = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
    $script = Join-Path (Get-STPaths).App 'src\Restore.ps1'
    [pscustomobject]@{
        Target = $ps
        Arguments = "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File `"$script`""
        Script = $script
    }
}

function Stop-STRestoreWindow {
    <# Uninstall: closes the open window, which holds files in the install folder. It may finish what it is doing; then it is ended. Returns how many. #>
    param([int]$WaitMs = 10000)
    $cmd = Get-STRestoreCommand; $n = 0
    foreach ($c in @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue)) {
        if ([int]$c.ProcessId -eq $PID -or ([string]$c.CommandLine).IndexOf("-File `"$($cmd.Script)`"", [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        try {
            $p = [Diagnostics.Process]::GetProcessById([int]$c.ProcessId)
            if (-not ($p.CloseMainWindow() -and $p.WaitForExit($WaitMs))) { $p.Kill(); [void]$p.WaitForExit(5000) }
            $n++
        } catch { }
    }
    return $n
}

function Set-STLinkRunAsFlag {
    <# Sets SLDF_RUNAS_USER (0x2000) in the ShellLinkHeader's LinkFlags: Explorer then asks for elevation. #>
    param([Parameter(Mandatory)][byte[]]$Bytes)
    if ($Bytes.Length -lt 0x4C -or [BitConverter]::ToUInt32($Bytes, 0) -ne 0x4C) { throw 'not a shell link (.lnk) file' }
    $Bytes[0x15] = $Bytes[0x15] -bor 0x20
    return , $Bytes
}

function Test-STLinkRunAsFlag {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    return ($Bytes.Length -ge 0x4C -and ($Bytes[0x15] -band 0x20) -ne 0)
}

function New-STRestoreLinkBytes {
    <# Builds the .lnk in the protected data folder (WScript.Shell needs a file), returns its bytes. #>
    param([string]$Description = 'Restore')
    $cmd = Get-STRestoreCommand
    $tmp = Join-Path (Get-STPaths).Data ("restore-{0}.lnk" -f [guid]::NewGuid().ToString('N'))
    Assert-STRuntimePath $tmp
    $shell = New-Object -ComObject WScript.Shell
    try {
        $l = $shell.CreateShortcut($tmp)
        $l.TargetPath = $cmd.Target
        $l.Arguments = $cmd.Arguments
        $l.WorkingDirectory = Split-Path -Parent $cmd.Target
        $l.Description = $Description
        # The SpyCut icon (D37); a Windows icon if it could not be drawn at install.
        $ico = (Get-STPaths).Icon
        $l.IconLocation = if ([IO.File]::Exists($ico)) { "$ico,0" } else { "$(Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'shell32.dll'),47" }
        $l.WindowStyle = 7                                   # minimized
        $l.Save()
        $bytes = [IO.File]::ReadAllBytes($tmp)
    } finally {
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
    }
    return , (Set-STLinkRunAsFlag $bytes)
}

function Get-STShortcutTargets {
    <#
        Where the shortcut goes: the Desktop of every real user profile, resolved from the user's
        own hive (OneDrive / GPO redirection honoured). Desktops behind a junction are skipped.
    #>
    param([Parameter(Mandatory)][string]$Name)
    $out = @()
    foreach ($u in @(Get-STUserProfiles)) {
        $rec = [ordered]@{ userSid = $u.Sid; user = $u.Account; path = $null; skip = $null }
        try {
            $desk = (Get-STUserFolders -User $u).Desktop
            if (-not $desk) { $rec.skip = 'Desktop folder not resolved' }
            elseif (-not (Test-Path -LiteralPath $desk -PathType Container)) { $rec.skip = "Desktop folder missing: $desk" }
            elseif (Test-STReparseChain $desk) { $rec.skip = "Desktop is behind a junction or symbolic link: $desk" }
            else { $rec.path = Join-Path $desk "$Name.lnk" }
        } catch { $rec.skip = "Desktop not resolved: $($_.Exception.Message)" }
        $out += [pscustomobject]$rec
    }
    return $out
}

function Write-STShortcutFile {
    <# Writes the .lnk; an existing file of that name is replaced only if it is a plain file. #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][byte[]]$Bytes)
    if (Test-STReparseChain (Split-Path -Parent $Path)) { return 'folder is behind a junction or symbolic link' }
    # The Desktop belongs to its user, who could swap it for a junction after the check above: written through the open folder.
    try { return [SpyCut.Core.FolderFile]::Write((Split-Path -Parent $Path), (Split-Path -Leaf $Path), $Bytes, $true) } catch { return $_.Exception.Message }
}

function Remove-STShortcutFile {
    <# Deletes a .lnk from somebody's Desktop, through the open folder like Write-STShortcutFile. Returns the line to show. #>
    param([Parameter(Mandatory)][string]$Path)
    $err = try { [SpyCut.Core.FolderFile]::Delete((Split-Path -Parent $Path), (Split-Path -Leaf $Path)) } catch { $_.Exception.Message }
    if ($err) { return "could not remove ${Path}: $err" }
    return "removed $Path"
}

function Test-STSameLink {
    <#
        True if the .lnk at $Path does the same as the one in $Bytes. Compared are the fields, not the bytes: a link also
        holds the file times of its target. An update leaves such a link alone, so its icon stays where the user put it.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][byte[]]$Bytes)
    $tmp = Join-Path (Get-STPaths).Data ("compare-{0}.lnk" -f [guid]::NewGuid().ToString('N'))
    Assert-STRuntimePath $tmp
    try {
        [IO.File]::WriteAllBytes($tmp, $Bytes)
        if ((Test-STLinkRunAsFlag ([IO.File]::ReadAllBytes($Path))) -ne (Test-STLinkRunAsFlag $Bytes)) { return $false }
        $shell = New-Object -ComObject WScript.Shell
        try {
            $a, $b = foreach ($p in $Path, $tmp) { $l = $shell.CreateShortcut($p); @($l.TargetPath, $l.Arguments, $l.WorkingDirectory, $l.IconLocation, $l.Description, $l.WindowStyle) -join "`n" }
            return $a -eq $b
        } finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
    } catch { return $false }
    finally { if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) } }
}

function Install-STRestoreShortcuts {
    <#
        Creates the shortcut on every user's Desktop; one that is there and right is left alone (kept). Returns records for
        state.json ([{userSid, user, path, ok, kept, error}]); the caller stores them so uninstall removes exactly these.
    #>
    param([Parameter(Mandatory)][string]$Name, [object[]]$Targets)      # $Targets: tests only (default: every user profile)
    if (-not (Test-STShortcutName $Name)) { throw "invalid shortcut name: $Name" }
    $bytes = New-STRestoreLinkBytes
    $out = @()
    if (-not $PSBoundParameters.ContainsKey('Targets')) { $Targets = @(Get-STShortcutTargets -Name $Name) }
    foreach ($t in $Targets) {
        if (-not $t.path) { $out += [pscustomobject]@{ userSid = $t.userSid; user = $t.user; path = $null; ok = $false; error = $t.skip }; continue }
        # A shortcut of the user's own with that name (e.g. "SpyCut.lnk" to the repository) is never replaced.
        if ([IO.File]::Exists($t.path) -and -not (Test-STOurShortcut $t.path)) {
            $out += [pscustomobject]@{ userSid = $t.userSid; user = $t.user; path = $null; ok = $false; error = "a different file named $(Split-Path -Leaf $t.path) is already there" }; continue
        }
        $kept = [IO.File]::Exists($t.path) -and (Test-STSameLink -Path $t.path -Bytes $bytes)
        $err = if (-not $kept) { Write-STShortcutFile -Path $t.path -Bytes $bytes }
        $out += [pscustomobject]@{ userSid = $t.userSid; user = $t.user; path = $t.path; ok = (-not $err); kept = $kept; error = $err }
    }
    return $out
}

function Sync-STRestoreShortcutsForSessions {
    <#
        Rediscover (SYSTEM, at logon): puts a missing shortcut on the Desktop of each logged-on user,
        written AS that user (WTSQueryUserToken + impersonation), so a junctioned Desktop can never
        turn this into a privileged write. $Sessions: Get-STSessionDesktops.
    #>
    param([Parameter(Mandatory)][string]$Name, [object[]]$Sessions = @())
    if (-not (Test-STShortcutName $Name)) { return @() }
    $bytes = $null; $out = @(); $done = @{}
    foreach ($s in @($Sessions)) {
        if (-not $s -or -not $s.Desktop -or -not $s.UserSid -or $done.ContainsKey($s.UserSid)) { continue }
        $done[$s.UserSid] = 1
        $p = Join-Path $s.Desktop "$Name.lnk"
        if ([IO.File]::Exists($p)) { continue }
        if (-not $bytes) { $bytes = New-STRestoreLinkBytes }
        $err = [SpyCut.Core.Sessions]::WriteFileAsUser([int]$s.SessionId, [string]$s.UserSid, $p, [byte[]]$bytes, $false)
        $out += [pscustomobject]@{ userSid = $s.UserSid; user = $s.User; path = $p; ok = (-not $err); error = $err }
    }
    return $out
}

function Test-STOurShortcut {
    <# True if $Path is a .lnk (plain file) that launches SpyCut's Restore.ps1. #>
    param([Parameter(Mandatory)][string]$Path)
    if (-not [IO.File]::Exists($Path) -or [IO.Path]::GetExtension($Path) -ne '.lnk') { return $false }
    if ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) { return $false }
    try {
        $shell = New-Object -ComObject WScript.Shell
        try { $l = $shell.CreateShortcut($Path); return ([string]$l.Arguments -match '(?i)\\SpyCut\\app\\src\\Restore\.ps1') }
        finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
    } catch { return $false }
}

# ------------------------------------------------------------------ "SpyCut reports" shortcut
$script:ReportsShortcutName = 'SpyCut reports'

function Get-STReportsShortcutName { return $script:ReportsShortcutName }

function New-STFolderLinkBytes {
    <# A plain (not elevated) .lnk that opens $Folder in Explorer; built in the data folder, returns its bytes. #>
    param([Parameter(Mandatory)][string]$Folder)
    $tmp = Join-Path (Get-STPaths).Data ("reports-{0}.lnk" -f [guid]::NewGuid().ToString('N'))
    Assert-STRuntimePath $tmp
    $shell = New-Object -ComObject WScript.Shell
    try {
        $l = $shell.CreateShortcut($tmp)
        $l.TargetPath = $Folder
        $l.Description = 'SpyCut alert reports'
        $l.Save()
        $bytes = [IO.File]::ReadAllBytes($tmp)
    } finally {
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
    }
    return , $bytes
}

function Test-STOurReportsShortcut {
    <# True if $Path is a .lnk (plain file) that opens a SpyCut user report folder. #>
    param([Parameter(Mandatory)][string]$Path)
    if (-not [IO.File]::Exists($Path) -or [IO.Path]::GetExtension($Path) -ne '.lnk') { return $false }
    if ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) { return $false }
    try {
        $shell = New-Object -ComObject WScript.Shell
        try { $l = $shell.CreateShortcut($Path); return ([string]$l.TargetPath -match '(?i)\\SpyCut\\user-reports\\S-1-[\d-]+\\?$') }
        finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
    } catch { return $false }
}

function Install-STReportShortcuts {
    <#
        Install: creates every user's report folder (Initialize-STUserReportDir) and a "SpyCut reports"
        shortcut to it on that user's Desktop. One that is there and right is left alone (kept); a different file of that
        name is never replaced. Returns records for state.json ([{userSid, user, path, ok, kept, error}]).
    #>
    param([object[]]$Targets)      # tests only (default: every user profile)
    $name = $script:ReportsShortcutName
    if (-not $PSBoundParameters.ContainsKey('Targets')) { $Targets = @(Get-STShortcutTargets -Name $name) }
    $out = @()
    foreach ($t in $Targets) {
        $err = $null; $kept = $false
        if (-not $t.path) { $err = $t.skip }
        elseif ([IO.File]::Exists($t.path) -and -not (Test-STOurReportsShortcut $t.path)) { $err = "a different file named $(Split-Path -Leaf $t.path) is already there" }
        else {
            try {
                $bytes = New-STFolderLinkBytes -Folder (Initialize-STUserReportDir -Sid $t.userSid)
                $kept = [IO.File]::Exists($t.path) -and (Test-STSameLink -Path $t.path -Bytes $bytes)
                if (-not $kept) { $err = Write-STShortcutFile -Path $t.path -Bytes $bytes }
            } catch { $err = $_.Exception.Message }
        }
        $out += [pscustomobject]@{ userSid = $t.userSid; user = $t.user; path = $(if ($err) { $null } else { $t.path }); ok = (-not $err); kept = $kept; error = $err }
    }
    return $out
}

function Sync-STReportShortcutsForSessions {
    <# Rediscover (SYSTEM, at logon): the report folder and a missing shortcut for each logged-on user (written AS the user). #>
    param([object[]]$Sessions = @())
    $name = $script:ReportsShortcutName
    $out = @(); $done = @{}
    foreach ($s in @($Sessions)) {
        if (-not $s -or -not $s.Desktop -or -not $s.UserSid -or $done.ContainsKey($s.UserSid)) { continue }
        $done[$s.UserSid] = 1
        if ([string]$s.UserSid -notmatch '^S-1-(5-21|12-1)(-\d+)+$') { continue }
        $p = Join-Path $s.Desktop "$name.lnk"
        $err = $null
        try {
            $dir = Get-STUserReportDir $s.UserSid
            if (-not [IO.Directory]::Exists($dir)) { $dir = Initialize-STUserReportDir -Sid $s.UserSid }
            if ([IO.File]::Exists($p)) { continue }
            $err = [SpyCut.Core.Sessions]::WriteFileAsUser([int]$s.SessionId, [string]$s.UserSid, $p, [byte[]](New-STFolderLinkBytes -Folder $dir), $false)
        } catch { $err = $_.Exception.Message }
        $out += [pscustomobject]@{ userSid = $s.UserSid; user = $s.User; path = $p; ok = (-not $err); error = $err }
    }
    return $out
}

function Remove-STReportShortcuts {
    <#
        Removes recorded "SpyCut reports" shortcuts plus any of that name on a user Desktop - only if it opens a SpyCut report folder.
        $Targets: tests pass their own (or none), so a test run never reaches the real Desktops of an installed SpyCut.
    #>
    param([object[]]$Records = @(), [object[]]$Targets)
    if (-not $PSBoundParameters.ContainsKey('Targets')) { $Targets = @(Get-STShortcutTargets -Name $script:ReportsShortcutName) }
    $paths = @($Records | Where-Object { $_ -and (Get-Prop $_ 'path') } | ForEach-Object { [string]$_.path })
    $paths += @($Targets | Where-Object { $_ -and $_.path } | ForEach-Object { [string]$_.path })
    $out = @()
    foreach ($p in ($paths | Select-Object -Unique)) {
        if (Test-STOurReportsShortcut $p) { $out += Remove-STShortcutFile $p }
    }
    return $out
}

function Remove-STRestoreShortcuts {
    <# Removes recorded shortcuts plus any "<Name>.lnk" on a user Desktop - only if it points at Restore.ps1. #>
    param([object[]]$Records = @(), [string]$Name)
    $paths = @($Records | Where-Object { $_ -and (Get-Prop $_ 'path') } | ForEach-Object { [string]$_.path })
    if ($Name) { $paths += @(Get-STShortcutTargets -Name $Name | Where-Object { $_.path } | ForEach-Object { $_.path }) }
    $out = @()
    foreach ($p in ($paths | Select-Object -Unique)) {
        if (Test-STOurShortcut $p) { $out += Remove-STShortcutFile $p }
    }
    return $out
}

# ------------------------------------------------------------------ alert history + quarantine list
function Get-STAlertHistory {
    <#
        Alert reports in the install folder, newest first. Unreadable files are listed as such. A .txt without its
        .json is a tamper / health alert (Write-STSystemAlert): kind 'tamper', no program to act on.
    #>
    param([string]$ReportsDir = (Get-STPaths).Reports, [int]$Max = 100)
    if (-not (Test-Path -LiteralPath $ReportsDir)) { return @() }
    $out = @()
    # The watcher may be rewriting a report right now: its .json is then missing from the listing for a moment.
    # So the listing only gives the names; whether there is a .json is decided by reading it.
    # Newest first by when the report was made: the name holds the local time, which is an hour behind itself once a year.
    $born = @{}
    foreach ($f in @(Get-ChildItem -LiteralPath $ReportsDir -Filter 'SpyCut_ALERT_*' -File -ErrorAction SilentlyContinue)) {
        if ($f.Name -notmatch '^(SpyCut_ALERT_.+?)\.(json|txt)(\.tmp)?$') { continue }
        $n = $Matches[1]; $at = $f.CreationTimeUtc
        if (-not $born.ContainsKey($n) -or $at -lt $born[$n]) { $born[$n] = $at }
    }
    $ids = @($born.GetEnumerator() | Sort-Object @{ e = { $_.Value }; Descending = $true }, @{ e = { $_.Key }; Descending = $true } | Select-Object -First $Max | ForEach-Object { $_.Key })
    foreach ($id in $ids) {
        $jsonPath = Join-Path $ReportsDir "$id.json"
        $text = $null; $readError = $null
        try { $text = Read-STText $jsonPath } catch { $readError = $_.Exception.Message }
        if ($null -eq $text -and -not $readError) {
            $f = New-Object IO.FileInfo (Join-Path $ReportsDir "$id.txt")
            if (-not $f.Exists) { continue }
            $title = ''
            try { $title = [string](@((Read-STText $f.FullName) -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Skip 2 -First 1)[0]) } catch { }
            $out += [pscustomobject][ordered]@{ id = $id; utc = $f.CreationTimeUtc.ToString('o'); severity = 'tamper'; mode = ''; kind = 'tamper'; verdict = $(if ($title) { $title } else { 'SpyCut system alert (see the report)' })
                image = $null; signature = $null; sha256 = $null; armed = $false; appIds = @(); targets = @(); quarantine = @(); txt = $f.FullName; json = $null; error = $null }
            continue
        }
        $txt = Join-Path $ReportsDir "$id.txt"
        $rec = [ordered]@{ id = $id; utc = $null; severity = $null; mode = $null; kind = $null; verdict = $null; image = $null; signature = $null
                           sha256 = $null; armed = $false; appIds = @(); targets = @(); quarantine = @(); txt = $(if (Test-Path -LiteralPath $txt) { $txt } else { $null }); json = $jsonPath; error = $null }
        try {
            if ($readError) { throw $readError }
            $j = $text | ConvertFrom-Json
            $p = Get-Prop $j 'process'
            $rec.utc = [string](Get-Prop $j 'firstUtc' (Get-Prop $j 'detectedUtc'))
            $rec.severity = [string](Get-Prop $j 'severity'); $rec.mode = [string](Get-Prop $j 'mode'); $rec.kind = [string](Get-Prop $j 'kind')
            $rec.verdict = [string](Get-Prop $j 'verdict')
            $rec.image = [string](Get-Prop $p 'image'); $rec.signature = [string](Get-Prop $p 'signature'); $rec.sha256 = [string](Get-Prop $p 'sha256')
            # The user's own browser, used by something else: to trust or to refuse is the program that started it.
            $b = Get-Prop $j 'browser'
            if ($b -and (Get-Prop $b 'subjectIsBrowser' $false)) { $rec.image = [string](Get-Prop $b 'launcherImage'); $rec.signature = $null; $rec.sha256 = $null }
            $rec.armed = [bool](Get-Prop (Get-Prop $j 'response') 'armed' $false)
            $rec.quarantine = @(Get-Prop $j 'quarantine' @())
            $rec.appIds = @(Get-Prop $j 'appIds' @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
            $rec.targets = @(Get-Prop $j 'targets' @() | ForEach-Object { [string]$_ })
        } catch { $rec.error = "report unreadable: $($_.Exception.Message)" }
        $out += [pscustomobject]$rec
    }
    return $out
}

function Get-STNewestReportFile {
    <# Path of the report that was made last, or $null. Not by name: that holds the local time, and once a year an hour comes twice. #>
    param([string]$Dir = (Get-STPaths).Reports)
    if (-not [IO.Directory]::Exists($Dir)) { return $null }
    $best = $null
    foreach ($f in (New-Object IO.DirectoryInfo $Dir).GetFiles('SpyCut_ALERT_*.txt')) {
        if (-not $best -or $f.CreationTimeUtc -gt $best.CreationTimeUtc -or ($f.CreationTimeUtc -eq $best.CreationTimeUtc -and $f.Name -gt $best.Name)) { $best = $f }
    }
    if ($best) { return $best.FullName }
    return $null
}

function Get-STQuarantineList {
    <# Quarantine records from state.json (status quarantined | locked), latest per file, with what is on disk now. #>
    param($State, [string]$QuarantineDir = (Get-STPaths).Quarantine)
    $seen = @{}
    $out = @()
    $recs = @(Get-Prop $State 'quarantine' @())
    [array]::Reverse($recs)
    foreach ($q in $recs) {
        if (-not $q) { continue }
        $status = [string](Get-Prop $q 'status')
        $orig = [string](Get-Prop $q 'originalPath'); $sha = [string](Get-Prop $q 'sha256')
        $key = "$orig|$sha".ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = 1
        if ($status -notin 'quarantined', 'locked') { continue }        # restored / failed / ...
        $qp = [string](Get-Prop $q 'quarantinePath')
        $inQ = [bool]($qp -and (Test-STPathUnder $qp $QuarantineDir) -and [IO.File]::Exists($qp))
        $out += [pscustomobject][ordered]@{
            originalPath = $orig; sha256 = $sha; size = Get-Prop $q 'size'; signature = [string](Get-Prop $q 'signature')
            status = $status; incidentId = [string](Get-Prop $q 'incidentId'); utc = [string](Get-Prop $q 'utc')
            quarantinePath = $qp; inQuarantine = $inQ; stillInPlace = [bool]($orig -and [IO.File]::Exists($orig))
            record = $q
        }
    }
    return $out
}

# ------------------------------------------------------------------ false positive rules
function Get-STConfirmWord { $script:ConfirmWord }

function Test-STConfirmationWord {
    param([string]$Typed)
    return [bool]($Typed -and $Typed.Trim() -ceq $script:ConfirmWord)
}

function Get-STFalsePositivePolicy {
    <#
        Whether the image may be whitelisted from the Restore UI, and how:
          Valid + signer   -> path + signer (typed confirmation only if the folder is user-writable)
          NotSigned        -> path + pinned version (always the typed confirmation)
          anything else    -> refused (an invalid signature means the file was changed after signing)
        Refused whatever its signature: a program that runs or copies what it is told (-RunsAnything, see
        Test-STRunsAnything). -Changed: the file is not the one the alert was about; always the typed confirmation.
    #>
    param([string]$SigStatus, [string]$Signer, [bool]$UserWritable, [bool]$FileMissing, [bool]$RunsAnything, [bool]$Changed)
    $r = [ordered]@{ Allowed = $false; NeedsConfirmation = $true; Method = 'none'; Reason = $null; Warning = $null }
    if ($FileMissing) { $r.Reason = 'the file no longer exists, so there is nothing to whitelist'; return [pscustomobject]$r }
    if ($RunsAnything) { $r.Reason = 'it is a script host or system tool that does whatever it is told. Trusting it would let every script on this PC, a password stealer included, read your data'; return [pscustomobject]$r }
    switch ($SigStatus) {
        'Valid' {
            if (-not $Signer) { $r.Reason = 'the signature is valid but the signer could not be read'; break }
            $r.Allowed = $true; $r.Method = 'signer'; $r.NeedsConfirmation = $UserWritable
            if ($UserWritable) { $r.Warning = "The file is signed by '$Signer' but lies in a folder any program can write to. Only continue if you know this program." }
        }
        'NotSigned' {
            $r.Allowed = $true; $r.Method = 'pin'; $r.NeedsConfirmation = $true
            $r.Warning = 'This file is NOT signed' + $(if ($UserWritable) { ' and lies in a folder any program can write to' } else { '' }) +
                '. Real password stealers look exactly like this. Only continue if you wrote or built this program yourself, or you are certain where it comes from. ' +
                'Only this exact version is trusted; after any change it is treated as unknown again.'
        }
        default { $r.Reason = "the signature is '$SigStatus'; a file with a broken or unverifiable signature cannot be whitelisted" }
    }
    if ($r.Allowed -and $Changed) {
        $r.NeedsConfirmation = $true
        $r.Warning = ('The file has CHANGED since this alert: it is not the program that was reported (an update, or something replaced it). ' + [string]$r.Warning).Trim()
    }
    return [pscustomobject]$r
}

function New-STUserWhitelistEntry {
    <#
        Entry for config.whitelist.user (consumed by New-STFilter). Pin = exact version of an unsigned image.
        Apps = catalog ids of the only apps whose data it may read; none given = every app (no field written).
    #>
    param([Parameter(Mandatory)][string]$Image, [string]$Name, [Parameter(Mandatory)][ValidateSet('signer', 'pin')][string]$Method,
          [string]$Signer, [int64]$LastWriteTicks, [int64]$Length = -1, [string]$Sha256, [string]$IncidentId,
          [string[]]$Apps = @(), [ValidateSet('restore-ui', 'learning')][string]$AddedBy = 'restore-ui')
    if ($Method -eq 'signer' -and -not $Signer) { throw 'a signer is required' }
    if ($Method -eq 'pin' -and ($LastWriteTicks -le 0 -or $Length -lt 0)) { throw 'a pinned entry needs the file timestamp and size' }
    $e = [pscustomobject][ordered]@{
        image = $Image
        name = $(if ($Name) { $Name } else { [IO.Path]::GetFileName($Image) })
        signers = @($(if ($Method -eq 'signer') { $Signer }))
        pin = $(if ($Method -eq 'pin') { [pscustomobject][ordered]@{ lastWriteTicks = $LastWriteTicks; length = $Length; sha256 = $Sha256 } } else { $null })
        addedUtc = [datetime]::UtcNow.ToString('o'); addedBy = $AddedBy; incidentId = $IncidentId
    }
    $ids = @($Apps | Where-Object { $_ } | Select-Object -Unique)
    if ($ids.Count) { $e | Add-Member -NotePropertyName apps -NotePropertyValue $ids }
    return $e
}

function Test-STSameWhitelistIdentity {
    <# Do two entries trust the same thing: the same publisher(s), or the same exact version of an unsigned file? #>
    param($A, $B)
    $pa = Get-Prop $A 'pin'; $pb = Get-Prop $B 'pin'
    if ([bool]$pa -ne [bool]$pb) { return $false }
    if ($pa) { return [int64](Get-Prop $pa 'lastWriteTicks' 0) -eq [int64](Get-Prop $pb 'lastWriteTicks' 0) -and [int64](Get-Prop $pa 'length' -1) -eq [int64](Get-Prop $pb 'length' -1) -and [string](Get-Prop $pa 'sha256') -eq [string](Get-Prop $pb 'sha256') }
    $sa = (@(Get-Prop $A 'signers' @()) | Where-Object { $_ } | Sort-Object) -join "`n"; $sb = (@(Get-Prop $B 'signers' @()) | Where-Object { $_ } | Sort-Object) -join "`n"
    return [bool]($sa -and $sa -eq $sb)
}

function Add-STUserWhitelistEntry {
    <#
        Adds/replaces (same image path) the entry in config.whitelist.user. Returns the config. The apps of an
        older entry are kept only if it trusted the same publisher or the same version of the file; an older entry
        without an app list (every app) then stays that wide.
    #>
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)]$Entry)
    $wl = Get-Prop $Config 'whitelist'
    if (-not $wl) { $wl = [pscustomobject]@{ acceptedReaders = @(); user = @() }; $Config | Add-Member -NotePropertyName whitelist -NotePropertyValue $wl -Force }
    foreach ($o in @(@(Get-Prop $wl 'user' @()) | Where-Object { $_ -and [string]::Equals([string](Get-Prop $_ 'image'), $Entry.image, [StringComparison]::OrdinalIgnoreCase) })) {
        if (-not $Entry.PSObject.Properties['apps'] -or -not (Test-STSameWhitelistIdentity $o $Entry)) { continue }
        if ($o.PSObject.Properties['apps'] -and $null -ne $o.apps) { $Entry.apps = @(@($o.apps) + @($Entry.apps) | Where-Object { $_ } | Select-Object -Unique) }
        else { $Entry.PSObject.Properties.Remove('apps') }
    }
    $list = @(@(Get-Prop $wl 'user' @()) | Where-Object { $_ -and -not [string]::Equals([string](Get-Prop $_ 'image'), $Entry.image, [StringComparison]::OrdinalIgnoreCase) })
    $wl | Add-Member -NotePropertyName user -NotePropertyValue @($list + $Entry) -Force
    return $Config
}

# ------------------------------------------------------------------ state.json
function Set-STStateRestored {
    <#
        D19 contract (as emergency-restore): lockdown inactive + endedUtc + endedBy; hotlist cleared.
        -Always: also without a lockdown record. The guard of a lockdown whose record was lost (state.json
        deleted or damaged) stands down only for a record that says it ended.
    #>
    param([Parameter(Mandatory)]$State, [string]$Utc = [datetime]::UtcNow.ToString('o'), [string]$By = 'restore-ui', [switch]$Always)
    $changed = $false
    $l = Get-Prop $State 'lockdown'
    if ($null -eq $l -and $Always) { $l = [pscustomobject]@{}; $State | Add-Member -NotePropertyName lockdown -NotePropertyValue $l -Force }
    if ($null -ne $l) {
        $l | Add-Member -NotePropertyName active -NotePropertyValue $false -Force
        $l | Add-Member -NotePropertyName endedUtc -NotePropertyValue $Utc -Force
        $l | Add-Member -NotePropertyName endedBy -NotePropertyValue $By -Force
        $l | Add-Member -NotePropertyName endId -NotePropertyValue ([guid]::NewGuid().ToString('N')) -Force      # tells this restore from an earlier one, whatever the clock says
        $changed = $true
    }
    if ($null -ne (Get-Prop $State 'hotlist')) { $State | Add-Member -NotePropertyName hotlist -NotePropertyValue @() -Force; $changed = $true }
    return $changed
}

function Set-STQuarantineRecordRestored {
    <# Marks every state.quarantine record of that file (path + hash) as restored. #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$OriginalPath, [string]$Sha256, [string]$Utc = [datetime]::UtcNow.ToString('o'))
    $n = 0
    foreach ($q in @(Get-Prop $State 'quarantine' @())) {
        if (-not $q) { continue }
        if (-not [string]::Equals([string](Get-Prop $q 'originalPath'), $OriginalPath, [StringComparison]::OrdinalIgnoreCase)) { continue }
        if ($Sha256 -and (Get-Prop $q 'sha256') -and [string]$q.sha256 -ne $Sha256) { continue }
        $q | Add-Member -NotePropertyName status -NotePropertyValue 'restored' -Force
        $q | Add-Member -NotePropertyName restoredUtc -NotePropertyValue $Utc -Force
        $n++
    }
    return $n
}

function Add-STRestoreDecision {
    <# Appends a decision record to state.json (history; survives a report rewrite). #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Decision)
    $d = @(Get-Prop $State 'decisions' @()) + $Decision
    if ($d.Count -gt 200) { $d = $d[($d.Count - 200)..($d.Count - 1)] }
    $State | Add-Member -NotePropertyName decisions -NotePropertyValue $d -Force
}

function New-STRestoreDecision {
    param([Parameter(Mandatory)][string]$Action, [string]$IncidentId, [string[]]$Details = @(), [string]$User)
    [pscustomobject][ordered]@{
        utc = [datetime]::UtcNow.ToString('o'); action = $Action; incidentId = $IncidentId
        by = $(if ($User) { $User } else { [Security.Principal.WindowsIdentity]::GetCurrent().Name }); details = @($Details)
    }
}

function Format-STRestoreDecisionText {
    param([Parameter(Mandatory)]$Decision)
    $lines = @('', ('-' * 78), "DECISION (Restore window), $([datetime]::Parse($Decision.utc, $null, 'RoundtripKind').ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss'))",
               "  Action: $($Decision.action)", "  By:     $($Decision.by)")
    foreach ($d in @($Decision.details)) { $lines += "  - $((ConvertTo-STDisplayText ([string]$d)) -replace '[\r\n\t]+', ' ')" }
    return ($lines -join "`r`n") + "`r`n"
}

function Add-STReportDecision {
    <# Appends the decision to the report in the install folder (TXT) and to its JSON (restoreDecisions). #>
    param([Parameter(Mandatory)][string]$IncidentId, [Parameter(Mandatory)]$Decision, [string]$ReportsDir = (Get-STPaths).Reports)
    if ($IncidentId -notmatch '^SpyCut_ALERT_[0-9_-]+$') { return 'not an alert report id' }
    $txt = Join-Path $ReportsDir "$IncidentId.txt"; $json = Join-Path $ReportsDir "$IncidentId.json"
    # The decision goes into the JSON with its text; the watcher keeps both when it rewrites the report
    # (Write-STIncidentReport merges them back), so a later relaunch or event cannot erase it.
    $text = Format-STRestoreDecisionText $Decision
    $rec = $Decision.PSObject.Copy(); $rec | Add-Member -NotePropertyName text -NotePropertyValue $text -Force
    try {
        Invoke-STLocked {
            if (Test-Path -LiteralPath $json) {
                Assert-STRuntimePath $json
                $j = Read-STText $json | ConvertFrom-Json
                $j | Add-Member -NotePropertyName restoreDecisions -NotePropertyValue (@(Get-Prop $j 'restoreDecisions' @()) + $rec) -Force
                Write-STAtomicText -Path $json -Text (ConvertTo-Json -InputObject $j -Depth 12)
            }
            if (Test-Path -LiteralPath $txt) {
                Assert-STRuntimePath $txt
                Write-STAtomicText -Path $txt -Text ((Read-STText $txt) + $text) -Encoding (New-Object Text.UTF8Encoding($true))
            }
        } -TimeoutMs 15000 | Out-Null
        return $null
    } catch { return $_.Exception.Message }
}

# ------------------------------------------------------------------ network restore
function Invoke-STNetworkRestore {
    <#
        Reverts the lockdown. First marks it ended in state.json and clears the hotlist (so the
        watcher's lockdown guard stands down instead of re-applying what this undoes), then removes
        our WFP filters, disables every enabled SpyCut block rule (the recorded ones and any other of
        the group), re-enables the adapters the lockdown disabled and turns firewall profiles off that
        the lockdown turned on. Returns { Done[]; Problems[] }.
    #>
    param([string]$IncidentId, [string]$By = 'restore-ui')
    $paths = Get-STPaths
    $done = New-Object Collections.Generic.List[string]; $problems = New-Object Collections.Generic.List[string]
    $state = $null
    $ended = $false
    try {
        $state = Invoke-STLocked {
            $s = Open-STState
            [void](Set-STStateRestored -State $s -By $By -Always); Save-STJson -InputObject $s -Path $paths.State -Depth 12
            $s
        }
        $ended = $true
        $done.Add('lockdown marked as ended; relaunch watch list cleared')
    } catch {
        $problems.Add("state.json could not be updated ($($_.Exception.Message)): the watcher may block the network again; use emergency-restore if it does")
        try { $state = Read-STJson $paths.State } catch { }
    }
    $l = Get-Prop $state 'lockdown'

    try {
        $w = Remove-STWfpLockdown
        if ($w.Ok) { $done.Add($(if ($w.Removed) { "WFP block filters removed: $($w.Removed)" } else { 'no SpyCut WFP filter was present' })) }
        else { $problems.Add("WFP filters: $($w.Error)") }
    } catch { $problems.Add("WFP filters: $($_.Exception.Message)") }

    try {
        $names = @(@(Get-STFirewallRules | Where-Object { $_.Enabled -and $_.Action -eq 0 } | ForEach-Object { $_.Name }) + @(Get-Prop $l 'rules' @()) | Where-Object { $_ } | Select-Object -Unique)
        if ($names.Count) {
            $n = Set-STFirewallRulesEnabled -Names ([string[]]$names) -Enabled $false
            $done.Add("firewall block rules disabled: $n")
        } else { $done.Add('no SpyCut block rule was enabled') }
        $still = @(Get-STFirewallRules | Where-Object { $_.Enabled -and $_.Action -eq 0 })
        if ($still.Count) { $problems.Add("still enabled: $(($still | ForEach-Object { $_.Name }) -join ', ')") }
    } catch {
        $problems.Add("firewall COM failed ($($_.Exception.Message)); trying netsh")
        $out = & netsh.exe advfirewall firewall set rule "group=$(Get-STFirewallGroup)" new enable=no 2>&1
        if ($LASTEXITCODE -eq 0) { $done.Add('firewall block rules disabled (netsh)') } else { $problems.Add("netsh: $out") }
    }
    $ad = @(Get-Prop $l 'disabledAdapters' @())
    if ($ad.Count) {
        foreach ($m in @(Restore-STAdapters -Records $ad)) { if ($m -like 'enabled *') { $done.Add($m) } else { $problems.Add($m) } }
    }
    $lost = @(Get-STLostAdapters -State $state)
    if ($lost.Count) {
        foreach ($m in @(Restore-STAdapters -Records $lost)) {
            if ($m -like 'enabled *') { $done.Add("$m (SpyCut's list of what it had turned off was lost, so every network adapter that was off is on again; if you had turned this one off yourself, turn it off again)") } else { $problems.Add($m) }
        }
    }
    $prof = @(Get-Prop $l 'profilesTurnedOn' @() | ForEach-Object { [int]$_ })
    if ($prof.Count) {
        foreach ($m in @(Restore-STFirewallProfiles -Profiles ([int[]]$prof))) { if ($m -like 'could not*') { $problems.Add($m) } else { $done.Add($m) } }
    }
    try {
        Invoke-STLocked {
            $s = Open-STState
            if (-not $ended) { [void](Set-STStateRestored -State $s -By $By -Always) }
            Add-STRestoreDecision -State $s -Decision (New-STRestoreDecision -Action 'restore network' -IncidentId $IncidentId -Details @($done))
            Save-STJson -InputObject $s -Path $paths.State -Depth 12
        }
    } catch { $problems.Add("state.json: $($_.Exception.Message)") }
    return [pscustomobject]@{ Done = @($done); Problems = @($problems) }
}

# ------------------------------------------------------------------ restore from quarantine
function Remove-STPendingRenamePair {
    <#
        PendingFileRenameOperations(2) is a list of (source, destination) pairs in NT form ("\??\C:\...";
        destination empty for a delete, optionally prefixed with "!"; newer builds prefix the source with
        "*<n>", e.g. "*1\??\C:\..."). Removes only the pairs whose source is $Source AND whose destination
        lies in SpyCut's quarantine folder ($DestUnder). If the list does not parse cleanly (odd length,
        an entry in an unknown format) nothing is removed and Error says why: other programs' pending
        operations (Windows Update's among them) must never be shifted or lost.
    #>
    param([string[]]$Entries = @(), [Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$DestUnder)
    $keep = [pscustomobject]@{ Entries = [string[]]@($Entries); Removed = 0; Error = $null }
    if ($Entries.Count % 2) { $keep.Error = 'odd number of entries'; return $keep }
    $srcRx = '^(\*\d+)?\\\?\?\\(?<p>[A-Za-z]:\\.+)$'
    $dstRx = '^(!)?(\\\?\?\\(?<p>[A-Za-z]:\\.+))?$'
    $out = New-Object Collections.Generic.List[string]
    $removed = 0
    for ($i = 0; $i -lt $Entries.Count; $i += 2) {
        $ms = [regex]::Match([string]$Entries[$i], $srcRx); $md = [regex]::Match([string]$Entries[$i + 1], $dstRx)
        if (-not $ms.Success -or -not $md.Success) { $keep.Error = "entry $i is in an unknown format"; return $keep }
        $dst = $md.Groups['p'].Value
        if ([string]::Equals($ms.Groups['p'].Value, $Source, [StringComparison]::OrdinalIgnoreCase) -and $dst -and (Test-STPathUnder $dst $DestUnder)) { $removed++; continue }
        $out.Add($Entries[$i]); $out.Add($Entries[$i + 1])
    }
    return [pscustomobject]@{ Entries = [string[]]$out.ToArray(); Removed = $removed; Error = $null }
}

function Remove-STPendingMove {
    <#
        Cancels a MoveFileEx(DELAY_UNTIL_REBOOT) of $Source into the quarantine folder (scheduled by SpyCut
        versions before 0.5 for a "locked" quarantine). Reads and writes the list under the data lock; refuses
        to write a list it cannot parse. There is no API for this; the window between read and write is a few
        milliseconds and only another MoveFileEx(DELAY_UNTIL_REBOOT) landing in it could be lost.
    #>
    param([Parameter(Mandatory)][string]$Source, [string]$QuarantineDir = (Get-STPaths).Quarantine)
    $total = 0
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager', $true)
    if (-not $k) { return 0 }
    try {
        foreach ($name in 'PendingFileRenameOperations', 'PendingFileRenameOperations2') {
            $v = $k.GetValue($name, $null)
            if (-not $v) { continue }
            $r = Remove-STPendingRenamePair -Entries ([string[]]$v) -Source $Source -DestUnder $QuarantineDir
            if ($r.Error) { throw "$name not changed: $($r.Error)" }
            if ($r.Removed) {
                if ($r.Entries.Count) { $k.SetValue($name, $r.Entries, [Microsoft.Win32.RegistryValueKind]::MultiString) }
                else { $k.DeleteValue($name, $false) }
                $total += $r.Removed
            }
        }
        return $total
    } finally { $k.Close() }
}

function Get-STInheritedSddl {
    <#
        For a file without recorded permissions: the ACEs its folder passes on to files, as an explicit DACL in
        SDDL (inheritance is not recomputed when a file is renamed into a folder). Reading the folder's ACL is
        harmless; the result is applied through a checked handle.
    #>
    param([Parameter(Mandatory)][string]$Folder)
    try {
        $ds = [IO.Directory]::GetAccessControl($Folder, [Security.AccessControl.AccessControlSections]::Access)
        $fs = New-Object Security.AccessControl.FileSecurity
        $fs.SetAccessRuleProtection($true, $false)
        foreach ($a in @($ds.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))) {
            if (-not ($a.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ObjectInherit)) { continue }
            if ($a.IdentityReference.Value -in 'S-1-3-0', 'S-1-3-1') { continue }            # CREATOR OWNER / GROUP
            $rights = [Security.AccessControl.FileSystemRights]([int]$a.FileSystemRights -band 0x1F01FF)
            if ([int]$rights -eq 0) { continue }
            $fs.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($a.IdentityReference, $rights, $a.AccessControlType)))
        }
        return $fs.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)
    } catch { return $null }
}

function Get-STQuarantineRestorePlan {
    <#
        Checks a quarantine record before anything is touched. Mode:
          move-back   - the file is in quarantine; move it to its original path
          in-place    - a "locked" quarantine whose move has not happened yet: only undo Deny Execute
                        and cancel the move scheduled for the next restart
    #>
    param([Parameter(Mandatory)]$Record, [string]$QuarantineDir = (Get-STPaths).Quarantine)
    $r = [ordered]@{ Ok = $false; Mode = $null; Source = $null; Destination = $null; Problems = @() }
    $orig = [string](Get-Prop $Record 'originalPath'); $qp = [string](Get-Prop $Record 'quarantinePath')
    if (-not $orig -or $orig -notmatch '^[A-Za-z]:\\' -or $orig.Contains('..')) { $r.Problems += "original path is not a plain local path: '$orig'"; return [pscustomobject]$r }
    $r.Destination = $orig
    $inQ = [bool]($qp -and (Test-STPathUnder $qp $QuarantineDir) -and [IO.File]::Exists($qp))
    if ($qp -and -not (Test-STPathUnder $qp $QuarantineDir)) { $r.Problems += 'quarantine path is outside the quarantine folder' ; return [pscustomobject]$r }
    if ($inQ) {
        $r.Mode = 'move-back'; $r.Source = $qp
        if ([IO.File]::Exists($orig)) { $r.Problems += "a file already exists at the original path: $orig" }
        $dir = [IO.Path]::GetDirectoryName($orig)
        if (-not [IO.Directory]::Exists($dir)) { $r.Problems += "the original folder no longer exists: $dir" }
        elseif (Test-STReparseChain $dir) { $r.Problems += "the original folder is behind a junction or symbolic link: $dir" }
    } elseif ([string](Get-Prop $Record 'status') -eq 'locked' -and [IO.File]::Exists($orig)) {
        $r.Mode = 'in-place'; $r.Source = $orig
        if (Test-STReparseChain $orig) { $r.Problems += "the file is behind a junction or symbolic link: $orig" }
    } else {
        $r.Problems += 'the quarantined file is missing (deleted, or never moved)'
    }
    $r.Ok = ($r.Problems.Count -eq 0)
    return [pscustomobject]$r
}

function Restore-STQuarantinedFile {
    <#
        Puts a quarantined file back: verifies its SHA-256, moves it to the original path, restores the
        original ACL (owner too, with SeRestorePrivilege) and the Zone.Identifier stream, and marks the
        record restored in state.json. Returns { Ok; Steps[]; Problems[] }.
    #>
    param([Parameter(Mandatory)]$Record, [string]$QuarantineDir = (Get-STPaths).Quarantine, [switch]$NoState)
    $steps = New-Object Collections.Generic.List[string]; $problems = New-Object Collections.Generic.List[string]
    $plan = Get-STQuarantineRestorePlan -Record $Record -QuarantineDir $QuarantineDir
    if (-not $plan.Ok) { return [pscustomobject]@{ Ok = $false; Steps = @(); Problems = @($plan.Problems); Plan = $plan } }
    $sha = [string](Get-Prop $Record 'sha256')
    try {
        if ($sha) {
            $h = (Get-FileHash -LiteralPath $plan.Source -Algorithm SHA256 -ErrorAction Stop).Hash
            if ($h -ne $sha) { $problems.Add("hash mismatch: expected $sha, found $h; nothing restored"); return [pscustomobject]@{ Ok = $false; Steps = @(); Problems = @($problems); Plan = $plan } }
            $steps.Add('SHA-256 verified')
        }
        try { [void][SpyCut.Core.Privileges]::Enable('SeRestorePrivilege'); [void][SpyCut.Core.Privileges]::Enable('SeTakeOwnershipPrivilege') } catch { }
        # Elevated, with SeRestorePrivilege, in a folder the user controls: nothing here may act on the
        # destination by path after a check (a folder above it can be swapped for a junction at any time).
        $sddl = [string](Get-Prop $Record 'originalSddl')
        if (-not $sddl) { $sddl = Get-STInheritedSddl -Folder ([IO.Path]::GetDirectoryName($plan.Destination)); if ($sddl) { $steps.Add('no original permissions recorded: the file gets the permissions its folder passes on') } }
        $zone = Get-Prop $Record 'zoneIdentifier'
        $raw = [string](Get-Prop $zone 'raw')
        if ($plan.Mode -eq 'move-back') {
            # 1. While the file is still in the admin-only quarantine folder: Mark-of-the-Web and permissions.
            if ($raw) {
                try { Set-Content -LiteralPath $plan.Source -Stream 'Zone.Identifier' -Value $raw -NoNewline -Encoding Ascii -ErrorAction Stop; $steps.Add('Mark-of-the-Web restored') }
                catch { $problems.Add("Mark-of-the-Web not restored: $($_.Exception.Message)") }
            }
            if ($sddl) {
                $e = [SpyCut.Core.QuarantineOps]::ApplySddlByPath($plan.Source, $sddl, $true)
                if ($e) { $e2 = [SpyCut.Core.QuarantineOps]::ApplySddlByPath($plan.Source, $sddl, $false); if ($e2) { $problems.Add("permissions not restored: $e2") } else { $steps.Add("original permissions restored (owner left as is: $e)") } }
                else { $steps.Add('original permissions restored') }
            }
            # 2. Move out through a checked, held handle of the original folder.
            $mv = [SpyCut.Core.QuarantineOps]::MoveOutByHandle($plan.Source, $plan.Destination)
            if ($mv) {
                [void][SpyCut.Core.QuarantineOps]::ApplySddlByPath($plan.Source, [SpyCut.Core.QuarantineOps]::QuarantineSddl(), $true)   # back to quarantine permissions
                $problems.Add("not moved back: $mv")
                return [pscustomobject]@{ Ok = $false; Steps = @($steps); Problems = @($problems); Plan = $plan }
            }
            $steps.Add("moved back to $($plan.Destination)")
            $meta = Join-Path $QuarantineDir "$sha.json"
            if ($sha -and (Test-Path -LiteralPath $meta)) { Remove-Item -LiteralPath $meta -Force -ErrorAction SilentlyContinue }
        } else {
            # A "locked" quarantine still in place: undo the Deny ACE through a checked handle. A reboot-time
            # move from an older version is cancelled too.
            $n = 0; try { $n = Remove-STPendingMove -Source $plan.Source -QuarantineDir $QuarantineDir } catch { $problems.Add("could not cancel the move scheduled for the next restart: $($_.Exception.Message)") }
            if ($n) { $steps.Add('cancelled the move scheduled for the next restart') }
            if ($sddl) {
                $e = [SpyCut.Core.QuarantineOps]::ApplySddlByPath($plan.Destination, $sddl, $true)
                if ($e) { $e2 = [SpyCut.Core.QuarantineOps]::ApplySddlByPath($plan.Destination, $sddl, $false); if ($e2) { $problems.Add("permissions not restored: $e2") } else { $steps.Add("original permissions restored (owner left as is: $e)") } }
                else { $steps.Add('original permissions restored') }
            } else { $problems.Add('no permissions to restore: the Deny Execute entry is still on the file') }
        }
    } catch {
        $problems.Add("restore failed: $($_.Exception.Message)")
        return [pscustomobject]@{ Ok = $false; Steps = @($steps); Problems = @($problems); Plan = $plan }
    }
    if (-not $NoState) {
        try {
            $paths = Get-STPaths
            Invoke-STLocked {
                $s = Read-STJson $paths.State
                if ($s -and (Set-STQuarantineRecordRestored -State $s -OriginalPath $plan.Destination -Sha256 $sha)) { Save-STJson -InputObject $s -Path $paths.State -Depth 12 }
            }
        } catch { $problems.Add("state.json not updated: $($_.Exception.Message)") }
    }
    return [pscustomobject]@{ Ok = $true; Steps = @($steps); Problems = @($problems); Plan = $plan }
}

# ------------------------------------------------------------------ whitelist (config.json + signature cache)
function Add-STFalsePositiveWhitelist {
    <#
        Verifies the image now, applies the policy and writes the entry to config.json (data lock).
        For a pinned (unsigned) entry the signature cache gets the matching entry too, so the watcher
        trusts the file without a suspend/verify cycle. The watcher reloads config.json within ~10 s.
        -Apps: catalog ids of the apps whose data it may read (Restore passes those of the alert); none = every app.
    #>
    param([Parameter(Mandatory)][string]$Image, [string]$IncidentId, [string]$Name, [switch]$Confirmed, [string[]]$Apps = @(),
          [string]$ExpectedSha256)       # the file the user was asked about; anything else now at that path is refused
    $paths = Get-STPaths
    if (-not (Test-STLocalPath $Image)) { throw "not on a drive of this PC: $Image" }
    if (-not [IO.File]::Exists($Image)) { throw "file not found: $Image" }
    $fi = New-Object IO.FileInfo $Image
    $stamp = [SpyCut.Core.FileStamp]::Get($Image)
    $sig = [SpyCut.Core.Authenticode]::Verify($Image)
    $uw = [SpyCut.Core.Acl]::IsUserWritable($Image)
    $pol = Get-STFalsePositivePolicy -SigStatus ([string]$sig.Status) -Signer $sig.SignerName -UserWritable $uw -RunsAnything (Test-STRunsAnything -Image $Image)
    if (-not $pol.Allowed) { throw "not whitelisted: $($pol.Reason)" }
    if ($pol.NeedsConfirmation -and -not $Confirmed) { throw 'typed confirmation missing' }
    $sha = (Get-FileHash -LiteralPath $Image -Algorithm SHA256).Hash
    $fi.Refresh()
    if ($ExpectedSha256 -and $sha -ne $ExpectedSha256) { throw 'the file was replaced while you were deciding; nothing was whitelisted' }
    if (-not $stamp -or $stamp -ne [SpyCut.Core.FileStamp]::Get($Image)) { throw 'the file is being changed right now; nothing was whitelisted' }
    $entry = New-STUserWhitelistEntry -Image $fi.FullName -Name $Name -Method $pol.Method -Signer $sig.SignerName `
                -LastWriteTicks $fi.LastWriteTimeUtc.Ticks -Length $fi.Length -Sha256 $sha -IncidentId $IncidentId -Apps $Apps
    Invoke-STLocked {
        $cfg = Read-STJson $paths.Config
        if (-not $cfg) { throw 'config.json missing' }
        [void](Add-STUserWhitelistEntry -Config $cfg -Entry $entry)
        Save-STConfig -Config $cfg -By 'false positive'
        $cache = Import-STSigCache -Path $paths.SigCache
        $cache[$fi.FullName.ToLowerInvariant()] = [pscustomobject]@{
            path = $fi.FullName; lastWriteTicks = $fi.LastWriteTimeUtc.Ticks; length = $fi.Length; status = [string]$sig.Status; kind = [string]$sig.Kind
            signer = $sig.SignerName; subject = $sig.SignerSubject; thumbprint = $sig.Thumbprint; code = $sig.Code; verifiedUtc = [datetime]::UtcNow.ToString('o'); ms = $null; userWritable = $uw
            stamp = $stamp; sha256 = $(if ([string]$sig.Status -eq 'NotSigned') { $sha } else { $null })
        }
        Export-STSigCache -Cache $cache -Path $paths.SigCache
    }
    return [pscustomobject]@{ Entry = $entry; Policy = $pol; Signature = "$($sig.Status)$(if ($sig.SignerName) { " ($($sig.SignerName))" })" }
}

Export-ModuleMember -Function ConvertTo-STDisplayText, New-STShortcutName, Test-STShortcutName, Get-STRestoreCommand, Stop-STRestoreWindow, Set-STLinkRunAsFlag,
    Test-STLinkRunAsFlag, Test-STSameLink, Get-STDefaultShortcutName, New-STRestoreLinkBytes,
    Get-STReportsShortcutName, New-STFolderLinkBytes, Test-STOurReportsShortcut, Install-STReportShortcuts, Sync-STReportShortcutsForSessions, Remove-STReportShortcuts, Get-STShortcutTargets, Write-STShortcutFile, Install-STRestoreShortcuts, Sync-STRestoreShortcutsForSessions, Test-STOurShortcut,
    Remove-STRestoreShortcuts, Get-STAlertHistory, Get-STNewestReportFile, Get-STQuarantineList, Get-STConfirmWord, Test-STConfirmationWord, Get-STFalsePositivePolicy,
    New-STUserWhitelistEntry, Add-STUserWhitelistEntry, Test-STSameWhitelistIdentity, Set-STStateRestored, Set-STQuarantineRecordRestored, Add-STRestoreDecision,
    New-STRestoreDecision, Format-STRestoreDecisionText, Add-STReportDecision, Invoke-STNetworkRestore, Remove-STPendingRenamePair, Get-STInheritedSddl,
    Remove-STPendingMove, Get-STQuarantineRestorePlan, Restore-STQuarantinedFile, Add-STFalsePositiveWhitelist
