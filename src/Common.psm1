#Requires -Version 5.1
<#
    SpyCut - shared helpers: install paths, runtime-write guard, logging, JSON,
    per-user folder resolution (language independent, works for redirected folders),
    ACL helpers and loading of the locally compiled C# core.

    Nothing in this module may hardcode a drive letter, a user name or a localized
    account name. Well-known principals are referenced by SID only.
#>
Set-StrictMode -Version 2.0

# ------------------------------------------------------------------ constants
$script:Product   = 'SpyCut'
$script:SourceDir = $PSScriptRoot                                   # ...\src (repo checkout or installed copy)
$script:SourceRoot = Split-Path -Parent $PSScriptRoot               # repo root or install\app
$script:LogToFile = $false
$script:InstallRootOverride = $null

$script:Sid = @{
    Everyone       = 'S-1-1-0'
    CreatorOwner   = 'S-1-3-0'
    System         = 'S-1-5-18'
    LocalService   = 'S-1-5-19'
    NetworkService = 'S-1-5-20'
    Administrators = 'S-1-5-32-544'
    Users          = 'S-1-5-32-545'
    AuthUsers      = 'S-1-5-11'
    TrustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
}
# Principals that are not "a normal user" for the user-writable test.
$script:PrivilegedSids = @($script:Sid.System, $script:Sid.Administrators, $script:Sid.TrustedInstaller,
                           $script:Sid.LocalService, $script:Sid.NetworkService)

function Get-STSid { param([Parameter(Mandatory)][string]$Name) $script:Sid[$Name] }

# ------------------------------------------------------------------ install paths
function Get-STInstallRoot {
    if ($script:InstallRootOverride) { return $script:InstallRootOverride }
    $pd = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
    return (Join-Path $pd $script:Product)
}

function Set-STInstallRootOverride {
    <# Tests only: redirect the install root to a temporary folder. #>
    param([string]$Path)
    $script:InstallRootOverride = $Path
}

function Get-STPaths {
    $root = Get-STInstallRoot
    [pscustomobject]@{
        Root       = $root
        App        = Join-Path $root 'app'
        Data       = Join-Path $root 'data'
        Logs       = Join-Path $root 'logs'
        Reports    = Join-Path $root 'reports'
        UserReports = Join-Path $root 'user-reports'            # <SID>\: that user's copies, read-only for them
        Quarantine = Join-Path $root 'quarantine'
        Recordings = Join-Path $root 'recordings'               # what one recorded program did (Recording.psm1)
        Config     = Join-Path $root 'data\config.json'
        State      = Join-Path $root 'data\state.json'
        SigCache   = Join-Path $root 'data\sigcache.json'
        CoreDll    = Join-Path $root 'app\bin\SpyCut.Core.dll'
        Icon       = Join-Path $root 'spycut.ico'                # drawn at install (src\Logo.psm1), never shipped
        TrayStatus = Join-Path $root 'status.json'               # what the icon next to the clock shows; readable by users
    }
}

function Get-STFullPath([string]$Path) {
    return [IO.Path]::GetFullPath($Path).TrimEnd('\')
}

function Test-STPathUnder {
    <# True if $Path equals $Parent or lies below it (case-insensitive, no string-prefix tricks). #>
    param([string]$Path, [string]$Parent)
    $p = (Get-STFullPath $Path) + '\'
    $q = (Get-STFullPath $Parent) + '\'
    return $p.StartsWith($q, [StringComparison]::OrdinalIgnoreCase)
}

function Assert-STRuntimePath {
    <#
        Every write of runtime data (config, state, caches, logs, reports) goes through this.
        It refuses anything outside the install root's runtime folders, and anything inside
        the folder the code itself was loaded from (e.g. a git checkout), so machine-specific
        data can never end up in the repository.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $paths = Get-STPaths
    if (Test-STPathUnder $Path $script:SourceRoot) {
        throw "Refusing to write runtime data under the code folder: $Path"
    }
    $ok = [string]::Equals((Get-STFullPath $Path), (Get-STFullPath $paths.TrayStatus), [StringComparison]::OrdinalIgnoreCase)      # this one file, not its folder
    foreach ($allowed in @($paths.Data, $paths.Logs, $paths.Reports, $paths.UserReports, $paths.Quarantine, $paths.Recordings)) {
        if (Test-STPathUnder $Path $allowed) { $ok = $true; break }
    }
    if (-not $ok) { throw "Refusing to write runtime data outside the install data folders: $Path" }
}

# ------------------------------------------------------------------ logging
function Enable-STFileLog { $script:LogToFile = $true }

function Write-STLog {
    param(
        [ValidateSet('DEBUG', 'INFO', 'WARN', 'ERROR', 'ALERT')][string]$Level = 'INFO',
        [Parameter(Mandatory)][string]$Message
    )
    $line = '{0:yyyy-MM-ddTHH:mm:ss.fffK} [{1}] {2}' -f (Get-Date), $Level, $Message
    Write-Verbose $line
    if (-not $script:LogToFile) { return }
    try {
        $log = Join-Path (Get-STPaths).Logs 'spycut.log'
        Assert-STRuntimePath $log
        $fi = New-Object IO.FileInfo $log
        if ($fi.Exists -and $fi.Length -gt 5MB) {
            $old = "$log.1"
            if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Force }
            Move-Item -LiteralPath $log -Destination $old -Force
        }
        [IO.File]::AppendAllText($log, $line + "`r`n", (New-Object Text.UTF8Encoding($false)))
    } catch { Write-Verbose "log write failed: $_" }
}

# ------------------------------------------------------------------ JSON
function Save-STJson {
    <# Atomic write (temp file + rename) of an object as UTF-8 JSON into the install data folders. #>
    param([Parameter(Mandatory)]$InputObject, [Parameter(Mandatory)][string]$Path, [int]$Depth = 12)
    Assert-STRuntimePath $Path
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $json = ConvertTo-Json -InputObject $InputObject -Depth $Depth
    Write-STAtomicText -Path $Path -Text $json -Encoding (New-Object Text.UTF8Encoding($false))
}

function Write-STAtomicText {
    <#
        Writes a whole file so that readers see either the old or the new content, never half of it:
        temp file next to it, then File.Replace (or Move for a new file). Callers check the path.
        Two writers at once: each attempt writes the temp file again, so the last one wins with its own whole content.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Text.Encoding]$Encoding = (New-Object Text.UTF8Encoding($false)))
    $tmp = "$Path.tmp"
    # A reader that opened the file without FileShare.Delete (another tool, an editor) blocks the
    # replace for a moment: retry briefly instead of losing the write.
    for ($i = 1; ; $i++) {
        try {
            [IO.File]::WriteAllText($tmp, $Text, $Encoding)
            if (Test-Path -LiteralPath $Path) { [IO.File]::Replace($tmp, $Path, [NullString]::Value) }
            else { [IO.File]::Move($tmp, $Path) }
            return
        } catch [IO.IOException] { if ($i -ge 40) { throw } }
          catch [UnauthorizedAccessException] { if ($i -ge 40) { throw } }
        Start-Sleep -Milliseconds 25
    }
}

function Read-STText {
    <#
        Reads a runtime file that another process may be replacing right now (Save-STJson). Opens it
        with ReadWrite + Delete sharing, so it never blocks the writer's replace, and retries the
        short window in which the replace itself holds the file, or in which the name is gone because the
        new file (<name>.tmp) has not taken it yet. $null if the file does not exist.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $absent = 0
    for ($i = 1; ; $i++) {
        if (-not [IO.File]::Exists($Path)) {
            # Really missing: absent twice in a row, with no new version waiting next to it.
            if ([IO.File]::Exists("$Path.tmp")) { $absent = 0 } else { $absent++ }
            if ($absent -ge 2 -or $i -ge 40) { return $null }
            Start-Sleep -Milliseconds 5
            continue
        }
        $absent = 0
        try {
            $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            try { $sr = New-Object IO.StreamReader($fs, (New-Object Text.UTF8Encoding($false)), $true); return $sr.ReadToEnd() }
            finally { $fs.Dispose() }
        } catch [IO.FileNotFoundException] { $absent = 1; Start-Sleep -Milliseconds 5; continue }     # gone since the check above
          catch [IO.IOException] { if ($i -ge 40) { throw } }
          catch [UnauthorizedAccessException] { if ($i -ge 40) { throw } }
        Start-Sleep -Milliseconds 25
    }
}

function Read-STJson {
    param([Parameter(Mandatory)][string]$Path)
    $t = Read-STText $Path
    if ($null -eq $t) { return $null }
    return ($t | ConvertFrom-Json)
}

function Test-STInstallerAlive {
    <#
        Is the install.ps1 that wrote this installing.json marker ({ utc, pid }) still running? Its PID must
        exist and have started before the marker was written; otherwise the installer is gone (window closed,
        crash) and the PID may belong to an unrelated process now. $GetStartUtc is for tests.
    #>
    param($Marker, [scriptblock]$GetStartUtc = { param($id) try { (Get-Process -Id $id -ErrorAction Stop).StartTime.ToUniversalTime() } catch { $null } })
    if ($null -eq $Marker -or -not $Marker.PSObject.Properties['pid'] -or -not $Marker.PSObject.Properties['utc']) { return $false }
    $id = 0
    if (-not [int]::TryParse([string]$Marker.pid, [ref]$id) -or $id -le 0) { return $false }
    $written = $null
    if ($Marker.utc -is [datetime]) { $written = $Marker.utc.ToUniversalTime() }
    else { try { $written = [datetime]::Parse([string]$Marker.utc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } catch { return $false } }
    $start = & $GetStartUtc $id
    if ($null -eq $start) { return $false }
    return ([datetime]$start -le $written.AddSeconds(5))
}

function Test-STInstallRunning {
    <# Is install.ps1 replacing files right now? Same rule as the watchdog: a marker under 30 minutes old, its process alive. #>
    $m = $null
    try { $m = Read-STJson (Join-Path (Get-STPaths).Data 'installing.json') } catch { return $false }
    if (-not (Test-STInstallerAlive $m)) { return $false }
    $t = if ($m.utc -is [datetime]) { $m.utc } else { [datetime]::Parse([string]$m.utc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) }
    return (([datetime]::UtcNow - $t.ToUniversalTime()).TotalMinutes -lt 30)
}

# ------------------------------------------------------------------ cross-process lock
function Invoke-STLocked {
    <#
        Runs $Script while holding the machine-wide data lock, so install, rediscover, the watchdog and
        the watcher never read-modify-write config/state/sigcache at the same time.
        The lock is data\.lock, opened without sharing: only SYSTEM and Administrators can reach that folder.
        (Until 0.6.0 it was a named mutex; any program can create a "Global\..." name first and hold it, D53.)
        Windows releases it when the holder exits. A nested call on the same thread runs at once. Without a data
        folder there is nothing to protect yet (or any more), and the script just runs.
    #>
    param([Parameter(Mandatory)][scriptblock]$Script, [int]$TimeoutMs = 60000)
    $dir = (Get-STPaths).Data
    # Process-wide, not in this module: every script and module may have its own instance of Common.psm1.
    $key = 'SpyCut.DataLock|' + $dir.ToLowerInvariant()
    $me = [Threading.Thread]::CurrentThread.ManagedThreadId
    if ([AppDomain]::CurrentDomain.GetData($key) -eq $me) { return (& $Script) }
    $fs = $null
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ([IO.Directory]::Exists($dir)) {
        try { $fs = New-Object IO.FileStream((Join-Path $dir '.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None); break }
        catch [IO.IOException] { if ($sw.ElapsedMilliseconds -ge $TimeoutMs) { throw 'Timed out waiting for the SpyCut data lock.' } }
        Start-Sleep -Milliseconds 20
    }
    try {
        if ($fs) { [AppDomain]::CurrentDomain.SetData($key, $me) }
        return (& $Script)
    } finally {
        if ($fs) { [AppDomain]::CurrentDomain.SetData($key, $null); $fs.Dispose() }
    }
}

# ------------------------------------------------------------------ state.json
function Open-STState {
    <#
        state.json for a read-modify-write (call it inside Invoke-STLocked). A damaged file is set aside as
        state.damaged-<utc>.json; damaged or missing, the caller gets a new state marked recoveredUtc, so every
        writer (a lockdown, a restore) still works. The caller saves it.
    #>
    $p = (Get-STPaths).State
    $why = $null; $s = $null
    $t = Read-STText $p
    if ($null -eq $t) { $why = 'missing' }
    else {
        try { $s = $t | ConvertFrom-Json } catch { $s = $null }
        if ($null -eq $s -or $s -isnot [Management.Automation.PSCustomObject]) {
            $why = 'damaged'; $s = $null
            $aside = Join-Path (Split-Path -Parent $p) ('state.damaged-{0:yyyyMMdd-HHmmss-fff}.json' -f [datetime]::UtcNow)
            try { [IO.File]::Move($p, $aside); $why = "damaged (kept as $(Split-Path -Leaf $aside))" } catch { }
        }
    }
    if ($why) {
        Write-STLog WARN "state.json was $why; starting a new one"
        $s = [pscustomobject][ordered]@{ schemaVersion = 1; armed = @(); recoveredUtc = [datetime]::UtcNow.ToString('o'); recoveredFrom = $why }
    }
    if (-not $s.PSObject.Properties['armed']) { $s | Add-Member -NotePropertyName armed -NotePropertyValue @() }
    return $s
}

function Test-STStateRecovered {
    <# True if the list of what SpyCut changed was lost once: an audit entry identical to ours then counts as ours. #>
    param($State)
    return [bool]($State -and $State.PSObject.Properties['recoveredUtc'] -and $State.recoveredUtc)
}

# ------------------------------------------------------------------ why SpyCut stopped, and who changed config.json (D62)
function ConvertTo-STUtcDate {
    <# A date from our JSON files as UTC, or $null. #>
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    try { return [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } catch { return $null }
}

function Set-STStopReason {
    <#
        Call it right BEFORE the watcher is stopped: a stop without a reason is reported as an attack. It explains a
        stop only if the watcher really ended then (Get-STRunEnd), so an old reason excuses nothing later.
        Never throws: a missing reason costs a false alarm, an exception here could stop an update halfway.
    #>
    param([Parameter(Mandatory)][ValidateSet('planned', 'install', 'uninstall', 'watchdog', 'finished', 'failed', 'crash')][string]$Reason, [string]$Detail = '', [int]$TimeoutMs = 10000)
    $p = (Get-STPaths).State
    if (-not [IO.File]::Exists($p)) { return }          # never create one here: an empty state would pass for a recovered one
    if ($Detail.Length -gt 2000) { $Detail = $Detail.Substring(0, 2000) }
    try {
        Invoke-STLocked -TimeoutMs $TimeoutMs {
            $s = Open-STState
            $s | Add-Member -NotePropertyName watcherStop -NotePropertyValue ([pscustomobject][ordered]@{ utc = [datetime]::UtcNow.ToString('o'); reason = $Reason; detail = $Detail; by = $PID }) -Force
            Save-STJson -InputObject $s -Path $p
        }
    } catch { Write-STLog WARN "stop reason '$Reason' not recorded: $_" }
}

function Get-STApprovedConfigPath { Join-Path (Get-STPaths).Data 'config.approved.json' }

function Get-STTextHash {
    param([AllowEmptyString()][string]$Text)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash((New-Object Text.UTF8Encoding($false)).GetBytes($Text))) -replace '-', '') } finally { $sha.Dispose() }
}

function Save-STConfig {
    <#
        The only way SpyCut writes config.json: the change is announced in state.json first (configChange) and a copy
        kept as the last approved version. Any other change is reported and undone (Confirm-STConfig).
    #>
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)][string]$By)
    $paths = Get-STPaths
    $json = ConvertTo-Json -InputObject $Config -Depth 16
    $hash = Get-STTextHash $json
    Invoke-STLocked {
        $s = $null
        try { $s = Read-STJson $paths.State } catch { }
        if ($s -is [Management.Automation.PSCustomObject]) {
            $old = if ($s.PSObject.Properties['configChange'] -and $s.configChange) { [string]$s.configChange.sha256 } else { $null }
            $s | Add-Member -NotePropertyName configChange -NotePropertyValue ([pscustomobject][ordered]@{ utc = [datetime]::UtcNow.ToString('o'); by = $By; sha256 = $hash; previousSha256 = $old }) -Force
            Save-STJson -InputObject $s -Path $paths.State
        }
        $ap = Get-STApprovedConfigPath
        Assert-STRuntimePath $ap; Assert-STRuntimePath $paths.Config
        if (-not (Test-Path -LiteralPath $paths.Data)) { New-Item -ItemType Directory -Path $paths.Data -Force | Out-Null }
        Write-STAtomicText -Path $ap -Text $json
        Write-STAtomicText -Path $paths.Config -Text $json
    }
}

# ------------------------------------------------------------------ signs of tampering, remembered for a while (D62)
function Get-STTamperSignals {
    $o = @()
    try { $j = Read-STJson (Join-Path (Get-STPaths).Data 'tamper.json'); if ($j -and $j.PSObject.Properties['signals']) { $o = @($j.signals | Where-Object { $_ }) } } catch { }
    return $o
}

function Add-STTamperSignal {
    <# -Cause: what was hit (audit, network, ...). Two signals about the same thing within 2 minutes are one event. #>
    param([Parameter(Mandatory)][string]$Kind, [string]$Cause = '', [datetime]$Utc = [datetime]::UtcNow)
    if (-not $Cause) { $Cause = $Kind }
    # Watcher and watchdog both add signals: without the lock one of them could be lost, and two are what cuts the network.
    $add = {
        $keep = @(Get-STTamperSignals | Where-Object { $t = ConvertTo-STUtcDate $_.utc; $t -and ($Utc - $t).TotalHours -lt 24 }) + [pscustomobject][ordered]@{ utc = $Utc.ToString('o'); kind = $Kind; cause = $Cause }
        Save-STJson -InputObject ([pscustomobject]@{ signals = @($keep | Select-Object -Last 100) }) -Path (Join-Path (Get-STPaths).Data 'tamper.json')
    }
    try { Invoke-STLocked -TimeoutMs 5000 $add }
    catch {
        Write-STLog WARN "tamper.json: $_"
        try { & $add } catch { Write-STLog WARN "tamper.json not written: $_" }          # rather unlocked than not at all
    }
}

# ------------------------------------------------------------------ interpreters and copy tools
function Test-STRespondingMode {
    <# Modes that kill, block and quarantine. Learn does so too, except for validly signed unknown readers (candidates). #>
    param([string]$Mode)
    return $Mode -in 'Armed', 'Learn'
}

function Test-STRunsAnything {
    <#
        Is the image an interpreter, a LOLBin or a copy tool, by its file name or (a renamed copy) by the original
        name in its version resource? Whitelisting one would whitelist whatever starts it. -File: where the image is
        now, if not at -Image (quarantine). A file that keeps us from reading that name counts as one. Needs the C# core.
    #>
    param([Parameter(Mandatory)][string]$Image, [string]$File)
    if (-not $File) { $File = $Image }
    $orig = $null
    if ([IO.File]::Exists($File)) {
        # GetVersionInfo says nothing about a file it may not open: ask first.
        try { ([IO.File]::Open($File, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))).Dispose() } catch [UnauthorizedAccessException] { return $true } catch { }
        try { $orig = [Diagnostics.FileVersionInfo]::GetVersionInfo($File).OriginalFilename } catch { }
    }
    return [SpyCut.Core.Policy]::RunsAnything($Image, $orig)
}

# ------------------------------------------------------------------ privilege
function Test-STAdmin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.SecurityIdentifier]$script:Sid.Administrators)
}

# ------------------------------------------------------------------ machine folders
function Get-STMachineFolders {
    <# Machine-wide folders, from the 64-bit registry view and known-folder APIs (never a literal drive). #>
    $pf = $null; $pf86 = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        $k = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion')
        if ($k) { $pf = $k.GetValue('ProgramFilesDir'); $pf86 = $k.GetValue('ProgramFilesDir (x86)'); $k.Close() }
        $base.Close()
    } catch { }
    if (-not $pf)   { $pf = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles) }
    if (-not $pf86) { $pf86 = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFilesX86) }
    $win = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
    [ordered]@{
        ProgramFiles    = $pf
        ProgramFilesX86 = $pf86
        ProgramData     = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
        SystemRoot      = $win
        SystemDrive     = [IO.Path]::GetPathRoot($win).TrimEnd('\')
    }
}

# ------------------------------------------------------------------ user profiles
function Get-STUserProfiles {
    <#
        Real local/domain/Entra ID user profiles from HKLM\...\ProfileList.
        Skips service accounts, temporary/backup profiles and profiles whose folder is gone.
    #>
    $list = New-Object System.Collections.Generic.List[object]
    $key = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $pl = $base.OpenSubKey($key)
        if (-not $pl) { return $list }
        foreach ($sid in $pl.GetSubKeyNames()) {
            if ($sid -notmatch '^S-1-(5-21|12-1)-[\d-]+$') { continue }   # .bak keys and service SIDs drop out here
            $k = $pl.OpenSubKey($sid)
            if (-not $k) { continue }
            try {
                $raw = $k.GetValue('ProfileImagePath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if (-not $raw) { continue }
                $path = [Environment]::ExpandEnvironmentVariables([string]$raw)   # only machine vars (%SystemDrive%) occur here
                if (-not (Test-Path -LiteralPath $path -PathType Container)) { continue }
                $state = [int]($k.GetValue('State', 0))
                if ($state -band 0x800) { continue }                      # PROFILE_TEMP_ASSIGNED: temporary profile
                $account = $null
                try { $account = (New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount]).Value } catch { }
                $list.Add([pscustomobject]@{
                    Sid         = $sid
                    Account     = $account
                    ProfilePath = $path
                    HiveLoaded  = [bool](Test-Path -LiteralPath "Registry::HKEY_USERS\$sid")
                })
            } finally { $k.Close() }
        }
        $pl.Close()
    } finally { $base.Close() }
    return $list
}

function Expand-STUserPath {
    <#
        Expands %VAR% references in a REG_EXPAND_SZ value for a *specific* user, using that
        user's variables first (never the caller's own %USERPROFILE%/%APPDATA%), then a
        fixed set of machine variables. Returns $null when a variable stays unresolved.
    #>
    param([string]$Value, [hashtable]$UserVars)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $machineNames = 'SystemDrive', 'SystemRoot', 'windir', 'ProgramData', 'ALLUSERSPROFILE', 'PUBLIC',
                    'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'CommonProgramFiles'
    $out = [regex]::Replace($Value, '%([^%]+)%', {
        param($m)
        $n = $m.Groups[1].Value
        foreach ($k in $UserVars.Keys) { if ($k -ieq $n -and $UserVars[$k]) { return [string]$UserVars[$k] } }
        if ($machineNames -contains $n) {
            $v = [Environment]::GetEnvironmentVariable($n, [EnvironmentVariableTarget]::Machine)
            if (-not $v) { $v = [Environment]::GetEnvironmentVariable($n) }
            if ($v) { return $v }
        }
        return $m.Value
    })
    if ($out -match '%[^%]+%') { return $null }   # something stayed unresolved
    return $out.TrimEnd('\')
}

function Test-STLocalPath {
    <#
        True for a plain path on a drive of this PC. A user's registry must not send SYSTEM to \\server\share (it would
        sign in there with the PC's account), to a device name or to a mapped network drive.
    #>
    param([string]$Path)
    if ($Path -notmatch '^[A-Za-z]:[\\/]') { return $false }
    try { return ((New-Object IO.DriveInfo $Path.Substring(0, 1)).DriveType -ne [IO.DriveType]::Network) } catch { return $false }
}

function Test-STUserFolderAllowed {
    <#
        May this user's own registry say that one of their folders (Desktop, AppData, ...) is here? Install and SYSTEM
        write and arm files there. Yes in the profile and on another drive (moved Documents); no for network paths,
        Windows' own folders, another user's profile and everything above the own one.
    #>
    param([string]$Path, [string]$ProfilePath)
    if (-not (Test-STLocalPath $Path)) { return $false }
    try { $full = [IO.Path]::GetFullPath($Path) } catch { return $false }
    if (-not $ProfilePath -or (Test-STPathUnder $full $ProfilePath)) { return $true }
    if (Test-STPathUnder $ProfilePath $full) { return $false }
    $m = Get-STMachineFolders
    foreach ($d in $m.SystemRoot, $m.ProgramData, $m.ProgramFiles, $m.ProgramFilesX86) { if ($d -and (Test-STPathUnder $full $d)) { return $false } }
    $all = [IO.Path]::GetDirectoryName((Get-STFullPath $ProfilePath))          # C:\Users; $null or D:\ says nothing about other profiles
    if ($all -and [IO.Path]::GetPathRoot($all) -ne $all -and (Test-STPathUnder $full $all)) { return $false }
    return $true
}

function Resolve-STShellFolder {
    <#
        Pure helper: turn a raw 'User Shell Folders' value into a path for one user.
        Falls back to the default under the profile when the value is missing, unresolvable,
        not an absolute path or not a place this user may name (Test-STUserFolderAllowed).
    #>
    param([string]$Raw, [string]$Default, [hashtable]$UserVars)
    $v = Expand-STUserPath -Value $Raw -UserVars $UserVars
    if ($v -and (Test-STUserFolderAllowed -Path $v -ProfilePath ([string]$UserVars['USERPROFILE']))) { return $v }
    return $Default
}

function Invoke-STReg {
    <# Runs reg.exe and returns its exit code. Its error text must not end a caller that stops at every error (install.ps1). #>
    param([Parameter(Mandatory)][string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    $null = & reg.exe @Arguments 2>&1
    return $LASTEXITCODE
}

function Invoke-STWithUserHive {
    <#
        Runs $Action with the registry path (under HKEY_USERS) of the user's hive. Uses the
        loaded hive when the user is logged on; otherwise, when elevated, temporarily loads
        NTUSER.DAT under a random key name and unloads it afterwards.
        Returns $null (and does not run the action) when the hive is not reachable.
    #>
    param([Parameter(Mandatory)]$User, [Parameter(Mandatory)][scriptblock]$Action)
    if (Test-Path -LiteralPath "Registry::HKEY_USERS\$($User.Sid)") {
        return (& $Action $User.Sid)
    }
    if (-not (Test-STAdmin)) { return $null }
    $dat = Join-Path $User.ProfilePath 'NTUSER.DAT'
    if (-not (Test-Path -LiteralPath $dat)) { return $null }
    $mount = 'SpyCut_' + [guid]::NewGuid().ToString('N')
    if ((Invoke-STReg 'load', "HKU\$mount", $dat) -ne 0) { return $null }
    try { return (& $Action $mount) }
    finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        for ($i = 0; $i -lt 5; $i++) {
            if ((Invoke-STReg 'unload', "HKU\$mount") -eq 0) { break }
            Start-Sleep -Milliseconds 200
            [GC]::Collect()
        }
    }
}

function Get-STRegValueRaw {
    param([Microsoft.Win32.RegistryKey]$Key, [string]$Name)
    if (-not $Key) { return $null }
    return $Key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
}

function Get-STUserFolders {
    <#
        Per-user known folders (AppData, LocalAppData, Desktop, Documents, Downloads), resolved
        from the user's own hive ('User Shell Folders' + the user's Environment key), so
        OneDrive / GPO redirection is honoured. Never uses the caller's environment.
    #>
    param([Parameter(Mandatory)]$User)
    $prof = $User.ProfilePath
    $defaults = [ordered]@{
        AppData      = [IO.Path]::Combine($prof, 'AppData\Roaming')
        LocalAppData = [IO.Path]::Combine($prof, 'AppData\Local')
        Desktop      = [IO.Path]::Combine($prof, 'Desktop')
        Documents    = [IO.Path]::Combine($prof, 'Documents')
        Downloads    = [IO.Path]::Combine($prof, 'Downloads')
    }
    $valueNames = [ordered]@{
        AppData      = 'AppData'
        LocalAppData = 'Local AppData'
        Desktop      = 'Desktop'
        Documents    = 'Personal'
        Downloads    = '{374DE290-123F-4565-9164-39C4925E467B}'
    }
    $raw = Invoke-STWithUserHive -User $User -Action {
        param($hive)
        $r = @{ Env = @{}; Usf = @{}; Sf = @{} }
        $hk = [Microsoft.Win32.Registry]::Users
        $env = $hk.OpenSubKey("$hive\Environment")
        if ($env) { foreach ($n in $env.GetValueNames()) { $r.Env[$n] = [string](Get-STRegValueRaw $env $n) }; $env.Close() }
        $usf = $hk.OpenSubKey("$hive\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")
        if ($usf) { foreach ($n in $usf.GetValueNames()) { $r.Usf[$n] = [string](Get-STRegValueRaw $usf $n) }; $usf.Close() }
        $sf = $hk.OpenSubKey("$hive\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders")
        if ($sf) { foreach ($n in $sf.GetValueNames()) { $r.Sf[$n] = [string](Get-STRegValueRaw $sf $n) }; $sf.Close() }
        $r
    }
    $result = [ordered]@{ UserProfile = $prof; Source = 'default' }
    $vars = @{ USERPROFILE = $prof }
    if ($prof -match '^([A-Za-z]:)(\\.*)$') { $vars.HOMEDRIVE = $Matches[1]; $vars.HOMEPATH = $Matches[2] }
    if ($raw) {
        $result.Source = 'hive'
        # User environment variables (e.g. %OneDrive%) may reference %USERPROFILE% themselves.
        foreach ($n in @($raw.Env.Keys)) {
            if ($n -match '^(TEMP|TMP|PATH|Path)$') { continue }
            $e = Expand-STUserPath -Value $raw.Env[$n] -UserVars $vars
            if ($e) { $vars[$n] = $e }
        }
    }
    foreach ($k in $valueNames.Keys) {
        $value = $null
        if ($raw) {
            $value = $raw.Usf[$valueNames[$k]]
            if (-not $value) { $value = $raw.Sf[$valueNames[$k]] }
        }
        $result[$k] = Resolve-STShellFolder -Raw $value -Default $defaults[$k] -UserVars $vars
        if ($k -eq 'AppData') { $vars['APPDATA'] = $result[$k] }
        if ($k -eq 'LocalAppData') { $vars['LOCALAPPDATA'] = $result[$k] }
    }
    return [pscustomobject]$result
}

# ------------------------------------------------------------------ file-system safety
function Test-STReparseChain {
    <# True if $Path or any of its ancestors is a reparse point (junction, symlink, mount point). #>
    param([Parameter(Mandatory)][string]$Path)
    $p = Get-STFullPath $Path
    while ($p) {
        try {
            $attr = [IO.File]::GetAttributes($p)
            if ($attr -band [IO.FileAttributes]::ReparsePoint) { return $true }
        } catch [IO.FileNotFoundException] { } catch [IO.DirectoryNotFoundException] { } catch { }
        $parent = [IO.Path]::GetDirectoryName($p)
        if (-not $parent -or $parent -eq $p) { break }
        $p = $parent
    }
    return $false
}

function Test-STUserWritable {
    <#
        True if a principal other than SYSTEM / Administrators / TrustedInstaller / service
        accounts can modify the file or replace it via its parent folder (write, delete,
        change permissions, or ownership). Conservative: deny ACEs are ignored.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $writeMask = 0x2 -bor 0x4 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    $targets = @($Path)
    $parent = [IO.Path]::GetDirectoryName((Get-STFullPath $Path))
    if ($parent) { $targets += $parent }
    foreach ($t in $targets) {
        try {
            $acl = Get-Acl -LiteralPath $t -ErrorAction Stop
        } catch { return $true }   # cannot tell -> treat as writable (safe side)
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($script:PrivilegedSids -notcontains $owner) { return $true }
        foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            if ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
            $sid = $ace.IdentityReference.Value
            if ($script:PrivilegedSids -contains $sid) { continue }
            if ($sid -eq $script:Sid.CreatorOwner) { continue }
            if ($sid -like 'S-1-15-*') { continue }          # app containers: read/execute only in practice
            if (([int]$ace.FileSystemRights) -band $writeMask) { return $true }
        }
    }
    return $false
}

# ------------------------------------------------------------------ install folder ACL
function Get-STRootDistrust {
    <#
        Why an existing folder cannot be one that only administrators ever wrote to: a link, someone else's, or someone
        else may change it. $null = it can (or nothing is there). %ProgramData% lets every user create folders, so
        "SpyCut" may be waiting there with a config.json of somebody else's before the first install.
    #>
    param([Parameter(Mandatory)][string]$Path)
    if (Test-STReparseChain $Path) { return 'it is a junction or symbolic link, or lies behind one' }
    if ([IO.File]::Exists($Path)) { return 'it is a file' }
    if (-not [IO.Directory]::Exists($Path)) { return $null }
    try { $acl = [IO.Directory]::GetAccessControl($Path) } catch { return "its permissions cannot be read ($($_.Exception.Message))" }
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($script:PrivilegedSids -notcontains $owner) { return "it belongs to $owner" }
    foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $sid = $ace.IdentityReference.Value
        if ($ace.AccessControlType -ne 'Allow' -or $script:PrivilegedSids -contains $sid -or $sid -eq $script:Sid.CreatorOwner) { continue }
        if (([int]$ace.FileSystemRights) -band $script:AclWriteMask) { return "$sid can write to it" }
    }
    return $null
}

function Assert-STOwnRoot {
    <#
        For scripts that somebody starts with administrator rights from anywhere: nothing in the install folder may be read
        (settings, state, the path of the DLL to load) if somebody else could have written it.
    #>
    param([string]$Path = (Get-STPaths).Root)
    $why = Get-STRootDistrust $Path
    if ($why) { throw "The folder $Path cannot be trusted: $why. Nothing in it was read. Run install.ps1: it moves such a folder aside and makes a new one." }
}

function Initialize-STClosedRoot {
    <#
        Makes sure $Path is a folder only SYSTEM and Administrators ever wrote to. One that is not is moved aside, whole
        and unread; a new one is created with its final permissions at once, so there is no moment to put something in.
        Returns the name of what was moved aside, or $null.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][Security.AccessControl.DirectorySecurity]$Security)
    $parent = Split-Path -Parent $Path
    $Security.SetOwner([Security.Principal.SecurityIdentifier]$script:Sid.Administrators)
    if (Test-STReparseChain $parent) { throw "The folder $parent is, or lies behind, a junction or symbolic link." }
    $aside = $null
    for ($i = 0; $i -lt 3; $i++) {
        $why = Get-STRootDistrust $Path
        if ($why) {
            $aside = "$Path.untrusted-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
            try { [IO.Directory]::Move($Path, $aside) }
            catch { throw "$Path is not a folder SpyCut can trust ($why), and it could not be moved aside: $($_.Exception.Message) Delete or rename it and run this again." }
            Write-Warning "$Path was there already and is not trusted ($why). It was moved to $aside; nothing in it is used."
        }
        elseif ([IO.Directory]::Exists($Path)) { return $aside }
        [void][IO.Directory]::CreateDirectory($Path, $Security)          # does not fail if somebody was faster: hence the loop
        if (-not (Get-STRootDistrust $Path)) { return $aside }
    }
    throw "Another program keeps creating $Path. SpyCut was not installed."
}

function Set-STProtectedAcl {
    <#
        Folder writable (and readable) only by SYSTEM and Administrators: inheritance removed,
        existing explicit entries dropped, owner = Administrators. A folder somebody else made first is moved aside.
    #>
    param([Parameter(Mandatory)][string]$Path)
    [void](Initialize-STClosedRoot -Path $Path -Security (New-STDirSecurity @(@($script:Sid.System, 'FullControl'), @($script:Sid.Administrators, 'FullControl'))))
    # A junction inside would make the recursive reset below rewrite the ACLs of whatever it points to
    # (System32...). Refuse instead.
    $inside = Find-STReparseInside $Path
    if ($inside) { throw "There is a junction or symbolic link inside $Path ($inside). Remove it (or the whole folder) and run again." }
    $sys = "*$($script:Sid.System)"; $adm = "*$($script:Sid.Administrators)"
    $out = & icacls.exe $Path /inheritance:r /grant:r "${sys}:(OI)(CI)F" "${adm}:(OI)(CI)F" 2>&1
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on ${Path}: $out" }
    # Drop any other explicit entry (e.g. from a folder somebody pre-created) and fix the owner.
    $acl = Get-Acl -LiteralPath $Path
    foreach ($ace in @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))) {
        if (@($script:Sid.System, $script:Sid.Administrators) -notcontains $ace.IdentityReference.Value) {
            [void]$acl.RemoveAccessRuleSpecific($ace)
        }
    }
    $acl.SetOwner([Security.Principal.SecurityIdentifier]$script:Sid.Administrators)
    Set-Acl -LiteralPath $Path -AclObject $acl
    # Children: inherit only from the root, owned by Administrators.
    if (Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue) {
        $null = & icacls.exe "$Path\*" /reset /T /C /L /Q 2>&1
        $null = & icacls.exe "$Path\*" /setowner $adm /T /C /L /Q 2>&1
    }
}

function Find-STReparseInside {
    <# First junction / symbolic link found anywhere below $Path (never descending into one), or $null. #>
    param([Parameter(Mandatory)][string]$Path, [int]$MaxEntries = 100000)
    $stack = New-Object Collections.Generic.Stack[string]; $stack.Push($Path); $n = 0
    while ($stack.Count) {
        $d = $stack.Pop()
        foreach ($e in [IO.Directory]::EnumerateFileSystemEntries($d)) {
            if (++$n -gt $MaxEntries) { return "more than $MaxEntries entries" }
            $a = [IO.File]::GetAttributes($e)
            if ($a -band [IO.FileAttributes]::ReparsePoint) { return $e }
            if ($a -band [IO.FileAttributes]::Directory) { $stack.Push($e) }
        }
    }
    return $null
}

#   Install folder layout (D42). Nobody but SYSTEM and Administrators can WRITE anywhere in it (code in
#   it runs as SYSTEM, so a user-writable file would be a privilege escalation). Reading is split:
#     root, app\, spycut.ico, user-reports\   Users read: code that is public anyway, the shortcut icon
#     status.json                             Users read: the light for the icon next to the clock, no names
#     data\ logs\ reports\ quarantine\        SYSTEM + Administrators only: config, every user's
#     recordings\                             activity, malware
#     user-reports\<SID>\                     that user read only: their own report copies
#   quarantine\ files keep their own protected ACL with Deny Everyone Execute.
$script:ClosedInstallDirs = @('data', 'logs', 'reports', 'quarantine', 'recordings')
$script:UsersSid = 'S-1-5-32-545'
$script:AclWriteMask = 0x2 -bor 0x4 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000

function New-STDirSecurity {
    <# Protected folder DACL: each @(sid, rights) applies to the folder, its subfolders and files. #>
    param([Parameter(Mandatory)][object[]]$Rules)
    $s = New-Object Security.AccessControl.DirectorySecurity
    $s.SetAccessRuleProtection($true, $false)
    foreach ($r in $Rules) {
        $s.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $r[0]),
            [Security.AccessControl.FileSystemRights]$r[1], [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
            [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)))
    }
    return $s
}

function New-STQuarantineFileSecurity {
    <# Same as SpyCut.Core QuarantineSecurity (DACL only): Deny Everyone Execute, SYSTEM + Administrators full control, protected. #>
    $s = New-Object Security.AccessControl.FileSecurity
    $s.SetAccessRuleProtection($true, $false)
    $s.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $script:Sid.Everyone), [Security.AccessControl.FileSystemRights]::ExecuteFile, [Security.AccessControl.AccessControlType]::Deny)))
    foreach ($sid in $script:Sid.System, $script:Sid.Administrators) {
        $s.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), [Security.AccessControl.FileSystemRights]::FullControl, [Security.AccessControl.AccessControlType]::Allow)))
    }
    return $s
}

function Initialize-STInstallRoot {
    <# Before install reads or writes anything in the install folder. Returns what was moved aside, or $null. #>
    param([string]$Path = (Get-STPaths).Root)
    return (Initialize-STClosedRoot -Path $Path -Security (New-STDirSecurity @(@($script:Sid.System, 'FullControl'), @($script:Sid.Administrators, 'FullControl'), @($script:UsersSid, 'ReadAndExecute'))))
}

function Set-STInstallAcl {
    <#
        Applies the install folder layout above, from scratch, and is safe to repeat (the watchdog
        repairs with it). Everything below the root goes back to inherited, except the closed folders themselves and quarantine\;
        every user-reports\<SID>\ and the quarantined files get their own
        ACLs again. A closed folder is closed first and never opened in between: only what is in it is reset. (The old repair reset the whole tree and stopped there, which wiped the icon's
        and the report folders' read access and the Deny Execute on quarantined files.)
        Refuses reparse points so a pre-created junction cannot redirect the recursive reset.
    #>
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
    if (Test-STReparseChain $Path) { throw "Install folder or one of its parents is a reparse point: $Path" }
    $inside = Find-STReparseInside $Path
    if ($inside) { throw "There is a junction or symbolic link inside $Path ($inside). Remove it (or the whole folder) and run again." }
    $sys = $script:Sid.System; $adm = $script:Sid.Administrators
    $out = & icacls.exe $Path /inheritance:r /grant:r "*${sys}:(OI)(CI)F" "*${adm}:(OI)(CI)F" "*$($script:UsersSid):(OI)(CI)RX" 2>&1
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on ${Path}: $out" }
    # Drop any other explicit entry (e.g. from a folder somebody pre-created) and fix the owner.
    $acl = Get-Acl -LiteralPath $Path
    foreach ($ace in @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))) {
        if (@($sys, $adm, $script:UsersSid) -notcontains $ace.IdentityReference.Value) { [void]$acl.RemoveAccessRuleSpecific($ace) }
    }
    $acl.SetOwner([Security.Principal.SecurityIdentifier]$adm)
    Set-Acl -LiteralPath $Path -AclObject $acl

    # The closed folders first, and only what is in them is reset: putting the folder itself back to inherited, even for a
    # moment, would let every user open the settings and reports (an open handle outlives the repair).
    $quarantine = Join-Path $Path 'quarantine'
    $closed = @($script:ClosedInstallDirs | ForEach-Object { Join-Path $Path $_ })
    foreach ($d in $closed) {
        $sec = New-STDirSecurity @(@($sys, 'FullControl'), @($adm, 'FullControl'))
        if ([IO.Directory]::Exists($d)) { [IO.Directory]::SetAccessControl($d, $sec) } else { [void][IO.Directory]::CreateDirectory($d, $sec) }
        if ([string]::Equals($d, $quarantine, [StringComparison]::OrdinalIgnoreCase)) { continue }
        if (@([IO.Directory]::GetFileSystemEntries($d)).Count) { $null = & icacls.exe (Join-Path $d '*') /reset /T /C /L /Q 2>&1 }
        $null = & icacls.exe $d /setowner "*$adm" /T /C /L /Q 2>&1
    }
    foreach ($c in @([IO.Directory]::GetFileSystemEntries($Path))) {
        if ($closed -contains $c) { continue }
        $null = & icacls.exe $c /reset /T /C /L /Q 2>&1
        $null = & icacls.exe $c /setowner "*$adm" /T /C /L /Q 2>&1
    }
    foreach ($f in @([IO.Directory]::GetFiles($quarantine))) {
        if ([IO.File]::GetAttributes($f) -band [IO.FileAttributes]::ReparsePoint) { continue }
        try { [IO.File]::SetAccessControl($f, (New-STQuarantineFileSecurity)) } catch { Write-STLog WARN "quarantine ACL not set on ${f}: $_" }
    }
    $ur = Join-Path $Path 'user-reports'
    if ([IO.Directory]::Exists($ur)) {
        foreach ($d in @([IO.Directory]::GetDirectories($ur))) {
            $sid = [IO.Path]::GetFileName($d)
            if ($sid -match '^S-1-(5-21|12-1)(-\d+)+$') { [IO.Directory]::SetAccessControl($d, (New-STUserReportSecurity $sid)) }
        }
    }
}

function New-STUserReportSecurity {
    param([Parameter(Mandatory)][string]$Sid)
    return (New-STDirSecurity @(@($script:Sid.System, 'FullControl'), @($script:Sid.Administrators, 'FullControl'), @($Sid, 'ReadAndExecute')))
}

function Get-STAclProblems {
    <#
        How one item's ACL differs from what it should be: only SYSTEM / Administrators, plus read-only
        access for $ReadSids. $Protected: must not inherit (folders with their own ACL); otherwise it
        must inherit everything and hold no explicit entry. Danger = someone else could change it
        (write, delete, permissions, owner) or a closed item lost its protection; an extra read-only
        entry (e.g. Explorer's "Continue" button) is a problem, not a danger.
    #>
    param([Parameter(Mandatory)][string]$Path, [string[]]$ReadSids = @(), [switch]$Protected)
    $out = @()
    try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop } catch { return @([pscustomobject]@{ Path = $Path; Problem = "ACL unreadable: $_"; Danger = $true }) }
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($script:PrivilegedSids -notcontains $owner) { $out += [pscustomobject]@{ Path = $Path; Problem = "owner $owner"; Danger = $true } }
    if ($Protected -and -not $acl.AreAccessRulesProtected) { $out += [pscustomobject]@{ Path = $Path; Problem = 'inherits permissions'; Danger = $true } }
    if (-not $Protected -and $acl.AreAccessRulesProtected) { $out += [pscustomobject]@{ Path = $Path; Problem = 'does not inherit permissions'; Danger = $true } }
    foreach ($ace in @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))) {
        $sid = $ace.IdentityReference.Value
        $write = (([int]$ace.FileSystemRights) -band $script:AclWriteMask) -ne 0
        if (-not $Protected) {      # inherited entries are checked on the folder they come from
            if (-not $ace.IsInherited) { $out += [pscustomobject]@{ Path = $Path; Problem = "explicit entry for $sid"; Danger = ($write -and $ace.AccessControlType -eq 'Allow' -and $script:PrivilegedSids -notcontains $sid) } }
            continue
        }
        if ($ace.AccessControlType -ne 'Allow') { $out += [pscustomobject]@{ Path = $Path; Problem = "deny entry for $sid"; Danger = ($script:PrivilegedSids -contains $sid) }; continue }
        if (@($script:Sid.System, $script:Sid.Administrators) -contains $sid) { continue }
        if ($write) { $out += [pscustomobject]@{ Path = $Path; Problem = "$sid can change it"; Danger = $true }; continue }
        if ($ReadSids -notcontains $sid) { $out += [pscustomobject]@{ Path = $Path; Problem = "$sid can read it"; Danger = $false } }
    }
    return $out
}

function Get-STInstallAclProblems {
    <# Every difference from the layout Set-STInstallAcl applies (empty = all as it should be). #>
    param([Parameter(Mandatory)][string]$Path)
    $out = @()
    $out += Get-STAclProblems -Path $Path -ReadSids $script:UsersSid -Protected
    $closed = @($script:ClosedInstallDirs | ForEach-Object { Join-Path $Path $_ })
    $ur = Join-Path $Path 'user-reports'
    foreach ($d in $closed) {
        if ([IO.Directory]::Exists($d)) { $out += Get-STAclProblems -Path $d -Protected }
        else { $out += [pscustomobject]@{ Path = $d; Problem = 'missing'; Danger = $false } }
    }
    $q = Join-Path $Path 'quarantine'
    if ([IO.Directory]::Exists($q)) {
        foreach ($f in @([IO.Directory]::GetFiles($q))) {
            $acl = Get-Acl -LiteralPath $f
            $deny = @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object {
                $_.AccessControlType -eq 'Deny' -and $_.IdentityReference.Value -eq $script:Sid.Everyone -and ([int]$_.FileSystemRights -band [int][Security.AccessControl.FileSystemRights]::ExecuteFile) })
            if (-not $deny.Count) { $out += [pscustomobject]@{ Path = $f; Problem = 'quarantined file can be executed'; Danger = $true } }
            else { $out += Get-STAclProblems -Path $f -Protected | Where-Object { $_.Problem -notlike 'deny entry for S-1-1-0' } }
        }
    }
    # Everything else (app\, the icon, user-reports\ and the SID folders below it) one level at a time.
    $stack = New-Object Collections.Generic.Stack[string]; $stack.Push($Path)
    while ($stack.Count) {
        $dir = $stack.Pop()
        foreach ($e in @([IO.Directory]::GetFileSystemEntries($dir))) {
            if ($closed -contains $e) { continue }
            $isDir = [IO.Directory]::Exists($e)
            if ([string]::Equals([IO.Path]::GetDirectoryName($e), $ur, [StringComparison]::OrdinalIgnoreCase) -and $isDir) {
                $sid = [IO.Path]::GetFileName($e)
                $out += Get-STAclProblems -Path $e -ReadSids $sid -Protected
            } else {
                $out += Get-STAclProblems -Path $e
            }
            if ($isDir -and -not ([IO.File]::GetAttributes($e) -band [IO.FileAttributes]::ReparsePoint)) { $stack.Push($e) }
        }
    }
    return $out
}

function Get-STUserReportDir {
    <# %ProgramData%\SpyCut\user-reports\<SID>: one user's report copies. Only real user SIDs. #>
    param([Parameter(Mandatory)][string]$Sid)
    if ($Sid -notmatch '^S-1-(5-21|12-1)(-\d+)+$') { throw "not a user account SID: $Sid" }
    return (Join-Path (Get-STPaths).UserReports $Sid)
}

function Initialize-STUserReportDir {
    <#
        Creates (or resets) one user's report folder inside the install folder: SYSTEM and
        Administrators full control, that user read only, inheritance removed (D41, D42). The user
        opens it through the "SpyCut reports" Desktop shortcut. Only SpyCut writes there, as SYSTEM,
        so no user-made link or junction can redirect those writes.
    #>
    param([Parameter(Mandatory)][string]$Sid)
    $paths = Get-STPaths
    $dir = Get-STUserReportDir $Sid
    Assert-STRuntimePath (Join-Path $dir 'x')
    foreach ($d in $paths.UserReports, $dir) {
        if (-not [IO.Directory]::Exists($d)) { [void][IO.Directory]::CreateDirectory($d) }
        if (Test-STReparseChain $d) { throw "refusing a junction or symbolic link: $d" }
    }
    [IO.Directory]::SetAccessControl($dir, (New-STUserReportSecurity $Sid))
    return $dir
}

# ------------------------------------------------------------------ C# core
function Invoke-STWithClosedTemp {
    <#
        Runs $Script (it starts the C# compiler) with a temp folder that only administrators can write to. The compiler
        puts the program it builds into %TEMP% and loads it from there; for an elevated window that is the user's own
        folder, where any program of theirs could swap the file. (A patched .NET 4.8 guards against this by itself, an
        older one does not.) Not elevated there is nothing to gain: it just runs.
    #>
    param([Parameter(Mandatory)][scriptblock]$Script)
    if (-not (Test-STAdmin)) { return (& $Script) }
    $closed = Join-Path (Get-STMachineFolders).SystemRoot "Temp\SpyCut-$([guid]::NewGuid().ToString('N'))"
    [void](Initialize-STClosedRoot -Path $closed -Security (New-STDirSecurity @(@($script:Sid.System, 'FullControl'), @($script:Sid.Administrators, 'FullControl'))))
    $old = $env:TEMP, $env:TMP
    try { $env:TEMP = $env:TMP = $closed; return (& $Script) }
    finally {
        $env:TEMP, $env:TMP = $old
        try { [IO.Directory]::Delete($closed, $true) } catch { Write-Verbose "temp folder not deleted: $_" }
    }
}

function Get-STCoreSourceFiles {
    param([string]$SourceDir = (Join-Path $script:SourceDir 'Core'))
    return @(Get-ChildItem -LiteralPath $SourceDir -Filter '*.cs' | Sort-Object Name | ForEach-Object { $_.FullName })
}

function New-STCoreAssembly {
    <#
        Compiles src\Core\*.cs once into a DLL (install / upgrade only). Runs the compiler in a
        child Windows PowerShell so the current session does not lock or pre-load the types.
        Returns the SHA-256 of the produced DLL.
    #>
    param([Parameter(Mandatory)][string]$OutputAssembly, [string]$SourceDir = (Join-Path $script:SourceDir 'Core'))
    $dir = Split-Path -Parent $OutputAssembly
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $builder = Join-Path $script:SourceDir 'Build-Core.ps1'
    $ps = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
    $out = Invoke-STWithClosedTemp { & $ps -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $builder -SourceDir $SourceDir -OutputAssembly $OutputAssembly 2>&1 }
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $OutputAssembly)) { throw "Core build failed: $out" }
    return (Get-FileHash -LiteralPath $OutputAssembly -Algorithm SHA256).Hash
}

function Import-STCore {
    <#
        Loads the core types. With -DllPath: verifies the expected SHA-256 (if given) and loads the
        compiled DLL. Without: compiles in memory (development, tests, dry runs).
    #>
    param([string]$DllPath, [string]$ExpectedSha256)
    if ('SpyCut.Core.Pump' -as [type]) { return }
    if ($DllPath) {
        if (-not (Test-Path -LiteralPath $DllPath)) { throw "Core DLL missing: $DllPath" }
        if ($ExpectedSha256) {
            $h = (Get-FileHash -LiteralPath $DllPath -Algorithm SHA256).Hash
            if ($h -ne $ExpectedSha256) { throw "Core DLL hash mismatch (expected $ExpectedSha256, got $h)" }
        }
        [void][Reflection.Assembly]::LoadFrom($DllPath)
        return
    }
    Invoke-STWithClosedTemp { Add-Type -Path (Get-STCoreSourceFiles) -ReferencedAssemblies System.Core }
}

Export-ModuleMember -Function *-ST*
