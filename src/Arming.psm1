#Requires -Version 5.1
<#
    SpyCut - everything that changes system configuration, each with an exact undo:
      * audit SACLs on target files/folders (only our own ACE is ever added or removed)
      * the "File System" audit subcategory (by GUID, so it works on localized Windows)
      * the Security log maximum size (only with the user's consent)
      * the scheduled tasks (Task Scheduler COM, XML-escaped definitions)
#>
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking

# Audit subcategory GUIDs (stable across languages; verify with: auditpol /list /subcategory:* /v)
$script:AuditGuid = @{
    FileSystem      = '{0CCE921D-69AE-11D9-BED3-505054503030}'
    ProcessCreation = '{0CCE922B-69AE-11D9-BED3-505054503030}'
}
$script:TaskFolder = 'SpyCut'

# ------------------------------------------------------------------ SACLs
function New-STAuditRule {
    <#
        Audit ReadData (0x1) successes by Everyone.
          none  : the object itself (files)
          files : direct child files only, never the folder itself (OI | NP | IO)
          all   : files at any depth, never folders               (OI | IO)
    #>
    param([Parameter(Mandatory)][ValidateSet('none', 'files', 'all')][string]$Inherit)
    $sid = New-Object Security.Principal.SecurityIdentifier (Get-STSid Everyone)
    $IF = [Security.AccessControl.InheritanceFlags]; $PF = [Security.AccessControl.PropagationFlags]
    switch ($Inherit) {
        'none'  { $i = $IF::None;          $p = $PF::None }
        'files' { $i = $IF::ObjectInherit; $p = $PF::NoPropagateInherit -bor $PF::InheritOnly }
        'all'   { $i = $IF::ObjectInherit; $p = $PF::InheritOnly }
    }
    return New-Object Security.AccessControl.FileSystemAuditRule($sid, [Security.AccessControl.FileSystemRights]::ReadData, $i, $p, [Security.AccessControl.AuditFlags]::Success)
}

function Test-STRuleInSecurity {
    param([Parameter(Mandatory)]$Security, [Parameter(Mandatory)]$Rule)
    foreach ($r in $Security.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier])) {
        if ($r.IdentityReference.Value -ne $Rule.IdentityReference.Value) { continue }
        if (([int]$r.FileSystemRights -band 1) -eq 0) { continue }
        if ($r.InheritanceFlags -ne $Rule.InheritanceFlags -or $r.PropagationFlags -ne $Rule.PropagationFlags) { continue }
        if (-not ($r.AuditFlags -band [Security.AccessControl.AuditFlags]::Success)) { continue }
        return $true
    }
    return $false
}

function Get-STTargetSecurity {
    param([string]$Path, [string]$Kind)
    $sections = [Security.AccessControl.AccessControlSections]::Audit
    if ($Kind -eq 'dir') { return [IO.Directory]::GetAccessControl($Path, $sections) }
    return [IO.File]::GetAccessControl($Path, $sections)
}

function Set-STTargetSecurity {
    param([string]$Path, [string]$Kind, $Security)
    if ($Kind -eq 'dir') { [IO.Directory]::SetAccessControl($Path, $Security) } else { [IO.File]::SetAccessControl($Path, $Security) }
}

function Enable-STSecurityPrivilege {
    Import-STCore
    if (-not [SpyCut.Core.Privileges]::Enable('SeSecurityPrivilege')) {
        throw 'Could not enable SeSecurityPrivilege (needed to write audit SACLs). Run elevated.'
    }
}

function Test-STTargetSacl {
    <# $true / $false, or $null when the path no longer exists. #>
    param([Parameter(Mandatory)]$Target)
    $exists = if ($Target.kind -eq 'dir') { [IO.Directory]::Exists($Target.path) } else { [IO.File]::Exists($Target.path) }
    if (-not $exists) { return $null }
    $sec = Get-STTargetSecurity $Target.path $Target.kind
    return (Test-STRuleInSecurity -Security $sec -Rule (New-STAuditRule $Target.inherit))
}

function Set-STTargetSacl {
    <#
        Adds our audit ACE. Returns a record for state.json; preexisting = the identical ACE was
        already there (then uninstall must leave it alone).
    #>
    param([Parameter(Mandatory)]$Target)
    $rec = [ordered]@{ path = $Target.path; kind = $Target.kind; inherit = $Target.inherit; preexisting = $false; ok = $false; error = $null }
    try {
        if (Test-STReparseChain $Target.path) { throw 'path is behind a junction/symlink' }
        $exists = if ($Target.kind -eq 'dir') { [IO.Directory]::Exists($Target.path) } else { [IO.File]::Exists($Target.path) }
        if (-not $exists) { throw 'path does not exist' }
        $rule = New-STAuditRule $Target.inherit
        $sec = Get-STTargetSecurity $Target.path $Target.kind
        if (Test-STRuleInSecurity -Security $sec -Rule $rule) { $rec.preexisting = $true; $rec.ok = $true; return [pscustomobject]$rec }
        $sec.AddAuditRule($rule)
        Set-STTargetSecurity $Target.path $Target.kind $sec
        $rec.ok = $true
    } catch { $rec.error = $_.Exception.Message }
    return [pscustomobject]$rec
}

function Remove-STTargetSacl {
    param([Parameter(Mandatory)]$Target)
    $exists = if ($Target.kind -eq 'dir') { [IO.Directory]::Exists($Target.path) } else { [IO.File]::Exists($Target.path) }
    if (-not $exists) { return $true }
    $rule = New-STAuditRule $Target.inherit
    $sec = Get-STTargetSecurity $Target.path $Target.kind
    if (-not (Test-STRuleInSecurity -Security $sec -Rule $rule)) { return $true }
    $sec.RemoveAuditRuleSpecific($rule)
    Set-STTargetSecurity $Target.path $Target.kind $sec
    return $true
}

function Get-STDesiredTargets {
    <# All targets of app instances that discovery marked ready. #>
    param([Parameter(Mandatory)]$Config)
    $out = @()
    foreach ($a in @($Config.discovery.apps)) {
        if ($a.status -ne 'ready') { continue }
        foreach ($t in @($a.targets)) {
            $out += [pscustomobject]@{ path = $t.path; kind = $t.kind; inherit = $t.inherit; app = "$($a.id)|$($a.user)" }
        }
    }
    return , $out
}

function Sync-STSacls {
    <#
        Makes the system match the config: arms new targets, re-arms lost SACLs (counting losses
        per path), disarms targets that disappeared from the config. Returns the new 'armed' list
        and statistics. $Armed is the previous state.armed list. -Recovered: that list was lost once, so an
        entry identical to ours that is not on it is ours (and uninstall removes it), not one from before us.
    #>
    param([Parameter(Mandatory)]$Config, [object[]]$Armed = @(), [hashtable]$Losses = @{}, [bool]$Recovered)
    Enable-STSecurityPrivilege
    $prev = @{}; foreach ($a in @($Armed)) { if ($a) { $prev["$($a.path)|$($a.inherit)".ToLowerInvariant()] = $a } }
    $want = Get-STDesiredTargets $Config
    $new = New-Object System.Collections.Generic.List[object]
    $stats = [ordered]@{ armed = 0; rearmed = 0; already = 0; failed = 0; removed = 0; errors = @() }
    $seen = @{}
    foreach ($t in $want) {
        $k = "$($t.path)|$($t.inherit)".ToLowerInvariant()
        if ($seen.ContainsKey($k)) { continue }; $seen[$k] = 1
        $had = $prev[$k]
        $present = Test-STTargetSacl $t
        if ($present -eq $true) {
            $stats.already++
            $new.Add([pscustomobject]@{ path = $t.path; kind = $t.kind; inherit = $t.inherit; app = $t.app
                     preexisting = $(if ($had) { [bool]$had.preexisting } else { -not $Recovered }) })
            continue
        }
        $r = Set-STTargetSacl $t
        if (-not $r.ok) { $stats.failed++; $stats.errors += "$($t.path): $($r.error)"; continue }
        if ($had) { $stats.rearmed++; $Losses[$t.path] = 1 + [int]$(if ($Losses.ContainsKey($t.path)) { $Losses[$t.path] } else { 0 }) }
        else { $stats.armed++ }
        $new.Add([pscustomobject]@{ path = $t.path; kind = $t.kind; inherit = $t.inherit; app = $t.app
                 preexisting = $(if ($had) { [bool]$had.preexisting } else { $r.preexisting }) })
    }
    foreach ($k in $prev.Keys) {
        if ($seen.ContainsKey($k)) { continue }
        $a = $prev[$k]
        if (-not $a.preexisting) { try { [void](Remove-STTargetSacl $a); $stats.removed++ } catch { $stats.errors += "$($a.path): $_" } }
    }
    [pscustomobject]@{ Armed = $new.ToArray(); Stats = [pscustomobject]$stats; Losses = $Losses }
}

function Clear-STSacls {
    <# Removes our ACE from every armed target (never one that was there before us). #>
    param([object[]]$Armed = @())
    Enable-STSecurityPrivilege
    $n = 0; $errs = @()
    foreach ($a in @($Armed)) {
        if (-not $a -or $a.preexisting) { continue }
        try { [void](Remove-STTargetSacl $a); $n++ } catch { $errs += "$($a.path): $_" }
    }
    [pscustomobject]@{ Removed = $n; Errors = $errs }
}

# ------------------------------------------------------------------ audit policy
function ConvertFrom-STAuditpolCsv {
    <#
        Parses 'auditpol /get /subcategory:{GUID} /r'. Column headers are localized, so the GUID is
        located by pattern and the numeric 'Setting Value' (last column) is used:
        0 = none, 1 = success, 2 = failure, 3 = both.
    #>
    param([string[]]$Lines, [Parameter(Mandatory)][string]$Guid)
    $bare = [regex]::Escape($Guid.Trim('{', '}'))
    foreach ($raw in $Lines) {
        $l = ([string]$raw).Replace([string][char]0, '')        # UTF-16 output read as single-byte text
        if ($l -notmatch $bare) { continue }
        # The numeric 'Setting Value' is the last column; tolerate trailing empty / quoted columns.
        $cols = @($l.TrimEnd() -split ',' | ForEach-Object { $_.Trim().Trim('"') })
        for ($i = $cols.Count - 1; $i -ge 0; $i--) {
            if ($cols[$i] -eq '') { continue }
            $v = 0
            if ([int]::TryParse($cols[$i], [ref]$v) -and $v -ge 0 -and $v -le 3) { return $v }
            break
        }
    }
    return $null
}

function Get-STAuditSetting {
    <#
        0-3 for the subcategory. Uses the Win32 audit API when the C# core is loaded (no text to
        parse); falls back to auditpol.exe. Throws (with the raw auditpol output) if neither works.
    #>
    param([Parameter(Mandatory)][string]$Guid)
    $apiErr = $null
    if ('SpyCut.Core.AuditPolicy' -as [type]) {
        $v = [SpyCut.Core.AuditPolicy]::Query([guid]$Guid)
        if ($v -ge 0) { return $v }
        $apiErr = "AuditQuerySystemPolicy error $(-$v)"
    }
    $out = & auditpol.exe /get "/subcategory:$Guid" /r 2>&1
    if ($LASTEXITCODE -ne 0) { throw "auditpol /get failed: $out$(if ($apiErr) { " ($apiErr)" })" }
    $lines = @($out | ForEach-Object { "$_" })
    $v = ConvertFrom-STAuditpolCsv -Lines $lines -Guid $Guid
    if ($null -eq $v) {
        $txt = ($lines -join ' | ').Replace([string][char]0, '')
        if ($txt.Length -gt 400) { $txt = $txt.Substring(0, 400) }
        throw "Could not read audit subcategory $Guid$(if ($apiErr) { " ($apiErr)" }); auditpol said: $txt"
    }
    return $v
}

function Set-STAuditSetting {
    param([Parameter(Mandatory)][string]$Guid, [Parameter(Mandatory)][ValidateRange(0, 3)][int]$Value)
    if ('SpyCut.Core.AuditPolicy' -as [type]) {
        $e = [SpyCut.Core.AuditPolicy]::Set([guid]$Guid, $Value)
        if ($e -eq 0) { return }
        Write-STLog WARN "AuditSetSystemPolicy error $e for $Guid; falling back to auditpol.exe"
    }
    $s = if ($Value -band 1) { 'enable' } else { 'disable' }
    $f = if ($Value -band 2) { 'enable' } else { 'disable' }
    $out = & auditpol.exe /set "/subcategory:$Guid" "/success:$s" "/failure:$f" 2>&1
    if ($LASTEXITCODE -ne 0) { throw "auditpol /set failed: $out" }
}

$script:CmdLineKey = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$script:CmdLineValue = 'ProcessCreationIncludeCmdLine_Enabled'

function Get-STCmdLineLogging {
    <# The ProcessCreationIncludeCmdLine_Enabled value, or $null when it is not set. #>
    $v = Get-ItemProperty -LiteralPath $script:CmdLineKey -Name $script:CmdLineValue -ErrorAction SilentlyContinue
    if ($v) { return [int]$v.($script:CmdLineValue) }
    return $null
}

function Set-STCmdLineLogging {
    param($Value)
    if ($null -eq $Value) { Remove-ItemProperty -LiteralPath $script:CmdLineKey -Name $script:CmdLineValue -ErrorAction SilentlyContinue; return }
    if (-not (Test-Path -LiteralPath $script:CmdLineKey)) { New-Item -Path $script:CmdLineKey -Force | Out-Null }
    Set-ItemProperty -LiteralPath $script:CmdLineKey -Name $script:CmdLineValue -Value ([int]$Value) -Type DWord
}

function Enable-STAuditPolicy {
    <#
        Turns on File System and Process Creation success auditing (by GUID) and command-line logging
        for process creation (4688 needs it for the PID map, enrichment and the relaunch hotlist).
        Returns what to restore on uninstall.
    #>
    $prev = Get-STAuditSetting $script:AuditGuid.FileSystem
    if ($null -eq $prev) { throw 'Could not read the File System audit setting.' }
    if (-not ($prev -band 1)) { Set-STAuditSetting $script:AuditGuid.FileSystem ($prev -bor 1) }
    $pc = Get-STAuditSetting $script:AuditGuid.ProcessCreation
    if ($null -eq $pc) { throw 'Could not read the Process Creation audit setting.' }
    if (-not ($pc -band 1)) { Set-STAuditSetting $script:AuditGuid.ProcessCreation ($pc -bor 1) }
    $cl = Get-STCmdLineLogging
    if ($cl -ne 1) { Set-STCmdLineLogging 1 }
    # Make sure subcategory settings are not overridden by legacy category policy.
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $old = (Get-ItemProperty -LiteralPath $lsa -Name SCENoApplyLegacyAuditPolicy -ErrorAction SilentlyContinue)
    $oldVal = if ($old) { [int]$old.SCENoApplyLegacyAuditPolicy } else { $null }
    if ($oldVal -ne 1) { Set-ItemProperty -LiteralPath $lsa -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord }
    [pscustomobject]@{ fileSystemPrevious = $prev; scenoapplyPrevious = $oldVal; processCreationPrevious = $pc; cmdLinePrevious = $cl }
}

function Merge-STAuditPolicyRecord {
    <#
        Keeps the values recorded at the FIRST install (what the user had) and only adds fields that an
        older install did not record yet (upgrade from a version without Process Creation auditing).
    #>
    param($Existing, [Parameter(Mandatory)]$Current)
    if (-not $Existing) { return $Current }
    foreach ($p in $Current.PSObject.Properties) {
        if (-not $Existing.PSObject.Properties[$p.Name]) { $Existing | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value }
    }
    return $Existing
}

function Get-STAuditStatus {
    $fs = Get-STAuditSetting $script:AuditGuid.FileSystem
    $pc = Get-STAuditSetting $script:AuditGuid.ProcessCreation
    [pscustomobject]@{
        FileSystem      = ($null -ne $fs -and ($fs -band 1))
        ProcessCreation = ($null -ne $pc -and ($pc -band 1))
        CommandLine     = ((Get-STCmdLineLogging) -eq 1)
    }
}

function Test-STAuditPolicy {
    $s = Get-STAuditStatus
    return ($s.FileSystem -and $s.ProcessCreation -and $s.CommandLine)
}

function Restore-STAuditPolicy {
    param([Parameter(Mandatory)]$Saved)
    if ($null -ne $Saved.fileSystemPrevious) { Set-STAuditSetting $script:AuditGuid.FileSystem ([int]$Saved.fileSystemPrevious) }
    if ($Saved.PSObject.Properties['processCreationPrevious'] -and $null -ne $Saved.processCreationPrevious) {
        Set-STAuditSetting $script:AuditGuid.ProcessCreation ([int]$Saved.processCreationPrevious)
    }
    if ($Saved.PSObject.Properties['cmdLinePrevious']) { Set-STCmdLineLogging $Saved.cmdLinePrevious }
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    if ($null -eq $Saved.scenoapplyPrevious) { Remove-ItemProperty -LiteralPath $lsa -Name SCENoApplyLegacyAuditPolicy -ErrorAction SilentlyContinue }
    elseif ([int]$Saved.scenoapplyPrevious -ne 1) { Set-ItemProperty -LiteralPath $lsa -Name SCENoApplyLegacyAuditPolicy -Value ([int]$Saved.scenoapplyPrevious) -Type DWord }
}

function Get-STAuditGuid { param([string]$Name) $script:AuditGuid[$Name] }

# ------------------------------------------------------------------ Security log size
function Get-STSecurityLogMaxBytes {
    $c = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration 'Security'
    try { return [int64]$c.MaximumSizeInBytes } finally { $c.Dispose() }
}

function Set-STSecurityLogMaxBytes {
    param([Parameter(Mandatory)][int64]$Bytes)
    $c = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration 'Security'
    try { $c.MaximumSizeInBytes = $Bytes; $c.SaveChanges() } finally { $c.Dispose() }
}

# ------------------------------------------------------------------ scheduled tasks
function ConvertTo-STXmlText([string]$s) { return [Security.SecurityElement]::Escape($s) }

function New-STTaskXml {
    <#
        Task definition for a SYSTEM task running a PowerShell script. Every value inserted into
        the XML is escaped. Triggers: Boot | Watchdog | Rediscover.
    #>
    param(
        [Parameter(Mandatory)][string]$ScriptPath,
        [Parameter(Mandatory)][ValidateSet('Watcher', 'Watchdog', 'Rediscover')][string]$Kind,
        [string]$Description = 'SpyCut'
    )
    $ps = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
    if ($ScriptPath.Contains('"')) { throw 'Script path must not contain quotes.' }
    $arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$ScriptPath`""
    switch ($Kind) {
        'Watcher' {
            $triggers = '<BootTrigger><Enabled>true</Enabled></BootTrigger>'
            $limit = 'PT0S'
            $restart = '<RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>'
        }
        'Watchdog' {
            $triggers = '<TimeTrigger><Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>' +
                        '<StartBoundary>2020-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger>' +
                        '<BootTrigger><Enabled>true</Enabled><Delay>PT2M</Delay></BootTrigger>'
            $limit = 'PT10M'; $restart = ''
        }
        'Rediscover' {
            $triggers = '<LogonTrigger><Enabled>true</Enabled><Delay>PT2M</Delay></LogonTrigger>' +
                        '<CalendarTrigger><StartBoundary>2020-01-01T03:30:00</StartBoundary><Enabled>true</Enabled>' +
                        '<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>'
            $limit = 'PT30M'; $restart = ''
        }
    }
@"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>SpyCut</Author><Description>$(ConvertTo-STXmlText $Description)</Description></RegistrationInfo>
  <Triggers>$triggers</Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>$limit</ExecutionTimeLimit>
    <Priority>4</Priority>
    $restart
  </Settings>
  <Actions Context="Author"><Exec><Command>$(ConvertTo-STXmlText $ps)</Command><Arguments>$(ConvertTo-STXmlText $arguments)</Arguments></Exec></Actions>
</Task>
"@
}

function Get-STTaskService {
    $svc = New-Object -ComObject Schedule.Service
    $svc.Connect()
    return $svc
}

function Get-STTaskFolder {
    param([switch]$Create)
    $svc = Get-STTaskService
    $root = $svc.GetFolder('\')
    try { return $root.GetFolder($script:TaskFolder) } catch {
        if (-not $Create) { return $null }
        return $root.CreateFolder($script:TaskFolder, $null)
    }
}

function Register-STTask {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Xml)
    $folder = Get-STTaskFolder -Create
    # 6 = TASK_CREATE_OR_UPDATE, 5 = TASK_LOGON_SERVICE_ACCOUNT
    [void]$folder.RegisterTask($Name, $Xml, 6, 'S-1-5-18', $null, 5)
}

function Get-STTask {
    param([Parameter(Mandatory)][string]$Name)
    $f = Get-STTaskFolder
    if (-not $f) { return $null }
    try { return $f.GetTask($Name) } catch { return $null }
}

function Start-STTask {
    param([Parameter(Mandatory)][string]$Name)
    $t = Get-STTask $Name
    if ($t) { [void]$t.Run($null) }
}

function Stop-STTask {
    param([Parameter(Mandatory)][string]$Name)
    $t = Get-STTask $Name
    if ($t -and $t.State -eq 4) { $t.Stop(0) }    # 4 = running
}

function Unregister-STTasks {
    $f = Get-STTaskFolder
    if (-not $f) { return }
    foreach ($t in @($f.GetTasks(1))) {
        try { if ($t.State -eq 4) { $t.Stop(0) } } catch { }
        $f.DeleteTask($t.Name, 0)
    }
    $svc = Get-STTaskService
    try { $svc.GetFolder('\').DeleteFolder($script:TaskFolder, 0) } catch { }
}

function Register-STTasks {
    <# Watcher (boot, restart on failure), Watchdog (every 5 min), Rediscover (logon + daily). #>
    param([Parameter(Mandatory)][string]$AppDir)
    Register-STTask 'Watcher'    (New-STTaskXml -Kind Watcher    -ScriptPath (Join-Path $AppDir 'src\Watcher.ps1')  -Description 'SpyCut: watches credential-store access (Security events 4663 and 4688) and responds.')
    Register-STTask 'Watchdog'   (New-STTaskXml -Kind Watchdog   -ScriptPath (Join-Path $AppDir 'src\Watchdog.ps1') -Description 'SpyCut: keeps the watcher, audit policy and SACLs in place.')
    Register-STTask 'Rediscover' (New-STTaskXml -Kind Rediscover -ScriptPath (Join-Path $AppDir 'rediscover.ps1')   -Description 'SpyCut: re-runs app discovery and re-arms SACLs.')
}

Export-ModuleMember -Function New-STAuditRule, Test-STRuleInSecurity, Test-STTargetSacl, Set-STTargetSacl, Remove-STTargetSacl,
    Get-STDesiredTargets, Sync-STSacls, Clear-STSacls, Enable-STSecurityPrivilege,
    ConvertFrom-STAuditpolCsv, Get-STAuditSetting, Set-STAuditSetting, Enable-STAuditPolicy, Test-STAuditPolicy, Restore-STAuditPolicy, Get-STAuditGuid,
    Get-STAuditStatus, Merge-STAuditPolicyRecord, Get-STCmdLineLogging, Set-STCmdLineLogging,
    Get-STSecurityLogMaxBytes, Set-STSecurityLogMaxBytes,
    New-STTaskXml, Register-STTask, Register-STTasks, Get-STTask, Start-STTask, Stop-STTask, Unregister-STTasks, Get-STTaskFolder
