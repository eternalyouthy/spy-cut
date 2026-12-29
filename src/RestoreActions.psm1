#Requires -Version 5.1
<#
    SpyCut - what the Restore window does (D58). Nothing here shows anything: RestoreWindow.psm1 asks the user and calls
    these functions, on its own thread or in its background runspace.

    Facts about a program come from the file as it is now, never from the report. Everything read from reports,
    state.json and learning.json is untrusted: compared and handed on, never executed.
#>
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
foreach ($m in 'Common', 'Discovery', 'Lockdown', 'Quarantine', 'Response', 'Restore', 'Learning', 'SelfDefense', 'Tray') { Import-Module (Join-Path $PSScriptRoot "$m.psm1") -DisableNameChecking }

function Get-Prop($o, [string]$n, $d = $null) { if ($null -ne $o -and $o -isnot [string] -and $o.PSObject.Properties[$n]) { return $o.$n }; return $d }

function Initialize-STRestoreActions {
    <# Outputs of this process: the SpyCut log and the Application log. No Desktop copies, no message boxes. #>
    param([string]$InstallRoot)
    if ($InstallRoot) { Set-STInstallRootOverride $InstallRoot }
    Enable-STFileLog
    Enable-STIncidentOutputs -EventLog
}

# ------------------------------------------------------------------ reading
function Get-STRestoreData {
    <# Everything the window shows, read now (ReadUtc: when). #>
    $now = [datetime]::UtcNow
    $paths = Get-STPaths
    $state = $null
    try { $state = Read-STJson $paths.State } catch { Write-STLog WARN "restore window: state.json unreadable: $_" }
    $active = Test-STLockdownActive $state
    $l = if ($active) { $state.lockdown } else { $null }
    $d = [pscustomobject][ordered]@{
        State = $state
        Alerts = @(Get-STAlertHistory)
        Quarantine = @(Get-STQuarantineList -State $state)
        LockActive = [bool](Test-STLockdownInPlace $state)      # also without a usable record
        Recorded = $active
        LockSince = [string](Get-Prop $l 'startedUtc')
        LockIds = @(Get-Prop $l 'incidents' @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
        Mode = ''; Version = ''; Learning = $null; Progress = $null; Sensors = $null
    }
    try { $d.Sensors = Read-STSensorStatus } catch { Write-STLog WARN "restore window: sensor status not read: $_" }
    try { $c = Read-STJson $paths.Config; $d.Mode = [string](Get-Prop $c 'mode'); $d.Version = [string](Get-Prop $c 'version') } catch { Write-STLog WARN "restore window: config.json unreadable: $_" }
    $d.Learning = Read-STLearning
    $d | Add-Member -NotePropertyName ReadUtc -NotePropertyValue $now
    if ($d.Learning) { $d.Progress = Get-STLearningProgress $d.Learning }
    return $d
}

function Get-STQuarantineFor {
    <# The record of the alert's own image first; another file of the same incident (e.g. its loader) only if there is none. #>
    param($Alert, [object[]]$Quarantine = @())
    if (-not $Alert) { return $null }
    $own = @($Quarantine | Where-Object { $_ -and $Alert.image -and [string]::Equals($_.originalPath, $Alert.image, [StringComparison]::OrdinalIgnoreCase) })
    if ($own.Count) { return $own[0] }
    return @($Quarantine | Where-Object { $_ -and $_.incidentId -eq $Alert.id }) | Select-Object -First 1
}

function Get-STQuarantineOthersFor {
    <# Other files the same incident quarantined (a killed loader / parent). #>
    param($Alert, $Primary, [object[]]$Quarantine = @())
    if (-not $Alert) { return @() }
    return @($Quarantine | Where-Object { $_ -and $_.incidentId -eq $Alert.id -and -not ($Primary -and [string]::Equals($_.originalPath, $Primary.originalPath, [StringComparison]::OrdinalIgnoreCase)) })
}

function Open-STReport {
    <# Opens the alert's report in Notepad; only a file in the install folder's reports directory. #>
    param($Alert)
    if (-not $Alert -or -not $Alert.txt -or -not (Test-STPathUnder $Alert.txt (Get-STPaths).Reports) -or -not [IO.File]::Exists($Alert.txt)) { return $false }
    Start-Process -FilePath (Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'notepad.exe') -ArgumentList "`"$($Alert.txt)`""
    return $true
}

# ------------------------------------------------------------------ links in "About"
function Get-STLinkAddress {
    <# The only addresses the window can open. Fixed here: never from a report, a setting or any other data. #>
    param([Parameter(Mandatory)][ValidateSet('Repo', 'Releases', 'Author')][string]$Page)
    return @{ Repo = 'https://github.com/eternalyouthy/spy-cut'; Releases = 'https://github.com/eternalyouthy/spy-cut/releases'; Author = 'https://github.com/eternalyouthy' }[$Page]
}

function Open-STLink {
    <#
        Shows one of these pages in the user's browser; SpyCut itself makes no connection. The window runs elevated and a
        browser started from here would be too, so the user's own desktop (Explorer) is asked to open the page. $false: there
        is no desktop to ask; the browser is then not started at all.
    #>
    param([Parameter(Mandatory)][ValidateSet('Repo', 'Releases', 'Author')][string]$Page)
    $shell = New-Object -ComObject Shell.Application
    try {
        $hwnd = 0
        $desk = $shell.Windows().FindWindowSW(0, 0, 8, [ref]$hwnd, 1)          # SWC_DESKTOP, SWFO_NEEDDISPATCH
        if (-not $desk) { return $false }
        [void]$desk.Document.Application.ShellExecute((Get-STLinkAddress $Page))
        return $true
    } finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
}

# ------------------------------------------------------------------ the look the user chose
function Get-STWindowThemePath { return (Join-Path (Get-STPaths).Data 'window.json') }

function Read-STWindowTheme {
    <# 'Dark' or 'Light'. No file, a damaged one or any other value: Dark. #>
    try { if ([string](Get-Prop (Read-STJson (Get-STWindowThemePath)) 'theme') -eq 'Light') { return 'Light' } } catch { }
    return 'Dark'
}

function Save-STWindowTheme {
    param([Parameter(Mandatory)][ValidateSet('Dark', 'Light')][string]$Theme)
    try { Save-STJson -InputObject ([pscustomobject]@{ theme = $Theme }) -Path (Get-STWindowThemePath) } catch { Write-STLog WARN "restore window: theme not saved: $($_.Exception.Message)" }
}

# ------------------------------------------------------------------ decisions
function Add-STWindowDecision {
    <# Report (TXT + JSON), state.json, SpyCut log and Application log. #>
    param([Parameter(Mandatory)][string]$Action, [string]$IncidentId, [string[]]$Details = @(), $State)
    $who = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $d = New-STRestoreDecision -Action $Action -IncidentId $IncidentId -Details $Details
    $ids = @($IncidentId)
    if ($Action -eq 'restore network') { $ids += @(Get-Prop (Get-Prop $State 'lockdown') 'incidents' @()) }
    foreach ($id in ($ids | Where-Object { $_ } | Select-Object -Unique)) {
        $err = Add-STReportDecision -IncidentId $id -Decision $d
        if ($err) { Write-STLog WARN "decision not added to report ${id}: $err" }
    }
    if ($Action -ne 'restore network') {          # Invoke-STNetworkRestore records its own decision in state.json
        $p = (Get-STPaths).State
        try { Invoke-STLocked { $s = Read-STJson $p; if ($s) { Add-STRestoreDecision -State $s -Decision $d; Save-STJson -InputObject $s -Path $p -Depth 12 } } } catch { Write-STLog WARN "decision not saved in state.json: $_" }
    }
    Write-STLog ALERT "restore window: $Action by $who$(if ($IncidentId) { " ($IncidentId)" }): $($Details -join '; ')"
    Write-STEventLogEntry -Id 1001 -Type Information -Message "SpyCut Restore: $Action by $who$(if ($IncidentId) { " ($IncidentId)" })`r`n$($Details -join "`r`n")"
}

function Invoke-STWindowRestore {
    <# "Restore network": Invoke-STNetworkRestore plus the decision. Returns { Done[]; Problems[] }. #>
    param([string]$IncidentId, [string[]]$Before = @(), $State)
    $r = Invoke-STNetworkRestore -IncidentId $IncidentId
    Add-STWindowDecision -Action 'restore network' -IncidentId $IncidentId -State $State -Details (@($Before) + @($r.Done) + @($r.Problems | ForEach-Object { "PROBLEM: $_" }))
    return $r
}

function Invoke-STKeepOffline {
    param([string]$IncidentId)
    Add-STWindowDecision -Action 'keep offline' -IncidentId $IncidentId -Details @('the user chose to keep the network off')
}

function Get-STFalsePositiveCase {
    <#
        What the user is asked before a program is trusted. The facts come from the file itself (in quarantine or in
        place), never from the report. Returns { Alert; Quarantine; Policy; Signer; Sha256; Apps; Scope }.
    #>
    param([Parameter(Mandatory)]$Alert, [object[]]$Quarantine = @())
    $q = Get-STQuarantineFor -Alert $Alert -Quarantine $Quarantine
    $probe = $Alert.image
    if ($q -and $q.inQuarantine) { $probe = $q.quarantinePath }
    $missing = -not (Test-STLocalPath ([string]$probe)) -or -not [IO.File]::Exists($probe)       # a program on a server is never opened, so it cannot be trusted either
    $status = 'Error'; $signer = $null; $uw = $true; $sha = ''; $tool = $false
    if (-not $missing) {
        try { $sha = (Get-FileHash -LiteralPath $probe -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }
        $tool = Test-STRunsAnything -Image $Alert.image -File $probe
        $sig = [SpyCut.Core.Authenticode]::Verify($probe); $status = [string]$sig.Status; $signer = $sig.SignerName
        if (-not ($q -and $q.inQuarantine)) { $uw = [SpyCut.Core.Acl]::IsUserWritable($probe) }      # in quarantine: as strict as for a user-writable folder (D24, D87)
    }
    # A browser started or used by Windows itself (Explorer, Task Scheduler): trusting that would trust every start.
    if ([string]$Alert.kind -like 'browser-*' -and [SpyCut.Core.Policy]::IsUnder([string]$Alert.image, [Environment]::GetFolderPath('Windows'))) { $tool = $true }
    # Trusted for the apps this alert was about; every app only if the alert names none.
    $apps = @($Alert.appIds)
    $scope = if ($apps.Count) { "the data listed in this alert's app(s) and nothing else: $((@($Alert.targets) | ForEach-Object { ConvertTo-STDisplayText $_ 120 } | Select-Object -First 5) -join '; ')" } else { 'the data of EVERY protected app' }
    $pol = Get-STFalsePositivePolicy -SigStatus $status -Signer $signer -UserWritable $uw -FileMissing $missing -RunsAnything $tool -Changed ([bool]($Alert.sha256 -and $sha -ne $Alert.sha256))
    # The script of a script host is in quarantine. The host is never trusted, but the user may have the script back.
    if ($tool -and $q -and -not [string]::Equals([string]$q.originalPath, [string]$Alert.image, [StringComparison]::OrdinalIgnoreCase)) {
        $pol = [pscustomobject][ordered]@{ Allowed = $true; NeedsConfirmation = $true; Method = 'file'; Reason = $null
            Warning = "SpyCut can put this script back, but cannot trust it: $([IO.Path]::GetFileName([string]$Alert.image)) runs any script it is given, a password stealer included. If the script reads your data again, SpyCut stops it again. Only continue if you wrote it or are certain where it comes from." }
    }
    return [pscustomobject]@{ Alert = $Alert; Quarantine = $q; Others = @(Get-STQuarantineOthersFor -Alert $Alert -Primary $q -Quarantine $Quarantine); Policy = $pol; Signer = $signer; Sha256 = $sha; Apps = $apps; Scope = $scope }
}

function Invoke-STFalsePositive {
    <#
        After the user confirmed: file back from quarantine, whitelist entry, network back on. If whitelisting fails, the
        file goes back to quarantine. Returns { Ok; Failed ('' | 'quarantine' | 'whitelist'); Why; Back; Notes[]; Problems[] }.
    #>
    param([Parameter(Mandatory)]$Case, $State)
    $a = $Case.Alert; $q = $Case.Quarantine
    $notes = New-Object Collections.Generic.List[string]
    $res = [pscustomobject]@{ Ok = $false; Failed = ''; Why = ''; Back = ''; Notes = @(); Problems = @() }
    if ($q) {
        $qr = Restore-STQuarantinedFile -Record $q.record
        foreach ($s in $qr.Steps) { $notes.Add("quarantine: $s") }
        foreach ($p in $qr.Problems) { $notes.Add("quarantine PROBLEM: $p") }
        if (-not $qr.Ok) {
            Add-STWindowDecision -Action 'false positive (failed)' -IncidentId $a.id -Details @($notes)
            $res.Failed = 'quarantine'; $res.Problems = @($qr.Problems); $res.Notes = @($notes)
            return $res
        }
    }
    if ($Case.PSObject.Properties['Policy'] -and $Case.Policy.Method -eq 'file') { $notes.Add('nothing was trusted: a script host runs whatever it is given') }
    else { try {
        $w = Add-STFalsePositiveWhitelist -Image $a.image -IncidentId $a.id -Name ([IO.Path]::GetFileName($a.image)) -Confirmed -ExpectedSha256 $Case.Sha256 -Apps $Case.Apps
        $notes.Add("whitelisted ($($w.Policy.Method)): $($a.image), signature $($w.Signature), for $(if ($w.Entry.PSObject.Properties['apps']) { @($w.Entry.apps) -join ', ' } else { 'every app' })")
    } catch {
        $res.Why = $_.Exception.Message
        $notes.Add("whitelist FAILED: $($res.Why)")
        if ($q) {
            # Not trusted after all: the file must not stay where it can be started again.
            try {
                $rq = Invoke-STQuarantine -Image $a.image -IncidentId $a.id
                if ($rq.status -in 'quarantined', 'locked') { Save-STResponseState -IncidentId $a.id -Quarantine @($rq) }
                $res.Back = "back to quarantine: $($rq.status)$(if ($rq.reason) { " ($($rq.reason))" })"
            } catch { $res.Back = "back to quarantine FAILED: $($_.Exception.Message)" }
            $notes.Add($res.Back)
        }
        Add-STWindowDecision -Action 'false positive (failed)' -IncidentId $a.id -Details @($notes)
        $res.Failed = 'whitelist'; $res.Notes = @($notes)
        return $res
    } }
    # The incident was a false positive: whatever else it quarantined (a parent killed with it) goes back too.
    # Only the alert's own program is whitelisted.
    foreach ($o in @($Case.Others)) {
        $or = Restore-STQuarantinedFile -Record $o.record
        if ($or.Ok) { $notes.Add("quarantine: also restored $($o.originalPath)") } else { foreach ($p in $or.Problems) { $notes.Add("quarantine PROBLEM ($($o.originalPath)): $p") } }
    }
    $st = $null; try { $st = Read-STJson (Get-STPaths).State } catch { }
    if (Test-STLockdownInPlace $st) {
        $r = Invoke-STWindowRestore -IncidentId $a.id -State $State -Before (@('false positive') + @($notes))
        foreach ($s in $r.Done) { $notes.Add($s) }; foreach ($p in $r.Problems) { $notes.Add("PROBLEM: $p") }
    } else { Add-STWindowDecision -Action 'false positive' -IncidentId $a.id -Details @($notes) }
    $res.Ok = $true
    $res.Problems = @($notes | Where-Object { $_ -cmatch '\bPROBLEM\b' }); $res.Notes = @($notes | Where-Object { $_ -cnotmatch '\bPROBLEM\b' })
    return $res
}

function Invoke-STReviewDecision {
    <# The learning review's outcome (Complete-STLearningReview) plus the decision record. $Mode: the mode before. #>
    param([string[]]$Trust = @(), [switch]$Arm, [string]$Mode)
    $r = Complete-STLearningReview -Trust $Trust -Arm:$Arm
    $lines = @($r.Trusted | ForEach-Object { "trusted: $($_.image) (signed by $(@($_.signers) -join ', ')) for $(@($_.apps) -join ', ')" })
    $lines += @($r.Problems | ForEach-Object { "NOT trusted: $_" })
    $lines += if ($r.Armed) { 'mode: Armed' } else { "mode: $Mode (unchanged)" }
    Add-STWindowDecision -Action 'learning review' -Details $lines
    return $r
}

Export-ModuleMember -Function Initialize-STRestoreActions, Get-STRestoreData, Get-STQuarantineFor, Get-STQuarantineOthersFor, Open-STReport, Get-STWindowThemePath, Read-STWindowTheme, Save-STWindowTheme, Get-STLinkAddress, Open-STLink,
    Add-STWindowDecision, Invoke-STWindowRestore, Invoke-STKeepOffline, Get-STFalsePositiveCase, Invoke-STFalsePositive, Invoke-STReviewDecision
