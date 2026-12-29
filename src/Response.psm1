#Requires -Version 5.1
<#
    SpyCut - incidents, reports and everything after the containment.

    The time-critical part (freeze -> snapshot -> kill -> network lockdown) happens in C#
    (SpyCut.Core.Responder) before an item ever reaches PowerShell. This module turns the result
    into an incident and then, in order: adapter fallback if the firewall lockdown failed, state.json
    (lockdown record + relaunch hotlist), the report (install folder + every interactive user's
    Desktop, written AS that user), a message box per session, the Application log entry, enrichment
    (hash, signature, Mark-of-the-Web, persistence, logon session, ...), and auto-quarantine.

    Events of one process (PID + start time + image) collapse into one incident; relaunches of a killed
    image are appended to the original incident and never open a new message box.
#>
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Lockdown.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Quarantine.psm1') -DisableNameChecking

$script:Incidents = @{}
$script:MaxEventsPerIncident = 200
$script:IncidentIdleMinutes = 10
$script:DesktopEnabled = $false
$script:EventLogEnabled = $false
$script:MessageBoxEnabled = $false    # real WTSSendMessage boxes: only the watcher turns this on, never tests
$script:DesktopCache = @{}
$script:ReportFolderName = 'SpyCut reports'     # name of the Desktop shortcut to the user's report folder (user-reports\<SID>)
$script:EventSource = 'SpyCut'
$script:RestoreShortcut = $null      # name of the Restore shortcut (from the pipeline options), for the report text
# Attempts to undo a lockdown (D51): from this many on the report says "likely still active malware".
$script:UndoRepeatThreshold = 3
$script:MaxUndoListed = 100           # attempts listed in an incident (all are counted)
$script:UndoNoIncidentAlerted = $false
# Low severity (a signed known app reading another app's data) is grouped per (image, app), not per process:
# a browser started over and over with fresh profiles (automation, headless screenshots) reads the other
# browser's files at every start. One report + one message box per pair and window; later reads only grow it.
$script:LowQuietHours = 24
$script:LowSeen = $null              # key -> @{ id; notifiedUtc } (data\lowseen.json, survives watcher restarts)

function Get-Prop($o, [string]$n, $d = $null) { if ($null -ne $o -and $o -isnot [string] -and $o.PSObject.Properties[$n]) { return $o.$n }; return $d }
function ConvertTo-STIso($dt) { if ($null -eq $dt) { return $null }; $d = [datetime]$dt; if ($d -eq [datetime]::MinValue) { return $null }; return $d.ToUniversalTime().ToString('o') }

function Get-STIncidents { return @($script:Incidents.Values) }
function Get-STReportFolderName { return $script:ReportFolderName }
function Reset-STIncidents { $script:Incidents = @{}; $script:LowSeen = $null }

function Get-STLowKey {
    param($Item)
    $d = $Item.Decision
    $img = if ($d -and $d.Image) { $d.Image } else { $Item.Event.ProcessName }
    $app = if ($d -and $d.Target) { $d.Target.AppName } else { '' }
    $kind = if ([string]$Item.Type -like 'browser-*') { "|$($Item.Type)" } else { '' }
    # A quiet finding (anybody can forge event 257) must not use up the day's one message box of a serious one.
    if ($kind -and $d -and $d.Browser -and [string]$d.Browser.Level -eq 'Quiet') { $kind += '|quiet' }
    return "low|$(([string]$img).ToLowerInvariant())|$app$kind"
}

function Get-STLowSeenPath { return (Join-Path (Get-STPaths).Data 'lowseen.json') }

function Get-STLowSeen {
    if ($null -eq $script:LowSeen) {
        $script:LowSeen = @{}
        try {
            $j = Read-STJson (Get-STLowSeenPath)
            if ($j) { foreach ($p in $j.PSObject.Properties) { $script:LowSeen[$p.Name] = $p.Value } }
        } catch { Write-STLog WARN "lowseen.json unreadable, starting empty: $($_.Exception.Message)" }
    }
    return $script:LowSeen
}

function Set-STLowSeen {
    param([string]$Key, [string]$Id)
    $m = Get-STLowSeen
    $m[$Key] = [pscustomobject]@{ id = $Id; notifiedUtc = [datetime]::UtcNow.ToString('o') }
    $out = [ordered]@{}
    foreach ($k in @($m.Keys)) {
        $age = try { ([datetime]::UtcNow - [datetime]::Parse([string]$m[$k].notifiedUtc, $null, 'RoundtripKind').ToUniversalTime()).TotalHours } catch { 1e9 }
        if ($age -lt $script:LowQuietHours) { $out[$k] = $m[$k] } else { $m.Remove($k) }
    }
    try { Save-STJson -InputObject ([pscustomobject]$out) -Path (Get-STLowSeenPath) -Depth 4 } catch { Write-STLog WARN "lowseen.json not saved: $($_.Exception.Message)" }
}

function Find-STQuietLowIncident {
    <# The low-severity incident of this (image, app) pair still inside its quiet window, or $null. #>
    param([string]$Key)
    $s = (Get-STLowSeen)[$Key]
    if (-not $s) { return $null }
    try { $age = ([datetime]::UtcNow - [datetime]::Parse([string]$s.notifiedUtc, $null, 'RoundtripKind').ToUniversalTime()).TotalHours } catch { return $null }
    if ($age -ge $script:LowQuietHours) { return $null }
    $inc = Find-STIncidentById ([string]$s.id)
    if ($inc -and [string]$inc.key -ne $Key) { $script:Incidents.Remove([string]$inc.key); $inc.key = $Key; $script:Incidents[$Key] = $inc }
    return $inc
}
function Enable-STIncidentOutputs {
    <# Side effects outside the install folder are off by default (tests, tools); the watcher enables them. #>
    param([switch]$Desktop, [switch]$EventLog, [switch]$MessageBox)
    $script:DesktopEnabled = [bool]$Desktop; $script:EventLogEnabled = [bool]$EventLog; $script:MessageBoxEnabled = [bool]$MessageBox
}

function Get-STIncidentKey {
    param($Item)
    $k = Get-Prop $Item 'IncidentKey'
    if ($k) { return $k }
    if ($Item.Type -eq 'session-copy') { return "$($Item.Event.NewProcessId)|0|$($Item.Event.NewProcessName)" }
    $pid0 = $Item.Event.ProcessId
    $created = if ($Item.Snapshot -and $Item.Snapshot.CreatedUtc -ne [datetime]::MinValue) { $Item.Snapshot.CreatedUtc.Ticks } else { 0 }
    return "$pid0|$created|$($Item.Event.ProcessName)"
}

function Get-STSeverity {
    param([string]$Type, $Finding)
    if ($Type -like 'browser-*') { if ($Finding -and $Finding.High) { return 'high' }; return 'low' }        # the browser sensors decide it (D64)
    switch ($Type) { 'crossapp' { 'low' } 'alert' { 'high' } 'verify-failed' { 'high' } 'relaunch' { 'high' } 'session-copy' { 'high' } default { 'info' } }
}

function Get-STNewReportBase {
    <#
        A name for a new report that nobody else gets: watcher, watchdog and rediscovery may all raise an alert in the same
        second, and the later one would replace the earlier. The name is taken with <name>.txt.tmp, the file that
        Write-STAtomicText fills and renames anyway; whoever finds it there takes the next number.
    #>
    param([datetime]$Utc)
    $dir = (Get-STPaths).Reports
    Assert-STRuntimePath (Join-Path $dir 'x.txt')
    if (-not [IO.Directory]::Exists($dir)) { [void][IO.Directory]::CreateDirectory($dir) }
    $stamp = $Utc.ToLocalTime().ToString('yyyyMMdd-HHmmss')
    for ($n = 1; ; $n++) {
        $base = Join-Path $dir "SpyCut_ALERT_$stamp$(if ($n -gt 1) { "_$n" })"
        if ([IO.File]::Exists("$base.txt") -or ($script:Incidents.Values | Where-Object { $_.reportBase -eq $base })) { continue }
        try { [IO.File]::Open("$base.txt.tmp", [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite).Dispose() }
        catch { if ([IO.File]::Exists("$base.txt.tmp") -or [IO.File]::Exists("$base.txt")) { continue }; return $base }       # the folder cannot be written to: the report itself will say so
        if (-not [IO.File]::Exists("$base.txt")) { return $base }
        try { [IO.File]::Delete("$base.txt.tmp") } catch { }           # its owner has just finished writing it
    }
}

# ------------------------------------------------------------------ C# result -> plain objects
function ConvertFrom-STResponse {
    <# Plain, JSON-friendly view of a SpyCut.Core.ResponseResult. #>
    param($Response)
    if (-not $Response) { return $null }
    $r = $Response
    [pscustomobject][ordered]@{
        trigger = $r.Trigger; armed = $r.Armed; key = $r.Key
        eventUtc = ConvertTo-STIso $r.EventUtc; startUtc = ConvertTo-STIso $r.StartUtc; endUtc = ConvertTo-STIso $r.EndUtc
        eventToFreezeMs = [math]::Round($r.EventToFreezeMs, 1); eventToKillMs = [math]::Round($r.EventToKillMs, 1)
        eventToBlockMs = [math]::Round($r.EventToBlockMs, 1); wfpMs = $(if ($r.Lockdown) { [math]::Round($r.Lockdown.WfpMs, 1) } else { $null })      # the first layer that holds
        eventToLockdownMs = [math]::Round($r.EventToLockdownMs, 1); freezeToKillMs = [math]::Round($r.FreezeToKillMs, 1)
        eventToReceiveMs = [math]::Round($r.EventToReceiveMs, 1); receiveToStartMs = [math]::Round($r.ReceiveToStartMs, 1)
        offenderGone = $r.OffenderGone; offenderProtected = $r.OffenderProtected; killed = $r.Killed
        lockdownAttempted = $r.LockdownAttempted; lockdownOk = $r.LockdownOk; lockdownAlreadyActive = $r.LockdownAlreadyActive
        lockdownError = $(if ($r.Lockdown) { $r.Lockdown.Error } else { $null })
        lockdownWarning = $(if ($r.Lockdown) { $r.Lockdown.Warning } else { $null })
        lockdownMethod = $(if ($r.Lockdown) { $r.Lockdown.Method } else { $null })
        wfpOk = $(if ($r.Lockdown) { $r.Lockdown.WfpOk } else { $false }); wfpFilters = $(if ($r.Lockdown) { $r.Lockdown.WfpFilters } else { 0 })
        profilesTurnedOn = $(if ($r.Lockdown) { @($r.Lockdown.ProfilesTurnedOn) } else { @() })
        rulesEnabled = $(if ($r.Lockdown) { @($r.Lockdown.RulesEnabled) } else { @() })
        creatorPid = $r.CreatorPid; creatorImage = $r.CreatorImage; mechanism = $r.Mechanism
        members = @($r.Members | ForEach-Object {
            [pscustomobject][ordered]@{ pid = $_.Pid; role = $_.Role; image = $_.Image; commandLine = $_.CommandLine; startedUtc = ConvertTo-STIso $_.CreatedUtc
                                        parentPid = $_.ParentPid; frozen = $_.Frozen; killed = $_.Killed; signature = $_.SigStatus; signer = $_.Signer; note = $_.Note; belongs = $_.Belongs } })
        connections = @($r.Connections | ForEach-Object { [pscustomobject]@{ pid = $_.Pid; local = "$($_.Local):$($_.LocalPort)"; remote = "$($_.Remote):$($_.RemotePort)"; state = $_.State } })
        hotlisted = @($r.Hotlisted | ForEach-Object { $_.Image })
    }
}

function ConvertFrom-STResponseActions {
    param($Response)
    $out = @()
    foreach ($a in @($Response.Actions)) {
        $out += [pscustomobject][ordered]@{
            utc = ConvertTo-STIso $a.Utc; action = $a.Action
            result = $(if ($a.Ok) { 'ok' } else { 'FAILED' }) + $(if ($a.Target) { " - $($a.Target)" } else { '' }) + $(if ($a.Detail) { " ($($a.Detail))" } else { '' })
        }
    }
    return $out
}

function ConvertTo-STHotRecord { param($h)
    [pscustomobject][ordered]@{ image = $h.Image; sha256 = $h.Sha256; size = $h.Size; commandLine = $h.CommandLine; matchCommandLine = $h.MatchCommandLine
        parentPid = $h.ParentPid; parentStartUtc = ConvertTo-STIso $h.ParentCreatedUtc; parentImage = $h.ParentImage
        incidentKey = $h.IncidentKey; incidentId = $h.IncidentId; addedUtc = ConvertTo-STIso $h.AddedUtc; relaunches = $h.Relaunches }
}

function ConvertTo-STHotEntry { param($r)
    $h = New-Object SpyCut.Core.HotEntry
    $h.Image = [string]$r.image; $h.Sha256 = [string](Get-Prop $r 'sha256'); if (-not $h.Sha256) { $h.Sha256 = $null }
    $h.Size = [int64](Get-Prop $r 'size' 0); $h.CommandLine = [string](Get-Prop $r 'commandLine'); $h.MatchCommandLine = [bool](Get-Prop $r 'matchCommandLine' $false)
    $h.ParentPid = [int](Get-Prop $r 'parentPid' 0); $h.ParentImage = [string](Get-Prop $r 'parentImage')
    $ps = Get-Prop $r 'parentStartUtc'; if ($ps) { $h.ParentCreatedUtc = [datetime]::Parse($ps, $null, 'RoundtripKind').ToUniversalTime() }
    $h.IncidentKey = [string](Get-Prop $r 'incidentKey'); $h.IncidentId = [string](Get-Prop $r 'incidentId')
    $a = Get-Prop $r 'addedUtc'; $h.AddedUtc = if ($a) { [datetime]::Parse($a, $null, 'RoundtripKind').ToUniversalTime() } else { [datetime]::UtcNow }
    $h.Relaunches = [int](Get-Prop $r 'relaunches' 0)
    return $h
}

# ------------------------------------------------------------------ incidents
function Find-STIncidentById {
    <# In memory, or re-opened from its JSON report (e.g. a relaunch after the watcher restarted). #>
    param([string]$Id)
    if (-not $Id) { return $null }
    foreach ($i in $script:Incidents.Values) { if ($i.id -eq $Id) { return $i } }
    $json = Join-Path (Get-STPaths).Reports "$Id.json"
    if (-not (Test-Path -LiteralPath $json)) { return $null }
    try {
        $i = Read-STText $json | ConvertFrom-Json
        $i | Add-Member -NotePropertyName reportBase -NotePropertyValue (Join-Path (Get-STPaths).Reports $Id) -Force
        foreach ($n in 'dirty', 'written', 'notified') { $i | Add-Member -NotePropertyName $n -NotePropertyValue $true -Force }
        if (-not (Test-STBrowserBoxDue $i)) { $i.notified = $false }                 # no box was shown for it: one may still become due
        foreach ($n in 'relaunches', 'quarantine', 'desktopCopies', 'events', 'actions', 'targets') { if (-not $i.PSObject.Properties[$n]) { $i | Add-Member -NotePropertyName $n -NotePropertyValue @() } }
        $script:Incidents[[string]$i.key] = $i
        return $i
    } catch { return $null }
}

function ConvertTo-STUtc($v) {
    if (-not $v) { return [datetime]::MinValue }
    if ($v -is [datetime]) { return $v.ToUniversalTime() }
    return [datetime]::Parse([string]$v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
}

function Get-STReportedReads {
    <#
        What the incident reports of the last minutes contain, for the backlog replay after a restart of the watcher
        (SpyCut.Core.ReportedReads). The replay reads at most 10 minutes back, and a report is written after its
        events, so older files cannot matter. An unreadable report is skipped: its reads are then reported again.
    #>
    param([int]$MaxAgeMinutes = 11, [int]$MaxReports = 200)
    $known = New-Object SpyCut.Core.ReportedReads
    $dir = (Get-STPaths).Reports
    if (-not (Test-Path -LiteralPath $dir)) { return $known }
    $since = [datetime]::UtcNow.AddMinutes(-$MaxAgeMinutes)
    $files = @(Get-ChildItem -LiteralPath $dir -Filter 'SpyCut_ALERT_*.json' -File | Where-Object { $_.LastWriteTimeUtc -ge $since } |
               Sort-Object LastWriteTimeUtc -Descending | Select-Object -First $MaxReports)
    foreach ($f in $files) {
        try {
            $i = Read-STJson $f.FullName
            if (-not $i) { continue }
            $r = Get-Prop $i 'response'; $p = Get-Prop $i 'process'; $events = @(Get-Prop $i 'events' @())
            $killed = [bool](Get-Prop $r 'killed' $false)
            $settled = $killed -or (Get-Prop $r 'offenderGone' $false) -or (Get-Prop $r 'offenderProtected' $false) -or
                       (Get-Prop $i 'severity') -eq 'low' -or -not (Test-STRespondingMode ([string](Get-Prop $i 'mode')))
            foreach ($e in $events) {
                $known.AddRecord([int64](Get-Prop $e 'recordId' 0), (ConvertTo-STUtc (Get-Prop $e 'timeUtc')), $f.BaseName, ($settled -or (Get-Prop $e 'type') -eq 'relaunch'))
            }
            if (-not $p) { continue }
            $from = ConvertTo-STUtc (Get-Prop $p 'startedUtc')
            if ($from -eq [datetime]::MinValue) { $from = ConvertTo-STUtc (Get-Prop $i 'firstUtc') }
            $countedTo = if ([int](Get-Prop $i 'eventCount' 0) -gt $events.Count) { ConvertTo-STUtc (Get-Prop $i 'lastUtc') } else { [datetime]::MinValue }
            $killedAt = if ($killed) { ConvertTo-STUtc (Get-Prop $r 'endUtc') } else { [datetime]::MinValue }
            $known.AddOffender([int](Get-Prop $p 'pid' 0), [string](Get-Prop $p 'image'), $from, $countedTo, $killedAt, $f.BaseName, [bool]$settled)
        } catch { Write-STLog WARN "report $($f.Name) not read, its reads may be reported again: $($_.Exception.Message)" }
    }
    return $known
}

function New-STIncident {
    param($Item, [string]$Mode, [string]$Key, [string]$Severity, [switch]$NoReportFile)
    $e = $Item.Event; $d = $Item.Decision; $s = $Item.Snapshot; $r = $Item.Response
    $newProc = $Item.Type -in 'relaunch', 'session-copy'        # 4688: the new process is the subject, not its creator
    $img = if ($s -and $s.Image) { $s.Image } elseif ($d -and $d.Image) { $d.Image } elseif ($newProc) { $e.NewProcessName } else { $e.ProcessName }
    $pidv = if ($s -and $s.Pid) { $s.Pid } elseif ($newProc) { $e.NewProcessId } else { $e.ProcessId }
    $inc = [pscustomobject][ordered]@{
        id = ''; key = $Key; severity = $Severity; kind = $Item.Type; mode = $Mode
        firstUtc = ConvertTo-STIso $e.TimeUtc; lastUtc = ConvertTo-STIso $e.TimeUtc; detectedUtc = [datetime]::UtcNow.ToString('o')
        process = [pscustomobject][ordered]@{
            pid = $pidv; image = $img
            commandLine = $(if ($s -and $s.CommandLine) { $s.CommandLine } elseif ($newProc) { $e.CommandLine } else { $null })
            startedUtc = $(if ($s) { ConvertTo-STIso $s.CreatedUtc } else { $null })
            parentPid = $(if ($s) { $s.ParentPid } else { $null }); parentImage = $(if ($s) { $s.ParentImage } else { $null })
            parentCommandLine = $(if ($s) { $s.ParentCommandLine } else { $null })
            ancestry = $(if ($s) { @($s.Ancestry) } else { @() }); snapshotError = $(if ($s) { $s.Error } else { $null })
            user = $(if ($e.SubjectDomain) { "$($e.SubjectDomain)\$($e.SubjectUser)" } else { $e.SubjectUser })
            userSid = $(if ($s -and $s.UserSid) { $s.UserSid } else { $e.SubjectSid }); logonId = $e.LogonId
            sessionId = $(if ($s) { $s.SessionId } else { $null })
            signature = $null; sha256 = $null; size = $null; fileCreatedUtc = $null; downloadedFrom = $null
        }
        verdict = ''; targets = @(); appIds = @(); events = @(); eventCount = 0; actions = @()
        response = (ConvertFrom-STResponse $r)
        enrichment = $null; quarantine = @(); relaunches = @(); desktopCopies = @()
        reportBase = $null; dirty = $true; written = $false; notified = $false; liveDetection = $e.Live
    }
    $inc.reportBase = if ($NoReportFile) { $null } else { Get-STNewReportBase ([datetime]::UtcNow) }
    $inc.id = if ($inc.reportBase) { Split-Path -Leaf $inc.reportBase } else { "incident-$pidv" }
    $inc.actions = if ($r) { @(ConvertFrom-STResponseActions $r) } else { @(Get-STPlannedActions -Severity $Severity -Mode $Mode -Item $Item) }
    return $inc
}

function Join-STLateResponse {
    <#
        A response that arrives after its incident was opened: the incident takes it over (verdict, report, box and
        restore advice all read $inc.response). Also when an earlier response did not kill the process and this one
        did; never the other way round ("already gone" after a kill). Returns $true if it was taken over.
    #>
    param([Parameter(Mandatory)]$Incident, [Parameter(Mandatory)]$Item)
    $new = ConvertFrom-STResponse $Item.Response
    $old = Get-Prop $Incident 'response'
    if (-not $new -or ($old -and ((Get-Prop $old 'killed' $false) -or -not $new.killed))) { return $false }
    # What Get-STPlannedActions wrote ("no response was run ...") is no longer true.
    $keep = @(@($Incident.actions) | Where-Object { $_ -and $_.action -notin 'none', 'none (Test mode)', 'report only' })
    $Incident.actions = @($keep) + @(ConvertFrom-STResponseActions $Item.Response)
    $Incident.response = $new
    # Taken while the process was frozen: fills what the first event could not know.
    $s = $Item.Snapshot; $p = $Incident.process
    if ($s) {
        $started = ConvertTo-STIso $s.CreatedUtc
        $facts = @{ commandLine = $s.CommandLine; startedUtc = $started; parentPid = $s.ParentPid; parentImage = $s.ParentImage; parentCommandLine = $s.ParentCommandLine
                    ancestry = @($s.Ancestry); sessionId = $s.SessionId; userSid = $s.UserSid }
        foreach ($n in $facts.Keys) { if (-not $p.$n -and $facts[$n]) { $p.$n = $facts[$n] } }
        if (-not $s.Error) { $p.snapshotError = $null }
    }
    # A box already sent for this incident said "NOT stopped": one more with what really happened.
    $Incident.notified = $false
    return $true
}

function Get-STReadText {
    <#
        What was read, for the verdict: the app, and the file itself where the target stands for several. A file without a
        protected name is called by the name it had, with what it may have been: neither alone would be the truth.
    #>
    param([Parameter(Mandatory)]$Target, $Decision, [string]$Object)
    $leaf = ($Object -split '\\')[-1]
    $items = [string]$Target.Items
    if (-not $leaf) { return "$($Target.AppName): $items" }
    if ($Decision -and (Get-Prop $Decision 'OtherName' $false)) {
        if ($Decision.Key) { return "$($Target.AppName): '$leaf' (a private key)" }
        $why = if ($Decision.Gone) { 'it was gone right after, so it may have been a renamed file' } else { 'under a name that is not protected, maybe to hide the read' }
        return "$($Target.AppName): '$leaf' in the folder of $items ($why)"
    }
    if ($items -match ', ') { return "$($Target.AppName): $leaf" }
    return "$($Target.AppName): $items"
}

function Add-STIncidentItem {
    <# Adds a pump item (alert / crossapp / verify-failed / relaunch) to its incident. Returns the incident; .isNew on first event. #>
    param([Parameter(Mandatory)]$Item, [Parameter(Mandatory)][string]$Mode, [switch]$NoReportFile)
    $sev = Get-STSeverity $Item.Type $(if ($Item.Decision) { $Item.Decision.Browser } else { $null })
    $key = if ($sev -eq 'low') { Get-STLowKey $Item } else { Get-STIncidentKey $Item }
    $e = $Item.Event; $d = $Item.Decision
    $t = if ($d) { $d.Target } else { $null }
    $isRelaunch = $Item.Type -eq 'relaunch'
    $obj = if ($isRelaunch) { $e.NewProcessName } elseif ($d -and $d.ObjectName) { $d.ObjectName } else { $e.ObjectName }
    $evt = [pscustomobject][ordered]@{
        timeUtc = ConvertTo-STIso $e.TimeUtc; recordId = $e.RecordId; type = $Item.Type
        pid = $(if ($isRelaunch -or $Item.Type -eq 'session-copy') { $e.NewProcessId } else { $e.ProcessId }); object = $obj; app = $(if ($t) { $t.AppName } else { $null }); items = $(if ($t) { $t.Items } else { $null })
        reason = $Item.Message; live = $e.Live; gone = [bool]($d -and $d.Gone)
    }

    $inc = $script:Incidents[$key]
    if (-not $inc -and $isRelaunch -and $Item.Hot) { $inc = Find-STIncidentById ([string]$Item.Hot.IncidentId) }
    if (-not $inc -and $sev -eq 'low') { $inc = Find-STQuietLowIncident $key }
    # Replayed after a restart of the watcher, and part of an incident reported before it.
    $listed = $false
    $known = [string](Get-Prop $e 'IncidentId')
    if (-not $inc -and $known) { $inc = Find-STIncidentById $known }
    if ($inc -and $known) { $listed = [bool]@(@($inc.events) | Where-Object { $_.recordId -eq $e.RecordId -and $_.timeUtc -eq $evt.timeUtc }).Count }
    $isNew = $false
    if (-not $inc) {
        $isNew = $true
        $inc = New-STIncident -Item $Item -Mode $Mode -Key $key -Severity $sev -NoReportFile:$NoReportFile
        $script:Incidents[$key] = $inc
    }
    $f = if ($d) { $d.Browser } else { $null }
    if ($f -and -not (Get-Prop $inc 'browser')) {
        $inc | Add-Member -NotePropertyName browser -Force -NotePropertyValue ([pscustomobject][ordered]@{
            text = $f.Text; level = [string]$f.Level; place = $f.Place; dataDir = $f.DataDir; flags = $f.Flags; port = $f.Port; subjectIsBrowser = $f.SubjectIsBrowser
            pid = $f.BrowserPid; image = $f.BrowserImage; commandLine = $f.BrowserCommandLine; launcherPid = $f.LauncherPid; launcherImage = $f.LauncherImage
        })
    }
    if ($isNew) {
        if ($sev -eq 'low' -and $inc.reportBase) { Set-STLowSeen -Key $key -Id $inc.id }
        Add-STRelatedIncident -Incident $inc -AppId $(if ($t) { $t.AppId } else { $null }) -Utc $e.TimeUtc
    }
    # A grouped low-severity incident only grows in the install folder: no new Desktop copy, no message box.
    if ($sev -eq 'low' -and -not $isNew) { $inc | Add-Member -NotePropertyName quiet -NotePropertyValue $true -Force }
    if ($isRelaunch) {
        $rr = ConvertFrom-STResponse $Item.Response
        $inc.relaunches = @($inc.relaunches) + [pscustomobject][ordered]@{
            timeUtc = ConvertTo-STIso $e.TimeUtc; pid = $e.NewProcessId; image = $e.NewProcessName; commandLine = $e.CommandLine
            creatorPid = $e.ProcessId; creatorImage = $e.ParentProcessName; mechanism = $(if ($rr) { $rr.mechanism } else { $null })
            match = $Item.Message; killed = $(if ($rr) { $rr.killed } else { $false }); eventToKillMs = $(if ($rr) { $rr.eventToKillMs } else { $null })
        }
        if (-not $isNew -and $Item.Response) { $inc.actions = @($inc.actions) + @(ConvertFrom-STResponseActions $Item.Response) }
    }
    $late = $false
    if (-not $isNew -and -not $isRelaunch -and $Item.Response) { $late = Join-STLateResponse -Incident $inc -Item $Item }
    if ($sev -eq 'high' -and $inc.severity -ne 'high') { $inc.severity = 'high'; $inc.kind = $Item.Type; $inc.dirty = $true }
    if (-not $listed) { $inc.eventCount++ }
    $inc.lastUtc = ConvertTo-STIso $e.TimeUtc
    # A full list still takes the first read that calls for a message box: harmless ones must not crowd it out.
    $room = @($inc.events).Count -lt $script:MaxEventsPerIncident -or ($inc.kind -eq 'crossapp' -and -not (Test-STQuietRead $evt) -and -not (Test-STBrowserBoxDue $inc))
    if (-not $listed -and $room) { $inc.events = @($inc.events) + $evt }
    if (-not $isRelaunch) {
        $tgt = if ($t -and $Item.Type -in 'alert', 'crossapp', 'verify-failed') { Get-STReadText -Target $t -Decision $d -Object $obj } elseif ($t) { "$($t.AppName): $($t.Items)" } else { "unlisted audited file: $($evt.object)" }
        if (@($inc.targets) -notcontains $tgt -and @($inc.targets).Count -lt $script:MaxEventsPerIncident) { $inc.targets = @($inc.targets) + $tgt }
        # Catalog ids of the apps whose data was read: a false positive is trusted for these only (D56).
        $ids = @(Get-Prop $inc 'appIds' @())
        if ($t -and $t.AppId -and $ids -notcontains $t.AppId) { $inc | Add-Member -NotePropertyName appIds -NotePropertyValue @($ids + [string]$t.AppId) -Force }
    }
    $inc.verdict = Get-STVerdictLine $inc
    $inc.dirty = $true
    $inc | Add-Member -NotePropertyName isNew -NotePropertyValue $isNew -Force
    $inc | Add-Member -NotePropertyName lateResponse -NotePropertyValue $late -Force
    return $inc
}

function Add-STRelatedIncident {
    <#
        A profile is copied by one process and the browser started on the copy by another: two offenders, two reports. Each
        names the other if they are about the same app and at most a minute apart.
    #>
    param([Parameter(Mandatory)]$Incident, [string]$AppId, [datetime]$Utc)
    if (-not $AppId) { return }
    foreach ($o in @($script:Incidents.Values)) {
        if ($o -eq $Incident -or $o.id -eq $Incident.id -or @(Get-Prop $o 'appIds' @()) -notcontains $AppId) { continue }
        if (([string]$o.kind -notlike 'browser-*') -and ([string]$Incident.kind -notlike 'browser-*')) { continue }
        try { $gap = [math]::Abs(($Utc.ToUniversalTime() - [datetime]::Parse([string]$o.lastUtc, $null, 'RoundtripKind').ToUniversalTime()).TotalSeconds) } catch { continue }
        if ($gap -gt 60) { continue }
        foreach ($p in @(, @($Incident, $o)) + @(, @($o, $Incident))) {
            $list = @(Get-Prop $p[0] 'related' @())
            if (@($list | ForEach-Object { $_.id }) -contains $p[1].id) { continue }
            $p[0] | Add-Member -NotePropertyName related -NotePropertyValue @($list + [pscustomobject][ordered]@{ id = $p[1].id; kind = $p[1].kind; image = $p[1].process.image; pid = $p[1].process.pid }) -Force
            $p[0].dirty = $true
        }
    }
}

function Test-STQuietRead {
    <# A read by a known browser that says nothing about passwords: "Local State", or a file without a protected name that was gone right after. #>
    param([Parameter(Mandatory)]$Event)
    return (-not [string]$Event.object) -or ([string]$Event.object) -match '\\Local State$' -or [bool](Get-Prop $Event 'gone' $false)
}

function Test-STBrowserBoxDue {
    <#
        Does a low-severity incident deserve a message box? Not when a known browser only looked into another browser's
        "Local State": that happens by itself whenever a browser starts with a fresh profile, and no password or cookie is in
        it. Nor for a short-lived file next to it (D67), nor when a browser sensor asked for a quiet report.
    #>
    param([Parameter(Mandatory)]$Incident)
    if ($Incident.severity -ne 'low') { return $true }
    $b = Get-Prop $Incident 'browser'
    if ($b) { return [string]$b.level -ne 'Quiet' }
    if ($Incident.kind -ne 'crossapp') { return $true }
    return [bool]@(@($Incident.events) | Where-Object { $_ -and -not (Test-STQuietRead $_) }).Count
}

function Get-STPlannedActions {
    <# Actions for items that did not go through the responder (low severity, backlog replay, responder off). #>
    param([string]$Severity, [string]$Mode, $Item)
    $now = [datetime]::UtcNow.ToString('o')
    if ($Severity -eq 'low' -and [string]$Item.Type -like 'browser-*') {
        return [pscustomobject]@{ utc = $now; action = 'report only'; result = 'low severity: no kill, no lockdown' }
    }
    if ($Severity -eq 'low') {
        return [pscustomobject]@{ utc = $now; action = 'report only'; result = 'low severity: a validly signed browser read another browser''s data; no kill, no lockdown' }
    }
    $subject = if ($Item.Type -eq 'session-copy') { $Item.Event.NewProcessId } else { $Item.Event.ProcessId }
    $what = "kill PID $subject and its child processes, then block all network traffic"
    if (-not $Item.Event.Live) {
        return [pscustomobject]@{ utc = $now; action = 'report only'; result = 'event replayed from the backlog (watcher was not running at the time); the process may be gone' }
    }
    if ($Mode -eq 'Test') {
        return [pscustomobject]@{ utc = $now; action = 'none (Test mode)'; result = "Armed mode would $what" }
    }
    return [pscustomobject]@{ utc = $now; action = 'none'; result = "no response was run for this event ($($Item.Message))" }
}

function Get-STVerdictLine {
    <# The verdict in one line; it holds paths and command lines that a program chose for itself. #>
    param($Incident)
    return (Format-STOneLine (Get-VerdictText $Incident) 8000)
}

function Get-VerdictText {
    param($Incident)
    $p = $Incident.process
    $sig = if ($p.signature -and $p.signature -match '^Valid') { 'Signed' } elseif ($p.signature) { 'Unsigned/unverified' } else { 'Unknown' }
    if ($Incident.kind -eq 'verify-failed') { $sig = 'Tampered or wrongly signed' }
    $what = (@($Incident.targets) | Select-Object -First 3) -join '; '
    if (@($Incident.targets).Count -gt 3) { $what += " (+$(@($Incident.targets).Count - 3) more)" }
    if (-not $what -and $Incident.kind -eq 'relaunch') { $what = 'nothing yet (it was started again after being killed)' }
    $r = $Incident.response
    $tail = if ($Incident.severity -eq 'low') { 'Low severity: reported only.' }
            elseif ($Incident.mode -eq 'Test') { 'Test mode: no action taken (Armed mode would kill it and block the network).' }
            elseif ($r -and $r.armed) {
                $k = if ($r.offenderProtected) { 'Protected Windows process: not killed' }
                     elseif ($r.offenderGone) { "Process had already exited$(if (Test-STLoaderKilled $r) { ', what started it was killed' })" }
                     elseif ($r.killed) { 'Process killed' } else { 'KILL FAILED (process left suspended)' }
                $n = if ($r.lockdownOk -or $r.lockdownAlreadyActive) { 'network blocked' }
                     elseif (@($Incident.actions | Where-Object { $_.action -eq 'disable adapters' -and $_.result -like 'ok*' }).Count) { 'network adapters disabled' }
                     elseif ($r.lockdownAttempted) { 'NETWORK LOCKDOWN FAILED' } else { 'network not blocked' }
                "$k, $n."
            } else { 'No response was run.' }
    $rl = @($Incident.relaunches).Count
    if ($rl) {
        $rk = @($Incident.relaunches | Where-Object { Get-Prop $_ 'killed' $false }).Count
        $tail += " Restarted $rl time(s)" + $(if ($rk -eq $rl) { ' and stopped again.' } elseif ($rk) { ", stopped again $rk time(s); the others were NOT stopped." } else { '; NOT stopped again.' })
    }
    $ua = [int](Get-Prop $Incident 'lockdownUndoCount' 0)
    switch (Get-STLeakVerdict $Incident) {
        'none'     { $tail += ' Nothing was sent after the read.' }
        'possible' { $tail += " Sent after the read: $(Format-STBytes $Incident.network.bytesAfterRead)." }
        'likely'   { $tail += " Sent after the read: $(Format-STBytes $Incident.network.bytesAfterRead); assume the data was stolen." }
    }
    if ($ua -ge $script:UndoRepeatThreshold) { $tail += " Something keeps trying to turn the network back on ($ua times): likely still active malware." }
    elseif ($ua -gt 0) { $tail += " Something tried to turn the network back on ($ua time(s)); SpyCut blocked it again." }
    if ((Get-Prop $Incident 'kind') -eq 'session-copy') {
        $app = @(@($Incident.events) | ForEach-Object { $_.app } | Where-Object { $_ }) | Select-Object -First 1
        $copy = @(@($Incident.events) | ForEach-Object { $_.object } | Where-Object { $_ }) | Select-Object -First 1
        return "$sig process '$($p.image)' (PID $($p.pid)) was started on a COPY of your Telegram session ($app) in '$copy': whoever runs it is logged in as you. $tail"
    }
    $b = Get-Prop $Incident 'browser'
    if ($b -and [string]$Incident.kind -like 'browser-*') { return "$sig process '$($p.image)' (PID $($p.pid)) $($b.text). $tail" }
    return "$sig process '$($p.image)' (PID $($p.pid)) read $what. $tail"
}

# ------------------------------------------------------------------ did anything leak? (D61)
function Format-STBytes {
    param([long]$Bytes)
    $c = [Globalization.CultureInfo]::InvariantCulture
    if ($Bytes -lt 10000) { return "$Bytes bytes" }
    if ($Bytes -lt 1000000) { return [string]::Format($c, '{0:0} KB', $Bytes / 1000) }
    if ($Bytes -lt 1000000000) { return [string]::Format($c, '{0:0.0} MB', $Bytes / 1000000) }
    return [string]::Format($c, '{0:0.00} GB', $Bytes / 1000000000)
}

function Format-STOneLine {
    <# Untrusted text (DNS names, paths) inside one report line: no line breaks, control or text-direction characters. #>
    param([AllowNull()][string]$Text, [int]$Max = 200)
    $t = [regex]::Replace([string]$Text, '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]', '?')
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) + ' [...]' }
    return $t
}

function ConvertFrom-STLeak {
    <# Plain, JSON-friendly view of a SpyCut.Core.LeakResult. #>
    param([Parameter(Mandatory)]$Leak)
    $x = $Leak
    [pscustomobject][ordered]@{
        verdict = $x.Verdict; available = $x.Available; reason = $x.Reason
        readUtc = ConvertTo-STIso $x.ReadUtc; killUtc = ConvertTo-STIso $x.KillUtc; blockUtc = ConvertTo-STIso $x.BlockUtc
        fromUtc = ConvertTo-STIso $x.FromUtc; untilUtc = ConvertTo-STIso $x.UntilUtc
        bytesBeforeRead = $x.BeforeRead; bytesAfterRead = $x.AfterRead
        bytesUntilKill = $x.UntilKill; bytesUntilBlock = $x.UntilBlock; bytesLater = $x.Later; bytesInsidePc = $x.LocalBytes
        eventsLost = $x.EventsLost
        destinations = @($x.Destinations | Select-Object -First 20 | ForEach-Object {
            [pscustomobject][ordered]@{ pid = $_.Pid; protocol = $_.Protocol; remote = $(if ($_.Address) { [SpyCut.Core.NetRing]::Endpoint($_.Address, $_.Port) } else { $null })
                                        names = @($_.Names); insidePc = $_.Local; bytesBeforeRead = $_.BeforeRead; bytesAfterRead = $_.AfterRead } })
        destinationCount = $x.Destinations.Count
        names = @($x.Names | Select-Object -First 20)
        otherSenders = @($x.Others | ForEach-Object { [pscustomobject][ordered]@{ pid = $_.Pid; image = $_.Image; bytes = $_.Bytes; topDestination = $_.TopDestination } })
    }
}

function Update-STIncidentNetwork {
    <# Asks the watcher's network accounting what the offender sent. No accounting in this process (tests): nothing is added. #>
    param([Parameter(Mandatory)]$Incident, $Response, $Pump, [int]$SettleMs = 1000)
    if (-not $Response -or -not $Pump -or -not $Pump.Responder.Net) { return }
    $n = ConvertFrom-STLeak $Pump.Responder.Net.Analyze($Response, $Pump.Map, $SettleMs)
    $old = Get-Prop $Incident 'network'
    if ($old -and $old.available -and -not $n.available) { return }
    $Incident | Add-Member -NotePropertyName network -NotePropertyValue $n -Force
    $Incident.verdict = Get-STVerdictLine $Incident
    $Incident.dirty = $true
}

function Get-STLeakVerdict {
    <#
        none | possible | likely | unclear | unavailable, or $null: no numbers, or no read to judge by (a program
        started on a copied Telegram session, a relaunch).
    #>
    param($Incident)
    $n = Get-Prop $Incident 'network'
    if (-not $n -or (Get-Prop $Incident 'severity') -ne 'high' -or (Get-Prop $Incident 'kind') -notin 'alert', 'verify-failed') { return $null }
    return [string](Get-Prop $n 'verdict')
}

function Get-STLeakText {
    <# Report section "did anything leak?" as lines; empty without numbers. Names and addresses come from outside: display text only. #>
    param([Parameter(Mandatory)]$Incident)
    $n = Get-Prop $Incident 'network'
    if (-not $n) { return @() }
    $show = { param($s) Format-STOneLine $s }
    $at = { param($u) if ($u) { ([datetime]::Parse([string]$u, $null, 'RoundtripKind')).ToLocalTime().ToString('HH:mm:ss') } else { '-' } }
    $v = Get-STLeakVerdict $Incident
    $sent = Format-STBytes $n.bytesAfterRead
    $from = if ($v) { 'the read' } else { 'it started' }
    $out = @()
    switch ($v) {
        'none'     { $out += 'The program sent nothing to the network after it read your data: the theft most likely failed.' }
        'possible' { $out += "$sent were sent after the read. That may be just the set-up of a connection, but a few"; $out += 'passwords would fit too. To be safe, follow the checklist in section 6.' }
        'likely'   { $out += "$sent WERE SENT AFTER THE READ: assume your data was stolen and follow section 6 now." }
        'unclear'  {
            if (Get-Prop (Get-Prop $Incident 'response') 'offenderProtected' $false) { $out += 'Unclear: this is a Windows process that also sends data for other programs.' }
            else { $out += "Unclear: SpyCut saw nothing sent after the read, but $(& $show $n.reason)."; $out += 'Treat your data as possibly stolen.' }
        }
        default    { if (-not $n.available) { $out += "Unknown: $(& $show $n.reason). Treat your data as possibly stolen." } }
    }
    if (-not $n.available) { return $out }
    $out += "Sent after ${from}:   $sent$(if ($n.bytesAfterRead) { " (until it was stopped: $(Format-STBytes $n.bytesUntilKill); then until the network was off: $(Format-STBytes $n.bytesUntilBlock); later: $(Format-STBytes $n.bytesLater))" })"
    $out += "Sent before that:  $(Format-STBytes $n.bytesBeforeRead) since $(& $at $n.fromUtc)"
    if ($n.bytesInsidePc) { $out += "To other programs on this PC: $(Format-STBytes $n.bytesInsidePc) (did not leave it directly)" }
    if ($n.reason -and $v -in 'possible', 'likely') { $out += "It may be more: $(& $show $n.reason)." }
    if (@($n.destinations).Count) {
        $out += 'Where to:'
        foreach ($d in @($n.destinations)) {
            $who = if ($d.remote) { "$($d.protocol) $($d.remote)" } else { 'further addresses, not listed one by one' }
            $nm = @($d.names | ForEach-Object { & $show $_ })
            $out += "  $who$(if ($nm.Count) { "  ($($nm -join ', '))" })$(if ($d.insidePc) { '  [this PC]' })  after: $(Format-STBytes $d.bytesAfterRead), before: $(Format-STBytes $d.bytesBeforeRead)  PID $($d.pid)"
        }
        if ($n.destinationCount -gt @($n.destinations).Count) { $out += "  ($($n.destinationCount) in all)" }
    }
    if (@($n.names).Count) { $out += "Names it looked up: $((@($n.names) | ForEach-Object { & $show $_ }) -join ', ')" }
    if (@($n.otherSenders).Count) {
        $out += "Other programs that sent data after $from (for context; usually unrelated):"
        foreach ($o in @($n.otherSenders)) { $out += "  $(Format-STBytes $o.bytes)  PID $($o.pid)  $(& $show $o.image)$(if ($o.topDestination) { ", mostly to $(& $show $o.topDestination)" })" }
    }
    $out += "Counted until $(& $at $n.untilUtc). Only sizes, addresses and names are recorded, never content, so this cannot"
    $out += 'show WHAT was sent. Data handed to another program to send would be missing here.'
    return $out
}

# ------------------------------------------------------------------ enrichment (after containment)
function Get-STAutostartEntries {
    <#
        Every autostart entry of this PC, read-only: Run/RunOnce (machine + loaded user hives), services, Startup
        folders, scheduled tasks, WMI command-line and script consumers. SpyCut's own tasks are left out.
        { type; location; name; command; file } - file: the file itself for a Startup folder entry, else $null.
        -Failed: receives the types whose list could not be read, so that a comparison does not take "unknown" for "none".
    #>
    param([Collections.Generic.List[string]]$Failed)
    $unread = { param($Type) if ($null -ne $Failed -and -not $Failed.Contains($Type)) { $Failed.Add($Type) } }
    $out = New-Object System.Collections.Generic.List[object]
    # SpyCut's own tasks (and the field-test tool's) run scripts from these admin-only folders: never "remove them".
    $own = @()
    try { $r0 = (Get-STPaths).Root; $own = @($r0.TrimEnd('\') + '\', (Join-Path (Split-Path -Parent $r0) 'SpyCut-FieldTest').TrimEnd('\') + '\') } catch { }
    function Add([string]$Type, [string]$Where, [string]$Entry, [string]$Cmd, [string]$File) {
        if (-not $Cmd -and -not $File) { return }
        foreach ($o in $own) { if ($Cmd -and $Cmd.IndexOf($o, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return } }
        $out.Add([pscustomobject][ordered]@{ type = $Type; location = $Where; name = $Entry; command = $Cmd; file = $(if ($File) { $File } else { $null }) })
    }

    $runKeys = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    $hives = @(@{ Root = [Microsoft.Win32.Registry]::LocalMachine; Label = 'HKLM' })
    try { foreach ($sid in [Microsoft.Win32.Registry]::Users.GetSubKeyNames()) { if ($sid -match '^S-1-(5-21|12-1)-[\d-]+$') { $hives += @{ Root = [Microsoft.Win32.Registry]::Users.OpenSubKey($sid); Label = "HKU\$sid" } } } } catch { & $unread 'Run key' }
    try {
        foreach ($h in $hives) {
            if (-not $h.Root) { continue }
            foreach ($rk in $runKeys) {
                try {
                    $k = $h.Root.OpenSubKey($rk); if (-not $k) { continue }
                    foreach ($v in $k.GetValueNames()) { Add 'Run key' "$($h.Label)\$rk" $v ([string]$k.GetValue($v)) }
                    $k.Close()
                } catch { & $unread 'Run key' }
            }
        }
    } finally { foreach ($h in $hives) { if ($h.Label -ne 'HKLM' -and $h.Root) { try { $h.Root.Close() } catch { } } } }
    try {
        $svc = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services')
        foreach ($n in $svc.GetSubKeyNames()) {
            # One service that keeps its key to itself must not hide all that come after it.
            try {
                $k = $svc.OpenSubKey($n); if (-not $k) { continue }
                $c = [string]$k.GetValue('ImagePath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); $k.Close()
                Add 'Service' 'HKLM\SYSTEM\CurrentControlSet\Services' $n $c
            } catch { & $unread 'Service' }
        }
        $svc.Close()
    } catch { & $unread 'Service' }
    $startups = @([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonStartup))
    try {
        foreach ($u in Get-STUserProfiles) {
            $ad = if ($u.HiveLoaded) { (Get-STUserFolders -User $u).AppData } else { Join-Path $u.ProfilePath 'AppData\Roaming' }
            $startups += Join-Path $ad 'Microsoft\Windows\Start Menu\Programs\Startup'
        }
    } catch { & $unread 'Startup folder' }
    $shell = $null; try { $shell = New-Object -ComObject WScript.Shell } catch { }
    foreach ($dir in ($startups | Where-Object { $_ } | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $dir)) { continue }
        $files = @(); try { $files = @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction Stop) } catch { & $unread 'Startup folder' }
        foreach ($f in $files) {
            $text = $null
            if ($f.Extension -ieq '.lnk' -and $shell) { try { $l = $shell.CreateShortcut($f.FullName); $text = "$($l.TargetPath) $($l.Arguments)" } catch { } }
            elseif ($f.Length -lt 64KB) { try { $text = [IO.File]::ReadAllText($f.FullName) } catch { } }
            Add 'Startup folder' $dir $f.Name $text $f.FullName
        }
    }
    try {
        $ts = New-Object -ComObject Schedule.Service; $ts.Connect()
        $stack = New-Object System.Collections.Stack; $stack.Push($ts.GetFolder('\'))
        while ($stack.Count) {
            $fo = $stack.Pop()
            foreach ($sub in @($fo.GetFolders(0))) { $stack.Push($sub) }
            foreach ($t in @($fo.GetTasks(1))) {
                try {
                    foreach ($a in @($t.Definition.Actions)) {
                        if ($a.Type -ne 0) { continue }
                        Add 'Scheduled task' $fo.Path $t.Path "$($a.Path) $($a.Arguments)"
                    }
                } catch { }          # a task that is being deleted
            }
        }
    } catch { & $unread 'Scheduled task' }
    try {
        foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction Stop)) {
            Add 'WMI subscription' 'root\subscription' $c.Name "$($c.ExecutablePath) $($c.CommandLineTemplate)"
        }
        foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer -ErrorAction Stop)) {
            Add 'WMI subscription' 'root\subscription' $c.Name "$($c.ScriptFileName) $($c.ScriptText)"
        }
    } catch { & $unread 'WMI subscription' }
    return $out.ToArray()
}

function Find-STPersistence {
    <# Autostart entries that reference the image. match = path (full path found) | name (only the file name). #>
    param([Parameter(Mandatory)][string]$Image)
    $rx = '(?i)(^|[\\/"\s])' + [regex]::Escape([IO.Path]::GetFileName($Image)) + '($|["\s,])'
    $out = @()
    foreach ($e in @(Get-STAutostartEntries)) {
        $cmd = if ($e.file -and $e.file -ieq $Image) { $Image } else { [string]$e.command }
        if (-not $cmd) { continue }
        $m = if ($cmd.IndexOf($Image, [StringComparison]::OrdinalIgnoreCase) -ge 0) { 'path' } elseif ($cmd -match $rx) { 'name' } else { $null }
        if ($m) { $out += [pscustomobject][ordered]@{ type = $e.type; location = $e.location; name = $e.name; command = $cmd; match = $m } }
    }
    return $out
}

function Test-STSharedImage {
    <#
        A program that runs whatever it is told: any Windows binary under %SystemRoot% that only
        administrators can change, or a validly signed script host / LOLBin (Policy.Interpreters, e.g. a
        per-user python.exe). Its path says nothing about the incident: every PowerShell task on the PC
        "points to" powershell.exe, and deleting it would break Windows. What matters is the script or
        program that used it. An unsigned "python.exe" in %TEMP% is not shared: it is the suspect.
    #>
    param([string]$Image, [bool]$ValidSignature = $false)
    if (-not $Image) { return $false }
    $sr = [Environment]::GetFolderPath('Windows')
    try { if ([SpyCut.Core.Policy]::IsUnder($Image, $sr) -and -not [SpyCut.Core.Acl]::IsUserWritable($Image)) { return $true } } catch { }
    return $ValidSignature -and [SpyCut.Core.Policy]::IsInterpreter($Image)
}

function Get-STCommandLineFiles {
    <#
        Existing files named by absolute local path on a command line (the script an interpreter ran).
        The command line is untrusted: it is only split into words (Policy.PathsOn) and each tested with
        File.Exists; nothing is executed or expanded. UNC paths are skipped (no network access), and a
        relative name is not found: the folder it was meant from is not known any more.
    #>
    param([string]$CommandLine, [string]$Image)
    $out = @()
    if (-not $CommandLine) { return $out }
    foreach ($t in [SpyCut.Core.Policy]::PathsOn($CommandLine)) {
        if ($t.IndexOfAny([IO.Path]::GetInvalidPathChars()) -ge 0) { continue }
        if ($Image -and $t -ieq $Image) { continue }
        try { if ([IO.File]::Exists($t) -and $out -notcontains $t) { $out += $t } } catch { }
    }
    return $out
}

function Test-STLoaderKilled {
    <# Did the response stop a program that had started the thief? #>
    param($Response)
    return [bool]@(@(Get-Prop $Response 'members' @()) | Where-Object { $_ -and $_.role -eq 'ancestor' -and $_.killed }).Count
}

function Get-STScriptFile {
    <#
        The script a script host ran: the first existing file with a script's file type on its command line, or $null. The
        type matters: later arguments may name the user's own documents, which must never be moved.
    #>
    param([string]$CommandLine, [string]$Image)
    if (-not $Image -or -not [SpyCut.Core.Policy]::RunsAnything($Image, $null)) { return $null }
    $types = '.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.mjs', '.cjs', '.wsf', '.wsh', '.hta', '.sct', '.py', '.pyw', '.pyc', '.pyz', '.jar', '.au3', '.a3x', '.ahk', '.lua', '.pl', '.rb', '.php'
    foreach ($f in @(Get-STCommandLineFiles -CommandLine $CommandLine -Image $Image)) {
        if ($types -contains [IO.Path]::GetExtension($f).ToLowerInvariant()) { return $f }
    }
    return $null
}

function Get-STLogonInfo {
    <# Logon type / source of the offender's logon session (Security 4624). #>
    param([string]$LogonId)
    if (-not $LogonId -or $LogonId -notmatch '^0x[0-9a-fA-F]+$') { return $null }
    $lo = '0x' + $LogonId.Substring(2).ToLowerInvariant(); $up = '0x' + $LogonId.Substring(2).ToUpperInvariant()
    $q = "*[System[EventID=4624] and EventData[Data[@Name='TargetLogonId']='$lo' or Data[@Name='TargetLogonId']='$up']]"
    try { $ev = Get-WinEvent -LogName Security -FilterXPath $q -MaxEvents 1 -ErrorAction Stop } catch { return $null }
    $x = [xml]$ev.ToXml(); $data = @{}
    foreach ($n in $x.Event.EventData.Data) { $data[$n.Name] = $n.'#text' }
    $types = @{ '2' = 'interactive (console)'; '3' = 'network'; '4' = 'batch (scheduled task)'; '5' = 'service'; '7' = 'unlock'; '8' = 'network (cleartext)'; '9' = 'new credentials (runas /netonly)'; '10' = 'remote interactive (RDP)'; '11' = 'cached interactive' }
    [pscustomobject][ordered]@{
        logonUtc = $ev.TimeCreated.ToUniversalTime().ToString('o'); logonType = "$($data['LogonType']) $($types[[string]$data['LogonType']])"
        account = "$($data['TargetDomainName'])\$($data['TargetUserName'])"; sourceIp = $data['IpAddress']; workstation = $data['WorkstationName']
        authPackage = $data['AuthenticationPackageName']; process = $data['ProcessName']
    }
}

function Invoke-STIncidentFileFacts {
    <# Facts about the image file itself (size, signature, SHA-256, Mark-of-the-Web): read before quarantine moves it. #>
    param([Parameter(Mandatory)]$Incident)
    $p = $Incident.process; $img = $p.image
    $errs = @()
    try {
        if ($img -and -not [SpyCut.Core.Policy]::IsLocalPath($img)) { $p.signature = 'not checked (not on a drive of this PC)' }      # a name out of an event: never reach for a server
        elseif ($img -and [IO.File]::Exists($img)) {
            $fi = New-Object IO.FileInfo $img
            $p.size = $fi.Length; $p.fileCreatedUtc = $fi.CreationTimeUtc.ToString('o')
            $r = [SpyCut.Core.Authenticode]::Verify($img)
            $p.signature = if ($r.SignerName) { "$($r.Status) ($($r.Kind), signer: $($r.SignerName))" } else { "$($r.Status)" }
            # A signed program in an admin-only folder (a vendor's service, say) gets different advice:
            # deleting its files or its service entry can break the PC and is rarely the right fix.
            $prot = $false
            try { $prot = ([string]$r.Status -eq 'Valid') -and -not [SpyCut.Core.Acl]::IsUserWritable($img) } catch { }
            $p | Add-Member -NotePropertyName signedProtected -NotePropertyValue $prot -Force
            $p | Add-Member -NotePropertyName sharedImage -NotePropertyValue (Test-STSharedImage $img ([string]$r.Status -eq 'Valid')) -Force
            if ($fi.Length -lt 512MB) { $p.sha256 = (Get-FileHash -LiteralPath $img -Algorithm SHA256).Hash }
            $mw = Get-STZoneIdentifier $img
            if ($mw) { $p.downloadedFrom = [pscustomobject]@{ zoneId = $mw.zoneId; hostUrl = $mw.hostUrl; referrerUrl = $mw.referrerUrl } }
        } elseif ($img) { $p.signature = 'file not found (already removed?)' }
    } catch { $errs += "file: $($_.Exception.Message)" }
    $Incident | Add-Member -NotePropertyName fileFactErrors -NotePropertyValue $errs -Force
}

function Invoke-STIncidentEnrichment {
    <# Everything that may take seconds (autostart scan, logon session, children); runs after containment and quarantine. #>
    param([Parameter(Mandatory)]$Incident, $Pump)
    $p = $Incident.process; $img = $p.image
    $en = [ordered]@{ persistence = @(); persistenceNote = $null; logon = $null; sessions = @(); spawned = @(); errors = @(Get-Prop $Incident 'fileFactErrors' @()) }
    try {
        $shared = Get-Prop $p 'sharedImage' $null
        if ($null -eq $shared -and $img) { $shared = Test-STSharedImage $img }
        if ($img -and $shared) {
            # Every PowerShell / cmd task "points to" the interpreter: look for what starts the script instead.
            $files = @(Get-STCommandLineFiles -CommandLine $p.commandLine -Image $img)
            foreach ($f in $files) { $en.persistence += @(Find-STPersistence -Image $f) }
            $en.persistenceNote = if ($files.Count) { "matched by the file on its command line ($($files -join ', ')), not by $([IO.Path]::GetFileName($img)) itself" }
                                  else { "not searched: $([IO.Path]::GetFileName($img)) is a shared Windows program or script host and its command line names no script file" }
        } elseif ($img) { $en.persistence = @(Find-STPersistence -Image $img) }
    } catch { $en.errors += "persistence: $($_.Exception.Message)" }
    try { $en.logon = Get-STLogonInfo $p.logonId } catch { $en.errors += "logon: $($_.Exception.Message)" }
    try { $en.sessions = @([SpyCut.Core.Sessions]::List() | ForEach-Object { [pscustomobject]@{ id = $_.SessionId; state = $_.State; user = $_.User; protocol = $_.Protocol; client = $_.ClientName; clientAddress = $_.ClientAddress } }) } catch { }
    try {
        if ($Pump -and $p.pid) {
            $created = if ($p.startedUtc) { [Nullable[datetime]]([datetime]::Parse($p.startedUtc, $null, 'RoundtripKind').ToUniversalTime()) } else { [Nullable[datetime]]$null }
            $en.spawned = @($Pump.Map.ChildrenOf([int]$p.pid, $created) | ForEach-Object { [pscustomobject]@{ utc = ConvertTo-STIso $_.CreatedUtc; pid = $_.Pid; image = $_.Image; commandLine = $_.CommandLine } })
        }
    } catch { $en.errors += "spawned: $($_.Exception.Message)" }
    $Incident.enrichment = [pscustomobject]$en
    $Incident.verdict = Get-STVerdictLine $Incident
    $Incident.dirty = $true
}

# ------------------------------------------------------------------ report text
function Test-STMayPredate {
    <#
        Caught while SpyCut was still learning: the program may have been on this PC, and reading the same data,
        before SpyCut was installed. Then the earlier reads went unseen and the theft must be assumed.
    #>
    param($Incident)
    return (Get-Prop $Incident 'mode') -eq 'Learn' -and (Get-Prop $Incident 'severity') -eq 'high' -and (Get-Prop $Incident 'kind') -ne 'session-copy'
}

function Format-STIncidentText {
    param([Parameter(Mandatory)]$Incident)
    $i = $Incident; $p = $i.process; $r = Get-Prop $i 'response'; $en = Get-Prop $i 'enrichment'
    $sb = New-Object Text.StringBuilder
    # Every line goes through here: a command line with a line break in it must not be able to add a section of its own.
    $L = { param($s) [void]$sb.AppendLine((Format-STOneLine $s 40000)) }
    $loc = { param($u) if ($u) { ([datetime]::Parse($u, $null, 'RoundtripKind')).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss.fff') } else { '-' } }
    & $L "SpyCut ALERT  ($($i.severity) severity, mode: $($i.mode))"
    & $L ('=' * 78)
    & $L ''
    & $L '1. VERDICT'
    & $L "   $($i.verdict)"
    & $L ''
    & $L '2. WHAT WAS TARGETED'
    foreach ($t in @($i.targets)) { & $L "   - $t" }
    & $L ''
    & $L '3. OFFENDING PROCESS'
    & $L "   PID:            $($p.pid)"
    & $L "   Image:          $($p.image)"
    & $L "   Command line:   $($p.commandLine)"
    & $L "   Started:        $(& $loc $p.startedUtc)"
    & $L "   Signature:      $($p.signature)"
    & $L "   SHA-256:        $($p.sha256)"
    if (Get-Prop $p 'size') { & $L "   Size:           $($p.size) bytes, file created $(& $loc $p.fileCreatedUtc)" }
    $dl = Get-Prop $p 'downloadedFrom'
    if ($dl) { & $L "   Downloaded from: $($dl.hostUrl)$(if ($dl.referrerUrl) { "  (page: $($dl.referrerUrl))" })  [zone $($dl.zoneId)]" }
    $sid = Get-Prop $p 'sessionId'; if ($null -eq $sid -or [int]$sid -lt 0) { $sid = '-' }
    & $L "   User:           $($p.user)  ($($p.userSid), logon $($p.logonId), session $sid)"
    & $L "   Parent:         $($p.parentPid)  $($p.parentImage)"
    & $L "   Parent cmdline: $($p.parentCommandLine)"
    if (@($p.ancestry).Count) { & $L "   Ancestry:       $((@($p.ancestry) | ForEach-Object { $a = [string]$_; if ($a -match '\|$') { $a + '(image unknown)' } else { $a } } | ForEach-Object { $_ -replace '\|', ' ' }) -join '  <-  ')" }
    if ($p.snapshotError) { & $L "   Note:           $($p.snapshotError)" }
    if ($en -and $en.logon) { & $L "   Logon session:  $($en.logon.logonType), account $($en.logon.account), from $($en.logon.sourceIp) $($en.logon.workstation) at $(& $loc $en.logon.logonUtc)" }
    if ($r -and @($r.connections).Count) {
        & $L '   Network connections at detection:'
        foreach ($c in @($r.connections) | Select-Object -First 30) { & $L "     PID $($c.pid)  $($c.local) -> $($c.remote)  $($c.state)" }
    }
    if ($r -and @($r.members | Where-Object { $_.role -ne 'offender' }).Count) {
        & $L '   Related processes:'
        foreach ($m in @($r.members | Where-Object { $_.role -ne 'offender' })) {
            & $L "     $($m.role) PID $($m.pid)  $($m.image)  [$(if ($m.killed) { 'killed' } elseif ($m.frozen) { 'was frozen' } else { 'running' })]$(if ($m.note) { " - $($m.note)" })"
        }
    }
    $b = Get-Prop $i 'browser'
    if ($b) {
        & $L "   Browser:        $(if ($b.pid) { "PID $($b.pid)  " })$(Format-STOneLine $b.image 400)"
        if ($b.commandLine) { & $L "   Its cmdline:    $(Format-STOneLine $b.commandLine 1000)" }
        if ($b.dataDir) { & $L "   Profile folder: $(Format-STOneLine $b.dataDir 400)" }
        if ($b.launcherImage) { & $L "   Started by:     PID $($b.launcherPid)  $(Format-STOneLine $b.launcherImage 400)" }
        if ($b.port) { & $L "   Port:           $($b.port)" }
    }
    if (Get-Prop $i 'closedBefore') { & $L "   Note:           $(Format-STOneLine $i.closedBefore 400)" }
    foreach ($x in @(Get-Prop $i 'related' @())) { & $L "   See also:       $($x.id) (PID $($x.pid) $(Format-STOneLine $x.image 300), less than a minute apart)" }
    if ($en -and @($en.spawned).Count) {
        & $L '   Processes it started:'
        foreach ($c in @($en.spawned) | Select-Object -First 20) { & $L "     $(& $loc $c.utc)  PID $($c.pid)  $($c.commandLine)" }
    }
    $shared = [bool](Get-Prop $p 'sharedImage' $false)
    if ($en -and @($en.persistence).Count) {
        & $L $(if ($shared) { '   AUTOSTART ENTRIES that start the file on its command line (check them):' }
               elseif (Get-Prop $p 'signedProtected' $false) { '   AUTOSTART ENTRIES pointing to this file:' }
               else { '   AUTOSTART ENTRIES pointing to this file (remove them):' })
        foreach ($x in @($en.persistence)) { & $L "     [$($x.type)] $($x.location) : $($x.name)  ->  $($x.command)$(if ($x.match -eq 'name') { '  (file name match only)' })" }
    }
    if ($en -and (Get-Prop $en 'persistenceNote')) { & $L "   Autostart scan: $($en.persistenceNote)" }
    & $L ''
    $leak = @(Get-STLeakText $i)
    if ($leak.Count) {
        & $L $(if (Get-STLeakVerdict $i) { '3a. DID ANYTHING LEAK?' } else { '3a. NETWORK TRAFFIC' })
        foreach ($x in $leak) { & $L "   $x" }
        & $L ''
    }
    & $L "4. TIMELINE ($($i.eventCount) event(s); first $(@($i.events).Count) listed)"
    foreach ($e in @($i.events)) { $ep = Get-Prop $e 'pid'; & $L "   $(& $loc $e.timeUtc)  $($e.type)  $(if ($ep) { "PID $ep  " })$($e.object)" ; if ($e.reason) { & $L "        reason: $($e.reason)" } }
    foreach ($x in @(Get-Prop $i 'relaunches' @())) {
        & $L "   $(& $loc $x.timeUtc)  RELAUNCH  PID $($x.pid) $($x.image)"
        & $L "        started by: $($x.creatorImage) (PID $($x.creatorPid)) - $($x.mechanism)"
    }
    & $L ''
    & $L '5. ACTIONS TAKEN'
    foreach ($a in @($i.actions)) { & $L "   $(& $loc $a.utc)  $($a.action): $($a.result)" }
    if ($r -and $r.armed -and $r.eventToKillMs -ge 0) {
        & $L ("   Timing from the audit event: freeze {0} ms, kill {1} ms, network blocked {2} ms." -f $r.eventToFreezeMs, $r.eventToKillMs, $(if ($r.eventToLockdownMs -ge 0) { $r.eventToLockdownMs } else { '-' }))
    }
    foreach ($q in @(Get-Prop $i 'quarantine' @())) {
        & $L "   quarantine: $($q.status) - $($q.originalPath)$(if ($q.reason) { " ($($q.reason))" })$(if ($q.quarantinePath) { " -> $($q.quarantinePath)" })"
    }
    $ua = [int](Get-Prop $i 'lockdownUndoCount' 0)
    if ($ua -gt 0) {
        & $L ''
        & $L "5a. ATTEMPTS TO TURN THE NETWORK BACK ON: $ua"
        if ($ua -ge $script:UndoRepeatThreshold) {
            & $L '   Something keeps trying to reconnect: this is likely still active malware. Keep the network off'
            & $L '   until a Microsoft Defender Offline scan has found and removed it.'
        }
        & $L '   Each attempt was undone at once. Only the Restore shortcut, emergency-restore or uninstalling'
        & $L '   SpyCut lift the lockdown. If it was you, use one of those.'
        $list = @(Get-Prop $i 'lockdownUndo' @())
        foreach ($x in $list) {
            & $L "   $(& $loc $x.utc)  #$($x.number)  $((@($x.changes)) -join '; ')"
            & $L "        $(if ($x.ok) { 're-applied' } else { 'REPAIR INCOMPLETE' }) after $($x.ms) ms: $((@($x.repairs) + @(@($x.failures) | ForEach-Object { "FAILED $_" })) -join '; ')"
            foreach ($s in @(Get-Prop $x 'suspects' @())) { & $L "        started just before: PID $($s.pid)  $($s.image)  $($s.commandLine)" }
        }
        if ($ua -gt $list.Count) { & $L "   (first $($list.Count) of $ua listed)" }
    }
    & $L ''
    & $L '6. WHAT TO DO NOW'
    if ($i.severity -eq 'low' -and $b) {
        & $L '   Nothing was stopped. If you did this yourself (a developer tool, browser automation), all is well: with'
        & $L '   install.ps1 -DeveloperMode SpyCut no longer reports it. If you know nothing about it, close the browser,'
        & $L '   run a Microsoft Defender Offline scan and find out what the program named above is.'
    } elseif ($i.severity -eq 'low' -and -not (Test-STBrowserBoxDue $i) -and @(@($i.events) | Where-Object { $_ -and (Get-Prop $_ 'gone' $false) }).Count) {
        & $L '   Most likely nothing. A known, signed browser read a file in the folder of another browser that was gone right'
        & $L '   after. Browsers create and delete such files all the time, but SpyCut could not look into it any more. No'
        & $L '   file with passwords or cookies was read under its own name.'
        & $L "   What started it is shown above under 'Parent'."
    } elseif ($i.severity -eq 'low' -and -not (Test-STBrowserBoxDue $i)) {
        & $L '   Nothing. A known, signed browser looked into the settings file of another browser ("Local State"), as'
        & $L '   browsers do on their first start to see what they could import. It opened no passwords and no cookies.'
        & $L "   What started it is shown above under 'Parent'."
    } elseif ($i.severity -eq 'low') {
        & $L '   A validly signed browser read another browser''s data (e.g. Edge importing from Chrome).'
        & $L '   If you did not start an import, check that app''s settings (e.g. Edge "import from Chrome on each launch").'
    } else {
        $theft = {
            param([string]$First)
            & $L $First
            & $L '     Telegram, on your phone: Settings > Devices, end the session of THIS PC (a thief''s copy of it ends too),'
            & $L '     log in here again, then end all other sessions; Discord: change password (revokes the token);'
            & $L '     Google/Microsoft: sign out of all sessions; move crypto funds to a new wallet with a new seed.'
            if (@(Get-Prop $i 'appIds' @()) -contains 'ssh') {
                & $L '     SSH: remove the public half of every key in your .ssh folder wherever it is registered (GitHub, GitLab,'
                & $L '     "authorized_keys" on your servers), then make new keys. A new passphrase on the old key does not help.'
            }
        }
        $predates = Test-STMayPredate $i
        if ($predates) {
            & $L '   SOMETHING ON THIS PC ALREADY READS YOUR CREDENTIALS. SpyCut is still in its learning phase, so this'
            & $L '   program may have been here before SpyCut and may have read the same data many times unseen.'
            & $L '   Unless you know the program and it is harmless (section 7), assume the data is stolen:'
            & $theft '   - From ANOTHER device: change your passwords;'
        }
        $lv = Get-STLeakVerdict $i
        if ($lv -eq 'likely' -and -not $predates) { & $theft '   - Assume your data was stolen (section 3a). From ANOTHER device, now: change your passwords;' }
        & $L '   - Run a full Microsoft Defender Offline scan (Windows Security > Virus & threat protection > Scan options).'
        if ((Get-Prop $i 'kind') -eq 'session-copy') {
            $copy = @(@($i.events) | ForEach-Object { $_.object } | Where-Object { $_ }) | Select-Object -First 1
            & $L "   - Delete the folder '$copy': it holds a copy of your Telegram login. If the program above is"
            & $L '     your own Telegram, do not delete the program; it was only pointed at the copy.'
            & $L '   - The copy is a clone of THIS PC''s Telegram session, so "terminate other sessions" does not end it.'
            & $L '     On your phone: Settings > Devices, terminate the session of this PC (that ends the copy too).'
            & $L '     Then log in again on this PC and terminate all other sessions.'
        } elseif ($b -and $b.subjectIsBrowser) {
            & $L '   - Do NOT delete the browser: it is your own, something else used it. That is what has to go'
            & $L "     $(if ($b.launcherImage) { "('Started by' in section 3)." } else { '(it was no longer running, so SpyCut cannot name it).' })"
            if ($b.place -eq 'copy') { & $L "   - Delete the folder '$(Format-STOneLine $b.dataDir 400)': it holds a copy of your cookies and passwords." }
        } elseif ($shared) {
            & $L "   - Do NOT delete $([IO.Path]::GetFileName([string]$p.image)): it is part of Windows or a script host that"
            & $L '     something else used. The command line and the parent process above show what ran it: remove'
            & $L '     that script or program, and the autostart entries that start it, not this file.'
        } elseif (Get-Prop $p 'signedProtected' $false) {
            & $L '   - Read section 7 first: this program is validly signed and installed in a folder only'
            & $L '     administrators can change. If it is software you installed, do not delete its files or'
            & $L '     services; update it, change its settings or uninstall it through Windows Settings.'
        } else {
            & $L '   - Delete the file shown above and every autostart entry listed for it.'
        }
        if (-not $predates -and $lv -ne 'likely') {
            & $theft $(if ($lv -eq 'none') { '   - Nothing was seen leaving (section 3a). To be completely safe, from ANOTHER device: change your passwords;' }
                       else { '   - If the theft may have succeeded, from ANOTHER device: change your passwords;' })
        }

        if ($r -and $r.armed -and (Test-STNetworkBlocked $i)) {
            & $L '   - The network stays OFF until you restore it. Restore only after reading this report:'
            if ($script:RestoreShortcut) { & $L "     double-click the '$($script:RestoreShortcut)' shortcut on your Desktop (it asks for administrator rights)." }
            & $L '     If that shortcut is missing: double-click emergency-restore.cmd in %ProgramData%\SpyCut\app'
            & $L '     (it asks for administrator rights). It also turns network adapters back on.'
            & $L '     Turning the firewall off, resetting it or re-enabling'
            & $L '     adapters does NOT bring the network back: SpyCut blocks it again at once, whoever tries it.'
        }
    }
    & $L ''
    & $L '7. COULD THIS BE A FALSE POSITIVE?'
    & $L '   Is the process signed by a vendor you know? Did you just install or update it? Is it a backup,'
    & $L '   sync or security tool? If so it can be whitelisted (path + signature) from the Restore UI.'
    & $L '   A quarantined file is kept (not deleted) and can be restored from there.'
    & $L ''
    & $L "Incident id: $($i.id)   detected: $(& $loc $i.detectedUtc)"
    foreach ($d in @(Get-Prop $i 'restoreDecisions' @())) { $t = Get-Prop $d 'text'; if ($t) { [void]$sb.Append([string]$t) } }
    return $sb.ToString()
}

function Get-STIncidentJson {
    param([Parameter(Mandatory)]$Incident)
    $copy = $Incident | Select-Object -Property * -ExcludeProperty dirty, written, isNew, lateResponse, reportBase, notified, quiet
    return ($copy | ConvertTo-Json -Depth 8)
}

function Write-STIncidentReport {
    param([Parameter(Mandatory)]$Incident)
    if (-not $Incident.reportBase) { return }
    $txt = "$($Incident.reportBase).txt"; $json = "$($Incident.reportBase).json"
    Assert-STRuntimePath $txt; Assert-STRuntimePath $json
    $dir = Split-Path -Parent $txt
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $out = @{ text = $null; json = $null }
    $write = {
        # Decisions the Restore window added to the JSON on disk survive this rewrite.
        if ([IO.File]::Exists($json)) {
            try {
                $disk = Read-STText $json | ConvertFrom-Json
                $dd = @(Get-Prop $disk 'restoreDecisions' @())
                if ($dd.Count -gt @(Get-Prop $Incident 'restoreDecisions' @()).Count) { $Incident | Add-Member -NotePropertyName restoreDecisions -NotePropertyValue $dd -Force }
            } catch { }
        }
        $out.text = Format-STIncidentText $Incident
        $out.json = Get-STIncidentJson $Incident
        # JSON first, both atomically: readers (Restore window, field test) never see a half-written report,
        # and a .txt without its .json only ever means a tamper / health report.
        Write-STAtomicText -Path $json -Text $out.json -Encoding (New-Object Text.UTF8Encoding($false))
        Write-STAtomicText -Path $txt -Text $out.text -Encoding (New-Object Text.UTF8Encoding($true))     # BOM so Notepad shows non-ASCII paths correctly
    }
    # Under the data lock (the Restore window appends decisions); without it if the lock cannot be had for any
    # reason: a report that is not serialized is better than none.
    try { [void](Invoke-STLocked -Script $write -TimeoutMs 10000) }
    catch { Write-STLog WARN "report written without the data lock: $($_.Exception.Message)"; & $write }
    $text = $out.text; $jsonText = $out.json
    if ($script:DesktopEnabled -and -not (Get-Prop $Incident 'quiet' $false)) { try { Publish-STIncidentToDesktops -Incident $Incident -Text $text -Json $jsonText } catch { Write-STLog ERROR "desktop copy failed: $_" } }
    $Incident.dirty = $false; $Incident.written = $true
}

function Sync-STIncidentReports {
    <# Writes dirty reports; forgets incidents idle for a while. #>
    foreach ($k in @($script:Incidents.Keys)) {
        $inc = $script:Incidents[$k]
        if ($inc.dirty) { try { Write-STIncidentReport $inc } catch { Write-STLog ERROR "report write failed: $_" } }
        $last = [datetime]::Parse($inc.lastUtc, $null, 'RoundtripKind')
        if (([datetime]::UtcNow - $last).TotalMinutes -gt $script:IncidentIdleMinutes -and -not $inc.dirty) { $script:Incidents.Remove($k) }
    }
}

# ------------------------------------------------------------------ Desktop copies, message box, event log
function Get-STSessionDesktops {
    <# Interactive sessions with their user's Desktop folder (from the user's own hive; cached 10 min). #>
    $out = @()
    $profiles = $null
    foreach ($s in [SpyCut.Core.Sessions]::List()) {
        if (-not $s.UserSid) { continue }
        $c = $script:DesktopCache[$s.UserSid]
        if (-not $c -or ([datetime]::UtcNow - $c.Utc).TotalMinutes -gt 10) {
            if (-not $profiles) { $profiles = @(Get-STUserProfiles) }
            $u = $profiles | Where-Object { $_.Sid -eq $s.UserSid } | Select-Object -First 1
            if (-not $u) { continue }
            $c = @{ Utc = [datetime]::UtcNow; Desktop = (Get-STUserFolders -User $u).Desktop }
            $script:DesktopCache[$s.UserSid] = $c
        }
        $out += [pscustomobject]@{ SessionId = $s.SessionId; State = $s.State; UserSid = $s.UserSid; User = $s.User; Desktop = $c.Desktop }
    }
    return $out
}

function Get-STReportSids {
    <# SIDs of the real users logged on right now (each gets a copy of a report). #>
    return @([SpyCut.Core.Sessions]::List() | ForEach-Object { [string]$_.UserSid } | Where-Object { $_ -match '^S-1-(5-21|12-1)(-\d+)+$' } | Select-Object -Unique)
}

function Publish-STIncidentToDesktops {
    <#
        Copies the report into the report folder of every logged-on user, inside the install folder
        (%ProgramData%\SpyCut\user-reports\<SID>: written by SYSTEM, readable only by that user). The
        "SpyCut reports" shortcut on the user's Desktop opens it; nothing is written to the Desktop
        itself. One copy per user, rewritten as the incident grows. (The record keeps its old name,
        desktopCopies.)
    #>
    param([Parameter(Mandatory)]$Incident, [string]$Text, [string]$Json)
    $leaf = Split-Path -Leaf $Incident.reportBase
    $copies = @($Incident.desktopCopies)
    $doneSids = @{}
    foreach ($s in [SpyCut.Core.Sessions]::List()) {
        $sid = [string]$s.UserSid
        if (-not $sid -or $sid -notmatch '^S-1-(5-21|12-1)(-\d+)+$' -or $doneSids.ContainsKey($sid)) { continue }
        $doneSids[$sid] = 1
        $prev = $copies | Where-Object { $_.userSid -eq $sid } | Select-Object -First 1
        $txt = $null; $err = $null
        try {
            $dir = Get-STUserReportDir $sid
            if (-not [IO.Directory]::Exists($dir)) { $dir = Initialize-STUserReportDir -Sid $sid }      # a profile created after install
            $txt = Join-Path $dir "$leaf.txt"
            Write-STAtomicText -Path (Join-Path $dir "$leaf.json") -Text $Json -Encoding (New-Object Text.UTF8Encoding($false))
            Write-STAtomicText -Path $txt -Text $Text -Encoding (New-Object Text.UTF8Encoding($true))
        } catch { $err = $_.Exception.Message }
        if (-not $prev) {
            $copies += [pscustomobject]@{ userSid = $sid; user = $s.User; path = $txt; ok = (-not $err); error = $err }
            if ($err) { Write-STLog WARN "report copy for $($s.User) not written: $err" }
        }
    }
    $Incident.desktopCopies = $copies
}

function Test-STNetworkBlocked {
    <# Lockdown in place for this incident: firewall rules, an earlier lockdown, or the adapter fallback. #>
    param([Parameter(Mandatory)]$Incident)
    $r = Get-Prop $Incident 'response'
    if ($r -and ((Get-Prop $r 'lockdownOk' $false) -or (Get-Prop $r 'lockdownAlreadyActive' $false))) { return $true }
    return [bool](@(@(Get-Prop $Incident 'actions' @()) | Where-Object { $_.action -eq 'disable adapters' -and [string]$_.result -like 'ok*' }).Count)
}

function Get-STAlertText {
    param([Parameter(Mandatory)]$Incident, [string]$RestoreHint)
    $p = [pscustomobject]@{ image = Format-STOneLine $Incident.process.image 400 }; $r = $Incident.response
    $what = (@($Incident.targets) | Select-Object -First 3 | ForEach-Object { Format-STOneLine $_ 400 }) -join "`n  "
    $b = if ([string](Get-Prop $Incident 'kind') -like 'browser-*') { Get-Prop $Incident 'browser' } else { $null }
    $lead = if ($b) { 'A program is getting at your cookies and passwords through your browser:' } elseif ((Get-Prop $Incident 'kind') -eq 'session-copy') { 'A program was started on a COPY of your Telegram session (whoever runs it is logged in as you):' } else { 'A program read your saved passwords or session data:' }
    $report = if (@($Incident.desktopCopies | Where-Object { $_.ok }).Count) { "the report in '$(Get-STReportFolderName)' (the shortcut on your Desktop):`n  $(Split-Path -Leaf $Incident.reportBase).txt" } else { "the report in %ProgramData%\SpyCut\reports ($(Split-Path -Leaf $Incident.reportBase).txt)" }
    if ($b) { $what = Format-STOneLine ($b.text.Substring(0, 1).ToUpperInvariant() + $b.text.Substring(1)) 500 }
    if ($Incident.severity -eq 'low' -and $b) {
        return @{ Title = 'SpyCut: your browser is being controlled or examined'
                  Text = "$($p.image)`n  $what.`n`nNothing was stopped. If you did this yourself (a developer tool), all is well. If not, read $report." }
    }
    if ($Incident.severity -eq 'low') {
        return @{ Title = 'SpyCut: one browser read another browser''s saved data'
                  Text = "A known, signed app read data of another app:`n  $($p.image)`n  $what`n`nThis is usually an import (for example Edge importing from Chrome). Nothing was stopped.`nDetails: $report" }
    }
    if ((Test-STRespondingMode $Incident.mode) -and (-not $r -or -not $r.armed)) {
        return @{ Title = 'SpyCut: suspicious access to saved passwords (NOT stopped)'
                  Text = "$lead`n  $($p.image)`n  $what`n`nSpyCut did NOT stop it: it saw this too late (for example, it happened before SpyCut started) or could not respond. The program may still be running and the network is on.`n`nRead ${report}: it says what to do now." }
    }
    if (-not $r -or -not $r.armed) {
        return @{ Title = 'SpyCut (Test mode): suspicious access to saved passwords'
                  Text = "$lead`n  $($p.image)`n  $what`n`nTest mode: nothing was stopped. In Armed mode it would have been killed and the network blocked.`nRead $report." }
    }
    $net = if (Test-STNetworkBlocked $Incident) { 'The network is now OFF to block the upload.' } else { 'WARNING: the network could not be blocked.' }
    $k = if ($r.killed) { 'SpyCut stopped the program.' } elseif ($r.offenderGone) { "The program had already exited.$(if (Test-STLoaderKilled $r) { ' SpyCut stopped the one that had started it.' })" }
         elseif (Get-Prop $r 'offenderProtected' $false) { 'It is part of Windows, so SpyCut did not stop it.' } else { 'The program could NOT be stopped.' }
    $title = if (-not (Test-STNetworkBlocked $Incident)) { 'SpyCut: possible password theft, network NOT blocked' }
             elseif ($r.killed) { 'SpyCut: possible password theft stopped' } else { 'SpyCut: possible password theft, network blocked' }
    $hint = if ($RestoreHint) { $RestoreHint } else { 'double-click emergency-restore.cmd in %ProgramData%\SpyCut\app (it asks for administrator rights)' }
    $end = if (Test-STNetworkBlocked $Incident) { "Read $report.`nTo get the network back after reading it: $hint." } else { "Unplug the network cable or turn Wi-Fi off now, then read $report." }
    # Learning mode: a program that was here before SpyCut may have done this many times already.
    $old = if (Test-STMayPredate $Incident) { "`n`nSpyCut was installed only recently: this program may have been on this PC, and reading your passwords, before that. Change your passwords from another device." } else { '' }
    $sent = switch (Get-STLeakVerdict $Incident) {
        'none'     { ' It sent nothing to the network after reading.' }
        'possible' { " After reading, it sent $(Format-STBytes $Incident.network.bytesAfterRead) to the network: probably little or nothing was stolen, but it is not certain." }
        'likely'   { "`n`nAfter reading, it sent $(Format-STBytes $Incident.network.bytesAfterRead) to the network: ASSUME YOUR DATA WAS STOLEN.$(if (-not $old) { ' Change your passwords from another device.' })" }
        default    { '' }
    }
    return @{ Title = $title
              Text = "$lead`n  $($p.image)`n  $what`n`n$k $net$sent$old`n`n$end" }

}

function Send-STUserMessage {
    <# One non-blocking message box in every active session (only the watcher and rediscover enable them). Returns how many were sent. #>
    param([Parameter(Mandatory)][string]$Title, [Parameter(Mandatory)][string]$Text)
    if (-not $script:MessageBoxEnabled) { return 0 }
    $n = 0
    foreach ($s in [SpyCut.Core.Sessions]::List()) {
        if ($s.State -eq 'Active' -and [SpyCut.Core.Sessions]::SendMessage($s.SessionId, $Title, $Text)) { $n++ }
    }
    return $n
}

function Test-STUserPresent {
    <# Would a message box reach anybody right now? #>
    if (-not $script:MessageBoxEnabled) { return $false }
    return @([SpyCut.Core.Sessions]::List() | Where-Object { $_.State -eq 'Active' }).Count -gt 0
}

function Send-STIncidentAlert {
    <# One non-blocking message box per active session (WTSSendMessage from the SYSTEM watcher). #>
    param([Parameter(Mandatory)]$Incident, [string]$RestoreHint)
    if ($Incident.notified -or -not $script:MessageBoxEnabled) { return 0 }
    $m = Get-STAlertText -Incident $Incident -RestoreHint $RestoreHint
    $n = 0
    foreach ($s in [SpyCut.Core.Sessions]::List()) {
        if ($s.State -ne 'Active') { continue }
        if ([SpyCut.Core.Sessions]::SendMessage($s.SessionId, $m.Title, $m.Text)) { $n++ }
    }
    $Incident.notified = $true
    return $n
}

function Write-STEventLogEntry {
    <# Application log, source SpyCut. Ids: 2001 low, 3001 high (Armed, Learn), 3002 high (Test), 3010 relaunch, 3100 tamper/health. #>
    param([Parameter(Mandatory)][int]$Id, [Parameter(Mandatory)][string]$Message, [ValidateSet('Information', 'Warning', 'Error')][string]$Type = 'Warning')
    if (-not $script:EventLogEnabled) { return }
    try {
        if ($Message.Length -gt 31000) { $Message = $Message.Substring(0, 31000) + ' [...]' }
        [Diagnostics.EventLog]::WriteEntry($script:EventSource, $Message, [Diagnostics.EventLogEntryType]$Type, $Id)
    } catch { Write-STLog WARN "event log write failed: $($_.Exception.Message)" }
}

function Write-STIncidentEventLog {
    param([Parameter(Mandatory)]$Incident, [switch]$Relaunch)
    $id = if ($Relaunch) { 3010 } elseif ($Incident.severity -eq 'low') { 2001 } elseif (Test-STRespondingMode $Incident.mode) { 3001 } else { 3002 }
    $type = if ($Incident.severity -eq 'low') { 'Warning' } else { 'Error' }
    Write-STEventLogEntry -Id $id -Type $type -Message ("$($Incident.verdict)`r`n`r`n" + (Get-STIncidentJson $Incident))
}

# ------------------------------------------------------------------ state.json: lockdown record, hotlist, quarantine
function Test-STEndedAfter {
    <# Did a restore end the lockdown after this response had applied its own? By the id of the restore; without one by its time. #>
    param($State, $Response)
    $e = Get-Prop (Get-Prop $State 'lockdown') 'endedUtc'
    if (-not $e) { return $false }
    $id = [string](Get-Prop (Get-Prop $State 'lockdown') 'endId'); $before = Get-Prop $Response 'EndIdBefore'
    if ($id -and $null -ne $before -and $before -ne [SpyCut.Core.LockdownGuard]::UnknownEnd) { return $id -cne [string]$before }
    try { $ended = if ($e -is [datetime]) { $e.ToUniversalTime() } else { [datetime]::Parse([string]$e, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } } catch { return $false }
    $ms = [double](Get-Prop $Response 'EventToLockdownMs' -1)
    $at = [datetime](Get-Prop $Response 'EventUtc' ([datetime]::MinValue))
    if ($ms -lt 0 -or $at -eq [datetime]::MinValue) { return $false }
    return $ended -gt $at.AddMilliseconds($ms)
}

function Save-STResponseState {
    <# Lockdown record (extended, never restarted), relaunch hotlist (while a lockdown is active), quarantine records. #>
    param([string]$IncidentId, $Response, [object[]]$Adapters = @(), $Hotlist, [object[]]$Quarantine = @())
    $paths = Get-STPaths
    Invoke-STLocked {
        $state = Open-STState
        $adaptersOff = @($Adapters | Where-Object { $_ -and $_.ok }).Count -gt 0
        # One rule on and the rest failed is not a lockdown that holds, but it must be recorded to be undone.
        $partial = [bool]($Response -and $Response.Lockdown -and @($Response.Lockdown.RulesEnabled).Count)
        $lockedNow = $Response -and $Response.Armed -and ($Response.LockdownOk -or $adaptersOff -or $partial)
        # The user restored the network before this record was written: that restore already undid this lockdown.
        if ($lockedNow -and -not $adaptersOff -and -not (Test-STLockdownActive $state) -and (Test-STEndedAfter -State $state -Response $Response)) { $lockedNow = $false }
        if ($lockedNow) {
            $method = if ($Response.LockdownOk -and $Response.Lockdown -and $Response.Lockdown.Method) { [string]$Response.Lockdown.Method }
                      elseif ($Response.LockdownOk) { 'firewall' }
                      else { @(@(if ($adaptersOff) { 'adapters' }) + @(if ($partial) { 'firewall' })) -join '+' }
            $rules = if ($Response.Lockdown) { [string[]]@($Response.Lockdown.RulesEnabled) } else { @() }
            $prof = if ($Response.Lockdown) { [int[]]@($Response.Lockdown.ProfilesTurnedOn) } else { @() }
            $wfp = [bool]($Response.LockdownOk -and $Response.Lockdown -and $Response.Lockdown.WfpOk)
            [void](Set-STLockdownRecord -State $state -IncidentId $IncidentId -Method $method -Rules $rules -ProfilesTurnedOn $prof -Adapters $Adapters -Wfp:$wfp)
        }
        if ($Hotlist -and (Test-STLockdownActive $state)) {
            $state | Add-Member -NotePropertyName hotlist -NotePropertyValue @($Hotlist.Snapshot() | ForEach-Object { ConvertTo-STHotRecord $_ }) -Force
        }
        if (@($Quarantine).Count) {
            $q = @(); if ($state.PSObject.Properties['quarantine']) { $q = @($state.quarantine) }
            foreach ($x in $Quarantine) { if ($x -and $x.status -in 'quarantined', 'locked') { $q += $x } }
            $state | Add-Member -NotePropertyName quarantine -NotePropertyValue $q -Force
        }
        Save-STJson -InputObject $state -Path $paths.State -Depth 12
    }
}

# ------------------------------------------------------------------ orchestration (called by the watcher per item)
function Invoke-STIncidentPipeline {
    <#
        Everything after containment for one pump item. Order: adapter fallback -> state -> report +
        Desktop -> message box -> event log -> enrichment -> quarantine -> report update.
        Returns the incident.
    #>
    param([Parameter(Mandatory)]$Item, [Parameter(Mandatory)][string]$Mode, $Pump, $Options)
    if ($Options -and $Options.PSObject.Properties['restoreShortcut']) { $script:RestoreShortcut = [string]$Options.restoreShortcut }
    $inc = Add-STIncidentItem -Item $Item -Mode $Mode
    $r = $Item.Response
    $relaunch = $Item.Type -eq 'relaunch'
    $late = [bool]$inc.lateResponse        # the incident was open already and has only now got its response
    # A further event of a known incident: the 1-second flush (Sync-STIncidentReports) rewrites the report.
    if (-not $inc.isNew -and -not $r -and -not $relaunch) {
        # Only settings were read so far, now passwords or cookies: the box that was not needed is due.
        if ($inc.severity -eq 'low' -and -not $inc.notified -and $inc.kind -eq 'crossapp' -and (Test-STBrowserBoxDue $inc)) {
            try { [void](Send-STIncidentAlert -Incident $inc) } catch { Write-STLog ERROR "message box failed: $_" }
        }
        return $inc
    }
    $adapters = @()

    # 1. fallback: firewall lockdown failed -> disable adapters (slow, CIM; only when needed)
    if ($r -and $r.Armed -and $r.LockdownAttempted -and -not $r.LockdownOk -and -not $r.LockdownAlreadyActive) {
        try {
            $adapters = @(Invoke-STAdapterLockdown)
            $ok = @($adapters | Where-Object { $_.ok })
            $inc.actions = @($inc.actions) + [pscustomobject]@{ utc = [datetime]::UtcNow.ToString('o'); action = 'disable adapters'
                result = $(if ($ok.Count) { "ok - $(($ok | ForEach-Object { $_.name }) -join ', ')" } else { "FAILED - $(($adapters | ForEach-Object { $_.error }) -join '; ')" }) }
            if ($ok.Count) {
                $Pump.Responder.LockdownActive = $true
                if ($Pump.Responder.Guard) { $Pump.Responder.Guard.Arm($false, [string[]]@(), [string[]]@($ok | ForEach-Object { [string]$_.interfaceGuid })) }
            }
        } catch { $inc.actions = @($inc.actions) + [pscustomobject]@{ utc = [datetime]::UtcNow.ToString('o'); action = 'disable adapters'; result = "FAILED - $($_.Exception.Message)" } }
        $inc.verdict = Get-STVerdictLine $inc
    }

    # 2. hotlist <-> incident link, state.json
    if ($r -and $r.Armed -and $Pump) {
        if ($r.Key) { [void]$Pump.Hot.SetIncidentId($r.Key, $inc.id) }
        try { Save-STResponseState -IncidentId $inc.id -Response $r -Adapters $adapters -Hotlist $Pump.Hot } catch { Write-STLog ERROR "state update failed: $_" }
    }

    # 2a. what did it send? Everything is contained already; the last trace events take about 0.1 s to arrive, and
    #     the message box should say it. Without them (1 s at most) the box goes out all the same.
    $weigh = $r -and $Pump -and $inc.severity -eq 'high' -and ($inc.isNew -or $late)
    if ($weigh) { try { Update-STIncidentNetwork -Incident $inc -Response $r -Pump $Pump } catch { Write-STLog ERROR "network accounting failed: $_" } }

    # 2b. thieves close the browser first, so that its files are free: a fact for the report, no reason to act
    if ($inc.isNew -and $Pump -and $inc.severity -eq 'high' -and $inc.kind -in 'alert', 'verify-failed') {
        try {
            foreach ($a in @($inc.appIds)) {
                $n = $Pump.Browsers.ClosedBefore($a, $Item.Event.TimeUtc, 60, $Pump.Map)
                if ($n) { $inc | Add-Member -NotePropertyName closedBefore -NotePropertyValue $n -Force; break }
            }
        } catch { Write-STLog WARN "browser closed before the read: $_" }
    }

    # 3. report (+ Desktop copies), message box, event log. A failed report must not cost the user the box, the
    #    event log entry or the quarantine; the incident stays dirty and the 1-second flush tries again.
    try { Write-STIncidentReport $inc } catch { $inc.dirty = $true; Write-STLog ERROR "report write failed: $_" }
    if (($inc.isNew -or $late) -and -not $relaunch -and (Test-STBrowserBoxDue $inc)) {
        $hint = if ($Options -and $Options.restoreShortcut) { "double-click the '$($Options.restoreShortcut)' shortcut on your Desktop" } else { $null }
        try { [void](Send-STIncidentAlert -Incident $inc -RestoreHint $hint) } catch { Write-STLog ERROR "message box failed: $_" }
    }
    if ($inc.isNew -or $late -or $relaunch) { Write-STIncidentEventLog -Incident $inc -Relaunch:$relaunch }

    # 4. facts of the image file (fast; must be read before quarantine moves the file)
    if ($inc.isNew -or $late) {
        # A late response: the facts are known already, but its hotlist entry still needs the hash.
        if (-not $inc.process.sha256) { try { Invoke-STIncidentFileFacts -Incident $inc } catch { Write-STLog ERROR "file facts failed: $_" } }
        if ($Pump -and $inc.process.sha256 -and $inc.process.image) { $Pump.Hot.SetHash([string]$inc.process.image, [string]$inc.process.sha256, [int64]$inc.process.size) }
    }

    # 5. quarantine (before the slow enrichment: nothing should delay it): killed images (Armed, option on) or what would be quarantined (Test)
    $doQ = [bool]$r -and ($null -eq $Options -or $Options.quarantine)
    if ($doQ) {
        $images = @()
        foreach ($m in @($r.Members)) {
            $eligibleRole = $m.Role -eq 'offender' -or ($m.Role -eq 'sibling' -and $m.Belongs) -or ($m.Role -eq 'ancestor' -and ($m.Killed -or (-not $r.Armed -and -not $m.Note)))
            if ($eligibleRole -and $m.Image -and ((-not $r.Armed) -or $m.Killed)) {
                $images += [string]$m.Image
                # A script host between the thief and its loader: its script, too (D87).
                if ($m.Role -eq 'ancestor') { $sf = Get-STScriptFile -CommandLine $m.CommandLine -Image $m.Image; if ($sf) { $images += $sf } }
            }
        }
        if ($r.OffenderGone -and $r.Offender -and $r.Offender.Image) { $images += [string]$r.Offender.Image }
        # A script host is part of Windows or an installed tool: what goes to quarantine is the script it ran.
        if ($inc.isNew -and $inc.severity -eq 'high' -and ((-not $r.Armed) -or $r.Killed -or $r.OffenderGone)) {
            $sf = Get-STScriptFile -CommandLine $inc.process.commandLine -Image $inc.process.image
            if ($sf) { $images += $sf }
        }
        # The loader that started the browser and left. Invoke-STQuarantine takes only unsigned programs, from user folders or new ones.
        $b = Get-Prop $inc 'browser'
        if ($b -and $inc.isNew -and $b.launcherImage -and -not ($b.launcherPid -and [SpyCut.Core.Proc]::GetImagePath([int]$b.launcherPid))) { $images += [string]$b.launcherImage }
        $qrecs = @()
        foreach ($img in ($images | Select-Object -Unique)) {
            if (@($inc.quarantine | Where-Object { $_.originalPath -eq $img -and $_.status -in 'quarantined', 'locked' }).Count) { continue }
            # One call: it retries the move itself while the killed image is still mapped. Calling it again
            # would stack Deny ACEs and reboot-time moves and lose the original ACL.
            $q = Invoke-STQuarantine -Image $img -IncidentId $inc.id -Filter $(if ($Pump) { $Pump.Filter } else { $null }) -Test:(-not $r.Armed)
            $qrecs += $q
            $inc.quarantine = @($inc.quarantine) + $q
        }
        if ($r.Armed -and @($qrecs | Where-Object { $_.status -in 'quarantined', 'locked' }).Count) {
            try { Save-STResponseState -IncidentId $inc.id -Quarantine $qrecs } catch { Write-STLog ERROR "state (quarantine) update failed: $_" }
        }
    }

    # 6. slow enrichment: autostart entries, logon session, children
    if ($inc.isNew) {
        try { Invoke-STIncidentEnrichment -Incident $inc -Pump $Pump } catch { Write-STLog ERROR "enrichment failed: $_" }
    }
    # A program that was not stopped (Test mode, a failed kill) has gone on sending: count again.
    if ($weigh -and -not ($r.Killed -or $r.OffenderGone)) { try { Update-STIncidentNetwork -Incident $inc -Response $r -Pump $Pump } catch { Write-STLog ERROR "network accounting failed: $_" } }
    $inc.verdict = Get-STVerdictLine $inc
    $inc.dirty = $true
    try { Write-STIncidentReport $inc } catch { Write-STLog ERROR "report write failed: $_" }
    # Low severity: the Desktop copy above is final; later reads of the same pair only update the install folder.
    if ($inc.severity -eq 'low') { $inc | Add-Member -NotePropertyName quiet -NotePropertyValue $true -Force }
    return $inc
}

function ConvertFrom-STGuardAttempt {
    <# Plain, JSON-friendly view of a SpyCut.Core.GuardAttempt, with processes started in the 10 s before it. #>
    param([Parameter(Mandatory)]$Attempt, $Pump)
    $suspects = @()
    if ($Pump) {
        try {
            foreach ($p in @($Pump.Map.StartedBetween($Attempt.Utc.AddSeconds(-10), $Attempt.Utc))) {
                if ($p.Pid -eq $PID) { continue }
                $suspects += [pscustomobject][ordered]@{ pid = $p.Pid; image = $p.Image; commandLine = $p.CommandLine; startedUtc = ConvertTo-STIso $p.CreatedUtc; parentImage = $p.ParentImage }
            }
        } catch { Write-STLog WARN "undo attempt: process list failed: $_" }
    }
    [pscustomobject][ordered]@{
        utc = ConvertTo-STIso $Attempt.Utc; number = $Attempt.Number; trigger = $Attempt.Trigger
        changes = @($Attempt.Changes); repairs = @($Attempt.Repairs); failures = @($Attempt.Failures); ok = $Attempt.Ok
        ms = [math]::Round($Attempt.DetectToRepairMs, 1); messageBox = $Attempt.BoxSent; sessions = $Attempt.BoxSessions
        sinceLastBox = $Attempt.AttemptsSinceLastBox
        suspects = @($suspects | Select-Object -Last 10)
    }
}

function Add-STLockdownAttempt {
    <#
        A lockdown-undo item from the guard (D51): counted and listed in the incident that started the
        lockdown (the newest of state.lockdown.incidents); the 1-second report flush rewrites the report.
        Application-log entry only for attempts the guard showed (or would show) a message box for, so a
        loop of attempts cannot flood the log. Returns the incident, or $null if none is known.
    #>
    param([Parameter(Mandatory)]$Attempt, $Pump)
    $rec = ConvertFrom-STGuardAttempt -Attempt $Attempt -Pump $Pump
    $inc = $null
    try {
        $s = Read-STJson (Get-STPaths).State
        $l = Get-Prop $s 'lockdown'
        $ids = @(@(Get-Prop $l 'incidents' @()) + @(Get-Prop $l 'incidentId') | Where-Object { $_ })
        for ($k = $ids.Count - 1; $k -ge 0 -and -not $inc; $k--) { $inc = Find-STIncidentById ([string]$ids[$k]) }
    } catch { Write-STLog WARN "undo attempt: state read failed: $_" }
    $what = (@($rec.changes) -join '; ')
    Write-STLog ALERT ("lockdown undo attempt #{0} ({1}): {2} -> {3} in {4} ms" -f $rec.number, $rec.trigger, $what, $(if ($rec.ok) { 're-applied' } else { "INCOMPLETE: $((@($rec.failures)) -join '; ')" }), $rec.ms)
    if ($inc) {
        $n = [int](Get-Prop $inc 'lockdownUndoCount' 0) + 1
        $inc | Add-Member -NotePropertyName lockdownUndoCount -NotePropertyValue $n -Force
        $list = @(Get-Prop $inc 'lockdownUndo' @())
        if ($list.Count -lt $script:MaxUndoListed) { $list += $rec }
        $inc | Add-Member -NotePropertyName lockdownUndo -NotePropertyValue $list -Force
        $inc.lastUtc = [datetime]::UtcNow.ToString('o')
        $inc.verdict = Get-STVerdictLine $inc
        $inc.dirty = $true
    } elseif (-not $script:UndoNoIncidentAlerted) {
        $script:UndoNoIncidentAlerted = $true
        Write-STSystemAlert 'Something tried to turn the network back on during a SpyCut lockdown. SpyCut blocked it again.' (@($rec.changes) + @($rec.repairs) + @(@($rec.failures) | ForEach-Object { "FAILED $_" })) -NoBox | Out-Null      # the guard shows its own box
    }
    if ($rec.messageBox) {
        $more = if ([int]$rec.sinceLastBox -gt 0) { " ($($rec.sinceLastBox) more since the previous notice)" } else { '' }
        Write-STEventLogEntry -Id 3110 -Type Error -Message ("Something tried to turn the network back on during a lockdown (attempt #$($rec.number)$more). SpyCut blocked it again.`r`n" +
            "Changed: $what`r`nRe-applied: $((@($rec.repairs)) -join '; ')$(if (@($rec.failures).Count) { "`r`nFAILED: $((@($rec.failures)) -join '; ')" })")
    }
    return $inc
}

function Test-STSystemBoxDue {
    <#
        At most one message box per kind of system alert and hour (numbers in the title do not make a new kind),
        across processes: the watchdog is a new one every 5 minutes. Records the box when it is due.
    #>
    param([Parameter(Mandatory)][string]$Title, [datetime]$Now = [datetime]::UtcNow, [int]$Minutes = 60, [switch]$Locked)
    # Watcher and watchdog may raise the same alert at the same moment: one of them asks first.
    if (-not $Locked) {
        try { return (Invoke-STLocked -TimeoutMs 5000 { Test-STSystemBoxDue -Title $Title -Now $Now -Minutes $Minutes -Locked }) }
        catch { Write-STLog WARN "alert-boxes.json: $_" }          # rather a second box than none
    }
    $file = Join-Path (Get-STPaths).Data 'alert-boxes.json'
    $key = [regex]::Replace($Title, '\d+', '#')
    $keep = [ordered]@{}; $due = $true
    try {
        $j = Read-STJson $file
        if ($j) {
            foreach ($p in $j.PSObject.Properties) {
                $age = try { ($Now - [datetime]::Parse([string]$p.Value, $null, 'RoundtripKind').ToUniversalTime()).TotalMinutes } catch { 1e9 }
                if ($age -ge 0 -and $age -lt 60) { $keep[$p.Name] = [string]$p.Value; if ($p.Name -eq $key -and $age -lt $Minutes) { $due = $false } }
            }
        }
    } catch { }
    if ($due) {
        $keep[$key] = $Now.ToString('o')
        try { Save-STJson -InputObject ([pscustomobject]$keep) -Path $file } catch { Write-STLog WARN "alert-boxes.json not written: $_" }
    }
    return $due
}

function Write-STSystemAlert {
    <#
        Alerts that are not about a process: tampering with the tool, audit policy, SACLs. A .txt report (no .json:
        that is how the Restore window tells them apart) with a copy per logged-on user, an event log entry and a
        rate-limited message box, as far as the caller enabled those outputs. -Health: something changed that
        weakens the protection, without a sign of tampering. -NoBox: the user has already been shown one.
        -Signal: also remember it as a sign of tampering with that thing (audit, tasks, ...; D62). -Kind, -Advice,
        -BoxExtra, -BoxMinutes: for the alerts of SelfDefense.psm1, which remembers the sign itself.
    #>
    param([Parameter(Mandatory)][string]$Title, [string[]]$Details = @(), [switch]$Health, [switch]$NoBox, [string]$Signal, [string]$Kind, [string[]]$Advice, [string]$BoxExtra, [int]$BoxMinutes = 60)
    # Names of files, tasks and programs are in there, chosen by whoever made them: one line each, no tricks with the text.
    $Title = Format-STOneLine $Title 1000; $Details = @($Details | ForEach-Object { Format-STOneLine $_ 4000 })
    if ($Signal) { $Kind = "tamper-$Signal"; Add-STTamperSignal -Kind $Kind -Cause $Signal }
    $base = Get-STNewReportBase ([datetime]::UtcNow)
    $txt = "$base.txt"
    Assert-STRuntimePath $txt
    $dir = Split-Path -Parent $txt
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $body = @("SpyCut ALERT  (tamper / health)", ('=' * 78), '', $Title, '') + ($Details | ForEach-Object { "  - $_" }) +
            $(if ($Advice) { @('') + $Advice }
              elseif ($Health) { @('', 'This is about SpyCut''s own protection, not a detected theft.') }
              else { @('', 'If you did not change SpyCut yourself, something on this PC is trying to disable it.',
                       'Run a full Microsoft Defender Offline scan. Reinstall SpyCut afterwards.') }) +
            $(if ($Kind) { @('', "Kind: $Kind") } else { @() })
    $text = $body -join "`r`n"
    Write-STAtomicText -Path $txt -Text $text -Encoding (New-Object Text.UTF8Encoding($true))
    Write-STLog ALERT "$Title $(($Details -join '; '))"
    Write-STEventLogEntry -Id 3100 -Type Error -Message ("$Title`r`n" + ($Details -join "`r`n"))
    if ($script:DesktopEnabled) {
        $sids = @()
        try { $sids = @(Get-STReportSids) } catch { Write-STLog WARN "system alert copies not written: $($_.Exception.Message)" }
        foreach ($sid in $sids) {
            try {
                $d = Get-STUserReportDir $sid
                if (-not [IO.Directory]::Exists($d)) { $d = Initialize-STUserReportDir -Sid $sid }
                Write-STAtomicText -Path (Join-Path $d (Split-Path -Leaf $txt)) -Text $text -Encoding (New-Object Text.UTF8Encoding($true))
            } catch { Write-STLog WARN "system alert copy not written: $($_.Exception.Message)" }
        }
    }
    if ($script:MessageBoxEnabled -and -not $NoBox) {
        try {
            $active = @([SpyCut.Core.Sessions]::List() | Where-Object { $_.State -eq 'Active' })
            if ($active.Count -and (Test-STSystemBoxDue -Title $Title -Minutes $BoxMinutes)) {
                $boxTitle = if ($Health) { 'SpyCut: your protection changed' } else { 'SpyCut: something interfered with SpyCut' }
                $why = if ($Health) { '' } else { "$(if ($BoxExtra) { "$BoxExtra`n`n" })If you did not do this yourself, something on this PC may be trying to disable SpyCut: run a Microsoft Defender Offline scan$(if ($Advice) { ' and change your passwords from another device' })." }
                $m = "$Title`n`n$(if ($why) { "$why`n`n" })Details: '$(Get-STReportFolderName)' on your Desktop, $(Split-Path -Leaf $txt)"
                foreach ($s in $active) { [void][SpyCut.Core.Sessions]::SendMessage($s.SessionId, $boxTitle, $m) }
            }
        } catch { Write-STLog WARN "system alert box failed: $($_.Exception.Message)" }
    }
    return $txt
}

Export-ModuleMember -Function Add-STIncidentItem, Write-STIncidentReport, Sync-STIncidentReports, Format-STIncidentText,
    Get-STIncidents, Reset-STIncidents, Get-STReportedReads, Write-STSystemAlert, Test-STSystemBoxDue, Test-STEndedAfter, Get-STVerdictLine, Enable-STIncidentOutputs,
    ConvertFrom-STResponse, ConvertTo-STHotRecord, ConvertTo-STHotEntry, Find-STPersistence, Get-STAutostartEntries, Test-STMayPredate, Send-STUserMessage, Test-STUserPresent, Test-STSharedImage, Get-STCommandLineFiles, Get-STScriptFile, Test-STLoaderKilled, Get-STLogonInfo, Invoke-STIncidentFileFacts,
    Invoke-STIncidentEnrichment, Get-STSessionDesktops, Publish-STIncidentToDesktops, Get-STAlertText, Send-STIncidentAlert,
    Test-STBrowserBoxDue, Write-STEventLogEntry, Save-STResponseState, Invoke-STIncidentPipeline, Find-STIncidentById, Get-STReportFolderName,
    ConvertFrom-STGuardAttempt, Add-STLockdownAttempt, Format-STBytes, Format-STOneLine, ConvertFrom-STLeak, Update-STIncidentNetwork, Get-STLeakVerdict, Get-STLeakText
