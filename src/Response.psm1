#Requires -Version 5.1
<#
    StealerTrap - incidents and reports.
    Milestone 2: report-only. Events from the same process (PID + creation time) collapse into
    one incident; its report (.txt for people, .json for tools) is rewritten as events arrive.
    Reports go to %ProgramData%\StealerTrap\reports. Kill, network lockdown, Desktop copies and
    the alert message box arrive in milestone 3.
#>
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking

$script:Incidents = @{}
$script:MaxEventsPerIncident = 200
$script:IncidentIdleMinutes = 5

function Get-Prop($o, [string]$n, $d = $null) { if ($null -ne $o -and $o.PSObject.Properties[$n]) { return $o.$n }; return $d }

function Get-STIncidents { return @($script:Incidents.Values) }
function Reset-STIncidents { $script:Incidents = @{} }

function Get-STIncidentKey {
    param($Item)
    $pid0 = $Item.Event.ProcessId
    $created = if ($Item.Snapshot -and $Item.Snapshot.CreatedUtc -ne [datetime]::MinValue) { $Item.Snapshot.CreatedUtc.Ticks } else { 0 }
    return "$pid0|$created|$($Item.Event.ProcessName)"
}

function Get-STSeverity {
    param([string]$Type)
    switch ($Type) { 'crossapp' { 'low' } 'alert' { 'high' } 'verify-failed' { 'high' } default { 'info' } }
}

function Get-STNewReportBase {
    param([datetime]$Utc)
    $dir = (Get-STPaths).Reports
    $stamp = $Utc.ToLocalTime().ToString('yyyyMMdd-HHmmss')
    $base = Join-Path $dir "StealerTrap_ALERT_$stamp"
    $n = 1
    while ((Test-Path -LiteralPath "$base.txt") -or ($script:Incidents.Values | Where-Object { $_.reportBase -eq $base })) {
        $n++; $base = Join-Path $dir "StealerTrap_ALERT_${stamp}_$n"
    }
    return $base
}

function Add-STIncidentItem {
    <# Adds a pump item (alert / crossapp / verify-failed) to its incident. Returns the incident; .isNew on first event. #>
    param([Parameter(Mandatory)]$Item, [Parameter(Mandatory)][string]$Mode, [switch]$NoReportFile)
    $key = Get-STIncidentKey $Item
    $sev = Get-STSeverity $Item.Type
    $e = $Item.Event; $d = $Item.Decision
    $t = if ($d) { $d.Target } else { $null }
    $evt = [pscustomobject][ordered]@{
        timeUtc = $e.TimeUtc.ToString('o'); recordId = $e.RecordId; type = $Item.Type
        object = $(if ($d -and $d.ObjectName) { $d.ObjectName } else { $e.ObjectName })
        app = $(if ($t) { $t.AppName } else { $null }); items = $(if ($t) { $t.Items } else { $null })
        reason = $Item.Message; live = $e.Live
    }
    $inc = $script:Incidents[$key]
    $isNew = $false
    if (-not $inc) {
        $isNew = $true
        $s = $Item.Snapshot
        $inc = [pscustomobject][ordered]@{
            id = ''; key = $key; severity = $sev; kind = $Item.Type; mode = $Mode
            firstUtc = $e.TimeUtc.ToString('o'); lastUtc = $e.TimeUtc.ToString('o'); detectedUtc = [datetime]::UtcNow.ToString('o')
            process = [pscustomobject][ordered]@{
                pid = $e.ProcessId; image = $(if ($d -and $d.Image) { $d.Image } else { $e.ProcessName })
                commandLine = $(if ($s) { $s.CommandLine } else { $null })
                startedUtc = $(if ($s -and $s.CreatedUtc -ne [datetime]::MinValue) { $s.CreatedUtc.ToString('o') } else { $null })
                parentPid = $(if ($s) { $s.ParentPid } else { $null }); parentImage = $(if ($s) { $s.ParentImage } else { $null })
                parentCommandLine = $(if ($s) { $s.ParentCommandLine } else { $null })
                ancestry = $(if ($s) { @($s.Ancestry) } else { @() }); snapshotError = $(if ($s) { $s.Error } else { $null })
                user = $(if ($e.SubjectDomain) { "$($e.SubjectDomain)\$($e.SubjectUser)" } else { $e.SubjectUser })
                userSid = $e.SubjectSid; logonId = $e.LogonId
                signature = $null; sha256 = $null
            }
            verdict = ''; targets = @(); events = @(); eventCount = 0; actions = @()
            reportBase = $null; dirty = $true; written = $false; liveDetection = $e.Live
        }
        $inc.reportBase = if ($NoReportFile) { $null } else { Get-STNewReportBase ([datetime]::UtcNow) }
        $inc.id = if ($inc.reportBase) { Split-Path -Leaf $inc.reportBase } else { "incident-$($e.ProcessId)" }
        $inc.actions = @(Get-STPlannedActions -Severity $sev -Mode $Mode -Item $Item)
        Add-STEnrichment $inc
        $script:Incidents[$key] = $inc
    }
    if ($sev -eq 'high' -and $inc.severity -ne 'high') { $inc.severity = 'high'; $inc.kind = $Item.Type; $inc.dirty = $true }
    $inc.eventCount++
    $inc.lastUtc = $e.TimeUtc.ToString('o')
    if (@($inc.events).Count -lt $script:MaxEventsPerIncident) { $inc.events = @($inc.events) + $evt }
    $tgt = if ($t) { "$($t.AppName): $($t.Items)" } else { "unlisted audited file: $($evt.object)" }
    if (@($inc.targets) -notcontains $tgt) { $inc.targets = @($inc.targets) + $tgt }
    $inc.verdict = Get-STVerdictLine $inc
    $inc.dirty = $true
    $inc | Add-Member -NotePropertyName isNew -NotePropertyValue $isNew -Force
    return $inc
}

function Get-STPlannedActions {
    param([string]$Severity, [string]$Mode, $Item)
    $now = [datetime]::UtcNow.ToString('o')
    if ($Severity -eq 'low') {
        return [pscustomobject]@{ utc = $now; action = 'report only'; result = 'low severity: a validly signed known app read another app''s data; no kill, no lockdown' }
    }
    $what = "kill PID $($Item.Event.ProcessId) and its child processes, then block all network traffic"
    if (-not $Item.Event.Live) {
        return [pscustomobject]@{ utc = $now; action = 'report only'; result = 'event replayed from the backlog (watcher was not running at the time); the process may be gone' }
    }
    if ($Mode -eq 'Test') {
        return [pscustomobject]@{ utc = $now; action = 'none (Test mode)'; result = "Armed mode would $what" }
    }
    return [pscustomobject]@{ utc = $now; action = 'none'; result = "response actions are not implemented yet (milestone 3); Armed mode will $what" }
}

function Add-STEnrichment {
    <# Signature and hash of the offender image. Bounded: skipped for files over 256 MB. #>
    param($Incident)
    $img = $Incident.process.image
    try {
        if ($img -and [IO.File]::Exists($img) -and (New-Object IO.FileInfo $img).Length -lt 256MB) {
            $r = [StealerTrap.Core.Authenticode]::Verify($img)
            $Incident.process.signature = if ($r.SignerName) { "$($r.Status) ($($r.Kind), signer: $($r.SignerName))" } else { "$($r.Status)" }
            $Incident.process.sha256 = (Get-FileHash -LiteralPath $img -Algorithm SHA256).Hash
        }
    } catch { $Incident.process.signature = "could not check: $($_.Exception.Message)" }
}

function Get-STVerdictLine {
    param($Incident)
    $p = $Incident.process
    $sig = if ($p.signature -and $p.signature -match '^Valid') { 'Signed' } elseif ($p.signature) { 'Unsigned/unverified' } else { 'Unknown' }
    $what = (@($Incident.targets) | Select-Object -First 3) -join '; '
    if (@($Incident.targets).Count -gt 3) { $what += " (+$(@($Incident.targets).Count - 3) more)" }
    $tail = if ($Incident.severity -eq 'low') { 'Low severity: reported only.' }
            elseif ($Incident.mode -eq 'Test') { 'Test mode: no action taken.' }
            else { 'Response not implemented yet (milestone 3).' }
    return "$sig process '$($p.image)' (PID $($p.pid)) read $what. $tail"
}

function Format-STIncidentText {
    param([Parameter(Mandatory)]$Incident)
    $i = $Incident; $p = $i.process
    $sb = New-Object Text.StringBuilder
    $L = { param($s) [void]$sb.AppendLine($s) }
    $loc = { param($u) if ($u) { ([datetime]::Parse($u, $null, 'RoundtripKind')).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss.fff') } else { '-' } }
    & $L "StealerTrap ALERT  ($($i.severity) severity, mode: $($i.mode))"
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
    & $L "   User:           $($p.user)  ($($p.userSid), logon $($p.logonId))"
    & $L "   Parent:         $($p.parentPid)  $($p.parentImage)"
    & $L "   Parent cmdline: $($p.parentCommandLine)"
    if (@($p.ancestry).Count) { & $L "   Ancestry:       $((@($p.ancestry) | ForEach-Object { $_ -replace '\|', ' ' }) -join '  <-  ')" }
    if ($p.snapshotError) { & $L "   Note:           $($p.snapshotError)" }
    & $L ''
    & $L "4. TIMELINE ($($i.eventCount) event(s); first $(@($i.events).Count) listed)"
    foreach ($e in @($i.events)) { & $L "   $(& $loc $e.timeUtc)  $($e.type)  $($e.object)" ; if ($e.reason) { & $L "        reason: $($e.reason)" } }
    & $L ''
    & $L '5. ACTIONS TAKEN'
    foreach ($a in @($i.actions)) { & $L "   $(& $loc $a.utc)  $($a.action): $($a.result)" }
    & $L ''
    & $L '6. WHAT TO DO NOW'
    if ($i.severity -eq 'low') {
        & $L '   A known, validly signed app read another app''s data (e.g. a browser importing passwords).'
        & $L '   If you did not start an import, check that app''s settings (e.g. Edge "import from Chrome on each launch").'
    } else {
        & $L '   - Run a full Microsoft Defender Offline scan.'
        & $L '   - Delete the file shown above and any autostart entry that points to it.'
        & $L '   - If the theft may have succeeded, from ANOTHER device: change your passwords;'
        & $L '     Telegram: Settings > Devices > terminate other sessions; Discord: change password;'
        & $L '     Google/Microsoft: sign out of all sessions; move crypto funds to a new wallet with a new seed.'
    }
    & $L ''
    & $L '7. COULD THIS BE A FALSE POSITIVE?'
    & $L '   Is the process signed by a vendor you know? Did you just install or update it? Is it a backup,'
    & $L '   sync or security tool? If so it can be whitelisted (path + signature) from the Restore UI (milestone 4).'
    & $L ''
    & $L "Incident id: $($i.id)   detected: $(& $loc $i.detectedUtc)"
    return $sb.ToString()
}

function Write-STIncidentReport {
    param([Parameter(Mandatory)]$Incident)
    if (-not $Incident.reportBase) { return }
    $txt = "$($Incident.reportBase).txt"; $json = "$($Incident.reportBase).json"
    Assert-STRuntimePath $txt; Assert-STRuntimePath $json
    $dir = Split-Path -Parent $txt
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $enc = New-Object Text.UTF8Encoding($true)     # BOM so Notepad shows non-ASCII paths correctly
    [IO.File]::WriteAllText($txt, (Format-STIncidentText $Incident), $enc)
    $copy = $Incident | Select-Object -Property * -ExcludeProperty dirty, written, isNew, reportBase
    [IO.File]::WriteAllText($json, ($copy | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false)))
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

function Write-STSystemAlert {
    <# Alerts that are not about a process: tampering with the tool, audit policy, SACLs. #>
    param([Parameter(Mandatory)][string]$Title, [string[]]$Details = @())
    $base = Get-STNewReportBase ([datetime]::UtcNow)
    $txt = "$base.txt"
    Assert-STRuntimePath $txt
    $dir = Split-Path -Parent $txt
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $body = @("StealerTrap ALERT  (tamper / health)", ('=' * 78), '', $Title, '') + ($Details | ForEach-Object { "  - $_" }) +
            @('', 'If you did not change StealerTrap yourself, something on this PC is trying to disable it.',
              'Run a full Microsoft Defender Offline scan. Reinstall StealerTrap afterwards.')
    [IO.File]::WriteAllText($txt, ($body -join "`r`n"), (New-Object Text.UTF8Encoding($true)))
    Write-STLog ALERT "$Title $(($Details -join '; '))"
    return $txt
}

Export-ModuleMember -Function Add-STIncidentItem, Write-STIncidentReport, Sync-STIncidentReports, Format-STIncidentText,
    Get-STIncidents, Reset-STIncidents, Write-STSystemAlert, Get-STVerdictLine
