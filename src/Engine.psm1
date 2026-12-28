#Requires -Version 5.1
<#
    SpyCut - glue between config.json and the C# core: builds the in-callback filter,
    the event-log XPath query, and the watcher heartbeat.
#>
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Lockdown.psm1') -DisableNameChecking

function Get-Prop($o, [string]$n, $d = $null) { if ($null -ne $o -and $o.PSObject.Properties[$n]) { return $o.$n }; return $d }

function New-STFilter {
    <#
        TargetFilter from config.json: one principal per armed app instance (its executable
        patterns + expected signers, owner of its targets) and its app-scoped readers, plus global
        principals for system readers, confirmed third-party readers and user whitelist entries.
    #>
    param([Parameter(Mandatory)]$Config, [hashtable]$SigCache = @{})
    $cache = New-Object SpyCut.Core.SigCache
    foreach ($k in $SigCache.Keys) {
        $e = $SigCache[$k]
        $uw = [bool](Get-Prop $e 'userWritable' $true)          # unknown -> no path-only trust
        $signer = [string](Get-Prop $e 'signer' '')
        if (-not $signer) { $signer = [NullString]::Value }
        # No stamp (written by an older version): never fresh, so the file is verified again on its next access.
        $cache.Set([string]$e.path, [int64]$e.lastWriteTicks, [int64]$e.length, [string]$e.status, $signer, $uw, [string](Get-Prop $e 'stamp' ''), [string](Get-Prop $e 'sha256' ''))
    }
    $f = New-Object SpyCut.Core.TargetFilter($cache)

    foreach ($a in @($Config.discovery.apps)) {
        if ($a.status -ne 'ready') { continue }
        $key = "$($a.id)|$($a.user)"
        $name = if ($a.account) { "$($a.name) ($($a.account))" } else { $a.name }
        $p = $f.AddPrincipal($key, 'app', $a.id, $name, [string[]]@($a.signers))
        if ([string](Get-Prop $a 'category' '') -like 'browser-*') { $f.MarkBrowser($p) }
        foreach ($pat in @($a.executables.patterns)) { if ($pat) { $f.AddPattern($p, [string]$pat) } }
        # The app installed where the catalog does not look: known by the name of its program and its signature (D86).
        foreach ($n in @(@(Get-Prop $a 'browserImages' @()) + @(@($a.executables.patterns) | Where-Object { $_ } | ForEach-Object { ([string]$_ -split '\\')[-1] }))) { if ($n) { $f.AddName($p, [string]$n) } }
        # Readers trusted for this app's data only (catalog "readers", e.g. NVIDIA's tools reading Steam).
        foreach ($r in @(Get-Prop $a 'readers' @())) {
            if (-not $r -or -not (Get-Prop $r 'id')) { continue }
            $rp = $f.AddPrincipal("appreader:$($r.id)|$key", 'appReader', $a.id, [string]$r.name, [string[]]@($r.signers))
            foreach ($pat in @($r.patterns)) { if ($pat) { $f.AddPattern($rp, [string]$pat) } }
        }
        foreach ($t in @($a.targets)) {
            $items = (@($t.items) -join ', ')
            if ($t.kind -eq 'file') { $f.AddFileTarget([string]$t.path, $p, $key, $items) }
            else {
                $match = if ($null -ne $t.match -and @($t.match).Count -gt 0) { [string[]]@($t.match) } else { $null }
                $f.AddDirTarget([string]$t.path, [string]$t.inherit, $match, $p, $key, $items)
            }
        }
    }
    foreach ($r in @($Config.discovery.readers)) {
        if (-not $r.accepted) { continue }
        # Not Get-Prop: it would turn an empty list ("limited, but no folder known": trusted nowhere) into "no limit".
        $folders = @()
        if ($r.PSObject.Properties['folders'] -and $null -ne $r.folders) {
            $folders = @($r.folders | Where-Object { $_ })
            if ($folders.Count -eq 0) { continue }
        }
        $p = $f.AddPrincipal("reader:$($r.id)", 'reader', $r.id, $r.name, [string[]]@($r.signers))
        foreach ($pat in @($r.patterns)) { if ($pat) { $f.AddPattern($p, [string]$pat) } }
        foreach ($d in $folders) { if ($d) { $f.AddScope($p, [string]$d) } }
    }
    $i = 0
    foreach ($u in @(Get-Prop $Config.whitelist 'user' @())) {
        if (-not $u -or -not (Get-Prop $u 'image')) { continue }
        if (Test-STRunsAnything -Image ([string]$u.image)) {
            # Accepted by versions before 0.6.1. It would let every script that this program can run read everything.
            Write-STLog WARN "whitelist entry ignored: $($u.image) runs or copies whatever it is told (D53)"
            continue
        }
        # apps: the only apps whose data this program may read (learning mode, false positives). No such field
        # (entries from before 0.7) = every app; an empty list = trusted nowhere.
        $apps = $null
        if ($u.PSObject.Properties['apps'] -and $null -ne $u.apps) {
            $apps = @($u.apps | Where-Object { $_ })
            if ($apps.Count -eq 0) { continue }
        }
        $p = $f.AddPrincipal("user:$i", 'user', 'user', [string](Get-Prop $u 'name' $u.image), [string[]]@(Get-Prop $u 'signers' @()))
        $f.AddPattern($p, [string]$u.image)
        foreach ($id in @($apps)) { if ($id) { $f.AddAppScope($p, [string]$id) } }
        # Unsigned image the user confirmed in the Restore UI: trusted only in this exact version.
        $pin = Get-Prop $u 'pin'
        if ($pin -and (Get-Prop $pin 'lastWriteTicks') -and $null -ne (Get-Prop $pin 'length')) { $f.AddPin($p, [int64]$pin.lastWriteTicks, [int64]$pin.length, [string](Get-Prop $pin 'sha256' '')) }
        $i++
    }
    return $f
}

function Get-STXPathExclusions {
    <#
        Up to 5 exact image paths dropped already in the XPath query (cheapest possible filter):
        verified system readers in admin-only folders (Defender, Windows Search). Never anything
        user-writable - excluding by path in XPath skips the signature check.
    #>
    param([Parameter(Mandatory)]$Config)
    $out = @()
    foreach ($r in @($Config.discovery.readers)) {
        if ($r.source -ne 'system' -or $r.id -eq 'onedrive') { continue }
        foreach ($x in @($r.found)) {
            if ($x.trust -eq 'signature' -and $x.userWritable -eq $false -and $x.path -match '(?i)(MsMpEng|SearchProtocolHost|SearchIndexer|SearchFilterHost)\.exe$') { $out += [string]$x.path }
        }
    }
    return , @($out | Select-Object -Unique | Select-Object -First 5)
}

function New-STWatcherXPath {
    <#
        Event-log XPath is a restricted XPath 1.0 subset (no wildcards, contains(), starts-with();
        breaks after ~20-30 clauses). Keep it to event IDs, optional record-id/age bounds for the
        start-up backlog, and a few exact process exclusions; all real filtering is in C#.
    #>
    param([int[]]$EventIds = @(4663), [string[]]$ExcludeProcess = @(), [int64]$AfterRecordId = 0, [int]$MaxAgeMs = 0)
    $ids = ($EventIds | ForEach-Object { "EventID=$([int]$_)" }) -join ' or '
    $sys = "($ids)"
    if ($AfterRecordId -gt 0) { $sys += " and (EventRecordID > $AfterRecordId)" }
    if ($MaxAgeMs -gt 0) { $sys += " and TimeCreated[timediff(@SystemTime) <= $MaxAgeMs]" }
    $q = "*[System[$sys]"
    $n = 0
    foreach ($p in @($ExcludeProcess)) {
        if (-not $p -or $n -ge 5) { continue }
        if ($p.Contains("'") -and $p.Contains('"')) { continue }     # no escaping in XPath 1.0 literals
        $lit = if ($p.Contains("'")) { '"' + $p + '"' } else { "'" + $p + "'" }
        $q += " and EventData[Data[@Name='ProcessName']!=$lit]"
        $n++
    }
    return $q + ']'
}

function New-STWatcherQuery {
    <#
        Structured query (QueryList) with one Select per event type. Separate selects are required:
        the ProcessName exclusions only make sense for 4663, and a "Data[@Name='ProcessName']!=..."
        test is FALSE for 4688 (which has no ProcessName field), so a shared expression would
        silently drop every process-creation event.
        -Tampering: also audit policy changed (4719), auditing entry changed (4907), log cleared (1102), for the live
        subscription (D63).
    #>
    param([string]$LogName = 'Security', [string[]]$ExcludeProcess = @(), [int64]$AfterRecordId = 0, [int]$MaxAgeMs = 0, [switch]$NoProcessCreation, [switch]$Tampering)
    $sel = @(New-STWatcherXPath -EventIds 4663 -ExcludeProcess $ExcludeProcess -AfterRecordId $AfterRecordId -MaxAgeMs $MaxAgeMs)
    if (-not $NoProcessCreation) { $sel += New-STWatcherXPath -EventIds 4688 -AfterRecordId $AfterRecordId -MaxAgeMs $MaxAgeMs }
    if ($Tampering) { $sel += New-STWatcherXPath -EventIds 4719, 4907, 1102 -AfterRecordId $AfterRecordId -MaxAgeMs $MaxAgeMs }
    $log = [Security.SecurityElement]::Escape($LogName)
    $body = ($sel | ForEach-Object { "<Select Path=`"$log`">$([Security.SecurityElement]::Escape($_))</Select>" }) -join ''
    return "<QueryList><Query Id=`"0`" Path=`"$log`">$body</Query></QueryList>"
}

function Get-STResponseOptions {
    <# config.response with defaults filled in (older configs have no such section). #>
    param($Config)
    $r = Get-Prop $Config 'response'
    [pscustomobject][ordered]@{
        killAncestors   = [bool](Get-Prop $r 'killAncestors' $true)
        maxAncestorKill = [int](Get-Prop $r 'maxAncestorKill' 1)
        siblings        = [bool](Get-Prop $r 'siblings' $true)       # other programs of the same loader (D50)
        quarantine      = [bool](Get-Prop $r 'quarantine' $true)
        developerMode   = [bool](Get-Prop $r 'developerMode' $false) # the user debugs browsers (D67)
        keepRdpFromLan  = [bool](Get-Prop $r 'keepRdpFromLan' $false)
        firewallRules   = @(Get-Prop $r 'firewallRules' @())
        restoreShortcut = [string](Get-Prop $r 'restoreShortcut' '')
        # ms between forced flushes of the Security log's ETW session (0 = off; see SecurityLogFlusher)
        securityLogFlushMs = [math]::Max(0, [math]::Min(1000, [int](Get-Prop $r 'securityLogFlushMs' 100)))
        # our own WFP filters as the primary lockdown layer (D51); install sets false only if WFP is unusable
        wfp = [bool](Get-Prop $r 'wfp' $true)
        # end-to-end tests only: block TEST-NET-1 / 2001:db8::/32 instead of everything (never written by install)
        lockdownTestNetOnly = [bool](Get-Prop $r 'lockdownTestNetOnly' $false)
    }
}

function Set-STSessionCopyRoots {
    <#
        The real Telegram Desktop data folders (the folders holding tdata) from discovery: a new process
        whose data folder holds a byte-identical key_datas elsewhere was started on a copy of the session (D52).
    #>
    param([Parameter(Mandatory)]$Watch, [Parameter(Mandatory)]$Config)
    $Watch.Clear()
    $disc = Get-Prop $Config 'discovery'
    foreach ($a in @(Get-Prop $disc 'apps' @())) {
        if (-not $a -or [string](Get-Prop $a 'status' '') -ne 'ready' -or [string](Get-Prop $a 'id' '') -notlike 'telegram*') { continue }
        $acct = Get-Prop $a 'account'
        $name = if ($acct) { "$($a.name) ($acct)" } else { [string]$a.name }
        foreach ($r in @(Get-Prop $a 'roots' @())) { if ($r) { $Watch.AddRoot($name, [string]$r) } }
    }
    return $Watch.Count
}

function Set-STBrowserApps {
    <# The user's browsers from discovery, for the sensors that watch how a browser is used (D64). Returns how many. #>
    param([Parameter(Mandatory)]$Watch, [Parameter(Mandatory)]$Config)
    $Watch.Clear()
    foreach ($a in @(Get-Prop (Get-Prop $Config 'discovery') 'apps' @())) {
        if (-not $a -or [string](Get-Prop $a 'status' '') -ne 'ready' -or [string](Get-Prop $a 'category' '') -notlike 'browser-*') { continue }
        $acct = Get-Prop $a 'account'
        $engine = if ([string]$a.category -eq 'browser-gecko') { 'gecko' } else { 'chromium' }
        $Watch.AddApp([string]$a.id, [string](Get-Prop $a 'user'), $(if ($acct) { "$($a.name) ($acct)" } else { [string]$a.name }), $engine,
            [string[]]@(@(Get-Prop $a 'roots' @()) | Where-Object { $_ }), [string[]]@(@(Get-Prop $a 'browserImages' @()) | Where-Object { $_ }))
    }
    return $Watch.Count
}

function Set-STGuardOptions {
    <# Applies the response options to the lockdown guard (start-up and config reload). #>
    param([Parameter(Mandatory)]$Guard, [Parameter(Mandatory)]$Options)
    $Guard.UseWfp = [bool]$Options.wfp
    $Guard.Wfp = New-STWfpOptions $Options
    $Guard.RuleSpecs = ConvertTo-STRuleSpecArray (Get-STRuleSpecsFor $Options)
    $Guard.RestoreHint = if ($Options.restoreShortcut) { "double-click the '$($Options.restoreShortcut)' shortcut on your Desktop" }
                         else { 'run emergency-restore.cmd in %ProgramData%\SpyCut\app' }
}

function New-STLayeredLockdown {
    <# The lockdown itself (WFP filters + firewall rules) from the response options. #>
    param([Parameter(Mandatory)]$Options)
    $fw = New-Object SpyCut.Core.FirewallLockdown
    $fw.RuleNames = [string[]]@($Options.firewallRules)
    $layered = New-Object SpyCut.Core.LayeredLockdown
    $layered.UseWfp = [bool]$Options.wfp
    $layered.Wfp = New-STWfpOptions $Options
    $layered.Firewall = $fw
    return $layered
}

function Get-STSharedFolders {
    <# Folders where unrelated programs lie side by side: two programs there have nothing in common because of that. #>
    $l = @([Environment]::GetFolderPath('CommonApplicationData'), [Environment]::GetFolderPath('CommonDesktopDirectory'), [IO.Path]::GetTempPath(), (Join-Path (Get-STMachineFolders).SystemRoot 'Temp'))
    foreach ($u in @(Get-STUserProfiles)) {
        $l += $u.ProfilePath; $l += 'Desktop', 'Documents', 'Downloads', 'AppData\Roaming', 'AppData\Local', 'AppData\Local\Temp', 'AppData\Local\Programs' | ForEach-Object { Join-Path $u.ProfilePath $_ }
        # Moved folders (OneDrive) only for who is logged on: programs of others do not run, and their registry stays closed.
        if (-not (Test-Path -LiteralPath "Registry::HKEY_USERS\$($u.Sid)")) { continue }
        try { $f = Get-STUserFolders -User $u; $l += $f.Desktop, $f.Documents, $f.Downloads, $f.AppData, $f.LocalAppData } catch { Write-STLog WARN "folders of a user not read: $_" }
    }
    return @($l | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') } | Select-Object -Unique)
}

function Set-STPumpOptions {
    <# Applies mode + response options to a running pump (start-up and config reload). #>
    param([Parameter(Mandatory)]$Pump, [Parameter(Mandatory)]$Config, [string]$SystemRoot)
    $o = Get-STResponseOptions $Config
    # Learn answers everything it does not recognise as a candidate exactly like Armed.
    $armed = Test-STRespondingMode ([string]$Config.mode)
    $Pump.Learning = ([string]$Config.mode -eq 'Learn')
    $rs = $Pump.Responder
    $rs.Armed = $armed
    $rs.KillAncestors = $o.killAncestors -and $o.maxAncestorKill -gt 0
    $rs.MaxAncestorKill = [math]::Max(0, [math]::Min(3, $o.maxAncestorKill))
    $rs.Siblings = $o.siblings
    $rs.SharedFolders = [string[]]@(Get-STSharedFolders)
    $rs.Lockdown = New-STLayeredLockdown $o
    if ($rs.Guard) { Set-STGuardOptions -Guard $rs.Guard -Options $o }
    [void](Set-STSessionCopyRoots -Watch $Pump.Sessions -Config $Config)      # never let its count leak into this function's output
    [void](Set-STBrowserApps -Watch $Pump.Browsers -Config $Config)
    $Pump.Browsers.DeveloperMode = $o.developerMode
    # Always attempt: if neither WFP nor the pre-created rules hold, Apply() fails explicitly and the
    # pipeline falls back to disabling the network adapters.
    $rs.LockdownEnabled = $true
    $m = Get-STMachineFolders
    $rs.ProtectedRoots = [string[]]@(@($m.SystemRoot, $m.ProgramFiles, $m.ProgramFilesX86) | Where-Object { $_ } | Select-Object -Unique)
    $Pump.HoldOnVerifyFailure = $armed
    return $o
}

function Get-STHeartbeatPath { Join-Path (Get-STPaths).Data 'heartbeat.json' }

function New-STHeartbeat {
    param([Parameter(Mandatory)]$Pump, $Warmer, [string]$Mode, [datetime]$StartedUtc, $Flusher, $Guard, $Net, $Sensors)
    $p = [Diagnostics.Process]::GetCurrentProcess()
    [pscustomobject][ordered]@{
        pid = $PID; mode = $Mode
        startedUtc = $StartedUtc.ToString('o'); utc = [datetime]::UtcNow.ToString('o')
        awakeMs = [SpyCut.Core.AwakeClock]::AwakeMs; upMs = [SpyCut.Core.AwakeClock]::UpMs      # sleep must not look like silence (D62)
        sensors = $Sensors                                                                         # last self-test
        workingSetMB = [math]::Round($p.WorkingSet64 / 1MB, 1); privateMB = [math]::Round($p.PrivateMemorySize64 / 1MB, 1)
        handles = $p.HandleCount; threads = $p.Threads.Count
        received = $Pump.Received; dropped = $Pump.Dropped; allowed = $Pump.Allowed; enqueued = $Pump.Enqueued
        overflow = $Pump.Overflow; errors = $Pump.Errors; verified = $Pump.Verified; verifyFailed = $Pump.VerifyFailed
        suspends = $Pump.Suspends; pending = $Pump.PendingVerifications; queue = $Pump.Queue.Count
        lastRecordId = $Pump.LastRecordId; lastError = $Pump.LastError
        targets = $Pump.Filter.TargetCount; principals = $Pump.Filter.PrincipalCount; sigCache = $Pump.Filter.Cache.Count
        warmRoots = $(if ($Warmer) { $Warmer.WatchCount } else { 0 }); warmed = $(if ($Warmer) { $Warmer.Warmed } else { 0 })
        received4663 = $Pump.Received4663; received4688 = $Pump.Received4688; procMap = $Pump.Map.Count
        hotlist = $Pump.Hot.Count; relaunches = $Pump.Relaunches; responses = $Pump.Responder.Responses; kills = $Pump.Responder.Kills
        lockdownActive = $Pump.Responder.LockdownActive; pendingResponses = $Pump.PendingResponses
        backlogReplayed = $Pump.BacklogReplayed; backlogKnown = $Pump.BacklogKnown; backlogError = $Pump.BacklogError
        lagP50Ms = $Pump.Lag.Percentile(0.5); lagP95Ms = $Pump.Lag.Percentile(0.95); lagMaxMs = [math]::Round($Pump.Lag.Max, 1); lagReports = $Pump.Lag.Reports    # D50
        highPriority = [SpyCut.Core.OwnPriority]::High; responderPriority = [SpyCut.Core.OwnPriority]::Responder; keptMB = [SpyCut.Core.OwnPriority]::KeptMB
        tamperEvents = $Pump.TamperEvents; auditRepairs = $Pump.AuditRepairs
        selfReads = $Pump.SelfReads; learning = $Pump.Learning; learnedReads = $Pump.Candidates
        sessionCopy = [pscustomobject][ordered]@{ roots = $Pump.Sessions.Count; checks = $Pump.Sessions.Checks; candidates = $Pump.Sessions.Candidates; hits = $Pump.Sessions.Hits; lastError = $Pump.Sessions.LastError }
        browsers = [pscustomobject][ordered]@{ apps = $Pump.Browsers.Count; sensors = $Pump.BrowserSensors; checks = $Pump.Browsers.Checks; throwaway = $Pump.Browsers.Throwaway; findings = $Pump.Browsers.Findings; lastError = $Pump.Browsers.LastError }
        securityLogFlush = $(if ($Flusher) { [pscustomobject][ordered]@{ intervalMs = $Flusher.IntervalMs; running = $Flusher.Running; flushes = $Flusher.Flushes
                                                                          failures = $Flusher.Failures; stopped = $Flusher.StoppedReason; eventsLost = $Flusher.EventsLost; realTimeBuffersLost = $Flusher.RealTimeBuffersLost } } else { $null })
        netAccounting = $(if ($Net) { [pscustomobject][ordered]@{ running = $Net.Running; startedUtc = $Net.Trace.StartedUtc.ToString('o'); restarts = $Net.Restarts; sends = $Net.Trace.Sends; names = $Net.Trace.Queries
                                                                  flows = $Net.Ring.FlowCount; buckets = $Net.Ring.BucketCount; dropped = $Net.Ring.Dropped; eventsLost = $Net.Trace.Lost()
                                                                  parseErrors = $Net.Trace.ParseErrors; idFilter = $Net.Trace.IdFilter; error = $Net.Trace.Error; lastError = $Net.LastError } } else { $null })
        lockdownGuard = $(if ($Guard) { [pscustomobject][ordered]@{ running = $Guard.Running; armed = $Guard.Armed; checks = $Guard.Checks; signals = $Guard.Signals
                                                                     wfp = $Guard.UseWfp; testNetOnly = $Guard.Wfp.TestNetOnly
                                                                     undoAttempts = $Guard.Attempts; lastError = $Guard.LastError; subscriptionError = $Guard.SubscriptionError
                                                                     firewallLogError = $Guard.FirewallLogError; interfaceError = $Guard.InterfaceError } } else { $null })
    }
}

Export-ModuleMember -Function New-STFilter, Get-STXPathExclusions, New-STWatcherXPath, New-STWatcherQuery, Get-STHeartbeatPath, New-STHeartbeat,
    Get-STResponseOptions, Set-STPumpOptions, Set-STGuardOptions, Set-STSessionCopyRoots, Set-STBrowserApps, Get-STSharedFolders, New-STLayeredLockdown
