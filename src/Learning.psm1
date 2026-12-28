#Requires -Version 5.1
<#
    SpyCut - learning mode: a supervised baseline of this PC's own readers (D44, D56).

    In Learn mode the pump answers everything it does not recognise like Armed mode does, with one exception:
    a validly signed program that is no script host or generic tool becomes a CANDIDATE. It is recorded here
    (data\learning.json: program, publisher, whose data it read) and nothing else happens. Nothing is ever
    trusted automatically: the user decides in the review (Restore window, elevated). An accepted candidate
    may read only the apps it was seen reading.

    The review is proposed after 7 days if the last 3 brought nothing new, at the latest after 14 days; or
    after the number of days the user chose (install, Restore window). Then SpyCut
    switches to Armed mode by itself (D85): at once if nothing was recorded, otherwise two days after it told the
    user, who can decide until then.

    Everything in learning.json comes from audit events and file version resources: untrusted text, only shown
    or compared.
#>
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Response.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Restore.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Discovery.psm1') -DisableNameChecking     # signature cache I/O

$script:MinDays = 7
$script:QuietDays = 3
$script:MaxDays = 14
$script:MaxChosenDays = 60
$script:MaxCandidates = 300
$script:MaxItemsPerApp = 20
$script:GraceDays = 2                 # from the first message that names the date to Armed mode
$script:RemindHours = 8              # rediscover.ps1 runs at logon and daily: one reminder per logon, not per run

function Get-Prop($o, [string]$n, $d = $null) { if ($null -ne $o -and $o -isnot [string] -and $o.PSObject.Properties[$n]) { return $o.$n }; return $d }
function ConvertTo-STUtc($v) {
    if (-not $v) { return $null }
    try { if ($v -is [datetime]) { return $v.ToUniversalTime() }; return [datetime]::Parse([string]$v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } catch { return $null }
}

function Get-STLearningPath { return (Join-Path (Get-STPaths).Data 'learning.json') }

function New-STLearning {
    param([datetime]$Now = [datetime]::UtcNow, [int]$Days = 0)
    [pscustomobject][ordered]@{ schemaVersion = 1; startedUtc = $Now.ToString('o'); days = $Days; lastNewUtc = $null; reviewedUtc = $null; proposedUtc = $null; armUtc = $null; endedUtc = $null; candidates = @() }
}

function Read-STLearning {
    <# The learning log, or $null if there is none (or it is damaged). #>
    try { $l = Read-STJson (Get-STLearningPath) } catch { Write-STLog WARN "learning.json unreadable: $($_.Exception.Message)"; return $null }
    if ($null -eq $l -or -not (ConvertTo-STUtc (Get-Prop $l 'startedUtc'))) { return $null }
    foreach ($n in 'lastNewUtc', 'reviewedUtc', 'proposedUtc', 'armUtc', 'endedUtc') { if (-not $l.PSObject.Properties[$n]) { $l | Add-Member -NotePropertyName $n -NotePropertyValue $null } }
    $days = 0
    if (-not [int]::TryParse([string](Get-Prop $l 'days' 0), [ref]$days) -or $days -lt 0 -or $days -gt $script:MaxChosenDays) { $days = 0 }
    $l | Add-Member -NotePropertyName days -NotePropertyValue $days -Force
    $l | Add-Member -NotePropertyName candidates -NotePropertyValue @(@(Get-Prop $l 'candidates' @()) | Where-Object { $_ -and (Get-Prop $_ 'image') }) -Force
    return $l
}

function Save-STLearning { param([Parameter(Mandatory)]$Learning) Save-STJson -InputObject $Learning -Path (Get-STLearningPath) -Depth 8 }

function Start-STLearning {
    <#
        Learn mode is on: makes sure a learning period is running. A period that ended (Armed or Test meanwhile)
        starts anew; its undecided candidates and its chosen length stay.
    #>
    return Invoke-STLocked {
        $l = Read-STLearning
        if ($l -and -not $l.endedUtc) { return $l }
        $n = New-STLearning
        if ($l) { $n.candidates = @($l.candidates); $n.days = $l.days }
        Save-STLearning $n
        Write-STLog INFO 'learning period started'
        return $n
    }
}

function Set-STLearningDays {
    <# The user chose how long to learn: 1-60 days, 0 = automatic. Counts from the start of the period (or the last review). #>
    param([Parameter(Mandatory)][int]$Days)
    if ($Days -lt 0 -or $Days -gt $script:MaxChosenDays) { throw "The learning period is 1 to $($script:MaxChosenDays) days, or 0 for automatic." }
    Invoke-STLocked {
        $l = Read-STLearning
        if (-not $l) { $l = New-STLearning }
        if ($l.days -ne $Days) { $l.days = $Days; $l.proposedUtc = $null; $l.armUtc = $null; Save-STLearning $l; Write-STLog INFO "learning period set to $(Format-STLearningDays $Days)" }
    }
}

function Format-STLearningDays {
    param([int]$Days)
    if ($Days -eq 0) { return "automatic ($($script:MinDays) to $($script:MaxDays) days)" }
    return "$Days day$(if ($Days -ne 1) { 's' })"
}

function ConvertFrom-STLearnAnswer {
    <# The answer to the installer's question: { Ok; Mode; Days }. Empty = automatic, a number = days, A = Armed at once. #>
    param([string]$Answer)
    $a = ([string]$Answer).Trim(); $n = 0
    if ($a -eq '') { return [pscustomobject]@{ Ok = $true; Mode = 'Learn'; Days = 0 } }
    if ($a -match '^(a|armed)$') { return [pscustomobject]@{ Ok = $true; Mode = 'Armed'; Days = 0 } }
    if ($a -match '^\d{1,3}$' -and [int]::TryParse($a, [ref]$n) -and $n -ge 1 -and $n -le $script:MaxChosenDays) { return [pscustomobject]@{ Ok = $true; Mode = 'Learn'; Days = $n } }
    return [pscustomobject]@{ Ok = $false; Mode = $null; Days = 0 }
}

function Stop-STLearning {
    <# Another mode was chosen (install.ps1 -Mode ..., the review): the period is over. #>
    Invoke-STLocked {
        $l = Read-STLearning
        if ($l -and -not $l.endedUtc) { $l.endedUtc = [datetime]::UtcNow.ToString('o'); Save-STLearning $l; Write-STLog INFO 'learning period ended' }
    }
}

# ------------------------------------------------------------------ recording
function Add-STLearningCandidate {
    <#
        Merges one candidate read into $Learning (in memory). Returns 'program' (never seen before), 'app' (known
        program, another app's data), 'full' (the first program that no longer fits on the list) or '' (seen before). "New" restarts the quiet time, and also reopens a
        candidate the user left unchecked in an earlier review if it now reads something else.
    #>
    param([Parameter(Mandatory)]$Learning, [Parameter(Mandatory)][string]$Image, [Parameter(Mandatory)][string]$Signer, [string]$Name, [bool]$UserWritable,
          [Parameter(Mandatory)][string]$AppId, [string]$AppName, [string]$Items, [string]$Parent, [int]$Count = 1, [datetime]$Utc = [datetime]::UtcNow)
    $now = $Utc.ToUniversalTime().ToString('o')
    $new = ''
    $c = @($Learning.candidates | Where-Object { [string]::Equals([string]$_.image, $Image, [StringComparison]::OrdinalIgnoreCase) }) | Select-Object -First 1
    if ($c -and [string]$c.signer -ne $Signer) {
        # Another publisher at the same path is another program: what was learned about the old one does not carry over.
        $Learning.candidates = @($Learning.candidates | Where-Object { $_ -ne $c }); $c = $null
    }
    if (-not $c) {
        if (@($Learning.candidates).Count -ge $script:MaxCandidates) {
            $n = [int](Get-Prop $Learning 'dropped' 0)
            $Learning | Add-Member -NotePropertyName dropped -NotePropertyValue ($n + $Count) -Force
            return $(if ($n) { '' } else { 'full' })
        }
        $c = [pscustomobject][ordered]@{ image = $Image; name = $Name; signer = $Signer; userWritable = $UserWritable; parent = $Parent; count = 0; firstUtc = $now; lastUtc = $now; skippedUtc = $null; apps = @() }
        $Learning.candidates = @($Learning.candidates) + $c
        $new = 'program'
    }
    $c.userWritable = $UserWritable
    $a = @($c.apps | Where-Object { $_.id -eq $AppId }) | Select-Object -First 1
    if (-not $a) {
        $a = [pscustomobject][ordered]@{ id = $AppId; name = $AppName; items = @(); count = 0 }
        $c.apps = @($c.apps) + $a
        if (-not $new) { $new = 'app' }
        $c.skippedUtc = $null
    }
    foreach ($i in @(([string]$Items) -split ',\s*' | Where-Object { $_ })) { if (@($a.items) -notcontains $i -and @($a.items).Count -lt $script:MaxItemsPerApp) { $a.items = @($a.items) + $i } }
    $a.count += $Count; $c.count += $Count; $c.lastUtc = $now
    if ($new) { $Learning.lastNewUtc = $now }
    return $new
}

function Add-STLearningItem {
    <# Records a 'candidate' item of the pump. Returns a line for the log if it was something new, else $null. #>
    param([Parameter(Mandatory)]$Item)
    $d = $Item.Decision; $s = $Item.Signature
    if (-not $d -or -not $d.Target -or -not $d.Target.AppId -or -not $s -or [string]$s.Status -ne 'Valid' -or -not $s.Signer) { return $null }
    $name = $null
    try { $v = if (Test-STLocalPath ([string]$d.Image)) { [Diagnostics.FileVersionInfo]::GetVersionInfo($d.Image) }; $name = if ($v.FileDescription) { $v.FileDescription } else { $v.ProductName } } catch { }
    if ($name) { $name = ConvertTo-STDisplayText ([string]$name).Trim() 120 }
    $what = if ($d.Gone) { 'a file that was gone right after' } else { [string]$d.Target.Items }
    $parent = if ($Item.Snapshot) { [string]$Item.Snapshot.ParentImage } else { '' }
    $new = Invoke-STLocked {
        $l = Read-STLearning
        if (-not $l) { $l = New-STLearning }
        $r = Add-STLearningCandidate -Learning $l -Image $d.Image -Signer $s.Signer -Name $name -UserWritable ([bool]$s.UserWritable) -AppId $d.Target.AppId `
                -AppName ($d.Target.AppName -replace '\s*\([^()]*\)$', '') -Items $what -Parent $parent -Count $Item.Count -Utc $Item.Event.TimeUtc
        Save-STLearning $l
        $r
    }
    if (-not $new) { return $null }
    if ($new -eq 'full') { return "the list of learned programs is full ($($script:MaxCandidates)): $($d.Image) (signed by $($s.Signer)) and any further program are not stopped, but not recorded either. Review the list (Restore window) to make room" }
    return "$(if ($new -eq 'program') { 'new candidate' } else { 'known candidate reads another app' }): $($d.Image) (signed by $($s.Signer)) read $($d.Target.AppName): $what; recorded, not stopped"
}

# ------------------------------------------------------------------ review timing
function Get-STLearningProgress {
    <#
        Where the learning period stands: { Days; QuietDays; Due; Reason; Open }. Due after MinDays if the last
        QuietDays brought nothing new, at the latest after MaxDays; with a length chosen by the user, after exactly
        that. A review that kept learning on starts the count again. Open = candidates waiting for a decision.
        Recorded = every program seen, also those left unchecked in a review or no longer fitting on the list.
        ArmUtc = when Armed mode comes by itself, once the user was told; from then on the period is over.
    #>
    param([Parameter(Mandatory)]$Learning, [datetime]$Now = [datetime]::UtcNow)
    $start = ConvertTo-STUtc $Learning.startedUtc
    $rev = ConvertTo-STUtc $Learning.reviewedUtc
    if ($rev -and $rev -gt $start) { $start = $rev }
    $last = ConvertTo-STUtc $Learning.lastNewUtc
    if (-not $last -or $last -lt $start) { $last = $start }
    $days = ($Now - $start).TotalDays; $quiet = ($Now - $last).TotalDays
    $chosen = [int](Get-Prop $Learning 'days' 0)
    $due = if ($chosen) { $days -ge $chosen } else { $days -ge $script:MaxDays -or ($days -ge $script:MinDays -and $quiet -ge $script:QuietDays) }
    $arm = ConvertTo-STUtc $Learning.armUtc
    if ($arm) { $due = $true }
    $why = if ($chosen) { if ($due) { "learning for $([math]::Floor($days)) days, $(Format-STLearningDays $chosen) chosen" } else { "the review comes after $(Format-STLearningDays $chosen)" } }
           elseif ($days -ge $script:MaxDays) { "learning for $([math]::Floor($days)) days" }
           elseif ($due) { "learning for $([math]::Floor($days)) days, nothing new for $([math]::Floor($quiet))" }
           elseif ($days -lt $script:MinDays) { "the review comes after at least $($script:MinDays) days" }
           else { "something new was seen $([math]::Round($quiet, 1)) day(s) ago" }
    [pscustomobject]@{ Chosen = $chosen; Days = [math]::Max(0, $days); QuietDays = [math]::Max(0, $quiet); Due = $due; Reason = $why; Open = @($Learning.candidates | Where-Object { -not (Get-Prop $_ 'skippedUtc') }).Count
                       Recorded = @($Learning.candidates).Count + [int](Get-Prop $Learning 'dropped' 0); ArmUtc = $arm }
}

function Format-STArmTime { param([Parameter(Mandatory)][datetime]$Utc) return $Utc.ToLocalTime().ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) }

function Get-STLearningProposalText {
    param([int]$Open, [double]$Days, [string]$ShortcutName, [Parameter(Mandatory)][datetime]$ArmUtc)
    $where = if ($ShortcutName) { "double-click '$ShortcutName' on your Desktop" } else { 'open the SpyCut Restore window' }
    $what = if ($Open) { "It recorded $Open signed program(s) that read your saved passwords or session data. Decide which of them you trust." } else { 'There is nothing new to decide, but it noticed signed programs that full protection stops: see the learned programs and the alerts.' }
    return @{ Title = 'SpyCut: finish the learning phase'
              Text = "SpyCut has been learning for $([math]::Floor($Days)) days.`n`n$what`n`nTo decide: $where and choose 'Review learned programs'.`n`nOn $(Format-STArmTime $ArmUtc) SpyCut switches to full protection (Armed) by itself. From then on every program you did not trust is stopped when it reads this data, and the network is cut. If your backup or sync program is among them, decide before that." }
}

function Send-STLearningProposal {
    <#
        Shows the review proposal if it is due: the first one names the time at which Armed mode comes by itself,
        $GraceDays later. Reminders: -Daily (watcher) one per day, otherwise (rediscover, at logon) at most one per
        $RemindHours. Returns $true if a box was shown. With nothing recorded there is nothing to propose
        (Complete-STLearningByItself).
    #>
    param([switch]$Daily, [string]$ShortcutName, [datetime]$Now = [datetime]::UtcNow)
    $l = Read-STLearning
    if (-not $l -or $l.endedUtc) { return $false }
    $p = Get-STLearningProgress -Learning $l -Now $Now
    if (-not $p.Due -or (Test-STNothingLearned $l)) { return $false }
    $at = ConvertTo-STUtc $l.proposedUtc
    if ($at -and ($Now - $at).TotalHours -lt $(if ($Daily) { 24 } else { $script:RemindHours })) { return $false }
    $arm = if ($p.ArmUtc) { $p.ArmUtc } else { $Now.AddDays($script:GraceDays) }
    if ($arm -le $Now) { return $false }          # the watcher switches any moment now
    $t = Get-STLearningProposalText -Open $p.Open -Days $p.Days -ShortcutName $ShortcutName -ArmUtc $arm
    if (-not (Send-STUserMessage -Title $t.Title -Text $t.Text)) { return $false }         # nobody logged on: try again later
    Invoke-STLocked { $x = Read-STLearning; if ($x) { $x.proposedUtc = $Now.ToString('o'); $x.armUtc = $arm.ToString('o'); Save-STLearning $x } }
    return $true
}

# ------------------------------------------------------------------ the end of the period (D85)
function Test-STNothingLearned {
    <#
        $true if Armed mode would stop nothing that was noticed in this period: no recorded program at all (one the
        user left unchecked counts, it may still be in use), and no signed program that asked a browser for its key
        (while learning only a report, D64).
    #>
    param([Parameter(Mandatory)]$Learning)
    if (@($Learning.candidates).Count -or [int](Get-Prop $Learning 'dropped' 0)) { return $false }
    $start = ConvertTo-STUtc $Learning.startedUtc
    foreach ($a in @(Get-STAlertHistory -Max 200)) {
        if ($a.kind -ne 'browser-key' -or $a.severity -ne 'low') { continue }
        $at = ConvertTo-STUtc $a.utc
        if (-not $at -or $at -ge $start) { return $false }
    }
    return $true
}

function Get-STLearningDoneText {
    param([int]$Open, [double]$Days, [string]$ShortcutName)
    $where = if ($ShortcutName) { "double-click '$ShortcutName' on your Desktop" } else { 'open the SpyCut Restore window' }
    $what = if ($Open) { "$Open signed program(s) that read your saved passwords or session data are still not reviewed. SpyCut does not trust them: they are stopped the next time.`n`nIf you use one of them: $where and choose 'Review learned programs'." }
            else { "If it ever stops a program you trust: $where and choose 'False positive'." }
    return @{ Title = 'SpyCut: full protection is on'
              Text = "SpyCut has been learning for $([math]::Floor($Days)) days and has now switched to full protection (Armed). It also stops signed programs it does not know when they read your passwords, and cuts the network.`n`n$what" }
}

function Complete-STLearningByItself {
    <#
        Switches to Armed mode when the period (the length the user chose, or the automatic one) is over: at once if
        nothing was recorded, otherwise at the time the user was told (Send-STLearningProposal). Nothing recorded gets
        trusted. Only the watcher calls this. -UserPresent: can anybody read the message? If not, it waits.
        Returns $true if it switched.
    #>
    param([string]$ShortcutName, [datetime]$Now = [datetime]::UtcNow, [bool]$UserPresent = (Test-STUserPresent))
    if (-not $UserPresent) { return $false }
    $l = Read-STLearning
    if (-not $l -or $l.endedUtc -or -not (Get-STLearningProgress -Learning $l -Now $Now).Due) { return $false }
    $empty = Test-STNothingLearned $l
    $p = Invoke-STLocked {
        $x = Read-STLearning          # the user may have decided or chosen another length meanwhile
        if (-not $x -or $x.endedUtc) { return $null }
        $q = Get-STLearningProgress -Learning $x -Now $Now
        if (-not $q.Due -or -not (($q.ArmUtc -and $q.ArmUtc -le $Now) -or ($empty -and -not $q.Recorded))) { return $null }
        $cfg = Read-STJson (Get-STPaths).Config
        if (-not $cfg -or [string]$cfg.mode -ne 'Learn') { return $null }
        $cfg.mode = 'Armed'
        Save-STConfig -Config $cfg -By 'learning ended'
        $x.endedUtc = $Now.ToString('o')
        Save-STLearning $x
        return $q
    }
    if (-not $p) { return $false }
    Write-STLog ALERT "learning period over after $([math]::Floor($p.Days)) days, $($p.Open) recorded program(s) not reviewed: mode is now Armed"
    $t = Get-STLearningDoneText -Open $p.Open -Days $p.Days -ShortcutName $ShortcutName
    [void](Send-STUserMessage -Title $t.Title -Text $t.Text)
    return $true
}

# ------------------------------------------------------------------ review
function Get-STLearningReview {
    <#
        The candidates as the review shows them, with the default choice:
          checked    signed, in a folder only administrators can change
          unchecked  signed, in a folder any program can write to: only the publisher speaks for it
          unchecked  part of Windows (Explorer, a COM host, ...): it works for whoever uses it, so trusting it
                     would let anyone at the keyboard copy the data unnoticed
        A program left unchecked in an earlier review stays unchecked. Facts are taken from the file now.
    #>
    param([Parameter(Mandatory)]$Learning, [string]$SystemRoot = (Get-STMachineFolders).SystemRoot)
    $out = @()
    foreach ($c in @($Learning.candidates)) {
        $img = [string]$c.image
        $local = Test-STLocalPath $img; $exists = $local -and [IO.File]::Exists($img)
        $uw = if ($exists) { [SpyCut.Core.Acl]::IsUserWritable($img) } else { [bool](Get-Prop $c 'userWritable' $true) }
        $win = [SpyCut.Core.Policy]::IsUnder($img, $SystemRoot)
        $note = if (-not $local) { 'Not on a drive of this PC: SpyCut does not open files on a server, so it cannot trust this program.' }
                elseif (-not $exists) { 'The file is gone (updated or uninstalled): nothing to trust.' }
                elseif ($win) { 'Part of Windows: it reads files for whoever uses it. If you opened or copied these files yourself, leave it unchecked.' }
                elseif ($uw) { 'In a folder any program can write to: only its signature speaks for it. Check it only if you know the program.' }
                else { 'Signed, in a folder only administrators can change.' }
        $out += [pscustomobject][ordered]@{
            Image = $img; Name = [string](Get-Prop $c 'name'); Signer = [string]$c.signer; UserWritable = $uw; Windows = $win; Exists = $exists
            Checked = ($exists -and -not $uw -and -not $win -and -not (Get-Prop $c 'skippedUtc')); Skipped = [bool](Get-Prop $c 'skippedUtc'); Note = $note
            Apps = @($c.apps); AppText = (@($c.apps | ForEach-Object { "$($_.name): $(@($_.items) -join ', ')" }) -join '; ')
            Count = [int](Get-Prop $c 'count' 0); FirstUtc = [string]$c.firstUtc; LastUtc = [string]$c.lastUtc; Parent = [string](Get-Prop $c 'parent')
        }
    }
    return @($out | Sort-Object @{ e = 'Checked'; Descending = $true }, Name, Image)
}

function Complete-STLearningReview {
    <#
        The user's decision. -Trust: images to whitelist, each for the apps it was seen reading; every one is
        verified again now (valid signature, same publisher, no script host). All others are marked as left out.
        -Arm switches to Armed mode, but only if every chosen program could be trusted (otherwise Armed mode would
        stop a program the user has just approved). Returns { Trusted[]; Problems[]; Armed }.
    #>
    param([string[]]$Trust = @(), [switch]$Arm)
    $paths = Get-STPaths
    $l = Read-STLearning
    $problems = @(); $good = @()
    foreach ($img in @($Trust | Where-Object { $_ })) {
        $c = @(if ($l) { $l.candidates | Where-Object { [string]::Equals([string]$_.image, $img, [StringComparison]::OrdinalIgnoreCase) } }) | Select-Object -First 1
        if (-not $c) { $problems += "${img}: not a learned program"; continue }
        if (-not (Test-STLocalPath $img)) { $problems += "${img}: not on a drive of this PC"; continue }
        if (-not [IO.File]::Exists($img)) { $problems += "${img}: the file no longer exists"; continue }
        if (Test-STRunsAnything -Image $img) { $problems += "${img}: a script host or generic tool is never trusted"; continue }
        $stamp = [SpyCut.Core.FileStamp]::Get($img)
        $fi = New-Object IO.FileInfo $img
        $sig = [SpyCut.Core.Authenticode]::Verify($img)
        if ([string]$sig.Status -ne 'Valid' -or -not $sig.SignerName) { $problems += "${img}: the signature is not valid now ($($sig.Status))"; continue }
        if ([string]$sig.SignerName -ne [string]$c.signer) { $problems += "${img}: now signed by '$($sig.SignerName)', it was '$($c.signer)' when it was recorded"; continue }
        if (-not $stamp -or $stamp -ne [SpyCut.Core.FileStamp]::Get($img)) { $problems += "${img}: the file is being changed right now"; continue }
        $good += [pscustomobject]@{
            Entry = New-STUserWhitelistEntry -Image $img -Name ([string](Get-Prop $c 'name')) -Method signer -Signer $sig.SignerName -Apps @($c.apps | ForEach-Object { [string]$_.id }) -AddedBy learning
            Cache = [pscustomobject]@{ path = $img; lastWriteTicks = $fi.LastWriteTimeUtc.Ticks; length = $fi.Length; status = 'Valid'; kind = [string]$sig.Kind; signer = $sig.SignerName
                                       subject = $sig.SignerSubject; thumbprint = $sig.Thumbprint; code = $sig.Code; verifiedUtc = [datetime]::UtcNow.ToString('o'); ms = $null
                                       userWritable = [SpyCut.Core.Acl]::IsUserWritable($img); stamp = $stamp; sha256 = $null }
        }
    }
    $doArm = [bool]$Arm -and $problems.Count -eq 0
    $now = [datetime]::UtcNow.ToString('o')
    Invoke-STLocked {
        $cfg = Read-STJson $paths.Config
        if (-not $cfg) { throw 'config.json missing' }
        foreach ($g in $good) { [void](Add-STUserWhitelistEntry -Config $cfg -Entry $g.Entry) }
        if ($doArm) { $cfg.mode = 'Armed' }
        if ($good.Count) {
            $cache = Import-STSigCache -Path $paths.SigCache
            foreach ($g in $good) { $cache[$g.Cache.path.ToLowerInvariant()] = $g.Cache }
            Export-STSigCache -Cache $cache -Path $paths.SigCache
        }
        Save-STConfig -Config $cfg -By 'learning review'
        $x = Read-STLearning          # the watcher may have added something while the user was deciding
        if ($x) {
            $done = @($good | ForEach-Object { $_.Entry.image }); $shown = @(if ($l) { $l.candidates | ForEach-Object { [string]$_.image } })
            $x.candidates = @($x.candidates | Where-Object { $done -notcontains [string]$_.image })
            foreach ($c in $x.candidates) { if ($shown -contains [string]$c.image -and $Trust -notcontains [string]$c.image) { $c | Add-Member -NotePropertyName skippedUtc -NotePropertyValue $now -Force } }
            if ($problems.Count -eq 0) { $x.reviewedUtc = $now; $x.proposedUtc = $null; $x.armUtc = $null }
            if ($doArm) { $x.endedUtc = $now }
            Save-STLearning $x
        }
    }
    Write-STLog ALERT "learning review: trusted $($good.Count) program(s)$(if ($good.Count) { ": $(($good | ForEach-Object { "$($_.Entry.image) for $(@($_.Entry.apps) -join ', ')" }) -join '; ')" })$(if ($doArm) { '; mode is now Armed' })$(if ($problems.Count) { "; problems: $($problems -join '; ')" })"
    return [pscustomobject]@{ Trusted = @($good | ForEach-Object { $_.Entry }); Problems = @($problems); Armed = $doArm }
}

Export-ModuleMember -Function Get-STLearningPath, New-STLearning, Read-STLearning, Save-STLearning, Start-STLearning, Stop-STLearning, Set-STLearningDays, Format-STLearningDays, ConvertFrom-STLearnAnswer, Add-STLearningCandidate,
    Add-STLearningItem, Get-STLearningProgress, Get-STLearningProposalText, Format-STArmTime, Send-STLearningProposal, Test-STNothingLearned, Get-STLearningDoneText, Complete-STLearningByItself, Get-STLearningReview, Complete-STLearningReview
