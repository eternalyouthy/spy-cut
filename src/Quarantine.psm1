#Requires -Version 5.1
<#
    SpyCut - auto-quarantine of the offender's image (milestone 3, on by default in Armed mode).

    Eligible only if ALL hold: unsigned or invalidly signed, in a user-writable folder (ACL test, D2),
    not whitelisted, not an interpreter / system tool, not under %SystemRoot% or Program Files.
    A program that appeared there in the last 30 days is eligible in those folders, too (NewFile, D87).
    A quarantined file is moved to %ProgramData%\SpyCut\quarantine\<sha256>.bin (SYSTEM +
    Administrators only, Deny Execute, owner Administrators), so no scheduled task, service, Run key or
    watchdog can start it again. The move goes through one handle (see QuarantineOps.MoveByHandle).
    If the file is locked: Deny Execute in place; the watchdog retries the move every 5 minutes.
#>
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking

function Get-STImageFacts {
    <# Signature, user-writability and whitelisting of an image (off the hot path: hashes the file). #>
    param([Parameter(Mandatory)][string]$Image, $Filter)
    $f = New-Object SpyCut.Core.ImageFacts
    $f.Image = $Image
    if (-not (Test-STLocalPath $Image) -or -not [IO.File]::Exists($Image)) { $f.SigStatus = 'Error'; $f.UserWritable = $true; return $f }
    $r = [SpyCut.Core.Authenticode]::Verify($Image)
    $f.SigStatus = [string]$r.Status; $f.Signer = $r.SignerName
    $f.UserWritable = [SpyCut.Core.Acl]::IsUserWritable($Image)
    $f.Recent = [SpyCut.Core.NewFile]::IsNew($Image)
    # Whitelisted only if a matching principal actually trusts this file (path AND signer / pin), the same
    # rule the watcher applies. A path match alone (an unsigned file dropped into Telegram's folder) is not.
    $f.Whitelisted = $false
    if ($Filter) {
        $fi = New-Object IO.FileInfo $Image
        $si = New-Object SpyCut.Core.SigInfo
        $si.Ticks = $fi.LastWriteTimeUtc.Ticks; $si.Length = $fi.Length; $si.Status = [string]$r.Status; $si.Signer = $r.SignerName; $si.UserWritable = $f.UserWritable
        if ($si.Status -eq 'NotSigned') { try { $si.Sha256 = (Get-FileHash -LiteralPath $Image -Algorithm SHA256 -ErrorAction Stop).Hash } catch { } }      # compared with a pin
        foreach ($id in @($Filter.MatchProcess($Image))) { if ([SpyCut.Core.SigCache]::IsTrusted($si, $Filter.GetPrincipal($id))) { $f.Whitelisted = $true; break } }
    }
    return $f
}

function Get-STZoneIdentifier {
    <# Mark-of-the-Web: raw Zone.Identifier text plus ZoneId / HostUrl / ReferrerUrl. #>
    param([Parameter(Mandatory)][string]$Path)
    $raw = $null
    try { $raw = Get-Content -LiteralPath $Path -Stream Zone.Identifier -Raw -ErrorAction Stop } catch { return $null }
    if (-not $raw) { return $null }
    $o = [ordered]@{ raw = $raw; zoneId = $null; hostUrl = $null; referrerUrl = $null }
    foreach ($l in ($raw -split "`r?`n")) {
        if ($l -match '^\s*ZoneId\s*=\s*(\d+)') { $o.zoneId = [int]$Matches[1] }
        elseif ($l -match '^\s*HostUrl\s*=\s*(.+)$') { $o.hostUrl = $Matches[1].Trim() }
        elseif ($l -match '^\s*ReferrerUrl\s*=\s*(.+)$') { $o.referrerUrl = $Matches[1].Trim() }
    }
    return [pscustomobject]$o
}

function Invoke-STQuarantine {
    <#
        Quarantines $Image if eligible. Returns a record for state.json and the report:
        status = quarantined | locked (deny-execute in place, move retried) | not eligible | would quarantine | gone | failed.
    #>
    param([Parameter(Mandatory)][string]$Image, [string]$IncidentId, $Filter, [switch]$Test, [string[]]$ProtectedRoots,
          [int]$LockedRetries = 3, [int]$LockedRetryMs = 300)
    $paths = Get-STPaths
    $rec = [ordered]@{
        status = $null; reason = $null; originalPath = $Image; sha256 = $null; size = $null; signature = $null
        quarantinePath = $null; originalSddl = $null; zoneIdentifier = $null; method = $null
        utc = [datetime]::UtcNow.ToString('o'); incidentId = $IncidentId; steps = @()
    }
    if (-not $ProtectedRoots) { $m = Get-STMachineFolders; $ProtectedRoots = @($m.SystemRoot, $m.ProgramFiles, $m.ProgramFilesX86) | Where-Object { $_ } }
    if (-not (Test-STLocalPath $Image)) { $rec.status = 'not eligible'; $rec.reason = 'not on a drive of this PC'; return [pscustomobject]$rec }      # never reach for a server
    if (-not [IO.File]::Exists($Image)) { $rec.status = 'gone'; $rec.reason = 'the file no longer exists (removed by another tool?)'; return [pscustomobject]$rec }
    if (Test-STReparseChain $Image) { $rec.status = 'not eligible'; $rec.reason = 'path goes through a junction or symbolic link'; return [pscustomobject]$rec }

    $facts = Get-STImageFacts -Image $Image -Filter $Filter
    $rec.signature = "$($facts.SigStatus)$(if ($facts.Signer) { " ($($facts.Signer))" })"
    $veto = [SpyCut.Core.Policy]::QuarantineVeto($facts, [string[]]@($ProtectedRoots))
    if ($veto) { $rec.status = 'not eligible'; $rec.reason = $veto; return [pscustomobject]$rec }
    if ($Test) { $rec.status = 'would quarantine'; $rec.reason = 'Test mode'; return [pscustomobject]$rec }

    $rec.zoneIdentifier = Get-STZoneIdentifier $Image
    $dir = $paths.Quarantine
    Assert-STRuntimePath (Join-Path $dir 'x.bin')
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }

    # Re-check the signature while the handle is held: the file cannot change between this check and the move.
    # Fails closed: only a file that is still unsigned or invalidly signed is moved.
    $verify = [Func[string, string]] { param($p) $s = [SpyCut.Core.Authenticode]::Verify($p); switch ([string]$s.Status) { 'NotSigned' { $null } 'Invalid' { $null } 'Valid' { 'the file is validly signed at move time; not quarantined' } default { "the signature could not be checked at move time ($($s.Status)); not quarantined" } } }
    # A killed process may need a moment until its image is unmapped: retry the move a few times
    # before falling back to Deny Execute in place (which must happen only once: see below).
    $r = $null
    for ($try = 0; ; $try++) {
        $r = [SpyCut.Core.QuarantineOps]::MoveByHandle($Image, $dir, $verify)
        if (-not $r.Locked -or $try -ge $LockedRetries) { break }
        Start-Sleep -Milliseconds $LockedRetryMs
    }
    $rec.sha256 = $r.Sha256; $rec.size = $r.Size; $rec.originalSddl = $r.OriginalSddl
    if ($r.Moved) {
        $rec.status = 'quarantined'; $rec.method = $r.Method; $rec.quarantinePath = $r.Destination
        $rec.steps += "moved to $($r.Destination) ($($r.Method))"
        if ($r.Error) { $rec.steps += $r.Error }
    } elseif ($r.Gone) {
        $rec.status = 'gone'; $rec.reason = $r.Error
    } elseif ($r.Locked) {
        $rec.status = 'locked'; $rec.reason = $r.Error
        # Deny Execute through a checked handle (never by path: a folder above the file could have been swapped
        # for a junction). The original ACL is read from the same handle before the change. No reboot-time move:
        # MoveFileEx(DELAY_UNTIL_REBOOT) would follow such a junction at boot. The watchdog retries the move.
        $orig = $null
        $deny = [SpyCut.Core.QuarantineOps]::DenyExecuteByHandle($Image, [ref]$orig)
        if ($orig -and -not $rec.originalSddl) { $rec.originalSddl = $orig }
        $rec.steps += $(if ($deny) { $deny } else { 'Deny Execute (Everyone) set on the file in place; the watchdog retries the move every 5 minutes' })
        if (-not $rec.sha256) { try { $rec.sha256 = (Get-FileHash -LiteralPath $Image -Algorithm SHA256 -ErrorAction Stop).Hash } catch { } }
        $rec.quarantinePath = $null; $rec.method = 'deny-execute in place, move retried'
    } else {
        $rec.status = 'failed'; $rec.reason = $r.Error
    }
    if ($rec.sha256 -and $rec.status -in 'quarantined', 'locked') {
        try { Save-STJson -InputObject ([pscustomobject]$rec) -Path (Join-Path $dir "$($rec.sha256).json") } catch { $rec.steps += "metadata not saved: $_" }
    }
    return [pscustomobject]$rec
}

function Invoke-STQuarantineRetry {
    <#
        Watchdog: tries again to move files that were quarantined "locked" (Deny Execute in place). Same checks
        as the first try (handle-checked path, still the same SHA-256, still unsigned). Updates the records in
        $State (status quarantined, quarantinePath, steps) and returns the number moved. The original ACL
        recorded before the Deny ACE is kept for a later restore.
    #>
    param([Parameter(Mandatory)]$State, $Filter)
    $moved = 0
    if (-not $State.PSObject.Properties['quarantine']) { return 0 }
    $dir = (Get-STPaths).Quarantine
    foreach ($q in @($State.quarantine)) {
        if (-not $q -or [string]$q.status -ne 'locked') { continue }
        $img = [string]$q.originalPath
        if (-not $img -or -not (Test-STLocalPath $img) -or -not [IO.File]::Exists($img) -or (Test-STReparseChain $img)) { continue }
        $verify = [Func[string, string]] { param($p) $s = [SpyCut.Core.Authenticode]::Verify($p); switch ([string]$s.Status) { 'NotSigned' { $null } 'Invalid' { $null } default { "signature status $($s.Status) at move time; not quarantined" } } }
        $r = [SpyCut.Core.QuarantineOps]::MoveByHandle($img, $dir, $verify)
        if (-not $r.Moved) { continue }
        if ($q.sha256 -and $r.Sha256 -ne [string]$q.sha256) {
            $q | Add-Member -NotePropertyName steps -NotePropertyValue (@($q.steps) + "moved by the watchdog, but the file had changed since detection (SHA-256 $($r.Sha256))") -Force
        }
        $q.status = 'quarantined'
        $q | Add-Member -NotePropertyName quarantinePath -NotePropertyValue $r.Destination -Force
        $q | Add-Member -NotePropertyName method -NotePropertyValue "watchdog retry ($($r.Method))" -Force
        $q | Add-Member -NotePropertyName steps -NotePropertyValue (@($q.steps) + "moved to $($r.Destination) by the watchdog $([datetime]::UtcNow.ToString('o'))") -Force
        try { Save-STJson -InputObject $q -Path (Join-Path $dir "$($r.Sha256).json") } catch { }
        $moved++
    }
    return $moved
}

Export-ModuleMember -Function Get-STImageFacts, Get-STZoneIdentifier, Invoke-STQuarantine, Invoke-STQuarantineRetry
