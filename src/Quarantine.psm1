#Requires -Version 5.1
<#
    SpyCut - auto-quarantine of the offender's image (milestone 3, on by default in Armed mode).

    Eligible only if ALL hold: unsigned or invalidly signed, in a user-writable folder (ACL test, D2),
    not whitelisted, not an interpreter / system tool, not under %SystemRoot% or Program Files.
    A quarantined file is moved to %ProgramData%\SpyCut\quarantine\<sha256>.bin (SYSTEM +
    Administrators only, Deny Execute, owner Administrators), so no scheduled task, service, Run key or
    watchdog can start it again. The move goes through one handle (see QuarantineOps.MoveByHandle).
    If the file is locked: Deny Execute in place + move at the next reboot.
#>
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking

function Get-STImageFacts {
    <# Signature, user-writability and whitelisting of an image (off the hot path: hashes the file). #>
    param([Parameter(Mandatory)][string]$Image, $Filter)
    $f = New-Object SpyCut.Core.ImageFacts
    $f.Image = $Image
    if (-not [IO.File]::Exists($Image)) { $f.SigStatus = 'Error'; return $f }
    $r = [SpyCut.Core.Authenticode]::Verify($Image)
    $f.SigStatus = [string]$r.Status; $f.Signer = $r.SignerName
    $f.UserWritable = [SpyCut.Core.Acl]::IsUserWritable($Image)
    $f.Whitelisted = [bool]($Filter -and @($Filter.MatchProcess($Image)).Count -gt 0)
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
        status = quarantined | locked (deny-execute + move at reboot) | not eligible | would quarantine | gone | failed.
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
    $verify = [Func[string, string]] { param($p) $s = [SpyCut.Core.Authenticode]::Verify($p); if ([string]$s.Status -eq 'Valid') { 'the file is validly signed at move time; not quarantined' } else { $null } }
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
        # The move never opened the file, so the original ACL was not read yet: read it now, before
        # the Deny ACE goes on, so a false-positive restore can put back exactly what was there.
        if (-not $rec.originalSddl) {
            try { $rec.originalSddl = [IO.File]::GetAccessControl($Image).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]'Access, Owner, Group') }
            catch { $rec.steps += "original permissions not readable: $($_.Exception.Message)" }
        }
        $deny = [SpyCut.Core.QuarantineOps]::DenyExecuteInPlace($Image)
        $rec.steps += $(if ($deny) { $deny } else { 'Deny Execute (Everyone) set on the file in place' })
        if (-not $rec.sha256) { try { $rec.sha256 = (Get-FileHash -LiteralPath $Image -Algorithm SHA256 -ErrorAction Stop).Hash } catch { } }
        $name = if ($rec.sha256) { "$($rec.sha256).bin" } else { "pending-$([guid]::NewGuid().ToString('N')).bin" }
        $dest = Join-Path $dir $name
        $mv = [SpyCut.Core.QuarantineOps]::MoveAtReboot($Image, $dest)
        $rec.steps += $(if ($mv) { $mv } else { "move to $dest scheduled for the next restart" })
        $rec.quarantinePath = $dest; $rec.method = 'deny-execute + move at reboot'
    } else {
        $rec.status = 'failed'; $rec.reason = $r.Error
    }
    if ($rec.sha256 -and $rec.status -in 'quarantined', 'locked') {
        try { Save-STJson -InputObject ([pscustomobject]$rec) -Path (Join-Path $dir "$($rec.sha256).json") } catch { $rec.steps += "metadata not saved: $_" }
    }
    return [pscustomobject]$rec
}

Export-ModuleMember -Function Get-STImageFacts, Get-STZoneIdentifier, Invoke-STQuarantine
