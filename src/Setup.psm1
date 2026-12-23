#Requires -Version 5.1
<#
    SpyCut - install/rediscover plumbing shared by install.ps1 and rediscover.ps1:
    copying the code into the protected install folder, building the core DLL, running a
    discovery pass and turning it into config.json.
#>
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Discovery.psm1') -DisableNameChecking

$script:Version = '1.2 beta'

function Get-STVersion { $script:Version }

function Copy-STAppFiles {
    <# Copies only the shipped code (no tests, tools or docs) from a checkout into install\app. #>
    param([Parameter(Mandatory)][string]$RepoRoot, [Parameter(Mandatory)][string]$AppDir)
    $map = @(
        @{ From = 'src';      Filter = '*.psm1'; To = 'src' },
        @{ From = 'src';      Filter = '*.ps1';  To = 'src' },
        @{ From = 'src';      Filter = '*.json'; To = 'src' },
        @{ From = 'src';      Filter = '*.xaml'; To = 'src' },      # the Restore window and its look
        @{ From = 'src';      Filter = '*.psd1'; To = 'src' },      # LogoGeometry.psd1
        @{ From = 'src\Core'; Filter = '*.cs';   To = 'src\Core' },
        @{ From = 'src\Tray'; Filter = '*.cs';   To = 'src\Tray' },
        @{ From = '.';        Filter = '*.ps1';  To = '.' },
        @{ From = '.';        Filter = 'emergency-restore.cmd'; To = '.' }
    )
    foreach ($m in $map) {
        $from = Join-Path $RepoRoot $m.From
        $to = Join-Path $AppDir $m.To
        if (-not (Test-Path -LiteralPath $to)) { New-Item -ItemType Directory -Path $to -Force | Out-Null }
        foreach ($f in Get-ChildItem -LiteralPath $from -Filter $m.Filter -File) {
            Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $to $f.Name) -Force
        }
    }
}

function Set-STConfigCore {
    <#
        Writes the hash of a newly built core DLL into the existing config.json at once. The rest of the config follows only
        after discovery; an install that dies in between must not leave a DLL that nothing accepts any more
        (the watcher would refuse to start). Without a config (first install) there is nothing to do.
    #>
    param([Parameter(Mandatory)]$Core)
    $p = (Get-STPaths).Config
    Invoke-STLocked {
        $c = Read-STJson $p
        if ($c) { $c | Add-Member -NotePropertyName core -NotePropertyValue ([pscustomobject]$Core) -Force; Save-STConfig -Config $c -By 'install' }
    }
}

function Get-STVerifier {
    return { param($p) [SpyCut.Core.Authenticode]::Verify($p) }
}

function Invoke-STDiscoveryPass {
    <#
        Runs discovery and returns a new config object. Settings and user decisions from
        $Previous (reader confirmations, user whitelist, mode) are carried over.
    #>
    param(
        $Previous,
        [Parameter(Mandatory)][hashtable]$SigCache,
        [switch]$CurrentUserOnly,
        [int]$SearchBudgetSec = 20,
        [string]$Mode = 'Learn'
    )
    $catalog = Get-STCatalog -Path (Join-Path $PSScriptRoot 'targets.json')
    $errs = Test-STCatalog $catalog
    if ($errs.Count -gt 0) { throw "targets.json is invalid:`n  " + ($errs -join "`n  ") }

    $users = Get-STUserContexts -CurrentUserOnly:$CurrentUserOnly
    $disc = Invoke-STDiscovery -Catalog $catalog -Machine (Get-STMachineFolders) -Users $users `
                -SigCache $SigCache -Verifier (Get-STVerifier) -SearchBudgetSec $SearchBudgetSec

    $accepted = @()
    $userWl = @()
    $response = $null
    $selfDefense = [pscustomobject]@{ lockdownOnStop = 'repeat' }
    if ($Previous) {
        $wl = if ($Previous.PSObject.Properties['whitelist']) { $Previous.whitelist } else { $null }
        if ($wl -and $wl.PSObject.Properties['acceptedReaders']) { $accepted = @($wl.acceptedReaders) }
        if ($wl -and $wl.PSObject.Properties['user']) { $userWl = @($wl.user) }
        if ($Previous.PSObject.Properties['mode']) { $Mode = $Previous.mode }
        if ($Previous.PSObject.Properties['response']) { $response = $Previous.response }
        if ($Previous.PSObject.Properties['selfDefense'] -and $Previous.selfDefense) { $selfDefense = $Previous.selfDefense }
    }
    if (-not $response) {
        $response = [pscustomobject][ordered]@{ killAncestors = $true; maxAncestorKill = 1; quarantine = $true; keepRdpFromLan = $false; firewallRules = @(); restoreShortcut = ''; securityLogFlushMs = 100 }
    }
    Set-STReaderAcceptance -Readers @($disc.readers) -Accepted $accepted
    # An app that was protected stays protected while its data is still there, whatever this pass made of it.
    $before = if ($Previous -and $Previous.PSObject.Properties['discovery']) { $Previous.discovery } else { $null }
    $disc | Add-Member -NotePropertyName carriedOver -NotePropertyValue @(Merge-STDiscovery -Current $disc -Previous $before) -Force

    [pscustomobject][ordered]@{
        schemaVersion = 1
        product       = 'SpyCut'
        version       = $script:Version
        mode          = $Mode
        updatedUtc    = [datetime]::UtcNow.ToString('o')
        core          = $null
        response      = $response
        selfDefense   = $selfDefense
        whitelist     = [pscustomobject]@{ acceptedReaders = $accepted; user = $userWl }
        unknownAntivirus = @(Get-STUnknownAntivirus -Catalog $catalog)
        discovery     = $disc
    }
}

function Merge-STDiscovery {
    <#
        Rediscovery must not disarm an app silently: a search that ran out of time finds no portable Telegram, and
        an unsigned file over the app's .exe makes the app "unverifiable". Any app instance (or data folder of one)
        that was ready in $Previous, is not ready in $Current and still has its data on disk is put back into
        $Current with a note. Data that is gone is dropped as before.
        Returns one record per kept item: { id; name; user; status (what this pass said); reason; isNew }.
    #>
    param([Parameter(Mandatory)]$Current, $Previous)
    $kept = New-Object System.Collections.Generic.List[object]
    if (-not $Previous -or -not $Previous.PSObject.Properties['apps']) { return @() }
    $onDisk = { param($t) if ($t.kind -eq 'dir') { [IO.Directory]::Exists([string]$t.path) } else { [IO.File]::Exists([string]$t.path) } }
    $known = @{}; $claimed = @{}
    foreach ($a in @($Current.apps)) {
        $known[[string]$a.id] = 1
        if ($a.status -eq 'ready') { foreach ($r in @($a.roots)) { if ($r) { $claimed[([string]$r).ToLowerInvariant()] = 1 } } }
    }
    $apps = New-Object System.Collections.Generic.List[object]
    $apps.AddRange([object[]]@($Current.apps))
    foreach ($old in @($Previous.apps)) {
        if (-not $old -or $old.status -ne 'ready' -or -not $known.ContainsKey([string]$old.id)) { continue }
        $at = -1
        for ($i = 0; $i -lt $apps.Count; $i++) { if ($apps[$i].id -eq $old.id -and [string]$apps[$i].user -eq [string]$old.user) { $at = $i; break } }
        $new = if ($at -ge 0) { $apps[$at] } else { $null }
        $roots = @(@($old.roots) | Where-Object { $_ -and -not $claimed.ContainsKey(([string]$_).ToLowerInvariant()) })
        if ($roots.Count -eq 0) { continue }                         # found again, by this app or another catalog entry
        $under = { param($t) foreach ($r in $roots) { if ([string]::Equals([string]$t.path, [string]$r, [StringComparison]::OrdinalIgnoreCase) -or (Test-STPathUnder ([string]$t.path) ([string]$r))) { return $true } }; return $false }
        $targets = @(@($old.targets) | Where-Object { $_ -and (& $under $_) -and (& $onDisk $_) })
        if ($targets.Count -eq 0) { continue }
        $wasKept = $old.PSObject.Properties['keptReason'] -and $old.keptReason
        if ($new -and $new.status -eq 'ready') {
            # Still ready, but one of its data folders (a second portable copy) was not found this time.
            $status = 'ready'; $reason = "data folder not found by this search: $($roots -join '; ')"
            $new.roots = @(@($new.roots) + $roots)
            $new.targets = @(@($new.targets) + $targets)
            $new.executables.patterns = @(@(@($new.executables.patterns) + @($old.executables.patterns)) | Where-Object { $_ } | Select-Object -Unique)
            $rec = $new
        } else {
            $status = if ($new) { [string]$new.status } else { 'not_found' }
            $reason = if ($new -and $new.reason) { [string]$new.reason } else { 'not found by this search' }
            $rec = $old.PSObject.Copy()
            $rec.roots = $roots; $rec.targets = $targets
            if ($at -ge 0) { $apps[$at] = $rec } else { $apps.Add($rec) }
        }
        $w = @(@($rec.warnings) | Where-Object { $_ -and [string]$_ -notlike 'still protected from the last discovery*' })
        $rec | Add-Member -NotePropertyName warnings -NotePropertyValue @($w + "still protected from the last discovery (this one said: $reason)") -Force
        $rec | Add-Member -NotePropertyName keptReason -NotePropertyValue $status -Force
        $kept.Add([pscustomobject][ordered]@{ id = [string]$old.id; name = [string]$old.name; user = [string]$old.user; status = $status; reason = $reason
                                              isNew = -not ($wasKept -and [string]$old.keptReason -eq $status) })
    }
    $Current.apps = $apps.ToArray()
    return $kept.ToArray()
}

function Set-STReaderAcceptance {
    <#
        Marks the discovered readers as trusted: system readers (Defender, Windows Search, OneDrive)
        always, third-party readers only if the user accepted them (whitelist.acceptedReaders).
    #>
    param([object[]]$Readers = @(), [string[]]$Accepted = @())
    foreach ($r in @($Readers)) {
        if (-not $r -or -not $r.PSObject.Properties['accepted']) { continue }
        $r.accepted = [bool](($r.source -eq 'system') -or (@($Accepted) -contains $r.id))
    }
}

Export-ModuleMember -Function Get-STVersion, Copy-STAppFiles, Set-STConfigCore, Get-STVerifier, Invoke-STDiscoveryPass, Merge-STDiscovery, Set-STReaderAcceptance
