#Requires -Version 5.1
<#
    SpyCut - install/rediscover plumbing shared by install.ps1 and rediscover.ps1:
    copying the code into the protected install folder, building the core DLL, running a
    discovery pass and turning it into config.json.
#>
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Discovery.psm1') -DisableNameChecking

$script:Version = '0.5.2'

function Get-STVersion { $script:Version }

function Copy-STAppFiles {
    <# Copies only the shipped code (no tests, tools or docs) from a checkout into install\app. #>
    param([Parameter(Mandatory)][string]$RepoRoot, [Parameter(Mandatory)][string]$AppDir)
    $map = @(
        @{ From = 'src';      Filter = '*.psm1'; To = 'src' },
        @{ From = 'src';      Filter = '*.ps1';  To = 'src' },
        @{ From = 'src';      Filter = '*.json'; To = 'src' },
        @{ From = 'src';      Filter = '*.psd1'; To = 'src' },      # LogoGeometry.psd1
        @{ From = 'src\Core'; Filter = '*.cs';   To = 'src\Core' },
        @{ From = '.';        Filter = '*.ps1';  To = '.' },
        @{ From = '.';        Filter = '*.cmd';  To = '.' }      # emergency-restore.cmd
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
        [string]$Mode = 'Test'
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
    if ($Previous) {
        $wl = if ($Previous.PSObject.Properties['whitelist']) { $Previous.whitelist } else { $null }
        if ($wl -and $wl.PSObject.Properties['acceptedReaders']) { $accepted = @($wl.acceptedReaders) }
        if ($wl -and $wl.PSObject.Properties['user']) { $userWl = @($wl.user) }
        if ($Previous.PSObject.Properties['mode']) { $Mode = $Previous.mode }
        if ($Previous.PSObject.Properties['response']) { $response = $Previous.response }
    }
    if (-not $response) {
        $response = [pscustomobject][ordered]@{ killAncestors = $true; maxAncestorKill = 1; quarantine = $true; keepRdpFromLan = $false; firewallRules = @(); restoreShortcut = ''; securityLogFlushMs = 100 }
    }
    Set-STReaderAcceptance -Readers @($disc.readers) -Accepted $accepted

    [pscustomobject][ordered]@{
        schemaVersion = 1
        product       = 'SpyCut'
        version       = $script:Version
        mode          = $Mode
        updatedUtc    = [datetime]::UtcNow.ToString('o')
        core          = $null
        response      = $response
        whitelist     = [pscustomobject]@{ acceptedReaders = $accepted; user = $userWl }
        unknownAntivirus = @(Get-STUnknownAntivirus -Catalog $catalog)
        discovery     = $disc
    }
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

Export-ModuleMember -Function Get-STVersion, Copy-STAppFiles, Get-STVerifier, Invoke-STDiscoveryPass, Set-STReaderAcceptance
