#Requires -Version 5.1
<#
    SpyCut - network lockdown plumbing (milestone 3).

    * Block rules are PRE-CREATED at install, disabled, in the firewall group "SpyCut" with names
      starting "SpyCut " (contract with emergency-restore.ps1, DECISIONS D19). At alert time the
      C# responder only flips Enabled through the HNetCfg.FwPolicy2 COM object (tens of ms).
    * Fallback when the firewall cannot be used (service stopped, Group Policy overrides local rules,
      a third-party firewall): disable every network adapter that is up, and remember which.
    * RDP safety: -KeepRdpFromLan splits the rules so TCP/UDP 3389 from private address ranges is not
      covered. A block rule beats an allow rule in Windows Firewall, so an extra allow rule would not work.
    * Primary layer since D51: our own persistent WFP filters (SpyCut.Core.Wfp), independent of Windows
      Firewall. Install creates only the provider + sublayer; the filters exist only during a lockdown.
      The firewall rules above stay as the second layer. While a lockdown is active the watcher's
      LockdownGuard re-applies both on every undo; only our own restore paths end it, and they record
      lockdown.endedBy in state.json before touching anything.
#>
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking

$script:FwGroup = 'SpyCut'
$script:LanAddresses = '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fe80::/10,fc00::/7'    # privacy-ok: RFC 1918 / link-local range literals, not an address of this machine
# Everything outside the private/link-local ranges above: the IPv4 complement plus IPv6 global unicast.
$script:NonLanAddresses = '1.0.0.0-9.255.255.255,11.0.0.0-169.253.255.255,169.255.0.0-172.15.255.255,172.32.0.0-192.167.255.255,192.169.0.0-255.255.255.255,2000::/3'
$script:AllButRdp = '1-3388,3390-65535'
$script:RemoteToolPattern = '(?i)\b(Tailscale|ZeroTier|RustDesk|AnyDesk|TeamViewer|Parsec)\b'

function Get-STFirewallGroup { $script:FwGroup }

function Get-STFirewallRuleSpecs {
    <#
        The block rules. Default: one inbound + one outbound rule for everything (loopback is never
        filtered by Windows Firewall). -KeepRdpFromLan: the same coverage except TCP/UDP local port 3389
        to/from private ranges, so an RDP session from the LAN survives a lockdown.
        Direction: 1 = in, 2 = out. Protocol: 256 = any, 6 = TCP, 17 = UDP.
    #>
    param([switch]$KeepRdpFromLan, [switch]$TestNetOnly)
    function S([string]$Name, [int]$Dir, [int]$Proto, [string]$Ports, [string]$Remote, [string]$Desc) {
        [pscustomobject][ordered]@{ Name = $Name; Direction = $Dir; Protocol = $Proto; LocalPorts = $Ports; RemoteAddresses = $Remote; Description = $Desc }
    }
    $d = 'SpyCut network lockdown (enabled only after a detection; lift it with the Restore shortcut or emergency-restore).'
    if ($TestNetOnly) {
        # End-to-end tests (config response.lockdownTestNetOnly): same names, TEST-NET-1 only, the machine stays online.
        $t = 'SpyCut E2E test rule: blocks TEST-NET-1 only'
        return @((S 'SpyCut block outbound' 2 256 $null '192.0.2.0/24' $t), (S 'SpyCut block inbound' 1 256 $null '192.0.2.0/24' $t))
    }
    if (-not $KeepRdpFromLan) {
        return @(
            (S 'SpyCut block outbound' 2 256 $null $null $d),
            (S 'SpyCut block inbound'  1 256 $null $null $d))
    }
    return @(
        (S 'SpyCut block outbound (internet)'            2 256 $null $script:NonLanAddresses $d),
        (S 'SpyCut block outbound (LAN, TCP except RDP)' 2 6   $script:AllButRdp $script:LanAddresses $d),
        (S 'SpyCut block outbound (LAN, UDP except RDP)' 2 17  $script:AllButRdp $script:LanAddresses $d),
        (S 'SpyCut block inbound (internet)'             1 256 $null $script:NonLanAddresses $d),
        (S 'SpyCut block inbound (LAN, TCP except RDP)'  1 6   $script:AllButRdp $script:LanAddresses $d),
        (S 'SpyCut block inbound (LAN, UDP except RDP)'  1 17  $script:AllButRdp $script:LanAddresses $d))
}

function Install-STFirewallRules {
    <#
        (Re)creates the block rules through COM (no CIM). Rules of the group that are not in $Specs
        are removed. -Enabled keeps a lockdown in force when install runs during one.
    #>
    param([Parameter(Mandatory)][object[]]$Specs, [switch]$Enabled)
    $fw = New-Object -ComObject HNetCfg.FwPolicy2
    Remove-STFirewallRules | Out-Null
    $made = @()
    foreach ($s in $Specs) {
        if (-not $s.Name.StartsWith("$script:FwGroup ")) { throw "Rule name must start with '$script:FwGroup ': $($s.Name)" }
        $r = New-Object -ComObject HNetCfg.FWRule
        $r.Name = $s.Name
        $r.Description = $s.Description
        $r.Grouping = $script:FwGroup
        $r.Direction = [int]$s.Direction
        $r.Action = 0                                  # NET_FW_ACTION_BLOCK
        $r.Protocol = [int]$s.Protocol                 # before ports: ports need TCP/UDP
        if ($s.LocalPorts) { $r.LocalPorts = $s.LocalPorts }
        if ($s.RemoteAddresses) { $r.RemoteAddresses = $s.RemoteAddresses }
        $r.Profiles = 0x7FFFFFFF                        # all profiles
        $r.InterfaceTypes = 'All'
        $r.Enabled = [bool]$Enabled
        $fw.Rules.Add($r)
        $made += $s.Name
    }
    return $made
}

function Get-STFirewallRules {
    <# All rules of the SpyCut group: Name, Enabled, Direction. #>
    $fw = New-Object -ComObject HNetCfg.FwPolicy2
    $out = @()
    foreach ($r in $fw.Rules) {
        if ([string]$r.Grouping -eq $script:FwGroup -or ([string]$r.Name).StartsWith("$script:FwGroup ")) {
            $out += [pscustomobject]@{ Name = [string]$r.Name; Enabled = [bool]$r.Enabled; Direction = [int]$r.Direction; Action = [int]$r.Action }
        }
    }
    return $out
}

function Remove-STFirewallRules {
    $fw = New-Object -ComObject HNetCfg.FwPolicy2
    $names = @(Get-STFirewallRules | ForEach-Object { $_.Name } | Select-Object -Unique)
    foreach ($n in $names) {
        for ($i = 0; $i -lt 20; $i++) {                # Remove() deletes one rule per call; names can repeat
            $still = $false
            foreach ($r in $fw.Rules) { if ([string]$r.Name -eq $n) { $still = $true; break } }
            if (-not $still) { break }
            $fw.Rules.Remove($n)
        }
    }
    return $names.Count
}

function Set-STFirewallRulesEnabled {
    param([Parameter(Mandatory)][string[]]$Names, [Parameter(Mandatory)][bool]$Enabled)
    $fw = New-Object -ComObject HNetCfg.FwPolicy2
    $n = 0
    foreach ($r in $fw.Rules) { if ($Names -contains [string]$r.Name) { $r.Enabled = $Enabled; $n++ } }
    return $n
}

function Test-STFirewallUsable {
    <# Whether a lockdown through firewall rules can work: service running, local rules honoured. #>
    $why = @()
    try {
        $svc = Get-Service -Name mpssvc -ErrorAction Stop
        if ($svc.Status -ne 'Running') { $why += 'Windows Defender Firewall service (mpssvc) is not running' }
    } catch { $why += 'Windows Defender Firewall service not found' }
    try {
        $fw = New-Object -ComObject HNetCfg.FwPolicy2
        if ([int]$fw.LocalPolicyModifyState -eq 1) { $why += 'Group Policy overrides local firewall rules' }
        $off = @(1, 2, 4 | Where-Object { -not $fw.FirewallEnabled($_) })
        if ($off.Count) { $why += "firewall profile(s) off: $(($off | ForEach-Object { @{1='Domain';2='Private';4='Public'}[$_] }) -join ', ') (a lockdown turns them on)" }
    } catch { $why += "firewall COM unavailable: $($_.Exception.Message)" }
    return $why
}

# ------------------------------------------------------------------ WFP filters (primary layer, D51)
function New-STWfpOptions {
    <# SpyCut.Core.WfpOptions from the response options (Get-STResponseOptions). #>
    param($Options)
    $o = New-Object SpyCut.Core.WfpOptions
    if ($Options) { $o.KeepRdpFromLan = [bool]$Options.keepRdpFromLan; $o.TestNetOnly = [bool]$Options.lockdownTestNetOnly }
    return $o
}

function ConvertTo-STRuleSpecArray {
    <# PowerShell rule specs (Get-STFirewallRuleSpecs) -> SpyCut.Core.FirewallRuleSpec[] for the guard. #>
    param([object[]]$Specs = @())
    $out = New-Object 'System.Collections.Generic.List[SpyCut.Core.FirewallRuleSpec]'
    foreach ($s in $Specs) {
        $c = New-Object SpyCut.Core.FirewallRuleSpec
        $c.Name = [string]$s.Name; $c.Description = [string]$s.Description; $c.Direction = [int]$s.Direction; $c.Protocol = [int]$s.Protocol
        $c.LocalPorts = [string]$s.LocalPorts; $c.RemoteAddresses = [string]$s.RemoteAddresses
        $out.Add($c)
    }
    return , $out.ToArray()
}

function Get-STRuleSpecsFor {
    <# The rule specs matching the response options (RDP split, or the E2E TEST-NET rules). #>
    param($Options)
    return @(Get-STFirewallRuleSpecs -KeepRdpFromLan:([bool]$Options.keepRdpFromLan) -TestNetOnly:([bool]$Options.lockdownTestNetOnly))
}

function Install-STWfpBase {
    <# Creates our persistent WFP provider + sublayer (no filters, nothing blocked). Returns the WfpResult. #>
    return [SpyCut.Core.Wfp]::InstallBase()
}

function Remove-STWfpLockdown {
    <# Deletes every SpyCut WFP filter key (lifts the WFP layer); -Uninstall also removes sublayer and provider. #>
    param([switch]$Uninstall)
    return [SpyCut.Core.Wfp]::Remove([bool]$Uninstall)
}

# ------------------------------------------------------------------ adapter fallback
function Invoke-STAdapterLockdown {
    <# Disables every adapter that is up. Returns [{ name, interfaceGuid, ok, error }]. Slow (CIM): fallback only. #>
    $out = @()
    foreach ($a in @(Get-NetAdapter -ErrorAction Stop | Where-Object { [string]$_.Status -eq 'Up' })) {
        $rec = [ordered]@{ name = [string]$a.Name; interfaceGuid = [string]$a.InterfaceGuid; ok = $false; error = $null }
        try { Disable-NetAdapter -InputObject $a -Confirm:$false -ErrorAction Stop; $rec.ok = $true }
        catch {
            $o = & netsh.exe interface set interface "name=$($a.Name)" admin=disabled 2>&1
            if ($LASTEXITCODE -eq 0) { $rec.ok = $true } else { $rec.error = "$($_.Exception.Message) / $o" }
        }
        $out += [pscustomobject]$rec
    }
    return $out
}

function Restore-STAdapters {
    param([object[]]$Records = @())
    $out = @()
    $all = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue)
    foreach ($rec in @($Records)) {
        if (-not $rec) { continue }
        $a = @($all | Where-Object { ($rec.interfaceGuid -and [string]$_.InterfaceGuid -eq $rec.interfaceGuid) -or (-not $rec.interfaceGuid -and $_.Name -eq $rec.name) }) | Select-Object -First 1
        if (-not $a) { $out += "adapter '$($rec.name)' not found"; continue }
        try { Enable-NetAdapter -InputObject $a -Confirm:$false -ErrorAction Stop; $out += "enabled $($a.Name)" }
        catch { $out += "could not enable $($a.Name): $($_.Exception.Message)" }
    }
    return $out
}

function Get-STLostAdapters {
    <#
        Adapters to turn on although no record names them: SpyCut's list of what a lockdown turned off was lost with
        state.json (damaged or deleted), and physical adapters are off. Without this the PC would stay offline and
        nobody would say why. $null $State = there is no readable state.json at all.
    #>
    param($State, [scriptblock]$List = { @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue) })
    if ($null -ne $State) {
        if (-not (Test-STStateRecovered $State)) { return @() }
        $l = if ($State.PSObject.Properties['lockdown']) { $State.lockdown } else { $null }
        $unknown = $null -eq $l -or -not $l.PSObject.Properties['disabledAdapters'] -or ($l.PSObject.Properties['adaptersUnknown'] -and $l.adaptersUnknown)
        if (-not $unknown -or ($l -and $l.PSObject.Properties['disabledAdapters'] -and @($l.disabledAdapters).Count)) { return @() }
    }
    return @(& $List | Where-Object { $_.HardwareInterface -and [string]$_.AdminStatus -eq 'Down' } | ForEach-Object { [pscustomobject]@{ name = [string]$_.Name; interfaceGuid = [string]$_.InterfaceGuid } })
}

function Restore-STFirewallProfiles {
    <# Turns profiles back off that a lockdown turned on (NET_FW_PROFILE2 values). #>
    param([int[]]$Profiles = @())
    $out = @()
    foreach ($p in $Profiles) {
        $name = @{ 1 = 'Domain'; 2 = 'Private'; 4 = 'Public' }[$p]
        if (-not $name) { continue }
        try { Set-NetFirewallProfile -Name $name -Enabled False -ErrorAction Stop; $out += "firewall profile $name off again" }
        catch {
            $o = & netsh.exe advfirewall set "$($name.ToLowerInvariant())profile" state off 2>&1
            $out += if ($LASTEXITCODE -eq 0) { "firewall profile $name off again (netsh)" } else { "could not turn firewall profile $name off: $o" }
        }
    }
    return $out
}

# ------------------------------------------------------------------ remote access
function Get-STRdpStatus {
    $deny = $null
    try { $deny = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction Stop).fDenyTSConnections } catch { }
    $overRdp = $false
    try {
        Import-STCore
        $me = [Diagnostics.Process]::GetCurrentProcess().SessionId
        $overRdp = @([SpyCut.Core.Sessions]::List() | Where-Object { $_.SessionId -eq $me -and $_.Protocol -eq 'rdp' }).Count -gt 0
    } catch { }
    if (-not $overRdp -and $env:SESSIONNAME -like 'RDP-*') { $overRdp = $true }
    [pscustomobject]@{ Enabled = ($deny -eq 0); OverRdp = $overRdp }
}

function Get-STRemoteAccessTools {
    <# Remote-access tools a lockdown would cut off (detected by service, uninstall entry or running process). #>
    $found = New-Object System.Collections.Generic.List[string]
    try { foreach ($s in Get-Service -ErrorAction SilentlyContinue) { if ("$($s.Name) $($s.DisplayName)" -match $script:RemoteToolPattern) { $found.Add($Matches[1]) } } } catch { }
    foreach ($view in [Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32) {
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
            $k = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
            if ($k) {
                foreach ($n in $k.GetSubKeyNames()) {
                    $sk = $k.OpenSubKey($n); if (-not $sk) { continue }
                    $dn = [string]$sk.GetValue('DisplayName'); $sk.Close()
                    if ($dn -match $script:RemoteToolPattern) { $found.Add($Matches[1]) }
                }
                $k.Close()
            }
            $base.Close()
        } catch { }
    }
    try { foreach ($p in Get-Process -ErrorAction SilentlyContinue) { if ($p.ProcessName -match $script:RemoteToolPattern) { $found.Add($Matches[1]) } } } catch { }
    return @($found | ForEach-Object { (Get-Culture).TextInfo.ToTitleCase($_.ToLowerInvariant()) } | Select-Object -Unique)
}

# ------------------------------------------------------------------ lockdown record in state.json
function Set-STLockdownRecord {
    <#
        Writes/extends state.lockdown after a response (contract D19: active, startedUtc, incidentId,
        disabledAdapters [{name, interfaceGuid}], profilesTurnedOn [int]; D51 adds wfp = our WFP filters
        are part of it). An active record is extended, never restarted, so restore reverts everything any
        incident changed.
    #>
    param([Parameter(Mandatory)]$State, [string]$IncidentId, [string]$Method, [string[]]$Rules = @(), [int[]]$ProfilesTurnedOn = @(), [object[]]$Adapters = @(), [switch]$Wfp)
    $l = if ($State.PSObject.Properties['lockdown']) { $State.lockdown } else { $null }
    $active = $l -and $l.PSObject.Properties['active'] -and [bool]$l.active
    if (-not $active) {
        $l = [pscustomobject][ordered]@{
            active = $true; startedUtc = [datetime]::UtcNow.ToString('o'); incidentId = $IncidentId; incidents = @()
            method = $Method; wfp = $false; rules = @(); disabledAdapters = @(); profilesTurnedOn = @(); undoAttempts = 0; endedUtc = $null; endedBy = $null
        }
        $State | Add-Member -NotePropertyName lockdown -NotePropertyValue $l -Force
    }
    foreach ($n in 'incidents', 'rules', 'disabledAdapters', 'profilesTurnedOn') { if (-not $l.PSObject.Properties[$n]) { $l | Add-Member -NotePropertyName $n -NotePropertyValue @() } }
    if (-not $l.PSObject.Properties['wfp']) { $l | Add-Member -NotePropertyName wfp -NotePropertyValue $false }
    if ($Wfp) { $l.wfp = $true }
    if ($IncidentId -and @($l.incidents) -notcontains $IncidentId) { $l.incidents = @($l.incidents) + $IncidentId }
    foreach ($r in $Rules) { if (@($l.rules) -notcontains $r) { $l.rules = @($l.rules) + $r } }
    foreach ($p in $ProfilesTurnedOn) { if (@($l.profilesTurnedOn) -notcontains $p) { $l.profilesTurnedOn = @($l.profilesTurnedOn) + $p } }
    foreach ($a in $Adapters) {
        if (-not $a -or -not $a.ok) { continue }
        if (@($l.disabledAdapters | Where-Object { $_.interfaceGuid -eq $a.interfaceGuid }).Count -eq 0) {
            $l.disabledAdapters = @($l.disabledAdapters) + [pscustomobject]@{ name = $a.name; interfaceGuid = $a.interfaceGuid }
        }
    }
    if ($Method) {
        $parts = @(([string]$l.method -split '\+') + ($Method -split '\+') | Where-Object { $_ } | Select-Object -Unique)
        $l.method = $parts -join '+'
    }
    return $l
}

function Get-STGuardArming {
    <# What the guard must keep in place for a lockdown record: { Wfp; Rules[]; AdapterGuids[] }. #>
    param($Record)
    $m = [string]$(if ($Record -and $Record.PSObject.Properties['method']) { $Record.method } else { '' })
    $w = [bool]($Record -and $Record.PSObject.Properties['wfp'] -and $Record.wfp) -or ($m -split '\+') -contains 'wfp'
    [pscustomobject]@{
        Wfp = $w
        Rules = [string[]]@($(if ($Record -and $Record.PSObject.Properties['rules']) { @($Record.rules) | Where-Object { $_ } }))
        AdapterGuids = [string[]]@($(if ($Record -and $Record.PSObject.Properties['disabledAdapters']) { @($Record.disabledAdapters) | ForEach-Object { [string]$_.interfaceGuid } | Where-Object { $_ } }))
    }
}

function Test-STLockdownActive {
    param($State)
    return [bool]($State -and $State.PSObject.Properties['lockdown'] -and $State.lockdown -and $State.lockdown.PSObject.Properties['active'] -and $State.lockdown.active)
}

function Get-STEnabledBlockRules {
    <# Names of our block rules that are enabled right now; empty if the firewall cannot be read. #>
    try { return @(Get-STFirewallRules | Where-Object { $_.Enabled -and $_.Action -eq 0 } | ForEach-Object { [string]$_.Name }) } catch { return @() }
}

function Test-STLockdownInPlace {
    <#
        Is the network blocked by SpyCut, whatever the record says? The record if it is active, else the layers
        themselves: a lost or damaged state.json must not hide a lockdown from the Restore window.
    #>
    param($State)
    if (Test-STLockdownActive $State) { return $true }
    try { if ([SpyCut.Core.Wfp]::CountPresent() -gt 0) { return $true } } catch { }
    return [bool](@(Get-STEnabledBlockRules).Count)
}

function Repair-STState {
    <#
        state.json missing or damaged: writes a new one, with an active lockdown record if the block is in place
        (so it stays guarded and can be restored). Returns what was wrong, or $null if the file was fine.
    #>
    return (Invoke-STLocked {
        $p = (Get-STPaths).State
        $old = $null
        $t = Read-STText $p
        if ($t) { try { $old = $t | ConvertFrom-Json } catch { } }
        if ($old -is [Management.Automation.PSCustomObject]) { return $null }
        $s = Open-STState
        $wfp = $false; try { $wfp = [SpyCut.Core.Wfp]::CountPresent() -gt 0 } catch { }
        $rules = @(Get-STEnabledBlockRules)
        if ($wfp -or $rules.Count) {
            $m = @(@(if ($wfp) { 'wfp' }) + @(if ($rules.Count) { 'firewall' })) -join '+'
            [void](Set-STLockdownRecord -State $s -Method $m -Rules ([string[]]$rules) -Wfp:$wfp)
            $s.lockdown | Add-Member -NotePropertyName adaptersUnknown -NotePropertyValue $true -Force      # which ones it had turned off is lost
        }
        Save-STJson -InputObject $s -Path $p -Depth 12
        return "state.json was $($s.recoveredFrom)"
    })
}

Export-ModuleMember -Function Get-STEnabledBlockRules, Test-STLockdownInPlace, Repair-STState, Get-STFirewallGroup, Get-STFirewallRuleSpecs, Install-STFirewallRules, Get-STFirewallRules, Remove-STFirewallRules,
    Set-STFirewallRulesEnabled, Test-STFirewallUsable, Invoke-STAdapterLockdown, Restore-STAdapters, Get-STLostAdapters, Restore-STFirewallProfiles,
    Get-STRdpStatus, Get-STRemoteAccessTools, Set-STLockdownRecord, Test-STLockdownActive,
    New-STWfpOptions, ConvertTo-STRuleSpecArray, Get-STRuleSpecsFor, Install-STWfpBase, Remove-STWfpLockdown, Get-STGuardArming
