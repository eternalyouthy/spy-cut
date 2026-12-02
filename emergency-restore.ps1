<#
.SYNOPSIS
    EMERGENCY: turns the network back on after a SpyCut lockdown, without the Restore
    shortcut and without the Restore UI.

.DESCRIPTION
    Use this when a lockdown was a false positive and the Restore shortcut is missing, broken,
    or was never created. It needs administrator rights (it asks via UAC) and nothing else:
    no network, no compiled core, no other SpyCut file. It even works after a partial
    uninstall or with a damaged state.json.

    In order, it:
      1. switches SpyCut to Test mode (report only), so the same false positive cannot
         lock the network again a second later. -KeepProtection skips this;
      2. disables every SpyCut firewall block rule (group "SpyCut"). Disabling a
         block rule never opens anything that Windows would otherwise block;
      3. re-enables the network adapters a lockdown disabled (from the lockdown record in
         state.json; without a record it lists disabled adapters and asks);
      4. turns firewall profiles back off only if the lockdown record says the lockdown
         turned them on (leaving them on never blocks the internet);
      5. marks the lockdown as ended in state.json and clears the relaunch hotlist;
      6. writes a line to the SpyCut log and a note to the reports folder.

    It never deletes reports, quarantined files, SACLs or tasks. To re-arm afterwards:
        powershell -ExecutionPolicy Bypass -File .\install.ps1 -Mode Armed

    If even this file is gone, the same core step works from any elevated prompt:
        netsh advfirewall firewall set rule group="SpyCut" new enable=no

.PARAMETER KeepProtection
    Do not switch to Test mode. The next detection will lock the network again.
.PARAMETER EnableAllAdapters
    No lockdown record: re-enable every disabled network adapter without asking.
    (It may also enable adapters you disabled on purpose.)
.PARAMETER NonInteractive
    Never prompt. Without -EnableAllAdapters, adapters without a record are left alone.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$KeepProtection,
    [switch]$EnableAllAdapters,
    [switch]$NonInteractive,
    [switch]$PauseAtEnd          # set when the script relaunches itself elevated
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# ---- Contract with the lockdown code (milestone 3 must keep these; see docs/DECISIONS.md D19) ----
$script:Product = 'SpyCut'
$script:FirewallGroup = 'SpyCut'           # Grouping of every lockdown firewall rule
$script:MutexName = 'Global\SpyCut.Data'  # same lock as Invoke-STLocked in Common.psm1
$script:ProfileNames = @{ 1 = 'Domain'; 2 = 'Private'; 4 = 'Public' }   # NET_FW_PROFILE2_*

# ------------------------------------------------------------------------------------- helpers
function Get-ERPaths {
    $pd = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
    $root = Join-Path $pd $script:Product
    [pscustomobject]@{
        Root = $root; App = Join-Path $root 'app'; Data = Join-Path $root 'data'
        Logs = Join-Path $root 'logs'; Reports = Join-Path $root 'reports'
        Config = Join-Path $root 'data\config.json'; State = Join-Path $root 'data\state.json'
        Heartbeat = Join-Path $root 'data\heartbeat.json'
    }
}

function Test-ERAdmin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
}

function Get-ERProp($o, [string]$n, $d = $null) {
    if ($null -ne $o -and $o -isnot [string] -and $o.PSObject.Properties[$n]) { return $o.$n }
    return $d
}

function Read-ERJson([string]$Path) {
    # Like Read-STText: never blocks the watcher's atomic replace, retries the moment of the replace itself.
    for ($i = 1; ; $i++) {
        if (-not [IO.File]::Exists($Path)) { return $null }
        try {
            $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            try { $t = (New-Object IO.StreamReader($fs, (New-Object Text.UTF8Encoding($false)), $true)).ReadToEnd() } finally { $fs.Dispose() }
            return ($t | ConvertFrom-Json)
        } catch [IO.FileNotFoundException] { return $null }
          catch [IO.IOException] { if ($i -ge 40) { throw } }
        Start-Sleep -Milliseconds 25
    }
}

function Save-ERJson($Object, [string]$Path) {
    # Atomic, like Save-STJson. Depth 32: never truncate the caller's structure.
    $tmp = "$Path.tmp"
    [IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $Object -Depth 32), (New-Object Text.UTF8Encoding($false)))
    for ($i = 1; ; $i++) {
        try {
            if (Test-Path -LiteralPath $Path) { [IO.File]::Replace($tmp, $Path, [NullString]::Value) } else { [IO.File]::Move($tmp, $Path) }
            return
        } catch [IO.IOException] { if ($i -ge 40) { throw } }
          catch [UnauthorizedAccessException] { if ($i -ge 40) { throw } }
        Start-Sleep -Milliseconds 25
    }
}

function Invoke-ERLocked([scriptblock]$Script) {
    # Best effort: if the lock cannot be had in 10 s, go ahead anyway. Getting the user back
    # online matters more than a perfectly serialized state.json write.
    $m = $null; $got = $false
    try {
        $m = New-Object Threading.Mutex($false, $script:MutexName)
        try { $got = $m.WaitOne(10000) } catch [Threading.AbandonedMutexException] { $got = $true }
    } catch { }
    try { return (& $Script) } finally { if ($got) { $m.ReleaseMutex() }; if ($m) { $m.Dispose() } }
}

function Get-ERLockdownRecord {
    <#
        Normalizes state.lockdown into { Active; DisabledAdapters[]; ProfilesTurnedOn[] }.
        Tolerates a missing or partial record (returns $null when there is none).
    #>
    param($State)
    $l = Get-ERProp $State 'lockdown'
    if ($null -eq $l) { return $null }
    $ad = @()
    foreach ($a in @(Get-ERProp $l 'disabledAdapters' @())) {
        if ($null -eq $a) { continue }
        if ($a -is [string]) { $ad += [pscustomobject]@{ Name = $a; InterfaceGuid = $null }; continue }
        $ad += [pscustomobject]@{ Name = [string](Get-ERProp $a 'name'); InterfaceGuid = [string](Get-ERProp $a 'interfaceGuid') }
    }
    $prof = @()
    foreach ($p in @(Get-ERProp $l 'profilesTurnedOn' @())) {
        $v = 0
        if ($null -ne $p -and [int]::TryParse([string]$p, [ref]$v) -and $script:ProfileNames.ContainsKey($v)) { $prof += $v }
    }
    [pscustomobject]@{
        Active = [bool](Get-ERProp $l 'active' $false)
        DisabledAdapters = $ad
        ProfilesTurnedOn = $prof
    }
}

function Select-ERLockdownRules {
    <# Enabled block rules that belong to SpyCut (group, or name prefix as a safety net). #>
    param($Rules)
    foreach ($r in @($Rules)) {
        if ($null -eq $r) { continue }
        $ours = ([string]$r.Grouping -eq $script:FirewallGroup) -or ([string]$r.Name).StartsWith("$script:FirewallGroup ", [StringComparison]::OrdinalIgnoreCase)
        if ($ours -and [int]$r.Action -eq 0 -and [bool]$r.Enabled) { $r }     # 0 = NET_FW_ACTION_BLOCK
    }
}

function Set-ERStateRestored {
    <# Marks the lockdown ended and clears the hotlist. Returns $true if something changed. #>
    param($State, [string]$Utc)
    $changed = $false
    $l = Get-ERProp $State 'lockdown'
    if ($null -ne $l -and $l -isnot [string]) {
        $l | Add-Member -NotePropertyName active -NotePropertyValue $false -Force
        $l | Add-Member -NotePropertyName endedUtc -NotePropertyValue $Utc -Force
        $l | Add-Member -NotePropertyName endedBy -NotePropertyValue 'emergency-restore' -Force
        $changed = $true
    }
    if ($null -ne (Get-ERProp $State 'hotlist')) {
        $State | Add-Member -NotePropertyName hotlist -NotePropertyValue @() -Force
        $changed = $true
    }
    return $changed
}

function Set-ERConfigTestMode {
    <# Returns the previous mode, or $null if the config has no mode. #>
    param($Config)
    $old = Get-ERProp $Config 'mode'
    if ($null -eq $old) { return $null }
    $Config.mode = 'Test'
    return [string]$old
}

# ------------------------------------------------------------------------------------- main
function Invoke-EmergencyRestore {
    $paths = Get-ERPaths
    $utc = [datetime]::UtcNow.ToString('o')
    $done = New-Object Collections.Generic.List[string]
    $problems = New-Object Collections.Generic.List[string]
    function Step([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }
    function Ok([string]$m) { $done.Add($m); Write-Host "    $m" -ForegroundColor Green }
    function Bad([string]$m) { $problems.Add($m); Write-Host "    $m" -ForegroundColor Yellow }

    Write-Host ''
    Write-Host 'SpyCut EMERGENCY network restore' -ForegroundColor Red
    Write-Host ''

    $installed = Test-Path -LiteralPath $paths.Root
    if ($installed -and (Test-Path -LiteralPath $paths.Root -PathType Container)) {
        if ((Get-Item -LiteralPath $paths.Root -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            Bad "$($paths.Root) is a junction/symlink; its files are not touched."
            $installed = $false
        }
    }

    # ---- read state (tolerant: a damaged state.json must not stop the restore)
    $state = $null; $record = $null
    if ($installed) {
        try { $state = Read-ERJson $paths.State; $record = Get-ERLockdownRecord $state }
        catch { Bad "state.json could not be read ($($_.Exception.Message)); continuing without the lockdown record." }
    }

    # ---- 1. Test mode first, so nothing re-locks while we restore
    $modeSwitched = $false
    if ($installed -and -not $KeepProtection) {
        Step 'Switching SpyCut to Test mode (report only)'
        try {
            $r = Invoke-ERLocked {
                $cfg = Read-ERJson $paths.Config
                if (-not $cfg) { return 'no config.json' }
                $old = Set-ERConfigTestMode $cfg
                if ($null -eq $old) { return 'config.json has no mode' }
                if ($old -eq 'Test') { return 'already Test' }
                if ($PSCmdlet.ShouldProcess($paths.Config, "mode $old -> Test")) { Save-ERJson $cfg $paths.Config }
                return "was $old"
            }
            if ($r -match '^was ') { $modeSwitched = $true; Ok "mode: Test ($r). The watcher picks it up within ~10 s." }
            elseif ($r -eq 'already Test') { Ok 'mode was already Test.' }
            else { Bad "could not switch mode: $r" }
        } catch { Bad "could not switch mode: $($_.Exception.Message)" }
    } elseif ($KeepProtection) {
        Write-Host '==> Keeping the current mode (-KeepProtection): a new detection will lock the network again.' -ForegroundColor Yellow
    }

    # ---- 2. firewall block rules
    Step "Disabling SpyCut firewall block rules (group '$script:FirewallGroup')"
    $fw = $null
    try {
        $fw = New-Object -ComObject HNetCfg.FwPolicy2
        $hits = @(Select-ERLockdownRules $fw.Rules)
        if (-not $hits.Count) { Ok 'no enabled SpyCut block rule found.' }
        foreach ($rule in $hits) {
            if ($PSCmdlet.ShouldProcess($rule.Name, 'disable firewall rule')) { $rule.Enabled = $false }
            Ok "disabled: $($rule.Name)"
        }
    } catch {
        Bad "firewall COM failed ($($_.Exception.Message)); trying netsh"
        if ($PSCmdlet.ShouldProcess("group $script:FirewallGroup", 'netsh disable')) {
            $out = & netsh.exe advfirewall firewall set rule "group=$script:FirewallGroup" new enable=no 2>&1
            if ($LASTEXITCODE -eq 0) { Ok "netsh: $(("$out").Trim())" } else { Bad "netsh: $(("$out").Trim())" }
        }
    }

    # ---- 3. adapters
    Step 'Network adapters'
    try {
        $all = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
        $toEnable = @()
        if ($record -and @($record.DisabledAdapters).Count) {
            foreach ($a in $record.DisabledAdapters) {
                $m = @($all | Where-Object { ($a.InterfaceGuid -and $_.InterfaceGuid -eq $a.InterfaceGuid) -or (-not $a.InterfaceGuid -and $_.Name -eq $a.Name) })
                if (-not $m.Count) { Bad "recorded adapter '$($a.Name)' not found"; continue }
                $toEnable += $m
            }
        } else {
            $disabled = @($all | Where-Object { $_.HardwareInterface -and [string]$_.AdminStatus -eq 'Down' })
            if ($disabled.Count) {
                Write-Host '    No lockdown record of disabled adapters. These physical adapters are disabled:'
                $disabled | ForEach-Object { Write-Host "      - $($_.Name)  ($($_.InterfaceDescription))" }
                $yes = [bool]$EnableAllAdapters
                if (-not $yes -and -not $NonInteractive) {
                    $ans = Read-Host '    Enable them all? (say no if you disabled one on purpose) [y/N]'
                    $yes = $ans -match '^(y|yes|j|ja|d|da)$'
                }
                if ($yes) { $toEnable = $disabled } else { Write-Host '    left as they are.' }
            } else { Ok 'no disabled physical adapter.' }
        }
        foreach ($a in @($toEnable | Sort-Object InterfaceGuid -Unique)) {
            if ([string]$a.AdminStatus -ne 'Down') { Ok "already enabled: $($a.Name)"; continue }
            try {
                if ($PSCmdlet.ShouldProcess($a.Name, 'enable adapter')) { Enable-NetAdapter -InputObject $a -Confirm:$false -ErrorAction Stop }
                Ok "enabled: $($a.Name)"
            } catch {
                $out = & netsh.exe interface set interface "name=$($a.Name)" admin=enabled 2>&1
                if ($LASTEXITCODE -eq 0) { Ok "enabled (netsh): $($a.Name)" } else { Bad "could not enable '$($a.Name)': $($_.Exception.Message) / $out" }
            }
        }
    } catch { Bad "adapter step failed: $($_.Exception.Message)" }

    # ---- 4. firewall profiles (only what the lockdown itself turned on)
    if ($record -and @($record.ProfilesTurnedOn).Count) {
        Step 'Firewall profiles the lockdown had turned on'
        foreach ($p in $record.ProfilesTurnedOn) {
            $name = $script:ProfileNames[$p]
            try {
                if ($PSCmdlet.ShouldProcess($name, 'turn firewall profile off')) { Set-NetFirewallProfile -Name $name -Enabled False -ErrorAction Stop }
                Ok "firewall profile ${name}: off again (as before the lockdown)"
            } catch {
                $out = & netsh.exe advfirewall set "$($name.ToLowerInvariant())profile" state off 2>&1
                if ($LASTEXITCODE -eq 0) { Ok "firewall profile ${name}: off again (netsh)" } else { Bad "profile ${name}: $($_.Exception.Message) / $out" }
            }
        }
    }

    # ---- 5. state
    if ($installed -and $state) {
        Step 'Marking the lockdown as ended'
        try {
            Invoke-ERLocked {
                $s = Read-ERJson $paths.State        # re-read under the lock
                if ($s -and (Set-ERStateRestored -State $s -Utc $utc)) {
                    if ($PSCmdlet.ShouldProcess($paths.State, 'mark lockdown ended, clear hotlist')) { Save-ERJson $s $paths.State }
                }
            }
            Ok 'state.json updated.'
        } catch { Bad "state.json: $($_.Exception.Message)" }
    }

    # ---- 6. second pass: a lockdown that fired before the watcher saw Test mode
    if ($modeSwitched -and -not $WhatIfPreference) {
        Step 'Waiting for the watcher to confirm Test mode (up to 25 s)'
        $confirmed = $false
        for ($i = 0; $i -lt 50; $i++) {
            try { $hb = Read-ERJson $paths.Heartbeat; if ($hb -and [string](Get-ERProp $hb 'mode') -eq 'Test') { $confirmed = $true; break } } catch { }
            Start-Sleep -Milliseconds 500
        }
        if ($confirmed) { Ok 'watcher is in Test mode.' } else { Write-Host '    no confirmation (watcher not running or slow); checking the rules once more.' }
        try {
            $again = @(Select-ERLockdownRules (New-Object -ComObject HNetCfg.FwPolicy2).Rules)
            foreach ($rule in $again) { $rule.Enabled = $false; Ok "disabled again: $($rule.Name)" }
        } catch { }
    }

    # ---- 7. log + note (never into the repository: only under %ProgramData%\SpyCut)
    if ($installed -and -not $WhatIfPreference) {
        try {
            $summary = "EMERGENCY RESTORE by $([Security.Principal.WindowsIdentity]::GetCurrent().Name): " +
                       "$($done.Count) action(s), $($problems.Count) problem(s). " + ($done -join '; ')
            if (Test-Path -LiteralPath $paths.Logs) {
                $line = '{0:yyyy-MM-ddTHH:mm:ss.fffK} [ALERT] {1}' -f (Get-Date), $summary
                [IO.File]::AppendAllText((Join-Path $paths.Logs 'spycut.log'), $line + "`r`n", (New-Object Text.UTF8Encoding($false)))
            }
            if (Test-Path -LiteralPath $paths.Reports) {
                $note = Join-Path $paths.Reports ('SpyCut_EMERGENCY_RESTORE_{0:yyyyMMdd-HHmmss}.txt' -f (Get-Date))
                $body = @('SpyCut emergency network restore', ('=' * 60), "Time (UTC): $utc", '',
                          'Done:') + ($done | ForEach-Object { "  - $_" }) + @('', 'Problems:') +
                        $(if ($problems.Count) { $problems | ForEach-Object { "  - $_" } } else { '  none' })
                [IO.File]::WriteAllText($note, ($body -join "`r`n"), (New-Object Text.UTF8Encoding($true)))
            }
        } catch { }
    }

    Write-Host ''
    if ($problems.Count) {
        Write-Host 'Finished WITH PROBLEMS:' -ForegroundColor Yellow
        $problems | ForEach-Object { Write-Host "  - $_" -ForegroundColor Yellow }
        Write-Host 'Last resort, from an elevated prompt:' -ForegroundColor Yellow
        Write-Host "  netsh advfirewall firewall set rule group=`"$script:FirewallGroup`" new enable=no" -ForegroundColor Yellow
    } else {
        Write-Host 'Network restored.' -ForegroundColor Green
    }
    if ($modeSwitched) {
        Write-Host 'SpyCut is now in Test mode (it still detects and writes reports, but kills and blocks nothing).'
        Write-Host 'Read the report first. To re-arm later:  powershell -ExecutionPolicy Bypass -File .\install.ps1 -Mode Armed'
    }
    return [int]($problems.Count -gt 0)
}

# Dot-sourcing (tests) only loads the functions.
if ($MyInvocation.InvocationName -eq '.') { return }

if (-not (Test-ERAdmin)) {
    # Relaunch this file elevated (UAC). The elevated side then switches to the protected
    # installed copy if there is one (this unelevated side cannot even see that folder).
    $ps = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-PauseAtEnd')
    if ($KeepProtection) { $argList += '-KeepProtection' }
    if ($EnableAllAdapters) { $argList += '-EnableAllAdapters' }
    if ($NonInteractive) { $argList += '-NonInteractive' }
    Write-Host 'Administrator rights are needed: confirm the Windows (UAC) prompt.' -ForegroundColor Yellow
    try { Start-Process -FilePath $ps -ArgumentList $argList -Verb RunAs | Out-Null }
    catch { Write-Host "Not elevated ($($_.Exception.Message)). Run this from 'Windows PowerShell (Admin)'." -ForegroundColor Red; exit 1 }
    exit 0
}

# Elevated: hand over to the protected installed copy if we are a different file.
$installedCopy = Join-Path (Get-ERPaths).App 'emergency-restore.ps1'
if ((Test-Path -LiteralPath $installedCopy) -and $PSCommandPath -and
    -not [string]::Equals([IO.Path]::GetFullPath($PSCommandPath), [IO.Path]::GetFullPath($installedCopy), [StringComparison]::OrdinalIgnoreCase)) {
    Write-Host "Using the protected installed copy: $installedCopy"
    $fwd = @{}
    foreach ($k in 'KeepProtection', 'EnableAllAdapters', 'NonInteractive', 'PauseAtEnd') { if ((Get-Variable $k -ValueOnly)) { $fwd[$k] = $true } }
    if ($WhatIfPreference) { $fwd['WhatIf'] = $true }
    & $installedCopy @fwd
    exit $LASTEXITCODE
}

$code = 1
try { $code = [int]@(Invoke-EmergencyRestore)[-1] } catch { Write-Host "Unexpected error: $_" -ForegroundColor Red }
if ($PauseAtEnd) { [void](Read-Host 'Press Enter to close') }
exit $code
