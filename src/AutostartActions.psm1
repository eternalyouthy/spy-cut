#Requires -Version 5.1
<#
    SpyCut - what the Autostart page can do about an entry (D80): freeze, end, turn off, delete, open the folder. Only after a click
    of the user, in the elevated window, and never to a part of Windows or to SpyCut itself.

    The saved list only says what was meant. Everything is looked up again at the moment of the click: the signature, the running
    processes (acted on through held handles, checked by image and start time), and the file (moved through one checked handle).
#>
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
foreach ($m in 'Common', 'Quarantine', 'Response', 'Restore', 'Autostart', 'RestoreActions', 'Recording') { Import-Module (Join-Path $PSScriptRoot "$m.psm1") -DisableNameChecking }

function Get-Prop($o, [string]$n, $d = $null) { if ($null -ne $o -and $o -isnot [string] -and $o.PSObject.Properties[$n]) { return $o.$n }; return $d }

function Get-CheckedPolicy($Item) {
    <# The policy with the signature as it is now: the list may be hours old. #>
    $p = Get-STAutostartPolicy $Item
    $f = [string]$Item.file
    if ($f -and (Test-STLocalPath $f) -and [IO.File]::Exists($f)) {
        $s = [SpyCut.Core.Authenticode]::Verify($f)
        if ([string]$s.Status -eq 'Valid' -and [SpyCut.Core.Policy]::IsWindowsSigner($s.SignerName) -and $Item.state -ne 'command') { $p.Process = $false; $p.Freeze = $false; $p.Off = $false; $p.Delete = $false; $p.Know = $false; $p.Why = 'A part of Windows. Without it the PC may not start any more.' }
    }
    return $p
}

function Get-State($Item) { return (New-Object SpyCut.Core.RunningLook (, [SpyCut.Core.StartEntry[]]@(ConvertTo-STStartEntry $Item))).Look()[0] }

function Invoke-OnProcesses($Item, [ValidateSet('Freeze', 'Thaw', 'End')][string]$What) {
    <# { Done; Problems }. Each process is opened once, compared with what was just seen, and only then touched. #>
    $done = 0; $bad = @(); $win = [Environment]::GetFolderPath('Windows'); $root = (Get-STPaths).Root
    $st = Get-State $Item
    if ($st.Shared) { return [pscustomobject]@{ Done = 0; Problems = @('It runs in a process of Windows that other services use, too.') } }
    foreach ($p in $st.Processes) {
        $h = [SpyCut.Core.Proc]::OpenHeld($p.Pid)
        if (-not $h) { if ($What -ne 'End') { $bad += "Process $($p.Pid) could not be opened, or has ended." } elseif ([SpyCut.Core.Proc]::GetImagePath($p.Pid)) { $bad += "Process $($p.Pid) could not be opened." }; continue }
        try {
            if (-not $h.Image -or $h.Image -ine $p.Image -or $h.CreatedUtc -ne $p.CreatedUtc) { continue }          # the ID belongs to another process by now
            if ([SpyCut.Core.Proc]::IsProtected($p.Pid, $h.Image, $win) -or [SpyCut.Core.Policy]::IsUnder($h.Image, $root)) { $bad += "Process $($p.Pid) is protected."; continue }
            $ok = switch ($What) { 'Freeze' { [SpyCut.Core.Proc]::Freeze($h) } 'Thaw' { [SpyCut.Core.Proc]::Thaw($h) } 'End' { [SpyCut.Core.Proc]::Kill($h, 3000) } }
            if ($ok) { $done++ } else { $bad += "Process $($p.Pid): Windows refused." }
        } finally { $h.Dispose() }
    }
    return [pscustomobject]@{ Done = $done; Problems = $bad }
}

function Stop-Item2($Item) {
    <# Ends what the entry runs. A service is asked to stop first: killed, Windows would start it again. #>
    $bad = @(); $n = 0
    if ($Item.type -eq 'Service') {
        try {
            Add-Type -AssemblyName System.ServiceProcess
            $s = New-Object ServiceProcess.ServiceController ([string]$Item.name)
            try { if ($s.Status -ne 'Stopped') { $s.Stop(); $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(10)); $n++ } } finally { $s.Dispose() }
        } catch { $x = $_.Exception; while ($x.InnerException) { $x = $x.InnerException }; $bad += "The service did not stop: $($x.Message)" }
        if ((Get-State $Item).Shared) { return [pscustomobject]@{ Done = $n; Problems = $bad } }
    }
    for ($i = 0; $i -lt 3; $i++) {          # programs of several processes may start one again while the others are being ended
        $r = Invoke-OnProcesses $Item 'End'; $n += $r.Done
        if (-not (Get-State $Item).Running) { return [pscustomobject]@{ Done = $n; Problems = @() } }
        Start-Sleep -Milliseconds 200
    }
    return [pscustomobject]@{ Done = $n; Problems = @($bad + $r.Problems + 'It is still running, or something started it again.') }
}

function Set-STAutostartSwitch {
    <#
        Turns an entry off, or on again with -Before (what the call that turned it off returned). The same switches as the Task Manager,
        the Task Scheduler and "Services" use, so the user finds them there. Nothing is removed.
    #>
    param([Parameter(Mandatory)]$Item, [string]$Before)
    $w = Get-STAutostartSwitch $Item; if (-not $w) { throw 'Windows has no switch for an entry of this kind.' }
    if ($w.Kind -eq 'task') {
        $ts = New-Object -ComObject Schedule.Service; $ts.Connect()
        $t = $ts.GetFolder('\').GetTask($w.Key); $was = [string][int][bool]$t.Enabled
        $t.Enabled = [bool]($Before -eq '1'); return $was
    }
    $root = if ($w.Root -eq 'HKU') { [Microsoft.Win32.Registry]::Users } else { [Microsoft.Win32.Registry]::LocalMachine }
    if ($w.Kind -eq 'service') {
        $k = $root.OpenSubKey($w.Key); if (-not $k) { throw 'The service is gone.' }
        try { $was = [string]$k.GetValue('Start', '') } finally { $k.Close() }
        $to = switch ($Before) { '2' { 'Automatic' } '3' { 'Manual' } default { 'Disabled' } }
        Set-Service -Name ([string]$Item.name) -StartupType $to; return $was
    }
    if ($w.Kind -eq 'store') {
        $k = $root.OpenSubKey($w.Key, $true); if (-not $k) { throw 'The entry is gone.' }
        try { $was = [string]$k.GetValue('State', ''); if ($was -eq '4' -and -not $Before) { throw 'A policy of this PC keeps it on.' }; $k.SetValue('State', $(if ($Before) { [int]$Before } else { 1 }), [Microsoft.Win32.RegistryValueKind]::DWord) } finally { $k.Close() }
        return $was
    }
    if ($w.Root -eq 'HKU') { $u = $root.OpenSubKey(($w.Key -split '\\')[0]); if (-not $u) { throw 'That user is not signed in.' }; $u.Close() }
    $k = $root.CreateSubKey($w.Key)
    try {
        $b = New-Object byte[] 12
        if ($Before) { $b[0] = 2 } else { $b[0] = 3; [BitConverter]::GetBytes([datetime]::UtcNow.ToFileTimeUtc()).CopyTo($b, 4) }
        $k.SetValue($w.Value, $b, [Microsoft.Win32.RegistryValueKind]::Binary)
    } finally { $k.Close() }
    return 'on'
}

function Get-SwitchPlace($Item) {
    switch ($Item.type) { 'Service' { 'the Windows app "Services"' } 'Task' { 'the Task Scheduler of Windows' } default { 'the Task Manager, under "Startup apps"' } }
}

function Move-ToQuarantine($Item) {
    <# Through one checked handle, like every quarantine, but by order of the user: signed files, too. Returns the record. #>
    $f = [string]$Item.file; $dir = (Get-STPaths).Quarantine
    $rec = [ordered]@{ status = 'failed'; reason = $null; originalPath = $f; sha256 = $null; size = $null; signature = $null; quarantinePath = $null; originalSddl = $null; zoneIdentifier = $null
                       method = $null; utc = [datetime]::UtcNow.ToString('o'); incidentId = ''; by = 'user'; autostart = $null; steps = @() }
    if (Test-STReparseChain $f) { $rec.reason = 'The path goes through a link to another folder.'; return [pscustomobject]$rec }
    $sig = [SpyCut.Core.Authenticode]::Verify($f); $rec.signature = "$($sig.Status)$(if ($sig.SignerName) { " ($($sig.SignerName))" })"
    $rec.zoneIdentifier = Get-STZoneIdentifier $f
    Assert-STRuntimePath (Join-Path $dir 'x.bin')
    if (-not [IO.Directory]::Exists($dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
    # What the path leads to at the moment of the move decides, not what it was when the user clicked.
    $verify = [Func[string, string]] { param($p) $s = [SpyCut.Core.Authenticode]::Verify($p); if ([string]$s.Status -eq 'Valid' -and [SpyCut.Core.Policy]::IsWindowsSigner($s.SignerName)) { 'it is a part of Windows' } else { $null } }
    for ($i = 0; ; $i++) { $r = [SpyCut.Core.QuarantineOps]::MoveByHandle($f, $dir, $verify); if (-not $r.Locked -or $i -ge 6) { break }; Start-Sleep -Milliseconds 300 }
    $rec.sha256 = $r.Sha256; $rec.size = $r.Size; $rec.originalSddl = $r.OriginalSddl
    if ($r.Moved) { $rec.status = 'quarantined'; $rec.method = $r.Method; $rec.quarantinePath = $r.Destination }
    elseif ($r.Locked) { $rec.reason = 'Another program is using the file. Restart the PC and delete it then.' }
    else { $rec.reason = "The file could not be moved: $($r.Error)" }
    return [pscustomobject]$rec
}

function Invoke-STAutostartAction {
    <# One click on the page. Returns { Ok; Title; Text; Problems[] }; Title '' = nothing to say, the page shows it. #>
    param([Parameter(Mandatory)][ValidateSet('Folder', 'Freeze', 'Thaw', 'End', 'Off', 'Delete', 'Know', 'Forget')][string]$Action, [Parameter(Mandatory)]$Item)
    $res = [pscustomobject]@{ Ok = $true; Title = ''; Text = ''; Problems = @() }
    $name = Format-STOneLine ([string]$Item.title) 80
    $p = Get-CheckedPolicy $Item
    $need = @{ Folder = 'Folder'; Freeze = 'Freeze'; Thaw = 'Freeze'; End = 'Process'; Off = 'Off'; Delete = 'Delete'; Know = 'Know'; Forget = 'Know' }[$Action]
    if (-not $p.$need) { $res.Ok = $false; $res.Title = 'This is not possible here'; $res.Problems = @($(if ($p.Why) { $p.Why } else { 'The file is not there.' })); return $res }
    if ($Action -eq 'Folder') {
        # By the user's own desktop: an Explorer started from here would have administrator rights.
        Start-STByExplorer (Join-Path ([Environment]::GetFolderPath('Windows')) 'explorer.exe') "/select,`"$($Item.file)`""
        return $res
    }
    $log = @("$($Item.type): $name", "file: $($Item.file)", "command: $(Format-STOneLine ([string]$Item.command) 600)")
    if ($Action -in 'Know', 'Forget') {
        try { Set-STAutostartKnown -Item $Item -Known ($Action -eq 'Know') } catch { $res.Ok = $false; $res.Title = 'This could not be noted'; $res.Problems = @($_.Exception.Message) }
    } elseif ($Action -in 'Freeze', 'Thaw') {
        $r = Invoke-OnProcesses $Item $Action
        if (-not $r.Done -and -not $r.Problems.Count) { $r.Problems = @('It is not running any more.') }
        if ($r.Problems.Count) { $res.Ok = $r.Done -gt 0; $res.Title = if ($Action -eq 'Freeze') { 'Not everything was frozen' } else { 'Not everything runs again' }; $res.Problems = @($r.Problems) }
    } elseif ($Action -eq 'End') {
        $r = Stop-Item2 $Item
        if ($r.Problems.Count) { $res.Ok = $false; $res.Title = 'It could not be ended'; $res.Problems = @($r.Problems) }
    } elseif ($Action -eq 'Off') {
        $was = Set-STAutostartSwitch $Item; $log += "was: $was"
        $res.Title = 'It no longer starts by itself'; $res.Text = "$name was turned off, not deleted. If it is running, it goes on until you end it. To turn it on again, use $(Get-SwitchPlace $Item)."
    } else {
        $r = Stop-Item2 $Item; $was = ''; $prob = @($r.Problems)
        if ($p.Off) { try { $was = Set-STAutostartSwitch $Item } catch { $prob += "Its entry could not be turned off: $($_.Exception.Message)" } }
        $rec = Move-ToQuarantine $Item
        if ($rec.status -eq 'quarantined') {
            $rec.autostart = [pscustomobject]@{ type = $Item.type; location = $Item.location; name = $Item.name; sid = [string](Get-Prop $Item 'sid'); before = $was }
            Save-STResponseState -IncidentId '' -Quarantine @($rec)
            try { Save-STJson -InputObject $rec -Path (Join-Path (Get-STPaths).Quarantine "$($rec.sha256).json") } catch { Write-STLog WARN "autostart: quarantine metadata not saved: $_" }
            $res.Title = 'Deleted'; $res.Text = "$name can no longer start. The file is in quarantine: you can put it back on the Quarantine page."; $res.Problems = $prob
            $log += "sha256: $($rec.sha256)"
        } else { $res.Ok = $false; $res.Title = 'The file was not deleted'; $res.Problems = @($prob + $rec.reason); if ($was) { $res.Text = 'It was turned off, so it will not start by itself again.' } }
    }
    Add-STWindowDecision -Action "autostart: $($Action.ToLowerInvariant())$(if (-not $res.Ok) { ' (failed)' })" -Details @($log + $res.Problems)
    return $res
}

function Invoke-STAutostartReturn {
    <# Puts back a file that was deleted on the Autostart page, and turns its entry on again. Returns { Ok; Problems[] }. #>
    param([Parameter(Mandatory)]$Record)
    if ((Get-Prop $Record 'by') -ne 'user') { throw 'This file was not deleted on the Autostart page.' }
    $r = Restore-STQuarantinedFile -Record $Record; $prob = @($r.Problems)
    $a = Get-Prop $Record 'autostart'; $before = [string](Get-Prop $a 'before')
    if ($r.Ok -and $before) { try { [void](Set-STAutostartSwitch -Item $a -Before $before) } catch { $prob += "It does not start by itself yet: $($_.Exception.Message)" } }
    Add-STWindowDecision -Action "autostart: put back$(if (-not $r.Ok) { ' (failed)' })" -Details @(@([string](Get-Prop $Record 'originalPath')) + $prob)
    return [pscustomobject]@{ Ok = $r.Ok; Problems = $prob }
}

Export-ModuleMember -Function Invoke-STAutostartAction, Invoke-STAutostartReturn, Set-STAutostartSwitch
