<#
.SYNOPSIS
    End-to-end check of SpyCut's self-defence (D62) on a throw-away machine: a real install in Armed mode whose lockdown
    covers only TEST-NET addresses.

    No alert:  a planned restart, a crash of the watcher itself, an uninstall.
    Alert:     the watcher killed; frozen; its trace session stopped; config.json edited by hand; the watchdog turned off;
               auditing turned off, an auditing entry removed, the Security log cleared (D63); events that arrive late (D50).
    Network:   not cut for the first stop, cut when a second sign follows within 30 minutes.

    Needs elevation and SPYCUT_E2E=1. Refuses to run where SpyCut is installed. Takes about 12 minutes.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if ($env:SPYCUT_E2E -ne '1') { throw 'Set SPYCUT_E2E=1: this installs SpyCut and attacks it. Throw-away machines only.' }
if (Test-Path -LiteralPath (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'SpyCut')) { throw 'SpyCut is installed on this machine; the test refuses to touch a real install.' }
foreach ($m in 'Common', 'Engine', 'Arming', 'Lockdown', 'Response', 'Restore', 'SelfDefense') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
if (-not (Test-STAdmin)) { throw 'needs elevation' }
Import-STCore
Add-Type -Namespace SpyCutE2E -Name Nt -MemberDefinition '[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr h); [DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr h);'
$ps = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
$ci = $env:GITHUB_ACTIONS -eq 'true'
$failures = New-Object Collections.Generic.List[string]
$clock = [Diagnostics.Stopwatch]::StartNew()
function Check([bool]$Ok, [string]$What) { if ($Ok) { Write-Host "  ok   $What" -ForegroundColor Green } else { Write-Host "  FAIL $What" -ForegroundColor Red; $failures.Add($What) } }
function Step([string]$m) { Write-Host ('==> [{0:mm\:ss}] {1}' -f $clock.Elapsed, $m) -ForegroundColor Cyan }
function Wait-For([scriptblock]$Cond, [int]$Seconds) { $sw = [Diagnostics.Stopwatch]::StartNew(); do { try { if (& $Cond) { return $true } } catch { }; Start-Sleep -Milliseconds 500 } while ($sw.Elapsed.TotalSeconds -lt $Seconds); return $false }
function Read-Beat { try { Read-STJson (Get-STHeartbeatPath) } catch { } }
function Get-Alerts { @(Get-ChildItem -LiteralPath (Get-STPaths).Reports -Filter '*.txt' | Sort-Object Name | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Text = (Read-STText $_.FullName) } }) }
function Get-NewAlerts([string]$Kind) { @(Get-Alerts | Where-Object { $seen -notcontains $_.Name -and (-not $Kind -or $_.Text -match "(?m)^Kind: $Kind\s*$") }) }
function Reset-Round { $script:seen = @(Get-Alerts | ForEach-Object { $_.Name }) }
function Clear-Signals { $f = Join-Path $paths.Data 'tamper.json'; Invoke-STLocked { if ([IO.File]::Exists($f)) { [IO.File]::Delete($f) } } }
function Test-Locked { [bool](Test-STLockdownActive (Read-STJson $paths.State)) }
function Wait-Watcher([string]$NotPid, [int]$Seconds = 120) { Wait-For { $h = Read-Beat; $h -and [string]$h.pid -ne $NotPid -and $h.targets -ge 0 -and $h.lockdownGuard -and [bool]$h.lockdownGuard.testNetOnly -and [SpyCut.Core.Proc]::GetCreationUtc([int]$h.pid) } $Seconds }
function Show-Unexpected { foreach ($a in Get-NewAlerts) { Write-Host "       report: $(($a.Text -split "`r?`n" | Where-Object { $_ } | Select-Object -Skip 2 -First 8) -join ' | ')" } }
function Restore-Net {
    [void](Wait-For { Test-Locked } 20)
    $r = Invoke-STNetworkRestore -IncidentId $null
    Check ($r.Problems.Count -eq 0 -and -not (Test-Locked)) "the network can be restored as usual$(if ($r.Problems.Count) { ': ' + ($r.Problems -join '; ') })"
    Start-Sleep -Seconds 12
    Check ([SpyCut.Core.Wfp]::CountPresent() -eq 0) 'and stays restored'
}

$paths = $null; $seen = @()
# Something to watch: a dummy Chrome profile, created only where none exists and deleted at the end.
$chrome = Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data'; $loginData = Join-Path $chrome 'Default\Login Data'; $madeDirs = @(); $madeFiles = @()
$d = $env:LOCALAPPDATA; foreach ($part in 'Google', 'Chrome', 'User Data', 'Default') { $d = Join-Path $d $part; if (-not (Test-Path -LiteralPath $d)) { [void](New-Item -ItemType Directory -Path $d); $madeDirs += $d } }
foreach ($f in (Join-Path $chrome 'Local State'), (Join-Path $chrome 'Default\Preferences'), $loginData) { if (-not (Test-Path -LiteralPath $f)) { [IO.File]::WriteAllText($f, '{}'); $madeFiles += $f } }
try {
    Step 'Installing (Armed), lockdown scoped to TEST-NET'
    $ErrorActionPreference = 'Continue'
    $out = & $ps -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'install.ps1') -Mode Armed -NonInteractive '-SecurityLogSizeMB:-1' 2>&1
    $code = $LASTEXITCODE; $ErrorActionPreference = 'Stop'
    if ($code -ne 0) { $out | Select-Object -Last 25 | ForEach-Object { Write-Host "  | $_" }; throw 'install failed' }
    $paths = Get-STPaths
    [void](Install-STFirewallRules -Specs @(Get-STFirewallRuleSpecs -TestNetOnly))
    # The installed copy gets a switch that makes the real loop fail, for the crash below.
    $w = Join-Path $paths.App 'src\Watcher.ps1'; $t = [IO.File]::ReadAllText($w); $mark = '        $item = $null'
    if ($t.IndexOf($mark) -lt 0) { throw 'watcher loop not found' }
    [IO.File]::WriteAllText($w, $t.Replace($mark, "        if ([IO.File]::Exists('$($paths.Data)\e2e-crash')) { [IO.File]::Delete('$($paths.Data)\e2e-crash'); throw 'e2e crash' }`r`n$mark"))
    Invoke-STLocked { $c = Read-STJson $paths.Config; $c.response | Add-Member -NotePropertyName lockdownTestNetOnly -NotePropertyValue $true -Force; Save-STConfig -Config $c -By 'e2e' }
    Check (Wait-Watcher '') 'watcher runs, lockdown limited to TEST-NET'
    if ($failures.Count) { throw 'no test without the TEST-NET limit' }

    Step 'Planned restart: no alert'
    Reset-Round; $old = [string](Read-Beat).pid
    Set-STStopReason planned 'e2e'; Stop-STTask 'Watcher'; Start-Sleep -Seconds 1; Start-STTask 'Watcher'
    Check (Wait-Watcher $old) 'watcher restarted'
    # Its first self-test also shows that all four sensors work here.
    Check (Wait-For { $s = (Read-Beat).sensors; $s.tests -ge 1 -and $s.files -and $s.processes -and $s.network -and $s.names -and -not @($s.failed).Count } 260) 'the self-test verified file reads, process starts, network and names'
    $st = Read-STSensorStatus; Check ($st.Level -eq 'ok') "status: $($st.Text)"
    Check (@(Get-NewAlerts).Count -eq 0) 'no alert after a planned restart'; Show-Unexpected

    Step 'Crash of the watcher itself: logged, no alert'
    Reset-Round; $old = [string](Read-Beat).pid
    [IO.File]::WriteAllText((Join-Path $paths.Data 'e2e-crash'), '')
    Check (Wait-For { (Read-STJson $paths.State).watcherStop.reason -eq 'crash' } 30) 'the crash left its reason'
    Start-STTask 'Watchdog'
    Check (Wait-Watcher $old) 'watcher runs again'
    Check (@(Get-NewAlerts).Count -eq 0 -and -not (Test-Locked)) 'one crash raises no alert'; Show-Unexpected
    Clear-Signals

    Step 'config.json edited by hand: alert, undone'
    Reset-Round
    $c = Read-STJson $paths.Config; $c.mode = 'Test'; Save-STJson -InputObject $c -Path $paths.Config -Depth 16
    Check (Wait-For { @(Get-NewAlerts 'tamper-config').Count } 40) 'alert: the settings were changed'
    Check ((Read-STJson $paths.Config).mode -eq 'Armed' -and (Read-Beat).mode -eq 'Armed') 'mode is Armed again'
    Check (@(Get-NewAlerts 'tamper-config')[0].Text -match "mode from 'Armed' to 'Test'") 'the report says what was changed'
    Check (-not (Test-Locked)) 'no lockdown for that alone'
    Clear-Signals

    Step 'Watcher killed: alert, started again, network stays on'
    Reset-Round; $old = [string](Read-Beat).pid
    & taskkill.exe /f /pid $old | Out-Null
    Start-STTask 'Watchdog'
    Check (Wait-Watcher $old) 'watcher runs again'
    Check (Wait-For { @(Get-NewAlerts 'tamper-stopped').Count } 60) 'alert: something stopped SpyCut'
    $a = @(Get-NewAlerts 'tamper-stopped'); if ($a.Count) { Check ($a[0].Text -match 'taskkill') 'the report names the command'; Check ($a[0].Text -match 'Defender Offline scan') 'the report says what to do' }
    Start-Sleep -Seconds 15
    Check (@(Get-NewAlerts 'tamper-stopped').Count -eq 1) 'one alert, not one from each side'
    Check (-not (Test-Locked)) 'the first stop does not cut the network'

    Step 'Watcher frozen within 30 minutes: alert, restarted, network cut'
    Reset-Round; $h = Read-Beat; $old = [string]$h.pid
    $p = [Diagnostics.Process]::GetProcessById([int]$old); [void][SpyCutE2E.Nt]::NtSuspendProcess($p.Handle)
    # Make its last sign of life older instead of waiting for three minutes. The watchdog still looks twice.
    $h = Read-Beat; $h.utc = [datetime]::UtcNow.AddSeconds(-200).ToString('o'); $h.awakeMs = [SpyCut.Core.AwakeClock]::AwakeMs - 200000
    Save-STJson -InputObject $h -Path (Get-STHeartbeatPath) -Depth 8
    Wait-For { (Get-STTask 'Watchdog').State -ne 4 } 120 | Out-Null
    Start-STTask 'Watchdog'
    Check (Wait-For { @(Get-NewAlerts 'tamper-frozen').Count } 240) 'alert: something froze SpyCut'
    $a = @(Get-NewAlerts 'tamper-frozen'); if ($a.Count) { Check ($a[0].Text -match 'suspended') 'the report says that its threads were suspended' } else { Show-Unexpected }
    Check ($p.HasExited) 'the frozen process was ended'
    Check (Wait-Watcher $old) 'watcher runs again'
    Check (Test-Locked) 'the second sign within 30 minutes cuts the network'
    Check (Wait-For { [bool](Read-Beat).lockdownGuard.armed } 90) 'the new watcher guards the lockdown'
    Restore-Net; Clear-Signals

    Step 'Trace session stopped and watchdog turned off: two alerts, both repaired, network cut'
    Reset-Round
    & logman.exe stop ([SpyCut.Core.NetTrace]::DefaultSessionName) -ets | Out-Null
    Check (Wait-For { @(Get-NewAlerts 'tamper-blind').Count } 60) 'alert: network accounting was stopped'
    Check (-not (Test-Locked)) 'no lockdown for that alone'
    (Get-STTask 'Watchdog').Enabled = $false
    Check (Wait-For { @(Get-NewAlerts 'tamper-watchdog').Count } 200) 'alert: the watchdog was turned off'
    Check ([bool](Get-STTask 'Watchdog').Enabled) 'the watchdog is on again'
    Check (Wait-For { [bool](Read-Beat).netAccounting.running } 70) 'network accounting runs again'
    Check (Wait-For { Test-Locked } 10) 'together they cut the network'
    Restore-Net; Clear-Signals

    Step 'Auditing turned off: on again within seconds, not at the next watchdog run'
    Reset-Round
    function Measure-Back([scriptblock]$Undo, [scriptblock]$IsBack) { & $Undo; $sw = [Diagnostics.Stopwatch]::StartNew(); while (-not (& $IsBack) -and $sw.Elapsed.TotalSeconds -lt 20) { Start-Sleep -Milliseconds 10 }; return $(if (& $IsBack) { [int]$sw.ElapsedMilliseconds } else { -1 }) }
    $times = [ordered]@{}
    foreach ($n in 'FileSystem', 'ProcessCreation') {
        $g = [string](Get-STAuditGuid $n)
        $times[$n] = Measure-Back { & auditpol.exe /set "/subcategory:$g" /success:disable | Out-Null } { [int](Get-STAuditSetting $g) -band 1 }
        Check ($times[$n] -ge 0 -and $times[$n] -lt 5000) "$n auditing is on again ($($times[$n]) ms)"
    }
    Check (Wait-For { @(Get-NewAlerts 'tamper-audit').Count } 20) 'alert: the auditing was turned off'
    $a = @(Get-NewAlerts 'tamper-audit'); if ($a.Count) { Check ($a[0].Text -match 'Changed by: ') 'the report says who, as far as Windows tells' }

    Step 'Auditing entry of a watched file removed: set again within seconds, alert, no sign of an attack by itself'
    $files = @(Get-STDesiredTargets (Read-STJson $paths.Config)); $files = @($files | ForEach-Object { $_ } | Where-Object { $_.path -eq $loginData })
    Check ($files.Count -ge 1) 'the dummy Login Data is watched'
    if ($files.Count) {
        Enable-STSecurityPrivilege
        # Windows reports this only with "Audit Policy Change" auditing, which is on by default.
        $apc = '{0CCE922F-69AE-11D9-BED3-505054503030}'; $apcOld = [int](Get-STAuditSetting $apc)
        if (-not ($apcOld -band 1)) { Write-Host '       "Audit Policy Change" auditing was off on this PC; on for this step'; Set-STAuditSetting $apc ($apcOld -bor 1) }
        $times['sacl'] = Measure-Back { $sec = [IO.File]::GetAccessControl($loginData, 'Audit'); foreach ($r in @($sec.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]))) { [void]$sec.RemoveAuditRule($r) }; [IO.File]::SetAccessControl($loginData, $sec) } { (Test-STTargetSacl $files[0]) -eq $true }
        Check ($times['sacl'] -ge 0 -and $times['sacl'] -lt 5000) "the entry is back ($($times['sacl']) ms)"
        Check (Wait-For { @(Get-NewAlerts 'tamper-sacl').Count } 20) 'alert: the watch on a file was removed'
        if (-not ($apcOld -band 1)) { Set-STAuditSetting $apc $apcOld }
    }

    Step 'Security log cleared: alert within seconds, SpyCut goes on seeing'
    & wevtutil.exe cl Security
    Check (Wait-For { @(Get-NewAlerts 'tamper-log').Count } 9) 'alert: the Security log was cleared'
    $n0 = [long](Read-Beat).received4688; 1..5 | ForEach-Object { & cmd.exe /c exit }
    Check (Wait-For { [long](Read-Beat).received4688 -gt $n0 } 70) 'process starts are still seen after the log was cleared'
    Check (@(Get-NewAlerts 'tamper-log').Count -eq 1 -and @(Get-NewAlerts 'tamper-audit').Count -eq 1) 'one report each'
    Check (-not (Test-Locked)) 'none of this alone cuts the network'
    Clear-Signals

    Step 'SpyCut held up for three seconds: reported; with another sign the network is cut'
    function Invoke-HoldUp { $q = [Diagnostics.Process]::GetProcessById([int](Read-Beat).pid); [void][SpyCutE2E.Nt]::NtSuspendProcess($q.Handle); try { 1..5 | ForEach-Object { & cmd.exe /c exit }; Start-Sleep -Seconds 3 } finally { [void][SpyCutE2E.Nt]::NtResumeProcess($q.Handle) } }
    $h = Read-Beat; Check ([bool]$h.highPriority -and [bool]$h.responderPriority -and [int]$h.keptMB -gt 0) "the watcher runs with high priority and keeps $($h.keptMB) MB of memory"
    Write-Host "       delay of events: median $($h.lagP50Ms) ms, p95 $($h.lagP95Ms) ms, max $($h.lagMaxMs) ms"
    Reset-Round; Invoke-HoldUp
    Check (Wait-For { @(Get-NewAlerts 'tamper-starved').Count } 20) 'report: events arrive late'
    Check (-not (Test-Locked)) 'a busy PC alone does not cut the network'
    Start-Sleep -Seconds 62                 # counted once a minute
    & wevtutil.exe cl Security; Start-Sleep -Seconds 3
    Invoke-HoldUp
    Check (Wait-For { Test-Locked } 20) 'late events and a cleared log together cut the network'
    Restore-Net; Clear-Signals
    if ($ci) { Write-Host ('::notice::Self-defence E2E, back after (ms): ' + (($times.Keys | ForEach-Object { "$_ $($times[$_])" }) -join '; ') + "; delay of events median $($h.lagP50Ms), p95 $($h.lagP95Ms), max $($h.lagMaxMs)") }

} catch { Check $false "stopped: $_ $($_.ScriptStackTrace)" }
finally {
    if ($paths) {
        if ($failures.Count) { Get-ChildItem -LiteralPath $paths.Logs -Filter *.log -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "---- $($_.Name)"; Get-Content -LiteralPath $_.FullName -Tail 120 | ForEach-Object { Write-Host "  | $_" } } }
        $n = @(Get-Alerts).Count
        $ErrorActionPreference = 'Continue'
        $out = & $ps -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'uninstall.ps1') -KeepReports 2>&1
        $code = $LASTEXITCODE; $ErrorActionPreference = 'Stop'
        Check ($code -eq 0 -and -not (Test-Path -LiteralPath $paths.App)) 'uninstalled'
        Check (@(Get-Alerts).Count -eq $n) "the uninstall raised no alert ($n report(s) before and after)"
        Remove-Item -LiteralPath $paths.Root -Recurse -Force -ErrorAction SilentlyContinue          # only the kept reports of this run
        if ($code -ne 0) { $out | Select-Object -Last 15 | ForEach-Object { Write-Host "  | $_" } }
    }
    foreach ($f in $madeFiles) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    for ($i = $madeDirs.Count - 1; $i -ge 0; $i--) { Remove-Item -LiteralPath $madeDirs[$i] -Recurse -Force -ErrorAction SilentlyContinue }
}
Write-Host ('finished after {0:mm\:ss}' -f $clock.Elapsed)
if ($failures.Count) { Write-Host "FAILED ($($failures.Count)):" -ForegroundColor Red; foreach ($f in $failures) { Write-Host "  - $f" -ForegroundColor Red; if ($ci) { Write-Host "::error::self-defence E2E: $f" } }; exit 1 }
Write-Host 'Self-defence E2E passed.' -ForegroundColor Green
