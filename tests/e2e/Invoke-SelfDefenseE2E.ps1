<#
.SYNOPSIS
    End-to-end check of SpyCut's self-defence (D62) on a throw-away machine: a real install in Armed mode whose lockdown
    covers only TEST-NET addresses.

    No alert:  a planned restart, a crash of the watcher itself, an uninstall.
    Alert:     the watcher killed; frozen; its trace session stopped; config.json edited by hand; the watchdog turned off.
    Network:   not cut for the first stop, cut when a second sign follows within 30 minutes.

    Needs elevation and SPYCUT_E2E=1. Refuses to run where SpyCut is installed. Takes about 10 minutes.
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
Add-Type -Namespace SpyCutE2E -Name Nt -MemberDefinition '[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr h);'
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
}
Write-Host ('finished after {0:mm\:ss}' -f $clock.Elapsed)
if ($failures.Count) { Write-Host "FAILED ($($failures.Count)):" -ForegroundColor Red; foreach ($f in $failures) { Write-Host "  - $f" -ForegroundColor Red; if ($ci) { Write-Host "::error::self-defence E2E: $f" } }; exit 1 }
Write-Host 'Self-defence E2E passed.' -ForegroundColor Green
