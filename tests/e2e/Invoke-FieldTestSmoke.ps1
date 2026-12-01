<#
.SYNOPSIS
    Smoke test of tools\FieldTest.ps1 on a throw-away machine (CI runner, clean VM): the whole
    life cycle in a few minutes, so a two-day field test does not fail on day two.

.DESCRIPTION
    Needs an elevated Windows PowerShell 5.1, SPYCUT_E2E=1, and a machine where neither SpyCut nor
    a field test is installed. It:
      1. creates a dummy Chrome profile if this user has none (random bytes; deleted at the end);
      2. installs SpyCut in Test mode;
      3. FieldTest.ps1 -Start -ProbeAsService -SampleMinutes 2: the first probe must be detected;
      4. waits for the Sample task to run on its own, takes one more sample, runs -Report and checks
         the JSON report (probe detected, nothing missed, watcher up, audit on, flush running,
         no dropped events, a SYSTEM-written sample);
      5. -Stop -Purge and uninstall, and checks nothing is left (tasks, data folder, probe).
#>
[CmdletBinding()]
param()
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ci = $env:GITHUB_ACTIONS -eq 'true'
trap {
    $m = "Field-test smoke harness error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    if ($ci) { Write-Host "::error::$m" } else { Write-Host $m -ForegroundColor Red }
    exit 1
}
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$admin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
if (-not $admin) { throw 'Run elevated.' }
if ($env:SPYCUT_E2E -ne '1') { throw 'Set SPYCUT_E2E=1: this installs SpyCut and a field test. Throw-away machines only.' }
$pd = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
foreach ($d in 'SpyCut', 'SpyCut-FieldTest') { if (Test-Path -LiteralPath (Join-Path $pd $d)) { throw "$d exists on this machine; the smoke test refuses to touch it." } }
$ps = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
$ft = Join-Path $repo 'tools\FieldTest.ps1'
$failures = New-Object Collections.Generic.List[string]
function Check([bool]$Ok, [string]$What) { if ($Ok) { Write-Host "  ok   $What" -ForegroundColor Green } else { Write-Host "  FAIL $What" -ForegroundColor Red; $failures.Add($What) } }
function Step([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Invoke-Child([string]$File, [string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    $out = & $ps -NoProfile -ExecutionPolicy Bypass -File $File @Arguments 2>&1
    $code = $LASTEXITCODE
    $out | ForEach-Object { Write-Host "  | $_" }
    if ($code -ne 0 -and $ci) { $out | Where-Object { $_ -is [Management.Automation.ErrorRecord] } | Select-Object -First 3 | ForEach-Object { Write-Host "::error::$(Split-Path -Leaf $File): $_" } }
    return [pscustomobject]@{ Code = $code; Text = (@($out | ForEach-Object { "$_" }) -join "`n") }
}

# ------------------------------------------------------------------ dummy profile (only what is missing)
$ud = Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data'
$createdDirs = New-Object Collections.Generic.List[string]; $createdFiles = New-Object Collections.Generic.List[string]
$d = $env:LOCALAPPDATA
foreach ($part in 'Google', 'Chrome', 'User Data', 'Default') { $d = Join-Path $d $part; if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d | Out-Null; $createdDirs.Add($d) } }
$dummy = @{ (Join-Path $ud 'Local State') = '{}'; (Join-Path $ud 'Default\Preferences') = '{}'; (Join-Path $ud 'Default\Login Data') = $null }
foreach ($f in $dummy.Keys) {
    if (Test-Path -LiteralPath $f) { continue }
    if ($null -eq $dummy[$f]) { $b = New-Object byte[] 16384; (New-Object Random).NextBytes($b); [IO.File]::WriteAllBytes($f, $b) } else { [IO.File]::WriteAllText($f, $dummy[$f]) }
    $createdFiles.Add($f)
}

try {
    Step 'Installing SpyCut in Test mode'
    $r = Invoke-Child (Join-Path $repo 'install.ps1') @('-Mode', 'Test', '-NonInteractive', '-SecurityLogSizeMB:-1')
    Check ($r.Code -eq 0) 'install.ps1 (Test mode) exit code 0'
    $hb = Join-Path $pd 'SpyCut\data\heartbeat.json'
    $ok = $false
    for ($i = 0; $i -lt 120 -and -not $ok; $i++) { Start-Sleep -Milliseconds 500; try { $j = [IO.File]::ReadAllText($hb) | ConvertFrom-Json; $ok = $j.mode -eq 'Test' -and $j.targets -gt 0 } catch { } }
    Check $ok 'watcher heartbeat (Test mode)'
    if ($failures.Count) { throw 'install failed' }
    Start-Sleep -Seconds 3

    Step 'FieldTest.ps1 -Start'
    $r = Invoke-Child $ft @('-Start', '-ProbeAsService', '-SampleMinutes', '2')
    Check ($r.Code -eq 0) '-Start exit code 0'
    $m = [regex]::Match($r.Text, 'PASS: the probe was detected \((\d+) ms')
    Check $m.Success "first probe detected$(if ($m.Success) { " ($($m.Groups[1].Value) ms)" })"
    $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
    $folder = $null; try { $folder = $svc.GetFolder('\SpyCut-FieldTest') } catch { }
    Check ($null -ne $folder -and @($folder.GetTasks(1)).Count -eq 2) 'Sample and Probe tasks registered'

    Step 'Waiting for the Sample task (SYSTEM) to run on its own'
    $samples = Join-Path $pd 'SpyCut-FieldTest\data\samples.jsonl'
    $n0 = @([IO.File]::ReadAllLines($samples)).Count
    $grown = $false
    for ($i = 0; $i -lt 100 -and -not $grown; $i++) { Start-Sleep -Seconds 3; $grown = @([IO.File]::ReadAllLines($samples)).Count -gt $n0 }
    Check $grown 'a sample written by the scheduled SYSTEM task'
    if ($grown) {
        $last = [IO.File]::ReadAllLines($samples)[-1] | ConvertFrom-Json
        Check (@($last.problems).Count -eq 0) "SYSTEM sample without problems$(if (@($last.problems).Count) { ': ' + (@($last.problems) -join '; ') })"
        Check ([bool]$last.watcherAlive -and [bool]$last.auditFileSystem -and [bool]$last.flushRunning) 'SYSTEM sample: watcher alive, auditing on, flush running'
    }

    Step 'Second probe through the task, then -Report'
    $probeTask = $folder.GetTask('Probe')
    [void]$probeTask.Run($null)
    Start-Sleep -Seconds 45                     # the report must be 30 s old before a sample takes it
    $r = Invoke-Child $ft @('-Report')
    Check ($r.Code -eq 0) '-Report exit code 0'
    $rep = @(Get-ChildItem -LiteralPath (Join-Path $pd 'SpyCut-FieldTest\data') -Filter 'fieldtest-report-*.json' | Sort-Object Name)[-1]
    $sum = [IO.File]::ReadAllText($rep.FullName) | ConvertFrom-Json
    $n = $sum.numbers
    Check ($n.probes -ge 2 -and $n.probesDetected -eq $n.probes) "probes detected: $($n.probesDetected) of $($n.probes)"
    Check ($n.probesMissed -eq 0) 'no probe missed'
    Check ($n.watcherDownSamples -eq 0 -and $n.auditOffSamples -eq 0 -and $n.flushOffSamples -eq 0) 'watcher up, auditing on, flush running in every sample'
    Check ($n.detectionsOtherThanProbes -eq 0) "no detections other than the probes ($($n.detectionsOtherThanProbes))"
    Check (@($sum.fail).Count -eq 0) "no FAIL items$(if (@($sum.fail).Count) { ': ' + (@($sum.fail) -join ' | ') })"
    if ($ci) { Write-Host ('::notice::Field-test smoke: probes {0}/{1} detected, read->detect median {2} ms, watcher {3} MB, {4} samples' -f $n.probesDetected, $n.probes, $n.probeReadToDetectMsMedian, $n.privateMBLast, $n.samples) }
} catch {
    $failures.Add("harness error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))")
} finally {
    Step 'FieldTest.ps1 -Stop -Purge, uninstall'
    $r = Invoke-Child $ft @('-Stop', '-Purge')
    Check ($r.Code -eq 0) '-Stop -Purge exit code 0'
    $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
    $gone = $true; try { [void]$svc.GetFolder('\SpyCut-FieldTest'); $gone = $false } catch { }
    Check $gone 'field-test task folder removed'
    Check (-not (Test-Path -LiteralPath (Join-Path $pd 'SpyCut-FieldTest'))) 'field-test data folder removed'
    Check (-not (Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'Temp\spycut-probe'))) 'probe removed'
    $r = Invoke-Child (Join-Path $repo 'uninstall.ps1') @()
    Check ($r.Code -eq 0) 'uninstall.ps1 exit code 0'
    Check (-not (Test-Path -LiteralPath (Join-Path $pd 'SpyCut'))) 'SpyCut folder removed'
    foreach ($f in $createdFiles) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    for ($i = $createdDirs.Count - 1; $i -ge 0; $i--) { Remove-Item -LiteralPath $createdDirs[$i] -Recurse -Force -ErrorAction SilentlyContinue }
}

if ($failures.Count) {
    Write-Host "FIELD-TEST SMOKE FAILED ($($failures.Count)):" -ForegroundColor Red
    $failures | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red; if ($ci) { Write-Host "::error::Field-test smoke: $_" } }
    exit 1
}
Write-Host 'Field-test smoke passed.' -ForegroundColor Green
exit 0
