<#
.SYNOPSIS
    End-to-end test of a full SpyCut cycle in Armed mode, with latency measurements.
    FOR THROW-AWAY MACHINES ONLY (CI runner, clean VM).

.DESCRIPTION
    Needs an elevated Windows PowerShell 5.1, SPYCUT_E2E=1, and a machine where SpyCut is NOT
    installed. In order it:
      1. records the audit policy, Security log size, event source and existing audit SACLs;
      2. creates a dummy Chrome profile (Local State, Default\Preferences, Default\Login Data with
         random bytes) if this user has none; an existing profile is only read, never changed;
      3. installs SpyCut in Armed mode (non-interactive) and replaces the lockdown firewall rules
         with rules of the SAME NAMES that block only TEST-NET-1 (192.0.2.0/24), so the machine
         keeps its network while the real code path (flip Enabled through COM) is exercised;
      4. runs N trials: a freshly compiled, unsigned suspect.exe in %TEMP% reads Login Data and
         writes the time of the read; the harness records when the process died (kill) and when
         the block rule became enabled (lockdown), then checks the report and the quarantine and
         restores the network through the Restore UI's code path;
      5. after trial 1: false positive -> restore the file from quarantine, whitelist it (pinned
         version) and run it again: it must NOT be killed;
      5b. relaunch and quarantine scenarios: a loader + worker pair (both stopped together); a
         loader that has powershell.exe or a quick cmd.exe do the reading, once from Program Files (loader stopped
         and quarantined); a per-user scheduled task (named in the report, Task Scheduler left alone, a renamed copy
         caught as a relaunch, the next run cannot start the quarantined file); a file held open
         by another process (Deny Execute in place, restored in place; once released, moved by the
         watchdog's retry and restored through a held folder handle);
      5a. did anything leak: the trials (which send nothing) must be reported as such; a program that sends
         zero bytes to a listener of this harness on this machine's own address, before and after its read,
         and one whose child does the sending: the report's numbers must match what the listener received;
      5d. under load: the same trial while a program keeps every core busy; and a loader whose one helper reads
         while the other sends to the listener: both must be stopped (D50);
      5c. learning mode: a reinstall with -LearnDays; an unsigned reader and powershell.exe still get the
         full response; a validly signed reader (signed here with a temporary certificate this machine
         trusts only for the run) is recorded, not stopped; after the review and the switch to Armed it may
         read that app's data and is stopped when it reads another app's;
      6. uninstalls and verifies that nothing is left (folder, tasks, rules, our SACLs, audit
         policy, Security log size, event source, Restore shortcut);
      7. prints median / p95 latencies and writes them as JSON (default: %TEMP%, never the repo).

    Nothing is sent anywhere. Only the dummy profile and temp folders it created are deleted.

.PARAMETER Trials
    Number of kill/lockdown measurements (default 5).
.PARAMETER OutFile
    Where to write the JSON results (default %TEMP%\spycut-e2e-results.json).
#>
[CmdletBinding()]
param([ValidateRange(1, 50)][int]$Trials = 5, [string]$OutFile = (Join-Path ([IO.Path]::GetTempPath()) 'spycut-e2e-results.json'))
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ci = $env:GITHUB_ACTIONS -eq 'true'
trap {
    # In CI the log needs a sign-in; annotations are public, so the reason shows up there too.
    $m = "E2E harness error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber): $($_.InvocationInfo.Line.Trim()))"
    if ($ci) { Write-Host "::error::$m" } else { Write-Host $m -ForegroundColor Red }
    exit 1
}

$repo =Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$admin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
if (-not $admin) { throw 'Run elevated.' }
if ($env:SPYCUT_E2E -ne '1') { throw 'Set SPYCUT_E2E=1: this installs, triggers and uninstalls SpyCut. Throw-away machines only.' }
$pd = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
if (Test-Path -LiteralPath (Join-Path $pd 'SpyCut')) { throw 'SpyCut is installed on this machine; the E2E test refuses to touch a real install.' }
# SpyCut would find the CI runner behind this script and stop it as the loader of the test programs (D87).
if ($env:SPYCUT_DETACHED -ne '1') { & (Join-Path $PSScriptRoot 'Start-Detached.ps1') -File $PSCommandPath -Arguments '-Trials', $Trials, '-OutFile', $OutFile; exit $LASTEXITCODE }
$ps = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'

foreach ($m in 'Common', 'Discovery', 'Arming', 'Lockdown', 'Quarantine', 'Restore', 'Learning') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
$failures = New-Object Collections.Generic.List[string]
function Check([bool]$Ok, [string]$What) {
    if ($Ok) { Write-Host "  ok   $What" -ForegroundColor Green } else { Write-Host "  FAIL $What" -ForegroundColor Red; $failures.Add($What) }
}
function Show-Trouble([datetime]$SinceUtc, [int]$Code) {
    <# Why did a script of ours end? Its exit code, what SpyCut logged and reported since then, and crashes Windows noted. #>
    # The watcher kills first and writes its report afterwards.
    if ($Code -eq 0xC0DE5719) { Start-Sleep -Seconds 12 }
    Write-Host ("  exit code 0x{0:X8}; what happened since {1:HH:mm:ss.fff}Z:" -f $Code, $SinceUtc) -ForegroundColor Yellow
    try {
        foreach ($l in [IO.File]::ReadAllLines((Join-Path (Get-STPaths).Logs 'spycut.log'))) { if ($l -match '^(\S+) \[' -and [datetimeoffset]::Parse($Matches[1]).UtcDateTime -ge $SinceUtc) { Write-Host "  log| $l" } }
        foreach ($r in @([IO.Directory]::GetFiles((Get-STPaths).Reports, '*.txt') | Where-Object { [IO.File]::GetCreationTimeUtc($_) -ge $SinceUtc })) { Write-Host "  report $r"; [IO.File]::ReadAllLines($r) | Select-Object -First 90 | ForEach-Object { Write-Host "  rep| $_" } }
    } catch { Write-Host "  $_" }
    foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Application Error', '.NET Runtime'; StartTime = $SinceUtc.ToLocalTime() } -ErrorAction SilentlyContinue)) { Write-Host "  crash| $($e.TimeCreated.ToUniversalTime().ToString('HH:mm:ss.fff')) $($e.Message -replace '\s+', ' ')" }
}
function Step([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Get-Pct([double[]]$Values, [double]$P) {
    if (-not $Values -or $Values.Count -eq 0) { return $null }
    $s = @($Values | Sort-Object)
    return $s[[math]::Max(0, [int][math]::Ceiling($P * $s.Count) - 1)]
}
function Get-ExplicitAuditCount([string]$Path, [switch]$Dir) {
    if ($Dir) { if (-not [IO.Directory]::Exists($Path)) { return -1 }; $sec = [IO.Directory]::GetAccessControl($Path, 'Audit') }
    else { if (-not [IO.File]::Exists($Path)) { return -1 }; $sec = [IO.File]::GetAccessControl($Path, 'Audit') }
    return @($sec.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier])).Count
}
function Test-RuleEnabled($Fw, [string[]]$Names) {
    foreach ($n in $Names) { try { if ($Fw.Rules.Item($n).Enabled) { return $true } } catch { } }
    return $false
}

# ------------------------------------------------------------------ 1. before
Step 'Recording the system state before install'
Import-STCore
Enable-STSecurityPrivilege
$before = [ordered]@{ audit = Get-STAuditStatus; logBytes = Get-STSecurityLogMaxBytes; source = [Diagnostics.EventLog]::SourceExists('SpyCut') }

# ------------------------------------------------------------------ 2. dummy profile
$ud = Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data'
$target = Join-Path $ud 'Default\Login Data'
# Create only what is missing (a CI image may have a "User Data" folder without a profile) and
# remember exactly what was created: only that is deleted at the end. Existing files are only read.
$createdDirs = New-Object Collections.Generic.List[string]
$createdFiles = New-Object Collections.Generic.List[string]
$d = $env:LOCALAPPDATA
foreach ($part in 'Google', 'Chrome', 'User Data', 'Default') {
    $d = Join-Path $d $part
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d | Out-Null; $createdDirs.Add($d) }
}
$fakeKey = New-Object byte[] 96; (New-Object Random).NextBytes($fakeKey)
$dummy = @{ (Join-Path $ud 'Local State') = '{"os_crypt":{"encrypted_key":"' + [Convert]::ToBase64String($fakeKey) + '"}}'; (Join-Path $ud 'Default\Preferences') = '{}'; $target = $null }
foreach ($f in $dummy.Keys) {
    if (Test-Path -LiteralPath $f) { continue }
    if ($null -eq $dummy[$f]) { $b = New-Object byte[] 16384; (New-Object Random).NextBytes($b); [IO.File]::WriteAllBytes($f, $b) }
    else { [IO.File]::WriteAllText($f, $dummy[$f]) }
    $createdFiles.Add($f)
}
if ($createdDirs.Count -or $createdFiles.Count) { Step "Dummy Chrome profile: created $($createdDirs.Count) folder(s), $($createdFiles.Count) file(s) (random bytes; deleted at the end)" }
if (-not (Test-Path -LiteralPath $target)) { throw "No Login Data at the Chrome profile of this user; cannot run." }
$before.saclTarget = Get-ExplicitAuditCount $target
$before.saclRoot = Get-ExplicitAuditCount $ud -Dir

# A copy of the browser's key file, as a thief would have it; also made BEFORE install. Throw-away machines only.
$chromeExe = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
$brTop = $null
$stateText = [IO.File]::ReadAllText((Join-Path $ud 'Local State'))
if (-not $chromeExe) { Step 'No Chrome on this machine: the copied-profile scenario is skipped' }
elseif (-not [SpyCut.Core.BrowserWatch]::KeysIn($stateText).Count) { Step 'Chrome''s Local State holds no key: the copied-profile scenario is skipped' }
else {
    $brTop = Join-Path ([IO.Path]::GetTempPath()) ('st-e2e-br-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $brTop | Out-Null
    [IO.File]::WriteAllText((Join-Path $brTop 'Local State'), $stateText)
}

# Dummy Telegram session + a byte-identical copy, both made BEFORE install (afterwards, copying the armed key would
# itself be an alert). The copy sits deeper than the portable-app search looks. A real Telegram profile is never copied.
$tgKey = Join-Path $env:APPDATA 'Telegram Desktop\tdata\key_datas'
$tgCopy = $null; $tgTop = $null
if (Test-Path -LiteralPath $tgKey) { Step 'A real Telegram profile exists: the session-copy scenario is skipped (it never copies a real session)' }
else {
    $d = $env:APPDATA
    foreach ($part in 'Telegram Desktop', 'tdata') {
        $d = Join-Path $d $part
        if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d | Out-Null; $createdDirs.Add($d) }
    }
    $kb = New-Object byte[] 324; (New-Object Random).NextBytes($kb)
    [IO.File]::WriteAllBytes($tgKey, $kb); $createdFiles.Add($tgKey)
    $tgTop = Join-Path ([IO.Path]::GetTempPath()) ('st-e2e-tg-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $tgCopy = Join-Path $tgTop 'nested\copy'
    New-Item -ItemType Directory -Path (Join-Path $tgCopy 'tdata') -Force | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $tgCopy 'tdata\key_datas'), $kb)
    Step 'Dummy Telegram session (random bytes) and a copy of it in a temp folder (deleted at the end)'
}

# A .ssh folder, so that SSH keys get watched. Existing keys are never read; the test makes its own after the install.
$sshGens = @((Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'OpenSSH\ssh-keygen.exe'), "$env:ProgramFiles\Git\usr\bin\ssh-keygen.exe" | Where-Object { Test-Path -LiteralPath $_ })
$sshDir = Join-Path $env:USERPROFILE '.ssh'
if (-not (Test-Path -LiteralPath $sshDir)) { New-Item -ItemType Directory -Path $sshDir | Out-Null; $createdDirs.Add($sshDir) }
if (-not @(Get-ChildItem -LiteralPath $sshDir -Force).Count) { [IO.File]::WriteAllText((Join-Path $sshDir 'known_hosts'), ''); $createdFiles.Add((Join-Path $sshDir 'known_hosts')) }

$results = @()
$temps = New-Object Collections.Generic.List[string]
$shortcutPaths = @()
$simTasks = New-Object Collections.Generic.List[string]
$testCert = $null
$flushInfo = $null
$leakNotes = @(); $loadNote = $null
try {
    # ------------------------------------------------------------------ 3. install
    Step 'Installing SpyCut in Armed mode'
    # Native call: with 'Stop', PS 5.1 would abort on the first stderr line and lose the output.
    $ErrorActionPreference = 'Continue'
    $out = & $ps -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'install.ps1') -Mode Armed -NonInteractive '-SecurityLogSizeMB:-1' 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -ne 0 -and $ci) { $out | Where-Object { $_ -is [Management.Automation.ErrorRecord] } | Select-Object -First 3 | ForEach-Object { Write-Host "::error::install: $_" } }
    $out | Select-Object -Last 25 | ForEach-Object { Write-Host "  | $_" }
    Check ($code -eq 0) 'install.ps1 exit code 0'
    $paths = Get-STPaths
    $cfg = Read-STJson $paths.Config
    Check ($null -ne $cfg -and $cfg.mode -eq 'Armed') 'config.json written, mode Armed'
    if ($failures.Count) { throw 'install failed' }
    $state = Read-STJson $paths.State
    Check (@($state.armed | Where-Object { [string]::Equals([string]$_.path, $target, 'OrdinalIgnoreCase') }).Count -gt 0) 'Login Data is armed (audit SACL)'
    $name = [string]$cfg.response.restoreShortcut
    Check (Test-STShortcutName $name) "restore shortcut name generated"
    $shortcutPaths = @(@($state.restoreShortcuts) | Where-Object { $_ } | ForEach-Object { [string]$_.path })
    Check (@($shortcutPaths | Where-Object { Test-STOurShortcut $_ }).Count -ge 1) 'restore shortcut on at least one Desktop'

    Step 'TEST-NET scope for the lockdown: same-named TEST-NET-only rules, WFP filters scoped by config (keeps this machine online)'
    $names = [string[]]@($cfg.response.firewallRules)
    Check ($names.Count -ge 2) "$($names.Count) lockdown rule names in config"
    $specs = @(Get-STFirewallRuleSpecs -TestNetOnly)
    Check ((($specs | ForEach-Object { $_.Name }) -join ',') -eq ($names -join ',')) 'TEST-NET rules have the real names'
    [void](Install-STFirewallRules -Specs $specs)
    $fw = New-Object -ComObject HNetCfg.FwPolicy2
    Check (-not (Test-RuleEnabled $fw $names)) 'test rules in place, disabled'
    Check ([bool]$cfg.response.wfp) 'install prepared the WFP lockdown layer'
    Invoke-STLocked {
        $c = Read-STJson $paths.Config
        $c.response | Add-Member -NotePropertyName lockdownTestNetOnly -NotePropertyValue $true -Force
        Save-STConfig -Config $c -By 'e2e'
    }
    $wo = New-Object SpyCut.Core.WfpOptions; $wo.TestNetOnly = $true

    Step 'Waiting for the watcher (Armed, targets loaded, lockdown scoped to TEST-NET)'
    $hbPath = Join-Path $paths.Data 'heartbeat.json'
    $ok = $false
    for ($i = 0; $i -lt 120 -and -not $ok; $i++) {
        Start-Sleep -Milliseconds 500
        try { $hb = Read-STJson $hbPath; $ok = $hb -and $hb.mode -eq 'Armed' -and $hb.targets -gt 0 -and $hb.lockdownGuard -and [bool]$hb.lockdownGuard.testNetOnly -and [bool]$hb.lockdownGuard.running } catch { }
    }
    Check $ok 'watcher heartbeat (Armed, targets loaded, guard running, TEST-NET scope)'
    # Never run a trial with an unscoped lockdown: real WFP filters would cut this machine off.
    if (-not $ok) { throw 'the watcher did not confirm the TEST-NET lockdown scope; no trial is run' }
    Check ($hb.PSObject.Properties['netAccounting'] -and $hb.netAccounting -and [bool]$hb.netAccounting.running) 'network accounting is running'

    Step 'Status icon next to the clock'
    $trayExe = Join-Path $paths.App 'bin\SpyCut.Tray.exe'
    Check (Test-Path -LiteralPath $trayExe) 'icon program compiled'
    $ts = $null
    for ($i = 0; $i -lt 60 -and -not $ts; $i++) { try { $ts = Read-STJson $paths.TrayStatus } catch { }; if (-not $ts) { Start-Sleep -Milliseconds 500 } }
    Check ($ts -and $ts.light -in 'green', 'yellow') "status.json written ($(if ($ts) { "$($ts.light): $($ts.title)" } else { 'missing' }))"
    Check (@(Get-STInstallAclProblems $paths.Root).Count -eq 0) 'install folder permissions as planned, with status.json'
    $active = @([SpyCut.Core.Sessions]::List() | Where-Object { $_.State -eq 'Active' })
    if ($active.Count) {
        for ($i = 0; $i -lt 60 -and -not ([SpyCut.Core.TrayKeeper]::RunningIn($trayExe).Count); $i++) { Start-Sleep -Milliseconds 500 }
        $have = [SpyCut.Core.TrayKeeper]::RunningIn($trayExe)
        Check ($have.Count -ge 1) 'icon runs in the session of the logged-on user'
        if ($have.Count) {
            $old = @(Get-Process SpyCut.Tray)[0]; $old.Kill(); [void]$old.WaitForExit(5000)
            for ($i = 0; $i -lt 60 -and -not ([SpyCut.Core.TrayKeeper]::RunningIn($trayExe).Count); $i++) { Start-Sleep -Milliseconds 500 }
            Check ([SpyCut.Core.TrayKeeper]::RunningIn($trayExe).Count -ge 1) 'icon ended: it is started again'
        }
    } else { Step 'Nobody is logged on to a desktop here: the icon itself is not checked' }
    Start-Sleep -Seconds 3

    # ------------------------------------------------------------------ 4./5. trials
    function Invoke-Trial([int]$N, [string]$Exe, [switch]$ExpectAllowed, [string]$File = $target) {
        $mark = Join-Path (Split-Path -Parent $Exe) "mark-$N.txt"
        if (Test-Path -LiteralPath $mark) { Remove-Item -LiteralPath $mark -Force }
        $psi = New-Object Diagnostics.ProcessStartInfo($Exe, "readmark `"$File`" `"$mark`" 20")
        $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
        $p = [Diagnostics.Process]::Start($psi)
        $killedUtc = $null; $blockedUtc = $null
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $limit = if ($ExpectAllowed) { 8000 } else { 15000 }
        while ($sw.ElapsedMilliseconds -lt $limit) {
            if (-not $killedUtc -and $p.HasExited) { $killedUtc = $p.ExitTime.ToUniversalTime() }
            if (-not $blockedUtc -and (Test-RuleEnabled $fw $names)) { $blockedUtc = [datetime]::UtcNow }
            if ($killedUtc -and $blockedUtc) { break }
            [Threading.Thread]::Sleep(2)
        }
        $readUtc = $null
        $didRead = Test-Path -LiteralPath $mark
        # Killed while it was writing the time: the read happened, but its time is unknown (not the year 1).
        if ($didRead -and [IO.File]::ReadAllText($mark) -match '^\d{18}$') { $readUtc = New-Object DateTime([int64]$Matches[0], 'Utc') }
        $r = [ordered]@{ trial = $N; expectAllowed = [bool]$ExpectAllowed; read = $didRead; killed = [bool]$killedUtc; blocked = [bool]$blockedUtc
                         killMs = $null; blockMs = $null; exitCode = $null; readUtc = $readUtc; stages = $null }
        if ($readUtc -and $killedUtc) { $r.killMs = [math]::Round(($killedUtc - $readUtc).TotalMilliseconds, 1) }
        if ($readUtc -and $blockedUtc) { $r.blockMs = [math]::Round(($blockedUtc - $readUtc).TotalMilliseconds, 1) }
        if ($p.HasExited) { $r.exitCode = $p.ExitCode } else { $p.Kill(); $p.WaitForExit(5000) | Out-Null }
        $p.Dispose()
        return [pscustomobject]$r
    }
    function Wait-Quarantine([string]$Exe) {
        for ($i = 0; $i -lt 30; $i++) {
            $s = Read-STJson $paths.State
            $q = @(Get-STQuarantineList -State $s | Where-Object { [string]::Equals($_.originalPath, $Exe, 'OrdinalIgnoreCase') })
            if ($q.Count) { return $q[0] }
            Start-Sleep -Milliseconds 500
        }
        return $null
    }
    function Get-Stages($Trial, [string]$ReportJson) {
        <# Where the read -> kill time goes, from the response timings in the report (all in ms). #>
        try { $r = ([IO.File]::ReadAllText($ReportJson) | ConvertFrom-Json).response } catch { return $null }
        if (-not $r -or -not $Trial.readUtc -or $r.eventToKillMs -lt 0) { return $null }
        $ev = if ($r.eventUtc -is [datetime]) { $r.eventUtc.ToUniversalTime() } else { [datetime]::Parse([string]$r.eventUtc,[Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() }
        $recv = [double]$r.eventToReceiveMs; $wait = [double]$r.receiveToStartMs
        return [pscustomobject][ordered]@{
            readToEvent = [math]::Round(($ev - $Trial.readUtc).TotalMilliseconds, 1)       # negative: the audit fires at handle open, before the read ends
            eventToReceive = $recv                                                          # event log delivery to our callback
            receiveToStart = $wait                                                          # filter + responder queue
            startToFreeze = [math]::Round([double]$r.eventToFreezeMs - $recv - $wait, 1)   # open handles, tree walk, suspend
            freezeToKill = [double]$r.freezeToKillMs                                        # snapshot, TCP table, TerminateProcess + wait
            killToBlock = $(if ($r.eventToBlockMs -ge 0) { [math]::Round([double]$r.eventToBlockMs - [double]$r.eventToKillMs, 1) } else { $null })          # the first layer (WFP) holds
            blockToAllLayers = $(if ($r.eventToBlockMs -ge 0) { [math]::Round([double]$r.eventToLockdownMs - [double]$r.eventToBlockMs, 1) } else { $null })   # the firewall rules, too
            eventToBlock = $(if ($r.eventToBlockMs -ge 0) { [double]$r.eventToBlockMs } else { $null })
        }
    }
    function Restore-Network {
        # The rules are enabled one by one. A restore between the first rule and the end of the lockdown is older than
        # that lockdown and rightly does not lift it, so wait until the watcher has recorded it.
        for ($i = 0; $i -lt 50 -and -not (Test-STLockdownActive (Read-STJson $paths.State)); $i++) { Start-Sleep -Milliseconds 200 }
        $r = Invoke-STNetworkRestore -IncidentId $null
        Check ($r.Problems.Count -eq 0) "network restore without problems $(if ($r.Problems.Count) { '(' + ($r.Problems -join '; ') + ')' })"
        Check (-not (Test-RuleEnabled $fw $names)) 'block rules disabled again'
        Check ([SpyCut.Core.Wfp]::CountPresent() -eq 0) 'WFP block filters removed'
        Check (-not (Test-STLockdownActive (Read-STJson $paths.State))) 'state.json: lockdown ended'
        Start-Sleep -Seconds 12              # the watcher syncs the ended lockdown every 10 s
        Check (-not (Test-RuleEnabled $fw $names) -and [SpyCut.Core.Wfp]::CountPresent() -eq 0) 'the guard did not fight the restore'
    }

    for ($n = 1; $n -le $Trials; $n++) {
        Step "Trial $n of ${Trials}: unsigned suspect.exe reads Login Data"
        $dir = Join-Path ([IO.Path]::GetTempPath()) ('st-e2e-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $temps.Add($dir)
        $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dir
        $t = Invoke-Trial -N $n -Exe $exe
        Check $t.killed "trial ${n}: process killed ($($t.killMs) ms after the read)"
        Check $t.blocked "trial ${n}: lockdown rules enabled ($($t.blockMs) ms after the read)"
        Check (([SpyCut.Core.Wfp]::Query($wo)).Missing.Count -eq 0) "trial ${n}: WFP block filters in place (TEST-NET scope)"
        $q = Wait-Quarantine $exe
        $rep = @(Get-STAlertHistory | Where-Object { [string]::Equals($_.image, $exe, 'OrdinalIgnoreCase') })
        # Killed before it could write its mark? Then SpyCut's own report is the proof that it had read the file.
        Check ($t.read -or $rep.Count -ge 1) "trial ${n}: the read happened$(if (-not $t.read) { ' (killed before it could note the time)' })"
        Check ($rep.Count -ge 1 -and $rep[0].armed) "trial ${n}: report written (Armed)"
        $qInfo = if ($rep.Count) { (@($rep[0].quarantine) | ForEach-Object { "$($_.status): $($_.reason) [$((@($_.steps)) -join '; ')] sig=$($_.signature)" }) -join ' / ' } else { 'no report' }
        Check ($null -ne $q -and $q.inQuarantine) "trial ${n}: image quarantined ($qInfo)"
        Check (-not (Test-Path -LiteralPath $exe)) "trial ${n}: image gone from its folder"
        $nw = if ($rep.Count) { (Read-STText $rep[0].json | ConvertFrom-Json).network } else { $null }
        Check ($nw -and $nw.verdict -eq 'none' -and $nw.bytesAfterRead -eq 0) "trial ${n}: the report says that nothing was sent$(if ($nw) { " ($($nw.verdict) $($nw.reason))" })"
        if ($rep.Count) { $t.stages = Get-Stages -Trial $t -ReportJson $rep[0].json }
        if ($t.stages) { Write-Host ('       stages (ms): ' + (($t.stages.PSObject.Properties | ForEach-Object { "$($_.Name) $($_.Value)" }) -join ', ')) }
        $results += $t
        Restore-Network

        if ($n -eq 1 -and $q) {
            Step 'False positive: restore from quarantine, whitelist (pinned), run again'
            $qr = Restore-STQuarantinedFile -Record $q.record
            Check ($qr.Ok) "restored from quarantine $(if (-not $qr.Ok) { '(' + ($qr.Problems -join '; ') + ')' })"
            Check (Test-Path -LiteralPath $exe) 'file back at its original path'
            $w = Add-STFalsePositiveWhitelist -Image $exe -IncidentId $rep[0].id -Confirmed
            Check ($w.Policy.Method -eq 'pin') 'whitelisted as pinned unsigned version'
            Start-Sleep -Seconds 12          # config reload
            $t2 = Invoke-Trial -N 0 -Exe $exe -ExpectAllowed
            Check ($t2.read -and -not $t2.killed) 'whitelisted program is not killed'
            Check (-not $t2.blocked) 'no lockdown for the whitelisted program'
            if ($t2.blocked) { Restore-Network }
        }
    }

    # ------------------------------------------------------------------ 5b. relaunch and quarantine scenarios
    function New-SimDir { $d = Join-Path ([IO.Path]::GetTempPath()) ('st-e2e-' + [guid]::NewGuid().ToString('N').Substring(0, 8)); New-Item -ItemType Directory -Path $d -Force | Out-Null; $temps.Add($d); return $d }
    function Get-SimProcs([string]$Dir) {
        @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $p = $null; try { $p = $_.Path } catch { }; $p -and $p.StartsWith($Dir, [StringComparison]::OrdinalIgnoreCase) })
    }
    function Wait-For([scriptblock]$Cond, [int]$Ms = 15000) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.ElapsedMilliseconds -lt $Ms) { if (& $Cond) { return $true }; Start-Sleep -Milliseconds 100 }
        return [bool](& $Cond)
    }
    function Get-ReportJson([string]$Exe) {
        $h = @(Get-STAlertHistory | Where-Object { [string]::Equals($_.image, $Exe, 'OrdinalIgnoreCase') })
        if (-not $h.Count) { return $null }
        try { return (Read-STText $h[0].json | ConvertFrom-Json) } catch { return $null }
    }
    function Start-Sim([string]$Exe, [string]$Arguments) {
        $psi = New-Object Diagnostics.ProcessStartInfo($Exe, $Arguments); $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
        return [Diagnostics.Process]::Start($psi)
    }
    function Test-PendingMove([string]$Path) {
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager')
        try { $v = $k.GetValue('PendingFileRenameOperations', $null) } finally { $k.Close() }
        return [bool](@($v) | Where-Object { $_ -and $_.EndsWith($Path, [StringComparison]::OrdinalIgnoreCase) })
    }

    Step 'Did anything leak: the report counts what a listener on this machine received'
    Add-Type -TypeDefinition @'
using System.Net; using System.Net.Sockets; using System.Threading;
public sealed class E2ESink
{
    public long Total; public readonly int Port; readonly TcpListener _l;
    public E2ESink(IPAddress a)
    {
        _l = new TcpListener(a, 0); _l.Start(); Port = ((IPEndPoint)_l.LocalEndpoint).Port;
        new Thread(() => { try { while (true) { var c = _l.AcceptTcpClient(); new Thread(() => Read(c)) { IsBackground = true }.Start(); } } catch { } }) { IsBackground = true }.Start();
    }
    void Read(TcpClient c) { var b = new byte[65536]; try { var s = c.GetStream(); int n; while ((n = s.Read(b, 0, b.Length)) > 0) Interlocked.Add(ref Total, n); } catch { } }
    public void Stop() { _l.Stop(); }
}
'@
    $own = @([Net.Dns]::GetHostAddresses([Net.Dns]::GetHostName()) | Where-Object { $_.AddressFamily -eq 'InterNetwork' -and [string]$_ -match '^(10|192\.168|172\.(1[6-9]|2\d|3[01]))\.' }) | Select-Object -First 1
    Check ($null -ne $own) 'leak: this machine has a private address for the listener'
    foreach ($case in 'leak', 'leakchild') {
        if (-not $own) { break }
        $dir = New-SimDir
        $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dir
        $sink = New-Object E2ESink($own)
        $p = Start-Sim $exe $(if ($case -eq 'leak') { "leak `"$target`" $own $($sink.Port) 5000 3000000 20" } else { "leakchild `"$target`" $own $($sink.Port) 20" })
        Check (Wait-For { $p.HasExited -and -not @(Get-SimProcs $dir).Count }) "${case}: the program and its child were stopped"
        [void](Wait-Quarantine $exe)
        Start-Sleep -Milliseconds 500
        $j = Get-ReportJson $exe; $nw = if ($j) { $j.network } else { $null }
        $got = $sink.Total; $sink.Stop()
        if (-not $nw) { Check $false "${case}: the report has network numbers"; Restore-Network; continue }
        $sum = $nw.bytesBeforeRead + $nw.bytesAfterRead
        $leakNotes += "${case}: listener received $got bytes, report says $($nw.bytesBeforeRead) before + $($nw.bytesAfterRead) after the read ($($nw.verdict)), lost events $($nw.eventsLost)"
        Write-Host "       $($leakNotes[-1])"
        # What was handed to Windows but not delivered when the program was killed may be counted: never less.
        Check ($sum -ge $got -and $sum -le $got + 65536) "${case}: the report's bytes match what the listener received"
        if ($case -eq 'leak') {
            Check ($nw.bytesBeforeRead -eq 5000) 'leak: the bytes from before the read are kept apart'
            Check ($nw.verdict -eq 'likely' -and $j.verdict -match 'assume the data was stolen') 'leak: verdict says assume it was stolen'
        } else {
            Check ($nw.bytesAfterRead -gt 0 -and @($nw.destinations | Where-Object { $_.pid -ne $j.process.pid -and $_.bytesAfterRead -gt 0 }).Count -gt 0) 'leakchild: the traffic of the child counts for the program'
        }
        Check (@($nw.destinations | Where-Object { $_.remote -eq "${own}:$($sink.Port)" }).Count -gt 0) "${case}: the report names the listener's address"
        Restore-Network
    }

    Step 'All processor cores busy: the response is not slower for it'
    $busyDir = New-SimDir
    $spin = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $busyDir -Name 'spinner.exe'
    $self = [Diagnostics.Process]::GetCurrentProcess()
    $loaded = @()
    foreach ($n in 1..4) {
        $dir = New-SimDir
        $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dir
        # The harness needs a turn, too, to start the program and to look.
        $sp = Start-Sim $spin 'spin 60'; $self.PriorityClass = 'High'
        try { Start-Sleep -Seconds 2; $t = Invoke-Trial -N (80 + $n) -Exe $exe } finally { $self.PriorityClass = 'Normal'; $spun = -not $sp.HasExited; if ($spun) { $sp.Kill(); [void]$sp.WaitForExit(5000) } }
        Check ($t.killed -and $t.blocked) "load ${n}: killed and blocked ($($t.killMs) / $($t.blockMs) ms after the read)"
        Check $spun "load ${n}: the busy program itself is none of SpyCut's business"
        [void](Wait-Quarantine $exe)
        $rep = @(Get-STAlertHistory | Where-Object { [string]::Equals($_.image, $exe, 'OrdinalIgnoreCase') })
        if ($rep.Count) { $t.stages = Get-Stages -Trial $t -ReportJson $rep[0].json }
        if ($t.stages) { Write-Host ('       stages (ms): ' + (($t.stages.PSObject.Properties | ForEach-Object { "$($_.Name) $($_.Value)" }) -join ', ')) }
        $loaded += $t
        Restore-Network
    }
    $loadKill = Get-Pct ([double[]]@($loaded | Where-Object { $null -ne $_.killMs } | ForEach-Object { $_.killMs })) 0.5
    $loadBlock = Get-Pct ([double[]]@($loaded | Where-Object { $_.stages } | ForEach-Object { $_.stages.eventToBlock })) 0.5
    $loadNote = "all cores busy (normal priority): read->kill median $loadKill ms, event->first block median $loadBlock ms"
    Write-Host "       $loadNote"
    Check ($null -ne $loadKill -and $loadKill -lt 1000) 'load: killed within a second'

    Step 'A loader with two helpers: one reads, the other sends; both are stopped'
    if ($own) {
        $dirs3 = @((New-SimDir), (New-SimDir), (New-SimDir))
        $loaderExe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dirs3[0] -Name 'loader.exe'
        $readerExe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dirs3[1] -Name 'reader.exe'
        $senderExe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dirs3[2] -Name 'sender.exe'
        $sink = New-Object E2ESink($own)
        # "leak" with nothing to send: connect, wait a second, read.
        [void](Start-Sim $loaderExe "start2 40 `"$senderExe`" `"send $own $($sink.Port) 40`" `"$readerExe`" `"leak \`"$target\`" $own $($sink.Port) 0 0 40`"")
        Check (Wait-For { $script:j = Get-ReportJson $readerExe; $script:j -and @($script:j.quarantine).Count -ge 2 }) 'siblings: the reader was reported'
        Check (@($dirs3 | ForEach-Object { Get-SimProcs $_ }).Count -eq 0) 'siblings: reader, sender and loader are gone'
        $sb = @(if ($script:j) { $script:j.response.members | Where-Object { $_.role -eq 'sibling' } })
        Check ($sb.Count -eq 1 -and $sb[0].killed -and [string]$sb[0].note -match 'sending data') "siblings: the report says why the sender was killed$(if ($sb.Count) { " ($($sb[0].note))" })"
        Check (-not (Test-Path -LiteralPath $senderExe)) 'siblings: the sender is in quarantine'
        Check (Wait-For { $script:j = Get-ReportJson $readerExe; $script:j -and $script:j.network }) 'siblings: the report has network numbers'
        if ($script:j -and $script:j.network) { Check ($script:j.network.bytesAfterRead -gt 0) "siblings: what the sender sent counts ($($script:j.network.bytesAfterRead) bytes after the read, $($script:j.network.verdict))" }
        $sink.Stop()
        Restore-Network
    }

    Step 'Undoing a lockdown: every undo is blocked again at once, and only our restore lifts it'
    $dir = New-SimDir
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dir
    $t = Invoke-Trial -N 98 -Exe $exe
    Check ($t.killed -and $t.blocked) 'undo: a lockdown is in place'
    [void](Wait-Quarantine $exe)
    $undoStart = [datetime]::UtcNow
    $wfpBack = { ([SpyCut.Core.Wfp]::Query($wo)).Missing.Count -eq 0 }
    $rulesBack = { $f = New-Object -ComObject HNetCfg.FwPolicy2; $all = $true; foreach ($n in $names) { try { if (-not $f.Rules.Item($n).Enabled) { $all = $false } } catch { $all = $false } }; $all }
    $profilesBack = { $f = New-Object -ComObject HNetCfg.FwPolicy2; $f.FirewallEnabled(1) -and $f.FirewallEnabled(2) -and $f.FirewallEnabled(4) }
    $undoTimes = [ordered]@{}
    function Test-Undo([string]$What, [scriptblock]$Undo, [scriptblock]$IsBack) {
        $ErrorActionPreference = 'Continue'
        $o = & $Undo 2>&1
        $ErrorActionPreference = 'Stop'
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.ElapsedMilliseconds -lt 10000 -and -not (& $IsBack)) { Start-Sleep -Milliseconds 5 }
        $back = [bool](& $IsBack); $ms = $sw.ElapsedMilliseconds
        $undoTimes[$What] = $ms
        Check $back "undo: $What -> blocked again ($ms ms after the command returned)$(if (-not $back) { " [$o]" })"
        Check (& $wfpBack) "undo: $What -> WFP filters still in place"
    }
    Test-Undo 'WFP filter deleted' { [SpyCut.Core.Wfp]::DeleteFilter([SpyCut.Core.WfpIds]::BlockOutV4) } $wfpBack
    Test-Undo 'our firewall rules disabled (netsh)' { & netsh.exe advfirewall firewall set rule "group=$(Get-STFirewallGroup)" new enable=no } $rulesBack
    Test-Undo 'firewall turned off (netsh advfirewall set allprofiles state off)' { & netsh.exe advfirewall set allprofiles state off } $profilesBack
    Test-Undo 'firewall reset (netsh advfirewall reset)' { & netsh.exe advfirewall reset } { (& $rulesBack) -and (& $profilesBack) }
    $ErrorActionPreference = 'Continue'; $stopOut = & sc.exe stop mpssvc 2>&1; $stopCode = $LASTEXITCODE; $ErrorActionPreference = 'Stop'
    if ($stopCode -eq 0) {
        Check (Wait-For { [SpyCut.Core.Svc]::State('MpsSvc') -eq 4 } 15000) 'undo: firewall service stopped -> running again'
        Check (Wait-For { & $rulesBack } 15000) 'undo: firewall service stopped -> rules enabled again'
    } else { Check $true "undo: Windows refused to stop the firewall service (exit $stopCode); nothing to undo" }
    Step 'Undo loop: 30 attempts in a few seconds -> still blocked, attempts counted, message box rate-limited'
    for ($i = 0; $i -lt 30; $i++) { & netsh.exe advfirewall firewall set rule "group=$(Get-STFirewallGroup)" new enable=no | Out-Null; Start-Sleep -Milliseconds 100 }
    Check (Wait-For { & $rulesBack } 10000) 'undo loop: rules enabled again'
    Check (& $wfpBack) 'undo loop: WFP filters in place throughout'
    Start-Sleep -Seconds 3              # the watcher writes the report once per second
    $script:j = Get-ReportJson $exe
    $undo = if ($script:j -and $script:j.PSObject.Properties['lockdownUndoCount']) { [int]$script:j.lockdownUndoCount } else { 0 }
    $boxes = if ($script:j -and $script:j.PSObject.Properties['lockdownUndo']) { @($script:j.lockdownUndo | Where-Object { $_.messageBox }).Count } else { 0 }
    $allowed = [math]::Floor(([datetime]::UtcNow - $undoStart).TotalSeconds / 30) + 1
    Check ($undo -ge 5) "undo: the report counts the attempts ($undo)"
    Check ($boxes -ge 1 -and $boxes -le $allowed) "undo: message boxes rate-limited ($boxes for $undo attempts, at most $allowed allowed)"
    Check ([string]$script:j.verdict -match 'keeps trying to turn the network back on') 'undo: verdict says something keeps trying'
    if ($ci) { Write-Host ('::notice::E2E lockdown undo -> blocked again (ms): ' + (($undoTimes.Keys | ForEach-Object { "$_ $($undoTimes[$_])" }) -join '; ') + "; attempts counted $undo, message boxes $boxes") }
    Restore-Network

    if ($brTop) {
        Step 'Chrome started on a copy of the profile with a debugging port, by a script'
        # The launcher is a PowerShell of its own: it is stopped together with the browser.
        $line = '-NoProfile -Command "Start-Process -FilePath ''{0}'' -ArgumentList ''--user-data-dir={1}'',''--headless'',''--remote-debugging-port=9333'',''about:blank''; Start-Sleep 40"' -f $chromeExe, $brTop
        $lp = Start-Sim $ps $line
        Check (Wait-For { $lp.HasExited } 30000) 'copied profile: the launcher was stopped'
        $script:j = $null
        [void](Wait-For { $script:j = @(Get-STAlertHistory -Max 5 | Where-Object { $_.json } | ForEach-Object { try { Read-STText $_.json | ConvertFrom-Json } catch { } } | Where-Object { $_.PSObject.Properties['browser'] -and $_.browser })[0]; $script:j })
        Check ($script:j -and $script:j.severity -eq 'high') "copied profile: high severity ($(if ($script:j) { "$($script:j.severity): $($script:j.verdict)" } else { 'no report' }))"
        Check (Wait-For { -not @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" | Where-Object { [string]$_.CommandLine -like "*$brTop*" }).Count }) 'copied profile: no browser is left on the copy'
        Restore-Network
    }

    if (-not $sshGens.Count) { Step 'No ssh-keygen (Windows OpenSSH, Git) on this machine: the SSH key scenario is skipped' }
    else {
        Step 'SSH keys: ssh-keygen makes and reads a key with a name of its own (no alert), an unknown program reads it (alert)'
        Check (@($cfg.discovery.apps | Where-Object { $_.id -eq 'ssh' -and $_.status -eq 'ready' }).Count -ge 1) 'SSH keys: the .ssh folder is watched'
        $sshKey = Join-Path $sshDir ('e2e-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        foreach ($x in $sshKey, "$sshKey.pub") { $createdFiles.Add($x) }
        $old = @(Get-ChildItem -LiteralPath (Get-STPaths).Reports -Filter '*.json' | ForEach-Object { $_.Name })
        $kp = Start-Process -FilePath $sshGens[0] -ArgumentList "-q -t ed25519 -N `"`" -C e2e -f `"$sshKey`"" -WindowStyle Hidden -Wait -PassThru
        Check ($kp.ExitCode -eq 0) 'SSH keys: test key made after the install'
        foreach ($g in $sshGens) {
            $kp = Start-Process -FilePath $g -ArgumentList "-y -f `"$sshKey`"" -WindowStyle Hidden -Wait -PassThru
            Check ($kp.ExitCode -eq 0) "SSH keys: $g may read the key"
        }
        $null = [IO.File]::ReadAllText("$sshKey.pub")                    # this harness: powershell.exe reads the public half
        Start-Sleep -Seconds 5
        $new = @(Get-ChildItem -LiteralPath (Get-STPaths).Reports -Filter '*.json' | Where-Object { $old -notcontains $_.Name } | ForEach-Object { $j = Read-STText $_.FullName | ConvertFrom-Json; "$($j.kind): $($j.verdict)" })
        $lock = Test-RuleEnabled $fw $names
        Check (-not $new.Count -and -not $lock) "SSH keys: no alert for ssh-keygen and for the public half (network blocked: $lock; new reports: $(if ($new.Count) { $new -join ' | ' } else { 'none' }))"
        $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory (New-SimDir)
        $t = Invoke-Trial -N 95 -Exe $exe -File $sshKey
        Check ($t.killed -and $t.blocked) "SSH keys: the unknown program was stopped ($($t.killMs) ms) and the network blocked"
        $script:j = $null; [void](Wait-For { $script:j = Get-ReportJson $exe; $script:j })
        Check ($script:j -and [string]$script:j.verdict -match 'SSH keys.*private key') "SSH keys: the report says so ($(if ($script:j) { $script:j.verdict } else { 'no report' }))"
        if ($t.blocked) { Restore-Network }
    }

    if ($tgCopy) {
        Step 'Telegram started on a copy of the session (a program next to a copied tdata, portable mode)'
        $tgApp = @($cfg.discovery.apps | Where-Object { $_.id -eq 'telegram' -and $_.status -eq 'ready' })
        Check ($tgApp.Count -ge 1) 'session copy: the dummy Telegram session was discovered'
        $dir = New-SimDir
        $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dir
        $tgExe = Join-Path $tgCopy 'Telegram.exe'
        Copy-Item -LiteralPath $exe -Destination $tgExe
        $tp = Start-Sim $tgExe 'sleep 30'
        Check (Wait-For { $tp.HasExited } 15000) 'session copy: the program was stopped'
        $script:j = $null; [void](Wait-For { $script:j = Get-ReportJson $tgExe; $script:j })
        Check ($script:j -and $script:j.kind -eq 'session-copy') "session copy: reported as a start on a copied session ($(if ($script:j) { $script:j.kind } else { 'no report' }))"
        Check ($script:j -and [string]$script:j.verdict -match 'COPY of your Telegram session') 'session copy: the verdict says so'
        Restore-Network
    }

    Step 'Watcher restart with a remembered record (planned 24 h restart, reboot, reinstall): reads must still be seen'
    $old = Read-STJson $hbPath
    Check ($old -and [int64]$old.lastRecordId -gt 0) 'heartbeat remembers the last record (the restart replays a backlog)'
    $reportsBefore = @(Get-ChildItem -LiteralPath (Get-STPaths).Reports -Filter '*.json' | ForEach-Object { $_.Name })
    Set-STStopReason planned 'e2e'
    Stop-STTask 'Watcher'; Start-Sleep -Seconds 2; Start-STTask 'Watcher'
    $restarted = Wait-For { $h = Read-STJson $hbPath; $h -and [string]$h.pid -ne [string]$old.pid -and $h.mode -eq 'Armed' } 60000
    Check $restarted 'watcher restarted'
    Start-Sleep -Seconds 3
    # Nothing suspicious ran in between: any new report is about an old event (reported already, or the old watcher's own read).
    $extra = @(Get-ChildItem -LiteralPath (Get-STPaths).Reports -Filter '*.json' | Where-Object { $reportsBefore -notcontains $_.Name } | ForEach-Object {
        try { $x = Read-STText $_.FullName | ConvertFrom-Json; "$($x.kind), live $($x.liveDetection), old watcher $([string]$x.process.pid -eq [string]$old.pid): $($x.verdict)" } catch { $_.Name } })
    Check ($extra.Count -eq 0) "after the restart: the replayed events open no new report$(if ($extra.Count) { ' [' + ($extra -join ' | ') + ']' })"
    $dir = New-SimDir
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dir
    $t = Invoke-Trial -N 97 -Exe $exe
    Check $t.killed "after the restart: a read is still detected and killed ($($t.killMs) ms after the read)"
    if ($t.killed) { [void](Wait-Quarantine $exe) }
    Restore-Network

    Step 'Loader + worker pair: an unsigned loader restarts its worker; both must stop together'
    $dir = New-SimDir
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dir
    $loader = Start-Sim $exe "respawn 30 read `"$target`" 30"
    Check (Wait-For { $loader.HasExited }) 'pair: loader killed'
    Start-Sleep -Seconds 3
    Check (@(Get-SimProcs $dir).Count -eq 0) 'pair: no worker left, no new generation'
    $script:j = $null; [void](Wait-For { $script:j = Get-ReportJson $exe; $script:j -and @($script:j.quarantine).Count })
    $anc = @(if ($script:j) { $script:j.response.members | Where-Object { $_.role -eq 'ancestor' -and $_.killed } })
    Check ($anc.Count -ge 1) 'pair: report shows the loader killed as the parent'
    Check (-not (Test-Path -LiteralPath $exe)) 'pair: image quarantined'
    Restore-Network

    foreach ($via in 'powershell', 'cmd') {
        $where = if ($via -eq 'cmd') { 'Program Files' } else { 'TEMP' }
        Step "A loader in $where that has $via do the reading: the loader is stopped, too"
        $dir = New-SimDir
        if ($via -eq 'cmd') { $dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) ('st-e2e-' + [guid]::NewGuid().ToString('N').Substring(0, 8)); New-Item -ItemType Directory -Path $dir | Out-Null; $temps.Add($dir) }
        $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dir -Name 'loader.exe'
        $out = Join-Path (New-SimDir) 'copy.bin'
        # cmd.exe does the copying and is gone at once; in the first case powershell.exe stands between it and the loader.
        $tool = if ($via -eq 'cmd') { [Environment]::GetFolderPath('System') + '\cmd.exe' } else { $ps }
        $line = if ($via -eq 'cmd') { "/c copy /y \`"$target\`" \`"$out\`"" } else { "-NoProfile -Command & cmd.exe /c copy /y '$target' '$out'; Start-Sleep 40" }
        $since = [datetime]::UtcNow
        $loader = Start-Sim $exe "start2 40 `"$tool`" `"$line`" `"$exe`" `"sleep 0`""
        Check (Wait-For { $loader.HasExited } 12000) "$via`: loader killed"
        Check (Wait-For { -not (Test-Path -LiteralPath $exe) }) "$via`: loader quarantined"
        if ($via -eq 'powershell') { Check (@(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($loader.Id) AND Name='powershell.exe'" | Where-Object { $_.CreationDate.ToUniversalTime() -ge $since.AddSeconds(-1) }).Count -eq 0) 'powershell: the PowerShell in between is stopped, too' }
        Restore-Network
    }

    Step 'Task Scheduler: task named in the report, Task Scheduler untouched, renamed copy caught as a relaunch'
    $dir = New-SimDir; $dir2 = New-SimDir
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dir
    $copy = Join-Path $dir2 'updater.exe'
    Copy-Item -LiteralPath $exe -Destination $copy
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType S4U -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
    $t1 = 'SpyCut-e2e-' + [guid]::NewGuid().ToString('N').Substring(0, 8); $t2 = "$t1-b"
    $simTasks.Add($t1); $simTasks.Add($t2)
    Register-ScheduledTask -TaskName $t1 -Action (New-ScheduledTaskAction -Execute $exe -Argument "read `"$target`" 30") -Principal $principal -Settings $settings | Out-Null
    Register-ScheduledTask -TaskName $t2 -Action (New-ScheduledTaskAction -Execute $copy -Argument 'sleep 30') -Principal $principal -Settings $settings | Out-Null
    Start-ScheduledTask -TaskName $t1
    $q = Wait-Quarantine $exe
    Check ($null -ne $q -and $q.inQuarantine) 'task: image killed and quarantined'
    $script:j = $null; [void](Wait-For { $script:j = Get-ReportJson $exe; $script:j -and $script:j.enrichment -and @($script:j.quarantine).Count })
    $j = $script:j
    $pers = @(if ($j -and $j.enrichment) { $j.enrichment.persistence | Where-Object { $_.type -eq 'Scheduled task' -and ([string]$_.name).EndsWith($t1, [StringComparison]::OrdinalIgnoreCase) } })
    Check ($pers.Count -ge 1) 'task: report names the scheduled task'
    $killedAnc = @(if ($j) { $j.response.members | Where-Object { $_.role -eq 'ancestor' -and $_.killed } })
    Check ($killedAnc.Count -eq 0) "task: creator left alone ($(if ($j -and $j.response.creatorImage) { Split-Path -Leaf ([string]$j.response.creatorImage) }))"
    # The lockdown is still active, so the hotlist is armed: a renamed copy with the same bytes is a relaunch.
    Start-ScheduledTask -TaskName $t2
    $ok = Wait-For { $script:j = Get-ReportJson $exe; $script:j -and @($script:j.relaunches).Count -ge 1 }
    $j = $script:j
    Check $ok 'task: renamed copy started by the task reported as a relaunch'
    if ($ok) {
        $rl = @($j.relaunches)[0]
        Check ([bool]$rl.killed) "task: relaunch killed ($($rl.eventToKillMs) ms after its process-creation event)"
        Check ([string]$rl.mechanism -match 'Task Scheduler|service host') "task: mechanism named ($($rl.mechanism))"
    }
    Check (Wait-For { @(Get-SimProcs $dir2).Count -eq 0 } 5000) 'task: no copy left running'
    Check ((Get-Service -Name Schedule).Status -eq 'Running') 'task: Task Scheduler service still running'
    Check ($null -ne (Get-ScheduledTask -TaskName $t1 -ErrorAction SilentlyContinue)) 'task: the task itself is reported, not deleted'
    Start-ScheduledTask -TaskName $t1
    Start-Sleep -Seconds 3
    Check (@(Get-SimProcs $dir).Count -eq 0 -and -not (Test-Path -LiteralPath $exe)) 'task: the next scheduled run cannot start the quarantined image'
    Restore-Network

    Step 'Locked file: Deny Execute in place (no reboot-time move), false-positive restore while still locked'
    $dir = New-SimDir
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dir
    $hold = [IO.File]::Open($exe, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)    # no FileShare.Delete: the move fails
    try {
        $t = Invoke-Trial -N 99 -Exe $exe
        Check $t.killed "locked: process killed ($($t.killMs) ms after the read)"
        $q = Wait-Quarantine $exe
        Check ($null -ne $q -and $q.status -eq 'locked') "locked: status locked ($(if ($q) { $q.status } else { 'no record' }))"
        Check (Test-Path -LiteralPath $exe) 'locked: file still in place'
        Check (-not (Test-PendingMove $exe)) 'locked: no reboot-time move scheduled (it would follow a swapped junction at boot)'
        Check ($null -ne $q -and [string]$q.record.originalSddl -and [string]$q.record.originalSddl -notmatch '\(D;') 'locked: original permissions recorded before the Deny entry'
        $denied = $false
        try { $p = Start-Sim $exe 'sleep 1'; [void]$p.WaitForExit(3000); $p.Dispose() } catch { $denied = $true }
        Check $denied 'locked: the file can no longer be started (Deny Execute)'
        Restore-Network
        if ($q) {
            $qr = Restore-STQuarantinedFile -Record $q.record
            Check ($qr.Ok) "locked: restore in place $(if (-not $qr.Ok) { '(' + ($qr.Problems -join '; ') + ')' })"
            $started = $false
            try { $p = Start-Sim $exe 'sleep 1'; $started = $true; [void]$p.WaitForExit(5000); $p.Dispose() } catch { }
            Check $started 'locked: the file can be started again'
        }
    } finally { $hold.Dispose() }

    Step 'Locked file released later: the watchdog retry moves it into quarantine; restore moves it back through a held folder handle'
    $dir = New-SimDir
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dir
    $hold = [IO.File]::Open($exe, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $t = Invoke-Trial -N 98 -Exe $exe
        Check $t.killed 'retry: process killed'
        $q = Wait-Quarantine $exe
        Check ($null -ne $q -and $q.status -eq 'locked') 'retry: status locked first'
    } finally { $hold.Dispose() }
    $moved = Invoke-STLocked { $st = Read-STJson $paths.State; $n = Invoke-STQuarantineRetry -State $st; if ($n) { Save-STJson -InputObject $st -Path $paths.State -Depth 12 }; $n }
    Check ([int]$moved -ge 1) "retry: the watchdog's retry moved it ($moved)"
    Check (-not (Test-Path -LiteralPath $exe)) 'retry: image gone from its folder'
    $q = Wait-Quarantine $exe
    Check ($null -ne $q -and $q.status -eq 'quarantined' -and $q.inQuarantine) "retry: record now quarantined ($(if ($q) { $q.status } else { 'no record' }))"
    Restore-Network
    if ($q -and $q.inQuarantine) {
        $qr = Restore-STQuarantinedFile -Record $q.record
        Check ($qr.Ok) "retry: restored from quarantine $(if (-not $qr.Ok) { '(' + ($qr.Problems -join '; ') + ')' })"
        Check (Test-Path -LiteralPath $exe) 'retry: file back at its original path'
        $sd = [SpyCut.Core.QuarantineOps]::GetSddlByPath($exe)
        Check ([string]$sd -and [string]$sd -notmatch '\(D;') 'retry: original permissions back, no Deny entry'
    }

    Step '-KeepRdpFromLan rules: accepted by the real firewall (created disabled, checked, then the test rules put back)'
    $rdp = @(Get-STFirewallRuleSpecs -KeepRdpFromLan)
    try {
        [void](Install-STFirewallRules -Specs $rdp)
        $fw2 = New-Object -ComObject HNetCfg.FwPolicy2
        foreach ($sp in $rdp) {
            $rule = $null; try { $rule = $fw2.Rules.Item($sp.Name) } catch { }
            Check ($null -ne $rule -and -not $rule.Enabled) "rdp rule created, disabled: $($sp.Name)"
            if ($rule -and $sp.RemoteAddresses) { Check ([string]$rule.RemoteAddresses -ne '*' -and [string]$rule.RemoteAddresses) "rdp rule keeps its address scope: $($sp.Name)" }
            if ($rule -and $sp.LocalPorts) { Check ([string]$rule.LocalPorts -ne '*') "rdp rule keeps its port scope: $($sp.Name)" }
        }
    } catch { Check $false "rdp rules: $($_.Exception.Message)" }
    finally { [void](Install-STFirewallRules -Specs $specs) }      # back to the same-named TEST-NET rules the run uses

    # ------------------------------------------------------------------ 5c. learning mode
    Step 'Learning mode: reinstall with -LearnDays 9'
    $began = [datetime]::UtcNow
    $ErrorActionPreference = 'Continue'
    $out = & $ps -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'install.ps1') -LearnDays 9 -NonInteractive '-SecurityLogSizeMB:-1' 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    $out | Select-Object -Last 30 | ForEach-Object { Write-Host "  | $_" }
    if ($code -ne 0) { Show-Trouble $began $code }
    Check ($code -eq 0) 'learn: reinstall exit code 0'
    Check ((Read-STJson $paths.Config).mode -eq 'Learn') 'learn: mode Learn'
    $ll = Read-STLearning
    Check ($ll -and $ll.days -eq 9 -and -not $ll.endedUtc) 'learn: learning period of 9 days started'
    Check (@((Read-STJson $paths.Config).whitelist.user).Count -ge 1) 'learn: the reinstall kept the whitelist'
    # A reinstall removes the TEST-NET scope on purpose: set it again before anything is triggered.
    [void](Install-STFirewallRules -Specs $specs)
    Invoke-STLocked {
        $c = Read-STJson $paths.Config
        $c.response | Add-Member -NotePropertyName lockdownTestNetOnly -NotePropertyValue $true -Force
        Save-STConfig -Config $c -By 'e2e'
    }
    function Wait-Mode([string]$Mode) {
        Wait-For { $h = $null; try { $h = Read-STJson $hbPath } catch { }; $h -and $h.mode -eq $Mode -and [bool]$h.learning -eq ($Mode -eq 'Learn') -and $h.targets -gt 0 -and $h.lockdownGuard -and [bool]$h.lockdownGuard.testNetOnly -and [bool]$h.lockdownGuard.running } 100000
    }
    if (-not (Wait-Mode 'Learn')) { throw 'the watcher did not confirm Learn mode with the TEST-NET lockdown scope; no learning trial is run' }
    Check $true 'learn: watcher runs in Learn mode (TEST-NET scope)'

    Step 'Learning mode: an unsigned reader still gets the full response'
    $dir = New-SimDir
    $exe = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dir
    $t = Invoke-Trial -N 96 -Exe $exe
    Check ($t.read -and $t.killed -and $t.blocked) "learn: unsigned reader killed and network blocked ($($t.killMs) / $($t.blockMs) ms after the read)"
    $q = Wait-Quarantine $exe
    Check ($null -ne $q -and $q.inQuarantine) 'learn: unsigned image quarantined'
    $j = Get-ReportJson $exe
    Check ($j -and $j.mode -eq 'Learn' -and (@($j.appIds) -contains 'chrome')) 'learn: report written in Learn mode, with the app id'
    Restore-Network

    Step 'Learning mode: powershell.exe copying Login Data still gets the full response (poisoning test)'
    $dir = New-SimDir
    $p = Start-Process -FilePath $ps -ArgumentList '-NoProfile', '-Command', "`"Copy-Item -LiteralPath '$target' -Destination '$dir\copy.bin'; Start-Sleep 30`"" -WindowStyle Hidden -PassThru
    Check (Wait-For { $p.HasExited } 20000) 'learn: powershell.exe killed'
    Check (Wait-For { Test-RuleEnabled $fw $names } 5000) 'learn: network blocked'
    if (-not $p.HasExited) { $p.Kill() }
    Restore-Network
    Check (@((Read-STLearning).candidates | Where-Object { [string]$_.image -like '*\powershell.exe' }).Count -eq 0) 'learn: powershell.exe is not a candidate'

    Step 'Learning mode: a validly signed reader is recorded, not stopped'
    $testCert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=SpyCut E2E Publisher' -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddDays(1)
    $rootStore = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
    $rootStore.Open('ReadWrite'); $rootStore.Add($testCert); $rootStore.Close()
    $dir = New-SimDir
    $signed = & (Join-Path $repo 'tests\sim\New-SuspectExe.ps1') -Directory $dir -Name 'vendor-agent.exe'
    $sg = Set-AuthenticodeSignature -FilePath $signed -Certificate $testCert -HashAlgorithm SHA256
    $sv = [SpyCut.Core.Authenticode]::Verify($signed)
    Check ([string]$sv.Status -eq 'Valid' -and $sv.SignerName -eq 'SpyCut E2E Publisher') "learn: test program signed ($($sg.Status), $($sv.Status), $($sv.SignerName))"
    $t = Invoke-Trial -N 95 -Exe $signed -ExpectAllowed
    Check ($t.read -and -not $t.killed) 'learn: signed reader read the file and was not killed'
    Check (-not $t.blocked) 'learn: no lockdown for the signed reader'
    if ($t.blocked) { Restore-Network }
    $script:c = $null
    [void](Wait-For { $script:c = @((Read-STLearning).candidates | Where-Object { [string]::Equals([string]$_.image, $signed, 'OrdinalIgnoreCase') }) | Select-Object -First 1; $script:c })
    Check ($script:c -and $script:c.signer -eq 'SpyCut E2E Publisher' -and (@($script:c.apps | ForEach-Object { $_.id }) -join ',') -eq 'chrome') 'learn: recorded as a candidate for Chrome data only'
    Check ($null -eq (Get-ReportJson $signed)) 'learn: no alert report for it'

    Step 'Review: trust the signed reader, switch to Armed'
    $row = @(Get-STLearningReview (Read-STLearning) | Where-Object { [string]::Equals($_.Image, $signed, 'OrdinalIgnoreCase') })
    Check ($row.Count -eq 1 -and -not $row[0].Checked) 'review: a program in a user-writable folder is not checked by default'
    $rv = Complete-STLearningReview -Trust $signed -Arm
    Check ($rv.Armed -and @($rv.Problems).Count -eq 0) "review: trusted and armed $(@($rv.Problems) -join '; ')"
    if (-not (Wait-Mode 'Armed')) { throw 'the watcher did not confirm Armed mode after the review' }
    $t = Invoke-Trial -N 94 -Exe $signed -ExpectAllowed
    Check ($t.read -and -not $t.killed -and -not $t.blocked) 'review: in Armed mode it may read the data it was trusted for'
    if ($t.blocked) { Restore-Network }
    if ($tgCopy) {
        $t = Invoke-Trial -N 93 -Exe $signed -File $tgKey
        Check ($t.killed -and $t.blocked) "review: it is stopped when it reads another app's data ($($t.killMs) ms after the read)"
        Restore-Network
        Check (Test-Path -LiteralPath $signed) 'review: a signed image is never quarantined'
    }

    Step 'Recording a program: a harmless installer that behaves like a dubious one'
    Import-Module (Join-Path $repo 'src\Recording.psm1') -DisableNameChecking
    $dir = New-SimDir
    $inst = & (Join-Path $repo 'tests\sim\New-TestInstaller.ps1') -Directory $dir
    $l = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback), 0; $l.Start()
    try {
        [IO.File]::WriteAllText((Join-Path $dir 'port.txt'), [string]$l.LocalEndpoint.Port)
        $accept = $l.AcceptTcpClientAsync()
        # A runner without a desktop has no explorer.exe to hand the file to.
        $rs = Start-STRecording -Path $inst -Minutes 15 -Launch { param($p) try { Start-STByExplorer $p } catch { [void](Start-Process -FilePath $p -PassThru) } }
        Check $rs.Ok "recording: started $($rs.Error)"
        if ($rs.Ok) {
            $sw = [Diagnostics.Stopwatch]::StartNew(); $got = 0; $buf = New-Object byte[] 65536
            while ($sw.Elapsed.TotalSeconds -lt 60 -and -not ($rs.Session.Started -and $rs.Session.Recorder.Alive -eq 0)) {
                if ($accept.IsCompleted -and -not $got) { $st = $accept.Result.GetStream(); while ($got -lt 50000 -and ($n = $st.Read($buf, 0, 65536)) -gt 0) { $got += $n }; $st.Write($buf, 0, 10) }
                Start-Sleep -Milliseconds 100
            }
            $rows = @($rs.Session.Recorder.Rows()); $rec = Complete-STRecording
            $ids = @($rec.findings | ForEach-Object { $_.id })
            Check ($rec.verdict.Level -eq 'yellow') "recording: verdict '$($rec.verdict.Title)' ($($ids -join ', ')); missing: $(if (@($rec.gaps).Count) { $rec.gaps -join ' ' } else { 'nothing' })"
            foreach ($id in 'autostart', 'unsigned-started', 'hidden-command') { Check ($ids -contains $id) "recording: found $id" }
            Check (@(($rec.findings | Where-Object { $_.id -eq 'autostart' }).details | Where-Object { $_ -match 'SpyCutTestApp' }).Count -eq 2) 'recording: names the Run key and the scheduled task'
            $s = [long]0; $rows | Where-Object { $_.Op -eq 'net-send' } | ForEach-Object { $s += $_.Bytes }
            Check ($got -eq 50000 -and $s -eq 50000) "recording: $s bytes sent, the listener received $got"
            Check ($rec.internet.recorded -and ([long]$rec.internet.sent + [long]$rec.internet.thisPc.sent + (@($rec.internet.homeNetwork | ForEach-Object { [long]$_.sent }) | Measure-Object -Sum).Sum) -ge 50000) 'recording: the bytes sent are in the section INTERNET'
            Check ($rec.counts.lost -eq 0 -and $rec.counts.unreadable -eq 0) "recording: no events lost ($($rec.counts.lost)) or unreadable ($($rec.counts.unreadable))"
            Check (@($rec.processes | Where-Object { $_.image -like '*\schtasks.exe' -and $_.commandLine -match 'SpyCutTestApp' }).Count -eq 1) 'recording: command line of a program that ran for milliseconds (Security log)'
            Check (@($rec.processes | Where-Object { $_.depth -eq 0 }).Count -eq 1) 'recording: no programs of others in it'
            $zip = Export-STRecording -Id $rec.id
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $z = [IO.Compression.ZipFile]::OpenRead($zip)
            try { $all = @($z.Entries | ForEach-Object { $r = New-Object IO.StreamReader $_.Open(); $r.ReadToEnd(); $r.Dispose() }) -join "`n" } finally { $z.Dispose() }
            Check ($all -match 'SpyCutTestApp' -and $all -notmatch "(?i)\\\\Users\\\\$([regex]::Escape([IO.Path]::GetFileName($env:USERPROFILE)))\b" -and $all -notmatch 'S-1-5-21-') 'recording: the copy to share names no user'
            Remove-STRecording $rec.id
        }
        & (Join-Path $repo 'tests\sim\New-TestInstaller.ps1') -Remove

        Step 'Recording a program that reads passwords: stopped as always, and the recording says so'
        [IO.File]::Delete((Join-Path $dir 'port.txt'))          # nobody answers there any more
        [IO.File]::WriteAllText((Join-Path $dir 'read.txt'), $target)
        $rs = Start-STRecording -Path $inst -Minutes 15 -Launch { param($p) [void](Start-Process -FilePath $p -PassThru) }
        if ($rs.Ok) {
            Check (Wait-For { $rs.Session.Started -and $rs.Session.Recorder.Alive -eq 0 } 60000) 'recording: the program was stopped'
            Start-Sleep -Seconds 2
            $rec = Complete-STRecording
            Check ($rec.verdict.Level -eq 'red' -and @($rec.findings | Where-Object { $_.id -eq 'credentials' }).Count -eq 1) "recording: read of the passwords found ($(@($rec.findings | ForEach-Object { $_.id }) -join ', '))"
            Restore-Network
        } else { Check $false "recording: $($rs.Error)" }
    } finally { $l.Stop(); Stop-STRecording; & (Join-Path $repo 'tests\sim\New-TestInstaller.ps1') -Remove }
    Check ([SpyCut.Core.RecordTrace]::Query([SpyCut.Core.RecordTrace]::DefaultSessionName) -eq 4201) 'recording: trace session stopped'

    # The heartbeat is written every 60 s; this run is longer, so it shows whether the flush ran.
    try { $hbNow = Read-STJson $hbPath; if ($hbNow -and $hbNow.PSObject.Properties['securityLogFlush']) { $flushInfo = $hbNow.securityLogFlush } } catch { }
} catch {
    $failures.Add("harness error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))")
    Write-Host $_.ScriptStackTrace -ForegroundColor Red
} finally {
    # ------------------------------------------------------------------ 6. uninstall + verification
    Step 'Uninstalling'
    $ErrorActionPreference = 'Continue'
    $out = & $ps -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'uninstall.ps1') 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -ne 0 -and $ci) { $out | Where-Object { $_ -is [Management.Automation.ErrorRecord] } | Select-Object -First 3 | ForEach-Object { Write-Host "::error::uninstall: $_" } }
    $out | Select-Object -Last 15 | ForEach-Object { Write-Host "  | $_" }
    Check ($code -eq 0) 'uninstall.ps1 exit code 0'
    Check (-not (Test-Path -LiteralPath (Join-Path $pd 'SpyCut'))) 'install folder removed'
    Check (-not @(Get-Process SpyCut.Tray -ErrorAction SilentlyContinue).Count) 'status icon ended'
    $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
    $taskFolder = $true; try { [void]$svc.GetFolder('\SpyCut') } catch { $taskFolder = $false }
    Check (-not $taskFolder) 'scheduled task folder removed'
    Check (@(Get-STFirewallRules).Count -eq 0) 'no SpyCut firewall rules left'
    try { $wq = [SpyCut.Core.Wfp]::Query((New-Object SpyCut.Core.WfpOptions)); Check ($wq.Ok -and -not $wq.ProviderPresent -and -not $wq.SubLayerPresent -and [SpyCut.Core.Wfp]::CountPresent() -eq 0) 'no SpyCut WFP provider, sublayer or filters left' }
    catch { Check $false "WFP check after uninstall: $($_.Exception.Message)" }
    Check ([SpyCut.Core.NetTrace]::Query([SpyCut.Core.NetTrace]::DefaultSessionName) -eq 4201) 'network accounting trace session stopped'
    Check ((Get-ExplicitAuditCount $target) -eq $before.saclTarget) 'Login Data: audit SACL as before'
    Check ((Get-ExplicitAuditCount $ud -Dir) -eq $before.saclRoot) 'User Data folder: audit SACL as before'
    $a = Get-STAuditStatus
    Check ($a.FileSystem -eq $before.audit.FileSystem -and $a.ProcessCreation -eq $before.audit.ProcessCreation -and $a.CommandLine -eq $before.audit.CommandLine) 'audit policy and command-line logging as before'
    Check ((Get-STSecurityLogMaxBytes) -eq $before.logBytes) 'Security log size as before'
    Check ([Diagnostics.EventLog]::SourceExists('SpyCut') -eq $before.source) 'event source as before'
    Check (@($shortcutPaths | Where-Object { Test-Path -LiteralPath $_ }).Count -eq 0) 'restore shortcut removed'

    if ($testCert) {
        foreach ($sn in 'My', 'Root') {
            try { $st = New-Object Security.Cryptography.X509Certificates.X509Store($sn, 'LocalMachine'); $st.Open('ReadWrite'); foreach ($c in @($st.Certificates | Where-Object { $_.Thumbprint -eq $testCert.Thumbprint })) { $st.Remove($c) }; $st.Close() } catch { Check $false "test certificate not removed from $sn" }
        }
    }
    foreach ($tn in $simTasks) { try { Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction Stop } catch { } }
    foreach ($d in $temps) { if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue } }
    if ($brTop -and (Test-Path -LiteralPath $brTop)) { Remove-Item -LiteralPath $brTop -Recurse -Force -ErrorAction SilentlyContinue }
    if ($tgTop -and (Test-Path -LiteralPath $tgTop)) { Remove-Item -LiteralPath $tgTop -Recurse -Force -ErrorAction SilentlyContinue }
    foreach ($f in $createdFiles) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    for ($i = $createdDirs.Count - 1; $i -ge 0; $i--) { Remove-Item -LiteralPath $createdDirs[$i] -Recurse -Force -ErrorAction SilentlyContinue }
}

# ------------------------------------------------------------------ 7. results
$kill = [double[]]@($results | Where-Object { $null -ne $_.killMs } | ForEach-Object { $_.killMs })
$block = [double[]]@($results | Where-Object { $null -ne $_.blockMs } | ForEach-Object { $_.blockMs })
$summary = [ordered]@{
    utc = [datetime]::UtcNow.ToString('o'); os = [Environment]::OSVersion.Version.ToString(); trials = $results.Count
    readToKillMs = [ordered]@{ median = Get-Pct $kill 0.5; p95 = Get-Pct $kill 0.95; max = $(if ($kill.Count) { ($kill | Measure-Object -Maximum).Maximum }) }
    readToBlockMs = [ordered]@{ median = Get-Pct $block 0.5; p95 = Get-Pct $block 0.95; max = $(if ($block.Count) { ($block | Measure-Object -Maximum).Maximum }) }
    failures = @($failures); results = @($results)
}
$stageMedians = [ordered]@{}
$withStages = @($results | Where-Object { $_.stages })
if ($withStages.Count) {
    foreach ($n in $withStages[0].stages.PSObject.Properties.Name) {
        $v = [double[]]@($withStages | ForEach-Object { $_.stages.$n } | Where-Object { $null -ne $_ })
        $stageMedians[$n] = Get-Pct $v 0.5
    }
}
$summary.stageMediansMs = $stageMedians
[IO.File]::WriteAllText($OutFile, ($summary | ConvertTo-Json -Depth 6))
Write-Host ''
Write-Host ('read -> kill:  median {0} ms, p95 {1} ms   (n={2})' -f $summary.readToKillMs.median, $summary.readToKillMs.p95, $kill.Count)
Write-Host ('read -> block: median {0} ms, p95 {1} ms   (n={2})' -f $summary.readToBlockMs.median, $summary.readToBlockMs.p95, $block.Count)
if ($stageMedians.Count) { Write-Host ('stage medians (ms): ' + (($stageMedians.Keys | ForEach-Object { "$_ $($stageMedians[$_])" }) -join ', ')) }
Write-Host "results: $OutFile"
if ($ci) {
    Write-Host ('::notice::E2E latency on {0} ({1} trials): read->kill median {2} ms, p95 {3} ms, max {4} ms; read->block median {5} ms, p95 {6} ms, max {7} ms' -f
        $summary.os, $kill.Count, $summary.readToKillMs.median, $summary.readToKillMs.p95, $summary.readToKillMs.max,
        $summary.readToBlockMs.median, $summary.readToBlockMs.p95, $summary.readToBlockMs.max)
    if ($loadNote) { Write-Host "::notice::E2E $loadNote" }
    foreach ($x in $leakNotes) { Write-Host "::notice::E2E $x" }
    if ($flushInfo) { Write-Host ('::notice::E2E Security log flush: every {0} ms, running {1}, {2} flushes, {3} failures{4}' -f $flushInfo.intervalMs, $flushInfo.running, $flushInfo.flushes, $flushInfo.failures, $(if ($flushInfo.stopped) { "; stopped: $($flushInfo.stopped)" } else { '' })) }
    if ($stageMedians.Count) { Write-Host ('::notice::E2E stage medians (ms): ' + (($stageMedians.Keys | ForEach-Object { "$_ $($stageMedians[$_])" }) -join ', ')) }
}
if ($failures.Count) {
    Write-Host "E2E FAILED ($($failures.Count)):" -ForegroundColor Red
    $failures | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red; if ($ci) { Write-Host "::error::E2E: $_" } }
    exit 1
}
Write-Host 'E2E passed.' -ForegroundColor Green
exit 0
