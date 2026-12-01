<#
.SYNOPSIS
    Installs StealerTrap (milestone 2: discovery, audit SACLs, watcher and watchdog, report-only).

.DESCRIPTION
    Run from an elevated Windows PowerShell 5.1 prompt in the repository folder. It:
      * creates %ProgramData%\StealerTrap (SYSTEM + Administrators only) and copies the code there
      * compiles the C# core once (StealerTrap.Core.dll) and records its SHA-256
      * discovers apps for every user profile and verifies their executables' signatures
      * turns on File System success auditing and adds audit SACLs to the discovered files
      * offers to enlarge the Security log (only with your consent; restored on uninstall)
      * registers three SYSTEM tasks (Watcher, Watchdog, Rediscover) and starts the watcher
    Milestone 2 only REPORTS: no process is killed and the network is never blocked.
    Everything is undone by uninstall.ps1.

.PARAMETER Mode
    Test  = detect and report only (no kill, no network lockdown). Default until v1.0.
    Armed = full response (kill + lockdown arrive in milestone 3; until then Armed also only reports).
.PARAMETER DryRun
    Discovery + summary only; writes nothing and needs no elevation. Without elevation only the
    current user is scanned (other users' registry hives cannot be loaded).
.PARAMETER AcceptReaders
    Ids of detected third-party readers (antivirus/backup/sync) to whitelist without asking.
.PARAMETER SecurityLogSizeMB
    Security log maximum size to set. 0 (default) = ask if the current size is below 128 MB;
    -1 = never change it.
.PARAMETER NonInteractive
    Never prompt: third-party readers only via -AcceptReaders, Security log only via -SecurityLogSizeMB.
.PARAMETER SearchBudgetSec
    Time budget for the bounded search for portable apps (default 20 s).
#>
[CmdletBinding()]
param(
    [ValidateSet('Test', 'Armed')][string]$Mode = 'Test',
    [switch]$DryRun,
    [string[]]$AcceptReaders = @(),
    [ValidateRange(-1, 4096)][int]$SecurityLogSizeMB = 0,
    [switch]$NonInteractive,
    [ValidateRange(0, 300)][int]$SearchBudgetSec = 20
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Run this with Windows PowerShell 5.1 (powershell.exe), not PowerShell 7.'
}
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    throw 'Run this from 64-bit Windows PowerShell (not the x86 one).'
}

$repo = $PSScriptRoot
foreach ($m in 'Common', 'Discovery', 'Setup', 'Arming', 'Engine') {
    Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking
}

$admin = Test-STAdmin
if (-not $DryRun -and -not $admin) { throw 'Installation needs an elevated prompt (Run as administrator). Use -DryRun to only see what would be monitored.' }

function Write-Step([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }

if ($DryRun) {
    Write-Step 'Dry run: discovery only, nothing is written.'
    Import-STCore
    $cache = @{}
    $cfg = Invoke-STDiscoveryPass -SigCache $cache -CurrentUserOnly:(-not $admin) -SearchBudgetSec $SearchBudgetSec -Mode $Mode
    if (-not $admin) { Write-Host 'Not elevated: only the current user was scanned.' -ForegroundColor Yellow }
    Write-Host (Format-STDiscoverySummary $cfg.discovery)
    $n = (Get-STDesiredTargets $cfg).Count
    Write-Host "A real install would arm $n audit target(s)." -ForegroundColor Green
    foreach ($av in $cfg.unknownAntivirus) { Write-Host "Warning: antivirus '$av' is not in the catalog; its scans may raise alerts." -ForegroundColor Yellow }
    return
}

$paths = Get-STPaths

# ---------------------------------------------------------------- stop a running copy before replacing files
if (Get-STTask 'Watcher') {
    Write-Step 'Stopping the running watcher (upgrade / reinstall)'
    Stop-STTask 'Watcher'
    for ($i = 0; $i -lt 20 -and (Get-STTask 'Watcher').State -eq 4; $i++) { Start-Sleep -Milliseconds 250 }
}

# ---------------------------------------------------------------- install folder
Write-Step "Preparing $($paths.Root) (SYSTEM and Administrators only)"
Set-STProtectedAcl -Path $paths.Root
foreach ($d in $paths.App, $paths.Data, $paths.Logs, $paths.Reports) {
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}
if (-not (Test-STProtectedAcl -Path $paths.Root)) { throw "Could not lock down $($paths.Root)." }
Enable-STFileLog
Write-STLog INFO "install started (version $(Get-STVersion), mode $Mode)"

Write-Step 'Copying code'
Copy-STAppFiles -RepoRoot $repo -AppDir $paths.App

Write-Step 'Compiling the C# core once (StealerTrap.Core.dll)'
$core = [ordered]@{ dll = $paths.CoreDll; sha256 = $null; loadMode = 'dll'; note = $null }
try {
    $core.sha256 = New-STCoreAssembly -OutputAssembly $paths.CoreDll -SourceDir (Join-Path $paths.App 'src\Core')
    # Load it in a child process: proves the DLL is loadable (e.g. not blocked by Smart App Control)
    # without pinning this session to it.
    $ps = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
    $probe = & $ps -NoProfile -NonInteractive -Command "[void][Reflection.Assembly]::LoadFrom('$($paths.CoreDll -replace "'", "''")'); [StealerTrap.Core.Pump].FullName" 2>&1
    if ("$probe" -notmatch 'StealerTrap\.Core\.Pump') { throw "the compiled DLL could not be loaded: $probe" }
} catch {
    Write-STLog WARN "core DLL not usable, falling back to in-memory compile: $_"
    Write-Host "Warning: the compiled core is not usable ($($_.Exception.Message)); the watcher will compile in memory at start." -ForegroundColor Yellow
    $core.loadMode = 'inmemory'; $core.note = $_.Exception.Message
}
Import-STCore      # in-memory copy for this installer session

# ---------------------------------------------------------------- discovery
Write-Step 'Discovering apps for every user profile (this verifies signatures, may take a minute)'
$previous = Read-STJson $paths.Config
$cache = Import-STSigCache -Path $paths.SigCache
$cfg = Invoke-STDiscoveryPass -Previous $previous -SigCache $cache -SearchBudgetSec $SearchBudgetSec -Mode $Mode
$cfg.mode = $Mode
$cfg.core = [pscustomobject]$core

$accepted = @($cfg.whitelist.acceptedReaders)
foreach ($r in @($cfg.discovery.readers | Where-Object { $_.source -eq 'thirdParty' -and -not $_.accepted })) {
    $yes = $AcceptReaders -contains $r.id
    if (-not $yes -and -not $NonInteractive) {
        $ans = Read-Host "Detected $($r.kind) '$($r.name)'. It may scan browser/messenger files. Whitelist it (path + signature)? [y/N]"
        $yes = $ans -match '^(y|yes|j|ja)$'
    }
    if ($yes) { $r.accepted = $true; $accepted += $r.id }
}
$cfg.whitelist.acceptedReaders = @($accepted | Select-Object -Unique)
$cfg | Add-Member -NotePropertyName installedUtc -NotePropertyValue $(if ($previous -and $previous.PSObject.Properties['installedUtc']) { $previous.installedUtc } else { [datetime]::UtcNow.ToString('o') })

# ---------------------------------------------------------------- arming
$armResult = Invoke-STLocked {
    Save-STJson -InputObject $cfg -Path $paths.Config
    Export-STSigCache -Cache $cache -Path $paths.SigCache

    $state = Read-STJson $paths.State
    if (-not $state) { $state = [pscustomobject]@{ schemaVersion = 1; armed = @(); saclLosses = [pscustomobject]@{} } }

    Write-Step 'Turning on File System success auditing'
    $ap = Enable-STAuditPolicy
    # Keep the ORIGINAL values from the first install, so uninstall restores what the user had.
    if (-not ($state.PSObject.Properties['auditPolicy'] -and $state.auditPolicy)) { $state | Add-Member -NotePropertyName auditPolicy -NotePropertyValue $ap -Force }

    Write-Step 'Security log size'
    $cur = Get-STSecurityLogMaxBytes
    $want = 0L
    if ($SecurityLogSizeMB -gt 0) { $want = [int64]$SecurityLogSizeMB * 1MB }
    elseif ($SecurityLogSizeMB -eq 0 -and $cur -lt 128MB -and -not $NonInteractive) {
        Write-Host ("  The Security log is {0} MB. Auditing file reads adds events; at this size older audit history is overwritten quickly." -f [math]::Round($cur / 1MB))
        $ans = Read-Host '  Raise it to 256 MB? (restored on uninstall) [Y/n]'
        if ($ans -notmatch '^(n|no|nein)$') { $want = 256MB }
    }
    if ($want -gt $cur) {
        Set-STSecurityLogMaxBytes $want
        if (-not ($state.PSObject.Properties['securityLog'] -and $state.securityLog)) {
            $state | Add-Member -NotePropertyName securityLog -NotePropertyValue ([pscustomobject]@{ previousBytes = $cur; setBytes = $want }) -Force
        } else { $state.securityLog.setBytes = $want }
        Write-Host ("  Security log: {0} MB -> {1} MB" -f [math]::Round($cur / 1MB), [math]::Round($want / 1MB))
    } else { Write-Host ("  Security log stays at {0} MB." -f [math]::Round($cur / 1MB)) }

    Write-Step 'Adding audit SACLs to the discovered files and folders'
    $losses = @{}
    $r = Sync-STSacls -Config $cfg -Armed @($state.armed) -Losses $losses
    $state.armed = $r.Armed
    $state | Add-Member -NotePropertyName installedUtc -NotePropertyValue $cfg.installedUtc -Force
    Save-STJson -InputObject $state -Path $paths.State
    $r.Stats
}
$s = $armResult
Write-Host ("  armed {0} new, {1} already in place, {2} failed, {3} removed (no longer discovered)" -f $s.armed, $s.already, $s.failed, $s.removed)
foreach ($e in @($s.errors | Select-Object -First 10)) { Write-Host "  could not arm: $e" -ForegroundColor Yellow }
Write-STLog INFO ("install: SACLs armed={0} already={1} failed={2}" -f $s.armed, $s.already, $s.failed)

# ---------------------------------------------------------------- tasks
Write-Step 'Registering scheduled tasks (Watcher, Watchdog, Rediscover) and starting the watcher'
Register-STTasks -AppDir $paths.App
Start-STTask 'Watcher'
$hbPath = Get-STHeartbeatPath
$ok = $false
for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Milliseconds 500
    $hb = Read-STJson $hbPath
    if ($hb -and ([datetime]::UtcNow - [datetime]::Parse($hb.startedUtc, $null, 'RoundtripKind')).TotalSeconds -lt 120 -and $hb.pid) { $ok = $true; break }
}

Write-Host (Format-STDiscoverySummary $cfg.discovery)
foreach ($av in $cfg.unknownAntivirus) { Write-Host "Warning: antivirus '$av' is not in the catalog; its scans may raise alerts." -ForegroundColor Yellow }
Write-Host ''
if ($ok) {
    Write-Host ("Watcher running (PID {0}): {1} target(s), {2} trusted principal(s), {3} cached signature(s)." -f $hb.pid, $hb.targets, $hb.principals, $hb.sigCache) -ForegroundColor Green
} else {
    Write-Host 'The watcher did not report a heartbeat within 30 s. Check status.ps1 and the log in %ProgramData%\StealerTrap\logs.' -ForegroundColor Yellow
}
Write-Host "Mode: $Mode. Milestone 2 only REPORTS (reports in $($paths.Reports)); nothing is killed or blocked." -ForegroundColor Green
Write-Host 'Try it: powershell -File tests\sim\sim-copy-login-data.ps1   then   powershell -File status.ps1' -ForegroundColor Green
Write-Host ''
Write-Host 'EMERGENCY (false positive, no Restore shortcut): double-click emergency-restore.cmd in this folder,' -ForegroundColor Yellow
Write-Host "or from an elevated prompt: powershell -ExecutionPolicy Bypass -File `"$(Join-Path $paths.App 'emergency-restore.ps1')`"" -ForegroundColor Yellow
Write-Host '(no files at all: netsh advfirewall firewall set rule group="StealerTrap" new enable=no)' -ForegroundColor Yellow
