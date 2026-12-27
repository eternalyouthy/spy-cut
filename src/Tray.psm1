#Requires -Version 5.1
<#
    SpyCut - the icon next to the clock (D68): what it shows, and that it is there.

    The watcher writes %ProgramData%\SpyCut\status.json for it: a light, a title, a sentence. Everybody on this PC may
    read that file, so it names no program, file or user. The icon program itself is src\Tray\Tray.cs.
#>
Set-StrictMode -Version 2.0
foreach ($m in 'Common', 'Lockdown', 'Learning', 'SelfDefense', 'Restore') { Import-Module (Join-Path $PSScriptRoot "$m.psm1") -DisableNameChecking }

function Get-Prop($o, [string]$n, $d = $null) { if ($null -ne $o -and $o -isnot [string] -and $o.PSObject.Properties[$n]) { return $o.$n }; return $d }

function Get-STTrayExe { return (Join-Path (Get-STPaths).App 'bin\SpyCut.Tray.exe') }
function Get-STTrayStatusPath { return (Get-STPaths).TrayStatus }
function Get-STSeenPath { return (Join-Path (Get-STPaths).Data 'seen.json') }

function New-STTrayExe {
    <# Compiles the icon program and starts it once for a check. Returns $null, or why there is no icon. #>
    param([Parameter(Mandatory)][string]$SourceDir, [string]$Exe = (Get-STTrayExe), [string]$Icon = (Get-STPaths).Icon)
    try {
        $dir = Split-Path -Parent $Exe
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        if ([IO.File]::Exists($Exe)) { [IO.File]::Delete($Exe) }
        $ps = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
        $out = Invoke-STWithClosedTemp { & $ps -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $SourceDir 'Build-Tray.ps1') -Source (Join-Path $SourceDir 'Tray\Tray.cs') -OutputAssembly $Exe -Icon $Icon 2>&1 }
        if ($LASTEXITCODE -ne 0 -or -not [IO.File]::Exists($Exe)) { return "not compiled: $out" }
        $i = New-Object Diagnostics.ProcessStartInfo $Exe, '--check'
        $i.UseShellExecute = $false
        $p = [Diagnostics.Process]::Start($i)
        if (-not $p.WaitForExit(15000)) { $p.Kill(); $why = 'it did not end' } elseif ($p.ExitCode -ne 0) { $why = "exit code $($p.ExitCode)" } else { return $null }
    } catch { $why = $_.Exception.Message }
    # Smart App Control may block an unsigned program: then there is no icon, and nothing tries to start one.
    try { [IO.File]::Delete($Exe) } catch { }
    return "Windows did not let it run ($why)"
}

function Stop-STTray {
    <# Install and uninstall: ends the icon in every session (only the program in our own folder). Returns how many. #>
    $exe = Get-STTrayExe; $n = 0
    foreach ($p in @(Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($exe)) -ErrorAction SilentlyContinue)) {
        $path = $null; try { $path = $p.Path } catch { }
        if ($path -and [string]::Equals($path, $exe, [StringComparison]::OrdinalIgnoreCase)) { try { $p.Kill(); [void]$p.WaitForExit(5000); $n++ } catch { } }
    }
    return $n
}

function Clear-STTrayPromotion {
    <# Takes back the "always show" switch that versions before 1.2.2 set for the icon. -Settings: an open NotifyIconSettings key. Returns how many. #>
    param([Parameter(Mandatory)][Microsoft.Win32.RegistryKey]$Settings, [string]$Exe = (Get-STTrayExe))
    $n = 0
    foreach ($name in $Settings.GetSubKeyNames()) {
        $k = $Settings.OpenSubKey($name); if (-not $k) { continue }
        $mine = [string]::Equals([string]$k.GetValue('ExecutablePath'), $Exe, [StringComparison]::OrdinalIgnoreCase) -and $null -ne $k.GetValue('IsPromoted'); $k.Close()
        if ($mine) { $k = $Settings.OpenSubKey($name, $true); $k.DeleteValue('IsPromoted', $false); $k.Close(); $n++ }
    }
    return $n
}

function Test-STIconWasForced([string]$Version) {
    <# Up to 1.2.1 the icon pulled itself out from behind the arrow again and again (D74). Later the switch is the user's own. #>
    $v = $null
    return [version]::TryParse(($Version -replace '\s.*$'), [ref]$v) -and $v -ge [version]'1.1' -and $v -lt [version]'1.2.2'
}

function Remove-STTraySettings {
    <# Uninstall, and once when updating from a version that set it: the switch above, in the account of every user of this PC. #>
    foreach ($u in @(Get-STUserProfiles)) {
        [void](Invoke-STWithUserHive -User $u -Action { param($hive)
            $all = [Microsoft.Win32.Registry]::Users.OpenSubKey("$hive\Control Panel\NotifyIconSettings", $true)
            if ($all) { try { Clear-STTrayPromotion -Settings $all } finally { $all.Close() } } })
    }
}

function Set-STAlertsSeen {
    <# The user has the window in front of them: alerts up to -Utc (when what it shows was read) no longer turn the icon red. #>
    param([datetime]$Utc = [datetime]::UtcNow)
    try { Save-STJson -InputObject ([pscustomobject]@{ utc = $Utc.ToUniversalTime().ToString('o') }) -Path (Get-STSeenPath) } catch { Write-STLog WARN "seen.json not written: $_" }
}

function Get-STTrayStatus {
    <# What the icon should show. Pure: everything it depends on is passed in. The most urgent thing wins. #>
    param([string]$Mode, [bool]$LockActive, $AlertUtc, $SeenUtc, $Sensors, $Learning, [string]$Theme = 'Dark')
    $r = { param($l, $t, $x) [pscustomobject][ordered]@{ light = $l; title = $t; text = $x; mode = $Mode; theme = $Theme } }
    if ($LockActive) { return (& $r 'red' 'Network is off' 'SpyCut stopped a suspicious program and cut the network. Click to see what happened and to turn it back on.') }
    if ($AlertUtc -and (-not $SeenUtc -or $AlertUtc -gt $SeenUtc)) { return (& $r 'red' 'New alert' 'Something suspicious happened. Click to read what it was.') }
    if ($Sensors -and [string]$Sensors.Level -eq 'failed') { return (& $r 'red' 'SpyCut cannot see everything' ([string]$Sensors.Text)) }
    if ($Mode -eq 'Test') { return (& $r 'yellow' 'Test mode' 'SpyCut only reports. It stops nothing.') }
    if ($Learning -and $Learning.Due) { return (& $r 'yellow' 'Learning is finished' "Click to look through the programs it found.$(if (Get-Prop $Learning 'ArmUtc') { " Full protection comes on by itself on $(Format-STArmTime $Learning.ArmUtc)." })") }
    if ($Sensors -and [string]$Sensors.Level -ne 'ok') { return (& $r 'yellow' 'SpyCut is checking itself' ([string]$Sensors.Text)) }
    $x = if ($Sensors) { [string]$Sensors.Text } else { '' }
    if ($Mode -eq 'Learn') { return (& $r 'green' "Learning, day $([int][math]::Floor([double]$Learning.Days) + 1)" $x) }
    return (& $r 'green' 'Protection is on' $x)
}

function Get-STNewestAlertUtc {
    <# The newest report that is not of low severity, or $null. Read again only if there is a new report. #>
    $dir = (Get-STPaths).Reports
    $top = if ([IO.Directory]::Exists($dir)) { Get-STNewestReportFile $dir } else { $null }
    if ($top -ne $script:TopReport) {
        # Notes of low severity must not push a serious alert out of sight: look further back only if there are that many.
        foreach ($max in 20, 500) { $h = @(Get-STAlertHistory -Max $max); $a = @($h | Where-Object { $_.severity -in 'high', 'tamper' } | Select-Object -First 1); if ($a.Count -or $h.Count -lt $max) { break } }
        $script:NewestAlert = if ($a.Count) { (New-Object IO.FileInfo ([IO.Path]::Combine($dir, "$($a[0].id).txt"))).CreationTimeUtc } else { $null }
        $script:TopReport = $top
    }
    return $script:NewestAlert
}
$script:TopReport = ''; $script:NewestAlert = $null; $script:TrayText = ''; $script:TrayWritten = [datetime]::MinValue; $script:TrayError = ''

function Update-STTrayStatus {
    <# Writes status.json if something changed, and once a minute as a sign of life. Returns $true if written. #>
    param([Parameter(Mandatory)][string]$Mode, [switch]$Force)
    $p = Get-STPaths
    $state = $null; try { $state = Read-STJson $p.State } catch { }
    $seen = $null; try { $s = Read-STJson (Get-STSeenPath); if ($s) { $seen = ([datetime]::Parse([string]$s.utc, $null, 'RoundtripKind')).ToUniversalTime() } } catch { }
    $theme = 'Dark'; try { if ([string](Get-Prop (Read-STJson (Join-Path $p.Data 'window.json')) 'theme') -eq 'Light') { $theme = 'Light' } } catch { }
    $learn = $null; if ($Mode -eq 'Learn') { try { $l = Read-STLearning; if ($l) { $learn = Get-STLearningProgress $l } } catch { } }
    if ($Mode -eq 'Learn' -and -not $learn) { $learn = [pscustomobject]@{ Due = $false; Days = 0 } }
    $o = Get-STTrayStatus -Mode $Mode -LockActive (Test-STLockdownActive $state) -AlertUtc (Get-STNewestAlertUtc) -SeenUtc $seen -Sensors (Read-STSensorStatus) -Learning $learn -Theme $theme
    $t = "$($o.light)|$($o.title)|$($o.text)|$($o.theme)"
    $now = [datetime]::UtcNow
    if (-not $Force -and $t -eq $script:TrayText -and ($now - $script:TrayWritten).TotalSeconds -lt 60) { return $false }
    $o | Add-Member -NotePropertyName utc -NotePropertyValue $now.ToString('o')
    Save-STJson -InputObject $o -Path (Get-STTrayStatusPath)
    $script:TrayText = $t; $script:TrayWritten = $now
    return $true
}

function Invoke-STTrayRound {
    <# The watcher, every 10 s: the status, and an icon in every session. #>
    param([Parameter(Mandatory)][string]$Mode, $Keeper)
    try {
        [void](Update-STTrayStatus -Mode $Mode)
        if ($Keeper) {
            $n = $Keeper.Round()
            if ($n) { Write-STLog INFO "status icon started in $n session(s)" }
            if ($Keeper.LastError -and $Keeper.LastError -ne $script:TrayError) { $script:TrayError = $Keeper.LastError; Write-STLog WARN "status icon: $($Keeper.LastError)" }
        }
    } catch { Write-STLog WARN "status icon: $_" }
}

Export-ModuleMember -Function Get-STTrayExe, Get-STTrayStatusPath, New-STTrayExe, Stop-STTray, Clear-STTrayPromotion, Test-STIconWasForced, Remove-STTraySettings, Set-STAlertsSeen, Get-STTrayStatus, Update-STTrayStatus, Invoke-STTrayRound
