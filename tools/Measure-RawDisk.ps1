<#
.SYNOPSIS
    Measures which programs open a whole drive and read it past the file system. Only counts; nothing is blocked or changed.

.DESCRIPTION
    A stealer running as administrator could read \\.\C: directly and find the files by itself. No file is opened then, so
    there is no event 4663 and SpyCut does not see it. Before anything is built against that, this answers two questions:

      1. Does the event source Microsoft-Windows-Kernel-File show such access at all? The probe tests that first: it opens
         a drive (the system drive first) and the first disk for reading, reads 4 KB of each into memory and throws them away. If the source does
         not show it, the probe says so and ends at once.
      2. Which programs do it on a normal PC, how often, and who signed them?

    "Opened" alone is harmless: Windows does not say what for, and programs often open a drive only to ask for its size. The
    column that counts is "read".

    Run it ELEVATED. It works next to SpyCut in every mode. Use the PC as usual meanwhile, and start what might do this: a
    backup, a disk tool, a virus scan. Press Q to end early. Nothing is sent or saved; the table is shown in this window
    (program names, no contents, no paths).

    Limits: a drive that a program had opened before the start is not seen. If the window is closed instead of ended with Q,
    the trace runs on without a reader until the next start or reboot; "logman stop SpyCut.Measure -ets" ends it.

    Exit code 0 = measured, 1 = the source does not show such access, 2 = could not measure.

.PARAMETER Minutes
    How long to count (default 10). Longer finds more: backups and maintenance run once a day.
#>
[CmdletBinding()]
param([ValidateRange(0.1, 1440)][double]$Minutes = 10)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-RawDiskSummary {
    <# Rows (Image, Kind, Opens, ReadOpens, Bytes) -> one line per program. $SignerOf: path -> { Status, Signer, Microsoft }. #>
    param([object[]]$Rows, [scriptblock]$SignerOf, [hashtable]$Folders)
    foreach ($g in @($Rows | Where-Object { $_ } | Group-Object Image)) {
        $image = [string]$g.Name
        $by = if ($image -eq 'System') { 'Windows' } elseif ($image -notmatch '^[A-Za-z]:\\') { 'unknown' } else {
            $s = & $SignerOf $image
            if (-not $s) { 'unknown' } elseif ($s.Status -ne 'Valid') { 'UNSIGNED' } elseif ($s.Microsoft) { 'Microsoft' } else { [string]$s.Signer }
        }
        $where = 'elsewhere'
        foreach ($k in $Folders.Keys) { if ($Folders[$k] -and $image.StartsWith($Folders[$k].TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { $where = $k } }
        if ($image -eq 'System') { $where = 'Windows' }
        [pscustomobject]@{
            Program = $(if ($image -match '^[A-Za-z]:\\') { $image.Substring($image.LastIndexOf('\') + 1) } else { $image })
            Folder = $where; SignedBy = $by
            What = (@($g.Group | ForEach-Object Kind | Sort-Object -Unique) -join ', ')
            Opened = [long]($g.Group | Measure-Object Opens -Sum).Sum; Read = [long]($g.Group | Measure-Object ReadOpens -Sum).Sum
            MB = [math]::Round(($g.Group | Measure-Object Bytes -Sum).Sum / 1MB, 2)
        }
    }
}

function Get-RawDiskVerdict {
    <# The lines under the table. #>
    param([object[]]$Programs, [double]$Minutes, [long]$Lost)
    $read = @($Programs | Where-Object { $_ -and $_.Read -gt 0 })
    $others = @($read | Where-Object { $_.SignedBy -notin 'Microsoft', 'Windows' })
    "In $([math]::Round($Minutes, 1)) minutes $(@($Programs | Where-Object { $_ }).Count) program(s) opened a drive as a whole, $($read.Count) of them read from it."
    if ($others.Count) { "Would raise an alert if everything not from Microsoft counted: $(($others | ForEach-Object { "$($_.Program) ($($_.SignedBy))" }) -join ', ')." }
    else { 'Not one of the readers came from outside Microsoft: an alert on such reads would have stayed silent in this time.' }
    if ($Lost -ne 0) { "Windows dropped $(if ($Lost -lt 0) { 'an unknown number of' } else { $Lost }) events: the numbers are too low." }
}

if ($MyInvocation.InvocationName -eq '.') { return }                # the tests load only the functions

$repo = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $repo 'src\Common.psm1') -Force -DisableNameChecking
if (-not (Test-STAdmin)) { throw 'Run this from an elevated PowerShell (Run as administrator).' }

Write-Host 'Preparing ...'
Invoke-STWithClosedTemp { Add-Type -Path (@(Get-STCoreSourceFiles) + (Join-Path $PSScriptRoot 'RawDiskTrace.cs')) -ReferencedAssemblies System.Core }
$trace = New-Object SpyCutTools.RawDiskTrace 'SpyCut.Measure'
$log = $trace.Log
$me = [Diagnostics.Process]::GetCurrentProcess()
try {
    if (-not $trace.Start()) { Write-Host "NOT MEASURED: $($trace.Error)" -ForegroundColor Yellow; exit 2 }

    # Question 1: is it visible at all?
    $seen = 0
    # Windows refuses this for the system drive (error 50) when started from inside a packaged app, so the next one is tried.
    $drives = @($env:SystemDrive) + @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' } | ForEach-Object { $_.Name.TrimEnd('\') } | Where-Object { $_ -ne $env:SystemDrive })
    foreach ($t in @{ Kind = 'volume'; Devices = $drives; Text = 'a drive' }, @{ Kind = 'disk'; Devices = @('PhysicalDrive0'); Text = 'a whole disk' }) {
        $err = $null
        foreach ($d in $t.Devices) {
            try { [void][SpyCutTools.RawDiskProbe]::Read("\\.\$d"); $err = $null; break }
            catch { $err = $_.Exception.GetBaseException().Message; Write-Host "  Windows refused to read $d directly: $err" }
        }
        if (-not $trace.Settle(5000)) { Start-Sleep -Seconds 2 }
        $o = $log.Own($t.Kind)
        $state = if ($err) { "NOT TESTED" } elseif ($o -and $o.ReadOpens) { $seen++; 'visible (opening and reading)' } elseif ($o) { 'only the opening is visible, not the reading' } else { 'NOT visible' }
        Write-Host "  Test: reading $($t.Text) ($d) directly: $state"
    }
    if (-not $seen) {
        Write-Host 'NOT VISIBLE: this event source does not show direct reads, so it is no use for a sensor.' -ForegroundColor Yellow
        $n = @($log.OwnNames() | Where-Object { $_ -match '^\\Device\\[^\\]+(\\[^\\]*)?$|^\\\\' } | Select-Object -First 10)
        if ($n.Count) { Write-Host "Short names seen from this probe: $($n -join ' | ')" }
        exit 1
    }

    # Question 2: who does it?
    Write-Host "Counting for $Minutes minute(s). Use the PC as usual. Press Q to end early."
    $cpu0 = $me.TotalProcessorTime; $ev0 = $trace.Events; $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalMinutes -lt $Minutes -and $trace.Running) {
        Start-Sleep -Milliseconds 250
        try { if ([Console]::KeyAvailable -and [Console]::ReadKey($true).Key -eq 'Q') { break } } catch { }       # no keyboard: a redirected window
    }
    $ended = -not $trace.Running
    [void]$trace.Settle(5000)
    $took = $sw.Elapsed; $me.Refresh(); $cpu = $me.TotalProcessorTime - $cpu0; $events = $trace.Events - $ev0; $lost = $trace.Lost()
    if ($ended) { Write-Host "The trace ended early: $($trace.Error)" -ForegroundColor Yellow }
} finally { $trace.Stop() }

$signerOf = {
    param($path)
    try {
        if ([SpyCut.Core.AnyFile]::IsElsewhere($path) -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
        $r = [SpyCut.Core.Authenticode]::Verify($path)
        return [pscustomobject]@{ Status = [string]$r.Status; Signer = $r.SignerName; Microsoft = [SpyCut.Core.Policy]::IsMicrosoftSigner($r.SignerName) }
    } catch { return $null }
}
$folders = @{ 'Windows' = $env:SystemRoot; 'Program Files' = $env:ProgramFiles; 'Program Files (x86)' = ${env:ProgramFiles(x86)}; 'ProgramData' = $env:ProgramData; 'user folder' = (Split-Path -Parent $env:PUBLIC) }
$programs = @(Get-RawDiskSummary -Rows $log.Rows() -SignerOf $signerOf -Folders $folders | Sort-Object Read, Opened -Descending)
Write-Host ''
if ($programs.Count) { ($programs | Format-Table Program, Folder, SignedBy, What, Opened, Read, MB -AutoSize | Out-String -Width 160).TrimEnd() | Write-Host }
Write-Host ''
Get-RawDiskVerdict -Programs $programs -Minutes $took.TotalMinutes -Lost $lost | ForEach-Object { Write-Host $_ -ForegroundColor Green }
Write-Host ("Cost: {0:n0} events per second, {1:n1} % of one processor core{2}." -f ($events / $took.TotalSeconds), (100 * $cpu.TotalSeconds / $took.TotalSeconds), $(if ($trace.IdFilter) { '' } else { ' (without the event filter of Windows)' }))
if ($trace.Failures -or $log.Skipped) { Write-Host "Not understood: $($trace.Failures) events, left out: $($log.Skipped) rows." -ForegroundColor Yellow }
exit $(if ($ended) { 2 } else { 0 })
