<#
.SYNOPSIS
    Harmless probe: does reading a file out of a Volume Shadow Copy still produce Security event 4663?

.DESCRIPTION
    A stealer running as administrator can make a shadow copy of the drive and take the files from there. The audit
    entry is part of the file, so the copy in the snapshot should carry it, too. This checks whether Windows honours it.

    The probe works on its own dummy files only (a fresh folder under %TEMP%, random bytes, deleted at the end). It
    makes ONE shadow copy of that drive, reads from it and deletes exactly this one again. Cases:

      1 control   the file itself                                              -> 4663 expected (proves auditing is on)
      2 shadow    the same file inside the shadow copy                         -> the question
      3 older     a file that got its audit entry only AFTER the shadow copy   -> no 4663 expected (a snapshot from
                  before SpyCut was installed); for information, no part of the verdict

    What it does to the files depends on SpyCut:
      * Armed or Learn mode, or the mode cannot be read: it only asks for the ATTRIBUTES of the files (audit entry
        ReadAttributes). Windows audits that the same way, and SpyCut ignores events without ReadData, so nothing is
        killed or blocked. No need to switch the protection off.
      * Test mode or no SpyCut: it reads the contents (audit entry ReadData), like a thief. In Test mode a report
        appears; that is expected.

    Shadow copies share a limited space with the restore points of Windows; if it runs out, Windows drops the oldest.
    The probe refuses to run when that space is nearly used up.

    Run it ELEVATED. Nothing is sent anywhere. Takes about half a minute. Exit code 0 = audited, 1 = NOT audited (gap),
    2 = inconclusive.

.PARAMETER WaitSeconds
    How long to wait for the events of a case to reach the Security log (default 8).
#>
[CmdletBinding()]
param([ValidateRange(1, 60)][int]$WaitSeconds = 8)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-ShadowVerdict {
    <# Results of the cases -> exit code and sentence. #>
    param([Parameter(Mandatory)][object[]]$Results)
    $ctl = @($Results | Where-Object { $_.Case -eq 'control' })[0]
    $sh = @($Results | Where-Object { $_.Case -eq 'shadow' })[0]
    if (-not $ctl -or $ctl.Error -or $ctl.Events -eq 0) {
        return [pscustomobject]@{ Code = 2; Color = 'Yellow'; Text = 'INCONCLUSIVE: the file itself produced no 4663. File System auditing (success) is probably off, or the log is slow (try -WaitSeconds 20).' }
    }
    if (-not $sh -or $sh.Error) { return [pscustomobject]@{ Code = 2; Color = 'Yellow'; Text = 'INCONCLUSIVE: the file in the shadow copy could not be opened (see above).' } }
    if ($sh.Events -eq 0) { return [pscustomobject]@{ Code = 1; Color = 'Red'; Text = "GAP: no 4663 for the file in the shadow copy. SpyCut's file sensor does not see such reads." } }
    return [pscustomobject]@{ Code = 0; Color = 'Green'; Text = 'AUDITED: access to the file in the shadow copy produced 4663. Shadow copies made after SpyCut was installed are no blind spot of the file sensor.' }
}

function Test-ShadowRoom {
    <# Is there room for one more snapshot without Windows dropping an older one? Returns $null if so, otherwise why not. #>
    param([int]$Existing, [decimal]$Allocated, [decimal]$Max, [decimal]$Free)
    if ($Free -lt 3GB) { return 'less than 3 GB are free on the drive' }
    if ($Existing -gt 0 -and $Max - $Allocated -lt 1GB) { return "the space for shadow copies is nearly used up ($([math]::Round($Allocated / 1GB, 1)) of $([math]::Round($Max / 1GB, 1)) GB): Windows might drop your oldest restore point" }
    return $null
}

if ($MyInvocation.InvocationName -eq '.') { return }                # the tests load only the functions

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this probe from an elevated PowerShell (Run as administrator).'
}

# Contents only if SpyCut surely does not respond to it. Anything unclear counts as Armed.
$content = $true
$root = Join-Path $env:ProgramData 'SpyCut'
if (Test-Path -LiteralPath $root) {
    $mode = $null
    try { $mode = [string](Get-Content -LiteralPath (Join-Path $root 'data\heartbeat.json') -Raw | ConvertFrom-Json).mode } catch { }
    $content = $mode -eq 'Test'
    Write-Host "SpyCut mode: $(if ($mode) { $mode } else { 'unknown' })"
}
$right = if ($content) { 'ReadData' } else { 'ReadAttributes' }
Write-Host "What the probe does to its dummy files: $(if ($content) { 'reads their contents' } else { 'asks for their attributes only, which SpyCut ignores' })"

if (-not ('SpyCutSim.ShadowProbe' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SpyCutSim
{
    public static class ShadowProbe
    {
        [StructLayout(LayoutKind.Sequential)] struct LUID { public uint Low; public int High; }
        [StructLayout(LayoutKind.Sequential)] struct TOKEN_PRIVILEGES { public uint Count; public LUID Luid; public uint Attributes; }
        [StructLayout(LayoutKind.Sequential, Pack = 4)] struct INFO { public uint Attributes; public long Created, Accessed, Written; public uint Serial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow; }

        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeValue(string system, string name, out LUID luid);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES state, uint len, IntPtr prev, IntPtr retLen);
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetFileInformationByHandle(SafeFileHandle h, out INFO info);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);

        public static bool EnablePrivilege(string name)
        {
            IntPtr tok;
            if (!OpenProcessToken(GetCurrentProcess(), 0x0020 | 0x0008, out tok)) return false;
            try
            {
                LUID luid;
                if (!LookupPrivilegeValue(null, name, out luid)) return false;
                var tp = new TOKEN_PRIVILEGES { Count = 1, Luid = luid, Attributes = 2 };
                return AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero) && Marshal.GetLastWin32Error() == 0;
            }
            finally { CloseHandle(tok); }
        }

        /// <summary>Reads the file, or only asks for its attributes. Returns its size. FileStream cannot open names in a shadow copy.</summary>
        public static long Touch(string path, bool content)
        {
            using (var h = CreateFileW(path, content ? 0x80000000u : 0x80u, 7, IntPtr.Zero, 3, 0x80, IntPtr.Zero))     // GENERIC_READ or FILE_READ_ATTRIBUTES
            {
                if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!content)
                {
                    INFO i;
                    if (!GetFileInformationByHandle(h, out i)) throw new Win32Exception(Marshal.GetLastWin32Error());
                    return ((long)i.SizeHigh << 32) | i.SizeLow;
                }
                using (var fs = new FileStream(h, FileAccess.Read))
                {
                    var buf = new byte[8192]; long n = 0; int r;
                    while ((r = fs.Read(buf, 0, buf.Length)) > 0) n += r;
                    return n;
                }
            }
        }
    }
}
'@
}
if (-not [SpyCutSim.ShadowProbe]::EnablePrivilege('SeSecurityPrivilege')) { throw 'Could not enable SeSecurityPrivilege (needed to set the audit entries).' }

function Set-ProbeAudit([string]$Path) {
    $sec = New-Object Security.AccessControl.FileSecurity
    $sec.SetAuditRuleProtection($true, $false)
    $sec.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule((New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'), $right, 'Success')))
    [IO.File]::SetAccessControl($Path, $sec)
}

function Get-Probe4663([string]$Tail, [bool]$InShadow, [datetime]$Since) {
    # The folder name is unique, so the end of the path is enough; the start tells the file from its copy in the snapshot.
    $xp = "*[System[(EventID=4663) and TimeCreated[@SystemTime>='{0}']]]" -f $Since.ToUniversalTime().AddMilliseconds(-200).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $ev = @(try { Get-WinEvent -LogName Security -FilterXPath $xp -ErrorAction Stop } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } })
    $hits = @()
    foreach ($e in $ev) {
        $d = @{}; foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }
        if (-not $d['ObjectName'] -or -not $d['ObjectName'].EndsWith($Tail, [StringComparison]::OrdinalIgnoreCase)) { continue }
        if (($d['ObjectName'] -like '*ShadowCopy*') -ne $InShadow) { continue }
        if ([Convert]::ToInt32($d['ProcessId'], 16) -ne $PID) { continue }
        $hits += [pscustomobject]@{ Name = $d['ObjectName']; Mask = $d['AccessMask'] }
    }
    return , $hits
}

$dir = Join-Path ([IO.Path]::GetTempPath()) ('st-shadow-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$drive = [IO.Path]::GetPathRoot($dir)
$vol = Get-CimInstance Win32_Volume | Where-Object { $_.Name -eq $drive } | Select-Object -First 1
if (-not $vol) { throw "The drive of the TEMP folder ($drive) was not found." }
$before = @(Get-CimInstance Win32_ShadowCopy | Where-Object { $_.VolumeName -eq $vol.DeviceID })
$store = @(Get-CimInstance Win32_ShadowStorage | Where-Object { $_.Volume.DeviceID -eq $vol.DeviceID })[0]
$why = Test-ShadowRoom -Existing $before.Count -Allocated $(if ($store) { $store.AllocatedSpace } else { 0 }) -Max $(if ($store) { $store.MaxSpace } else { 0 }) -Free $vol.FreeSpace
if ($why) { Write-Host "NOT RUN: $why." -ForegroundColor Yellow; exit 2 }

$shadowId = $null; $results = @()
try {
    New-Item -ItemType Directory -Path $dir | Out-Null
    foreach ($n in 'armed.bin', 'older.bin') { $b = New-Object byte[] 16384; (New-Object Random).NextBytes($b); [IO.File]::WriteAllBytes((Join-Path $dir $n), $b) }
    Set-ProbeAudit (Join-Path $dir 'armed.bin')

    Write-Host "Making a shadow copy of $drive ..."
    $c = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = $drive; Context = 'ClientAccessible' }
    if ($c.ReturnValue -ne 0) { Write-Host "INCONCLUSIVE: Windows made no shadow copy (code $($c.ReturnValue))." -ForegroundColor Yellow; exit 2 }
    $shadowId = [string]$c.ShadowID
    $device = [string](Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $shadowId }).DeviceObject
    Set-ProbeAudit (Join-Path $dir 'older.bin')

    $inside = $device + '\' + $dir.Substring($drive.Length)
    $folder = '\' + [IO.Path]::GetFileName($dir) + '\'
    foreach ($x in @{ Case = 'control'; Path = "$dir\armed.bin"; File = 'armed.bin' }, @{ Case = 'shadow'; Path = "$inside\armed.bin"; File = 'armed.bin' }, @{ Case = 'older'; Path = "$inside\older.bin"; File = 'older.bin' }) {
        $t0 = Get-Date; $size = $null; $err = $null; $hits = @()
        try { $size = [SpyCutSim.ShadowProbe]::Touch($x.Path, $content) } catch { $err = $_.Exception.GetBaseException().Message }
        if (-not $err) {
            $end = (Get-Date).AddSeconds($WaitSeconds)
            do { Start-Sleep -Milliseconds 500; $hits = Get-Probe4663 -Tail ($folder + $x.File) -InShadow ($x.Case -ne 'control') -Since $t0 } while ($hits.Count -eq 0 -and (Get-Date) -lt $end)
        }
        $results += [pscustomobject]@{ Case = $x.Case; Events = $hits.Count; Error = $err }
        Write-Host ('  {0,-8} {1}; 4663: {2} {3}' -f $x.Case, $(if ($err) { "FAILED: $err" } else { "$size bytes" }), $hits.Count, ((@($hits | ForEach-Object Mask) | Select-Object -Unique) -join ','))
        if ($hits.Count -and $x.Case -ne 'control') { Write-Host "           name in the event: $($hits[0].Name -replace '^(\\Device\\[^\\]+\\).*(\\[^\\]+\\[^\\]+)$', '$1...$2')" }
    }
} finally {
    if ($shadowId) {
        # Exactly the one made above, by its ID.
        try { Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $shadowId } | Remove-CimInstance -ErrorAction Stop } catch { }
        $left = @(Get-CimInstance Win32_ShadowCopy | Where-Object { $_.VolumeName -eq $vol.DeviceID })
        if (@($left | Where-Object { $_.ID -eq $shadowId }).Count) { Write-Host "The shadow copy could not be deleted. Delete it with: vssadmin delete shadows /shadow=$shadowId" -ForegroundColor Yellow }
        else { Write-Host 'The shadow copy of this probe is deleted.' }
        $lost = @($before | Where-Object { $o = $_.ID; -not @($left | Where-Object { $_.ID -eq $o }).Count }).Count
        if ($lost) { Write-Host "Windows dropped $lost older shadow copies (restore points) meanwhile." -ForegroundColor Yellow }
    }
    if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
}

$v = Get-ShadowVerdict $results
Write-Host ''
Write-Host $v.Text -ForegroundColor $v.Color
if (-not $content -and $v.Code -eq 0) { Write-Host '(Tested with the attributes of the file. Reading its contents is audited by the same entry in the file.)' }
exit $v.Code
