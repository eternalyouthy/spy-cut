<#
.SYNOPSIS
    Harmless probe: does a read with backup semantics (SeBackupPrivilege + FILE_FLAG_BACKUP_SEMANTICS)
    still produce Security event 4663 on a file with a ReadData audit entry?

.DESCRIPTION
    A stealer running as administrator can open any file "for backup". If Windows grants that access
    through the privilege without writing 4663, SpyCut's file sensor never sees the read.

    The probe works on its own dummy files only (a fresh folder under %TEMP%, random bytes, deleted at
    the end). It needs no SpyCut install and touches no real profile. For each case it gives the file
    its own ReadData audit entry (Everyone, Success), reads it, then looks for 4663 on that exact file:

      1 control      plain read, no privilege                 -> 4663 expected (proves auditing is on)
      2 backup       SeBackupPrivilege + backup flag, the DACL also grants us read (like a user profile)
      3 backup-only  SeBackupPrivilege + backup flag, the DACL grants only SYSTEM (privilege is the only way in)

    Run it ELEVATED. File System auditing (success) must be on; SpyCut's install turns it on. If the
    control case gets no 4663, the probe says so and draws no conclusion.

    SpyCut treats any audited read by a non-whitelisted process as an alert, these dummy files
    included. In Armed or Learn mode that kills this window and locks the network down, so the probe refuses
    to run while the watcher reports one of them unless -AllowArmed is given. Test mode or no install is fine
    (Test mode writes a report for case 1, which is expected).

    Nothing is sent anywhere. Output: one line per case and a verdict; exit code 0 = all audited,
    1 = a backup read was NOT audited (gap), 2 = inconclusive (auditing off or a case failed).

.PARAMETER WaitSeconds
    How long to wait for each case's events to reach the Security log (default 8).
.PARAMETER AllowArmed
    Run even though SpyCut's watcher reports Armed (expect a lockdown).
.PARAMETER Keep
    Keep the dummy folder (for a look at the ACLs).
#>
[CmdletBinding()]
param([int]$WaitSeconds = 8, [switch]$AllowArmed, [switch]$Keep)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this probe from an elevated PowerShell (Run as administrator).'
}

# Refuse to trip an Armed watcher by accident.
$hb = Join-Path $env:ProgramData 'SpyCut\data\heartbeat.json'
try {
    if (Test-Path -LiteralPath $hb) {
        $mode = [string](Get-Content -LiteralPath $hb -Raw | ConvertFrom-Json).mode
        if ($mode -in 'Armed', 'Learn' -and -not $AllowArmed) {
            throw "SpyCut's watcher is in $mode mode (not Test mode): case 1 would kill this window and lock the network down. Reinstall in Test mode, or pass -AllowArmed."
        }
        if ($mode) { Write-Host "SpyCut watcher mode: $mode" }
    }
} catch { if ($_.Exception.Message -like '*(not Test mode)*') { throw } }

if (-not ('SpyCutSim.BackupProbe' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SpyCutSim
{
    public static class BackupProbe
    {
        [StructLayout(LayoutKind.Sequential)] struct LUID { public uint Low; public int High; }
        [StructLayout(LayoutKind.Sequential)] struct TOKEN_PRIVILEGES { public uint Count; public LUID Luid; public uint Attributes; }

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool LookupPrivilegeValue(string system, string name, out LUID luid);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES state, uint len, IntPtr prev, IntPtr retLen);
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);

        /// <summary>Enables or disables a privilege in this process token; false if the token lacks it.</summary>
        public static bool SetPrivilege(string name, bool enable)
        {
            IntPtr tok;
            if (!OpenProcessToken(GetCurrentProcess(), 0x0020 | 0x0008, out tok)) return false;
            try
            {
                LUID luid;
                if (!LookupPrivilegeValue(null, name, out luid)) return false;
                var tp = new TOKEN_PRIVILEGES { Count = 1, Luid = luid, Attributes = enable ? 0x2u : 0u };
                if (!AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return false;
                return Marshal.GetLastWin32Error() == 0;
            }
            finally { CloseHandle(tok); }
        }

        /// <summary>Opens the file for reading (optionally with FILE_FLAG_BACKUP_SEMANTICS), reads it all,
        /// returns the byte count. Throws with the Win32 error if the open fails.</summary>
        public static long Read(string path, bool backup)
        {
            const uint GENERIC_READ = 0x80000000, SHARE_ALL = 0x7, OPEN_EXISTING = 3;
            const uint NORMAL = 0x80, BACKUP_SEMANTICS = 0x02000000;
            using (var h = CreateFileW(path, GENERIC_READ, SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, backup ? BACKUP_SEMANTICS : NORMAL, IntPtr.Zero))
            {
                if (h.IsInvalid) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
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

if (-not [SpyCutSim.BackupProbe]::SetPrivilege('SeSecurityPrivilege', $true)) { throw 'Could not enable SeSecurityPrivilege (needed to set the audit entries).' }

$everyone = New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'
$system = New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'

function New-ProbeFile([string]$Path, [switch]$SystemOnly) {
    $b = New-Object byte[] 16384; (New-Object Random).NextBytes($b); [IO.File]::WriteAllBytes($Path, $b)
    $sec = New-Object Security.AccessControl.FileSecurity
    $sec.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule($everyone, 'ReadData', 'Success')))
    if ($SystemOnly) {
        $sec.SetAccessRuleProtection($true, $false)
        $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($system, 'FullControl', 'Allow')))
    }
    [IO.File]::SetAccessControl($Path, $sec)
}

function Get-Probe4663([string]$Path, [datetime]$Since) {
    # Only the event IDs and the time go into the XPath; the path is compared here (no quoting issues).
    $xp = "*[System[(EventID=4663) and TimeCreated[@SystemTime>='{0}']]]" -f $Since.ToUniversalTime().AddSeconds(-1).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $ev = @(try { Get-WinEvent -LogName Security -FilterXPath $xp -ErrorAction Stop } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } })
    $hits = @()
    foreach ($e in $ev) {
        $x = [xml]$e.ToXml()
        $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }
        if ($d['ObjectName'] -and [string]::Equals($d['ObjectName'], $Path, [StringComparison]::OrdinalIgnoreCase)) {
            $hits += [pscustomobject]@{ Mask = $d['AccessMask']; Pid = $d['ProcessId']; Process = $d['ProcessName'] }
        }
    }
    return , $hits
}

$dir = Join-Path ([IO.Path]::GetTempPath()) ('st-backup-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $dir | Out-Null
$cases = @(
    @{ Name = 'control';     Backup = $false; SystemOnly = $false; Note = 'plain read' },
    @{ Name = 'backup';      Backup = $true;  SystemOnly = $false; Note = 'SeBackupPrivilege + backup flag, DACL also grants read' },
    @{ Name = 'backup-only'; Backup = $true;  SystemOnly = $true;  Note = 'SeBackupPrivilege + backup flag, DACL grants only SYSTEM' }
)
$results = @()
try {
    foreach ($c in $cases) {
        $file = Join-Path $dir ($c.Name + '.bin')
        New-ProbeFile -Path $file -SystemOnly:$c.SystemOnly
        if ($c.Backup) {
            if (-not [SpyCutSim.BackupProbe]::SetPrivilege('SeBackupPrivilege', $true)) { throw 'Could not enable SeBackupPrivilege.' }
        } else { [void][SpyCutSim.BackupProbe]::SetPrivilege('SeBackupPrivilege', $false) }
        $t0 = Get-Date
        $bytes = $null; $err = $null
        try { $bytes = [SpyCutSim.BackupProbe]::Read($file, $c.Backup) } catch { $err = $_.Exception.InnerException; if (-not $err) { $err = $_.Exception } }
        [void][SpyCutSim.BackupProbe]::SetPrivilege('SeBackupPrivilege', $false)

        $hits = @()
        if ($null -ne $bytes) {
            $deadline = (Get-Date).AddSeconds($WaitSeconds)
            do { Start-Sleep -Milliseconds 500; $hits = Get-Probe4663 -Path $file -Since $t0 } while ($hits.Count -eq 0 -and (Get-Date) -lt $deadline)
        }
        $r = [pscustomobject]@{
            Case    = $c.Name
            Read    = $(if ($null -ne $bytes) { "$bytes bytes" } else { "FAILED: $($err.Message)" })
            Events  = $hits.Count
            Masks   = (@($hits | ForEach-Object Mask | Select-Object -Unique) -join ',')
            Note    = $c.Note
        }
        $results += $r
        Write-Host ("[{0:HH:mm:ss.fff}] {1,-12} read={2,-14} 4663={3} {4}  ({5})" -f $t0, $r.Case, $r.Read, $r.Events, $r.Masks, $r.Note)
    }
} finally {
    if (-not $Keep) { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    else { Write-Host "Kept: $dir" }
}

$ctl = $results | Where-Object { $_.Case -eq 'control' }
$bk = @($results | Where-Object { $_.Case -ne 'control' })
Write-Host ''
if ($ctl.Events -eq 0) {
    Write-Host 'INCONCLUSIVE: the plain read produced no 4663. File System auditing (success) is probably off, or the log is not flushed yet (try -WaitSeconds 20).' -ForegroundColor Yellow
    exit 2
}
if (@($bk | Where-Object { $_.Read -like 'FAILED*' }).Count -gt 0) {
    Write-Host 'INCONCLUSIVE: a backup read failed to open (see above).' -ForegroundColor Yellow
    exit 2
}
$missed = @($bk | Where-Object { $_.Events -eq 0 })
if ($missed.Count -gt 0) {
    Write-Host ("GAP: no 4663 for: {0}. A process with SeBackupPrivilege can read an armed file without SpyCut's file sensor seeing it." -f (($missed | ForEach-Object Case) -join ', ')) -ForegroundColor Red
    exit 1
}
Write-Host 'AUDITED: every backup-semantics read produced 4663. Backup reads are not a blind spot of the file sensor.' -ForegroundColor Green
exit 0
