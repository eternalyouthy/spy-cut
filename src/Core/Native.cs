// StealerTrap.Core - native helpers: token privileges, process inspection and
// suspend/resume, user-writable test, NT device path -> DOS path mapping.

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace StealerTrap.Core
{
    public static class Privileges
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

        /// <summary>
        /// Enables a privilege in the process token (e.g. SeSecurityPrivilege, needed to write SACLs:
        /// elevated tokens hold it but have it disabled). Returns false if the token lacks it.
        /// </summary>
        public static bool Enable(string name)
        {
            IntPtr tok;
            if (!OpenProcessToken(GetCurrentProcess(), 0x0020 | 0x0008, out tok)) return false;   // ADJUST_PRIVILEGES | QUERY
            try
            {
                LUID luid;
                if (!LookupPrivilegeValue(null, name, out luid)) return false;
                var tp = new TOKEN_PRIVILEGES { Count = 1, Luid = luid, Attributes = 0x2 };      // SE_PRIVILEGE_ENABLED
                if (!AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return false;
                return Marshal.GetLastWin32Error() == 0;                                          // 1300 = not all assigned
            }
            finally { CloseHandle(tok); }
        }
    }

    public sealed class ProcSnapshot
    {
        public int Pid;
        public string Image;
        public string CommandLine;
        public DateTime CreatedUtc;
        public int ParentPid;
        public string ParentImage;
        public string ParentCommandLine;
        public List<string> Ancestry = new List<string>();   // "pid|image", parent first, up to 5
        public DateTime TakenUtc;
        public string Error;
    }

    public static class Proc
    {
        const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        const uint PROCESS_SUSPEND_RESUME = 0x0800;
        const uint PROCESS_TERMINATE = 0x0001;

        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder name, ref int size);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetProcessTimes(IntPtr h, out long creation, out long exit, out long kernel, out long user);
        [DllImport("ntdll.dll")] static extern int NtSuspendProcess(IntPtr h);
        [DllImport("ntdll.dll")] static extern int NtResumeProcess(IntPtr h);
        [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(IntPtr h, int cls, IntPtr info, int len, out int retLen);
        [DllImport("kernel32.dll")] static extern int GetCurrentProcessId();

        [StructLayout(LayoutKind.Sequential)]
        struct PROCESS_BASIC_INFORMATION
        {
            public IntPtr ExitStatus; public IntPtr PebBaseAddress; public IntPtr AffinityMask;
            public IntPtr BasePriority; public IntPtr UniqueProcessId; public IntPtr InheritedFromUniqueProcessId;
        }

        public static int CurrentPid { get { return GetCurrentProcessId(); } }

        public static string GetImagePath(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return null;
            try { return ImageOf(h); } finally { CloseHandle(h); }
        }

        static string ImageOf(IntPtr h)
        {
            var sb = new StringBuilder(1024); int size = sb.Capacity;
            return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString(0, size) : null;
        }

        public static DateTime? GetCreationUtc(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return null;
            try { return CreationOf(h); } finally { CloseHandle(h); }
        }

        static DateTime? CreationOf(IntPtr h)
        {
            long c, e, k, u;
            return GetProcessTimes(h, out c, out e, out k, out u) ? (DateTime?)DateTime.FromFileTimeUtc(c) : null;
        }

        static int ParentOf(IntPtr h)
        {
            int sz = Marshal.SizeOf(typeof(PROCESS_BASIC_INFORMATION)); int ret;
            IntPtr buf = Marshal.AllocHGlobal(sz);
            try
            {
                if (NtQueryInformationProcess(h, 0, buf, sz, out ret) != 0) return 0;
                var pbi = (PROCESS_BASIC_INFORMATION)Marshal.PtrToStructure(buf, typeof(PROCESS_BASIC_INFORMATION));
                return pbi.InheritedFromUniqueProcessId.ToInt32();
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        static string CommandLineOf(IntPtr h)
        {
            // ProcessCommandLineInformation (60): UNICODE_STRING followed by the text; Windows 8.1+.
            int len = 4096;
            for (int attempt = 0; attempt < 2; attempt++)
            {
                IntPtr buf = Marshal.AllocHGlobal(len);
                try
                {
                    int ret;
                    int st = NtQueryInformationProcess(h, 60, buf, len, out ret);
                    if (st == unchecked((int)0xC0000004) && ret > len) { len = ret; continue; }   // length mismatch
                    if (st != 0) return null;
                    int chars = Marshal.ReadInt16(buf) / 2;
                    IntPtr text = Marshal.ReadIntPtr(buf, IntPtr.Size);
                    return chars > 0 && text != IntPtr.Zero ? Marshal.PtrToStringUni(text, chars) : "";
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            return null;
        }

        public static string GetCommandLine(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return null;
            try { return CommandLineOf(h); } finally { CloseHandle(h); }
        }

        /// <summary>Image, command line, creation time and up to 5 ancestors (PID reuse checked by creation time).</summary>
        public static ProcSnapshot Snapshot(int pid)
        {
            var s = new ProcSnapshot { Pid = pid, TakenUtc = DateTime.UtcNow };
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) { s.Error = "process not accessible or gone (" + Marshal.GetLastWin32Error() + ")"; return s; }
            DateTime childCreated;
            try
            {
                s.Image = ImageOf(h);
                s.CommandLine = CommandLineOf(h);
                var c = CreationOf(h); if (c.HasValue) s.CreatedUtc = c.Value;
                s.ParentPid = ParentOf(h);
                childCreated = s.CreatedUtc;
            }
            finally { CloseHandle(h); }

            int cur = s.ParentPid;
            for (int depth = 0; depth < 5 && cur > 4; depth++)
            {
                IntPtr ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, cur);
                if (ph == IntPtr.Zero) { s.Ancestry.Add(cur + "|(exited)"); break; }
                try
                {
                    var pc = CreationOf(ph);
                    if (pc.HasValue && childCreated != default(DateTime) && pc.Value > childCreated)
                    { s.Ancestry.Add(cur + "|(pid reused)"); break; }
                    string img = ImageOf(ph);
                    s.Ancestry.Add(cur + "|" + img);
                    if (depth == 0) { s.ParentImage = img; s.ParentCommandLine = CommandLineOf(ph); }
                    childCreated = pc ?? childCreated;
                    cur = ParentOf(ph);
                }
                finally { CloseHandle(ph); }
            }
            return s;
        }

        public static bool Suspend(int pid) { return SuspendResume(pid, true); }
        public static bool Resume(int pid) { return SuspendResume(pid, false); }

        static bool SuspendResume(int pid, bool suspend)
        {
            IntPtr h = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
            if (h == IntPtr.Zero) return false;
            try { return (suspend ? NtSuspendProcess(h) : NtResumeProcess(h)) == 0; }
            finally { CloseHandle(h); }
        }

        /// <summary>
        /// Processes that must never be suspended or killed: the genuine Windows binaries
        /// (matched by full path under System32, so a fake "svchost.exe" in %TEMP% is not protected),
        /// PID 0/4 and this process.
        /// </summary>
        public static bool IsProtected(int pid, string image, string systemRoot)
        {
            if (pid <= 4 || pid == CurrentPid) return true;
            if (string.IsNullOrEmpty(image) || string.IsNullOrEmpty(systemRoot)) return false;
            if (string.Equals(image, Path.Combine(systemRoot, "explorer.exe"), StringComparison.OrdinalIgnoreCase)) return true;
            string sys32 = Path.Combine(systemRoot, "System32") + "\\";
            if (!image.StartsWith(sys32, StringComparison.OrdinalIgnoreCase)) return false;
            string name = image.Substring(sys32.Length).ToLowerInvariant();
            switch (name)
            {
                case "smss.exe": case "csrss.exe": case "wininit.exe": case "winlogon.exe": case "services.exe":
                case "lsass.exe": case "lsaiso.exe": case "svchost.exe": case "fontdrvhost.exe": case "dwm.exe":
                case "conhost.exe": case "sihost.exe": case "taskhostw.exe": case "explorer.exe":
                    return true;
            }
            return false;
        }
    }

    public static class Acl
    {
        static readonly string[] Privileged = {
            "S-1-5-18", "S-1-5-32-544", "S-1-5-19", "S-1-5-20",
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" };

        const int WriteMask = 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000;

        /// <summary>Same rule as Test-STUserWritable: file or its folder modifiable by a non-admin principal.</summary>
        public static bool IsUserWritable(string path)
        {
            try
            {
                if (CheckOne(File.GetAccessControl(path), false)) return true;
                string dir = Path.GetDirectoryName(path);
                if (dir != null && CheckOne(Directory.GetAccessControl(dir), true)) return true;
                return false;
            }
            catch { return true; }
        }

        static bool CheckOne(FileSystemSecurity sec, bool isDir)
        {
            var owner = sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (owner == null || Array.IndexOf(Privileged, owner.Value) < 0) return true;
            foreach (FileSystemAccessRule r in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (r.AccessControlType != AccessControlType.Allow) continue;
                if ((r.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
                string sid = r.IdentityReference.Value;
                if (Array.IndexOf(Privileged, sid) >= 0 || sid == "S-1-3-0" || sid.StartsWith("S-1-15-")) continue;
                if (((int)r.FileSystemRights & WriteMask) != 0) return true;
            }
            return false;
        }
    }

    public static class PathNorm
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern int QueryDosDevice(string device, StringBuilder target, int max);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern int GetLongPathName(string shortPath, StringBuilder longPath, int len);

        static volatile KeyValuePair<string, string>[] _map;

        /// <summary>Re-reads the \Device\HarddiskVolumeN -> X: mapping.</summary>
        public static void Refresh()
        {
            var list = new List<KeyValuePair<string, string>>();
            foreach (var d in Environment.GetLogicalDrives())
            {
                string letter = d.Substring(0, 2);
                var sb = new StringBuilder(1024);
                if (QueryDosDevice(letter, sb, sb.Capacity) > 0)
                {
                    string dev = sb.ToString().Split('\0')[0];
                    if (dev.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) list.Add(new KeyValuePair<string, string>(dev + "\\", letter + "\\"));
                }
            }
            _map = list.ToArray();
        }

        /// <summary>
        /// Canonical DOS form of a path from an event: maps NT device paths, strips \\?\ prefixes
        /// and expands 8.3 short names (so an alias cannot dodge the target list).
        /// </summary>
        public static string Normalize(string p)
        {
            if (string.IsNullOrEmpty(p)) return p;
            if (p.StartsWith(@"\??\")) p = p.Substring(4);
            else if (p.StartsWith(@"\\?\") && p.Length > 6 && p[5] == ':') p = p.Substring(4);
            if (p.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
            {
                var m = _map; if (m == null) { Refresh(); m = _map; }
                foreach (var kv in m)
                    if (p.StartsWith(kv.Key, StringComparison.OrdinalIgnoreCase)) { p = kv.Value + p.Substring(kv.Key.Length); break; }
            }
            if (p.IndexOf('~') >= 0)
            {
                var sb = new StringBuilder(1024);
                int n = GetLongPathName(p, sb, sb.Capacity);
                if (n > 0 && n < sb.Capacity) p = sb.ToString(0, n);
            }
            return p;
        }
    }
}
