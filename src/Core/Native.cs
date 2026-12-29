// SpyCut.Core - native helpers: token privileges, process inspection and
// suspend/resume, user-writable test, NT device path -> DOS path mapping.

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace SpyCut.Core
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

    /// <summary>
    /// Advanced audit policy per subcategory GUID through the Win32 API (no auditpol.exe, no
    /// localized text to parse). Values: 0 none, 1 success, 2 failure, 3 both.
    /// Both calls need SeSecurityPrivilege (elevated tokens hold it, disabled).
    /// </summary>
    public static class AuditPolicy
    {
        [StructLayout(LayoutKind.Sequential)]
        struct AUDIT_POLICY_INFORMATION { public Guid AuditSubCategoryGuid; public uint AuditingInformation; public Guid AuditCategoryGuid; }

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool AuditQuerySystemPolicy([In] Guid[] subCategoryGuids, uint count, out IntPtr policy);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool AuditSetSystemPolicy([In] AUDIT_POLICY_INFORMATION[] policy, uint count);
        [DllImport("advapi32.dll")] static extern void AuditFree(IntPtr buffer);

        /// <summary>0-3, or -(Win32 error) on failure.</summary>
        public static int Query(Guid subCategory)
        {
            Privileges.Enable("SeSecurityPrivilege");
            IntPtr p;
            if (!AuditQuerySystemPolicy(new[] { subCategory }, 1, out p)) return -Marshal.GetLastWin32Error();
            try
            {
                var info = (AUDIT_POLICY_INFORMATION)Marshal.PtrToStructure(p, typeof(AUDIT_POLICY_INFORMATION));
                return (int)(info.AuditingInformation & 3);
            }
            finally { AuditFree(p); }
        }

        /// <summary>Sets the subcategory to exactly 0-3. Returns 0 or the Win32 error.</summary>
        public static int Set(Guid subCategory, int value)
        {
            if (value < 0 || value > 3) throw new ArgumentOutOfRangeException("value");
            Privileges.Enable("SeSecurityPrivilege");
            // NONE (4) clears both; SUCCESS (1) / FAILURE (2) set what is given. Clear first so the
            // result is exactly 'value' (setting 1 alone would keep an existing failure flag).
            var clear = new[] { new AUDIT_POLICY_INFORMATION { AuditSubCategoryGuid = subCategory, AuditingInformation = 4 } };
            if (!AuditSetSystemPolicy(clear, 1)) return Marshal.GetLastWin32Error();
            if (value == 0) return 0;
            var set = new[] { new AUDIT_POLICY_INFORMATION { AuditSubCategoryGuid = subCategory, AuditingInformation = (uint)value } };
            return AuditSetSystemPolicy(set, 1) ? 0 : Marshal.GetLastWin32Error();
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
        public string UserSid;
        public int SessionId = -1;
        public DateTime TakenUtc;
        public string Error;
    }

    /// <summary>One row of a Toolhelp process snapshot.</summary>
    public sealed class ProcEntry
    {
        public int Pid;
        public int ParentPid;
        public string Name;
    }

    /// <summary>
    /// A process handle held for the whole response. Acting only through it (never by PID again)
    /// rules out PID reuse: an open handle keeps the PID from being recycled.
    /// </summary>
    public sealed class Held : IDisposable
    {
        public int Pid;
        public IntPtr Handle;
        public string Image;
        public DateTime? CreatedUtc;
        public int ParentPid;
        public int Depth;
        public bool Frozen;
        public bool Killed;
        public bool Host;                 // parent that is a script host or copy tool: judged by who started it (D87)
        public void Dispose() { if (Handle != IntPtr.Zero) { Proc.Close(Handle); Handle = IntPtr.Zero; } }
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

        /// <summary>CPU time used so far, in ms; -1 if unknown.</summary>
        static double CpuOf(IntPtr h)
        {
            long c, e, k, u;
            return GetProcessTimes(h, out c, out e, out k, out u) ? (k + u) / 10000.0 : -1;
        }

        public static double CpuMs(Held h) { return h == null || h.Handle == IntPtr.Zero ? -1 : CpuOf(h.Handle); }

        /// <summary>CPU time (ms) of every process that can be asked, by process ID.</summary>
        public static Dictionary<int, double> CpuTimes()
        {
            var d = new Dictionary<int, double>();
            foreach (var p in ListAll())
            {
                if (p.Pid <= 4) continue;
                IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, p.Pid);
                if (h == IntPtr.Zero) continue;
                try { double ms = CpuOf(h); if (ms >= 0) d[p.Pid] = ms; } finally { CloseHandle(h); }
            }
            return d;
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
                    int chars = (ushort)Marshal.ReadInt16(buf) / 2;                              // UNICODE_STRING.Length has no sign: up to 32,767 characters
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

        [DllImport("kernel32.dll", SetLastError = true)] static extern bool ReadProcessMemory(IntPtr h, IntPtr address, byte[] buf, IntPtr size, out IntPtr read);

        static byte[] ReadAt(IntPtr h, long address, int size)
        {
            var b = new byte[size]; IntPtr n;
            return address != 0 && ReadProcessMemory(h, new IntPtr(address), b, new IntPtr(size), out n) && n.ToInt64() == size ? b : null;
        }

        /// <summary>
        /// The current folder of a process (its 64-bit process parameters; a 32-bit program has them too), or null. Only if
        /// it is still the program that was meant: the ID may belong to another one by now.
        /// </summary>
        public static string CurrentDirectoryOf(int pid, string image)
        {
            if (IntPtr.Size != 8) return null;
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | 0x0400 | 0x0010, false, pid);       // + PROCESS_QUERY_INFORMATION, PROCESS_VM_READ
            if (h == IntPtr.Zero) return null;
            int sz = Marshal.SizeOf(typeof(PROCESS_BASIC_INFORMATION)), ret;
            IntPtr buf = Marshal.AllocHGlobal(sz);
            try
            {
                if (!string.Equals(PathNorm.Normalize(ImageOf(h)), PathNorm.Normalize(image), StringComparison.OrdinalIgnoreCase)) return null;
                if (NtQueryInformationProcess(h, 0, buf, sz, out ret) != 0) return null;
                var pbi = (PROCESS_BASIC_INFORMATION)Marshal.PtrToStructure(buf, typeof(PROCESS_BASIC_INFORMATION));
                var b = ReadAt(h, pbi.PebBaseAddress.ToInt64() + 0x20, 8);                    // PEB.ProcessParameters
                if (b != null) b = ReadAt(h, BitConverter.ToInt64(b, 0) + 0x38, 16);          // .CurrentDirectory.DosPath: length, maximum, text
                if (b == null) return null;
                int len = BitConverter.ToUInt16(b, 0);
                b = len > 0 ? ReadAt(h, BitConverter.ToInt64(b, 8), len & ~1) : null;
                return b != null ? Encoding.Unicode.GetString(b) : null;
            }
            catch { return null; }
            finally { Marshal.FreeHGlobal(buf); CloseHandle(h); }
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
            s.UserSid = UserSidOf(pid);
            s.SessionId = SessionOf(pid);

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

        // ------------------------------------------------------------ held handles (response pipeline)
        const uint SYNCHRONIZE = 0x00100000;
        const uint TOKEN_QUERY = 0x0008;

        [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr h, uint code);
        [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);
        [DllImport("kernel32.dll")] static extern bool ProcessIdToSessionId(int pid, out int session);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr token, int cls, IntPtr buf, int len, out int ret);
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool Process32FirstW(IntPtr snap, ref PROCESSENTRY32W e);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool Process32NextW(IntPtr snap, ref PROCESSENTRY32W e);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct PROCESSENTRY32W
        {
            public uint dwSize; public uint cntUsage; public uint th32ProcessID; public IntPtr th32DefaultHeapID;
            public uint th32ModuleID; public uint cntThreads; public uint th32ParentProcessID; public int pcPriClassBase;
            public uint dwFlags; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExeFile;
        }

        internal static void Close(IntPtr h) { CloseHandle(h); }

        /// <summary>
        /// Opens a process for the response: suspend/resume, terminate, query, wait. No VM_READ: the
        /// command line comes from NtQueryInformationProcess(ProcessCommandLineInformation), which
        /// needs only limited query rights. Returns null if the process is gone or inaccessible.
        /// </summary>
        public static Held OpenHeld(int pid)
        {
            if (pid <= 4) return null;
            IntPtr h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, false, pid);
            if (h == IntPtr.Zero) h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, false, pid);   // still useful for the snapshot
            if (h == IntPtr.Zero) return null;
            var held = new Held { Pid = pid, Handle = h, Image = ImageOf(h), CreatedUtc = CreationOf(h), ParentPid = ParentOf(h) };
            if (WaitForSingleObject(h, 0) == 0) { held.Dispose(); return null; }      // already exited
            return held;
        }

        public static bool Freeze(Held h) { if (h == null || h.Handle == IntPtr.Zero) return false; h.Frozen = NtSuspendProcess(h.Handle) == 0; return h.Frozen; }
        public static bool Thaw(Held h) { if (h == null || h.Handle == IntPtr.Zero) return false; bool ok = NtResumeProcess(h.Handle) == 0; if (ok) h.Frozen = false; return ok; }

        /// <summary>TerminateProcess works on suspended processes. Waits up to waitMs for the exit.</summary>
        public static bool Kill(Held h, int waitMs)
        {
            if (h == null || h.Handle == IntPtr.Zero) return false;
            if (WaitForSingleObject(h.Handle, 0) == 0) { h.Killed = true; return true; }   // already gone
            if (!TerminateProcess(h.Handle, 0xC0DE5719)) return false;
            // Terminate was accepted; the exit itself is asynchronous, so wait a little for it.
            h.Killed = WaitForSingleObject(h.Handle, (uint)Math.Max(0, waitMs)) == 0;
            return true;
        }

        public static bool HasExited(Held h) { return h == null || h.Handle == IntPtr.Zero || WaitForSingleObject(h.Handle, 0) == 0; }

        /// <summary>Snapshot through an already-held handle (process frozen or not).</summary>
        public static ProcSnapshot SnapshotHeld(Held h)
        {
            if (h == null) return new ProcSnapshot { TakenUtc = DateTime.UtcNow, Error = "no handle" };
            var s = Snapshot(h.Pid);
            if (s.Error != null && h.Handle != IntPtr.Zero)
            {
                // The PID-based open can fail where our handle still works (e.g. rights).
                s.Error = null; s.Image = h.Image; s.CommandLine = CommandLineOf(h.Handle); s.ParentPid = h.ParentPid;
                if (h.CreatedUtc.HasValue) s.CreatedUtc = h.CreatedUtc.Value;
            }
            return s;
        }

        internal static string CommandLineOfHandle(IntPtr h) { return CommandLineOf(h); }

        public static int SessionOf(int pid) { int s; return ProcessIdToSessionId(pid, out s) ? s : -1; }

        public static string UserSidOf(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return null;
            IntPtr tok = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(h, TOKEN_QUERY, out tok)) return null;
                int len;
                GetTokenInformation(tok, 1, IntPtr.Zero, 0, out len);                   // TokenUser
                if (len <= 0) return null;
                IntPtr buf = Marshal.AllocHGlobal(len);
                try
                {
                    if (!GetTokenInformation(tok, 1, buf, len, out len)) return null;
                    return new SecurityIdentifier(Marshal.ReadIntPtr(buf)).Value;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            catch { return null; }
            finally { if (tok != IntPtr.Zero) CloseHandle(tok); CloseHandle(h); }
        }

        /// <summary>All processes (Toolhelp snapshot): PID, parent PID, file name. A few ms.</summary>
        public static List<ProcEntry> ListAll()
        {
            var list = new List<ProcEntry>();
            IntPtr snap = CreateToolhelp32Snapshot(0x2, 0);           // TH32CS_SNAPPROCESS
            if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return list;
            try
            {
                var e = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W)) };
                if (!Process32FirstW(snap, ref e)) return list;
                do { list.Add(new ProcEntry { Pid = (int)e.th32ProcessID, ParentPid = (int)e.th32ParentProcessID, Name = e.szExeFile }); }
                while (Process32NextW(snap, ref e));
            }
            finally { CloseHandle(snap); }
            return list;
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

    /// <summary>The window runs inside powershell.exe. Without a name of its own the taskbar shows it with PowerShell's icon.</summary>
    public static class Taskbar
    {
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern int SetCurrentProcessExplicitAppUserModelID(string id);
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern int GetCurrentProcessExplicitAppUserModelID(out IntPtr id);

        /// <summary>Has to be called before the process shows its first window.</summary>
        public static bool SetAppId(string id) { return SetCurrentProcessExplicitAppUserModelID(id) == 0; }

        public static string AppId()
        {
            IntPtr p; if (GetCurrentProcessExplicitAppUserModelID(out p) != 0) return null;
            try { return Marshal.PtrToStringUni(p); } finally { Marshal.FreeCoTaskMem(p); }
        }
    }

    public static class FileLinks
    {
        /// <summary>
        /// Hard-link count of a file; -1 if it does not exist (any more). Opens with FILE_READ_ATTRIBUTES only,
        /// which the ReadData SACLs do not audit, and does not follow a final reparse point.
        /// </summary>
        public static int Count(string path)
        {
            if (string.IsNullOrEmpty(path)) return -1;
            int err;
            using (var h = AnyFile.Open(path, AnyFile.FILE_READ_ATTRIBUTES, false, out err))
            {
                // Not found = gone. Access denied etc.: cannot tell, treat as one name; ContentProbe decides.
                if (h.IsInvalid) return (err == AnyFile.NotFound || err == AnyFile.NoPath) ? -1 : 1;
                var f = AnyFile.Facts(h);
                return f.Exists && !f.IsDirectory ? f.Links : 1;
            }
        }
    }

    /// <summary>
    /// Identity of a file version that a normal user cannot forge: volume, file ID and the last USN of the change
    /// journal. A user can put back the timestamp and size of a file they overwrote, but every write, rename or
    /// timestamp change gets a new USN from NTFS. (D53)
    /// </summary>
    public static class FileStamp
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool DeviceIoControl(Microsoft.Win32.SafeHandles.SafeFileHandle h, uint code, IntPtr inBuf, int inSize, byte[] outBuf, int outSize, out int returned, IntPtr overlapped);
        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        struct BY_HANDLE_FILE_INFORMATION
        {
            public uint Attributes; public long Created, Accessed, Written;
            public uint VolumeSerial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }
        const uint FSCTL_READ_FILE_USN_DATA = 0x000900EB;

        static string Read(string path, bool usn)
        {
            if (string.IsNullOrEmpty(path)) return null;
            int err;
            using (var h = AnyFile.Open(path, AnyFile.FILE_READ_ATTRIBUTES, true, out err))
            {
                BY_HANDLE_FILE_INFORMATION i;
                if (h.IsInvalid || !GetFileInformationByHandle(h, out i) || (i.Attributes & 0x10) != 0) return null;      // a folder is no file version
                string id = i.VolumeSerial.ToString("X8") + ":" + i.IndexHigh.ToString("X8") + i.IndexLow.ToString("X8");
                if (!usn) return id;
                long u = 0; int n;
                var buf = new byte[1024];
                // USN_RECORD_V2 has 8-byte file references (Usn at 24), V3 has 16-byte ones (Usn at 40).
                if (DeviceIoControl(h, FSCTL_READ_FILE_USN_DATA, IntPtr.Zero, 0, buf, buf.Length, out n, IntPtr.Zero) && n >= 48)
                    u = BitConverter.ToInt64(buf, BitConverter.ToUInt16(buf, 4) >= 3 ? 40 : 24);
                return id + ":" + u.ToString("X");       // no change journal (FAT, journal off): 0, only the ID counts
            }
        }

        /// <summary>"volume:fileId:usn"; null if the file cannot be opened.</summary>
        public static string Get(string path) { return Read(path, true); }

        const uint FSCTL_QUERY_USN_JOURNAL = 0x000900F4, FSCTL_READ_USN_JOURNAL = 0x000900BB, FSCTL_READ_UNPRIVILEGED_USN_JOURNAL = 0x000903AB;

        /// <summary>
        /// When NTFS last noted a change of this file: created, renamed, given new content, closed after writing. From the
        /// change journal, because a user can set every time in the file itself. A file that stays open gets one note per kind
        /// of change, not one per write. null = no journal, no such file, or the note is gone from the journal.
        /// </summary>
        public static DateTime? ChangedUtc(string path)
        {
            if (!Policy.IsLocalPath(path)) return null;
            try
            {
                string s = Read(path, true); if (s == null) return null;
                string[] p = s.Split(':');
                long usn = Convert.ToInt64(p[2], 16); if (usn == 0) return null;
                // Reading the journal as such takes a handle of the drive, which only an administrator gets. The other request
                // is for everyone and shows only files the caller may see.
                int err, n; string drive = path.Substring(0, 2);
                foreach (bool admin in new[] { true, false })
                    using (var v = AnyFile.OpenDrive(drive, admin, out err))
                    {
                        if (v.IsInvalid) continue;
                        var q = new byte[80];
                        if (!DeviceIoControl(v, FSCTL_QUERY_USN_JOURNAL, IntPtr.Zero, 0, q, q.Length, out n, IntPtr.Zero) || n < 56) continue;
                        IntPtr ask = Marshal.AllocHGlobal(40);                 // READ_USN_JOURNAL_DATA_V0
                        try
                        {
                            Marshal.WriteInt64(ask, 0, usn); Marshal.WriteInt32(ask, 8, -1); Marshal.WriteInt32(ask, 12, 0);
                            Marshal.WriteInt64(ask, 16, 0); Marshal.WriteInt64(ask, 24, 0); Marshal.WriteInt64(ask, 32, BitConverter.ToInt64(q, 0));
                            var buf = new byte[4096];
                            if (!DeviceIoControl(v, admin ? FSCTL_READ_USN_JOURNAL : FSCTL_READ_UNPRIVILEGED_USN_JOURNAL, ask, 40, buf, buf.Length, out n, IntPtr.Zero) || n < 8 + 60) continue;
                            // The next USN, then the records. Version 2: file 8, folder 16, USN 24, time 32.
                            if (BitConverter.ToUInt16(buf, 8 + 4) != 2 || BitConverter.ToInt64(buf, 8 + 24) != usn || BitConverter.ToInt64(buf, 8 + 8).ToString("X16") != p[1]) continue;
                            return DateTime.FromFileTimeUtc(BitConverter.ToInt64(buf, 8 + 32));
                        }
                        finally { Marshal.FreeHGlobal(ask); }
                    }
            }
            catch { }
            return null;
        }

        /// <summary>True if both paths lead to the same file (hard link, or one of them through a junction).</summary>
        public static bool SameFile(string a, string b)
        {
            string x = Read(a, false);
            return x != null && x == Read(b, false);
        }
    }

    /// <summary>
    /// Recognizes a credential store by its content, for a file in an armed folder under a name that is not on the
    /// list: a stealer can rename "Local State" to "x.tmp" (same folder, one hard link) before it reads it. (D53)
    /// </summary>
    public static class ContentProbe
    {
        [DllImport("kernel32.dll")] static extern uint GetFileType(Microsoft.Win32.SafeHandles.SafeFileHandle h);

        public const int MaxBytes = 1 << 20;
        /// <summary>What Look says about a file it may not open.</summary>
        public const string Closed = "a file whose permissions keep SpyCut out";
        /// <summary>What Look says about a private key. A key may have any name, so for the app "ssh" that is no disguise.</summary>
        public const string PrivateKey = "a private key (SSH)";
        // OpenSSH, PEM / PKCS#8 (also encrypted), ssh.com (RFC 4716 style) and PuTTY. Public keys and certificates do not match.
        static readonly System.Text.RegularExpressions.Regex KeyHeader = new System.Text.RegularExpressions.Regex(
            @"^(-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----|---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----|PuTTY-User-Key-File-\d+: )",
            System.Text.RegularExpressions.RegexOptions.Multiline | System.Text.RegularExpressions.RegexOptions.CultureInvariant);
        static readonly string[] SqliteTables = { "logins", "cookies", "credit_cards", "token_service", "moz_cookies", "nssPrivate", "nssPublic" };
        // Every string of a group must be present.
        static readonly string[][] TextMarkers = {
            new[] { "\"os_crypt\"", "\"encrypted_key\"" },      // Chromium / Electron Local State
            new[] { "\"encryptedPassword\"" },                   // Firefox logins.json
            new[] { "\"encryptedKey\"" },                        // Signal config.json
            new[] { "\"users\"", "\"AccountName\"" },            // Steam loginusers.vdf
            new[] { "\"ConnectCache\"" },                        // Steam config.vdf
            new[] { "<FileZilla3", "<Pass" } };                  // FileZilla sites
        static readonly string[] TextNames = { "a Chromium Local State (the key of saved passwords)", "Firefox saved logins", "a Signal key file", "Steam login users", "Steam login tokens", "FileZilla passwords" };

        /// <summary>What the bytes are, or null if they are no known credential store. Pure; for tests.</summary>
        public static string Identify(byte[] head, int count, byte[] tail)
        {
            if (head == null || count <= 0) return null;
            string s = Encoding.GetEncoding(28591).GetString(head, 0, count);
            if (s.StartsWith("TDF$", StringComparison.Ordinal)) return "a Telegram session file";
            if (s.StartsWith("SQLite format 3\0", StringComparison.Ordinal))
            {
                foreach (var t in SqliteTables)
                    foreach (var q in new[] { "CREATE TABLE " + t, "CREATE TABLE \"" + t + "\"" })
                    {
                        int i = s.IndexOf(q, StringComparison.Ordinal);
                        if (i < 0) continue;
                        char next = i + q.Length < s.Length ? s[i + q.Length] : ' ';
                        if (!char.IsLetterOrDigit(next) && next != '_') return "a browser database (table " + t + ")";
                    }
                return null;
            }
            for (int g = 0; g < TextMarkers.Length; g++)
            {
                bool all = true;
                foreach (var m in TextMarkers[g]) if (s.IndexOf(m, StringComparison.Ordinal) < 0) { all = false; break; }
                if (all) return TextNames[g];
            }
            if (KeyHeader.IsMatch(s)) return PrivateKey;
            // LevelDB table (.ldb): the last 8 bytes are its magic number
            if (tail != null && tail.Length == 8 && BitConverter.ToUInt64(tail, 0) == 0xdb4775248b80fb57UL) return "a LevelDB table (extension wallet or messenger tokens)";
            return null;
        }

        /// <summary>
        /// A SQLite write-ahead log holds the newest rows of its database (Firefox: the session cookies of today) but not
        /// the names of the tables. SQLite always calls it "database name" + "-wal"; anything else was renamed. Pure except
        /// for hasDatabase, which is asked about the database of a properly named log.
        /// </summary>
        public static bool IsStrayLog(byte[] head, int count, string path, Func<string, bool> hasDatabase)
        {
            if (head == null || count < 4 || head[0] != 0x37 || head[1] != 0x7f || head[2] != 0x06 || (head[3] != 0x82 && head[3] != 0x83)) return false;
            if (path == null || !path.EndsWith("-wal", StringComparison.OrdinalIgnoreCase)) return true;
            return !hasDatabase(path.Substring(0, path.Length - 4));
        }

        /// <summary>
        /// Looks at up to 1 MB of the file. Never follows a final link. Null = harmless, or not readable for a reason
        /// that says nothing. A file that someone keeps locked against everybody right after reading it is reported, and so
        /// is one whose permissions keep even a backup program out (encrypted for its owner, or about to be deleted).
        /// </summary>
        public static string Look(string path)
        {
            try
            {
                int err;
                using (var h = AnyFile.Open(path, AnyFile.GENERIC_READ, false, out err))
                {
                    if (h.IsInvalid) return err == AnyFile.SharingViolation ? "a file its reader keeps locked" : err == AnyFile.AccessDenied ? Closed : null;
                    if (GetFileType(h) != 1 || AnyFile.Facts(h).IsDirectory) return null;
                    using (var fs = new FileStream(h, FileAccess.Read, 1))
                    {
                        long len = fs.Length;
                        var buf = new byte[(int)Math.Min(len, MaxBytes)];
                        int n = 0, r;
                        while (n < buf.Length && (r = fs.Read(buf, n, buf.Length - n)) > 0) n += r;
                        byte[] tail = null;
                        if (len >= 48) { tail = new byte[8]; fs.Seek(-8, SeekOrigin.End); int k = 0; while (k < 8 && (r = fs.Read(tail, k, 8 - k)) > 0) k += r; }
                        return IsStrayLog(buf, n, path, AnyFile.Exists) ? "a SQLite write-ahead log" : Identify(buf, n, tail);
                    }
                }
            }
            catch { return null; }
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
            if (AnyFile.IsElsewhere(path)) return true;            // on a server: anybody may be able to change it, and nobody asks there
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

    /// <summary>
    /// Folders only administrators can change speak for a program that has been there for a while, not for one that has
    /// just appeared: many thieves are started with administrator rights and put themselves into Program Files or Windows. (D87)
    /// </summary>
    public static class NewFile
    {
        public const int Days = 30;
        const string TrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

        /// <summary>A date in the future is no proof of age either.</summary>
        public static bool IsRecent(DateTime createdUtc, DateTime nowUtc) { return createdUtc.Year > 1601 && (nowUtc - createdUtc).TotalDays < Days; }

        /// <summary>
        /// Did this program appear lately? Never true for files Windows installed (an update makes all of them new), for
        /// Store apps, whose files are often not signed one by one, for SpyCut's own folder, and for script hosts and copy
        /// tools (a new 7-Zip or Git is the user's, whoever misused it). False if it cannot be told.
        /// </summary>
        public static bool IsNew(string path)
        {
            try
            {
                if (Policy.RunsAnything(path, null)) return false;
                var f = AnyFile.Facts(path);
                if (!f.Exists || f.IsDirectory || !IsRecent(f.CreatedUtc, DateTime.UtcNow)) return false;
                if (Policy.IsUnder(path, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps"))) return false;
                if (Policy.IsUnder(path, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SpyCut"))) return false;
                var owner = File.GetAccessControl(path, AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                return owner != null && owner.Value != TrustedInstaller;
            }
            catch { return false; }
        }
    }

    public static class PathNorm
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern int QueryDosDevice(string device, StringBuilder target, int max);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern int GetLongPathName(string shortPath, StringBuilder longPath, int len);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern int GetShortPathName(string longPath, StringBuilder shortPath, int len);

        /// <summary>The 8.3 form of an existing path; the path itself if there is none.</summary>
        public static string Short(string p)
        {
            if (!Policy.IsLocalPath(p)) return p;
            var sb = new StringBuilder(1024); int n = GetShortPathName(p, sb, sb.Capacity);
            return n > 0 && n < sb.Capacity ? sb.ToString(0, n) : p;
        }

        static volatile KeyValuePair<string, string>[] _map;
        static long _lastRefresh;       // ticks; a device that is not in the map (a drive attached later) re-reads it, at most every 5 s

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
            System.Threading.Interlocked.Exchange(ref _lastRefresh, DateTime.UtcNow.Ticks);
        }

        static string FromDevice(string p)
        {
            var m = _map; if (m == null) { Refresh(); m = _map; }
            foreach (var kv in m) if (p.StartsWith(kv.Key, StringComparison.OrdinalIgnoreCase)) return kv.Value + p.Substring(kv.Key.Length);
            return null;
        }

        /// <summary>
        /// \Device\Mup\host\share\x, also with the parts of a mapped drive (\;LanmanRedirector\;Z:0123\), as \\host\share\x: the
        /// form QueryFullProcessImageName gives. Two spellings of one program would look like a reused process ID.
        /// </summary>
        static string FromServer(string p)
        {
            string rest = null;
            foreach (var dev in new[] { @"\Device\Mup\", @"\Device\LanmanRedirector\" }) if (p.StartsWith(dev, StringComparison.OrdinalIgnoreCase)) rest = p.Substring(dev.Length);
            if (rest == null) return null;
            while (rest.StartsWith(";", StringComparison.Ordinal)) { int i = rest.IndexOf('\\'); if (i < 0) return null; rest = rest.Substring(i + 1); }
            return rest.Length > 0 ? @"\\" + rest : null;
        }

        /// <summary>
        /// Canonical DOS form of a path from an event: maps NT device paths, strips \\?\ and \\.\ prefixes
        /// and expands 8.3 short names (so an alias cannot dodge the target list).
        /// </summary>
        public static string Normalize(string p)
        {
            if (string.IsNullOrEmpty(p)) return p;
            if (p.StartsWith(@"\??\")) p = p.Substring(4);
            else if ((p.StartsWith(@"\\?\") || p.StartsWith(@"\\.\")) && p.Length > 6 && p[5] == ':' && (p[6] == '\\' || p[6] == '/')) p = p.Substring(4);
            if (p.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
            {
                string dos = FromDevice(p);
                if (dos == null && DateTime.UtcNow.Ticks - System.Threading.Interlocked.Read(ref _lastRefresh) > 5 * TimeSpan.TicksPerSecond) { Refresh(); dos = FromDevice(p); }
                p = dos ?? FromServer(p) ?? p;
            }
            if (p.IndexOf('~') >= 0 && !AnyFile.IsElsewhere(p))      // asking for the long name opens the path
            {
                var sb = new StringBuilder(1024);
                int n = GetLongPathName(p, sb, sb.Capacity);
                if (n > 0 && n < sb.Capacity) p = sb.ToString(0, n);
            }
            // "file::$DATA" is the file itself
            if (p.EndsWith("::$DATA", StringComparison.OrdinalIgnoreCase)) p = p.Substring(0, p.Length - 7);
            return p;
        }
    }
}
