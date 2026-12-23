// SpyCut.Core - host-level helpers for the response pipeline:
//   TcpTable   - sockets with owning PIDs (GetExtendedTcpTable, ~1-2 ms; no CIM)
//   Sessions   - interactive sessions, alert message boxes (WTSSendMessage) and writing the Desktop
//                report AS THE SESSION USER (impersonation: SYSTEM never writes into a user-controlled
//                folder with its own rights, so a redirected or junctioned Desktop cannot be abused)
//   QuarantineOps - move-by-handle into quarantine, Deny-Execute in place, delayed move
//   FirewallLockdown - flips the pre-created block rules on through the HNetCfg.FwPolicy2 COM object

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace SpyCut.Core
{
    // ====================================================================== TCP table
    public sealed class TcpConn
    {
        public int Pid;
        public string Local;
        public int LocalPort;
        public string Remote;
        public int RemotePort;
        public string State;
        public override string ToString() { return Local + ":" + LocalPort + " -> " + Remote + ":" + RemotePort + " " + State + " (PID " + Pid + ")"; }
    }

    public static class TcpTable
    {
        [DllImport("iphlpapi.dll", SetLastError = true)]
        static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int af, int cls, uint reserved);

        static readonly string[] States = { "?", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB" };

        static int Port(uint p) { return (int)(((p & 0xFF) << 8) | ((p >> 8) & 0xFF)); }
        static string StateName(uint s) { return s < States.Length ? States[s] : s.ToString(); }

        /// <summary>IPv4 + IPv6 TCP sockets owned by the given PIDs (all sockets if pids is null).</summary>
        public static List<TcpConn> ForPids(ICollection<int> pids)
        {
            var list = new List<TcpConn>();
            Read(2, pids, list);
            Read(23, pids, list);
            return list;
        }

        static void Read(int af, ICollection<int> pids, List<TcpConn> list)
        {
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, 5, 0);          // TCP_TABLE_OWNER_PID_ALL
            for (int attempt = 0; attempt < 3 && size > 0; attempt++)
            {
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    uint rc = GetExtendedTcpTable(buf, ref size, false, af, 5, 0);
                    if (rc == 122) continue;                                         // ERROR_INSUFFICIENT_BUFFER: grew meanwhile
                    if (rc != 0) return;
                    int n = Marshal.ReadInt32(buf);
                    if (af == 2)
                    {
                        for (int i = 0; i < n; i++)
                        {
                            IntPtr row = IntPtr.Add(buf, 4 + i * 24);
                            int pid = Marshal.ReadInt32(row, 20);
                            if (pids != null && !pids.Contains(pid)) continue;
                            list.Add(new TcpConn
                            {
                                Pid = pid, State = StateName((uint)Marshal.ReadInt32(row, 0)),
                                Local = new IPAddress((uint)Marshal.ReadInt32(row, 4)).ToString(), LocalPort = Port((uint)Marshal.ReadInt32(row, 8)),
                                Remote = new IPAddress((uint)Marshal.ReadInt32(row, 12)).ToString(), RemotePort = Port((uint)Marshal.ReadInt32(row, 16))
                            });
                        }
                    }
                    else
                    {
                        for (int i = 0; i < n; i++)
                        {
                            IntPtr row = IntPtr.Add(buf, 4 + i * 56);
                            int pid = Marshal.ReadInt32(row, 52);
                            if (pids != null && !pids.Contains(pid)) continue;
                            var la = new byte[16]; var ra = new byte[16];
                            Marshal.Copy(row, la, 0, 16); Marshal.Copy(IntPtr.Add(row, 24), ra, 0, 16);
                            list.Add(new TcpConn
                            {
                                Pid = pid, State = StateName((uint)Marshal.ReadInt32(row, 48)),
                                Local = new IPAddress(la).ToString(), LocalPort = Port((uint)Marshal.ReadInt32(row, 20)),
                                Remote = new IPAddress(ra).ToString(), RemotePort = Port((uint)Marshal.ReadInt32(row, 44))
                            });
                        }
                    }
                    return;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
        }
    }

    // ====================================================================== sessions
    public sealed class SessionInfo
    {
        public int SessionId;
        public string State;          // Active | Disconnected | ...
        public string WinStation;
        public string User;           // DOMAIN\user
        public string UserSid;
        public string ClientName;
        public string ClientAddress;
        public string Protocol;       // console | rdp | other
    }

    public static class Sessions
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WTS_SESSION_INFOW { public int SessionId; [MarshalAs(UnmanagedType.LPWStr)] public string pWinStationName; public int State; }

        [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSEnumerateSessionsW(IntPtr server, int reserved, int version, out IntPtr info, out int count);
        [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr p);
        [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQuerySessionInformationW(IntPtr server, int session, int cls, out IntPtr buf, out int bytes);
        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool WTSSendMessageW(IntPtr server, int session, string title, int titleBytes, string msg, int msgBytes, int style, int timeout, out int response, bool wait);
        [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(int session, out IntPtr token);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

        static readonly string[] StateNames = { "Active", "Connected", "ConnectQuery", "Shadow", "Disconnected", "Idle", "Listen", "Reset", "Down", "Init" };

        static string QueryString(int session, int cls)
        {
            IntPtr buf; int bytes;
            if (!WTSQuerySessionInformationW(IntPtr.Zero, session, cls, out buf, out bytes)) return null;
            try { return Marshal.PtrToStringUni(buf); } finally { WTSFreeMemory(buf); }
        }

        static string ClientAddress(int session)
        {
            IntPtr buf; int bytes;
            if (!WTSQuerySessionInformationW(IntPtr.Zero, session, 14, out buf, out bytes)) return null;   // WTSClientAddress
            try
            {
                int af = Marshal.ReadInt32(buf);
                var a = new byte[20]; Marshal.Copy(IntPtr.Add(buf, 4), a, 0, 20);
                if (af == 2) return a[2] + "." + a[3] + "." + a[4] + "." + a[5];
                return null;
            }
            finally { WTSFreeMemory(buf); }
        }

        static string ProtocolOf(int session)
        {
            IntPtr buf; int bytes;
            if (!WTSQuerySessionInformationW(IntPtr.Zero, session, 16, out buf, out bytes)) return null;   // WTSClientProtocolType
            try { int t = Marshal.ReadInt16(buf); return t == 0 ? "console" : t == 2 ? "rdp" : "other"; }
            finally { WTSFreeMemory(buf); }
        }

        /// <summary>Sessions with a logged-on user (session 0 and listeners excluded).</summary>
        public static List<SessionInfo> List()
        {
            var list = new List<SessionInfo>();
            IntPtr info; int count;
            if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out info, out count)) return list;
            try
            {
                int sz = Marshal.SizeOf(typeof(WTS_SESSION_INFOW));
                for (int i = 0; i < count; i++)
                {
                    var s = (WTS_SESSION_INFOW)Marshal.PtrToStructure(IntPtr.Add(info, i * sz), typeof(WTS_SESSION_INFOW));
                    if (s.SessionId == 0) continue;
                    string user = QueryString(s.SessionId, 5);                         // WTSUserName
                    if (string.IsNullOrEmpty(user)) continue;
                    string dom = QueryString(s.SessionId, 7);                          // WTSDomainName
                    var si = new SessionInfo
                    {
                        SessionId = s.SessionId, WinStation = s.pWinStationName,
                        State = s.State >= 0 && s.State < StateNames.Length ? StateNames[s.State] : s.State.ToString(),
                        User = string.IsNullOrEmpty(dom) ? user : dom + "\\" + user,
                        ClientName = QueryString(s.SessionId, 10), ClientAddress = ClientAddress(s.SessionId), Protocol = ProtocolOf(s.SessionId)
                    };
                    try { si.UserSid = ((SecurityIdentifier)new NTAccount(si.User).Translate(typeof(SecurityIdentifier))).Value; } catch { }
                    list.Add(si);
                }
            }
            finally { WTSFreeMemory(info); }
            return list;
        }

        /// <summary>Non-blocking message box in one session (works on Home editions, no helper process).</summary>
        public static bool SendMessage(int sessionId, string title, string text)
        {
            int resp;
            // MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST
            return WTSSendMessageW(IntPtr.Zero, sessionId, title, title.Length * 2, text, text.Length * 2, 0x30 | 0x10000 | 0x40000, 0, out resp, false);
        }

        /// <summary>
        /// Writes a file with the rights of the user logged on to the session (WTSQueryUserToken,
        /// needs SYSTEM). Without a token (not SYSTEM), writes directly only if the caller IS that user.
        /// </summary>
        public static string WriteFileAsUser(int sessionId, string userSid, string path, byte[] content, bool overwrite)
        {
            Privileges.Enable("SeTcbPrivilege");
            IntPtr tok;
            if (WTSQueryUserToken(sessionId, out tok))
            {
                try
                {
                    using (var id = new WindowsIdentity(tok))
                    using (id.Impersonate())
                        return Write(path, content, overwrite);
                }
                finally { CloseHandle(tok); }
            }
            var me = WindowsIdentity.GetCurrent().User;
            if (me != null && userSid != null && string.Equals(me.Value, userSid, StringComparison.OrdinalIgnoreCase)) return Write(path, content, overwrite);
            return "no user token for session " + sessionId + " (error " + Marshal.GetLastWin32Error() + ")";
        }

        static string Write(string path, byte[] content, bool overwrite)
        {
            try
            {
                using (var fs = new FileStream(path, overwrite ? FileMode.Create : FileMode.CreateNew, FileAccess.Write, FileShare.Read))
                    fs.Write(content, 0, content.Length);
                return null;
            }
            catch (Exception ex) { return ex.Message; }
        }
    }

    // ====================================================================== quarantine
    public sealed class QuarantineResult
    {
        public bool Moved;            // file is now in the quarantine folder
        public bool Locked;           // could not be opened for the move (in use / mapped)
        public bool Gone;             // file does not exist (e.g. Defender removed it)
        public string Method;         // rename | copy+delete
        public string Sha256;
        public long Size;
        public string OriginalSddl;
        public string Destination;
        public string Error;
    }

    public static class QuarantineOps
    {
        const uint DELETE = 0x00010000, READ_CONTROL = 0x00020000, WRITE_DAC = 0x00040000, WRITE_OWNER = 0x00080000, GENERIC_READ = 0x80000000;
        const uint FILE_SHARE_READ = 1, OPEN_EXISTING = 3, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000, FILE_ATTRIBUTE_REPARSE_POINT = 0x400;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
        [DllImport("ntdll.dll")] static extern int NtSetInformationFile(SafeFileHandle h, IntPtr iosb, IntPtr info, int len, int cls);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetFileInformationByHandle(SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool MoveFileExW(string from, string to, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder buf, uint len, uint flags);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetKernelObjectSecurity(SafeFileHandle h, uint info, byte[] sd, uint len, out uint needed);
        [DllImport("advapi32.dll")] static extern uint SetSecurityInfo(SafeFileHandle h, int type, uint info, IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetSecurityDescriptorDacl(IntPtr sd, out bool present, out IntPtr dacl, out bool defaulted);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetSecurityDescriptorOwner(IntPtr sd, out IntPtr owner, out bool defaulted);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetSecurityDescriptorGroup(IntPtr sd, out IntPtr group, out bool defaulted);

        const uint FILE_SHARE_WRITE = 2, FILE_SHARE_DELETE = 4, FILE_FLAG_BACKUP_SEMANTICS = 0x02000000, SYNCHRONIZE = 0x00100000, FILE_ADD_FILE = 0x2, FILE_TRAVERSE = 0x20;
        const uint OWNER_SECURITY_INFORMATION = 1, GROUP_SECURITY_INFORMATION = 2, DACL_SECURITY_INFORMATION = 4;
        const uint PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000, UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000;

        [StructLayout(LayoutKind.Sequential, Pack = 4)]      // FILETIME is two DWORDs: no 8-byte alignment
        struct BY_HANDLE_FILE_INFORMATION
        {
            public uint Attributes; public long Created; public long Accessed; public long Written; public uint Volume;
            public uint SizeHigh; public uint SizeLow; public uint Links; public uint IndexHigh; public uint IndexLow;
        }

        /// <summary>SYSTEM + Administrators full control, Deny Everyone Execute, owner Administrators, no inheritance.</summary>
        public static FileSecurity QuarantineSecurity()
        {
            var fs = new FileSecurity();
            fs.SetAccessRuleProtection(true, false);
            var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            fs.AddAccessRule(new FileSystemAccessRule(everyone, FileSystemRights.ExecuteFile, AccessControlType.Deny));
            fs.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, AccessControlType.Allow));
            fs.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, AccessControlType.Allow));
            fs.SetOwner(admins);
            return fs;
        }

        static string NtPath(string dos) { return dos.StartsWith(@"\\?\") ? @"\??\" + dos.Substring(4) : @"\??\" + dos; }

        /// <summary>Where an open handle really points (DOS form), or null.</summary>
        public static string FinalPath(SafeFileHandle h)
        {
            var sb = new StringBuilder(1024);
            uint n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);       // FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
            if (n == 0 || n >= sb.Capacity) return null;
            string p = sb.ToString();
            if (p.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + p.Substring(8);
            if (p.StartsWith(@"\\?\")) return p.Substring(4);
            return p;
        }

        public static bool SamePath(string a, string b)
        {
            if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b)) return false;
            return string.Equals(PathNorm.Normalize(a).TrimEnd('\\'), PathNorm.Normalize(b).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Opens a path and checks that the handle really is that path. A folder above it that was swapped for a
        /// junction (after any earlier check) makes the open land elsewhere: then the handle is closed and null
        /// returned. The final component is never followed if it is a reparse point.
        /// </summary>
        public static SafeFileHandle OpenChecked(string path, uint access, uint share, bool directory, out string error)
        {
            uint flags = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;     // backup semantics: directories, and SeRestore/SeBackup apply
            var h = CreateFileW(path, access, share, IntPtr.Zero, OPEN_EXISTING, flags, IntPtr.Zero);
            if (h.IsInvalid) { error = "open failed (error " + Marshal.GetLastWin32Error() + ")"; h.Dispose(); return null; }
            string fp = FinalPath(h);
            if (!SamePath(fp, path)) { h.Dispose(); error = "the path now leads to " + (fp ?? "an unknown place") + " (a folder above it was replaced by a link?); refused"; return null; }
            BY_HANDLE_FILE_INFORMATION bh;
            if (GetFileInformationByHandle(h, out bh) && (bh.Attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) { h.Dispose(); error = "the path leads to a reparse point (junction or link); refused"; return null; }
            error = null; return h;
        }

        /// <summary>Owner, group and DACL of an open object as SDDL.</summary>
        public static string GetSddl(SafeFileHandle h)
        {
            uint info = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, need;
            GetKernelObjectSecurity(h, info, null, 0, out need);
            if (need == 0) return null;
            var buf = new byte[need];
            if (!GetKernelObjectSecurity(h, info, buf, need, out need)) return null;
            return new RawSecurityDescriptor(buf, 0).GetSddlForm(AccessControlSections.Access | AccessControlSections.Owner | AccessControlSections.Group);
        }

        /// <summary>Applies owner/group (if present and wanted) and the DACL of an SDDL through an open handle. null or an error.</summary>
        public static string ApplySddl(SafeFileHandle h, string sddl, bool ownerAndGroup)
        {
            var rsd = new RawSecurityDescriptor(sddl);
            var bin = new byte[rsd.BinaryLength]; rsd.GetBinaryForm(bin, 0);
            var pin = GCHandle.Alloc(bin, GCHandleType.Pinned);
            try
            {
                IntPtr sd = pin.AddrOfPinnedObject(), dacl, owner, group; bool present, def;
                GetSecurityDescriptorDacl(sd, out present, out dacl, out def);
                GetSecurityDescriptorOwner(sd, out owner, out def);
                GetSecurityDescriptorGroup(sd, out group, out def);
                uint info = 0;
                if (present) info |= DACL_SECURITY_INFORMATION | ((rsd.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0 ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION);
                if (ownerAndGroup && owner != IntPtr.Zero) info |= OWNER_SECURITY_INFORMATION;
                if (ownerAndGroup && group != IntPtr.Zero) info |= GROUP_SECURITY_INFORMATION;
                if (info == 0) return null;
                uint rc = SetSecurityInfo(h, 1, info, owner, group, dacl, IntPtr.Zero);       // SE_FILE_OBJECT
                return rc == 0 ? null : "SetSecurityInfo failed (error " + rc + ")";
            }
            finally { pin.Free(); }
        }

        static FileSystemAccessRule DenyExecute() { return new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.ExecuteFile, AccessControlType.Deny); }

        /// <summary>
        /// Deny Everyone ExecuteFile on a file that cannot be moved, through checked handles only (taking ownership
        /// first if needed). originalSddl = owner, group and DACL before any change, for a later restore.
        /// </summary>
        public static string DenyExecuteByHandle(string path, out string originalSddl)
        {
            originalSddl = null;
            Privileges.Enable("SeRestorePrivilege"); Privileges.Enable("SeTakeOwnershipPrivilege");
            string err;
            const uint ALL_SHARE = 7;
            var h = OpenChecked(path, READ_CONTROL | WRITE_DAC | SYNCHRONIZE, ALL_SHARE, false, out err);
            if (h == null)
            {
                using (var ho = OpenChecked(path, READ_CONTROL | WRITE_OWNER | SYNCHRONIZE, ALL_SHARE, false, out err))
                {
                    if (ho == null) return "deny-execute: " + err;
                    originalSddl = GetSddl(ho);
                    string e2 = ApplySddl(ho, "O:BA", true);
                    if (e2 != null) return "deny-execute: taking ownership failed: " + e2;
                }
                h = OpenChecked(path, READ_CONTROL | WRITE_DAC | SYNCHRONIZE, ALL_SHARE, false, out err);
                if (h == null) return "deny-execute (after taking ownership): " + err;
            }
            using (h)
            {
                string cur = GetSddl(h);
                if (originalSddl == null) originalSddl = cur;
                var fs = new FileSecurity();
                fs.SetSecurityDescriptorSddlForm(cur, AccessControlSections.Access);
                fs.AddAccessRule(DenyExecute());
                return ApplySddl(h, fs.GetSecurityDescriptorSddlForm(AccessControlSections.Access), false);
            }
        }

        /// <summary>Owner, group and DACL of a file as SDDL, read through a checked handle; null if it cannot be opened.</summary>
        public static string GetSddlByPath(string path)
        {
            Privileges.Enable("SeBackupPrivilege");
            string err;
            using (var h = OpenChecked(path, READ_CONTROL | SYNCHRONIZE, 7, false, out err)) { return h == null ? null : GetSddl(h); }
        }

        public static string QuarantineSddl() { return QuarantineSecurity().GetSecurityDescriptorSddlForm(AccessControlSections.Access | AccessControlSections.Owner); }

        /// <summary>Puts back an ACL (SDDL) on a file in place, through a checked handle.</summary>
        public static string ApplySddlByPath(string path, string sddl, bool ownerAndGroup)
        {
            Privileges.Enable("SeRestorePrivilege"); Privileges.Enable("SeTakeOwnershipPrivilege");
            string err;
            using (var h = OpenChecked(path, READ_CONTROL | WRITE_DAC | WRITE_OWNER | SYNCHRONIZE, 7, false, out err))
            {
                if (h == null) return err;
                return ApplySddl(h, sddl, ownerAndGroup);
            }
        }

        /// <summary>
        /// Moves a file from the (admin-only) quarantine folder to dest. The destination folder is opened and
        /// checked first and held without delete sharing (it cannot be renamed or replaced meanwhile); the file
        /// is renamed relative to that folder handle, so a junction swapped in later cannot redirect it.
        /// </summary>
        public static string MoveOutByHandle(string source, string dest)
        {
            Privileges.Enable("SeRestorePrivilege"); Privileges.Enable("SeTakeOwnershipPrivilege");
            string err;
            string dir = Path.GetDirectoryName(dest), leaf = Path.GetFileName(dest);
            if (string.IsNullOrEmpty(dir) || string.IsNullOrEmpty(leaf)) return "bad destination";
            using (var hd = OpenChecked(dir, READ_CONTROL | FILE_ADD_FILE | FILE_TRAVERSE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, true, out err))
            {
                if (hd == null) return "destination folder: " + err;
                using (var hf = OpenChecked(source, DELETE | READ_CONTROL | SYNCHRONIZE, FILE_SHARE_READ, false, out err))
                {
                    if (hf == null) return "quarantined file: " + err;
                    // FILE_RENAME_INFORMATION { BOOLEAN ReplaceIfExists; HANDLE RootDirectory; ULONG FileNameLength; WCHAR FileName[] }
                    byte[] name = Encoding.Unicode.GetBytes(leaf);
                    int offRoot = IntPtr.Size, offLen = 2 * IntPtr.Size, offName = offLen + 4;
                    var data = new byte[offName + name.Length + 2];
                    data[0] = 0;                                                          // never replace
                    long root = hd.DangerousGetHandle().ToInt64();
                    if (IntPtr.Size == 8) BitConverter.GetBytes(root).CopyTo(data, offRoot); else BitConverter.GetBytes((int)root).CopyTo(data, offRoot);
                    BitConverter.GetBytes(name.Length).CopyTo(data, offLen);
                    name.CopyTo(data, offName);
                    int st = SetInfo(hf, data, 10);
                    if (st == unchecked((int)0xC00000D4)) return "the quarantine and the original folder are on different volumes; move it back by hand";
                    return st == 0 ? null : "rename failed (NTSTATUS 0x" + st.ToString("X8") + ")";
                }
            }
        }

        static int SetInfo(SafeFileHandle h, byte[] data, int cls)
        {
            IntPtr iosb = Marshal.AllocHGlobal(IntPtr.Size * 2);
            IntPtr buf = Marshal.AllocHGlobal(data.Length);
            try { Marshal.Copy(data, 0, buf, data.Length); return NtSetInformationFile(h, iosb, buf, data.Length, cls); }
            finally { Marshal.FreeHGlobal(buf); Marshal.FreeHGlobal(iosb); }
        }

        static int RenameByHandle(SafeFileHandle h, string dest)
        {
            // FILE_RENAME_INFORMATION { BOOLEAN ReplaceIfExists; HANDLE RootDirectory; ULONG FileNameLength; WCHAR FileName[]; }
            byte[] name = Encoding.Unicode.GetBytes(NtPath(dest));
            int offLen = 2 * IntPtr.Size, offName = offLen + 4;
            var data = new byte[offName + name.Length + 2];
            data[0] = 0;                                              // never replace an existing file
            BitConverter.GetBytes(name.Length).CopyTo(data, offLen);
            name.CopyTo(data, offName);
            return SetInfo(h, data, 10);                              // FileRenameInformation
        }

        static int DeleteByHandle(SafeFileHandle h) { return SetInfo(h, new byte[] { 1 }, 13); }   // FileDispositionInformation

        /// <summary>
        /// Moves the file at 'source' to 'dest' through ONE handle: open (no write/delete sharing, reparse
        /// points not followed), hash, record the ACL, rename by handle (or copy + delete-on-handle across
        /// volumes), then lock down the ACL. Nobody can swap the file between hashing and moving.
        /// verify(path) runs while the handle is held (e.g. the signature check) and may veto with a reason.
        /// </summary>
        public static QuarantineResult MoveByHandle(string source, string destDir, Func<string, string> verify)
        {
            var r = new QuarantineResult();
            string dest = null;
            // Backup semantics with both privileges: the thief may have taken SYSTEM out of the permissions of its program.
            Privileges.Enable("SeBackupPrivilege"); Privileges.Enable("SeRestorePrivilege"); Privileges.Enable("SeTakeOwnershipPrivilege");
            using (var h = CreateFileW(source, DELETE | GENERIC_READ | READ_CONTROL | WRITE_DAC | WRITE_OWNER, FILE_SHARE_READ, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero))
            {
                if (h.IsInvalid)
                {
                    int err = Marshal.GetLastWin32Error();
                    r.Locked = err == 32 || err == 33 || err == 5;        // sharing / lock violation, access denied
                    r.Gone = err == 2 || err == 3;
                    r.Error = r.Gone ? "file not found" : "open failed (error " + err + ")";
                    return r;
                }
                string fp = FinalPath(h);
                if (!SamePath(fp, source)) { r.Error = "the path now leads to " + (fp ?? "an unknown place") + " (a folder above it was replaced by a link?); not moved"; return r; }
                BY_HANDLE_FILE_INFORMATION bh;
                if (!GetFileInformationByHandle(h, out bh) || (bh.Attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) { r.Error = "file is a reparse point; not moved"; return r; }
                if ((bh.Attributes & 0x10) != 0) { r.Error = "this is a folder, not a file; not moved"; return r; }
                using (var fs = new FileStream(h, FileAccess.Read))
                {
                    try { r.OriginalSddl = fs.GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access | AccessControlSections.Owner | AccessControlSections.Group); } catch { }
                    r.Size = fs.Length;
                    using (var sha = System.Security.Cryptography.SHA256.Create()) r.Sha256 = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
                    dest = Path.Combine(destDir, r.Sha256 + ".bin");
                    if (File.Exists(dest)) dest = Path.Combine(destDir, r.Sha256 + "-" + DateTime.UtcNow.Ticks + ".bin");
                    r.Destination = dest;
                    if (verify != null)
                    {
                        // A PowerShell callback that returns $null arrives here as "" ([string]$null):
                        // only a non-empty reason is a veto.
                        string veto = verify(source);
                        if (!string.IsNullOrWhiteSpace(veto)) { r.Error = veto; return r; }
                    }
                    int st = RenameByHandle(h, dest);
                    if (st == 0) r.Method = "rename";
                    else if (st == unchecked((int)0xC00000D4))            // STATUS_NOT_SAME_DEVICE: another volume
                    {
                        fs.Position = 0;
                        using (var outFs = new FileStream(dest, FileMode.CreateNew, FileAccess.Write, FileShare.None)) fs.CopyTo(outFs);
                        int del = DeleteByHandle(h);
                        if (del != 0)
                        {
                            File.Delete(dest);
                            r.Locked = true; r.Error = "copied but the original cannot be deleted (in use, NTSTATUS 0x" + del.ToString("X8") + ")";
                            return r;
                        }
                        r.Method = "copy+delete";
                    }
                    else { r.Locked = st == unchecked((int)0xC0000043) || st == unchecked((int)0xC0000022); r.Error = "rename failed (NTSTATUS 0x" + st.ToString("X8") + ")"; return r; }
                    r.Moved = true;
                    try { fs.SetAccessControl(QuarantineSecurity()); }
                    catch (Exception ex) { r.Error = "moved, but the quarantine ACL could not be set: " + ex.Message; }
                }
            }
            if (r.Moved && r.Method == "copy+delete") { try { File.SetAccessControl(dest, QuarantineSecurity()); } catch { } }
            return r;
        }
    }

    // ====================================================================== firewall lockdown
    public sealed class LockdownResult
    {
        public bool Ok;
        public string Method;              // wfp+firewall | wfp | firewall
        public List<string> RulesEnabled = new List<string>();
        public List<int> ProfilesTurnedOn = new List<int>();
        public string Error;               // set when the lockdown failed (no layer holds)
        public string Warning;             // set when one layer failed but another holds
        public double Ms;
        public bool WfpAttempted, WfpOk, FirewallOk;
        public int WfpFilters;
        public double WfpMs;
        public double BlockMs = -1;        // until the first layer that holds was in place
        public string WfpError, FirewallError;
    }

    public interface ILockdown { LockdownResult Apply(); }

    /// <summary>
    /// Enables the block rules that install.ps1 pre-created (disabled) and turns firewall profiles on
    /// if they were off. COM through IDispatch: tens of ms, versus 1-2.5 s for New-NetFirewallRule.
    /// </summary>
    public sealed class FirewallLockdown : ILockdown
    {
        public string[] RuleNames = new string[0];
        public bool EnsureProfiles = true;
        static readonly int[] Profiles = { 1, 2, 4 };          // NET_FW_PROFILE2_DOMAIN / PRIVATE / PUBLIC

        static object Get(object o, string name, params object[] args) { return o.GetType().InvokeMember(name, BindingFlags.GetProperty, null, o, args); }
        static void Set(object o, string name, params object[] args) { o.GetType().InvokeMember(name, BindingFlags.SetProperty, null, o, args); }
        static object Call(object o, string name, params object[] args) { return o.GetType().InvokeMember(name, BindingFlags.InvokeMethod, null, o, args); }
        static void Release(object o) { if (o != null && Marshal.IsComObject(o)) { try { Marshal.ReleaseComObject(o); } catch { } } }

        public LockdownResult Apply()
        {
            var r = new LockdownResult { Method = "firewall" };
            if (RuleNames == null || RuleNames.Length == 0) { r.Error = "no pre-created block rules (install could not create them)"; return r; }
            var sw = System.Diagnostics.Stopwatch.StartNew();
            object pol = null, rules = null;
            try
            {
                var t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true);
                pol = Activator.CreateInstance(t);
                int modify = Convert.ToInt32(Get(pol, "LocalPolicyModifyState"));
                if (modify == 1) { r.Error = "Group Policy overrides local firewall rules (LocalPolicyModifyState = 1)"; return r; }
                rules = Get(pol, "Rules");
                foreach (var n in RuleNames)
                {
                    object rule = null;
                    try
                    {
                        rule = Call(rules, "Item", n);
                        Set(rule, "Enabled", true);
                        if (Convert.ToBoolean(Get(rule, "Enabled"))) r.RulesEnabled.Add(n);
                    }
                    catch (Exception ex) { r.Error = (r.Error == null ? "" : r.Error + "; ") + "rule '" + n + "': " + Unwrap(ex); }
                    finally { Release(rule); }
                }
                if (EnsureProfiles)
                {
                    foreach (int p in Profiles)
                    {
                        if (Convert.ToBoolean(Get(pol, "FirewallEnabled", p))) continue;
                        Set(pol, "FirewallEnabled", p, true);
                        if (Convert.ToBoolean(Get(pol, "FirewallEnabled", p))) r.ProfilesTurnedOn.Add(p);
                        else r.Error = (r.Error == null ? "" : r.Error + "; ") + "firewall profile " + p + " could not be turned on";
                    }
                }
                r.Ok = RuleNames.Length > 0 && r.RulesEnabled.Count == RuleNames.Length && r.Error == null;
            }
            catch (Exception ex) { r.Error = "firewall COM: " + Unwrap(ex); }
            finally { Release(rules); Release(pol); r.Ms = sw.Elapsed.TotalMilliseconds; }
            return r;
        }

        /// <summary>Names of the given rules that exist and are enabled (watchdog / status).</summary>
        public static Dictionary<string, bool> Query(string[] names)
        {
            var d = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            object pol = null, rules = null;
            try
            {
                pol = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true));
                rules = Get(pol, "Rules");
                foreach (var n in names)
                {
                    object rule = null;
                    try { rule = Call(rules, "Item", n); d[n] = Convert.ToBoolean(Get(rule, "Enabled")); }
                    catch { }
                    finally { Release(rule); }
                }
            }
            finally { Release(rules); Release(pol); }
            return d;
        }

        static string Unwrap(Exception ex)
        {
            while (ex is TargetInvocationException && ex.InnerException != null) ex = ex.InnerException;
            return ex.Message;
        }
    }
}
