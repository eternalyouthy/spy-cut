// SpyCut.Core - reading files whose owner does not want them read (D71).
//   A user owns the files in the profile and can take SYSTEM and Administrators out of a file's permissions without
//   being an administrator. An ordinary open then fails with "access denied", and a check that fails looks just like a
//   check that found nothing. Backup programs read such files with SeBackupPrivilege, which SYSTEM and administrators
//   hold but have switched off; together with FILE_FLAG_BACKUP_SEMANTICS it opens them here too.

using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SpyCut.Core
{
    /// <summary>Size, times and kind of a file or folder.</summary>
    public sealed class FileFacts
    {
        public bool Exists;            // it is there; false also when the name could not be looked up at all (see Error)
        public bool IsDirectory;
        public bool IsLink;            // reparse point; only with followLinks = false
        public long Length = -1;
        public long WriteTicks;        // LastWriteTimeUtc.Ticks, the same number FileInfo gives
        public DateTime CreatedUtc;
        public int Links = 1;
        public int Error;              // Win32 error of the open, 0 = opened
    }

    public static class AnyFile
    {
        public const uint GENERIC_READ = 0x80000000, FILE_READ_ATTRIBUTES = 0x80;
        const uint SHARE_ALL = 7, OPEN_EXISTING = 3, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000, FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        public const int NotFound = 2, NoPath = 3, AccessDenied = 5, SharingViolation = 32, ElsewhereError = 53;      // 53: "the network path was not found"

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info);
        [DllImport("kernel32.dll")] static extern uint GetFileType(SafeFileHandle h);
        [StructLayout(LayoutKind.Sequential, Pack = 4)]      // FILETIME is two DWORDs: no 8-byte alignment
        struct BY_HANDLE_FILE_INFORMATION
        {
            public uint Attributes; public long Created, Accessed, Written;
            public uint VolumeSerial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        static bool Sep(char c) { return c == '\\' || c == '/'; }

        /// <summary>
        /// Does this name lead off the drives of this PC: a server in any spelling (\\host\share, //host/share, \\?\UNC\host,
        /// \\?\GLOBALROOT\...), a pipe or a device? Names out of events, command lines and logs are untrusted, and Windows
        /// signs in to a server with the account of the PC as soon as SYSTEM asks for a file there. Only text is looked at.
        /// </summary>
        public static bool IsElsewhere(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            if (path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) return true;      // PathNorm turned every drive it knows into X:\
            if (path.Length < 2 || !Sep(path[0]) || !Sep(path[1])) return false;
            if (path.Length < 5 || (path[2] != '?' && path[2] != '.') || !Sep(path[3])) return true;
            string rest = path.Substring(4);
            foreach (var part in rest.Split('\\', '/')) if (part == "..") return true;               // \\.\C:\..\UNC\host is a server again
            if (rest.Length > 2 && rest[1] == ':' && Sep(rest[2])) return false;
            Guid g; int end = rest.IndexOf('}');
            return !(rest.StartsWith("Volume{", StringComparison.OrdinalIgnoreCase) && end > 0 && rest.Length > end + 1 && Sep(rest[end + 1]) && Guid.TryParse(rest.Substring(6, end - 5), out g));
        }

        /// <summary>This thread may open files on a server: only for a file the user picked (a recording), never for a name out of an event.</summary>
        [ThreadStatic] public static bool AllowElsewhere;

        static readonly bool _backup = Privileges.Enable("SeBackupPrivilege");
        /// <summary>True if permissions do not matter to this process: it runs as SYSTEM or as an elevated administrator.</summary>
        public static bool ReadsEverything { get { return _backup; } }

        /// <summary>
        /// Opens a file or folder. The handle is invalid on failure, error = Win32 code. followLinks = false opens a link
        /// itself, not what it points to. A name that leads off this PC is refused before Windows sees it.
        /// </summary>
        public static SafeFileHandle Open(string path, uint access, bool followLinks, out int error)
        {
            bool dummy = _backup;                          // the privilege is on before the first open
            if (IsElsewhere(path) && !AllowElsewhere) { error = ElsewhereError; return new SafeFileHandle(new IntPtr(-1), true); }
            var h = CreateFileW(path, access, SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | (followLinks ? 0 : FILE_FLAG_OPEN_REPARSE_POINT), IntPtr.Zero);
            error = h.IsInvalid ? Marshal.GetLastWin32Error() : 0;
            return h;
        }

        /// <summary>A handle for questions about a whole drive ("C:"): of the drive itself (administrators), or of its root folder.</summary>
        internal static SafeFileHandle OpenDrive(string drive, bool itself, out int error)
        {
            var h = CreateFileW(itself ? @"\\.\" + drive : drive + "\\", itself ? GENERIC_READ : 0x20 | FILE_READ_ATTRIBUTES, SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, itself ? 0 : FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);      // 0x20 = FILE_TRAVERSE
            error = h.IsInvalid ? Marshal.GetLastWin32Error() : 0;
            return h;
        }

        public static FileFacts Facts(SafeFileHandle h)
        {
            var f = new FileFacts();
            BY_HANDLE_FILE_INFORMATION i;
            if (h == null || h.IsInvalid || !GetFileInformationByHandle(h, out i)) return f;
            f.Exists = true;
            f.IsDirectory = (i.Attributes & 0x10) != 0;
            f.IsLink = (i.Attributes & 0x400) != 0;
            f.Length = ((long)i.SizeHigh << 32) | i.SizeLow;
            f.Links = (int)i.Links;
            f.WriteTicks = Ticks(i.Written);
            f.CreatedUtc = new DateTime(Ticks(i.Created), DateTimeKind.Utc);
            return f;
        }

        static long Ticks(long fileTime) { try { return DateTime.FromFileTimeUtc(fileTime).Ticks; } catch { return 0; } }

        /// <summary>What is known about a path without reading it. Never throws. Follows links.</summary>
        public static FileFacts Facts(string path)
        {
            if (string.IsNullOrEmpty(path)) return new FileFacts { Error = NoPath };
            int err;
            try
            {
                using (var h = Open(path, FILE_READ_ATTRIBUTES, true, out err))
                {
                    if (h.IsInvalid) return new FileFacts { Error = err };
                    return Facts(h);
                }
            }
            catch (Exception) { return new FileFacts { Error = -1 }; }
        }

        /// <summary>Is there a file of this name (not a folder)?</summary>
        public static bool Exists(string path) { var f = Facts(path); return f.Exists && !f.IsDirectory; }

        /// <summary>Opens a file for reading, next to anyone else who has it open. Throws like FileStream. Follows links.</summary>
        public static FileStream OpenRead(string path)
        {
            int err;
            var h = Open(path, GENERIC_READ, true, out err);
            if (h.IsInvalid)
            {
                h.Dispose();
                if (err == NotFound || err == NoPath) throw new FileNotFoundException("file not found", path);
                if (err == AccessDenied) throw new UnauthorizedAccessException("access denied: " + path);
                throw new IOException("cannot open " + path + " (error " + err + ")");
            }
            // A folder opens too with backup semantics, and a pipe or device is no file.
            if (GetFileType(h) != 1 || Facts(h).IsDirectory) { h.Dispose(); throw new UnauthorizedAccessException("not a file: " + path); }
            try { return new FileStream(h, FileAccess.Read, 65536); } catch { h.Dispose(); throw; }
        }

        /// <summary>SHA-256 as hex; null if there is no such file or it is larger than maxBytes. Throws if it cannot be read.</summary>
        public static string Sha256(string path, long maxBytes)
        {
            var f = Facts(path);
            if (!f.Exists || f.IsDirectory || f.Length > maxBytes) return null;
            using (var s = OpenRead(path))
            using (var h = System.Security.Cryptography.SHA256.Create())
                return BitConverter.ToString(h.ComputeHash(s)).Replace("-", "");
        }
    }
}
