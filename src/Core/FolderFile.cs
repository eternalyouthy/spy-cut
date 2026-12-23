// SpyCut.Core - writing and deleting a file in a folder that belongs to somebody else (D71).
//   Install and uninstall run as administrator and put shortcuts on the Desktops of all users. A path that was checked a
//   moment ago can lead elsewhere now: its owner may have put a junction in its place. So the folder is opened first,
//   without letting anyone rename or replace it meanwhile, and the file is named relative to that open folder.

using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SpyCut.Core
{
    public static class FolderFile
    {
        [StructLayout(LayoutKind.Sequential)] struct UNICODE_STRING { public ushort Length, MaximumLength; public IntPtr Buffer; }
        [StructLayout(LayoutKind.Sequential)]
        struct OBJECT_ATTRIBUTES { public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes; public IntPtr SecurityDescriptor, SecurityQualityOfService; }
        [StructLayout(LayoutKind.Sequential)] struct IO_STATUS_BLOCK { public IntPtr Status; public IntPtr Information; }

        [DllImport("ntdll.dll")]
        static extern int NtCreateFile(out SafeFileHandle handle, uint access, ref OBJECT_ATTRIBUTES oa, out IO_STATUS_BLOCK iosb, IntPtr allocationSize, uint attributes, uint share, uint disposition, uint options, IntPtr ea, uint eaLength);
        [DllImport("ntdll.dll")]
        static extern int NtSetInformationFile(SafeFileHandle h, out IO_STATUS_BLOCK iosb, byte[] info, int length, int infoClass);

        const uint DELETE = 0x00010000, SYNCHRONIZE = 0x00100000, READ_CONTROL = 0x00020000, FILE_GENERIC_WRITE = 0x00120116, FILE_READ_ATTRIBUTES = 0x80;
        const uint FILE_LIST = 0x1, FILE_ADD_FILE = 0x2, FILE_TRAVERSE = 0x20, SHARE_READ = 1, SHARE_WRITE = 2, SHARE_DELETE = 4;
        const uint FILE_OPEN = 1, FILE_CREATE = 2, OBJ_CASE_INSENSITIVE = 0x40;
        const uint OPTIONS = 0x20 /* synchronous */ | 0x40 /* no folder */ | 0x200000 /* a link itself, not its target */;
        const int NAME_NOT_FOUND = unchecked((int)0xC0000034), NAME_COLLISION = unchecked((int)0xC0000035);

        static string Bad(string name) { return string.IsNullOrEmpty(name) || name == "." || name == ".." || name.IndexOfAny(new[] { '\\', '/', ':' }) >= 0 ? "not a plain file name" : null; }

        static SafeFileHandle OpenIn(SafeFileHandle folder, string name, uint access, uint share, uint disposition, out int status)
        {
            IntPtr buf = Marshal.StringToHGlobalUni(name), us = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
            try
            {
                Marshal.StructureToPtr(new UNICODE_STRING { Length = (ushort)(name.Length * 2), MaximumLength = (ushort)(name.Length * 2 + 2), Buffer = buf }, us, false);
                var oa = new OBJECT_ATTRIBUTES { Length = Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES)), RootDirectory = folder.DangerousGetHandle(), ObjectName = us, Attributes = OBJ_CASE_INSENSITIVE };
                SafeFileHandle h; IO_STATUS_BLOCK io;
                status = NtCreateFile(out h, access | SYNCHRONIZE, ref oa, out io, IntPtr.Zero, 0x80, share, disposition, OPTIONS, IntPtr.Zero, 0);
                return h;
            }
            finally { Marshal.FreeHGlobal(us); Marshal.FreeHGlobal(buf); }
        }

        // No SHARE_DELETE: while this is open nobody can rename the folder or put a junction in its place.
        static SafeFileHandle OpenFolder(string folder, uint access, out string error)
        {
            return QuarantineOps.OpenChecked(folder, access | FILE_LIST | FILE_TRAVERSE | READ_CONTROL | SYNCHRONIZE, SHARE_READ | SHARE_WRITE, true, out error);
        }

        static string DeleteIn(SafeFileHandle folder, string name, bool missingIsFine)
        {
            int st;
            using (var h = OpenIn(folder, name, DELETE | FILE_READ_ATTRIBUTES, SHARE_READ | SHARE_WRITE | SHARE_DELETE, FILE_OPEN, out st))
            {
                if (st == NAME_NOT_FOUND && missingIsFine) return null;
                if (st != 0 || h.IsInvalid) return "cannot open " + name + " (NTSTATUS 0x" + st.ToString("X8") + ")";
                if (AnyFile.Facts(h).IsLink) return "a link with that name already exists";
                IO_STATUS_BLOCK io;
                st = NtSetInformationFile(h, out io, new byte[] { 1 }, 1, 13);          // FileDispositionInformation
                return st == 0 ? null : "cannot delete " + name + " (NTSTATUS 0x" + st.ToString("X8") + ")";
            }
        }

        /// <summary>Writes a new file into the folder; replace = delete a plain file of that name first. null or an error.</summary>
        public static string Write(string folder, string name, byte[] bytes, bool replace)
        {
            string err = Bad(name);
            if (err != null) return err;
            using (var d = OpenFolder(folder, FILE_ADD_FILE, out err))
            {
                if (d == null) return err;
                if (replace && (err = DeleteIn(d, name, true)) != null) return err;
                int st;
                var h = OpenIn(d, name, FILE_GENERIC_WRITE, 0, FILE_CREATE, out st);
                if (st != 0 || h.IsInvalid) { h.Dispose(); return st == NAME_COLLISION ? "a file with that name already exists" : "cannot create " + name + " (NTSTATUS 0x" + st.ToString("X8") + ")"; }
                try { using (var f = new FileStream(h, FileAccess.Write)) f.Write(bytes, 0, bytes.Length); return null; }
                catch (IOException ex) { return ex.Message; }
            }
        }

        /// <summary>Deletes a plain file from the folder, never what a link of that name points to. null or an error.</summary>
        public static string Delete(string folder, string name)
        {
            string err = Bad(name);
            if (err != null) return err;
            using (var d = OpenFolder(folder, 0, out err)) return d == null ? err : DeleteIn(d, name, false);
        }
    }
}
