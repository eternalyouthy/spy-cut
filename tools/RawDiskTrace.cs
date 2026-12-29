// Measurement only (tools/Measure-RawDisk.ps1), not part of SpyCut: who opens a drive as a whole and reads it past the file system?
// Compiled together with src/Core.

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using SpyCut.Core;

namespace SpyCutTools
{
    public sealed class RawRow
    {
        public string Image, Kind;                             // Kind: volume, disk or snapshot
        public long Opens, ReadOpens, Reads, Bytes;            // ReadOpens: opens that were followed by a read
        public HashSet<int> Pids = new HashSet<int>();
        public DateTime First, Last;
    }

    public sealed class RawDiskLog
    {
        const int MaxOpen = 20000, MaxRows = 2000, MaxPids = 70000;
        sealed class Handle { public RawRow Row; public bool Read; }

        static readonly Regex Volume = new Regex(@"^(\\Device\\HarddiskVolume\d+|\\\\\.\\[A-Z]:|\\\\[.?]\\Volume\{[0-9a-f-]+\}|\\Device\\Harddisk\d+\\Partition[1-9]\d*)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        static readonly Regex Disk = new Regex(@"^(\\Device\\Harddisk\d+\\(DR\d+|Partition0)|\\\\\.\\PhysicalDrive\d+)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        static readonly Regex Snapshot = new Regex(@"^\\Device\\HarddiskVolumeShadowCopy\d+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        readonly object _lock = new object();
        readonly Dictionary<ulong, Handle> _open = new Dictionary<ulong, Handle>();
        readonly Dictionary<string, RawRow> _rows = new Dictionary<string, RawRow>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<int, string> _images = new Dictionary<int, string>();
        readonly List<string> _ownNames = new List<string>();
        public Func<int, string> ImageOf = pid => pid == 4 ? "System" : PathNorm.Normalize(Proc.GetImagePath(pid));
        public int OwnPid = Proc.CurrentPid;
        public int Skipped;                                    // rows left out because there were too many

        /// <summary>volume, disk, snapshot, or null for a file or folder. The root folder of a drive ends in a backslash.</summary>
        public static string KindOf(string name)
        {
            if (string.IsNullOrEmpty(name)) return null;
            return Volume.IsMatch(name) ? "volume" : Disk.IsMatch(name) ? "disk" : Snapshot.IsMatch(name) ? "snapshot" : null;
        }

        /// <summary>The name of a short-lived program is only known from its start.</summary>
        public void Started(int pid, string image)
        {
            lock (_lock) { if (_images.Count >= MaxPids) _images.Clear(); _images[pid] = PathNorm.Normalize(image); }
        }

        /// <param name="name">null: too long for a drive, so a file</param>
        public void Opened(int pid, ulong file, string name, DateTime utc)
        {
            string kind = KindOf(name);
            lock (_lock)
            {
                if (pid == OwnPid && name != null && _ownNames.Count < 200 && !_ownNames.Contains(name)) _ownNames.Add(name);
                _open.Remove(file);                            // the same address is used again for another file
                if (kind == null) return;
                string image;
                if (!_images.TryGetValue(pid, out image)) _images[pid] = image = ImageOf(pid) ?? "(gone, process " + pid + ")";
                string key = kind + "|" + (pid == OwnPid ? "own" : image);
                RawRow r;
                if (!_rows.TryGetValue(key, out r))
                {
                    if (_rows.Count >= MaxRows) { Skipped++; return; }
                    _rows[key] = r = new RawRow { Image = pid == OwnPid ? null : image, Kind = kind, First = utc };
                }
                r.Opens++; r.Pids.Add(pid); r.Last = utc;
                if (_open.Count >= MaxOpen) _open.Clear();
                _open[file] = new Handle { Row = r };
            }
        }

        public void Read(ulong file, long bytes, DateTime utc)
        {
            lock (_lock)
            {
                Handle h;
                if (!_open.TryGetValue(file, out h)) return;
                if (!h.Read) { h.Read = true; h.Row.ReadOpens++; }
                h.Row.Reads++; h.Row.Bytes += bytes; h.Row.Last = utc;
            }
        }

        /// <summary>Everybody else. This probe's own test is asked for with Own.</summary>
        public RawRow[] Rows() { lock (_lock) { var l = new List<RawRow>(); foreach (var r in _rows.Values) if (r.Image != null) l.Add(r); return l.ToArray(); } }
        public RawRow Own(string kind) { lock (_lock) { RawRow r; return _rows.TryGetValue(kind + "|own", out r) ? r : null; } }
        public string[] OwnNames() { lock (_lock) return _ownNames.ToArray(); }
    }

    public sealed class RawDiskTrace : EtwSession
    {
        public readonly RawDiskLog Log = new RawDiskLog();
        public long Failures;

        public RawDiskTrace(string name) : base(name) { BufferKb = 256; MinBuffers = 32; MaxBuffers = 256; }

        protected override uint EnableProviders()
        {
            uint rc = Enable(RecordTrace.KernelFile, 0x180, new ushort[] { 12, 15 });          // open, read
            if (rc != 0) { Error = "file events could not be enabled: error " + rc; return rc; }
            bool filtered = IdFilter;
            Enable(RecordTrace.KernelProcess, 0x10, new ushort[] { 1 });                        // only for names; not worth failing for
            IdFilter = filtered;
            return 0;
        }

        protected override void OnFailure() { Interlocked.Increment(ref Failures); }

        protected override void OnEvent(EtwEvent e)
        {
            if (e.Provider == RecordTrace.KernelFile && e.Id == 15) ReadEvent(Log, e);
            else if (e.Provider == RecordTrace.KernelFile && e.Id == 12)
            {
                int p = e.PointerSize;
                // The name of a drive is short. Copying the name of every file on the PC would be most of the work.
                Open(Log, e.Version, e.Pid, e.Data(e.Length <= 3 * p + 16 + 2 * 120 ? e.Length : 3 * p + 16), p, e.Length, e.Utc);
            }
            else if (e.Provider == RecordTrace.KernelProcess && e.Id == 1)
            {
                var b = new EtwReader(e.Data(4096), e.PointerSize);
                int pid = (int)b.U4(); if (e.Version >= 3) b.U8(); b.U8();
                b.U4(); if (e.Version >= 3) b.U8();
                b.U4();
                if (e.Version >= 1) b.U4();
                if (e.Version >= 3) { b.U4(); b.U4(); b.Sid(); }
                Log.Started(pid, b.Text());
            }
        }

        // The layouts: "wevtutil gp Microsoft-Windows-Kernel-File /ge /gm".
        public static void Open(RawDiskLog log, int version, int pid, byte[] data, int ps, int length, DateTime utc)
        {
            var b = new EtwReader(data, ps);
            b.Ptr(); if (version == 0) b.Ptr();
            ulong file = b.Ptr(); if (version > 0) b.U4();
            b.U4(); b.U4(); b.U4();
            log.Opened(pid, file, data.Length < length ? null : b.Text(), utc);
        }

        static void ReadEvent(RawDiskLog log, EtwEvent e) { Read(log, e.Version, e.Data(64), e.PointerSize, e.Utc); }

        public static void Read(RawDiskLog log, int version, byte[] data, int ps, DateTime utc)
        {
            var b = new EtwReader(data, ps);
            b.U8(); b.Ptr(); if (version == 0) b.Ptr();
            ulong file = b.Ptr(); b.Ptr(); if (version > 0) b.U4();
            log.Read(file, b.U4(), utc);
        }
    }

    /// <summary>The probe's own test: opens a drive for reading and reads the first 4 KB into memory. Nothing is ever written.</summary>
    public static class RawDiskProbe
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool ReadFile(SafeFileHandle h, byte[] buffer, int count, out int read, IntPtr overlapped);

        public static int Read(string device)
        {
            using (var h = CreateFileW(device, 0x80000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))      // GENERIC_READ, OPEN_EXISTING
            {
                if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                var b = new byte[4096]; int n;
                if (!ReadFile(h, b, b.Length, out n, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
                Array.Clear(b, 0, b.Length);
                return n;
            }
        }
    }
}
