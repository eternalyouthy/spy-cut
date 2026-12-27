// SpyCut.Core - which entries of the autostart list are running at this moment (D80), and the row the window shows for one.
// Read-only: looks at processes and services, changes nothing.

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace SpyCut.Core
{
    /// <summary>What to look for. All of it is text out of the list: compared, never started.</summary>
    public sealed class StartEntry
    {
        public string Program = "";       // the image of the process; "" = nothing to find (the file is gone)
        public string Script = "";        // a script or DLL the program is given: must be on the command line
        public string Arguments = "";     // for a tool that is told what to do: exactly these
        public string Child = "";         // a launcher ("Update.exe --processStart App.exe"): this program below its folder counts, too
        public string Service = "";       // the service manager knows best
        public bool Unknown;              // e.g. a COM class: Windows loads it into a process of its own choice
    }

    public sealed class RunProcess
    {
        public int Pid;
        public string Image;
        public DateTime? CreatedUtc;
        public long Memory;
        public bool Frozen;
    }

    public sealed class RunState
    {
        public bool Known = true;
        public bool Running;
        public bool Frozen;               // every process of it
        public bool Shared;               // a service in a process of Windows that others use, too
        public RunProcess[] Processes = new RunProcess[0];
    }

    /// <summary>One look at the running processes for a fixed list of entries. Begin / Take: on a pool thread, so the window never waits.</summary>
    public sealed class RunningLook
    {
        readonly StartEntry[] _entries;
        readonly HashSet<string> _names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly bool _services;
        int _busy;
        volatile RunState[] _result;

        public RunningLook(StartEntry[] entries)
        {
            _entries = entries ?? new StartEntry[0];
            foreach (var e in _entries)
            {
                AddName(e.Program); AddName(e.Child);
                if (!string.IsNullOrEmpty(e.Service)) _services = true;
            }
        }

        void AddName(string p) { string n = NameOf(p); if (n.Length > 0) _names.Add(n); }

        /// <summary>File name without ".exe", as Process.ProcessName gives it; never throws on odd characters.</summary>
        static string NameOf(string p)
        {
            if (string.IsNullOrEmpty(p)) return "";
            p = p.Substring(p.LastIndexOf('\\') + 1);
            return p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? p.Substring(0, p.Length - 4) : p;
        }

        public bool Busy { get { return Thread.VolatileRead(ref _busy) != 0; } }

        public void Begin()
        {
            if (Interlocked.CompareExchange(ref _busy, 1, 0) != 0) return;
            ThreadPool.QueueUserWorkItem(delegate { try { _result = Look(); } catch { } finally { Interlocked.Exchange(ref _busy, 0); } });
        }

        /// <summary>The last finished look, once; null = nothing new.</summary>
        public RunState[] Take() { var r = _result; if (r != null) _result = null; return r; }

        sealed class Seen { public RunProcess P; public string Name; public string Line; public bool LineRead; }

        public RunState[] Look()
        {
            var services = _services ? Services() : null;
            var wanted = new HashSet<int>();
            if (services != null) foreach (var e in _entries) { int pid; if (!string.IsNullOrEmpty(e.Service) && services.TryGetValue(e.Service, out pid) && pid > 0) wanted.Add(pid); }

            var byPid = new Dictionary<int, Seen>(); var byName = new Dictionary<string, List<Seen>>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in Process.GetProcesses())
            {
                using (p)
                {
                    try
                    {
                        string n = p.ProcessName;
                        if (!_names.Contains(n) && !wanted.Contains(p.Id)) continue;
                        var s = new Seen { Name = n, P = new RunProcess { Pid = p.Id, Memory = p.WorkingSet64, Frozen = IsFrozen(p), Image = Proc.GetImagePath(p.Id), CreatedUtc = Proc.GetCreationUtc(p.Id) } };
                        byPid[p.Id] = s;
                        List<Seen> l; if (!byName.TryGetValue(n, out l)) byName[n] = l = new List<Seen>();
                        l.Add(s);
                    }
                    catch (InvalidOperationException) { }          // ended meanwhile
                    catch (Win32Exception) { }
                }
            }

            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var all = new RunState[_entries.Length];
            for (int i = 0; i < all.Length; i++)
            {
                var e = _entries[i]; var r = all[i] = new RunState();
                var hits = new List<Seen>();
                if (!string.IsNullOrEmpty(e.Service))
                {
                    int pid; Seen s;
                    if (!services.TryGetValue(e.Service, out pid)) { r.Known = services.Count > 0; continue; }
                    r.Running = pid != 0;
                    if (pid > 0 && byPid.TryGetValue(pid, out s)) { hits.Add(s); r.Shared = s.P.Image == null || Policy.IsUnder(s.P.Image, windows); }
                }
                else if (e.Unknown) { r.Known = false; continue; }
                else
                {
                    List<Seen> l;
                    if (e.Program.Length > 0 && byName.TryGetValue(NameOf(e.Program), out l)) foreach (var s in l) if (Same(s.P.Image, e.Program) && FitsLine(e, s)) hits.Add(s);
                    if (e.Child.Length > 0 && e.Program.IndexOf('\\') > 0 && byName.TryGetValue(NameOf(e.Child), out l))
                        foreach (var s in l) if (Policy.IsUnder(s.P.Image, e.Program.Substring(0, e.Program.LastIndexOf('\\'))) && !hits.Contains(s)) hits.Add(s);
                    r.Running = hits.Count > 0;
                }
                r.Processes = hits.ConvertAll(delegate(Seen s) { return s.P; }).ToArray();
                r.Frozen = hits.Count > 0 && hits.TrueForAll(delegate(Seen s) { return s.P.Frozen; });
            }
            return all;
        }

        static bool Same(string a, string b) { return a != null && string.Equals(a, b, StringComparison.OrdinalIgnoreCase); }

        static bool FitsLine(StartEntry e, Seen s)
        {
            if (string.IsNullOrEmpty(e.Script) && string.IsNullOrEmpty(e.Arguments)) return true;
            if (!s.LineRead) { s.Line = Proc.GetCommandLine(s.P.Pid) ?? ""; s.LineRead = true; }
            if (!string.IsNullOrEmpty(e.Script)) return s.Line.IndexOf(e.Script, StringComparison.OrdinalIgnoreCase) >= 0;
            return string.Equals(Squeeze(AfterProgram(s.Line, s.P.Image)), Squeeze(e.Arguments), StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>The arguments: the whole of them must fit, or "End" would hit another window of the same tool.</summary>
        static string AfterProgram(string line, string image)
        {
            line = line.TrimStart(); int i;
            if (line.StartsWith("\"", StringComparison.Ordinal)) i = line.IndexOf('"', 1) + 1;
            else if (image != null && line.StartsWith(image, StringComparison.OrdinalIgnoreCase)) i = image.Length;
            else { i = line.IndexOf(' '); if (i < 0) i = line.Length; }
            return line.Substring(i <= 0 ? line.Length : i);
        }

        /// <summary>Without spaces and quotes: Windows and the launchers write the same command differently.</summary>
        static string Squeeze(string t) { var b = new StringBuilder(t.Length); foreach (char c in t) if (!char.IsWhiteSpace(c) && c != '"') b.Append(c); return b.ToString(); }

        /// <summary>Every thread is suspended: by "Freeze" here, by another tool, or by Windows (Store apps in the background).</summary>
        static bool IsFrozen(Process p)
        {
            var t = p.Threads; if (t.Count == 0) return false;
            foreach (ProcessThread x in t) if (x.ThreadState != System.Diagnostics.ThreadState.Wait || x.WaitReason != ThreadWaitReason.Suspended) return false;
            return true;
        }

        // ------------------------------------------------------------ services
        [StructLayout(LayoutKind.Sequential)]
        struct ENUM_SERVICE_STATUS_PROCESS { public IntPtr Name, Display; public uint Type, State, Accepted, Exit, SpecificExit, CheckPoint, WaitHint, Pid, Flags; }
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr OpenSCManagerW(string machine, string db, uint access);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool EnumServicesStatusExW(IntPtr scm, int level, uint type, uint state, IntPtr buf, int size, out int needed, out int count, ref int resume, string group);
        [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr h);

        /// <summary>Service or driver -> process ID; 0 = stopped, -1 = running in an unknown process, or a driver. Empty if it cannot be read.</summary>
        static Dictionary<string, int> Services()
        {
            var d = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            IntPtr scm = OpenSCManagerW(null, null, 0x4);          // SC_MANAGER_ENUMERATE_SERVICE
            if (scm == IntPtr.Zero) return d;
            const int size = 256 * 1024; IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                int needed, count, resume = 0; bool more;
                do
                {
                    more = !EnumServicesStatusExW(scm, 0, 0x3B, 0x3, buf, size, out needed, out count, ref resume, null);
                    if (more && Marshal.GetLastWin32Error() != 234) break;          // ERROR_MORE_DATA
                    int step = Marshal.SizeOf(typeof(ENUM_SERVICE_STATUS_PROCESS));
                    for (int i = 0; i < count; i++)
                    {
                        var s = (ENUM_SERVICE_STATUS_PROCESS)Marshal.PtrToStructure(new IntPtr(buf.ToInt64() + (long)i * step), typeof(ENUM_SERVICE_STATUS_PROCESS));
                        d[Marshal.PtrToStringUni(s.Name)] = s.State == 1 ? 0 : s.Pid > 0 ? (int)s.Pid : -1;
                    }
                } while (more && count > 0);
            }
            finally { Marshal.FreeHGlobal(buf); CloseServiceHandle(scm); }
            return d;
        }
    }

    /// <summary>One line of the page. "Now" changes while it is on the screen; everything else is fixed. All of it is plain text.</summary>
    public sealed class AutoRow : INotifyPropertyChanged
    {
        public int Index { get; set; }
        public string Name { get; set; }
        public string Path { get; set; }
        public string Sign { get; set; }
        public string Level { get; set; }
        public string Type { get; set; }
        public string Since { get; set; }
        public string Command { get; set; }
        public string Where { get; set; }
        public string Note { get; set; }
        public string Title { get; set; }
        public string Now { get; private set; }
        public string NowLevel { get; private set; }
        public string Process { get; private set; }
        public RunState State { get; private set; }

        public AutoRow() { Now = ""; NowLevel = "Muted"; Process = ""; }

        public event PropertyChangedEventHandler PropertyChanged;
        void Tell(string name) { var h = PropertyChanged; if (h != null) h(this, new PropertyChangedEventArgs(name)); }

        public void Show(RunState s)
        {
            State = s;
            string now = !s.Known ? "Not known" : s.Frozen ? "Frozen" : s.Running ? "Running" : "Not running";
            if (now != Now) { Now = now; NowLevel = s.Known && s.Frozen ? "Warn" : s.Known && s.Running ? "Ok" : "Muted"; Tell("Now"); Tell("NowLevel"); }
            string p = Describe(s);
            if (p != Process) { Process = p; Tell("Process"); }
        }

        static string Describe(RunState s)
        {
            if (!s.Known) return "Windows runs this inside a process of its own, so SpyCut cannot tell.";
            if (!s.Running) return "Not running right now.";
            if (s.Processes.Length == 0) return "Running.";
            long mem = 0; DateTime? first = null; var ids = new List<string>();
            foreach (var p in s.Processes) { mem += p.Memory; if (ids.Count < 6) ids.Add(p.Pid.ToString()); if (p.CreatedUtc.HasValue && (!first.HasValue || p.CreatedUtc < first)) first = p.CreatedUtc; }
            string more = s.Processes.Length > ids.Count ? " and " + (s.Processes.Length - ids.Count) + " more" : "";
            return "PID " + string.Join(", ", ids.ToArray()) + more + (first.HasValue ? ", since " + first.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture) : "")
                + ", " + (mem / 1048576) + " MB of memory" + (s.Shared ? " (a process of Windows shared with other services)" : "") + (s.Frozen ? ". Frozen: it does nothing until you unfreeze it." : ".");
        }
    }
}
