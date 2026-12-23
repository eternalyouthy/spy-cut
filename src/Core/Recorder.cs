// SpyCut.Core - "what did this program really do?" (D69): a recording of one program and everything it starts.
//
// Recorder       who belongs to the program's tree, and what each of them did, repeated actions counted in one row.
//                Pure: the tests feed it made-up events.
// RecordTrace    an event tracing session of its own (Kernel-Process, -File, -Registry, -Network, DNS-Client), only while
//                a recording runs. It reads the numbers and names of the events and drops what other programs do at once.
// RecordSession  start, clock, limits, stop.
//
// It observes, it stops nothing: that is the watcher's job, which runs on in parallel. Contents of files or of the traffic are
// never recorded. Every field is untrusted text from other programs.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace SpyCut.Core
{
    public sealed class RecProcess
    {
        public int Index, Pid, ParentPid;
        public int Parent = -1;               // index of the parent inside the recording; -1 = the program itself, or see Via
        public string Image, CommandLine;
        public string Via;                    // null = started by its parent; else why it belongs to the program although something else started it
        public bool Elevated;
        public DateTime StartUtc;
        public DateTime? EndUtc;
        public int ExitCode;
        /// <summary>The user's browser or Windows Explorer, opened by the program: named, but not followed. What happens in there is the user's business.</summary>
        public bool Left;
        /// <summary>Opened from the desktop, the Start menu or a folder window.</summary>
        public bool ByExplorer { get { return ReferenceEquals(Via, Recorder.OpenedByExplorer); } }
        /// <summary>The Windows Installer service: it stays for some 10 minutes after its work, so nothing waits for it to end.</summary>
        public bool Service { get { return ReferenceEquals(Via, Recorder.InstallerService); } }
    }

    public sealed class RecRow
    {
        public RecProcess Process;
        public string Op, Target, Detail;
        public long Count, Bytes, Order;
        public DateTime First, Last;
    }

    /// <summary>
    /// Something the program had written and that then ran. Looked at while it runs, because it may be gone when the recording ends.
    /// </summary>
    public sealed class RecProgram
    {
        public string Path, Signature, Signer, Sha256;       // Signature: null = not looked at yet
        public bool UserWritable = true;
        public bool Started;                                 // a program of its own
        public bool Ran;                                     // a script, DLL or package handed to a program of Windows (or another script host)
        public string LoadedBy;                              // a DLL loaded by this signed program or program of Windows
        public bool Gone;                                    // it had run and was gone (or locked) when SpyCut looked
        internal DateTime Asked;
        /// <summary>Unsigned, or not known, in a folder every program can change.</summary>
        public bool Open { get { return UserWritable && Signature != "Valid"; } }
    }

    public enum NetPlace { Internet, HomeNetwork, ThisPc }

    /// <summary>What went to and came from one server. A line that adds up many has no addresses and no programs.</summary>
    public sealed class NetTotal
    {
        public string Name;
        public long Sent, Got;
        public DateTime First, Last;
        public List<string> Addresses = new List<string>(), Programs = new List<string>();        // in the order they were first seen

        internal void Add(RecRow r)
        {
            if (r.Op == "net-send") Sent += r.Bytes; else Got += r.Bytes;
            Span(r.First, r.Last);
            if (!Addresses.Contains(r.Target)) Addresses.Add(r.Target);
            string by = r.Process == null ? null : r.Process.Image;
            if (by != null && !Programs.Contains(by)) Programs.Add(by);
        }

        internal void Span(DateTime first, DateTime last)
        {
            if (First == default(DateTime) || first < First) First = first;
            if (last > Last) Last = last;
        }
    }

    /// <summary>A pattern from recording-rules.json: which rows it means.</summary>
    public sealed class RecordRule
    {
        public string Id;
        public string[] Ops;
        public Regex Match, Except, NotBy;    // NotBy: not if this program did it (a browser changing its own files)
        public Func<RecRow, bool> When;       // one more question, asked only if the pattern fits
        public int TimedOut;                  // rows it could not decide in time: a gap, not a "no"

        public RecordRule(string id, string[] ops, string match, string except, string notBy)
        {
            Id = id; Ops = ops;
            const RegexOptions o = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled;
            var max = TimeSpan.FromMilliseconds(500);
            Match = new Regex(match, o, max);
            if (!string.IsNullOrEmpty(except)) Except = new Regex(except, o, max);
            if (!string.IsNullOrEmpty(notBy)) NotBy = new Regex(notBy, o, max);
        }

        public bool Fits(RecRow r)
        {
            if (Array.IndexOf(Ops, r.Op) < 0) return false;
            if (string.IsNullOrEmpty(r.Target)) return false;
            try { return Match.IsMatch(r.Target) && (Except == null || !Except.IsMatch(r.Target)) && (NotBy == null || !NotBy.IsMatch(r.Process.Image ?? "")) && (When == null || When(r)); } catch (RegexMatchTimeoutException) { TimedOut++; return false; }
        }
    }

    public sealed class RuleHits { public string Id; public int Count; public List<RecRow> Rows = new List<RecRow>(); }

    public sealed class Recorder
    {
        readonly object _lock = new object();
        readonly Dictionary<int, RecProcess> _byPid = new Dictionary<int, RecProcess>();
        readonly List<RecProcess> _all = new List<RecProcess>();
        struct RowKey { public int P; public string Op, Target; }
        sealed class SameRow : IEqualityComparer<RowKey>
        {
            public bool Equals(RowKey a, RowKey b) { return a.P == b.P && a.Op == b.Op && string.Equals(a.Target, b.Target, StringComparison.OrdinalIgnoreCase); }
            public int GetHashCode(RowKey k) { return (StringComparer.OrdinalIgnoreCase.GetHashCode(k.Target) * 31 + k.Op.GetHashCode()) * 31 + k.P; }
        }
        readonly Dictionary<RowKey, RecRow> _rows = new Dictionary<RowKey, RecRow>(new SameRow());
        readonly Dictionary<string, DateTime> _written = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);      // file -> written last
        readonly Dictionary<string, string> _scripts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);         // name without folder -> written script or DLL
        readonly List<KeyValuePair<string, string>> _moved = new List<KeyValuePair<string, string>>();                              // renamed folders: new name -> old name
        readonly Dictionary<string, RecProgram> _programs = new Dictionary<string, RecProgram>(StringComparer.OrdinalIgnoreCase);
        readonly Queue<RecProgram> _toLook = new Queue<RecProgram>();
        long _text;                                          // characters kept
        // Kernel objects by address -> name, two generations: the older one is dropped when the newer one is full.
        Dictionary<ulong, string> _files = new Dictionary<ulong, string>(), _filesOld = new Dictionary<ulong, string>();
        Dictionary<ulong, string> _keys = new Dictionary<ulong, string>(), _keysOld = new Dictionary<ulong, string>();
        const int MaxNames = 100000;
        internal const string InstallerService = "the Windows Installer service, working for the recorded program";
        internal const string OpenedByExplorer = "opened from the desktop, the Start menu or a folder window";
        static readonly HashSet<string> ScriptTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".mjs", ".cjs", ".wsf", ".wsh", ".hta", ".sct",
            ".py", ".pyw", ".pyc", ".pyz", ".jar", ".au3", ".a3x", ".ahk", ".lua", ".pl", ".rb", ".php" };
        static readonly HashSet<string> PackageTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".msi", ".msp", ".mst" };
        /// <summary>Hosts that run whatever file they are given, whatever its name.</summary>
        static readonly HashSet<string> RunsAnyFile = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "rundll32.exe", "regsvr32.exe", "regasm.exe", "regsvcs.exe", "installutil.exe", "msbuild.exe", "mshta.exe", "wscript.exe", "cscript.exe", "cmstp.exe", "odbcconf.exe" };
        /// <summary>On the list of tools that run or copy anything, but with a script on their command line they only read it.</summary>
        static readonly HashSet<string> OnlyReads = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "powershell_ise.exe", "certutil.exe", "findstr.exe", "find.exe", "more.com", "print.exe", "robocopy.exe", "xcopy.exe", "replace.exe", "curl.exe", "tar.exe",
            "expand.exe", "extrac32.exe", "makecab.exe", "esentutl.exe", "bitsadmin.exe", "cat.exe", "cp.exe", "dd.exe" };

        public readonly string Target;                       // the chosen file
        readonly bool _hosted, _script;                      // hosted: another program opens it; script: a script or .msi, so a program that runs such files
        bool _msi;
        public int MaxRows = 1000000, MaxPrograms = 5000;
        public long MaxText = 200L * 1000 * 1000;            // 400 MB of memory
        public int Unread;                                   // script hosts that were gone before their command line could be read, while waiting for the program
        public bool ProgramsCut;                             // too many different programs to look at all of them
        public bool Flooded;
        public DateTime LastActivityUtc;
        public string SystemRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        public Func<int, string> CommandLineOf = Proc.GetCommandLine;
        public Func<List<RecProcess>> RunningInstallers = FindInstallers;
        public Func<int, string> ImageOf = pid => PathNorm.Normalize(Proc.GetImagePath(pid));
        public Func<string, RecProgram> LookAt = Look;
        /// <summary>Is this an installed browser? By default by name, in a folder only administrators can change; see UseFilter.</summary>
        public Func<string, bool> IsBrowser = p => BrowserWatch.IsKnownName(p) && !Acl.IsUserWritable(p);
        public long Files, Registry, Network;                // for the screen

        public Recorder(string target)
        {
            Target = PathNorm.Normalize(target);
            string type = Path.GetExtension(Target);
            _hosted = !string.Equals(type, ".exe", StringComparison.OrdinalIgnoreCase);
            _script = ScriptTypes.Contains(type) || PackageTypes.Contains(type);
        }

        /// <summary>The browsers SpyCut found on this PC, by the list the tripwire uses.</summary>
        public void UseFilter(TargetFilter f)
        {
            var old = IsBrowser;
            IsBrowser = p =>
            {
                foreach (int id in f.MatchProcess(p)) { var x = f.GetPrincipal(id); if (x != null && x.Kind == "app" && x.Browser) return true; }
                return old(p);
            };
        }

        public RecProcess Root { get { lock (_lock) return _all.Count > 0 ? _all[0] : null; } }
        public int RowCount { get { lock (_lock) return _rows.Count; } }
        public RecProcess[] Processes() { lock (_lock) return _all.ToArray(); }
        public int Alive { get { lock (_lock) { int n = 0; foreach (var p in _all) if (!p.EndUtc.HasValue && !p.Service && !p.Left) n++; return n; } } }
        public RecRow[] Rows()
        {
            RecRow[] a;
            lock (_lock) { a = new RecRow[_rows.Count]; _rows.Values.CopyTo(a, 0); }
            Array.Sort(a, (x, y) => { int c = x.First.CompareTo(y.First); return c != 0 ? c : x.Order.CompareTo(y.Order); });
            return a;
        }

        /// <summary>Is this one of ours? Called for every event of the whole PC, so it is the first thing that happens.</summary>
        public bool Has(int pid) { lock (_lock) return _byPid.ContainsKey(pid); }

        static string Leaf(string path) { return path.Substring(path.LastIndexOf('\\') + 1); }

        // ---------------------------------------------------------------- processes
        bool Msiexec(string image) { return string.Equals(image, Path.Combine(SystemRoot, @"System32\msiexec.exe"), StringComparison.OrdinalIgnoreCase) || string.Equals(image, Path.Combine(SystemRoot, @"SysWOW64\msiexec.exe"), StringComparison.OrdinalIgnoreCase); }

        static List<RecProcess> FindInstallers()
        {
            var l = new List<RecProcess>();
            foreach (var p in Proc.ListAll())
                if (string.Equals(p.Name, "msiexec.exe", StringComparison.OrdinalIgnoreCase) && Proc.SessionOf(p.Pid) == 0)
                    l.Add(new RecProcess { Pid = p.Pid, ParentPid = p.ParentPid, Image = PathNorm.Normalize(Proc.GetImagePath(p.Pid)), StartUtc = Proc.GetCreationUtc(p.Pid) ?? DateTime.UtcNow });
            return l;
        }

        /// <param name="creatorPid">who called CreateProcess; for a program started "as administrator" that is a Windows service, and
        /// parentPid is the one who asked for it</param>
        public RecProcess ProcessStart(int pid, int parentPid, int creatorPid, string image, bool elevated, int session, DateTime utc)
        {
            image = PathNorm.Normalize(image);
            if (string.IsNullOrEmpty(image) || pid <= 4) return null;
            string cmd = null, via = null;
            RecProcess parent;
            lock (_lock)
            {
                _byPid.Remove(pid);                                                        // the number is used again
                if (!_byPid.TryGetValue(parentPid, out parent)) _byPid.TryGetValue(creatorPid, out parent);
            }
            bool root = _all.Count == 0;
            if (root)
            {
                if (!string.Equals(image, Target, StringComparison.OrdinalIgnoreCase))
                {
                    if (!Opens(image)) return null;
                    cmd = CommandLineOf(pid);
                    if (string.IsNullOrEmpty(cmd)) { Interlocked.Increment(ref Unread); return null; }
                    if (!IsTarget(image, cmd)) return null;
                }
            }
            else if (parent == null)
            {
                if (Wrote(image) != null) via = "a program that the recorded one had written, started by something else";
                else if (_msi && session == 0 && Msiexec(image)) via = InstallerService;
                else if (Policy.RunsAnything(image, null))
                {
                    cmd = CommandLineOf(pid);
                    if (WrittenOn(image, cmd, false) == null) return null;
                    via = "a script that the recorded program had written, started by something else";
                }
                else return null;
                // A click on the new icon, or the installer's own "start it now" by way of the desktop: neither is a trick.
                if (!ReferenceEquals(via, InstallerService) && IsExplorer(ImageOf(parentPid))) via = OpenedByExplorer;
            }
            if (cmd == null) cmd = CommandLineOf(pid);
            var p = new RecProcess { Pid = pid, ParentPid = parentPid, Parent = parent != null ? parent.Index : -1, Image = image, CommandLine = cmd, Via = via, Elevated = elevated, StartUtc = utc };
            p.Left = parent != null && LeavesTree(p, parent);
            Join(p);
            if (p.Left) return p;
            Judge(p);
            if (!_msi && Msiexec(image))
            {
                _msi = true;                                                               // the service may be running already
                foreach (var i in RunningInstallers()) if (i.Pid != pid && Msiexec(i.Image) && !Has(i.Pid)) { i.Via = InstallerService; Join(i); }
            }
            return p;
        }

        /// <summary>Can this program have been started to open the chosen file, although its own path is another one?</summary>
        bool Opens(string image)
        {
            if (_script) return Policy.RunsAnything(image, null) && !OnlyReads.Contains(Leaf(image));        // not the editor or the virus scanner it was handed to
            return _hosted || string.Equals(Leaf(image), Leaf(Target), StringComparison.OrdinalIgnoreCase);  // a mapped network drive: the kernel names it differently
        }

        /// <summary>Is a process with this image and command line the chosen program? Pure.</summary>
        public bool IsTarget(string image, string cmd)
        {
            return string.Equals(image, Target, StringComparison.OrdinalIgnoreCase) || !string.IsNullOrEmpty(image) && Opens(image) && cmd != null && cmd.IndexOf(Target, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        bool IsExplorer(string image) { return image != null && string.Equals(image, Path.Combine(SystemRoot, "explorer.exe"), StringComparison.OrdinalIgnoreCase); }

        /// <summary>
        /// A "thank you" page in the user's browser, a folder window: from there on it is the user who acts, possibly for hours. Followed all the
        /// same: a browser the program brought along, one started with switches thieves use or on another profile, one whose command line is unknown.
        /// </summary>
        bool LeavesTree(RecProcess p, RecProcess parent)
        {
            if (Wrote(p.Image) != null || string.Equals(p.Image, parent.Image, StringComparison.OrdinalIgnoreCase)) return false;
            if (IsExplorer(p.Image)) return true;
            if (string.IsNullOrEmpty(p.CommandLine) || !IsBrowser(p.Image)) return false;
            var f = BrowserWatch.Parse(p.CommandLine, BrowserWatch.IsGeckoName(p.Image));
            return !f.Any && f.DataDir == null && !f.NamedProfile;
        }

        RecProcess Join(RecProcess p)
        {
            lock (_lock)
            {
                p.Index = _all.Count; if (p.CommandLine != null && p.CommandLine.Length > 8192) p.CommandLine = p.CommandLine.Substring(0, 8192);
                _all.Add(p); if (!p.Left) _byPid[p.Pid] = p; LastActivityUtc = p.StartUtc;
                _text += p.Image.Length + (p.CommandLine ?? "").Length;
                if (_all.Count > 20000 || _text > MaxText) Flooded = true;
            }
            return p;
        }

        // ---------------------------------------------------------------- what it wrote and then ran
        /// <summary>The path under which the program wrote this file, or null. A folder renamed afterwards does not hide it.</summary>
        string Wrote(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            lock (_lock)
                for (int depth = 0; depth < 5; depth++)
                {
                    if (_written.ContainsKey(path)) return path;
                    string old = null;
                    for (int i = _moved.Count - 1; i >= 0 && old == null; i--) if (Policy.IsUnder(path, _moved[i].Key)) old = _moved[i].Value + path.Substring(_moved[i].Key.Length);
                    if (old == null) return null;
                    path = old;
                }
            return null;
        }

        static readonly Regex PackageStep = new Regex(@"^MSI[0-9A-F]+\.tmp$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        static bool Runs(string host, string file)
        {
            string type = ""; try { type = Path.GetExtension(file); } catch { }
            host = Leaf(host);
            if (OnlyReads.Contains(host)) return false;
            return RunsAnyFile.Contains(host) || (string.Equals(host, "msiexec.exe", StringComparison.OrdinalIgnoreCase) ? PackageTypes : ScriptTypes).Contains(type);
        }

        /// <param name="relative">also a file named without its folder (for programs that belong to the tree anyway)</param>
        string WrittenOn(string host, string cmd, bool relative)
        {
            if (string.IsNullOrEmpty(cmd)) return null;
            foreach (var t in Policy.PathsOn(cmd))
            {
                string p = t.IndexOf('~') >= 0 ? PathNorm.Normalize(t) : t;
                if (!string.Equals(p, host, StringComparison.OrdinalIgnoreCase) && Runs(host, p) && Wrote(p) != null) return p;
            }
            if (!relative) return null;
            foreach (var word in cmd.Split(' ', '\t', '"', '\'', ',', ';', '&', '(', ')'))
            {
                string full; if (word.Length < 4 || word.IndexOf(':') >= 0) continue;
                lock (_lock) if (!_scripts.TryGetValue(Leaf(word), out full)) continue;
                if (Runs(host, full)) return full;
            }
            return null;
        }

        /// <summary>A program of the tree starts: if the program had written it, or hands a file it had written to a script host, that file has to be looked at now.</summary>
        void Judge(RecProcess p)
        {
            if (Wrote(p.Image) != null) Ask(p.Image, p.StartUtc, x => x.Started = true);
            if (!Policy.RunsAnything(p.Image, null)) return;
            string file = WrittenOn(p.Image, p.CommandLine, true);
            if (file == null) return;
            RecProcess parent = null; lock (_lock) if (p.Parent >= 0) parent = _all[p.Parent];
            if (parent != null && Msiexec(parent.Image) && PackageStep.IsMatch(Leaf(file))) return;      // the helper DLL inside nearly every Windows Installer package
            Ask(file, p.StartUtc, x => x.Ran = true);
        }

        void Ask(string path, DateTime utc, Action<RecProgram> mark)
        {
            lock (_lock)
            {
                RecProgram x;
                bool known = _programs.TryGetValue(path, out x);
                if (!known)
                {
                    if (_programs.Count >= MaxPrograms) { ProgramsCut = true; return; }
                    _programs[path] = x = new RecProgram { Path = path };
                }
                mark(x);
                DateTime written; string by = Wrote(path);
                if (known && (by == null || !_written.TryGetValue(by, out written) || written <= x.Asked)) return;       // not changed since
                x.Asked = utc; _toLook.Enqueue(x);
            }
        }

        /// <summary>Looks at the next file that ran: folder, signature, hash. Slow, so never on the thread that takes the events. False: nothing is waiting.</summary>
        public bool LookNext()
        {
            RecProgram x; lock (_lock) { if (_toLook.Count == 0) return false; x = _toLook.Dequeue(); }
            RecProgram n; try { n = LookAt(x.Path); } catch { n = null; }
            lock (_lock)
            {
                if (n == null || n.Gone) { x.Gone = true; if (x.Signature == null && n != null) x.UserWritable = n.UserWritable; return true; }
                if (x.Signature != null && x.Open && !n.Open) return true;                     // written again with something harmless: the worse one counts
                x.Signature = n.Signature; x.Signer = n.Signer; x.Sha256 = n.Sha256; x.UserWritable = n.UserWritable;
            }
            return true;
        }

        public bool LookAll(int ms) { var sw = Stopwatch.StartNew(); while (LookNext()) if (sw.ElapsedMilliseconds > ms) { lock (_lock) return _toLook.Count == 0; } return true; }

        public static RecProgram Look(string path)
        {
            var x = new RecProgram { Path = path };
            if (AnyFile.IsElsewhere(path)) { x.UserWritable = true; x.Signature = "Error"; return x; }        // the program wrote it to a server: nobody asks there
            if (!File.Exists(path))
            {
                x.Gone = true;
                string dir = Path.GetDirectoryName(path); if (dir != null && Directory.Exists(dir)) x.UserWritable = Acl.IsUserWritable(dir);
                return x;
            }
            x.UserWritable = Acl.IsUserWritable(path);
            var s = Authenticode.Verify(path); x.Signature = s.Status.ToString(); x.Signer = s.SignerName;
            try { x.Sha256 = Hotlist.Sha256Of(path, 200L << 20); } catch { }
            return x;
        }

        /// <summary>Everything the program had written and that then ran.</summary>
        public RecProgram[] Programs() { lock (_lock) { var a = new RecProgram[_programs.Count]; _programs.Values.CopyTo(a, 0); return a; } }

        public void ProcessStop(int pid, int exitCode, DateTime utc)
        {
            lock (_lock)
            {
                RecProcess p;
                if (!_byPid.TryGetValue(pid, out p) || p.EndUtc.HasValue || utc < p.StartUtc) return;
                p.EndUtc = utc; p.ExitCode = exitCode; LastActivityUtc = utc;                // stays in the map: its last events may come later
            }
        }

        /// <summary>Lost events must not leave a process running forever.</summary>
        public void MarkGone(Func<int, DateTime?> createdUtc, DateTime utc)
        {
            foreach (var p in Processes())
            {
                if (p.EndUtc.HasValue) continue;
                var c = createdUtc(p.Pid);
                if (!c.HasValue || c.Value > p.StartUtc.AddSeconds(5)) p.EndUtc = utc;
            }
        }

        // ---------------------------------------------------------------- what they did
        void Add(int pid, string op, string target, long bytes, string detail, DateTime utc)
        {
            if (string.IsNullOrEmpty(target)) return;
            if (target.Length > 2048) target = target.Substring(0, 2048);
            lock (_lock)
            {
                RecProcess p;
                if (Flooded || !_byPid.TryGetValue(pid, out p)) return;
                var key = new RowKey { P = p.Index, Op = op, Target = target };
                RecRow r;
                if (!_rows.TryGetValue(key, out r))
                {
                    if (_rows.Count >= MaxRows || _text > MaxText) { Flooded = true; return; }
                    _rows[key] = r = new RecRow { Process = p, Op = op, Target = target, First = utc, Order = _rows.Count };
                    _text += target.Length;
                }
                r.Count++; r.Bytes += bytes; r.Last = utc;
                if (detail != null) { _text += detail.Length - (r.Detail ?? "").Length; r.Detail = detail; }
                LastActivityUtc = utc;
                if (op[0] == 'f')
                {
                    Files++;
                    if (op == "file-create" || op == "file-write" || op == "file-rename")
                    {
                        if (!_written.ContainsKey(target) && _scripts.Count < 20000 && IsScriptOrPart(target)) _scripts[Leaf(target)] = target;
                        _written[target] = utc;
                    }
                }
                else if (op[0] == 'r') Registry++; else if (op[0] == 'n') Network++;
            }
        }

        static bool IsScriptOrPart(string path)
        {
            int dot = path.LastIndexOf('.'); if (dot <= path.LastIndexOf('\\')) return false;
            string type = path.Substring(dot);
            return ScriptTypes.Contains(type) || PackageTypes.Contains(type) || string.Equals(type, ".dll", StringComparison.OrdinalIgnoreCase) || string.Equals(type, ".ocx", StringComparison.OrdinalIgnoreCase) || string.Equals(type, ".cpl", StringComparison.OrdinalIgnoreCase);
        }

        static string Short(string s) { return s != null && s.Length > 2048 ? s.Substring(0, 2048) : s; }

        static string Lookup(ulong o, Dictionary<ulong, string> now, Dictionary<ulong, string> old) { string s; return now.TryGetValue(o, out s) || old.TryGetValue(o, out s) ? s : null; }

        public void FileOpened(int pid, ulong file, uint options, string name, bool created, DateTime utc)
        {
            name = Path.IsPathRooted(name ?? "") ? PathNorm.Normalize(name) : null;
            if (string.IsNullOrEmpty(name)) return;
            lock (_lock) { if (_files.Count >= MaxNames) { _filesOld = _files; _files = new Dictionary<ulong, string>(); } _files[file] = Short(name); }
            if (created) Add(pid, (options & 1) != 0 ? "folder-create" : "file-create", name, 0, null, utc);
            if ((options & 0x1000) != 0) Add(pid, "file-delete", name, 0, "deleted when closed", utc);        // FILE_DELETE_ON_CLOSE
        }

        public void FileWritten(int pid, ulong file, long bytes, DateTime utc)
        {
            string n; lock (_lock) n = Lookup(file, _files, _filesOld);
            if (n != null) Add(pid, "file-write", n, bytes, null, utc);
        }

        public void FileDeleted(int pid, string name, DateTime utc) { Add(pid, "file-delete", PathNorm.Normalize(name), 0, null, utc); }

        public void FileRenamed(int pid, ulong file, string to, DateTime utc)
        {
            string from; to = PathNorm.Normalize(to);
            lock (_lock)
            {
                from = Lookup(file, _files, _filesOld); if (!string.IsNullOrEmpty(to)) _files[file] = Short(to);
                if (from != null && !string.IsNullOrEmpty(to) && !_written.ContainsKey(from) && _byPid.ContainsKey(pid))       // a folder, or a file it had not written
                {
                    if (_moved.Count >= 2000) _moved.RemoveAt(0);
                    _moved.Add(new KeyValuePair<string, string>(to, from));
                }
            }
            Add(pid, "file-rename", to, 0, from != null && !string.Equals(from, to, StringComparison.OrdinalIgnoreCase) ? "was " + from : null, utc);
        }

        public void ModuleLoaded(int pid, string name, DateTime utc)
        {
            name = PathNorm.Normalize(name);
            if (string.IsNullOrEmpty(name) || Policy.IsUnder(name, SystemRoot) || name.StartsWith(@"\Device\vmsmb\", StringComparison.OrdinalIgnoreCase)) return;      // vmsmb: Windows itself, inside Windows Sandbox
            Add(pid, "module", name, 0, null, utc);
            // A DLL it had written, inside a program of Windows or a signed one it brought along: whose code runs there says only the DLL.
            RecProcess p; lock (_lock) if (!_byPid.TryGetValue(pid, out p)) return;
            if (Msiexec(p.Image) || string.Equals(name, p.Image, StringComparison.OrdinalIgnoreCase)) return;
            if ((Policy.IsUnder(p.Image, SystemRoot) || Wrote(p.Image) != null) && Wrote(name) != null) Ask(name, utc, x => { if (x.LoadedBy == null) x.LoadedBy = p.Image; });
        }

        /// <summary>\REGISTRY\MACHINE\... as people know it.</summary>
        public static string KeyName(string s)
        {
            if (string.IsNullOrEmpty(s)) return s;
            s = s.TrimEnd('\\');
            if (s.StartsWith(@"\REGISTRY\MACHINE", StringComparison.OrdinalIgnoreCase)) return "HKLM" + s.Substring(17);
            if (s.StartsWith(@"\REGISTRY\USER", StringComparison.OrdinalIgnoreCase)) return "HKU" + s.Substring(14);
            return s;
        }

        string FullKey(ulong baseKey, string baseName, string relative)
        {
            if ((relative ?? "").StartsWith(@"\REGISTRY\", StringComparison.OrdinalIgnoreCase)) return KeyName(relative);
            string b = !string.IsNullOrEmpty(baseName) ? KeyName(baseName) : null;
            if (b == null) lock (_lock) b = Lookup(baseKey, _keys, _keysOld);
            if (b == null) return string.IsNullOrEmpty(relative) ? null : @"?\" + relative;
            return string.IsNullOrEmpty(relative) ? b : b + "\\" + relative.Trim('\\');
        }

        public void KeyOpened(int pid, ulong baseKey, ulong key, string baseName, string relative, bool created, DateTime utc)
        {
            string n = FullKey(baseKey, baseName, relative);
            if (n == null) return;
            lock (_lock) { if (_keys.Count >= MaxNames) { _keysOld = _keys; _keys = new Dictionary<ulong, string>(); } _keys[key] = Short(n); }
            if (created) Add(pid, "reg-create", n, 0, null, utc);
        }

        /// <summary>Null: a key the kernel opened itself (its own bookkeeping about the process), so not something the program did.</summary>
        string ValueName(ulong key, string keyName, string value)
        {
            string k = FullKey(key, keyName, null);
            if (k == null || (value ?? "").StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) return null;
            return k + "\\" + (string.IsNullOrEmpty(value) ? "(Default)" : value);
        }

        public void ValueSet(int pid, ulong key, string keyName, string value, uint type, byte[] data, DateTime utc) { Add(pid, "reg-set", ValueName(key, keyName, value), 0, ValueText(type, data), utc); }
        public void ValueDeleted(int pid, ulong key, string keyName, string value, DateTime utc) { Add(pid, "reg-delete", ValueName(key, keyName, value), 0, null, utc); }
        public void KeyDeleted(int pid, ulong key, string keyName, DateTime utc) { Add(pid, "reg-delete", FullKey(key, keyName, null), 0, "the whole key", utc); }

        public static string ValueText(uint type, byte[] d)
        {
            if (d == null || d.Length == 0) return null;
            if ((type == 4 || type == 5) && d.Length >= 4) return BitConverter.ToUInt32(d, 0).ToString(CultureInfo.InvariantCulture);
            if (type != 1 && type != 2 && type != 7) return "(binary)";
            string s = Encoding.Unicode.GetString(d, 0, d.Length & ~1).TrimEnd('\0').Replace('\0', '|');
            return s.Length > 512 ? s.Substring(0, 512) + "..." : s;
        }

        readonly Dictionary<string, string> _names = new Dictionary<string, string>();        // address -> name the tree asked for

        public void Asked(int pid, string name, IPAddress[] answers, DateTime utc)
        {
            if (!Has(pid)) return;
            lock (_lock) if (_names.Count < 50000) foreach (var a in answers) _names[a.ToString()] = name;
            Add(pid, "dns", name, 0, null, utc);
        }

        public void Traffic(FlowKey k, bool sent, long bytes, DateTime utc)
        {
            var a = k.Address;
            if (a == null || !Has(k.Pid)) return;
            string name; lock (_lock) _names.TryGetValue(a.ToString(), out name);
            Add(k.Pid, sent ? "net-send" : "net-receive", NetRing.Endpoint(a.ToString(), k.Port) + (k.Proto == 17 ? " (UDP)" : ""), bytes, name, utc);
        }

        // ---------------------------------------------------------------- afterwards
        /// <summary>Command lines the process was too short-lived for, from the Security log.</summary>
        public void FillCommandLine(int pid, DateTime utc, string cmd)
        {
            if (string.IsNullOrEmpty(cmd)) return;
            RecProcess hit = null;
            lock (_lock) foreach (var p in _all) if (p.Pid == pid && string.IsNullOrEmpty(p.CommandLine) && Math.Abs((p.StartUtc - utc).TotalSeconds) < 5) { hit = p; p.CommandLine = cmd.Length > 8192 ? cmd.Substring(0, 8192) : cmd; break; }
            if (hit != null && !hit.Left) Judge(hit);
        }

        public RecProcess ProcessAt(int pid, DateTime utc)
        {
            lock (_lock) for (int i = _all.Count - 1; i >= 0; i--) { var p = _all[i]; if (p.Pid == pid && !p.Left && p.StartUtc <= utc.AddSeconds(2) && (!p.EndUtc.HasValue || p.EndUtc.Value >= utc.AddSeconds(-2))) return p; }
            return null;
        }

        /// <summary>One row per process with its command line, so that the rules can look at them, too ("start").</summary>
        public RecRow[] Starts()
        {
            var l = new List<RecRow>();
            foreach (var p in Processes()) l.Add(new RecRow { Process = p, Op = "start", Target = p.Image + (string.IsNullOrEmpty(p.CommandLine) ? "" : "  " + p.CommandLine), Detail = p.Image, Count = 1, First = p.StartUtc, Last = p.StartUtc });
            return l.ToArray();
        }

        public RecRow[] WithStarts(RecRow[] rows) { var s = Starts(); var a = new RecRow[s.Length + rows.Length]; s.CopyTo(a, 0); rows.CopyTo(a, s.Length); return a; }

        static readonly EventLogPropertySelector LogFields = new EventLogPropertySelector(new[] {
            "Event/System/EventID", "Event/System/TimeCreated/@SystemTime", "Event/EventData/Data[@Name='NewProcessId']", "Event/EventData/Data[@Name='CommandLine']",
            "Event/EventData/Data[@Name='ProcessId']", "Event/EventData/Data[@Name='ProcessName']", "Event/EventData/Data[@Name='ObjectName']", "Event/EventData/Data[@Name='SubjectUserSid']" });

        static int Number(object v) { try { return v == null ? 0 : v is string ? Convert.ToInt32((string)v, 16) : Convert.ToInt32(v, CultureInfo.InvariantCulture); } catch { return 0; } }

        /// <summary>
        /// The Security log of these minutes: command lines of short-lived processes, and which of the watched files (passwords,
        /// cookies, sessions) the tree read. The filter knows whose files they are; an app reading its own is not in the list.
        /// </summary>
        public List<Decision> ReadSecurityLog(DateTime fromUtc, DateTime toUtc, TargetFilter filter)
        {
            var found = new List<Decision>(); LogProblem = null;
            try { ReadLog(fromUtc, toUtc, filter, found); } catch (Exception ex) { LogProblem = ex.Message; }         // what was found up to then stays
            return found;
        }

        /// <summary>Why the Security log is not complete for these minutes, or null.</summary>
        public string LogProblem;

        static string Query(string ids, DateTime fromUtc, DateTime toUtc) { return "*[System[(" + ids + ") and TimeCreated[@SystemTime>='" + T(fromUtc) + "' and @SystemTime<='" + T(toUtc) + "']]]"; }

        void ReadLog(DateTime fromUtc, DateTime toUtc, TargetFilter filter, List<Decision> found)
        {
            using (var first = new EventLogReader(new EventLogQuery("Security", PathType.LogName, "*")))
            using (var e = first.ReadEvent()) if (e == null || !e.TimeCreated.HasValue || e.TimeCreated.Value.ToUniversalTime() > fromUtc) LogProblem = "its beginning was overwritten or cleared";
            using (var log = new EventLogReader(new EventLogQuery("Security", PathType.LogName, Query("EventID=4688 or EventID=4663", fromUtc, toUtc))))
                for (EventRecord raw; (raw = log.ReadEvent()) != null; )
                    using (var e = (EventLogRecord)raw)
                    {
                        var v = e.GetPropertyValues(LogFields);
                        DateTime utc = v[1] is DateTime ? ((DateTime)v[1]).ToUniversalTime() : fromUtc;
                        if (Number(v[0]) == 4688) { FillCommandLine(Number(v[2]), utc, v[3] as string); continue; }
                        if (filter == null || found.Count >= 2000) continue;
                        int pid = Number(v[4]);
                        if (ProcessAt(pid, utc) == null) continue;
                        var raw4663 = new RawEvent { EventId = 4663, TimeUtc = utc, ProcessId = pid, ProcessName = v[5] as string, ObjectName = v[6] as string, SubjectSid = v[7] == null ? null : v[7].ToString(), AccessMask = 1 };
                        var d = filter.Evaluate(raw4663);
                        if (d != null && d.Verdict == Verdict.NeedsVerify) { filter.Cache.VerifyAndStore(PathNorm.Normalize(v[5] as string)); d = filter.Evaluate(raw4663); }
                        if (d != null && d.Target != null && d.Verdict != Verdict.Drop && d.Verdict != Verdict.Allowed) found.Add(d);
                    }
        }

        /// <summary>
        /// The program is waited for, and a script host came and went too fast for its command line to be read: was it the one? The Security
        /// log knows. Then there is nothing to show, but "it was not started" would be wrong.
        /// </summary>
        public bool WasStarted(DateTime fromUtc, DateTime toUtc)
        {
            var fields = new EventLogPropertySelector(new[] { "Event/EventData/Data[@Name='NewProcessName']", "Event/EventData/Data[@Name='CommandLine']" });
            using (var log = new EventLogReader(new EventLogQuery("Security", PathType.LogName, Query("EventID=4688", fromUtc, toUtc))))
                for (EventRecord raw; (raw = log.ReadEvent()) != null; )
                    using (var e = (EventLogRecord)raw) { var v = e.GetPropertyValues(fields); if (IsTarget(PathNorm.Normalize(v[0] as string), v[1] as string)) return true; }
            return false;
        }

        public static List<RuleHits> Apply(RecRow[] rows, RecordRule[] rules, int maxRows) { bool cut; return Apply(rows, rules, maxRows, int.MaxValue, out cut); }

        /// <param name="cut">not every row could be compared with every rule: time was up, or a row was made to be slow</param>
        public static List<RuleHits> Apply(RecRow[] rows, RecordRule[] rules, int maxRows, int ms, out bool cut)
        {
            var l = new List<RuleHits>(); var sw = Stopwatch.StartNew(); cut = false;
            foreach (var rule in rules)
            {
                var h = new RuleHits { Id = rule.Id }; int n = 0;
                foreach (var r in rows)
                {
                    if ((++n & 255) == 0 && sw.ElapsedMilliseconds > ms || rule.TimedOut >= 20) { cut = true; break; }
                    if (rule.Fits(r)) { h.Count++; if (h.Rows.Count < maxRows) h.Rows.Add(r); }
                }
                if (rule.TimedOut > 0) cut = true;
                if (h.Count > 0) l.Add(h);
            }
            return l;
        }

        static NetPlace PlaceOf(string endpoint)
        {
            string a = endpoint.Replace(" (UDP)", ""); int colon = a.LastIndexOf(':'); if (colon > 0) a = a.Substring(0, colon);
            IPAddress ip; if (!IPAddress.TryParse(a.Trim('[', ']'), out ip) || !IsLocal(ip)) return NetPlace.Internet;
            return IPAddress.IsLoopback(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip) ? NetPlace.ThisPc : NetPlace.HomeNetwork;
        }

        /// <summary>This PC, the home network, or everybody in it: not the internet.</summary>
        public static bool IsLocal(IPAddress ip)
        {
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.IPv6Any)) return true;
            var b = ip.GetAddressBytes();
            if (b.Length == 16) return b[0] == 0xFF || (b[0] & 0xFE) == 0xFC || b[0] == 0xFE && (b[1] & 0xC0) == 0x80;
            return b[0] == 0 || b[0] == 10 || b[0] == 192 && b[1] == 168 || b[0] == 172 && (b[1] & 0xF0) == 16 || b[0] == 169 && b[1] == 254 || b[0] >= 224 && b[0] <= 239 || b[0] == 255;
        }

        /// <summary>Bytes per server in one place, most sent first. Beyond max they are added up in one line.</summary>
        public static NetTotal[] Traffic(RecRow[] rows, NetPlace place, int max)
        {
            var d = new Dictionary<string, NetTotal>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in rows)
            {
                if (r.Op != "net-send" && r.Op != "net-receive" || PlaceOf(r.Target) != place) continue;
                string name = !string.IsNullOrEmpty(r.Detail) ? r.Detail : r.Target.Replace(" (UDP)", "") + " (no name)";
                NetTotal t; if (!d.TryGetValue(name, out t)) d[name] = t = new NetTotal { Name = name };
                t.Add(r);
            }
            var l = new List<NetTotal>(d.Values);
            l.Sort((x, y) => { int c = y.Sent.CompareTo(x.Sent); return c != 0 ? c : y.Got.CompareTo(x.Got); });
            if (l.Count > max)
            {
                var rest = new NetTotal { Name = (l.Count - max + 1) + " other addresses" };
                for (int i = max - 1; i < l.Count; i++) { rest.Sent += l[i].Sent; rest.Got += l[i].Got; rest.Span(l[i].First, l[i].Last); }
                l.RemoveRange(max - 1, l.Count - max + 1); l.Add(rest);
            }
            return l.ToArray();
        }

        /// <summary>Names that were looked up although no data went to or came from an address of that name, in the order of asking.</summary>
        public static string[] OnlyLookedUp(RecRow[] rows)
        {
            var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase); var l = new List<string>();
            foreach (var r in rows) if ((r.Op == "net-send" || r.Op == "net-receive") && !string.IsNullOrEmpty(r.Detail)) used.Add(r.Detail);
            foreach (var r in rows) if (r.Op == "dns" && used.Add(r.Target)) l.Add(r.Target);
            return l.ToArray();
        }

        public static bool Has(RecRow[] rows, string op, string target) { foreach (var r in rows) if (r.Op == op && string.Equals(r.Target, target, StringComparison.OrdinalIgnoreCase)) return true; return false; }

        /// <summary>Program files the tree wrote that still exist, whatever their name: a Windows program shows itself by its first bytes.</summary>
        /// <param name="cut">not every file could be looked at</param>
        public static List<RecRow> ProgramFiles(RecRow[] rows, int max, int ms, out bool cut)
        {
            var l = new List<RecRow>(); var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase); var sw = Stopwatch.StartNew(); cut = false;
            foreach (var r in rows)
            {
                if (r.Op != "file-create" && r.Op != "file-write" && r.Op != "file-rename") continue;
                if (l.Count >= max || sw.ElapsedMilliseconds > ms) { cut = true; break; }
                if (!seen.Add(r.Target)) continue;
                try
                {
                    if (AnyFile.IsElsewhere(r.Target) || !File.Exists(r.Target)) continue;
                    using (var f = new FileStream(r.Target, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) if (f.ReadByte() != 'M' || f.ReadByte() != 'Z') continue;
                    l.Add(r);
                }
                catch { }
            }
            return l;
        }

        static void Str(StringBuilder b, string name, string v)
        {
            if (v == null) return;
            b.Append(",\"").Append(name).Append("\":\""); Escape(b, v); b.Append('"');
        }

        internal static void Escape(StringBuilder b, string v)
        {
            foreach (char c in v)
                if (c == '"' || c == '\\') b.Append('\\').Append(c); else if (c < 0x20 || c == 0x7F || c == 0x2028 || c == 0x2029 || char.IsSurrogate(c)) b.Append("\\u").Append(((int)c).ToString("x4")); else b.Append(c);
        }

        static string T(DateTime d) { return d.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture); }

        /// <summary>events.jsonl: one line per process, then one per row, oldest first. The filter is applied to every text (names removed for sharing).</summary>
        public void Write(TextWriter w, Func<string, string> filter)
        {
            if (filter == null) filter = x => x;
            var b = new StringBuilder(1024);
            foreach (var p in Processes())
            {
                b.Length = 0;
                b.Append("{\"type\":\"process\",\"id\":").Append(p.Index).Append(",\"parent\":").Append(p.Parent).Append(",\"pid\":").Append(p.Pid);
                Str(b, "start", T(p.StartUtc)); if (p.EndUtc.HasValue) { Str(b, "end", T(p.EndUtc.Value)); b.Append(",\"exitCode\":").Append(p.ExitCode); }
                b.Append(",\"elevated\":").Append(p.Elevated ? "true" : "false");
                Str(b, "image", filter(p.Image)); Str(b, "commandLine", filter(p.CommandLine)); Str(b, "via", p.Via); if (p.Left) b.Append(",\"followed\":false");
                w.WriteLine(b.Append('}').ToString());
            }
            foreach (var r in Rows())
            {
                b.Length = 0;
                b.Append("{\"type\":\"action\",\"process\":").Append(r.Process.Index);
                Str(b, "op", r.Op); Str(b, "target", filter(r.Target)); Str(b, "detail", filter(r.Detail));
                b.Append(",\"count\":").Append(r.Count); if (r.Bytes > 0) b.Append(",\"bytes\":").Append(r.Bytes);
                Str(b, "first", T(r.First)); if (r.Last != r.First) Str(b, "last", T(r.Last));
                w.WriteLine(b.Append('}').ToString());
            }
        }
    }

    /// <summary>Takes names out of a recording before it is shared. What describes the recorded program stays.</summary>
    public sealed class Redactor
    {
        readonly List<KeyValuePair<Regex, string>> _names = new List<KeyValuePair<Regex, string>>();
        readonly Dictionary<string, string> _files = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<string> _keep = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Regex _personal = new Regex("(" + Server + @")[\\/]+([^""<>|*?\r\n]+)", O);
        const string Server = @"(?<![\p{L}\p{N}:\\/])\\\\(?![?.]\\)[^\\/:*?""<>|\s]+|\\\\\?\\UNC\\[^\\/:*?""<>|\s]+|\\Device\\(?:Mup|LanmanRedirector)\\(?:;[^\\]*\\)*[^\\/:*?""<>|\s]+";
        const RegexOptions O = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled;
        static readonly Regex Sid = new Regex(@"S-1-(?:5-21|12-1)(?:-\d+){3,}", O), Mail = new Regex(@"[A-Z0-9._%+-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)*\.[A-Z]{2,}", O),
            Mac = new Regex(@"\b(?:[0-9A-F]{2}[-:]){5}[0-9A-F]{2}\b", O),
            ServerName = new Regex(@"((?<![\p{L}\p{N}:\\/])\\\\(?![?.]\\)|\\\\\?\\UNC\\|\\Device\\(?:Mup|LanmanRedirector)\\(?:;[^\\]*\\)*)[^\\/:*?""<>|\s]+", O),
            Login = new Regex(@"(?<=://)[^/\s@""]+@", O),
            Company = new Regex(@"(?<=\bOneDrive(?: |%20)-(?: |%20))(?!Personal\b)[^\\/:*?""<>|\r\n]+", O),        // "OneDrive - Contoso": whom somebody works for
            PrivateIp = new Regex(@"(?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})(?![\d.])|\[?\bf(?:e80|[cd][0-9a-f]{2}):[0-9a-f:%]+\]?", O);

        /// <summary>A whole word (a user or computer name), replaced wherever it stands. Longer ones have to be added first.</summary>
        public void Name(string find, string replace)
        {
            if (string.IsNullOrEmpty(find) || find.Length < 2) return;
            _names.Add(new KeyValuePair<Regex, string>(new Regex(@"(?<![\p{L}\p{N}])" + Regex.Escape(find) + @"(?![\p{L}\p{N}])", O), replace.Replace("$", "$$")));
        }

        /// <summary>Folders with the user's own files, as full paths. File names in there are replaced, except those the program itself made.</summary>
        public void Personal(string[] folders)
        {
            var l = new List<string>();
            foreach (var f in folders)
            {
                if (string.IsNullOrEmpty(f)) continue;
                var parts = f.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries); if (parts.Length < 2) continue;      // never a whole drive
                for (int i = 0; i < parts.Length; i++) parts[i] = Regex.Escape(parts[i]).Replace(@"\ ", "(?: |%20)");
                l.Add(string.Join(@"[\\/]+", parts));                          // C:/Users/..., and backslashes doubled by another program
            }
            l.Add(Server);                                                     // whatever lies on a server of yours
            _personal = new Regex("(" + string.Join("|", l.ToArray()) + @")[\\/]+([^""<>|*?\r\n]+)", O);
        }

        static string Plain(string path) { return Regex.Replace(path.Replace('/', '\\'), @"(?<!^)\\{2,}", @"\"); }
        public void Keep(string path) { if (!string.IsNullOrEmpty(path)) _keep.Add(Plain(path)); }

        /// <summary>Keeps the names of files in your folders that the program itself created. From events.jsonl.</summary>
        public void KeepCreated(string events)
        {
            const string mark = "\"op\":\"file-create\",\"target\":";
            using (var r = new StreamReader(events))
                for (string line; (line = r.ReadLine()) != null; )
                {
                    int at = line.IndexOf(mark, StringComparison.Ordinal); if (at < 0) continue;          // a quote inside a text is escaped, so this is no text
                    var m = JsonText.Match(line, at + mark.Length); if (!m.Success) continue;
                    string s = Regex.Unescape(m.Value.Substring(1, m.Length - 2)); if (_personal.IsMatch(s)) Keep(s);
                }
        }

        string PersonalFile(Match m)
        {
            // A name that is kept has to end there. What follows on a command line is looked at by itself.
            string v = m.Value; int first = m.Groups[2].Index - m.Index;
            for (int i = v.Length, tries = 0; i > first && tries < 200; i--)
            {
                if (i < v.Length && !char.IsWhiteSpace(v[i]) && ",;')".IndexOf(v[i]) < 0) continue;
                tries++;
                if (i < v.Length && char.IsWhiteSpace(v[i]) && v.LastIndexOf('.', i - 1) <= v.LastIndexOfAny(new[] { '\\', '/' }, i - 1)) continue;      // "Report" is not "Report 2025.pdf"
                if (_keep.Contains(Plain(v.Substring(0, i)))) return v.Substring(0, i) + (i < v.Length ? _personal.Replace(v.Substring(i), PersonalFile) : "");
            }
            string rest = m.Groups[2].Value, n, ext = "";
            int dot = rest.LastIndexOf('.'); if (dot > rest.LastIndexOfAny(new[] { '\\', '/' }) && rest.Length - dot <= 6 && rest.IndexOf(' ', dot) < 0) ext = rest.Substring(dot);
            if (!_files.TryGetValue(rest, out n)) _files[rest] = n = "<private file " + (_files.Count + 1) + ">" + ext;
            return m.Groups[1].Value + "\\" + n;
        }

        static readonly Regex Origin = new Regex(@"^(From:\s+[^?#]+)[?#].*$", RegexOptions.CultureInvariant);          // download links often carry a login or an account
        static readonly Regex JsonText = new Regex("\"(?:[^\"\\\\]|\\\\.)*\"", RegexOptions.CultureInvariant | RegexOptions.Compiled);

        /// <summary>Copies a text file line by line, redacted. In JSON every string is taken out of its quotes first, because a backslash is doubled there.</summary>
        public static void Copy(string from, TextWriter to, Redactor x, bool json)
        {
            using (var r = new StreamReader(from))
                for (string line; (line = r.ReadLine()) != null; )
                    to.WriteLine(!json ? x.Apply(Origin.Replace(line, "$1 (the rest of the address was removed)")) : JsonText.Replace(line, m =>
                    {
                        string raw = m.Value.Substring(1, m.Length - 2), s = Regex.Unescape(raw), t = x.Apply(s);
                        if (s == t) return m.Value;
                        var b = new StringBuilder("\""); Recorder.Escape(b, t); return b.Append('"').ToString();
                    }));
        }

        public string Apply(string s)
        {
            if (string.IsNullOrEmpty(s)) return s;
            if (s.IndexOf('\\') >= 0 || s.IndexOf('/') >= 0) { s = _personal.Replace(s, PersonalFile); s = ServerName.Replace(s, "$1<server>"); s = Login.Replace(s, "<login>@"); }
            if (s.IndexOf("OneDrive", StringComparison.OrdinalIgnoreCase) >= 0) s = Company.Replace(s, "<company>");
            if (s.IndexOf("S-1-", StringComparison.OrdinalIgnoreCase) >= 0) s = Sid.Replace(s, "<sid>");
            if (s.IndexOf('@') >= 0) s = Mail.Replace(s, "<e-mail>");
            s = Mac.Replace(s, "<mac>"); s = PrivateIp.Replace(s, "<private-ip>");
            foreach (var kv in _names) s = kv.Key.Replace(s, kv.Value);
            return s;
        }
    }

    // ==================================================================== ETW
    /// <summary>Reads the payload of one event from left to right. Running over the end throws; the session counts it.</summary>
    public sealed class EtwReader
    {
        readonly byte[] _b; int _at; readonly int _p;
        public EtwReader(byte[] b, int pointerSize) { _b = b; _p = pointerSize; }
        public uint U4() { uint v = BitConverter.ToUInt32(_b, _at); _at += 4; return v; }
        public ulong U8() { ulong v = BitConverter.ToUInt64(_b, _at); _at += 8; return v; }
        public ulong Ptr() { return _p == 4 ? U4() : U8(); }
        public int U2() { int v = BitConverter.ToUInt16(_b, _at); _at += 2; return v; }
        public void Sid() { _at += 8 + 4 * _b[_at + 1]; }
        public byte[] Bytes(int n) { n = Math.Max(0, Math.Min(n, _b.Length - _at)); var r = new byte[n]; Buffer.BlockCopy(_b, _at, r, 0, n); _at += n; return r; }
        public string Text()
        {
            int s = _at;
            while (_at + 1 < _b.Length && (_b[_at] != 0 || _b[_at + 1] != 0)) _at += 2;
            string t = Encoding.Unicode.GetString(_b, s, _at - s);
            _at += 2;
            return t;
        }
    }

    public sealed class RecordTrace : EtwSession
    {
        public const string DefaultSessionName = "SpyCut.Recording";
        public static readonly Guid KernelProcess = new Guid("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");
        public static readonly Guid KernelFile = new Guid("EDD08927-9CC4-4E65-B970-C2560FB5C289");
        public static readonly Guid KernelRegistry = new Guid("70EB4F03-C1DE-4F73-A051-33D13D5413BD");
        public long ParseErrors;
        public string Missing = "";                           // kinds of events Windows did not switch on
        readonly Recorder _r;

        public RecordTrace(Recorder r, string name) : base(name) { _r = r; BufferKb = 256; MinBuffers = 32; MaxBuffers = 256; }

        protected override uint EnableProviders()
        {
            uint rc = Enable(KernelProcess, 0x50, new ushort[] { 1, 2, 5 });
            if (rc != 0) { Error = "process events could not be enabled: error " + rc; return rc; }
            var no = new List<string>();
            if (Enable(KernelFile, 0x1E80, new ushort[] { 12, 16, 26, 27, 30 }) != 0) no.Add("files");
            if (Enable(KernelRegistry, 0x7300, new ushort[] { 1, 2, 3, 5, 6 }) != 0) no.Add("registry");
            if (Enable(NetTrace.KernelNetwork, 0x30, new ushort[] { 10, 11, 26, 27, 42, 43, 58, 59 }) != 0) no.Add("network");
            if (Enable(NetTrace.DnsClient, 0, new ushort[] { 3008 }) != 0) no.Add("DNS names");
            Missing = string.Join(", ", no.ToArray());
            return 0;
        }

        protected override void OnFailure() { Interlocked.Increment(ref ParseErrors); }

        protected override void OnEvent(EtwEvent e)
        {
            if (e.Provider == KernelProcess) { Process(_r, e.Id, e.Version, e.Pid, e.Data(4096), e.PointerSize, e.Utc); return; }
            if (e.Provider == NetTrace.KernelNetwork) { if (_r.Has(e.Int(0))) Net(_r, e.Id, e.Data(64), e.Utc); return; }
            if (!_r.Has(e.Pid)) return;
            if (e.Provider == KernelFile) FileEvent(_r, e.Id, e.Version, e.Pid, e.Data(65536), e.PointerSize, e.Utc);
            else if (e.Provider == KernelRegistry) Key(_r, e.Id, e.Pid, e.Data(8192), e.PointerSize, e.Utc);
            else if (e.Provider == NetTrace.DnsClient && e.Id == 3008) { string n; IPAddress[] a; if (NetTrace.ParseDns(e.Data(8192), out n, out a)) _r.Asked(e.Pid, n, a, e.Utc); }
        }

        // The layouts below: "wevtutil gp <provider> /ge /gm". Versions differ in what comes before the name.
        public static void Process(Recorder r, int id, int version, int creator, byte[] data, int ps, DateTime utc)
        {
            var b = new EtwReader(data, ps);
            int pid;
            if (id == 1)
            {
                pid = (int)b.U4(); if (version >= 3) b.U8(); b.U8();
                int parent = (int)b.U4(); if (version >= 3) b.U8();
                int session = (int)b.U4(); bool elevated = false;
                if (version >= 1) b.U4();
                if (version >= 3) { b.U4(); elevated = b.U4() != 0; b.Sid(); }
                r.ProcessStart(pid, parent, creator, b.Text(), elevated, session, utc);
            }
            else if (id == 2)
            {
                pid = (int)b.U4(); if (!r.Has(pid)) return;
                if (version >= 2) b.U8(); b.U8(); b.U8();
                r.ProcessStop(pid, (int)b.U4(), utc);
            }
            else if (id == 5)
            {
                b.Ptr(); b.Ptr(); pid = (int)b.U4(); if (!r.Has(pid)) return;
                b.U4(); b.U4(); b.Ptr();
                r.ModuleLoaded(pid, b.Text(), utc);
            }
        }

        public static void FileEvent(Recorder r, int id, int version, int pid, byte[] data, int ps, DateTime utc)
        {
            var b = new EtwReader(data, ps);
            ulong file; uint options;
            if (id == 12 || id == 30)
            {
                b.Ptr(); if (version == 0) b.Ptr(); file = b.Ptr(); if (version > 0) b.U4();
                options = b.U4(); b.U4(); b.U4();
                r.FileOpened(pid, file, options, b.Text(), id == 30, utc);
            }
            else if (id == 16)
            {
                b.U8(); b.Ptr(); if (version == 0) b.Ptr(); file = b.Ptr(); b.Ptr(); if (version > 0) b.U4();
                r.FileWritten(pid, file, b.U4(), utc);
            }
            else if (id == 26 || id == 27)
            {
                b.Ptr(); if (version == 0) b.Ptr(); file = b.Ptr(); b.Ptr(); b.Ptr(); if (version > 0) b.U4();
                b.U4();
                if (id == 26) r.FileDeleted(pid, b.Text(), utc); else r.FileRenamed(pid, file, b.Text(), utc);
            }
        }

        public static void Key(Recorder r, int id, int pid, byte[] data, int ps, DateTime utc)
        {
            var b = new EtwReader(data, ps);
            ulong first = b.Ptr(); string key;
            if (id == 1 || id == 2)
            {
                ulong obj = b.Ptr(); if (b.U4() != 0) return;
                uint made = b.U4(); key = b.Text();
                r.KeyOpened(pid, first, obj, key, b.Text(), id == 1 && made == 1, utc);
                return;
            }
            if (b.U4() != 0) return;
            if (id == 5) { uint type = b.U4(); b.U4(); key = b.Text(); string v = b.Text(); r.ValueSet(pid, first, key, v, type, b.Bytes(b.U2()), utc); }
            else if (id == 6) { key = b.Text(); r.ValueDeleted(pid, first, key, b.Text(), utc); }
            else if (id == 3) r.KeyDeleted(pid, first, b.Text(), utc);
        }

        public static void Net(Recorder r, int id, byte[] data, DateTime utc)
        {
            bool sent = id == 10 || id == 26 || id == 42 || id == 58;
            FlowKey k; long n;
            if (NetTrace.ParseSend(sent ? id : id - 1, data, out k, out n)) r.Traffic(k, sent, n, utc);      // received: the same layout, one number up
        }
    }

    // ==================================================================== one recording
    public sealed class RecordSession : IDisposable
    {
        public readonly Recorder Recorder;
        public readonly RecordTrace Trace;
        public int MaxMinutes = 60, QuietMinutes = 5, WaitMinutes = 5;
        public long MinFreeBytes = 5L * 1024 * 1024 * 1024;
        public DateTime ArmedUtc, EndUtc;
        public volatile string Reason;                         // why it ended: stopped | time | quiet | flood | disk | never-started | too-brief | lost; null = running
        public long Lost;                                      // events; -1 = Windows did not say
        public bool Settled;                                   // everything up to the end had arrived when it was closed
        Thread _clock, _look;
        readonly ManualResetEvent _stop = new ManualResetEvent(false);

        public RecordSession(string target, string sessionName) { Recorder = new Recorder(target); Trace = new RecordTrace(Recorder, string.IsNullOrEmpty(sessionName) ? RecordTrace.DefaultSessionName : sessionName); }

        public bool Started { get { return Recorder.Root != null; } }
        public bool Running { get { return Reason == null && _clock != null; } }
        /// <summary>When the recording ends by itself because nothing of the program runs any more; null = something does.</summary>
        public DateTime? QuietEndUtc { get { return Started && Recorder.Alive == 0 ? Recorder.LastActivityUtc.AddMinutes(QuietMinutes) : (DateTime?)null; } }

        public bool Start()
        {
            if (!Trace.Start()) return false;
            ArmedUtc = DateTime.UtcNow;
            _clock = new Thread(Clock) { IsBackground = true, Name = "SpyCut.Recording" };
            _clock.Start();
            // Files that ran are looked at at once: signature and hash take time, and the events must not wait for them.
            _look = new Thread(() => { while (Reason == null && !_stop.WaitOne(20)) try { while (Reason == null && Recorder.LookNext()) { } } catch { } }) { IsBackground = true, Name = "SpyCut.RecordLook" };
            _look.Start();
            return true;
        }

        void Clock()
        {
            for (int i = 1; !_stop.WaitOne(100); i++)
            {
                try
                {
                    Trace.Flush();                             // names and command lines have to be read while the process still lives
                    if (i % 10 != 0) continue;
                    if (i % 100 == 0)
                    {
                        // Not GetCreationUtc alone: an ended process somebody still holds a handle to would seem alive.
                        var live = new HashSet<int>(); foreach (var p in Proc.ListAll()) live.Add(p.Pid);
                        if (live.Count > 0) Recorder.MarkGone(pid => live.Contains(pid) ? Proc.GetCreationUtc(pid) : null, DateTime.UtcNow);
                    }
                    if (i % 50 == 0 && Recorder.Root == null && Recorder.Unread > 0)
                    {
                        Recorder.Unread = 0;
                        if (Recorder.WasStarted(ArmedUtc.AddSeconds(-1), DateTime.UtcNow) && Recorder.Root == null) { End("too-brief"); return; }
                    }
                    string why = Due(DateTime.UtcNow, i % 50 == 0 ? FreeBytes() : long.MaxValue);
                    if (why != null) { End(why); return; }
                }
                catch { }
            }
        }

        static long FreeBytes()
        {
            try { return new DriveInfo(Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData))).AvailableFreeSpace; } catch { return long.MaxValue; }
        }

        /// <summary>Why the recording has to end now, or null.</summary>
        public string Due(DateTime now, long freeBytes)
        {
            if (!Trace.Running && _clock != null) return "lost";
            if (Recorder.Flooded) return "flood";
            if (freeBytes < MinFreeBytes) return "disk";
            var root = Recorder.Root;
            if (root == null) return now >= ArmedUtc.AddMinutes(WaitMinutes) ? "never-started" : null;
            if (now >= root.StartUtc.AddMinutes(MaxMinutes)) return "time";
            return Recorder.Alive == 0 && now >= Recorder.LastActivityUtc.AddMinutes(QuietMinutes) ? "quiet" : null;
        }

        void End(string why)
        {
            if (Reason != null) return;
            Settled = why != "lost" && Trace.Settle(5000);
            Lost = Trace.Lost();
            EndUtc = DateTime.UtcNow;
            Trace.Stop();
            Reason = why;
        }

        public void Stop()
        {
            _stop.Set();
            if (_clock != null && _clock != Thread.CurrentThread) _clock.Join(12000);
            End("stopped");
            if (_look != null) _look.Join(5000);
        }

        public void Dispose() { Stop(); }
    }
}
