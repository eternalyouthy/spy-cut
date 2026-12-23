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

    /// <summary>A pattern from recording-rules.json: which rows it means.</summary>
    public sealed class RecordRule
    {
        public string Id;
        public string[] Ops;
        public Regex Match, Except, NotBy;    // NotBy: not if this program did it (a browser changing its own files)

        public RecordRule(string id, string[] ops, string match, string except, string notBy)
        {
            Id = id; Ops = ops;
            const RegexOptions o = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
            Match = new Regex(match, o, TimeSpan.FromSeconds(1));
            if (!string.IsNullOrEmpty(except)) Except = new Regex(except, o, TimeSpan.FromSeconds(1));
            if (!string.IsNullOrEmpty(notBy)) NotBy = new Regex(notBy, o, TimeSpan.FromSeconds(1));
        }

        public bool Fits(RecRow r)
        {
            if (Array.IndexOf(Ops, r.Op) < 0) return false;
            if (string.IsNullOrEmpty(r.Target)) return false;
            try { return Match.IsMatch(r.Target) && (Except == null || !Except.IsMatch(r.Target)) && (NotBy == null || !NotBy.IsMatch(r.Process.Image ?? "")); } catch (RegexMatchTimeoutException) { return false; }
        }
    }

    public sealed class RuleHits { public string Id; public int Count; public List<RecRow> Rows = new List<RecRow>(); }

    public sealed class Recorder
    {
        readonly object _lock = new object();
        readonly Dictionary<int, RecProcess> _byPid = new Dictionary<int, RecProcess>();
        readonly List<RecProcess> _all = new List<RecProcess>();
        readonly Dictionary<string, RecRow> _rows = new Dictionary<string, RecRow>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<string> _written = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // Kernel objects by address -> name, two generations: the older one is dropped when the newer one is full.
        Dictionary<ulong, string> _files = new Dictionary<ulong, string>(), _filesOld = new Dictionary<ulong, string>();
        Dictionary<ulong, string> _keys = new Dictionary<ulong, string>(), _keysOld = new Dictionary<ulong, string>();
        const int MaxNames = 100000;
        internal const string InstallerService = "the Windows Installer service, working for the recorded program";

        public readonly string Target;                       // the chosen file
        readonly bool _hosted;                               // a script or .msi: another program opens it
        bool _msi;
        public int MaxRows = 1000000;
        public bool Flooded;
        public DateTime LastActivityUtc;
        public string SystemRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        public Func<int, string> CommandLineOf = Proc.GetCommandLine;
        public Func<List<RecProcess>> RunningInstallers = FindInstallers;
        public long Files, Registry, Network;                // for the screen

        public Recorder(string target)
        {
            Target = PathNorm.Normalize(target);
            _hosted = !string.Equals(Path.GetExtension(Target), ".exe", StringComparison.OrdinalIgnoreCase);
        }

        public RecProcess Root { get { lock (_lock) return _all.Count > 0 ? _all[0] : null; } }
        public int RowCount { get { lock (_lock) return _rows.Count; } }
        public RecProcess[] Processes() { lock (_lock) return _all.ToArray(); }
        public int Alive { get { lock (_lock) { int n = 0; foreach (var p in _all) if (!p.EndUtc.HasValue && !p.Service) n++; return n; } } }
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
                    // Not the same path: a script or .msi, or a mapped network drive that the kernel names differently.
                    if (!_hosted && !string.Equals(Leaf(image), Leaf(Target), StringComparison.OrdinalIgnoreCase)) return null;
                    cmd = CommandLineOf(pid);
                    if (cmd == null || cmd.IndexOf(Target, StringComparison.OrdinalIgnoreCase) < 0) return null;
                }
            }
            else if (parent == null)
            {
                bool wrote; lock (_lock) wrote = _written.Contains(image);
                if (wrote) via = "a program that the recorded one had written, started by something else";
                else if (_msi && session == 0 && Msiexec(image)) via = InstallerService;
                else if (Policy.RunsAnything(image, null))
                {
                    cmd = CommandLineOf(pid);
                    if (!NamesWritten(cmd)) return null;
                    via = "a script that the recorded program had written, started by something else";
                }
                else return null;
            }
            if (cmd == null) cmd = CommandLineOf(pid);
            var p = Join(new RecProcess { Pid = pid, ParentPid = parentPid, Parent = parent != null ? parent.Index : -1, Image = image, CommandLine = cmd, Via = via, Elevated = elevated, StartUtc = utc });
            if (!_msi && Msiexec(image))
            {
                _msi = true;                                                               // the service may be running already
                foreach (var i in RunningInstallers()) if (i.Pid != pid && Msiexec(i.Image) && !Has(i.Pid)) { i.Via = InstallerService; Join(i); }
            }
            return p;
        }

        RecProcess Join(RecProcess p)
        {
            lock (_lock)
            {
                p.Index = _all.Count; if (p.CommandLine != null && p.CommandLine.Length > 8192) p.CommandLine = p.CommandLine.Substring(0, 8192);
                _all.Add(p); _byPid[p.Pid] = p; LastActivityUtc = p.StartUtc;
                if (_all.Count > 20000) Flooded = true;
            }
            return p;
        }

        bool NamesWritten(string cmd)
        {
            if (string.IsNullOrEmpty(cmd)) return false;
            foreach (Match m in Regex.Matches(cmd, "\"([^\"]+)\"|(\\S+)"))
            {
                string t = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
                int at = t.IndexOf(@":\", StringComparison.Ordinal);
                if (at < 1) continue;
                lock (_lock) if (_written.Contains(t.Substring(at - 1))) return true;
            }
            return false;
        }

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
                string key = p.Index.ToString(CultureInfo.InvariantCulture) + "|" + op + "|" + target;
                RecRow r;
                if (!_rows.TryGetValue(key, out r))
                {
                    if (_rows.Count >= MaxRows) { Flooded = true; return; }
                    _rows[key] = r = new RecRow { Process = p, Op = op, Target = target, First = utc, Order = _rows.Count };
                }
                r.Count++; r.Bytes += bytes; r.Last = utc; if (detail != null) r.Detail = detail;
                LastActivityUtc = utc;
                if (op[0] == 'f') { Files++; if (op == "file-create" || op == "file-write" || op == "file-rename") _written.Add(target); }
                else if (op[0] == 'r') Registry++; else if (op[0] == 'n') Network++;
            }
        }

        static string Lookup(ulong o, Dictionary<ulong, string> now, Dictionary<ulong, string> old) { string s; return now.TryGetValue(o, out s) || old.TryGetValue(o, out s) ? s : null; }

        public void FileOpened(int pid, ulong file, uint options, string name, bool created, DateTime utc)
        {
            name = Path.IsPathRooted(name ?? "") ? PathNorm.Normalize(name) : null;
            if (string.IsNullOrEmpty(name)) return;
            lock (_lock) { if (_files.Count >= MaxNames) { _filesOld = _files; _files = new Dictionary<ulong, string>(); } _files[file] = name; }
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
            lock (_lock) { from = Lookup(file, _files, _filesOld); if (!string.IsNullOrEmpty(to)) _files[file] = to; }
            Add(pid, "file-rename", to, 0, from != null && !string.Equals(from, to, StringComparison.OrdinalIgnoreCase) ? "was " + from : null, utc);
        }

        public void ModuleLoaded(int pid, string name, DateTime utc)
        {
            name = PathNorm.Normalize(name);
            if (string.IsNullOrEmpty(name) || Policy.IsUnder(name, SystemRoot) || name.StartsWith(@"\Device\vmsmb\", StringComparison.OrdinalIgnoreCase)) return;      // vmsmb: Windows itself, inside Windows Sandbox
            Add(pid, "module", name, 0, null, utc);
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
            lock (_lock) { if (_keys.Count >= MaxNames) { _keysOld = _keys; _keys = new Dictionary<ulong, string>(); } _keys[key] = n; }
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
            lock (_lock) foreach (var p in _all) if (p.Pid == pid && string.IsNullOrEmpty(p.CommandLine) && Math.Abs((p.StartUtc - utc).TotalSeconds) < 5) { p.CommandLine = cmd.Length > 8192 ? cmd.Substring(0, 8192) : cmd; return; }
        }

        public RecProcess ProcessAt(int pid, DateTime utc)
        {
            lock (_lock) for (int i = _all.Count - 1; i >= 0; i--) { var p = _all[i]; if (p.Pid == pid && p.StartUtc <= utc.AddSeconds(2) && (!p.EndUtc.HasValue || p.EndUtc.Value >= utc.AddSeconds(-2))) return p; }
            return null;
        }

        /// <summary>One row per process with its command line, so that the rules can look at them, too ("start").</summary>
        public RecRow[] Starts()
        {
            var l = new List<RecRow>();
            foreach (var p in Processes()) l.Add(new RecRow { Process = p, Op = "start", Target = p.Image + (string.IsNullOrEmpty(p.CommandLine) ? "" : "  " + p.CommandLine), Detail = p.Image, Count = 1, First = p.StartUtc, Last = p.StartUtc });
            return l.ToArray();
        }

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
            var found = new List<Decision>();
            string q = "*[System[(EventID=4688 or EventID=4663) and TimeCreated[@SystemTime>='" + T(fromUtc) + "' and @SystemTime<='" + T(toUtc) + "']]]";
            using (var log = new EventLogReader(new EventLogQuery("Security", PathType.LogName, q)))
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
            return found;
        }

        public static List<RuleHits> Apply(RecRow[] rows, RecordRule[] rules, int maxRows)
        {
            var l = new List<RuleHits>();
            foreach (var rule in rules)
            {
                var h = new RuleHits { Id = rule.Id };
                foreach (var r in rows) if (rule.Fits(r)) { h.Count++; if (h.Rows.Count < maxRows) h.Rows.Add(r); }
                if (h.Count > 0) l.Add(h);
            }
            return l;
        }

        /// <summary>Program files the tree wrote that still exist, whatever their name: a Windows program shows itself by its first bytes.</summary>
        public static List<RecRow> ProgramFiles(RecRow[] rows, int max)
        {
            var l = new List<RecRow>(); var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in rows)
            {
                if (r.Op != "file-create" && r.Op != "file-write" && r.Op != "file-rename") continue;
                if (l.Count >= max) break;
                if (!seen.Add(r.Target)) continue;
                try
                {
                    if (!File.Exists(r.Target)) continue;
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
            b.Append(",\"").Append(name).Append("\":\"");
            foreach (char c in v)
                if (c == '"' || c == '\\') b.Append('\\').Append(c); else if (c < 0x20 || c == 0x7F || char.IsSurrogate(c)) b.Append("\\u").Append(((int)c).ToString("x4")); else b.Append(c);
            b.Append('"');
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
                Str(b, "image", filter(p.Image)); Str(b, "commandLine", filter(p.CommandLine)); Str(b, "via", p.Via);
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
        readonly List<string> _keep = new List<string>();
        Regex _personal;
        const RegexOptions O = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled;
        static readonly Regex Sid = new Regex(@"S-1-(?:5-21|12-1)(?:-\d+){3,}", O), Mail = new Regex(@"[A-Z0-9._%+-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)*\.[A-Z]{2,}", O),
            Mac = new Regex(@"\b(?:[0-9A-F]{2}[-:]){5}[0-9A-F]{2}\b", O),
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
            var l = new List<string>(); foreach (var f in folders) if (!string.IsNullOrEmpty(f)) l.Add(Regex.Escape(f.TrimEnd('\\')));
            if (l.Count > 0) _personal = new Regex("(" + string.Join("|", l.ToArray()) + @")\\([^""<>|*?\r\n]+)", O);
        }

        public void Keep(string path) { if (!string.IsNullOrEmpty(path)) _keep.Add(path); }

        string PersonalFile(Match m)
        {
            foreach (var k in _keep) if (m.Value.StartsWith(k, StringComparison.OrdinalIgnoreCase)) return m.Value;
            string rest = m.Groups[2].Value, n, ext = "";
            int dot = rest.LastIndexOf('.'); if (dot > rest.LastIndexOf('\\') && rest.Length - dot <= 6 && rest.IndexOf(' ', dot) < 0) ext = rest.Substring(dot);
            if (!_files.TryGetValue(rest, out n)) _files[rest] = n = "<private file " + (_files.Count + 1) + ">" + ext;
            return m.Groups[1].Value + "\\" + n;
        }

        static readonly Regex JsonText = new Regex("\"(?:[^\"\\\\]|\\\\.)*\"", RegexOptions.CultureInvariant | RegexOptions.Compiled);

        /// <summary>Copies a text file line by line, redacted. In JSON every string is taken out of its quotes first, because a backslash is doubled there.</summary>
        public static void Copy(string from, TextWriter to, Redactor x, bool json)
        {
            using (var r = new StreamReader(from))
                for (string line; (line = r.ReadLine()) != null; )
                    to.WriteLine(!json ? x.Apply(line) : JsonText.Replace(line, m =>
                    {
                        string raw = m.Value.Substring(1, m.Length - 2), s = Regex.Unescape(raw), t = x.Apply(s);
                        return s == t ? m.Value : "\"" + t.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
                    }));
        }

        public string Apply(string s)
        {
            if (string.IsNullOrEmpty(s)) return s;
            if (_personal != null && s.IndexOf('\\') >= 0) s = _personal.Replace(s, PersonalFile);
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
        public volatile string Reason;                         // why it ended: stopped | time | quiet | flood | disk | never-started | lost; null = running
        public long Lost;
        Thread _clock;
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
            if (why != "lost") Trace.Settle(2000);
            Lost = Math.Max(0, Trace.Lost());
            EndUtc = DateTime.UtcNow;
            Trace.Stop();
            Reason = why;
        }

        public void Stop()
        {
            _stop.Set();
            if (_clock != null && _clock != Thread.CurrentThread) _clock.Join(8000);
            End("stopped");
        }

        public void Dispose() { Stop(); }
    }
}
