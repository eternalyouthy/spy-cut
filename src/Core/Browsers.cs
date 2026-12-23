// SpyCut.Core - a browser used as the tool of a thief (D64 - D66).
//
// Chrome's cookies and passwords can no longer be decrypted by copying the files alone, so stealers let the real
// browser do it: they copy the profile, start the browser on the copy with a debugging port and ask it for the
// cookies. Nothing here looks at names or folders like %TEMP%; what counts is whose profile the browser opens:
//   Copy      its "Local State" holds the same encryption key as the user's real profile
//   Real      the user's own profile; Alias = the same one, reached by another name or by another browser program
//   Throwaway a profile with a key of its own (Puppeteer, Playwright, a screenshot tool): nothing of the user's in it
//
//   BrowserWatch  the known browsers, the command line, the judgement, running browsers and their ports
//   LogTap        a small subscription to another event log
//   Pump          the thread that checks new browser processes, ports, and what Chrome and Sysmon report

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace SpyCut.Core
{
    public enum ProfilePlace { Unknown = 0, Throwaway = 1, Real = 2, Alias = 3, Copy = 4 }
    public enum LauncherKind { Unknown = 0, Normal = 1, Tool = 2, Suspicious = 3 }
    public enum FindingLevel { None = 0, Quiet = 1, Low = 2, High = 3 }

    /// <summary>One browser of one user, from discovery.</summary>
    public sealed class BrowserApp
    {
        public string AppId, Sid, Name, Engine;          // Engine: chromium | gecko
        public string Key { get { return AppId + "|" + Sid; } }
        public List<string> Roots = new List<string>();
    }

    public sealed class LaunchFlags
    {
        public bool Child, Debug, Headless, Extension, NoSandbox, Hidden, NamedProfile, Prints;      // Prints: makes a PDF or a picture of a page
        public string DataDir;                            // as given; null = not given
        public List<string> Names = new List<string>();
        public bool Any { get { return Debug || Headless || Extension || NoSandbox || Hidden; } }
    }

    /// <summary>What a browser sensor found. The subject is the process that is answered (or only reported).</summary>
    public sealed class BrowserFinding
    {
        public string Kind;                               // browser-launch | browser-port | browser-key | browser-memory
        public FindingLevel Level;
        public bool High { get { return Level == FindingLevel.High; } }
        public bool Box { get { return Level >= FindingLevel.Low; } }
        public string AppId, AppKey, AppName;
        public int SubjectPid; public string SubjectImage;
        public bool SubjectIsBrowser;
        public int BrowserPid; public string BrowserImage, BrowserCommandLine;
        public int LauncherPid; public string LauncherImage;
        public string Place, DataDir, Flags;
        public int Port;
        public string Items;                              // short: what of the user's is at stake
        public string Text;                               // continues "process X ..."
    }

    public sealed class RunningBrowser
    {
        public int Pid; public string Image, AppId, AppName, AppKey, DataDir, Sid; public DateTime CreatedUtc;
        public ProfilePlace Place; public bool Chromium, Reported; public DateTime? ClosedUtc;
    }

    public sealed class BrowserWatch
    {
        static readonly string[] ChromiumNames = { "chrome.exe", "msedge.exe", "brave.exe", "opera.exe", "vivaldi.exe", "browser.exe", "chromium.exe", "msedgewebview2.exe", "chrome-headless-shell.exe" };
        static readonly string[] GeckoNames = { "firefox.exe", "librewolf.exe", "waterfox.exe" };
        const int MaxStateBytes = 32 << 20;

        sealed class Cached { public long Length, Ticks; public string[] Keys; }
        sealed class Pending { public RawEvent Event; public LaunchFlags Flags; public DateTime Utc; }

        readonly object _lock = new object();
        readonly List<BrowserApp> _apps = new List<BrowserApp>();
        readonly HashSet<string> _chromium = new HashSet<string>(ChromiumNames, StringComparer.OrdinalIgnoreCase);
        readonly HashSet<string> _gecko = new HashSet<string>(GeckoNames, StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, Cached> _keys = new Dictionary<string, Cached>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<int, RunningBrowser> _running = new Dictionary<int, RunningBrowser>();
        readonly List<RunningBrowser> _closed = new List<RunningBrowser>();
        readonly Dictionary<int, Pending> _pending = new Dictionary<int, Pending>();
        readonly HashSet<string> _seenPorts = new HashSet<string>();

        public string SystemRoot;
        /// <summary>The user debugs browsers: a debugging port on their own profile is reported, not answered.</summary>
        public volatile bool DeveloperMode;
        public int VerifyMs = 10000;
        public long Checks, Throwaway, Findings;
        public string LastError;

        public int Count { get { lock (_lock) return _apps.Count; } }
        public void Clear() { lock (_lock) { _apps.Clear(); _keys.Clear(); } }

        public void AddApp(string appId, string sid, string name, string engine, string[] roots, string[] images)
        {
            var a = new BrowserApp { AppId = appId, Sid = sid, Name = name, Engine = engine };
            foreach (var r in roots ?? new string[0]) { var n = SessionCopyWatch.Norm(r); if (n != null) a.Roots.Add(n); }
            lock (_lock)
            {
                _apps.Add(a);
                foreach (var i in images ?? new string[0]) if (!string.IsNullOrEmpty(i)) (engine == "gecko" ? _gecko : _chromium).Add(i);
            }
        }

        static string Leaf(string image) { try { return string.IsNullOrEmpty(image) ? "" : Path.GetFileName(image); } catch { return ""; } }
        public static bool IsGeckoName(string image) { return Array.IndexOf(GeckoNames, Leaf(image).ToLowerInvariant()) >= 0; }
        public static bool IsKnownName(string image) { return Array.IndexOf(ChromiumNames, Leaf(image).ToLowerInvariant()) >= 0 || IsGeckoName(image); }
        public bool IsBrowserName(string image) { string n = Leaf(image); lock (_lock) return _chromium.Contains(n) || _gecko.Contains(n); }

        // A copy of chrome.exe under another name is still Chrome. Electron programs start their helpers with --user-data-dir too, but
        // those have a --type; the few starts that are left are looked up in the version resource, once per file version.
        static readonly string[] Telling = { "user-data-dir", "remote-debugging-", "remote-allow-origins", "load-extension", "disable-extensions-except" };
        sealed class Named { public long Length, Ticks; public bool Chromium; }
        readonly Dictionary<string, Named> _named = new Dictionary<string, Named>(StringComparer.OrdinalIgnoreCase);

        /// <summary>Is this start worth a look although the program is not called like a browser? Text only: it runs for every new process.</summary>
        public bool MayBeRenamed(int creatorPid, string commandLine)
        {
            if (string.IsNullOrEmpty(commandLine)) return false;
            bool telling = false;
            foreach (var t in Telling) if (commandLine.IndexOf(t, StringComparison.OrdinalIgnoreCase) >= 0) { telling = true; break; }
            if (!telling) return false;
            if (commandLine.IndexOf("-type=", StringComparison.OrdinalIgnoreCase) < 0) return true;
            lock (_lock) return _pending.ContainsKey(creatorPid);          // a helper of a start that waits for its folder
        }

        /// <summary>Reads the original file name of a program. A file that keeps SpyCut out counts as renamed: its profile folder decides.</summary>
        bool IsRenamed(string image)
        {
            if (!Policy.IsLocalPath(image)) return false;
            var fi = AnyFile.Facts(image);
            if (!fi.Exists || fi.IsDirectory) return false;
            Named n;
            lock (_lock) if (_named.TryGetValue(image, out n) && n.Length == fi.Length && n.Ticks == fi.WriteTicks) return n.Chromium;
            n = new Named { Length = fi.Length, Ticks = fi.WriteTicks };
            string o = Policy.OriginalNameOf(image);
            n.Chromium = o == Policy.NameHidden || (o != null && Array.IndexOf(ChromiumNames, o.ToLowerInvariant()) >= 0);
            lock (_lock) { if (_named.Count > 500) _named.Clear(); _named[image] = n; }
            return n.Chromium;
        }

        bool IsGecko(string image) { string n = Leaf(image); lock (_lock) return _gecko.Contains(n); }

        // ---------------------------------------------------------------- command line
        /// <summary>
        /// The switches that matter, read the way the browser itself reads them. Chromium: "--", "-" and "/" start a
        /// switch, upper and lower case are the same, the last one wins, "--" ends the switches.
        /// </summary>
        public static LaunchFlags Parse(string commandLine, bool gecko)
        {
            var f = new LaunchFlags();
            var a = SessionCopyWatch.SplitArgs(commandLine);
            for (int i = 1; i < a.Length; i++)
            {
                string s = a[i].Trim();
                if (!gecko && s == "--") break;
                int p = s.StartsWith("--", StringComparison.Ordinal) ? 2 : s.StartsWith("-", StringComparison.Ordinal) || s.StartsWith("/", StringComparison.Ordinal) ? 1 : 0;
                if (p == 0 || s.Length == p) continue;
                int eq = s.IndexOf('=');
                string name = (eq < 0 ? s.Substring(p) : s.Substring(p, Math.Max(0, eq - p))).ToLowerInvariant();
                string value = eq < 0 ? null : s.Substring(eq + 1);
                if (gecko)
                {
                    switch (name)
                    {
                        case "contentproc": f.Child = true; break;
                        case "remote-debugging-port": case "marionette": case "start-debugger-server": f.Debug = true; f.Names.Add("--" + name); break;
                        case "headless": f.Headless = true; f.Names.Add("--headless"); break;
                        case "profile": f.DataDir = value ?? (i + 1 < a.Length ? a[++i] : ""); break;
                        case "p": f.NamedProfile = true; break;
                    }
                    continue;
                }
                if (name == "single-argument") break;
                switch (name)
                {
                    case "type": f.Child = !string.IsNullOrEmpty(value); break;
                    case "user-data-dir": f.DataDir = value ?? ""; break;
                    case "remote-debugging-port": case "remote-debugging-pipe": case "remote-debugging-targets": case "remote-allow-origins":
                        f.Debug = true; f.Names.Add("--" + name); break;
                    case "headless": f.Headless = true; f.Names.Add("--headless"); break;
                    case "load-extension": case "disable-extensions-except": f.Extension = true; f.Names.Add("--" + name); break;
                    case "print-to-pdf": case "screenshot": f.Prints = true; f.Names.Add("--" + name); break;
                    case "no-sandbox": f.NoSandbox = true; f.Names.Add("--no-sandbox"); break;
                    case "window-position":
                        foreach (var n in (value ?? "").Split(',')) { int v; if (int.TryParse(n.Trim(), out v) && v <= -2000) { if (!f.Hidden) f.Names.Add("--window-position (off the screen)"); f.Hidden = true; } }
                        break;
                }
            }
            if (f.DataDir != null && f.DataDir.Trim().Length == 0) f.DataDir = null;
            return f;
        }

        // ---------------------------------------------------------------- whose profile is it?
        /// <summary>The encryption keys inside a "Local State" file. JSON escapes are undone first: they do not hide a copy.</summary>
        public static string[] KeysIn(string json)
        {
            var l = new List<string>();
            if (string.IsNullOrEmpty(json)) return l.ToArray();
            if (json.IndexOf('\\') >= 0)
            {
                json = Regex.Replace(json, @"\\u([0-9a-fA-F]{4})", m => ((char)Convert.ToInt32(m.Groups[1].Value, 16)).ToString());
                json = json.Replace(@"\/", "/");
            }
            foreach (Match m in Regex.Matches(json, "\"(?:app_bound_)?encrypted_key\"\\s*:\\s*\"([A-Za-z0-9+/=]{20,})\"")) if (!l.Contains(m.Groups[1].Value)) l.Add(m.Groups[1].Value);
            return l.ToArray();
        }

        /// <summary>The keys of a profile folder; none if it has no such file; null if that cannot be told (no rights, too large, a drive only the user sees).</summary>
        string[] KeysOf(string dir)
        {
            string file = Path.Combine(dir, "Local State");
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    var fi = AnyFile.Facts(file);                 // also a file whose permissions keep SpyCut out
                    if (!fi.Exists) return Missing(file) ? new string[0] : null;
                    if (fi.IsDirectory || fi.Length > MaxStateBytes) return null;
                    Cached c;
                    lock (_lock) if (_keys.TryGetValue(file, out c) && c.Length == fi.Length && c.Ticks == fi.WriteTicks) return c.Keys;
                    string text;
                    using (var fs = AnyFile.OpenRead(file))
                    using (var r = new StreamReader(fs, Encoding.UTF8, true)) text = r.ReadToEnd();
                    var k = KeysIn(text);
                    lock (_lock) { if (_keys.Count > 256) _keys.Clear(); _keys[file] = new Cached { Length = fi.Length, Ticks = fi.WriteTicks, Keys = k }; }
                    return k;
                }
                catch (Exception ex) { if (attempt >= 3) { LastError = ex.Message; return null; } Thread.Sleep(25); }     // being written right now
            }
        }

        /// <summary>Is it certain that there is no such file? FileInfo.Exists says "no" to a refusal, too.</summary>
        static bool Missing(string file)
        {
            if (AnyFile.IsElsewhere(file)) return false;
            try { if (!Directory.Exists(Path.GetPathRoot(file))) return false; File.GetAttributes(file); return false; }
            catch (FileNotFoundException) { return true; }
            catch (DirectoryNotFoundException) { return true; }
            catch { return false; }
        }

        BrowserApp[] Apps() { lock (_lock) return _apps.ToArray(); }

        /// <param name="self">the installed browser this program belongs to; null = a browser SpyCut does not know</param>
        /// <param name="plain">the real folder exactly as Chrome itself writes it (or not named at all)</param>
        public ProfilePlace Locate(BrowserApp self, LaunchFlags f, bool gecko, out string dir, out BrowserApp owner, out bool plain)
        {
            dir = null; owner = self; plain = true;
            if (f.DataDir == null)
            {
                if (self == null || self.Roots.Count == 0) return ProfilePlace.Throwaway;       // a program of its own with a profile of its own
                dir = self.Roots[0];
                return ProfilePlace.Real;
            }
            string raw = f.DataDir.Trim().Trim('"');
            if (AnyFile.IsElsewhere(raw)) { dir = raw; return ProfilePlace.Unknown; }           // never touch the network
            dir = SessionCopyWatch.Norm(raw);
            if (dir == null) { dir = raw; return ProfilePlace.Unknown; }                        // relative: a child process will name it in full
            if (AnyFile.IsElsewhere(dir)) return ProfilePlace.Unknown;
            var apps = Apps();
            foreach (var a in apps)
                foreach (var r in a.Roots)
                {
                    bool same = string.Equals(r, dir, StringComparison.OrdinalIgnoreCase) || (gecko && Policy.IsUnder(dir, r));
                    if (!same) continue;
                    if (self == null || a.AppId != self.AppId) { owner = a; plain = false; return ProfilePlace.Alias; }
                    owner = a; plain = gecko || string.Equals(raw.TrimEnd('\\'), r, StringComparison.OrdinalIgnoreCase);
                    return ProfilePlace.Real;
                }
            if (gecko) return ProfilePlace.Throwaway;          // Firefox encrypts nothing with a key of the PC: a thief of its files needs no browser
            string state = Path.Combine(dir, "Local State");
            foreach (var a in apps)
                foreach (var r in a.Roots)
                    if (FileStamp.SameFile(Path.Combine(r, "Local State"), state)) { owner = a; plain = false; return ProfilePlace.Alias; }
            var mine = KeysOf(dir);
            if (mine == null) return ProfilePlace.Unknown;
            bool sure = true;
            if (mine.Length > 0)
                foreach (var a in apps)
                {
                    if (a.Engine == "gecko") continue;
                    foreach (var r in a.Roots)
                    {
                        var theirs = KeysOf(r); if (theirs == null) { sure = false; continue; }
                        foreach (var k in theirs) if (Array.IndexOf(mine, k) >= 0) { owner = a; plain = false; return ProfilePlace.Copy; }
                    }
                }
            return sure ? ProfilePlace.Throwaway : ProfilePlace.Unknown;
        }

        // ---------------------------------------------------------------- the rules (pure)
        /// <param name="honoured">the browser obeys a debugging switch on this folder (Google Chrome does not on its default one)</param>
        /// <param name="running">the browser runs already: a second start only opens a window there and drops the switches</param>
        public static FindingLevel Judge(ProfilePlace place, LaunchFlags f, bool honoured, bool running, LauncherKind launcher, bool developer)
        {
            bool bad = launcher == LauncherKind.Suspicious;
            switch (place)
            {
                case ProfilePlace.Copy: return f.Any || bad ? FindingLevel.High : FindingLevel.Quiet;
                case ProfilePlace.Unknown: return !f.Debug ? FindingLevel.None : bad ? FindingLevel.High : FindingLevel.Low;
                case ProfilePlace.Real:
                case ProfilePlace.Alias:
                    if (f.Debug)
                    {
                        if (bad) return FindingLevel.High;
                        if (!honoured || running) return developer ? FindingLevel.None : FindingLevel.Low;
                        return developer ? FindingLevel.Low : FindingLevel.High;
                    }
                    if (!f.Headless && !f.Extension) return FindingLevel.None;
                    // Many small tools, often unsigned, turn a page into a PDF this way. It hands out no cookie and no password.
                    if (f.Prints && !f.Extension) return developer ? FindingLevel.None : FindingLevel.Low;
                    return bad ? FindingLevel.High : developer ? FindingLevel.None : FindingLevel.Low;
                default: return FindingLevel.None;
            }
        }

        /// <summary>Who connects to the debugging port of the user's own browser.</summary>
        public static FindingLevel JudgeClient(LauncherKind client, bool developer)
        {
            if (client == LauncherKind.Suspicious) return FindingLevel.High;
            if (client == LauncherKind.Tool) return developer ? FindingLevel.None : FindingLevel.High;
            return developer ? FindingLevel.None : FindingLevel.Low;
        }

        // ---------------------------------------------------------------- facts about programs
        BrowserApp SelfOf(string image, string sid, TargetFilter filter)
        {
            if (filter == null || string.IsNullOrEmpty(image)) return null;
            BrowserApp first = null;
            var apps = Apps();
            foreach (int id in filter.MatchProcess(image))
            {
                var p = filter.GetPrincipal(id);
                if (p == null || p.Kind != "app" || !p.Browser) continue;
                foreach (var a in apps)
                    if (string.Equals(a.Key, p.Key, StringComparison.OrdinalIgnoreCase)) { if (first == null) first = a; if (string.Equals(a.Sid, sid, StringComparison.OrdinalIgnoreCase)) return a; }
            }
            return first;
        }

        SigInfo Signature(string image, TargetFilter filter)
        {
            if (!Policy.IsLocalPath(image)) return null;
            try
            {
                var cache = filter != null ? filter.Cache : new SigCache();
                var s = cache.GetFresh(image);
                if (s != null) return s;
                var t = Task.Run(() => cache.VerifyAndStore(image));
                return t.Wait(VerifyMs) ? t.Result : null;
            }
            catch { return null; }
        }

        /// <summary>The user or the catalog lets this program read the data of that browser anyway.</summary>
        public bool IsTrustedReader(string image, string appId, TargetFilter filter)
        {
            if (filter == null || string.IsNullOrEmpty(image)) return false;
            SigInfo sig = null;
            foreach (int id in filter.MatchProcess(image))
            {
                var p = filter.GetPrincipal(id);
                if (p == null || p.Kind == "app") continue;
                if (p.Kind == "appReader" && p.AppId != appId) continue;
                if (p.Kind == "user" && p.Apps.Count > 0 && !p.Apps.Contains(appId)) continue;
                if (p.Kind == "reader" && p.Scopes.Count > 0) continue;
                if (sig == null) sig = Signature(image, filter);
                if (SigCache.IsTrusted(sig, p)) return true;
            }
            return false;
        }

        public LauncherKind KindOf(string image, bool lookAtSignature, TargetFilter filter)
        {
            if (string.IsNullOrEmpty(image)) return LauncherKind.Unknown;
            bool tool = Policy.RunsAnything(image, null);
            if (!lookAtSignature) return tool ? LauncherKind.Tool : LauncherKind.Normal;
            if (!Policy.IsLocalPath(image) || !File.Exists(image)) return tool ? LauncherKind.Tool : LauncherKind.Unknown;
            if (Acl.IsUserWritable(image))
            {
                var s = Signature(image, filter);
                if (s != null && (s.Status == "NotSigned" || s.Status == "Invalid")) return LauncherKind.Suspicious;
            }
            return tool ? LauncherKind.Tool : LauncherKind.Normal;
        }

        static bool IsAlive(int pid, string image)
        {
            string now = Proc.GetImagePath(pid);
            return now != null && string.Equals(PathNorm.Normalize(now), image, StringComparison.OrdinalIgnoreCase);
        }

        // ---------------------------------------------------------------- a new browser process
        /// <summary>Checks one process creation (4688). Slow parts (signatures) only when the answer depends on them.</summary>
        public BrowserFinding CheckLaunch(RawEvent e, ProcMap map, TargetFilter filter)
        {
            string img = PathNorm.Normalize(e.NewProcessName);
            if (!IsBrowserName(img) && !IsRenamed(img)) return null;
            Interlocked.Increment(ref Checks);
            bool gecko = IsGecko(img);
            string cmd = string.IsNullOrEmpty(e.CommandLine) ? Proc.GetCommandLine(e.NewProcessId) : e.CommandLine;
            var f = Parse(cmd, gecko);
            if (!f.Child) return Check(e, img, cmd, f, gecko, map, filter);

            // The folder was given relative to a folder nobody told us; the helper processes get it in full.
            Pending p;
            lock (_lock) { if (_pending.Count == 0 || !_pending.TryGetValue(e.ProcessId, out p)) return null; }
            if (f.DataDir == null || SessionCopyWatch.Norm(f.DataDir) == null) return null;
            lock (_lock) _pending.Remove(e.ProcessId);
            p.Flags.DataDir = f.DataDir;
            return Check(p.Event, PathNorm.Normalize(p.Event.NewProcessName), p.Event.CommandLine, p.Flags, gecko, map, filter);
        }

        BrowserFinding Check(RawEvent e, string img, string cmd, LaunchFlags f, bool gecko, ProcMap map, TargetFilter filter)
        {
            var self = SelfOf(img, e.SubjectSid, filter);
            string dir; BrowserApp owner; bool plain;
            var place = Locate(self, f, gecko, out dir, out owner, out plain);
            var run = Track(e.NewProcessId, img, self ?? owner, place, dir, !gecko, e.TimeUtc, e.SubjectSid);
            // Relative to a folder nobody told us: wait for a helper process. A full path that cannot be read is judged as it is.
            if (place == ProfilePlace.Unknown && f.Any && !AnyFile.IsElsewhere(dir) && SessionCopyWatch.Norm(dir) == null)
            {
                lock (_lock)
                {
                    foreach (var old in new List<int>(_pending.Keys)) if ((DateTime.UtcNow - _pending[old].Utc).TotalMinutes > 2) _pending.Remove(old);
                    if (_pending.Count < 256) _pending[e.NewProcessId] = new Pending { Event = e, Flags = f, Utc = DateTime.UtcNow };
                }
                return null;
            }
            if (place == ProfilePlace.Throwaway) { if (f.Any) Interlocked.Increment(ref Throwaway); return null; }
            if (!f.Any && place != ProfilePlace.Copy) return null;

            // Google Chrome refuses a debugging switch on its default folder since version 136 (remote_debugging_server.cc);
            // the other Chromium browsers are built without that check.
            bool honoured = !(self != null && self.AppId == "chrome" && place == ProfilePlace.Real && plain);
            bool running = place == ProfilePlace.Real && self != null && !gecko && OtherRunning(self.AppId, e.SubjectSid, e.NewProcessId);

            int lpid; string limg;
            Launcher(e, self, map, filter, out lpid, out limg);
            string appId = owner != null ? owner.AppId : self != null ? self.AppId : null;
            if (limg != null && IsTrustedReader(limg, appId, filter)) return null;
            var level = Judge(place, f, honoured, running, LauncherKind.Normal, DeveloperMode);
            if (level != FindingLevel.High && Judge(place, f, honoured, running, LauncherKind.Suspicious, DeveloperMode) != level)
                level = Judge(place, f, honoured, running, KindOf(limg, true, filter), DeveloperMode);
            if (level == FindingLevel.None) return null;
            run.Reported = true;

            // A script host that started the browser is stopped with everything it started. Any other launcher is judged
            // by the response itself, like the parent of every offender.
            bool viaTool = level == FindingLevel.High && limg != null && Policy.RunsAnything(limg, null) && !Proc.IsProtected(lpid, limg, SystemRoot) && IsAlive(lpid, limg);
            string app = owner != null ? owner.Name : self != null ? self.Name : Leaf(img);
            string flags = f.Names.Count > 0 ? "with " + string.Join(" ", f.Names.ToArray()) : "without special switches";
            string where = place == ProfilePlace.Copy ? "on a COPY of your " + app + " profile in '" + dir + "'"
                         : place == ProfilePlace.Unknown ? "on a profile folder that could not be checked ('" + dir + "')"
                         : "on your own " + app + " profile";
            string note = f.Debug && !honoured && level != FindingLevel.High ? " (Chrome ignores this switch on its own profile)" : f.Debug && running && level != FindingLevel.High ? " (the browser was running already and ignored it)" : "";
            string verb = viaTool ? "started " + Leaf(img) + " (PID " + e.NewProcessId + ") " + flags + " " + where
                                  : "was started " + (limg != null ? "by '" + limg + "' (PID " + lpid + ") " : "") + flags + " " + where;
            Interlocked.Increment(ref Findings);
            return new BrowserFinding
            {
                Kind = "browser-launch", Level = level, AppId = appId, AppKey = owner != null ? owner.Key : null, AppName = app,
                SubjectPid = viaTool ? lpid : e.NewProcessId, SubjectImage = viaTool ? limg : img, SubjectIsBrowser = !viaTool,
                BrowserPid = e.NewProcessId, BrowserImage = img, BrowserCommandLine = cmd, LauncherPid = lpid, LauncherImage = limg,
                Place = place.ToString().ToLowerInvariant(), DataDir = dir, Flags = string.Join(" ", f.Names.ToArray()),
                Items = place == ProfilePlace.Copy ? "cookies and passwords, through the browser on a copy of the profile" : "cookies and passwords, through the browser itself",
                Text = verb + note
            };
        }

        /// <summary>Who started the browser. Its own programs in between (Opera's launcher.exe, an updater) are skipped.</summary>
        void Launcher(RawEvent e, BrowserApp self, ProcMap map, TargetFilter filter, out int pid, out string image)
        {
            pid = e.ProcessId; image = PathNorm.Normalize(e.ParentProcessName);
            for (int i = 0; i < 4 && !string.IsNullOrEmpty(image); i++)
            {
                var a = self != null ? SelfOf(image, e.SubjectSid, filter) : null;
                if (a == null || a.AppId != self.AppId) return;
                var p = map != null ? map.Get(pid) : null;
                if (p == null) break;
                pid = p.ParentPid;
                var up = map.Get(pid);
                image = !string.IsNullOrEmpty(p.ParentImage) ? p.ParentImage : up != null ? up.Image : null;
            }
            if (!string.IsNullOrEmpty(image) && self != null) { var a = SelfOf(image, e.SubjectSid, filter); if (a != null && a.AppId == self.AppId) image = null; }
            if (string.IsNullOrEmpty(image)) { pid = 0; image = null; }
        }

        // ---------------------------------------------------------------- running browsers
        RunningBrowser Track(int pid, string img, BrowserApp app, ProfilePlace place, string dir, bool chromium, DateTime createdUtc, string sid)
        {
            var r = new RunningBrowser { Pid = pid, Sid = sid, Image = img, AppId = app != null ? app.AppId : null, AppKey = app != null ? app.Key : null, AppName = app != null ? app.Name : Leaf(img), Place = place, DataDir = dir, Chromium = chromium, CreatedUtc = createdUtc };
            lock (_lock) { if (_running.Count > 1000) _running.Clear(); _running[pid] = r; }
            return r;
        }

        /// <summary>Does the same user have this browser open already? Another user's browser takes over nothing.</summary>
        bool OtherRunning(string appId, string sid, int notPid)
        {
            Refresh();
            lock (_lock) foreach (var r in _running.Values) if (r.Pid != notPid && r.AppId == appId && r.Place == ProfilePlace.Real && string.Equals(r.Sid, sid, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        /// <summary>Browsers that were running before the watcher started.</summary>
        public int Seed(TargetFilter filter)
        {
            int n = 0;
            foreach (var p in Proc.ListAll())
            {
                if (!IsBrowserName(p.Name)) continue;
                string img = PathNorm.Normalize(Proc.GetImagePath(p.Pid));
                if (string.IsNullOrEmpty(img)) continue;
                bool gecko = IsGecko(img);
                var f = Parse(Proc.GetCommandLine(p.Pid), gecko);
                if (f.Child) continue;
                string sid = Proc.UserSidOf(p.Pid); var self = SelfOf(img, sid, filter);
                string dir; BrowserApp owner; bool plain;
                var place = Locate(self, f, gecko, out dir, out owner, out plain);
                Track(p.Pid, img, self ?? owner, place, dir, !gecko, Proc.GetCreationUtc(p.Pid) ?? DateTime.UtcNow, sid);
                n++;
            }
            return n;
        }

        /// <summary>Notes which browsers have ended.</summary>
        public void Refresh()
        {
            RunningBrowser[] all;
            lock (_lock) { all = new List<RunningBrowser>(_running.Values).ToArray(); }
            foreach (var r in all)
            {
                if (IsAlive(r.Pid, r.Image)) continue;
                lock (_lock)
                {
                    if (!_running.Remove(r.Pid)) continue;
                    r.ClosedUtc = DateTime.UtcNow;
                    if (r.ClosedUtc.Value - r.CreatedUtc > TimeSpan.FromSeconds(10)) _closed.Add(r);      // a second start that handed over ends at once
                    while (_closed.Count > 50) _closed.RemoveAt(0);
                }
            }
        }

        public RunningBrowser[] Running() { lock (_lock) return new List<RunningBrowser>(_running.Values).ToArray(); }

        /// <summary>
        /// Was this browser closed shortly before its data was read? Thieves end it so that its files are not in use.
        /// Returns a sentence for the report, or null.
        /// </summary>
        public string ClosedBefore(string appId, DateTime readUtc, int withinSeconds, ProcMap map)
        {
            if (string.IsNullOrEmpty(appId)) return null;
            Refresh();
            RunningBrowser hit = null;
            lock (_lock)
            {
                // A browser on a profile of its own (a script's, a program that shows web pages) says nothing about the user's.
                foreach (var r in _running.Values) if (r.AppId == appId && r.Place != ProfilePlace.Throwaway) return null;
                foreach (var r in _closed) if (r.AppId == appId && r.Place != ProfilePlace.Throwaway && r.ClosedUtc.Value <= readUtc.AddSeconds(2) && (readUtc - r.ClosedUtc.Value).TotalSeconds <= withinSeconds && (hit == null || r.ClosedUtc > hit.ClosedUtc)) hit = r;
            }
            if (hit == null) return null;
            string by = null, name = Leaf(hit.Image);
            if (map != null)
                foreach (var p in map.StartedBetween(hit.ClosedUtc.Value.AddSeconds(-10), hit.ClosedUtc.Value.AddSeconds(1)))
                {
                    string c = p.CommandLine ?? "";
                    bool names = c.IndexOf(Path.GetFileNameWithoutExtension(name), StringComparison.OrdinalIgnoreCase) >= 0;
                    if (names && (string.Equals(Leaf(p.Image), "taskkill.exe", StringComparison.OrdinalIgnoreCase) || c.IndexOf("Stop-Process", StringComparison.OrdinalIgnoreCase) >= 0 || c.IndexOf("terminate", StringComparison.OrdinalIgnoreCase) >= 0)) by = p.Image + " (PID " + p.Pid + ")";
                }
            int s = Math.Max(0, (int)Math.Round((readUtc - hit.ClosedUtc.Value).TotalSeconds));
            return name + " was closed about " + s + " s before the read" + (by != null ? ", by " + by : "") + ". Password stealers close the browser first, so that its files are free.";
        }

        // ---------------------------------------------------------------- a debugging port in the user's own browser
        static bool IsLoopback(string a) { return a != null && (a.StartsWith("127.", StringComparison.Ordinal) || a == "::1" || a.StartsWith("::ffff:127.", StringComparison.OrdinalIgnoreCase)); }

        /// <summary>
        /// A Chromium browser on the user's own profile has no reason to listen for TCP connections. If it does, a debugging
        /// server was turned on inside it. Whoever connects from this PC and is not the browser is its client.
        /// </summary>
        public List<BrowserFinding> CheckPorts(List<TcpConn> table, TargetFilter filter) { return CheckPorts(table, filter, null); }

        /// <param name="map">who a process was that has ended already</param>
        public List<BrowserFinding> CheckPorts(List<TcpConn> table, TargetFilter filter, ProcMap map)
        {
            var found = new List<BrowserFinding>();
            var ports = new Dictionary<int, RunningBrowser>();
            var byPid = new Dictionary<int, RunningBrowser>();
            foreach (var r in Running()) if (r.Chromium && (r.Place == ProfilePlace.Real || r.Place == ProfilePlace.Alias || r.Place == ProfilePlace.Copy)) byPid[r.Pid] = r;
            if (byPid.Count == 0) return found;
            foreach (var c in table)
            {
                RunningBrowser r;
                if (c.State != "LISTEN" || !byPid.TryGetValue(c.Pid, out r)) continue;
                ports[c.LocalPort] = r;
                if (!FirstTime("L|" + r.Pid + "|" + r.CreatedUtc.Ticks + "|" + c.LocalPort) || r.Reported || DeveloperMode) continue;
                found.Add(PortFinding(r, FindingLevel.Low, r.Pid, r.Image, c.LocalPort,
                    "is accepting connections on port " + c.LocalPort + " with your own " + r.AppName + " profile open. Browsers do not do that by themselves: a debugging server was turned on inside it (chrome://inspect can do it, and so can a password stealer)"));
            }
            if (ports.Count == 0) return found;
            foreach (var c in table)
            {
                RunningBrowser r;
                if (c.State != "ESTABLISHED" || c.Pid <= 4 || !ports.TryGetValue(c.RemotePort, out r) || c.Pid == r.Pid) continue;
                if (!IsLoopback(c.Remote) && c.Remote != c.Local) continue;
                string img = PathNorm.Normalize(Proc.GetImagePath(c.Pid));
                var born = Proc.GetCreationUtc(c.Pid);
                var was = string.IsNullOrEmpty(img) && map != null ? map.Get(c.Pid) : null;
                if (was != null) { img = was.Image; born = was.CreatedUtc; }
                if (string.IsNullOrEmpty(img) || string.Equals(img, r.Image, StringComparison.OrdinalIgnoreCase) || Proc.IsProtected(c.Pid, img, SystemRoot)) continue;
                if (!FirstTime("C|" + c.Pid + "|" + (born.HasValue ? born.Value.Ticks : 0) + "|" + c.RemotePort)) continue;
                if (IsTrustedReader(img, r.AppId, filter)) continue;
                var level = JudgeClient(KindOf(img, true, filter), DeveloperMode);
                if (level == FindingLevel.None) continue;
                found.Add(PortFinding(r, level, c.Pid, img, c.RemotePort,
                    "connected to the debugging port " + c.RemotePort + " of your running " + r.AppName + " (PID " + r.Pid + "): through it, it can read all your cookies and use every site you are signed in to"));
            }
            return found;
        }

        BrowserFinding PortFinding(RunningBrowser r, FindingLevel level, int pid, string image, int port, string text)
        {
            Interlocked.Increment(ref Findings);
            return new BrowserFinding
            {
                Kind = "browser-port", Level = level, AppId = r.AppId, AppKey = r.AppKey, AppName = r.AppName, SubjectPid = pid, SubjectImage = image, SubjectIsBrowser = pid == r.Pid,
                BrowserPid = r.Pid, BrowserImage = r.Image, Place = r.Place.ToString().ToLowerInvariant(), DataDir = r.DataDir, Port = port,
                Items = "cookies and signed-in sites, through the running browser", Text = text
            };
        }

        bool FirstTime(string key) { lock (_lock) { if (_seenPorts.Count > 5000) _seenPorts.Clear(); return _seenPorts.Add(key); } }

        // ---------------------------------------------------------------- Chrome refused to hand over its key (event 257)
        static readonly Regex Refused = new Regex(@"Failed to authenticate caller process:\s*(.+?)\s*$", RegexOptions.CultureInvariant);

        /// <summary>The program Chrome's elevation service turned away, from the text of event 257; null = another message.</summary>
        public static string RefusedCaller(string message)
        {
            var m = Refused.Match(message ?? "");
            return m.Success ? PathNorm.Normalize(m.Groups[1].Value.Trim('"')) : null;
        }

        static readonly Dictionary<string, string> Sources = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { { "Chrome", "chrome" }, { "Edge", "edge" }, { "Brave-Browser", "brave" } };
        public static string[] KeySources { get { return new List<string>(Sources.Keys).ToArray(); } }

        /// <param name="reporter">image of the process that wrote the event. Any program can write into this log, so only
        /// the browser's own service is believed; from anyone else it stays a note.</param>
        public BrowserFinding KeyRefused(string source, string message, string reporter, DateTime utc, bool learning, ProcMap map, TargetFilter filter)
        {
            string caller = RefusedCaller(message), appId;
            if (caller == null || !Sources.TryGetValue(source ?? "", out appId)) return null;
            BrowserApp app = null;
            foreach (var a in Apps()) if (a.AppId == appId) { app = a; break; }
            var known = SelfOf(caller, null, filter);
            if (known != null && Signature(caller, filter) != null && IsOwnProgram(caller, filter)) return null;       // the browser itself after it was moved
            if (IsTrustedReader(caller, appId, filter)) return null;
            int pid = NewestOf(caller, utc, map);
            bool genuine = !string.IsNullOrEmpty(reporter) && string.Equals(Leaf(reporter), "elevation_service.exe", StringComparison.OrdinalIgnoreCase) && Policy.IsLocalPath(reporter) && !Acl.IsUserWritable(reporter);
            // A made-up event may name anything, a server included: then the name is only text, and nothing is opened.
            var kind = genuine ? KindOf(caller, true, filter) : LauncherKind.Unknown;
            var level = !genuine ? FindingLevel.Quiet : learning && kind == LauncherKind.Normal ? FindingLevel.Low : FindingLevel.High;
            string name = app != null ? app.Name : source;
            Interlocked.Increment(ref Findings);
            return new BrowserFinding
            {
                Kind = "browser-key", Level = level, AppId = appId, AppKey = app != null ? app.Key : null, AppName = name, SubjectPid = pid, SubjectImage = caller,
                BrowserImage = reporter, Items = "the key that encrypts cookies and passwords",
                Text = "asked " + name + " for the key to your cookies and passwords, and " + name + " refused" + (genuine ? "" : " (reported by " + (reporter ?? "an unknown program") + ", not by the browser's own service: this may be made up)")
            };
        }

        bool IsOwnProgram(string image, TargetFilter filter)
        {
            var sig = filter.Cache.GetFresh(image);
            foreach (int id in filter.MatchProcess(image)) { var p = filter.GetPrincipal(id); if (p != null && p.Kind == "app" && SigCache.IsTrusted(sig, p)) return true; }
            return false;
        }

        static int NewestOf(string image, DateTime beforeUtc, ProcMap map)
        {
            int best = 0; DateTime born = DateTime.MinValue;
            string leaf = Leaf(image);
            foreach (var p in Proc.ListAll())
            {
                if (!string.Equals(p.Name, leaf, StringComparison.OrdinalIgnoreCase) || !IsAlive(p.Pid, image)) continue;
                var c = Proc.GetCreationUtc(p.Pid);
                if (c.HasValue && c.Value <= beforeUtc.AddSeconds(2) && c.Value > born) { born = c.Value; best = p.Pid; }
            }
            if (best == 0 && map != null)
                foreach (var p in map.StartedBetween(beforeUtc.AddMinutes(-5), beforeUtc.AddSeconds(1)))
                    if (string.Equals(p.Image, image, StringComparison.OrdinalIgnoreCase) && p.CreatedUtc > born) { born = p.CreatedUtc; best = p.Pid; }
            return best;
        }

        // ---------------------------------------------------------------- Sysmon, if it is installed
        const long VmRead = 0x10, VmWrite = 0x20;

        /// <summary>
        /// Sysmon event 10: a program opened a browser with the right to read or change its memory. Many small tools do that
        /// to read a window's program name, so it is reported, never answered.
        /// </summary>
        public BrowserFinding MemoryAccess(int pid, string image, int browserPid, string browserImage, long access, TargetFilter filter)
        {
            if ((access & (VmRead | VmWrite)) == 0 || !IsBrowserName(browserImage)) return null;
            image = PathNorm.Normalize(image); browserImage = PathNorm.Normalize(browserImage);
            if (string.IsNullOrEmpty(image) || string.Equals(image, browserImage, StringComparison.OrdinalIgnoreCase) || pid == Proc.CurrentPid) return null;
            var app = SelfOf(browserImage, null, filter);
            if (app == null || !FirstTime("M|" + image + "|" + app.AppId)) return null;
            var kind = KindOf(image, true, filter);
            if (kind != LauncherKind.Suspicious && !(kind == LauncherKind.Tool && !DeveloperMode)) return null;
            if (IsTrustedReader(image, app.AppId, filter)) return null;
            Interlocked.Increment(ref Findings);
            return new BrowserFinding
            {
                Kind = "browser-memory", Level = FindingLevel.Low, AppId = app.AppId, AppKey = app.Key, AppName = app.Name, SubjectPid = pid, SubjectImage = image,
                BrowserPid = browserPid, BrowserImage = browserImage, Items = "the browser's memory",
                Text = "opened " + app.Name + " (PID " + browserPid + ") with the right to " + ((access & VmWrite) != 0 ? "read and change" : "read") + " its memory, where cookies and passwords lie unencrypted (seen by Sysmon)"
            };
        }
    }

    /// <summary>A subscription to one event log. The record is disposed after the handler has read it.</summary>
    public sealed class LogTap : IDisposable
    {
        EventLogWatcher _w;
        public string LastError;
        public long Seen;

        public static bool Exists(string log)
        {
            try { using (var s = new EventLogSession()) return s.GetLogInformation(log, PathType.LogName) != null; } catch { return false; }
        }

        public bool Start(string log, string xpath, Action<EventLogRecord> handler)
        {
            try
            {
                _w = new EventLogWatcher(new EventLogQuery(log, PathType.LogName, xpath), null, false);
                _w.EventRecordWritten += (s, a) =>
                {
                    if (a.EventException != null) { LastError = a.EventException.Message; return; }
                    var r = a.EventRecord as EventLogRecord;
                    if (r == null) return;
                    try { Interlocked.Increment(ref Seen); handler(r); } catch (Exception ex) { LastError = ex.Message; } finally { r.Dispose(); }
                };
                _w.Enabled = true;
                return true;
            }
            catch (Exception ex) { LastError = ex.Message; Dispose(); return false; }
        }

        public void Dispose() { try { if (_w != null) { _w.Enabled = false; _w.Dispose(); } } catch { } _w = null; }
    }

    public sealed partial class Pump
    {
        public readonly BrowserWatch Browsers = new BrowserWatch();
        public int PortPollMs = 1000;
        readonly BlockingCollection<Action> _browserJobs = new BlockingCollection<Action>(5000);
        Thread _browserThread, _portThread;
        readonly ManualResetEvent _browserStop = new ManualResetEvent(false);
        LogTap _keyTap, _sysmonTap;
        public string BrowserSensors = "";               // which of the optional ones run, for the log

        void QueueBrowser(RawEvent e) { QueueBrowserJob(() => RaiseBrowser(Browsers.CheckLaunch(e, Map, _filter), e)); }

        void QueueBrowserJob(Action a)
        {
            if (_browserThread == null)
                lock (_browserJobs)
                    if (_browserThread == null) { var t = new Thread(BrowserLoop) { IsBackground = true, Name = "SpyCut.Browsers" }; t.Start(); _browserThread = t; }
            try { if (_browserJobs.TryAdd(a)) return; } catch (InvalidOperationException) { return; }        // stopping
            Interlocked.Increment(ref Overflow); LastError = "browser queue full";
        }

        void BrowserLoop()
        {
            foreach (var a in _browserJobs.GetConsumingEnumerable())
                try { a(); } catch (Exception ex) { Interlocked.Increment(ref Errors); LastError = "browser check: " + ex.Message; }
        }

        /// <summary>A finding goes the way of every alert: answered if high, otherwise only reported.</summary>
        public void RaiseBrowser(BrowserFinding f, RawEvent src)
        {
            if (f == null) return;
            var e = new RawEvent
            {
                EventId = src.EventId, RecordId = src.RecordId, TimeUtc = src.TimeUtc, ReceivedUtc = src.ReceivedUtc, Live = src.Live, Replayed = src.Replayed,
                ObjectName = f.DataDir ?? f.AppName, ProcessId = f.SubjectPid, ProcessName = f.SubjectImage,
                SubjectSid = src.SubjectSid, SubjectUser = src.SubjectUser, SubjectDomain = src.SubjectDomain, LogonId = src.LogonId
            };
            var d = new Decision
            {
                Verdict = Verdict.Alert, ObjectName = e.ObjectName, Image = f.SubjectImage, Reason = f.Text, Browser = f,
                Target = new TargetHit { Path = e.ObjectName, Kind = "dir", AppKey = f.AppKey, AppName = f.AppName, Items = f.Items }
            };
            if (f.High) Alert(f.Kind, e, d, false, f.Text); else Raise(f.Kind, e, d, null, false, f.Text);
        }

        /// <summary>The sensors that do not live from the Security log: ports, Chrome's event 257, Sysmon.</summary>
        public void StartBrowserSensors()
        {
            if (_portThread != null) return;
            var on = new List<string>();
            try { Browsers.Seed(_filter); } catch (Exception ex) { LastError = "running browsers: " + ex.Message; }
            _portThread = new Thread(PortLoop) { IsBackground = true, Name = "SpyCut.Ports" };
            _portThread.Start();
            on.Add("ports");
            string names = string.Join(" or ", Array.ConvertAll(BrowserWatch.KeySources, s => "@Name='" + s + "'"));
            _keyTap = new LogTap();
            if (_keyTap.Start("Application", "*[System[Provider[" + names + "] and (EventID=257)]]", OnKeyRefused)) on.Add("key requests");
            const string sysmon = "Microsoft-Windows-Sysmon/Operational";
            if (LogTap.Exists(sysmon))
            {
                _sysmonTap = new LogTap();
                if (_sysmonTap.Start(sysmon, "*[System[(EventID=10)]]", OnSysmon)) on.Add("Sysmon");
            }
            BrowserSensors = string.Join(", ", on.ToArray());
        }

        void StopBrowsers()
        {
            _browserStop.Set();
            try { _browserJobs.CompleteAdding(); } catch { }
            if (_keyTap != null) _keyTap.Dispose();
            if (_sysmonTap != null) _sysmonTap.Dispose();
            if (_portThread != null) _portThread.Join(3000);
            if (_browserThread != null) _browserThread.Join(5000);
        }

        static RawEvent Now(int id, long record, DateTime utc) { return new RawEvent { EventId = id, RecordId = record, TimeUtc = utc, ReceivedUtc = DateTime.UtcNow }; }

        void PortLoop()
        {
            while (!_browserStop.WaitOne(PortPollMs))
            {
                try
                {
                    Browsers.Refresh();
                    if (Browsers.Running().Length == 0) continue;
                    var table = TcpTable.ForPids(null);
                    // A client that connects, takes the cookies and leaves between two looks is in no table, but in the ring.
                    var net = Responder.Net; if (net != null) table.AddRange(net.Ring.LocalClients(DateTime.UtcNow.AddSeconds(-10)));
                    foreach (var f in Browsers.CheckPorts(table, _filter, Map)) RaiseBrowser(f, Now(0, 0, DateTime.UtcNow));
                }
                catch (Exception ex) { Interlocked.Increment(ref Errors); LastError = "browser ports: " + ex.Message; }
            }
        }

        void OnKeyRefused(EventLogRecord r)
        {
            string source = r.ProviderName, text = r.Properties.Count > 0 ? Str(r.Properties[0].Value) : null;
            if (BrowserWatch.RefusedCaller(text) == null) return;
            int pid = r.ProcessId ?? 0;
            var p = Map.Get(pid);
            string reporter = pid > 4 ? Proc.GetImagePath(pid) ?? (p != null ? p.Image : null) : null;
            DateTime utc = (r.TimeCreated ?? DateTime.Now).ToUniversalTime();
            long id = r.RecordId ?? 0;
            QueueBrowserJob(() => RaiseBrowser(Browsers.KeyRefused(source, text, PathNorm.Normalize(reporter), utc, Learning, Map, _filter), Now(257, id, utc)));
        }

        static readonly EventLogPropertySelector SysmonFields = new EventLogPropertySelector(new[] {
            "Event/EventData/Data[@Name='SourceProcessId']", "Event/EventData/Data[@Name='SourceImage']",
            "Event/EventData/Data[@Name='TargetProcessId']", "Event/EventData/Data[@Name='TargetImage']", "Event/EventData/Data[@Name='GrantedAccess']" });

        void OnSysmon(EventLogRecord r)
        {
            var v = r.GetPropertyValues(SysmonFields);
            string target = Str(v[3]), source = Str(v[1]);
            if (!Browsers.IsBrowserName(target)) return;
            int pid = (int)ToLong(v[0]), tpid = (int)ToLong(v[2]); long access = ToLong(v[4]), id = r.RecordId ?? 0;
            DateTime utc = (r.TimeCreated ?? DateTime.Now).ToUniversalTime();
            QueueBrowserJob(() => RaiseBrowser(Browsers.MemoryAccess(pid, source, tpid, target, access, _filter), Now(10, id, utc)));
        }
    }
}
