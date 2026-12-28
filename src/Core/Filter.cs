// SpyCut.Core - the in-callback filter. Decides in microseconds whether a 4663 event is
// noise (the owning app reading its own file), needs a signature check (whitelisted path but
// no fresh cache entry), is a cross-app read by another known app, or is an alert.
// Built once from config.json by the watcher; read-only afterwards except for the caches.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace SpyCut.Core
{
    public enum Verdict { Drop = 0, Allowed = 1, NeedsVerify = 2, CrossApp = 3, Alert = 4 }

    /// <summary>A look into a file of an armed folder whose name is not sensitive (see TargetFilter.Evaluate).</summary>
    sealed class FileLook { public int Links; public string What; public bool Swapped; }

    public sealed class RawEvent
    {
        public int EventId;
        public long RecordId;
        public DateTime TimeUtc;
        public DateTime ReceivedUtc;   // when our callback got it (TimeUtc -> ReceivedUtc = event log delivery)
        public string ObjectName;
        public string ProcessName;
        public int ProcessId;
        public long AccessMask;
        public string SubjectSid;
        public string SubjectUser;
        public string SubjectDomain;
        public string LogonId;
        public bool Live = true;
        public bool Replayed;          // read again from the log after a restart of the watcher
        public string IncidentId;      // replayed: the report (written before the restart) this event belongs to
        internal FileLook Look;        // what the file looked like when this event was judged first
        // 4688 (process creation) only; for 4688, ProcessId is the CREATOR's PID
        public int NewProcessId;
        public string NewProcessName;
        public string CommandLine;
        public string ParentProcessName;
    }

    public sealed class Principal
    {
        public int Id;
        public string Key;        // "chrome|S-1-5-21-..." or "reader:defender" or "user:<n>"
        public string Kind;       // app | reader | user
        public string AppId;
        public string Name;
        public string[] Signers;
        /// <summary>App principals only: a web browser (catalog category browser-*). Only a browser reading another browser's data is a low-severity cross-app read.</summary>
        public bool Browser;
        /// <summary>User whitelist only: exact versions of an unsigned image the user confirmed.</summary>
        public List<Pin> Pins = new List<Pin>();
        /// <summary>Global readers only: folders (wildcards per path segment) this reader may read; empty = everything.</summary>
        public List<Regex> Scopes = new List<Regex>();
        /// <summary>User whitelist only: catalog app ids whose data this program may read; empty = every app.</summary>
        public HashSet<string> Apps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    }

    public sealed class Pin
    {
        public long Ticks;        // LastWriteTimeUtc
        public long Length;
        public string Sha256;     // null: recorded without a hash (older entries)
        public bool SameVersion(SigInfo s) { return s != null && Ticks == s.Ticks && Length == s.Length; }
    }

    public sealed class TargetHit
    {
        public string Path;       // armed object (file or folder)
        public string Kind;       // file | dir
        public string Inherit;    // none | files | all
        public int Owner;         // principal id of the owning app instance
        public string AppKey;     // "chrome|S-1-5-21-..."
        public string AppName;
        public string Items;      // human-readable item names
        /// <summary>Catalog id of the app the data belongs to ("chrome").</summary>
        public string AppId { get { return string.IsNullOrEmpty(AppKey) ? null : AppKey.Split('|')[0]; } }
    }

    public sealed class Decision
    {
        public Verdict Verdict;
        public string Reason;
        public TargetHit Target;      // null = audited object not in the target list (alias / hardlink?)
        public string ObjectName;     // normalized
        public string Image;          // normalized process image
        public string MatchedPrincipal;
        /// <summary>
        /// Alert only: an unknown program read known data under its own name. Learning mode may record it as a
        /// candidate instead, if its signature allows (Policy.LearnVeto). Never set for a disguised read, for a
        /// catalog app reading another app's data, or for a whitelisted path with the wrong signature. A file that
        /// was only gone too soon (Gone) is no proof of a disguise: set, but the pump asks for more than a signature.
        /// </summary>
        public bool Learnable;
        /// <summary>The file read is in an armed folder, but has no protected name: Target.Items is what it may have been, not what was read.</summary>
        public bool OtherName;
        /// <summary>OtherName, and nobody could look into the file: it was gone by then.</summary>
        public bool Gone;
        /// <summary>OtherName, and the file holds a private key: an ordinary read, SSH keys may have any name.</summary>
        public bool Key;
        /// <summary>Set by the browser sensors: what they found.</summary>
        public BrowserFinding Browser;
    }

    public sealed class SigInfo
    {
        public long Ticks;
        public long Length;
        public string Status;     // Valid | NotSigned | Invalid | Error
        public string Signer;
        public bool UserWritable;
        public DateTime VerifiedUtc;
        public string Stamp;      // FileStamp: volume, file ID, last USN; "" = unknown (written by an older version): never fresh
        public string Sha256;     // unsigned images only (compared with the user's pin)
        public string OriginalName;   // OriginalFilename of the version resource; "" = none, null = not looked up yet
    }

    /// <summary>
    /// Signature cache keyed by path; an entry is only used while timestamp, size and FileStamp still match. A user
    /// who overwrites a program can restore the first two, not the USN in the third.
    /// </summary>
    public sealed class SigCache
    {
        readonly ConcurrentDictionary<string, SigInfo> _map = new ConcurrentDictionary<string, SigInfo>(StringComparer.OrdinalIgnoreCase);
        readonly ConcurrentQueue<string> _dirty = new ConcurrentQueue<string>();

        public int Count { get { return _map.Count; } }

        /// <summary>An entry for the file as it is now.</summary>
        public void Set(string path, long ticks, long length, string status, string signer, bool userWritable)
        {
            Set(path, ticks, length, status, signer, userWritable, FileStamp.Get(path), null);
        }

        /// <summary>An entry loaded from sigcache.json, with the stamp recorded when it was verified.</summary>
        public void Set(string path, long ticks, long length, string status, string signer, bool userWritable, string stamp, string sha256)
        {
            _map[path] = new SigInfo { Ticks = ticks, Length = length, Status = status, Signer = string.IsNullOrEmpty(signer) ? null : signer, UserWritable = userWritable, VerifiedUtc = DateTime.UtcNow,
                                       Stamp = stamp ?? "", Sha256 = string.IsNullOrEmpty(sha256) ? null : sha256 };
        }

        public SigInfo Get(string path) { SigInfo s; return _map.TryGetValue(path, out s) ? s : null; }

        /// <summary>The entry, only if the file still has the cached timestamp, size and stamp.</summary>
        public SigInfo GetFresh(string path)
        {
            SigInfo s;
            if (string.IsNullOrEmpty(path) || !_map.TryGetValue(path, out s)) return null;
            try
            {
                var fi = AnyFile.Facts(path);
                if (!fi.Exists || fi.WriteTicks != s.Ticks || fi.Length != s.Length) return null;
                if (string.IsNullOrEmpty(s.Stamp) || s.Stamp != FileStamp.Get(path)) return null;
            }
            catch { return null; }
            return s;
        }

        /// <summary>Verifies now (slow: hashes the file) and stores the result unless the file changed meanwhile.</summary>
        public SigInfo VerifyAndStore(string path)
        {
            var fi = AnyFile.Facts(path);
            if (!fi.Exists || fi.IsDirectory) return null;
            long t = fi.WriteTicks, l = fi.Length;
            string stamp = FileStamp.Get(path);
            SigResult r = Authenticode.Verify(path);
            bool uw = Acl.IsUserWritable(path);
            string sha = null;
            if (r.Status.ToString() == "NotSigned") { try { sha = Hotlist.Sha256Of(path, long.MaxValue); } catch { } }
            fi = AnyFile.Facts(path);
            if (!fi.Exists || fi.WriteTicks != t || fi.Length != l || stamp == null || stamp != FileStamp.Get(path)) return null;
            var s = new SigInfo { Ticks = t, Length = l, Status = r.Status.ToString(), Signer = r.SignerName, UserWritable = uw, VerifiedUtc = DateTime.UtcNow, Stamp = stamp, Sha256 = sha };
            _map[path] = s;
            _dirty.Enqueue(path);
            return s;
        }

        /// <summary>Paths verified since the last call, for persisting to sigcache.json.</summary>
        public string[] TakeDirty()
        {
            var l = new List<string>(); string p;
            while (_dirty.TryDequeue(out p)) if (!l.Contains(p)) l.Add(p);
            return l.ToArray();
        }

        /// <summary>The entry has no hash, but a pin of this principal needs one to be compared: verify the file (again).</summary>
        public static bool NeedsHash(SigInfo s, Principal p)
        {
            if (s == null || p == null || p.Kind != "user" || s.Status != "NotSigned" || s.Sha256 != null) return false;
            foreach (var pin in p.Pins) if (pin.SameVersion(s) && pin.Sha256 != null) return true;
            return false;
        }

        public static bool IsTrusted(SigInfo s, Principal p)
        {
            if (s == null || p == null) return false;
            if (s.Status == "Valid" && s.Signer != null && p.Signers != null)
                foreach (var x in p.Signers) if (string.Equals(x, s.Signer, StringComparison.OrdinalIgnoreCase)) return true;
            // Unsigned binaries are trusted by path only where no normal user can modify them,
            // or (user whitelist) in exactly the version the user confirmed. A changed file is
            // re-verified, is still unsigned, and no longer matches the pin.
            if (s.Status != "NotSigned") return false;
            // A user entry with pins means "only these versions", wherever the file lives.
            if (p.Kind == "user" && p.Pins != null && p.Pins.Count > 0)
            {
                foreach (var pin in p.Pins) if (pin.SameVersion(s) && (pin.Sha256 == null || string.Equals(pin.Sha256, s.Sha256, StringComparison.OrdinalIgnoreCase))) return true;
                return false;
            }
            // An entry that names its signers never trusts an unsigned file, even in an admin-only folder:
            // a stealer running as administrator can drop one there (seen in the wild: an unsigned copy
            // in Chrome's Application folder matched Chrome's own pattern).
            if (p.Signers != null && p.Signers.Length > 0) return false;
            if (!s.UserWritable) return true;
            return false;
        }
    }

    public sealed class TargetFilter
    {
        sealed class DirRule { public TargetHit Hit; public Regex[] Match; }

        readonly List<Principal> _principals = new List<Principal>();
        readonly List<KeyValuePair<Regex, int>> _patterns = new List<KeyValuePair<Regex, int>>();
        readonly Dictionary<string, List<int>> _exact = new Dictionary<string, List<int>>(StringComparer.OrdinalIgnoreCase);
        readonly List<string> _rawPatterns = new List<string>();
        readonly HashSet<int> _global = new HashSet<int>();

        readonly Dictionary<string, TargetHit> _files = new Dictionary<string, TargetHit>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, List<DirRule>> _filesDirs = new Dictionary<string, List<DirRule>>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, List<DirRule>> _allDirs = new Dictionary<string, List<DirRule>>(StringComparer.OrdinalIgnoreCase);

        /// <summary>File names of the programs of an app ("browser.exe"), for an app installed in a folder the catalog does not know.</summary>
        readonly Dictionary<string, List<int>> _names = new Dictionary<string, List<int>>(StringComparer.OrdinalIgnoreCase);

        readonly Dictionary<string, int[]> _procCache = new Dictionary<string, int[]>(StringComparer.OrdinalIgnoreCase);
        readonly object _procLock = new object();

        public readonly SigCache Cache;
        public int TargetCount { get { return _files.Count + _filesDirs.Count + _allDirs.Count; } }
        public int PrincipalCount { get { return _principals.Count; } }
        public string[] Patterns { get { return _rawPatterns.ToArray(); } }

        /// <summary>Number of names (hard links) of a file; -1 if it no longer exists. Replaceable for tests.</summary>
        public Func<string, int> LinkCounter = FileLinks.Count;
        /// <summary>What a file under a harmless name really is; null = nothing sensitive. Replaceable for tests.</summary>
        public Func<string, string> Probe = ContentProbe.Look;
        /// <summary>When a file last changed, by the change journal; null = cannot be told. Replaceable for tests.</summary>
        public Func<string, DateTime?> LastChange = FileStamp.ChangedUtc;

        public TargetFilter() : this(new SigCache()) { }
        public TargetFilter(SigCache cache) { Cache = cache ?? new SigCache(); }

        public Principal GetPrincipal(int id) { return id >= 0 && id < _principals.Count ? _principals[id] : null; }

        public int AddPrincipal(string key, string kind, string appId, string name, string[] signers)
        {
            var p = new Principal { Id = _principals.Count, Key = key, Kind = kind, AppId = appId, Name = name, Signers = signers ?? new string[0] };
            _principals.Add(p);
            if (kind == "reader" || kind == "user") _global.Add(p.Id);
            return p.Id;
        }

        /// <summary>Marks an app principal as a web browser (see Principal.Browser).</summary>
        public void MarkBrowser(int principal)
        {
            var p = GetPrincipal(principal);
            if (p != null && p.Kind == "app") p.Browser = true;
        }

        /// <summary>
        /// App principals: a file name of the app's own programs. One with that name counts as the app in any folder that only
        /// administrators can change, if the app names its signers and one of them signed it (see MatchProcess).
        /// </summary>
        public void AddName(int principal, string leaf)
        {
            var p = GetPrincipal(principal);
            if (p == null || p.Kind != "app" || p.Signers.Length == 0 || string.IsNullOrEmpty(leaf) || leaf.IndexOfAny(new[] { '*', '?', '\\' }) >= 0) return;
            if (Policy.RunsAnything(leaf, null)) return;
            List<int> l;
            if (!_names.TryGetValue(leaf, out l)) _names[leaf] = l = new List<int>();
            if (!l.Contains(principal)) l.Add(principal);
        }

        /// <summary>User whitelist: trust this exact version (timestamp + size, and the hash if known) of an unsigned image.</summary>
        public void AddPin(int principal, long ticks, long length) { AddPin(principal, ticks, length, null); }
        public void AddPin(int principal, long ticks, long length, string sha256)
        {
            var p = GetPrincipal(principal);
            if (p == null || p.Kind != "user" || ticks <= 0 || length < 0) return;
            p.Pins.Add(new Pin { Ticks = ticks, Length = length, Sha256 = string.IsNullOrEmpty(sha256) ? null : sha256 });
        }

        /// <summary>Limits a global reader to a folder and everything below it (e.g. OneDrive: what it syncs). Several calls add up.</summary>
        public void AddScope(int principal, string folder)
        {
            var p = GetPrincipal(principal);
            if (p == null || p.Kind != "reader" || string.IsNullOrEmpty(folder)) return;
            string rx = "^" + Regex.Escape(folder.TrimEnd('\\')).Replace(@"\*", @"[^\\]*").Replace(@"\?", @"[^\\]") + @"\\";
            p.Scopes.Add(new Regex(rx, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled));
        }

        /// <summary>Limits a user whitelist entry to the data of one catalog app. Several calls add up.</summary>
        public void AddAppScope(int principal, string appId)
        {
            var p = GetPrincipal(principal);
            if (p == null || p.Kind != "user" || string.IsNullOrEmpty(appId)) return;
            p.Apps.Add(appId);
        }

        /// <summary>A global reader (system, accepted third-party, user whitelist) that may read this object.</summary>
        bool ReadsAll(int id, string obj)
        {
            if (!_global.Contains(id)) return false;
            var p = _principals[id];
            if (p.Apps.Count > 0) return false;          // app-scoped: see ReadsFor
            if (p.Scopes.Count == 0) return true;
            foreach (var s in p.Scopes) if (obj != null && s.IsMatch(obj)) return true;
            return false;
        }

        /// <summary>Executable path pattern for a principal; * and ? never cross a backslash.</summary>
        public void AddPattern(int principal, string pattern)
        {
            if (string.IsNullOrEmpty(pattern)) return;
            _rawPatterns.Add(pattern);
            if (pattern.IndexOfAny(new[] { '*', '?' }) < 0)
            {
                List<int> l;
                if (!_exact.TryGetValue(pattern, out l)) _exact[pattern] = l = new List<int>();
                if (!l.Contains(principal)) l.Add(principal);
                return;
            }
            _patterns.Add(new KeyValuePair<Regex, int>(WildcardToRegex(pattern, true), principal));
        }

        public static Regex WildcardToRegex(string pattern, bool fullPath)
        {
            string rx = "^" + Regex.Escape(pattern).Replace(@"\*", fullPath ? @"[^\\]*" : ".*").Replace(@"\?", fullPath ? @"[^\\]" : ".") + "$";
            return new Regex(rx, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
        }

        TargetHit MakeHit(string path, string kind, string inherit, int owner, string appKey, string items)
        {
            var p = GetPrincipal(owner);
            return new TargetHit { Path = path, Kind = kind, Inherit = inherit, Owner = owner, AppKey = appKey, AppName = p != null ? p.Name : appKey, Items = items };
        }

        public void AddFileTarget(string path, int owner, string appKey, string items)
        {
            path = path.TrimEnd('\\');
            if (!_files.ContainsKey(path)) _files[path] = MakeHit(path, "file", "none", owner, appKey, items);
        }

        /// <param name="inherit">files = direct child files; all = whole subtree</param>
        /// <param name="match">leaf-name wildcards; null/empty = any file</param>
        public void AddDirTarget(string path, string inherit, string[] match, int owner, string appKey, string items)
        {
            path = path.TrimEnd('\\');
            var rule = new DirRule { Hit = MakeHit(path, "dir", inherit, owner, appKey, items) };
            if (match != null && match.Length > 0)
            {
                var l = new List<Regex>();
                foreach (var m in match) if (!string.IsNullOrEmpty(m)) l.Add(WildcardToRegex(m, false));
                if (l.Count > 0) rule.Match = l.ToArray();
            }
            var dict = inherit == "all" ? _allDirs : _filesDirs;
            List<DirRule> rules;
            if (!dict.TryGetValue(path, out rules)) dict[path] = rules = new List<DirRule>();
            rules.Add(rule);
        }

        static bool RuleAccepts(DirRule r, string leaf)
        {
            if (r.Match == null) return true;
            foreach (var m in r.Match) if (m.IsMatch(leaf)) return true;
            return false;
        }

        /// <summary>Does this very file or folder carry an audit entry of ours (not: does it lie inside an armed folder)?</summary>
        public bool IsArmedObject(string path)
        {
            return !string.IsNullOrEmpty(path) && (_files.ContainsKey(path) || _filesDirs.ContainsKey(path) || _allDirs.ContainsKey(path));
        }

        /// <summary>Finds the target an object belongs to. filteredOut = inside an armed folder but not a sensitive name.</summary>
        public TargetHit MatchObject(string obj, out bool filteredOut)
        {
            TargetHit folder;
            return MatchObject(obj, out filteredOut, out folder);
        }

        /// <param name="folder">when filteredOut: the armed folder the object lies in</param>
        public TargetHit MatchObject(string obj, out bool filteredOut, out TargetHit folder)
        {
            filteredOut = false; folder = null;
            if (string.IsNullOrEmpty(obj)) return null;
            TargetHit hit;
            if (_files.TryGetValue(obj, out hit)) return hit;
            string dir = Path.GetDirectoryName(obj);
            string leaf = Path.GetFileName(obj);
            bool inArmedDir = false;
            List<DirRule> rules;
            if (dir != null && _filesDirs.TryGetValue(dir, out rules))
            {
                inArmedDir = true;
                foreach (var r in rules) if (RuleAccepts(r, leaf)) return r.Hit;
                if (folder == null && rules.Count > 0) folder = rules[0].Hit;
            }
            for (string d = dir; d != null; d = Path.GetDirectoryName(d))
            {
                if (_allDirs.TryGetValue(d, out rules))
                {
                    inArmedDir = true;
                    foreach (var r in rules) if (RuleAccepts(r, leaf)) return r.Hit;
                    if (folder == null && rules.Count > 0) folder = rules[0].Hit;
                }
            }
            filteredOut = inArmedDir;
            return null;
        }

        /// <summary>
        /// The "this folder and files" target whose subtree holds obj below its direct children, or null.
        /// Apps create a file next to the armed files and then move it into a subfolder (Chrome's
        /// User Data\BrowserMetrics): the audit entry travels with the file, so it is audited outside
        /// every target. For the folder's own app that is still its own data.
        /// </summary>
        public TargetHit OwnerTreeOf(string obj)
        {
            if (string.IsNullOrEmpty(obj)) return null;
            string dir = Path.GetDirectoryName(obj);
            List<DirRule> rules;
            for (string d = dir != null ? Path.GetDirectoryName(dir) : null; d != null; d = Path.GetDirectoryName(d))
                if (_filesDirs.TryGetValue(d, out rules) && rules.Count > 0) return rules[0].Hit;
            return null;
        }

        /// <summary>
        /// An app-scoped reader (catalog "readers" of an app, e.g. a GPU tool scanning Steam's config for
        /// the game library) may read that app's data, in every instance of the app, and nothing else.
        /// The same goes for a user whitelist entry with an app list (learning mode, a false positive).
        /// </summary>
        bool ReadsFor(int id, TargetHit t)
        {
            if (t == null) return false;
            var p = GetPrincipal(id); var o = GetPrincipal(t.Owner);
            if (p == null || o == null || o.Kind != "app") return false;
            if (p.Kind == "user") return o.AppId != null && p.Apps.Contains(o.AppId);
            return p.Kind == "appReader" && string.Equals(p.AppId, o.AppId, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Is the image writable by normal users? Replaceable for tests.</summary>
        public Func<string, bool> UserWritable = Acl.IsUserWritable;

        /// <summary>
        /// Principals the image may belong to: by its path, or, if no app is known there, by its name (AddName). As with a
        /// path, the caller still has to check the signature.
        /// </summary>
        public int[] MatchProcess(string image)
        {
            var res = MatchPath(image);
            List<int> named;
            if (_names.Count == 0 || string.IsNullOrEmpty(image) || !_names.TryGetValue(image.Substring(image.LastIndexOf('\\') + 1), out named)) return res;
            foreach (int id in res) if (_principals[id].Kind == "app") return res;
            // Not cached: who may write there can change. Another publisher's program of that name is just an unknown program.
            if (UserWritable(image)) return res;
            var sig = Cache.GetFresh(image);
            var l = new List<int>(res);
            foreach (int id in named) if (!l.Contains(id) && (sig == null || (sig.Status == "Valid" && !sig.UserWritable && SigCache.IsTrusted(sig, _principals[id])))) l.Add(id);
            return l.ToArray();
        }

        /// <summary>Principals whose executable patterns match the image path (cached per path).</summary>
        int[] MatchPath(string image)
        {
            if (string.IsNullOrEmpty(image)) return new int[0];
            int[] res;
            lock (_procLock) { if (_procCache.TryGetValue(image, out res)) return res; }
            var l = new List<int>();
            List<int> ex;
            if (_exact.TryGetValue(image, out ex)) l.AddRange(ex);
            foreach (var kv in _patterns) if (!l.Contains(kv.Value) && kv.Key.IsMatch(image)) l.Add(kv.Value);
            res = l.ToArray();
            lock (_procLock)
            {
                if (_procCache.Count > 5000) _procCache.Clear();
                _procCache[image] = res;
            }
            return res;
        }

        /// <summary>
        /// The event arrives a moment after the read. Long enough to give a protected file another name, read it, name it back
        /// and leave something harmless under the other name for us to look at. Then both files have changed since the read:
        /// the one that was read AND one with a protected name of the same app. One alone is everyday life in a profile folder.
        /// </summary>
        bool Swapped(string obj, TargetHit folder, DateTime readUtc)
        {
            if (LastChange == null || folder == null) return false;
            DateTime since = readUtc.AddMilliseconds(-20);              // the clock of the event log and that of NTFS tick apart
            var t = LastChange(obj);
            if (!t.HasValue || t.Value < since) return false;
            int looked = 0;
            foreach (var f in ProtectedFilesOf(folder.Owner))
            {
                if (++looked > MaxSwapFiles) return false;
                if (string.Equals(f, obj, StringComparison.OrdinalIgnoreCase)) continue;
                t = LastChange(f);
                if (t.HasValue && t.Value >= since) return true;
            }
            return false;
        }

        const int MaxSwapFiles = 1000;
        /// <summary>Catalog id of the entry for SSH keys.</summary>
        public const string SshApp = "ssh";

        /// <summary>Files of this app that are there now and carry a protected name (direct children of its armed folders).</summary>
        IEnumerable<string> ProtectedFilesOf(int owner)
        {
            foreach (var kv in _files) if (kv.Value.Owner == owner) yield return kv.Key;
            foreach (var dict in new[] { _filesDirs, _allDirs })
                foreach (var kv in dict)
                {
                    bool mine = false; foreach (var r in kv.Value) if (r.Hit.Owner == owner) { mine = true; break; }
                    if (!mine || AnyFile.IsElsewhere(kv.Key)) continue;
                    string[] names; try { names = Directory.GetFiles(kv.Key); } catch { continue; }
                    foreach (var n in names)
                        foreach (var r in kv.Value) if (r.Hit.Owner == owner && RuleAccepts(r, Path.GetFileName(n))) { yield return n; break; }
                }
        }

        public Decision Evaluate(RawEvent e)
        {
            var d = new Decision();
            if ((e.AccessMask & 0x1) == 0) { d.Verdict = Verdict.Drop; d.Reason = "not a ReadData access"; return d; }
            d.ObjectName = PathNorm.Normalize(e.ObjectName);
            d.Image = PathNorm.Normalize(e.ProcessName);
            bool filteredOut; TargetHit folder;
            d.Target = MatchObject(d.ObjectName, out filteredOut, out folder);
            int[] procs = MatchProcess(d.Image);
            SigInfo sig = procs.Length > 0 ? Cache.GetFresh(d.Image) : null;
            string disguised = null;
            if (filteredOut)
            {
                // A file in an armed folder whose name is not sensitive. The folder's own app and the global
                // readers (verified, not just their path) touch such files all the time: drop. Anyone else: a
                // credential store can have any name here, as a hard link or simply renamed (both keep the audit
                // entry), so look at the file: more than one name, gone again, or the content of a credential
                // store makes it a read of protected data, judged below like any other.
                foreach (int id in procs)
                    if ((ReadsAll(id, d.ObjectName) || (folder != null && folder.Owner == id) || ReadsFor(id, folder)) && sig != null && SigCache.IsTrusted(sig, _principals[id]))
                    { d.Verdict = Verdict.Drop; d.Reason = "not a sensitive file in an armed folder"; return d; }
                // Only one look per event: it is judged again once the signature of the program is known, and by then the
                // file may have been exchanged or be gone.
                if (e.Look == null)
                {
                    var l = new FileLook { Links = LinkCounter != null ? LinkCounter(d.ObjectName) : 1 };
                    l.What = l.Links == 1 && Probe != null ? Probe(d.ObjectName) : null;
                    // Private keys are looked for among the SSH keys only.
                    if (l.What == ContentProbe.PrivateKey && (folder == null || folder.AppId != SshApp)) l.What = null;
                    l.Swapped = l.Links == 1 && l.What == null && e.Live && Swapped(d.ObjectName, folder, e.TimeUtc);
                    e.Look = l;
                }
                int links = e.Look.Links; string what = e.Look.What; bool swapped = e.Look.Swapped;
                bool key = what == ContentProbe.PrivateKey;          // may have any name there, so it is an ordinary read
                if (links == 1 && what == null && !swapped) { d.Verdict = Verdict.Drop; d.Reason = "not a sensitive file in an armed folder"; return d; }
                d.Target = folder; d.OtherName = true; d.Key = key; d.Gone = links < 1;
                disguised = key ? null
                          : links > 1 ? "read a file with " + links + " names in an armed folder (a hard link to a protected file?)"
                          : swapped ? "read a file in an armed folder that was exchanged for a harmless one right after, together with a protected file (a renamed file, put back after use?)"
                          : links < 1 ? "read a file in an armed folder that was gone right after (a renamed file or a hard link, deleted after use?)"
                          : "read " + what + " under another name in an armed folder (renamed to hide the read?)";
            }

            TargetHit tree = d.Target == null ? OwnerTreeOf(d.ObjectName) : null;

            // 1) the owning app, a system/accepted reader or a user-whitelisted image
            bool anyAllowedPath = false;
            foreach (int id in procs)
            {
                // Outside every target (hard link elsewhere, another tool's SACL) only the global readers are
                // trusted silently; a known app reading it is reported as cross-app below. Exception: a file
                // below the app's own armed folder (moved there with its audit entry) is the app's own data.
                bool allowed = ReadsAll(id, d.ObjectName) || (d.Target != null && d.Target.Owner == id) || (tree != null && tree.Owner == id)
                               || ReadsFor(id, d.Target) || ReadsFor(id, tree);
                if (!allowed) continue;
                anyAllowedPath = true;
                if (SigCache.NeedsHash(sig, _principals[id])) { sig = null; break; }       // verified without a hash: check again
                if (sig != null && SigCache.IsTrusted(sig, _principals[id]))
                {
                    d.Verdict = Verdict.Allowed; d.MatchedPrincipal = _principals[id].Key; d.Reason = "trusted " + _principals[id].Kind;
                    return d;
                }
            }
            if (anyAllowedPath)
            {
                if (sig == null) { d.Verdict = Verdict.NeedsVerify; d.Reason = "whitelisted path, signature not cached for this file version"; return d; }
                d.Verdict = Verdict.Alert;
                d.Reason = "whitelisted path but the signature is " + sig.Status + (sig.Signer != null ? " (signer: " + sig.Signer + ")" : "") + ", not an expected signer";
                return d;
            }

            // 2) one browser reading another browser's data (Edge importing from Chrome at launch, import
            // wizards). Only browsers, and only on browser data or on an audited file outside every target:
            // a signed messenger, wallet or game client reading another app's store runs code it should
            // not (a grabber patched into Discord's JS) and is a full alert. A reader trusted for one app's
            // data (appReader) gets no leniency elsewhere.
            TargetHit store = d.Target ?? tree;
            Principal storeOwner = store != null ? GetPrincipal(store.Owner) : null;
            bool browserStore = storeOwner == null || storeOwner.Browser;
            bool anyApp = false;
            foreach (int id in procs)
            {
                if (_principals[id].Kind != "app" || !_principals[id].Browser || !browserStore) continue;
                anyApp = true;
                if (sig != null && SigCache.IsTrusted(sig, _principals[id]))
                {
                    d.Verdict = Verdict.CrossApp; d.MatchedPrincipal = _principals[id].Key;
                    d.Reason = "validly signed " + _principals[id].Name + " read another browser's data";
                    return d;
                }
            }
            if (anyApp && sig == null) { d.Verdict = Verdict.NeedsVerify; d.Reason = "known app path (cross-app), signature not cached"; return d; }

            d.Verdict = Verdict.Alert;
            d.Reason = disguised != null ? disguised : d.Target == null
                ? "an audited file was read through a name that is not in the target list (hardlink, alias or another tool's SACL)"
                : (string.IsNullOrEmpty(d.Image) ? "process image unknown" : "process is not whitelisted for this data");
            if ((disguised == null || d.Gone) && d.Target != null && !string.IsNullOrEmpty(d.Image))
            {
                d.Learnable = true;
                foreach (int id in procs) if (_principals[id].Kind == "app") d.Learnable = false;
            }
            return d;
        }
    }
}
