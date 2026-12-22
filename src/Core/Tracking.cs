// SpyCut.Core - process tracking.
//
// ProcMap: PID -> (parent, image, command line, start time), fed by Security event 4688 (process
// creation) and seeded from a Toolhelp snapshot at start. Used for ancestry, descendants and the
// "what did this process spawn" part of a report. Bounded; entries expire after the process exits.
//
// Hotlist: images killed in an incident. A 4688 for a hotlisted image (or a renamed copy with the
// same size and SHA-256) means something is restarting the stealer: the relaunch is killed again
// and its creator identified (loader vs. Task Scheduler / service / WMI / Run key).
//
// ReportedReads: the events recent incident reports already contain, so that the backlog replay after a
// restart of the watcher does not report them a second time.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace SpyCut.Core
{
    public sealed class ProcInfo
    {
        public int Pid;
        public int ParentPid;
        public string Image;
        public string ParentImage;
        public string CommandLine;
        public DateTime CreatedUtc;       // from 4688: event time (just after the real start); from a snapshot: the real start
        public DateTime? ExitedUtc;       // first time a prune no longer saw the process
        public string Source;             // event | snapshot
        public string UserSid;
        public string LogonId;
    }

    public sealed class ProcMap
    {
        readonly ConcurrentDictionary<int, ProcInfo> _map = new ConcurrentDictionary<int, ProcInfo>();
        public int MaxEntries = 20000;
        public int MaxCommandLine = 4096;
        public TimeSpan ExitedRetention = TimeSpan.FromMinutes(15);
        public long Added, Removed;

        public int Count { get { return _map.Count; } }

        public void Add(ProcInfo p)
        {
            if (p == null || p.Pid <= 4) return;
            if (p.CommandLine != null && p.CommandLine.Length > MaxCommandLine) p.CommandLine = p.CommandLine.Substring(0, MaxCommandLine) + " [...]";
            _map[p.Pid] = p;
            Interlocked.Increment(ref Added);
            if (_map.Count > MaxEntries) Trim();
        }

        public ProcInfo Get(int pid) { ProcInfo p; return _map.TryGetValue(pid, out p) ? p : null; }

        /// <summary>The live entry for this PID whose start time fits (PID reuse check, 5 s tolerance).</summary>
        public ProcInfo GetMatching(int pid, DateTime? createdUtc)
        {
            var p = Get(pid);
            if (p == null || p.ExitedUtc.HasValue) return null;
            if (createdUtc.HasValue && Math.Abs((p.CreatedUtc - createdUtc.Value).TotalSeconds) > 5) return null;
            return p;
        }

        /// <summary>Processes recorded as started in [fromUtc, toUtc], oldest first (context for a lockdown-undo attempt).</summary>
        public List<ProcInfo> StartedBetween(DateTime fromUtc, DateTime toUtc)
        {
            var l = new List<ProcInfo>();
            foreach (var kv in _map) { var p = kv.Value; if (p.CreatedUtc >= fromUtc && p.CreatedUtc <= toUtc) l.Add(p); }
            l.Sort((a, b) => a.CreatedUtc.CompareTo(b.CreatedUtc));
            return l;
        }

        /// <summary>Children recorded for a parent, started after it (so a reused parent PID never matches).</summary>
        public List<ProcInfo> ChildrenOf(int pid, DateTime? parentCreatedUtc)
        {
            var l = new List<ProcInfo>();
            foreach (var kv in _map)
            {
                var p = kv.Value;
                if (p.ParentPid != pid) continue;
                if (parentCreatedUtc.HasValue && p.CreatedUtc < parentCreatedUtc.Value.AddSeconds(-1)) continue;
                l.Add(p);
            }
            l.Sort((a, b) => a.CreatedUtc.CompareTo(b.CreatedUtc));
            return l;
        }

        /// <summary>
        /// A snapshot that failed because the process had already exited (short-lived tools such as
        /// ls.exe finish before the snapshot): fills in what the 4688 events recorded about it and its
        /// ancestors. Only when the map entry is the same image and started before the audit event
        /// (otherwise the PID was reused). Returns true if anything was filled in.
        /// </summary>
        public bool FillSnapshot(ProcSnapshot s, string expectedImage, DateTime eventUtc)
        {
            if (s == null || s.Error == null) return false;
            var p = Get(s.Pid);
            if (p == null || string.IsNullOrEmpty(p.Image)) return false;
            if (!string.IsNullOrEmpty(expectedImage) &&
                !string.Equals(PathNorm.Normalize(p.Image), PathNorm.Normalize(expectedImage), StringComparison.OrdinalIgnoreCase)) return false;
            if (p.CreatedUtc != DateTime.MinValue && eventUtc != default(DateTime) && p.CreatedUtc > eventUtc.AddSeconds(2)) return false;

            s.Image = p.Image;
            s.CommandLine = p.CommandLine;
            if (p.CreatedUtc != DateTime.MinValue) s.CreatedUtc = p.CreatedUtc;
            s.ParentPid = p.ParentPid;
            s.ParentImage = p.ParentImage;
            if (s.UserSid == null) s.UserSid = p.UserSid;

            s.Ancestry.Clear();
            int cur = p.ParentPid;
            DateTime child = p.CreatedUtc;
            for (int depth = 0; depth < 5 && cur > 4; depth++)
            {
                var a = Get(cur);
                if (a == null)
                {
                    s.Ancestry.Add(cur + "|" + (depth == 0 && !string.IsNullOrEmpty(p.ParentImage) ? p.ParentImage : "(not recorded)"));
                    break;
                }
                if (a.CreatedUtc != DateTime.MinValue && child != DateTime.MinValue && a.CreatedUtc > child.AddSeconds(2))
                { s.Ancestry.Add(cur + "|(pid reused)"); break; }
                s.Ancestry.Add(cur + "|" + a.Image);
                if (depth == 0)
                {
                    if (string.IsNullOrEmpty(s.ParentImage)) s.ParentImage = a.Image;
                    s.ParentCommandLine = a.CommandLine;
                }
                if (a.CreatedUtc != DateTime.MinValue) child = a.CreatedUtc;
                cur = a.ParentPid;
            }
            s.Error = "process had exited before the snapshot; details from its process-creation event (4688)";
            return true;
        }

        /// <summary>Adds every running process not already known (start-up; 4688 only covers new ones).</summary>
        public int Seed()
        {
            int n = 0;
            foreach (var e in Proc.ListAll())
            {
                if (e.Pid <= 4 || _map.ContainsKey(e.Pid)) continue;
                var c = Proc.GetCreationUtc(e.Pid);
                Add(new ProcInfo { Pid = e.Pid, ParentPid = e.ParentPid, Image = Proc.GetImagePath(e.Pid) ?? e.Name, CreatedUtc = c ?? DateTime.MinValue, Source = "snapshot" });
                n++;
            }
            return n;
        }

        /// <summary>Marks processes that are gone as exited and drops those exited longer than the retention.</summary>
        public int Prune()
        {
            var live = new HashSet<int>();
            foreach (var e in Proc.ListAll()) live.Add(e.Pid);
            return PruneWith(live, DateTime.UtcNow);
        }

        public int PruneWith(HashSet<int> live, DateTime nowUtc)
        {
            int removed = 0;
            foreach (var kv in _map)
            {
                var p = kv.Value;
                if (!p.ExitedUtc.HasValue && !live.Contains(p.Pid)) p.ExitedUtc = nowUtc;
                if (p.ExitedUtc.HasValue && nowUtc - p.ExitedUtc.Value >= ExitedRetention)
                {
                    ProcInfo dummy;
                    if (_map.TryRemove(kv.Key, out dummy)) { removed++; Interlocked.Increment(ref Removed); }
                }
            }
            return removed;
        }

        void Trim()
        {
            // Over the bound: drop exited entries first, then the oldest, down to 90 %.
            var all = new List<ProcInfo>(_map.Values);
            all.Sort((a, b) =>
            {
                int ea = a.ExitedUtc.HasValue ? 0 : 1, eb = b.ExitedUtc.HasValue ? 0 : 1;
                return ea != eb ? ea.CompareTo(eb) : a.CreatedUtc.CompareTo(b.CreatedUtc);
            });
            int target = MaxEntries * 9 / 10;
            foreach (var p in all)
            {
                if (_map.Count <= target) break;
                ProcInfo dummy;
                if (_map.TryRemove(p.Pid, out dummy)) Interlocked.Increment(ref Removed);
            }
        }

        public ProcInfo[] All() { return new List<ProcInfo>(_map.Values).ToArray(); }
    }

    public sealed class HotEntry
    {
        public string Image;
        public string Sha256;
        public long Size;
        public string CommandLine;
        public bool MatchCommandLine;     // interpreters / system binaries: only this exact command line is a relaunch
        public int ParentPid;
        public DateTime? ParentCreatedUtc;
        public string ParentImage;
        public string IncidentKey;
        public string IncidentId;
        public DateTime AddedUtc;
        public int Relaunches;
    }

    /// <summary>Bounded set of killed images (one entry per image). Thread-safe.</summary>
    public sealed class Hotlist
    {
        readonly object _lock = new object();
        readonly Dictionary<string, HotEntry> _byImage = new Dictionary<string, HotEntry>(StringComparer.OrdinalIgnoreCase);
        public int Max = 64;
        public long MaxHashBytes = 64L * 1024 * 1024;

        public int Count { get { lock (_lock) return _byImage.Count; } }

        public static string NormCmd(string s)
        {
            if (s == null) return "";
            return string.Join(" ", s.Trim().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries));
        }

        public void Add(HotEntry e)
        {
            if (e == null || string.IsNullOrEmpty(e.Image)) return;
            lock (_lock)
            {
                HotEntry old;
                if (_byImage.TryGetValue(e.Image, out old))
                {
                    e.Relaunches = Math.Max(e.Relaunches, old.Relaunches);
                    if (e.Sha256 == null) e.Sha256 = old.Sha256;
                    if (e.IncidentId == null) e.IncidentId = old.IncidentId;
                }
                if (e.AddedUtc == default(DateTime)) e.AddedUtc = DateTime.UtcNow;
                _byImage[e.Image] = e;
                while (_byImage.Count > Max)
                {
                    HotEntry oldest = null;
                    foreach (var v in _byImage.Values) if (oldest == null || v.AddedUtc < oldest.AddedUtc) oldest = v;
                    _byImage.Remove(oldest.Image);
                }
            }
        }

        /// <summary>Exact image match (plus the command line for entries that require it).</summary>
        public HotEntry MatchExact(string image, string commandLine)
        {
            if (string.IsNullOrEmpty(image)) return null;
            lock (_lock)
            {
                HotEntry e;
                if (!_byImage.TryGetValue(image, out e)) return null;
                if (e.MatchCommandLine && !string.Equals(NormCmd(e.CommandLine), NormCmd(commandLine), StringComparison.OrdinalIgnoreCase)) return null;
                return e;
            }
        }

        /// <summary>True if some entry with a known hash has exactly this size (cheap pre-check for renamed copies).</summary>
        public bool SizeCandidate(long size)
        {
            if (size <= 0 || size > MaxHashBytes) return false;
            lock (_lock)
            {
                foreach (var e in _byImage.Values) if (!e.MatchCommandLine && e.Sha256 != null && e.Size == size) return true;
            }
            return false;
        }

        public HotEntry MatchHash(string sha256, long size)
        {
            if (string.IsNullOrEmpty(sha256)) return null;
            lock (_lock)
            {
                foreach (var e in _byImage.Values)
                    if (!e.MatchCommandLine && e.Size == size && string.Equals(e.Sha256, sha256, StringComparison.OrdinalIgnoreCase)) return e;
            }
            return null;
        }

        public void SetHash(string image, string sha256, long size)
        {
            lock (_lock) { HotEntry e; if (_byImage.TryGetValue(image, out e)) { e.Sha256 = sha256; if (size > 0) e.Size = size; } }
        }

        /// <summary>Links entries created by a response (keyed by its incident key) to the report's incident id.</summary>
        public int SetIncidentId(string incidentKey, string incidentId)
        {
            int n = 0;
            lock (_lock) foreach (var e in _byImage.Values) if (e.IncidentKey == incidentKey) { e.IncidentId = incidentId; n++; }
            return n;
        }

        public void CountRelaunch(HotEntry e) { lock (_lock) e.Relaunches++; }

        public HotEntry[] Snapshot() { lock (_lock) return new List<HotEntry>(_byImage.Values).ToArray(); }
        public void Clear() { lock (_lock) _byImage.Clear(); }
        public void Load(HotEntry[] entries) { if (entries == null) return; foreach (var e in entries) Add(e); }

        public static string Sha256Of(string path, long maxBytes)
        {
            var fi = new FileInfo(path);
            if (!fi.Exists || fi.Length > maxBytes) return null;
            using (var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var h = System.Security.Cryptography.SHA256.Create())
                return BitConverter.ToString(h.ComputeHash(s)).Replace("-", "");
        }
    }

    /// <summary>
    /// What the incident reports of the last minutes contain. Filled once before the backlog replay, then used only by
    /// its thread. An event is recognised by record id AND time: the ids start again at 1 when the log is cleared.
    /// </summary>
    public sealed class ReportedReads
    {
        sealed class Record { public string IncidentId; public bool Settled; }
        sealed class Offender { public int Pid; public string Image; public DateTime FromUtc, CountedToUtc, KilledUtc; public string IncidentId; public bool Settled; }
        readonly Dictionary<string, Record> _records = new Dictionary<string, Record>();
        readonly List<Offender> _offenders = new List<Offender>();

        int _ownPid; string _ownImage, _ownSid; DateTime _ownFromUtc;

        public int Count { get { return _records.Count; } }

        /// <summary>
        /// The watcher that ran before this one. Its own reads (the session-copy check hashes the real key_datas) are
        /// in the log too, and the pump knows only the PID of the running watcher.
        /// </summary>
        public void SetPreviousWatcher(int pid, string image, string sid, DateTime startedUtc)
        {
            _ownPid = pid; _ownImage = PathNorm.Normalize(image); _ownSid = sid; _ownFromUtc = startedUtc;
        }

        bool PreviousWatcher(RawEvent e)
        {
            if (_ownPid <= 0) return false;
            // The replay reads the log in order: from here on the PID belongs to another process.
            if (e.EventId == 4688 && e.NewProcessId == _ownPid && e.TimeUtc > _ownFromUtc) { _ownPid = 0; return false; }
            return e.EventId == 4663 && e.ProcessId == _ownPid && e.TimeUtc >= _ownFromUtc
                && !string.IsNullOrEmpty(_ownSid) && string.Equals(e.SubjectSid, _ownSid, StringComparison.OrdinalIgnoreCase)
                && string.Equals(PathNorm.Normalize(e.ProcessName), _ownImage, StringComparison.OrdinalIgnoreCase);
        }

        static string Key(long recordId, DateTime utc) { return recordId + "|" + utc.Ticks; }

        /// <summary>settled: nothing is left to do about the process (killed, gone, low severity, Test mode).</summary>
        public void AddRecord(long recordId, DateTime timeUtc, string incidentId, bool settled)
        {
            if (recordId > 0) _records[Key(recordId, timeUtc)] = new Record { IncidentId = incidentId, Settled = settled };
        }

        /// <summary>
        /// countedToUtc: the report lists only its first events; later reads up to this time are counted in it.
        /// killedUtc: when the process was killed. DateTime.MinValue = does not apply.
        /// </summary>
        public void AddOffender(int pid, string image, DateTime fromUtc, DateTime countedToUtc, DateTime killedUtc, string incidentId, bool settled)
        {
            _offenders.Add(new Offender { Pid = pid, Image = PathNorm.Normalize(image), FromUtc = fromUtc, CountedToUtc = countedToUtc, KilledUtc = killedUtc, IncidentId = incidentId, Settled = settled });
        }

        /// <summary>
        /// True: already reported, nothing to do. False: handle the event; if it belongs to a report, IncidentId is
        /// set, and Live is cleared when the process was killed back then (no second response).
        /// </summary>
        public bool Covers(RawEvent e, bool responding)
        {
            if (PreviousWatcher(e)) return true;
            Record r;
            if (_records.TryGetValue(Key(e.RecordId, e.TimeUtc), out r)) return Done(e, r.IncidentId, r.Settled, responding);
            if (e.EventId != 4663) return false;
            string img = PathNorm.Normalize(e.ProcessName);
            foreach (var o in _offenders)
            {
                if (o.Pid != e.ProcessId || e.TimeUtc < o.FromUtc || !string.Equals(o.Image, img, StringComparison.OrdinalIgnoreCase)) continue;
                if (e.TimeUtc <= o.CountedToUtc) return Done(e, o.IncidentId, o.Settled, responding);
                // Not in the report yet, but read before SpyCut killed the process: it belongs there.
                if (e.TimeUtc <= o.KilledUtc) { e.IncidentId = o.IncidentId; e.Live = false; return false; }
            }
            return false;
        }

        // Reported, but the process was not stopped and the event is recent: the response still gets its chance.
        static bool Done(RawEvent e, string incidentId, bool settled, bool responding)
        {
            if (settled || !e.Live || !responding) return true;
            e.IncidentId = incidentId;
            return false;
        }
    }
}
