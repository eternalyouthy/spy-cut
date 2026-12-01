// StealerTrap.Core - the event pump.
//
// EventLogWatcher raises EventRecordWritten on a .NET thread-pool thread that has no
// PowerShell runspace, so a scriptblock handler would crash Windows PowerShell 5.1. This shim
// handles the callback in C#: copy the few fields we need, Dispose() the record (it holds a
// native handle), run the filter, and enqueue only what matters. The PowerShell main loop
// never wakes up for noise.
//
// Whitelisted path + no fresh signature cache entry (typically an app that just auto-updated):
// the process is SUSPENDED at once (stops exfiltration as well as a kill would), verified on a
// separate thread within a time budget, then resumed (trusted) or reported (untrusted/timeout).
// Suspended PIDs are written to a ledger file so a crashed watcher never leaves an app frozen.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace StealerTrap.Core
{
    public sealed class PumpItem
    {
        public string Type;            // alert | crossapp | verified | verify-failed | error
        public RawEvent Event;
        public Decision Decision;
        public ProcSnapshot Snapshot;
        public bool Held;              // process is still suspended (Armed mode, milestone 3)
        public string Message;
        public DateTime QueuedUtc = DateTime.UtcNow;
    }

    public sealed class Pump : IDisposable
    {
        sealed class VerifyJob { public RawEvent Event; public Decision Decision; public bool Suspended; public DateTime? Created; public ProcSnapshot Snapshot; }

        static readonly EventLogPropertySelector Selector = new EventLogPropertySelector(new[] {
            "Event/EventData/Data[@Name='SubjectUserSid']",
            "Event/EventData/Data[@Name='SubjectUserName']",
            "Event/EventData/Data[@Name='SubjectDomainName']",
            "Event/EventData/Data[@Name='SubjectLogonId']",
            "Event/EventData/Data[@Name='ObjectName']",
            "Event/EventData/Data[@Name='AccessMask']",
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='ProcessName']" });

        public readonly BlockingCollection<PumpItem> Queue = new BlockingCollection<PumpItem>(new ConcurrentQueue<PumpItem>(), 20000);
        readonly BlockingCollection<VerifyJob> _verify = new BlockingCollection<VerifyJob>(2000);
        readonly ConcurrentDictionary<int, VerifyJob> _pending = new ConcurrentDictionary<int, VerifyJob>();
        readonly ConcurrentDictionary<int, ProcSnapshot> _snaps = new ConcurrentDictionary<int, ProcSnapshot>();
        readonly string _ledgerPath;
        readonly string _systemRoot;
        readonly object _ledgerLock = new object();
        readonly Dictionary<int, long> _ledger = new Dictionary<int, long>();
        volatile TargetFilter _filter;
        EventLogWatcher _watcher;
        Thread _verifier;

        public long Received, Dropped, Allowed, Enqueued, Overflow, Errors, Verified, VerifyFailed, Suspends, LastRecordId;
        public DateTime StartedUtc;
        public bool SuspendOnVerify = true;
        public bool HoldOnVerifyFailure = false;     // set by Armed mode once kill exists (milestone 3)
        public int VerifyTimeoutMs = 10000;
        public string LastError;

        public Pump(TargetFilter filter, string ledgerPath, string systemRoot)
        {
            _filter = filter; _ledgerPath = ledgerPath; _systemRoot = systemRoot;
            StartedUtc = DateTime.UtcNow;
        }

        public TargetFilter Filter { get { return _filter; } set { _filter = value; } }
        public int PendingVerifications { get { return _pending.Count; } }

        // ---------------------------------------------------------------- lifecycle
        public void StartVerifier()
        {
            if (_verifier != null) return;
            _verifier = new Thread(VerifyLoop) { IsBackground = true, Name = "StealerTrap.Verify" };
            _verifier.Start();
        }

        public void Start(string xpath, bool readExisting)
        {
            StartedUtc = DateTime.UtcNow;
            StartVerifier();
            var q = new EventLogQuery("Security", PathType.LogName, xpath);
            _watcher = new EventLogWatcher(q, null, readExisting);
            _watcher.EventRecordWritten += OnRecord;
            _watcher.Enabled = true;
        }

        public void Stop()
        {
            try { if (_watcher != null) { _watcher.Enabled = false; _watcher.Dispose(); _watcher = null; } } catch { }
            try { _verify.CompleteAdding(); } catch { }
            foreach (var kv in _pending) if (kv.Value.Suspended) ResumeTracked(kv.Key);
        }

        public void Dispose() { Stop(); }

        // ---------------------------------------------------------------- event intake
        void OnRecord(object sender, EventRecordWrittenEventArgs a)
        {
            if (a.EventException != null)
            {
                Interlocked.Increment(ref Errors); LastError = a.EventException.Message;
                TryEnqueue(new PumpItem { Type = "error", Message = a.EventException.Message });
                return;
            }
            var rec = a.EventRecord as EventLogRecord;
            if (rec == null) return;
            RawEvent e;
            try { e = Parse(rec); }
            catch (Exception ex) { Interlocked.Increment(ref Errors); LastError = ex.Message; return; }
            finally { rec.Dispose(); }
            Process(e);
        }

        static string Str(object o) { return o == null ? null : o.ToString(); }

        public static long ToLong(object o)
        {
            if (o == null) return 0;
            if (o is ulong) return unchecked((long)(ulong)o);
            if (o is long) return (long)o;
            if (o is uint) return (uint)o;
            if (o is int) return (int)o;
            string s = o.ToString().Trim();
            long v;
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
                long.TryParse(s.Substring(2), System.Globalization.NumberStyles.HexNumber, null, out v)) return v;
            return long.TryParse(s, out v) ? v : 0;
        }

        static RawEvent Parse(EventLogRecord rec)
        {
            var e = new RawEvent
            {
                EventId = rec.Id,
                RecordId = rec.RecordId ?? 0,
                TimeUtc = (rec.TimeCreated ?? DateTime.Now).ToUniversalTime()
            };
            IList<object> v = rec.GetPropertyValues(Selector);
            e.SubjectSid = Str(v[0]); e.SubjectUser = Str(v[1]); e.SubjectDomain = Str(v[2]);
            e.LogonId = v[3] is ulong ? "0x" + ((ulong)v[3]).ToString("X") : Str(v[3]);
            e.ObjectName = Str(v[4]); e.AccessMask = ToLong(v[5]); e.ProcessId = (int)ToLong(v[6]); e.ProcessName = Str(v[7]);
            return e;
        }

        /// <summary>Filter one event and act on the verdict. Public so tests can feed synthetic events.</summary>
        public void Process(RawEvent e)
        {
            Interlocked.Increment(ref Received);
            if (e.RecordId > Interlocked.Read(ref LastRecordId)) Interlocked.Exchange(ref LastRecordId, e.RecordId);
            // Events replayed from the backlog (watcher was down) are reported but never acted on.
            e.Live = (DateTime.UtcNow - e.TimeUtc).TotalSeconds < 30;
            Decision d;
            try { d = _filter.Evaluate(e); }
            catch (Exception ex) { Interlocked.Increment(ref Errors); LastError = ex.Message; return; }
            switch (d.Verdict)
            {
                case Verdict.Drop: Interlocked.Increment(ref Dropped); return;
                case Verdict.Allowed: Interlocked.Increment(ref Allowed); return;
                case Verdict.NeedsVerify: StartVerify(e, d); return;
                default: Raise(d.Verdict == Verdict.CrossApp ? "crossapp" : "alert", e, d, null, false, null); return;
            }
        }

        // ---------------------------------------------------------------- suspend -> verify -> resume
        bool SafeToTouch(RawEvent e, out DateTime? created)
        {
            created = null;
            if (e.ProcessId <= 4) return false;
            string img = Proc.GetImagePath(e.ProcessId);
            if (img == null) return false;
            if (!string.Equals(PathNorm.Normalize(img), PathNorm.Normalize(e.ProcessName), StringComparison.OrdinalIgnoreCase)) return false;  // PID reused
            created = Proc.GetCreationUtc(e.ProcessId);
            if (created.HasValue && created.Value > e.TimeUtc.AddSeconds(2)) return false;                                               // PID reused
            return !Proc.IsProtected(e.ProcessId, img, _systemRoot);
        }

        void StartVerify(RawEvent e, Decision d)
        {
            var job = new VerifyJob { Event = e, Decision = d };
            if (!_pending.TryAdd(e.ProcessId, job)) return;     // this process is already being verified
            DateTime? created;
            if (e.Live && SuspendOnVerify && SafeToTouch(e, out created))
            {
                if (Proc.Suspend(e.ProcessId))
                {
                    job.Suspended = true; job.Created = created;
                    Interlocked.Increment(ref Suspends);
                    LedgerAdd(e.ProcessId, created);
                }
            }
            if (e.Live) job.Snapshot = Proc.Snapshot(e.ProcessId);
            if (!_verify.TryAdd(job))
            {
                VerifyJob dummy; _pending.TryRemove(e.ProcessId, out dummy);
                if (job.Suspended) ResumeTracked(e.ProcessId);
                Raise("alert", e, d, job.Snapshot, false, "verification queue full");
            }
        }

        void VerifyLoop()
        {
            foreach (var job in _verify.GetConsumingEnumerable())
            {
                int pid = job.Event.ProcessId;
                try
                {
                    var f = _filter;
                    string img = PathNorm.Normalize(job.Event.ProcessName);
                    var task = Task.Run(() => f.Cache.VerifyAndStore(img));
                    bool done = task.Wait(VerifyTimeoutMs);
                    Decision d2 = done ? f.Evaluate(job.Event) : null;
                    if (d2 != null && (d2.Verdict == Verdict.Allowed || d2.Verdict == Verdict.CrossApp))
                    {
                        Interlocked.Increment(ref Verified);
                        if (job.Suspended) ResumeTracked(pid);
                        Raise("verified", job.Event, d2, null, false, "signature verified, process resumed");
                        if (d2.Verdict == Verdict.CrossApp) Raise("crossapp", job.Event, d2, job.Snapshot, false, null);
                    }
                    else
                    {
                        Interlocked.Increment(ref VerifyFailed);
                        bool hold = HoldOnVerifyFailure && job.Suspended;
                        if (job.Suspended && !hold) ResumeTracked(pid);
                        string why = !done ? "signature check timed out after " + VerifyTimeoutMs + " ms"
                                   : (d2 == null || d2.Verdict == Verdict.NeedsVerify) ? "signature could not be verified (file missing or changed)"
                                   : d2.Reason;
                        Raise("verify-failed", job.Event, d2 ?? job.Decision, job.Snapshot, hold, why);
                    }
                }
                catch (Exception ex)
                {
                    Interlocked.Increment(ref Errors); LastError = ex.Message;
                    if (job.Suspended) ResumeTracked(pid);
                    Raise("error", job.Event, job.Decision, null, false, "verification error: " + ex.Message);
                }
                finally { VerifyJob dummy; _pending.TryRemove(pid, out dummy); }
            }
        }

        /// <summary>Resume a process the pump suspended and drop it from the ledger.</summary>
        public void ResumeTracked(int pid)
        {
            Proc.Resume(pid);
            LedgerRemove(pid);
        }

        // ---------------------------------------------------------------- ledger of suspended processes
        void LedgerAdd(int pid, DateTime? created)
        {
            lock (_ledgerLock) { _ledger[pid] = created.HasValue ? created.Value.Ticks : 0; WriteLedger(); }
        }

        void LedgerRemove(int pid)
        {
            lock (_ledgerLock) { if (_ledger.Remove(pid)) WriteLedger(); }
        }

        void WriteLedger()
        {
            if (string.IsNullOrEmpty(_ledgerPath)) return;
            try
            {
                var lines = new List<string>();
                foreach (var kv in _ledger) lines.Add(kv.Key + "|" + kv.Value);
                File.WriteAllLines(_ledgerPath, lines.ToArray());
            }
            catch (Exception ex) { LastError = "ledger: " + ex.Message; }
        }

        /// <summary>At start-up: resume processes a previous (crashed) watcher left suspended. Returns how many.</summary>
        public int ResumeFromLedger()
        {
            if (string.IsNullOrEmpty(_ledgerPath) || !File.Exists(_ledgerPath)) return 0;
            int n = 0;
            foreach (var line in File.ReadAllLines(_ledgerPath))
            {
                var parts = line.Split('|');
                int pid; long ticks;
                if (parts.Length != 2 || !int.TryParse(parts[0], out pid) || !long.TryParse(parts[1], out ticks)) continue;
                var c = Proc.GetCreationUtc(pid);
                if (c.HasValue && (ticks == 0 || c.Value.Ticks == ticks) && Proc.Resume(pid)) n++;
            }
            try { File.Delete(_ledgerPath); } catch { }
            return n;
        }

        // ---------------------------------------------------------------- output
        ProcSnapshot SnapshotCached(int pid)
        {
            ProcSnapshot s;
            if (_snaps.TryGetValue(pid, out s) && (DateTime.UtcNow - s.TakenUtc).TotalSeconds < 60) return s;
            s = Proc.Snapshot(pid);
            if (_snaps.Count > 500) _snaps.Clear();
            _snaps[pid] = s;
            return s;
        }

        void Raise(string type, RawEvent e, Decision d, ProcSnapshot snap, bool held, string msg)
        {
            if (snap == null && e != null && e.Live && (type == "alert" || type == "crossapp" || type == "verify-failed"))
                snap = SnapshotCached(e.ProcessId);
            TryEnqueue(new PumpItem { Type = type, Event = e, Decision = d, Snapshot = snap, Held = held, Message = msg ?? (d != null ? d.Reason : null) });
        }

        void TryEnqueue(PumpItem item)
        {
            if (Queue.TryAdd(item)) Interlocked.Increment(ref Enqueued);
            else Interlocked.Increment(ref Overflow);
        }
    }

    /// <summary>
    /// Warms the signature cache: watches the install folders of whitelisted apps and verifies new
    /// or changed executables in the background, before the updated app touches its profile.
    /// </summary>
    public sealed class CacheWarmer : IDisposable
    {
        readonly Pump _pump;
        readonly List<FileSystemWatcher> _watchers = new List<FileSystemWatcher>();
        readonly ConcurrentDictionary<string, DateTime> _due = new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        Thread _thread;
        volatile bool _stop;
        public long Warmed, Seen;
        public int DelayMs = 5000;

        public CacheWarmer(Pump pump) { _pump = pump; }

        /// <summary>Deepest wildcard-free folders of the patterns, existing ones only, nested ones removed.</summary>
        public static string[] RootsFromPatterns(IEnumerable<string> patterns)
        {
            var roots = new List<string>();
            foreach (var p in patterns)
            {
                if (string.IsNullOrEmpty(p)) continue;
                var segs = p.Split('\\');
                var keep = new List<string>();
                for (int i = 0; i < segs.Length - 1; i++)
                {
                    if (segs[i].IndexOfAny(new[] { '*', '?' }) >= 0) break;
                    keep.Add(segs[i]);
                }
                if (keep.Count < 2) continue;                       // never watch a whole drive
                string r = string.Join("\\", keep.ToArray());
                if (Directory.Exists(r) && !roots.Exists(x => string.Equals(x, r, StringComparison.OrdinalIgnoreCase))) roots.Add(r);
            }
            roots.Sort(StringComparer.OrdinalIgnoreCase);
            var outList = new List<string>();
            foreach (var r in roots)
                if (!outList.Exists(x => r.StartsWith(x + "\\", StringComparison.OrdinalIgnoreCase))) outList.Add(r);
            return outList.ToArray();
        }

        public void Start(string[] roots)
        {
            foreach (var r in roots)
            {
                try
                {
                    var w = new FileSystemWatcher(r, "*.exe")
                    {
                        IncludeSubdirectories = true,
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                        InternalBufferSize = 65536
                    };
                    w.Created += (s, e) => Touch(e.FullPath);
                    w.Changed += (s, e) => Touch(e.FullPath);
                    w.Renamed += (s, e) => Touch(e.FullPath);
                    w.EnableRaisingEvents = true;
                    _watchers.Add(w);
                }
                catch { }
            }
            _thread = new Thread(Loop) { IsBackground = true, Name = "StealerTrap.Warm" };
            _thread.Start();
        }

        public int WatchCount { get { return _watchers.Count; } }

        public void Touch(string path)
        {
            if (path == null || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return;
            Interlocked.Increment(ref Seen);
            _due[path] = DateTime.UtcNow.AddMilliseconds(DelayMs);    // debounce: wait until the installer is done
        }

        void Loop()
        {
            while (!_stop)
            {
                Thread.Sleep(1000);
                foreach (var kv in _due)
                {
                    if (kv.Value > DateTime.UtcNow) continue;
                    DateTime dummy; _due.TryRemove(kv.Key, out dummy);
                    try
                    {
                        var f = _pump.Filter;
                        if (f.MatchProcess(kv.Key).Length == 0) continue;
                        if (f.Cache.GetFresh(kv.Key) != null) continue;
                        if (f.Cache.VerifyAndStore(kv.Key) != null) Interlocked.Increment(ref Warmed);
                    }
                    catch { }
                }
            }
        }

        public void Dispose()
        {
            _stop = true;
            foreach (var w in _watchers) { try { w.EnableRaisingEvents = false; w.Dispose(); } catch { } }
            _watchers.Clear();
        }
    }
}
