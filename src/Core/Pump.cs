// SpyCut.Core - the event pump.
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

namespace SpyCut.Core
{
    public sealed class PumpItem
    {
        public string Type;            // alert | crossapp | candidate | verified | verify-failed | relaunch | browser-* | error | audit-off | sacl | log-cleared | starved
        public RawEvent Event;
        public Decision Decision;
        public ProcSnapshot Snapshot;
        public bool Held;              // process is still suspended
        public string Message;
        public ResponseResult Response;   // freeze/kill/lockdown result (alerts handled by the responder)
        public string IncidentKey;        // pid|createdTicks|image of the offender, shared by all its items
        public HotEntry Hot;              // relaunch: the hotlist entry that matched
        public int Count = 1;             // candidate: reads this item stands for (repeats are grouped)
        public SigInfo Signature;         // candidate: signer and folder, as checked
        public LagReport Lag;             // starved: how late the events were
        public GuardAttempt Guard;        // lockdown-undo / lockdown-ended: what the lockdown guard saw and did
        public DateTime QueuedUtc = DateTime.UtcNow;
    }

    public sealed partial class Pump : IDisposable
    {
        sealed class VerifyJob { public RawEvent Event; public Decision Decision; public bool Suspended; public DateTime? Created; public ProcSnapshot Snapshot;
                                 public readonly ConcurrentQueue<RawEvent> More = new ConcurrentQueue<RawEvent>(); }     // learning: reads that arrived meanwhile
        sealed class RespondJob { public string Type; public RawEvent Event; public Decision Decision; public bool Suspended; public HotEntry Hot; public string Message; public bool HashCheck; public KeyClaim Claim; public DateTime IdleSinceUtc; }

        static readonly EventLogPropertySelector Selector = new EventLogPropertySelector(new[] {
            "Event/EventData/Data[@Name='SubjectUserSid']",
            "Event/EventData/Data[@Name='SubjectUserName']",
            "Event/EventData/Data[@Name='SubjectDomainName']",
            "Event/EventData/Data[@Name='SubjectLogonId']",
            "Event/EventData/Data[@Name='ObjectName']",
            "Event/EventData/Data[@Name='AccessMask']",
            "Event/EventData/Data[@Name='ProcessId']",
            "Event/EventData/Data[@Name='ProcessName']",
            "Event/EventData/Data[@Name='NewProcessId']",
            "Event/EventData/Data[@Name='NewProcessName']",
            "Event/EventData/Data[@Name='CommandLine']",
            "Event/EventData/Data[@Name='ParentProcessName']",
            "Event/EventData/Data[@Name='ClientProcessId']" });          // 4719, newer Windows only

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
        Thread _responderThread;
        readonly BlockingCollection<RespondJob> _respond = new BlockingCollection<RespondJob>(1000);
        // pid|image -> incident key: later items of an offender (even after it was killed) join its incident
        sealed class KeyClaim
        {
            public string Key; public DateTime Utc; public long CreatedTicks;
            // Until the response is queued, further reads of the process wait here: reported on their own they would
            // say "not stopped" about a program that is being killed at this very moment. Guarded by lock(this claim).
            public bool Done;
            public readonly List<PumpItem> Waiting = new List<PumpItem>();
        }
        const int MaxWaiting = 1000;                // per process; more reads are only counted (Overflow)
        // pid|image -> the offender's incident: later events of the SAME process (same start time) join it and get no
        // second response. A claim expires after 30 min, and a different start time (PID reused) never matches.
        readonly ConcurrentDictionary<string, KeyClaim> _keys = new ConcurrentDictionary<string, KeyClaim>(StringComparer.OrdinalIgnoreCase);
        public const int KeyClaimMinutes = 30;

        /// <summary>Forgets all offender claims (the lockdown ended: a new event is a new incident).</summary>
        public void ClearKeys() { _keys.Clear(); }

        /// <summary>
        /// Claims the response for this process; false if this very process already has one. claim: the new claim, or
        /// the one that is in the way (null if it went away in the meantime).
        /// </summary>
        bool TryClaim(string pk, long createdTicks, out KeyClaim claim)
        {
            var mine = new KeyClaim { Utc = DateTime.UtcNow, CreatedTicks = createdTicks };
            claim = mine;
            if (_keys.TryAdd(pk, mine)) return true;
            KeyClaim old;
            if (!_keys.TryGetValue(pk, out old)) { if (_keys.TryAdd(pk, mine)) return true; _keys.TryGetValue(pk, out claim); return false; }
            bool reused = createdTicks != 0 && old.CreatedTicks != 0 && createdTicks != old.CreatedTicks;
            bool stale = (DateTime.UtcNow - old.Utc).TotalMinutes > KeyClaimMinutes;
            if ((reused || stale) && _keys.TryUpdate(pk, mine, old)) return true;
            claim = old;
            return false;
        }

        /// <summary>Parks a further read while the response of its process is still running; false if there is nothing to wait for.</summary>
        bool Park(KeyClaim claim, PumpItem item)
        {
            if (claim == null) return false;
            lock (claim)
            {
                if (claim.Done) return false;
                if (claim.Waiting.Count < MaxWaiting) claim.Waiting.Add(item); else Interlocked.Increment(ref Overflow);
                return true;
            }
        }

        /// <summary>
        /// The response is queued (or there will be none): the reads that waited follow it, into the same incident.
        /// Call it after the response item was queued, never before.
        /// </summary>
        void Release(KeyClaim claim)
        {
            if (claim == null) return;
            lock (claim)
            {
                claim.Done = true;
                foreach (var w in claim.Waiting) { w.IncidentKey = claim.Key; TryEnqueue(w); }
                claim.Waiting.Clear();
            }
        }

        public long Received, Dropped, Allowed, Enqueued, Overflow, Errors, Verified, VerifyFailed, Suspends, LastRecordId;
        public long Received4663, Received4688, Relaunches, HashChecks;
        public long SelfReads, SessionCopies;
        /// <summary>
        /// Learning mode: an unknown but validly signed reader (no script host) becomes a candidate instead of an
        /// alert. Everything else gets the same response as in Armed mode.
        /// </summary>
        public volatile bool Learning;
        public long Candidates;
        sealed class Seen { public DateTime RaisedUtc; public int Suppressed; }
        readonly Dictionary<string, Seen> _candSeen = new Dictionary<string, Seen>(StringComparer.OrdinalIgnoreCase);
        public int CandidateGroupSeconds = 60;       // one queue item per program and data item in this time; the rest is only counted
        // Audited reads by this very process are ours (the session-copy check hashes the real key_datas): dropped.
        public int SelfPid = System.Diagnostics.Process.GetCurrentProcess().Id;     // tests that use their own process as an offender set -1
        // Telegram started on a copy of the user's session (D52): checked per new process on its own thread.
        public readonly SessionCopyWatch Sessions = new SessionCopyWatch();
        /// <summary>Reads of the self-test's file (its Path is set by the watcher).</summary>
        public readonly CanaryReads Canary = new CanaryReads();
        readonly BlockingCollection<RawEvent> _sessionJobs = new BlockingCollection<RawEvent>(5000);
        Thread _sessionThread;
        public DateTime StartedUtc;
        public bool SuspendOnVerify = true;
        public bool HoldOnVerifyFailure = false;     // Armed mode: a failed verification goes to the responder still suspended
        public bool RespondEnabled = true;           // live alerts go through the responder (freeze/kill in Armed, analysis in Test)
        public int VerifyTimeoutMs = 10000;
        public string LastError;
        /// <summary>How late events arrive (D50).</summary>
        public readonly LagMeter Lag = new LagMeter();
        volatile bool _responding, _answering;       // anything; the read of protected data
        public readonly ProcMap Map = new ProcMap();
        public readonly Hotlist Hot = new Hotlist();
        public readonly Responder Responder;

        public Pump(TargetFilter filter, string ledgerPath, string systemRoot)
        {
            _filter = filter; _ledgerPath = ledgerPath; _systemRoot = systemRoot;
            StartedUtc = DateTime.UtcNow;
            Responder = new Responder(systemRoot, Map, Hot, () => _filter) { Remember = LedgerAdd, Forget = LedgerRemove };
            Sessions.SystemRoot = systemRoot;
            Browsers.SystemRoot = systemRoot;
        }

        public TargetFilter Filter { get { return _filter; } set { _filter = value; } }
        public int PendingVerifications { get { return _pending.Count; } }
        public int PendingResponses { get { return _respond.Count; } }

        // ---------------------------------------------------------------- lifecycle
        public void StartVerifier()
        {
            if (_verifier != null) return;
            _verifier = new Thread(VerifyLoop) { IsBackground = true, Name = "SpyCut.Verify" };
            _verifier.Start();
        }

        public void StartResponder()
        {
            if (_responderThread != null) return;
            _responderThread = new Thread(RespondLoop) { IsBackground = true, Name = "SpyCut.Respond" };
            _responderThread.SetApartmentState(ApartmentState.MTA);
            _responderThread.Start();
        }

        /// <summary>xpath: an XPath for the Security log, or a structured &lt;QueryList&gt; (then the log comes from it).</summary>
        public void Start(string xpath, bool readExisting)
        {
            StartedUtc = DateTime.UtcNow;
            StartVerifier();
            StartResponder();
            bool structured = xpath != null && xpath.TrimStart().StartsWith("<", StringComparison.Ordinal);
            var q = new EventLogQuery(structured ? null : "Security", PathType.LogName, xpath);
            _watcher = new EventLogWatcher(q, null, readExisting);
            _watcher.EventRecordWritten += OnRecord;
            _watcher.Enabled = true;
        }

        /// <summary>
        /// Replaces only the event subscription (verifier and responder keep running), live events only. Used when
        /// the Security log was cleared: a subscription filtered "after record N" would hide every new event.
        /// </summary>
        public void Resubscribe(string xpath)
        {
            try { if (_watcher != null) { _watcher.Enabled = false; _watcher.Dispose(); } } catch { }
            Interlocked.Exchange(ref LastRecordId, 0);
            Interlocked.Exchange(ref SkipLiveUpToRecordId, 0);
            _watcher = Subscribe(xpath);
        }

        /// <summary>
        /// Another query (other programs left out), the log itself is fine. The new subscription runs before the old one
        /// ends: an event in between comes twice, which the incident merges, instead of not at all.
        /// </summary>
        public void ReplaceQuery(string xpath)
        {
            var old = _watcher;
            _watcher = Subscribe(xpath);
            try { if (old != null) { old.Enabled = false; old.Dispose(); } } catch { }
        }

        EventLogWatcher Subscribe(string xpath)
        {
            bool structured = xpath != null && xpath.TrimStart().StartsWith("<", StringComparison.Ordinal);
            var w = new EventLogWatcher(new EventLogQuery(structured ? null : "Security", PathType.LogName, xpath), null, false);
            w.EventRecordWritten += OnRecord;
            w.Enabled = true;
            return w;
        }

        /// <summary>Record id of the newest event in a log, or -1.</summary>
        public static long NewestRecordId(string log)
        {
            var q = new EventLogQuery(log, PathType.LogName) { ReverseDirection = true };
            using (var r = new EventLogReader(q))
            using (var e = r.ReadEvent())
                return e != null && e.RecordId.HasValue ? e.RecordId.Value : -1;
        }

        public void Stop()
        {
            try { if (_watcher != null) { _watcher.Enabled = false; _watcher.Dispose(); _watcher = null; } } catch { }
            StopBrowsers();                                   // before the responder: they hand it work
            try { _verify.CompleteAdding(); } catch { }
            try { _respond.CompleteAdding(); } catch { }
            try { _sessionJobs.CompleteAdding(); } catch { }
            if (_sessionThread != null) _sessionThread.Join(5000);
            if (_responderThread != null) _responderThread.Join(15000);
            foreach (var kv in _pending) if (kv.Value.Suspended) ResumeTracked(kv.Key);
        }

        public void Dispose() { Stop(); }

        // ---------------------------------------------------------------- event intake
        /// <summary>Live events up to this record id are skipped: the backlog reader delivers them (no duplicates).</summary>
        public long SkipLiveUpToRecordId;
        public long BacklogReplayed;
        /// <summary>What was reported before the restart; null = unknown (every replayed event is reported).</summary>
        public ReportedReads Reported;
        public long BacklogKnown;                    // replayed events that a report already contained
        public string BacklogError;

        /// <summary>
        /// Reads the events the watcher missed while it was down, with an ordinary reader (not the subscription:
        /// a live subscription whose query combined a record/age bound with the ProcessName exclusions delivered
        /// no 4663 at all on a real Windows 11). Runs on its own thread; events younger than 30 s are acted on as
        /// live ones, older ones only reported (Process decides by age). What Reported covers is not reported again.
        /// </summary>
        public void ReplayBacklog(string xpath, long upToRecordId)
        {
            var t = new Thread(() =>
            {
                try
                {
                    bool structured = xpath != null && xpath.TrimStart().StartsWith("<", StringComparison.Ordinal);
                    var q = new EventLogQuery(structured ? null : "Security", PathType.LogName, xpath);
                    using (var r = new EventLogReader(q))
                    {
                        EventRecord er;
                        while ((er = r.ReadEvent()) != null)
                        {
                            var rec = er as EventLogRecord;
                            if (rec == null) { er.Dispose(); continue; }
                            RawEvent e;
                            long id = rec.RecordId ?? 0;
                            try { if (upToRecordId > 0 && id > upToRecordId) { continue; } e = Parse(rec); e.ReceivedUtc = DateTime.UtcNow; e.Replayed = true; }
                            catch (Exception ex) { Interlocked.Increment(ref Errors); LastError = ex.Message; continue; }
                            finally { rec.Dispose(); }
                            Process(e);
                            Interlocked.Increment(ref BacklogReplayed);
                        }
                    }
                }
                catch (Exception ex) { BacklogError = ex.Message; Interlocked.Increment(ref Errors); LastError = "backlog: " + ex.Message; }
            }) { IsBackground = true, Name = "SpyCut.Backlog" };
            t.Start();
        }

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
            long skip = Interlocked.Read(ref SkipLiveUpToRecordId);
            if (skip > 0 && (rec.RecordId ?? long.MaxValue) <= skip) { rec.Dispose(); return; }      // the backlog reader has it
            DateTime got = DateTime.UtcNow;
            RawEvent e;
            try { e = Parse(rec); e.ReceivedUtc = got; }
            catch (Exception ex) { Interlocked.Increment(ref Errors); LastError = ex.Message; return; }
            finally { rec.Dispose(); }
            var late = Lag.NoteDelivery(e.TimeUtc, got);
            Process(e);
            if (late != null) Starved(late, false);
        }

        static bool IsRead(RespondJob job) { return job.Type == "alert" || job.Type == "verify-failed"; }

        void Starved(LagReport late, bool reading)
        {
            late.ReadPending = reading || _answering;
            TryEnqueue(new PumpItem { Type = "starved", Lag = late });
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
            if (rec.Id == LogCleared) { ReadLogCleared(rec.ToXml(), e); return e; }
            IList<object> v = rec.GetPropertyValues(Selector);
            e.SubjectSid = Str(v[0]); e.SubjectUser = Str(v[1]); e.SubjectDomain = Str(v[2]);
            e.LogonId = v[3] is ulong ? "0x" + ((ulong)v[3]).ToString("X") : Str(v[3]);
            e.ObjectName = Str(v[4]); e.AccessMask = ToLong(v[5]); e.ProcessId = (int)ToLong(v[6]); e.ProcessName = Str(v[7]);
            e.NewProcessId = (int)ToLong(v[8]); e.NewProcessName = Str(v[9]); e.CommandLine = Str(v[10]); e.ParentProcessName = Str(v[11]);
            if (rec.Id == AuditPolicyChanged) e.ProcessId = (int)ToLong(v[12]);
            return e;
        }

        // ---------------------------------------------------------------- somebody works on what SpyCut needs to see (D63)
        public const int AuditPolicyChanged = 4719, AuditEntryChanged = 4907, LogCleared = 1102;
        /// <summary>Only the watcher repairs and reports these; tests and tools that change the settings themselves do not.</summary>
        public bool WatchTampering;
        /// <summary>The watcher's response thread runs before all normal programs.</summary>
        public bool RaisePriority;
        public long TamperEvents, AuditRepairs;
        public static readonly Guid FileSystemAudit = new Guid("0CCE921D-69AE-11D9-BED3-505054503030");
        public static readonly Guid ProcessCreationAudit = new Guid("0CCE922B-69AE-11D9-BED3-505054503030");
        public Func<Guid, int> QueryAudit = AuditPolicy.Query;                   // replaceable for tests
        public Func<Guid, int, int> SetAudit = AuditPolicy.Set;
        readonly HashSet<string> _saclPending = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        /// <summary>1102 keeps its fields in UserData, where the selector does not reach.</summary>
        public static void ReadLogCleared(string xml, RawEvent e)
        {
            Func<string, string> get = n => { var m = System.Text.RegularExpressions.Regex.Match(xml ?? "", "<" + n + ">([^<]*)</" + n + ">"); return m.Success ? System.Net.WebUtility.HtmlDecode(m.Groups[1].Value) : null; };
            e.SubjectSid = get("SubjectUserSid"); e.SubjectUser = get("SubjectUserName"); e.SubjectDomain = get("SubjectDomainName"); e.LogonId = get("SubjectLogonId");
            e.ProcessId = (int)ToLong(get("ClientProcessId"));
        }

        /// <summary>The auditing SpyCut depends on is off: on again. Returns what was off; an entry ending in "!" could not be repaired.</summary>
        string[] RepairAudit()
        {
            var l = new List<string>();
            foreach (var kv in new[] { new KeyValuePair<string, Guid>("FileSystem", FileSystemAudit), new KeyValuePair<string, Guid>("ProcessCreation", ProcessCreationAudit) })
            {
                int v = QueryAudit(kv.Value);
                if (v < 0 || (v & 1) != 0) continue;
                l.Add(kv.Key + (SetAudit(kv.Value, v | 1) == 0 ? "" : "!"));
            }
            return l.ToArray();
        }

        /// <summary>
        /// What counts is the result, not who did it: a change that leaves the auditing on (install, watchdog, our own
        /// repair) raises nothing, so no process has to be trusted. The audit policy is repaired right here; a lost audit
        /// entry of a file by the main loop, which knows the settings.
        /// </summary>
        void Tampering(RawEvent e)
        {
            if (!WatchTampering || e.Replayed) return;
            Interlocked.Increment(ref TamperEvents);
            if (e.ProcessId > 4 && string.IsNullOrEmpty(e.ProcessName)) { var p = Map.Get(e.ProcessId); if (p != null) e.ProcessName = p.Image; }
            if (e.EventId == LogCleared) { TryEnqueue(new PumpItem { Type = "log-cleared", Event = e }); return; }
            if (e.EventId == AuditPolicyChanged)
            {
                string[] off;
                try { off = RepairAudit(); }
                catch (Exception ex) { Interlocked.Increment(ref Errors); LastError = "audit policy: " + ex.Message; return; }
                if (off.Length == 0) return;
                Interlocked.Increment(ref AuditRepairs);
                TryEnqueue(new PumpItem { Type = "audit-off", Event = e, Message = string.Join(",", off) });
                return;
            }
            if (e.ProcessId == SelfPid || string.IsNullOrEmpty(e.ObjectName)) return;
            string o = PathNorm.Normalize(e.ObjectName);
            if (!_filter.IsArmedObject(o)) return;                  // files inside a watched folder inherit from it: the folder's own event counts
            lock (_saclPending) if (!_saclPending.Add(o)) return;    // already waiting to be looked at
            e.ObjectName = o;
            if (!TryEnqueue(new PumpItem { Type = "sacl", Event = e })) SaclTaken(o);
        }

        /// <summary>The main loop looks at this object now; a change from here on is a new one.</summary>
        public void SaclTaken(string path) { lock (_saclPending) _saclPending.Remove(path); }

        /// <summary>Filter one event and act on the verdict. Public so tests can feed synthetic events.</summary>
        public void Process(RawEvent e)
        {
            Interlocked.Increment(ref Received);
            if (e.RecordId > Interlocked.Read(ref LastRecordId)) Interlocked.Exchange(ref LastRecordId, e.RecordId);
            // Events replayed from the backlog (watcher was down) are reported but never acted on.
            e.Live = (DateTime.UtcNow - e.TimeUtc).TotalSeconds < 30;
            var reported = Reported;
            if (e.Replayed && reported != null && reported.Covers(e, RespondEnabled && Responder.Armed))
            {
                Interlocked.Increment(ref BacklogKnown);
                if (e.EventId != 4688) return;
                e.Live = false;                      // still needed for the PID map, but no second relaunch or session-copy alert
            }
            if (e.EventId == 4688) { ProcessCreated(e); return; }
            if (e.EventId == AuditPolicyChanged || e.EventId == AuditEntryChanged || e.EventId == LogCleared) { Tampering(e); return; }
            if (Canary.Note(e)) return;              // our own test file (D62)
            if (e.ProcessId == SelfPid) { Interlocked.Increment(ref SelfReads); return; }
            Interlocked.Increment(ref Received4663);
            Decision d;
            try { d = _filter.Evaluate(e); }
            catch (Exception ex) { Interlocked.Increment(ref Errors); LastError = ex.Message; return; }
            switch (d.Verdict)
            {
                case Verdict.Drop: Interlocked.Increment(ref Dropped); return;
                case Verdict.Allowed: Interlocked.Increment(ref Allowed); return;
                case Verdict.NeedsVerify: StartVerify(e, d); return;
                case Verdict.CrossApp: Raise("crossapp", e, d, null, false, null); return;
                default:
                    if (Learning && d.Learnable) Learn(e, d);
                    else Alert("alert", e, d, false, null);
                    return;
            }
        }

        // ---------------------------------------------------------------- learning mode
        /// <summary>Why this reader is no candidate; null = it is one. Looks the version resource up once per file version.</summary>
        static string LearnVeto(string image, SigInfo sig, Decision d)
        {
            if (sig != null && sig.OriginalName == null)
            {
                sig.OriginalName = Policy.OriginalNameOf(image) ?? "";
            }
            string veto = Policy.LearnVeto(image, sig, sig != null ? sig.OriginalName : null);
            // Programs create and delete files in their data folder all day, so a file that is gone proves nothing. But it may have
            // been a renamed store: only an installed program gets the benefit of the doubt.
            if (veto == null && d.Gone && sig.UserWritable) return "and the program is in a folder where every program can write";
            return veto;
        }

        void Learn(RawEvent e, Decision d)
        {
            if (Policy.RunsAnything(d.Image, null)) { Alert("alert", e, d, false, null); return; }     // no signature can help: no delay
            SigInfo sig = _filter.Cache.GetFresh(d.Image);
            if (sig == null)
            {
                VerifyJob running;
                if (_pending.TryGetValue(e.ProcessId, out running)) { if (running.More.Count < 50) running.More.Enqueue(e); return; }
                StartVerify(e, d);       // suspended until the signature is known
                return;
            }
            string veto = LearnVeto(d.Image, sig, d);
            if (veto == null) Candidate(e, d, sig);
            else Alert("alert", e, d, false, d.Reason + " (" + veto + ")");
        }

        void Candidate(RawEvent e, Decision d, SigInfo sig)
        {
            Interlocked.Increment(ref Candidates);
            int count = 1;
            string k = d.Image + "|" + d.Target.AppKey + "|" + d.Target.Items + (d.Gone ? "|gone" : "");
            lock (_candSeen)
            {
                Seen s;
                if (_candSeen.TryGetValue(k, out s))
                {
                    if ((DateTime.UtcNow - s.RaisedUtc).TotalSeconds < CandidateGroupSeconds) { s.Suppressed++; return; }
                    count += s.Suppressed;
                }
                else if (_candSeen.Count > 2000) _candSeen.Clear();
                _candSeen[k] = new Seen { RaisedUtc = DateTime.UtcNow };
            }
            TryEnqueue(new PumpItem { Type = "candidate", Event = e, Decision = d, Signature = sig, Count = count, Snapshot = e.Live ? SnapshotCached(e) : null, Message = d.Reason });
        }

        // ---------------------------------------------------------------- 4688: PID map + relaunch hotlist
        void ProcessCreated(RawEvent e)
        {
            Interlocked.Increment(ref Received4688);
            if (e.NewProcessId <= 4) return;
            string img = PathNorm.Normalize(e.NewProcessName);
            Map.Add(new ProcInfo
            {
                Pid = e.NewProcessId, ParentPid = e.ProcessId, Image = img, ParentImage = PathNorm.Normalize(e.ParentProcessName),
                CommandLine = e.CommandLine, CreatedUtc = e.TimeUtc, Source = "event", UserSid = e.SubjectSid, LogonId = e.LogonId
            });
            if (e.Live && Sessions.Count > 0)
            {
                EnsureSessionThread();
                if (!_sessionJobs.TryAdd(e)) { Interlocked.Increment(ref Overflow); LastError = "session-copy queue full"; }
            }
            if (e.Live && (Browsers.IsBrowserName(img) || Browsers.MayBeRenamed(e.ProcessId, e.CommandLine))) QueueBrowser(e);
            if (!e.Live || Hot.Count == 0) return;
            var hit = Hot.MatchExact(img, e.CommandLine);
            if (hit != null) { QueueRelaunch(e, hit, false); return; }
            // Renamed copy? Same size as a hotlisted image, not a whitelisted app: hash it on the responder thread.
            try
            {
                var fi = AnyFile.Facts(img);
                if (fi.Exists && Hot.SizeCandidate(fi.Length) && _filter.MatchProcess(img).Length == 0) QueueRelaunch(e, null, true);
            }
            catch { }
        }

        void EnsureSessionThread()
        {
            if (_sessionThread != null) return;
            lock (_sessionJobs)
            {
                if (_sessionThread != null) return;
                _sessionThread = new Thread(SessionLoop) { IsBackground = true, Name = "SpyCut.Sessions" };
                _sessionThread.Start();
            }
        }

        void SessionLoop()
        {
            foreach (var e in _sessionJobs.GetConsumingEnumerable())
            {
                try
                {
                    var hit = Sessions.Check(e.NewProcessName, e.CommandLine, e.NewProcessId);
                    if (hit == null) continue;
                    Interlocked.Increment(ref SessionCopies);
                    var d = new Decision
                    {
                        Verdict = Verdict.Alert, ObjectName = hit.CopyRoot, Image = PathNorm.Normalize(e.NewProcessName),
                        Reason = "started on a copy of " + hit.AppName + "'s session (" + hit.How + "): " + hit.CopyRoot + " holds the same key_datas as " + hit.RealRoot,
                        Target = new TargetHit { Path = hit.KeyFile, Kind = "dir", AppName = hit.AppName, Items = "copy of tdata at " + hit.CopyRoot }
                    };
                    if (RespondEnabled)
                    {
                        if (AddResponse(new RespondJob { Type = "session-copy", Event = e, Decision = d, Message = d.Reason })) continue;
                        LastError = "response queue full (session-copy)";
                    }
                    TryEnqueue(new PumpItem { Type = "session-copy", Event = e, Decision = d, Message = d.Reason });
                }
                catch (Exception ex) { Interlocked.Increment(ref Errors); LastError = "session-copy check: " + ex.Message; }
            }
        }

        void QueueRelaunch(RawEvent e, HotEntry hit, bool hashCheck)
        {
            var job = new RespondJob { Type = "relaunch", Event = e, Hot = hit, HashCheck = hashCheck };
            if (!AddResponse(job)) { Interlocked.Increment(ref Overflow); LastError = "response queue full (relaunch)"; }
        }

        /// <summary>A live alert goes to the responder (once per offender); everything else is reported directly.</summary>
        void Alert(string type, RawEvent e, Decision d, bool suspended, string msg)
        {
            string pk = e.ProcessId + "|" + e.ProcessName;
            DateTime? created = e.Live && RespondEnabled ? Proc.GetCreationUtc(e.ProcessId) : null;
            KeyClaim claim = null, failed = null;
            if (e.Live && RespondEnabled)
            {
                if (TryClaim(pk, created.HasValue ? created.Value.Ticks : 0, out claim))
                {
                    // claimed; the incident key is filled in by the responder
                    if (AddResponse(new RespondJob { Type = type, Event = e, Decision = d, Suspended = suspended, Message = msg, Claim = claim })) return;
                    KeyClaim dummy; _keys.TryRemove(pk, out dummy);
                    msg = (msg == null ? "" : msg + "; ") + "response queue full";
                    failed = claim; claim = null;
                }
            }
            if (suspended) ResumeTracked(e.ProcessId);       // never leave a process frozen without a responder
            if (Park(claim, new PumpItem { Type = type, Event = e, Decision = d, Message = msg ?? (d != null ? d.Reason : null) })) return;
            Raise(type, e, d, null, false, msg);
            Release(failed);
        }

        bool AddResponse(RespondJob job)
        {
            // Only a wait for an idle responder says something about the PC; behind another response it is normal.
            if (!_responding && _respond.Count == 0) job.IdleSinceUtc = DateTime.UtcNow;
            return _respond.TryAdd(job);
        }

        void RespondLoop()
        {
            if (RaisePriority) OwnPriority.RaiseThisThread();
            foreach (var job in _respond.GetConsumingEnumerable())
            {
                _responding = true; _answering = IsRead(job);
                LagReport late = null;
                if (job.IdleSinceUtc != default(DateTime)) { var now = DateTime.UtcNow; late = Lag.NoteQueue((now - job.IdleSinceUtc).TotalMilliseconds, now); }
                try
                {
                    var e = job.Event;
                    if (job.Type == "session-copy")
                    {
                        // The new process is the offender. It is often the user's own, signed Telegram.exe started with
                        // -workdir: a later relaunch matches only this exact command line, never the program itself.
                        string img = PathNorm.Normalize(e.NewProcessName);
                        var rs = Responder.Respond("session-copy", e.NewProcessId, img, e.TimeUtc, false, true);
                        StampDelivery(rs, e);
                        TryEnqueue(new PumpItem { Type = "session-copy", Event = e, Decision = job.Decision, Snapshot = rs.Offender, Response = rs, IncidentKey = rs.Key, Message = job.Message });
                        continue;
                    }
                    if (job.Type == "relaunch")
                    {
                        HotEntry hit = job.Hot;
                        string img = PathNorm.Normalize(e.NewProcessName);
                        if (job.HashCheck)
                        {
                            Interlocked.Increment(ref HashChecks);
                            if (Acl.IsUserWritable(img))
                            {
                                long size = AnyFile.Facts(img).Length;
                                hit = Hot.MatchHash(Hotlist.Sha256Of(img, Hot.MaxHashBytes), size);
                            }
                            if (hit == null) continue;
                        }
                        Interlocked.Increment(ref Relaunches);
                        Hot.CountRelaunch(hit);
                        var rr = Responder.Respond("relaunch", e.NewProcessId, img, e.TimeUtc, false);
                        StampDelivery(rr, e);
                        if (string.IsNullOrEmpty(rr.CreatorImage)) { rr.CreatorPid = e.ProcessId; rr.CreatorImage = PathNorm.Normalize(e.ParentProcessName); rr.Mechanism = Policy.Mechanism(rr.CreatorImage); }
                        TryEnqueue(new PumpItem { Type = "relaunch", Event = e, Snapshot = rr.Offender, Response = rr, Hot = hit, IncidentKey = hit.IncidentKey,
                                                  Message = (hit.Image.Equals(img, StringComparison.OrdinalIgnoreCase) ? "relaunch of " : "renamed copy (same SHA-256) of ") + hit.Image + ": " + rr.Mechanism });
                        continue;
                    }
                    // The user's own browser, started by somebody else: only this command line is a relaunch, never the browser itself.
                    bool own = job.Decision != null && job.Decision.Browser != null && job.Decision.Browser.SubjectIsBrowser;
                    var r = Responder.Respond(job.Type, e.ProcessId, e.ProcessName, e.TimeUtc, job.Suspended, own);
                    StampDelivery(r, e);
                    KeyClaim c = job.Claim;
                    if (c != null) { c.Key = r.Key; c.Utc = DateTime.UtcNow; if (c.CreatedTicks == 0 && r.Offender != null && r.Offender.CreatedUtc != default(DateTime)) c.CreatedTicks = r.Offender.CreatedUtc.Ticks; }
                    if (job.Suspended)
                    {
                        // Not armed (any more: the mode can change while the signature is being checked) means that nothing was
                        // stopped, so it must run again. Armed and not killed: it stays suspended, the ledger resumes it on restart.
                        if (r.Killed || r.OffenderGone) LedgerRemove(e.ProcessId);
                        else if (!r.Armed) ResumeTracked(e.ProcessId);
                    }
                    TryEnqueue(new PumpItem { Type = job.Type, Event = e, Decision = job.Decision, Snapshot = r.Offender, Response = r, IncidentKey = r.Key,
                                              Message = job.Message ?? (job.Decision != null ? job.Decision.Reason : null) });
                }
                catch (Exception ex)
                {
                    Interlocked.Increment(ref Errors); LastError = "responder: " + ex.Message;
                    TryEnqueue(new PumpItem { Type = "error", Event = job.Event, Decision = job.Decision, Message = "response failed: " + ex.Message });
                }
                finally { Release(job.Claim); _responding = _answering = false; }
                if (late != null) Starved(late, IsRead(job));
                PruneKeys();
            }
        }

        static void StampDelivery(ResponseResult r, RawEvent e)
        {
            if (e.ReceivedUtc == default(DateTime)) return;      // synthetic event (tests)
            r.EventToReceiveMs = (e.ReceivedUtc - e.TimeUtc).TotalMilliseconds;
            r.ReceiveToStartMs = (r.StartUtc - e.ReceivedUtc).TotalMilliseconds;
        }

        void PruneKeys()
        {
            if (_keys.Count < 200) return;
            foreach (var kv in _keys) if ((DateTime.UtcNow - kv.Value.Utc).TotalMinutes > KeyClaimMinutes) { KeyClaim d; _keys.TryRemove(kv.Key, out d); }
        }

        /// <summary>The incident key the responder assigned to this offender, if any.</summary>
        public string KeyFor(int pid, string processName)
        {
            KeyClaim v;
            return _keys.TryGetValue(pid + "|" + processName, out v) && v != null ? v.Key : null;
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
            if (e.Live) { job.Snapshot = Proc.Snapshot(e.ProcessId); Map.FillSnapshot(job.Snapshot, e.ProcessName, e.TimeUtc); }
            if (!_verify.TryAdd(job))
            {
                VerifyJob dummy; _pending.TryRemove(e.ProcessId, out dummy);
                if (job.Suspended) ResumeTracked(e.ProcessId);
                Alert("alert", e, d, false, "verification queue full");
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
                    SigInfo ls = d2 != null && Learning && d2.Learnable ? f.Cache.GetFresh(img) : null;
                    // Drop: a trusted program and a file of its own that does not matter (D77). The look into the file is not repeated,
                    // so exchanging the file meanwhile does not lead here.
                    if (d2 != null && (d2.Verdict == Verdict.Allowed || d2.Verdict == Verdict.CrossApp || d2.Verdict == Verdict.Drop))
                    {
                        Interlocked.Increment(ref Verified);
                        if (job.Suspended) ResumeTracked(pid);
                        Raise("verified", job.Event, d2, null, false, "signature verified, process resumed");
                        if (d2.Verdict == Verdict.CrossApp) Raise("crossapp", job.Event, d2, job.Snapshot, false, null);
                    }
                    else if (ls != null)
                    {
                        // Learning mode, unknown program, signature now known: a candidate goes on, anything else is
                        // handed to the responder still suspended.
                        string veto = LearnVeto(img, ls, d2);
                        if (veto == null)
                        {
                            Interlocked.Increment(ref Verified);
                            if (job.Suspended) ResumeTracked(pid);
                            Candidate(job.Event, d2, ls);
                        }
                        else
                        {
                            bool hold = HoldOnVerifyFailure && job.Suspended;
                            if (job.Suspended && !hold) ResumeTracked(pid);
                            Alert("alert", job.Event, d2, hold, d2.Reason + " (" + veto + ")");
                        }
                    }
                    else
                    {
                        Interlocked.Increment(ref VerifyFailed);
                        bool hold = HoldOnVerifyFailure && job.Suspended;
                        if (job.Suspended && !hold) ResumeTracked(pid);
                        string why = !done ? "signature check timed out after " + VerifyTimeoutMs + " ms"
                                   : (d2 == null || d2.Verdict == Verdict.NeedsVerify || (Learning && d2.Learnable)) ? "signature could not be verified (file missing or changed)"
                                   : d2.Reason;
                        if (job.Event.Live) Alert("verify-failed", job.Event, d2 ?? job.Decision, hold, why);
                        else Raise("verify-failed", job.Event, d2 ?? job.Decision, job.Snapshot, false, why);
                    }
                }
                catch (Exception ex)
                {
                    Interlocked.Increment(ref Errors); LastError = ex.Message;
                    if (job.Suspended) ResumeTracked(pid);
                    Raise("error", job.Event, job.Decision, null, false, "verification error: " + ex.Message);
                }
                finally
                {
                    VerifyJob dummy; _pending.TryRemove(pid, out dummy);
                    RawEvent more;
                    while (job.More.TryDequeue(out more)) { try { Process(more); } catch (Exception ex) { Interlocked.Increment(ref Errors); LastError = ex.Message; } }
                }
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

        /// <summary>The responder froze these. Returns the ones that were not on the list yet (those are its to take off again).</summary>
        List<int> LedgerAdd(List<Held> frozen)
        {
            var added = new List<int>();
            lock (_ledgerLock)
            {
                foreach (var h in frozen)
                    if (!_ledger.ContainsKey(h.Pid)) { _ledger[h.Pid] = h.CreatedUtc.HasValue ? h.CreatedUtc.Value.Ticks : 0; added.Add(h.Pid); }
                if (added.Count > 0) WriteLedger();
            }
            return added;
        }

        void LedgerRemove(List<int> pids)
        {
            lock (_ledgerLock)
            {
                bool any = false;
                foreach (int pid in pids) any |= _ledger.Remove(pid);
                if (any) WriteLedger();
            }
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
        ProcSnapshot SnapshotCached(RawEvent e)
        {
            int pid = e.ProcessId;
            ProcSnapshot s;
            if (_snaps.TryGetValue(pid, out s) && (DateTime.UtcNow - s.TakenUtc).TotalSeconds < 60 && IsOf(s, e)) return s;
            s = Proc.Snapshot(pid);
            Map.FillSnapshot(s, e.ProcessName, e.TimeUtc);      // already exited: what its 4688 recorded
            if (_snaps.Count > 500) _snaps.Clear();
            _snaps[pid] = s;
            return s;
        }

        /// <summary>Is this a picture of the process the event is about, or of an earlier one with the same ID?</summary>
        static bool IsOf(ProcSnapshot s, RawEvent e)
        {
            if (!string.Equals(PathNorm.Normalize(s.Image), PathNorm.Normalize(e.ProcessName), StringComparison.OrdinalIgnoreCase)) return false;
            var now = Proc.GetCreationUtc(e.ProcessId);
            return !now.HasValue || s.CreatedUtc == default(DateTime) || now.Value == s.CreatedUtc;
        }

        void Raise(string type, RawEvent e, Decision d, ProcSnapshot snap, bool held, string msg)
        {
            string key = e != null ? KeyFor(e.ProcessId, e.ProcessName) : null;
            if (snap == null && key == null && e != null && e.Live && (type == "alert" || type == "crossapp" || type == "verify-failed" || (d != null && d.Browser != null)))
                snap = SnapshotCached(e);
            TryEnqueue(new PumpItem { Type = type, Event = e, Decision = d, Snapshot = snap, Held = held, IncidentKey = key, Message = msg ?? (d != null ? d.Reason : null) });
        }

        bool TryEnqueue(PumpItem item)
        {
            bool ok = Queue.TryAdd(item);
            if (ok) Interlocked.Increment(ref Enqueued); else Interlocked.Increment(ref Overflow);
            return ok;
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
            _thread = new Thread(Loop) { IsBackground = true, Name = "SpyCut.Warm" };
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
