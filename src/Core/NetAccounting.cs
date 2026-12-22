// SpyCut.Core - network accounting: "did anything leak?" (D47, D61).
//
// NetRing        who sent how many bytes where, for the last 60 s, plus the DNS names each process asked for.
//                In memory only, bounded, metadata only: the events carry sizes and addresses, never content.
// NetTrace       our own real-time ETW session: Microsoft-Windows-Kernel-Network (sends), DNS-Client (names).
// NetAccounting  ties both together for the watcher and answers one question per incident: what did the
//                offender's process tree send before the read, until the kill, until the network block?
//
// Buckets are 10 ms wide, not a second: a stealer is killed some 50 ms after its read, so a one-second bucket
// could not tell a check-in before the read from an upload after it.
//
// Every field of these events is untrusted. Any program may write events in the name of a provider, so a stealer
// can add false traffic or names (or flood the session, which shows as lost events). It cannot remove what the
// kernel reported. Detection and response never depend on anything in this file.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace SpyCut.Core
{
    // ==================================================================== results
    public sealed class LeakMember
    {
        public int Pid;
        public string Image;
        public DateTime FromUtc = DateTime.MinValue;     // the process start: earlier traffic of this PID was another process
        public DateTime ToUtc = DateTime.MaxValue;       // the start of the next process with this PID
    }

    public sealed class NetDestination
    {
        public int Pid;
        public string Protocol;           // TCP | UDP
        public string Address;            // null: more endpoints than are kept apart (their bytes still count)
        public int Port;
        public bool Local;                // loopback: never left the PC
        public List<string> Names = new List<string>();
        public long BeforeRead, UntilKill, UntilBlock, Later;
        public long AfterRead { get { return UntilKill + UntilBlock + Later; } }
    }

    public sealed class NetSender
    {
        public int Pid;
        public string Image;
        public long Bytes;                // sent after the read, this PC itself not counted
        public string TopDestination;
    }

    public sealed class LeakResult
    {
        public bool Available;
        public string Reason;             // why not available, or why the numbers may be incomplete
        public DateTime ReadUtc, FromUtc, UntilUtc;
        public DateTime? KillUtc, BlockUtc;
        public long BeforeRead, UntilKill, UntilBlock, Later, LocalBytes;
        public long AfterRead { get { return UntilKill + UntilBlock + Later; } }
        public long EventsLost;
        public string Verdict;            // none | possible | likely | unclear | unavailable
        public List<NetDestination> Destinations = new List<NetDestination>();
        public List<string> Names = new List<string>();       // every name the tree asked for, also without a connection
        public List<NetSender> Others = new List<NetSender>();
    }

    public static class LeakPolicy
    {
        /// <summary>Less than this after the read may be no more than the set-up of an encrypted connection.</summary>
        public const long SmallBytes = 4096;

        /// <summary>
        /// The conclusion from the numbers. complete = the accounting covered the whole time since the read and lost
        /// nothing; "none" is only ever said then. shared = a Windows process that sends for many programs.
        /// </summary>
        public static string Verdict(long afterRead, bool complete, bool shared)
        {
            if (shared) return "unclear";
            if (afterRead >= SmallBytes) return "likely";
            if (afterRead > 0) return "possible";
            return complete ? "none" : "unclear";
        }
    }

    // ==================================================================== ring
    public struct FlowKey : IEquatable<FlowKey>
    {
        public int Pid; public byte Proto; public bool V6; public ulong Hi, Lo; public int Port;

        public bool Equals(FlowKey o) { return Pid == o.Pid && Port == o.Port && Lo == o.Lo && Hi == o.Hi && Proto == o.Proto && V6 == o.V6; }
        public override bool Equals(object o) { return o is FlowKey && Equals((FlowKey)o); }
        public override int GetHashCode() { unchecked { return ((Pid * 397) ^ Port) * 397 ^ Lo.GetHashCode() ^ (Hi.GetHashCode() * 31) ^ Proto; } }

        public bool Collected { get { return Proto == 0; } }           // the "all further endpoints" flow of a process

        public IPAddress Address
        {
            get
            {
                var b = new byte[V6 ? 16 : 4];
                if (V6) for (int i = 0; i < 8; i++) { b[i] = (byte)(Hi >> (56 - 8 * i)); b[8 + i] = (byte)(Lo >> (56 - 8 * i)); }
                else for (int i = 0; i < 4; i++) b[i] = (byte)(Lo >> (24 - 8 * i));
                var a = new IPAddress(b);
                return a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;
            }
        }

        public static FlowKey From(int pid, bool udp, IPAddress address, int port)
        {
            var b = address.GetAddressBytes();
            var k = new FlowKey { Pid = pid, Proto = udp ? (byte)17 : (byte)6, Port = port, V6 = b.Length == 16 };
            if (k.V6) for (int i = 0; i < 8; i++) { k.Hi = k.Hi << 8 | b[i]; k.Lo = k.Lo << 8 | b[8 + i]; }
            else for (int i = 0; i < 4; i++) k.Lo = k.Lo << 8 | b[i];
            return k;
        }
    }

    public sealed class NetRing
    {
        struct Bucket { public long First, Last, Bytes; }        // UTC ticks of the first and the last send in it
        sealed class Flow { public FlowKey Key; public readonly LinkedList<Bucket> Buckets = new LinkedList<Bucket>(); }
        sealed class DnsEntry { public string Name; public IPAddress[] Addresses; public long Ticks; }

        readonly object _lock = new object();
        readonly Dictionary<FlowKey, Flow> _flows = new Dictionary<FlowKey, Flow>();
        readonly Dictionary<int, int> _perPid = new Dictionary<int, int>();
        readonly Dictionary<int, List<DnsEntry>> _dns = new Dictionary<int, List<DnsEntry>>();
        int _buckets, _dnsCount;
        long _holdFrom = long.MaxValue, _holdUntil;

        public int WindowSeconds = 60;
        public int BucketMs = 10;
        public int CoarseBucketMs = 1000;          // used while more than MaxBuckets are held
        public int MaxBuckets = 200000;            // about 15 MB
        public int MaxFlows = 8000;
        public int MaxFlowsPerPid = 256;
        public int DnsMinutes = 10;                // a connection opened minutes ago still gets its name
        public int MaxDnsPerPid = 32;
        public int MaxDns = 4000;
        public int HoldSeconds = 120;
        public long Dropped;                       // sends not kept because even the collecting flows were full

        public int FlowCount { get { lock (_lock) return _flows.Count; } }
        public int BucketCount { get { lock (_lock) return _buckets; } }
        public int DnsCount { get { lock (_lock) return _dnsCount; } }

        /// <summary>
        /// An incident at this time is being handled: what the ring holds from the 60 s before it is kept until the
        /// report has read it (HoldSeconds at most).
        /// </summary>
        public void Hold(DateTime eventUtc)
        {
            lock (_lock)
            {
                long now = DateTime.UtcNow.Ticks;
                if (now > _holdUntil) _holdFrom = long.MaxValue;
                _holdFrom = Math.Min(_holdFrom, eventUtc.Ticks);
                _holdUntil = now + HoldSeconds * TimeSpan.TicksPerSecond;
            }
        }

        public void AddSend(FlowKey key, long bytes, DateTime utc)
        {
            if (bytes <= 0) return;
            long t = utc.Ticks;
            lock (_lock)
            {
                Flow f;
                if (!_flows.TryGetValue(key, out f))
                {
                    int n; _perPid.TryGetValue(key.Pid, out n);
                    if (n >= MaxFlowsPerPid || _flows.Count >= MaxFlows)
                    {
                        // The endpoints are no longer kept apart, but the bytes still count for the process.
                        key = new FlowKey { Pid = key.Pid };
                        if (!_flows.TryGetValue(key, out f) && _flows.Count >= MaxFlows * 2) { Dropped++; return; }
                    }
                    if (f == null)
                    {
                        _flows[key] = f = new Flow { Key = key };
                        _perPid[key.Pid] = n + 1;
                    }
                }
                long width = (_buckets >= MaxBuckets ? CoarseBucketMs : BucketMs) * TimeSpan.TicksPerMillisecond;
                var last = f.Buckets.Last;
                // Events of different processors may arrive slightly out of order: they join the last bucket too.
                if (last != null && t < last.Value.First + width && t > last.Value.First - width)
                {
                    var b = last.Value;
                    b.Bytes += bytes; b.First = Math.Min(b.First, t); b.Last = Math.Max(b.Last, t);
                    last.Value = b;
                    return;
                }
                f.Buckets.AddLast(new Bucket { First = t, Last = t, Bytes = bytes });
                _buckets++;
            }
        }

        public void AddName(int pid, string name, IPAddress[] addresses, DateTime utc)
        {
            if (string.IsNullOrEmpty(name)) return;
            if (name.Length > 253) name = name.Substring(0, 253);
            lock (_lock)
            {
                List<DnsEntry> l;
                if (!_dns.TryGetValue(pid, out l))
                {
                    if (_dnsCount >= MaxDns) return;
                    _dns[pid] = l = new List<DnsEntry>();
                }
                foreach (var e in l)
                    if (string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase))
                    {
                        e.Ticks = utc.Ticks;
                        if (addresses == null || addresses.Length == 0) return;
                        // A and AAAA answers come separately: keep both.
                        var all = new List<IPAddress>(addresses);
                        if (e.Addresses != null) foreach (var a in e.Addresses) if (all.Count < 32 && !all.Contains(a)) all.Add(a);
                        e.Addresses = all.ToArray();
                        return;
                    }
                if (l.Count >= MaxDnsPerPid) { l.RemoveAt(0); _dnsCount--; }
                l.Add(new DnsEntry { Name = name, Addresses = addresses, Ticks = utc.Ticks });
                _dnsCount++;
            }
        }

        /// <summary>Did this process send anything since then? (self-test)</summary>
        public bool HasSend(int pid, DateTime sinceUtc)
        {
            long since = sinceUtc.Ticks;
            lock (_lock) foreach (var kv in _flows) if (kv.Key.Pid == pid && kv.Value.Buckets.Last != null && kv.Value.Buckets.Last.Value.Last >= since) return true;
            return false;
        }

        /// <summary>Bytes this process sent since then to anything but this PC itself.</summary>
        public long SentBytes(int pid, DateTime sinceUtc)
        {
            long since = sinceUtc.Ticks, n = 0;
            lock (_lock)
                foreach (var kv in _flows)
                {
                    if (kv.Key.Pid != pid || (!kv.Key.Collected && IPAddress.IsLoopback(kv.Key.Address))) continue;
                    foreach (var b in kv.Value.Buckets) if (b.Last >= since) n += b.Bytes;
                }
            return n;
        }

        /// <summary>Did this process ask for this name? (self-test)</summary>
        public bool HasName(int pid, string name)
        {
            lock (_lock)
            {
                List<DnsEntry> l;
                if (_dns.TryGetValue(pid, out l)) foreach (var e in l) if (string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase)) return true;
                return false;
            }
        }

        public void Evict(DateTime nowUtc)
        {
            lock (_lock)
            {
                long cut = nowUtc.Ticks;
                if (cut <= _holdUntil && _holdFrom < cut) cut = _holdFrom;
                cut -= WindowSeconds * TimeSpan.TicksPerSecond;
                List<FlowKey> empty = null;
                foreach (var kv in _flows)
                {
                    var b = kv.Value.Buckets;
                    while (b.First != null && b.First.Value.Last < cut) { b.RemoveFirst(); _buckets--; }
                    if (b.First == null) { if (empty == null) empty = new List<FlowKey>(); empty.Add(kv.Key); }
                }
                if (empty != null) foreach (var k in empty)
                {
                    _flows.Remove(k);
                    int n; if (_perPid.TryGetValue(k.Pid, out n)) { if (n <= 1) _perPid.Remove(k.Pid); else _perPid[k.Pid] = n - 1; }
                }
                long dcut = nowUtc.Ticks - DnsMinutes * TimeSpan.TicksPerMinute;
                List<int> gone = null;
                foreach (var kv in _dns)
                {
                    _dnsCount -= kv.Value.RemoveAll(e => e.Ticks < dcut);
                    if (kv.Value.Count == 0) { if (gone == null) gone = new List<int>(); gone.Add(kv.Key); }
                }
                if (gone != null) foreach (int p in gone) _dns.Remove(p);
            }
        }

        static bool In(LeakMember m, long ticks) { return ticks >= m.FromUtc.Ticks && ticks <= m.ToUtc.Ticks; }

        /// <summary>
        /// The traffic of these processes, split at the read, the kill and the block. A bucket across the read counts as
        /// after it; one across the kill or the block counts as before that.
        /// </summary>
        public LeakResult Extract(IList<LeakMember> tree, DateTime readUtc, DateTime? killUtc, DateTime? blockUtc, DateTime untilUtc, int maxOthers)
        {
            var r = new LeakResult { Available = true, ReadUtc = readUtc, KillUtc = killUtc, BlockUtc = blockUtc, UntilUtc = untilUtc, FromUtc = readUtc.AddSeconds(-WindowSeconds) };
            var others = new Dictionary<int, NetSender>();
            var best = new Dictionary<int, long>();
            lock (_lock)
            {
                foreach (var kv in _flows)
                {
                    FlowKey k = kv.Key;
                    NetDestination d = null; long otherBytes = 0;
                    IPAddress addr = k.Collected ? null : k.Address;
                    bool local = addr != null && IPAddress.IsLoopback(addr);
                    foreach (var b in kv.Value.Buckets)
                    {
                        if (b.First > untilUtc.Ticks || b.Last < r.FromUtc.Ticks) continue;
                        bool mine = false;
                        foreach (var m in tree) if (m.Pid == k.Pid && In(m, b.Last)) { mine = true; break; }
                        if (!mine) { if (b.Last >= readUtc.Ticks) otherBytes += b.Bytes; continue; }
                        if (d == null) d = new NetDestination { Pid = k.Pid, Protocol = k.Collected ? null : (k.Proto == 17 ? "UDP" : "TCP"), Address = addr == null ? null : addr.ToString(), Port = k.Port, Local = local };
                        if (b.Last < readUtc.Ticks) d.BeforeRead += b.Bytes;
                        else if (killUtc.HasValue && b.First <= killUtc.Value.Ticks) d.UntilKill += b.Bytes;
                        else if (blockUtc.HasValue && b.First <= blockUtc.Value.Ticks) d.UntilBlock += b.Bytes;
                        else d.Later += b.Bytes;
                    }
                    if (d != null)
                    {
                        if (addr != null) d.Names = NamesFor(addr, tree);
                        r.Destinations.Add(d);
                        if (local) r.LocalBytes += d.AfterRead;
                        else { r.BeforeRead += d.BeforeRead; r.UntilKill += d.UntilKill; r.UntilBlock += d.UntilBlock; r.Later += d.Later; }
                    }
                    if (otherBytes > 0 && !local)
                    {
                        NetSender s;
                        if (!others.TryGetValue(k.Pid, out s)) others[k.Pid] = s = new NetSender { Pid = k.Pid };
                        s.Bytes += otherBytes;
                        long top; best.TryGetValue(k.Pid, out top);
                        if (addr != null && otherBytes > top)
                        {
                            best[k.Pid] = otherBytes;
                            var names = NamesFor(addr, new[] { new LeakMember { Pid = k.Pid } });
                            s.TopDestination = Endpoint(addr.ToString(), k.Port) + (names.Count > 0 ? " (" + names[0] + ")" : "");
                        }
                    }
                }
                foreach (var m in tree)
                {
                    List<DnsEntry> l;
                    if (_dns.TryGetValue(m.Pid, out l)) foreach (var e in l) if (In(m, e.Ticks) && !Has(r.Names, e.Name)) r.Names.Add(e.Name);
                }
            }
            r.Destinations.Sort((a, b) => b.AfterRead != a.AfterRead ? b.AfterRead.CompareTo(a.AfterRead) : b.BeforeRead.CompareTo(a.BeforeRead));
            var list = new List<NetSender>();
            foreach (var s in others.Values) if (s.Bytes >= LeakPolicy.SmallBytes) list.Add(s);
            list.Sort((a, b) => b.Bytes.CompareTo(a.Bytes));
            if (list.Count > maxOthers) list.RemoveRange(maxOthers, list.Count - maxOthers);
            r.Others = list;
            return r;
        }

        public static string Endpoint(string address, int port) { return (address.IndexOf(':') >= 0 ? "[" + address + "]" : address) + ":" + port; }

        static bool Has(List<string> l, string s) { return l.Exists(x => string.Equals(x, s, StringComparison.OrdinalIgnoreCase)); }

        /// <summary>Names that resolved to this address: as asked by these processes, else by any (a parent may have looked it up).</summary>
        List<string> NamesFor(IPAddress a, IList<LeakMember> first)
        {
            var names = new List<string>();
            foreach (var m in first) { List<DnsEntry> l; if (_dns.TryGetValue(m.Pid, out l)) Collect(l, a, names); }
            if (names.Count == 0) foreach (var l in _dns.Values) Collect(l, a, names);
            return names;
        }

        static void Collect(List<DnsEntry> l, IPAddress a, List<string> names)
        {
            foreach (var e in l) if (names.Count < 5 && e.Addresses != null && Array.IndexOf(e.Addresses, a) >= 0 && !Has(names, e.Name)) names.Add(e.Name);
        }
    }

    // ==================================================================== ETW session
    public sealed class NetTrace : IDisposable
    {
        /// <summary>The one place that names the session; watchdog, status and uninstall ask for it here.</summary>
        public const string DefaultSessionName = "SpyCut";

        static readonly Guid KernelNetwork = new Guid("7DD42A49-5329-4832-8DFD-43D979153A88");
        static readonly Guid DnsClient = new Guid("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D");
        const ushort TcpSend4 = 10, TcpSend6 = 26, UdpSend4 = 42, UdpSend6 = 58, DnsDone = 3008;

        const uint CONTROL_QUERY = 0, CONTROL_STOP = 1, CONTROL_FLUSH = 3;
        const uint ERROR_ALREADY_EXISTS = 183;
        const int PropsBytes = 120 + 2 * 1024 * 2;       // EVENT_TRACE_PROPERTIES + two names, see SecurityLogFlusher
        const int NameChars = 1024;

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern uint StartTraceW(out ulong handle, string name, IntPtr properties);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern uint ControlTraceW(ulong handle, string name, IntPtr properties, uint code);
        [DllImport("advapi32.dll")]
        static extern uint EnableTraceEx2(ulong handle, ref Guid provider, uint code, byte level, ulong any, ulong all, uint timeoutMs, IntPtr parameters);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern ulong OpenTraceW(IntPtr logfile);
        [DllImport("advapi32.dll")]
        static extern uint ProcessTrace([In] ulong[] handles, uint count, IntPtr start, IntPtr end);
        [DllImport("advapi32.dll")]
        static extern uint CloseTrace(ulong handle);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        delegate void RecordCallback(IntPtr record);

        public readonly string SessionName;
        public string Error;                                   // why the session is not running
        public bool IdFilter;                                  // Windows drops the events we do not read before they reach us
        public DateTime StartedUtc;
        public long Events, Sends, Queries, ParseErrors;
        readonly NetRing _ring;
        readonly RecordCallback _callback;                     // kept referenced: native code calls it
        ulong _session, _consumer;
        Thread _thread;
        volatile bool _stopping;
        // Our own marker event tells when everything logged before it has arrived. A new provider id per run.
        readonly Guid _markerId = Guid.NewGuid();
        System.Diagnostics.Eventing.EventProvider _marker;
        long _markersSent, _markerSeen;
        readonly object _settle = new object();

        public NetTrace(NetRing ring, string sessionName)
        {
            _ring = ring; SessionName = sessionName;
            _callback = OnRecord;
        }

        public bool Running { get { return _thread != null && _thread.IsAlive; } }

        static IntPtr NewProps()
        {
            IntPtr p = Marshal.AllocHGlobal(PropsBytes);
            for (int i = 0; i < PropsBytes; i += 4) Marshal.WriteInt32(p, i, 0);
            Marshal.WriteInt32(p, 0, PropsBytes);
            Marshal.WriteInt32(p, 44, 0x00020000);                                       // WNODE_FLAG_TRACED_GUID
            Marshal.WriteInt32(p, IntPtr.Size == 8 ? 116 : 112, 120);                    // LoggerNameOffset
            Marshal.WriteInt32(p, IntPtr.Size == 8 ? 112 : 108, 120 + NameChars * 2);    // LogFileNameOffset
            return p;
        }

        static uint Control(string name, uint code, out long eventsLost)
        {
            eventsLost = 0;
            IntPtr p = NewProps();
            try
            {
                uint rc = ControlTraceW(0, name, p, code);
                // Events that found no buffer, and full buffers no consumer could take.
                if (rc == 0) eventsLost = (long)(uint)Marshal.ReadInt32(p, 88) + (uint)Marshal.ReadInt32(p, 100);
                return rc;
            }
            finally { Marshal.FreeHGlobal(p); }
        }

        /// <summary>Is a session of this name running? 0 = yes, 4201 = no, 5 = not allowed to ask.</summary>
        public static uint Query(string name) { long l; return Control(name, CONTROL_QUERY, out l); }

        /// <summary>Stops a session by name (left over from a watcher that was killed; uninstall). 4201 = there was none.</summary>
        public static uint StopSession(string name) { long l; return Control(name, CONTROL_STOP, out l); }

        /// <summary>Events lost since the session started, or -1.</summary>
        public long Lost() { long l; return Control(SessionName, CONTROL_QUERY, out l) == 0 ? l : -1; }

        public bool Start()
        {
            Stop();
            _stopping = false; Error = null;
            IntPtr p = IntPtr.Zero;
            try
            {
                uint rc = 0;
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    if (p != IntPtr.Zero) Marshal.FreeHGlobal(p);
                    p = NewProps();
                    Marshal.WriteInt32(p, 40, 2);                                        // clock: system time, as the Security log uses
                    Marshal.WriteInt32(p, 48, 64);                                       // buffer size, KB
                    Marshal.WriteInt32(p, 52, Math.Max(8, 2 * Environment.ProcessorCount));
                    Marshal.WriteInt32(p, 56, Math.Max(64, 4 * Environment.ProcessorCount));
                    Marshal.WriteInt32(p, 64, 0x00000100);                               // EVENT_TRACE_REAL_TIME_MODE
                    Marshal.WriteInt32(p, 68, 1);                                        // flush timer, s
                    rc = StartTraceW(out _session, SessionName, p);
                    if (rc != ERROR_ALREADY_EXISTS) break;
                    StopSession(SessionName);                                            // a killed watcher leaves its session behind
                }
                if (rc != 0) { _session = 0; Error = "StartTrace failed with error " + rc + (rc == 1450 ? " (too many trace sessions on this PC)" : rc == 5 ? " (access denied)" : ""); return false; }

                rc = Enable(KernelNetwork, 0x30, new[] { TcpSend4, TcpSend6, UdpSend4, UdpSend6 });
                if (rc != 0) { Error = "network events could not be enabled: error " + rc; Stop(); return false; }
                rc = Enable(DnsClient, 0, new[] { DnsDone });
                if (rc != 0) Error = "DNS names are not available: error " + rc;          // bytes and addresses still are
                _marker = new System.Diagnostics.Eventing.EventProvider(_markerId);
                Guid mg = _markerId;
                EnableTraceEx2(_session, ref mg, 1, 5, 0, 0, 0, IntPtr.Zero);

                if (!Open()) { Stop(); return false; }
                StartedUtc = DateTime.UtcNow;
                _thread = new Thread(Consume) { IsBackground = true, Name = "SpyCut.Net" };
                _thread.Start();
                return true;
            }
            catch (Exception ex) { Error = ex.GetType().Name + ": " + ex.Message; Stop(); return false; }
            finally { if (p != IntPtr.Zero) Marshal.FreeHGlobal(p); }
        }

        /// <summary>
        /// Enables a provider for a few event ids only (EVENT_FILTER_TYPE_EVENT_ID, Windows 8.1+): received data would
        /// otherwise be most of the volume. Without the filter the callback skips the rest itself.
        /// </summary>
        uint Enable(Guid provider, ulong keywords, ushort[] ids)
        {
            int ptr = IntPtr.Size;
            int descAt = ptr == 8 ? 32 : 28;                                             // EnableFilterDesc in ENABLE_TRACE_PARAMETERS
            IntPtr mem = Marshal.AllocHGlobal(256);
            try
            {
                for (int i = 0; i < 256; i += 4) Marshal.WriteInt32(mem, i, 0);
                IntPtr desc = new IntPtr(mem.ToInt64() + 64), filter = new IntPtr(mem.ToInt64() + 96);
                Marshal.WriteInt32(mem, 0, 2);                                           // ENABLE_TRACE_PARAMETERS_VERSION_2
                Marshal.WriteIntPtr(mem, descAt, desc);
                Marshal.WriteInt32(mem, descAt + ptr, 1);                                // FilterDescCount
                int size = 4 + 2 * ids.Length;
                Marshal.WriteInt64(desc, 0, filter.ToInt64());                           // EVENT_FILTER_DESCRIPTOR
                Marshal.WriteInt32(desc, 8, size);
                Marshal.WriteInt32(desc, 12, unchecked((int)0x80000200));                // EVENT_FILTER_TYPE_EVENT_ID
                Marshal.WriteByte(filter, 0, 1);                                         // FilterIn
                Marshal.WriteInt16(filter, 2, (short)ids.Length);
                for (int i = 0; i < ids.Length; i++) Marshal.WriteInt16(filter, 4 + 2 * i, unchecked((short)ids[i]));
                uint rc = EnableTraceEx2(_session, ref provider, 1, 4, keywords, 0, 0, mem);
                IdFilter = rc == 0;
                return rc == 0 ? 0 : EnableTraceEx2(_session, ref provider, 1, 4, keywords, 0, 0, IntPtr.Zero);
            }
            finally { Marshal.FreeHGlobal(mem); }
        }

        bool Open()
        {
            // EVENT_TRACE_LOGFILEW (evntrace.h): 448 bytes on 64-bit, 416 on 32-bit. Only four fields are ours to set.
            bool x64 = IntPtr.Size == 8;
            int size = x64 ? 448 : 416;
            IntPtr log = Marshal.AllocHGlobal(size), name = Marshal.StringToHGlobalUni(SessionName);
            try
            {
                for (int i = 0; i < size; i += 4) Marshal.WriteInt32(log, i, 0);
                Marshal.WriteIntPtr(log, IntPtr.Size, name);                             // LoggerName
                Marshal.WriteInt32(log, x64 ? 28 : 20, 0x10000100);                      // PROCESS_TRACE_MODE_EVENT_RECORD | _REAL_TIME
                Marshal.WriteIntPtr(log, x64 ? 424 : 400, Marshal.GetFunctionPointerForDelegate(_callback));
                _consumer = OpenTraceW(log);
                int err = Marshal.GetLastWin32Error();
                if (_consumer == ulong.MaxValue || (!x64 && _consumer == 0xFFFFFFFF)) { _consumer = 0; Error = "OpenTrace failed with error " + err; return false; }
                return true;
            }
            finally { Marshal.FreeHGlobal(name); Marshal.FreeHGlobal(log); }
        }

        void Consume()
        {
            uint rc = ProcessTrace(new[] { _consumer }, 1, IntPtr.Zero, IntPtr.Zero);     // returns when the session ends
            if (!_stopping) Error = "the trace session ended (code " + rc + "): something else stopped it";
        }

        /// <summary>
        /// Waits until everything logged so far has been counted: a marker event, a flush, and the marker coming
        /// back. False if it did not come back in time (the numbers may then be too low).
        /// </summary>
        public bool Settle(int timeoutMs)
        {
            if (!Running || _marker == null) return false;
            long n = Interlocked.Increment(ref _markersSent);
            var sw = Stopwatch.StartNew();
            if (!_marker.WriteMessageEvent(n.ToString(), 4, 0)) return false;
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                long l; Control(SessionName, CONTROL_FLUSH, out l);
                lock (_settle)
                {
                    if (_markerSeen < n) Monitor.Wait(_settle, 50);
                    if (_markerSeen < n) continue;
                }
                Thread.Sleep(30);        // buffers of other processors that were flushed together with ours
                return true;
            }
            return false;
        }

        void OnRecord(IntPtr rec)
        {
            // Runs on the consumer thread, called from native code: nothing may be thrown out of it.
            try
            {
                Interlocked.Increment(ref Events);
                var provider = (Guid)Marshal.PtrToStructure(new IntPtr(rec.ToInt64() + 24), typeof(Guid));
                int id = (ushort)Marshal.ReadInt16(rec, 40);
                int len = (ushort)Marshal.ReadInt16(rec, 86);
                IntPtr data = Marshal.ReadIntPtr(rec, IntPtr.Size == 8 ? 96 : 92);
                DateTime utc = DateTime.FromFileTimeUtc(Marshal.ReadInt64(rec, 16));
                if (provider == KernelNetwork)
                {
                    FlowKey k; long bytes;
                    if (id != TcpSend4 && id != TcpSend6 && id != UdpSend4 && id != UdpSend6) return;
                    if (!ParseSend(id, Copy(data, Math.Min(len, 64)), out k, out bytes)) { Interlocked.Increment(ref ParseErrors); return; }
                    Interlocked.Increment(ref Sends);
                    _ring.AddSend(k, bytes, utc);
                }
                else if (provider == DnsClient)
                {
                    if (id != DnsDone) return;
                    string name; IPAddress[] ips;
                    if (!ParseDns(Copy(data, Math.Min(len, 8192)), out name, out ips)) { Interlocked.Increment(ref ParseErrors); return; }
                    Interlocked.Increment(ref Queries);
                    _ring.AddName(Marshal.ReadInt32(rec, 12), name, ips, utc);           // logged inside the asking process
                }
                else if (provider == _markerId)
                {
                    long n;
                    if (long.TryParse(Encoding.Unicode.GetString(Copy(data, Math.Min(len, 64))).TrimEnd('\0'), out n))
                        lock (_settle) { if (n > _markerSeen) _markerSeen = n; Monitor.PulseAll(_settle); }
                }
            }
            catch { Interlocked.Increment(ref ParseErrors); }
        }

        static byte[] Copy(IntPtr p, int n)
        {
            var b = new byte[p == IntPtr.Zero || n < 0 ? 0 : n];
            if (b.Length > 0) Marshal.Copy(p, b, 0, b.Length);
            return b;
        }

        /// <summary>
        /// Send events of Kernel-Network, version 0: PID, size, destination, source (4 or 16 bytes each), destination
        /// port, source port. Addresses and ports are in network byte order.
        /// </summary>
        public static bool ParseSend(int id, byte[] b, out FlowKey key, out long bytes)
        {
            key = new FlowKey(); bytes = 0;
            bool v6 = id == TcpSend6 || id == UdpSend6;
            int a = v6 ? 16 : 4;
            if (b == null || b.Length < 8 + 2 * a + 4) return false;
            bytes = BitConverter.ToUInt32(b, 4);
            var ip = new byte[a]; Buffer.BlockCopy(b, 8, ip, 0, a);
            int port = b[8 + 2 * a] << 8 | b[9 + 2 * a];
            key = FlowKey.From(BitConverter.ToInt32(b, 0), id == UdpSend4 || id == UdpSend6, new IPAddress(ip), port);
            return true;
        }

        /// <summary>DNS-Client 3008: name, type (4), options (8), status (4), results ("type: 5 alias;address;address;").</summary>
        public static bool ParseDns(byte[] b, out string name, out IPAddress[] addresses)
        {
            addresses = new IPAddress[0];
            int at = 0;
            name = Text(b, ref at).TrimEnd('.');
            if (string.IsNullOrEmpty(name)) return false;
            at += 16;
            var l = new List<IPAddress>();
            string res = at < b.Length ? Text(b, ref at) : null;
            if (res != null) foreach (var part in res.Split(';'))
            {
                IPAddress ip;
                string s = part.Trim();
                if (l.Count >= 32 || s.Length < 3 || (s.IndexOf('.') < 0 && s.IndexOf(':') < 0) || !IPAddress.TryParse(s, out ip)) continue;
                l.Add(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip);
            }
            addresses = l.ToArray();
            return true;
        }

        static string Text(byte[] b, ref int at)
        {
            int s = at;
            while (at + 1 < b.Length && (b[at] != 0 || b[at + 1] != 0)) at += 2;
            string t = Encoding.Unicode.GetString(b, s, at - s);
            at += 2;
            return t;
        }

        public void Stop()
        {
            _stopping = true;
            if (_session != 0) { StopSession(SessionName); _session = 0; }
            if (_consumer != 0) { CloseTrace(_consumer); _consumer = 0; }
            if (_thread != null) { _thread.Join(3000); _thread = null; }
            if (_marker != null) { try { _marker.Dispose(); } catch { } _marker = null; }
        }

        public void Dispose() { Stop(); }
    }

    // ==================================================================== watcher side
    public sealed class NetAccounting : IDisposable
    {
        public readonly NetRing Ring = new NetRing();
        public readonly NetTrace Trace;
        public long Restarts, Analyses;
        /// <summary>How often the running session ended without us stopping it: only another program does that.</summary>
        public long Interruptions;
        bool _wasRunning;                 // before the loop starts, then only on its thread
        volatile bool _renew;
        public string LastError;
        Thread _thread;
        readonly ManualResetEvent _stop = new ManualResetEvent(false);
        // Lost-event counter of the session, once a second: "were any lost while this incident happened?"
        readonly Queue<KeyValuePair<DateTime, long>> _lost = new Queue<KeyValuePair<DateTime, long>>();

        public NetAccounting(string sessionName) { Trace = new NetTrace(Ring, sessionName); }

        public bool Running { get { return Trace.Running; } }

        /// <summary>Starts the session; if that fails (or something stops it later) it is tried again, ever less often.</summary>
        public bool Start()
        {
            bool ok = Trace.Start();
            if (!ok) LastError = Trace.Error;
            _wasRunning = ok;
            _thread = new Thread(Loop) { IsBackground = true, Name = "SpyCut.NetCare" };
            _thread.Start();
            return ok;
        }

        /// <summary>Asks for a new session: it runs, but the self-test sees nothing arrive.</summary>
        public void Renew() { _renew = true; }

        void Loop()
        {
            var next = DateTime.UtcNow.AddSeconds(5);
            int wait = 5;
            while (!_stop.WaitOne(1000))
            {
                try
                {
                    var now = DateTime.UtcNow;
                    Ring.Evict(now);
                    if (_renew) { _renew = false; _wasRunning = false; Trace.Stop(); next = now; }
                    if (_wasRunning && !Trace.Running) { _wasRunning = false; Interlocked.Increment(ref Interruptions); }
                    if (Trace.Running)
                    {
                        NoteLost(now, Trace.Lost());
                        if ((now - Trace.StartedUtc).TotalMinutes > 10) wait = 5;
                    }
                    else if (now >= next)
                    {
                        if (Trace.Error != null) LastError = Trace.Error;
                        if (Trace.Start()) { _wasRunning = true; Interlocked.Increment(ref Restarts); lock (_lost) _lost.Clear(); }
                        else LastError = Trace.Error;
                        wait = Math.Min(600, wait * 2);
                        next = DateTime.UtcNow.AddSeconds(wait);
                    }
                }
                catch (Exception ex) { LastError = ex.Message; }
            }
        }

        void NoteLost(DateTime now, long lost)
        {
            if (lost < 0) return;
            lock (_lost) { _lost.Enqueue(new KeyValuePair<DateTime, long>(now, lost)); while (_lost.Count > 300) _lost.Dequeue(); }
        }

        long LostSince(DateTime utc)
        {
            long now = Trace.Lost(), then = 0;
            if (now < 0) return 0;
            lock (_lost) foreach (var kv in _lost) { if (kv.Key > utc) break; then = kv.Value; }
            return Math.Max(0, now - then);
        }

        /// <summary>
        /// The processes whose traffic counts as the offender's: the program itself, everything it started (also what
        /// has exited since) and a parent that is no signed program. A signed parent (the browser whose download was
        /// opened, a terminal) has traffic of its own and only shows up among the other senders.
        /// </summary>
        public static List<LeakMember> Tree(ResponseResult r, ProcMap map)
        {
            var l = new List<LeakMember>();
            var seen = new HashSet<string>();
            Action<int, string, DateTime?> add = null;
            add = (pid, image, created) =>
            {
                if (pid <= 4 || l.Count >= 256) return;
                ProcInfo known = map != null ? map.Get(pid) : null;
                if (!created.HasValue && known != null && known.CreatedUtc != DateTime.MinValue && known.CreatedUtc <= r.EventUtc.AddSeconds(2)) created = known.CreatedUtc;
                if (!seen.Add(pid + "|" + (created.HasValue ? created.Value.Ticks / TimeSpan.TicksPerSecond : 0))) return;
                // 4688 is logged just after the real start, and so is the clock of a snapshot: a second of tolerance.
                var m = new LeakMember { Pid = pid, Image = image, FromUtc = created.HasValue ? created.Value.AddSeconds(-1) : DateTime.MinValue };
                if (created.HasValue && known != null && known.CreatedUtc > created.Value.AddSeconds(5)) m.ToUtc = known.CreatedUtc.AddSeconds(-1);
                l.Add(m);
                if (map != null && created.HasValue) foreach (var c in map.ChildrenOf(pid, created)) add(c.Pid, c.Image, c.CreatedUtc);
            };
            foreach (var m in r.Members)
                if (m.Role == "offender" || m.Role == "descendant") add(m.Pid, m.Image, m.CreatedUtc);
            if (l.Count == 0 && r.Offender != null)
                add(r.Offender.Pid, r.Offender.Image, r.Offender.CreatedUtc == default(DateTime) ? (DateTime?)null : r.Offender.CreatedUtc);
            // What another program of the same loader sent is a leak, too, if SpyCut judged it to belong to the thief.
            foreach (var m in r.Members) if (m.Role == "sibling" && m.Belongs) add(m.Pid, m.Image, m.CreatedUtc);
            foreach (var m in r.Members)
                if (m.Role == "ancestor" && m.SigStatus != "Valid" && !l.Exists(x => x.Pid == m.Pid))
                    l.Add(new LeakMember { Pid = m.Pid, Image = m.Image, FromUtc = m.CreatedUtc.HasValue ? m.CreatedUtc.Value.AddSeconds(-1) : DateTime.MinValue });
            return l;
        }

        /// <summary>What left the PC around this response. Waits up to settleMs for the last events; never throws.</summary>
        public LeakResult Analyze(ResponseResult r, ProcMap map, int settleMs)
        {
            try
            {
                Interlocked.Increment(ref Analyses);
                if (!Trace.Running) return Unavailable(r.EventUtc, "network accounting was not running" + (LastError != null || Trace.Error != null ? " (" + (Trace.Error ?? LastError) + ")" : ""));
                if (Trace.StartedUtc > r.EventUtc) return Unavailable(r.EventUtc, "network accounting started only after the read");
                bool settled = Trace.Settle(settleMs);
                DateTime? kill = r.Killed && r.EventToKillMs >= 0 ? r.EventUtc.AddMilliseconds(r.EventToKillMs) : (DateTime?)null;
                DateTime? block = r.LockdownOk && r.EventToLockdownMs >= 0 ? r.EventUtc.AddMilliseconds(r.EventToLockdownMs) : (DateTime?)null;
                var x = Ring.Extract(Tree(r, map), r.EventUtc, kill, block, DateTime.UtcNow, 5);
                if (Trace.StartedUtc > x.FromUtc) x.FromUtc = Trace.StartedUtc;
                x.EventsLost = LostSince(r.EventUtc.AddSeconds(-1));
                bool inWindow = (DateTime.UtcNow - r.EventUtc).TotalSeconds < Ring.HoldSeconds;
                // Nothing sent so far says little about a program that goes on running (Test mode, a failed kill).
                bool over = r.Killed || r.OffenderGone || block.HasValue;
                x.Reason = !over ? "the program is still running" : !settled ? "the last events did not arrive in time" : x.EventsLost > 0 ? x.EventsLost + " event(s) or buffers were lost under load" : !inWindow ? "the read was too long ago"
                         : x.LocalBytes >= LeakPolicy.SmallBytes ? "it passed " + x.LocalBytes + " bytes to another program on this PC, which may have sent them on" : null;
                x.Verdict = LeakPolicy.Verdict(x.AfterRead, x.Reason == null, r.OffenderProtected);
                foreach (var s in x.Others)
                {
                    var p = map != null ? map.Get(s.Pid) : null;
                    s.Image = s.Pid == 4 ? "Windows kernel (file shares and similar)" : p != null && !string.IsNullOrEmpty(p.Image) ? p.Image : Proc.GetImagePath(s.Pid);
                }
                return x;
            }
            catch (Exception ex) { LastError = ex.Message; return Unavailable(r.EventUtc, ex.GetType().Name + ": " + ex.Message); }
        }

        static LeakResult Unavailable(DateTime readUtc, string why)
        {
            return new LeakResult { Available = false, Verdict = "unavailable", Reason = why, ReadUtc = readUtc, FromUtc = readUtc, UntilUtc = DateTime.UtcNow };
        }

        public void Dispose()
        {
            _stop.Set();
            if (_thread != null) { _thread.Join(5000); _thread = null; }
            Trace.Dispose();
        }
    }
}
