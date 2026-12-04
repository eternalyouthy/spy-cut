// Sandbox only (never part of a real install): reads the pcapng files that pktmon writes, attributes
// connections to processes (from a TCP/UDP table poller), and answers "what left the machine between the
// first credential read and the network lockdown?". Loaded by sandbox-netcap.ps1 with Add-Type (C# 5).
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace SpyCutSandbox
{
    public sealed class Packet
    {
        public DateTime Utc;
        public byte[] Src, Dst;
        public byte Proto;            // 6 TCP, 17 UDP, other
        public int SPort, DPort;
        public uint Seq;
        public byte Flags;            // TCP flags
        public byte[] Payload;        // transport payload (may be empty)
        public int WireLen;           // IP packet length
    }

    /// <summary>Minimal pcapng (and classic pcap) reader: Ethernet / raw IP, IPv4 / IPv6, TCP / UDP.</summary>
    public static class Pcap
    {
        static readonly DateTime Epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        static uint U32(byte[] b, int o, bool le) { return le ? (uint)(b[o] | b[o + 1] << 8 | b[o + 2] << 16 | b[o + 3] << 24) : (uint)(b[o] << 24 | b[o + 1] << 16 | b[o + 2] << 8 | b[o + 3]); }
        static int U16(byte[] b, int o, bool le) { return le ? (b[o] | b[o + 1] << 8) : (b[o] << 8 | b[o + 1]); }

        public static List<Packet> Read(string path, List<string> warnings)
        {
            var list = new List<Packet>();
            byte[] all;
            try { using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) { all = new byte[fs.Length]; int n = 0; while (n < all.Length) { int r = fs.Read(all, n, all.Length - n); if (r <= 0) break; n += r; } } }
            catch (Exception e) { warnings.Add(Path.GetFileName(path) + ": " + e.Message); return list; }
            if (all.Length < 24) return list;
            uint magic = U32(all, 0, true);
            if (magic == 0xA1B2C3D4 || magic == 0xD4C3B2A1 || magic == 0xA1B23C4D || magic == 0x4D3CB2A1) { ReadClassic(all, list); return list; }

            int pos = 0; bool le = true;
            var tsres = new List<double>(); var links = new List<int>();
            while (pos + 12 <= all.Length)
            {
                uint type = U32(all, pos, le);
                if (type == 0x0A0D0D0A)
                {
                    le = U32(all, pos + 8, true) == 0x1A2B3C4D;
                    tsres.Clear(); links.Clear();
                }
                uint len = U32(all, pos + 4, le);
                if (len < 12 || pos + (long)len > all.Length) { if (pos + 12 < all.Length) warnings.Add(Path.GetFileName(path) + ": truncated block at " + pos); break; }
                if (type == 1 && len >= 20)
                {
                    links.Add(U16(all, pos + 8, le));
                    double res = 1e-6;
                    int o = pos + 16, end = pos + (int)len - 4;
                    while (o + 4 <= end)
                    {
                        int code = U16(all, o, le), ol = U16(all, o + 2, le);
                        if (code == 0) break;
                        if (code == 9 && ol >= 1) { byte v = all[o + 4]; res = (v & 0x80) == 0 ? Math.Pow(10, -v) : Math.Pow(2, -(v & 0x7F)); }
                        o += 4 + ((ol + 3) & ~3);
                    }
                    tsres.Add(res);
                }
                else if (type == 6 && len >= 32)
                {
                    int ifid = (int)U32(all, pos + 8, le);
                    ulong ts = ((ulong)U32(all, pos + 12, le) << 32) | U32(all, pos + 16, le);
                    int cap = (int)U32(all, pos + 20, le);
                    int lt = ifid < links.Count ? links[ifid] : 1;
                    double res = ifid < tsres.Count ? tsres[ifid] : 1e-6;
                    long ticks = res == 1e-6 ? (long)ts * 10 : (long)(ts * res * 1e7);
                    if (cap > 0 && pos + 28 + cap <= pos + len)
                    {
                        var p = Frame(all, pos + 28, cap, lt);
                        if (p != null) { p.Utc = Epoch.AddTicks(ticks); list.Add(p); }
                    }
                }
                pos += (int)len;
            }
            return list;
        }

        static void ReadClassic(byte[] all, List<Packet> list)
        {
            uint m = U32(all, 0, true);
            bool le = m == 0xA1B2C3D4 || m == 0xA1B23C4D;
            bool nano = m == 0xA1B23C4D || m == 0x4D3CB2A1;
            int lt = (int)U32(all, 20, le);
            int pos = 24;
            while (pos + 16 <= all.Length)
            {
                uint sec = U32(all, pos, le), frac = U32(all, pos + 4, le);
                int cap = (int)U32(all, pos + 8, le);
                if (cap < 0 || pos + 16 + cap > all.Length) break;
                var p = Frame(all, pos + 16, cap, lt);
                if (p != null) { p.Utc = Epoch.AddSeconds(sec).AddTicks(nano ? frac / 100 : (long)frac * 10); list.Add(p); }
                pos += 16 + cap;
            }
        }

        static Packet Frame(byte[] b, int off, int cap, int linkType)
        {
            int end = off + cap, ip = off;
            if (linkType == 1)
            {
                if (cap < 14) return null;
                int et = b[off + 12] << 8 | b[off + 13];
                ip = off + 14;
                while ((et == 0x8100 || et == 0x88A8) && ip + 4 <= end) { et = b[ip + 2] << 8 | b[ip + 3]; ip += 4; }
                if (et != 0x0800 && et != 0x86DD) return null;
            }
            else if (linkType != 101 && linkType != 228 && linkType != 229 && linkType != 12 && linkType != 14) return null;
            if (ip >= end) return null;
            int ver = b[ip] >> 4;
            var p = new Packet();
            int l4, ipEnd; byte proto;
            if (ver == 4)
            {
                if (ip + 20 > end) return null;
                int ihl = (b[ip] & 0xF) * 4, tot = b[ip + 2] << 8 | b[ip + 3];
                proto = b[ip + 9];
                p.Src = Sub(b, ip + 12, 4); p.Dst = Sub(b, ip + 16, 4);
                p.WireLen = tot;
                ipEnd = Math.Min(end, ip + tot); l4 = ip + ihl;
                int frag = (b[ip + 6] & 0x1F) << 8 | b[ip + 7];
                if (frag != 0) { p.Proto = proto; p.Payload = new byte[0]; return p; }
            }
            else if (ver == 6)
            {
                if (ip + 40 > end) return null;
                int plen = b[ip + 4] << 8 | b[ip + 5];
                proto = b[ip + 6];
                p.Src = Sub(b, ip + 8, 16); p.Dst = Sub(b, ip + 24, 16);
                p.WireLen = 40 + plen;
                ipEnd = Math.Min(end, ip + 40 + plen); l4 = ip + 40;
                while ((proto == 0 || proto == 43 || proto == 60 || proto == 44) && l4 + 8 <= ipEnd)
                {
                    byte nh = b[l4];
                    if (proto == 44) { l4 += 8; } else { l4 += (b[l4 + 1] + 1) * 8; }
                    proto = nh;
                }
            }
            else return null;
            p.Proto = proto;
            if (proto == 6 && l4 + 20 <= ipEnd)
            {
                p.SPort = b[l4] << 8 | b[l4 + 1]; p.DPort = b[l4 + 2] << 8 | b[l4 + 3];
                p.Seq = (uint)(b[l4 + 4] << 24 | b[l4 + 5] << 16 | b[l4 + 6] << 8 | b[l4 + 7]);
                int doff = (b[l4 + 12] >> 4) * 4;
                p.Flags = b[l4 + 13];
                int ps = l4 + doff;
                p.Payload = ps < ipEnd ? Sub(b, ps, ipEnd - ps) : new byte[0];
            }
            else if (proto == 17 && l4 + 8 <= ipEnd)
            {
                p.SPort = b[l4] << 8 | b[l4 + 1]; p.DPort = b[l4 + 2] << 8 | b[l4 + 3];
                p.Payload = Sub(b, l4 + 8, ipEnd - l4 - 8);
            }
            else p.Payload = new byte[0];
            return p;
        }

        static byte[] Sub(byte[] b, int o, int n) { if (n <= 0) return new byte[0]; var r = new byte[n]; Buffer.BlockCopy(b, o, r, 0, n); return r; }
    }

    // ---------------------------------------------------------------- process attribution
    public sealed class Owner { public int Pid; public string Image; public DateTime FirstUtc, LastUtc; }

    /// <summary>Polls the TCP/UDP tables (owning PID) so short-lived connections of a process that gets
    /// killed are still attributed. Keyed by protocol + local port (+ remote endpoint for TCP).</summary>
    public sealed class Poller
    {
        [DllImport("iphlpapi.dll")] static extern uint GetExtendedTcpTable(IntPtr t, ref int size, bool order, int af, int cls, uint reserved);
        [DllImport("iphlpapi.dll")] static extern uint GetExtendedUdpTable(IntPtr t, ref int size, bool order, int af, int cls, uint reserved);
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageNameW(IntPtr h, int flags, StringBuilder s, ref int size);

        public readonly Dictionary<string, List<Owner>> Seen = new Dictionary<string, List<Owner>>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<int, string> images = new Dictionary<int, string>();
        public long Polls;
        public string LastError;

        public static string TcpKey(int lport, string rip, int rport) { return "T|" + lport + "|" + rip + "|" + rport; }
        public static string UdpKey(int lport) { return "U|" + lport; }

        string Image(int pid)
        {
            if (pid == 0) return "System Idle";
            if (pid == 4) return "System";
            string s;
            if (images.TryGetValue(pid, out s) && s != null) return s;
            s = null;
            IntPtr h = OpenProcess(0x1000, false, pid);
            if (h != IntPtr.Zero)
            {
                var sb = new StringBuilder(1024); int n = sb.Capacity;
                if (QueryFullProcessImageNameW(h, 0, sb, ref n)) s = sb.ToString();
                CloseHandle(h);
            }
            images[pid] = s;
            return s ?? ("PID " + pid);
        }

        public void Record(string key, int pid, DateTime now)
        {
            List<Owner> l;
            if (!Seen.TryGetValue(key, out l)) { l = new List<Owner>(); Seen[key] = l; }
            var o = l.FirstOrDefault(x => x.Pid == pid);
            if (o == null) { o = new Owner { Pid = pid, Image = Image(pid), FirstUtc = now }; l.Add(o); }
            o.LastUtc = now;
            if (o.Image != null && o.Image.StartsWith("PID ")) { images.Remove(pid); o.Image = Image(pid); }
        }

        static int Port(uint p) { return (int)(((p & 0xFF) << 8) | ((p >> 8) & 0xFF)); }

        byte[] Table(bool tcp, int af)
        {
            int size = 0;
            uint rc = tcp ? GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, 5, 0) : GetExtendedUdpTable(IntPtr.Zero, ref size, false, af, 1, 0);
            for (int i = 0; i < 4 && size > 0; i++)
            {
                size += 4096;
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    rc = tcp ? GetExtendedTcpTable(buf, ref size, false, af, 5, 0) : GetExtendedUdpTable(buf, ref size, false, af, 1, 0);
                    if (rc == 0) { var b = new byte[size]; Marshal.Copy(buf, b, 0, size); return b; }
                    if (rc != 122) { LastError = "table rc " + rc; return null; }
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            return null;
        }

        public void Poll()
        {
            DateTime now = DateTime.UtcNow;
            Polls++;
            try
            {
                byte[] t = Table(true, 2);
                if (t != null)
                {
                    int n = BitConverter.ToInt32(t, 0);
                    for (int i = 0; i < n; i++)
                    {
                        int o = 4 + i * 24; if (o + 24 > t.Length) break;
                        var rip = new IPAddress(new[] { t[o + 12], t[o + 13], t[o + 14], t[o + 15] }).ToString();
                        Record(TcpKey(Port(BitConverter.ToUInt32(t, o + 8)), rip, Port(BitConverter.ToUInt32(t, o + 16))), BitConverter.ToInt32(t, o + 20), now);
                    }
                }
                t = Table(true, 23);
                if (t != null)
                {
                    int n = BitConverter.ToInt32(t, 0);
                    for (int i = 0; i < n; i++)
                    {
                        int o = 4 + i * 56; if (o + 56 > t.Length) break;
                        var ra = new byte[16]; Buffer.BlockCopy(t, o + 24, ra, 0, 16);
                        Record(TcpKey(Port(BitConverter.ToUInt32(t, o + 20)), new IPAddress(ra).ToString(), Port(BitConverter.ToUInt32(t, o + 44))), BitConverter.ToInt32(t, o + 52), now);
                    }
                }
                t = Table(false, 2);
                if (t != null)
                {
                    int n = BitConverter.ToInt32(t, 0);
                    for (int i = 0; i < n; i++) { int o = 4 + i * 12; if (o + 12 > t.Length) break; Record(UdpKey(Port(BitConverter.ToUInt32(t, o + 4))), BitConverter.ToInt32(t, o + 8), now); }
                }
                t = Table(false, 23);
                if (t != null)
                {
                    int n = BitConverter.ToInt32(t, 0);
                    for (int i = 0; i < n; i++) { int o = 4 + i * 28; if (o + 28 > t.Length) break; Record(UdpKey(Port(BitConverter.ToUInt32(t, o + 20))), BitConverter.ToInt32(t, o + 24), now); }
                }
            }
            catch (Exception e) { LastError = e.Message; }
        }

        /// <summary>Lines "key|pid|image|firstUtc|lastUtc" so a later run (after a reboot) can reuse them.</summary>
        public void Save(string path)
        {
            var sb = new StringBuilder();
            foreach (var kv in Seen) foreach (var o in kv.Value)
                sb.Append(kv.Key).Append('\t').Append(o.Pid).Append('\t').Append(o.Image).Append('\t').Append(o.FirstUtc.ToString("o")).Append('\t').Append(o.LastUtc.ToString("o")).Append('\n');
            File.WriteAllText(path, sb.ToString());
        }

        public void Load(string path)
        {
            if (!File.Exists(path)) return;
            foreach (var line in File.ReadAllLines(path))
            {
                var f = line.Split('\t'); if (f.Length < 5) continue;
                List<Owner> l;
                if (!Seen.TryGetValue(f[0], out l)) { l = new List<Owner>(); Seen[f[0]] = l; }
                int pid; if (!int.TryParse(f[1], out pid)) continue;
                if (l.Any(x => x.Pid == pid)) continue;
                l.Add(new Owner { Pid = pid, Image = f[2], FirstUtc = DateTime.Parse(f[3], null, DateTimeStyles.RoundtripKind).ToUniversalTime(), LastUtc = DateTime.Parse(f[4], null, DateTimeStyles.RoundtripKind).ToUniversalTime() });
            }
        }
    }

    // ---------------------------------------------------------------- analysis
    public sealed class Marker
    {
        public DateTime Utc;
        public string Kind;           // read | action | lockdown | relaunch
        public string Text;
        public string Incident;
    }

    public sealed class Gap { public DateTime FromUtc, ToUtc; }

    /// <summary>One direction of one connection: unique payload bytes with the time each byte was first seen.</summary>
    sealed class Dir
    {
        public bool HaveBase; public uint Base;
        public readonly List<long[]> Covered = new List<long[]>();       // sorted, merged [from, to)
        public readonly List<KeyValuePair<DateTime, long>> Chunks = new List<KeyValuePair<DateTime, long>>();  // new bytes per packet
        public readonly SortedDictionary<long, KeyValuePair<DateTime, byte[]>> Segs = new SortedDictionary<long, KeyValuePair<DateTime, byte[]>>();
        public long SegBytes;
        public int Packets;

        public void SetBase(uint b) { if (!HaveBase) { Base = b; HaveBase = true; } }

        public void Add(DateTime t, uint seq, byte[] data, bool keep)
        {
            Packets++;
            if (data.Length == 0) return;
            if (!HaveBase) SetBase(seq);
            long from = (int)(seq - Base), to = from + data.Length;
            long fresh = 0, cur = from;
            int i = 0;
            while (i < Covered.Count && Covered[i][1] <= from) i++;
            int j = i;
            while (j < Covered.Count && Covered[j][0] < to)
            {
                if (Covered[j][0] > cur) fresh += Covered[j][0] - cur;
                cur = Math.Max(cur, Covered[j][1]);
                j++;
            }
            if (cur < to) fresh += to - cur;
            long nf = from, nt = to;
            if (j > i) { nf = Math.Min(from, Covered[i][0]); nt = Math.Max(to, Covered[j - 1][1]); Covered.RemoveRange(i, j - i); }
            // merge with touching neighbours
            if (i > 0 && Covered[i - 1][1] == nf) { nf = Covered[i - 1][0]; Covered.RemoveAt(i - 1); i--; }
            if (i < Covered.Count && Covered[i][0] == nt) { nt = Covered[i][1]; Covered.RemoveAt(i); }
            Covered.Insert(i, new[] { nf, nt });
            if (fresh > 0) Chunks.Add(new KeyValuePair<DateTime, long>(t, fresh));
            if (keep && fresh > 0 && SegBytes < 32L * 1024 * 1024 && !Segs.ContainsKey(from)) { Segs[from] = new KeyValuePair<DateTime, byte[]>(t, data); SegBytes += data.Length; }
        }

        public long Between(DateTime a, DateTime b) { long s = 0; foreach (var c in Chunks) if (c.Key >= a && c.Key < b) s += c.Value; return s; }
        public long Total { get { long s = 0; foreach (var c in Chunks) s += c.Value; return s; } }

        /// <summary>Contiguous stream from offset 0 (stops at the first hole) and the time each byte arrived.</summary>
        public byte[] Stream(out DateTime[] times)
        {
            var ms = new MemoryStream(); var tl = new List<DateTime>();
            long pos = 0;
            foreach (var kv in Segs)
            {
                long o = kv.Key; byte[] d = kv.Value.Value;
                if (o > pos) break;
                long skip = pos - o;
                if (skip >= d.Length) continue;
                ms.Write(d, (int)skip, d.Length - (int)skip);
                for (long k = skip; k < d.Length; k++) tl.Add(kv.Value.Key);
                pos += d.Length - skip;
            }
            times = tl.ToArray();
            return ms.ToArray();
        }
    }

    sealed class Conn
    {
        public string Proto, Local, Remote; public int LPort, RPort;
        public DateTime First, Last;
        public bool SawSyn;
        public readonly Dir Out = new Dir(), In = new Dir();
        public string Sni, Http;
        public readonly List<KeyValuePair<DateTime, long>> TlsOut = new List<KeyValuePair<DateTime, long>>();   // application-data records (time fully sent, bytes)
        public long TlsOutBetween(DateTime a, DateTime b) { long s = 0; foreach (var c in TlsOut) if (c.Key >= a && c.Key < b) s += c.Value; return s; }
        public string Key { get { return Proto + " " + Local + ":" + LPort + " " + Remote + ":" + RPort; } }
    }

    public sealed class FileFact { public string Path; public long Size = -1; public long Deflated = -1; public string Error; }

    public sealed class Analyzer
    {
        public readonly HashSet<string> LocalAddresses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public readonly List<Marker> Markers = new List<Marker>();
        public readonly List<Gap> Gaps = new List<Gap>();
        public readonly List<string> Files = new List<string>();
        public readonly List<string> Warnings = new List<string>();
        public readonly List<string> Sources = new List<string>();
        public Poller Owners;
        public DateTime CaptureStartUtc = DateTime.MinValue;
        public int MaxTimelineLines = 900;

        readonly Dictionary<string, Conn> conns = new Dictionary<string, Conn>();
        readonly Dictionary<string, string> dns = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, DateTime> dedupe = new Dictionary<string, DateTime>();
        DateTime firstPkt = DateTime.MaxValue, lastPkt = DateTime.MinValue;
        long packets, duplicates, nonIp;

        public long Packets { get { return packets; } }
        public long Duplicates { get { return duplicates; } }
        public int Connections { get { return conns.Count; } }

        static string Ip(byte[] a) { return new IPAddress(a).ToString(); }

        bool IsLocal(byte[] a)
        {
            if (LocalAddresses.Count > 0) return LocalAddresses.Contains(Ip(a));
            if (a.Length == 4) return a[0] == 10 || (a[0] == 172 && a[1] >= 16 && a[1] <= 31) || (a[0] == 192 && a[1] == 168) || (a[0] == 169 && a[1] == 254);
            return a[0] == 0xFE && (a[1] & 0xC0) == 0x80;
        }

        static bool Uninteresting(byte[] a)
        {
            if (a.Length == 4) return a[0] == 127 || a[0] >= 224 || (a[0] == 255);
            return a[0] == 0xFF || (a.All(x => x == 0)) || (a.Take(15).All(x => x == 0) && a[15] == 1);
        }

        public void AddPcap(string path)
        {
            Sources.Add(path);
            foreach (var p in Pcap.Read(path, Warnings)) AddPacket(p);
        }

        public void AddPacket(Packet p)
        {
            packets++;
            if (p.Src == null) { nonIp++; return; }
            // pktmon may log one packet at more than one point of the NIC stack: drop exact repeats within 200 ms.
            var k = new StringBuilder();
            k.Append(Ip(p.Src)).Append('>').Append(Ip(p.Dst)).Append(p.Proto).Append(':').Append(p.SPort).Append(':').Append(p.DPort).Append(':').Append(p.Seq).Append(':').Append(p.Flags).Append(':').Append(p.Payload.Length).Append(':');
            for (int i = 0; i < Math.Min(24, p.Payload.Length); i++) k.Append(p.Payload[i].ToString("x2"));
            string key = k.ToString(); DateTime prev;
            if (dedupe.TryGetValue(key, out prev) && Math.Abs((p.Utc - prev).TotalMilliseconds) < 200) { duplicates++; return; }
            dedupe[key] = p.Utc;

            if (p.Utc < firstPkt) firstPkt = p.Utc;
            if (p.Utc > lastPkt) lastPkt = p.Utc;
            if (p.Proto == 17 && p.SPort == 53) ParseDns(p.Payload);

            bool outbound = IsLocal(p.Src) && !IsLocal(p.Dst);
            bool inbound = IsLocal(p.Dst) && !IsLocal(p.Src);
            if (!outbound && !inbound) return;
            byte[] local = outbound ? p.Src : p.Dst, remote = outbound ? p.Dst : p.Src;
            if (Uninteresting(remote)) return;
            string proto = p.Proto == 6 ? "TCP" : p.Proto == 17 ? "UDP" : ("IP" + p.Proto);
            int lport = outbound ? p.SPort : p.DPort, rport = outbound ? p.DPort : p.SPort;
            string ck = proto + "|" + Ip(local) + "|" + lport + "|" + Ip(remote) + "|" + rport;
            Conn c;
            if (!conns.TryGetValue(ck, out c)) { c = new Conn { Proto = proto, Local = Ip(local), Remote = Ip(remote), LPort = lport, RPort = rport, First = p.Utc }; conns[ck] = c; }
            if (p.Utc < c.First) c.First = p.Utc;
            if (p.Utc > c.Last) c.Last = p.Utc;
            Dir d = outbound ? c.Out : c.In;
            if (p.Proto == 6)
            {
                if ((p.Flags & 0x02) != 0) { d.SetBase(p.Seq + 1); if (outbound) c.SawSyn = true; }
                d.Add(p.Utc, p.Seq, p.Payload, true);
            }
            else
            {
                d.Packets++;
                if (p.Payload.Length > 0) d.Chunks.Add(new KeyValuePair<DateTime, long>(p.Utc, p.Payload.Length));
            }
        }

        void ParseDns(byte[] m)
        {
            try
            {
                if (m.Length < 12 || (m[2] & 0x80) == 0) return;
                int qd = m[4] << 8 | m[5], an = m[6] << 8 | m[7];
                int o = 12; string qname = null;
                for (int i = 0; i < qd; i++) { string n = Name(m, ref o); if (qname == null) qname = n; o += 4; }
                for (int i = 0; i < an && o + 10 <= m.Length; i++)
                {
                    string n = Name(m, ref o);
                    int type = m[o] << 8 | m[o + 1], rdl = m[o + 8] << 8 | m[o + 9];
                    o += 10;
                    if (o + rdl > m.Length) return;
                    if ((type == 1 && rdl == 4) || (type == 28 && rdl == 16))
                    {
                        var a = new byte[rdl]; Buffer.BlockCopy(m, o, a, 0, rdl);
                        dns[Ip(a)] = qname ?? n;
                    }
                    o += rdl;
                }
            }
            catch { }
        }

        static string Name(byte[] m, ref int o)
        {
            var parts = new List<string>(); int p = o; bool jumped = false; int guard = 0;
            while (p < m.Length && guard++ < 64)
            {
                int l = m[p];
                if (l == 0) { p++; break; }
                if ((l & 0xC0) == 0xC0) { if (!jumped) o = p + 2; p = (l & 0x3F) << 8 | m[p + 1]; jumped = true; continue; }
                parts.Add(Encoding.ASCII.GetString(m, p + 1, Math.Min(l, m.Length - p - 1)));
                p += l + 1;
            }
            if (!jumped) o = p;
            return string.Join(".", parts.ToArray());
        }

        /// <summary>TLS records / HTTP request lines of the outbound stream.</summary>
        static void Inspect(Conn c)
        {
            c.TlsOut.Clear();
            DateTime[] t;
            byte[] s = c.Out.Stream(out t);
            if (s.Length < 5) return;
            if (s[0] == 0x16 && s[1] == 0x03)
            {
                int p = 0;
                while (p + 5 <= s.Length)
                {
                    int type = s[p], len = s[p + 3] << 8 | s[p + 4];
                    if (type < 20 || type > 24) break;
                    int end = p + 5 + len;
                    if (type == 22 && c.Sni == null && p + 9 < s.Length && s[p + 5] == 1) c.Sni = Sni(s, p + 5, Math.Min(end, s.Length));
                    if (end > s.Length) break;
                    if (type == 23) c.TlsOut.Add(new KeyValuePair<DateTime, long>(t[end - 1], len));
                    p = end;
                }
            }
            else if (s[0] >= 'A' && s[0] <= 'Z')
            {
                string txt = Encoding.ASCII.GetString(s, 0, Math.Min(s.Length, 65536));
                var lines = new List<string>();
                foreach (var block in txt.Split(new[] { "\r\n\r\n" }, StringSplitOptions.None))
                {
                    var hl = block.Split(new[] { "\r\n" }, StringSplitOptions.None);
                    string first = hl[0];
                    int sp = first.IndexOf(' ');
                    if (sp < 3 || sp > 8 || !first.Contains(" HTTP/")) continue;
                    string host = hl.Skip(1).FirstOrDefault(x => x.StartsWith("Host:", StringComparison.OrdinalIgnoreCase));
                    lines.Add(Clip(first, 160) + (host != null ? "  [" + Clip(host.Substring(5).Trim(), 80) + "]" : ""));
                    if (lines.Count >= 10) break;
                }
                if (lines.Count > 0) c.Http = string.Join(" | ", lines.ToArray());
            }
        }

        static string Sni(byte[] s, int hs, int end)
        {
            try
            {
                int p = hs + 4 + 2 + 32;               // handshake header, version, random
                p += 1 + s[p];                          // session id
                p += 2 + (s[p] << 8 | s[p + 1]);        // cipher suites
                p += 1 + s[p];                          // compression
                int extEnd = p + 2 + (s[p] << 8 | s[p + 1]); p += 2;
                extEnd = Math.Min(extEnd, end);
                while (p + 4 <= extEnd)
                {
                    int et = s[p] << 8 | s[p + 1], el = s[p + 2] << 8 | s[p + 3];
                    if (et == 0 && p + 9 <= extEnd)
                    {
                        int nl = s[p + 7] << 8 | s[p + 8];
                        if (p + 9 + nl <= extEnd) return Encoding.ASCII.GetString(s, p + 9, nl);
                    }
                    p += 4 + el;
                }
            }
            catch { }
            return null;
        }

        static string Clip(string s, int n) { if (s == null) return ""; s = s.Replace('\r', ' ').Replace('\n', ' '); return s.Length <= n ? s : s.Substring(0, n - 3) + "..."; }

        string Who(Conn c)
        {
            if (Owners == null) return "?";
            List<Owner> l;
            string key = c.Proto == "TCP" ? Poller.TcpKey(c.LPort, c.Remote, c.RPort) : Poller.UdpKey(c.LPort);
            if (!Owners.Seen.TryGetValue(key, out l) || l.Count == 0) return "? (closed before the poller saw it)";
            return string.Join(" / ", l.Select(o => "PID " + o.Pid + " " + (o.Image ?? "?")).ToArray());
        }

        string Name(Conn c)
        {
            string n;
            if (c.Sni != null) return c.Sni;
            if (dns.TryGetValue(c.Remote, out n)) return n + " (DNS)";
            return "";
        }

        static string L(DateTime utc) { return utc.ToLocalTime().ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture); }
        static string LD(DateTime utc) { return utc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture); }
        static string B(long n) { return n.ToString("N0", CultureInfo.InvariantCulture) + " B"; }

        public static FileFact Measure(string path)
        {
            var f = new FileFact { Path = path };
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    f.Size = fs.Length;
                    if (fs.Length <= 64L * 1024 * 1024)
                    {
                        var ms = new MemoryStream();
                        using (var z = new DeflateStream(ms, CompressionLevel.Optimal, true)) fs.CopyTo(z);
                        f.Deflated = ms.Length;
                    }
                }
            }
            catch (Exception e) { f.Error = e.Message; }
            return f;
        }

        public string Report()
        {
            foreach (var c in conns.Values) if (c.Proto == "TCP") Inspect(c);
            var sb = new StringBuilder();
            Action<string> W = s => sb.AppendLine(s);
            var tz = TimeZoneInfo.Local.GetUtcOffset(DateTime.Now);
            W("SpyCut sandbox: what left this machine, and when");
            W(new string('=', 78));
            W("Written:   " + LD(DateTime.UtcNow) + "   (all times local, UTC" + (tz < TimeSpan.Zero ? "-" : "+") + tz.ToString(@"hh\:mm") + ")");
            W("Capture:   " + (packets == 0 ? "no packets yet" : LD(firstPkt) + "  ->  " + LD(lastPkt)) + "   " + packets + " packets (" + duplicates + " duplicate copies ignored), " + Sources.Count + " file(s)");
            if (CaptureStartUtc != DateTime.MinValue) W("           packet capture running since " + LD(CaptureStartUtc));
            foreach (var g in Gaps) W("           CAPTURE GAP " + L(g.FromUtc) + " -> " + L(g.ToUtc) + " (" + (g.ToUtc - g.FromUtc).TotalMilliseconds.ToString("0") + " ms; file rotation: packets in this gap are missing)");
            W("Local:     " + (LocalAddresses.Count > 0 ? string.Join(", ", LocalAddresses.ToArray()) : "private/link-local addresses"));
            foreach (var w in Warnings.Take(10)) W("Warning:   " + w);
            W("Counted:   unique TCP payload bytes (retransmissions counted once), UDP payload bytes. Outbound packets");
            W("           that the lockdown blocks never reach the network card, so they are not in the capture.");
            W("");

            var incidents = Markers.Where(m => m.Incident != null).GroupBy(m => m.Incident).OrderBy(g => g.Min(m => m.Utc)).ToList();
            var all = conns.Values.OrderBy(c => c.First).ToList();
            if (incidents.Count == 0) W("No SpyCut incident yet: below is everything captured so far.");

            foreach (var inc in incidents)
            {
                var reads = inc.Where(m => m.Kind == "read").OrderBy(m => m.Utc).ToList();
                var lock_ = inc.Where(m => m.Kind == "lockdown").OrderBy(m => m.Utc).FirstOrDefault();
                DateTime from = reads.Count > 0 ? reads[0].Utc : inc.Min(m => m.Utc);
                DateTime to = lock_ != null ? lock_.Utc : (packets > 0 ? lastPkt.AddTicks(1) : DateTime.UtcNow);
                W("INCIDENT " + inc.Key);
                W(new string('-', 78));
                foreach (var m in inc.OrderBy(m => m.Utc)) W("  " + L(m.Utc) + "  " + (m.Kind == "lockdown" ? "NETWORK LOCKED: " : m.Kind == "read" ? "READ  " : m.Kind == "relaunch" ? "RELAUNCH  " : "") + Clip(m.Text, 150));
                if (lock_ == null) W("  (no successful lockdown recorded: Test mode, or it failed; the window runs to the end of the capture)");
                W("");
                W("  Window: first read " + L(from) + "  ->  " + (lock_ != null ? "lockdown " + L(to) : "end of capture " + L(to)) + "  =  " + (to - from).TotalMilliseconds.ToString("0") + " ms");
                if (CaptureStartUtc != DateTime.MinValue && CaptureStartUtc > from) W("  WARNING: the capture started after the first read; this window is incomplete.");
                foreach (var g in Gaps) if (g.FromUtc < to && g.ToUtc > from) W("  WARNING: capture gap " + L(g.FromUtc) + " -> " + L(g.ToUtc) + " falls inside this window.");
                W("");
                W("  Uploaded in that window (per connection, outbound to non-local addresses):");
                long tot = 0, totTls = 0, maxConn = 0;
                foreach (var c in all)
                {
                    long o = c.Out.Between(from, to), i = c.In.Between(from, to), tl = c.TlsOutBetween(from, to);
                    if (o == 0 && i == 0) continue;
                    tot += o; totTls += tl; maxConn = Math.Max(maxConn, o);
                    W("    " + L(c.First) + "  " + c.Proto + " " + c.Remote + ":" + c.RPort + "  " + Name(c));
                    W("        out " + B(o) + (c.TlsOut.Count > 0 || c.Sni != null ? " (TLS application data " + B(tl) + ")" : "") + ", in " + B(i) + "   " + Who(c));
                }
                if (tot == 0) W("    nothing");
                W("  TOTAL out in the window: " + B(tot) + (totTls > 0 ? "  (TLS application data " + B(totTls) + ")" : "") + "; largest single connection " + B(maxConn));
                W("");
                var files = Files.Select(Measure).ToList();
                if (files.Count > 0)
                {
                    W("  Could the files it read have left in full? (upper bound: the whole window's upload)");
                    foreach (var f in files)
                    {
                        if (f.Size < 0) { W("    " + f.Path + ": " + (f.Error ?? "not found")); continue; }
                        long min = f.Deflated >= 0 ? Math.Min(f.Size, f.Deflated) : f.Size;
                        string verdict = tot < min ? "NO: less was sent than even its compressed size" : "POSSIBLE: enough bytes left to carry it";
                        W("    " + f.Path);
                        W("        " + B(f.Size) + " on disk, ~" + B(min) + " compressed  ->  " + verdict);
                    }
                    W("    (Compressed size uses Deflate; a stronger compressor may do somewhat better. Random/encrypted");
                    W("     content does not compress. Bytes sent BEFORE the first read cannot contain the file.)");
                    W("");
                }
                if (lock_ != null)
                {
                    long ao = 0, ai = 0; int ac = 0;
                    var after = new List<string>();
                    foreach (var c in all)
                    {
                        long o = c.Out.Between(to, DateTime.MaxValue), i = c.In.Between(to, DateTime.MaxValue);
                        int pk = 0; foreach (var ch in c.Out.Chunks) if (ch.Key >= to) pk++;
                        if (o > 0) { ac++; after.Add("    " + c.Proto + " " + c.Remote + ":" + c.RPort + " " + Name(c) + "  out " + B(o) + "  " + Who(c)); }
                        ao += o; ai += i;
                    }
                    W("  After the lockdown (" + L(to) + "): outbound payload on the wire " + B(ao) + (ao == 0 ? "  -> nothing got out after the cut" : "  -> LEAK AFTER THE CUT, see below") + "; inbound " + B(ai) + " (arrives at the card, dropped by the firewall above it)");
                    foreach (var a in after.Take(20)) W(a);
                    W("");
                }
            }

            // per-second timeline
            W("TIMELINE (per second; out/in = payload bytes to/from non-local addresses)");
            W(new string('-', 78));
            if (packets == 0 && Markers.Count == 0) W("  empty");
            else
            {
                DateTime start = packets > 0 ? firstPkt : Markers.Min(m => m.Utc);
                DateTime end = packets > 0 ? lastPkt : Markers.Max(m => m.Utc);
                if (Markers.Count > 0) { start = new[] { start, Markers.Min(m => m.Utc) }.Min(); end = new[] { end, Markers.Max(m => m.Utc) }.Max(); }
                var outs = new SortedDictionary<long, long>(); var ins = new SortedDictionary<long, long>(); var peers = new Dictionary<long, Dictionary<string, long>>();
                Func<DateTime, long> sec = d => d.Ticks / TimeSpan.TicksPerSecond;
                foreach (var c in all)
                {
                    foreach (var ch in c.Out.Chunks)
                    {
                        long s = sec(ch.Key); long v; outs.TryGetValue(s, out v); outs[s] = v + ch.Value;
                        Dictionary<string, long> pd; if (!peers.TryGetValue(s, out pd)) { pd = new Dictionary<string, long>(); peers[s] = pd; }
                        string pn = (Name(c) != "" ? Name(c) : c.Remote) + ":" + c.RPort; long pv; pd.TryGetValue(pn, out pv); pd[pn] = pv + ch.Value;
                    }
                    foreach (var ch in c.In.Chunks) { long s = sec(ch.Key); long v; ins.TryGetValue(s, out v); ins[s] = v + ch.Value; }
                }
                var marks = Markers.GroupBy(m => sec(m.Utc)).ToDictionary(g => g.Key, g => g.OrderBy(m => m.Utc).ToList());
                int lines = 0, quiet = 0;
                for (long s = sec(start); s <= sec(end); s++)
                {
                    long o, i; outs.TryGetValue(s, out o); ins.TryGetValue(s, out i);
                    List<Marker> ml; marks.TryGetValue(s, out ml);
                    if (o == 0 && i == 0 && ml == null) { quiet++; continue; }
                    if (quiet > 0) { W("  ... " + quiet + " quiet second(s)"); quiet = 0; }
                    if (++lines > MaxTimelineLines) { W("  ... (truncated)"); break; }
                    string t = new DateTime(s * TimeSpan.TicksPerSecond, DateTimeKind.Utc).ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
                    string top = "";
                    Dictionary<string, long> pd;
                    if (o > 0 && peers.TryGetValue(s, out pd)) top = "  -> " + string.Join(", ", pd.OrderByDescending(x => x.Value).Take(3).Select(x => x.Key + " " + B(x.Value)).ToArray());
                    W("  " + t + "  out " + B(o).PadLeft(12) + "  in " + B(i).PadLeft(12) + top);
                    if (ml != null) foreach (var m in ml) W("            <<< " + L(m.Utc) + " " + (m.Kind == "lockdown" ? "NETWORK LOCKED" : m.Kind.ToUpperInvariant()) + ": " + Clip(m.Text, 110));
                }
                if (quiet > 0) W("  ... " + quiet + " quiet second(s)");
            }
            W("");

            W("ALL CONNECTIONS (" + all.Count + ")");
            W(new string('-', 78));
            foreach (var c in all)
            {
                W("  " + L(c.First) + " - " + L(c.Last) + "  " + c.Proto + " :" + c.LPort + " -> " + c.Remote + ":" + c.RPort + "  " + Name(c));
                W("      out " + B(c.Out.Total) + " / " + c.Out.Packets + " pkts, in " + B(c.In.Total) + " / " + c.In.Packets + " pkts" + (c.TlsOut.Count > 0 ? ", TLS app data out " + B(c.TlsOut.Sum(x => x.Value)) : "") + (c.Proto == "TCP" && !c.SawSyn ? " (started before the capture)" : "") + "   " + Who(c));
                if (c.Http != null) W("      HTTP: " + Clip(c.Http, 300));
            }
            return sb.ToString();
        }
    }
}
