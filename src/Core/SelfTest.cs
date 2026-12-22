// SpyCut.Core - can SpyCut still see? (D62)
//   AwakeClock   - time that does not run while the PC sleeps, so an old heartbeat after a night's sleep is not a frozen watcher
//   CanaryReads  - reads of our own test file, seen by the pump
//   SelfProbe    - what the test process does: reads that file, sends a few bytes to itself, asks for a name offline
//   SelfTest     - starts the test process and checks that every sensor reported it
//   CrashNote    - an unhandled exception leaves a note, so our own crash is not taken for an attack

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace SpyCut.Core
{
    public static class AwakeClock
    {
        [DllImport("kernel32.dll")] static extern bool QueryUnbiasedInterruptTime(out ulong time);
        [DllImport("kernel32.dll")] static extern ulong GetTickCount64();

        /// <summary>Milliseconds since boot without sleep and hibernation. Changes of the clock do not move it.</summary>
        public static long AwakeMs { get { ulong t; return QueryUnbiasedInterruptTime(out t) ? (long)(t / 10000) : (long)GetTickCount64(); } }

        /// <summary>Milliseconds since boot, sleep included.</summary>
        public static long UpMs { get { return (long)GetTickCount64(); } }
    }

    public sealed class CanaryReads
    {
        struct Read { public int Pid; public DateTime Utc; }
        readonly Queue<Read> _reads = new Queue<Read>();
        volatile string _path;
        public long Count;

        /// <summary>The test file; null = no self-test.</summary>
        public string Path { get { return _path; } set { _path = string.IsNullOrEmpty(value) ? null : PathNorm.Normalize(value); } }

        /// <summary>
        /// True if this is a read of the test file. Such a read is never an alert, whoever made it (a backup tool, an
        /// antivirus): the file holds nothing. Only the test process counts for the test, see Seen.
        /// </summary>
        public bool Note(RawEvent e)
        {
            string p = _path;
            if (p == null || string.IsNullOrEmpty(e.ObjectName)) return false;
            if (!string.Equals(p, PathNorm.Normalize(e.ObjectName), StringComparison.OrdinalIgnoreCase)) return false;
            Interlocked.Increment(ref Count);
            lock (_reads)
            {
                _reads.Enqueue(new Read { Pid = e.ProcessId, Utc = e.TimeUtc });
                while (_reads.Count > 64) _reads.Dequeue();
            }
            return true;
        }

        /// <summary>Did this very process read it? (Process ID and time: never a name or a path.)</summary>
        public bool Seen(int pid, DateTime startedUtc)
        {
            lock (_reads) foreach (var r in _reads) if (r.Pid == pid && r.Utc >= startedUtc.AddSeconds(-1)) return true;
            return false;
        }
    }

    public static class SelfProbe
    {
        const uint NO_WIRE_QUERY = 0x10;
        [DllImport("dnsapi.dll", CharSet = CharSet.Unicode, EntryPoint = "DnsQuery_W")]
        static extern int DnsQuery(string name, ushort type, uint options, IntPtr extra, out IntPtr results, IntPtr reserved);
        [DllImport("dnsapi.dll")] static extern void DnsRecordListFree(IntPtr list, int type);

        public const string Name = "spycut-selftest.localhost";
        public const int ReadFailed = 1, SendFailed = 2;

        /// <summary>Runs inside the test process. Nothing leaves the PC. Returns what it could not do (bit mask).</summary>
        public static int Run(string canary)
        {
            int failed = 0;
            try { using (var f = new FileStream(canary, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) f.ReadByte(); }
            catch { failed |= ReadFailed; }
            try
            {
                using (var u = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
                    u.Send(Encoding.ASCII.GetBytes("SpyCut self-test"), 16, (IPEndPoint)u.Client.LocalEndPoint);
            }
            catch { failed |= SendFailed; }
            // Windows records the question although "no wire query" keeps it on this PC. The answer does not matter.
            try { IntPtr r; if (DnsQuery(Name, 1, NO_WIRE_QUERY, IntPtr.Zero, out r, IntPtr.Zero) == 0 && r != IntPtr.Zero) DnsRecordListFree(r, 1); } catch { }
            return failed;
        }
    }

    public sealed class SelfTestResult
    {
        public DateTime StartedUtc, FinishedUtc;
        public int ProbePid;
        public DateTime ProbeStartUtc;
        public bool Files, Processes, Network, Names;
        public bool Conclusive;           // the test process did its part and the PC did not sleep meanwhile
        public string Problem;            // why not
        public double Ms;
    }

    public sealed class SelfTest
    {
        readonly Pump _pump;
        readonly NetAccounting _net;
        Thread _thread;
        volatile SelfTestResult _result;
        public int ExitTimeoutMs = 60000;       // a busy PC right after boot needs its time to start PowerShell
        SelfTestResult _missed;                 // the last test whose events did not come in time

        public SelfTest(Pump pump, NetAccounting net) { _pump = pump; _net = net; }

        public bool Busy { get { return _thread != null; } }

        /// <summary>Starts the test process on its own thread; the caller polls Take().</summary>
        public void Begin(string exe, string arguments, int eventTimeoutMs)
        {
            if (Busy) return;
            _result = null;
            _thread = new Thread(() => { SelfTestResult r; try { r = Run(exe, arguments, eventTimeoutMs); } catch (Exception ex) { r = new SelfTestResult { FinishedUtc = DateTime.UtcNow, Problem = ex.Message }; } _result = r; })
            { IsBackground = true, Name = "SpyCut.SelfTest" };
            _thread.Start();
        }

        /// <summary>The result once it is there (then the next test may begin), else null.</summary>
        public SelfTestResult Take()
        {
            var r = _result;
            if (r == null) return null;
            _thread.Join(1000);
            _thread = null; _result = null;
            return r;
        }

        SelfTestResult Run(string exe, string arguments, int eventTimeoutMs)
        {
            var r = new SelfTestResult { StartedUtc = DateTime.UtcNow };
            long awake = AwakeClock.AwakeMs, up = AwakeClock.UpMs;
            var psi = new ProcessStartInfo(exe, arguments) { UseShellExecute = false, CreateNoWindow = true };
            using (var p = Process.Start(psi))
            {
                r.ProbePid = p.Id;
                r.ProbeStartUtc = p.StartTime.ToUniversalTime();
                if (!p.WaitForExit(ExitTimeoutMs))
                {
                    try { p.Kill(); } catch { }
                    r.Problem = "the test process did not finish within " + ExitTimeoutMs / 1000 + " s";
                }
                else if (p.ExitCode != 0) r.Problem = "the test process could not do its part (code " + p.ExitCode + ")";
            }
            long until = AwakeClock.AwakeMs + (r.Problem == null ? eventTimeoutMs : 0);
            while (true)
            {
                bool last = AwakeClock.AwakeMs >= until;
                Look(r);
                if (last || (r.Files && r.Processes && r.Network && r.Names)) break;
                Thread.Sleep(200);
            }
            r.FinishedUtc = DateTime.UtcNow;
            r.Ms = AwakeClock.AwakeMs - awake;
            // Asleep in between: events may be late or the ring may have moved on. Says nothing, test again.
            if (r.Problem == null && (AwakeClock.UpMs - up) - (AwakeClock.AwakeMs - awake) > 5000) r.Problem = "the PC slept during the test";
            // Events of the test before have come in the meantime: the log is slow, not blind.
            if (r.Problem == null && _missed != null && (!r.Files || !r.Processes))
            {
                bool f = _missed.Files, q = _missed.Processes;
                Look(_missed);
                if (_missed.Files && _missed.Processes && !(f && q)) r.Problem = "Windows delivers its events late (busy PC)";
            }
            r.Conclusive = r.Problem == null;
            _missed = r.Conclusive && (!r.Files || !r.Processes) ? r : null;
            return r;
        }

        void Look(SelfTestResult r)
        {
            if (!r.Files) r.Files = _pump.Canary.Seen(r.ProbePid, r.ProbeStartUtc);
            if (!r.Processes)
            {
                var m = _pump.Map.Get(r.ProbePid);
                r.Processes = m != null && m.Source == "event" && Math.Abs((m.CreatedUtc - r.ProbeStartUtc).TotalSeconds) <= 5;
            }
            if (_net == null || (r.Network && r.Names) || !_net.Running) return;
            _net.Trace.Settle(500);
            if (!r.Network) r.Network = _net.Ring.HasSend(r.ProbePid, r.ProbeStartUtc);
            if (!r.Names) r.Names = _net.Ring.HasName(r.ProbePid, SelfProbe.Name);
        }
    }

    public static class CrashNote
    {
        static string _path;

        /// <summary>From now on an unhandled exception of this process, on any thread, is noted in this file.</summary>
        public static void Install(string path)
        {
            bool first = _path == null;
            _path = path;
            if (first) AppDomain.CurrentDomain.UnhandledException += (s, a) => Write(Convert.ToString(a.ExceptionObject));
        }

        public static void Write(string error)
        {
            try
            {
                if (_path == null) return;
                if (error == null) error = "";
                if (error.Length > 4000) error = error.Substring(0, 4000);
                var sb = new StringBuilder();
                foreach (char c in error)
                {
                    if (c == '"' || c == '\\') sb.Append('\\').Append(c);
                    else if (c < ' ') sb.Append("\\u").Append(((int)c).ToString("x4"));
                    else sb.Append(c);
                }
                File.WriteAllText(_path, "{\"utc\":\"" + DateTime.UtcNow.ToString("o") + "\",\"pid\":" + Process.GetCurrentProcess().Id + ",\"error\":\"" + sb + "\"}", new UTF8Encoding(false));
            }
            catch { }
        }
    }
}
