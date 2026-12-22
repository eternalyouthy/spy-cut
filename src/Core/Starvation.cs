// SpyCut.Core - staying fast while something overloads the PC (D50)
//   OwnPriority - the watcher's own priority and the memory it keeps; nothing is taken from other programs
//   LagMeter    - how late do events reach us? Late for longer than Windows explains is a sign of tampering

using System;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace SpyCut.Core
{
    public static class OwnPriority
    {
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentThread();
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetThreadPriority(IntPtr thread, int priority);
        [DllImport("kernel32.dll")] static extern int GetThreadPriority(IntPtr thread);
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool SetProcessWorkingSetSizeEx(IntPtr process, IntPtr min, IntPtr max, uint flags);

        const int THREAD_PRIORITY_TIME_CRITICAL = 15;
        const uint HARDWS_MIN_ENABLE = 1, HARDWS_MAX_DISABLE = 8;

        /// <summary>What was reached, for the heartbeat.</summary>
        public static bool High, Responder;
        public static int KeptMB;
        public static string Error;

        /// <summary>
        /// High priority class (never realtime) and a guaranteed part of the memory. Child processes start with normal
        /// priority all the same: Windows does not pass this class on.
        /// </summary>
        public static bool RaiseProcess(int keepMB)
        {
            Error = null;
            try { using (var p = Process.GetCurrentProcess()) { p.PriorityClass = ProcessPriorityClass.High; High = p.PriorityClass == ProcessPriorityClass.High; } }
            catch (Exception ex) { High = false; Error = "priority: " + ex.Message; }
            try
            {
                Privileges.Enable("SeIncreaseWorkingSetPrivilege");
                long min = (long)keepMB << 20;
                if (SetProcessWorkingSetSizeEx(GetCurrentProcess(), new IntPtr(min), new IntPtr(min * 8), HARDWS_MIN_ENABLE | HARDWS_MAX_DISABLE)) KeptMB = keepMB;
                else { KeptMB = 0; Error = (Error == null ? "" : Error + "; ") + "working set: error " + Marshal.GetLastWin32Error(); }
            }
            catch (Exception ex) { KeptMB = 0; Error = (Error == null ? "" : Error + "; ") + "working set: " + ex.Message; }
            return High && KeptMB > 0;
        }

        /// <summary>For the calling thread: it runs before every thread of a normal program.</summary>
        public static bool RaiseThisThread()
        {
            bool ok = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
            Responder = ok && GetThreadPriority(GetCurrentThread()) == THREAD_PRIORITY_TIME_CRITICAL;
            return Responder;
        }

        /// <summary>Compiles the methods the response needs now, so that the first response does not wait for it. Returns how many.</summary>
        public static int Prepare(params Type[] types)
        {
            int n = 0;
            foreach (var t in types)
                foreach (var m in t.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly))
                {
                    if (m.IsAbstract || m.ContainsGenericParameters) continue;
                    try { RuntimeHelpers.PrepareMethod(m.MethodHandle); n++; } catch { }
                }
            return n;
        }
    }

    public sealed class LagReport
    {
        public DateTime Utc;
        public double LagMs;              // the longest delay of the run
        public int Events;                // late events in a row
        public string Where;              // delivery (Windows -> SpyCut) | queue (inside SpyCut)
        public bool ReadPending;          // a read of protected data was being answered at that moment
    }

    /// <summary>
    /// Several late events in a row, or one very late one, mean that something keeps us from seeing in time. Not
    /// counted: the first minute, the first minutes after boot, and the time after sleep or a change of the clock.
    /// </summary>
    public sealed class LagMeter
    {
        public int SustainedMs = 500;     // this late ...
        public int SustainedEvents = 3;   // ... so many times in a row ...
        public int SpanMs = 500;          // ... over at least this time (one hiccup delays many events at once)
        public int SingleMs = 2000;       // or a single event this late
        public int UsualMs;               // the normal delay of this PC's event log; added to both limits
        public int QuietMs = 60000;       // after the start, after sleep, and between two reports
        public int BootMs = 180000;
        public Func<long> AwakeMs = () => AwakeClock.AwakeMs;
        public Func<long> UpMs = () => AwakeClock.UpMs;

        sealed class Run { public int Count; public DateTime From; public double Max; }

        readonly object _lock = new object();
        readonly double[] _last = new double[1024];
        readonly Run _delivery = new Run(), _queue = new Run();
        int _n;
        long _quietUntil = -1, _awake;
        DateTime _utc;
        public long Count, Reports;
        public double Max;

        /// <summary>An event written at eventUtc reached us at receivedUtc. Returns a report if that is a sign of starvation.</summary>
        public LagReport NoteDelivery(DateTime eventUtc, DateTime receivedUtc)
        {
            return Note(_delivery, "delivery", (receivedUtc - eventUtc).TotalMilliseconds, receivedUtc, UsualMs);
        }

        /// <summary>A read waited this long for a responder that had nothing else to do.</summary>
        public LagReport NoteQueue(double ms, DateTime nowUtc) { return Note(_queue, "queue", ms, nowUtc, 0); }

        LagReport Note(Run run, string where, double ms, DateTime utc, int usual)
        {
            if (ms < 0) ms = 0;
            lock (_lock)
            {
                long awake = AwakeMs();
                if (_quietUntil < 0) _quietUntil = awake + QuietMs;
                else if (Math.Abs((utc - _utc).TotalMilliseconds - (awake - _awake)) > 2000 && _utc != default(DateTime))
                {
                    // The clock went on without us: sleep, or somebody set it. Old events arrive late for a good reason.
                    _quietUntil = Math.Max(_quietUntil, awake + QuietMs);
                    _delivery.Count = _queue.Count = 0;
                }
                _utc = utc; _awake = awake;
                bool quiet = awake < _quietUntil || UpMs() < BootMs;
                if (!quiet)
                {
                    _last[_n++ % _last.Length] = ms; Count++;
                    if (ms > Max) Max = ms;
                }
                if (ms <= SustainedMs + usual) { run.Count = 0; return null; }
                if (run.Count++ == 0) { run.From = utc; run.Max = 0; }
                run.Max = Math.Max(run.Max, ms);
                if (quiet) { run.Count = 0; return null; }
                bool late = ms > SingleMs + usual || (run.Count >= SustainedEvents && (utc - run.From).TotalMilliseconds >= SpanMs);
                if (!late) return null;
                var r = new LagReport { Utc = utc, LagMs = Math.Round(run.Max), Events = run.Count, Where = where };
                run.Count = 0; _quietUntil = awake + QuietMs; Reports++;
                return r;
            }
        }

        /// <summary>Delay (ms) below which this part of the last 1024 events stayed; -1 = no events yet.</summary>
        public double Percentile(double p)
        {
            double[] a;
            lock (_lock) { int n = Math.Min(_n, _last.Length); if (n == 0) return -1; a = new double[n]; Array.Copy(_last, a, n); }
            Array.Sort(a);
            return Math.Round(a[Math.Max(0, (int)Math.Ceiling(p * a.Length) - 1)], 1);
        }
    }
}
