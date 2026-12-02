// SpyCut.Core - SecurityLogFlusher: shortens the delivery delay of Security events.
//
// Security audit events reach the Event Log service through the ETW session "EventLog-Security".
// That session hands a buffer to the service only when the buffer is full or its flush timer fires
// (1 s by default). On a quiet machine a 4663 therefore waits most of a second before any subscriber,
// including our watcher, can see it. Measured in CI: ~0.9 s of the ~0.9 s from the read to the kill.
//
// ControlTrace(EVENT_TRACE_CONTROL_FLUSH) asks the session to hand over its partly filled buffers
// now. Doing that every IntervalMs bounds the delay without changing any system setting (no registry,
// no reboot, nothing to undo at uninstall). If Windows refuses (access denied, session missing), the
// flusher stops and records why; detection keeps working with the default delay.
using System;
using System.Runtime.InteropServices;
using System.Threading;

namespace SpyCut.Core
{
    public sealed class SecurityLogFlusher : IDisposable
    {
        const uint EVENT_TRACE_CONTROL_FLUSH = 3;
        const int MaxNameChars = 1024;

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern uint ControlTraceW(ulong sessionHandle, string sessionName, IntPtr properties, uint controlCode);

        public string SessionName = "EventLog-Security";
        public int IntervalMs = 100;
        public long Flushes, Failures;
        public uint LastError;
        public string StoppedReason;          // why the flusher gave up (null while running or never started)
        public bool Running { get { return _thread != null && _thread.IsAlive; } }

        Thread _thread;
        readonly ManualResetEvent _stop = new ManualResetEvent(false);

        // EVENT_TRACE_PROPERTIES (evntrace.h). WNODE_HEADER holds a ULONG64, so the struct is 8-byte aligned and
        // 120 bytes on 32-bit and 64-bit alike; only LoggerThreadId (a HANDLE) moves the two name offsets.
        const int StructSize = 120;
        const int OffWnodeFlags = 44, OffEventsLost = 88, OffRealTimeBuffersLost = 100;
        static int OffLogFileNameOffset { get { return IntPtr.Size == 8 ? 112 : 108; } }
        static int OffLoggerNameOffset { get { return IntPtr.Size == 8 ? 116 : 112; } }
        const int WNODE_FLAG_TRACED_GUID = 0x00020000;
        const int BufferBytes = StructSize + 2 * MaxNameChars * 2;

        /// <summary>Lost-event counters the session reported on the last successful flush.</summary>
        public long EventsLost, RealTimeBuffersLost;

        static void Prepare(IntPtr p)
        {
            for (int i = 0; i < BufferBytes; i += 4) Marshal.WriteInt32(p, i, 0);
            Marshal.WriteInt32(p, 0, BufferBytes);                                     // Wnode.BufferSize
            Marshal.WriteInt32(p, OffWnodeFlags, WNODE_FLAG_TRACED_GUID);              // Wnode.Flags
            Marshal.WriteInt32(p, OffLoggerNameOffset, StructSize);                    // LoggerNameOffset
            Marshal.WriteInt32(p, OffLogFileNameOffset, StructSize + MaxNameChars * 2); // LogFileNameOffset
        }

        /// <summary>One flush of the named session. Returns the Win32 error code (0 = success).</summary>
        public static uint FlushOnce(string sessionName)
        {
            IntPtr p = Marshal.AllocHGlobal(BufferBytes);
            try { Prepare(p); return ControlTraceW(0, sessionName, p, EVENT_TRACE_CONTROL_FLUSH); }
            finally { Marshal.FreeHGlobal(p); }
        }

        public void Start()
        {
            if (_thread != null || IntervalMs <= 0) return;
            _stop.Reset();
            StoppedReason = null;
            _thread = new Thread(Loop) { IsBackground = true, Name = "SpyCut.Flush" };
            _thread.Start();
        }

        void Loop()
        {
            int consecutive = 0;
            IntPtr p = Marshal.AllocHGlobal(BufferBytes);           // one buffer for the life of the thread
            try
            {
                while (!_stop.WaitOne(Math.Max(10, IntervalMs)))
                {
                    uint rc;
                    try { Prepare(p); rc = ControlTraceW(0, SessionName, p, EVENT_TRACE_CONTROL_FLUSH); }
                    catch (Exception ex) { StoppedReason = "flush failed: " + ex.Message; return; }
                    if (rc == 0)
                    {
                        Interlocked.Increment(ref Flushes); consecutive = 0;
                        // The session writes its statistics back: keep the loss counters for the heartbeat.
                        Interlocked.Exchange(ref EventsLost, (uint)Marshal.ReadInt32(p, OffEventsLost));
                        Interlocked.Exchange(ref RealTimeBuffersLost, (uint)Marshal.ReadInt32(p, OffRealTimeBuffersLost));
                        continue;
                    }
                    Interlocked.Increment(ref Failures);
                    LastError = rc;
                    // Access denied / no such session on the first try: this Windows does not allow it.
                    // Anything else: give up after a run of failures rather than spin.
                    if ((Flushes == 0 && (rc == 5 || rc == 4201)) || ++consecutive >= 50)
                    {
                        StoppedReason = "ControlTrace(FLUSH) on " + SessionName + " failed with error " + rc;
                        return;
                    }
                }
            }
            finally { Marshal.FreeHGlobal(p); }
        }

        public void Stop()
        {
            _stop.Set();
            if (_thread != null) { _thread.Join(2000); _thread = null; }
        }

        public void Dispose() { Stop(); }
    }
}
