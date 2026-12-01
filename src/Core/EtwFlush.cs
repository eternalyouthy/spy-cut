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

        /// <summary>One flush of the named session. Returns the Win32 error code (0 = success).</summary>
        public static uint FlushOnce(string sessionName)
        {
            // EVENT_TRACE_PROPERTIES: 120 bytes on 64-bit (LoggerThreadId is a HANDLE), 116 on 32-bit;
            // the logger name and log file name buffers follow it.
            int structSize = IntPtr.Size == 8 ? 120 : 116;
            int loggerNameOffset = structSize;
            int logFileNameOffset = structSize + MaxNameChars * 2;
            int total = logFileNameOffset + MaxNameChars * 2;
            IntPtr p = Marshal.AllocHGlobal(total);
            try
            {
                for (int i = 0; i < total; i += 4) Marshal.WriteInt32(p, i, 0);
                Marshal.WriteInt32(p, 0, total);                               // Wnode.BufferSize
                Marshal.WriteInt32(p, structSize - 8, logFileNameOffset);      // LogFileNameOffset
                Marshal.WriteInt32(p, structSize - 4, loggerNameOffset);       // LoggerNameOffset
                return ControlTraceW(0, sessionName, p, EVENT_TRACE_CONTROL_FLUSH);
            }
            finally { Marshal.FreeHGlobal(p); }
        }

        public void Start()
        {
            if (_thread != null || IntervalMs <= 0) return;
            _stop.Reset();
            StoppedReason = null;
            _thread = new Thread(Loop) { IsBackground = true, Name = "SpyCut.Flush", Priority = ThreadPriority.AboveNormal };
            _thread.Start();
        }

        void Loop()
        {
            int consecutive = 0;
            while (!_stop.WaitOne(Math.Max(10, IntervalMs)))
            {
                uint rc;
                try { rc = FlushOnce(SessionName); }
                catch (Exception ex) { StoppedReason = "flush failed: " + ex.Message; return; }
                if (rc == 0) { Interlocked.Increment(ref Flushes); consecutive = 0; continue; }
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

        public void Stop()
        {
            _stop.Set();
            if (_thread != null) { _thread.Join(2000); _thread = null; }
        }

        public void Dispose() { Stop(); }
    }
}
