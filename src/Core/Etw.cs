// SpyCut.Core - a real-time event tracing (ETW) session of our own: start, consume, settle, stop.
//
// NetTrace (what did a thief send?) and RecordTrace (what did an installer do?) are built on it. Every field of an event is
// untrusted: any program may write events in the name of a provider.

using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace SpyCut.Core
{
    /// <summary>One event, valid only inside OnEvent. The payload is copied only when somebody asks for it.</summary>
    public struct EtwEvent
    {
        internal IntPtr Raw;
        public Guid Provider;
        public int Id, Version, Pid, Length;
        public DateTime Utc;

        internal IntPtr Payload { get { return Marshal.ReadIntPtr(Raw, IntPtr.Size == 8 ? 96 : 92); } }
        public byte[] Data(int max) { return EtwSession.Copy(Payload, Math.Min(Length, max)); }
        /// <summary>A number at the start of the payload, without copying it.</summary>
        public int Int(int at) { return at + 4 <= Length && Payload != IntPtr.Zero ? Marshal.ReadInt32(Payload, at) : 0; }
        /// <summary>Bytes of a pointer in the payload: that of the program that wrote the event, here the Windows kernel.</summary>
        public int PointerSize { get { return (Marshal.ReadInt16(Raw, 4) & 0x20) != 0 ? 4 : 8; } }
    }

    public abstract class EtwSession : IDisposable
    {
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
        public long Events;
        protected int BufferKb = 64, MinBuffers = 8, MaxBuffers = 64;
        readonly RecordCallback _callback;                     // kept referenced: native code calls it
        ulong _session, _consumer;
        Thread _thread;
        volatile bool _stopping;
        // Our own marker event tells when everything logged before it has arrived. A new provider id per run.
        readonly Guid _markerId = Guid.NewGuid();
        System.Diagnostics.Eventing.EventProvider _marker;
        long _markersSent, _markerSeen;
        readonly object _settle = new object();

        protected EtwSession(string sessionName) { SessionName = sessionName; _callback = OnRecord; }

        /// <summary>Turns the providers on. Not 0: the session is given up; Error says why.</summary>
        protected abstract uint EnableProviders();
        /// <summary>Runs on the consumer thread, called from native code. Exceptions are caught and counted by OnFailure.</summary>
        protected abstract void OnEvent(EtwEvent e);
        protected virtual void OnFailure() { }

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
                    Marshal.WriteInt32(p, 48, BufferKb);                                 // buffer size, KB
                    Marshal.WriteInt32(p, 52, Math.Max(MinBuffers, 2 * Environment.ProcessorCount));
                    Marshal.WriteInt32(p, 56, Math.Max(MaxBuffers, 4 * Environment.ProcessorCount));
                    Marshal.WriteInt32(p, 64, 0x00000100);                               // EVENT_TRACE_REAL_TIME_MODE
                    Marshal.WriteInt32(p, 68, 1);                                        // flush timer, s
                    rc = StartTraceW(out _session, SessionName, p);
                    if (rc != ERROR_ALREADY_EXISTS) break;
                    StopSession(SessionName);                                            // a killed watcher leaves its session behind
                }
                if (rc != 0) { _session = 0; Error = "StartTrace failed with error " + rc + (rc == 1450 ? " (too many trace sessions on this PC)" : rc == 5 ? " (access denied)" : ""); return false; }

                if (EnableProviders() != 0) { Stop(); return false; }
                _marker = new System.Diagnostics.Eventing.EventProvider(_markerId);
                Guid mg = _markerId;
                EnableTraceEx2(_session, ref mg, 1, 5, 0, 0, 0, IntPtr.Zero);

                if (!Open()) { Stop(); return false; }
                StartedUtc = DateTime.UtcNow;
                _thread = new Thread(Consume) { IsBackground = true, Name = "SpyCut.Etw" };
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
        protected uint Enable(Guid provider, ulong keywords, ushort[] ids)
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

        /// <summary>Hands over what Windows still holds in its buffers (otherwise once a second).</summary>
        public void Flush() { long l; Control(SessionName, CONTROL_FLUSH, out l); }

        void OnRecord(IntPtr rec)
        {
            // Runs on the consumer thread, called from native code: nothing may be thrown out of it.
            try
            {
                Interlocked.Increment(ref Events);
                var e = new EtwEvent
                {
                    Raw = rec, Provider = (Guid)Marshal.PtrToStructure(new IntPtr(rec.ToInt64() + 24), typeof(Guid)),
                    Id = (ushort)Marshal.ReadInt16(rec, 40), Version = Marshal.ReadByte(rec, 42), Pid = Marshal.ReadInt32(rec, 12),
                    Length = (ushort)Marshal.ReadInt16(rec, 86), Utc = DateTime.FromFileTimeUtc(Marshal.ReadInt64(rec, 16))
                };
                if (e.Provider != _markerId) { OnEvent(e); return; }
                long n;
                if (long.TryParse(Encoding.Unicode.GetString(e.Data(64)).TrimEnd('\0'), out n))
                    lock (_settle) { if (n > _markerSeen) _markerSeen = n; Monitor.PulseAll(_settle); }
            }
            catch { OnFailure(); }
        }

        internal static byte[] Copy(IntPtr p, int n)
        {
            var b = new byte[p == IntPtr.Zero || n < 0 ? 0 : n];
            if (b.Length > 0) Marshal.Copy(p, b, 0, b.Length);
            return b;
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
}
