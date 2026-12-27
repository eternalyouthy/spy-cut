// SpyCut.Core - facts for the list of what starts with Windows (D79): many signatures at once, and when a registry key
// was last changed. Nothing here runs on the hot path.

using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace SpyCut.Core
{
    /// <summary>
    /// Checks the signatures of many files on a few threads. Nothing is cached: the answer is about the files as they are now.
    /// Done / Total are read by the window while another thread is at work.
    /// </summary>
    public sealed class SignatureBatch
    {
        int _done, _next = -1;
        readonly string[] _paths;
        readonly SigResult[] _results;

        public SignatureBatch(string[] paths) { _paths = paths ?? new string[0]; _results = new SigResult[_paths.Length]; }

        public int Total { get { return _paths.Length; } }
        public int Done { get { return Thread.VolatileRead(ref _done); } }

        /// <summary>The batch at work in this process, for the progress on the screen; null = none.</summary>
        public static volatile SignatureBatch Current;

        /// <summary>Half of the cores, at most 8: reading the files is the slow part, and the PC stays usable.</summary>
        public static int DefaultThreads { get { return Math.Max(1, Math.Min(8, Environment.ProcessorCount / 2)); } }

        /// <summary>Results in the order of the paths. Returns when all are done.</summary>
        public SigResult[] Run(int threads)
        {
            var l = new List<Thread>();
            Current = this;
            try
            {
                for (int i = 0; i < Math.Max(1, Math.Min(threads, _paths.Length)); i++)
                {
                    var t = new Thread(Work) { IsBackground = true, Priority = ThreadPriority.BelowNormal, Name = "SpyCut signatures" };
                    t.Start(); l.Add(t);
                }
                foreach (var t in l) t.Join();
            }
            finally { Current = null; }
            return _results;
        }

        void Work()
        {
            for (int i; (i = Interlocked.Increment(ref _next)) < _paths.Length; Interlocked.Increment(ref _done))
                _results[i] = Authenticode.Verify(_paths[i]);          // never throws
        }
    }

    public static class RegistryTime
    {
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        static extern int RegQueryInfoKeyW(SafeRegistryHandle key, IntPtr cls, IntPtr clsLen, IntPtr reserved, IntPtr subKeys, IntPtr maxSubKey, IntPtr maxClass,
            IntPtr values, IntPtr maxValueName, IntPtr maxValue, IntPtr security, out long lastWrite);

        /// <summary>When a value in this key was last set or removed, or a key made in it. null = not known.</summary>
        public static DateTime? LastWriteUtc(RegistryKey key)
        {
            long t;
            if (key == null || RegQueryInfoKeyW(key.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out t) != 0) return null;
            try { return DateTime.FromFileTimeUtc(t); } catch (ArgumentException) { return null; }
        }
    }
}
