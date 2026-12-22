// SpyCut.Core - keeps the status icon running in every session where somebody is logged on (D68).
//
// The watcher runs as SYSTEM, where nothing can be shown. It starts the small icon program in the user's session with
// the user's own, non-elevated rights, and again if it was ended. The icon can do nothing the user could not do.

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;

namespace SpyCut.Core
{
    public sealed class TrayKeeper
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct STARTUPINFO
        {
            public int cb; public string lpReserved, lpDesktop, lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

        [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(int session, out IntPtr token);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool CreateProcessAsUserW(IntPtr token, string app, System.Text.StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, int flags, IntPtr env, string dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
        [DllImport("userenv.dll", SetLastError = true)] static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr token, bool inherit);
        [DllImport("userenv.dll")] static extern bool DestroyEnvironmentBlock(IntPtr env);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

        sealed class Tries { public long StartedMs, WaitMs; }
        readonly Dictionary<int, Tries> _tries = new Dictionary<int, Tries>();
        readonly string _exe;
        public int Started;
        public string LastError;

        public TrayKeeper(string exe) { _exe = exe; }

        /// <summary>Sessions in which this very program runs (a program of the same name elsewhere does not count).</summary>
        public static HashSet<int> RunningIn(string exe)
        {
            var l = new HashSet<int>();
            string name = Path.GetFileName(exe);
            foreach (var p in Proc.ListAll())
            {
                if (!string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)) continue;
                string img = Proc.GetImagePath(p.Pid);
                if (img != null && string.Equals(PathNorm.Normalize(img), exe, StringComparison.OrdinalIgnoreCase)) l.Add(Proc.SessionOf(p.Pid));
            }
            return l;
        }

        /// <summary>
        /// May the icon be started in this session now? Ended after a while: at once. Ended right after its start (Windows
        /// blocks it, or something kills it in a loop): later each time, at most every 10 minutes.
        /// </summary>
        public bool Due(int session, long nowMs)
        {
            Tries t;
            if (!_tries.TryGetValue(session, out t)) { _tries[session] = new Tries { StartedMs = nowMs, WaitMs = 0 }; return true; }
            long ran = nowMs - t.StartedMs;
            if (ran < t.WaitMs) return false;
            t.WaitMs = ran > 120000 + t.WaitMs ? 0 : Math.Min(600000, Math.Max(10000, t.WaitMs * 2));
            t.StartedMs = nowMs;
            return true;
        }

        /// <summary>One round; needs SYSTEM. Returns how many icons were started.</summary>
        public int Round()
        {
            if (!File.Exists(_exe)) return 0;
            int n = 0;
            HashSet<int> have = null;
            foreach (var s in Sessions.List())
            {
                if (s.State != "Active") continue;
                if (have == null) have = RunningIn(_exe);
                if (have.Contains(s.SessionId) || !Due(s.SessionId, AwakeClock.AwakeMs)) continue;
                string err = Start(s.SessionId, _exe);
                if (err == null) { n++; Started++; } else LastError = err;
            }
            return n;
        }

        /// <summary>Starts the program with the token of the logged-on user (never an elevated one). Null = started.</summary>
        public static string Start(int session, string exe)
        {
            Privileges.Enable("SeTcbPrivilege"); Privileges.Enable("SeAssignPrimaryTokenPrivilege"); Privileges.Enable("SeIncreaseQuotaPrivilege");
            IntPtr token;
            if (!WTSQueryUserToken(session, out token)) return "no user token for session " + session + " (error " + Marshal.GetLastWin32Error() + ")";
            IntPtr env = IntPtr.Zero;
            try
            {
                if (!CreateEnvironmentBlock(out env, token, false)) env = IntPtr.Zero;
                var si = new STARTUPINFO { lpDesktop = @"winsta0\default" };
                si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                PROCESS_INFORMATION pi;
                // CREATE_UNICODE_ENVIRONMENT | NORMAL_PRIORITY_CLASS: the watcher itself runs at high priority
                if (!CreateProcessAsUserW(token, exe, new System.Text.StringBuilder("\"" + exe + "\""), IntPtr.Zero, IntPtr.Zero, false, 0x400 | 0x20, env, Path.GetDirectoryName(exe), ref si, out pi))
                    return "the icon could not be started in session " + session + " (error " + Marshal.GetLastWin32Error() + ")";
                CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
                return null;
            }
            finally { if (env != IntPtr.Zero) DestroyEnvironmentBlock(env); CloseHandle(token); }
        }
    }
}
