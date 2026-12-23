// SpyCut.Core - Telegram Desktop started on a COPY of the user's session (D52).
//
// Telegram Desktop takes its data folder from "-workdir <path>", or, without it, from the folder of its
// own executable when a "tdata" folder sits next to it (portable mode). A thief who copied tdata can start
// any Telegram.exe (the real one with -workdir, or a portable / renamed copy dropped next to the copied
// tdata) and is then logged in as the user. Reading the real tdata is already an alert (sensor 1); this
// catches the start on the copy, which can happen much later, after the copy left the audited folders.
//
// Per new process (4688, off the event callback): the candidate data folders (the -workdir value and the
// image's folder) are checked for tdata\key_datas. A folder that is not one of the discovered real
// Telegram folders and whose key_datas is byte-identical (SHA-256) to a real one is a copy of the user's
// session. A different key_datas is someone's own separate (portable) Telegram and is left alone.

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace SpyCut.Core
{
    public sealed class SessionCopyHit
    {
        public string AppName;       // e.g. "Telegram Desktop (TESTPC\alice)"
        public string RealRoot;      // the discovered folder whose session was copied
        public string CopyRoot;      // the folder the new process uses as its data folder
        public string KeyFile;       // CopyRoot\tdata\key_datas
        public string How;           // "-workdir" | "portable (tdata next to the program)"
    }

    public sealed class SessionCopyWatch
    {
        sealed class Ref { public string AppName; public string Root; }
        sealed class Cached { public long Length; public long Ticks; public string Sha; }

        readonly object _lock = new object();
        readonly List<Ref> _refs = new List<Ref>();
        readonly Dictionary<string, Cached> _hashes = new Dictionary<string, Cached>(StringComparer.OrdinalIgnoreCase);
        public string SystemRoot;
        public int MaxKeyBytes = 1 << 20;
        public long Checks, Candidates, Hits;
        public string LastError;

        public const string KeyRelative = @"tdata\key_datas";

        public int Count { get { lock (_lock) return _refs.Count; } }

        public void Clear() { lock (_lock) { _refs.Clear(); _hashes.Clear(); } }

        /// <summary>A real Telegram data folder (the folder that contains tdata) found by discovery.</summary>
        public void AddRoot(string appName, string root)
        {
            var r = Norm(root);
            if (r == null) return;
            lock (_lock)
            {
                foreach (var x in _refs) if (string.Equals(x.Root, r, StringComparison.OrdinalIgnoreCase)) return;
                _refs.Add(new Ref { AppName = appName, Root = r });
            }
        }

        public bool IsKnownRoot(string dir)
        {
            var d = Norm(dir);
            if (d == null) return false;
            lock (_lock) foreach (var x in _refs) if (string.Equals(x.Root, d, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        /// <summary>Full path without a trailing separator; null for anything that is not a usable absolute path.</summary>
        public static string Norm(string p)
        {
            if (string.IsNullOrWhiteSpace(p)) return null;
            try
            {
                p = PathNorm.Normalize(p.Trim().Trim('"'));
                if (!Path.IsPathRooted(p)) return null;
                p = Path.GetFullPath(p);
                if (p.Length > 3) p = p.TrimEnd('\\', '/');
                return p;
            }
            catch { return null; }
        }

        [DllImport("shell32.dll", SetLastError = true)] static extern IntPtr CommandLineToArgvW([MarshalAs(UnmanagedType.LPWStr)] string cmdLine, out int argc);
        [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr mem);

        /// <summary>Splits a command line the way Windows programs do (CommandLineToArgvW).</summary>
        public static string[] SplitArgs(string commandLine)
        {
            if (string.IsNullOrEmpty(commandLine)) return new string[0];
            int argc;
            IntPtr argv = CommandLineToArgvW(commandLine, out argc);
            if (argv == IntPtr.Zero) return new string[0];
            try
            {
                var a = new string[argc];
                for (int i = 0; i < argc; i++) a[i] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(argv, i * IntPtr.Size));
                return a;
            }
            finally { LocalFree(argv); }
        }

        /// <summary>The value of Telegram's -workdir option ("-workdir X", also "--workdir X" and "-workdir=X"); null if absent.</summary>
        public static string WorkdirArg(string commandLine)
        {
            var a = SplitArgs(commandLine);
            for (int i = 1; i < a.Length; i++)
            {
                string s = a[i];
                if (string.Equals(s, "-workdir", StringComparison.OrdinalIgnoreCase) || string.Equals(s, "--workdir", StringComparison.OrdinalIgnoreCase))
                    return i + 1 < a.Length ? a[i + 1] : null;
                foreach (var pre in new[] { "-workdir=", "--workdir=" })
                    if (s.StartsWith(pre, StringComparison.OrdinalIgnoreCase)) return s.Substring(pre.Length);
            }
            return null;
        }

        /// <summary>
        /// The data folders a process started with this image and command line would use if it were Telegram:
        /// the -workdir value (a relative one is meant from the current folder of the process; if that is not known, or
        /// besides, from the program's folder) and the program's own folder (portable mode). The program's folder is
        /// skipped under %SystemRoot%, and a folder on a server is never looked at. Pure; for tests.
        /// </summary>
        public static List<KeyValuePair<string, string>> CandidateRoots(string image, string commandLine, string systemRoot, string currentDir)
        {
            var l = new List<KeyValuePair<string, string>>();
            string imgDir = null;
            try { if (!string.IsNullOrEmpty(image)) imgDir = Path.GetDirectoryName(PathNorm.Normalize(image)); } catch { }
            string w = WorkdirArg(commandLine);
            if (!string.IsNullOrWhiteSpace(w))
            {
                w = w.Trim().Trim('"');
                if (IsRelative(w)) foreach (var from in new[] { currentDir, imgDir }) { if (!string.IsNullOrEmpty(from)) try { Add(l, Path.Combine(from, w), "-workdir"); } catch { } }
                else Add(l, w, "-workdir");
            }
            if (!(systemRoot != null && Policy.IsUnder(Norm(imgDir) + "\\", systemRoot))) Add(l, imgDir, "portable (tdata next to the program)");
            return l;
        }

        static bool IsRelative(string path) { try { return !Path.IsPathRooted(path); } catch { return false; } }

        static void Add(List<KeyValuePair<string, string>> l, string dir, string how)
        {
            if (AnyFile.IsElsewhere(dir)) return;
            var n = Norm(dir);
            if (n == null || AnyFile.IsElsewhere(n)) return;
            foreach (var kv in l) if (string.Equals(kv.Key, n, StringComparison.OrdinalIgnoreCase)) return;
            l.Add(new KeyValuePair<string, string>(n, how));
        }

        string Sha(string path)
        {
            var fi = AnyFile.Facts(path);                 // the copy belongs to the thief, who can lock us out of it
            if (!fi.Exists || fi.IsDirectory || fi.Length > MaxKeyBytes) return null;
            Cached c;
            lock (_lock)
                if (_hashes.TryGetValue(path, out c) && c.Length == fi.Length && c.Ticks == fi.WriteTicks) return c.Sha;
            string sha = AnyFile.Sha256(path, MaxKeyBytes);
            if (sha == null) return null;
            lock (_lock)
            {
                if (_hashes.Count > 256) _hashes.Clear();
                _hashes[path] = new Cached { Length = fi.Length, Ticks = fi.WriteTicks, Sha = sha };
            }
            return sha;
        }

        /// <summary>
        /// Checks one new process. Returns a hit when one of its data folders holds a byte-identical copy of a
        /// real key_datas outside the real folders. Reading the real key_datas causes an audit event of this
        /// process, which the pump drops (its own reads).
        /// </summary>
        public SessionCopyHit Check(string image, string commandLine) { return Check(image, commandLine, 0); }

        /// <param name="pid">the new process, asked for its current folder if -workdir is relative; 0 = unknown</param>
        public SessionCopyHit Check(string image, string commandLine, int pid)
        {
            System.Threading.Interlocked.Increment(ref Checks);
            Ref[] refs;
            lock (_lock) refs = _refs.ToArray();
            if (refs.Length == 0) return null;
            string w = pid > 4 ? WorkdirArg(commandLine) : null;
            foreach (var kv in CandidateRoots(image, commandLine, SystemRoot, !string.IsNullOrWhiteSpace(w) && IsRelative(w.Trim().Trim('"')) ? Proc.CurrentDirectoryOf(pid, image) : null))
            {
                Ref self = null;
                foreach (var r in refs) if (string.Equals(r.Root, kv.Key, StringComparison.OrdinalIgnoreCase)) { self = r; break; }
                string key = Path.Combine(kv.Key, KeyRelative);
                // The same folder reached through a junction is the real session, not a copy of it.
                if (self == null) foreach (var r in refs) if (FileStamp.SameFile(Path.Combine(r.Root, KeyRelative), key)) { self = r; break; }
                if (self != null)
                {
                    // A copy left where the portable-app search looks (e.g. %TEMP%\x) is taken for a portable install by the
                    // next rediscovery. Of known folders with the same key_datas, the oldest key file is the real session.
                    if (refs.Length < 2 || !AnyFile.Exists(key)) continue;
                    try
                    {
                        string mine = Sha(key);
                        if (mine == null) continue;
                        DateTime born = AnyFile.Facts(key).CreatedUtc;
                        foreach (var r in refs)
                        {
                            if (r == self) continue;
                            string rk = Path.Combine(r.Root, KeyRelative);
                            string other = Sha(rk);
                            if (other != null && string.Equals(other, mine, StringComparison.OrdinalIgnoreCase) && AnyFile.Facts(rk).CreatedUtc < born)
                            {
                                System.Threading.Interlocked.Increment(ref Hits);
                                return new SessionCopyHit { AppName = r.AppName, RealRoot = r.Root, CopyRoot = kv.Key, KeyFile = key, How = kv.Value + "; the copy was taken for a portable install" };
                            }
                        }
                    }
                    catch (Exception ex) { LastError = ex.Message; }
                    continue;
                }
                if (!AnyFile.Exists(key)) continue;
                System.Threading.Interlocked.Increment(ref Candidates);
                try
                {
                    string copy = Sha(key);
                    if (copy == null) continue;
                    foreach (var r in refs)
                    {
                        string real = Sha(Path.Combine(r.Root, KeyRelative));
                        if (real != null && string.Equals(real, copy, StringComparison.OrdinalIgnoreCase))
                        {
                            System.Threading.Interlocked.Increment(ref Hits);
                            return new SessionCopyHit { AppName = r.AppName, RealRoot = r.Root, CopyRoot = kv.Key, KeyFile = key, How = kv.Value };
                        }
                    }
                }
                catch (Exception ex) { LastError = ex.Message; }
            }
            return null;
        }
    }
}
