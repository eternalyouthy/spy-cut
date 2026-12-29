// SpyCut.Core - the response pipeline (milestone 3), run on its own thread by the pump:
//
//   1. freeze: open handles to the offender and its descendants (and to a candidate parent),
//      check each start time (PID reuse), NtSuspendProcess children first;
//   2. snapshot while frozen (command line, ancestry, user, session, TCP connections);
//   3. kill through the held handles; lock the network down (pre-created firewall rules);
//   4. decide about the parent (unsigned + user-writable or new + started earlier + not a barrier), looking through
//      script hosts in between; kill or resume it; hotlist what was killed.
// Test mode runs the same analysis and records what WOULD have been done.
// Policy holds the pure decision rules (unit-tested with synthetic facts).

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace SpyCut.Core
{
    public sealed class ImageFacts
    {
        public string Image;
        public string SigStatus;          // Valid | NotSigned | Invalid | Error | null (unknown)
        public string Signer;
        public bool UserWritable;
        public bool Recent;               // appeared lately (NewFile): a folder for administrators only does not speak for it
        public bool Whitelisted;          // matches a whitelisted app/reader pattern with a trusted signature
        public DateTime? CreatedUtc;
    }

    public static class Policy
    {
        /// <summary>Script hosts and LOLBins: killed as offenders, never quarantined, hotlisted only with their exact command line.</summary>
        public static readonly string[] Interpreters = {
            "powershell.exe", "powershell_ise.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
            "rundll32.exe", "regsvr32.exe", "python.exe", "pythonw.exe", "py.exe", "pyw.exe", "node.exe", "java.exe",
            "javaw.exe", "msiexec.exe", "wmic.exe", "bash.exe", "wsl.exe", "msbuild.exe", "installutil.exe", "regasm.exe",
            "regsvcs.exe", "cmstp.exe", "certutil.exe", "bitsadmin.exe", "forfiles.exe", "conhost.exe", "dotnet.exe" };

        // python3.exe, python3.12.exe, pythonw3.13t.exe, pypy3.exe
        static readonly System.Text.RegularExpressions.Regex VersionedPython = new System.Text.RegularExpressions.Regex(@"^(python|pypy)w?\d+(\.\d+)*t?\.exe$",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

        /// <summary>
        /// Programs that copy, pack, upload or run whatever they are told; like the interpreters, never a trustworthy reader.
        /// First what Windows brings along, then what is often installed.
        /// </summary>
        public static readonly string[] GenericTools = {
            "robocopy.exe", "xcopy.exe", "esentutl.exe", "curl.exe", "tar.exe", "bsdtar", "bsdtar.exe", "expand.exe", "extrac32.exe", "makecab.exe", "diantz.exe", "replace.exe",
            "findstr.exe", "find.exe", "more.com", "print.exe", "printbrm.exe", "sort.exe", "clip.exe", "fc.exe", "comp.exe", "diskshadow.exe", "wbadmin.exe",
            "certreq.exe", "scp.exe", "sftp.exe", "ssh.exe", "ftp.exe", "tftp.exe", "configsecuritypolicy.exe", "datasvcutil.exe",
            "hh.exe", "odbcconf.exe", "ieexec.exe", "schtasks.exe", "pcalua.exe", "sudo.exe",
            "sh.exe", "perl.exe", "wperl.exe", "ruby.exe", "rubyw.exe", "php.exe", "php-cgi.exe", "php-win.exe", "lua.exe", "luajit.exe", "deno.exe", "bun.exe", "busybox.exe", "cp.exe", "cat.exe", "dd.exe",
            "git.exe", "wget.exe", "aria2c.exe", "rclone.exe", "rsync.exe", "pscp.exe", "psftp.exe", "plink.exe", "winscp.exe", "winscp.com", "sqlite3.exe",
            "7z.exe", "7za.exe", "7zr.exe", "7zg.exe", "7zfm.exe", "rar.exe", "winrar.exe",
            "autoit3.exe", "autohotkey.exe", "autohotkey32.exe", "autohotkey64.exe", "autohotkeyu64.exe" };

        /// <summary>Stands for the original name of a program whose permissions keep it from being looked up.</summary>
        public const string NameHidden = "?";

        /// <summary>
        /// Whitelisting this program would whitelist everything that can start it (a stealer needs one command line).
        /// originalFilename (version resource, may end in ".MUI") catches a renamed copy.
        /// </summary>
        public static bool RunsAnything(string image, string originalFilename)
        {
            foreach (var raw in new[] { string.IsNullOrEmpty(image) ? null : Path.GetFileName(image), originalFilename })
            {
                if (string.IsNullOrEmpty(raw)) continue;
                string n = raw.Trim();
                if (n.EndsWith(".mui", StringComparison.OrdinalIgnoreCase)) n = n.Substring(0, n.Length - 4);
                if (IsInterpreter(n)) return true;
                foreach (var g in GenericTools) if (string.Equals(g, n, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        /// <summary>
        /// Learning mode: may this reader be recorded as a candidate (no kill, no lockdown)? Returns null if so,
        /// otherwise why it gets the full response. Only a valid signature with a named signer qualifies, and never
        /// a program that runs or copies whatever it is told: its signature says nothing about the script.
        /// </summary>
        public static string LearnVeto(string image, SigInfo sig, string originalFilename)
        {
            if (string.IsNullOrEmpty(image)) return "process image unknown";
            if (RunsAnything(image, originalFilename)) return "script host or generic tool: never learned";
            if (sig == null) return "the signature could not be checked";
            if (sig.Status == "NotSigned") return "not signed";
            if (sig.Status != "Valid") return "the signature is " + sig.Status;
            if (string.IsNullOrEmpty(sig.Signer)) return "the signature names no publisher";
            if (originalFilename == NameHidden) return "its permissions hide which program it really is";
            // The signer of Windows' own tools. Copied out of the Windows folder and renamed, one still has a valid
            // signature; not every one of them (OpenSSH) carries its real name in the file.
            if (sig.UserWritable && IsWindowsSigner(sig.Signer)) return "a program of Windows, copied into a folder where every program can write";
            return null;
        }

        /// <summary>Signer of the parts of Windows itself. OneDrive, Teams, VS Code are signed "Microsoft Corporation".</summary>
        public static bool IsWindowsSigner(string signer)
        {
            return signer != null && (signer.Equals("Microsoft Windows", StringComparison.OrdinalIgnoreCase) || signer.Equals("Microsoft Windows Publisher", StringComparison.OrdinalIgnoreCase));
        }

        public static bool IsUnder(string path, string folder)
        {
            if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(folder)) return false;
            return path.StartsWith(folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>OriginalFilename of the version resource; null = none, NameHidden = the file's permissions keep SpyCut out. Opens the file.</summary>
        public static string OriginalNameOf(string image)
        {
            if (AnyFile.IsElsewhere(image)) return null;
            try
            {
                // Windows looks the name up with an ordinary open: with changed permissions it would just come back empty.
                using (new System.IO.FileStream(image, System.IO.FileMode.Open, System.IO.FileAccess.Read, System.IO.FileShare.ReadWrite | System.IO.FileShare.Delete)) { }
                return System.Diagnostics.FileVersionInfo.GetVersionInfo(image).OriginalFilename;
            }
            catch (UnauthorizedAccessException) { return NameHidden; }
            catch { return null; }
        }

        /// <summary>A path on a drive of this PC. Names out of events and command lines are untrusted: SpyCut never opens \\server\... for them.</summary>
        public static bool IsLocalPath(string p) { return p != null && p.Length > 3 && IsLetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/'); }
        static bool IsLetter(char c) { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'; }

        // "" as an empty argument | "...", also with the quotes doubled (cmd /c ""C:\a b\x.bat" ") | 'C:\...' of PowerShell | a word
        // No part of it goes back over text it has read, so a command line made for that cannot make it slow.
        static readonly Regex Words = new Regex("\"\"(?=\\s|$)|(?<!\")(?>\"+)((?>[^\"]+))\"+|'(?=[^'\"]*:\\\\)((?>[^'\"]+))'|([^\\s\"]+)", RegexOptions.CultureInvariant);
        static readonly Regex Drive = new Regex(@"(?<![\p{L}\p{N}])[A-Za-z]:[\\/]", RegexOptions.CultureInvariant);

        /// <summary>
        /// Candidates for the files a command line names by full local path (-File X:\a.ps1, /script:X:\a.js, X:\a.dll,Start), most likely
        /// first. Only text is taken apart here: the caller checks whether such a file exists or is known. Relative names are not resolved.
        /// </summary>
        public static List<string> PathsOn(string commandLine)
        {
            var l = new List<string>();
            foreach (Match m in Words.Matches(commandLine ?? ""))
            {
                string t = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value;
                AddPath(l, t);
                if (m.Groups[1].Success) foreach (Match inner in Words.Matches(t)) AddPath(l, inner.Groups[2].Success ? inner.Groups[2].Value : inner.Groups[3].Value);      // a whole command in quotes
            }
            return l;
        }

        static void AddPath(List<string> l, string t)
        {
            var d = Drive.Match(t); if (!d.Success) return;
            t = t.Substring(d.Index).Replace('/', '\\').TrimEnd();
            if (t.Length > 3 && !l.Contains(t)) l.Add(t);
            string bare = t.TrimEnd('\'', ')', ';', ',', '}', ']', '&', '|');
            int comma = bare.IndexOf(',', bare.LastIndexOf('\\'));                         // rundll32 X:\a.dll,Start
            foreach (var s in new[] { bare, comma > 0 ? bare.Substring(0, comma) : null }) if (s != null && s.Length > 3 && !l.Contains(s)) l.Add(s);
        }

        public static bool IsMicrosoftSigner(string signer)
        {
            return IsWindowsSigner(signer) || (signer != null && signer.Equals("Microsoft Corporation", StringComparison.OrdinalIgnoreCase));
        }

        public static bool IsInterpreter(string image)
        {
            if (string.IsNullOrEmpty(image)) return false;
            string n = Path.GetFileName(image);
            foreach (var i in Interpreters) if (string.Equals(i, n, StringComparison.OrdinalIgnoreCase)) return true;
            return VersionedPython.IsMatch(n);
        }

        /// <summary>
        /// A barrier is a Microsoft-signed image under %SystemRoot% (explorer, svchost, services, WmiPrvSE,
        /// taskhostw, ...): identified by path AND signature, never by name, so a renamed copy in %TEMP% is not one.
        /// </summary>
        public static bool IsBarrier(ImageFacts f, string systemRoot)
        {
            return f != null && IsUnder(f.Image, systemRoot) && f.SigStatus == "Valid" && IsMicrosoftSigner(f.Signer);
        }

        /// <summary>Ancestor kill rule. Returns null to kill, otherwise the reason not to.</summary>
        public static string AncestorVeto(ImageFacts parent, DateTime? childCreatedUtc, string systemRoot)
        {
            if (parent == null || string.IsNullOrEmpty(parent.Image)) return "parent image unknown";
            if (!parent.CreatedUtc.HasValue || !childCreatedUtc.HasValue) return "start time unknown";
            if (parent.CreatedUtc.Value >= childCreatedUtc.Value) return "parent started after the child (PID reused)";
            if (IsBarrier(parent, systemRoot)) return "barrier process (Microsoft-signed, under the Windows folder)";
            if (parent.Whitelisted) return "whitelisted application";
            if (!parent.UserWritable && !parent.Recent) return "not in a user-writable folder, and not new";
            if (parent.SigStatus == "Valid") return "validly signed";
            if (parent.SigStatus != "NotSigned" && parent.SigStatus != "Invalid") return "signature could not be checked";
            return null;
        }

        /// <summary>Auto-quarantine eligibility. Returns null if eligible, otherwise the reason.</summary>
        public static string QuarantineVeto(ImageFacts f, string[] protectedRoots)
        {
            if (f == null || string.IsNullOrEmpty(f.Image)) return "image unknown";
            if (f.SigStatus == "Valid") return "validly signed (signed files are never quarantined)";
            if (f.SigStatus != "NotSigned" && f.SigStatus != "Invalid") return "signature could not be checked";
            if (!f.UserWritable && !f.Recent) return "not in a user-writable folder, and not new";
            if (f.Whitelisted) return "whitelisted";
            if (IsInterpreter(f.Image)) return "interpreter / system tool";
            if (!f.Recent && protectedRoots != null) foreach (var r in protectedRoots) if (IsUnder(f.Image, r)) return "under a system folder, and not new";
            return null;
        }

        /// <summary>How a relaunch was started, judged from its creator.</summary>
        public static string Mechanism(string creatorImage)
        {
            string n = string.IsNullOrEmpty(creatorImage) ? "" : Path.GetFileName(creatorImage).ToLowerInvariant();
            switch (n)
            {
                case "svchost.exe": return "automatic restart by a Windows service host (Task Scheduler or a service)";
                case "taskhostw.exe": case "taskeng.exe": return "automatic restart via Task Scheduler";
                case "services.exe": return "automatic restart as a Windows service";
                case "wmiprvse.exe": case "scrcons.exe": return "automatic restart via WMI";
                case "explorer.exe": return "restart via a Run key, the Startup folder or the user shell";
                case "userinit.exe": case "winlogon.exe": return "restart at logon (Winlogon / Userinit)";
                default: return "restart by the process " + (string.IsNullOrEmpty(creatorImage) ? "(unknown)" : creatorImage);
            }
        }
    }

    public sealed class ActionRecord
    {
        public DateTime Utc = DateTime.UtcNow;
        public string Action;
        public string Target;
        public bool Ok;
        public string Detail;
    }

    public sealed class Member
    {
        public int Pid;
        public string Image;
        public string CommandLine;
        public DateTime? CreatedUtc;
        public int ParentPid;
        public string Role;               // offender | descendant | ancestor | creator | sibling
        public int Depth;
        public bool Frozen;
        public bool Killed;
        public string SigStatus;
        public string Signer;
        public string Note;
        public bool Belongs;              // sibling: judged to belong to the thief (killed, or would be)
    }

    public sealed class ResponseResult
    {
        public string Trigger;            // alert | verify-failed | relaunch
        public string Key;                // incident key: pid|createdTicks|image
        public bool Armed;
        public DateTime EventUtc;
        public DateTime StartUtc;
        public DateTime EndUtc;
        public ProcSnapshot Offender;
        public List<Member> Members = new List<Member>();
        public List<TcpConn> Connections = new List<TcpConn>();
        public List<ActionRecord> Actions = new List<ActionRecord>();
        public double EventToFreezeMs = -1, EventToKillMs = -1, EventToLockdownMs = -1, FreezeToKillMs = -1;
        public double EventToReceiveMs = -1, ReceiveToStartMs = -1;   // event log delivery; queue wait before the responder started
        public double EventToBlockMs = -1;   // the first layer that holds (WFP); EventToLockdownMs = all layers done
        public bool OffenderGone;
        public bool OffenderProtected;
        public bool Killed;
        public bool LockdownAttempted;
        public bool LockdownOk;
        public bool LockdownAlreadyActive;
        public string EndIdBefore = LockdownGuard.UnknownEnd;      // the newest restore on record when this lockdown was applied
        public LockdownResult Lockdown;
        public string CreatorImage;
        public int CreatorPid;
        public string Mechanism;
        public List<HotEntry> Hotlisted = new List<HotEntry>();

        public void Act(string action, string target, bool ok, string detail)
        {
            Actions.Add(new ActionRecord { Action = action, Target = target, Ok = ok, Detail = detail });
        }
    }

    public sealed partial class Responder
    {
        public bool Armed;
        public bool KillAncestors = true;
        public int MaxAncestorKill = 1;               // 0..3; script hosts in between do not count
        public int VerifyBudgetMs = 10000;
        public int MaxMembers = 64;
        public bool LockdownEnabled = true;
        public bool LockdownActive;                   // set after a successful lockdown, or from state.json at start
        public ILockdown Lockdown = new FirewallLockdown();
        public LockdownGuard Guard;                   // armed after every successful lockdown (D51)
        public NetAccounting Net;                     // who sent what in the last minute (D61); null = not running (tests)
        /// <summary>
        /// Notes programs that were frozen but may turn out to be harmless (a parent, a sibling), so that the next watcher
        /// wakes them up if this one dies now. Returns the PIDs it noted; Forget takes them off again. Set by the pump. (D71)
        /// </summary>
        public Func<List<Held>, List<int>> Remember;
        public Action<List<int>> Forget;
        public int KillWaitMs = 50;                   // before the lockdown; what has not exited by then is waited for after it
        public readonly ProcMap Map;
        public readonly Hotlist Hot;
        public long Responses, Kills, LockdownsApplied;
        readonly Func<TargetFilter> _filter;
        readonly string _systemRoot;
        readonly object _lock = new object();
        public string[] ProtectedRoots = new string[0];   // %SystemRoot%, Program Files (quarantine takes only new files from there)

        public Responder(string systemRoot, ProcMap map, Hotlist hot, Func<TargetFilter> filter)
        {
            _systemRoot = systemRoot; Map = map ?? new ProcMap(); Hot = hot ?? new Hotlist(); _filter = filter;
        }

        public static string KeyOf(int pid, DateTime? created, string image)
        {
            return pid + "|" + (created.HasValue ? created.Value.Ticks : 0) + "|" + image;
        }

        static double Ms(DateTime from) { return (DateTime.UtcNow - from).TotalMilliseconds; }

        bool SameImage(string a, string b)
        {
            return string.Equals(PathNorm.Normalize(a), PathNorm.Normalize(b), StringComparison.OrdinalIgnoreCase);
        }

        TargetFilter Filter { get { return _filter != null ? _filter() : null; } }

        /// <summary>Whitelisted = matches a principal's pattern AND the cached signature is trusted for it.</summary>
        bool IsTrustedWhitelisted(string image)
        {
            var f = Filter;
            if (f == null || string.IsNullOrEmpty(image)) return false;
            var ids = f.MatchProcess(image);
            if (ids.Length == 0) return false;
            var sig = f.Cache.GetFresh(image);
            foreach (var id in ids) if (SigCache.IsTrusted(sig, f.GetPrincipal(id))) return true;
            return false;
        }

        SigInfo Signature(string image, int budgetMs)
        {
            var f = Filter;
            if (f != null)
            {
                var s = f.Cache.GetFresh(image);
                if (s != null) return s;
            }
            try
            {
                var cache = f != null ? f.Cache : new SigCache();
                var t = Task.Run(() => cache.VerifyAndStore(image));
                return t.Wait(budgetMs) ? t.Result : null;
            }
            catch { return null; }
        }

        /// <summary>
        /// Full response for one offender. pid/expectedImage/notAfterUtc come from the event; a process whose
        /// image differs, or that started after the event, is a reused PID and is left alone.
        /// </summary>
        public ResponseResult Respond(string trigger, int pid, string expectedImage, DateTime eventUtc, bool alreadySuspended)
        {
            return Respond(trigger, pid, expectedImage, eventUtc, alreadySuspended, false);
        }

        /// <summary>
        /// hotlistByCommandLine: the offender's image is hotlisted for its exact command line only, as for an
        /// interpreter (a Telegram.exe started on a copied session may be the user's own program, D52).
        /// </summary>
        public ResponseResult Respond(string trigger, int pid, string expectedImage, DateTime eventUtc, bool alreadySuspended, bool hotlistByCommandLine)
        {
            lock (_lock)
            {
                var r = new ResponseResult { Trigger = trigger, Armed = Armed, EventUtc = eventUtc, StartUtc = DateTime.UtcNow };
                Responses++;
                if (Net != null) Net.Ring.Hold(eventUtc);     // keep the minute before this event until the report has read it
                var held = new List<Held>();
                _hotlistByCmd = hotlistByCommandLine;
                try { Run(r, pid, expectedImage, eventUtc, alreadySuspended, held); }
                catch (Exception ex) { r.Act("error", null, false, ex.GetType().Name + ": " + ex.Message); }
                finally
                {
                    _hotlistByCmd = false;
                    ForgetNoted(held);
                    foreach (var h in held) h.Dispose();
                    r.EndUtc = DateTime.UtcNow;
                }
                return r;
            }
        }

        bool _hotlistByCmd;

        void Run(ResponseResult r, int pid, string expectedImage, DateTime eventUtc, bool alreadySuspended, List<Held> held)
        {
            // ---- the offender
            Held off = Proc.OpenHeld(pid);
            if (off != null && ((expectedImage != null && !SameImage(off.Image, expectedImage)) ||
                                (off.CreatedUtc.HasValue && off.CreatedUtc.Value > eventUtc.AddSeconds(2))))
            { off.Dispose(); off = null; }                                                 // PID reused
            if (off == null)
            {
                r.OffenderGone = true;
                r.Offender = new ProcSnapshot { Pid = pid, Image = expectedImage, TakenUtc = DateTime.UtcNow, Error = "process already exited (or PID reused) before the response" };
                var known = Map.Get(pid);
                if (known != null && SameImage(known.Image, expectedImage)) { r.Offender.CommandLine = known.CommandLine; r.Offender.ParentPid = known.ParentPid; r.Offender.ParentImage = known.ParentImage; }
                r.Key = KeyOf(pid, null, expectedImage);
                r.Act(Armed ? "kill" : "would kill", pid + " " + expectedImage, false, "process already gone");
                // Reading and leaving at once while another program of the same loader sends is the obvious way to be fast.
                var others = known != null && SameImage(known.Image, expectedImage) ? HoldSiblings(r.Trigger, pid, known.Image, known.CreatedUtc, known.ParentPid, held) : null;
                // So is having the work done by a tool that is gone at once ("cmd /c copy ..."): whoever started it is still there.
                Held ghost = null; List<Held> loaders = null;
                if (known != null && SameImage(known.Image, expectedImage) && known.CreatedUtc != DateTime.MinValue && known.CreatedUtc <= eventUtc.AddSeconds(2) && KillAncestors && MaxAncestorKill > 0)
                {
                    ghost = new Held { Pid = pid, Image = known.Image, CreatedUtc = known.CreatedUtc, ParentPid = known.ParentPid };
                    try { loaders = AncestorCandidates(ghost, held); } catch (Exception ex) { r.Act("parents", null, false, ex.Message); }
                    if (Armed && loaders != null) foreach (var a in loaders) Proc.Freeze(a);
                }
                Note(loaders, others);
                try
                {
                    LockdownStep(r);
                    if (Armed && !string.IsNullOrEmpty(expectedImage)) HotlistGone(r, expectedImage, known);
                    try { if (others != null) JudgeSiblings(r, others); } catch (Exception ex) { r.Act("siblings", null, false, ex.Message); }
                    if (loaders != null) RunAncestors(r, ghost, loaders, held);
                }
                finally
                {
                    ThawRest(loaders);
                    if (others != null) Release(r, others);
                }
                return;
            }
            held.Add(off);
            r.Key = KeyOf(pid, off.CreatedUtc, expectedImage ?? off.Image);
            r.OffenderProtected = Proc.IsProtected(pid, off.Image, _systemRoot);

            // ---- descendants (4688 map + live Toolhelp walk), parent before child, start time checked
            var desc = r.OffenderProtected ? new List<Held>() : Descendants(off, held);

            // ---- parent candidates (frozen with the tree; killed only if the rules allow, after verification)
            var anc = (r.OffenderProtected || !KillAncestors || MaxAncestorKill <= 0) ? new List<Held>() : AncestorCandidates(off, held);

            // ---- 1. freeze: children first (deepest first), then the offender, then parent candidates
            if (Armed && !r.OffenderProtected)
            {
                desc.Sort((a, b) => b.Depth.CompareTo(a.Depth));
                foreach (var d in desc) Proc.Freeze(d);
                bool fo = alreadySuspended || Proc.Freeze(off);
                if (alreadySuspended) off.Frozen = true;
                r.EventToFreezeMs = (DateTime.UtcNow - eventUtc).TotalMilliseconds;
                r.Act("freeze", pid + " " + off.Image, fo, fo ? (alreadySuspended ? "already suspended during signature verification" : null) : "NtSuspendProcess failed");
                // Anything spawned while we were enumerating is caught by one more pass, now that the tree cannot grow.
                foreach (var d in Descendants(off, held, desc)) { Proc.Freeze(d); desc.Add(d); }
                foreach (var d in desc) r.Act("freeze", d.Pid + " " + d.Image, d.Frozen, d.Frozen ? "descendant" : "descendant; could not suspend");
                foreach (var a in anc) Proc.Freeze(a);
            }
            DateTime frozenAt = DateTime.UtcNow;
            SiblingSet sib = null;
            try { if (!r.OffenderProtected) sib = HoldSiblings(r.Trigger, pid, off.Image, off.CreatedUtc, off.ParentPid, held); }
            catch (Exception ex) { r.Act("siblings", null, false, ex.Message); }
            Note(anc, sib);

            // ---- 2. snapshot while frozen
            r.Offender = Proc.SnapshotHeld(off);
            AddMember(r, off, "offender", 0);
            foreach (var d in desc) AddMember(r, d, "descendant", d.Depth);
            try
            {
                var pids = new HashSet<int>(); pids.Add(off.Pid); foreach (var d in desc) pids.Add(d.Pid);
                r.Connections = TcpTable.ForPids(pids);
            }
            catch (Exception ex) { r.Act("snapshot", "tcp", false, ex.Message); }

            // ---- 3. kill (through the held handles) and lock the network down
            if (r.OffenderProtected)
            {
                r.Act(Armed ? "kill" : "would kill", pid + " " + off.Image, false, "protected Windows process: never killed; network lockdown only");
            }
            else if (Armed)
            {
                foreach (var d in desc) { bool k = Proc.Kill(d, 0); r.Act("kill", d.Pid + " " + d.Image, k, "descendant"); if (k) Kills++; }
                bool ko = Proc.Kill(off, KillWaitMs);
                r.Killed = ko; if (ko) Kills++;
                r.EventToKillMs = (DateTime.UtcNow - eventUtc).TotalMilliseconds;
                r.FreezeToKillMs = (DateTime.UtcNow - frozenAt).TotalMilliseconds;
                r.Act("kill", pid + " " + off.Image, ko, ko ? null : "TerminateProcess failed (access denied?); the process stays suspended");
            }
            else
            {
                r.Act("would kill", pid + " " + off.Image + (desc.Count > 0 ? " and " + desc.Count + " child process(es)" : ""), true, "Test mode");
            }
            LockdownStep(r);
            if (Armed && !r.OffenderProtected)
            {
                // An exit can take a while (open files, a driver). Only now: the network must not wait for it.
                var end = DateTime.UtcNow.AddMilliseconds(500);
                if (r.Killed && !Proc.HasExited(off)) Proc.Kill(off, 500);
                foreach (var d in desc) if (!Proc.HasExited(d)) Proc.Kill(d, Math.Max(0, (int)(end - DateTime.UtcNow).TotalMilliseconds));
            }

            // ---- 3b. other programs of the same loader: killed with a reason, otherwise let go when all is done (D50)
            // ---- 4. parent candidates: verify, then kill or resume (one level at a time). A parent candidate that
            //         was frozen with the tree must never stay frozen: whatever happens below, it is thawed unless killed.
            try
            {
                if (sib != null) { try { JudgeSiblings(r, sib); } catch (Exception ex) { r.Act("siblings", null, false, ex.Message); } }
                RunAncestors(r, off, anc, held);
            }
            finally
            {
                ThawRest(anc);
                if (sib != null) Release(r, sib);
            }
        }

        static void ThawRest(List<Held> parents)
        {
            if (parents != null) foreach (var a in parents) if (a.Frozen && !a.Killed && !Proc.HasExited(a)) Proc.Thaw(a);
        }

        readonly List<int> _noted = new List<int>();

        void Note(List<Held> parents, SiblingSet siblings)
        {
            if (!Armed || Remember == null) return;
            var l = new List<Held>();
            if (parents != null) foreach (var a in parents) if (a.Frozen) l.Add(a);
            if (siblings != null) foreach (var s in siblings.List) if (s.H.Frozen) l.Add(s.H);
            if (l.Count == 0) return;
            try { _noted.AddRange(Remember(l)); } catch { }
        }

        /// <summary>Takes everything off the note that runs again or is gone; what could not be woken up stays on it.</summary>
        void ForgetNoted(List<Held> held)
        {
            if (_noted.Count == 0) return;
            var done = new List<int>();
            foreach (int pid in _noted)
            {
                bool stuck = false;
                foreach (var h in held) if (h.Pid == pid && h.Frozen && !Proc.HasExited(h)) stuck = true;
                if (!stuck) done.Add(pid);
            }
            _noted.Clear();
            if (Forget != null && done.Count > 0) try { Forget(done); } catch { }
        }

        /// <summary>
        /// Judges the parents, from the thief upwards. A script host or copy tool in between is not judged by itself: it goes
        /// with the loader that started it, and stays if there is none. (D87)
        /// </summary>
        void RunAncestors(ResponseResult r, Held off, List<Held> anc, List<Held> held)
        {
            bool chain = r.Killed || r.OffenderGone || !Armed;
            DateTime? childCreated = off.CreatedUtc;
            Held survivingParent = null;
            var waiting = new List<KeyValuePair<Held, Member>>();      // hosts whose starter has not been judged yet
            int level = 0;
            foreach (var a in anc)
            {
                var sig = Signature(a.Image, VerifyBudgetMs);
                var facts = new ImageFacts
                {
                    Image = a.Image, CreatedUtc = a.CreatedUtc, UserWritable = Acl.IsUserWritable(a.Image), Recent = NewFile.IsNew(a.Image),
                    SigStatus = sig != null ? sig.Status : "Error", Signer = sig != null ? sig.Signer : null, Whitelisted = IsTrustedWhitelisted(a.Image)
                };
                string veto = chain ? Policy.AncestorVeto(facts, childCreated, _systemRoot) : "a lower level was not killed";
                level++;
                var m = AddMember(r, a, "ancestor", -level);
                m.SigStatus = facts.SigStatus; m.Signer = facts.Signer;
                childCreated = a.CreatedUtc;
                if (veto != null && a.Host && chain) { waiting.Add(new KeyValuePair<Held, Member>(a, m)); continue; }
                if (veto == null)
                {
                    StopParent(r, a, m, "parent (level " + level + "): unsigned, " + (facts.UserWritable ? "in a user-writable folder" : "new in a folder for administrators"));
                    foreach (var w in waiting) StopParent(r, w.Key, w.Value, "ran in between: started by " + a.Pid + " " + a.Image);
                }
                else
                {
                    chain = false;
                    foreach (var w in waiting) LeaveParent(r, w.Key, w.Value, "script host or tool, and what started it is not a suspect");
                    LeaveParent(r, a, m, veto);
                    if (survivingParent == null) survivingParent = waiting.Count > 0 ? waiting[0].Key : a;
                }
                waiting.Clear();
            }
            foreach (var w in waiting) LeaveParent(r, w.Key, w.Value, "script host or tool, and what started it is not a suspect");
            if (survivingParent == null && waiting.Count > 0) survivingParent = waiting[0].Key;
            if (survivingParent == null)
            {
                // Everything walked was killed (or nothing was walked): the survivor is the next one up.
                Held top = anc.Count > 0 ? anc[anc.Count - 1] : off;
                if (top.ParentPid > 4)
                {
                    var p = Proc.OpenHeld(top.ParentPid);
                    if (p != null) { held.Add(p); if (p.CreatedUtc.HasValue && top.CreatedUtc.HasValue && p.CreatedUtc < top.CreatedUtc) survivingParent = p; }
                }
            }
            if (survivingParent != null) { r.CreatorPid = survivingParent.Pid; r.CreatorImage = survivingParent.Image; }
            if (r.Trigger == "relaunch") r.Mechanism = Policy.Mechanism(r.CreatorImage);

            // ---- 5. hotlist what was killed (Armed only; nothing relaunches what was never killed)
            if (Armed && r.Killed) Hotlist(r, off, survivingParent);
            // Not the hosts in between: their command line can be as plain as "cmd.exe", and that is anybody's.
            foreach (var m in r.Members) if (m.Role == "ancestor" && m.Killed)
            {
                foreach (var a in anc) if (a.Pid == m.Pid) { if (!a.Host || m.SigStatus != "Valid") Hotlist(r, a, survivingParent); break; }
            }

            // ---- final state of every member, read through its handle
            foreach (var m in r.Members)
                foreach (var h in held)
                    if (h.Pid == m.Pid) { m.Frozen = h.Frozen; if (Armed) m.Killed = Proc.HasExited(h); break; }
        }

        void StopParent(ResponseResult r, Held a, Member m, string why)
        {
            if (Armed) { bool k = Proc.Kill(a, 500); m.Killed = k; if (k) Kills++; r.Act("kill", a.Pid + " " + a.Image, k, why); }
            else r.Act("would kill", a.Pid + " " + a.Image, true, why);
        }

        static void LeaveParent(ResponseResult r, Held a, Member m, string why)
        {
            if (a.Frozen) Proc.Thaw(a);
            m.Note = why;
            r.Act("parent left alone", a.Pid + " " + a.Image, true, why);
        }

        void LockdownStep(ResponseResult r)
        {
            if (!Armed) { r.Act("would lock down network", null, true, "Test mode"); return; }
            if (!LockdownEnabled || Lockdown == null) { r.Act("lock down network", null, false, "lockdown disabled in this run"); return; }
            r.LockdownAttempted = true;
            r.LockdownAlreadyActive = LockdownActive;
            double before = (DateTime.UtcNow - r.EventUtc).TotalMilliseconds;
            var lr = Lockdown.Apply();
            r.Lockdown = lr;
            r.LockdownOk = lr.Ok;
            r.EventToLockdownMs = (DateTime.UtcNow - r.EventUtc).TotalMilliseconds;
            if (lr.Ok) r.EventToBlockMs = lr.BlockMs >= 0 ? before + lr.BlockMs : r.EventToLockdownMs;
            // Guard first, flag second: the watcher's periodic state check must never see the flag of a lockdown
            // whose guard is not armed yet. A partial result (one rule on, the rest failed) is guarded too.
            if (Guard != null) { try { Guard.ArmFrom(lr); r.EndIdBefore = Guard.ArmedEndId; } catch { } }
            if (lr.Ok) { LockdownActive = true; LockdownsApplied++; }
            r.Act("lock down network", lr.Method, lr.Ok, lr.Ok ? Describe(lr) : lr.Error);
        }

        static string Describe(LockdownResult lr)
        {
            var parts = new List<string>();
            if (lr.WfpOk) parts.Add("WFP block filters in place (" + lr.WfpFilters + ")");
            if (lr.RulesEnabled.Count > 0) parts.Add("firewall block rules enabled: " + string.Join(", ", lr.RulesEnabled.ToArray()));
            if (lr.ProfilesTurnedOn.Count > 0) parts.Add("firewall profiles turned on: " + string.Join(",", lr.ProfilesTurnedOn.ConvertAll(x => x.ToString()).ToArray()));
            if (lr.Warning != null) parts.Add("but " + lr.Warning);
            return string.Join("; ", parts.ToArray());
        }

        Member AddMember(ResponseResult r, Held h, string role, int depth)
        {
            var m = new Member
            {
                Pid = h.Pid, Image = h.Image, CreatedUtc = h.CreatedUtc, ParentPid = h.ParentPid, Role = role, Depth = depth,
                Frozen = h.Frozen, Killed = h.Killed, CommandLine = Proc.CommandLineOfHandle(h.Handle)
            };
            r.Members.Add(m);
            return m;
        }

        /// <summary>Descendants of 'root' (excluding 'known'), each opened and checked: started after its parent, not protected.</summary>
        List<Held> Descendants(Held root, List<Held> held, List<Held> known = null)
        {
            var result = new List<Held>();
            var seen = new HashSet<int>(); seen.Add(root.Pid);
            if (known != null) foreach (var k in known) seen.Add(k.Pid);
            var byParent = new Dictionary<int, List<int>>();
            foreach (var e in Proc.ListAll())
            {
                List<int> l; if (!byParent.TryGetValue(e.ParentPid, out l)) byParent[e.ParentPid] = l = new List<int>();
                l.Add(e.Pid);
            }
            var queue = new Queue<Held>();
            queue.Enqueue(root);
            if (known != null) foreach (var k in known) queue.Enqueue(k);
            while (queue.Count > 0 && result.Count + (known != null ? known.Count : 0) < MaxMembers)
            {
                var p = queue.Dequeue();
                var kids = new List<int>();
                List<int> live; if (byParent.TryGetValue(p.Pid, out live)) kids.AddRange(live);
                foreach (var c in Map.ChildrenOf(p.Pid, p.CreatedUtc)) if (!c.ExitedUtc.HasValue && !kids.Contains(c.Pid)) kids.Add(c.Pid);
                foreach (int cpid in kids)
                {
                    if (seen.Contains(cpid)) continue;
                    seen.Add(cpid);
                    var h = Proc.OpenHeld(cpid);
                    if (h == null) continue;
                    // A child must have started after its parent and name it as parent; otherwise the PPID is stale.
                    if (h.ParentPid != p.Pid || (p.CreatedUtc.HasValue && h.CreatedUtc.HasValue && h.CreatedUtc.Value < p.CreatedUtc.Value)) { h.Dispose(); continue; }
                    if (Proc.IsProtected(cpid, h.Image, _systemRoot))
                    {
                        // "conhost.exe evil.exe" starts evil.exe as its own child: look behind it, leave it alone itself. Only
                        // conhost: whoever is started by an Explorer that a script restarted is a program of the user's.
                        if (!string.Equals(h.Image, System.IO.Path.Combine(_systemRoot ?? "", @"System32\conhost.exe"), StringComparison.OrdinalIgnoreCase)) { h.Dispose(); continue; }
                        h.Depth = p.Depth; held.Add(h); queue.Enqueue(h);
                        continue;
                    }
                    h.Depth = p.Depth + 1;
                    held.Add(h); result.Add(h); queue.Enqueue(h);
                }
            }
            return result;
        }

        const int MaxParentSteps = 10;

        /// <summary>
        /// Parents that MIGHT be killed (up to MaxAncestorKill levels), nearest first: started before the child, not a
        /// whitelisted app, in a user-writable folder or new in one for administrators. The walk looks through script hosts and
        /// copy tools (loader -> powershell -> robocopy), also through one that has exited already, and takes them along
        /// only if there is a suspect above them. It ends at every other program, so Explorer, services and the task
        /// scheduler are never touched. (D22, D87)
        /// </summary>
        List<Held> AncestorCandidates(Held off, List<Held> held)
        {
            var list = new List<Held>(); var hosts = new List<Held>();
            int pid = off.ParentPid; DateTime? child = off.CreatedUtc;
            int level = 0, max = Math.Min(3, MaxAncestorKill);
            for (int step = 0; step < MaxParentSteps && level < max && pid > 4 && child.HasValue; step++)
            {
                var p = Proc.OpenHeld(pid);
                if (p != null && p.CreatedUtc.HasValue && p.CreatedUtc.Value >= child.Value) { p.Dispose(); p = null; }     // reused PID: the parent has gone
                if (p == null)
                {
                    var gone = Map.Get(pid);
                    if (gone == null || gone.CreatedUtc == DateTime.MinValue || gone.CreatedUtc > child.Value || !Policy.RunsAnything(gone.Image, null)) break;
                    pid = gone.ParentPid; child = gone.CreatedUtc;
                    continue;
                }
                held.Add(p);
                if (string.IsNullOrEmpty(p.Image) || !p.CreatedUtc.HasValue) break;
                pid = p.ParentPid; child = p.CreatedUtc;
                if (Proc.IsProtected(p.Pid, p.Image, _systemRoot))
                {
                    // "conhost.exe --headless evil": passes the trail on like a script host, but is never stopped.
                    if (string.Equals(p.Image, System.IO.Path.Combine(_systemRoot ?? "", @"System32\conhost.exe"), StringComparison.OrdinalIgnoreCase)) continue;
                    break;
                }
                if (IsTrustedWhitelisted(p.Image)) break;
                bool open = Acl.IsUserWritable(p.Image);
                p.Host = Policy.RunsAnything(p.Image, null);
                if (p.Host && !open) { hosts.Add(p); continue; }          // PowerShell, cmd, an installed Python ...
                if (!open && !NewFile.IsNew(p.Image)) break;              // Windows, an installed program
                list.AddRange(hosts); hosts.Clear();
                list.Add(p);
                if (!p.Host) level++;                                     // somebody's own python.exe may still have a loader above it
            }
            return list;
        }

        /// <summary>Hotlist for an offender that exited before the response (a fast reader whose loader may restart it).</summary>
        void HotlistGone(ResponseResult r, string image, ProcInfo known)
        {
            try
            {
                bool exact = Policy.IsInterpreter(image) || Policy.IsUnder(image, _systemRoot) || _hotlistByCmd;
                string cmd = known != null ? known.CommandLine : null;
                if (exact && string.IsNullOrEmpty(cmd)) return;
                var fi = AnyFile.Facts(image);
                var e = new HotEntry
                {
                    Image = image, Size = fi.Exists ? fi.Length : 0, MatchCommandLine = exact, CommandLine = exact ? cmd : null,
                    ParentPid = known != null ? known.ParentPid : 0, ParentImage = known != null ? known.ParentImage : null,
                    IncidentKey = r.Key, AddedUtc = DateTime.UtcNow
                };
                if (!exact) { try { e.Sha256 = SpyCut.Core.Hotlist.Sha256Of(image, Hot.MaxHashBytes); } catch { } }
                Hot.Add(e);
                r.Hotlisted.Add(e);
            }
            catch (Exception ex) { r.Act("hotlist", image, false, ex.Message); }
        }

        void Hotlist(ResponseResult r, Held h, Held parent)
        {
            try
            {
                var fi = AnyFile.Facts(h.Image);
                bool exact = Policy.IsInterpreter(h.Image) || Policy.IsUnder(h.Image, _systemRoot) || (_hotlistByCmd && r.Offender != null && r.Offender.Pid == h.Pid);
                var e = new HotEntry
                {
                    Image = h.Image, Size = fi.Exists ? fi.Length : 0, MatchCommandLine = exact,
                    CommandLine = exact ? Proc.CommandLineOfHandle(h.Handle) ?? (r.Offender != null && r.Offender.Pid == h.Pid ? r.Offender.CommandLine : null) : null,
                    ParentPid = parent != null ? parent.Pid : 0, ParentCreatedUtc = parent != null ? parent.CreatedUtc : null,
                    ParentImage = parent != null ? parent.Image : null, IncidentKey = r.Key, AddedUtc = DateTime.UtcNow
                };
                if (exact && string.IsNullOrEmpty(e.CommandLine)) return;    // never hotlist a bare interpreter
                // Hash now (the kill and the lockdown are done): renamed copies are caught from the first relaunch,
                // and the hash is in state.json before a reboot. Interpreters match by command line, not hash.
                if (!exact) { try { e.Sha256 = SpyCut.Core.Hotlist.Sha256Of(h.Image, Hot.MaxHashBytes); } catch { } }
                Hot.Add(e);
                r.Hotlisted.Add(e);
            }
            catch (Exception ex) { r.Act("hotlist", h.Image, false, ex.Message); }
        }
    }
}
