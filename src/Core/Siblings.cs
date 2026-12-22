// SpyCut.Core - other programs started by the same loader (D50)
//   SiblingPolicy - who is a sibling, what ties it to the thief, when is it killed (pure rules)
//   Responder     - finds them when an incident happens, freezes them with the thief, judges them after the lockdown

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace SpyCut.Core
{
    public static class SiblingPolicy
    {
        public const int WindowSeconds = 60;
        public const double CpuShare = 0.5;        // of one core, since its start
        public const double MinCpuMs = 500;        // every program is busy while it starts

        /// <summary>Windows itself or an unknown parent: having it in common says nothing.</summary>
        public static bool NeedsLink(ImageFacts parent, string systemRoot)
        {
            return parent == null || string.IsNullOrEmpty(parent.Image) || (Policy.IsUnder(parent.Image, systemRoot) && !parent.UserWritable);
        }

        /// <summary>Returns null for a sibling, otherwise why it is none. SigStatus null = not checked yet.</summary>
        public static string Veto(ImageFacts s, ImageFacts parent, DateTime? offenderCreatedUtc, string link, string systemRoot)
        {
            if (s == null || string.IsNullOrEmpty(s.Image)) return "image unknown";
            if (!s.CreatedUtc.HasValue || !offenderCreatedUtc.HasValue) return "start time unknown";
            if (Math.Abs((s.CreatedUtc.Value - offenderCreatedUtc.Value).TotalSeconds) > WindowSeconds) return "started at another time";
            if (parent != null && parent.CreatedUtc.HasValue && parent.CreatedUtc.Value > s.CreatedUtc.Value) return "started before this parent (PID reused)";
            if (s.Whitelisted) return "whitelisted application";
            if (!s.UserWritable) return "not in a user-writable folder";
            if (s.SigStatus == "Valid") return "validly signed";
            if (s.SigStatus != null && s.SigStatus != "NotSigned" && s.SigStatus != "Invalid") return "signature could not be checked";
            if (string.IsNullOrEmpty(link) && NeedsLink(parent, systemRoot)) return "only Windows in common";
            return null;
        }

        /// <summary>
        /// What ties a sibling to the thief, or null. Lying next to each other in Downloads, on the Desktop or in Temp
        /// (shared folders) is no tie.
        /// </summary>
        public static string Link(string offender, string sibling, string[] sharedFolders, string offenderUrl, string siblingUrl)
        {
            if (string.IsNullOrEmpty(offender) || string.IsNullOrEmpty(sibling)) return null;
            if (string.Equals(offender, sibling, StringComparison.OrdinalIgnoreCase)) return "the same program";
            string a = FolderOf(offender), b = FolderOf(sibling);
            if (a != null && string.Equals(a, b, StringComparison.OrdinalIgnoreCase) && !IsShared(a, sharedFolders)) return "in the same folder";
            if (IsWebAddress(offenderUrl) && string.Equals(offenderUrl, siblingUrl, StringComparison.OrdinalIgnoreCase)) return "downloaded from the same address";
            return null;
        }

        /// <summary>The reason to kill a sibling, or null: then it is only held while the response runs.</summary>
        public static string Amplifier(long sentBytes, double cpuMs, double lifeMs, string link)
        {
            if (!string.IsNullOrEmpty(link)) return link;
            if (sentBytes > 0) return "it was sending data (" + sentBytes + " bytes in the last minute)";
            if (cpuMs >= MinCpuMs && lifeMs > 0 && cpuMs > lifeMs * CpuShare) return "it was loading the processor (" + Math.Round(cpuMs / 1000, 1).ToString(System.Globalization.CultureInfo.InvariantCulture) + " s of processor time)";
            return null;
        }

        // Private windows write "about:internet" for every download: not an address.
        static bool IsWebAddress(string url)
        {
            return url != null && (url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || url.StartsWith("https://", StringComparison.OrdinalIgnoreCase));
        }

        static string FolderOf(string path) { int i = path.LastIndexOf('\\'); return i > 0 ? path.Substring(0, i) : null; }

        static bool IsShared(string folder, string[] shared)
        {
            if (folder.Length <= 2) return true;                 // the root of a drive
            if (shared != null) foreach (var s in shared) if (!string.IsNullOrEmpty(s) && string.Equals(s.TrimEnd('\\'), folder, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }
    }

    /// <summary>Where a file was downloaded from (Mark-of-the-Web).</summary>
    public static class DownloadMark
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

        public static string HostUrl(string path)
        {
            try
            {
                using (var h = CreateFileW(path + ":Zone.Identifier", 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero))
                {
                    if (h.IsInvalid) return null;
                    using (var f = new FileStream(h, FileAccess.Read))
                    {
                        var b = new byte[8192];
                        foreach (var line in Encoding.UTF8.GetString(b, 0, f.Read(b, 0, b.Length)).Split('\n'))
                            if (line.StartsWith("HostUrl=", StringComparison.OrdinalIgnoreCase)) return line.Substring(8).Trim();
                    }
                }
            }
            catch { }
            return null;
        }
    }

    public sealed partial class Responder
    {
        public bool Siblings = true;
        public int MaxSiblings = 16;
        /// <summary>Downloads, Desktop, Temp ...: many unrelated programs lie there.</summary>
        public string[] SharedFolders = new string[0];

        sealed class Sibling { public Held H; public ImageFacts Facts; public string Link; public bool SameSize; }

        sealed class SiblingSet
        {
            public string OffenderImage; public DateTime? OffenderCreatedUtc; public ImageFacts Parent;
            public readonly List<Sibling> List = new List<Sibling>();
        }

        static long SizeOf(string path) { try { var f = new FileInfo(path); return f.Exists ? f.Length : -1; } catch { return -1; } }

        /// <summary>Everything that may be a sibling, frozen (Armed). Signatures and hashes wait until the network is cut.</summary>
        SiblingSet HoldSiblings(string trigger, int offenderPid, string offenderImage, DateTime? offenderCreatedUtc, int parentPid, List<Held> held)
        {
            var set = new SiblingSet { OffenderImage = PathNorm.Normalize(offenderImage), OffenderCreatedUtc = offenderCreatedUtc };
            if (!Siblings || parentPid <= 4 || !offenderCreatedUtc.HasValue || (trigger != "alert" && trigger != "verify-failed")) return set;
            // The parent as it was when it started the thief: alive, or remembered from its own start.
            var created = Proc.GetCreationUtc(parentPid);
            if (created.HasValue && created.Value <= offenderCreatedUtc.Value) set.Parent = new ImageFacts { Image = Proc.GetImagePath(parentPid), CreatedUtc = created };
            else { var p = Map.Get(parentPid); if (p != null && p.CreatedUtc <= offenderCreatedUtc.Value) set.Parent = new ImageFacts { Image = p.Image, CreatedUtc = p.CreatedUtc }; }
            if (set.Parent != null && !string.IsNullOrEmpty(set.Parent.Image)) set.Parent.UserWritable = Acl.IsUserWritable(set.Parent.Image);
            bool needsLink = SiblingPolicy.NeedsLink(set.Parent, _systemRoot);

            var known = new HashSet<int>(); foreach (var h in held) known.Add(h.Pid);
            long size = SizeOf(set.OffenderImage);
            string url = null; bool urlRead = false;
            foreach (var e in Proc.ListAll())
            {
                if (set.List.Count >= MaxSiblings) break;
                if (e.ParentPid != parentPid || e.Pid == offenderPid || e.Pid == Proc.CurrentPid || known.Contains(e.Pid)) continue;
                var h = Proc.OpenHeld(e.Pid);
                if (h == null) continue;
                bool keep = false;
                try
                {
                    if (h.ParentPid != parentPid || string.IsNullOrEmpty(h.Image) || Proc.IsProtected(h.Pid, h.Image, _systemRoot)) continue;
                    var s = new Sibling { H = h, Facts = new ImageFacts { Image = PathNorm.Normalize(h.Image), CreatedUtc = h.CreatedUtc, UserWritable = true } };
                    // Cheap questions first: most children of explorer.exe started at another time.
                    if (SiblingPolicy.Veto(s.Facts, set.Parent, offenderCreatedUtc, "?", _systemRoot) != null) continue;
                    s.Facts.UserWritable = Acl.IsUserWritable(h.Image);
                    if (!s.Facts.UserWritable) continue;
                    s.Facts.Whitelisted = IsTrustedWhitelisted(h.Image);
                    if (s.Facts.Whitelisted) continue;
                    if (!urlRead) { url = DownloadMark.HostUrl(set.OffenderImage); urlRead = true; }
                    s.Link = SiblingPolicy.Link(set.OffenderImage, s.Facts.Image, SharedFolders, url, url != null ? DownloadMark.HostUrl(s.Facts.Image) : null);
                    s.SameSize = size > 0 && SizeOf(s.Facts.Image) == size;
                    if (needsLink && s.Link == null && !s.SameSize) continue;
                    if (Armed) Proc.Freeze(h);
                    held.Add(h); set.List.Add(s); keep = true;
                }
                finally { if (!keep) h.Dispose(); }
            }
            return set;
        }

        /// <summary>Kills the siblings with a reason, lists the others. The caller lets go of what is still frozen.</summary>
        void JudgeSiblings(ResponseResult r, SiblingSet set)
        {
            if (set.List.Count == 0) return;
            if (Net != null) try { Net.Trace.Settle(500); } catch { }              // the last sends, too
            var end = DateTime.UtcNow.AddMilliseconds(VerifyBudgetMs);             // for all of them together
            string sha = null; bool shaRead = false;
            foreach (var s in set.List)
            {
                double life = s.H.CreatedUtc.HasValue ? (DateTime.UtcNow - s.H.CreatedUtc.Value).TotalMilliseconds : 0;
                if (Armed && r.EventToLockdownMs >= 0) life -= (DateTime.UtcNow - r.StartUtc).TotalMilliseconds;   // frozen since then
                double cpu = Proc.CpuMs(s.H);
                var sig = Signature(s.H.Image, Math.Max(1, (int)(end - DateTime.UtcNow).TotalMilliseconds));
                s.Facts.SigStatus = sig != null ? sig.Status ?? "Error" : "Error"; s.Facts.Signer = sig != null ? sig.Signer : null;
                if (s.Link == null && s.SameSize)
                {
                    try
                    {
                        if (!shaRead) { shaRead = true; sha = SpyCut.Core.Hotlist.Sha256Of(set.OffenderImage, Hot.MaxHashBytes); }
                        if (sha != null && sha == SpyCut.Core.Hotlist.Sha256Of(s.H.Image, Hot.MaxHashBytes)) s.Link = "a copy of the same program";
                    }
                    catch { }
                }
                if (SiblingPolicy.Veto(s.Facts, set.Parent, set.OffenderCreatedUtc, s.Link, _systemRoot) != null) { if (s.H.Frozen) Proc.Thaw(s.H); continue; }
                long sent = Net != null ? Net.Ring.SentBytes(s.H.Pid, s.H.CreatedUtc ?? r.EventUtc.AddSeconds(-60)) : 0;
                string why = SiblingPolicy.Amplifier(sent, cpu, life, s.Link);
                var m = AddMember(r, s.H, "sibling", 0);
                m.SigStatus = s.Facts.SigStatus; m.Signer = s.Facts.Signer; m.Belongs = why != null;
                string target = s.H.Pid + " " + s.H.Image;
                if (why == null)
                {
                    m.Note = "started by the same program at about the same time; held during the response, not killed: it sent nothing, used little processor time and has nothing else in common";
                    r.Act(Armed ? "held, not killed" : "would hold, not kill", target, true, m.Note);
                }
                else
                {
                    m.Note = "started by the same program at about the same time: " + why;
                    if (Armed)
                    {
                        bool k = Proc.Kill(s.H, 500); m.Killed = k; if (k) Kills++;
                        r.Act("kill", target, k, m.Note);
                        if (k) Hotlist(r, s.H, null);
                    }
                    else r.Act("would kill", target, true, m.Note);
                }
            }
        }

        static void Release(ResponseResult r, SiblingSet set)
        {
            foreach (var s in set.List)
            {
                if (s.H.Frozen && !s.H.Killed && !Proc.HasExited(s.H)) Proc.Thaw(s.H);
                foreach (var m in r.Members) if (m.Role == "sibling" && m.Pid == s.H.Pid) m.Frozen = s.H.Frozen;
            }
        }
    }
}
