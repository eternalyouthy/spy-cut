// SpyCut.Core - network lockdown that a generic "turn the network back on" step does not lift (D51).
//
//   WfpIds          - fixed keys of our WFP provider, sublayer and filters. Contract with
//                     emergency-restore.ps1, which deletes the filters by these keys without this DLL.
//   Wfp             - plan / add / query / remove our persistent filters through fwpuclnt.dll.
//                     They live in the Base Filtering Engine, independent of Windows Firewall:
//                     "netsh advfirewall reset", firewall profiles off or a third-party firewall
//                     leave them in place, and BFE re-applies them at boot.
//   LayeredLockdown - the responder's lockdown: WFP filters first, then the pre-created firewall
//                     rules as a second layer.
//   LockdownGuard   - while a lockdown is active: notices every undo (WFP filter deleted, firewall
//                     rule / profile changed, adapter re-enabled, BFE / MpsSvc stopped), re-applies
//                     at once, counts the attempt and shows a rate-limited message box. A lockdown
//                     ends only through our own restore paths, which record lockdown.endedBy in
//                     state.json BEFORE touching anything; the guard reads that record on a change.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace SpyCut.Core
{
    public static class WfpIds
    {
        public static readonly Guid Provider  = new Guid("aa9ab4d1-680b-4d22-8313-96a9c9f69d16");
        public static readonly Guid SubLayer  = new Guid("19acc00b-b264-4de1-ad2f-a7d79e6855f3");
        public static readonly Guid BlockOutV4 = new Guid("b598a35e-96c1-40b1-bc51-1048f136bb28");
        public static readonly Guid BlockOutV6 = new Guid("00850aa9-9b47-4eac-bf66-3ee29c52309a");
        public static readonly Guid BlockInV4  = new Guid("988d9cc3-dab4-4798-b244-33ede0e66baa");
        public static readonly Guid BlockInV6  = new Guid("2a717d7e-b874-448d-b2c4-255f711dccf2");
        public static readonly Guid LoopOutV4  = new Guid("f9147690-125f-4d57-835d-64033bf073d7");
        public static readonly Guid LoopOutV6  = new Guid("2ab9e426-a4b2-4d31-8d5e-3b43cfc78ab0");
        public static readonly Guid LoopInV4   = new Guid("4872b225-19b8-4415-ab81-c3c93e11350a");
        public static readonly Guid LoopInV6   = new Guid("d191c274-72bd-4dfe-a22f-d1ef1c599a87");
        public static readonly Guid RdpInV4    = new Guid("9eb61f44-6395-418b-81f7-44844a02c80a");
        public static readonly Guid RdpInV6    = new Guid("d16f0fc4-01bb-4e11-a5bd-51db6fef3e76");

        /// <summary>Every filter key SpyCut may ever add (restore deletes all of them, whatever the options were).</summary>
        public static Guid[] AllFilters()
        {
            return new[] { BlockOutV4, BlockOutV6, BlockInV4, BlockInV6, LoopOutV4, LoopOutV6, LoopInV4, LoopInV6, RdpInV4, RdpInV6 };
        }

        // WFP layers and condition fields (fwpmu.h)
        public static readonly Guid LayerConnectV4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");   // FWPM_LAYER_ALE_AUTH_CONNECT_V4
        public static readonly Guid LayerConnectV6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");   // FWPM_LAYER_ALE_AUTH_CONNECT_V6
        public static readonly Guid LayerAcceptV4  = new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650");   // FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
        public static readonly Guid LayerAcceptV6  = new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f");   // FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
        public static readonly Guid CondFlags      = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");   // FWPM_CONDITION_FLAGS
        public static readonly Guid CondRemoteAddr = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");   // FWPM_CONDITION_IP_REMOTE_ADDRESS
        public static readonly Guid CondLocalPort  = new Guid("0c1ba1af-5765-453f-af22-a8f791ac775b");   // FWPM_CONDITION_IP_LOCAL_PORT
        public static readonly Guid CondProtocol   = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");   // FWPM_CONDITION_IP_PROTOCOL
    }

    public sealed class WfpOptions
    {
        public bool KeepRdpFromLan;
        /// <summary>End-to-end tests only: block only TEST-NET-1 (192.0.2.0/24) and 2001:db8::/32, never the real network.</summary>
        public bool TestNetOnly;
    }

    public sealed class WfpCondition
    {
        public Guid Field;
        public uint Match;              // FWP_MATCH_TYPE: 0 equal, 7 flags any set
        public uint Type;               // FWP_DATA_TYPE: 1 uint8, 2 uint16, 3 uint32, 0x100 v4 addr/mask, 0x101 v6 addr/mask
        public uint Value;              // uint8 / uint16 / uint32; v4: address (host order)
        public uint V4Mask;
        public byte[] V6Addr;
        public byte V6Prefix;
        public string Text;             // for logs and tests
    }

    public sealed class WfpFilterSpec
    {
        public Guid Key;
        public string Name;
        public Guid Layer;
        public bool Permit;
        public byte Weight;             // within our sublayer: permits above the blocks
        public List<WfpCondition> Conditions = new List<WfpCondition>();
    }

    public sealed class WfpResult
    {
        public bool Ok;
        public int Added, Present, Removed;
        public List<string> Missing = new List<string>();
        public bool ProviderPresent, SubLayerPresent;
        public string Error;
        public double Ms;
    }

    public static class Wfp
    {
        // ------------------------------------------------------------------ native
        [StructLayout(LayoutKind.Sequential)] struct DISPLAY_DATA { public IntPtr name; public IntPtr description; }
        [StructLayout(LayoutKind.Sequential)] struct BYTE_BLOB { public uint size; public IntPtr data; }
        [StructLayout(LayoutKind.Sequential)]
        struct SESSION0 { public Guid sessionKey; public DISPLAY_DATA displayData; public uint flags; public uint txnWaitTimeoutInMSec; public uint processId; public IntPtr sid; public IntPtr username; public int kernelMode; }
        [StructLayout(LayoutKind.Sequential)]
        struct PROVIDER0 { public Guid providerKey; public DISPLAY_DATA displayData; public uint flags; public BYTE_BLOB providerData; public IntPtr serviceName; }
        [StructLayout(LayoutKind.Sequential)]
        struct SUBLAYER0 { public Guid subLayerKey; public DISPLAY_DATA displayData; public uint flags; public IntPtr providerKey; public BYTE_BLOB providerData; public ushort weight; }
        [StructLayout(LayoutKind.Sequential)] struct VALUE0 { public uint type; public IntPtr value; }       // the union is pointer-sized (64-bit values go by pointer)
        [StructLayout(LayoutKind.Sequential)] struct CONDITION0 { public Guid fieldKey; public uint matchType; public VALUE0 conditionValue; }
        [StructLayout(LayoutKind.Sequential)] struct ACTION0 { public uint type; public Guid filterType; }
        [StructLayout(LayoutKind.Explicit, Size = 16)] struct CONTEXT0 { [FieldOffset(0)] public ulong rawContext; }
        [StructLayout(LayoutKind.Sequential)]
        struct FILTER0
        {
            public Guid filterKey; public DISPLAY_DATA displayData; public uint flags; public IntPtr providerKey; public BYTE_BLOB providerData;
            public Guid layerKey; public Guid subLayerKey; public VALUE0 weight; public uint numFilterConditions; public IntPtr filterCondition;
            public ACTION0 action; public CONTEXT0 context; public IntPtr reserved; public ulong filterId; public VALUE0 effectiveWeight;
        }
        [StructLayout(LayoutKind.Sequential)] struct SUBSCRIPTION0 { public IntPtr enumTemplate; public uint flags; public Guid sessionKey; }
        [StructLayout(LayoutKind.Sequential)] struct CHANGE0 { public uint changeType; public Guid filterKey; public ulong filterId; }

        [UnmanagedFunctionPointer(CallingConvention.StdCall)] public delegate void FilterChangeCallback(IntPtr context, IntPtr change);

        [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineOpen0(IntPtr serverName, uint authnService, IntPtr authIdentity, ref SESSION0 session, out IntPtr engine);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineClose0(IntPtr engine);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionCommit0(IntPtr engine);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionAbort0(IntPtr engine);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmProviderAdd0(IntPtr engine, ref PROVIDER0 provider, IntPtr sd);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmProviderDeleteByKey0(IntPtr engine, ref Guid key);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmProviderGetByKey0(IntPtr engine, ref Guid key, out IntPtr provider);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerAdd0(IntPtr engine, ref SUBLAYER0 subLayer, IntPtr sd);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerGetByKey0(IntPtr engine, ref Guid key, out IntPtr subLayer);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterAdd0(IntPtr engine, ref FILTER0 filter, IntPtr sd, out ulong id);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterGetByKey0(IntPtr engine, ref Guid key, out IntPtr filter);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmLayerGetByKey0(IntPtr engine, ref Guid key, out IntPtr layer);
        [DllImport("fwpuclnt.dll")] static extern void FwpmFreeMemory0(ref IntPtr p);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterSubscribeChanges0(IntPtr engine, ref SUBSCRIPTION0 sub, FilterChangeCallback cb, IntPtr context, out IntPtr changeHandle);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterUnsubscribeChanges0(IntPtr engine, IntPtr changeHandle);

        const uint RPC_C_AUTHN_WINNT = 10;
        const uint FLAG_PERSISTENT = 1;               // provider, sublayer and filter flag
        const uint ACTION_BLOCK = 0x1001, ACTION_PERMIT = 0x1002;
        const uint E_FILTER_NOT_FOUND = 0x80320003, E_PROVIDER_NOT_FOUND = 0x80320005, E_SUBLAYER_NOT_FOUND = 0x80320007, E_ALREADY_EXISTS = 0x80320009;
        public const ushort SubLayerWeight = 0xFFFF;

        /// <summary>Struct sizes as the marshaler lays them out (tests compare them with the SDK: 200 / 40 on x64).</summary>
        public static int FilterStructSize { get { return Marshal.SizeOf(typeof(FILTER0)); } }
        public static int ConditionStructSize { get { return Marshal.SizeOf(typeof(CONDITION0)); } }

        public static string Hr(uint code)
        {
            switch (code)
            {
                case 0x5: return "access denied (0x5)";
                case 0x6BA: return "the Base Filtering Engine is not running (0x6BA)";
                case E_FILTER_NOT_FOUND: return "filter not found (0x80320003)";
                case E_PROVIDER_NOT_FOUND: return "provider not found (0x80320005)";
                case E_SUBLAYER_NOT_FOUND: return "sublayer not found (0x80320007)";
                case E_ALREADY_EXISTS: return "already exists (0x80320009)";
                default: return "0x" + code.ToString("X8");
            }
        }

        sealed class Mem : IDisposable
        {
            readonly List<IntPtr> _p = new List<IntPtr>();
            public IntPtr Str(string s) { var p = Marshal.StringToHGlobalUni(s); _p.Add(p); return p; }
            public IntPtr Alloc(int size) { var p = Marshal.AllocHGlobal(size); _p.Add(p); for (int i = 0; i < size; i++) Marshal.WriteByte(p, i, 0); return p; }
            public IntPtr Guid(Guid g) { var p = Alloc(16); Marshal.Copy(g.ToByteArray(), 0, p, 16); return p; }
            public void Dispose() { foreach (var p in _p) Marshal.FreeHGlobal(p); _p.Clear(); }
        }

        static IntPtr Open(bool forSubscription, out uint rc)
        {
            using (var m = new Mem())
            {
                var s = new SESSION0
                {
                    sessionKey = System.Guid.NewGuid(),
                    displayData = new DISPLAY_DATA { name = m.Str("SpyCut"), description = m.Str(forSubscription ? "SpyCut lockdown guard" : "SpyCut network lockdown") },
                    flags = 0,                                        // not dynamic: our filters must outlive this session
                    txnWaitTimeoutInMSec = 5000
                };
                IntPtr h;
                rc = FwpmEngineOpen0(IntPtr.Zero, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref s, out h);
                return rc == 0 ? h : IntPtr.Zero;
            }
        }

        // ------------------------------------------------------------------ plan (pure)
        static WfpCondition Loopback() { return new WfpCondition { Field = WfpIds.CondFlags, Match = 7, Type = 3, Value = 1, Text = "loopback" }; }
        static WfpCondition V4(string text, uint addr, int prefix)
        {
            uint mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
            return new WfpCondition { Field = WfpIds.CondRemoteAddr, Match = 0, Type = 0x100, Value = addr & mask, V4Mask = mask, Text = "remote " + text };
        }
        static WfpCondition V6(string text, byte[] addr, byte prefix) { return new WfpCondition { Field = WfpIds.CondRemoteAddr, Match = 0, Type = 0x101, V6Addr = addr, V6Prefix = prefix, Text = "remote " + text }; }
        static byte[] V6Bytes(params byte[] head) { var b = new byte[16]; Array.Copy(head, b, head.Length); return b; }
        static uint Ip4(byte a, byte b, byte c, byte d) { return ((uint)a << 24) | ((uint)b << 16) | ((uint)c << 8) | d; }

        /// <summary>
        /// The filters for these options. Blocks (weight 1) at ALE connect (outbound) and recv-accept
        /// (inbound), IPv4 + IPv6; permits above them for loopback and, with KeepRdpFromLan, inbound
        /// TCP/UDP 3389 from private / link-local ranges. In our own sublayer the highest-weight match
        /// decides; a block in any sublayer still wins over permits elsewhere.
        /// </summary>
        public static List<WfpFilterSpec> Plan(WfpOptions o)
        {
            o = o ?? new WfpOptions();
            var l = new List<WfpFilterSpec>();
            Func<Guid, string, Guid, WfpFilterSpec> block = (key, name, layer) =>
            {
                var f = new WfpFilterSpec { Key = key, Name = name, Layer = layer, Permit = false, Weight = 1 };
                if (o.TestNetOnly)
                {
                    bool v6 = layer == WfpIds.LayerConnectV6 || layer == WfpIds.LayerAcceptV6;
                    f.Conditions.Add(v6 ? V6("2001:db8::/32", V6Bytes(0x20, 0x01, 0x0d, 0xb8), 32) : V4("192.0.2.0/24", Ip4(192, 0, 2, 0), 24));
                    f.Name += " (TEST-NET only)";
                }
                return f;
            };
            l.Add(block(WfpIds.BlockOutV4, "SpyCut block outbound IPv4", WfpIds.LayerConnectV4));
            l.Add(block(WfpIds.BlockOutV6, "SpyCut block outbound IPv6", WfpIds.LayerConnectV6));
            l.Add(block(WfpIds.BlockInV4, "SpyCut block inbound IPv4", WfpIds.LayerAcceptV4));
            l.Add(block(WfpIds.BlockInV6, "SpyCut block inbound IPv6", WfpIds.LayerAcceptV6));
            Func<Guid, string, Guid, WfpFilterSpec> loop = (key, name, layer) =>
            {
                var f = new WfpFilterSpec { Key = key, Name = name, Layer = layer, Permit = true, Weight = 10 };
                f.Conditions.Add(Loopback());
                return f;
            };
            l.Add(loop(WfpIds.LoopOutV4, "SpyCut permit loopback outbound IPv4", WfpIds.LayerConnectV4));
            l.Add(loop(WfpIds.LoopOutV6, "SpyCut permit loopback outbound IPv6", WfpIds.LayerConnectV6));
            l.Add(loop(WfpIds.LoopInV4, "SpyCut permit loopback inbound IPv4", WfpIds.LayerAcceptV4));
            l.Add(loop(WfpIds.LoopInV6, "SpyCut permit loopback inbound IPv6", WfpIds.LayerAcceptV6));
            if (o.KeepRdpFromLan)
            {
                // Conditions on the same field are OR'ed, different fields AND'ed.
                var r4 = new WfpFilterSpec { Key = WfpIds.RdpInV4, Name = "SpyCut permit RDP from LAN IPv4", Layer = WfpIds.LayerAcceptV4, Permit = true, Weight = 10 };
                var r6 = new WfpFilterSpec { Key = WfpIds.RdpInV6, Name = "SpyCut permit RDP from LAN IPv6", Layer = WfpIds.LayerAcceptV6, Permit = true, Weight = 10 };
                foreach (var f in new[] { r4, r6 })
                {
                    f.Conditions.Add(new WfpCondition { Field = WfpIds.CondLocalPort, Match = 0, Type = 2, Value = 3389, Text = "local port 3389" });
                    f.Conditions.Add(new WfpCondition { Field = WfpIds.CondProtocol, Match = 0, Type = 1, Value = 6, Text = "TCP" });
                    f.Conditions.Add(new WfpCondition { Field = WfpIds.CondProtocol, Match = 0, Type = 1, Value = 17, Text = "UDP" });
                }
                r4.Conditions.Add(V4("10.0.0.0/8", Ip4(10, 0, 0, 0), 8));                 // privacy-ok: RFC 1918 range literal
                r4.Conditions.Add(V4("172.16.0.0/12", Ip4(172, 16, 0, 0), 12));           // privacy-ok: RFC 1918 range literal
                r4.Conditions.Add(V4("192.168.0.0/16", Ip4(192, 168, 0, 0), 16));         // privacy-ok: RFC 1918 range literal
                r4.Conditions.Add(V4("169.254.0.0/16", Ip4(169, 254, 0, 0), 16));         // privacy-ok: link-local range literal
                r6.Conditions.Add(V6("fe80::/10", V6Bytes(0xfe, 0x80), 10));
                r6.Conditions.Add(V6("fc00::/7", V6Bytes(0xfc, 0x00), 7));
                l.Add(r4); l.Add(r6);
            }
            return l;
        }

        // ------------------------------------------------------------------ operations
        static bool Exists(IntPtr h, Guid key, int kind)
        {
            IntPtr p; uint rc;
            if (kind == 0) rc = FwpmFilterGetByKey0(h, ref key, out p);
            else if (kind == 1) rc = FwpmProviderGetByKey0(h, ref key, out p);
            else rc = FwpmSubLayerGetByKey0(h, ref key, out p);
            if (rc == 0) { FwpmFreeMemory0(ref p); return true; }
            return false;
        }

        static uint EnsureBase(IntPtr h, Mem m, WfpResult r)
        {
            uint rc = 0;
            r.ProviderPresent = Exists(h, WfpIds.Provider, 1);
            if (!r.ProviderPresent)
            {
                var p = new PROVIDER0
                {
                    providerKey = WfpIds.Provider, flags = FLAG_PERSISTENT,
                    displayData = new DISPLAY_DATA { name = m.Str("SpyCut"), description = m.Str("SpyCut network lockdown (filters exist only while a lockdown is active)") }
                };
                rc = FwpmProviderAdd0(h, ref p, IntPtr.Zero);
                if (rc != 0 && rc != E_ALREADY_EXISTS) return rc;
            }
            r.SubLayerPresent = Exists(h, WfpIds.SubLayer, 2);
            if (!r.SubLayerPresent)
            {
                var s = new SUBLAYER0
                {
                    subLayerKey = WfpIds.SubLayer, flags = FLAG_PERSISTENT, providerKey = m.Guid(WfpIds.Provider), weight = SubLayerWeight,
                    displayData = new DISPLAY_DATA { name = m.Str("SpyCut lockdown"), description = m.Str("SpyCut network lockdown sublayer") }
                };
                rc = FwpmSubLayerAdd0(h, ref s, IntPtr.Zero);
                if (rc != 0 && rc != E_ALREADY_EXISTS) return rc;
            }
            return 0;
        }

        static IntPtr Conditions(Mem m, List<WfpCondition> cs)
        {
            if (cs.Count == 0) return IntPtr.Zero;
            int size = Marshal.SizeOf(typeof(CONDITION0));
            IntPtr arr = m.Alloc(size * cs.Count);
            for (int i = 0; i < cs.Count; i++)
            {
                var c = cs[i];
                var v = new VALUE0 { type = c.Type };
                if (c.Type == 0x100)
                {
                    IntPtr p = m.Alloc(8);
                    Marshal.WriteInt32(p, 0, unchecked((int)c.Value)); Marshal.WriteInt32(p, 4, unchecked((int)c.V4Mask));
                    v.value = p;
                }
                else if (c.Type == 0x101)
                {
                    IntPtr p = m.Alloc(17);
                    Marshal.Copy(c.V6Addr, 0, p, 16); Marshal.WriteByte(p, 16, c.V6Prefix);
                    v.value = p;
                }
                else v.value = new IntPtr((long)c.Value);
                var cond = new CONDITION0 { fieldKey = c.Field, matchType = c.Match, conditionValue = v };
                Marshal.StructureToPtr(cond, new IntPtr(arr.ToInt64() + (long)i * size), false);
            }
            return arr;
        }

        static uint AddFilter(IntPtr h, Mem m, WfpFilterSpec f)
        {
            var fl = new FILTER0
            {
                filterKey = f.Key, flags = FLAG_PERSISTENT, providerKey = m.Guid(WfpIds.Provider),
                displayData = new DISPLAY_DATA { name = m.Str(f.Name), description = m.Str("SpyCut network lockdown (lift it with the Restore shortcut or emergency-restore)") },
                layerKey = f.Layer, subLayerKey = WfpIds.SubLayer,
                weight = new VALUE0 { type = 1, value = new IntPtr(f.Weight) },
                numFilterConditions = (uint)f.Conditions.Count, filterCondition = Conditions(m, f.Conditions),
                action = new ACTION0 { type = f.Permit ? ACTION_PERMIT : ACTION_BLOCK }
            };
            ulong id;
            return FwpmFilterAdd0(h, ref fl, IntPtr.Zero, out id);
        }

        /// <summary>Install: the persistent provider and sublayer (no filters; nothing is blocked).</summary>
        public static WfpResult InstallBase()
        {
            var r = new WfpResult(); var sw = Stopwatch.StartNew();
            uint rc; IntPtr h = Open(false, out rc);
            if (h == IntPtr.Zero) { r.Error = "cannot open the filtering engine: " + Hr(rc); return r; }
            try
            {
                using (var m = new Mem())
                {
                    rc = FwpmTransactionBegin0(h, 0);
                    if (rc != 0) { r.Error = "transaction: " + Hr(rc); return r; }
                    rc = EnsureBase(h, m, r);
                    if (rc != 0) { FwpmTransactionAbort0(h); r.Error = "provider / sublayer: " + Hr(rc); return r; }
                    rc = FwpmTransactionCommit0(h);
                    if (rc != 0) { r.Error = "commit: " + Hr(rc); return r; }
                    r.Ok = true;
                }
            }
            finally { FwpmEngineClose0(h); r.Ms = sw.Elapsed.TotalMilliseconds; }
            return r;
        }

        /// <summary>Adds every planned filter that is not there yet (one transaction; provider and sublayer created if missing).</summary>
        public static WfpResult Apply(WfpOptions o)
        {
            var r = new WfpResult(); var sw = Stopwatch.StartNew();
            uint rc; IntPtr h = Open(false, out rc);
            if (h == IntPtr.Zero) { r.Error = "cannot open the filtering engine: " + Hr(rc); r.Ms = sw.Elapsed.TotalMilliseconds; return r; }
            try
            {
                using (var m = new Mem())
                {
                    rc = FwpmTransactionBegin0(h, 0);
                    if (rc != 0) { r.Error = "transaction: " + Hr(rc); return r; }
                    rc = EnsureBase(h, m, r);
                    if (rc != 0) { FwpmTransactionAbort0(h); r.Error = "provider / sublayer: " + Hr(rc); return r; }
                    foreach (var f in Plan(o))
                    {
                        if (Exists(h, f.Key, 0)) { r.Present++; continue; }
                        rc = AddFilter(h, m, f);
                        if (rc == E_ALREADY_EXISTS) { r.Present++; continue; }
                        if (rc != 0) { FwpmTransactionAbort0(h); r.Error = "filter '" + f.Name + "': " + Hr(rc); r.Added = 0; return r; }
                        r.Added++;
                    }
                    rc = FwpmTransactionCommit0(h);
                    if (rc != 0) { r.Error = "commit: " + Hr(rc); r.Added = 0; return r; }
                    r.Ok = true;
                }
            }
            finally { FwpmEngineClose0(h); r.Ms = sw.Elapsed.TotalMilliseconds; }
            return r;
        }

        /// <summary>Which planned filters are missing (names), plus provider / sublayer presence. Error set if the engine cannot be read.</summary>
        public static WfpResult Query(WfpOptions o)
        {
            var r = new WfpResult(); var sw = Stopwatch.StartNew();
            uint rc; IntPtr h = Open(false, out rc);
            if (h == IntPtr.Zero) { r.Error = "cannot open the filtering engine: " + Hr(rc); r.Ms = sw.Elapsed.TotalMilliseconds; return r; }
            try
            {
                r.ProviderPresent = Exists(h, WfpIds.Provider, 1);
                r.SubLayerPresent = Exists(h, WfpIds.SubLayer, 2);
                foreach (var f in Plan(o)) { if (Exists(h, f.Key, 0)) r.Present++; else r.Missing.Add(f.Name); }
                r.Ok = true;
            }
            finally { FwpmEngineClose0(h); r.Ms = sw.Elapsed.TotalMilliseconds; }
            return r;
        }

        /// <summary>How many of our filter keys (any options) exist right now; -1 if the engine cannot be read.</summary>
        public static int CountPresent()
        {
            uint rc; IntPtr h = Open(false, out rc);
            if (h == IntPtr.Zero) return -1;
            try { int n = 0; foreach (var k in WfpIds.AllFilters()) if (Exists(h, k, 0)) n++; return n; }
            finally { FwpmEngineClose0(h); }
        }

        /// <summary>Lifts the lockdown: deletes every SpyCut filter key. With uninstall, also the sublayer and provider.</summary>
        public static WfpResult Remove(bool uninstall)
        {
            var r = new WfpResult(); var sw = Stopwatch.StartNew();
            uint rc; IntPtr h = Open(false, out rc);
            if (h == IntPtr.Zero) { r.Error = "cannot open the filtering engine: " + Hr(rc); r.Ms = sw.Elapsed.TotalMilliseconds; return r; }
            try
            {
                rc = FwpmTransactionBegin0(h, 0);
                if (rc != 0) { r.Error = "transaction: " + Hr(rc); return r; }
                foreach (var k in WfpIds.AllFilters())
                {
                    var key = k;
                    rc = FwpmFilterDeleteByKey0(h, ref key);
                    if (rc == 0) r.Removed++;
                    else if (rc != E_FILTER_NOT_FOUND) { FwpmTransactionAbort0(h); r.Error = "delete filter " + k + ": " + Hr(rc); r.Removed = 0; return r; }
                }
                if (uninstall)
                {
                    var s = WfpIds.SubLayer; rc = FwpmSubLayerDeleteByKey0(h, ref s);
                    if (rc != 0 && rc != E_SUBLAYER_NOT_FOUND) { FwpmTransactionAbort0(h); r.Error = "delete sublayer: " + Hr(rc); r.Removed = 0; return r; }
                    var p = WfpIds.Provider; rc = FwpmProviderDeleteByKey0(h, ref p);
                    if (rc != 0 && rc != E_PROVIDER_NOT_FOUND) { FwpmTransactionAbort0(h); r.Error = "delete provider: " + Hr(rc); r.Removed = 0; return r; }
                }
                rc = FwpmTransactionCommit0(h);
                if (rc != 0) { r.Error = "commit: " + Hr(rc); r.Removed = 0; return r; }
                r.Ok = true;
            }
            finally { FwpmEngineClose0(h); r.Ms = sw.Elapsed.TotalMilliseconds; }
            return r;
        }

        /// <summary>Tests only: deletes one filter by key, as an attacker would.</summary>
        public static string DeleteFilter(Guid key)
        {
            uint rc; IntPtr h = Open(false, out rc);
            if (h == IntPtr.Zero) return Hr(rc);
            try { rc = FwpmFilterDeleteByKey0(h, ref key); return rc == 0 ? null : Hr(rc); }
            finally { FwpmEngineClose0(h); }
        }

        /// <summary>Whether a WFP layer key exists (read-only; tests check the layer GUIDs against the running system).</summary>
        public static bool LayerExists(Guid key, out string error)
        {
            error = null;
            uint rc; IntPtr h = Open(false, out rc);
            if (h == IntPtr.Zero) { error = Hr(rc); return false; }
            try
            {
                IntPtr p; rc = FwpmLayerGetByKey0(h, ref key, out p);
                if (rc == 0) { FwpmFreeMemory0(ref p); return true; }
                error = Hr(rc); return false;
            }
            finally { FwpmEngineClose0(h); }
        }

        // ------------------------------------------------------------------ change notifications (guard)
        public sealed class Subscription : IDisposable
        {
            IntPtr _engine, _handle;
            FilterChangeCallback _cb;           // kept alive while subscribed
            public string Error;
            internal Subscription() { }
            public void Dispose()
            {
                if (_handle != IntPtr.Zero) { try { FwpmFilterUnsubscribeChanges0(_engine, _handle); } catch { } _handle = IntPtr.Zero; }
                if (_engine != IntPtr.Zero) { try { FwpmEngineClose0(_engine); } catch { } _engine = IntPtr.Zero; }
                _cb = null;
            }
            internal static Subscription Create(Action<Guid> onDelete)
            {
                var s = new Subscription();
                uint rc; s._engine = Open(true, out rc);
                if (s._engine == IntPtr.Zero) { s.Error = "cannot open the filtering engine: " + Hr(rc); return s; }
                s._cb = (ctx, change) =>
                {
                    try
                    {
                        var c = (CHANGE0)Marshal.PtrToStructure(change, typeof(CHANGE0));
                        if (c.changeType == 2) onDelete(c.filterKey);       // FWPM_CHANGE_DELETE
                    }
                    catch { }
                };
                var sub = new SUBSCRIPTION0 { enumTemplate = IntPtr.Zero, flags = 2 /* NOTIFY_ON_DELETE */, sessionKey = System.Guid.Empty };
                rc = FwpmFilterSubscribeChanges0(s._engine, ref sub, s._cb, IntPtr.Zero, out s._handle);
                if (rc != 0) { s.Error = "filter change subscription: " + Hr(rc); s._handle = IntPtr.Zero; }
                return s;
            }
        }

        public static Subscription SubscribeDeletes(Action<Guid> onDelete) { return Subscription.Create(onDelete); }
    }

    // ====================================================================== firewall rules (second layer)
    public sealed class FirewallRuleSpec
    {
        public string Name, Description, LocalPorts, RemoteAddresses;
        public int Direction, Protocol;
    }

    public sealed class FirewallInspection
    {
        public List<string> Missing = new List<string>();
        public List<string> Disabled = new List<string>();
        public List<int> ProfilesOff = new List<int>();
        public string Error;
    }

    public static class FirewallRules
    {
        static object Get(object o, string name, params object[] args) { return o.GetType().InvokeMember(name, BindingFlags.GetProperty, null, o, args); }
        static void Set(object o, string name, params object[] args) { o.GetType().InvokeMember(name, BindingFlags.SetProperty, null, o, args); }
        static object Call(object o, string name, params object[] args) { return o.GetType().InvokeMember(name, BindingFlags.InvokeMethod, null, o, args); }
        static void Release(object o) { if (o != null && Marshal.IsComObject(o)) { try { Marshal.ReleaseComObject(o); } catch { } } }
        static string Unwrap(Exception ex) { while (ex is TargetInvocationException && ex.InnerException != null) ex = ex.InnerException; return ex.Message; }

        /// <summary>State of our rules and of the firewall profiles (1 domain, 2 private, 4 public).</summary>
        public static FirewallInspection Inspect(string[] names, bool profiles)
        {
            var r = new FirewallInspection();
            object pol = null, rules = null;
            try
            {
                pol = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true));
                rules = Get(pol, "Rules");
                foreach (var n in names ?? new string[0])
                {
                    object rule = null;
                    try { rule = Call(rules, "Item", n); if (!Convert.ToBoolean(Get(rule, "Enabled"))) r.Disabled.Add(n); }
                    catch { r.Missing.Add(n); }
                    finally { Release(rule); }
                }
                if (profiles) foreach (int p in new[] { 1, 2, 4 }) if (!Convert.ToBoolean(Get(pol, "FirewallEnabled", p))) r.ProfilesOff.Add(p);
            }
            catch (Exception ex) { r.Error = "firewall COM: " + Unwrap(ex); }
            finally { Release(rules); Release(pol); }
            return r;
        }

        /// <summary>Creates a block rule (same shape as Install-STFirewallRules).</summary>
        public static string Create(FirewallRuleSpec s, bool enabled)
        {
            object pol = null, rules = null, rule = null;
            try
            {
                pol = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true));
                rules = Get(pol, "Rules");
                rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", true));
                Set(rule, "Name", s.Name);
                Set(rule, "Description", s.Description ?? "");
                Set(rule, "Grouping", "SpyCut");
                Set(rule, "Direction", s.Direction);
                Set(rule, "Action", 0);
                Set(rule, "Protocol", s.Protocol);
                if (!string.IsNullOrEmpty(s.LocalPorts)) Set(rule, "LocalPorts", s.LocalPorts);
                if (!string.IsNullOrEmpty(s.RemoteAddresses)) Set(rule, "RemoteAddresses", s.RemoteAddresses);
                Set(rule, "Profiles", 0x7FFFFFFF);
                Set(rule, "InterfaceTypes", "All");
                Set(rule, "Enabled", enabled);
                Call(rules, "Add", rule);
                return null;
            }
            catch (Exception ex) { return Unwrap(ex); }
            finally { Release(rule); Release(rules); Release(pol); }
        }
    }

    // ====================================================================== the responder's lockdown
    /// <summary>WFP filters (primary), then the pre-created firewall rules (second layer). Ok if either layer holds.</summary>
    public sealed class LayeredLockdown : ILockdown
    {
        public bool UseWfp = true;
        public WfpOptions Wfp = new WfpOptions();
        public FirewallLockdown Firewall = new FirewallLockdown();

        public LockdownResult Apply()
        {
            var sw = Stopwatch.StartNew();
            WfpResult w = null;
            if (UseWfp)
            {
                try { w = SpyCut.Core.Wfp.Apply(Wfp); }
                catch (Exception ex) { w = new WfpResult { Error = "WFP: " + ex.Message }; }
            }
            LockdownResult f;
            try { f = Firewall != null ? Firewall.Apply() : new LockdownResult { Error = "no firewall layer" }; }
            catch (Exception ex) { f = new LockdownResult { Error = "firewall: " + ex.Message }; }

            var r = new LockdownResult();
            r.RulesEnabled = f.RulesEnabled; r.ProfilesTurnedOn = f.ProfilesTurnedOn;
            r.WfpAttempted = UseWfp;
            if (w != null) { r.WfpOk = w.Ok; r.WfpFilters = w.Added + w.Present; r.WfpMs = w.Ms; r.WfpError = w.Error; }
            r.FirewallOk = f.Ok;
            r.FirewallError = f.Error;
            var methods = new List<string>();
            if (r.WfpOk) methods.Add("wfp");
            if (f.RulesEnabled.Count > 0) methods.Add("firewall");
            r.Method = methods.Count > 0 ? string.Join("+", methods.ToArray()) : (UseWfp ? "wfp+firewall" : "firewall");
            r.Ok = r.WfpOk || f.Ok;
            var errs = new List<string>();
            if (UseWfp && !r.WfpOk) errs.Add("WFP filters: " + (w != null ? w.Error : "not attempted"));
            if (!f.Ok) errs.Add("firewall rules: " + f.Error);
            if (r.Ok) r.Warning = errs.Count > 0 ? string.Join("; ", errs.ToArray()) : null;
            else r.Error = string.Join("; ", errs.ToArray());
            r.Ms = sw.Elapsed.TotalMilliseconds;
            if (r.Ok) r.BlockMs = r.WfpOk ? r.WfpMs : r.Ms;
            return r;
        }
    }

    // ====================================================================== guard
    public sealed class GuardAttempt
    {
        public int Number;
        public DateTime Utc;
        public List<string> Changes = new List<string>();
        public List<string> Repairs = new List<string>();
        public List<string> Failures = new List<string>();
        public bool Ok;
        public double DetectToRepairMs;
        public string Trigger;              // wfp-delete | firewall-event | interface-change | poll
        public bool BoxSent;
        public int BoxSessions;
        public int AttemptsSinceLastBox;    // attempts that got no box of their own (rate limit)
        public string Disarmed;             // set when the state record says the lockdown was ended by our own restore
    }

    /// <summary>
    /// Re-applies an active lockdown whenever something undoes it (no exception for "a human did it":
    /// from inside the PC a person and admin malware look the same). The deliberate ways out write
    /// lockdown.endedBy to state.json first; on any change the guard reads that record and stands down
    /// only if it ended after the guard was armed. Every restore leaves an id of its own (lockdown.endId): an id the
    /// guard did not find when it was armed is a new restore, whatever the clock said meanwhile (D71).
    /// </summary>
    public sealed class LockdownGuard : IDisposable
    {
        public string StatePath;
        public bool UseWfp = true;
        public WfpOptions Wfp = new WfpOptions();
        public FirewallRuleSpec[] RuleSpecs = new FirewallRuleSpec[0];
        public bool MessageBoxes;               // opt-in (D25): only the watcher turns it on
        public bool EnsureProfiles = true;      // firewall profiles stay on while the firewall layer is guarded (tests turn it off)
        public string BoxTitle = "SpyCut";
        public string RestoreHint = "use the SpyCut Restore shortcut on your Desktop";
        public int BoxIntervalMs = 30000;
        public int PollMs = 250;                // services every tick; everything else every FullEveryTicks ticks or on a signal
        public int FullEveryTicks = 4;
        public long Attempts, Checks, Signals;
        public string LastError;
        public string SubscriptionError, FirewallLogError, InterfaceError;

        readonly BlockingCollectionSink _sink;
        readonly object _lock = new object();
        readonly AutoResetEvent _signal = new AutoResetEvent(false);
        volatile bool _armed, _stop;
        bool _guardWfp;
        string[] _rules = new string[0];
        readonly List<Guid> _adapters = new List<Guid>();
        DateTime _armedUtc;
        string _armedEnd = UnknownEnd;
        DateTime _lastBoxUtc = DateTime.MinValue;
        int _sinceBox;
        string _trigger;
        Thread _thread;
        Wfp.Subscription _wfpSub;
        EventLogWatcher _fwLog;
        IntPtr _ifNotify;
        IfChangeCallback _ifCb;
        readonly HashSet<Guid> _ourKeys = new HashSet<Guid>(WfpIds.AllFilters());

        public LockdownGuard(Pump pump)
        {
            _sink = new BlockingCollectionSink(pump);
        }

        public bool Armed { get { return _armed; } }
        public DateTime ArmedUtc { get { return _armedUtc; } }
        /// <summary>state.json could not be read: only the time of a restore can tell whether it came later.</summary>
        public const string UnknownEnd = "?";
        /// <summary>The id of the newest restore on record when the guard was armed; "" = none.</summary>
        public string ArmedEndId { get { return _armedEnd; } }
        public bool Running { get { return _thread != null && _thread.IsAlive; } }

        /// <summary>Guards what this lockdown applied. Every call moves the "armed since" time forward (a restore before it no longer counts).</summary>
        public void Arm(bool wfp, string[] rules, string[] adapterGuids)
        {
            lock (_lock)
            {
                _armedUtc = DateTime.UtcNow;
                bool missing;
                _armedEnd = EndIdOf(ReadState(out missing), missing);
                if (!_armed) { _guardWfp = false; _rules = new string[0]; _adapters.Clear(); }
                _guardWfp |= wfp;
                var set = new List<string>(_rules);
                foreach (var r in rules ?? new string[0]) if (!string.IsNullOrEmpty(r) && !set.Contains(r)) set.Add(r);
                _rules = set.ToArray();
                foreach (var g in adapterGuids ?? new string[0]) { Guid x; if (Guid.TryParse(g, out x) && !_adapters.Contains(x)) _adapters.Add(x); }
                _armed = true;
            }
            _signal.Set();
        }

        public void ArmFrom(LockdownResult r)
        {
            if (r == null || (!r.Ok && !r.WfpOk && r.RulesEnabled.Count == 0)) return;
            Arm(r.WfpOk, r.RulesEnabled.ToArray(), null);
        }

        public void Disarm()
        {
            lock (_lock) { _armed = false; _guardWfp = false; _rules = new string[0]; _adapters.Clear(); _sinceBox = 0; _lastBoxUtc = DateTime.MinValue; }
        }

        /// <summary>
        /// Stands the guard down if this state.json text says the lockdown ended after it was armed; checked and
        /// disarmed under the lock, so a lockdown that starts meanwhile keeps its guard. True = it is not armed (any more).
        /// </summary>
        public bool StandDownIfEnded(string stateJson, out string endedBy)
        {
            endedBy = null;
            lock (_lock)
            {
                if (!_armed) return true;
                if (stateJson == null || Wanted(stateJson, _armedUtc, _armedEnd, out endedBy)) return false;
                Disarm();
                return true;
            }
        }

        public void Signal(string trigger) { Interlocked.Increment(ref Signals); _trigger = trigger; _signal.Set(); }

        public void Start()
        {
            if (_thread != null) return;
            try { _wfpSub = SpyCut.Core.Wfp.SubscribeDeletes(k => { if (_armed && _ourKeys.Contains(k)) Signal("wfp-delete"); }); SubscriptionError = _wfpSub.Error; }
            catch (Exception ex) { SubscriptionError = ex.Message; }
            try
            {
                var q = new EventLogQuery("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", PathType.LogName);
                _fwLog = new EventLogWatcher(q);
                _fwLog.EventRecordWritten += (s, e) => { try { if (e.EventRecord != null) e.EventRecord.Dispose(); } catch { } if (_armed) Signal("firewall-event"); };
                _fwLog.Enabled = true;
            }
            catch (Exception ex) { FirewallLogError = ex.Message; _fwLog = null; }
            try
            {
                _ifCb = (ctx, row, type) => { if (_armed) Signal("interface-change"); };
                uint rc = NotifyIpInterfaceChange(0, _ifCb, IntPtr.Zero, false, out _ifNotify);
                if (rc != 0) { InterfaceError = "NotifyIpInterfaceChange failed: " + rc; _ifNotify = IntPtr.Zero; }
            }
            catch (Exception ex) { InterfaceError = ex.Message; }
            _thread = new Thread(Loop) { IsBackground = true, Name = "SpyCut.Guard" };
            _thread.SetApartmentState(ApartmentState.MTA);
            _thread.Start();
        }

        public void Dispose()
        {
            _stop = true; _signal.Set();
            if (_thread != null) { _thread.Join(5000); _thread = null; }
            if (_wfpSub != null) { _wfpSub.Dispose(); _wfpSub = null; }
            if (_fwLog != null) { try { _fwLog.Enabled = false; _fwLog.Dispose(); } catch { } _fwLog = null; }
            if (_ifNotify != IntPtr.Zero) { try { CancelMibChangeNotify2(_ifNotify); } catch { } _ifNotify = IntPtr.Zero; }
        }

        void Loop()
        {
            int tick = 0;
            while (!_stop)
            {
                bool signaled = _signal.WaitOne(PollMs);
                if (_stop) break;
                if (!_armed) continue;
                tick++;
                try { CheckOnce(signaled || tick % Math.Max(1, FullEveryTicks) == 0, signaled ? (_trigger ?? "signal") : "poll"); }
                catch (Exception ex) { LastError = ex.Message; }
            }
        }

        /// <summary>One check + repair pass. Public for tests. Returns the attempt, or null if nothing had changed.</summary>
        public GuardAttempt CheckOnce(bool full, string trigger)
        {
            Interlocked.Increment(ref Checks);
            bool wfp; string[] rules; Guid[] adapters;
            lock (_lock) { if (!_armed) return null; wfp = _guardWfp && UseWfp; rules = _rules; adapters = _adapters.ToArray(); }
            var a = new GuardAttempt { Utc = DateTime.UtcNow, Trigger = trigger };
            var sw = Stopwatch.StartNew();

            // ---- what changed
            var stoppedServices = new List<string>();
            if (wfp) { var st = Svc.State("BFE"); if (st != Svc.Running && st != Svc.StartPending) { stoppedServices.Add("BFE"); a.Changes.Add("Base Filtering Engine service " + Svc.Name(st)); } }
            if (rules.Length > 0) { var st = Svc.State("MpsSvc"); if (st != Svc.Running && st != Svc.StartPending) { stoppedServices.Add("MpsSvc"); a.Changes.Add("Windows Defender Firewall service " + Svc.Name(st)); } }
            WfpResult wq = null; FirewallInspection fi = null; var enabledAdapters = new List<NetworkInterface>();
            if (full || stoppedServices.Count > 0)
            {
                if (wfp && stoppedServices.Count == 0)
                {
                    wq = SpyCut.Core.Wfp.Query(Wfp);
                    if (!wq.Ok) a.Changes.Add("WFP filters cannot be read: " + wq.Error);
                    else
                    {
                        if (wq.Missing.Count > 0) a.Changes.Add("WFP filter(s) deleted: " + string.Join(", ", wq.Missing.ToArray()));
                        if (!wq.SubLayerPresent) a.Changes.Add("WFP sublayer deleted");
                        if (!wq.ProviderPresent) a.Changes.Add("WFP provider deleted");
                    }
                }
                if (rules.Length > 0 && !stoppedServices.Contains("MpsSvc"))
                {
                    fi = FirewallRules.Inspect(rules, EnsureProfiles);
                    if (fi.Error != null) a.Changes.Add("firewall cannot be read: " + fi.Error);
                    if (fi.Missing.Count > 0) a.Changes.Add("firewall rule(s) deleted: " + string.Join(", ", fi.Missing.ToArray()));
                    if (fi.Disabled.Count > 0) a.Changes.Add("firewall rule(s) disabled: " + string.Join(", ", fi.Disabled.ToArray()));
                    if (fi.ProfilesOff.Count > 0) a.Changes.Add("firewall turned off for profile(s): " + string.Join(", ", fi.ProfilesOff.ConvertAll(ProfileName).ToArray()));
                }
                if (adapters.Length > 0)
                {
                    try
                    {
                        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                        {
                            Guid g; if (Guid.TryParse(ni.Id, out g) && Array.IndexOf(adapters, g) >= 0) enabledAdapters.Add(ni);
                        }
                    }
                    catch { }
                    foreach (var ni in enabledAdapters) a.Changes.Add("network adapter enabled again: " + ni.Name);
                }
            }
            if (a.Changes.Count == 0) return null;

            // ---- still wanted? (a restore writes lockdown.endedBy before it touches anything)
            string endedBy;
            if (!StillWanted(out endedBy))
            {
                Disarm();
                a.Disarmed = endedBy ?? "restore";
                a.Ok = true;
                _sink.Add(a);
                return a;
            }

            // ---- repair (never backs off; only the message box is rate-limited)
            foreach (var s in new[] { "BFE", "MpsSvc" })
            {
                if (!stoppedServices.Contains(s)) continue;
                var err = Svc.Start(s, 5000);
                if (err == null) a.Repairs.Add("service " + s + " started again"); else a.Failures.Add("service " + s + ": " + err);
            }
            if (wfp && (wq == null || !wq.Ok || wq.Missing.Count > 0 || !wq.SubLayerPresent || !wq.ProviderPresent))
            {
                var w = SpyCut.Core.Wfp.Apply(Wfp);
                if (w.Ok) a.Repairs.Add("WFP filters re-applied (" + w.Added + " added)"); else a.Failures.Add("WFP: " + w.Error);
            }
            if (rules.Length > 0 && (fi == null || fi.Error != null || fi.Missing.Count > 0 || fi.Disabled.Count > 0 || fi.ProfilesOff.Count > 0))
            {
                if (fi != null)
                    foreach (var n in fi.Missing)
                    {
                        FirewallRuleSpec spec = null;
                        foreach (var s in RuleSpecs ?? new FirewallRuleSpec[0]) if (s != null && string.Equals(s.Name, n, StringComparison.OrdinalIgnoreCase)) { spec = s; break; }
                        if (spec == null) { a.Failures.Add("rule '" + n + "' deleted and no spec to recreate it"); continue; }
                        var err = FirewallRules.Create(spec, true);
                        if (err == null) a.Repairs.Add("firewall rule recreated: " + n); else a.Failures.Add("recreate '" + n + "': " + err);
                    }
                var fw = new FirewallLockdown { RuleNames = rules, EnsureProfiles = EnsureProfiles };
                var lr = fw.Apply();
                if (lr.Ok) a.Repairs.Add("firewall rules enabled" + (lr.ProfilesTurnedOn.Count > 0 ? ", profiles turned on: " + string.Join(", ", lr.ProfilesTurnedOn.ConvertAll(ProfileName).ToArray()) : ""));
                else a.Failures.Add("firewall: " + lr.Error);
            }
            foreach (var ni in enabledAdapters)
            {
                var err = DisableAdapter(ni.Name);
                if (err == null) a.Repairs.Add("adapter disabled again: " + ni.Name); else a.Failures.Add("adapter " + ni.Name + ": " + err);
            }
            a.Ok = a.Failures.Count == 0;
            a.DetectToRepairMs = sw.Elapsed.TotalMilliseconds;
            a.Number = (int)Interlocked.Increment(ref Attempts);

            // ---- tell the user, at most once per BoxIntervalMs
            var now = DateTime.UtcNow;
            if ((now - _lastBoxUtc).TotalMilliseconds >= BoxIntervalMs)
            {
                a.AttemptsSinceLastBox = _sinceBox;
                if (MessageBoxes) a.BoxSessions = SendBoxes(BoxText(_sinceBox, _lastBoxUtc));
                a.BoxSent = true;              // also without boxes (tests): marks the attempts that would show one
                _lastBoxUtc = now; _sinceBox = 0;
            }
            else _sinceBox++;
            _sink.Add(a);
            return a;
        }

        static string ProfileName(int p) { return p == 1 ? "Domain" : p == 2 ? "Private" : p == 4 ? "Public" : p.ToString(); }

        public string BoxText(int since, DateTime lastBoxUtc)
        {
            var sb = new StringBuilder();
            sb.Append("Something just tried to turn the network back on: either you or a malicious program. SpyCut blocked it again.\r\n\r\n");
            sb.Append("To get the network back, " + RestoreHint + " (or uninstall SpyCut). For your safety the network is not returned any other way.");
            if (since > 0 && lastBoxUtc != DateTime.MinValue)
                sb.Append("\r\n\r\n" + since + " more attempt" + (since == 1 ? "" : "s") + " since " + lastBoxUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture) + ". Something keeps trying to reconnect: this is likely still active malware.");
            return sb.ToString();
        }

        int SendBoxes(string text)
        {
            int n = 0;
            try { foreach (var s in Sessions.List()) if (s.State == "Active" && Sessions.SendMessage(s.SessionId, BoxTitle, text)) n++; }
            catch (Exception ex) { LastError = "message box: " + ex.Message; }
            return n;
        }

        /// <summary>The text of state.json; null if it is missing or cannot be read.</summary>
        string ReadState(out bool missing)
        {
            missing = false;
            if (string.IsNullOrEmpty(StatePath)) return null;
            for (int i = 0; i < 3; i++)
            {
                try
                {
                    using (var fs = new FileStream(StatePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    using (var rd = new StreamReader(fs, Encoding.UTF8)) return rd.ReadToEnd();
                }
                catch (FileNotFoundException) { missing = true; return null; }
                catch (DirectoryNotFoundException) { missing = true; return null; }
                catch { Thread.Sleep(30); }
            }
            return null;
        }

        bool StillWanted(out string endedBy)
        {
            endedBy = null;
            bool missing;
            string text = ReadState(out missing);
            return text == null || Wanted(text, _armedUtc, _armedEnd, out endedBy);      // missing or unreadable: fail closed
        }

        static Dictionary<string, object> LockdownOf(string stateJson)
        {
            object root;
            try { root = MiniJson.Parse(stateJson); } catch { return null; }
            var o = root as Dictionary<string, object>;
            object lo;
            return o != null && o.TryGetValue("lockdown", out lo) ? lo as Dictionary<string, object> : null;
        }

        /// <summary>Id of the restore on record in this state.json text; "" = none, UnknownEnd = the text says nothing.</summary>
        public static string EndIdOf(string stateJson, bool missing)
        {
            if (missing) return "";
            if (stateJson == null) return UnknownEnd;
            try { if (!(MiniJson.Parse(stateJson) is Dictionary<string, object>)) return UnknownEnd; } catch { return UnknownEnd; }
            var l = LockdownOf(stateJson);
            object id;
            return l != null && l.TryGetValue("endId", out id) && id is string ? (string)id : "";
        }

        /// <summary>
        /// Pure decision (tests): the lockdown stays wanted unless state.json says it ended (active = false)
        /// at or after the time the guard was armed. A missing record, an older restore or an unreadable
        /// file keep it wanted (the state of a fresh lockdown may not be written yet).
        /// </summary>
        public static bool Wanted(string stateJson, DateTime armedUtc, out string endedBy) { return Wanted(stateJson, armedUtc, UnknownEnd, out endedBy); }

        /// <param name="armedEnd">the restore on record when the guard was armed (EndIdOf). A record with another id is a
        /// restore that came later, even if the clock was put back meanwhile; without ids the times decide.</param>
        public static bool Wanted(string stateJson, DateTime armedUtc, string armedEnd, out string endedBy)
        {
            endedBy = null;
            var l = LockdownOf(stateJson);
            if (l == null) return true;
            object act; if (l.TryGetValue("active", out act) && act is bool && (bool)act) return true;
            object eu; DateTime ended;
            if (!l.TryGetValue("endedUtc", out eu) || !TryUtc(eu as string, out ended)) return true;
            object id; string endId = l.TryGetValue("endId", out id) ? id as string : null;
            if (!string.IsNullOrEmpty(endId) && armedEnd != null && armedEnd != UnknownEnd)
            {
                if (endId == armedEnd) return true;
            }
            else if (ended < armedUtc.AddMilliseconds(-1)) return true;
            object by; endedBy = l.TryGetValue("endedBy", out by) && by is string ? (string)by : "restore";
            return false;
        }

        /// <summary>ISO 8601 (what our writers store) or the "/Date(ms)/" form ConvertTo-Json uses for a [datetime].</summary>
        static bool TryUtc(string s, out DateTime utc)
        {
            utc = DateTime.MinValue;
            if (string.IsNullOrEmpty(s)) return false;
            if (s.StartsWith("/Date(", StringComparison.Ordinal))
            {
                int end = s.IndexOfAny(new[] { ')', '+', '-' }, 6);
                long ms;
                if (end < 0 || !long.TryParse(s.Substring(6, end - 6), NumberStyles.Integer, CultureInfo.InvariantCulture, out ms)) return false;
                utc = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddMilliseconds(ms);
                return true;
            }
            DateTime d;
            if (!DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out d)) return false;
            utc = d.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(d, DateTimeKind.Utc) : d.ToUniversalTime();
            return true;
        }

        static string DisableAdapter(string name)
        {
            if (string.IsNullOrEmpty(name) || name.IndexOf('"') >= 0) return "unusable adapter name";
            try
            {
                var netsh = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe");
                var psi = new ProcessStartInfo(netsh, "interface set interface name=\"" + name + "\" admin=disabled")
                { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
                using (var p = Process.Start(psi))
                {
                    p.StandardOutput.ReadToEnd();
                    if (!p.WaitForExit(15000)) { try { p.Kill(); } catch { } return "netsh timed out"; }
                    return p.ExitCode == 0 ? null : "netsh exit code " + p.ExitCode;
                }
            }
            catch (Exception ex) { return ex.Message; }
        }

        // ---- IP interface notifications (iphlpapi)
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate void IfChangeCallback(IntPtr context, IntPtr row, int type);
        [DllImport("iphlpapi.dll")] static extern uint NotifyIpInterfaceChange(ushort family, IfChangeCallback cb, IntPtr context, bool initial, out IntPtr handle);
        [DllImport("iphlpapi.dll")] static extern uint CancelMibChangeNotify2(IntPtr handle);

        sealed class BlockingCollectionSink
        {
            readonly Pump _pump;
            public BlockingCollectionSink(Pump p) { _pump = p; }
            public void Add(GuardAttempt a)
            {
                if (_pump == null) return;
                try { _pump.Queue.TryAdd(new PumpItem { Type = a.Disarmed != null ? "lockdown-ended" : "lockdown-undo", Guard = a, Message = string.Join("; ", a.Changes.ToArray()) }); }
                catch { }
            }
        }
    }

    // ====================================================================== services (advapi32, no System.ServiceProcess reference)
    public static class Svc
    {
        public const int Stopped = 1, StartPending = 2, StopPending = 3, Running = 4;
        [StructLayout(LayoutKind.Sequential)] struct SERVICE_STATUS { public uint type, state, accepted, exitCode, specificExit, checkPoint, waitHint; }
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr OpenSCManagerW(string machine, string db, uint access);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr OpenServiceW(IntPtr scm, string name, uint access);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool QueryServiceStatus(IntPtr svc, out SERVICE_STATUS st);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool StartServiceW(IntPtr svc, uint argc, IntPtr argv);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool ChangeServiceConfigW(IntPtr svc, uint type, uint start, uint error, string path, string group, IntPtr tag, string deps, string user, string pwd, string display);
        [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr h);

        public static string Name(int s)
        {
            switch (s) { case Stopped: return "stopped"; case StartPending: return "starting"; case StopPending: return "stopping"; case Running: return "running"; case 0: return "not found"; default: return "state " + s; }
        }

        /// <summary>Current state (1 stopped ... 4 running); 0 if the service cannot be queried.</summary>
        public static int State(string name)
        {
            IntPtr scm = OpenSCManagerW(null, null, 0x1);
            if (scm == IntPtr.Zero) return 0;
            try
            {
                IntPtr s = OpenServiceW(scm, name, 0x4);
                if (s == IntPtr.Zero) return 0;
                try { SERVICE_STATUS st; return QueryServiceStatus(s, out st) ? (int)st.state : 0; }
                finally { CloseServiceHandle(s); }
            }
            finally { CloseServiceHandle(scm); }
        }

        /// <summary>Starts a service (switching it back to automatic start if it was disabled) and waits up to waitMs for Running.</summary>
        public static string Start(string name, int waitMs)
        {
            IntPtr scm = OpenSCManagerW(null, null, 0x1);
            if (scm == IntPtr.Zero) return "cannot open the service manager (" + Marshal.GetLastWin32Error() + ")";
            try
            {
                IntPtr s = OpenServiceW(scm, name, 0x4 | 0x10 | 0x2);        // QUERY_STATUS | START | CHANGE_CONFIG
                if (s == IntPtr.Zero) s = OpenServiceW(scm, name, 0x4 | 0x10);
                if (s == IntPtr.Zero) return "cannot open the service (" + Marshal.GetLastWin32Error() + ")";
                try
                {
                    if (!StartServiceW(s, 0, IntPtr.Zero))
                    {
                        int e = Marshal.GetLastWin32Error();
                        if (e == 1058)                                         // ERROR_SERVICE_DISABLED
                        {
                            if (!ChangeServiceConfigW(s, 0xFFFFFFFF, 2, 0xFFFFFFFF, null, null, IntPtr.Zero, null, null, null, null)) return "service is disabled and could not be re-enabled (" + Marshal.GetLastWin32Error() + ")";
                            if (!StartServiceW(s, 0, IntPtr.Zero)) return "start failed (" + Marshal.GetLastWin32Error() + ")";
                        }
                        else if (e != 1056) return "start failed (" + e + ")";   // 1056 = already running
                    }
                    var sw = Stopwatch.StartNew();
                    while (sw.ElapsedMilliseconds < waitMs)
                    {
                        SERVICE_STATUS st;
                        if (QueryServiceStatus(s, out st) && st.state == Running) return null;
                        Thread.Sleep(50);
                    }
                    return "not running after " + waitMs + " ms";
                }
                finally { CloseServiceHandle(s); }
            }
            finally { CloseServiceHandle(scm); }
        }
    }

    // ====================================================================== minimal JSON reader (state.json only; no extra assembly references)
    public static class MiniJson
    {
        public static object Parse(string s)
        {
            int i = 0;
            var v = Value(s, ref i);
            Ws(s, ref i);
            if (i != s.Length) throw new FormatException("trailing data at " + i);
            return v;
        }
        static void Ws(string s, ref int i) { while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n' || s[i] == '﻿')) i++; }
        static object Value(string s, ref int i)
        {
            Ws(s, ref i);
            if (i >= s.Length) throw new FormatException("unexpected end");
            char c = s[i];
            if (c == '{')
            {
                var d = new Dictionary<string, object>(StringComparer.Ordinal); i++; Ws(s, ref i);
                if (i < s.Length && s[i] == '}') { i++; return d; }
                while (true)
                {
                    Ws(s, ref i); var k = Str(s, ref i); Ws(s, ref i);
                    if (i >= s.Length || s[i] != ':') throw new FormatException("':' expected at " + i);
                    i++; d[k] = Value(s, ref i); Ws(s, ref i);
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    if (i < s.Length && s[i] == '}') { i++; return d; }
                    throw new FormatException("',' or '}' expected at " + i);
                }
            }
            if (c == '[')
            {
                var l = new List<object>(); i++; Ws(s, ref i);
                if (i < s.Length && s[i] == ']') { i++; return l; }
                while (true)
                {
                    l.Add(Value(s, ref i)); Ws(s, ref i);
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    if (i < s.Length && s[i] == ']') { i++; return l; }
                    throw new FormatException("',' or ']' expected at " + i);
                }
            }
            if (c == '"') return Str(s, ref i);
            if (string.CompareOrdinal(s, i, "true", 0, 4) == 0) { i += 4; return true; }
            if (string.CompareOrdinal(s, i, "false", 0, 5) == 0) { i += 5; return false; }
            if (string.CompareOrdinal(s, i, "null", 0, 4) == 0) { i += 4; return null; }
            int st = i;
            while (i < s.Length && "+-0123456789.eE".IndexOf(s[i]) >= 0) i++;
            if (i == st) throw new FormatException("value expected at " + i);
            return double.Parse(s.Substring(st, i - st), NumberStyles.Float, CultureInfo.InvariantCulture);
        }
        static string Str(string s, ref int i)
        {
            if (i >= s.Length || s[i] != '"') throw new FormatException("string expected at " + i);
            i++;
            var sb = new StringBuilder();
            while (i < s.Length)
            {
                char c = s[i++];
                if (c == '"') return sb.ToString();
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= s.Length) break;
                char e = s[i++];
                switch (e)
                {
                    case 'n': sb.Append('\n'); break; case 'r': sb.Append('\r'); break; case 't': sb.Append('\t'); break;
                    case 'b': sb.Append('\b'); break; case 'f': sb.Append('\f'); break;
                    case 'u': if (i + 4 > s.Length) throw new FormatException("bad escape"); sb.Append((char)Convert.ToInt32(s.Substring(i, 4), 16)); i += 4; break;
                    default: sb.Append(e); break;
                }
            }
            throw new FormatException("unterminated string");
        }
    }
}
