// StealerTrap.Core - Authenticode verification without network access.
//
// Why not Get-AuthenticodeSignature: it is fine off the hot path, but it lets the
// chain engine fetch missing intermediates/CRLs from the internet. This tool promises
// no outbound network calls, so we call WinVerifyTrust ourselves with
//   fdwRevocationChecks = WTD_REVOKE_NONE and
//   dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL.
// Files without an embedded signature are looked up in the system catalogs
// (CryptCATAdmin*), because many Windows binaries are catalog-signed only.
//
// This file is compiled locally at install time (Add-Type -OutputAssembly); the
// repository ships source only.

using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;

namespace StealerTrap.Core
{
    public enum SigStatus { Valid = 0, NotSigned = 1, Invalid = 2, Error = 3 }
    public enum SigKind { None = 0, Embedded = 1, Catalog = 2 }

    public sealed class SigResult
    {
        public SigStatus Status;
        public SigKind Kind;
        public int Code;              // WinVerifyTrust HRESULT (0 = trusted)
        public string SignerName;     // certificate simple name (CN)
        public string SignerSubject;  // full subject DN
        public string Thumbprint;
        public string Message;
        public long ElapsedMs;
    }

    public static class Authenticode
    {
        static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        const uint WTD_UI_NONE = 2;
        const uint WTD_REVOKE_NONE = 0;
        const uint WTD_CHOICE_FILE = 1;
        const uint WTD_CHOICE_CATALOG = 2;
        const uint WTD_STATEACTION_VERIFY = 1;
        const uint WTD_STATEACTION_CLOSE = 2;
        const uint WTD_REVOCATION_CHECK_NONE = 0x00000010;
        const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;

        const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
        const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
        const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);
        const int CRYPT_E_FILE_ERROR = unchecked((int)0x80092003);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WINTRUST_CATALOG_INFO
        {
            public uint cbStruct;
            public uint dwCatalogVersion;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszCatalogFilePath;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberTag;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberFilePath;
            public IntPtr hMemberFile;
            public IntPtr pbCalculatedFileHash;
            public uint cbCalculatedFileHash;
            public IntPtr pcCatalogContext;
            public IntPtr hCatAdmin;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pInfo;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct CATALOG_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
        static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, IntPtr pWVTData);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        static extern IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr pProvData, uint idxSigner, bool fCounterSigner, uint idxCounterSigner);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        static extern IntPtr WTHelperGetProvCertFromChain(IntPtr pSgnr, uint idxCert);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem, string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, SafeFileHandle hFile, ref uint pcbHash, [In, Out] byte[] pbHash, uint dwFlags);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, IntPtr phPrevCatInfo);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

        /// <summary>Verify a file: embedded signature first, then system catalogs. Never throws.</summary>
        public static SigResult Verify(string path)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            SigResult r;
            try
            {
                if (!File.Exists(path))
                    return new SigResult { Status = SigStatus.Error, Message = "file not found", ElapsedMs = sw.ElapsedMilliseconds };
                r = VerifyEmbedded(path);
                if (r.Status == SigStatus.NotSigned)
                {
                    SigResult c = VerifyCatalog(path, "SHA256");
                    if (c == null) c = VerifyCatalog(path, null);   // legacy SHA1 catalogs
                    if (c != null) r = c;
                }
            }
            catch (Exception ex)
            {
                r = new SigResult { Status = SigStatus.Error, Message = ex.GetType().Name + ": " + ex.Message };
            }
            r.ElapsedMs = sw.ElapsedMilliseconds;
            return r;
        }

        static SigResult VerifyEmbedded(string path)
        {
            var fi = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)), pcwszFilePath = path };
            IntPtr pFi = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
            try
            {
                Marshal.StructureToPtr(fi, pFi, false);
                SigResult r = RunWinVerifyTrust(WTD_CHOICE_FILE, pFi, SigKind.Embedded);
                Marshal.DestroyStructure(pFi, typeof(WINTRUST_FILE_INFO));
                return r;
            }
            finally { Marshal.FreeHGlobal(pFi); }
        }

        // Returns null when the file's hash is not in any catalog.
        static SigResult VerifyCatalog(string path, string hashAlg)
        {
            IntPtr hCatAdmin;
            if (!CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, hashAlg, IntPtr.Zero, 0)) return null;
            IntPtr hCatInfo = IntPtr.Zero;
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    uint cb = 0;
                    CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fs.SafeFileHandle, ref cb, null, 0);
                    if (cb == 0 || cb > 256) return null;
                    byte[] hash = new byte[cb];
                    if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fs.SafeFileHandle, ref cb, hash, 0)) return null;

                    hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash, cb, 0, IntPtr.Zero);
                    if (hCatInfo == IntPtr.Zero) return null;

                    var ci = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf(typeof(CATALOG_INFO)) };
                    if (!CryptCATCatalogInfoFromContext(hCatInfo, ref ci, 0)) return null;

                    GCHandle hHash = GCHandle.Alloc(hash, GCHandleType.Pinned);
                    IntPtr pCi = IntPtr.Zero;
                    try
                    {
                        var wci = new WINTRUST_CATALOG_INFO
                        {
                            cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO)),
                            pcwszCatalogFilePath = ci.wszCatalogFile,
                            pcwszMemberTag = BitConverter.ToString(hash).Replace("-", ""),
                            pcwszMemberFilePath = path,
                            hMemberFile = fs.SafeFileHandle.DangerousGetHandle(),
                            pbCalculatedFileHash = hHash.AddrOfPinnedObject(),
                            cbCalculatedFileHash = cb,
                            hCatAdmin = hCatAdmin
                        };
                        pCi = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO)));
                        Marshal.StructureToPtr(wci, pCi, false);
                        SigResult r = RunWinVerifyTrust(WTD_CHOICE_CATALOG, pCi, SigKind.Catalog);
                        Marshal.DestroyStructure(pCi, typeof(WINTRUST_CATALOG_INFO));
                        return r;
                    }
                    finally
                    {
                        if (pCi != IntPtr.Zero) Marshal.FreeHGlobal(pCi);
                        hHash.Free();
                    }
                }
            }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
            finally
            {
                if (hCatInfo != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                CryptCATAdminReleaseContext(hCatAdmin, 0);
            }
        }

        static SigResult RunWinVerifyTrust(uint unionChoice, IntPtr pInfo, SigKind kind)
        {
            var wd = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = unionChoice,
                pInfo = pInfo,
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            IntPtr pWd = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_DATA)));
            var r = new SigResult { Kind = kind };
            try
            {
                Marshal.StructureToPtr(wd, pWd, false);
                int hr = WinVerifyTrust(new IntPtr(-1), WINTRUST_ACTION_GENERIC_VERIFY_V2, pWd);
                r.Code = hr;
                wd = (WINTRUST_DATA)Marshal.PtrToStructure(pWd, typeof(WINTRUST_DATA));

                if (hr == 0) r.Status = SigStatus.Valid;
                else if (hr == TRUST_E_NOSIGNATURE || hr == TRUST_E_SUBJECT_FORM_UNKNOWN || hr == TRUST_E_PROVIDER_UNKNOWN)
                { r.Status = SigStatus.NotSigned; r.Kind = SigKind.None; }
                else if (hr == CRYPT_E_FILE_ERROR) r.Status = SigStatus.Error;
                else r.Status = SigStatus.Invalid;
                r.Message = "0x" + hr.ToString("X8");

                // Signer details are informative even for an invalid signature.
                if (wd.hWVTStateData != IntPtr.Zero && r.Status != SigStatus.NotSigned)
                {
                    try
                    {
                        IntPtr prov = WTHelperProvDataFromStateData(wd.hWVTStateData);
                        IntPtr sgnr = prov == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvSignerFromChain(prov, 0, false, 0);
                        IntPtr pcert = sgnr == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvCertFromChain(sgnr, 0);
                        // CRYPT_PROVIDER_CERT { DWORD cbStruct; PCCERT_CONTEXT pCert; ... } - pCert is pointer-aligned.
                        IntPtr certCtx = pcert == IntPtr.Zero ? IntPtr.Zero : Marshal.ReadIntPtr(pcert, IntPtr.Size);
                        if (certCtx != IntPtr.Zero)
                        {
                            using (var cert = new X509Certificate2(certCtx))
                            {
                                r.SignerSubject = cert.Subject;
                                r.SignerName = cert.GetNameInfo(X509NameType.SimpleName, false);
                                r.Thumbprint = cert.Thumbprint;
                            }
                        }
                    }
                    catch { /* best effort */ }
                }
            }
            finally
            {
                wd.dwStateAction = WTD_STATEACTION_CLOSE;
                Marshal.StructureToPtr(wd, pWd, true);
                WinVerifyTrust(new IntPtr(-1), WINTRUST_ACTION_GENERIC_VERIFY_V2, pWd);
                Marshal.FreeHGlobal(pWd);
            }
            return r;
        }
    }
}
