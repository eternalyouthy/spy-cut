// SpyCut.Core - many installers restart the PC at the end. The window then asks Windows to wait until the recording is saved.

using System;
using System.Runtime.InteropServices;

namespace SpyCut.Core
{
    public sealed class ShutdownGuard : IDisposable
    {
        delegate IntPtr SubclassProc(IntPtr h, uint msg, IntPtr w, IntPtr l, UIntPtr id, IntPtr data);
        [DllImport("comctl32.dll")] static extern bool SetWindowSubclass(IntPtr h, SubclassProc p, UIntPtr id, IntPtr data);
        [DllImport("comctl32.dll")] static extern bool RemoveWindowSubclass(IntPtr h, SubclassProc p, UIntPtr id);
        [DllImport("comctl32.dll")] static extern IntPtr DefSubclassProc(IntPtr h, uint msg, IntPtr w, IntPtr l);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool ShutdownBlockReasonCreate(IntPtr h, string reason);
        [DllImport("user32.dll")] static extern bool ShutdownBlockReasonDestroy(IntPtr h);

        const uint QUERYENDSESSION = 0x11;
        readonly IntPtr _h; readonly SubclassProc _p; readonly UIntPtr _id = new UIntPtr(0x5C07);
        bool _on;
        /// <summary>Windows wants to shut down or sign out: save and close the window, then it goes on.</summary>
        public volatile bool Asked;

        /// <summary>On the thread that owns the window.</summary>
        public ShutdownGuard(IntPtr window, string reason)
        {
            _h = window; _p = Proc;
            _on = SetWindowSubclass(_h, _p, _id, IntPtr.Zero);
            if (_on) ShutdownBlockReasonCreate(_h, reason);
        }

        IntPtr Proc(IntPtr h, uint msg, IntPtr w, IntPtr l, UIntPtr id, IntPtr data)
        {
            if (msg == QUERYENDSESSION) { Asked = true; return IntPtr.Zero; }
            return DefSubclassProc(h, msg, w, l);
        }

        public void Dispose()
        {
            if (!_on) return;
            _on = false; ShutdownBlockReasonDestroy(_h); RemoveWindowSubclass(_h, _p, _id);
        }
    }
}
