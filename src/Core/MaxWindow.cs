// SpyCut - the size of the maximized Restore window (D83).
// A window without a system frame covers the whole screen when it is maximized. Windows then takes it for a full-screen
// program, and a taskbar that hides itself no longer comes out. This keeps the window inside the work area of its screen
// and leaves a thin strip at the edge where such a taskbar waits.
using System;
using System.Runtime.InteropServices;

namespace SpyCut.Core
{
    public static class MaxWindow
    {
        public const int Strip = 2;          // pixels left to the taskbar
        const int WM_WINDOWPOSCHANGING = 0x46;
        const uint SWP_NOSIZE = 1, SWP_NOMOVE = 2;

        [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
        [StructLayout(LayoutKind.Sequential)] struct WINDOWPOS { public IntPtr Hwnd, After; public int X, Y, Cx, Cy; public uint Flags; }
        [StructLayout(LayoutKind.Sequential)] struct MONITORINFO { public int Size; public RECT Monitor, Work; public uint Flags; }
        [StructLayout(LayoutKind.Sequential)] struct APPBARDATA { public int Size; public IntPtr Hwnd; public uint Message, Edge; public RECT Rect; public IntPtr Param; }

        [DllImport("user32.dll")] static extern bool IsZoomed(IntPtr hwnd);
        [DllImport("user32.dll")] static extern IntPtr MonitorFromRect(ref RECT r, uint flags);
        [DllImport("user32.dll")] static extern bool GetMonitorInfoW(IntPtr monitor, ref MONITORINFO info);
        [DllImport("shell32.dll")] static extern IntPtr SHAppBarMessage(uint message, ref APPBARDATA data);

        /// <summary>The place for a maximized window. hidden: a taskbar hides at the left, top, right, bottom edge.</summary>
        public static RECT Fit(RECT monitor, RECT work, bool[] hidden)
        {
            RECT r = work;
            if (hidden[0] && r.Left < monitor.Left + Strip) r.Left = monitor.Left + Strip;
            if (hidden[1] && r.Top < monitor.Top + Strip) r.Top = monitor.Top + Strip;
            if (hidden[2] && r.Right > monitor.Right - Strip) r.Right = monitor.Right - Strip;
            if (hidden[3] && r.Bottom > monitor.Bottom - Strip) r.Bottom = monitor.Bottom - Strip;
            return r;
        }

        static bool HidesAt(RECT monitor, uint edge)
        {
            var d = new APPBARDATA { Edge = edge, Rect = monitor };
            d.Size = Marshal.SizeOf(typeof(APPBARDATA));
            return SHAppBarMessage(0xB, ref d) != IntPtr.Zero;          // ABM_GETAUTOHIDEBAREX
        }

        /// <summary>Window hook (the signature of HwndSourceHook): changes the place Windows is about to give the maximized window.</summary>
        public static IntPtr Hook(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
        {
            if (msg != WM_WINDOWPOSCHANGING || lParam == IntPtr.Zero || !IsZoomed(hwnd)) return IntPtr.Zero;
            var p = (WINDOWPOS)Marshal.PtrToStructure(lParam, typeof(WINDOWPOS));
            if ((p.Flags & (SWP_NOSIZE | SWP_NOMOVE)) != 0) return IntPtr.Zero;
            var to = new RECT { Left = p.X, Top = p.Y, Right = p.X + p.Cx, Bottom = p.Y + p.Cy };
            var mi = new MONITORINFO(); mi.Size = Marshal.SizeOf(typeof(MONITORINFO));
            if (!GetMonitorInfoW(MonitorFromRect(ref to, 2), ref mi)) return IntPtr.Zero;
            RECT r = Fit(mi.Monitor, mi.Work, new[] { HidesAt(mi.Monitor, 0), HidesAt(mi.Monitor, 1), HidesAt(mi.Monitor, 2), HidesAt(mi.Monitor, 3) });
            p.X = r.Left; p.Y = r.Top; p.Cx = r.Right - r.Left; p.Cy = r.Bottom - r.Top;
            Marshal.StructureToPtr(p, lParam, false);
            return IntPtr.Zero;          // not "handled": WPF looks at the new place too
        }
    }
}
