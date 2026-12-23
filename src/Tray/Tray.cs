// SpyCut - the icon next to the clock (D68). A small program of its own, compiled at install like the core.
//
// It only shows and opens things: it runs with the rights of the user, reads one public status file that the watcher
// writes, and starts the SpyCut window (Windows then asks for administrator rights, as with the Desktop shortcut). It cannot
// change anything, and protection does not depend on it. It has no "Exit": the watcher starts it again if it is ended.
// The icon outlives the watcher on purpose: if the watcher stops, the icon says so.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("SpyCut")]
[assembly: AssemblyDescription("SpyCut status icon")]
[assembly: AssemblyProduct("SpyCut")]
[assembly: AssemblyVersion("1.1.0.0")]

namespace SpyCut.Tray
{
    public enum Light { Green, Yellow, Red }

    /// <summary>What the icon shows, from the text of status.json and how long that file has not changed.</summary>
    public sealed class Status
    {
        public Light Light = Light.Red;
        public string Title = "SpyCut is not running";
        public string Text = "";
        public string Theme = "Dark";
        public string Stamp = "";

        static string Field(string json, string name)
        {
            var m = Regex.Match(json, "\"" + name + "\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");
            return m.Success ? Regex.Unescape(m.Groups[1].Value) : "";
        }

        /// <param name="silentSeconds">time this program has been running (sleep does not count) without a new status</param>
        public static Status From(string json, double silentSeconds)
        {
            var s = new Status();
            if (string.IsNullOrEmpty(json)) { s.Text = "There is no sign of life from SpyCut. If you did not stop it, something on this PC may have."; return s; }
            s.Stamp = Field(json, "utc"); s.Theme = Field(json, "theme") == "Light" ? "Light" : "Dark";
            if (silentSeconds > 150)
            {
                s.Title = "SpyCut has stopped reporting";
                s.Text = "The protection may be off. If you did not stop SpyCut, something on this PC may have.";
                return s;
            }
            s.Title = Field(json, "title"); s.Text = Field(json, "text");
            string l = Field(json, "light");
            s.Light = l == "green" ? Light.Green : l == "yellow" ? Light.Yellow : Light.Red;
            if (s.Title.Length == 0) s.Title = "SpyCut";
            return s;
        }

        /// <summary>Windows allows 63 characters.</summary>
        public string Tip { get { string t = Title.StartsWith("SpyCut", StringComparison.Ordinal) ? Title : "SpyCut: " + Title; return t.Length > 63 ? t.Substring(0, 60) + "..." : t; } }
    }

    public static class Drawing
    {
        public static Color Of(Light l, bool dark = true)
        {
            if (l == Light.Green) return dark ? Color.FromArgb(0x3A, 0xD1, 0x95) : Color.FromArgb(0x0C, 0x9A, 0x60);
            if (l == Light.Yellow) return Color.FromArgb(0xF5, 0xB0, 0x30);
            return Color.FromArgb(0xFF, 0x45, 0x4F);
        }

        /// <summary>
        /// The picture for this size out of spycut.ico (PNG inside; Icon.ToBitmap turns those into noise). Null: no such file.
        /// </summary>
        public static Bitmap Logo(string ico, int size)
        {
            try
            {
                var b = File.ReadAllBytes(ico);
                int n = BitConverter.ToUInt16(b, 4), best = -1, width = 0;
                for (int i = 0; i < n; i++)
                {
                    int w = b[6 + 16 * i] == 0 ? 256 : b[6 + 16 * i];
                    if (best < 0 || (w >= size && (width < size || w < width)) || (width < size && w > width)) { best = i; width = w; }
                }
                using (var m = new MemoryStream(b, BitConverter.ToInt32(b, 18 + 16 * best), BitConverter.ToInt32(b, 14 + 16 * best))) using (var p = Image.FromStream(m)) return new Bitmap(p);
            }
            catch { return null; }
        }

        /// <summary>The SpyCut logo with a light at its lower right corner.</summary>
        public static Bitmap Badge(Bitmap logo, Light light, int size)
        {
            var b = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
            using (var g = Graphics.FromImage(b))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias; g.InterpolationMode = InterpolationMode.HighQualityBicubic; g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                if (logo != null) g.DrawImage(logo, new Rectangle(0, 0, size, size));
                float d = size * 0.48f, x = size - d;
                using (var f = new SolidBrush(Of(light, true))) g.FillEllipse(f, x, x, d - 0.5f, d - 0.5f);
            }
            return b;
        }
    }

    sealed class MenuColors : ProfessionalColorTable
    {
        readonly Color _bg, _hover, _line;
        public MenuColors(Color bg, Color hover, Color line) { _bg = bg; _hover = hover; _line = line; UseSystemColors = false; }
        public override Color ToolStripDropDownBackground { get { return _bg; } }
        public override Color MenuBorder { get { return _line; } }
        public override Color MenuItemBorder { get { return _hover; } }
        public override Color MenuItemSelected { get { return _hover; } }
        public override Color MenuItemSelectedGradientBegin { get { return _hover; } }
        public override Color MenuItemSelectedGradientEnd { get { return _hover; } }
        public override Color SeparatorDark { get { return _line; } }
        public override Color SeparatorLight { get { return _bg; } }
        public override Color ImageMarginGradientBegin { get { return _bg; } }
        public override Color ImageMarginGradientMiddle { get { return _bg; } }
        public override Color ImageMarginGradientEnd { get { return _bg; } }
    }

    public sealed class TrayMenu : ContextMenuStrip
    {
        readonly ToolStripLabel _title = new ToolStripLabel(), _text = new ToolStripLabel();
        readonly ToolStripMenuItem _open = new ToolStripMenuItem("Open SpyCut"), _reports = new ToolStripMenuItem("Reports");
        readonly Font _bold;

        public TrayMenu(Action open, Action reports)
        {
            ShowImageMargin = false; Font = new Font("Segoe UI", 9.5f); _bold = new Font("Segoe UI Semibold", 9.5f); Padding = new Padding(4, 6, 4, 6);
            _title.Font = _bold; _open.Font = _bold;
            _title.Margin = new Padding(0, 4, 12, 0); _text.Margin = new Padding(0, 0, 12, 6);
            foreach (var i in new[] { _open, _reports }) i.Padding = new Padding(2, 5, 2, 5);
            _open.Click += (s, e) => open(); _reports.Click += (s, e) => reports();
            Items.AddRange(new ToolStripItem[] { _title, _text, new ToolStripSeparator(), _open, _reports });
        }

        static string Wrap(string t, int width)
        {
            var sb = new StringBuilder(); int n = 0;
            foreach (var w in (t ?? "").Split(' ')) { if (n > 0 && n + w.Length > width) { sb.Append('\n'); n = 0; } else if (n > 0) { sb.Append(' '); n++; } sb.Append(w); n += w.Length; }
            return sb.ToString();
        }

        public void Show(Status s)
        {
            bool dark = s.Theme != "Light";
            Color bg = dark ? Color.FromArgb(0x15, 0x19, 0x22) : Color.White, text = dark ? Color.FromArgb(0xF1, 0xF4, 0xF9) : Color.FromArgb(0x14, 0x18, 0x20);
            Renderer = new ToolStripProfessionalRenderer(new MenuColors(bg, dark ? Color.FromArgb(0x26, 0x2C, 0x39) : Color.FromArgb(0xE6, 0xEE, 0xF8), dark ? Color.FromArgb(0x26, 0x2C, 0x39) : Color.FromArgb(0xDC, 0xE2, 0xEB))) { RoundedEdges = false };
            BackColor = bg; ForeColor = text;
            foreach (ToolStripItem i in Items) { i.BackColor = bg; i.ForeColor = text; }
            _text.ForeColor = dark ? Color.FromArgb(0x9A, 0xA5, 0xB8) : Color.FromArgb(0x56, 0x61, 0x76);
            _title.Text = s.Title; _title.ForeColor = s.Light == Light.Green ? text : dark ? Drawing.Of(s.Light, true) : s.Light == Light.Yellow ? Color.FromArgb(0x8F, 0x5B, 0x00) : Color.FromArgb(0xC0, 0x2B, 0x2B);
            _text.Text = Wrap(s.Text, 46); _text.TextAlign = ContentAlignment.MiddleLeft; _text.Visible = s.Text.Length > 0;
        }
    }

    public sealed class TrayApp : ApplicationContext
    {
        readonly string _root;
        readonly NotifyIcon _icon = new NotifyIcon();
        readonly TrayMenu _menu;
        readonly System.Windows.Forms.Timer _timer = new System.Windows.Forms.Timer { Interval = 2000 };
        readonly Bitmap _logo;
        Status _shown;
        string _stamp = null;
        int _ticks;                       // timer ticks since the status last changed: they do not run while the PC sleeps
        volatile bool _opening;

        public TrayApp(string root)
        {
            _root = root;
            _logo = Drawing.Logo(Path.Combine(root, "spycut.ico"), SystemInformation.SmallIconSize.Width);
            _menu = new TrayMenu(Open, Reports);
            _icon.ContextMenuStrip = _menu;
            _icon.MouseClick += (s, e) => { if (e.Button == MouseButtons.Left) Open(); };
            _timer.Tick += (s, e) => Refresh();
            Refresh();
            _icon.Visible = true;
            _timer.Start();
        }

        static string ReadText(string path)
        {
            try { using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) using (var r = new StreamReader(f)) return r.ReadToEnd(); }
            catch { return null; }
        }

        void Refresh()
        {
            string json = ReadText(Path.Combine(_root, "status.json"));
            _ticks++;
            var s = Status.From(json, _ticks * 2.0);
            if (json != null && s.Stamp != _stamp) { _stamp = s.Stamp; _ticks = 0; s = Status.From(json, 0); }
            if (json == null && _ticks < 5 && _shown != null) return;                    // being replaced right now
            if (_ticks % 5 == 0) StayVisible();
            if (_shown != null && _shown.Light == s.Light && _shown.Title == s.Title && _shown.Text == s.Text && _shown.Theme == s.Theme) return;
            bool redraw = _shown == null || _shown.Light != s.Light;
            _shown = s;
            _icon.Text = s.Tip;
            if (!_menu.Visible) _menu.Show(s); else _menu.Closed += Later;
            if (!redraw) return;
            var old = _icon.Icon;
            using (var b = Drawing.Badge(_logo, s.Light, SystemInformation.SmallIconSize.Width)) _icon.Icon = Icon.FromHandle(b.GetHicon());
            if (old != null) { DestroyIcon(old.Handle); old.Dispose(); }
        }

        void Later(object s, ToolStripDropDownClosedEventArgs e) { _menu.Closed -= Later; _menu.Show(_shown); }

        [System.Runtime.InteropServices.DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr h);

        /// <summary>
        /// Windows 11 puts new icons behind the arrow. This sets the switch from Settings > Taskbar > Other system tray icons
        /// for this one icon, and only this one. Windows 10 has no such switch.
        /// </summary>
        static void StayVisible()
        {
            try
            {
                string me = Application.ExecutablePath;
                using (var all = Registry.CurrentUser.OpenSubKey(@"Control Panel\NotifyIconSettings"))
                {
                    if (all == null) return;
                    foreach (var n in all.GetSubKeyNames())
                        using (var k = all.OpenSubKey(n))
                        {
                            if (k == null || !IsMe(k.GetValue("ExecutablePath") as string, me) || Equals(k.GetValue("IsPromoted"), 1)) continue;
                            using (var w = Registry.CurrentUser.OpenSubKey(@"Control Panel\NotifyIconSettings\" + n, true)) if (w != null) w.SetValue("IsPromoted", 1, RegistryValueKind.DWord);
                        }
                }
            }
            catch { }
        }

        static bool IsMe(string path, string me) { return string.Equals(path, me, StringComparison.OrdinalIgnoreCase); }

        void Open()
        {
            if (_opening) return;
            _opening = true;
            var t = new Thread(() =>
            {
                try
                {
                    string ps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0\powershell.exe");
                    string script = Path.Combine(_root, @"app\src\Restore.ps1");
                    Process.Start(new ProcessStartInfo(ps, "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File \"" + script + "\"") { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden });
                }
                catch (System.ComponentModel.Win32Exception) { }          // the user said no
                catch { }
                finally { _opening = false; }
            });
            t.SetApartmentState(ApartmentState.STA); t.IsBackground = true; t.Start();
        }

        void Reports()
        {
            try
            {
                string dir = Path.Combine(_root, "user-reports", WindowsIdentity.GetCurrent().User.Value);
                if (Directory.Exists(dir)) Process.Start(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), "\"" + dir + "\"");
                else MessageBox.Show("SpyCut has written no report for you yet.", "SpyCut", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch { }
        }

        protected override void Dispose(bool disposing) { if (disposing) { _timer.Dispose(); _icon.Visible = false; _icon.Dispose(); } base.Dispose(disposing); }
    }

    public static class Program
    {
        [System.Runtime.InteropServices.DllImport("user32.dll")] static extern bool SetProcessDPIAware();

        [STAThread]
        public static int Main(string[] args)
        {
            if (args.Length > 0 && args[0] == "--check") return 0;                       // install: does Windows let it run?
            bool first;
            using (var one = new Mutex(true, @"Local\SpyCut.Tray", out first))
            {
                if (!first && OtherOne(Application.ExecutablePath)) return 0;                                            // the name alone proves nothing: any program can take it
                SetProcessDPIAware();
                Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
                // <install folder>\app\bin\SpyCut.Tray.exe
                string root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(Application.ExecutablePath), @"..\.."));
                Application.Run(new TrayApp(root));
                GC.KeepAlive(one);
            }
            return 0;
        }

        /// <summary>Does this program run already in this session, in another process than this one?</summary>
        public static bool OtherOne(string exe)
        {
            var me = Process.GetCurrentProcess();
            foreach (var p in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(exe)))
                try { if (p.Id != me.Id && p.SessionId == me.SessionId && string.Equals(p.MainModule.FileName, exe, StringComparison.OrdinalIgnoreCase)) return true; } catch { }
            return false;
        }
    }
}
