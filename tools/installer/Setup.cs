// SpyCut-Setup.exe: a window around install.ps1 and uninstall.ps1. Built by build-installer.ps1 with the compiler
// that is part of Windows (C# 5, WPF, no third-party code). It holds no installer logic of its own:
//   1. unpacks the embedded SpyCut scripts into a NEW folder that only SYSTEM and Administrators can change (not
//      %TEMP%: another program running as the user could swap the scripts before they run elevated);
//   2. runs tools\installer\run-setup.ps1 there with 64-bit Windows PowerShell 5.1 and shows its output;
//   3. deletes the folder.
// The choices go to the script in a JSON file in that folder, never into a command line. No network access.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;
using Path = System.IO.Path;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace SpyCut.Setup
{
    /// What to do, from the command line (silent use) or from the window. A null value is not passed on.
    public class Options
    {
        public bool Quiet, Uninstall, KeepReports, Light;
        public string LogPath;
        public string Mode;                       // Learn, Armed, Test; null = keep / default
        public int? LearnDays;                    // 0 = automatic
        public bool? KeepRdp, Quarantine, RaiseLog, RandomShortcut;
        public List<string> Readers = new List<string>();

        public const string Usage =
            "SpyCut-Setup.exe [/quiet] [/mode:learn|armed|test] [/learndays:0-60] [/accept:id,id] [/keeprdp] [/noquarantine] [/bigsecuritylog] [/randomshortcut] [/log:file]\n" +
            "SpyCut-Setup.exe /uninstall [/quiet] [/keepreports] [/log:file]";

        public static Options Parse(string[] args)
        {
            var o = new Options();
            foreach (string raw in args)
            {
                string a = raw.Trim();
                if (a.Length < 2 || (a[0] != '/' && a[0] != '-')) throw new ArgumentException("Unknown argument: " + raw);
                a = a.TrimStart('/', '-');
                string v = null;
                int c = a.IndexOf(':');
                if (c > 0) { v = a.Substring(c + 1); a = a.Substring(0, c); }
                a = a.ToLowerInvariant();
                bool needs = a == "mode" || a == "learndays" || a == "accept" || a == "log";
                if (needs == string.IsNullOrEmpty(v)) throw new ArgumentException((needs ? "A value is missing: " : "Unexpected value: ") + raw);
                switch (a)
                {
                    case "quiet": o.Quiet = true; break;
                    case "uninstall": o.Uninstall = true; break;
                    case "keepreports": o.KeepReports = true; break;
                    case "light": o.Light = true; break;
                    case "keeprdp": o.KeepRdp = true; break;
                    case "noquarantine": o.Quarantine = false; break;
                    case "bigsecuritylog": o.RaiseLog = true; break;
                    case "randomshortcut": o.RandomShortcut = true; break;
                    case "log": o.LogPath = v; break;
                    case "accept": foreach (string r in v.Split(',')) if (r.Trim().Length > 0) o.Readers.Add(r.Trim()); break;
                    case "mode":
                        string m = v.ToLowerInvariant();
                        if (m == "learn") o.Mode = "Learn"; else if (m == "armed") o.Mode = "Armed"; else if (m == "test") o.Mode = "Test";
                        else throw new ArgumentException("The mode is learn, armed or test: " + raw);
                        break;
                    case "learndays":
                        int d;
                        if (!TryDays(v, out d)) throw new ArgumentException("The learning period is 1 to 60 days, or 0 for automatic: " + raw);
                        o.LearnDays = d; break;
                    default: throw new ArgumentException("Unknown argument: " + raw);
                }
            }
            if (o.LearnDays.HasValue && o.Mode != null && o.Mode != "Learn") throw new ArgumentException("/learndays only makes sense with /mode:learn.");
            return o;
        }

        public static bool TryDays(string s, out int days)
        {
            return int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out days) && days <= 60;
        }

        /// settings.json as run-setup.ps1 reads it.
        public string ToJson()
        {
            var d = new Dictionary<string, object>();
            if (Mode != null) d["mode"] = Mode;
            if (LearnDays.HasValue) d["learnDays"] = LearnDays.Value;
            if (Readers.Count > 0) d["acceptReaders"] = Readers.ToArray();
            if (RaiseLog.HasValue) d["raiseSecurityLog"] = RaiseLog.Value;
            if (KeepRdp.HasValue) d["keepRdpFromLan"] = KeepRdp.Value;
            if (Quarantine.HasValue) d["quarantine"] = Quarantine.Value;
            if (RandomShortcut.HasValue) d["randomShortcut"] = RandomShortcut.Value;
            return new JavaScriptSerializer().Serialize(d);
        }
    }

    /// What install.ps1 -Describe says about this PC. Missing or odd values fall back to "not known".
    public class PcInfo
    {
        public class Reader { public string Id, Name, Kind; }
        public string Version = "", InstalledVersion, Mode, Shortcut = "";
        public bool Installed, WatcherRunning, OverRdp, RdpEnabled, KeepRdp, RandomShortcut, Quarantine = true;
        public int LearnDays, SecurityLogMB = 256;
        public List<Reader> Readers = new List<Reader>();
        public List<string> Accepted = new List<string>(), RemoteTools = new List<string>();

        public static PcInfo Parse(string json)
        {
            var i = new PcInfo();
            var d = new JavaScriptSerializer().DeserializeObject(json) as Dictionary<string, object>;
            if (d == null) throw new InvalidDataException("no description of this PC");
            i.Version = Str(d, "version"); i.OverRdp = Bool(d, "overRdp", false); i.RdpEnabled = Bool(d, "rdpEnabled", false); i.SecurityLogMB = Int(d, "securityLogMB", 256);
            foreach (object o in List(d, "remoteTools")) i.RemoteTools.Add(Convert.ToString(o));
            foreach (object o in List(d, "readers"))
            {
                var r = o as Dictionary<string, object>;
                if (r != null) i.Readers.Add(new Reader { Id = Str(r, "id"), Name = Str(r, "name"), Kind = Str(r, "kind") });
            }
            object v;
            var n = d.TryGetValue("installed", out v) ? v as Dictionary<string, object> : null;
            if (n != null)
            {
                i.Installed = true; i.InstalledVersion = Str(n, "version"); i.Mode = Str(n, "mode"); i.LearnDays = Int(n, "learnDays", 0); i.KeepRdp = Bool(n, "keepRdpFromLan", false);
                i.Quarantine = Bool(n, "quarantine", true); i.RandomShortcut = Bool(n, "randomShortcut", false); i.Shortcut = Str(n, "restoreShortcut"); i.WatcherRunning = Bool(n, "watcherRunning", false);
                foreach (object o in List(n, "acceptedReaders")) i.Accepted.Add(Convert.ToString(o));
            }
            return i;
        }
        static string Str(Dictionary<string, object> d, string k) { object v; return d.TryGetValue(k, out v) && v != null ? Convert.ToString(v, CultureInfo.InvariantCulture) : ""; }
        static bool Bool(Dictionary<string, object> d, string k, bool def) { object v; return d.TryGetValue(k, out v) && v is bool ? (bool)v : def; }
        static int Int(Dictionary<string, object> d, string k, int def) { object v; return d.TryGetValue(k, out v) && v is int ? (int)v : def; }
        static IEnumerable List(Dictionary<string, object> d, string k)
        {
            object v; if (!d.TryGetValue(k, out v) || v == null) return new object[0];
            var a = v as object[]; return a ?? new object[] { v };
        }
        public static string ModeName(string m) { return m == "Learn" ? "learning" : m == "Armed" ? "full protection" : m == "Test" ? "only watching" : m; }
    }

    /// The embedded scripts, unpacked where only SYSTEM and Administrators can change them.
    public sealed class Payload : IDisposable
    {
        public readonly string Root;
        public Payload()
        {
            string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SpyCut-setup-" + Guid.NewGuid().ToString("N"));
            if (Directory.Exists(dir)) throw new IOException("The setup folder already exists: " + dir);
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(true, false);
            sec.SetOwner(admins);
            foreach (var sid in new[] { admins, system })
                sec.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            Directory.CreateDirectory(dir, sec);              // created with these permissions, not tightened afterwards
            CheckClosed(dir, admins, system);
            Root = dir;
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip"))
            {
                if (s == null) throw new InvalidOperationException("This exe carries no SpyCut files (broken build).");
                using (var zip = new ZipArchive(s, ZipArchiveMode.Read)) zip.ExtractToDirectory(dir);
            }
            Directory.CreateDirectory(Path.Combine(dir, "tmp"));
        }

        /// CreateDirectory does not fail if the folder exists by then: make sure it is really ours.
        static void CheckClosed(string dir, SecurityIdentifier admins, SecurityIdentifier system)
        {
            var now = Directory.GetAccessControl(dir, AccessControlSections.Access | AccessControlSections.Owner);
            var owner = (SecurityIdentifier)now.GetOwner(typeof(SecurityIdentifier));
            bool ok = now.AreAccessRulesProtected && (owner == admins || owner == system) && (File.GetAttributes(dir) & FileAttributes.ReparsePoint) == 0 && Directory.GetFileSystemEntries(dir).Length == 0;
            foreach (FileSystemAccessRule r in now.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                if (!r.IdentityReference.Equals(admins) && !r.IdentityReference.Equals(system)) ok = false;
            if (!ok) throw new UnauthorizedAccessException("The setup folder is not closed to other programs: " + dir);
        }

        public void Dispose()
        {
            for (int i = 0; i < 5; i++)
            {
                try { if (Directory.Exists(Root)) Directory.Delete(Root, true); return; }
                catch (IOException) { Thread.Sleep(300); }
                catch (UnauthorizedAccessException) { Thread.Sleep(300); }
            }
        }

        public string ReadFile(string name) { return File.ReadAllText(Path.Combine(Root, name), Encoding.UTF8); }

        /// Runs run-setup.ps1 and hands over each output line. Returns the exit code.
        public int Run(string action, bool keepReports, Action<string> line)
        {
            string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
            string script = Path.Combine(Root, @"tools\installer\run-setup.ps1");
            var psi = new ProcessStartInfo(Path.Combine(sys, @"WindowsPowerShell\v1.0\powershell.exe"),
                "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + script + "\" -Action " + action + (keepReports ? " -KeepReports" : ""));
            psi.UseShellExecute = false; psi.CreateNoWindow = true; psi.WorkingDirectory = Root;
            psi.RedirectStandardOutput = true; psi.RedirectStandardError = true;
            psi.StandardOutputEncoding = Encoding.UTF8; psi.StandardErrorEncoding = Encoding.UTF8;
            // The user's own environment variables must not decide what an elevated PowerShell loads.
            foreach (string k in new ArrayList(psi.EnvironmentVariables.Keys))
                if (k.StartsWith("cor_", StringComparison.OrdinalIgnoreCase) || k.StartsWith("complus_", StringComparison.OrdinalIgnoreCase) || k.StartsWith("coreclr_", StringComparison.OrdinalIgnoreCase)) psi.EnvironmentVariables.Remove(k);
            psi.EnvironmentVariables["PSModulePath"] = Path.Combine(sys, @"WindowsPowerShell\v1.0\Modules");
            psi.EnvironmentVariables["TEMP"] = psi.EnvironmentVariables["TMP"] = Path.Combine(Root, "tmp");      // the C# compiler works there
            using (var p = new Process())
            {
                p.StartInfo = psi;
                object gate = new object();
                DataReceivedEventHandler h = delegate(object s, DataReceivedEventArgs e) { if (e.Data != null) lock (gate) line(e.Data); };
                p.OutputDataReceived += h; p.ErrorDataReceived += h;
                p.Start(); p.BeginOutputReadLine(); p.BeginErrorReadLine();
                p.WaitForExit();
                return p.ExitCode;
            }
        }
    }

    public class SetupWindow
    {
        public readonly Window Window;
        public PcInfo Info;
        readonly Options start;
        readonly Dictionary<string, CheckBox> readerBoxes = new Dictionary<string, CheckBox>();
        readonly StringBuilder log = new StringBuilder();
        Payload payload;
        bool busy, light, removing, logTouched;
        int steps;
        static readonly int[] Lengths = { 3, 7, 14 };      // days of learning the window offers; 7 is preset
        const int ExpectedSteps = 16;             // "==>" lines of an install; only the progress bar depends on it

        T Get<T>(string name) where T : class { return (T)Window.FindName(name); }

        public SetupWindow(Options o)
        {
            start = o;
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("Setup.xaml")) Window = (Window)XamlReader.Load(s);
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("Theme.xaml")) Window.Resources.MergedDictionaries.Add((ResourceDictionary)XamlReader.Load(s));
            try { using (Stream i = Assembly.GetExecutingAssembly().GetManifestResourceStream("spycut.ico")) if (i != null) Window.Icon = BitmapFrame.Create(i, BitmapCreateOptions.None, BitmapCacheOption.OnLoad); } catch (Exception) { }
            SetTheme(o.Light, false);
            Get<RadioButton>(o.Light ? "ThemeLight" : "ThemeDark").IsChecked = true;
            Get<TextBlock>("VersionText").Text = About();
            SetStep(0);
            Wire();
        }

        static string About()
        {
            var a = Assembly.GetExecutingAssembly();
            var v = (AssemblyInformationalVersionAttribute)Attribute.GetCustomAttribute(a, typeof(AssemblyInformationalVersionAttribute));
            return "Version " + (v != null ? v.InformationalVersion : "?") + "\nOpen source, AGPL-3.0";
        }

        void Wire()
        {
            Get<Button>("MinBtn").Click += delegate { Window.WindowState = WindowState.Minimized; };
            Get<Button>("CloseBtn").Click += delegate { Window.Close(); };
            Get<Button>("DoneBtn").Click += delegate { Window.Close(); };
            Get<RadioButton>("ThemeDark").Checked += delegate { SetTheme(false, true); };
            Get<RadioButton>("ThemeLight").Checked += delegate { SetTheme(true, true); };
            Get<Button>("InstallBtn").Click += delegate { StartInstall(); };
            Get<Button>("RemoveBtn").Click += delegate { ShowPage("PageRemove"); };
            Get<Button>("RemoveBack").Click += delegate { ShowPage("PageChoose"); };
            Get<Button>("RemoveGo").Click += delegate { StartUninstall(Get<CheckBox>("KeepReports").IsChecked == true); };
            Get<Button>("LogBtn").Click += delegate { logTouched = true; ShowLog(Get<Border>("LogView").Visibility != Visibility.Visible); };
            Get<Button>("CopyBtn").Click += delegate { try { Clipboard.SetText(log.ToString()); Get<Button>("CopyBtn").Content = "Copied"; } catch (ExternalException) { } };
            foreach (string m in new[] { "ModeKeep", "ModeLearn", "ModeArmed", "ModeTest" }) Get<RadioButton>(m).Checked += delegate { UpdateChoice(); };
            foreach (int d in Lengths) Get<RadioButton>("Days" + d).Checked += delegate { Get<RadioButton>("ModeLearn").IsChecked = true; UpdateChoice(); };
            Window.Closing += delegate(object s, System.ComponentModel.CancelEventArgs e)
            {
                if (!busy) return;
                e.Cancel = true;          // half an install is worse than a minute more
                Get<TextBlock>("RunText").Text = "Please wait until this is finished, then close the window.";
            };
            Window.Closed += delegate { if (payload != null) payload.Dispose(); };
            // the frame around what has the focus: only for somebody who goes through the window with Tab
            Window.PreviewKeyDown += (s, e) => { if (e.Key == System.Windows.Input.Key.Tab) Window.Resources["FocusRing"] = Window.Resources["Accent"]; };
            Window.PreviewMouseDown += delegate { Window.Resources.Remove("FocusRing"); };
            Window.Deactivated += delegate { Window.Resources.Remove("FocusRing"); };
            // maximized: no border for resizing and no line, or the window cannot be pulled down from the very top of the screen (D83)
            Window.StateChanged += delegate
            {
                bool max = Window.WindowState == WindowState.Maximized;
                System.Windows.Shell.WindowChrome.GetWindowChrome(Window).ResizeBorderThickness = new Thickness(max ? 0 : 6);
                Get<Border>("Frame").BorderThickness = new Thickness(max ? 0 : 1);
            };
            Window.SourceInitialized += delegate
            {
                IntPtr h = new WindowInteropHelper(Window).Handle; Native.RoundCorners(h);
                HwndSource.FromHwnd(h).AddHook(SpyCut.Core.MaxWindow.Hook);          // a double click on the title maximizes
            };
        }

        // ------------------------------------------------------------ look
        /// Copies one palette of Theme.xaml into the window; everything refers to it with DynamicResource.
        public void SetTheme(bool lightTheme, bool fade)
        {
            if (fade) FadeFromNow();
            light = lightTheme;
            foreach (DictionaryEntry e in (ResourceDictionary)Window.Resources.MergedDictionaries[0][light ? "Light" : "Dark"]) Window.Resources[e.Key] = e.Value;
        }

        /// Cross-fade: a picture of the old look on top, fading out.
        void FadeFromNow()
        {
            var frame = Get<Border>("Frame");
            if (frame.ActualWidth < 1 || !SystemParameters.ClientAreaAnimation) return;
            var dpi = VisualTreeHelperDpi(frame);
            var bmp = new RenderTargetBitmap((int)Math.Ceiling(frame.ActualWidth * dpi), (int)Math.Ceiling(frame.ActualHeight * dpi), 96 * dpi, 96 * dpi, PixelFormats.Pbgra32);
            bmp.Render(frame);
            var img = Get<Image>("Fade");
            img.Source = bmp; img.Visibility = Visibility.Visible;
            var a = new DoubleAnimation(1, 0, TimeSpan.FromMilliseconds(260));
            a.Completed += delegate { img.Visibility = Visibility.Collapsed; img.Source = null; };
            img.BeginAnimation(UIElement.OpacityProperty, a);
        }
        static double VisualTreeHelperDpi(Visual v) { var s = PresentationSource.FromVisual(v); return s != null && s.CompositionTarget != null ? s.CompositionTarget.TransformToDevice.M11 : 1; }

        public void ShowPage(string name)
        {
            foreach (string p in new[] { "PageChoose", "PageRemove", "PageRun" })
            {
                var e = Get<FrameworkElement>(p);
                e.Visibility = p == name ? Visibility.Visible : Visibility.Collapsed;
                if (p == name && Window.IsVisible && SystemParameters.ClientAreaAnimation) e.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(180)));
            }
        }

        void SetStep(int current)
        {
            var list = Get<StackPanel>("Steps"); list.Children.Clear();
            string[] names = { "Choose", removing ? "Uninstall" : "Install", "Done" };
            for (int i = 0; i < names.Length; i++)
            {
                var row = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 16) };
                var dot = new Grid { Width = 24, Height = 24, Margin = new Thickness(0, 0, 12, 0) };
                var e = new Ellipse { StrokeThickness = 1.5 };
                e.SetResourceReference(Shape.StrokeProperty, i <= current ? "AccentFill" : "Line");
                if (i <= current) e.SetResourceReference(Shape.FillProperty, "AccentFill");
                var t = new TextBlock { Text = i < current ? "\u2713" : (i + 1).ToString(), FontSize = 11.5, FontWeight = FontWeights.SemiBold, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
                if (i <= current) t.Foreground = Brushes.White; else t.SetResourceReference(TextBlock.ForegroundProperty, "Muted");
                dot.Children.Add(e); dot.Children.Add(t);
                var n = new TextBlock { Text = names[i], VerticalAlignment = VerticalAlignment.Center, FontWeight = i == current ? FontWeights.SemiBold : FontWeights.Normal };
                n.SetResourceReference(TextBlock.ForegroundProperty, i == current ? "Text" : "Muted");
                row.Children.Add(dot); row.Children.Add(n); list.Children.Add(row);
            }
        }

        static void Show(UIElement e, bool on) { e.Visibility = on ? Visibility.Visible : Visibility.Collapsed; }

        // ------------------------------------------------------------ page 1
        /// Unpacks and asks install.ps1 about this PC, off the UI thread.
        public void Scan()
        {
            Get<Button>("InstallBtn").IsEnabled = false; busy = true;
            InBackground(delegate
            {
                payload = new Payload();
                var err = new StringBuilder();
                int code = payload.Run("describe", false, delegate(string l) { err.AppendLine(l); });
                if (code != 0) throw new InvalidOperationException("SpyCut could not look at this PC:\n" + err);
                return PcInfo.Parse(payload.ReadFile("describe.json"));
            }, delegate(PcInfo i)
            {
                busy = false; Apply(i);
                if (start.Uninstall) ShowPage("PageRemove");
            });
        }

        void InBackground<T>(Func<T> work, Action<T> done)
        {
            var t = new Thread(delegate()
            {
                try { T r = work(); Window.Dispatcher.BeginInvoke((Action)delegate { done(r); }); }
                catch (Exception e) { string m = e.Message; Window.Dispatcher.BeginInvoke((Action)delegate { busy = false; Finish(false, "Something went wrong", m, null); }); }
            });
            t.IsBackground = true; t.Start();
        }

        /// Fills the first page from what is known about this PC and from the command line.
        public void Apply(PcInfo i)
        {
            Info = i;
            Show(Get<TextBlock>("ScanText"), false);
            Get<Button>("InstallBtn").IsEnabled = true;
            Show(Get<Button>("RemoveBtn"), i.Installed);
            if (i.Installed)
            {
                Get<TextBlock>("ChooseTitle").Text = i.InstalledVersion == i.Version ? "SpyCut is already installed" : "Update SpyCut";
                Get<TextBlock>("ChooseSub").Text = i.InstalledVersion == i.Version ? "Version " + i.Version + (i.WatcherRunning ? ", running. You can change its settings or repair it." : ", but it is NOT running. Install it again to repair it.")
                                                                                 : "From version " + i.InstalledVersion + " to " + i.Version + ".";
                Get<Button>("InstallBtn").Content = i.InstalledVersion == i.Version ? "Apply" : "Update";
                Show(Get<RadioButton>("ModeKeep"), true);
                Get<TextBlock>("KeepTitle").Text = "Keep the current mode: " + PcInfo.ModeName(i.Mode);
                Get<RadioButton>("ModeKeep").IsChecked = true;
            }
            int days = start.LearnDays ?? i.LearnDays;
            bool keep = Get<RadioButton>("ModeKeep").IsChecked == true;
            Get<RadioButton>("Days" + (Array.IndexOf(Lengths, days) >= 0 ? days : 7)).IsChecked = true;
            if (keep) Get<RadioButton>("ModeKeep").IsChecked = true;              // choosing a chip selects Learn
            string want = start.Mode ?? (start.LearnDays.HasValue ? "Learn" : null);
            if (want != null) Get<RadioButton>("Mode" + want).IsChecked = true;

            var list = Get<StackPanel>("Readers"); list.Children.Clear(); readerBoxes.Clear();
            foreach (var r in i.Readers)
            {
                bool had = i.Accepted.Contains(r.Id);
                var c = new CheckBox { Style = (Style)Window.FindResource("Switch"), IsChecked = had || start.Readers.Contains(r.Id), IsEnabled = !had };
                var p = new StackPanel();
                p.Children.Add(new TextBlock { Text = r.Name, Style = (Style)Window.FindResource("T"), FontSize = 13.5 });
                p.Children.Add(new TextBlock { Text = had ? "Already trusted" : Kind(r.Kind), Style = (Style)Window.FindResource("D") });
                c.Content = p; System.Windows.Automation.AutomationProperties.SetName(c, r.Name);
                readerBoxes[r.Id] = c; list.Children.Add(c);
            }
            Show(Get<TextBlock>("ReadersHead"), i.Readers.Count > 0); Show(Get<Border>("ReadersBox"), i.Readers.Count > 0);

            bool small = i.SecurityLogMB < 128;
            Show(Get<CheckBox>("OptLog"), small); Show(Get<Border>("LogRule"), small);
            Get<CheckBox>("OptLog").IsChecked = small;
            Get<CheckBox>("OptQuarantine").IsChecked = start.Quarantine ?? i.Quarantine;
            Get<CheckBox>("OptRdp").IsChecked = start.KeepRdp ?? (i.KeepRdp || i.OverRdp);
            if (i.OverRdp) Get<TextBlock>("RdpText").Text = "You are connected over Remote Desktop right now. If this is off, a network block also locks you out.";
            Get<CheckBox>("OptRandom").IsChecked = start.RandomShortcut ?? i.RandomShortcut;
            Show(Get<Border>("ToolsBox"), i.RemoteTools.Count > 0);
            Get<TextBlock>("ToolsText").Text = "Found on this PC: " + string.Join(", ", i.RemoteTools) + ". When SpyCut cuts the network, this remote access stops working too.";
            UpdateChoice();
        }

        static string Kind(string k) { return k == "antivirus" ? "Antivirus" : k == "backup" ? "Backup" : k == "sync" ? "Cloud sync" : k; }

        void UpdateChoice()
        {
            bool learn = Get<RadioButton>("ModeLearn").IsChecked == true;
            Get<StackPanel>("DaysRow").Opacity = learn ? 1 : 0.55;
            Get<Button>("InstallBtn").IsEnabled = Info != null;
        }

        /// The choices on the page, ready for settings.json.
        public Options Read()
        {
            var o = new Options();
            o.Mode = Get<RadioButton>("ModeArmed").IsChecked == true ? "Armed" : Get<RadioButton>("ModeTest").IsChecked == true ? "Test" : Get<RadioButton>("ModeLearn").IsChecked == true ? "Learn" : null;
            if (o.Mode == "Learn") foreach (int d in Lengths) if (Get<RadioButton>("Days" + d).IsChecked == true) o.LearnDays = d;
            foreach (var r in readerBoxes) if (r.Value.IsChecked == true) o.Readers.Add(r.Key);
            o.RaiseLog = Get<CheckBox>("OptLog").Visibility == Visibility.Visible && Get<CheckBox>("OptLog").IsChecked == true;
            o.KeepRdp = Get<CheckBox>("OptRdp").IsChecked == true; o.Quarantine = Get<CheckBox>("OptQuarantine").IsChecked == true; o.RandomShortcut = Get<CheckBox>("OptRandom").IsChecked == true;
            return o;
        }

        // ------------------------------------------------------------ page 2
        void StartInstall()
        {
            var o = Read();
            BeginRun("Installing SpyCut", "This takes about a minute.");
            InBackground(delegate
            {
                File.WriteAllText(Path.Combine(payload.Root, "settings.json"), o.ToJson(), new UTF8Encoding(false));
                int code = payload.Run("install", false, Line);
                if (code != 0) throw new InvalidOperationException(LastError());
                return PcInfo.Parse(payload.ReadFile("result.json"));
            }, delegate(PcInfo i) { busy = false; ShowInstalled(i); });
        }

        void StartUninstall(bool keepReports)
        {
            removing = true;
            BeginRun("Uninstalling SpyCut", "Putting Windows back the way it was.");
            InBackground(delegate { return payload.Run("uninstall", keepReports, Line); },
                delegate(int code) { busy = false; ShowRemoved(code == 0); });
        }

        public void BeginRun(string title, string text)
        {
            busy = true; steps = 0; log.Clear();
            Get<RichTextBox>("Log").Document = new FlowDocument { PagePadding = new Thickness(8) };
            Get<TextBlock>("RunTitle").Text = title; Get<TextBlock>("RunText").Text = text;
            SetStep(1); ShowPage("PageRun"); ShowLog(true);
        }

        void Line(string l) { Window.Dispatcher.BeginInvoke((Action)delegate { AddLine(l); }); }

        public void AddLine(string l)
        {
            lock (log) log.AppendLine(l);
            string t = l.TrimStart();
            string color = t.StartsWith("==>") ? "Text" : t.StartsWith("WARNING:") || t.StartsWith("Warning:") ? "Warn" : t.StartsWith("ERROR:") ? "Err" : null;
            var box = Get<RichTextBox>("Log");
            var p = new Paragraph(new Run(l)) { Margin = new Thickness(0) };
            if (color != null) p.SetResourceReference(TextElement.ForegroundProperty, color);
            box.Document.Blocks.Add(p); box.ScrollToEnd();
            if (!t.StartsWith("==>")) return;
            steps++;
            Get<TextBlock>("RunText").Text = t.Substring(3).Trim();
            double w = Get<Border>("BarTrack").ActualWidth * Math.Min(0.97, (double)steps / (removing ? 9 : ExpectedSteps));
            Get<Border>("Bar").BeginAnimation(FrameworkElement.WidthProperty, new DoubleAnimation(w, TimeSpan.FromMilliseconds(400)) { EasingFunction = new QuadraticEase() });
        }

        void ShowLog(bool on)
        {
            Show(Get<Border>("LogView"), on); Show(Get<ScrollViewer>("FactsView"), !on);
            Get<Button>("LogBtn").Content = on ? "Hide details" : "Show details";
        }

        string LastError()
        {
            string all; lock (log) all = log.ToString();
            string last = null;
            foreach (string l in all.Split('\n')) if (l.TrimStart().StartsWith("ERROR:")) last = l.Trim().Substring(6).Trim();
            return last ?? "The installer stopped. The details below say why.";
        }

        /// <summary>The warnings in the output, each with the lines that belong to it (four spaces in front).</summary>
        public static List<string> Warnings(string log)
        {
            const int Max = 6;
            var w = new List<string>(); int more = -1;          // -1: the last line did not belong to a warning
            foreach (string raw in log.Split('\n'))
            {
                string l = raw.TrimEnd(), t = l.Trim();
                if (t.StartsWith("WARNING:", StringComparison.OrdinalIgnoreCase)) { w.Add(t.Substring(8).Trim()); more = 0; }
                else if (more >= 0 && t.Length > 0 && l.StartsWith("    "))
                {
                    if (++more <= Max) w[w.Count - 1] += "\n    " + t; else if (more == Max + 1) w[w.Count - 1] += "\n    ... the rest is under Show details";
                }
                else more = -1;
            }
            return w;
        }

        // ------------------------------------------------------------ page 3
        public void ShowInstalled(PcInfo i)
        {
            var f = new List<string[]>();
            string mode = i.Mode == "Learn" ? "Learning, " + (i.LearnDays == 0 ? "7 to 14 days" : i.LearnDays == 1 ? "1 day" : i.LearnDays + " days") : i.Mode == "Armed" ? "Full protection" : "Only watching";
            f.Add(new[] { mode, i.Mode == "Learn" ? "Unsigned programs and scripts are stopped now. When the time is up, a message asks you about the signed programs SpyCut noted. Two days later it switches to full protection by itself."
                                : i.Mode == "Armed" ? "A program that reads your saved passwords without permission is stopped and the network is cut."
                                : "SpyCut reports what it sees and stops nothing. Run this setup again to turn protection on." });
            if (i.Mode != "Test") f.Add(new[] { "If the network is cut", "Double-click \"" + (i.Shortcut == "" ? "SpyCut" : i.Shortcut) + "\" on your Desktop, read the report, then restore the network." + (i.RandomShortcut ? " Remember this name: it is not shown again." : "") });
            f.Add(new[] { "Recommended once", "Run a Microsoft Defender Offline scan (Windows Security > Virus & threat protection > Scan options). SpyCut does not look for malware that is already on the disk." });
            string all; lock (log) all = log.ToString();
            var w = Warnings(all);
            if (w.Count > 0) f.Add(new[] { w.Count == 1 ? "1 note from the installer" : w.Count + " notes from the installer", string.Join("\n\n", w), "Warn" });
            Finish(i.WatcherRunning, i.WatcherRunning ? "SpyCut is running" : "Installed, but not running", i.WatcherRunning ? "You can close this window. SpyCut works in the background." : "The watcher did not start. The details show what happened.", f);
        }

        public void ShowRemoved(bool clean)
        {
            Finish(clean, clean ? "SpyCut is uninstalled" : "Uninstalled, with problems", clean ? "Windows is back to its settings from before SpyCut. This PC is no longer watched." : "Some things could not be put back. The details list them.", new List<string[]>());
            if (!clean) ShowLog(true);
        }

        public void Finish(bool ok, string title, string text, List<string[]> facts)
        {
            SetStep(ok ? 3 : 1); ShowPage("PageRun");
            string c = ok ? "Ok" : "Err";
            Show(Get<Grid>("ResultMark"), true);
            Get<Ellipse>("MarkFill").SetResourceReference(Shape.FillProperty, c);
            var mark = Get<System.Windows.Shapes.Path>("MarkPath");
            mark.SetResourceReference(Shape.StrokeProperty, c); mark.Data = Geometry.Parse(ok ? "M0,9 L8,17 L23,0" : "M10,0 L10,14 M10,21 L10,21.2");
            Show(Get<Border>("BarTrack"), false);
            Get<TextBlock>("RunTitle").Text = title; Get<TextBlock>("RunText").Text = text;
            var list = Get<StackPanel>("Facts"); list.Children.Clear();
            if (facts != null) foreach (string[] f in facts)
            {
                var head = new TextBlock { Text = f[0], Style = (Style)Window.FindResource("T") };
                if (f.Length > 2) head.SetResourceReference(TextBlock.ForegroundProperty, f[2]);
                var sp = new StackPanel(); sp.Children.Add(head); sp.Children.Add(new TextBlock { Text = f[1], Style = (Style)Window.FindResource("D") });
                list.Children.Add(new Border { Style = (Style)Window.FindResource("Box"), Padding = new Thickness(18, 13, 18, 14), Margin = new Thickness(0, 0, 0, 10), Child = sp });
            }
            bool any = log.Length > 0;
            Show(Get<Button>("LogBtn"), any); Show(Get<Button>("CopyBtn"), any); Show(Get<Button>("DoneBtn"), true);
            ShowLog(any && (!ok || (logTouched && facts == null)));
            Get<Button>("DoneBtn").IsDefault = true;
        }
    }

    static class Native
    {
        [DllImport("kernel32.dll")] static extern bool SetDefaultDllDirectories(uint flags);
        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h, int attr, ref int value, int size);
        /// Libraries only from System32: the exe usually lies in Downloads, where anything could lie next to it.
        public static void SafeDlls() { try { SetDefaultDllDirectories(0x800); } catch (EntryPointNotFoundException) { } }
        public static void RoundCorners(IntPtr h) { try { int round = 2; DwmSetWindowAttribute(h, 33, ref round, 4); } catch (Exception) { } }      // Windows 11; ignored on 10
    }

    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            Native.SafeDlls();
            Options o;
            try { o = Options.Parse(args); }
            catch (ArgumentException e)
            {
                if (Array.Exists(args, delegate(string a) { return a.TrimStart('/', '-').ToLowerInvariant() == "quiet"; })) return 2;
                MessageBox.Show(e.Message + "\n\n" + Options.Usage, "SpyCut Setup", MessageBoxButton.OK, MessageBoxImage.Warning);
                return 2;
            }
            if (o.Quiet) return Silent(o);
            try
            {
                var app = new Application();
                var w = new SetupWindow(o);
                w.Window.Loaded += delegate { w.Scan(); };
                app.Run(w.Window);
                return 0;
            }
            catch (Exception e) { MessageBox.Show("SpyCut Setup could not start:\n" + e.Message, "SpyCut Setup", MessageBoxButton.OK, MessageBoxImage.Error); return 1; }
        }

        /// No window (scripted installs, CI). Exit code: 0 done, 1 failed, 2 wrong arguments.
        static int Silent(Options o)
        {
            StreamWriter w = null;
            try
            {
                if (o.LogPath != null) w = new StreamWriter(o.LogPath, false, new UTF8Encoding(false)) { AutoFlush = true };
                Action<string> line = delegate(string l) { if (w != null) w.WriteLine(l); };
                using (var p = new Payload())
                {
                    if (o.Uninstall) return p.Run("uninstall", o.KeepReports, line);
                    File.WriteAllText(Path.Combine(p.Root, "settings.json"), o.ToJson(), new UTF8Encoding(false));
                    return p.Run("install", false, line);
                }
            }
            catch (Exception e) { if (w != null) w.WriteLine("ERROR: " + e.Message); return 1; }
            finally { if (w != null) w.Dispose(); }
        }
    }
}
