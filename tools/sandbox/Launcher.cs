// Self-extracting launcher for testing SpyCut in a throw-away sandbox VM.
// Built by tools\sandbox\build-sandbox-exe.ps1; the payload (the repository's shipped scripts) is an
// embedded zip. It extracts to a fresh temp folder and runs sandbox-install.ps1 with 64-bit Windows
// PowerShell 5.1. Only fixed, known switches are passed on; nothing from the command line reaches a shell.
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;

static class SpyCutSandboxLauncher
{
    static int Main(string[] args)
    {
        Console.Title = "SpyCut sandbox setup";
        string mode = "Armed";
        bool decoy = true;
        foreach (string a in args)
        {
            string s = a.Trim().ToLowerInvariant();
            if (s == "--test" || s == "/test") mode = "Test";
            else if (s == "--armed" || s == "/armed") mode = "Armed";
            else if (s == "--no-decoy" || s == "/no-decoy") decoy = false;
            else { Console.WriteLine("Unknown argument ignored: " + a); }
        }

        string dir = Path.Combine(Path.GetTempPath(), "SpyCutSetup-" + Guid.NewGuid().ToString("N").Substring(0, 12));
        try
        {
            Directory.CreateDirectory(dir);
            string zip = Path.Combine(dir, "payload.zip");
            using (Stream res = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip"))
            using (FileStream fs = File.Create(zip))
            {
                if (res == null) throw new InvalidOperationException("payload missing from the exe");
                res.CopyTo(fs);
            }
            string root = Path.Combine(dir, "spycut");
            ZipFile.ExtractToDirectory(zip, root);
            File.Delete(zip);

            // A 32-bit process sees System32 redirected; Sysnative reaches the 64-bit PowerShell.
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string sys = (Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess) ? "Sysnative" : "System32";
            string ps = Path.Combine(win, sys, @"WindowsPowerShell\v1.0\powershell.exe");
            string script = Path.Combine(root, @"tools\sandbox\sandbox-install.ps1");

            var psi = new ProcessStartInfo(ps,
                "-NoProfile -ExecutionPolicy Bypass -File \"" + script + "\" -Mode " + mode + (decoy ? "" : " -NoDecoy"));
            psi.UseShellExecute = false;
            psi.WorkingDirectory = root;
            using (Process p = Process.Start(psi))
            {
                p.WaitForExit();
                return p.ExitCode;
            }
        }
        catch (Exception e)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("SpyCut sandbox setup failed: " + e.Message);
            Console.ResetColor();
            Console.WriteLine("Press Enter to close.");
            Console.ReadLine();
            return 1;
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }
}
