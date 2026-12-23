<#
.SYNOPSIS
    Builds a harmless program that behaves like a dubious installer, to test install recording. It is compiled here, never
    shipped. What it does: writes a second unsigned program into %APPDATA%\SpyCutTestApp and starts it, creates a Run
    key and a scheduled task of the current user (both named SpyCutTestApp), runs PowerShell with -EncodedCommand (which does nothing), changes and
    deletes a file, sends a few bytes to a local listener if port.txt next to it names a port, and reads the file read.txt
    names. Undo it with -Remove.
#>
param([string]$Directory = ([IO.Path]::GetTempPath()), [switch]$Remove)
$ErrorActionPreference = 'Stop'
$app = Join-Path $env:APPDATA 'SpyCutTestApp'
if ($Remove) {
    Get-Process -Name 'SpyCutTestApp' -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$app\*" } | ForEach-Object { $_.Kill() }
    Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'SpyCutTestApp' -ErrorAction SilentlyContinue
    $null = & "$env:SystemRoot\System32\schtasks.exe" /delete /tn SpyCutTestApp /f 2>&1
    Start-Sleep -Milliseconds 500
    if (Test-Path -LiteralPath $app) { Remove-Item -LiteralPath $app -Recurse -Force }
    return
}
$code = @'
using System; using System.Diagnostics; using System.IO; using System.Net.Sockets; using System.Text; using Microsoft.Win32;
public static class P {
    static string Run(string exe, string args) { var i = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true }; using (var p = Process.Start(i)) { p.WaitForExit(20000); return "" + p.ExitCode; } }
    public static void Main(string[] a) {
        string me = Process.GetCurrentProcess().MainModule.FileName;
        string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "SpyCutTestApp"), app = Path.Combine(dir, "SpyCutTestApp.exe"), sys = Environment.SystemDirectory;
        if (string.Equals(me, app, StringComparison.OrdinalIgnoreCase)) { System.Threading.Thread.Sleep(3000); return; }     // the "installed" program
        Directory.CreateDirectory(dir);
        File.Copy(me, app, true);
        string note = Path.Combine(dir, "note.txt"); File.WriteAllText(note, "one"); File.AppendAllText(note, "two");
        string moved = Path.Combine(dir, "moved.txt"); File.Move(note, moved); File.WriteAllText(note, "x"); File.Delete(note);
        using (var k = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run")) k.SetValue("SpyCutTestApp", "\"" + app + "\"");
        Run(Path.Combine(sys, "schtasks.exe"), "/create /f /sc onlogon /tn SpyCutTestApp /tr \"" + app + "\"");
        Run(Path.Combine(sys, @"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile -EncodedCommand " + Convert.ToBase64String(Encoding.Unicode.GetBytes("exit")));
        int port; string f = Path.Combine(Path.GetDirectoryName(me), "port.txt");
        if (File.Exists(f) && int.TryParse(File.ReadAllText(f).Trim(), out port))
            try { using (var c = new TcpClient("127.0.0.1", port)) { var b = new byte[50000]; c.GetStream().Write(b, 0, b.Length); c.GetStream().Read(b, 0, 10); } } catch { }
        string rd = Path.Combine(Path.GetDirectoryName(me), "read.txt");
        if (File.Exists(rd)) { try { File.ReadAllBytes(File.ReadAllText(rd).Trim()); } catch { } System.Threading.Thread.Sleep(4000); return; }
        var i2 = new ProcessStartInfo(app) { UseShellExecute = false }; Process.Start(i2);
    }
}
'@
$exe = Join-Path $Directory 'TestInstaller.exe'
Add-Type -TypeDefinition $code -OutputAssembly $exe -OutputType WindowsApplication
return $exe
