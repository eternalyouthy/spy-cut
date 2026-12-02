<#
.SYNOPSIS
    Builds the harmless "suspect" test program used by the response tests and simulators.

.DESCRIPTION
    The repository ships no binaries, so this compiles a tiny console program at test time
    (Add-Type -OutputType ConsoleApplication). It is unsigned and lives wherever you put it
    (by default a fresh folder under %TEMP%, i.e. user-writable), which is exactly what the
    response rules look at. It never touches the network. Modes:

      suspect.exe sleep <sec>                 sleep, then exit
      suspect.exe chain <n> <sec>             start a copy of itself (n-1 more levels), then sleep
      suspect.exe read <file> <sec>           read the file once (locally), then sleep
      suspect.exe readmark <file> <mark> <sec> read the file once, write the UTC time of the read
                                              (ticks) to <mark>, then sleep (latency tests)
      suspect.exe readlog <file> <log> <sec>  like readmark, but APPENDS the time as a line (field test)
      suspect.exe respawn <sec> [child args]  keep a copy of itself running (default child: sleep <sec>);
                                              start a new one whenever the previous copy dies

    Delete the folder afterwards (the simulators do).
.OUTPUTS
    Full path of the compiled exe.
#>
param([string]$Directory = (Join-Path ([IO.Path]::GetTempPath()) ('st-suspect-' + [guid]::NewGuid().ToString('N').Substring(0, 8))),
      [string]$Name = 'suspect.exe',
      # A Windows program instead of a console one: no window when a task starts it in a user session.
      [switch]$NoConsole)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Directory)) { New-Item -ItemType Directory -Path $Directory -Force | Out-Null }
$exe = Join-Path $Directory $Name
$src = @'
using System;
using System.Diagnostics;
using System.IO;
using System.Threading;

public static class Suspect
{
    static Process Spawn(string args)
    {
        var psi = new ProcessStartInfo(Process.GetCurrentProcess().MainModule.FileName, args) { UseShellExecute = false, CreateNoWindow = true };
        return Process.Start(psi);
    }

    public static int Main(string[] a)
    {
        string mode = a.Length > 0 ? a[0] : "sleep";
        int sec = 30;
        try
        {
            if (mode == "sleep") { if (a.Length > 1) sec = int.Parse(a[1]); }
            else if (mode == "chain")
            {
                int n = int.Parse(a[1]); if (a.Length > 2) sec = int.Parse(a[2]);
                if (n > 1) Spawn("chain " + (n - 1) + " " + sec);
            }
            else if (mode == "read")
            {
                if (a.Length > 2) sec = int.Parse(a[2]);
                try { using (var f = new FileStream(a[1], FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) { var b = new byte[4096]; f.Read(b, 0, b.Length); } }
                catch (Exception ex) { Console.Error.WriteLine(ex.Message); }
            }
            else if (mode == "readlog")
            {
                if (a.Length > 3) sec = int.Parse(a[3]);
                using (var f = new FileStream(a[1], FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) { var b = new byte[4096]; f.Read(b, 0, b.Length); }
                File.AppendAllText(a[2], DateTime.UtcNow.Ticks.ToString() + "\r\n");
            }
            else if (mode == "readmark")
            {
                // read <file> once, then write the UTC time of the read (ticks) to <markfile>: latency measurements
                if (a.Length > 3) sec = int.Parse(a[3]);
                using (var f = new FileStream(a[1], FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) { var b = new byte[4096]; f.Read(b, 0, b.Length); }
                long t = DateTime.UtcNow.Ticks;
                File.WriteAllText(a[2], t.ToString());
            }
            else if (mode == "respawn")
            {
                if (a.Length > 1) sec = int.Parse(a[1]);
                string childArgs = "sleep " + sec;
                if (a.Length > 2)
                {
                    var parts = new string[a.Length - 2];
                    for (int i = 2; i < a.Length; i++) parts[i - 2] = a[i].IndexOf(' ') >= 0 ? "\"" + a[i] + "\"" : a[i];
                    childArgs = string.Join(" ", parts);
                }
                var end = DateTime.UtcNow.AddSeconds(sec);
                var child = Spawn(childArgs);
                int generation = 1;
                while (DateTime.UtcNow < end)
                {
                    if (child.WaitForExit(200)) { child = Spawn(childArgs); generation++; Console.WriteLine("respawned child, generation " + generation); }
                }
                return 0;
            }
        }
        catch (Exception ex) { Console.Error.WriteLine(ex.Message); return 2; }
        Thread.Sleep(sec * 1000);
        return 0;
    }
}
'@
if (Test-Path -LiteralPath $exe) { Remove-Item -LiteralPath $exe -Force }
Add-Type -TypeDefinition $src -OutputAssembly $exe -OutputType $(if ($NoConsole) { 'WindowsApplication' } else { 'ConsoleApplication' })
return $exe
