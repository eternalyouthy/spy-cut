<#
.SYNOPSIS
    Builds the harmless "suspect" test program used by the response tests and simulators.

.DESCRIPTION
    The repository ships no binaries, so this compiles a tiny console program at test time
    (Add-Type -OutputType ConsoleApplication). It is unsigned and lives wherever you put it
    (by default a fresh folder under %TEMP%, i.e. user-writable), which is exactly what the
    response rules look at. It never
    touches the network, except that the leak modes send zero bytes (never data) to a listener of
    the test; they refuse any address that is not private. Modes:

      suspect.exe sleep <sec>                 sleep, then exit
      suspect.exe chain <n> <sec>             start a copy of itself (n-1 more levels), then sleep
      suspect.exe read <file> <sec>           read the file once (locally), then sleep
      suspect.exe readmark <file> <mark> <sec> read the file once, write the UTC time of the read
                                              (ticks) to <mark>, then sleep (latency tests)
      suspect.exe readlog <file> <log> <sec>  like readmark, but APPENDS the time as a line (field test)
      suspect.exe leak <file> <address> <port> <before> <after> <sec>
                                              connect, send <before> zero bytes, wait 1 s, read the file once, send
                                              <after> zero bytes, then sleep (network accounting tests)
      suspect.exe leakchild <file> <address> <port> <sec>
                                              a copy of itself sends zero bytes all the time (send ...); this
                                              process reads the file once after 2 s, then sleeps
      suspect.exe respawn <sec> [child args]  keep a copy of itself running (default child: sleep <sec>);
                                              start a new one whenever the previous copy dies
      suspect.exe start2 <sec> <exe1> <args1> <exe2> <args2>
                                              start two other programs (a loader with two helpers), then sleep
      suspect.exe spin <sec> [threads]        keep the processor busy at normal priority (default: every core)
      suspect.exe flood <file> <sec>          open and read <file> as often as possible (floods the Security log
                                              if the file is audited)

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
using System.Net;
using System.Net.Sockets;
using System.Threading;

public static class Suspect
{
    static Process Spawn(string args)
    {
        var psi = new ProcessStartInfo(Process.GetCurrentProcess().MainModule.FileName, args) { UseShellExecute = false, CreateNoWindow = true };
        return Process.Start(psi);
    }

    static void ReadOnce(string file)
    {
        using (var f = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) { var b = new byte[4096]; f.Read(b, 0, b.Length); }
    }

    static NetworkStream ConnectPrivate(string address, string port)
    {
        var ip = IPAddress.Parse(address);
        var b = ip.GetAddressBytes();
        bool ok = IPAddress.IsLoopback(ip) || (b.Length == 4 && (b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254)));
        if (!ok) throw new Exception("not a private address: " + address);
        var c = new TcpClient(ip.AddressFamily) { NoDelay = true };
        c.Connect(ip, int.Parse(port));
        return c.GetStream();
    }

    static void SendZeros(NetworkStream s, long n)
    {
        var z = new byte[65536];
        while (n > 0) { int k = (int)Math.Min(n, z.Length); s.Write(z, 0, k); n -= k; }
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
            else if (mode == "leak")
            {
                sec = int.Parse(a[6]);
                var s = ConnectPrivate(a[2], a[3]);
                SendZeros(s, long.Parse(a[4]));
                Thread.Sleep(1000);
                ReadOnce(a[1]);
                SendZeros(s, long.Parse(a[5]));
            }
            else if (mode == "leakchild")
            {
                sec = int.Parse(a[4]);
                Spawn("send " + a[2] + " " + a[3] + " " + sec);
                Thread.Sleep(2000);
                ReadOnce(a[1]);
            }
            else if (mode == "send")
            {
                sec = int.Parse(a[3]);
                var s = ConnectPrivate(a[1], a[2]);
                var end = DateTime.UtcNow.AddSeconds(sec);
                // Once per millisecond. Sleep would wait about 16 ms, and SpyCut can stop the program within that gap.
                var gap = System.Diagnostics.Stopwatch.StartNew();
                while (DateTime.UtcNow < end)
                {
                    SendZeros(s, 1000);
                    while (gap.Elapsed.TotalMilliseconds < 1) Thread.SpinWait(50);
                    gap.Restart();
                }
                return 0;
            }
            else if (mode == "start2")
            {
                sec = int.Parse(a[1]);
                for (int i = 2; i < 6; i += 2) Process.Start(new ProcessStartInfo(a[i], a[i + 1]) { UseShellExecute = false, CreateNoWindow = true });
            }
            else if (mode == "spin" || mode == "flood")
            {
                sec = int.Parse(a[mode == "spin" ? 1 : 2]);
                var end = DateTime.UtcNow.AddSeconds(sec);
                int threads = mode == "spin" && a.Length > 2 ? int.Parse(a[2]) : Environment.ProcessorCount;
                for (int i = 0; i < threads; i++)
                    new Thread(() => { while (DateTime.UtcNow < end) { if (mode == "spin") Thread.SpinWait(20000); else ReadOnce(a[1]); } }) { IsBackground = true }.Start();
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
