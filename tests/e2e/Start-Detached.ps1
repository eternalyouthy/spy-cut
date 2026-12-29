<#
.SYNOPSIS
    Runs a script in a Windows PowerShell of its own whose parent process is gone, shows its output and ends with its exit code.

.DESCRIPTION
    In Armed mode SpyCut looks through script hosts for the program that started a thief (D87). The test programs are
    started by the harness, the harness by the shell of the CI step, and that by the CI runner: an unsigned program in a
    user-writable folder would be taken for the loader and stopped. With the link to it cut, the walk ends at the harness.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$File, [string[]]$Arguments = @())
$ErrorActionPreference = 'Stop'
$sys = [Environment]::GetFolderPath('System')
$log = Join-Path ([IO.Path]::GetTempPath()) "st-detached-$([guid]::NewGuid().ToString('N')).log"
$line = (@("`"$File`"") + @($Arguments | ForEach-Object { "`"$_`"" })) -join ' '
$env:SPYCUT_DETACHED = '1'
try {
    # "start /b" returns at once, so this cmd.exe ends and leaves its child without a parent.
    $c = Start-Process -FilePath "$sys\cmd.exe" -ArgumentList "/d /s /c `"start `"`" /b `"$sys\WindowsPowerShell\v1.0\powershell.exe`" -NoProfile -ExecutionPolicy Bypass -File $line > `"$log`" 2>&1`"" -WindowStyle Hidden -PassThru
    [void]$c.Handle
    $p = $null
    for ($i = 0; $i -lt 100 -and -not $p; $i++) {
        Start-Sleep -Milliseconds 100
        $w = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($c.Id) AND Name='powershell.exe'")[0]
        if ($w) { $p = Get-Process -Id $w.ProcessId -ErrorAction SilentlyContinue }
    }
} finally { Remove-Item Env:\SPYCUT_DETACHED }
if (-not $p) { throw "the detached PowerShell did not start: $(if (Test-Path -LiteralPath $log) { [IO.File]::ReadAllText($log) })" }
[void]$p.Handle                                                       # keeps the exit code readable
if (-not $c.WaitForExit(10000)) { throw 'the cmd.exe in between did not end' }
$fs = New-Object IO.FileStream($log, 'Open', 'Read', 'ReadWrite, Delete')
$sr = New-Object IO.StreamReader($fs, [Console]::OutputEncoding)
try {
    do {
        $ended = $p.WaitForExit(300)
        $t = $sr.ReadToEnd()
        if ($t) { [Console]::Out.Write($t) }
    } until ($ended)
} finally { $sr.Dispose() }
Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue
exit $p.ExitCode
