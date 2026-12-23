<#
.SYNOPSIS
    Leak guard: blocks commits that contain data from the developer's own machine.

.DESCRIPTION
    Scans files for:
      * machine-specific values: current user name, computer name, user domain,
        the user's SID, profile path and OneDrive paths   (skipped with -NoMachineValues)
      * generic patterns: X:\Users\<real name>, private IPv4 addresses, MAC addresses,
        real-looking account SIDs (local, domain, Entra ID), private IPv6 addresses,
        e-mail addresses outside an allow-list.

    A line that legitimately needs such a literal (e.g. the RFC1918 ranges used for
    -KeepRdpFromLan) can carry the marker  privacy-ok  in a comment. Use it sparingly;
    reviewers should question every occurrence. The marker is for the generic patterns only:
    values of this PC are never let through.

.PARAMETER Staged
    Scan the staged (index) version of added/modified files. Default mode; used by the pre-commit hook.
.PARAMETER All
    Scan every tracked file in the working tree (used by CI).
.PARAMETER Path
    Scan explicit files.
.PARAMETER NoMachineValues
    Only run the generic pattern checks (CI has no developer machine to compare against).

.EXAMPLE
    powershell -NoProfile -File tools\check-privacy.ps1 -Staged
#>
[CmdletBinding(DefaultParameterSetName = 'Staged')]
param(
    [Parameter(ParameterSetName = 'Staged')][switch]$Staged,
    [Parameter(ParameterSetName = 'All')][switch]$All,
    [Parameter(ParameterSetName = 'Path')][string[]]$Path,
    [switch]$NoMachineValues
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- allow-lists
# Placeholder user-folder names that may appear after X:\Users\
$AllowedUserDirs = @('<user>', '<username>', 'user', 'username', 'alice', 'bob', 'x', 'Public', 'Default',
                     'Default User', 'All Users', '...', '*', '?')
# Placeholder domain SID used by synthetic test fixtures
$AllowedSidPrefix = 'S-1-5-21-1111111111-2222222222-3333333333'
# E-mail addresses that may appear (regex, matched against the whole address)
$AllowedEmail = '(?i)^([^@]+@users\.noreply\.github\.com|noreply@anthropic\.com|[^@]+@example\.(com|org|net)|git@github\.com)$'
$LineOptOut   = 'privacy-ok'

# ---------------------------------------------------------------- helpers
function Get-RepoRoot {
    $root = (& git rev-parse --show-toplevel 2>$null)
    if (-not $root) { throw 'Not inside a git repository.' }
    return ($root.Trim() -replace '/', '\')
}

function Invoke-GitBytes([string[]]$GitArgs) {
    # Read raw bytes from git (PowerShell 5.1 mangles native stdout through the console code page).
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'git'
    $psi.Arguments = ($GitArgs | ForEach-Object { '"' + ($_ -replace '"', '\"') + '"' }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $ms = New-Object System.IO.MemoryStream
    $p.StandardOutput.BaseStream.CopyTo($ms)
    $null = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    if ($p.ExitCode -ne 0) { throw "git $($GitArgs -join ' ') failed with exit code $($p.ExitCode)" }
    # Unary comma: an empty byte[] would otherwise be unrolled to $null (e.g. nothing staged).
    return ,$ms.ToArray()
}

function ConvertTo-Text([byte[]]$Bytes) {
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return '' }
    $probe = [Math]::Min($Bytes.Length, 8000)
    for ($i = 0; $i -lt $probe; $i++) { if ($Bytes[$i] -eq 0) {
        # UTF-16 LE text has many NULs; detect BOM, otherwise treat as binary.
        if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) { return [Text.Encoding]::Unicode.GetString($Bytes) }
        if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) { return [Text.Encoding]::BigEndianUnicode.GetString($Bytes) }
        return $null
    } }
    return [Text.Encoding]::UTF8.GetString($Bytes)
}

function Get-MachineValues {
    $vals = New-Object System.Collections.Generic.List[object]
    function Add-Val([string]$Kind, [string]$Value, [switch]$Word) {
        if ([string]::IsNullOrWhiteSpace($Value)) { return }
        $Value = $Value.Trim()
        if ($Word -and $Value.Length -lt 3) {
            Write-Warning "Skipping $Kind check: value shorter than 3 characters would cause false positives."
            return
        }
        $esc = [regex]::Escape($Value)
        # JSON-escaped variant for paths (single backslash -> double backslash)
        $alt = [regex]::Escape(($Value -replace '\\', '\\'))
        $pat = if ($Word) { "(?i)(?<![A-Za-z0-9_])$esc(?![A-Za-z0-9_])" } else { "(?i)($esc|$alt)" }
        $vals.Add([pscustomobject]@{ Kind = $Kind; Regex = $pat })
    }
    $generic = @('WORKGROUP', 'Administrator', 'Admin', 'User', 'runneradmin', 'SYSTEM')
    if ($env:USERNAME -and ($generic -notcontains $env:USERNAME)) { Add-Val 'username' $env:USERNAME -Word }
    if ($env:COMPUTERNAME) { Add-Val 'computer name' $env:COMPUTERNAME -Word }
    if ($env:USERDOMAIN -and $env:USERDOMAIN -ne $env:COMPUTERNAME -and ($generic -notcontains $env:USERDOMAIN)) {
        Add-Val 'user domain' $env:USERDOMAIN -Word
    }
    try { Add-Val 'user SID' ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value) } catch { }
    Add-Val 'profile path' $env:USERPROFILE
    foreach ($v in 'OneDrive', 'OneDriveConsumer', 'OneDriveCommercial') {
        $p = [Environment]::GetEnvironmentVariable($v)
        if ($p) { Add-Val "OneDrive path ($v)" $p }
    }
    return $vals
}

$GenericRules = @(
    [pscustomobject]@{ Kind = 'real user path'; Regex = '(?i)\b[a-z]:[\\/]+Users[\\/]+([^\\/\r\n"''<>%{}$,;:)\]|]+)'; Check = {
        param($m)
        $name = $m.Groups[1].Value.Trim()
        -not ($AllowedUserDirs | Where-Object { $_ -ieq $name })
    } }
    [pscustomobject]@{ Kind = 'private IPv4'; Regex = '(?<![\d.])(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})(?![\d.])'; Check = $null }
    # fc00::/7 and fe80::/10; the two ranges themselves ("fe80::/10") are no address
    [pscustomobject]@{ Kind = 'private IPv6'; Regex = '(?i)(?<![0-9a-z:.])(f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:]*[0-9a-f](?![0-9a-z:])'; Check = $null }
    [pscustomobject]@{ Kind = 'MAC address'; Regex = '(?i)(?<![0-9a-f:-])([0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f:-])'; Check = $null }
    [pscustomobject]@{ Kind = 'domain SID'; Regex = 'S-1-5-21-\d{5,10}-\d{5,10}-\d{5,10}'; Check = {
        param($m) -not $m.Value.StartsWith($AllowedSidPrefix)
    } }
    [pscustomobject]@{ Kind = 'Entra ID SID'; Regex = 'S-1-12-1-\d{5,10}-\d{5,10}-\d{5,10}-\d{5,10}'; Check = {
        param($m) -not $m.Value.StartsWith('S-1-12-1-1111111111-2222222222')
    } }
    [pscustomobject]@{ Kind = 'e-mail address'; Regex = '(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b'; Check = {
        param($m) $m.Value -notmatch $AllowedEmail
    } }
)

function Find-Leaks([string]$Name, [string]$Text, $MachineValues) {
    $out = New-Object System.Collections.Generic.List[object]
    # File names themselves can leak too.
    $lines = @($Name) + ($Text -split "`r?`n")
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        if (-not $line) { continue }
        $where = if ($i -eq 0) { "${Name} (file name)" } else { "${Name}:$i" }
        foreach ($mv in $MachineValues) {
            if ($line -match $mv.Regex) { $out.Add("${where}: $($mv.Kind)") }
        }
        if ($line.Contains($LineOptOut)) { continue }
        foreach ($r in $GenericRules) {
            foreach ($m in [regex]::Matches($line, $r.Regex)) {
                if ($null -eq $r.Check -or (& $r.Check $m)) {
                    $out.Add("${where}: $($r.Kind): '$($m.Value)'")
                }
            }
        }
    }
    return $out
}

# ---------------------------------------------------------------- main
$root = Get-RepoRoot
Push-Location $root
try {
    $mode = $PSCmdlet.ParameterSetName
    $machine = if ($NoMachineValues) { @() } else { Get-MachineValues }

    $items = @()
    switch ($mode) {
        'Staged' {
            $raw = [Text.Encoding]::UTF8.GetString((Invoke-GitBytes @('diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z')))
            $names = $raw.Split([char[]]@([char]0), [StringSplitOptions]::RemoveEmptyEntries)
            foreach ($n in $names) { $items += [pscustomobject]@{ Name = $n; Bytes = (Invoke-GitBytes @('show', ":$n")) } }
        }
        'All' {
            $raw = [Text.Encoding]::UTF8.GetString((Invoke-GitBytes @('ls-files', '-z')))
            foreach ($n in $raw.Split([char[]]@([char]0), [StringSplitOptions]::RemoveEmptyEntries)) {
                $full = Join-Path $root $n
                if (Test-Path -LiteralPath $full -PathType Leaf) {
                    $items += [pscustomobject]@{ Name = $n; Bytes = [IO.File]::ReadAllBytes($full) }
                }
            }
        }
        'Path' {
            foreach ($p in $Path) {
                $full = (Resolve-Path -LiteralPath $p).ProviderPath
                $items += [pscustomobject]@{ Name = $p; Bytes = [IO.File]::ReadAllBytes($full) }
            }
        }
    }

    $findings = New-Object System.Collections.Generic.List[string]
    foreach ($it in $items) {
        $text = ConvertTo-Text $it.Bytes
        if ($null -eq $text) { $text = '' }   # binary: only the file name is checked
        foreach ($f in (Find-Leaks $it.Name $text $machine)) { $findings.Add($f) }
    }

    if ($mode -eq 'Staged') {
        $mail = (& git config user.email 2>$null)
        if ($mail -and $mail -notmatch '@users\.noreply\.github\.com$') {
            Write-Warning "git user.email is not a GitHub noreply address; it will be public in commit metadata."
        }
    }

    if ($findings.Count -gt 0) {
        Write-Host "check-privacy: $($findings.Count) potential leak(s) found ($mode, $($items.Count) file(s)):" -ForegroundColor Red
        $findings | ForEach-Object { Write-Host "  $_" }
        Write-Host "Remove the data, replace it with a placeholder, or (only for intended literals) add the marker '$LineOptOut' to the line." -ForegroundColor Yellow
        exit 1
    }
    Write-Host "check-privacy: OK ($mode, $($items.Count) file(s) scanned)." -ForegroundColor Green
    exit 0
}
finally { Pop-Location }
