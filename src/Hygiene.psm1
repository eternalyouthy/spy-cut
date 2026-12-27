#Requires -Version 5.1
<#
    SpyCut - a look at what is already on this PC, once, at install (D56). Learning mode builds a baseline; a
    stealer that was here first would be part of it. Read-only: it lists, it never removes or disables anything,
    and it sends nothing anywhere. Never used on the hot path.
#>
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Response.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Restore.psm1') -DisableNameChecking     # ConvertTo-STDisplayText

$script:RunnableRx = '(?i)\.(exe|dll|com|scr|cpl|ps1|psm1|vbs|vbe|js|jse|wsf|hta|bat|cmd|jar|py|pyw|ahk|au3)$'

function Get-STCommandTargets {
    <#
        Existing local files an autostart command names: the program and the script or DLL it is given. The command
        is untrusted text: it is split and each piece tested with File.Exists; nothing is executed. Unquoted paths
        with spaces are resolved like Windows does (shortest prefix that exists).
    #>
    param([string]$Command)
    if (-not $Command) { return @() }
    $sr = [Environment]::GetFolderPath('Windows')
    $c = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    $c = $c -replace '^\\\?\?\\', '' -replace '(?i)^\\SystemRoot\\', "$sr\" -replace '(?i)^system32\\', "$sr\system32\"
    $out = @()
    $bad = [IO.Path]::GetInvalidPathChars()
    $test = { param([string]$p) $p = $p.Trim().TrimEnd(','); if ($p -match '^[A-Za-z]:\\' -and $p.IndexOfAny($bad) -lt 0) { foreach ($x in $p, "$p.exe") { if ([IO.File]::Exists($x)) { return $x } } } }
    if ($c -notmatch '^"') {
        $acc = ''
        foreach ($w in @($c -split ' ' | Select-Object -First 40)) {
            $acc = if ($acc) { "$acc $w" } else { $w }
            $hit = & $test $acc
            if ($hit) { $out += $hit; $c = $c.Substring([math]::Min($acc.Length, $c.Length)); break }
        }
    }
    foreach ($m in [regex]::Matches($c, '"([^"]+)"|([^\s"]+)')) {
        $t = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
        # rundll32 C:\x.dll,Entry
        $hit = & $test $t; if (-not $hit -and $t -match '^(.+?\.(?:dll|cpl|ocx)),') { $hit = & $test $Matches[1] }
        if ($hit) { $out += $hit }
    }
    return @($out | Select-Object -Unique)
}

function Get-STAutostartAudit {
    <#
        Autostart entries that start an unsigned (or wrongly signed) file from a folder any program can write to:
        where malware settles, and also where small legitimate tools live. { type; location; name; file; signature }
    #>
    param([object[]]$Entries)
    if (-not $PSBoundParameters.ContainsKey('Entries')) { $Entries = @(Get-STAutostartEntries) }
    $seen = @{}; $out = @()
    foreach ($e in @($Entries)) {
        if (-not $e) { continue }
        $files = @(Get-STCommandTargets -Command ([string]$e.command))
        if ($e.file) { $files += [string]$e.file }
        foreach ($f in @($files | Select-Object -Unique)) {
            if ($f -notmatch $script:RunnableRx) { continue }
            $k = $f.ToLowerInvariant()
            if (-not $seen.ContainsKey($k)) {
                $s = $null
                try {
                    if ([SpyCut.Core.Acl]::IsUserWritable($f)) {
                        $r = [SpyCut.Core.Authenticode]::Verify($f)
                        if ([string]$r.Status -ne 'Valid') { $s = [string]$r.Status }
                    }
                } catch { }
                $seen[$k] = $s
            }
            if ($seen[$k]) { $out += [pscustomobject][ordered]@{ type = $e.type; location = $e.location; name = $e.name; file = $f; signature = $seen[$k] } }
        }
    }
    return $out
}

function Get-STDefenderDetections {
    <#
        What Microsoft Defender found lately: { Available; Items[{ utc; name; removed }] }. Not available when another
        antivirus is active or the Defender module is missing.
    #>
    param([int]$Days = 30)
    $r = [pscustomobject]@{ Available = $false; Items = @() }
    try {
        $st = Get-MpComputerStatus -ErrorAction Stop
        if (-not $st.AntivirusEnabled) { return $r }
        $det = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -and $_.InitialDetectionTime -gt (Get-Date).AddDays(-$Days) } | Sort-Object InitialDetectionTime -Descending)
        $r.Available = $true
        $names = @{}
        foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) { $names[[string]$t.ThreatID] = [string]$t.ThreatName }
        $r.Items = @($det | ForEach-Object {
            $n = $names[[string]$_.ThreatID]
            [pscustomobject]@{ utc = $_.InitialDetectionTime.ToUniversalTime().ToString('o'); name = $(if ($n) { $n } else { "threat $($_.ThreatID)" }); removed = [bool]$_.ActionSuccess }
        })
    } catch { }
    return $r
}

function Format-STDefenderDetections {
    <# One line for each threat, however often it was found, the latest first. #>
    param([object[]]$Items = @(), [int]$Max = 5)
    $g = @($Items | Where-Object { $_ } | Group-Object name | ForEach-Object {
        [pscustomobject]@{ Name = $_.Name; Count = $_.Count; Last = (@($_.Group | ForEach-Object { [string]$_.utc } | Sort-Object)[-1]); Open = @($_.Group | Where-Object { -not $_.removed }).Count }
    } | Sort-Object Last -Descending)
    foreach ($x in @($g | Select-Object -First $Max)) {
        $day = ([datetime]::Parse($x.Last, $null, 'RoundtripKind')).ToLocalTime().ToString('yyyy-MM-dd')
        "$(ConvertTo-STDisplayText $x.Name 120), $(if ($x.Count -eq 1) { $day } else { "$($x.Count) times, last on $day" })$(if ($x.Open) { ' (NOT completely removed)' })"
    }
    if ($g.Count -gt $Max) { "and $($g.Count - $Max) more" }
}

Export-ModuleMember -Function Get-STCommandTargets, Get-STAutostartAudit, Get-STDefenderDetections, Format-STDefenderDetections
