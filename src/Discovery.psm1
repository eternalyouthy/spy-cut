#Requires -Version 5.1
<#
    SpyCut - discovery. Driven entirely by src\targets.json: finds installed apps per user,
    their profiles and sensitive files, the folders/files to arm with audit SACLs, and the
    legitimate executables (with signature verification through a cache).

    Pure where possible: machine folders, users, the signature verifier and the clock are
    injectable so tests run against synthetic folder trees.
#>
Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking

$script:UserTokens    = 'UserProfile', 'AppData', 'LocalAppData', 'Desktop', 'Documents', 'Downloads'
$script:MachineTokens = 'ProgramFiles', 'ProgramFilesX86', 'ProgramData', 'SystemRoot'
$script:AllTokens     = $script:UserTokens + $script:MachineTokens + @('Root')
$script:SearchSkip    = @('Windows', '$Recycle.Bin', 'System Volume Information', 'WindowsApps', 'node_modules',
                          '.git', 'Recovery', 'PerfLogs', 'Config.Msi', 'Temp', 'INetCache', 'WinSxS')

# ------------------------------------------------------------------ small helpers
function Get-P {
    # StrictMode-safe property read for objects coming from ConvertFrom-Json.
    param($Object, [string]$Name, $Default = $null)
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { return $Object.$Name }
    return $Default
}

function Test-P {
    param($Object, [string]$Name)
    return ($null -ne $Object -and $null -ne $Object.PSObject.Properties[$Name])
}

function Test-STWildcard([string]$s) { return ($s.IndexOfAny([char[]]'*?') -ge 0) }

# ------------------------------------------------------------------ catalog
function Get-STCatalog {
    param([string]$Path = (Join-Path $PSScriptRoot 'targets.json'))
    return ([IO.File]::ReadAllText($Path) | ConvertFrom-Json)
}

function Get-STItemSet {
    param($Catalog, $Spec)
    if ($null -eq $Spec) { return @() }
    if ($Spec -is [string]) {
        if (-not $Spec.StartsWith('@')) { throw "Item set reference must start with '@': $Spec" }
        $set = Get-P $Catalog.itemSets $Spec.Substring(1)
        if ($null -eq $set) { throw "Unknown item set $Spec" }
        return @($set)
    }
    return @($Spec)
}

function Test-STCatalog {
    <# Schema validation for targets.json. Returns a list of error strings (empty = valid). #>
    param([Parameter(Mandatory)]$Catalog)
    $e = New-Object System.Collections.Generic.List[string]
    if ((Get-P $Catalog 'schemaVersion') -ne 2) { $e.Add('schemaVersion must be 2') }

    $checkPattern = {
        param([string]$Where, [string]$Pattern, [bool]$AllowRoot)
        if ([string]::IsNullOrWhiteSpace($Pattern)) { $e.Add("${Where}: empty path"); return }
        if ($Pattern -notmatch '^\{[A-Za-z0-9]+\}') { $e.Add("${Where}: must start with a {Token}: $Pattern") }
        if ($Pattern -match '(^|\\)[A-Za-z]:') { $e.Add("${Where}: literal drive letter: $Pattern") }
        if ($Pattern -match '(^|\\)\.\.(\\|$)') { $e.Add("${Where}: '..' not allowed: $Pattern") }
        foreach ($m in [regex]::Matches($Pattern, '\{([A-Za-z0-9]+)\}')) {
            $t = $m.Groups[1].Value
            if ($script:AllTokens -notcontains $t) { $e.Add("${Where}: unknown token {$t}") }
            if ($t -eq 'Root' -and -not $AllowRoot) { $e.Add("${Where}: {Root} only allowed in executables") }
        }
    }
    $checkItem = {
        param([string]$Where, $Item)
        $p = Get-P $Item 'path'
        if ([string]::IsNullOrWhiteSpace($p)) { $e.Add("${Where}: item without path"); return }
        if ([IO.Path]::IsPathRooted($p) -or $p -match '^[A-Za-z]:' -or $p -match '\{(?!Wallet\})') { $e.Add("${Where}: item path must be relative: $p") }
        if ($p -match '(^|\\)\.\.(\\|$)') { $e.Add("${Where}: '..' not allowed: $p") }
        switch (Get-P $Item 'type') {
            'file' { if (@('inPlace', 'replaced') -notcontains (Get-P $Item 'save')) { $e.Add("${Where}: file item '$p' needs save = inPlace|replaced") }
                     if ($p -eq '.') { $e.Add("${Where}: file item cannot be '.'") } }
            'dir'  { if (@('files', 'all') -notcontains (Get-P $Item 'inherit')) { $e.Add("${Where}: dir item '$p' needs inherit = files|all") } }
            default { $e.Add("${Where}: item '$p' type must be file|dir") }
        }
        if ((Test-P $Item 'label') -and [string]::IsNullOrWhiteSpace($Item.label)) { $e.Add("${Where}: item '$p' has an empty label") }
        $rx = Get-P $Item 'regex'
        if ($rx) { try { [void][regex]::new($rx) } catch { $e.Add("${Where}: bad regex '$rx'") } }
    }

    foreach ($setName in @($Catalog.itemSets.PSObject.Properties.Name)) {
        $i = 0; foreach ($it in @($Catalog.itemSets.$setName)) { & $checkItem "itemSets.$setName[$i]" $it; $i++ }
    }
    foreach ($w in @(Get-P $Catalog 'walletExtensions' @())) {
        if ((Get-P $w 'id') -notmatch '^[a-p]{32}$') { $e.Add("walletExtensions: bad id '$(Get-P $w 'id')'") }
    }

    $ids = @{}
    foreach ($app in @($Catalog.apps)) {
        $id = Get-P $app 'id'
        $w = "app '$id'"
        if ($id -notmatch '^[a-z0-9-]+$') { $e.Add("${w}: bad id") }
        if ($ids.ContainsKey($id)) { $e.Add("${w}: duplicate id") }; $ids[$id] = 1
        foreach ($f in 'name', 'category', 'scope', 'layout') { if (-not (Get-P $app $f)) { $e.Add("${w}: missing '$f'") } }
        if (@('user', 'machine') -notcontains (Get-P $app 'scope')) { $e.Add("${w}: scope must be user|machine") }
        if (@('chromium', 'gecko', 'files') -notcontains (Get-P $app 'layout')) { $e.Add("${w}: layout must be chromium|gecko|files") }
        if (-not (Test-P $app 'roots')) { $e.Add("${w}: missing 'roots' (may be empty)") }
        if (@(Get-P $app 'rootMarkers' @()).Count -eq 0) { $e.Add("${w}: needs at least one rootMarker") }
        if (-not (Test-P $app 'executables')) { $e.Add("${w}: missing 'executables' (may be empty)") }
        if (-not (Test-P $app 'signers')) { $e.Add("${w}: missing 'signers' (may be empty)") }
        $hasRoots = @(Get-P $app 'roots' @()).Count -gt 0 -or (Get-P $app 'search') -or (Get-P $app 'registryRoots')
        if (-not $hasRoots) { $e.Add("${w}: no roots, search or registryRoots") }
        foreach ($r in @(Get-P $app 'roots' @())) { & $checkPattern "${w} root" $r $false }
        foreach ($x in @(Get-P $app 'executables' @())) { & $checkPattern "${w} executable" $x $true }
        foreach ($x in @(Get-P $app 'unverifiableAt' @())) { & $checkPattern "${w} unverifiableAt" $x $false }
        foreach ($rr in @(Get-P $app 'registryRoots' @())) {
            if (@('HKLM', 'HKCU') -notcontains (Get-P $rr 'hive')) { $e.Add("${w}: registryRoots hive must be HKLM|HKCU") }
        }
        foreach ($ar in @(Get-P $app 'readers' @())) {
            $rw = "${w} reader '$(Get-P $ar 'id')'"
            if ((Get-P $ar 'id') -notmatch '^[a-z0-9-]+$' -or -not (Get-P $ar 'name')) { $e.Add("${rw}: needs an id ([a-z0-9-]+) and a name") }
            if (Get-P $ar 'unsigned' $false) {
                # Trusted by its path alone (D76): only exact files in folders that nobody but an administrator can change.
                if (@(Get-P $ar 'signers' @()).Count -gt 0) { $e.Add("${rw}: unsigned and signers exclude each other") }
                foreach ($x in @(Get-P $ar 'executables' @())) {
                    if ($x -notmatch '^\{ProgramFiles(X86)?\}\\' -or (Test-STWildcard $x)) { $e.Add("${rw}: an unsigned reader needs exact paths below Program Files: $x") }
                }
            } elseif (@(Get-P $ar 'signers' @()).Count -eq 0) { $e.Add("${rw}: needs signers") }
            if (@(Get-P $ar 'executables' @()).Count -eq 0) { $e.Add("${rw}: needs executables") }
            foreach ($x in @(Get-P $ar 'executables' @())) { & $checkPattern "${rw} executable" $x $false }
        }
        $s = Get-P $app 'search'
        if ($s -and -not (Get-P $s 'marker')) { $e.Add("${w}: search needs a marker") }
        $un = Get-P $app 'uninstall'
        if ($un) { try { [void][regex]::new($un) } catch { $e.Add("${w}: bad uninstall regex") } }
        try {
            $i = 0; foreach ($it in (Get-STItemSet $Catalog (Get-P $app 'rootItems'))) { & $checkItem "${w} rootItems[$i]" $it; $i++ }
            $i = 0; foreach ($it in (Get-STItemSet $Catalog (Get-P $app 'profileItems'))) { & $checkItem "${w} profileItems[$i]" $it; $i++ }
            $i = 0; foreach ($it in @(Get-P $app 'extraProfileItems' @())) { & $checkItem "${w} extraProfileItems[$i]" $it; $i++ }
        } catch { $e.Add("${w}: $($_.Exception.Message)") }
        $items = @(Get-STItemSet $Catalog (Get-P $app 'rootItems')) + @(Get-STItemSet $Catalog (Get-P $app 'profileItems'))
        if ($items.Count -eq 0) { $e.Add("${w}: no sensitive items") }
        if ((Get-P $app 'layout') -eq 'chromium') {
            if (-not (Get-P $app 'profileDirs') -or -not (Get-P $app 'profileMarker')) { $e.Add("${w}: chromium layout needs profileDirs and profileMarker") }
        }
    }
    foreach ($group in 'systemReaders', 'thirdPartyReaders') {
        foreach ($r in @(Get-P $Catalog $group @())) {
            $w = "$group '$(Get-P $r 'id')'"
            if (-not (Get-P $r 'id') -or -not (Get-P $r 'name')) { $e.Add("${w}: needs id and name") }
            if (@(Get-P $r 'signers' @()).Count -eq 0) { $e.Add("${w}: needs signers") }
            foreach ($x in @(Get-P $r 'executables' @())) { & $checkPattern "${w} executable" $x $false }
            foreach ($x in @(Get-P $r 'folders' @())) { & $checkPattern "${w} folder" $x $false }
            if ($group -eq 'thirdPartyReaders') {
                if (@('antivirus', 'backup', 'sync') -notcontains (Get-P $r 'kind')) { $e.Add("${w}: kind must be antivirus|backup|sync") }
                try { [void][regex]::new((Get-P $r 'detect' '')) } catch { $e.Add("${w}: bad detect regex") }
            }
        }
    }
    return , $e.ToArray()
}

# ------------------------------------------------------------------ tokens and wildcards
function Expand-STTokens {
    <# Replaces {Token}s. Returns $null if any token has no value in $Tokens. #>
    param([string]$Pattern, [hashtable]$Tokens)
    $missing = $false
    $out = [regex]::Replace($Pattern, '\{([A-Za-z0-9]+)\}', {
        param($m)
        $v = $Tokens[$m.Groups[1].Value]
        if ([string]::IsNullOrEmpty($v)) { return "<<missing:$($m.Groups[1].Value)>>" }
        return ([string]$v).TrimEnd('\')
    })
    if ($out -match '<<missing:') { return $null }
    return $out
}

function Resolve-STWildPath {
    <#
        Expands * and ? in any path segment. -Type File|Dir|Any filters the final element;
        -Regex further filters the final leaf name. Reparse points are never followed.
    #>
    param([Parameter(Mandatory)][string]$Path, [ValidateSet('Any', 'File', 'Dir')][string]$Type = 'Any', [string]$Regex)
    $results = New-Object System.Collections.Generic.List[string]
    $Path = $Path.TrimEnd('\')
    if ($Path -match '^(\\\\[^\\]+\\[^\\]+|[A-Za-z]:)(\\.*)?$') {
        $prefix = $Matches[1]; $rest = if ($Matches[2]) { $Matches[2].TrimStart('\') } else { '' }
    } else { return , $results.ToArray() }
    $segs = if ($rest) { $rest.Split('\') } else { @() }

    $test = {
        param([string]$p)
        $isDir = [IO.Directory]::Exists($p); $isFile = (-not $isDir) -and [IO.File]::Exists($p)
        switch ($Type) { 'File' { $isFile } 'Dir' { $isDir } default { $isDir -or $isFile } }
    }
    $walk = $null
    $walk = {
        param([string]$base, [int]$i)
        if ($i -ge $segs.Count) {
            if ((& $test $base) -and (-not $Regex -or ([IO.Path]::GetFileName($base) -match $Regex))) { $results.Add($base) }
            return
        }
        $seg = $segs[$i]; $last = ($i -eq $segs.Count - 1)
        if (-not (Test-STWildcard $seg)) {
            $next = $base + '\' + $seg
            if ($last -or [IO.Directory]::Exists($next)) { & $walk $next ($i + 1) }
            return
        }
        if (-not [IO.Directory]::Exists($base)) { return }
        $wp = New-Object Management.Automation.WildcardPattern($seg, [Management.Automation.WildcardOptions]::IgnoreCase)
        try {
            $di = New-Object IO.DirectoryInfo($base + '\')
            $children = if ($last) { $di.EnumerateFileSystemInfos() } else { $di.EnumerateDirectories() }
            foreach ($c in $children) {
                if (-not $wp.IsMatch($c.Name)) { continue }
                if ($c.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                & $walk $c.FullName ($i + 1)
            }
        } catch [UnauthorizedAccessException] { } catch [IO.IOException] { }
    }
    & $walk $prefix 0
    return , $results.ToArray()
}

# ------------------------------------------------------------------ profiles
function Get-STChromiumProfiles {
    param([string]$Root, $App)
    $found = New-Object System.Collections.Generic.List[string]
    foreach ($pd in @($App.profileDirs)) {
        $cands = if ($pd -eq '.') { @($Root) } else { Resolve-STWildPath -Path (Join-Path $Root $pd) -Type Dir }
        foreach ($c in $cands) {
            if ([IO.File]::Exists((Join-Path $c $App.profileMarker)) -and -not ($found -contains $c)) { $found.Add($c) }
        }
    }
    return , $found.ToArray()
}

function Get-STGeckoProfiles {
    <#
        Parses profiles.ini (untrusted, user-writable). Relative paths must stay inside the root;
        absolute paths are accepted only inside $AllowedBase (the user's profile folder).
    #>
    param([string]$Root, [string]$AllowedBase, [System.Collections.Generic.List[string]]$Warnings)
    $found = New-Object System.Collections.Generic.List[string]
    $ini = Join-Path $Root 'profiles.ini'
    if (-not [IO.File]::Exists($ini)) { return , $found.ToArray() }
    $sections = @(); $cur = $null
    foreach ($line in [IO.File]::ReadAllLines($ini)) {
        $l = $line.Trim()
        if ($l -match '^\[(.+)\]$') { $cur = @{ '[section]' = $Matches[1] }; $sections += $cur; continue }
        if ($cur -and $l -match '^([^=]+)=(.*)$') { $cur[$Matches[1].Trim()] = $Matches[2].Trim() }
    }
    foreach ($s in $sections) {
        if ($s['[section]'] -notmatch '^Profile' -or -not $s.ContainsKey('Path')) { continue }
        $p = $s['Path'] -replace '/', '\'
        $rel = -not ($s.ContainsKey('IsRelative') -and $s['IsRelative'] -eq '0')
        if ($rel) {
            if ($p -match '(^|\\)\.\.(\\|$)' -or [IO.Path]::IsPathRooted($p)) { if ($null -ne $Warnings) { $Warnings.Add("profiles.ini: ignored suspicious relative path '$p'") }; continue }
            $full = Join-Path $Root $p
        } else {
            $full = $p
            if (-not ($AllowedBase -and (Test-STPathUnder $full $AllowedBase))) {
                if ($null -ne $Warnings) { $Warnings.Add("profiles.ini: ignored profile outside the user's folder: $p") }; continue
            }
        }
        $full = Get-STFullPath $full
        if ([IO.Directory]::Exists($full) -and -not ($found -contains $full)) { $found.Add($full) }
    }
    return , $found.ToArray()
}

# ------------------------------------------------------------------ items -> arm targets
function Resolve-STItems {
    <# Resolves catalog items against a base folder (app root or profile). #>
    param([string]$Base, [object[]]$Items, $Catalog, [string]$Scope)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($it in $Items) {
        $variants = @()
        if ($it.path -match '\{Wallet\}') {
            foreach ($w in @(Get-P $Catalog 'walletExtensions' @())) {
                $variants += [pscustomobject]@{ Rel = ($it.path -replace '\{Wallet\}', $w.id); Label = "$($it.path -replace '\{Wallet\}', $w.name)" }
            }
        } else { $variants += [pscustomobject]@{ Rel = $it.path; Label = [string](Get-P $it 'label' $it.path) } }

        foreach ($v in $variants) {
            $full = if ($v.Rel -eq '.') { $Base } else { Join-Path $Base $v.Rel }
            $type = $it.type
            $kind = if ($type -eq 'file') { 'File' } else { 'Dir' }
            $rx = Get-P $it 'regex'
            if (Test-STWildcard $v.Rel) {
                $hits = Resolve-STWildPath -Path $full -Type $kind -Regex $rx
                foreach ($h in $hits) {
                    $out.Add([pscustomobject]@{ Scope = $Scope; Item = $v.Label; Path = $h; Pattern = $full; Type = $type
                        Save = (Get-P $it 'save'); Inherit = (Get-P $it 'inherit'); Exists = $true })
                }
                if ($hits.Count -eq 0) {
                    $out.Add([pscustomobject]@{ Scope = $Scope; Item = $v.Label; Path = $full; Pattern = $full; Type = $type
                        Save = (Get-P $it 'save'); Inherit = (Get-P $it 'inherit'); Exists = $false })
                }
            } else {
                $exists = if ($type -eq 'file') { [IO.File]::Exists($full) } else { [IO.Directory]::Exists($full) }
                $out.Add([pscustomobject]@{ Scope = $Scope; Item = $v.Label; Path = (Get-STFullPath $full); Pattern = $null; Type = $type
                    Save = (Get-P $it 'save'); Inherit = (Get-P $it 'inherit'); Exists = $exists })
            }
        }
    }
    return , $out.ToArray()
}

function ConvertTo-STArmTargets {
    <#
        Turns resolved items into SACL targets:
          inPlace file (exists)   -> the file itself, no inheritance
          replaced file           -> parent folder, inherit=files, match=[leaf name or pattern]
          dir, inherit=files      -> folder, direct child files only
          dir, inherit=all        -> folder, files in the whole subtree
        Targets on the same path are merged (all > files > none; match lists unioned, null = any file).
    #>
    param([object[]]$Resolved, [System.Collections.Generic.List[string]]$Warnings)
    $rank = @{ none = 0; files = 1; all = 2 }
    $map = [ordered]@{}
    $add = {
        param([string]$Path, [string]$Kind, [string]$Inherit, $Match, [string]$Item)
        $k = $Path.ToLowerInvariant()
        if ($map.Contains($k)) {
            $t = $map[$k]
            if ($rank[$Inherit] -gt $rank[$t.inherit]) { $t.inherit = $Inherit }
            if ($null -eq $Match -or $null -eq $t.match) { $t.match = $null }
            else { foreach ($m in $Match) { if ($t.match -notcontains $m) { $t.match += $m } } }
            if ($t.items -notcontains $Item) { $t.items += $Item }
        } else {
            $map[$k] = [pscustomobject]@{ path = $Path; kind = $Kind; inherit = $Inherit; match = $Match; items = @($Item) }
        }
    }
    foreach ($r in $Resolved) {
        if ($r.Type -eq 'file') {
            if ($r.Save -eq 'replaced') {
                $src = if ($r.Pattern -and -not $r.Exists) { $r.Pattern } else { $r.Path }
                $dir = [IO.Path]::GetDirectoryName($src)
                if (Test-STWildcard $dir) { continue }
                if (-not [IO.Directory]::Exists($dir)) { continue }
                $leaf = if ($r.Pattern) { [IO.Path]::GetFileName($r.Pattern) } else { [IO.Path]::GetFileName($r.Path) }
                & $add (Get-STFullPath $dir) 'dir' 'files' @($leaf) $r.Item
            } elseif ($r.Exists) {
                & $add $r.Path 'file' 'none' $null $r.Item
            }
        } elseif ($r.Exists) {
            & $add $r.Path 'dir' $r.Inherit $null $r.Item
        }
    }
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($t in $map.Values) {
        if (Test-STReparseChain $t.path) {
            if ($null -ne $Warnings) { $Warnings.Add("skipped target behind a junction/symlink: $($t.path)") }
            continue
        }
        $list.Add($t)
    }
    return , $list.ToArray()
}

# ------------------------------------------------------------------ registry hints
function Get-STUninstallFromKey {
    param([Microsoft.Win32.RegistryKey]$Key, [string]$Scope)
    $out = @()
    if (-not $Key) { return $out }
    foreach ($n in $Key.GetSubKeyNames()) {
        $k = $Key.OpenSubKey($n); if (-not $k) { continue }
        try {
            $dn = $k.GetValue('DisplayName')
            if (-not $dn) { continue }
            $out += [pscustomobject]@{ DisplayName = [string]$dn; InstallLocation = [string]$k.GetValue('InstallLocation')
                                       DisplayIcon = [string]$k.GetValue('DisplayIcon'); Scope = $Scope }
        } finally { $k.Close() }
    }
    return $out
}

function Get-STMachineHints {
    <# HKLM uninstall entries, App Paths and registryRoots values (both registry views). #>
    param($Catalog)
    $h = @{ Uninstall = @(); AppPaths = @{}; RegRoots = @{} }
    foreach ($view in [Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32) {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
        try {
            $u = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
            $h.Uninstall += Get-STUninstallFromKey $u 'machine'; if ($u) { $u.Close() }
            foreach ($app in @($Catalog.apps)) {
                foreach ($exe in @(Get-P $app 'appPaths' @())) {
                    $k = $base.OpenSubKey("SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$exe")
                    if ($k) { $v = [string]$k.GetValue(''); $k.Close(); if ($v) { $h.AppPaths["$($app.id)|$v"] = $v.Trim('"') } }
                }
                foreach ($rr in @(Get-P $app 'registryRoots' @())) {
                    if ($rr.hive -ne 'HKLM') { continue }
                    $k = $base.OpenSubKey($rr.key)
                    if ($k) { $v = [string]$k.GetValue($rr.value); $k.Close(); if ($v) { $h.RegRoots["$($app.id)|$v"] = $v } }
                }
            }
        } finally { $base.Close() }
    }
    return $h
}

function Get-STUserHints {
    <# The same hints from one user's hive (loaded temporarily if needed). #>
    param($Catalog, $User)
    $r = Invoke-STWithUserHive -User $User -Action {
        param($hive)
        $h = @{ Uninstall = @(); AppPaths = @{}; RegRoots = @{} }
        $hk = [Microsoft.Win32.Registry]::Users
        $u = $hk.OpenSubKey("$hive\Software\Microsoft\Windows\CurrentVersion\Uninstall")
        $h.Uninstall += Get-STUninstallFromKey $u $User.Sid; if ($u) { $u.Close() }
        foreach ($app in @($Catalog.apps)) {
            foreach ($exe in @(Get-P $app 'appPaths' @())) {
                $k = $hk.OpenSubKey("$hive\Software\Microsoft\Windows\CurrentVersion\App Paths\$exe")
                if ($k) { $v = [string]$k.GetValue(''); $k.Close(); if ($v) { $h.AppPaths["$($app.id)|$v"] = $v.Trim('"') } }
            }
            foreach ($rr in @(Get-P $app 'registryRoots' @())) {
                if ($rr.hive -ne 'HKCU') { continue }
                $k = $hk.OpenSubKey("$hive\$($rr.key)")
                if ($k) { $v = [string]$k.GetValue($rr.value); $k.Close(); if ($v) { $h.RegRoots["$($app.id)|$v"] = ($v -replace '/', '\') } }
            }
        }
        $h
    }
    if (-not $r) { return @{ Uninstall = @(); AppPaths = @{}; RegRoots = @{}; Unavailable = $true } }
    return $r
}

function Get-STPackageDirs {
    <# Install folders of an MSIX package family (all users when elevated). #>
    param([string]$Name)
    try {
        $pk = if (Test-STAdmin) { Get-AppxPackage -AllUsers -Name $Name -ErrorAction Stop } else { Get-AppxPackage -Name $Name -ErrorAction Stop }
        return @($pk | Where-Object { $_.InstallLocation } | ForEach-Object { $_.InstallLocation } | Select-Object -Unique)
    } catch { return @() }
}

function Get-STDirFromCommand([string]$Value) {
    # "C:\x\app.exe",0  /  C:\x\app.exe  ->  C:\x
    if (-not $Value) { return $null }
    $v = $Value.Trim()
    if ($v.StartsWith('"')) { $v = $v.Substring(1); $q = $v.IndexOf('"'); if ($q -ge 0) { $v = $v.Substring(0, $q) } }
    else { $v = ($v -split ',')[0] }
    if (-not [IO.Path]::IsPathRooted($v)) { return $null }
    if ($v -match '\.exe$') { return [IO.Path]::GetDirectoryName($v) }
    return $v.TrimEnd('\')
}

# ------------------------------------------------------------------ bounded search
function Find-STMarkerRoots {
    <#
        Breadth-first search for folders that contain one of the marker paths. Bounded by
        depth per search root and a shared deadline; never follows reparse points.
        Returns hashtable marker -> list of root folders.
    #>
    param([object[]]$SearchRoots, [string[]]$Markers, [datetime]$Deadline)
    $hits = @{}; foreach ($m in $Markers) { $hits[$m] = New-Object System.Collections.Generic.List[string] }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $timedOut = $false
    foreach ($sr in $SearchRoots) {
        if (-not [IO.Directory]::Exists($sr.Path)) { continue }
        $q = New-Object 'System.Collections.Generic.Queue[object]'
        $q.Enqueue(@($sr.Path, 0))
        while ($q.Count -gt 0) {
            if ([datetime]::UtcNow -gt $Deadline) { $timedOut = $true; break }
            $cur = $q.Dequeue(); $dir = $cur[0]; $depth = $cur[1]
            if (-not $seen.Add($dir)) { continue }
            $matched = $false
            foreach ($m in $Markers) {
                $mp = Join-Path $dir $m
                if ([IO.File]::Exists($mp) -or [IO.Directory]::Exists($mp)) { $hits[$m].Add($dir); $matched = $true }
            }
            if ($matched -or $depth -ge $sr.Depth) { continue }
            try {
                foreach ($c in (New-Object IO.DirectoryInfo($dir + '\')).EnumerateDirectories()) {
                    if ($c.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                    if ($script:SearchSkip -contains $c.Name) { continue }
                    $q.Enqueue(@($c.FullName, ($depth + 1)))
                }
            } catch { }
        }
        if ($timedOut) { break }
    }
    return [pscustomobject]@{ Hits = $hits; TimedOut = $timedOut }
}

# ------------------------------------------------------------------ signatures
function ConvertTo-STSigRecord {
    param($Result)
    [pscustomobject]@{
        status = [string]$Result.Status; kind = [string]$Result.Kind; signer = $Result.SignerName
        subject = $Result.SignerSubject; thumbprint = $Result.Thumbprint; code = $Result.Message; ms = $Result.ElapsedMs
    }
}

function Get-STSignature {
    <#
        Signature of a file through the cache keyed by (path, LastWriteTimeUtc, Length, FileStamp). The stamp
        (file ID + last change number, D53) is what a user who swaps the file cannot restore.
        $Cache: hashtable lowercased path -> entry. $Verifier: scriptblock(path) -> SigResult-like object.
    #>
    param([string]$Path, [hashtable]$Cache, [scriptblock]$Verifier)
    $fi = New-Object IO.FileInfo $Path
    if (-not $fi.Exists) { return $null }
    $key = $fi.FullName.ToLowerInvariant()
    $ticks = $fi.LastWriteTimeUtc.Ticks; $len = $fi.Length
    $stamp = if ('SpyCut.Core.FileStamp' -as [type]) { [SpyCut.Core.FileStamp]::Get($fi.FullName) } else { $null }
    if ($Cache.ContainsKey($key)) {
        $c = $Cache[$key]
        if ([int64]$c.lastWriteTicks -eq $ticks -and [int64]$c.length -eq $len -and [string](Get-P $c 'stamp' '') -eq [string]$stamp) { return $c }
    }
    $rec = ConvertTo-STSigRecord (& $Verifier $fi.FullName)
    $entry = [pscustomobject]@{
        path = $fi.FullName; lastWriteTicks = $ticks; length = $len; status = $rec.status; kind = $rec.kind
        signer = $rec.signer; subject = $rec.subject; thumbprint = $rec.thumbprint; code = $rec.code
        verifiedUtc = [datetime]::UtcNow.ToString('o'); ms = $rec.ms; stamp = $stamp
    }
    $Cache[$key] = $entry
    return $entry
}

function Get-STTrust {
    <#
        Decides how a legitimate executable is trusted:
          signature          valid signature by an expected signer
          path               unsigned, but only admins can modify it (Program Files, WindowsApps), and the
                             catalog lists no signer for the app (D46: with a signer, unsigned is untrusted)
          unexpected-signer  valid signature, signer not in the catalog list   (not trusted)
          untrusted          unsigned/invalid in a user-writable place          (not trusted)
    #>
    param($Sig, [string[]]$Signers, [bool]$UserWritable)
    if ($Sig.status -eq 'Valid') {
        foreach ($s in $Signers) { if ($Sig.signer -and $Sig.signer -ieq $s) { return 'signature' } }
        return 'unexpected-signer'
    }
    if ($Sig.status -eq 'NotSigned' -and -not $UserWritable -and @($Signers | Where-Object { $_ }).Count -eq 0) { return 'path' }
    return 'untrusted'
}

function Resolve-STExecutables {
    param([string[]]$Patterns, [string[]]$Signers, [hashtable]$SigCache, [scriptblock]$Verifier, [scriptblock]$WritableTest)
    $found = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($p in $Patterns) {
        foreach ($f in (Resolve-STWildPath -Path $p -Type File)) {
            if ($f -notmatch '\.exe$') { continue }
            $k = $f.ToLowerInvariant(); if ($seen.ContainsKey($k)) { continue }; $seen[$k] = 1
            $rec = [ordered]@{ path = $f; status = 'skipped'; signer = $null; trust = 'unknown'; userWritable = $null }
            if ($Verifier) {
                $sig = Get-STSignature -Path $f -Cache $SigCache -Verifier $Verifier
                $uw = [bool](& $WritableTest $f)
                # The watcher needs this for path-only trust of unsigned binaries.
                $sig | Add-Member -NotePropertyName userWritable -NotePropertyValue $uw -Force
                $rec.status = $sig.status; $rec.signer = $sig.signer; $rec.userWritable = $uw
                $rec.trust = Get-STTrust -Sig $sig -Signers $Signers -UserWritable $uw
            }
            $found.Add([pscustomobject]$rec)
        }
    }
    return , $found.ToArray()
}

# ------------------------------------------------------------------ main
function New-STTokens {
    param([System.Collections.IDictionary]$Machine, $Folders)
    $t = @{}
    foreach ($k in $script:MachineTokens) { $t[$k] = $Machine[$k] }
    if ($Folders) { foreach ($k in $script:UserTokens) { $t[$k] = (Get-P $Folders $k) } }
    return $t
}

function Invoke-STDiscovery {
    <#
    .SYNOPSIS
        Runs discovery for every user and app in the catalog.
    .PARAMETER Users
        Objects with .User (Sid, Account, ProfilePath) and .Folders (Get-STUserFolders output).
    .PARAMETER Hints
        Optional @{ Machine = <Get-STMachineHints>; Users = @{ sid = <Get-STUserHints> }; Packages = @{ name = dirs } }.
        Omitted -> read from this machine.
    .PARAMETER Verifier
        scriptblock(path) -> object with Status, Kind, SignerName, SignerSubject, Thumbprint, Message, ElapsedMs.
        $null -> signatures are not checked (executables are only listed).
    #>
    param(
        [Parameter(Mandatory)]$Catalog,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Machine,
        [Parameter(Mandatory)][object[]]$Users,
        $Hints,
        [hashtable]$SigCache = @{},
        [scriptblock]$Verifier,
        [scriptblock]$WritableTest = { param($p) Test-STUserWritable -Path $p },
        [int]$SearchBudgetSec = 20,
        [switch]$NoSearch,
        [object[]]$ExtraSearchRoots = @()
    )
    $started = [datetime]::UtcNow
    $warnings = New-Object System.Collections.Generic.List[string]
    if (-not $Hints) {
        $Hints = @{ Machine = (Get-STMachineHints $Catalog); Users = @{}; Packages = @{} }
        foreach ($u in $Users) {
            $Hints.Users[$u.User.Sid] = Get-STUserHints -Catalog $Catalog -User $u.User
            if ($Hints.Users[$u.User.Sid].ContainsKey('Unavailable')) {
                $warnings.Add("registry of user $($u.User.Account) not readable (not logged on and not elevated): registry hints skipped")
            }
        }
        foreach ($app in @($Catalog.apps)) {
            $pn = Get-P $app 'package'
            if ($pn -and -not $Hints.Packages.ContainsKey($pn)) { $Hints.Packages[$pn] = @(Get-STPackageDirs $pn) }
        }
    }
    foreach ($k in 'Users', 'Packages') { if (-not $Hints.ContainsKey($k)) { $Hints[$k] = @{} } }
    $claimed = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $apps = New-Object System.Collections.Generic.List[object]

    # --- search for portable installs (one traversal per user + one for machine folders)
    $searchApps = @($Catalog.apps | Where-Object { Get-P $_ 'search' })
    $markers = @($searchApps | ForEach-Object { $_.search.marker } | Select-Object -Unique)
    $searchHits = @{}       # key 'sid|marker' or 'machine|marker' -> roots
    $searchTimedOut = $false
    if (-not $NoSearch -and $markers.Count -gt 0) {
        $deadline = [datetime]::UtcNow.AddSeconds($SearchBudgetSec)
        $sets = @()
        foreach ($u in $Users) {
            $f = $u.Folders
            $sets += , @($u.User.Sid, @(
                @{ Path = $f.Desktop; Depth = 3 }, @{ Path = $f.Downloads; Depth = 3 }, @{ Path = $f.Documents; Depth = 3 },
                @{ Path = $f.AppData; Depth = 2 }, @{ Path = $f.LocalAppData; Depth = 2 }, @{ Path = $f.UserProfile; Depth = 2 }))
        }
        $mroots = @(@{ Path = $Machine.ProgramFiles; Depth = 2 }, @{ Path = $Machine.ProgramFilesX86; Depth = 2 })
        if ($Machine.Contains('SystemDrive') -and $Machine.SystemDrive) { $mroots += @{ Path = ($Machine.SystemDrive + '\'); Depth = 1 } }
        foreach ($d in @($ExtraSearchRoots)) { $mroots += $d }
        $sets += , @('machine', $mroots)
        foreach ($s in $sets) {
            $r = Find-STMarkerRoots -SearchRoots $s[1] -Markers $markers -Deadline $deadline
            foreach ($m in $markers) { $searchHits["$($s[0])|$m"] = $r.Hits[$m] }
            if ($r.TimedOut) { $searchTimedOut = $true }
        }
        if ($searchTimedOut) { $warnings.Add("portable-app search stopped after its $SearchBudgetSec s budget; some portable installs may be missed") }
    }

    # Apps with fixed roots first, so a search hit never re-claims a root an installer entry already owns.
    $ordered = @($Catalog.apps | Where-Object { -not (Get-P $_ 'search') }) + $searchApps
    foreach ($app in $ordered) {
        $contexts = if ($app.scope -eq 'machine') { , @($null) } else { $Users }
        foreach ($u in $contexts) {
            $sid = if ($u) { $u.User.Sid } else { $null }
            $tokens = New-STTokens -Machine $Machine -Folders $(if ($u) { $u.Folders } else { $null })
            $aw = New-Object System.Collections.Generic.List[string]
            $rec = [ordered]@{
                id = $app.id; name = $app.name; category = $app.category; scope = $app.scope
                user = $sid; account = $(if ($u) { $u.User.Account } else { $null })
                status = 'not_installed'; reason = $null; roots = @(); profiles = @(); items = @(); targets = @()
                executables = [ordered]@{ patterns = @(); found = @() }; readers = @()
                signers = @($app.signers); browserImages = @(Get-P $app 'browserImages' @())
                verified = [bool](Get-P $app 'verified' $true); warnings = $aw
            }
            try {
                # ---- candidate roots
                $cands = New-Object System.Collections.Generic.List[string]
                $checked = New-Object System.Collections.Generic.List[string]
                foreach ($r in @($app.roots)) {
                    $x = Expand-STTokens $r $tokens
                    if (-not $x) { continue }
                    $checked.Add($x)
                    foreach ($d in (Resolve-STWildPath -Path $x -Type Dir)) { $cands.Add($d) }
                }
                $hintSets = @($Hints.Machine)
                if ($sid -and $Hints.Users.ContainsKey($sid)) { $hintSets += $Hints.Users[$sid] }
                if ($app.scope -eq 'machine') { foreach ($k in $Hints.Users.Keys) { $hintSets += $Hints.Users[$k] } }
                foreach ($hs in $hintSets) {
                    if (-not $hs) { continue }
                    foreach ($k in @($hs.RegRoots.Keys)) {
                        # Checked before the first look at it: asking whether \\server\share exists already signs in there.
                        if ($k.StartsWith("$($app.id)|") -and (Test-STLocalPath $hs.RegRoots[$k]) -and [IO.Directory]::Exists($hs.RegRoots[$k])) { $cands.Add((Get-STFullPath $hs.RegRoots[$k])) }
                    }
                }
                $s = Get-P $app 'search'
                if ($s) {
                    $keys = if ($sid) { @("$sid|$($s.marker)", "machine|$($s.marker)") } else { @("machine|$($s.marker)") }
                    foreach ($k in $keys) { if ($searchHits.ContainsKey($k)) { foreach ($d in $searchHits[$k]) { $cands.Add($d) } } }
                    # A hit in a machine folder is claimed by the first user that sees it (see `$claimed`), so it is armed once.
                }

                $roots = New-Object System.Collections.Generic.List[string]
                foreach ($c in ($cands | Select-Object -Unique)) {
                    $ok = $false
                    foreach ($m in @($app.rootMarkers)) {
                        $mp = Join-Path $c $m
                        if ((Test-STWildcard $m)) { if ((Resolve-STWildPath -Path $mp).Count -gt 0) { $ok = $true } }
                        elseif ([IO.File]::Exists($mp) -or [IO.Directory]::Exists($mp)) { $ok = $true }
                    }
                    if (-not $ok) { continue }
                    if ($claimed.Contains($c)) { continue }
                    if (Test-STReparseChain $c) { $aw.Add("root behind a junction/symlink ignored: $c"); continue }
                    $roots.Add($c)
                }
                if ($roots.Count -eq 0) {
                    $rec.reason = if ($checked.Count -gt 0) { "no data folder with a marker file at: $($checked -join '; ')" }
                                  elseif ($s) { if ($NoSearch) { 'search disabled' } else { 'not found by the bounded search' } }
                                  else { 'no candidate folder' }
                    $apps.Add([pscustomobject]$rec); continue
                }
                foreach ($r in $roots) { [void]$claimed.Add($r) }
                $rec.roots = $roots.ToArray()

                # ---- items and targets
                $resolved = @()
                foreach ($root in $roots) {
                    $resolved += Resolve-STItems -Base $root -Items (Get-STItemSet $Catalog (Get-P $app 'rootItems')) -Catalog $Catalog -Scope $root
                    $profiles = @()
                    switch ($app.layout) {
                        'chromium' { $profiles = Get-STChromiumProfiles -Root $root -App $app }
                        'gecko'    { $profiles = Get-STGeckoProfiles -Root $root -AllowedBase $(if ($u) { $u.Folders.UserProfile } else { $null }) -Warnings $aw }
                    }
                    $rec.profiles += $profiles
                    $pitems = @(Get-STItemSet $Catalog (Get-P $app 'profileItems')) + @(Get-P $app 'extraProfileItems' @())
                    foreach ($p in $profiles) { $resolved += Resolve-STItems -Base $p -Items $pitems -Catalog $Catalog -Scope $p }
                    if ($app.layout -ne 'files' -and $profiles.Count -eq 0) { $aw.Add("no profile found under $root") }
                }
                $rec.items = @($resolved | ForEach-Object {
                    [pscustomobject]@{ item = $_.Item; path = $_.Path; type = $_.Type; save = $_.Save; inherit = $_.Inherit; exists = $_.Exists } })
                $rec.targets = ConvertTo-STArmTargets -Resolved $resolved -Warnings $aw
                if ($rec.targets.Count -eq 0) { $rec.status = 'error'; $rec.reason = 'installed, but none of its sensitive files exist yet' }
                else { $rec.status = 'ready' }

                # ---- legitimate executables
                $pats = New-Object System.Collections.Generic.List[string]
                foreach ($root in $roots) {
                    $t2 = $tokens.Clone(); $t2['Root'] = $root
                    foreach ($x in @($app.executables)) { $e = Expand-STTokens $x $t2; if ($e -and -not ($pats -contains $e)) { $pats.Add($e) } }
                }
                $dirs = @()
                # Hints from a user's hive (HKCU App Paths / Uninstall) are writable by that user, so they must not
                # widen the whitelist: they count only for apps the catalog knows to install per user, and only
                # for folders inside that user's profile (user-writable, so trust there is by signature only).
                $perUserApp = @(@($app.executables) | Where-Object { $_ -match '\{(LocalAppData|AppData|UserProfile)\}' }).Count -gt 0
                $profileDir = if ($u) { $u.Folders.UserProfile } else { $null }
                foreach ($hs in $hintSets) {
                    if (-not $hs) { continue }
                    $fromUser = -not [object]::ReferenceEquals($hs, $Hints.Machine)
                    if ($fromUser -and (-not $perUserApp -or -not $profileDir)) { continue }
                    $hd = @()
                    foreach ($k in @($hs.AppPaths.Keys)) { if ($k.StartsWith("$($app.id)|")) { $hd += Get-STDirFromCommand $hs.AppPaths[$k] } }
                    $un = Get-P $app 'uninstall'
                    if ($un) {
                        foreach ($en in @($hs.Uninstall)) {
                            if ($en.DisplayName -notmatch $un) { continue }
                            if ($en.Scope -ne 'machine' -and $sid -and $en.Scope -ne $sid) { continue }
                            $hd += Get-STDirFromCommand $en.InstallLocation
                            $hd += Get-STDirFromCommand $en.DisplayIcon
                        }
                    }
                    if ($fromUser) {
                        foreach ($x in @($hd | Where-Object { $_ -and -not (Test-STPathUnder $_ $profileDir) })) { $aw.Add("ignored an install folder from the user's registry outside the profile: $x") }
                        $hd = @($hd | Where-Object { $_ -and (Test-STPathUnder $_ $profileDir) })
                    }
                    $dirs += $hd
                }
                $pn = Get-P $app 'package'
                if ($pn -and $Hints.Packages.ContainsKey($pn)) { $dirs += @($Hints.Packages[$pn]) }
                foreach ($d in ($dirs | Where-Object { $_ } | Select-Object -Unique)) {
                    foreach ($e in @("$d\*.exe", "$d\*\*.exe")) { if (-not ($pats -contains $e)) { $pats.Add($e) } }
                }
                $rec.executables.patterns = $pats.ToArray()
                $rec.executables.found = Resolve-STExecutables -Patterns $pats -Signers @($app.signers) -SigCache $SigCache -Verifier $Verifier -WritableTest $WritableTest
                $found = @($rec.executables.found)
                if ($found.Count -eq 0) {
                    # Its data is protected all the same: a browser that was uninstalled leaves its passwords behind.
                    $aw.Add("its program was not found in the usual folders. The data is protected all the same. " + $(if (@($app.signers).Count -gt 0) {
                        "In a folder that only administrators can change, SpyCut recognises the program by its name and its publisher ($(@($app.signers) -join ', ')); in any other folder" } else { 'In another folder' }) +
                        " Armed mode would stop it when it reads its own data")
                } elseif ($Verifier) {
                    $trusted = @($found | Where-Object { $_.trust -eq 'signature' -or $_.trust -eq 'path' })
                    $odd = @($found | Where-Object { $_.trust -eq 'unexpected-signer' } | ForEach-Object { $_.signer } | Select-Object -Unique)
                    if ($odd.Count -gt 0) { $aw.Add("signed by an unexpected publisher: $($odd -join ', ') (not trusted; add to the catalog if genuine)") }
                    if ($trusted.Count -eq 0) {
                        $rec.status = 'unverifiable'
                        $rec.reason = "none of its executables can be verified (unsigned or unexpected signer in a user-writable folder); arming it would alert on the app itself"
                    }
                }

                # ---- a legitimate program that nobody can tell from a stealer: unsigned, in a folder the user can change
                foreach ($x in @(Get-P $app 'unverifiableAt' @())) {
                    $e = Expand-STTokens $x $tokens
                    $hit = if ($e) { @(Resolve-STWildPath -Path $e -Type File) | Select-Object -First 1 } else { $null }
                    if (-not $hit) { continue }
                    $rec.status = 'unverifiable'
                    $rec.reason = "$hit is unsigned and in a folder the user can change, so it cannot be told from a stealer; arming would stop it. Install that program for all users (Program Files), remove this copy and run rediscover.ps1"
                    break
                }

                # ---- app-scoped readers: another vendor's tool that reads this app's data by design
                # (e.g. a GPU tool scanning Steam's config for the game library). Trusted for this app only.
                $rds = @()
                foreach ($ar in @(Get-P $app 'readers' @())) {
                    $rp = New-Object System.Collections.Generic.List[string]
                    foreach ($x in @($ar.executables)) { $e = Expand-STTokens $x $tokens; if ($e -and -not ($rp -contains $e)) { $rp.Add($e) } }
                    $rds += [pscustomobject]@{
                        id = $ar.id; name = $ar.name; signers = @($ar.signers); patterns = $rp.ToArray()
                        found = (Resolve-STExecutables -Patterns $rp -Signers @($ar.signers) -SigCache $SigCache -Verifier $Verifier -WritableTest $WritableTest)
                    }
                }
                $rec.readers = $rds
            } catch {
                $rec.status = 'error'; $rec.reason = $_.Exception.Message
            }
            $rec.warnings = $aw.ToArray()
            $apps.Add([pscustomobject]$rec)
        }
    }

    # --- readers (Defender, Search, OneDrive, detected AV/backup/sync)
    $readers = New-Object System.Collections.Generic.List[object]
    $allUninstall = @($Hints.Machine.Uninstall) + @($Hints.Users.Values | ForEach-Object { $_.Uninstall })
    $ctx = @($Users); if ($ctx.Count -eq 0) { $ctx = , $null }
    foreach ($grp in @(@{ Name = 'systemReaders'; Source = 'system' }, @{ Name = 'thirdPartyReaders'; Source = 'thirdParty' })) {
        foreach ($r in @(Get-P $Catalog $grp.Name @())) {
            $detected = $true
            if ($grp.Source -eq 'thirdParty') {
                $detected = Test-STReaderDetected -Reader $r -Uninstall $allUninstall
                if (-not $detected) { continue }
            }
            $pats = New-Object System.Collections.Generic.List[string]
            $dirs = New-Object System.Collections.Generic.List[string]
            foreach ($u in $ctx) {
                $tk = New-STTokens -Machine $Machine -Folders $(if ($u) { $u.Folders } else { $null })
                foreach ($x in @($r.executables)) { $e = Expand-STTokens $x $tk; if ($e -and -not ($pats -contains $e)) { $pats.Add($e) } }
                foreach ($x in @(Get-P $r 'folders' @())) { $e = Expand-STTokens $x $tk; if ($e -and -not ($dirs -contains $e)) { $dirs.Add($e) } }
            }
            $readers.Add([pscustomobject]@{
                # folders: the only places this reader may read ($null = everywhere)
                folders = $(if (Test-P $r 'folders') { , $dirs.ToArray() } else { $null })
                id = $r.id; name = $r.name; kind = (Get-P $r 'kind' 'system'); source = $grp.Source
                accepted = ($grp.Source -eq 'system'); signers = @($r.signers); patterns = $pats.ToArray()
                found = (Resolve-STExecutables -Patterns $pats -Signers @($r.signers) -SigCache $SigCache -Verifier $Verifier -WritableTest $WritableTest)
            })
        }
    }

    [pscustomobject][ordered]@{
        schemaVersion = 1
        generatedUtc  = $started.ToString('o')
        durationMs    = [int]([datetime]::UtcNow - $started).TotalMilliseconds
        users         = @($Users | ForEach-Object { [pscustomobject]@{ sid = $_.User.Sid; account = $_.User.Account; folders = $_.Folders } })
        apps          = $apps.ToArray()
        readers       = $readers.ToArray()
        warnings      = $warnings.ToArray()
    }
}

function Test-STReaderDetected {
    <# Is this antivirus / backup / sync tool of the catalog installed? By its entry under "Uninstall". #>
    param([Parameter(Mandatory)]$Reader, [object[]]$Uninstall = @())
    return [bool](@($Uninstall | Where-Object { $_ -and $_.DisplayName -match $Reader.detect }).Count)
}

function Get-STDetectedReaders {
    <# The third-party readers install would ask about, without a full discovery (the setup window needs them at once). #>
    param([Parameter(Mandatory)]$Catalog, [object[]]$Users = @())
    $un = @((Get-STMachineHints $Catalog).Uninstall)
    foreach ($u in @($Users)) { if ($u) { $h = Get-STUserHints -Catalog $Catalog -User $u.User; if ($h.ContainsKey('Uninstall')) { $un += @($h.Uninstall) } } }
    return @(@(Get-P $Catalog 'thirdPartyReaders' @()) | Where-Object { Test-STReaderDetected -Reader $_ -Uninstall $un } | ForEach-Object { [pscustomobject]@{ id = [string]$_.id; name = [string]$_.name; kind = [string](Get-P $_ 'kind' '') } })
}

function Get-STUserContexts {
    <# Every real user profile with its resolved folders (or only the caller with -CurrentUserOnly). #>
    param([switch]$CurrentUserOnly)
    $users = @(Get-STUserProfiles)
    if ($CurrentUserOnly) {
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $users = @($users | Where-Object { $_.Sid -eq $me })
    }
    $out = @()
    foreach ($u in $users) { $out += [pscustomobject]@{ User = $u; Folders = (Get-STUserFolders -User $u) } }
    return , $out
}

function Import-STSigCache {
    param([Parameter(Mandatory)][string]$Path)
    $h = @{}
    $j = Read-STJson $Path
    if ($j -and (Test-P $j 'entries') -and $j.entries) {
        foreach ($p in $j.entries.PSObject.Properties) { $h[$p.Name] = $p.Value }
    }
    return $h
}

function Export-STSigCache {
    param([Parameter(Mandatory)][hashtable]$Cache, [Parameter(Mandatory)][string]$Path)
    # Drop entries for files that no longer exist so the cache cannot grow without bound.
    $keep = @{}
    foreach ($k in $Cache.Keys) { if ([IO.File]::Exists($Cache[$k].path)) { $keep[$k] = $Cache[$k] } }
    Save-STJson -InputObject ([pscustomobject]@{ schemaVersion = 1; entries = $keep }) -Path $Path
}

function Get-STUnknownAntivirus {
    <# Antivirus products registered with Security Center that the catalog does not know. #>
    param($Catalog)
    try { $av = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop) } catch { return @() }
    $known = @(Get-P $Catalog 'thirdPartyReaders' @())
    $out = @()
    foreach ($a in $av) {
        $n = [string]$a.displayName
        if ($n -match 'Defender') { continue }
        if (@($known | Where-Object { $n -match $_.detect }).Count -eq 0) { $out += $n }
    }
    return $out
}

function Format-STDiscoverySummary {
    param([Parameter(Mandatory)]$Result)
    $sb = New-Object Text.StringBuilder
    $line = { param($s) [void]$sb.AppendLine($s) }
    & $line ''
    & $line ('{0,-36} {1,-22} {2,-13} {3,8} {4,8} {5,12}' -f 'App', 'User', 'Status', 'Profiles', 'Targets', 'Exe ok/found')
    & $line ('-' * 104)
    $present = @($Result.apps | Where-Object { $_.status -ne 'not_installed' })
    foreach ($a in $present) {
        $found = @($a.executables.found)
        $ok = @($found | Where-Object { $_.trust -eq 'signature' -or $_.trust -eq 'path' }).Count
        $acct = if ($a.account) { $a.account } elseif ($a.user) { $a.user } else { '(machine)' }
        if ($acct.Length -gt 22) { $acct = $acct.Substring($acct.Length - 22) }
        & $line ('{0,-36} {1,-22} {2,-13} {3,8} {4,8} {5,12}' -f $a.name, $acct, $a.status, @($a.profiles).Count, @($a.targets).Count, "$ok/$($found.Count)")
        if ($a.reason) { & $line "    reason: $($a.reason)" }
        foreach ($w in @($a.warnings)) { & $line "    note: $w" }
    }
    $missing = @($Result.apps | Where-Object { $_.status -eq 'not_installed' } | ForEach-Object { $_.name } | Select-Object -Unique)
    $missing = @($missing | Where-Object { $n = $_; -not ($present | Where-Object { $_.name -eq $n }) })
    & $line ''
    & $line ("Not installed: " + $(if ($missing.Count) { $missing -join ', ' } else { '(none)' }))
    & $line ''
    & $line 'Trusted readers:'
    foreach ($r in @($Result.readers)) {
        $found = @($r.found)
        $ok = @($found | Where-Object { $_.trust -eq 'signature' -or $_.trust -eq 'path' }).Count
        $state = if ($r.accepted) { 'whitelisted' } else { 'detected - needs your confirmation' }
        & $line ('  {0,-28} {1,-10} {2,-36} exe ok/found {3}/{4}' -f $r.name, $r.kind, $state, $ok, $found.Count)
    }
    $seen = @{}
    foreach ($a in @($Result.apps | Where-Object { $_.status -eq 'ready' })) {
        foreach ($r in @(Get-P $a 'readers' @())) {
            $found = @($r.found)
            if ($found.Count -eq 0 -or $seen.ContainsKey("$($a.id)|$($r.id)")) { continue }
            $seen["$($a.id)|$($r.id)"] = 1
            $ok = @($found | Where-Object { $_.trust -eq 'signature' -or $_.trust -eq 'path' }).Count
            & $line ('  {0,-28} {1,-10} {2,-36} exe ok/found {3}/{4}' -f $r.name, 'app', "may read $($a.name) only", $ok, $found.Count)
        }
    }
    foreach ($w in @($Result.warnings)) { & $line "Warning: $w" }
    & $line ("Discovery took {0:N1} s." -f ($Result.durationMs / 1000))
    return $sb.ToString()
}

Export-ModuleMember -Function Get-STCatalog, Test-STCatalog, Get-STItemSet, Expand-STTokens, Resolve-STWildPath,
    Get-STChromiumProfiles, Get-STGeckoProfiles, Resolve-STItems, ConvertTo-STArmTargets, Get-STMachineHints,
    Get-STUserHints, Test-STReaderDetected, Get-STDetectedReaders, Get-STPackageDirs, Get-STDirFromCommand, Find-STMarkerRoots, Get-STSignature, Get-STTrust,
    Resolve-STExecutables, Invoke-STDiscovery, Get-STUnknownAntivirus, Format-STDiscoverySummary,
    Get-STUserContexts, Import-STSigCache, Export-STSigCache
