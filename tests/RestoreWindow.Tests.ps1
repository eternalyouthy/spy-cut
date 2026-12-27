# The Restore window (D58), built from synthetic data and never shown. Clicks are raised as events; everything the
# window would do goes to a fake backend. Nothing here needs elevation, touches the firewall or writes to a real Desktop.
$repo = Split-Path -Parent $PSScriptRoot
foreach ($m in 'Common', 'Response', 'Restore', 'Learning', 'Setup', 'ReviewDialog', 'RestoreActions', 'RestoreWindow') { Import-Module (Join-Path $repo "src\$m.psm1") -Force -DisableNameChecking }
Import-STCore
$T0 = [datetime]::new(2026, 12, 1, 10, 0, 0, [DateTimeKind]::Utc)
$bad = "C:\Users\<user>\AppData\Local\Temp\a_b {Binding x} <Button>&amp;.exe"

function New-Alert([int]$N, [hashtable]$With = @{}) {
    $a = [ordered]@{ id = "SpyCut_ALERT_20261201-10000$N"; utc = $T0.AddHours(-$N).ToString('o'); severity = 'high'; mode = 'Armed'; kind = 'alert'; verdict = "verdict $N"; image = "C:\Users\<user>\AppData\Local\Temp\a$N.exe"
                     signature = 'NotSigned'; sha256 = 'AB' * 32; armed = $true; appIds = @('chrome'); targets = @('Google Chrome: Login Data'); quarantine = @(); txt = "C:\reports\$N.txt"; json = 'x'; error = $null }
    foreach ($k in $With.Keys) { $a[$k] = $With[$k] }
    return [pscustomobject]$a
}
function New-Data([hashtable]$With = @{}) {
    $d = @{ State = [pscustomobject]@{ x = 1 }; Alerts = @((New-Alert 0), (New-Alert 1)); Quarantine = @(); LockActive = $true; Recorded = $true; LockSince = $T0.ToString('o'); LockIds = @('SpyCut_ALERT_20261201-100001'); Mode = 'Armed'; Version = '1.2.3'; Learning = $null; Progress = $null }
    foreach ($k in $With.Keys) { $d[$k] = $With[$k] }
    return [pscustomobject]$d
}
$calls = New-Object Collections.Generic.List[string]
$sheets = New-Object Collections.Generic.List[object]
$ctx = @{ Data = $null; Args = $null; Answers = @(); Case = $null; Result = $null; Rows = @(); Link = $true; Session = $null; Record = $null }
function New-Case([hashtable]$Policy) {
    $p = @{ Allowed = $true; NeedsConfirmation = $true; Method = 'pin'; Reason = $null; Warning = 'careful' }; foreach ($k in $Policy.Keys) { $p[$k] = $Policy[$k] }
    return [pscustomobject]@{ Alert = $null; Quarantine = $null; Others = @(); Policy = [pscustomobject]$p; Signer = 'Contoso'; Sha256 = 'AB'; Apps = @('chrome'); Scope = 'the data of Chrome' }
}
function New-Ui($Data) {
    $calls.Clear(); $sheets.Clear(); $ctx.Data = $Data; $ctx.Answers = @()
    $be = @{
        Load = { param($a) $calls.Add('Load'); $ctx.Data }; Restore = { param($a) $calls.Add("Restore $($a.IncidentId)"); $ctx.Result }; Keep = { param($a) $calls.Add("Keep $($a.IncidentId)") }
        Case = { param($a) $calls.Add('Case'); $ctx.Case }; Trust = { param($a) $calls.Add('Trust'); $ctx.Result }; Days = { param($a) $calls.Add("Days $($a.Days)") }
        Rows = { param($a) $calls.Add('Rows'); $ctx.Rows }; Review = { param($a) $calls.Add("Review $($a.Arm) $(@($a.Trust) -join ',')"); $ctx.Result }
        Open = { param($a) $calls.Add("Open $($a.Alert.id)"); $true }; Theme = { param($a) $calls.Add("Theme $($a.Theme)") }; Link = { param($a) $calls.Add("Link $($a.Page)"); $ctx.Link }
    }
    $ui = New-STRestoreWindow -Emergency 'C:\x\emergency-restore.cmd' -Backend $be -Answer { param($s) $sheets.Add($s); if ($ctx.Answers.Count) { $r = $ctx.Answers[0]; $ctx.Answers = @($ctx.Answers | Select-Object -Skip 1); $r } else { 'no' } }
    Update-STWindowData $Data
    return $ui
}
function El($Ui, [string]$Name) { return $Ui.Window.FindName($Name) }
function Click($Ui, [string]$Name) { (El $Ui $Name).RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent))) }
function Texts($Root) { foreach ($c in [Windows.LogicalTreeHelper]::GetChildren($Root)) { if ($c -is [Windows.Controls.TextBlock]) { $c.Text } elseif ($c -is [Windows.Controls.TextBox]) { $c.Text }; if ($c -is [Windows.DependencyObject]) { Texts $c } } }

Describe 'Restore window: what works when' {
    It 'keeps Restore and False positive off until "I have read the report" is ticked' {
        $ui = New-Ui (New-Data)
        (El $ui 'RestoreBtn').IsEnabled | Should Be $false; (El $ui 'FalseBtn').IsEnabled | Should Be $false; (El $ui 'OpenBtn').IsEnabled | Should Be $true; (El $ui 'KeepBtn').IsEnabled | Should Be $true
        (El $ui 'ReadBox').IsChecked = $true
        foreach ($n in 'RestoreBtn', 'RestoreBtn2', 'FalseBtn', 'FalseBtn2') { (El $ui $n).IsEnabled | Should Be $true }
        (El $ui 'ReadBox').IsChecked = $false
        foreach ($n in 'RestoreBtn', 'RestoreBtn2', 'FalseBtn', 'FalseBtn2') { (El $ui $n).IsEnabled | Should Be $false }
    }
    It 'cannot restore a network that is not blocked, and cannot trust a tamper alert or an unreadable report' {
        $ui = New-Ui (New-Data @{ LockActive = $false; Recorded = $false; LockIds = @(); Alerts = @((New-Alert 0 @{ error = 'report unreadable: x' }), (New-Alert 1 @{ kind = 'tamper'; image = $null; txt = $null })) })
        (El $ui 'ReadBox').IsChecked = $true
        (El $ui 'RestoreBtn').IsEnabled | Should Be $false; (El $ui 'FalseBtn2').IsEnabled | Should Be $false
        (El $ui 'AlertList').SelectedIndex = 1
        (El $ui 'FalseBtn2').IsEnabled | Should Be $false; (El $ui 'OpenBtn2').IsEnabled | Should Be $false
    }
    It 'can still restore when the record or the reports are missing' {
        $ui = New-Ui (New-Data @{ Recorded = $false; LockSince = ''; LockIds = @(); Alerts = @() })
        (El $ui 'HeroText').Text | Should Match 'record .+ missing'; (El $ui 'OpenBtn').IsEnabled | Should Be $false
        (El $ui 'ReadBox').IsChecked = $true; (El $ui 'RestoreBtn').IsEnabled | Should Be $true
    }
    It 'starts with the newest alert of this lockdown, else the newest' {
        (New-Ui (New-Data)).Alert.id | Should Be 'SpyCut_ALERT_20261201-100001'
        (New-Ui (New-Data @{ LockIds = @() })).Alert.id | Should Be 'SpyCut_ALERT_20261201-100000'
    }
    It 'never says the PC is safe or clean' {
        foreach ($m in 'Armed', 'Learn', 'Test', '') { foreach ($l in $true, $false) {
            $ui = New-Ui (New-Data @{ LockActive = $l; Recorded = $l; Mode = $m; Alerts = @(); Learning = [pscustomobject]@{ days = 7 }; Progress = [pscustomobject]@{ Chosen = 7; Days = 1.0; Due = $false; Open = 0 } })
            (@(Texts $ui.Window) -join ' ') -match '\b(safe|clean|no threats?|no stealers?)\b' | Should Be $false
        } }
    }
    It 'shows hostile text as text' {
        $ui = New-Ui (New-Data @{ Alerts = @((New-Alert 0 @{ image = "$bad$([char]7)"; verdict = $bad })); LockIds = @() })
        (El $ui 'WhatVerdict').Text | Should Be $bad; (El $ui 'WhatProgram').Text | Should Be "$bad`?"
        @(Texts (El $ui 'DetFields')) -contains "$bad`?" | Should Be $true
        (El $ui 'AlertList').Items[0].Verdict | Should Be $bad
    }
    It 'says who signed a program, as the reports write it' {
        foreach ($x in @(@('Valid (Catalog, signer: Contoso Ltd (EU))', 'Signed by Contoso Ltd (EU)'), @('Valid (Embedded, signer: a_b)', 'Signed by a_b'), @('Valid', 'Signed'), @('NotSigned', 'Not signed'), @('file not found (already removed?)', 'Signature: file not found (already removed?)'))) {
            $ui = New-Ui (New-Data @{ Alerts = @((New-Alert 0 @{ signature = $x[0] })); LockIds = @() }); @(Texts (El $ui 'WhatTags'))[0] | Should Be $x[1]
        }
    }
    It 'survives 0 and 200 alerts and odd records' {
        $ui = New-Ui (New-Data @{ Alerts = @(); LockActive = $false }); (El $ui 'AlertsBody').Visibility | Should Be 'Collapsed'
        $ui = New-Ui (New-Data @{ Alerts = @(0..199 | ForEach-Object { New-Alert $_ @{ utc = 'not a date'; severity = $null; verdict = $null } }) }); (El $ui 'AlertList').Items.Count | Should Be 200
    }
}

Describe 'Restore window: actions' {
    It 'restores only after "yes", for the selected alert, and reads the state again' {
        $ui = New-Ui (New-Data); (El $ui 'ReadBox').IsChecked = $true
        Click $ui 'RestoreBtn'; @($calls).Count | Should Be 0; $sheets[0].Title | Should Match 'back on\?'; $sheets[0].No | Should Be 'Cancel'
        $ctx.Answers = 'yes', 'yes'; $ctx.Result = [pscustomobject]@{ Done = @('filters removed'); Problems = @() }
        Click $ui 'RestoreBtn'; @($calls) -join '|' | Should Be 'Restore SpyCut_ALERT_20261201-100001|Load'; $sheets[2].Kind | Should Be 'Done'
        $ctx.Answers = 'yes', 'yes'; $ctx.Result = [pscustomobject]@{ Done = @(); Problems = @('adapter') }
        Click $ui 'RestoreBtn'; $sheets[4].Kind | Should Be 'Problem'; $sheets[4].Text | Should Match 'emergency-restore\.cmd'; $sheets[4].Problems -join '' | Should Be 'adapter'
    }
    It 'refuses a program that must not be trusted' {
        $ui = New-Ui (New-Data); (El $ui 'ReadBox').IsChecked = $true; $ctx.Case = New-Case @{ Allowed = $false; Reason = 'it is a script host' }
        Click $ui 'FalseBtn'; @($calls) -join '|' | Should Be 'Case'; $sheets[0].Text | Should Match 'script host'
    }
    It 'wants the word typed for a risky program' {
        $ui = New-Ui (New-Data); (El $ui 'ReadBox').IsChecked = $true; $ctx.Case = New-Case @{}
        foreach ($typed in 'no', 'typed:trust', 'typed:', 'yes') { $calls.Clear(); $ctx.Answers = @($typed); Click $ui 'FalseBtn'; @($calls) -join '|' | Should Be 'Case' }
        $sheets[0].Word | Should Be (Get-STConfirmWord); $sheets[0].Kind | Should Be 'Danger'
        $calls.Clear(); $ctx.Answers = "typed:$(Get-STConfirmWord)", 'yes'; $ctx.Result = [pscustomobject]@{ Ok = $true; Failed = ''; Why = ''; Back = ''; Notes = @('n'); Problems = @() }
        Click $ui 'FalseBtn'; @($calls) -join '|' | Should Be 'Case|Trust|Load'
    }
    It 'says what became of the file when trusting fails' {
        $ui = New-Ui (New-Data); (El $ui 'ReadBox').IsChecked = $true; $ctx.Case = New-Case @{ NeedsConfirmation = $false }; $ctx.Answers = 'yes', 'yes'
        $ctx.Result = [pscustomobject]@{ Ok = $false; Failed = 'whitelist'; Why = 'changed'; Back = 'back to quarantine: quarantined'; Notes = @(); Problems = @() }
        Click $ui 'FalseBtn'; $sheets[1].Text | Should Match 'changed'; $sheets[1].Text | Should Match 'goes back to quarantine'; $sheets[1].Kind | Should Be 'Problem'
    }
    It 'shows an error with the way out and stays usable' {
        $ui = New-Ui (New-Data); (El $ui 'ReadBox').IsChecked = $true; $ui.Backend['Restore'] = { throw 'boom' }; $ctx.Answers = 'yes', 'yes'
        Click $ui 'RestoreBtn'; $sheets[1].Text | Should Match 'boom'; $sheets[1].Text | Should Match 'emergency-restore\.cmd'; $ui.Working | Should Be $false
    }
    It 'ignores a second click while the first one is at work' {
        $ui = New-Ui (New-Data); (El $ui 'ReadBox').IsChecked = $true; $ui.Working = $true
        Click $ui 'RestoreBtn'; Click $ui 'KeepBtn'; @($calls).Count | Should Be 0; $sheets.Count | Should Be 0
    }
    It 'records "keep offline" and closes; opens the report of the selected alert' {
        $ui = New-Ui (New-Data); Click $ui 'OpenBtn'; @($calls) -join '|' | Should Be 'Open SpyCut_ALERT_20261201-100001'; $ui.Opened | Should Be $true
        $calls.Clear(); Click $ui 'KeepBtn'; @($calls) -join '|' | Should Be 'Keep SpyCut_ALERT_20261201-100001'; $ui.CloseAfter | Should Be $true
    }
    It 'gives a sheet''s focus to the careful answer and never makes "yes" the default button' {
        $ui = New-Ui (New-Data)
        Set-STWindowSheet -Kind Ask -Title 't' -Yes 'Do it' -No 'Cancel'; (El $ui 'SheetYes').IsDefault | Should Be $false; (El $ui 'SheetNo').Content | Should Be 'Cancel'; (El $ui 'SheetYes').Content | Should Be 'Do it'
        Hide-STWindowSheet; (El $ui 'Sheet').Visibility | Should Be 'Collapsed'
    }
    It 'switches and saves the theme' {
        $ui = New-Ui (New-Data); $dark = $ui.Window.Resources['Bg'].Color
        (El $ui 'ThemeLight').IsChecked = $true; $ui.Window.Resources['Bg'].Color | Should Not Be $dark; @($calls) -join '|' | Should Be 'Theme Light'
    }
}

Describe 'Restore window: About' {
    It 'opens from the name, shows the version and says that SpyCut does not update itself' {
        $ui = New-Ui (New-Data @{ LockActive = $false; Recorded = $false }); (El $ui 'About').Visibility | Should Be 'Collapsed'
        Click $ui 'AboutBtn'; (El $ui 'About').Visibility | Should Be 'Visible'; (El $ui 'AboutVersion').Text | Should Be 'Version 1.2.3'; (El $ui 'AboutNote').Visibility | Should Be 'Collapsed'
        (@(Texts (El $ui 'About')) -join ' ') | Should Match 'does not update itself'
        Click $ui 'AboutClose'; (El $ui 'About').Visibility | Should Be 'Collapsed'
        Click $ui 'AboutBtn'; (El $ui 'About').Visibility | Should Be 'Visible'; (El $ui 'About').IsHitTestVisible | Should Be $true; Click $ui 'AboutClose'
    }
    It 'opens only the three fixed pages, and shows the address when there is no browser to ask' {
        $ui = New-Ui (New-Data); Click $ui 'AboutBtn'; (El $ui 'AboutNote').Text | Should Match 'network is off'
        foreach ($b in 'AboutRepo', 'AboutReleases', 'AboutAuthor') { Click $ui $b }; @($calls) -join '|' | Should Be 'Link Repo|Link Releases|Link Author'
        $ctx.Link = $false; try { Click $ui 'AboutReleases' } finally { $ctx.Link = $true }
        (El $ui 'AboutNote').Text | Should Match 'https://github\.com/eternalyouthy/spy-cut/releases$'
        { Get-STLinkAddress 'https://example.com' } | Should Throw; { Open-STLink 'C:\x.exe' } | Should Throw
    }
    It 'stays closed while something is at work' {
        $ui = New-Ui (New-Data); $ui.Working = $true; Click $ui 'AboutBtn'; (El $ui 'About').Visibility | Should Be 'Collapsed'
    }
}

Describe 'Restore window: learning' {
    function New-Learn([int]$Chosen, [hashtable]$With = @{}) { $d = @{ LockActive = $false; Recorded = $false; Mode = 'Learn'; Learning = [pscustomobject]@{ days = $Chosen }; Progress = [pscustomobject]@{ Chosen = $Chosen; Days = 2.5; Due = $false; Open = 2 } }; foreach ($k in $With.Keys) { $d[$k] = $With[$k] }; return New-Data $d }
    It 'offers 3, 7 and 14 days and shows any other stored length unchanged' {
        foreach ($c in 0, 21, 60) {
            $ui = New-Ui (New-Learn $c); foreach ($d in 3, 7, 14) { (El $ui "Days$d").IsChecked | Should Be $false }
            (El $ui 'DaysText').Text | Should Match ([regex]::Escape((Format-STLearningDays $c))); @($calls).Count | Should Be 0
        }
        $ui = New-Ui (New-Learn 7); (El $ui 'Days7').IsChecked | Should Be $true
        Click $ui 'Days7'; @($calls).Count | Should Be 0
        Click $ui 'Days14'; @($calls) -join '|' | Should Be 'Days 14|Load'
    }
    It 'shows the page only when there is something to say' {
        (El (New-Ui (New-Data)) 'NavLearning').Visibility | Should Be 'Collapsed'
        $ui = New-Ui (New-Learn 7 @{ Mode = 'Armed' }); (El $ui 'NavLearning').Visibility | Should Be 'Visible'; (El $ui 'DaysBox').Visibility | Should Be 'Collapsed'
        (New-Ui (New-Learn 7 @{ Mode = 'Armed'; Progress = [pscustomobject]@{ Chosen = 7; Days = 9.0; Due = $true; Open = 0 } })) | ForEach-Object { (El $_ 'NavLearning').Visibility | Should Be 'Collapsed' }
    }
    It 'takes the review through to the decision; "Decide later" changes nothing' {
        $ctx.Rows = @([pscustomobject]@{ Image = 'C:\Program Files\Contoso\agent.exe'; Name = 'Contoso'; Signer = 'Contoso Ltd'; UserWritable = $false; Windows = $false; Exists = $true; Checked = $true; Note = 'n'; Apps = @(); AppText = 'x'; Count = 1; FirstUtc = ''; LastUtc = ''; Parent = '' })
        $ui = New-Ui (New-Learn 7); Click $ui 'ReviewBtn'; @($calls) -join '|' | Should Be 'Rows'; (El $ui 'PageReview').Visibility | Should Be 'Visible'; (El $ui 'Nav').IsEnabled | Should Be $false
        Close-STReview $ui.Review; @($calls) -join '|' | Should Be 'Rows'; (El $ui 'Nav').IsEnabled | Should Be $true; $ui.Review | Should BeNullOrEmpty
        Click $ui 'ReviewBtn'; $r = $ui.Review; $r.Read.IsChecked = $true
        $ctx.Result = [pscustomobject]@{ Trusted = @(1); Problems = @(); Armed = $true }; $calls.Clear()
        Submit-STReview $r 'arm'; @($calls) -join '|' | Should Be 'Review True C:\Program Files\Contoso\agent.exe|Load'
        $sheets[$sheets.Count - 1].Title | Should Match 'Armed mode'
    }
}

Describe 'Restore actions' {
    Set-STInstallRootOverride (Join-Path $TestDrive 'pd\SpyCut')
    $paths = Get-STPaths
    foreach ($d in $paths.Data, $paths.Reports, $paths.Quarantine) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    Mock -ModuleName RestoreActions Write-STEventLogEntry { }
    Mock -ModuleName RestoreActions Invoke-STNetworkRestore { [pscustomobject]@{ Done = @('net'); Problems = @() } }
    Mock -ModuleName RestoreActions Test-STLockdownInPlace { $true }
    It 'remembers the theme; a missing or damaged file means dark' {
        Read-STWindowTheme | Should Be 'Dark'
        Save-STWindowTheme 'Light'; Read-STWindowTheme | Should Be 'Light'
        foreach ($x in '{ no', '{ "theme": "Pink" }', '{ "theme": { "a": 1 } }', '[]', '') { [IO.File]::WriteAllText((Get-STWindowThemePath), $x); Read-STWindowTheme | Should Be 'Dark' }
    }
    It 'opens only files in the reports folder' {
        Mock -ModuleName RestoreActions Start-Process { }
        $in = Join-Path $paths.Reports 'a.txt'; $out = Join-Path $TestDrive 'b.txt'; foreach ($f in $in, $out) { [IO.File]::WriteAllText($f, 'x') }
        Open-STReport (New-Alert 0 @{ txt = $in }) | Should Be $true
        foreach ($f in $out, "$($paths.Reports)\..\..\..\b.txt", "$($paths.Reports)\none.txt", $null) { Open-STReport (New-Alert 0 @{ txt = $f }) | Should Be $false }
        Assert-MockCalled -ModuleName RestoreActions Start-Process -Times 1 -Exactly -Scope It
    }
    It 'takes the facts from the file, not from the report' {
        $exe = Join-Path $TestDrive 'tool.exe'; [IO.File]::WriteAllText($exe, 'MZ not really')
        $c = Get-STFalsePositiveCase -Alert (New-Alert 0 @{ image = $exe; signature = 'Valid' })
        $c.Policy.Allowed | Should Be $true; $c.Policy.Method | Should Be 'pin'; $c.Policy.NeedsConfirmation | Should Be $true; $c.Policy.Warning | Should Match 'CHANGED'
        (Get-STFalsePositiveCase -Alert (New-Alert 0 @{ image = 'C:\none\x.exe' })).Policy.Allowed | Should Be $false
        (Get-STFalsePositiveCase -Alert (New-Alert 0 @{ image = (Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe') })).Policy.Reason | Should Match 'script host'
    }
    It 'puts the file back in quarantine and leaves the network off when whitelisting fails' {
        Mock -ModuleName RestoreActions Restore-STQuarantinedFile { [pscustomobject]@{ Ok = $true; Steps = @('moved'); Problems = @() } }
        Mock -ModuleName RestoreActions Add-STFalsePositiveWhitelist { throw 'file changed' }
        Mock -ModuleName RestoreActions Invoke-STQuarantine { [pscustomobject]@{ status = 'quarantined'; reason = $null } }
        Mock -ModuleName RestoreActions Save-STResponseState { }
        $case = [pscustomobject]@{ Alert = (New-Alert 0 @{ image = 'C:\Temp\a.exe' }); Quarantine = [pscustomobject]@{ record = 1; originalPath = 'x' }; Others = @(); Sha256 = 'AB'; Apps = @('chrome') }
        $r = Invoke-STFalsePositive -Case $case
        $r.Ok | Should Be $false; $r.Failed | Should Be 'whitelist'; $r.Why | Should Be 'file changed'; $r.Back | Should Be 'back to quarantine: quarantined'
        Assert-MockCalled -ModuleName RestoreActions Invoke-STQuarantine -Times 1 -Exactly -Scope It; Assert-MockCalled -ModuleName RestoreActions Save-STResponseState -Times 1 -Exactly -Scope It
        Assert-MockCalled -ModuleName RestoreActions Invoke-STNetworkRestore -Times 0 -Exactly -Scope It
    }
    It 'trusts nothing when the file cannot leave quarantine, and restores everything when it can' {
        Mock -ModuleName RestoreActions Restore-STQuarantinedFile { [pscustomobject]@{ Ok = $false; Steps = @(); Problems = @('locked') } }
        Mock -ModuleName RestoreActions Add-STFalsePositiveWhitelist { [pscustomobject]@{ Policy = [pscustomobject]@{ Method = 'pin' }; Signature = 'NotSigned'; Entry = [pscustomobject]@{ apps = @('chrome') } } }
        $case = [pscustomobject]@{ Alert = (New-Alert 0 @{ image = 'C:\Temp\a.exe' }); Quarantine = [pscustomobject]@{ record = 1; originalPath = 'x' }; Others = @([pscustomobject]@{ record = 2; originalPath = 'parent.exe' }); Sha256 = 'AB'; Apps = @('chrome') }
        (Invoke-STFalsePositive -Case $case).Failed | Should Be 'quarantine'; Assert-MockCalled -ModuleName RestoreActions Add-STFalsePositiveWhitelist -Times 0 -Exactly -Scope It
        Mock -ModuleName RestoreActions Restore-STQuarantinedFile { [pscustomobject]@{ Ok = $true; Steps = @('moved'); Problems = @() } }
        $r = Invoke-STFalsePositive -Case $case
        $r.Ok | Should Be $true; $r.Notes -join '|' | Should Match 'also restored parent\.exe\|net'
        Assert-MockCalled -ModuleName RestoreActions Invoke-STNetworkRestore -Times 1 -Exactly -Scope It
    }
    It 'reads everything in a background runspace, on another install root too' {
        [IO.File]::WriteAllText((Join-Path $paths.Reports 'SpyCut_ALERT_20261201-100000.txt'), "SpyCut ALERT`r`n====`r`n`r`nAuditing was turned off.`r`n")
        $ui = New-STRestoreWindow -InstallRoot $paths.Root
        $d = & (Get-Module RestoreWindow) { Start-Background; try { @(Invoke-Work 'Load')[0]; if (-not $script:W.Shell) { throw 'no background runspace' } } finally { if ($script:W.Shell) { $script:W.Shell.Dispose() } } }
        @($d.Alerts).Count | Should Be 1; $d.Alerts[0].verdict | Should Be 'Auditing was turned off.'
        Update-STWindowData $d; $ui.Alert.kind | Should Be 'tamper'
    }
    Set-STInstallRootOverride $null
}

Describe 'Modules' {
    It 'import every SpyCut module whose functions they call' {
        # The window loads them into a runspace of its own, where no script has imported "everything" before.
        $def = @{}; $use = @{}; $imp = @{}
        foreach ($f in Get-ChildItem (Join-Path $repo 'src') -Filter *.psm1) {
            $n = $f.BaseName; $ast = [Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            foreach ($d in $ast.FindAll({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { if ($d.Name -match '-ST') { $def[$d.Name] = $n } }
            $use[$n] = @($ast.FindAll({ param($x) $x -is [Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -match '-ST' } | Sort-Object -Unique)
            $imp[$n] = @([IO.File]::ReadAllLines($f.FullName) | Where-Object { $_ -match 'Import-Module' } | ForEach-Object { [regex]::Matches($_, "'(\w+)(?:\.psm1)?'") } | ForEach-Object { $_.Groups[1].Value })
        }
        $missing = foreach ($n in $use.Keys) { foreach ($c in $use[$n]) { if ($def[$c] -and $def[$c] -ne $n -and $imp[$n] -notcontains $def[$c]) { "$n calls $c from $($def[$c])" } } }
        (@($missing) -join '; ') | Should Be ''
    }
}

Describe 'Files of the window' {
    It 'are installed together with the code' {
        $app = Join-Path $TestDrive 'app'; Copy-STAppFiles -RepoRoot $repo -AppDir $app
        foreach ($f in 'Theme.xaml', 'RestoreWindow.xaml', 'Review.xaml', 'RestoreWindow.psm1', 'RestoreActions.psm1', 'ReviewDialog.psm1') { Test-Path -LiteralPath (Join-Path $app "src\$f") | Should Be $true }
    }
    It 'refer to nothing outside this PC and to every style and colour by a name that exists' {
        $theme = [xml][IO.File]::ReadAllText((Join-Path $repo 'src\Theme.xaml')); $x = 'http://schemas.microsoft.com/winfx/2006/xaml'
        $keys = @($theme.SelectNodes('//*') | ForEach-Object { $_.GetAttribute('Key', $x) } | Where-Object { $_ })
        foreach ($f in 'src\Theme.xaml', 'src\RestoreWindow.xaml', 'src\Review.xaml', 'tools\installer\Setup.xaml') {
            $s = [IO.File]::ReadAllText((Join-Path $repo $f))
            foreach ($m in [regex]::Matches($s, 'DynamicResource (\w+)')) { if ($keys -notcontains $m.Groups[1].Value) { throw "${f}: $($m.Groups[1].Value) is not in Theme.xaml" } }
            @([regex]::Matches($s, 'https?://[^"\s]+') | ForEach-Object { $_.Value } | Where-Object { $_ -notlike 'http://schemas.microsoft.com/winfx/2006/xaml*' }).Count | Should Be 0
        }
    }
}

Describe 'Restore window: what counts as seen' {
    It 'is what the user has in front of them, not a reload in the background' {
        $d = New-Data; $d | Add-Member -NotePropertyName ReadUtc -NotePropertyValue ([datetime]'2026-01-01') -Force
        $ui = New-Ui $d; $ui.Backend.Seen = { param($a) $calls.Add("Seen $($a.Utc.Year)") }; $calls.Clear()
        & (Get-Module RestoreWindow) { Invoke-Reload }                       # the test window is never shown, so never active
        @($calls) -join '|' | Should Be 'Load'
        & (Get-Module RestoreWindow) { Update-Seen }
        @($calls) -join '|' | Should Be 'Load|Seen 2026'
        & (Get-Module RestoreWindow) { Update-Seen }
        @($calls) -join '|' | Should Be 'Load|Seen 2026'                      # nothing new: not again
    }
}

Describe 'Restore window: changes while it is open' {
    $mod = Get-Module RestoreWindow
    $live = Join-Path ([IO.Path]::GetTempPath()) "spycut-live-$([guid]::NewGuid().ToString('N'))"
    foreach ($d in 'reports', 'data', 'quarantine', 'logs') { [void][IO.Directory]::CreateDirectory((Join-Path $live $d)) }
    function Tick { & $mod { Step-Watch } }
    function Touch([string]$Name, [string]$Text = 'x') { [IO.File]::WriteAllText((Join-Path $live $Name), $Text) }
    $calm = @{ LockActive = $false; Recorded = $false; LockIds = @() }
    Set-STInstallRootOverride $live
    try {
        It 'reads nothing again while nothing has changed, and at least once a minute' {
            $ui = New-Ui (New-Data $calm); & $mod { Invoke-Reload }; $calls.Clear()
            Tick; Tick; $calls.Count | Should Be 0
            & $mod { $script:MaxAgeSeconds = 0 }; try { Tick } finally { & $mod { $script:MaxAgeSeconds = 60 } }
            @($calls) -join '|' | Should Be 'Load'
        }
        It 'shows a new alert and the cut network by itself, and does not take it for seen' {
            $ui = New-Ui (New-Data ($calm + @{ Alerts = @() })); $ui.Backend.Seen = { param($a) $calls.Add('Seen') }; & $mod { Invoke-Reload }; $calls.Clear()
            (El $ui 'HeroTitle').Text | Should Match 'not blocked'
            $ctx.Data = New-Data @{ Alerts = @((New-Alert 0)); LockIds = @('SpyCut_ALERT_20261201-100000'); ReadUtc = $T0 }; Touch 'reports\SpyCut_ALERT_20261201-100000.txt'
            Tick
            (El $ui 'HeroTitle').Text | Should Be 'Your network is off'; (El $ui 'AlertsCount').Text | Should Be '1'
            @($calls) -join '|' | Should Be 'Load'                               # never shown, so never active
            & $mod { Update-Seen }; @($calls) -join '|' | Should Be 'Load|Seen'
        }
        It 'notices a lockdown that ended elsewhere, another mode, and a file that went to quarantine' {
            $ui = New-Ui (New-Data); & $mod { Invoke-Reload }
            $ctx.Data = New-Data $calm; Touch 'data\state.json' 'aa'; Tick
            (El $ui 'HeroTitle').Text | Should Match 'not blocked'
            $ctx.Data = New-Data ($calm + @{ Mode = 'Test' }); Touch 'data\config.json'; Tick
            (El $ui 'ModeTitle').Text | Should Be 'Test'
            $ctx.Data = New-Data ($calm + @{ Quarantine = @([pscustomobject]@{ originalPath = 'C:\x\a.exe'; signature = 'NotSigned'; sha256 = 'AB'; inQuarantine = $true; stillInPlace = $false; incidentId = 'none' }) }); Touch 'quarantine\ab.bin'; Tick
            (El $ui 'QuarantineCount').Text | Should Be '1'
        }
        It 'leaves the selected alert, the tick and the lists alone when nothing new has to be read' {
            $ui = New-Ui (New-Data); & $mod { Invoke-Reload }
            (El $ui 'AlertList').SelectedIndex = 0; (El $ui 'ReadBox').IsChecked = $true; $ui.Opened = $true
            $rows = (El $ui 'AlertList').ItemsSource; $field = (El $ui 'DetFields').Children[0]
            $ctx.Data = New-Data; Touch 'data\state.json' 'bbb'; $calls.Clear(); Tick
            @($calls) -join '|' | Should Be 'Load'
            $ui.Alert.id | Should Be 'SpyCut_ALERT_20261201-100000'; (El $ui 'ReadBox').IsChecked | Should Be $true; $ui.Opened | Should Be $true
            [object]::ReferenceEquals((El $ui 'AlertList').ItemsSource, $rows) | Should Be $true; [object]::ReferenceEquals((El $ui 'DetFields').Children[0], $field) | Should Be $true
            # a report of little weight, not part of this lockdown: one more row, the same selection
            $ctx.Data = New-Data @{ Alerts = @((New-Alert 5 @{ severity = 'low' }), (New-Alert 0), (New-Alert 1)) }; Touch 'reports\SpyCut_ALERT_20261201-100005.txt'; Tick
            (El $ui 'AlertList').SelectedIndex | Should Be 1; $ui.Alert.id | Should Be 'SpyCut_ALERT_20261201-100000'; (El $ui 'ReadBox').IsChecked | Should Be $true
        }
        It 'asks for the tick again when the lockdown has a new alert, or the network is cut again' {
            $ui = New-Ui (New-Data); & $mod { Invoke-Reload }
            (El $ui 'ReadBox').IsChecked = $true; $ui.Opened = $true; (El $ui 'RestoreBtn').IsEnabled | Should Be $true
            $ctx.Data = New-Data @{ Alerts = @((New-Alert 7), (New-Alert 0), (New-Alert 1)); LockIds = @('SpyCut_ALERT_20261201-100001', 'SpyCut_ALERT_20261201-100007') }; Touch 'reports\SpyCut_ALERT_20261201-100007.txt'; Tick
            $ui.Alert.id | Should Be 'SpyCut_ALERT_20261201-100007'; (El $ui 'ReadBox').IsChecked | Should Be $false; (El $ui 'RestoreBtn').IsEnabled | Should Be $false; $ui.Opened | Should Be $false
            $ctx.Data = New-Data $calm; Touch 'data\state.json' 'cccc'; Tick; (El $ui 'ReadBox').IsChecked = $true
            $ctx.Data = New-Data; Touch 'data\state.json' 'ddddd'; Tick                # the record is there before the report
            (El $ui 'ReadBox').IsChecked | Should Be $false
        }
        It 'waits while a question is open or something is running, and then catches up' {
            $ui = New-Ui (New-Data); & $mod { Invoke-Reload }; $calls.Clear()
            $ctx.Data = New-Data $calm; Touch 'data\state.json' 'eeeeee'
            Set-STWindowSheet -Kind Ask -Title 'q' -Yes 'y' -No 'n'; Tick; $calls.Count | Should Be 0; & $mod { Hide-STWindowSheet }
            $ui.Working = $true; Tick; $calls.Count | Should Be 0; $ui.Working = $false
            Tick; @($calls) -join '|' | Should Be 'Load'; (El $ui 'HeroTitle').Text | Should Match 'not blocked'
        }
        It 'keeps what it shows when reading fails, without a message' {
            $ui = New-Ui (New-Data); & $mod { Invoke-Reload }; $sheets.Clear()
            $ui.Backend.Load = { param($a) throw 'locked' }; Touch 'data\state.json' 'fffffff'; Tick
            $sheets.Count | Should Be 0; $ui.Working | Should Be $false; (El $ui 'HeroTitle').Text | Should Be 'Your network is off'
        }
        It 'leaves the learning page when learning has ended elsewhere' {
            $ui = New-Ui (New-Data ($calm + @{ Mode = 'Learn'; Learning = [pscustomobject]@{ days = 7 }; Progress = [pscustomobject]@{ Chosen = 7; Days = 1.0; Due = $false; Open = 0 } })); & $mod { Invoke-Reload }
            Set-STWindowPage 'Learning'; (El $ui 'PageLearning').Visibility | Should Be 'Visible'
            $ctx.Data = New-Data $calm; Touch 'data\config.json' 'yy'; Tick
            (El $ui 'PageLearning').Visibility | Should Be 'Collapsed'; (El $ui 'PageHome').Visibility | Should Be 'Visible'
        }
    } finally { Set-STInstallRootOverride $null; Remove-Item -LiteralPath $live -Recurse -Force }
}

Describe 'Restore window: its icon on the taskbar' {
    It 'names itself to Windows before the window exists, or the taskbar shows the icon of PowerShell' {
        $src = [IO.File]::ReadAllText((Join-Path $repo 'src\Restore.ps1'))
        $src.IndexOf('[SpyCut.Core.Taskbar]::SetAppId(') | Should BeGreaterThan 0
        $src.IndexOf('[SpyCut.Core.Taskbar]::SetAppId(') | Should BeLessThan $src.IndexOf('(New-STRestoreWindow ')
        [SpyCut.Core.Taskbar]::SetAppId('SpyCut.Test') | Should Be $true; [SpyCut.Core.Taskbar]::AppId() | Should Be 'SpyCut.Test'
    }
}

Describe 'Restore window: recording a program' {
    function New-RecUi([string[]]$Answers = @()) {
        $ui = New-Ui (New-Data @{ LockActive = $false; Recorded = $false; LockIds = @(); Alerts = @() })
        $ctx.Answers = $Answers
        $ctx.Session = New-Object SpyCut.Core.RecordSession('X:\get\setup.exe', 'none'); $ctx.Session.Recorder.CommandLineOf = [Func[int, string]] { param($p) '' }; $ctx.Session.ArmedUtc = [datetime]::UtcNow
        $ctx.Record = [pscustomobject]@{ id = '20260101-100000-setup.exe'; name = 'setup.exe {Binding x}'; startUtc = $T0.ToString('o'); endUtc = $T0.AddMinutes(3).ToString('o'); reason = 'stopped'; reasonText = 'You stopped it.'; signature = 'NotSigned'; signer = ''
            verdict = [pscustomobject]@{ Level = 'red'; Title = 'title'; Text = 'text' }; limits = @('limit'); findings = @([pscustomobject]@{ level = 'high'; id = 'a'; title = 'bad thing'; count = 9; details = @(1..9 | ForEach-Object { "detail $_" }) }) }
        $ui.Backend.RecordPick = { 'X:\get\setup.exe' }; $ui.Backend.RecordList = { @($ctx.Record) }
        $ui.Backend.RecordStart = { param($a) $calls.Add("Start $($a.Path) $($a.Minutes) $($a.NoLaunch)"); [pscustomobject]@{ Ok = $true; Error = $null; Session = $ctx.Session } }
        $ui.Backend.RecordEnd = { param($a) $calls.Add('End'); $ctx.Record }; $ui.Backend.RecordDelete = { param($a) $calls.Add("Delete $($a.Id)") }; $ui.Backend.RecordShare = { param($a) $calls.Add("Share $($a.Id)"); 'X:\out\a.zip' }; $ui.Backend.RecordShow = { param($a) $calls.Add("Show $($a.Path)") }
        (El $ui 'NavRecord').IsChecked = $true
        return $ui
    }
    It 'starts only after a program was chosen and the warning was accepted, each time anew' {
        $ui = New-RecUi
        (El $ui 'RecSetup').Visibility | Should Be 'Collapsed'
        Click $ui 'RecChoose'; (El $ui 'RecSetup').Visibility | Should Be 'Visible'; (El $ui 'RecStart').IsEnabled | Should Be $false
        (El $ui 'RecOk').IsChecked = $true; (El $ui 'RecStart').IsEnabled | Should Be $true
        Click $ui 'RecChoose'; (El $ui 'RecStart').IsEnabled | Should Be $false
        (El $ui 'RecPitfalls').Children.Count | Should Be 6
    }
    It 'records, stops, shows the result' {
        $ui = New-RecUi; Click $ui 'RecChoose'; (El $ui 'RecOk').IsChecked = $true; (El $ui 'Rec15').IsChecked = $true; Click $ui 'RecStart'
        ($calls -contains 'Start X:\get\setup.exe 15 False') | Should Be $true
        (El $ui 'RecRunning').Visibility | Should Be 'Visible'; (El $ui 'RecNote').Text | Should Match 'Waiting for the program'
        Click $ui 'RecStop'
        ($calls -contains 'End') | Should Be $true; $ui.Rec | Should BeNullOrEmpty; $ui.RecTimer | Should BeNullOrEmpty
        (El $ui 'RecResult').Visibility | Should Be 'Visible'
        $t = @(Texts (El $ui 'RecFindings')) -join '|'; $t | Should Match 'bad thing'; $t | Should Match 'and 4 more'
        (El $ui 'RecFacts').Text | Should Match '\{Binding x\}'
        (El $ui 'RecGapBox').Visibility | Should Be 'Collapsed'
        Click $ui 'RecBack'; (El $ui 'RecIdle').Visibility | Should Be 'Visible'; (El $ui 'RecPast').Visibility | Should Be 'Visible'
    }
    It 'shows what is missing, and keeps the words of the program on their own line' {
        $ui = New-RecUi; $ctx.Record.name = "a`nb.exe"; $ctx.Record.signature = 'unknown'; $ctx.Record.reason = 'too-brief'; $ctx.Record.findings[0].details = @("x`ny"); $ctx.Record.findings[0].count = 1
        $ctx.Record | Add-Member -NotePropertyName gaps -NotePropertyValue @('first gap', 'second gap')
        Click $ui 'RecChoose'; (El $ui 'RecOk').IsChecked = $true; Click $ui 'RecStart'; Click $ui 'RecStop'
        (El $ui 'RecResult').Visibility | Should Be 'Visible'
        (El $ui 'RecGapBox').Visibility | Should Be 'Visible'; (El $ui 'RecGaps').Children.Count | Should Be 2
        (El $ui 'RecFacts').Text | Should Match 'a\?b\.exe, signature not known'; (@(Texts (El $ui 'RecFindings')) -join '|') | Should Match 'x\?y'
    }
    It 'has one section for the internet, and none for a recording made before there was one' {
        $ui = New-RecUi; & (Get-Module RestoreWindow) { param($r) Show-Record $r } $ctx.Record
        (@(Texts (El $ui 'RecFindings')) -join '|') | Should Not Match 'INTERNET'
        $srv = @(1..7 | ForEach-Object { [pscustomobject]@{ name = "s$_.example.org"; sent = 10; received = 0; firstUtc = $T0.ToString('o'); lastUtc = $T0.ToString('o'); addresses = @('203.0.113.5:443'); programs = @("X:\p`n.exe") } })
        $ctx.Record | Add-Member -NotePropertyName internet -NotePropertyValue ([pscustomobject]@{ recorded = $true; sent = 70; received = 0; servers = $srv; onlyLookedUp = @(); homeNetwork = @(); thisPc = [pscustomobject]@{ sent = 0; received = 0 } })
        & (Get-Module RestoreWindow) { param($r) Show-Record $r } $ctx.Record
        $t = @(Texts (El $ui 'RecFindings')) -join '|'
        $t | Should Match 'INTERNET\|In all: sent 70 bytes'; $t | Should Match 's5\.example\.org'; $t | Should Not Match 's6\.'; $t | Should Match 'and 2 more servers'; $t | Should Match 'by X:\\p\?\.exe'
    }
    It 'waits for the user''s own start if asked to' {
        $ui = New-RecUi; Click $ui 'RecChoose'; (El $ui 'RecOk').IsChecked = $true; Click $ui 'RecWait'
        ($calls -contains 'Start X:\get\setup.exe 60 True') | Should Be $true
        Click $ui 'RecStop'
    }
    It 'shares, and deletes only after asking' {
        $ui = New-RecUi 'yes', 'no', 'yes'; (El $ui 'RecList').SelectedIndex = 0
        Click $ui 'RecShare'; ($calls -contains 'Share 20260101-100000-setup.exe') -and ($calls -contains 'Show X:\out') | Should Be $true
        Click $ui 'RecDelete'; @($calls | Where-Object { $_ -like 'Delete*' }).Count | Should Be 0
        Click $ui 'RecDelete'; @($calls | Where-Object { $_ -like 'Delete*' }).Count | Should Be 1
    }
}
