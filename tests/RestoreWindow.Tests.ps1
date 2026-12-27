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
    It 'closes with a click next to the card, also on the title bar, where the window is moved otherwise' {
        if (-not ('SpyCutTest.Hit' -as [type])) { Add-Type -Namespace SpyCutTest -Name Hit -MemberDefinition '[DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr h, int m, IntPtr w, IntPtr l);' }
        $ui = New-Ui (New-Data @{ LockActive = $false; Recorded = $false }); $w = $ui.Window; $w.WindowStartupLocation = 'Manual'; $w.Left = -6000; $w.Top = 0; $w.ShowActivated = $false; $w.ShowInTaskbar = $false; $w.Show()
        try {
            $h = (New-Object Windows.Interop.WindowInteropHelper $w).Handle
            # what Windows is told about this place: 1 = inside (a click arrives), 2 = title (Windows moves the window), 12 = upper edge (resize)
            function Hit([double]$X, [double]$Y) { $p = $w.PointToScreen((New-Object Windows.Point $X, $Y)); [int][SpyCutTest.Hit]::SendMessage($h, 0x84, [IntPtr]::Zero, [IntPtr]([int](([int]$p.Y -shl 16) -bor ([int]$p.X -band 0xFFFF)))) }
            $w.UpdateLayout(); Hit 600 26 | Should Be 2
            Click $ui 'AboutBtn'; $w.UpdateLayout()
            foreach ($x in 20, 90, 300, 600, 780, 900) { foreach ($y in 8, 26, 51, 56, 60) { Hit $x $y | Should Be 1 } }; Hit 600 2 | Should Be 12
            foreach ($n in 'AboutTop', 'About') {
                Click $ui 'AboutBtn'; (El $ui 'About').IsHitTestVisible | Should Be $true
                $e = New-Object Windows.Input.MouseButtonEventArgs ([Windows.Input.Mouse]::PrimaryDevice), 0, 'Left'; $e.RoutedEvent = [Windows.Input.Mouse]::MouseDownEvent
                (El $ui 'AboutCard').RaiseEvent($e); (El $ui 'About').IsHitTestVisible | Should Be $true          # on the card: stays
                $e = New-Object Windows.Input.MouseButtonEventArgs ([Windows.Input.Mouse]::PrimaryDevice), 0, 'Left'; $e.RoutedEvent = [Windows.Input.Mouse]::MouseDownEvent
                (El $ui $n).RaiseEvent($e); ((El $ui 'About').Visibility -eq 'Visible' -and (El $ui 'About').IsHitTestVisible) | Should Be $false
            }
        } finally { $w.Close() }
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
    It 'names the time at which full protection comes on by itself' {
        $p = @{ Chosen = 3; Days = 3.5; Due = $true; Open = 1; Recorded = 1; ArmUtc = $T0 }
        (El (New-Ui (New-Learn 3 @{ Progress = [pscustomobject]$p })) 'LearnText').Text | Should Match ([regex]::Escape((Format-STArmTime $T0)))
        $p.ArmUtc = $null; (El (New-Ui (New-Learn 3 @{ Progress = [pscustomobject]$p })) 'LearnText').Text | Should Match 'will tell you when'
        $p.Open = 0; (El (New-Ui (New-Learn 3 @{ Progress = [pscustomobject]$p })) 'LearnText').Text | Should Match 'by itself soon'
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

Describe 'Restore window: what starts by itself' {
    function New-Item2($Title, $State, $Signer, $Utc, $Win = $false, $Type = 'Service') { [pscustomobject]@{ type = $Type; title = $Title; name = $Title; location = 'HKLM\x'; command = "C:\x\$Title.exe"; file = "C:\x\$Title.exe"; state = $State; signer = $Signer; windows = $Win; firstUtc = $Utc } }
    function New-List([double]$MinutesOld = 0, $More = @()) {
        [pscustomobject]@{ utc = [datetime]::UtcNow.AddMinutes(-$MinutesOld).ToString('o'); since = '2026-12-01T10:00:00.0000000Z'; failed = @(); items = @(
            (New-Item2 'old' 'unsigned' '' '2024-01-01T10:00:00Z'), (New-Item2 'fresh' 'command' 'Microsoft Windows' '2026-12-01T10:00:00Z' $false 'Task'), (New-Item2 'beta' 'signed' 'Contoso' '2026-05-01T10:00:00Z'),
            (New-Item2 'alpha' 'signed' 'Fabrikam' '2025-05-01T10:00:00Z' $false 'Task'), (New-Item2 'svc' 'signed' 'Microsoft Windows' '2026-06-01T10:00:00Z' $true)) + $More }
    }
    function New-AutoUi($Saved, $Now) {
        $ui = New-Ui (New-Data @{ LockActive = $false; Recorded = $false }); $ctx.Saved = $Saved; $ctx.Now = $Now
        $ui.Backend['AutostartSaved'] = { param($a) $calls.Add('Saved'); $ctx.Saved }; $ui.Backend['Autostart'] = { param($a) $calls.Add('Check'); if ($ctx.Now -is [string]) { throw $ctx.Now }; $ctx.Now }
        $ui.Backend['AutostartDays'] = { param($a) $ctx.Days }; $ui.Backend['AutostartSetDays'] = { param($a) $calls.Add("Days $($a.Days)") }
        (El $ui 'NavAutostart').IsChecked = $true; return $ui
    }
    function Names($Ui, $List) { @((El $Ui "AutoList$List").Items | ForEach-Object { $_.Name }) -join ',' }
    It 'shows the saved list at once and looks again only if it is old' {
        $ui = New-AutoUi (New-List 1) (New-List); @($calls) -join '|' | Should Be 'Saved'; (El $ui 'PageAutostart').Visibility | Should Be 'Visible'
        [void](New-AutoUi (New-List 600) (New-List)); @($calls) -join '|' | Should Be 'Saved|Check'
        [void](New-AutoUi $null (New-List)); @($calls) -join '|' | Should Be 'Saved|Check'
    }
    It 'puts what is not signed first, newest on top' {
        $ui = New-AutoUi (New-List) $null
        Names $ui 'Open' | Should Be 'fresh,old'; Names $ui 'Signed' | Should Be 'beta,alpha'; (El $ui 'AutostartCount').Text | Should Be '2'
    }
    It 'opens with Signed and SpyCut folded; a search opens all lists and gives them back' {
        $ui = New-AutoUi (New-List) $null; $open = { @('New', 'Open', 'Known', 'Signed', 'DrvOpen', 'DrvSigned', 'Own' | Where-Object { [bool](El $ui "AutoFold$_").IsChecked }) -join ',' }
        & $open | Should Be 'New,Open,Known,DrvOpen'; (El $ui 'AutoSigned').Visibility | Should Be 'Collapsed'; (El $ui 'AutoOwn').Visibility | Should Be 'Collapsed'; (El $ui 'AutoOpen').Visibility | Should Be 'Visible'
        (El $ui 'AutoFoldOpen').IsChecked = $false; (El $ui 'AutoOpen').Visibility | Should Be 'Collapsed'
        (El $ui 'AutoSearch').Text = 'be'; (El $ui 'AutoSearch').Text = 'beta'; & $open | Should Be 'New,Open,Known,Signed,DrvOpen,DrvSigned,Own'; (El $ui 'AutoSigned').Visibility | Should Be 'Visible'
        (El $ui 'AutoSearch').Text = ''; & $open | Should Be 'New,Known,DrvOpen'
        Click $ui 'AutoWindows'; & $open | Should Be 'New,Known,Signed,DrvOpen'
    }
    It 'keeps drivers in two lists of their own; an unsigned one counts as to check' {
        $new = { param($t, $s, $w, $m, $st) $i = New-Item2 $t $s $w '2025-01-01T10:00:00Z' $false 'Driver'; $i | Add-Member maker $m; $i | Add-Member start $st; $i }
        $l = New-List 0 @((& $new 'gpu' 'signed' 'Contoso' '' 'windows'), (& $new 'tap' 'signed' 'Microsoft Windows Hardware Compatibility Publisher' 'Fabrikam' 'demand'), (& $new 'bad' 'unsigned' '' '' 'windows'), (& $new 'hole' 'loose' 'Contoso' '' 'demand'))
        $l | Add-Member windowsDrivers 405; $ui = New-AutoUi $l $null
        Names $ui 'DrvOpen' | Should Be 'bad,hole'; Names $ui 'DrvSigned' | Should Be 'gpu,tap'; Names $ui 'Signed' | Should Be 'beta,alpha'; (El $ui 'AutostartCount').Text | Should Be '4'
        $tap = (El $ui 'AutoListDrvSigned').Items[1]; $tap.Sign | Should Be 'Fabrikam'; $tap.Note | Should Match 'Microsoft signed this driver for its maker'; $tap.Type | Should Be 'Driver, on demand'
        (El $ui 'AutoFoot').Text | Should Match 'the 405 drivers of Windows itself'; (El $ui 'AutoDrvSigned').Visibility | Should Be 'Collapsed'; (El $ui 'AutoDrvOpen').Visibility | Should Be 'Visible'
        (El (New-AutoUi (New-List) $null) 'AutoBlockDrvOpen').Visibility | Should Be 'Collapsed'          # a list saved by an older version
    }
    It 'draws the blue frame only for somebody who uses Tab' {
        $ui = New-AutoUi (New-List) $null; $ring = { $ui.Window.FindResource('FocusRing').Color.A }; $set = { param($on) Set-FocusRing $on }
        & $ring | Should Be 0; & (Get-Module RestoreWindow) $set $true; & $ring | Should Be 255; & (Get-Module RestoreWindow) $set $false; & $ring | Should Be 0
        $t = [IO.File]::ReadAllText((Join-Path $repo 'src\Theme.xaml')); $t | Should Not Match 'IsKeyboardFocused" Value="True"><Setter[^>]*BorderBrush'
    }
    It 'shows on the button whether the window is maximized' {
        $ui = New-AutoUi (New-List) $null; $b = El $ui 'MaxBtn'; $name = { [Windows.Automation.AutomationProperties]::GetName($b) }; $was = (El $ui 'MaxMark').Data.ToString()
        & (Get-Module RestoreWindow) { param($w) $w.WindowState = 'Maximized'; Update-Maximized } $ui.Window; & $name | Should Be 'Restore down'; (El $ui 'MaxMark').Data.ToString() | Should Not Be $was
        & (Get-Module RestoreWindow) { param($w) $w.WindowState = 'Normal'; Update-Maximized } $ui.Window; & $name | Should Be 'Maximize'; (El $ui 'MaxMark').Data.ToString() | Should Be $was
    }
    It 'has no border at the edge of the screen while maximized: the title can be pulled down from the very top' {
        $ui = New-AutoUi (New-List) $null; $edge = { "$([Windows.Shell.WindowChrome]::GetWindowChrome($ui.Window).ResizeBorderThickness.Top) $((El $ui 'Frame').BorderThickness.Top)" }
        $to = { param($w, $s) $w.WindowState = $s; Update-Maximized }
        & $edge | Should Be '6 1'; & (Get-Module RestoreWindow) $to $ui.Window 'Maximized'; & $edge | Should Be '0 0'; & (Get-Module RestoreWindow) $to $ui.Window 'Normal'; & $edge | Should Be '6 1'
    }
    It 'leaves a strip only where a taskbar hides, and never covers one that is always there' {
        $rect = { param($l, $t, $r, $b) $x = New-Object SpyCut.Core.MaxWindow+RECT; $x.Left = $l; $x.Top = $t; $x.Right = $r; $x.Bottom = $b; $x }
        $fit = { param($m, $w, $h) $r = [SpyCut.Core.MaxWindow]::Fit($m, $w, [bool[]]$h); "$($r.Left),$($r.Top),$($r.Right),$($r.Bottom)" }
        $m = & $rect -1920 0 0 1080
        & $fit $m $m @(0, 0, 0, 1) | Should Be '-1920,0,0,1078'; & $fit $m $m @(1, 1, 1, 0) | Should Be '-1918,2,-2,1080'; & $fit $m $m @(0, 0, 0, 0) | Should Be '-1920,0,0,1080'
        & $fit $m (& $rect -1920 0 0 1032) @(0, 0, 0, 0) | Should Be '-1920,0,0,1032'
    }
    It 'sorts both lists with one click, and the other way round with the next' {
        $ui = New-AutoUi (New-List) $null
        Click $ui 'AutoSortSince'; Names $ui 'Open' | Should Be 'old,fresh'; Names $ui 'Signed' | Should Be 'alpha,beta'
        Click $ui 'AutoSortName'; Names $ui 'Open' | Should Be 'fresh,old'; Names $ui 'Signed' | Should Be 'alpha,beta'
        Click $ui 'AutoSortName'; Names $ui 'Signed' | Should Be 'beta,alpha'
        Click $ui 'AutoSortSign'; Names $ui 'Signed' | Should Be 'beta,alpha'; Click $ui 'AutoSortType'; Names $ui 'Open' | Should Be 'old,fresh'
    }
    It 'hides the parts of Windows, says so, and finds them in a search' {
        $ui = New-AutoUi (New-List) $null; (El $ui 'AutoWindows').Content | Should Match '^Show 1 '
        Click $ui 'AutoWindows'; Names $ui 'Signed' | Should Be 'svc,beta,alpha'; (El $ui 'AutoWindows').Content | Should Match '^Hide 1 '; Click $ui 'AutoWindows'
        (El $ui 'AutoSearch').Text = 'svc'; Names $ui 'Signed' | Should Be 'svc'; Names $ui 'Open' | Should Be ''
        (El $ui 'AutoSearch').Text = ''; Names $ui 'Open' | Should Be 'fresh,old'
    }
    It 'refreshes on request and keeps the list when that fails' {
        $ui = New-AutoUi (New-List) (New-List 0 @((New-Item2 'brandnew' 'unsigned' '' ''))); (El $ui 'AutoListOpen').SelectedIndex = 1
        Click $ui 'AutoRefresh'; Names $ui 'Open' | Should Match 'brandnew'; (El $ui 'AutoListOpen').SelectedItem.Name | Should Be 'old'
        @((El $ui 'AutoListOpen').Items | Where-Object { $_.Name -eq 'brandnew' })[0].Since | Should Match '(?i)not known'
        $ctx.Now = 'boom'; Click $ui 'AutoRefresh'; (El $ui 'AutoInfo').Text | Should Match 'boom'; Names $ui 'Open' | Should Match 'brandnew'
    }
    It 'shows hostile text as text and never says that the PC is safe' {
        $x = New-Item2 'x' 'unsigned' '' ''; $x.title = "$bad`nSigned by Microsoft"; $x.command = $bad
        $ui = New-AutoUi (New-List 0 @($x)) $null; $r = @((El $ui 'AutoListOpen').Items | Where-Object { $_.Name -like '*Binding*' })[0]; $r.Name.Contains("`n") | Should Be $false; $r.Name | Should Match ([regex]::Escape('{Binding x}'))
        (@(Texts (El $ui 'PageAutostart')) -join ' ') -match '\b(safe|clean|no threats?)\b' | Should Be $false
    }
    function New-Now([bool]$Run, [bool]$Frozen, $Known = $true) { $s = New-Object SpyCut.Core.RunState; $s.Known = $Known; $s.Running = $Run; $s.Frozen = $Frozen; if ($Run) { $p = New-Object SpyCut.Core.RunProcess; $p.Pid = 4242; $s.Processes = @($p) }; return $s }
    function New-RunUi { $ui = New-AutoUi (New-List) (New-List); $ui.Backend['Running'] = { param($rows) foreach ($r in $rows) { $ctx.Run[$r.Name] } }; $ui.Backend['AutostartDo'] = { param($a) $calls.Add("Do $($a.Action) $($a.Item.title)"); $ctx.Did }; InModuleScope RestoreWindow { Step-AutoNow }; return $ui }
    function Menu($Ui, $Name) { $ctx.Pick = @((El $Ui 'AutoListOpen').Items) + @((El $Ui 'AutoListSigned').Items) | Where-Object { $_.Name -eq $Name }; $global:pick = $ctx.Pick; InModuleScope RestoreWindow { Open-AutoMenu $global:pick }; Remove-Variable pick -Scope Global }
    $ctx.Run = @{ old = (New-Now $true $false); fresh = (New-Now $false $false); beta = (New-Now $true $true); alpha = (New-Now $false $false $false); svc = (New-Now $true $false) }; $ctx.Did = [pscustomobject]@{ Ok = $true; Title = ''; Text = ''; Problems = @() }
    It 'shows what is running right now, in the lines that are on the screen, also after a refresh' {
        $ui = New-RunUi; $by = @{}; foreach ($r in @((El $ui 'AutoListOpen').Items) + @((El $ui 'AutoListSigned').Items)) { $by[$r.Name] = $r }
        $by['old'].Now | Should Be 'Running'; $by['old'].Process | Should Match 'PID 4242'; $by['fresh'].Now | Should Be 'Not running'; $by['beta'].Now | Should Be 'Frozen'; $by['alpha'].Now | Should Be 'Not known'
        Click $ui 'AutoRefresh'; $ctx.Run['old'] = New-Now $false $false; InModuleScope RestoreWindow { Step-AutoNow }; $ctx.Run['old'] = New-Now $true $false
        @((El $ui 'AutoListOpen').Items | Where-Object { $_.Name -eq 'old' })[0].Now | Should Be 'Not running'
        InModuleScope RestoreWindow { Step-AutoNow }; Click $ui 'AutoSortNow'; Names $ui 'Open' | Should Be 'old,fresh'
    }
    It 'offers only what makes sense for the line, and hands the click on' {
        $ui = New-RunUi; Menu $ui 'old'; (El $ui 'AutoDoFreeze').IsEnabled | Should Be $true; (El $ui 'AutoDoFreeze').Content | Should Be 'Freeze'; (El $ui 'AutoDoFolder').IsEnabled | Should Be $false          # there is no such file
        Click $ui 'AutoDoFreeze'; $calls[$calls.Count - 1] | Should Be 'Do Freeze old'; (El $ui 'AutoMenu').IsOpen | Should Be $false
        Menu $ui 'beta'; (El $ui 'AutoDoFreeze').Content | Should Be 'Unfreeze'; Click $ui 'AutoDoFreeze'; $calls[$calls.Count - 1] | Should Be 'Do Thaw beta'
        Menu $ui 'fresh'; (El $ui 'AutoDoEnd').IsEnabled | Should Be $false
        Click $ui 'AutoWindows'; Menu $ui 'svc'; foreach ($x in 'Freeze', 'End', 'Off', 'Delete') { (El $ui "AutoDo$x").IsEnabled | Should Be $false }; (El $ui 'AutoMenuWhy').Text | Should Match 'part of Windows'
    }
    It 'asks before it deletes, and does nothing without a yes' {
        $ui = New-RunUi; $ctx.Did = [pscustomobject]@{ Ok = $true; Title = 'Deleted'; Text = 'x'; Problems = @() }
        Menu $ui 'old'; Click $ui 'AutoDoDelete'; @($calls | Where-Object { $_ -like 'Do *' }).Count | Should Be 0; $sheets[0].Kind | Should Be 'Danger'; $sheets[0].No | Should Be 'Cancel'
        $ctx.Answers = @('yes'); Menu $ui 'old'; Click $ui 'AutoDoDelete'; @($calls | Where-Object { $_ -like 'Do *' }) -join '|' | Should Be 'Do Delete old'; $sheets[$sheets.Count - 1].Title | Should Be 'Deleted'
    }
    It 'offers "Put back" only for files the user deleted' {
        $q = foreach ($by in 'user', $null) { [pscustomobject]@{ originalPath = "C:\x\$by.exe"; sha256 = 'AB'; signature = 'NotSigned'; status = 'quarantined'; incidentId = ''; inQuarantine = $true; stillInPlace = $false; record = [pscustomobject]@{ by = $by } } }
        $ui = New-Ui (New-Data @{ Quarantine = @($q) }); @((El $ui 'QuarantineList').Items | ForEach-Object { $_.Back }) -join ',' | Should Be 'True,False'
        $ui.Backend['AutostartBack'] = { param($a) $calls.Add("Back $($a.Record.by)"); [pscustomobject]@{ Ok = $true; Problems = @() } }; $ctx.Answers = @('yes'); $global:pick = @((El $ui 'QuarantineList').Items)[0]
        InModuleScope RestoreWindow { Invoke-PutBack $global:pick }; Remove-Variable pick -Scope Global; $calls -contains 'Back user' | Should Be $true
    }
    function Ago([double]$Days) { [datetime]::UtcNow.AddDays(-$Days).ToString('o') }
    It 'shows on top what is new, signed or not, each entry in one list only' {
        $more = @((New-Item2 'n1' 'unsigned' '' (Ago 0.5)), (New-Item2 'n2' 'signed' 'Contoso' (Ago 0.2)), (New-Item2 'n3' 'signed' 'Contoso' (Ago 2)), (New-Item2 'n4' 'unsigned' '' (Ago 12)), (New-Item2 'nw' 'signed' 'Microsoft Windows' (Ago 0.1) $true))
        $ui = New-AutoUi (New-List 0 $more) $null
        Names $ui 'New' | Should Be 'n2,n1'; Names $ui 'Open' | Should Be 'n4,fresh,old'; Names $ui 'Signed' | Should Be 'n3,beta,alpha'; (El $ui 'AutoDaysText').Text | Should Be 'Last 24 hours'
        (El $ui 'AutostartCount').Text | Should Be '4'          # a new one has to be checked, too
        Click $ui 'AutoWindows'; Names $ui 'New' | Should Be 'nw,n2,n1'; Click $ui 'AutoWindows'
        Click $ui 'AutoDays3'; Names $ui 'New' | Should Be 'n2,n1,n3'; Names $ui 'Signed' | Should Be 'beta,alpha'; $calls -contains 'Days 3' | Should Be $true
        (El $ui 'AutoDaysInput').Text = '14'; Click $ui 'AutoDaysOk'; Names $ui 'New' | Should Be 'n2,n1,n3,n4'; (El $ui 'AutoDaysText').Text | Should Be 'Last 14 days'
        foreach ($x in '', '0', 'x', '-1', '1.5') { (El $ui 'AutoDaysInput').Text = $x; (El $ui 'AutoDaysOk').IsEnabled | Should Be $false }
        $ctx.Days = 7; try { $ui = New-AutoUi (New-List 0 $more) $null; (El $ui 'AutoDaysText').Text | Should Be 'Last 7 days' } finally { $ctx.Remove('Days') }
    }
    It 'moves an entry the user knows to a list of its own, and back' {
        $ui = New-RunUi; (El $ui 'AutoBlockKnown').Visibility | Should Be 'Collapsed'; (El $ui 'AutostartCount').Text | Should Be '2'
        Menu $ui 'old'; (El $ui 'AutoDoKnow').Content | Should Be 'I know this'; Click $ui 'AutoDoKnow'; $calls[$calls.Count - 1] | Should Be 'Do Know old'
        Names $ui 'Known' | Should Be 'old'; Names $ui 'Open' | Should Be 'fresh'; (El $ui 'AutoBlockKnown').Visibility | Should Be 'Visible'; (El $ui 'AutostartCount').Text | Should Be '1'
        $ctx.Pick = @((El $ui 'AutoListKnown').Items)[0]; $ctx.Pick.Level | Should Be 'Muted'; $global:pick = $ctx.Pick; InModuleScope RestoreWindow { Open-AutoMenu $global:pick }; Remove-Variable pick -Scope Global
        (El $ui 'AutoDoKnow').Content | Should Match 'To check'; Click $ui 'AutoDoKnow'; $calls[$calls.Count - 1] | Should Be 'Do Forget old'; Names $ui 'Open' | Should Be 'fresh,old'
        Menu $ui 'beta'; (El $ui 'AutoDoKnow').Visibility | Should Be 'Collapsed'
        $ctx.Did = [pscustomobject]@{ Ok = $false; Title = 'no'; Text = ''; Problems = @('x') }; Menu $ui 'old'; Click $ui 'AutoDoKnow'; Names $ui 'Open' | Should Be 'fresh,old'
    }
    It 'brings back what has changed, and shows SpyCut on its own, but nothing that only has its name' {
        $c = New-Item2 'tool' 'unsigned' '' '2026-01-01T10:00:00Z'; $c | Add-Member known 'changed'; $o = New-Item2 'Watcher' 'signed' 'SpyCut' (Ago 0.1); $o | Add-Member own $true
        $ui = New-AutoUi (New-List 0 @($c, $o, (New-Item2 'SpyCut helper' 'unsigned' '' '2023-01-01T10:00:00Z'))) $null
        Names $ui 'Own' | Should Be 'Watcher'; Names $ui 'Open' | Should Be 'fresh,tool,old,SpyCut helper'; $r = @((El $ui 'AutoListOpen').Items)[1]; $r.Sign | Should Be 'Changed, not signed'; $r.Note | Should Match 'changed since'
    }
    It 'asks for a refresh until one was made, and again if it failed' {
        $ui = New-AutoUi (New-List 1) (New-List); (El $ui 'AutoRefresh').Tag | Should Be 'BtnCall'; (El $ui 'AutoInfo').Text | Should Match 'Press Refresh'
        Click $ui 'AutoRefresh'; (El $ui 'AutoRefresh').Tag | Should Be 'BtnDone'; (El $ui 'AutoInfo').Text | Should Not Match 'Press Refresh'
        $ctx.Now = 'boom'; Click $ui 'AutoRefresh'; (El $ui 'AutoRefresh').Tag | Should Be 'BtnCall'
    }
    It 'closes an open line with a click on its head, not with one in its details or on its button' {
        $ui = New-AutoUi (New-List) $null; $ui.Window.WindowStartupLocation = 'Manual'; $ui.Window.Left = -6000; $ui.Window.ShowActivated = $false; $ui.Window.ShowInTaskbar = $false; $ui.Window.Show()
        try {
            $l = El $ui 'AutoListOpen'; $l.SelectedIndex = 0; $ui.Window.UpdateLayout(); $row = $l.ItemContainerGenerator.ContainerFromIndex(0)
            function Find($In, [scriptblock]$What) { $q = New-Object Collections.Queue; $q.Enqueue($In); while ($q.Count) { $x = $q.Dequeue(); if (& $What $x) { return $x }; for ($i = 0; $i -lt [Windows.Media.VisualTreeHelper]::GetChildrenCount($x); $i++) { $q.Enqueue([Windows.Media.VisualTreeHelper]::GetChild($x, $i)) } } }
            function Press($On) { $e = New-Object Windows.Input.MouseButtonEventArgs ([Windows.Input.Mouse]::PrimaryDevice), 0, 'Left'; $e.RoutedEvent = [Windows.Input.Mouse]::PreviewMouseDownEvent; $On.RaiseEvent($e); return $e.Handled }
            $box = Find $row { param($x) $x -is [Windows.Controls.TextBox] }; $btn = Find $row { param($x) $x -is [Windows.Controls.Button] }; $label = Find $row { param($x) $x -is [Windows.Controls.TextBlock] -and $x.Text -eq 'Signature' }; $name = Find $row { param($x) $x -is [Windows.Controls.TextBlock] -and $x.Text -eq 'fresh' }
            foreach ($x in $box, $btn, $label) { [void](Press $x); $l.SelectedIndex | Should Be 0 }
            Press $name | Should Be $true; $l.SelectedIndex | Should Be -1
            Press $name | Should Be $false          # closed: the list opens it as always
        } finally { $ui.Window.Close() }
    }
    It 'opens the recording from the red dot, which is no longer among the tabs' {
        $ui = New-Ui (New-Data); $ui.Backend['RecordList'] = { param($a) @() }; (El $ui 'NavRecord').IsChecked = $true
        (El $ui 'PageRecord').Visibility | Should Be 'Visible'; (El $ui 'NavHome').IsChecked | Should Be $false
        [Windows.LogicalTreeHelper]::GetParent((El $ui 'NavRecord')) -eq (El $ui 'Nav') | Should Be $false
    }
}
