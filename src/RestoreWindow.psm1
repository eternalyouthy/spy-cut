#Requires -Version 5.1
<#
    SpyCut - the Restore window (D58): what is on the screen, and what a click asks for. What is done about it is in
    RestoreActions.psm1; the layout in RestoreWindow.xaml, colours and styles in Theme.xaml.

    The window runs elevated and shows text an attacker may have written (paths, names, signers, report contents). It
    goes through ConvertTo-STDisplayText into TextBlock.Text / TextBox.Text only: never into XAML, never into the
    Content of a button, never clickable.

    Slow work runs in a runspace of its own, so the window keeps painting. One thing at a time: while something is
    running or a question is open, every other button does nothing and the window does not close.

    An open window follows what happens (D78): every 2 seconds Step-Watch looks for changed files and reads the data again.
#>
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml
foreach ($m in 'Common', 'Response', 'Restore', 'Learning', 'ReviewDialog', 'RestoreActions') { Import-Module (Join-Path $PSScriptRoot "$m.psm1") -DisableNameChecking }

class STAlertRow { [int]$Index; [string]$When; [string]$Level; [string]$Verdict; [string]$Title }
class STRecordRow { [int]$Index; [string]$Name; [string]$When; [string]$Level; [string]$Verdict; [string]$Title }
class STFileRow { [string]$Name; [string]$Path; [string]$Signature; [string]$Sha; [string]$Status; [string]$Title; [int]$Index; [bool]$Back }

$script:W = $null                       # the window being shown
$script:LearnDays = 3, 7, 14            # the only lengths offered
$script:AutoGroups = 'New', 'Open', 'Known', 'Signed', 'DrvOpen', 'DrvSigned', 'Own'          # the lists of the Autostart page
$script:AutoFreshMinutes = 5            # opening the Autostart page looks again if the list is older
$script:WatchMs = 2000                  # how often the open window looks for changes
$script:MaxAgeSeconds = 60              # read again after that long in any case: some things change without a file (the sensors fall silent)
# What the window asks for -> the function that does it (RestoreActions.psm1, Learning.psm1).
$script:Work = @{ Load = 'Get-STRestoreData'; Seen = 'Set-STAlertsSeen'; Restore = 'Invoke-STWindowRestore'; Keep = 'Invoke-STKeepOffline'; Case = 'Get-STFalsePositiveCase'; Trust = 'Invoke-STFalsePositive'
                  Days = 'Set-STLearningDays'; Rows = 'Get-STLearningReview'; Review = 'Invoke-STReviewDecision'; Open = 'Open-STReport'; Theme = 'Save-STWindowTheme'; Link = 'Open-STLink'
                  RecordList = 'Get-STRecordings'; RecordStart = 'Start-STRecording'; RecordEnd = 'Complete-STRecording'; RecordShare = 'Export-STRecording'; RecordOpen = 'Open-STRecordingSummary'; RecordShow = 'Start-STByExplorer'; RecordDelete = 'Remove-STRecording'
                  AutostartSaved = 'Read-STAutostart'; Autostart = 'Update-STAutostart'; AutostartDo = 'Invoke-STAutostartAction'; AutostartBack = 'Invoke-STAutostartReturn'
                  AutostartDays = 'Read-STAutostartDays'; AutostartSetDays = 'Save-STAutostartDays' }
# Shown before every recording and after it (Recording.psm1 writes its own list into the summary).
$script:Pitfalls = 'Malware often waits: an hour, until the next restart, or until you are away. What happens after the recording is not in it.',
    'A program can notice that it is being watched, above all with administrator rights, and then behaves. "Nothing suspicious" is no proof.',
    'Drivers, code hidden in other programs, and work that Windows does on its behalf are seen only in part.',
    'Large installers may run a little slower. A program that floods the PC with actions ends the recording.',
    'The recording stays on this PC. It contains your folder and file names: share only the copy SpyCut makes for that.',
    'If you show that copy to an AI, take its answer as a second opinion. The verdict here comes from fixed rules.'

function Get-Prop($o, [string]$n, $d = $null) { if ($null -ne $o -and $o -isnot [string] -and $o.PSObject.Properties[$n]) { return $o.$n }; return $d }
function Get-El([string]$Name) { return $script:W.Window.FindName($Name) }
function Set-Shown($Element, [bool]$On) { $Element.Visibility = if ($On) { 'Visible' } else { 'Collapsed' } }
function Set-Look($Element, [string]$Style) { $Element.SetResourceReference([Windows.FrameworkElement]::StyleProperty, $Style) }
function Set-Colour($Element, $Property, [string]$Key) { $Element.SetResourceReference($Property, $Key) }
function Test-Animated { return ($script:W.Window.IsVisible -and [Windows.SystemParameters]::ClientAreaAnimation) }

# ------------------------------------------------------------------ building
function New-STRestoreWindow {
    <#
        Builds the window without showing it: no elevation, no install needed.
        -Backend: { name = scriptblock } replaces parts of $script:Work (tests, screenshots); called with the arguments as one
        hashtable. -Answer: called instead of waiting for a click, with the sheet's description; returns 'yes' or 'no', or
        the typed word. -Start: starts reading the data in the background right away (Show-STRestoreWindow shows it).
        Returns { Window; Data; ... }.
    #>
    param([ValidateSet('Dark', 'Light')][string]$Theme = 'Dark', [string]$Emergency = '', [string]$Icon, [string]$InstallRoot, [hashtable]$Backend = @{}, [scriptblock]$Answer, [switch]$Start)
    $script:W = [pscustomobject]@{
        Window = $null; Data = $null; Emergency = $Emergency; InstallRoot = $InstallRoot; Backend = $Backend; Answer = $Answer
        Alert = $null; DefaultAlert = -1; Opened = $false; Review = $null; Filling = $false
        Working = $false; Busy = $false; CloseAfter = $false; Sheet = $null; Reply = 'no'; Frame = $null; Poll = $null; Job = $null
        Shell = $null; Starting = $null; Local = $false; FocusBefore = $null
        RecFile = $null; Rec = $null; RecTimer = $null; RecGuard = $null; RecShown = $null; RecEnding = $false; Recordings = $null; Newest = ''; Unseen = $false
        Auto = $null; AutoRows = @(); AutoOf = $null; AutoJob = $null; AutoShell = $null; AutoTimer = $null; AutoSort = 'Since'; AutoDown = $true; AutoWindows = $false; AutoError = ''; AutoLook = $null; AutoNow = $null; AutoPick = $null; AutoSorted = $false; AutoDays = 0; AutoDone = $false; AutoBlink = $false; AutoFolds = $null
        Watch = $null; Refresh = $null; Stamp = ''; Age = [Diagnostics.Stopwatch]::StartNew()
    }
    if ($Start) { Start-Background }
    $w = [Windows.Markup.XamlReader]::Parse([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'RestoreWindow.xaml')))
    $w.Resources.MergedDictionaries.Add([Windows.Markup.XamlReader]::Parse([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Theme.xaml'))))
    $script:W.Window = $w
    if ($Icon -and [IO.File]::Exists($Icon)) { try { $w.Icon = [Windows.Media.Imaging.BitmapFrame]::Create((New-Object Uri $Icon), 'None', 'OnLoad') } catch { Write-STLog WARN "restore window: icon not loaded: $_" } }
    $area = [Windows.SystemParameters]::WorkArea          # small screens and high scaling
    $w.MinWidth = [Math]::Min($w.MinWidth, $area.Width); $w.MinHeight = [Math]::Min($w.MinHeight, $area.Height)
    $w.Width = [Math]::Min($w.Width, $area.Width); $w.Height = [Math]::Min($w.Height, $area.Height)
    (Get-El 'ThemeLight').IsChecked = $Theme -eq 'Light'; (Get-El 'ThemeDark').IsChecked = $Theme -ne 'Light'
    Set-STWindowTheme $Theme
    Update-Steps

    (Get-El 'ThemeDark').add_Checked({ Set-STWindowTheme 'Dark' -Fade -Save })
    (Get-El 'ThemeLight').add_Checked({ Set-STWindowTheme 'Light' -Fade -Save })
    foreach ($p in 'Home', 'Alerts', 'Quarantine', 'Learning', 'Autostart', 'Record') { $n = Get-El "Nav$p"; $n.Tag = $p; $n.add_Checked({ param($s, $e) Set-STWindowPage $s.Tag }) }
    (Get-El 'MoreBtn').add_Click({ (Get-El 'NavAlerts').IsChecked = $true })
    (Get-El 'HistoryBtn').add_Click({ (Get-El 'NavAlerts').IsChecked = $true })
    (Get-El 'LearnOpenBtn').add_Click({ (Get-El 'NavLearning').IsChecked = $true })
    (Get-El 'AlertList').add_SelectionChanged({ if (-not $script:W.Filling) { Select-Alert } })
    (Get-El 'ReadBox').add_Checked({ Update-Steps }); (Get-El 'ReadBox').add_Unchecked({ Update-Steps })
    foreach ($b in 'OpenBtn', 'OpenBtn2') { (Get-El $b).add_Click({ Invoke-Safely { Invoke-OpenReport } }) }
    foreach ($b in 'RestoreBtn', 'RestoreBtn2') { (Get-El $b).add_Click({ Invoke-Safely { Invoke-RestoreNetwork } }) }
    foreach ($b in 'FalseBtn', 'FalseBtn2') { (Get-El $b).add_Click({ Invoke-Safely { Invoke-FalsePositive } }) }
    (Get-El 'KeepBtn').add_Click({ Invoke-Safely { Invoke-KeepOffline } })
    (Get-El 'ReviewBtn').add_Click({ Invoke-Safely { Open-Review } })
    foreach ($d in $script:LearnDays) { $c = Get-El "Days$d"; $c.Tag = $d; $c.add_Click({ param($s, $e) $script:W.Job = [int]$s.Tag; Invoke-Safely { Set-LearnDays ([int]$script:W.Job) } }) }
    Initialize-Record
    Initialize-Autostart
    (Get-El 'SheetYes').add_Click({ Close-Sheet 'yes' }); (Get-El 'SheetNo').add_Click({ Close-Sheet 'no' })
    (Get-El 'AboutBtn').add_Click({ Show-STWindowAbout }); (Get-El 'AboutClose').add_Click({ Hide-STWindowAbout })
    (Get-El 'About').add_MouseLeftButtonDown({ param($s, $e) if ($e.OriginalSource -eq $s -or $e.OriginalSource -eq (Get-El 'AboutTop')) { Hide-STWindowAbout } })          # a click next to the card, also on the title bar
    foreach ($p in 'Repo', 'Releases', 'Author') { $b = Get-El "About$p"; $b.Tag = $p; $b.add_Click({ param($s, $e) Invoke-Link $s.Tag }) }
    (Get-El 'MinBtn').add_Click({ $script:W.Window.WindowState = 'Minimized' })
    (Get-El 'MaxBtn').add_Click({ $script:W.Window.WindowState = if ($script:W.Window.WindowState -eq 'Maximized') { 'Normal' } else { 'Maximized' } })
    (Get-El 'CloseBtn').add_Click({ $script:W.Window.Close() })
    (Get-El 'PageHome').add_SizeChanged({ [Windows.Controls.Canvas]::SetLeft((Get-El 'HeroGlow'), ((Get-El 'PageHome').ActualWidth - 1000) / 2) })
    # Without a system frame, a maximized window covers the screen to the last pixel and a taskbar that hides itself cannot come out (D83).
    $w.add_SourceInitialized({
        try {
            $hook = [Delegate]::CreateDelegate([Windows.Interop.HwndSourceHook], [SpyCut.Core.MaxWindow].GetMethod('Hook'))
            [Windows.Interop.HwndSource]::FromHwnd((New-Object Windows.Interop.WindowInteropHelper $script:W.Window).Handle).AddHook($hook)
        } catch { Write-STLog WARN "restore window: size of the maximized window: $_" }
    })
    $w.add_StateChanged({ Update-Maximized })
    $w.add_PreviewKeyDown({ param($s, $e) if ($e.Key -eq 'Tab') { Set-FocusRing $true } })
    $w.add_PreviewMouseDown({ Set-FocusRing $false }); $w.add_Deactivated({ Set-FocusRing $false })
    $w.add_PreviewKeyDown({ param($s, $e)
        if ($e.Key -ne 'Escape') { return }
        if ($script:W.Busy) { $e.Handled = $true } elseif ((Get-El 'About').IsVisible -and (Get-El 'About').IsHitTestVisible) { Hide-STWindowAbout; $e.Handled = $true } elseif ($script:W.Sheet) { Close-Sheet 'no'; $e.Handled = $true } elseif ($script:W.Review) { Close-STReview $script:W.Review; $e.Handled = $true }
    })
    $w.add_Closing({ param($s, $e)
        if ($script:W.Rec -and -not $script:W.Working -and -not $script:W.Busy) { $e.Cancel = $true; [void]$script:W.Window.Dispatcher.BeginInvoke([Action]{ Invoke-Safely { Invoke-RecordClose } }) }
        elseif ($script:W.Busy) { $e.Cancel = $true }                                                                             # finish first
        elseif ($script:W.Working) { $e.Cancel = $true; $script:W.CloseAfter = $true; if ($script:W.Sheet) { Close-Sheet 'no' } }        # an open question: "no", then close
    })
    return $script:W
}

function Set-FocusRing([bool]$On) {
    <# The frame around the button that has the focus: only for somebody who goes through the window with Tab. #>
    $r = $script:W.Window.Resources
    if ($On) { $r['FocusRing'] = $r['Accent'] } else { $r.Remove('FocusRing') }
}

function Update-Maximized {
    <# The button, and the edge: a maximized window ends where the screen ends (D83), so a border for resizing would lie under the mouse there
       and the window could not be pulled down from the very top. No border and no line then; the header and the buttons reach the edge. #>
    $max = $script:W.Window.WindowState -eq 'Maximized'; $b = Get-El 'MaxBtn'
    [Windows.Shell.WindowChrome]::GetWindowChrome($script:W.Window).ResizeBorderThickness = New-Object Windows.Thickness $(if ($max) { 0 } else { 6 })
    (Get-El 'Frame').BorderThickness = New-Object Windows.Thickness $(if ($max) { 0 } else { 1 })
    (Get-El 'AboutTop').Margin = New-Object Windows.Thickness $(if ($max) { 0 } else { 5, 5, 5, 0 })
    (Get-El 'MaxMark').Data = [Windows.Media.Geometry]::Parse($(if ($max) { 'M0,2.5 L6.5,2.5 L6.5,9 L0,9 Z M2.5,2.5 L2.5,0 L9,0 L9,6.5 L6.5,6.5' } else { 'M0,0 L9,0 L9,9 L0,9 Z' }))
    [Windows.Automation.AutomationProperties]::SetName($b, $(if ($max) { 'Restore down' } else { 'Maximize' }))
}

function Show-STRestoreWindow {
    <# Shows the window, then puts the data in it (the window is there at once; reading takes a moment). Returns when it is closed. #>
    $w = $script:W.Window
    $w.Topmost = $true          # once in front of whatever is open
    $w.add_ContentRendered({ Invoke-Safely { Invoke-Reload -Seen; $script:W.Window.Topmost = $false; [void]$script:W.Window.Activate()
        # after the activation is through: Windows gives the focus to the first tab otherwise
        [void]$script:W.Window.Dispatcher.BeginInvoke([Windows.Threading.DispatcherPriority]::ApplicationIdle, [Action]{ if (-not $script:W.Working) { Set-FirstFocus } })
        $t = New-Object Windows.Threading.DispatcherTimer; $t.Interval = [TimeSpan]::FromMilliseconds($script:WatchMs); $t.add_Tick({ Step-Watch }); $script:W.Watch = $t; $t.Start() } })
    $w.add_Activated({ Update-Seen })
    try { [void]$w.ShowDialog() } finally { foreach ($t in $script:W.Watch, $script:W.RecTimer, $script:W.AutoTimer, $script:W.AutoNow) { if ($t) { $t.Stop() } }; if ($script:W.AutoJob) { try { [void]$script:W.AutoJob.Shell.BeginStop($null, $null) } catch { } }; if ($script:W.Rec) { $script:W.Rec.Dispose() }; if ($script:W.Shell) { try { $script:W.Shell.Dispose() } catch { } } }
}

# ------------------------------------------------------------------ look
function Set-STWindowTheme {
    param([Parameter(Mandatory)][ValidateSet('Dark', 'Light')][string]$Theme, [switch]$Fade, [switch]$Save)
    $w = $script:W.Window
    $frame = Get-El 'Frame'
    if ($Fade -and $frame.ActualWidth -ge 1 -and (Test-Animated)) {
        # a picture of the old colours fades out over the new ones
        $dpi = [Windows.PresentationSource]::FromVisual($w).CompositionTarget.TransformToDevice.M11
        $shot = New-Object Windows.Media.Imaging.RenderTargetBitmap ([int][Math]::Ceiling($frame.ActualWidth * $dpi)), ([int][Math]::Ceiling($frame.ActualHeight * $dpi)), (96 * $dpi), (96 * $dpi), ([Windows.Media.PixelFormats]::Pbgra32)
        $shot.Render($frame)
        $img = Get-El 'Fade'; $img.Source = $shot; $img.Visibility = 'Visible'
        $a = New-Object Windows.Media.Animation.DoubleAnimation 1, 0, ([Windows.Duration][TimeSpan]::FromMilliseconds(260))
        $a.add_Completed({ $i = Get-El 'Fade'; $i.Visibility = 'Collapsed'; $i.Source = $null })
        $img.BeginAnimation([Windows.UIElement]::OpacityProperty, $a)
    }
    $colours = $w.Resources.MergedDictionaries[0][$Theme]
    foreach ($k in $colours.Keys) { $w.Resources[$k] = $colours[$k] }
    if ($Save) { try { [void](Invoke-Work 'Theme' @{ Theme = $Theme } -Here) } catch { Write-STLog WARN "restore window: theme not saved: $_" } }
}

function Set-STWindowPage {
    <# Home | Alerts | Quarantine | Learning | Autostart | Record | Review #>
    param([Parameter(Mandatory)][ValidateSet('Home', 'Alerts', 'Quarantine', 'Learning', 'Autostart', 'Record', 'Review')][string]$Page)
    foreach ($p in 'Home', 'Alerts', 'Quarantine', 'Learning', 'Autostart', 'Record', 'Review') {
        $e = Get-El "Page$p"
        Set-Shown $e ($p -eq $Page)
        if ($p -eq $Page -and (Test-Animated)) { $e.BeginAnimation([Windows.UIElement]::OpacityProperty, (New-Object Windows.Media.Animation.DoubleAnimation 0, 1, ([Windows.Duration][TimeSpan]::FromMilliseconds(180)))) }
    }
    if ($Page -ne 'Review') { (Get-El "Nav$Page").IsChecked = $true }
    if ($Page -eq 'Autostart') { Open-Autostart } else { (Get-El 'AutoMenu').IsOpen = $false; (Get-El 'AutoDaysMenu').IsOpen = $false; if ($script:W.AutoNow) { $script:W.AutoNow.Stop() } }
    if ($Page -eq 'Record' -and $null -eq $script:W.Recordings -and $script:W.Data) { Invoke-Safely { Update-RecordList } }
}

# ------------------------------------------------------------------ data on the screen
function Format-Local([string]$Utc) {
    if (-not $Utc) { return '' }
    try { return [datetime]::Parse($Utc, $null, 'RoundtripKind').ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') } catch { return ConvertTo-STDisplayText $Utc 40 }
}
function Format-Level($Alert) {
    if ($Alert.error) { return 'Unreadable' }
    if ($Alert.kind -eq 'tamper') { return 'SpyCut' }
    $s = ConvertTo-STDisplayText $Alert.severity 20
    if ($s) { return $s.Substring(0, 1).ToUpperInvariant() + $s.Substring(1) }
    return ''
}
function Format-Signature([string]$Status) {
    <# Reports say 'NotSigned', 'Valid (Embedded, signer: Name)' or 'Valid (Name)'; errors come as text. #>
    if (-not $Status) { return '' }
    if ($Status -match '^Valid(?: \((?:\w+, signer: )?(?<who>.+)\))?$') { if ($Matches['who']) { return "Signed by $(ConvertTo-STDisplayText $Matches['who'] 80)" }; return 'Signed' }
    if ($Status -eq 'NotSigned') { return 'Not signed' }
    return "Signature: $(ConvertTo-STDisplayText $Status 60)"
}
function Format-Verdict($Alert) {
    if ($Alert.error) { return ConvertTo-STDisplayText $Alert.error 1000 }
    if ($Alert.verdict) { return ConvertTo-STDisplayText $Alert.verdict 1000 }
    return 'The report has no summary. Open it to see what happened.'
}
function Format-Quarantine($Record) {
    if (-not $Record) { return '' }
    if ($Record.inQuarantine) { return 'The file is in quarantine' }
    return 'Blocked in place (the move is retried every 5 minutes)'
}
function Get-LeafName([string]$Path) { return ConvertTo-STDisplayText (@($Path -split '\\')[-1]) 160 }          # not Path.GetFileName: it throws on odd characters
function Get-QuarantineOf($Alert) {
    foreach ($q in @($script:W.Data.Quarantine)) { if ($q -and $Alert -and $Alert.image -and [string]::Equals($q.originalPath, $Alert.image, [StringComparison]::OrdinalIgnoreCase)) { return $q } }
    foreach ($q in @($script:W.Data.Quarantine)) { if ($q -and $Alert -and $q.incidentId -eq $Alert.id) { return $q } }
    return $null
}

function Update-STWindowData {
    <#
        Puts what Get-STRestoreData returned on the screen. It also runs while the user is reading: the selected alert, the
        tick and the place in the lists stay, unless there is a new alert to read or the network has just been cut.
    #>
    param([Parameter(Mandatory)]$Data)
    $old = $script:W.Data
    $script:W.Data = $Data
    $alerts = @($Data.Alerts); $files = @($Data.Quarantine)

    # network
    $off = [bool]$Data.LockActive
    Set-Colour (Get-El 'HeroGlow') ([Windows.Shapes.Shape]::FillProperty) $(if ($off) { 'GlowErr' } else { 'Glow' })
    if ($off -and -not $Data.Recorded) {
        (Get-El 'HeroTitle').Text = 'SpyCut''s network block is in place'
        (Get-El 'HeroText').Text = 'The record of when and why it began is missing. Read the newest report before you turn the network back on.'
    } elseif ($off) {
        $n = @($Data.LockIds).Count
        (Get-El 'HeroTitle').Text = 'Your network is off'
        (Get-El 'HeroText').Text = "SpyCut cut it on $(Format-Local $Data.LockSince)$(if ($n) { " ($n $(if ($n -eq 1) { 'alert' } else { 'alerts' }))" }). Read the report first."
    } else {
        (Get-El 'HeroTitle').Text = 'Your network is not blocked by SpyCut'
        (Get-El 'HeroText').Text = 'There is nothing to turn back on. Past alerts are listed under Alerts.'
    }
    $sensors = Get-Prop $Data 'Sensors'
    Set-Shown (Get-El 'SensorLine') ([bool]$sensors)
    if ($sensors) {
        (Get-El 'SensorText').Text = [string]$sensors.Text
        (Get-El 'SensorLine').ToolTip = [string]$sensors.Detail
        Set-Colour (Get-El 'SensorDot') ([Windows.Shapes.Shape]::FillProperty) $(switch ([string]$sensors.Level) { 'ok' { 'Ok' } 'failed' { 'Err' } default { 'Warn' } })
        Set-Colour (Get-El 'SensorText') ([Windows.Controls.TextBlock]::ForegroundProperty) $(switch ([string]$sensors.Level) { 'ok' { 'Muted' } 'failed' { 'Err' } default { 'Warn' } })
    }
    Set-Shown (Get-El 'Wire') $true; Set-Shown (Get-El 'WireOff') $off; Set-Shown (Get-El 'WireOn') (-not $off)
    Set-Shown (Get-El 'OffArea') $off; Set-Shown (Get-El 'CalmArea') (-not $off)
    Set-Shown (Get-El 'RestoreBtn2') $off

    # mode
    $t = switch ($Data.Mode) {
        'Armed' { @('Full protection (Armed)', 'A program SpyCut does not know that reads your saved passwords is stopped, and the network is blocked.') }
        'Learn' { @('Learning', 'Unknown unsigned programs and scripts are stopped. Unknown signed programs are only recorded.') }
        'Test' { @('Test', 'SpyCut only reports. Nothing is stopped and the network is never blocked.') }
        default { @('Unknown', 'SpyCut''s settings could not be read.') }
    }
    (Get-El 'ModeTitle').Text = $t[0]; (Get-El 'ModeText').Text = $t[1]
    $ver = [string](Get-Prop $Data 'Version')
    (Get-El 'VersionText').Text = if ($ver) { "SpyCut $(ConvertTo-STDisplayText $ver 20)" } else { '' }
    (Get-El 'AboutVersion').Text = if ($ver) { "Version $(ConvertTo-STDisplayText $ver 20)" } else { '' }

    Update-Learning $Data

    # alerts
    (Get-El 'AlertsCount').Text = [string]$alerts.Count
    Set-Shown (Get-El 'AlertsBody') ($alerts.Count -gt 0); Set-Shown (Get-El 'AlertsNone') ($alerts.Count -eq 0)
    Set-Shown (Get-El 'HistoryBtn') ($alerts.Count -gt 0)
    if ($alerts.Count) { (Get-El 'LastTitle').Text = (Format-Local $alerts[0].utc); (Get-El 'LastText').Text = Format-Verdict $alerts[0] }
    else { (Get-El 'LastTitle').Text = 'No alerts yet'; (Get-El 'LastText').Text = 'If a program reads your saved passwords, the report appears here and on your Desktop.' }
    $rows = New-Object Collections.Generic.List[object]
    $first = -1
    for ($i = 0; $i -lt $alerts.Count; $i++) {
        $a = $alerts[$i]; $r = New-Object STAlertRow
        $r.Index = $i; $r.When = Format-Local $a.utc; $r.Level = Format-Level $a; $v = Format-Verdict $a
        $r.Verdict = if ($v.Length -gt 200) { $v.Substring(0, 200) } else { $v }
        if (-not $r.When) { $r.When = ConvertTo-STDisplayText $a.id 60 }
        $r.Title = "$($r.When), $($r.Level): $($r.Verdict)"
        $rows.Add($r)
        if ($first -lt 0 -and @($Data.LockIds) -contains $a.id) { $first = $i }          # the newest alert of this lockdown ...
    }
    if ($first -lt 0 -and $alerts.Count) { $first = 0 }                                  # ... or simply the newest
    $script:W.DefaultAlert = $first
    $pick = $first
    if ($old) {
        $known = @(@($old.Alerts) | Where-Object { $_ } | ForEach-Object { $_.id })
        if (($first -ge 0 -and $known -notcontains $alerts[$first].id) -or ($off -and -not $old.LockActive)) {
            # "I have read the report" was said about another alert.
            $script:W.Opened = $false; (Get-El 'ReadBox').IsChecked = $false
        } elseif ($script:W.Alert) {
            for ($i = 0; $i -lt $alerts.Count; $i++) { if ($alerts[$i].id -eq $script:W.Alert.id) { $pick = $i; break } }
        }
    }
    $list = Get-El 'AlertList'
    $script:W.Filling = $true
    try { Set-Rows $list $rows; $list.SelectedIndex = $pick } finally { $script:W.Filling = $false }

    # quarantine
    (Get-El 'QuarantineCount').Text = [string]$files.Count
    (Get-El 'QuarantineHead').Text = if ($files.Count) { "$($files.Count) file$(if ($files.Count -ne 1) { 's' }) moved away" } else { 'Nothing in quarantine' }
    (Get-El 'QuarantineText').Text = if ($files.Count) { 'Nothing can start them again. To get one back, choose "False positive" for its alert, or "Put back" if you deleted it yourself.' } else { 'When SpyCut stops an unsigned program, it moves the file here.' }
    $rows = New-Object Collections.Generic.List[object]
    foreach ($q in $files) {
        $r = New-Object STFileRow
        $r.Name = Get-LeafName $q.originalPath; $r.Path = ConvertTo-STDisplayText $q.originalPath 400; $r.Signature = Format-Signature $q.signature; $r.Sha = "SHA-256 $(ConvertTo-STDisplayText $q.sha256 80)"
        $r.Status = if ($q.inQuarantine) { 'In quarantine' } elseif ($q.stillInPlace) { 'Blocked in place, move is retried' } else { 'Missing' }
        $r.Title = "$($r.Name), $($r.Status), $($r.Path)"; $r.Index = $rows.Count; $r.Back = [bool]($q.inQuarantine -and (Get-Prop (Get-Prop $q 'record') 'by') -eq 'user')
        $rows.Add($r)
    }
    Set-Rows (Get-El 'QuarantineList') $rows
    Select-Alert
}

function Set-Rows($List, $Rows, [string]$Key) {
    <# New rows only if they differ: the list would jump to its top and lose the keyboard focus. #>
    if (-not $Key) { $Key = @($Rows | ForEach-Object { $r = $_; @($r.PSObject.Properties | ForEach-Object { [string]$_.Value }) -join "`t" }) -join "`n" }
    if ($null -ne $List.ItemsSource -and $List.Tag -ceq $key) { return }
    $focus = $List.IsKeyboardFocusWithin
    $List.ItemsSource = $Rows; $List.Tag = $key
    if ($focus) { [void]$List.Focus() }
}

function Update-Learning($Data) {
    $lp = $Data.Progress; $learning = $Data.Mode -eq 'Learn' -and $lp; $open = if ($lp) { $lp.Open } else { 0 }
    $show = [bool]($learning -or $open)
    Set-Shown (Get-El 'NavLearning') $show; Set-Shown (Get-El 'CalmLearning') $show
    if (-not $show) {
        if (-not $script:W.Review -and (Get-El 'NavLearning').IsChecked) { Set-STWindowPage 'Home' }          # its tab is gone
        return
    }
    (Get-El 'LearningCount').Text = if ($open) { [string]$open } else { '' }
    $day = [int][math]::Floor($lp.Days)
    if ($learning -and $lp.Due) {
        $title = 'Learning is ready to finish'
        $at = Get-Prop $lp 'ArmUtc'
        $text = if ($open) { "SpyCut has been learning for $day days. $open signed program(s) wait for your decision." } else { "SpyCut has been learning for $day days. There is nothing new to decide." }
        $text += if ($at) { " Full protection comes on by itself on $(Format-STArmTime $at) and stops programs you did not trust." } elseif ($open) { ' SpyCut will tell you when full protection comes on by itself.' } else { ' Full protection comes on by itself soon.' }
    } elseif ($learning) {
        $title = "Learning: day $($day + 1)"
        $text = "$(if ($open) { "$open signed program(s) recorded so far" } else { 'No unknown signed program recorded so far' }). You do not have to wait: switch to full protection whenever you like."
    } else {
        $title = "$open learned program(s) never reviewed"
        $text = if ($Data.Mode -eq 'Armed') { 'They were recorded while learning. Full protection stops them.' } else { 'They were recorded while learning. They are not trusted.' }
    }
    (Get-El 'LearnTitle').Text = $title; (Get-El 'CalmLearnTitle').Text = if ($learning -and -not $lp.Due) { "Day $($day + 1)" } else { $title }
    foreach ($n in 'LearnText', 'CalmLearnText') { (Get-El $n).Text = $text }
    (Get-El 'LearnIntro').Text = if ($learning) { 'SpyCut records signed programs that read your passwords, so it knows them later. You decide which ones to trust; full protection is switched on there too.' } else { 'Signed programs that read your passwords while SpyCut was learning. You decide which ones to trust.' }
    Set-Shown (Get-El 'LearnTrack') ([bool]$learning); Set-Shown (Get-El 'DaysBox') ([bool]$learning)
    if (-not $learning) { return }
    # one block per day; the filled ones are over
    $of = if ($lp.Chosen) { [int]$lp.Chosen } else { 14 }
    $track = Get-El 'LearnTrack'; $track.Children.Clear()
    for ($i = 0; $i -lt $of; $i++) {
        $b = New-Object Windows.Controls.Border; $b.CornerRadius = New-Object Windows.CornerRadius 4; $b.Margin = New-Object Windows.Thickness $(if ($of -gt 21) { 1 } else { 3 }), 0, $(if ($of -gt 21) { 1 } else { 3 }), 0
        Set-Colour $b ([Windows.Controls.Border]::BackgroundProperty) $(if ($lp.Due -or $i -le $day) { 'AccentFill' } else { 'Line' })
        [void]$track.Children.Add($b)
    }
    foreach ($d in $script:LearnDays) { (Get-El "Days$d").IsChecked = $d -eq $lp.Chosen }
    (Get-El 'DaysText').Text = if ($script:LearnDays -contains $lp.Chosen) { 'Then SpyCut asks you about the programs it recorded, and switches to full protection by itself two days later. Nothing recorded: at once.' } else { "Now: $(Format-STLearningDays $lp.Chosen). It stays like this unless you pick another length." }
}

function Select-Alert {
    <# Shows the selected alert on the network page and in the details. #>
    $i = (Get-El 'AlertList').SelectedIndex
    $a = if ($i -ge 0) { @($script:W.Data.Alerts)[$i] } else { $null }
    if ($script:W.Alert -and (-not $a -or $a.id -ne $script:W.Alert.id)) { $script:W.Opened = $false }
    $script:W.Alert = $a
    $q = if ($a) { Get-QuarantineOf $a } else { $null }

    $verdict = if ($a) { Format-Verdict $a } else { 'SpyCut has no alert report on this PC.' }
    $image = if ($a) { ConvertTo-STDisplayText $a.image 400 } else { '' }
    (Get-El 'WhatHead').Text = if ($a -and $i -ne $script:W.DefaultAlert) { "THE ALERT YOU SELECTED, $(Format-Local $a.utc)" } else { 'WHAT HAPPENED' }
    Set-Shown (Get-El 'MoreBtn') (@($script:W.Data.Alerts).Count -gt 1)
    (Get-El 'WhatVerdict').Text = $verdict
    (Get-El 'WhatProgram').Text = $image; Set-Shown (Get-El 'WhatProgram') ([bool]$image)
    Set-Shown (Get-El 'WhatHint') ([bool]($a -and $a.txt))
    $tags = Get-El 'WhatTags'; $tags.Children.Clear()
    if ($a) {
        if (-not $a.error -and $a.signature) { Add-Tag $tags (Format-Signature $a.signature) $(if ($a.signature -match '^Valid\b') { 'Muted' } else { 'Err' }) }
        if ($q) { Add-Tag $tags $(if ($q.inQuarantine) { 'File in quarantine' } else { 'File blocked in place' }) 'Muted' }
        if ($a.error) { Add-Tag $tags 'Report unreadable' 'Warn' }
        if ($a.mode -eq 'Test') { Add-Tag $tags 'Test mode: nothing was stopped' 'Warn' }
    }
    Set-Shown $tags ($tags.Children.Count -gt 0)

    (Get-El 'DetWhen').Text = if ($a) { (@((Format-Local $a.utc), (Format-Level $a)) | Where-Object { $_ }) -join '   ' } else { '' }
    (Get-El 'DetVerdict').Text = if (-not $a) { 'No alert selected.' } elseif ($a.error) { 'This report could not be read' } else { $verdict }
    (Get-El 'DetError').Text = if ($a) { ConvertTo-STDisplayText $a.error 300 } else { '' }
    Set-Shown (Get-El 'DetErrorBox') ([bool]($a -and $a.error))
    $fields = @(if ($a) {
        foreach ($x in @(@('Program', $a.image, 400), @('Signature', (Format-Signature $a.signature), 200), @('SHA-256', $a.sha256, 80), @('Quarantine', (Format-Quarantine $q), 200),
                         @('Mode', $a.mode, 20), @('Severity', $a.severity, 20), @('Report', $a.txt, 400))) { if ($x[1]) { [pscustomobject]@{ Label = $x[0]; Value = (ConvertTo-STDisplayText $x[1] $x[2]) } } }
    })
    $f = Get-El 'DetFields'; $key = @($fields | ForEach-Object { "$($_.Label)`t$($_.Value)" }) -join "`n"
    if ($f.Tag -cne $key) {                    # unchanged fields stay: the user may be copying from one
        $f.Children.Clear(); $f.Tag = $key
        foreach ($x in $fields) { Add-Field $f $x.Label $x.Value }
    }
    Update-Steps
}

function Add-Tag($Panel, [string]$Text, [string]$Colour) {
    $b = New-Object Windows.Controls.Border
    $b.CornerRadius = New-Object Windows.CornerRadius 11; $b.BorderThickness = New-Object Windows.Thickness 1; $b.Padding = New-Object Windows.Thickness 11, 3, 11, 4; $b.Margin = New-Object Windows.Thickness 0, 0, 8, 6
    Set-Colour $b ([Windows.Controls.Border]::BorderBrushProperty) $(if ($Colour -eq 'Muted') { 'Line' } else { $Colour })
    $t = New-Object Windows.Controls.TextBlock; $t.Text = $Text; $t.FontSize = 12; $t.FontWeight = 'SemiBold'
    Set-Colour $t ([Windows.Controls.TextBlock]::ForegroundProperty) $Colour
    $b.Child = $t; [void]$Panel.Children.Add($b)
}

function Add-Field($Panel, [string]$Label, [string]$Value) {
    $g = New-Object Windows.Controls.Grid; $g.Margin = New-Object Windows.Thickness 0, 8, 0, 0
    foreach ($x in 96, 0) { $c = New-Object Windows.Controls.ColumnDefinition; if ($x) { $c.Width = New-Object Windows.GridLength $x }; $g.ColumnDefinitions.Add($c) }
    $t = New-Object Windows.Controls.TextBlock; $t.Text = $Label; $t.Margin = New-Object Windows.Thickness 0, 2, 0, 0
    Set-Colour $t ([Windows.Controls.TextBlock]::ForegroundProperty) 'Muted'
    $v = New-Object Windows.Controls.TextBox; Set-Look $v 'Field'; $v.Text = $Value
    if ($Label -in 'Program', 'SHA-256', 'Report') { $v.FontFamily = New-Object Windows.Media.FontFamily 'Cascadia Mono, Consolas'; $v.FontSize = 12.5 }
    [Windows.Automation.AutomationProperties]::SetName($v, $Label)
    [Windows.Controls.Grid]::SetColumn($v, 1); [void]$g.Children.Add($t); [void]$g.Children.Add($v); [void]$Panel.Children.Add($g)
}

function Update-Steps {
    <# Which buttons work, and which one is next: 1 open the report, 2 tick "I have read", 3 restore. #>
    $a = $script:W.Alert; $read = [bool](Get-El 'ReadBox').IsChecked; $off = [bool](Get-Prop $script:W.Data 'LockActive' $false)
    $canOpen = [bool]($a -and $a.txt)
    foreach ($n in 'RestoreBtn', 'RestoreBtn2') { (Get-El $n).IsEnabled = $read -and $off }
    foreach ($n in 'FalseBtn', 'FalseBtn2') { (Get-El $n).IsEnabled = [bool]($read -and $a -and $a.image -and -not $a.error) }
    foreach ($n in 'OpenBtn', 'OpenBtn2') { (Get-El $n).IsEnabled = $canOpen }
    (Get-El 'OpenBtn').Content = if ($canOpen -or -not $script:W.Data) { 'Open report' } else { 'No report found' }
    $opened = $script:W.Opened -or -not $canOpen
    $next = if ($read) { 3 } elseif ($opened) { 2 } else { 1 }
    Set-Look (Get-El 'OpenBtn') $(if ($next -eq 1) { 'BtnMain' } else { 'Btn' })
    Set-Look (Get-El 'RestoreBtn') $(if ($next -eq 3) { 'BtnMain' } else { 'Btn' })
    Set-Look (Get-El 'RestoreBtn2') $(if ($read) { 'BtnMain' } else { 'Btn' })
    foreach ($i in 1, 2, 3) {
        $done = ($i -eq 1 -and $script:W.Opened) -or ($i -eq 2 -and $read)
        $dot = Get-El "Dot$i"; $num = Get-El "Num$i"
        $num.Text = if ($done) { [string][char]0x2713 } else { [string]$i }
        Set-Colour $dot ([Windows.Shapes.Shape]::StrokeProperty) $(if ($done) { 'Ok' } elseif ($i -eq $next) { 'AccentFill' } else { 'Muted' })
        if ($i -eq $next -and -not $done) { Set-Colour $dot ([Windows.Shapes.Shape]::FillProperty) 'AccentFill'; $num.Foreground = [Windows.Media.Brushes]::White }
        else { Set-Colour $dot ([Windows.Shapes.Shape]::FillProperty) 'Side'; Set-Colour $num ([Windows.Controls.TextBlock]::ForegroundProperty) $(if ($done) { 'Ok' } else { 'Muted' }) }
    }
}

function Set-FirstFocus {
    <# On the first step of the way back online, never on "Restore network". #>
    foreach ($n in 'OpenBtn', 'ReadBox', 'HistoryBtn', 'NavHome') { $e = Get-El $n; if ($e.IsVisible -and $e.IsEnabled) { [void]$e.Focus(); return } }
}

# ------------------------------------------------------------------ questions, results, "please wait"
function Set-STWindowSheet {
    <#
        Fills and shows the sheet; does not wait. -Kind: Ask | Danger | Done | Problem | Busy. -Program: a path, shown by itself.
        -Items: plain lines; -Problems: lines in the warning box. -Word: also asks for a typed word.
    #>
    param([Parameter(Mandatory)][ValidateSet('Ask', 'Danger', 'Done', 'Problem', 'Busy')][string]$Kind, [string]$Title, [string]$Text = '', [string]$Program = '', [string[]]$Items = @(),
          [string[]]$Problems = @(), [string]$ProblemHead = 'Problems', [string]$Word = '', [string]$Yes = '', [string]$No = '')
    $Items = @($Items | Where-Object { $_ }); $Problems = @($Problems | Where-Object { $_ })
    $script:W.Sheet = [pscustomobject]@{ Kind = $Kind; Title = $Title; Text = $Text; Program = $Program; Items = $Items; Problems = $Problems; Word = $Word; Yes = $Yes; No = $No }
    $colour = @{ Ask = 'Accent'; Danger = 'Err'; Done = 'Ok'; Problem = 'Warn'; Busy = 'Accent' }[$Kind]
    $shape = @{ Ask = 'M3,5 A5,5 0 1 1 8,11 L8,14 M8,18.6 L8,18.7'; Danger = 'M8,1 L8,12 M8,17.6 L8,17.7'; Problem = 'M8,1 L8,12 M8,17.6 L8,17.7'; Done = 'M0,6 L6,12 L16,0'; Busy = 'M8,0 L8,8 L14,11' }[$Kind]
    $p = Get-El 'SheetPath'; $p.Data = [Windows.Media.Geometry]::Parse($shape)
    Set-Colour $p ([Windows.Shapes.Shape]::StrokeProperty) $colour; Set-Colour (Get-El 'SheetFill') ([Windows.Shapes.Shape]::FillProperty) $colour
    (Get-El 'SheetTitle').Text = $Title
    (Get-El 'SheetText').Text = $Text; Set-Shown (Get-El 'SheetText') ([bool]$Text)
    (Get-El 'SheetProgram').Text = $Program; Set-Shown (Get-El 'SheetProgram') ([bool]$Program)
    $box = Get-El 'SheetItems'; $box.Children.Clear()
    foreach ($l in $Items) {
        $t = New-Object Windows.Controls.TextBlock; $t.Text = ConvertTo-STDisplayText $l 600; $t.TextWrapping = 'Wrap'; $t.Margin = New-Object Windows.Thickness 0, 6, 0, 0
        Set-Colour $t ([Windows.Controls.TextBlock]::ForegroundProperty) 'Muted'; [void]$box.Children.Add($t)
    }
    $box = Get-El 'SheetProblems'; $box.Children.Clear()
    foreach ($l in $Problems) { $t = New-Object Windows.Controls.TextBlock; $t.Text = ConvertTo-STDisplayText $l 600; $t.TextWrapping = 'Wrap'; $t.Margin = New-Object Windows.Thickness 0, 5, 0, 0; [void]$box.Children.Add($t) }
    (Get-El 'SheetProblemHead').Text = $ProblemHead; Set-Shown (Get-El 'SheetProblemBox') ($Problems.Count -gt 0)
    Set-Shown (Get-El 'SheetScroll') ([bool]($Text -or $Program -or $Items.Count -or $Problems.Count))
    (Get-El 'SheetInput').Text = ''; (Get-El 'SheetWordText').Text = if ($Word) { "Type $Word (capital letters)" } else { '' }; Set-Shown (Get-El 'SheetWord') ([bool]$Word)

    $bYes = Get-El 'SheetYes'; $bNo = Get-El 'SheetNo'
    $bYes.Content = $Yes; $bNo.Content = $No
    Set-Shown $bYes ([bool]$Yes); Set-Shown $bNo ([bool]$No); Set-Shown (Get-El 'SheetButtons') ($Kind -ne 'Busy')
    Set-Look $bYes $(if ($Kind -eq 'Danger') { 'BtnDanger' } else { 'BtnMain' })
    $bYes.IsDefault = [bool]$Word -and $Kind -ne 'Busy'                     # Enter after typing the word; otherwise Enter presses the focused button
    Set-Shown (Get-El 'SheetBar') ($Kind -eq 'Busy')
    $move = (Get-El 'SheetRun').RenderTransform
    if ($Kind -eq 'Busy') {
        $a = New-Object Windows.Media.Animation.DoubleAnimation -150, 520, ([Windows.Duration][TimeSpan]::FromMilliseconds(1500)); $a.RepeatBehavior = [Windows.Media.Animation.RepeatBehavior]::Forever
        $move.BeginAnimation([Windows.Media.TranslateTransform]::XProperty, $a)
    } else { $move.BeginAnimation([Windows.Media.TranslateTransform]::XProperty, $null) }

    $s = Get-El 'Sheet'
    if ($s.Visibility -ne 'Visible') {
        $script:W.FocusBefore = [Windows.Input.Keyboard]::FocusedElement
        $s.Visibility = 'Visible'
        if (Test-Animated) { $s.BeginAnimation([Windows.UIElement]::OpacityProperty, (New-Object Windows.Media.Animation.DoubleAnimation 0, 1, ([Windows.Duration][TimeSpan]::FromMilliseconds(140)))) }
    }
    $s.UpdateLayout()
    # The careful answer has the focus: the word to type, else "no", else the only button.
    $f = if ($Kind -eq 'Busy') { $null } elseif ($Word) { Get-El 'SheetInput' } elseif ($No) { $bNo } else { $bYes }
    if ($f) { [void]$f.Focus() } else { [Windows.Input.Keyboard]::ClearFocus() }
}

function Hide-STWindowSheet {
    $script:W.Sheet = $null
    (Get-El 'SheetRun').RenderTransform.BeginAnimation([Windows.Media.TranslateTransform]::XProperty, $null)
    Set-Shown (Get-El 'Sheet') $false
    $f = $script:W.FocusBefore; $script:W.FocusBefore = $null
    if ($f -is [Windows.UIElement] -and $f.IsVisible -and $f.IsEnabled) { [void]$f.Focus() }
}

function Show-STWindowAbout {
    <# "About", from the name in the title bar. Not while something is running or a question is open. #>
    if ($script:W.Working) { return }
    $data = $script:W.Data
    (Get-El 'AboutNote').Text = if ($data -and $data.LockActive) { 'The network is off right now: links work after you restore it.' } else { '' }
    Set-Shown (Get-El 'AboutNote') ([bool](Get-El 'AboutNote').Text)
    $a = Get-El 'About'; $script:W.FocusBefore = [Windows.Input.Keyboard]::FocusedElement
    # Opened again while it is still closing: go on from where it is, not from the start.
    $from = 0; $y = -40; if ($a.IsVisible) { $from = $a.Opacity; $y = (Get-El 'AboutCard').RenderTransform.Y }
    $a.IsHitTestVisible = $true; $a.Visibility = 'Visible'
    if (Test-Animated) {
        $ms = [Windows.Duration][TimeSpan]::FromMilliseconds(240); $ease = New-Object Windows.Media.Animation.CubicEase; $ease.EasingMode = 'EaseOut'
        $move = New-Object Windows.Media.Animation.DoubleAnimation $y, 0, $ms; $move.EasingFunction = $ease
        $a.BeginAnimation([Windows.UIElement]::OpacityProperty, (New-Object Windows.Media.Animation.DoubleAnimation $from, 1, $ms))
        (Get-El 'AboutCard').RenderTransform.BeginAnimation([Windows.Media.TranslateTransform]::YProperty, $move)
    } else { Stop-AboutAnimation }
    $a.UpdateLayout(); [void](Get-El 'AboutClose').Focus()
}

function Stop-AboutAnimation {
    (Get-El 'About').BeginAnimation([Windows.UIElement]::OpacityProperty, $null)
    (Get-El 'AboutCard').RenderTransform.BeginAnimation([Windows.Media.TranslateTransform]::YProperty, $null)
}
function Hide-STWindowAbout {
    <# Leaves the way it came, only faster. While it fades it takes no clicks and no Esc any more. #>
    $a = Get-El 'About'
    if ($a.Visibility -ne 'Visible' -or -not $a.IsHitTestVisible) { return }
    $a.IsHitTestVisible = $false
    if (Test-Animated) {
        $ms = [Windows.Duration][TimeSpan]::FromMilliseconds(150); $ease = New-Object Windows.Media.Animation.CubicEase; $ease.EasingMode = 'EaseIn'
        $move = New-Object Windows.Media.Animation.DoubleAnimation -30, $ms; $move.EasingFunction = $ease
        $fade = New-Object Windows.Media.Animation.DoubleAnimation 0, $ms
        $fade.add_Completed({ if (-not (Get-El 'About').IsHitTestVisible) { Set-Shown (Get-El 'About') $false; Stop-AboutAnimation } })      # not if it was opened again
        (Get-El 'AboutCard').RenderTransform.BeginAnimation([Windows.Media.TranslateTransform]::YProperty, $move)
        $a.BeginAnimation([Windows.UIElement]::OpacityProperty, $fade)
    } else { Set-Shown $a $false; Stop-AboutAnimation }
    $f = $script:W.FocusBefore; $script:W.FocusBefore = $null
    if ($f -is [Windows.UIElement] -and $f.IsVisible -and $f.IsEnabled) { [void]$f.Focus() }
}

function Invoke-Link([string]$Page) {
    $ok = $false; $why = ''
    try { $ok = [bool]@(Invoke-Work 'Link' @{ Page = $Page } -Here)[-1] } catch { $why = $_.Exception.Message }
    if ($ok) { return }
    if ($why) { Write-STLog WARN "restore window: link not opened: $why" }
    (Get-El 'AboutNote').Text = "The browser could not be opened. The address is $(Get-STLinkAddress $Page)"; Set-Shown (Get-El 'AboutNote') $true
}

function Close-Sheet([string]$Reply) {
    if ($script:W.Busy -or -not $script:W.Sheet) { return }
    $script:W.Reply = $Reply
    if ($script:W.Frame) { $script:W.Frame.Continue = $false } else { Hide-STWindowSheet }
}

function Read-Sheet {
    <# Shows the sheet and waits for the answer: 'yes', 'no', or the typed word (-Word). #>
    param([hashtable]$Sheet)
    Set-STWindowSheet @Sheet
    if ($script:W.Answer) { $r = & $script:W.Answer $script:W.Sheet; Hide-STWindowSheet; return $r }
    $script:W.Reply = 'no'
    $script:W.Frame = New-Object Windows.Threading.DispatcherFrame
    try { [Windows.Threading.Dispatcher]::PushFrame($script:W.Frame) } finally { $script:W.Frame = $null }
    $r = $script:W.Reply
    if ($r -eq 'yes' -and $script:W.Sheet.Word) { $r = "typed:$((Get-El 'SheetInput').Text)" }
    Hide-STWindowSheet
    return $r
}

function Show-Result([string]$Title, [string]$Text = '', [string[]]$Items = @(), [string[]]$Problems = @(), [string]$ProblemHead = 'Problems', [switch]$Problem) {
    $kind = if ($Problem -or @($Problems | Where-Object { $_ }).Count) { 'Problem' } else { 'Done' }
    [void](Read-Sheet @{ Kind = $kind; Title = $Title; Text = $Text; Items = $Items; Problems = $Problems; ProblemHead = $ProblemHead; Yes = 'OK' })
}

# ------------------------------------------------------------------ work
function Start-Background {
    <# A second runspace with the modules; it reads the first data while the window is being built. Without it everything runs on the window's own thread. #>
    try {
        $rs = [Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace(); $rs.Open()
        $script:W.Shell = $rs
        $ps = [PowerShell]::Create(); $ps.Runspace = $rs
        [void]$ps.AddScript({ param($Src, $Root)
            $ErrorActionPreference = 'Stop'
            Import-Module (Join-Path $Src 'Learning.psm1') -DisableNameChecking
            Import-Module (Join-Path $Src 'RestoreActions.psm1') -DisableNameChecking
            Import-Module (Join-Path $Src 'Recording.psm1') -DisableNameChecking
            Import-Module (Join-Path $Src 'Tray.psm1') -DisableNameChecking
            Import-Module (Join-Path $Src 'AutostartActions.psm1') -DisableNameChecking
            Initialize-STRestoreActions -InstallRoot $Root
            Get-STRestoreData }).AddArgument($PSScriptRoot).AddArgument($script:W.InstallRoot)
        $script:W.Starting = [pscustomobject]@{ Shell = $ps; Async = $ps.BeginInvoke() }
    } catch { Write-STLog WARN "restore window: no background runspace: $($_.Exception.Message)"; $script:W.Shell = $null; $script:W.Starting = $null }
}

function Wait-Async($Async) {
    <# Keeps the window alive until the pipeline is finished. #>
    if ($Async.IsCompleted) { return }
    $script:W.Poll = [pscustomobject]@{ Async = $Async; Frame = (New-Object Windows.Threading.DispatcherFrame); Timer = (New-Object Windows.Threading.DispatcherTimer) }
    $script:W.Poll.Timer.Interval = [TimeSpan]::FromMilliseconds(25)
    $script:W.Poll.Timer.add_Tick({ if ($script:W.Poll.Async.IsCompleted) { $script:W.Poll.Timer.Stop(); $script:W.Poll.Frame.Continue = $false } })
    $script:W.Poll.Timer.Start()
    [Windows.Threading.Dispatcher]::PushFrame($script:W.Poll.Frame)
}

function Receive-Pipeline($Shell, $Async) {
    <# Output of a finished pipeline; its error is thrown with the original message. #>
    try { return @($Shell.EndInvoke($Async)) }
    catch { $x = $_.Exception; while ($x.InnerException) { $x = $x.InnerException }; throw $x.Message }
    finally { $Shell.Dispose() }
}

function Invoke-Work {
    <# Runs one entry of $script:Work. -Text: shows "please wait" meanwhile. -Here: on this thread (fast calls). #>
    param([Parameter(Mandatory)][string]$Name, [hashtable]$With = @{}, [string]$Text, [switch]$Here)
    if ($script:W.Backend.ContainsKey($Name)) { return (& $script:W.Backend[$Name] $With) }
    $script:W.Busy = $true
    try {
        if ($Text) { Set-STWindowSheet -Kind Busy -Title $Text }
        if (-not $Here -and $script:W.Starting) {
            $s = $script:W.Starting; $script:W.Starting = $null
            Wait-Async $s.Async
            try { $first = Receive-Pipeline $s.Shell $s.Async; if ($Name -eq 'Load') { return $first } } catch { Write-STLog WARN "restore window: background runspace not usable: $($_.Exception.Message)"; $script:W.Shell = $null }
        }
        if (-not $Here -and $script:W.Refresh) {          # the runspace does one thing at a time; what was being read may be out of date after this
            $s = $script:W.Refresh; $script:W.Refresh = $null; $script:W.Stamp = ''
            Wait-Async $s.Async
            try { [void](Receive-Pipeline $s.Shell $s.Async) } catch { Write-STLog WARN "restore window: background read failed: $($_.Exception.Message)" }
        }
        if ($Here -or -not $script:W.Shell) {
            if (-not $script:W.Local) { foreach ($m in 'RestoreActions', 'Recording', 'Tray', 'AutostartActions') { Import-Module (Join-Path $PSScriptRoot "$m.psm1") -DisableNameChecking }; Initialize-STRestoreActions -InstallRoot $script:W.InstallRoot; $script:W.Local = $true }
            return (& $script:Work[$Name] @With)
        }
        $ps = [PowerShell]::Create(); $ps.Runspace = $script:W.Shell
        [void]$ps.AddCommand($script:Work[$Name]).AddParameters($With)
        $a = $ps.BeginInvoke()
        Wait-Async $a
        return (Receive-Pipeline $ps $a)
    } finally { $script:W.Busy = $false; if ($Text) { Hide-STWindowSheet } }
}

function Invoke-Safely([scriptblock]$Action) {
    <# Every click ends up here: one at a time, and an error is shown with the way out. #>
    if ($script:W.Working) { return }
    $script:W.Working = $true
    try { & $Action }
    catch {
        Write-STLog ERROR "restore window: $($_.Exception.Message) $($_.ScriptStackTrace)"
        try { Show-Result 'Something went wrong' -Text "$(ConvertTo-STDisplayText $_.Exception.Message 800)`n`nIf the network is still off, run`n$($script:W.Emergency)" -Problem } catch { Write-STLog ERROR "restore window: $($_.Exception.Message)" }
    } finally { $script:W.Working = $false }
    if ($script:W.CloseAfter) { $script:W.Window.Close() }
}

function Invoke-Reload([string]$Text, [switch]$Seen) {
    # Only what the user can have looked at counts as seen: not a reload behind other windows.
    $see = [bool]($Seen -or $script:W.Window.IsActive)
    # Taken before reading: what changes meanwhile is read again. The first data was read while the window was being built: look once more.
    $early = [bool]$script:W.Starting
    $stamp = if ($early) { '' } else { Get-DataStamp }; $newest = if ($early) { '' } else { Get-NewestAlert }
    $data = @(Invoke-Work 'Load' -Text $Text)[0]
    $script:W.Stamp = $stamp; $script:W.Age.Restart(); $script:W.Newest = $newest; $script:W.Unseen = $true
    Update-STWindowData $data
    if ($see) { Confirm-Seen }
}

function Confirm-Seen {
    <# The icon next to the clock need not be red any more for the alerts this window shows. #>
    $script:W.Unseen = $false
    $utc = Get-Prop $script:W.Data 'ReadUtc'
    if ($utc) { [void](Invoke-Work 'Seen' @{ Utc = $utc }) }
}

function Update-Seen {
    <# The window came to the front: look for changes at once, and take what it shows for seen. #>
    if ($script:W.Working -or $script:W.Sheet -or $script:W.Refresh -or -not $script:W.Data) { return }
    if ((Get-DataStamp) -cne $script:W.Stamp) { Step-Watch }
    elseif ($script:W.Unseen) { Invoke-Safely { Confirm-Seen } }
}

# ------------------------------------------------------------------ changes while the window is open
function Get-NewestAlert { try { return [string](Get-STNewestReportFile) } catch { return '' } }

function Get-DataStamp {
    <# Changes when a file behind the window changes: reports, lockdown and quarantine, settings, learning. Times and sizes only; no file is opened. #>
    $p = Get-STPaths
    $out = @(foreach ($f in $p.State, $p.Config, (Get-STLearningPath)) {
        try { $i = New-Object IO.FileInfo $f; if ($i.Exists) { "$($i.LastWriteTimeUtc.Ticks):$($i.Length)" } else { '-' } } catch { '?' }
    })
    foreach ($d in $p.Reports, $p.Quarantine) {
        # Reports are replaced by renaming, never written in place: each time changes that of the folder. However many there are, this stays one look.
        try { $out += [string][IO.Directory]::GetLastWriteTimeUtc($d).Ticks } catch { $out += '?' }
    }
    return ($out -join '|')
}

function Set-WatchPace([int]$Ms) { if ($script:W.Watch) { $script:W.Watch.Interval = [TimeSpan]::FromMilliseconds($Ms) } }

function Step-Watch {
    <#
        Every 2 seconds, and when the window comes to the front: reads the data again if something changed, in the background,
        so clicks are not lost. The result waits while something else is running or a question is open.
    #>
    if ($script:W.Working -or $script:W.Busy -or $script:W.Sheet -or -not $script:W.Data) { return }
    if ($script:W.Refresh) {
        if ($script:W.Refresh.Async.IsCompleted) { Set-WatchPace $script:WatchMs; Invoke-Safely { Complete-Refresh } }
        return
    }
    Set-WatchPace $script:WatchMs
    $stamp = Get-DataStamp
    if ($stamp -ceq $script:W.Stamp -and $script:W.Age.Elapsed.TotalSeconds -lt $script:MaxAgeSeconds) { return }
    $script:W.Stamp = $stamp; $script:W.Age.Restart()          # also if reading fails: not again every 2 seconds
    $s = [pscustomobject]@{ Shell = $null; Async = $null; Newest = (Get-NewestAlert) }
    if ($script:W.Shell -and -not $script:W.Starting -and -not $script:W.Backend.ContainsKey('Load')) {
        try {
            $s.Shell = [PowerShell]::Create(); $s.Shell.Runspace = $script:W.Shell
            [void]$s.Shell.AddCommand($script:Work['Load'])
            $s.Async = $s.Shell.BeginInvoke()
            $script:W.Refresh = $s
            Set-WatchPace 200                                  # show it as soon as it is there
        } catch { Write-STLog WARN "restore window: background read not started: $($_.Exception.Message)"; $s.Shell.Dispose() }
        return
    }
    $script:W.Refresh = $s
    Invoke-Safely { Complete-Refresh }
}

function Complete-Refresh {
    <# Shows what was read. Nobody asked for it, so a failure goes to the log, not on the screen; it is tried again within a minute. #>
    $s = $script:W.Refresh; $script:W.Refresh = $null
    try {
        $data = @(if ($s.Shell) { Receive-Pipeline $s.Shell $s.Async } else { Invoke-Work 'Load' })[0]
        if (-not $data) { throw 'no data' }
        if ($s.Newest -ne $script:W.Newest) { $script:W.Newest = $s.Newest; $script:W.Unseen = $true }
        Update-STWindowData $data
        if ($script:W.Unseen -and $script:W.Window.IsActive) { Confirm-Seen }
    } catch { Write-STLog WARN "restore window: refresh failed: $($_.Exception.Message)" }
}

function Get-AlertId { if ($script:W.Alert) { return [string]$script:W.Alert.id }; return '' }

# ------------------------------------------------------------------ actions
function Invoke-OpenReport {
    if (-not $script:W.Alert) { return }
    if (@(Invoke-Work 'Open' @{ Alert = $script:W.Alert } -Here)[0]) { $script:W.Opened = $true; Update-Steps }
    else { Show-Result 'The report could not be opened' -Text 'The file is no longer in SpyCut''s reports folder.' -Problem }
}

function Invoke-RestoreNetwork {
    $a = Read-Sheet @{ Kind = 'Ask'; Title = 'Turn the network back on?'; Yes = 'Restore network'; No = 'Cancel'
                       Text = 'Quarantined files stay in quarantine. If this alert was a real attack, change your passwords from another device first (see the report).' }
    if ($a -ne 'yes') { return }
    $r = @(Invoke-Work 'Restore' @{ IncidentId = (Get-AlertId); State = $script:W.Data.State } -Text 'Turning the network back on...')[0]
    if (@($r.Problems).Count) { Show-Result 'Network restore had problems' -Text "If the network is still off, run`n$($script:W.Emergency)" -Items $r.Done -Problems $r.Problems }
    else { Show-Result 'SpyCut no longer blocks your network' -Items $r.Done }
    Invoke-Reload 'Reading the current state...'
}

function Invoke-FalsePositive {
    $a = $script:W.Alert
    if (-not $a -or -not $a.image) { return }
    $c = @(Invoke-Work 'Case' @{ Alert = $a; Quarantine = @($script:W.Data.Quarantine) } -Text 'Checking the program...')[0]
    $image = ConvertTo-STDisplayText $a.image 400
    if (-not $c.Policy.Allowed) {
        Show-Result 'This program cannot be trusted' -Text "$($c.Policy.Reason.Substring(0, 1).ToUpperInvariant())$($c.Policy.Reason.Substring(1)).`n`nYou can still use 'Restore network'." -Problem
        return
    }
    $fileOnly = $c.Policy.Method -eq 'file'
    if ($fileOnly) {
        $w = Read-Sheet @{ Kind = 'Danger'; Title = 'Put this script back?'; Program = (ConvertTo-STDisplayText $c.Quarantine.originalPath 400); Word = (Get-STConfirmWord); Yes = 'Put it back'; No = 'Cancel'
                           Text = (ConvertTo-STDisplayText $c.Policy.Warning 1200) }
        if ($w -eq 'no') { return }
        if (-not (Test-STConfirmationWord ($w -replace '^typed:', ''))) { Show-Result 'Not confirmed' -Text "You did not type $(Get-STConfirmWord). Nothing was changed." -Problem; return }
    } elseif ($c.Policy.NeedsConfirmation) {
        $w = Read-Sheet @{ Kind = 'Danger'; Title = 'Are you sure you know this program?'; Program = $image; Word = (Get-STConfirmWord); Yes = 'Trust it'; No = 'Cancel'
                           Text = "$(ConvertTo-STDisplayText $c.Policy.Warning 1200)`n`nIt may then read $($c.Scope)." }
        if ($w -eq 'no') { return }
        if (-not (Test-STConfirmationWord ($w -replace '^typed:', ''))) { Show-Result 'Not confirmed' -Text "You did not type $(Get-STConfirmWord). Nothing was changed." -Problem; return }
    } else {
        $w = Read-Sheet @{ Kind = 'Ask'; Title = 'Trust this program and restore the network?'; Program = $image; Yes = 'Trust and restore'; No = 'Cancel'
                           Text = "Signed by: $(ConvertTo-STDisplayText $c.Signer 120)`n`nSpyCut will then allow this program (from this publisher, at this path) to read $($c.Scope)." }
        if ($w -ne 'yes') { return }
    }
    $r = @(Invoke-Work 'Trust' @{ Case = $c; State = $script:W.Data.State } -Text 'Trusting the program...')[0]
    if ($r.Ok -and $fileOnly) { Show-Result 'The script is back' -Text 'It is not trusted: if it reads your data again, SpyCut stops it again.' -Items $r.Notes -Problems $r.Problems }
    elseif ($r.Ok) { Show-Result 'This program is trusted now' -Text 'SpyCut picks this up within about 10 seconds.' -Items $r.Notes -Problems $r.Problems }
    elseif ($r.Failed -eq 'quarantine') { Show-Result 'Nothing was trusted' -Text 'The file could not be restored from quarantine.' -Problems $r.Problems -Problem }
    else { Show-Result 'Trusting the program failed' -Text "$(ConvertTo-STDisplayText $r.Why 800)$(if ($r.Back) { "`n`nThe file goes $(ConvertTo-STDisplayText $r.Back 400)" })" -Problem }
    Invoke-Reload 'Reading the current state...'
}

function Invoke-KeepOffline {
    [void](Invoke-Work 'Keep' @{ IncidentId = (Get-AlertId) } -Text 'Saving your decision...')
    $script:W.CloseAfter = $true
}

function Set-LearnDays([int]$Days) {
    if ($script:W.Data.Learning -and $Days -eq (Get-Prop $script:W.Data.Learning 'days' 0)) { return }
    [void](Invoke-Work 'Days' @{ Days = $Days })
    Invoke-Reload
}

# ------------------------------------------------------------------ review of the learned programs
function Open-Review {
    $l = $script:W.Data.Learning
    if (-not $l) { return }
    $learning = $script:W.Data.Mode -eq 'Learn'; $lp = $script:W.Data.Progress; $day = [math]::Floor($lp.Days)
    $prog = if (-not $learning) { '' } elseif ($lp.Due) { "SpyCut has been learning for $day days: time to decide." }
            else { "SpyCut has been learning for $day day(s). A program that runs only once a week or month may still be missing: finishing now is possible, but may cause more false alarms later." }
    if ([int](Get-Prop $l 'dropped' 0)) { $prog = "$prog The list is full: other programs read your data, too, but were not recorded. In Armed mode they would be stopped.".Trim() }
    $rows = @(Invoke-Work 'Rows' @{ Learning = $l } -Text 'Checking the learned programs...')
    $script:W.Review = New-STReviewDialog -Rows $rows -Learning:$learning -Progress $prog -Done { param($u) Close-Review $u } -Confirm {
        param($Text, $Risky)
        $script:W.Working = $true
        try {
            $lines = @($Risky | Select-Object -First 8 | ForEach-Object { "$(ConvertTo-STDisplayText $_.Image 200)`n$(ConvertTo-STDisplayText $_.Note 300)" })
            if ($Risky.Count -gt 8) { $lines += "... and $($Risky.Count - 8) more" }
            return ((Read-Sheet @{ Kind = 'Danger'; Title = 'Trust these programs anyway?'; Text = $Text; Items = $lines; Yes = 'Trust them anyway'; No = 'Go back' }) -eq 'yes')
        } finally { $script:W.Working = $false; if ($script:W.CloseAfter) { $script:W.Window.Close() } }
    }
    (Get-El 'PageReview').Child = $script:W.Review.Page
    (Get-El 'Nav').IsEnabled = $false; (Get-El 'NavRecord').IsEnabled = $false
    Set-STWindowPage 'Review'
    [void]$script:W.Review.List.Focus()
}

function Close-Review($Ui) {
    $script:W.Review = $null
    (Get-El 'Nav').IsEnabled = $true; (Get-El 'NavRecord').IsEnabled = $true
    (Get-El 'PageReview').Child = $null
    Set-STWindowPage 'Learning'
    if ($Ui.Result.Action) { $script:W.Job = $Ui.Result; Invoke-Safely { Complete-Review $script:W.Job } }
    if ((Get-El 'ReviewBtn').IsVisible) { [void](Get-El 'ReviewBtn').Focus() }
}

function Complete-Review($Choice) {
    $learning = $script:W.Data.Mode -eq 'Learn'
    $r = @(Invoke-Work 'Review' @{ Trust = @($Choice.Trust); Arm = ($Choice.Action -eq 'arm'); Mode = $script:W.Data.Mode } -Text 'Saving your decision...')[0]
    $n = @($r.Trusted).Count; $bad = @($r.Problems)
    $title = if ($r.Armed) { 'SpyCut is now in Armed mode' } elseif ($bad.Count) { 'Not everything could be trusted' } else { 'Your decision is saved' }
    $text = "$n program(s) trusted."
    $text += if ($r.Armed) { ' Any other program that reads your saved passwords is stopped and the network is blocked.' }
             elseif ($Choice.Action -eq 'arm') { ' Because of the problems below SpyCut did NOT switch to Armed mode. Open the review again, untick those programs and switch.' }
             elseif ($learning) { " SpyCut keeps learning. The learning period starts over; length: $(Format-STLearningDays ([int](Get-Prop $script:W.Data.Learning 'days' 0)))." } else { '' }
    Show-Result $title -Text $text -Problems $bad -ProblemHead 'Not trusted'
    Invoke-Reload 'Reading the current state...'
    if ((Get-El 'NavLearning').Visibility -ne 'Visible') { Set-STWindowPage 'Home' }
}

# ------------------------------------------------------------------ what starts by itself (Autostart.psm1)
function Initialize-Autostart {
    (Get-El 'AutoRefresh').add_Click({ Start-AutoCheck })
    # The buttons are in the lines: their clicks arrive at the list.
    foreach ($x in $script:AutoGroups) { $l = "AutoList$x"
        (Get-El $l).AddHandler([Windows.Controls.Primitives.ButtonBase]::ClickEvent, [Windows.RoutedEventHandler]{ param($s, $e) if ($e.OriginalSource.DataContext -is [SpyCut.Core.AutoRow]) { $e.Handled = $true; Open-AutoMenu $e.OriginalSource.DataContext $e.OriginalSource } })
        (Get-El $l).add_PreviewMouseRightButtonUp({ param($s, $e) if ($e.OriginalSource -is [Windows.FrameworkElement] -and $e.OriginalSource.DataContext -is [SpyCut.Core.AutoRow]) { $e.Handled = $true; Open-AutoMenu $e.OriginalSource.DataContext } })
        (Get-El $l).add_PreviewMouseLeftButtonDown({ param($s, $e) if (Test-AutoFold $e.OriginalSource) { $s.SelectedItem = $null; $e.Handled = $true } })
    }
    (Get-El 'QuarantineList').AddHandler([Windows.Controls.Primitives.ButtonBase]::ClickEvent, [Windows.RoutedEventHandler]{ param($s, $e) $r = $e.OriginalSource.DataContext; if ($r -is [STFileRow]) { $e.Handled = $true; $script:W.AutoPick = $r; Invoke-Safely { Invoke-PutBack $script:W.AutoPick } } })
    foreach ($d in 'Know', 'Folder', 'Freeze', 'End', 'Off', 'Delete') { $b = Get-El "AutoDo$d"; $b.Tag = $d; $b.add_Click({ param($s, $e) $script:W.Job = $s.Tag; (Get-El 'AutoMenu').IsOpen = $false; Invoke-Safely { Invoke-AutoAction ([string]$script:W.Job) } }) }
    (Get-El 'AutoMenuBox').add_PreviewKeyDown({ param($s, $e) if ($e.Key -eq 'Escape') { (Get-El 'AutoMenu').IsOpen = $false; $e.Handled = $true } })
    foreach ($c in 'Name', 'Sign', 'Type', 'Since', 'Now') { $b = Get-El "AutoSort$c"; $b.Tag = $c; $b.add_Click({ param($s, $e) Set-AutoSort $s.Tag }) }
    (Get-El 'AutoSearch').add_TextChanged({ Set-Shown (Get-El 'AutoSearchHint') (-not (Get-El 'AutoSearch').Text); Update-AutoFolds; Update-Autostart })
    (Get-El 'AutoWindows').add_Click({ $script:W.AutoWindows = -not $script:W.AutoWindows; if ($script:W.AutoWindows) { (Get-El 'AutoFoldSigned').IsChecked = $true }; Update-Autostart })
    foreach ($x in $script:AutoGroups) { $f = Get-El "AutoFold$x"; $f.Tag = $x; foreach ($ev in 'Checked', 'Unchecked') { $f."add_$ev"({ param($s, $e) Set-Shown (Get-El "Auto$($s.Tag)") ([bool]$s.IsChecked) }) }; Set-Shown (Get-El "Auto$x") ([bool]$f.IsChecked) }
    foreach ($d in 1, 3, 7, 30) { $b = Get-El "AutoDays$d"; $b.Tag = $d; $b.add_Click({ param($s, $e) Set-AutoDays $s.Tag }) }
    (Get-El 'AutoDays').add_Click({ $n = Get-AutoDays; (Get-El 'AutoDaysInput').Text = $(if ($n -in 1, 3, 7, 30) { '' } else { "$n" }); $m = Get-El 'AutoDaysMenu'; $m.IsOpen = $false; $m.IsOpen = $true; [void](Get-El 'AutoDays1').Focus() })
    (Get-El 'AutoDaysInput').add_TextChanged({ (Get-El 'AutoDaysOk').IsEnabled = [bool]((Get-El 'AutoDaysInput').Text -match '^0*[1-9][0-9]*$') })
    (Get-El 'AutoDaysOk').IsEnabled = $false
    (Get-El 'AutoDaysOk').add_Click({ Set-AutoDays (Get-El 'AutoDaysInput').Text })
    (Get-El 'AutoDaysBox').add_PreviewKeyDown({ param($s, $e)
        if ($e.Key -eq 'Escape') { (Get-El 'AutoDaysMenu').IsOpen = $false; $e.Handled = $true }
        elseif ($e.Key -eq 'Return' -and (Get-El 'AutoDaysInput').IsKeyboardFocusWithin) { $e.Handled = $true; if ((Get-El 'AutoDaysOk').IsEnabled) { Set-AutoDays (Get-El 'AutoDaysInput').Text } } })
    Update-Autostart
}

function Update-AutoFolds {
    <# A search opens all lists, so that nothing it finds stays hidden; without one they are as before. #>
    $find = [bool](Get-El 'AutoSearch').Text.Trim()
    if ($find -eq [bool]$script:W.AutoFolds) { return }
    if ($find) { $script:W.AutoFolds = @{}; foreach ($x in $script:AutoGroups) { $f = Get-El "AutoFold$x"; $script:W.AutoFolds[$x] = [bool]$f.IsChecked; $f.IsChecked = $true } }
    else { $old = $script:W.AutoFolds; $script:W.AutoFolds = $null; foreach ($x in $script:AutoGroups) { (Get-El "AutoFold$x").IsChecked = $old[$x] } }
}

function Test-AutoFold($From) {
    <# Does a click here close the open line? Only on its head: in the details below, text is marked, and the button has its own menu. #>
    for ($x = $From; $x; $x = $(if ($x -is [Windows.Media.Visual]) { [Windows.Media.VisualTreeHelper]::GetParent($x) } else { [Windows.LogicalTreeHelper]::GetParent($x) })) {
        if ($x -is [Windows.Controls.Primitives.ButtonBase] -or $x -is [Windows.Controls.Primitives.TextBoxBase] -or ($x -is [Windows.FrameworkElement] -and $x.Name -eq 'More')) { return $false }
        if ($x -is [Windows.Controls.ListBoxItem]) { return [bool]$x.IsSelected }
    }
    return $false
}

function Get-AutoDays { if ($script:W.AutoDays -ge 1) { return $script:W.AutoDays }; return 1 }

function Set-AutoDays($Days) {
    <# What counts as new: the last N days. Remembered for the next time. #>
    $n = 0; if (-not [int]::TryParse([string]$Days, [ref]$n) -or $n -lt 1 -or $n -gt 999) { return }
    (Get-El 'AutoDaysMenu').IsOpen = $false; $script:W.AutoDays = $n
    Update-Autostart
    try { [void](Invoke-AutoWork 'AutostartSetDays' @{ Days = $n }) } catch { Write-STLog WARN "restore window: number of days not saved: $($_.Exception.Message)" }
}

function Open-Autostart {
    <# The list of the last look is there at once; a new look runs behind it unless that one is only minutes old. #>
    if (-not $script:W.AutoDays) { $script:W.AutoDays = 1; try { $script:W.AutoDays = [int]@(Invoke-AutoWork 'AutostartDays')[0] } catch { Write-STLog WARN "autostart: choices not read: $($_.Exception.Message)" } }
    if (-not $script:W.Auto) {
        try { $script:W.Auto = @(Invoke-AutoWork 'AutostartSaved')[0] } catch { Write-STLog WARN "autostart: saved list not read: $($_.Exception.Message)" }
        if ($script:W.Auto) { Update-Autostart }
    }
    $t = ConvertTo-STUtcDate (Get-Prop $script:W.Auto 'utc'); $age = if ($t) { ([datetime]::UtcNow - $t).TotalMinutes } else { -1 }
    if ($age -lt 0 -or $age -ge $script:AutoFreshMinutes) { Start-AutoCheck }
    if (-not $script:W.AutoNow) { $n = New-Object Windows.Threading.DispatcherTimer; $n.Interval = [TimeSpan]::FromSeconds(1); $n.add_Tick({ Step-AutoNow }); $script:W.AutoNow = $n }
    Step-AutoNow; $script:W.AutoNow.Start()
}

function Step-AutoNow {
    <# Once a second while the page is open: what is running. The look itself is made on another thread; here only the lines change. #>
    if (-not $script:W.AutoRows.Count -or $script:W.Window.WindowState -eq 'Minimized') { return }
    if ($script:W.Backend.ContainsKey('Running')) { $new = @(& $script:W.Backend['Running'] $script:W.AutoRows) }
    else {
        if (-not $script:W.AutoLook) {
            Import-AutostartModule
            $script:W.AutoLook = New-Object SpyCut.Core.RunningLook (, [SpyCut.Core.StartEntry[]]@(foreach ($r in $script:W.AutoRows) { ConvertTo-STStartEntry $r.Item }))
        }
        $new = $script:W.AutoLook.Take(); $script:W.AutoLook.Begin()
    }
    if (-not $new -or $new.Count -ne $script:W.AutoRows.Count) { return }
    for ($i = 0; $i -lt $new.Count; $i++) { $script:W.AutoRows[$i].Row.Show($new[$i]) }
    if ($script:W.AutoSort -eq 'Now' -and -not $script:W.AutoSorted) { $script:W.AutoSorted = $true; Update-Autostart }
}

function Import-AutostartModule { if (-not (Get-Command 'ConvertTo-STStartEntry' -ErrorAction Ignore)) { Import-Module (Join-Path $PSScriptRoot 'Autostart.psm1') -DisableNameChecking } }

function Open-AutoMenu($Row, $Button) {
    <# What can be done about this line. What cannot is grey, with the reason below. #>
    if ($script:W.Working) { return }
    Import-AutostartModule
    $i = $script:W.AutoRows[$Row.Index].Item; $p = Get-STAutostartPolicy $i; $s = $Row.State
    $script:W.AutoPick = $Row
    $run = [bool]($s -and $s.Running); $own = [bool]($run -and -not $s.Shared -and $s.Processes.Count)
    Set-Shown (Get-El 'AutoDoKnow') $p.Know; (Get-El 'AutoDoKnow').Content = if ((Get-Prop $i 'known') -eq 'yes') { 'Back to "To check"' } else { 'I know this' }
    (Get-El 'AutoDoFolder').IsEnabled = $p.Folder
    (Get-El 'AutoDoFreeze').IsEnabled = $p.Freeze -and $own; (Get-El 'AutoDoFreeze').Content = if ($run -and $s.Frozen) { 'Unfreeze' } else { 'Freeze' }
    (Get-El 'AutoDoEnd').IsEnabled = $p.Process -and $run
    (Get-El 'AutoDoOff').IsEnabled = $p.Off
    (Get-El 'AutoDoDelete').IsEnabled = $p.Delete
    (Get-El 'AutoMenuWhy').Text = $p.Why; Set-Shown (Get-El 'AutoMenuWhy') ([bool]$p.Why)
    $m = Get-El 'AutoMenu'; $m.IsOpen = $false
    $m.PlacementTarget = $Button; $m.Placement = if ($Button) { 'Bottom' } else { 'MousePoint' }
    $m.HorizontalOffset = if ($Button) { $Button.ActualWidth - 226 } else { 0 }
    $m.IsOpen = $true
    foreach ($b in 'Folder', 'Freeze', 'End', 'Off', 'Delete') { if ((Get-El "AutoDo$b").IsEnabled) { [void](Get-El "AutoDo$b").Focus(); break } }
}

function Invoke-AutoAction([string]$What) {
    $row = $script:W.AutoPick; $i = $script:W.AutoRows[$row.Index].Item
    if ($What -eq 'Freeze' -and $row.State -and $row.State.Frozen) { $What = 'Thaw' }
    if ($What -eq 'Know' -and (Get-Prop $i 'known') -eq 'yes') { $What = 'Forget' }
    if ($What -eq 'Delete') {
        $a = Read-Sheet @{ Kind = 'Danger'; Title = "Delete $($row.Name)?"; Program = $row.Path; Yes = 'Delete'; No = 'Cancel'
            Text = "SpyCut ends it, turns off its autostart and moves this file to quarantine. You can put it back from there. Other files of the program stay.$(if ($i.state -eq 'signed') { "`n`nIt is signed by $(ConvertTo-STDisplayText $i.signer 80). To get rid of a normal program, uninstall it in the Windows settings instead." })" }
        if ($a -ne 'yes') { return }
    }
    $wait = @{ Know = ''; Forget = ''; Folder = ''; Freeze = ''; Thaw = ''; End = 'Ending it...'; Off = 'Turning it off...'; Delete = 'Deleting...' }[$What]
    $r = @(Invoke-Work 'AutostartDo' @{ Action = $What; Item = $i } -Text $wait)[-1]
    if ($What -in 'Know', 'Forget' -and $r.Ok) {          # in the list as it is now: a new one may have come meanwhile
        foreach ($o in $script:W.AutoRows) { $t = $o.Item; if ($t.type -eq $i.type -and $t.location -eq $i.location -and $t.name -eq $i.name -and $t.command -eq $i.command) { $t | Add-Member -NotePropertyName known -NotePropertyValue $(if ($What -eq 'Know') { 'yes' } else { '' }) -Force } }
        $script:W.AutoOf = $null; Update-Autostart
    }
    Step-AutoNow
    if ($r.Title) { Show-Result $r.Title -Text $r.Text -Problems $r.Problems -ProblemHead 'What went wrong' -Problem:(-not $r.Ok) }
    if ($What -eq 'Delete') { Invoke-Reload 'Reading the data...' }
    if ($What -in 'Off', 'Delete') { Start-AutoCheck }
}

function Invoke-PutBack($Row) {
    <# A file the user deleted on the Autostart page. #>
    $q = @($script:W.Data.Quarantine)[$Row.Index]
    if ((Read-Sheet @{ Kind = 'Ask'; Title = 'Put this file back?'; Program = $Row.Path; Text = 'It returns to its old place and starts by itself again as before.'; Yes = 'Put it back'; No = 'Cancel' }) -ne 'yes') { return }
    $r = @(Invoke-Work 'AutostartBack' @{ Record = $q.record } -Text 'Putting it back...')[-1]
    Show-Result $(if ($r.Ok) { 'The file is back' } else { 'The file was not put back' }) -Problems $r.Problems -Problem:(-not $r.Ok)
    Invoke-Reload 'Reading the data...'
    $script:W.Auto = $null          # looked at again when the page is opened
}

function Invoke-AutoWork([string]$Name, [hashtable]$With = @{}) {
    if ($script:W.Backend.ContainsKey($Name)) { return (& $script:W.Backend[$Name] $With) }
    if (-not (Get-Command $script:Work[$Name] -ErrorAction Ignore)) { Import-Module (Join-Path $PSScriptRoot 'Autostart.psm1') -DisableNameChecking }
    return (& $script:Work[$Name] @With)
}

function Start-AutoCheck {
    <# In a runspace of its own: it takes seconds, and turning the network back on must not wait for it. #>
    if ($script:W.AutoJob) { return }
    $script:W.AutoError = ''
    if ($script:W.Backend.ContainsKey('Autostart')) { try { $script:W.Auto = @(Invoke-AutoWork 'Autostart')[0]; $script:W.AutoDone = $true } catch { $script:W.AutoError = $_.Exception.Message }; Update-Autostart; return }
    try {
        if (-not $script:W.AutoShell) { $script:W.AutoShell = [Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace(); $script:W.AutoShell.Open() }
        $ps = [PowerShell]::Create(); $ps.Runspace = $script:W.AutoShell
        [void]$ps.AddScript({ param($Src, $Root)
            $ErrorActionPreference = 'Stop'
            foreach ($m in 'Common', 'Autostart') { Import-Module (Join-Path $Src "$m.psm1") -DisableNameChecking }
            if ($Root) { Set-STInstallRootOverride $Root }
            Enable-STFileLog
            Update-STAutostart }).AddArgument($PSScriptRoot).AddArgument($script:W.InstallRoot)
        $script:W.AutoJob = [pscustomobject]@{ Shell = $ps; Async = $ps.BeginInvoke() }
    } catch { $script:W.AutoJob = $null; $script:W.AutoError = $_.Exception.Message; Update-Autostart; return }
    if (-not $script:W.AutoTimer) { $t = New-Object Windows.Threading.DispatcherTimer; $t.Interval = [TimeSpan]::FromMilliseconds(100); $t.add_Tick({ Step-AutoCheck }); $script:W.AutoTimer = $t }
    $a = New-Object Windows.Media.Animation.DoubleAnimation -180, ([Math]::Max(300, (Get-El 'PageAutostart').ActualWidth)), ([Windows.Duration][TimeSpan]::FromMilliseconds(1400)); $a.RepeatBehavior = [Windows.Media.Animation.RepeatBehavior]::Forever
    (Get-El 'AutoRun').RenderTransform.BeginAnimation([Windows.Media.TranslateTransform]::XProperty, $a)
    $script:W.AutoTimer.Start()
    Update-AutoInfo
}

function Step-AutoCheck {
    <# Ten times a second while a look is running: how far it is, then the new list. #>
    $j = $script:W.AutoJob; if (-not $j) { $script:W.AutoTimer.Stop(); return }
    if (-not $j.Async.IsCompleted) { Update-AutoInfo; return }
    $script:W.AutoTimer.Stop(); $script:W.AutoJob = $null
    (Get-El 'AutoRun').RenderTransform.BeginAnimation([Windows.Media.TranslateTransform]::XProperty, $null)
    try { $r = @(Receive-Pipeline $j.Shell $j.Async)[-1]; if (-not $r) { throw 'no list' }; $script:W.Auto = $r; $script:W.AutoDone = $true }
    catch { $script:W.AutoError = $_.Exception.Message; Write-STLog WARN "autostart: check failed: $($_.Exception.Message)" }
    Update-Autostart
}

function Format-Minute([string]$Utc) { $s = Format-Local $Utc; if ($s -match '^\d{4}-\d\d-\d\d \d\d:\d\d') { return $Matches[0] }; return '' }

function Update-AutoInfo {
    <# The line under the title, the bar and the button. Until a look has been made since the window was opened, they ask for one. #>
    $on = [bool]$script:W.AutoJob; $l = $script:W.Auto; $done = $script:W.AutoDone -and -not $script:W.AutoError
    $last = if ($l) { "Last checked $(Format-Minute $l.utc)." } else { '' }
    (Get-El 'AutoInfo').Text = if ($on) {
        $b = [SpyCut.Core.SignatureBatch]::Current
        "$(if ($b) { "Checking signatures: $($b.Done) of $($b.Total)." } else { 'Looking for what starts by itself...' }) $last".Trim()
    } elseif ($script:W.AutoError) { "The check failed: $(ConvertTo-STDisplayText $script:W.AutoError 200) $last".Trim() }
    elseif ($l -and $done) { "$last SpyCut also checks at every sign-in and once a day." } elseif ($l) { "$last Press Refresh to see what has changed since then." } else { 'Not checked yet. Press Refresh.' }
    Set-Colour (Get-El 'AutoInfo') ([Windows.Controls.TextBlock]::ForegroundProperty) $(if ($done) { 'Muted' } else { 'Warn' })
    $b = Get-El 'AutoRefresh'; $look = if ($done) { 'BtnDone' } else { 'BtnCall' }
    if ($b.Tag -ne $look) { $b.Tag = $look; Set-Look $b $look }
    if ($on -ne $script:W.AutoBlink) {          # the line blinks while the look is running
        $script:W.AutoBlink = $on; $a = $null
        if ($on -and (Test-Animated)) { $a = New-Object Windows.Media.Animation.DoubleAnimation 1, 0.35, ([Windows.Duration][TimeSpan]::FromMilliseconds(550)); $a.AutoReverse = $true; $a.RepeatBehavior = [Windows.Media.Animation.RepeatBehavior]::Forever }
        (Get-El 'AutoInfo').BeginAnimation([Windows.UIElement]::OpacityProperty, $a)
    }
    (Get-El 'AutoBar').Visibility = if ($on) { 'Visible' } else { 'Hidden' }
    (Get-El 'AutoRefresh').IsEnabled = -not $on
    (Get-El 'AutoRefresh').Content = if ($on) { 'Checking...' } else { 'Refresh' }
}

function Set-AutoSort([string]$By) {
    <# Both lists at once. The same heading again turns the order round. #>
    if ($script:W.AutoSort -eq $By) { $script:W.AutoDown = -not $script:W.AutoDown } else { $script:W.AutoSort = $By; $script:W.AutoDown = $By -in 'Since', 'Now' }
    Update-Autostart
}

function New-AutoRow($Item) {
    $r = New-Object SpyCut.Core.AutoRow; $s = [string]$Item.state; $who = ConvertTo-STDisplayText $Item.signer 80; $drv = $Item.type -eq 'Driver'
    $r.Name = Format-STOneLine ([string]$Item.title) 160; if (-not $r.Name) { $r.Name = '(no name)' }
    $r.Path = Format-STOneLine ([string]$Item.file) 400
    $x = switch ($s) {
        'signed' { , @($who, 'Text', "Valid, by $who") }
        'unsigned' { , @('Not signed', 'Warn', 'Nobody has signed this file, so nothing shows who made it.') }
        'broken' { , @('Signature not valid', 'Err', "The signature$(if ($who) { " of $who" }) does not fit: the file was changed, or its certificate is not trusted.") }
        'command' { , @('Runs a command', 'Warn', 'The program is a tool that does what the command says. Its own signature says nothing about that.') }
        'loose' { , @('Unsafe folder', 'Warn', "Signed by $who, but the file is in a folder where every program can write. Installed drivers are not kept there. Malware brings genuine drivers with a known hole along to get into Windows.") }
        'missing' { , @('File not found', 'Muted', 'The file is not there, so nothing starts. Often left over from a removed program.') }
        default { , @('Not known', 'Muted', 'SpyCut could not find out or check which file this starts.') }
    }
    $r.Sign = $x[0]; $r.Level = $x[1]; $r.Note = $x[2]; $k = Get-Prop $Item 'known'
    $maker = Format-STOneLine ([string](Get-Prop $Item 'maker')) 80
    if ($drv -and $s -eq 'signed' -and -not $maker -and $who -like 'Microsoft Windows *') { $r.Sign = 'Microsoft'; $r.Note = "Valid, by $who. Microsoft signs the drivers of other makers, too; this file names none." }
    if ($drv -and $s -eq 'signed' -and $maker) { $r.Sign = $maker; $r.Note = "Valid. Microsoft signed this driver for its maker: $maker, according to the file." }
    if ($k -eq 'yes' -and $s -ne 'signed') { $r.Level = 'Muted'; $r.Note += ' You said that you know it.' }
    elseif ($k -eq 'changed') { if ($s -eq 'unsigned') { $r.Sign = 'Changed, not signed' }; $r.Note += ' It has changed since you said that you know it, for example by an update.' }
    $r.Type = if ($drv -and (Get-Prop $Item 'start') -eq 'demand') { 'Driver, on demand' } else { [string]$Item.type }; $r.Since = (Format-Minute $Item.firstUtc) -replace ' .*$', ''; if (-not $r.Since) { $r.Since = 'Not known' }
    $r.Command = Format-STOneLine ([string]$Item.command) 1000; $r.Where = Format-STOneLine "$($Item.location) : $($Item.name)" 400
    if (-not $r.Path) { $r.Path = $r.Command }
    $r.Title = "$($r.Name), $($r.Sign), $($r.Type), $($r.Since)"
    return $r
}

function Get-AutoRowKey($Row) { return "$($Row.Title)`t$($Row.Path)`t$($Row.Command)`t$($Row.Where)`t$($Row.Note)" }

function Update-Autostart {
    <# Puts the list on the screen: filtered, sorted, not signed first. #>
    Update-AutoInfo
    foreach ($h in @(@('Name', 'Name'), @('Since', 'Appeared'), @('Now', 'Right now'), @('Sign', 'Signed by'), @('Type', 'Starts as'))) {
        $on = $script:W.AutoSort -eq $h[0]; $t = Get-El "AutoHead$($h[0])"
        $t.Text = "$($h[1])$(if ($on) { if ($script:W.AutoDown) { "  $([char]0x2193)" } else { "  $([char]0x2191)" } })"
        if ($on) { Set-Colour $t ([Windows.Controls.TextBlock]::ForegroundProperty) 'Accent' } else { $t.ClearValue([Windows.Controls.TextBlock]::ForegroundProperty) }
    }
    Set-Shown (Get-El 'AutoBody') ([bool]$script:W.Auto)
    if (-not $script:W.Auto) { return }
    if (-not [object]::ReferenceEquals($script:W.AutoOf, $script:W.Auto)) {          # once per list: sorting and every typed letter come here, too
        $script:W.AutoOf = $script:W.Auto; $script:W.AutoLook = $null; $script:W.AutoSorted = $false; (Get-El 'AutoMenu').IsOpen = $false; $at = 0
        # The same entry keeps its line: that one is on the screen and has to follow what is running.
        $old = @{}; foreach ($o in $script:W.AutoRows) { $old[(Get-AutoRowKey $o.Row)] = $o.Row }
        $script:W.AutoRows = @(foreach ($i in $script:W.Auto.items) { if ($i) {
            $r = New-AutoRow $i; $k = Get-AutoRowKey $r; if ($old[$k]) { $r = $old[$k]; $old.Remove($k) }; $r.Index = $at++
            [pscustomobject]@{ Item = $i; Row = $r; Signed = $i.state -eq 'signed'; Driver = $i.type -eq 'Driver'; Known = (Get-Prop $i 'known') -eq 'yes'; Own = [bool](Get-Prop $i 'own'); When = (ConvertTo-STUtcDate $i.firstUtc); Windows = [bool]$i.windows; Name = $r.Name; Sign = $(if ($i.state -eq 'signed') { $r.Sign } else { [string]$i.state }); Type = $r.Type; Since = $(if ($i.firstUtc) { [string]$i.firstUtc } else { '9999' }); Text = "$($r.Name)`n$($i.name)`n$($i.file)`n$($i.command)`n$($r.Sign)`n$($r.Type)" }
        } })
    }
    $all = $script:W.AutoRows; $find = (Get-El 'AutoSearch').Text.Trim()
    $hits = @(foreach ($i in $all) { if (-not $find -or $i.Text.IndexOf($find, [StringComparison]::CurrentCultureIgnoreCase) -ge 0) { $i } })
    # What has no date comes first when the newest come first: it may be new.
    $by = if ($script:W.AutoSort -eq 'Now') { { if (-not $_.Row.State -or -not $_.Row.State.Known) { 0 } elseif (-not $_.Row.State.Running) { 1 } elseif ($_.Row.State.Frozen) { 2 } else { 3 } } } else { $script:W.AutoSort }
    $sorted = @($hits | Sort-Object @{ Expression = $by; Descending = $script:W.AutoDown }, Name)
    $win = @(foreach ($i in $sorted) { if ($i.Windows -and -not $i.Own) { $i } }).Count
    $hide = -not $script:W.AutoWindows -and -not $find          # a search looks everywhere
    # Every entry is in one list only: what is new on top, whoever signed it, until its days are over.
    $days = Get-AutoDays; $from = [datetime]::UtcNow.AddDays(-$days); $in = @{}
    foreach ($g in $script:AutoGroups) { $in[$g] = New-Object Collections.Generic.List[object] }
    foreach ($i in $sorted) {
        if ($hide -and $i.Windows -and -not $i.Own) { continue }
        $in[$(if ($i.Own) { 'Own' } elseif ($i.When -and $i.When -ge $from) { 'New' } elseif ($i.Driver -and ($i.Signed -or -not $i.Known)) { if ($i.Signed) { 'DrvSigned' } else { 'DrvOpen' } } elseif ($i.Signed) { 'Signed' } elseif ($i.Known) { 'Known' } else { 'Open' })].Add($i.Row)
    }
    foreach ($g in $script:AutoGroups) {
        $rows = $in[$g]
        $list = Get-El "AutoList$g"; $was = if ($list.SelectedItem) { $list.SelectedItem.Title } else { '' }
        Set-Rows $list $rows (@(foreach ($r in $rows) { "$($r.Index)`t$(Get-AutoRowKey $r)" }) -join "`n")
        if ($was -and -not $list.SelectedItem) { foreach ($r in $rows) { if ($r.Title -ceq $was) { $list.SelectedItem = $r; break } } }
        (Get-El "AutoCount$g").Text = [string]$rows.Count
    }
    foreach ($g in 'Known', 'Own') { Set-Shown (Get-El "AutoBlock$g") ($in[$g].Count -gt 0) }
    $n = @(foreach ($i in $all) { if (-not $i.Signed -and -not $i.Known -and -not $i.Own) { $i } }).Count
    (Get-El 'AutostartCount').Text = [string]$n
    $last = if ($days -eq 1) { '24 hours' } else { "$days days" }
    (Get-El 'AutoDaysText').Text = "Last $last"
    (Get-El 'AutoNewText').Text = if ($in.New.Count) { 'Signed or not. Later each one moves to its list below.' } elseif ($find) { 'Nothing found here.' } else { "Nothing was added in the last $last." }
    (Get-El 'AutoOpenText').Text = if ($in.Open.Count) { 'Nothing proves who made these. That goes for most malware, and for many small tools. If you know one, choose Actions > I know this.' } elseif ($find) { 'Nothing found here.' } else { 'Nothing left to check here.' }
    (Get-El 'AutoKnownText').Text = 'After an update or any other change an entry has to be checked again. This only sorts the list: SpyCut watches these like every other program.'
    $drv = $null -ne (Get-Prop $script:W.Auto 'windowsDrivers')          # a list saved by an older version has none
    foreach ($g in 'DrvOpen', 'DrvSigned') { Set-Shown (Get-El "AutoBlock$g") $drv }
    (Get-El 'AutoDrvOpenText').Text = if ($in.DrvOpen.Count) { 'A driver runs inside Windows and can do anything there. Windows normally loads only signed ones, so find out where these come from.' } elseif ($find) { 'Nothing found here.' } else { 'None. All other drivers have a valid signature.' }
    (Get-El 'AutoDrvSignedText').Text = if ($in.DrvSigned.Count) { 'From the makers of your devices and programs. "On demand": Windows loads it when a device or a program needs it.' } elseif ($find) { 'Nothing found here.' } else { 'Nothing here.' }
    (Get-El 'AutoOwnText').Text = 'The tasks that keep your protection running.'
    (Get-El 'AutoSignedText').Text = if ($in.Signed.Count) { 'A signature shows who made a program, not that it is harmless.' } elseif ($find) { 'Nothing found here.' } else { 'Nothing here.' }
    Set-Shown (Get-El 'AutoWindows') ($win -gt 0 -and -not $find)
    (Get-El 'AutoWindows').Content = if ($hide) { "Show $win parts of Windows" } else { "Hide $win parts of Windows" }
    $bad = @($script:W.Auto.failed | Where-Object { $_ })
    (Get-El 'AutoFoot').Text = "$(if ($bad.Count) { "Could not be read: $($bad -join ', ').`n" })SpyCut has kept this list since $((Format-Minute $script:W.Auto.since) -replace ' .*$', ''). Earlier dates are estimates from Windows' own records. Entries that are turned off$(if ($drv) { " and the $($script:W.Auto.windowsDrivers) drivers of Windows itself" }) are not listed."
}

# ------------------------------------------------------------------ recording a program
function Initialize-Record {
    foreach ($t in $script:Pitfalls) { [void](Get-El 'RecPitfalls').Children.Add((New-Bullet $t)) }
    (Get-El 'RecChoose').add_Click({ Invoke-Safely { Invoke-RecordChoose } })
    (Get-El 'RecOk').add_Checked({ Update-RecordButtons }); (Get-El 'RecOk').add_Unchecked({ Update-RecordButtons })
    (Get-El 'RecStart').add_Click({ Invoke-Safely { Start-Record } }); (Get-El 'RecWait').add_Click({ Invoke-Safely { Start-Record -Wait } })
    (Get-El 'RecStop').add_Click({ Invoke-Safely { Complete-Record } })
    (Get-El 'RecBack').add_Click({ $script:W.RecShown = $null; Set-RecordView 'Idle' })
    (Get-El 'RecOpen').add_Click({ Invoke-Safely { if (-not @(Invoke-Work 'RecordOpen' @{ Id = [string]$script:W.RecShown.id } -Here)[0]) { Show-Result 'The summary could not be opened' -Text 'The recording is not there any more.' -Problem } } })
    (Get-El 'RecShare').add_Click({ Invoke-Safely { Invoke-RecordShare } })
    (Get-El 'RecDelete').add_Click({ Invoke-Safely { Invoke-RecordDelete } })
    $l = Get-El 'RecList'
    $l.add_SelectionChanged({ param($s, $e) if ($s.SelectedItem) { $i = $s.SelectedItem.Index; $s.SelectedIndex = -1; Show-Record @($script:W.Recordings)[$i] } })
}

function New-Bullet([string]$Text) {
    $d = New-Object Windows.Controls.DockPanel; $d.Margin = New-Object Windows.Thickness 0, 4, 0, 0
    $b = New-Object Windows.Controls.TextBlock; $b.Text = [string][char]0x2022; $b.Margin = New-Object Windows.Thickness 2, 0, 11, 0; Set-Colour $b ([Windows.Controls.TextBlock]::ForegroundProperty) 'Muted'
    $t = New-Object Windows.Controls.TextBlock; Set-Look $t 'D'; $t.Margin = New-Object Windows.Thickness 0; $t.Text = $Text
    [void]$d.Children.Add($b); [void]$d.Children.Add($t)
    return $d
}

function Set-RecordView([ValidateSet('Idle', 'Running', 'Result')][string]$View) { foreach ($v in 'Idle', 'Running', 'Result') { Set-Shown (Get-El "Rec$v") ($v -eq $View) } }
function Update-RecordButtons { $on = [bool]($script:W.RecFile -and (Get-El 'RecOk').IsChecked); (Get-El 'RecStart').IsEnabled = $on; (Get-El 'RecWait').IsEnabled = $on }

function Update-RecordList {
    $script:W.Recordings = @(Invoke-Work 'RecordList' | Where-Object { $_ })
    $rows = New-Object Collections.Generic.List[object]; $i = 0
    foreach ($r in $script:W.Recordings) {
        $x = New-Object STRecordRow; $x.Index = $i++; $x.Name = ConvertTo-STDisplayText $r.name 80; $x.When = Format-Local $r.startUtc; $x.Level = [string]$r.verdict.Level; $x.Verdict = [string]$r.verdict.Title
        $x.Title = "$($x.Name), $($x.When), $($x.Verdict)"; $rows.Add($x)
    }
    (Get-El 'RecList').ItemsSource = $rows
    Set-Shown (Get-El 'RecPast') ($rows.Count -gt 0)
}

function Invoke-RecordChoose {
    if ($script:W.Backend.ContainsKey('RecordPick')) { $f = & $script:W.Backend.RecordPick }
    else {
        $d = New-Object Microsoft.Win32.OpenFileDialog
        $d.Title = 'Which program do you want to watch?'; $d.Filter = 'Programs, installers and scripts|*.exe;*.msi;*.bat;*.cmd;*.ps1;*.vbs;*.js;*.hta|All files|*.*'; $d.DereferenceLinks = $true
        $f = if ($d.ShowDialog($script:W.Window)) { $d.FileName }
    }
    if (-not $f) { return }
    $script:W.RecFile = [string]$f
    (Get-El 'RecName').Text = Get-LeafName $f; (Get-El 'RecPath').Text = ConvertTo-STDisplayText $f 300; (Get-El 'RecPath').ToolTip = ConvertTo-STDisplayText $f 1000
    (Get-El 'RecChoose').Content = 'Change...'; Set-Look (Get-El 'RecChoose') 'Btn'
    (Get-El 'RecOk').IsChecked = $false          # asked again for every program
    Set-Shown (Get-El 'RecSetup') $true
    Update-RecordButtons
}

function Start-Record([switch]$Wait) {
    $min = if ((Get-El 'Rec15').IsChecked) { 15 } elseif ((Get-El 'Rec30').IsChecked) { 30 } else { 60 }
    $r = @(Invoke-Work 'RecordStart' @{ Path = $script:W.RecFile; Minutes = $min; NoLaunch = [bool]$Wait } -Text 'Noting how Windows is set up now...')[0]
    if (-not $r.Ok) { Show-Result 'The recording did not start' -Text (ConvertTo-STDisplayText $r.Error 600) -Problem; return }
    $script:W.Rec = $r.Session; $script:W.RecEnding = $false
    (Get-El 'RecRunName').Text = Get-LeafName $script:W.RecFile
    (Get-El 'RecOk').IsChecked = $false
    Set-RecordView 'Running'; Update-Record
    $h = (New-Object Windows.Interop.WindowInteropHelper $script:W.Window).Handle
    if ($h -ne [IntPtr]::Zero) { try { $script:W.RecGuard = New-Object SpyCut.Core.ShutdownGuard $h, 'SpyCut is saving the recording.' } catch { Write-STLog WARN "recording: shutdown guard: $_" } }
    $script:W.Window.TaskbarItemInfo = New-Object Windows.Shell.TaskbarItemInfo
    $t = New-Object Windows.Threading.DispatcherTimer; $t.Interval = [TimeSpan]::FromMilliseconds(500); $t.Tag = 0
    $t.add_Tick({ param($s, $e) $s.Tag = $s.Tag + 1; Step-Record ([int]$s.Tag) }); $t.Start(); $script:W.RecTimer = $t
}

function Step-Record([int]$N) {
    <# Twice a second while recording. #>
    if (-not $script:W.Rec) { return }
    if ($script:W.RecGuard -and $script:W.RecGuard.Asked) {
        if (-not $script:W.Working) { $script:W.CloseAfter = $true; Invoke-Safely { Complete-Record -Quick } } elseif ($script:W.Sheet) { Close-Sheet 'no' }
        return
    }
    if ($script:W.Rec.Reason) { if (-not $script:W.Working) { Invoke-Safely { Complete-Record } }; return }
    Update-Record
    foreach ($l in 'RecLamp', 'NavRecordDot') { (Get-El $l).Opacity = if ($N % 2) { 1 } else { 0.35 } }
}

function Format-Clock([double]$Seconds) { $s = [int][math]::Max(0, [math]::Floor($Seconds)); return ('{0}:{1:00}' -f [math]::Floor($s / 60), ($s % 60)) }

function Update-Record {
    $s = $script:W.Rec; $r = $s.Recorder; $root = $r.Root; $now = [datetime]::UtcNow
    $sec = if ($root) { ($now - $root.StartUtc).TotalSeconds } else { 0 }
    (Get-El 'RecTime').Text = Format-Clock $sec
    (Get-El 'RecNote').Text = if (-not $root) { "Waiting for the program. Start it now: the recording gives up in $(Format-Clock (($s.ArmedUtc.AddMinutes($s.WaitMinutes) - $now).TotalSeconds))." }
        elseif ($s.QuietEndUtc) { "Nothing of it is running any more. The recording ends by itself in $(Format-Clock ($s.QuietEndUtc - $now).TotalSeconds)." }
        else { "$($r.Alive) of its programs $(if ($r.Alive -eq 1) { 'is' } else { 'are' }) running. The recording ends after $($s.MaxMinutes) minutes at the latest." }
    if ($script:W.Data.LockActive) { (Get-El 'RecNote').Text = 'SpyCut has cut the network because of an alert: see Network. ' + (Get-El 'RecNote').Text }
    (Get-El 'RecN1').Text = [string]$r.Processes().Count; (Get-El 'RecN2').Text = '{0:N0}' -f $r.Files; (Get-El 'RecN3').Text = '{0:N0}' -f $r.Registry; (Get-El 'RecN4').Text = '{0:N0}' -f $r.Network
    if ($script:W.Window.TaskbarItemInfo) { $script:W.Window.TaskbarItemInfo.ProgressState = 'Normal'; $script:W.Window.TaskbarItemInfo.ProgressValue = [math]::Min(1, $sec / 60 / $s.MaxMinutes) }
}

function Complete-Record([switch]$Quick) {
    if (-not $script:W.Rec) { return }
    if ($script:W.RecTimer) { $script:W.RecTimer.Stop(); $script:W.RecTimer = $null }
    try { $r = @(Invoke-Work 'RecordEnd' @{ Quick = [bool]$Quick } -Text $(if ($Quick) { 'Windows is shutting down: saving the recording...' } else { 'Looking through the recording...' }))[0] }
    finally {
        $script:W.Rec = $null; $script:W.Window.TaskbarItemInfo = $null; (Get-El 'NavRecordDot').Opacity = 1
        if ($script:W.RecGuard) { $script:W.RecGuard.Dispose(); $script:W.RecGuard = $null }
        Set-RecordView 'Idle'
    }
    if ($script:W.CloseAfter) { return }
    if (-not $r -or $r.reason -eq 'never-started') { Show-Result 'The program was not started' -Text 'There is nothing to show. If you did start it, it was perhaps running already, or it opened inside another program.' -Problem; return }
    Update-RecordList
    Show-Record $r
}

function Invoke-RecordClose {
    $a = Read-Sheet @{ Kind = 'Ask'; Title = 'Stop recording?'; Text = 'The recording ends when this window closes. What was recorded so far is saved.'; Yes = 'Save and close'; No = 'Keep recording' }
    if ($a -ne 'yes') { $script:W.CloseAfter = $false; return }
    $script:W.CloseAfter = $true
    Complete-Record
}

function Show-Record($Record) {
    if (-not (Get-Command Get-STInternetItems -ErrorAction Ignore)) { Import-Module (Join-Path $PSScriptRoot 'Recording.psm1') -DisableNameChecking }          # an old recording was read in the background
    $script:W.RecShown = $Record; $v = $Record.verdict
    Set-Colour (Get-El 'RecDot') ([Windows.Shapes.Shape]::FillProperty) $(switch ([string]$v.Level) { 'red' { 'Err' } 'green' { 'Ok' } default { 'Warn' } })
    (Get-El 'RecTitle').Text = [string]$v.Title; (Get-El 'RecText').Text = [string]$v.Text
    # What the recorded program chose stays on one line each: it must not be able to write findings of its own.
    $sig = switch ([string]$Record.signature) { 'Valid' { "signed by $(Format-STOneLine ([string]$Record.signer) 80)" } 'NotSigned' { 'not signed' } 'unknown' { 'signature not known (the file is gone)' } default { 'not validly signed' } }
    (Get-El 'RecFacts').Text = "$(Format-STOneLine ([string]$Record.name) 100), $sig. Recorded $(Format-Local $Record.startUtc) for $(Format-Clock ([datetime]::Parse([string]$Record.endUtc, $null, 'RoundtripKind') - [datetime]::Parse([string]$Record.startUtc, $null, 'RoundtripKind')).TotalSeconds) min. $(ConvertTo-STDisplayText $Record.reasonText 300)"
    $box = Get-El 'RecFindings'; $box.Children.Clear()
    foreach ($g in @(@('high', 'WHAT MALWARE DOES', 'Err'), @('look', 'HAVE A LOOK', 'Warn'), @('internet', 'INTERNET', 'Accent'), @('info', 'FOR INFORMATION', 'Muted'))) {
        $f = @(if ($g[0] -eq 'internet') { Get-STInternetItems $Record -Servers 5 } else { $Record.findings | Where-Object { $_ -and $_.level -eq $g[0] } }); if (-not $f.Count) { continue }
        $h = New-Object Windows.Controls.TextBlock; Set-Look $h 'H2'; $h.Text = $g[1]; $h.Margin = New-Object Windows.Thickness 0, 20, 0, 0; Set-Colour $h ([Windows.Controls.TextBlock]::ForegroundProperty) $g[2]; [void]$box.Children.Add($h)
        foreach ($x in $f) {
            $t = New-Object Windows.Controls.TextBlock; Set-Look $t 'T'; $t.Text = Format-STOneLine ([string]$x.title) 200; $t.Margin = New-Object Windows.Thickness 0, 10, 0, 0; [void]$box.Children.Add($t)
            $lines = @($x.details | Where-Object { $_ } | Select-Object -First 5 | ForEach-Object { Format-STOneLine ([string]$_) 220 })
            if (-not $lines.Count) { continue }
            if ($x.count -gt $lines.Count) { $lines += "... and $($x.count - $lines.Count) more, see the full summary" }
            $d = New-Object Windows.Controls.TextBlock; Set-Look $d 'D'; $d.Margin = New-Object Windows.Thickness 0, 3, 0, 0; $d.LineHeight = 19; $d.Text = $lines -join "`n"; [void]$box.Children.Add($d)
        }
    }
    $gap = Get-El 'RecGaps'; $gap.Children.Clear(); $gaps = @(Get-Prop $Record 'gaps' @() | Where-Object { $_ })
    foreach ($x in $gaps) { [void]$gap.Children.Add((New-Bullet (Format-STOneLine ([string]$x) 600))) }
    Set-Shown (Get-El 'RecGapBox') ([bool]$gaps.Count)
    $lim = Get-El 'RecLimits'; $lim.Children.Clear(); foreach ($x in @($Record.limits)) { [void]$lim.Children.Add((New-Bullet (ConvertTo-STDisplayText $x 400))) }
    Set-RecordView 'Result'
}

function Invoke-RecordShare {
    $zip = [string]@(Invoke-Work 'RecordShare' @{ Id = [string]$script:W.RecShown.id } -Text 'Taking your names out...')[0]
    $a = Read-Sheet @{ Kind = 'Done'; Title = 'The copy is ready'; Program = (ConvertTo-STDisplayText $zip 400); Yes = 'Show the file'; No = 'Close'
                       Text = 'User and computer names, account numbers, private addresses, e-mail addresses and the names of your own files were replaced. Look through it before you publish it: SpyCut cannot recognise everything that is private.' }
    if ($a -eq 'yes') { [void](Invoke-Work 'RecordShow' @{ Path = [IO.Path]::GetDirectoryName($zip) } -Here) }
}

function Invoke-RecordDelete {
    $a = Read-Sheet @{ Kind = 'Ask'; Title = 'Delete this recording?'; Text = 'It cannot be brought back. The program itself stays installed. If you saved a copy to share, that one stays in the folder "SpyCut reports" until you delete it.'; Yes = 'Delete'; No = 'Cancel' }
    if ($a -ne 'yes') { return }
    [void](Invoke-Work 'RecordDelete' @{ Id = [string]$script:W.RecShown.id }); $script:W.RecShown = $null
    Set-RecordView 'Idle'; Update-RecordList
}

Export-ModuleMember -Function New-STRestoreWindow, Show-STRestoreWindow, Update-STWindowData, Set-STWindowTheme, Set-STWindowPage, Set-STWindowSheet, Hide-STWindowSheet, Show-STWindowAbout, Hide-STWindowAbout
