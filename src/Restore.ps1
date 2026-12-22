<#
.SYNOPSIS
    SpyCut Restore window: read the alert, then turn the network back on, mark a false positive,
    or stay offline.

.DESCRIPTION
    Started from the "SpyCut" Desktop shortcut that install.ps1 creates. It runs elevated:
    the Windows (UAC) prompt on the secure desktop is the gate a stealer cannot click through.

      * "Restore network" reverts exactly what the lockdown changed (firewall rules, network
        adapters, firewall profiles), marks the lockdown ended and clears the relaunch watch list.
        Quarantined files stay in quarantine.
      * "False positive" puts a quarantined file back (original permissions and Mark-of-the-Web),
        whitelists the program (path + signer; an unsigned program only in exactly this version,
        after typing a confirmation word) and restores the network.
      * "Keep offline" only records the decision.
      * "Review learned programs" ends the learning phase: decide which of the recorded signed programs
        to trust, and switch to Armed mode, at any time. The list next to it sets how long to learn.

    Every decision is appended to the report and logged. Nothing read from a report or from
    state.json is ever executed; it is only shown as plain text.

    No shortcut? emergency-restore.cmd in %ProgramData%\SpyCut\app does the network part.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
function Show-Box([string]$Text, [string]$Title = 'SpyCut', [string]$Icon = 'Information', [string]$Buttons = 'OK') {
    return [Windows.Forms.MessageBox]::Show($Text, $Title, [Windows.Forms.MessageBoxButtons]$Buttons, [Windows.Forms.MessageBoxIcon]$Icon)
}

$startTitle = 'SpyCut Restore'          # messages before the window exists; a second start looks for this title
$emergency = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\emergency-restore.cmd'))

function Show-RunningWindow {
    <# Brings the window (or message) of the copy that is already open to the front. $false: it shows nothing yet. #>
    $p = @(Get-Process -Name powershell -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $PID -and $_.MainWindowTitle -in 'SpyCut - Restore', $startTitle }) | Select-Object -First 1
    if (-not $p) { return $false }
    try {
        Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, Microsoft.VisualBasic
        $w = $null
        $el = [Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
        if ($el.TryGetCurrentPattern([Windows.Automation.WindowPattern]::Pattern, [ref]$w) -and $w.Current.WindowVisualState -eq 'Minimized') { $w.SetWindowVisualState('Normal') }
        [Microsoft.VisualBasic.Interaction]::AppActivate($p.Id)
    } catch { }          # it is open; only the focus could not be moved
    return $true
}

# ------------------------------------------------------------------ elevation (UAC is the gate)
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544')) {
    $ps = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\powershell.exe'
    try { Start-Process -FilePath $ps -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-WindowStyle', 'Hidden', '-File', "`"$PSCommandPath`"") -Verb RunAs | Out-Null }
    catch { [void](Show-Box 'SpyCut Restore needs administrator rights. Confirm the Windows prompt to continue.' 'SpyCut' 'Warning') }
    exit 0
}

# One window at a time. The mutex is for SYSTEM and Administrators only: a normal process (a surviving
# stealer) holding a mutex of that name must not be able to keep the Restore window from opening. If the
# name is taken by someone else's object, the window opens anyway.
$single = $null; $owned = $false
try {
    $sec = New-Object Security.AccessControl.MutexSecurity
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $sec.AddAccessRule((New-Object Security.AccessControl.MutexAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), [Security.AccessControl.MutexRights]::FullControl, 'Allow')))
    }
    $created = $false
    $single = New-Object Threading.Mutex($false, 'Global\SpyCut.RestoreUI', [ref]$created, $sec)
    $owner = $single.GetAccessControl().GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin 'S-1-5-18', 'S-1-5-32-544' -and -not $created) { $single.Dispose(); $single = $null; $owned = $true }     # not ours: ignore it
} catch { $single = $null; $owned = $true }
if ($single) { try { $owned = $single.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true } }
# Clicked twice: show the window that is there instead of one more message per click. It may still be loading.
for ($i = 0; $i -lt 40 -and -not $owned; $i++) {
    if (Show-RunningWindow) { exit 0 }
    try { $owned = $single.WaitOne(250) } catch [Threading.AbandonedMutexException] { $owned = $true }
}
if (-not $owned) { [void](Show-Box "SpyCut Restore is already starting. If no window appears, restart the PC, or run`n$emergency`nto get the network back." 'SpyCut'); exit 0 }

$installing = "SpyCut is being installed or updated right now. Open this window again when that is finished.`n`nNetwork off and the installer does not finish? Run`n$emergency"
try {
    Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -Force -DisableNameChecking
    # Files and settings are being replaced: what is saved here would be overwritten.
    if (Test-STInstallRunning) { [void](Show-Box $installing $startTitle); exit 0 }
    foreach ($m in 'Common', 'Discovery', 'Lockdown', 'Quarantine', 'Response', 'Restore', 'Learning', 'ReviewDialog') {
        Import-Module (Join-Path $PSScriptRoot "$m.psm1") -Force -DisableNameChecking
    }
    $paths = Get-STPaths
    if (-not (Test-Path -LiteralPath $paths.Root)) { [void](Show-Box 'SpyCut is not installed on this PC.' 'SpyCut' 'Warning'); exit 1 }
    Enable-STFileLog
    Enable-STIncidentOutputs -EventLog          # Application log only: no Desktop copies, no message boxes
    $cfg = Read-STJson $paths.Config
    if ($cfg -and $cfg.PSObject.Properties['core'] -and $cfg.core -and $cfg.core.loadMode -eq 'dll') {
        # A DLL that does not match is never loaded, but it must not keep the user offline either: like the watchdog (which
        # raises the alert), compile the sources from the same protected folder.
        try { Import-STCore -DllPath $cfg.core.dll -ExpectedSha256 $cfg.core.sha256 }
        catch { Write-STLog WARN "restore window: core DLL not loaded, compiling in memory: $($_.Exception.Message)"; Import-STCore }
    } else { Import-STCore }
    # Branding is optional: the window works without it.
    $script:LogoOk = $false
    try { Import-Module (Join-Path $PSScriptRoot 'Logo.psm1') -Force -DisableNameChecking; $script:LogoOk = $true } catch { Write-STLog WARN "restore window: logo not available: $_" }
} catch {
    $why = $_.Exception.Message
    $busy = $false; try { $busy = Test-STInstallRunning } catch { }          # started while the code was being copied
    if ($busy) { [void](Show-Box $installing $startTitle); exit 0 }
    [void](Show-Box "SpyCut Restore could not start:`n$why`n`nTo get the network back, run`n$emergency" $startTitle 'Error')
    exit 1
}
$who = [Security.Principal.WindowsIdentity]::GetCurrent().Name
Write-STLog INFO "restore window opened by $who"

# ------------------------------------------------------------------ data
$script:Alerts = @(); $script:Quarantine = @(); $script:State = $null; $script:LockActive = $false
$script:Mode = ''; $script:Learning = $null

function Get-Selected {
    if ($lvAlerts.SelectedItems.Count -eq 0) { return $null }
    return $script:Alerts[[int]$lvAlerts.SelectedItems[0].Tag]
}

function Get-QuarantineFor($Alert) {
    <# The record of the alert's own image first; another file of the same incident (e.g. its loader) only if there is none. #>
    if (-not $Alert) { return $null }
    $own = @($script:Quarantine | Where-Object { $Alert.image -and [string]::Equals($_.originalPath, $Alert.image, [StringComparison]::OrdinalIgnoreCase) })
    if ($own.Count) { return $own[0] }
    return @($script:Quarantine | Where-Object { $_.incidentId -eq $Alert.id }) | Select-Object -First 1
}

function Get-QuarantineOthersFor($Alert, $Primary) {
    <# Other files the same incident quarantined (a killed loader / parent). #>
    if (-not $Alert) { return @() }
    return @($script:Quarantine | Where-Object { $_.incidentId -eq $Alert.id -and -not ($Primary -and [string]::Equals($_.originalPath, $Primary.originalPath, [StringComparison]::OrdinalIgnoreCase)) })
}

function Format-Local([string]$Utc) {
    if (-not $Utc) { return '' }
    try { return [datetime]::Parse($Utc, $null, 'RoundtripKind').ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') } catch { return ConvertTo-STDisplayText $Utc 40 }
}

function Update-Data {
    $script:State = $null
    try { $script:State = Read-STJson $paths.State } catch { Write-STLog WARN "restore window: state.json unreadable: $_" }
    $script:Alerts = @(Get-STAlertHistory)
    $script:Quarantine = @(Get-STQuarantineList -State $script:State)
    $script:LockActive = Test-STLockdownInPlace $script:State      # also without a usable record
    $active = Test-STLockdownActive $script:State

    if (-not $active -and $script:LockActive) {
        $lblStatus.Text = 'NETWORK IS OFF: SpyCut''s network block is in place, but its record is missing. Read the newest report before you turn the network back on.'
        $lblStatus.ForeColor = [Drawing.Color]::DarkRed
    } elseif ($active) {
        $l = $script:State.lockdown
        $lblStatus.Text = "NETWORK IS OFF: SpyCut lockdown active since $(Format-Local ([string]$l.startedUtc)) ($(@($l.incidents).Count) incident(s)). Read the report before you turn it back on."
        $lblStatus.ForeColor = [Drawing.Color]::DarkRed
    } else {
        $lblStatus.Text = 'No active network lockdown: your network is not blocked by SpyCut. Below is the alert history.'
        $lblStatus.ForeColor = [Drawing.Color]::DarkGreen
    }
    $script:Learning = Read-STLearning
    try { $script:Mode = [string](Read-STJson $paths.Config).mode } catch { Write-STLog WARN "restore window: config.json unreadable: $_" }
    $lp = if ($script:Learning) { Get-STLearningProgress $script:Learning } else { $null }
    $open = if ($lp) { $lp.Open } else { 0 }
    $isLearning = $script:Mode -eq 'Learn' -and $lp
    $btnReview.Text = if ($isLearning) { 'Review learned programs / switch to Armed' } else { 'Review learned programs' }
    $lblDays.Visible = $isLearning; $cmbDays.Visible = $isLearning
    if ($isLearning) { Set-LearnDaysList $lp.Chosen }
    $lblLearn.Text = if ($isLearning -and $lp.Due) { "Learning phase: ready to finish after $([math]::Floor($lp.Days)) days. $open signed program(s) wait for your decision." }
                     elseif ($isLearning) { "Learning phase: day $([math]::Floor($lp.Days) + 1), $open signed program(s) recorded so far. You do not have to wait: switch to Armed whenever you like." }
                     elseif ($open) { "$open signed program(s) recorded while learning were never reviewed: $(if ($script:Mode -eq 'Armed') { 'Armed mode stops them' } else { 'they are not trusted' })." }
                     else { '' }
    $learnRow.Visible = [bool]$lblLearn.Text
    $lvAlerts.BeginUpdate(); $lvAlerts.Items.Clear()
    for ($i = 0; $i -lt $script:Alerts.Count; $i++) {
        $a = $script:Alerts[$i]
        $it = New-Object Windows.Forms.ListViewItem (Format-Local $a.utc)
        [void]$it.SubItems.Add((ConvertTo-STDisplayText $a.severity 20))
        [void]$it.SubItems.Add((ConvertTo-STDisplayText $a.mode 20))
        [void]$it.SubItems.Add($(if ($a.error) { ConvertTo-STDisplayText $a.error 300 } else { ConvertTo-STDisplayText $a.verdict 300 }))
        $it.Tag = $i
        [void]$lvAlerts.Items.Add($it)
    }
    $lvAlerts.EndUpdate()
    $lvQ.BeginUpdate(); $lvQ.Items.Clear()
    foreach ($q in $script:Quarantine) {
        $it = New-Object Windows.Forms.ListViewItem (ConvertTo-STDisplayText $q.originalPath 400)
        [void]$it.SubItems.Add((ConvertTo-STDisplayText $q.sha256 80))
        [void]$it.SubItems.Add((ConvertTo-STDisplayText $q.signature 120))
        [void]$it.SubItems.Add($(if ($q.inQuarantine) { "in quarantine ($($q.status))" } elseif ($q.stillInPlace) { 'blocked in place, move is retried' } else { 'missing' }))
        [void]$lvQ.Items.Add($it)
    }
    $lvQ.EndUpdate()
    if ($lvAlerts.Items.Count) { $lvAlerts.Items[0].Selected = $true }
    Update-Buttons
}

function Update-Details {
    $a = Get-Selected
    if (-not $a) { $txtDetails.Text = 'No alert selected.'; return }
    $lines = @("Verdict:   $(ConvertTo-STDisplayText $a.verdict 1000)", "Program:   $(ConvertTo-STDisplayText $a.image 400)",
               "Signature: $(ConvertTo-STDisplayText $a.signature 200)", "SHA-256:   $(ConvertTo-STDisplayText $a.sha256 80)",
               "Mode:      $(ConvertTo-STDisplayText $a.mode 20)   Severity: $(ConvertTo-STDisplayText $a.severity 20)", "Report:    $(ConvertTo-STDisplayText $a.txt 400)")
    $q = Get-QuarantineFor $a
    if ($q) { $lines += "Quarantine: $(if ($q.inQuarantine) { 'the file is in quarantine' } else { 'blocked in place (the move is retried every 5 minutes)' })" }
    if ($a.error) { $lines += ConvertTo-STDisplayText $a.error 300 }
    $txtDetails.Text = $lines -join "`r`n"
}

function Update-Buttons {
    $a = Get-Selected
    $read = $chkRead.Checked
    $btnRestore.Enabled = $read -and $script:LockActive
    Set-PrimaryLook $btnRestore
    $btnFalse.Enabled = $read -and $a -and $a.image -and -not $a.error
    $btnOpen.Enabled = [bool]($a -and $a.txt)
    $btnKeep.Enabled = $true
}

function Set-PrimaryLook($Button) {
    <#
        The main action in the brand blue. White text needs the darker #0B6BCB (5.3:1); on the logo blue
        #0090FF it would be 3.3:1, below the 4.5:1 minimum. Disabled: the plain system look, so the
        greyed-out text stays readable.
    #>
    if ($Button.Enabled) {
        $Button.FlatStyle = 'Flat'; $Button.UseVisualStyleBackColor = $false
        $Button.BackColor = [Drawing.ColorTranslator]::FromHtml('#0B6BCB'); $Button.ForeColor = [Drawing.Color]::White
        $Button.FlatAppearance.BorderColor = [Drawing.ColorTranslator]::FromHtml('#0B6BCB')
    } else {
        $Button.FlatStyle = 'Standard'; $Button.ResetBackColor(); $Button.ResetForeColor(); $Button.UseVisualStyleBackColor = $true
    }
}

function Get-Dpi($Control) { if ($Control.PSObject.Properties['DeviceDpi']) { return [double]$Control.DeviceDpi }; return 96.0 }

function Add-Decision([string]$Action, [string]$IncidentId, [string[]]$Details) {
    $d = New-STRestoreDecision -Action $Action -IncidentId $IncidentId -Details $Details
    $ids = @($IncidentId)
    if ($Action -eq 'restore network' -and $script:State -and $script:State.PSObject.Properties['lockdown'] -and $script:State.lockdown) { $ids += @($script:State.lockdown.incidents) }
    foreach ($id in ($ids | Where-Object { $_ } | Select-Object -Unique)) {
        $err = Add-STReportDecision -IncidentId $id -Decision $d
        if ($err) { Write-STLog WARN "decision not added to report ${id}: $err" }
    }
    if ($Action -ne 'restore network') {          # Invoke-STNetworkRestore records its own decision in state.json
        try { Invoke-STLocked { $s = Read-STJson $paths.State; if ($s) { Add-STRestoreDecision -State $s -Decision $d; Save-STJson -InputObject $s -Path $paths.State -Depth 12 } } } catch { Write-STLog WARN "decision not saved in state.json: $_" }
    }
    Write-STLog ALERT "restore window: $Action by $who$(if ($IncidentId) { " ($IncidentId)" }): $($Details -join '; ')"
    Write-STEventLogEntry -Id 1001 -Type Information -Message "SpyCut Restore: $Action by $who$(if ($IncidentId) { " ($IncidentId)" })`r`n$($Details -join "`r`n")"
}

function Show-ConfirmWord([string]$Warning, [string]$Image) {
    $f = New-Object Windows.Forms.Form
    $f.Text = 'SpyCut: confirm false positive'; $f.StartPosition = 'CenterParent'; $f.FormBorderStyle = 'FixedDialog'
    $f.MinimizeBox = $false; $f.MaximizeBox = $false; $f.ClientSize = New-Object Drawing.Size(560, 310); $f.Font = $form.Font
    if ($form.Icon) { $f.Icon = $form.Icon; $f.ShowIcon = $true }
    $l = New-Object Windows.Forms.Label
    $l.UseMnemonic = $false; $l.Location = New-Object Drawing.Point(12, 12); $l.Size = New-Object Drawing.Size(536, 210)
    $l.Text = "$(ConvertTo-STDisplayText $Image 300)`r`n`r`n$Warning`r`n`r`nType $(Get-STConfirmWord) (capital letters) to whitelist it."
    $l.ForeColor = [Drawing.Color]::DarkRed
    $t = New-Object Windows.Forms.TextBox; $t.Location = New-Object Drawing.Point(12, 232); $t.Width = 200
    $ok = New-Object Windows.Forms.Button; $ok.Text = 'Whitelist'; $ok.Location = New-Object Drawing.Point(372, 270); $ok.DialogResult = 'OK'
    $no = New-Object Windows.Forms.Button; $no.Text = 'Cancel'; $no.Location = New-Object Drawing.Point(462, 270); $no.DialogResult = 'Cancel'
    $f.Controls.AddRange(@($l, $t, $ok, $no)); $f.AcceptButton = $ok; $f.CancelButton = $no
    $r = $f.ShowDialog($form)
    $typed = $t.Text; $f.Dispose()
    if ($r -ne 'OK') { return $false }
    if (-not (Test-STConfirmationWord $typed)) { [void](Show-Box "Not confirmed: you did not type $(Get-STConfirmWord). Nothing was changed." 'SpyCut' 'Warning'); return $false }
    return $true
}

function Set-LearnDaysList([int]$Current) {
    $cmbDays.Items.Clear()
    foreach ($d in @(@(0, 1, 2, 3, 5, 7, 10, 14, 21, 30, 45, 60) + $Current | Sort-Object -Unique)) {
        $i = $cmbDays.Items.Add([pscustomobject]@{ Days = $d; Text = (Format-STLearningDays $d) })
        if ($d -eq $Current) { $cmbDays.SelectedIndex = $i }
    }
}

function On-LearnDaysChosen {
    if (-not $cmbDays.SelectedItem) { return }
    $d = [int]$cmbDays.SelectedItem.Days
    if ($script:Learning -and $d -eq $script:Learning.days) { return }
    Set-STLearningDays $d
    Update-Data
}

function On-ReviewLearned {
    if (-not $script:Learning) { return }
    $learning = $script:Mode -eq 'Learn'
    $lp = Get-STLearningProgress $script:Learning
    $prog = if (-not $learning) { '' } elseif ($lp.Due) { "SpyCut has been learning for $([math]::Floor($lp.Days)) days: time to decide." }
            else { "SpyCut has been learning for $([math]::Floor($lp.Days)) day(s). A program that runs only once a week or month may still be missing: finishing now is possible, but may cause more false alarms later." }
    $ui = New-STReviewDialog -Rows @(Get-STLearningReview $script:Learning) -Learning:$learning -Progress $prog -Font $form.Font -Icon $form.Icon -PrimaryLook ${function:Set-PrimaryLook}
    try { [void]$ui.Form.ShowDialog($form); $res = $ui.Result } finally { $ui.Form.Dispose() }
    if (-not $res.Action) { return }
    $form.UseWaitCursor = $true
    try { $r = Complete-STLearningReview -Trust $res.Trust -Arm:($res.Action -eq 'arm') } finally { $form.UseWaitCursor = $false }
    $lines = @($r.Trusted | ForEach-Object { "trusted: $($_.image) (signed by $(@($_.signers) -join ', ')) for $(@($_.apps) -join ', ')" })
    $lines += @($r.Problems | ForEach-Object { "NOT trusted: $_" })
    $lines += if ($r.Armed) { 'mode: Armed' } else { "mode: $($script:Mode) (unchanged)" }
    Add-Decision 'learning review' $null $lines
    $msg = "$(@($r.Trusted).Count) program(s) trusted."
    if ($r.Problems.Count) { $msg += "`n`nNot trusted:`n  " + (($r.Problems | ForEach-Object { ConvertTo-STDisplayText $_ 400 }) -join "`n  ") }
    $msg += if ($r.Armed) { "`n`nSpyCut is now in Armed mode: any other program that reads your saved passwords is stopped and the network is blocked." }
            elseif ($res.Action -eq 'arm') { "`n`nBecause of that SpyCut did NOT switch to Armed mode. Open the review again, uncheck those programs and switch." }
            elseif ($learning) { "`n`nSpyCut keeps learning. The learning period starts over; length: $(Format-STLearningDays $script:Learning.days)." } else { '' }
    [void](Show-Box $msg 'SpyCut' $(if ($r.Problems.Count) { 'Warning' } else { 'Information' }))
    Update-Data
}

# ------------------------------------------------------------------ actions
function Invoke-RestoreNetwork([string]$IncidentId, [string[]]$Before = @()) {
    $r = Invoke-STNetworkRestore -IncidentId $IncidentId
    Add-Decision 'restore network' $IncidentId (@($Before) + @($r.Done) + @($r.Problems | ForEach-Object { "PROBLEM: $_" }))
    return $r
}

function On-RestoreNetwork {
    $a = Get-Selected
    $ans = Show-Box "Turn the network back on?`n`nQuarantined files stay in quarantine. If this alert was a real attack, change your passwords from another device first (see the report)." 'SpyCut' 'Question' 'YesNo'
    if ($ans -ne 'Yes') { return }
    $form.UseWaitCursor = $true
    try { $r = Invoke-RestoreNetwork -IncidentId $(if ($a) { $a.id } else { $null }) } finally { $form.UseWaitCursor = $false }
    $msg = "Network restore:`n  " + ($r.Done -join "`n  ")
    if ($r.Problems.Count) { $msg += "`n`nProblems:`n  " + ($r.Problems -join "`n  ") + "`n`nIf the network is still off, run`n$emergency" }
    [void](Show-Box $msg 'SpyCut' $(if ($r.Problems.Count) { 'Warning' } else { 'Information' }))
    Update-Data
}

function On-FalsePositive {
    $a = Get-Selected
    if (-not $a -or -not $a.image) { return }
    $q = Get-QuarantineFor $a
    # The facts come from the file itself (in quarantine or in place), never from the report.
    $probe = $a.image
    if ($q -and $q.inQuarantine) { $probe = $q.quarantinePath }
    $missing = -not [IO.File]::Exists($probe)
    $status = 'Error'; $signer = $null; $uw = $true; $sha = ''; $tool = $false
    if (-not $missing) {
        try { $sha = (Get-FileHash -LiteralPath $probe -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }
        $tool = Test-STRunsAnything -Image $a.image -File $probe
        $sig = [SpyCut.Core.Authenticode]::Verify($probe); $status = [string]$sig.Status; $signer = $sig.SignerName
        if (-not ($q -and $q.inQuarantine)) { $uw = [SpyCut.Core.Acl]::IsUserWritable($probe) }      # quarantined files came from a user-writable folder (D24)
    }
    # Trusted for the apps this alert was about; every app only if the alert names none.
    $apps = @($a.appIds)
    $scope = if ($apps.Count) { "the data listed in this alert's app(s) and nothing else: $((@($a.targets) | ForEach-Object { ConvertTo-STDisplayText $_ 120 } | Select-Object -First 5) -join '; ')" } else { 'the data of EVERY protected app' }
    $pol = Get-STFalsePositivePolicy -SigStatus $status -Signer $signer -UserWritable $uw -FileMissing $missing -RunsAnything $tool -Changed ([bool]($a.sha256 -and $sha -ne $a.sha256))
    if (-not $pol.Allowed) {
        [void](Show-Box "This program cannot be whitelisted: $($pol.Reason).`n`nYou can still use 'Restore network'." 'SpyCut' 'Warning')
        return
    }
    if ($pol.NeedsConfirmation) {
        if (-not (Show-ConfirmWord -Warning "$($pol.Warning)`r`n`r`nIt may then read $scope." -Image $a.image)) { return }
    } else {
        $ans = Show-Box "Whitelist this program and restore the network?`n`n$(ConvertTo-STDisplayText $a.image 300)`nSigned by: $(ConvertTo-STDisplayText $signer 120)`n`nSpyCut will then allow this program (from this publisher, at this path) to read $scope." 'SpyCut' 'Question' 'YesNo'
        if ($ans -ne 'Yes') { return }
    }
    $form.UseWaitCursor = $true
    $notes = New-Object Collections.Generic.List[string]
    try {
        if ($q) {
            $qr = Restore-STQuarantinedFile -Record $q.record
            foreach ($s in $qr.Steps) { $notes.Add("quarantine: $s") }
            if (-not $qr.Ok) {
                foreach ($p in $qr.Problems) { $notes.Add("quarantine PROBLEM: $p") }
                Add-Decision 'false positive (failed)' $a.id @($notes)
                [void](Show-Box ("The file could not be restored from quarantine, so nothing was whitelisted:`n  " + ($qr.Problems -join "`n  ")) 'SpyCut' 'Warning')
                return
            }
            foreach ($p in $qr.Problems) { $notes.Add("quarantine PROBLEM: $p") }
        }
        try {
            $w = Add-STFalsePositiveWhitelist -Image $a.image -IncidentId $a.id -Name ([IO.Path]::GetFileName($a.image)) -Confirmed -ExpectedSha256 $sha -Apps $apps
            $notes.Add("whitelisted ($($w.Policy.Method)): $($a.image), signature $($w.Signature), for $(if ($w.Entry.PSObject.Properties['apps']) { @($w.Entry.apps) -join ', ' } else { 'every app' })")
        } catch {
            $why = $_.Exception.Message
            $notes.Add("whitelist FAILED: $why")
            $back = ''
            if ($q) {
                # Not trusted after all: the file must not stay where it can be started again.
                try {
                    $rq = Invoke-STQuarantine -Image $a.image -IncidentId $a.id
                    if ($rq.status -in 'quarantined', 'locked') { Save-STResponseState -IncidentId $a.id -Quarantine @($rq) }
                    $back = "back to quarantine: $($rq.status)$(if ($rq.reason) { " ($($rq.reason))" })"
                } catch { $back = "back to quarantine FAILED: $($_.Exception.Message)" }
                $notes.Add($back)
            }
            Add-Decision 'false positive (failed)' $a.id @($notes)
            [void](Show-Box ("Whitelisting failed: $why" + $(if ($back) { "`n`nThe file goes $back" } else { '' })) 'SpyCut' 'Error')
            return
        }
        # The incident was a false positive: whatever else it quarantined (a parent killed with it) goes back too.
        # Only the alert's own program is whitelisted.
        foreach ($o in @(Get-QuarantineOthersFor $a $q)) {
            $or = Restore-STQuarantinedFile -Record $o.record
            if ($or.Ok) { $notes.Add("quarantine: also restored $($o.originalPath)") } else { foreach ($p in $or.Problems) { $notes.Add("quarantine PROBLEM ($($o.originalPath)): $p") } }
        }
        $st = $null; try { $st = Read-STJson $paths.State } catch { }
        if (Test-STLockdownInPlace $st) {
            $r = Invoke-RestoreNetwork -IncidentId $a.id -Before (@('false positive') + @($notes))
            foreach ($s in $r.Done) { $notes.Add($s) }; foreach ($p in $r.Problems) { $notes.Add("PROBLEM: $p") }
        } else { Add-Decision 'false positive' $a.id @($notes) }
    } finally { $form.UseWaitCursor = $false }
    [void](Show-Box ("Done:`n  " + ($notes -join "`n  ") + "`n`nSpyCut picks up the whitelist within about 10 seconds.") 'SpyCut')
    Update-Data
}

function On-KeepOffline {
    $a = Get-Selected
    Add-Decision 'keep offline' $(if ($a) { $a.id } else { $null }) @('the user chose to keep the network off')
    $form.Close()
}

# ------------------------------------------------------------------ window
$form = New-Object Windows.Forms.Form
$form.AutoScaleDimensions = New-Object Drawing.SizeF(96, 96); $form.AutoScaleMode = 'Dpi'     # sizes below are for 96 DPI
$form.Text = 'SpyCut - Restore'
$form.StartPosition = 'CenterScreen'
$form.ClientSize = New-Object Drawing.Size(980, 680)
$form.MinimumSize = New-Object Drawing.Size(760, 560)
$form.Font = New-Object Drawing.Font('Segoe UI', 9)
$form.TopMost = $true
if ([IO.File]::Exists($paths.Icon)) { try { $form.Icon = New-Object Drawing.Icon($paths.Icon) } catch { Write-STLog WARN "restore window: icon not loaded: $_" } }

$layout = New-Object Windows.Forms.TableLayoutPanel
$layout.Dock = 'Fill'; $layout.Padding = New-Object Windows.Forms.Padding(10); $layout.ColumnCount = 1; $layout.RowCount = 10
foreach ($h in @(@('AutoSize', 0), @('AutoSize', 0), @('AutoSize', 0), @('Percent', 40), @('AutoSize', 0), @('Percent', 25), @('AutoSize', 0), @('Percent', 20), @('AutoSize', 0), @('AutoSize', 0))) {
    [void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]$h[0], [single]$h[1])))
}

# Header: the SpyCut lockup (mark + name), drawn with the same geometry as the icon, sized from the DPI.
$header = New-Object Windows.Forms.Panel
$header.Dock = 'Fill'; $header.Height = 40; $header.Margin = New-Object Windows.Forms.Padding(0, 0, 0, 6)
$header.add_Paint({ param($s, $e)
    if (-not $script:LogoOk) { return }
    try {
        $k = (Get-Dpi $s) / 96.0
        $mark = 28 * $k
        [void](Write-STLogoLockup -Graphics $e.Graphics -MarkPx $mark -X 0 -Y (($s.ClientSize.Height - $mark) / 2))
    } catch { }
})

$lblStatus = New-Object Windows.Forms.Label
$lblStatus.UseMnemonic = $false; $lblStatus.AutoSize = $true; $lblStatus.MaximumSize = New-Object Drawing.Size(950, 0)
$lblStatus.Font = New-Object Drawing.Font('Segoe UI', 10, [Drawing.FontStyle]::Bold); $lblStatus.Margin = New-Object Windows.Forms.Padding(0, 0, 0, 8)

# Learning phase: one line and the way into the review; hidden when there is nothing to say.
$learnRow = New-Object Windows.Forms.FlowLayoutPanel; $learnRow.AutoSize = $true; $learnRow.Dock = 'Fill'; $learnRow.Margin = New-Object Windows.Forms.Padding(0, 0, 0, 8); $learnRow.Visible = $false
$btnReview = New-Object Windows.Forms.Button; $btnReview.Text = 'Review learned programs'; $btnReview.AutoSize = $true
$lblLearn = New-Object Windows.Forms.Label; $lblLearn.UseMnemonic = $false; $lblLearn.AutoSize = $true; $lblLearn.Padding = New-Object Windows.Forms.Padding(0, 6, 0, 0)
$lblDays = New-Object Windows.Forms.Label; $lblDays.Text = 'Learn for:'; $lblDays.AutoSize = $true; $lblDays.Padding = New-Object Windows.Forms.Padding(8, 6, 0, 0)
$cmbDays = New-Object Windows.Forms.ComboBox; $cmbDays.DropDownStyle = 'DropDownList'; $cmbDays.Width = 170; $cmbDays.DisplayMember = 'Text'; $cmbDays.Margin = New-Object Windows.Forms.Padding(3, 4, 3, 3)
$learnRow.Controls.AddRange(@($btnReview, $lblDays, $cmbDays, $lblLearn))
$learnRow.SetFlowBreak($cmbDays, $true)

$lvAlerts = New-Object Windows.Forms.ListView
$lvAlerts.View = 'Details'; $lvAlerts.FullRowSelect = $true; $lvAlerts.MultiSelect = $false; $lvAlerts.HideSelection = $false; $lvAlerts.Dock = 'Fill'
foreach ($c in @(@('Time', 135), @('Severity', 65), @('Mode', 60), @('What happened', 680))) { [void]$lvAlerts.Columns.Add($c[0], $c[1]) }

$row = New-Object Windows.Forms.FlowLayoutPanel; $row.AutoSize = $true; $row.Dock = 'Fill'
$btnOpen = New-Object Windows.Forms.Button; $btnOpen.Text = 'Open report'; $btnOpen.AutoSize = $true
$lblHint = New-Object Windows.Forms.Label; $lblHint.AutoSize = $true; $lblHint.Padding = New-Object Windows.Forms.Padding(0, 6, 0, 0)
$lblHint.Text = 'The report explains what happened and what to do now (change passwords from another device, end your Telegram sessions, ...).'
$row.Controls.AddRange(@($btnOpen, $lblHint))

$txtDetails = New-Object Windows.Forms.TextBox
$txtDetails.Multiline = $true; $txtDetails.ReadOnly = $true; $txtDetails.ScrollBars = 'Vertical'; $txtDetails.Dock = 'Fill'
$txtDetails.Font = New-Object Drawing.Font('Consolas', 9)

$lblQ = New-Object Windows.Forms.Label; $lblQ.AutoSize = $true; $lblQ.Text = 'Quarantine (files SpyCut moved away so nothing can start them again):'
$lblQ.Margin = New-Object Windows.Forms.Padding(0, 8, 0, 2)
$lvQ = New-Object Windows.Forms.ListView
$lvQ.View = 'Details'; $lvQ.FullRowSelect = $true; $lvQ.Dock = 'Fill'
foreach ($c in @(@('Original path', 430), @('SHA-256', 220), @('Signature', 120), @('Status', 160))) { [void]$lvQ.Columns.Add($c[0], $c[1]) }

$chkRead = New-Object Windows.Forms.CheckBox
$chkRead.Text = 'I have read the report'; $chkRead.AutoSize = $true; $chkRead.Margin = New-Object Windows.Forms.Padding(0, 10, 0, 4)

$buttons = New-Object Windows.Forms.FlowLayoutPanel; $buttons.AutoSize = $true; $buttons.Dock = 'Fill'
$btnRestore = New-Object Windows.Forms.Button; $btnRestore.Text = 'Restore network'; $btnRestore.AutoSize = $true
$btnFalse = New-Object Windows.Forms.Button; $btnFalse.Text = 'False positive: restore and whitelist this program'; $btnFalse.AutoSize = $true
$btnKeep = New-Object Windows.Forms.Button; $btnKeep.Text = 'Keep offline'; $btnKeep.AutoSize = $true
$buttons.Controls.AddRange(@($btnRestore, $btnFalse, $btnKeep))

$layout.Controls.Add($header, 0, 0)
$layout.Controls.Add($lblStatus, 0, 1); $layout.Controls.Add($learnRow, 0, 2); $layout.Controls.Add($lvAlerts, 0, 3); $layout.Controls.Add($row, 0, 4)
$layout.Controls.Add($txtDetails, 0, 5); $layout.Controls.Add($lblQ, 0, 6); $layout.Controls.Add($lvQ, 0, 7)
$layout.Controls.Add($chkRead, 0, 8); $layout.Controls.Add($buttons, 0, 9)
$form.Controls.Add($layout)

function Invoke-Safely([scriptblock]$Action) {
    try { & $Action } catch {
        Write-STLog ERROR "restore window: $($_.Exception.Message) $($_.ScriptStackTrace)"
        [void](Show-Box "Something went wrong: $($_.Exception.Message)`n`nIf the network is still off, run`n$emergency" 'SpyCut' 'Error')
    }
}
$lvAlerts.add_SelectedIndexChanged({ Invoke-Safely { Update-Details; Update-Buttons } })
$chkRead.add_CheckedChanged({ Invoke-Safely { Update-Buttons } })
$btnOpen.add_Click({ Invoke-Safely {
    $a = Get-Selected
    if ($a -and $a.txt -and (Test-STPathUnder $a.txt $paths.Reports) -and [IO.File]::Exists($a.txt)) {
        Start-Process -FilePath (Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'notepad.exe') -ArgumentList "`"$($a.txt)`""
    }
} })
$btnRestore.add_Click({ Invoke-Safely { On-RestoreNetwork } })
$btnFalse.add_Click({ Invoke-Safely { On-FalsePositive } })
$cmbDays.add_SelectionChangeCommitted({ Invoke-Safely { On-LearnDaysChosen } })
$btnReview.add_Click({ Invoke-Safely { On-ReviewLearned } })
$btnKeep.add_Click({ Invoke-Safely { On-KeepOffline } })
$form.add_Shown({ Invoke-Safely { Update-Data; $form.TopMost = $false; $form.Activate() } })

try { [Windows.Forms.Application]::EnableVisualStyles(); [void]$form.ShowDialog() }
finally {
    Write-STLog INFO 'restore window closed'
    $form.Dispose()
    if ($single) { if ($owned) { try { $single.ReleaseMutex() } catch { } }; $single.Dispose() }
}
