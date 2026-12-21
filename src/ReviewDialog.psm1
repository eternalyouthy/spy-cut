#Requires -Version 5.1
<#
    SpyCut - the "Review learned programs" dialog of the Restore window (D56). Only the window: it shows the rows
    of Get-STLearningReview and returns what the user chose; Complete-STLearningReview acts on it.
    Program names, paths and publishers are untrusted text: shown, never interpreted.
#>
Set-StrictMode -Version 2.0
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Restore.psm1') -DisableNameChecking      # ConvertTo-STDisplayText

function New-STReviewDialog {
    <#
        Builds the dialog (does not show it). Returns { Form; List; Details; Read; Arm; Keep; Cancel; Result }.
        Result.Action after ShowDialog: '' (cancelled) | 'arm' | 'keep'; Result.Trust: the checked images.
        -Learning: the PC is in learning mode (offers the switch to Armed). -Confirm: asks a yes/no question, for tests.
    #>
    param([object[]]$Rows = @(), [switch]$Learning, [string]$Progress = '', [Drawing.Font]$Font, [Drawing.Icon]$Icon, [scriptblock]$PrimaryLook, [scriptblock]$Confirm)
    $ui = [pscustomobject]@{ Form = $null; List = $null; Details = $null; Read = $null; Arm = $null; Keep = $null; Cancel = $null; Rows = @($Rows); Look = $PrimaryLook; Confirm = $Confirm
                             Result = [pscustomobject]@{ Action = ''; Trust = @() } }
    if (-not $ui.Confirm) { $ui.Confirm = { param($t) [Windows.Forms.MessageBox]::Show($t, 'SpyCut', 'YesNo', 'Warning', 'Button2') -eq 'Yes' } }

    $f = New-Object Windows.Forms.Form
    $f.AutoScaleDimensions = New-Object Drawing.SizeF(96, 96); $f.AutoScaleMode = 'Dpi'
    $f.Text = 'SpyCut - Review learned programs'; $f.StartPosition = 'CenterParent'; $f.MinimizeBox = $false
    $f.ClientSize = New-Object Drawing.Size(940, 560); $f.MinimumSize = New-Object Drawing.Size(740, 460)
    $f.Font = if ($Font) { $Font } else { New-Object Drawing.Font('Segoe UI', 9) }
    if ($Icon) { $f.Icon = $Icon } else { $f.ShowIcon = $false }

    $t = New-Object Windows.Forms.TableLayoutPanel
    $t.Dock = 'Fill'; $t.Padding = New-Object Windows.Forms.Padding(12); $t.ColumnCount = 1; $t.RowCount = 5
    foreach ($h in @(@('AutoSize', 0), @('Percent', 100), @('Absolute', 112), @('AutoSize', 0), @('AutoSize', 0))) { [void]$t.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]$h[0], [single]$h[1]))) }

    $intro = New-Object Windows.Forms.Label
    $intro.UseMnemonic = $false; $intro.AutoSize = $true; $intro.MaximumSize = New-Object Drawing.Size(910, 0); $intro.Margin = New-Object Windows.Forms.Padding(0, 0, 0, 10)
    $intro.Text = $(if ($Progress) { "$Progress`r`n`r`n" } else { '' }) + $(if (@($Rows).Count) {
        "These signed programs read your saved passwords or session data while SpyCut was learning. Check only the ones you know and still use. " +
        "A checked program may read the data listed in its row and nothing else. Every other program will be stopped in Armed mode."
    } else { 'No unknown signed program read your saved passwords or session data while SpyCut was learning. There is nothing to decide.' })

    $lv = New-Object Windows.Forms.ListView
    $lv.View = 'Details'; $lv.CheckBoxes = $true; $lv.FullRowSelect = $true; $lv.MultiSelect = $false; $lv.HideSelection = $false; $lv.Dock = 'Fill'; $lv.ShowItemToolTips = $true
    foreach ($c in @(@('Program', 210), @('Signed by', 190), @('Reads', 290), @('Folder', 140), @('Times', 60))) { [void]$lv.Columns.Add($c[0], $c[1]) }
    for ($i = 0; $i -lt $ui.Rows.Count; $i++) {
        $r = $ui.Rows[$i]
        $leaf = @(([string]$r.Image) -split '\\')[-1]          # not Path.GetFileName: it throws on odd characters
        $it = New-Object Windows.Forms.ListViewItem (ConvertTo-STDisplayText $(if ($r.Name -and $r.Name -ne $leaf) { "$($r.Name) ($leaf)" } else { $leaf }) 160)
        [void]$it.SubItems.Add((ConvertTo-STDisplayText $r.Signer 120))
        [void]$it.SubItems.Add((ConvertTo-STDisplayText $r.AppText 300))
        [void]$it.SubItems.Add($(if (-not $r.Exists) { 'file is gone' } elseif ($r.Windows) { 'part of Windows' } elseif ($r.UserWritable) { 'any program can write' } else { 'administrators only' }))
        [void]$it.SubItems.Add([string]$r.Count)
        $it.Tag = $i; $it.Checked = [bool]$r.Checked
        if (-not $r.Exists) { $it.ForeColor = [Drawing.SystemColors]::GrayText } elseif ($r.Windows -or $r.UserWritable) { $it.ForeColor = [Drawing.ColorTranslator]::FromHtml('#8A4B00') }
        [void]$lv.Items.Add($it)
    }

    $tx = New-Object Windows.Forms.TextBox
    $tx.Multiline = $true; $tx.ReadOnly = $true; $tx.ScrollBars = 'Vertical'; $tx.Dock = 'Fill'; $tx.Font = New-Object Drawing.Font('Consolas', 9); $tx.Margin = New-Object Windows.Forms.Padding(3, 6, 3, 3)
    $tx.Text = 'Select a program to see where it lives and what it read.'

    $chk = New-Object Windows.Forms.CheckBox
    $chk.Text = 'I have read the list'; $chk.AutoSize = $true; $chk.Margin = New-Object Windows.Forms.Padding(3, 8, 0, 4)

    $row = New-Object Windows.Forms.FlowLayoutPanel; $row.AutoSize = $true; $row.Dock = 'Fill'
    $arm = New-Object Windows.Forms.Button; $arm.AutoSize = $true; $arm.Text = 'Trust checked programs and switch to Armed'
    $keep = New-Object Windows.Forms.Button; $keep.AutoSize = $true; $keep.Text = $(if ($Learning) { 'Trust checked programs and keep learning' } else { 'Trust checked programs' })
    $no = New-Object Windows.Forms.Button; $no.AutoSize = $true; $no.Text = 'Decide later'; $no.DialogResult = 'Cancel'
    $row.Controls.AddRange($(if ($Learning) { @($arm, $keep, $no) } else { @($keep, $no) }))

    $t.Controls.Add($intro, 0, 0); $t.Controls.Add($lv, 0, 1); $t.Controls.Add($tx, 0, 2); $t.Controls.Add($chk, 0, 3); $t.Controls.Add($row, 0, 4)
    $f.Controls.Add($t); $f.CancelButton = $no
    $ui.Form = $f; $ui.List = $lv; $ui.Details = $tx; $ui.Read = $chk; $ui.Arm = $arm; $ui.Keep = $keep; $ui.Cancel = $no
    $f.Tag = $ui          # event handlers find their data here

    $lv.add_ItemCheck({ param($s, $e) $u = $s.FindForm(); if ($u -and -not $u.Tag.Rows[[int]$s.Items[$e.Index].Tag].Exists) { $e.NewValue = 'Unchecked' } })
    $lv.add_SelectedIndexChanged({ param($s, $e)
        $u = $s.FindForm().Tag; if ($s.SelectedItems.Count -eq 0) { return }
        $u.Details.Text = Format-STReviewDetails $u.Rows[[int]$s.SelectedItems[0].Tag]
    })
    $chk.add_CheckedChanged({ param($s, $e) Update-STReviewButtons $s.FindForm().Tag })
    $arm.add_Click({ param($s, $e) Submit-STReview $s.FindForm().Tag 'arm' })
    $keep.add_Click({ param($s, $e) Submit-STReview $s.FindForm().Tag 'keep' })
    Update-STReviewButtons $ui
    return $ui
}

function Format-STReviewDetails {
    param([Parameter(Mandatory)]$Row)
    $loc = { param($u) try { ([datetime]::Parse([string]$u, $null, 'RoundtripKind')).ToLocalTime().ToString('yyyy-MM-dd HH:mm') } catch { '-' } }
    $lines = @((ConvertTo-STDisplayText $Row.Note 300), '', "File:       $(ConvertTo-STDisplayText $Row.Image 400)", "Signed by:  $(ConvertTo-STDisplayText $Row.Signer 200)")
    foreach ($a in @($Row.Apps)) { $lines += "Read:       $(ConvertTo-STDisplayText "$($a.name): $(@($a.items) -join ', ')  ($($a.count)x)" 400)" }
    $lines += "Seen:       $($Row.Count)x, first $(& $loc $Row.FirstUtc), last $(& $loc $Row.LastUtc)"
    if ($Row.Parent) { $lines += "Started by: $(ConvertTo-STDisplayText $Row.Parent 400)" }
    return $lines -join "`r`n"
}

function Update-STReviewButtons {
    param([Parameter(Mandatory)]$Ui)
    $Ui.Arm.Enabled = $Ui.Read.Checked; $Ui.Keep.Enabled = $Ui.Read.Checked
    if ($Ui.Look) { & $Ui.Look $Ui.Arm }
}

function Submit-STReview {
    <# Collects the checked rows; asks once more about those only a signature speaks for. #>
    param([Parameter(Mandatory)]$Ui, [Parameter(Mandatory)][string]$Action)
    if (-not $Ui.Read.Checked) { return }
    $picked = @($Ui.List.Items | Where-Object { $_.Checked } | ForEach-Object { $Ui.Rows[[int]$_.Tag] } | Where-Object { $_.Exists })
    $risky = @($picked | Where-Object { $_.UserWritable -or $_.Windows })
    if ($risky.Count) {
        $q = "You are about to trust $($risky.Count) program(s) that SpyCut would leave out:`n`n" + ((@($risky | Select-Object -First 8) | ForEach-Object { "$(ConvertTo-STDisplayText $_.Image 200)`n   $(ConvertTo-STDisplayText $_.Note 300)" }) -join "`n") +
             $(if ($risky.Count -gt 8) { "`n... and $($risky.Count - 8) more" }) + "`n`nTrust them anyway?"
        if (-not (& $Ui.Confirm $q)) { return }
    }
    $Ui.Result.Action = $Action; $Ui.Result.Trust = @($picked | ForEach-Object { [string]$_.Image })
    $Ui.Form.DialogResult = 'OK'; $Ui.Form.Close()
}

Export-ModuleMember -Function New-STReviewDialog, Format-STReviewDetails, Submit-STReview
