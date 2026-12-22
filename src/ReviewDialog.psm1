#Requires -Version 5.1
<#
    SpyCut - "Review learned programs", a page of the Restore window (D56, D58). Only the page: it shows the rows
    of Get-STLearningReview and returns what the user chose; Complete-STLearningReview acts on it.
    Program names, paths and publishers are untrusted text: shown, never interpreted.
#>
Set-StrictMode -Version 2.0
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
Import-Module (Join-Path $PSScriptRoot 'Common.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Restore.psm1') -DisableNameChecking      # ConvertTo-STDisplayText

class STReviewRow {          # what one line of the list is bound to; all text already made safe to show
    [int]$Index; [bool]$Checked; [bool]$Exists; [string]$Title; [string]$SignedBy; [string]$Reads; [string]$Times; [string]$Warning
}

function New-STReviewDialog {
    <#
        Builds the page. Returns { Page; List; Details; Read; Arm; Keep; Cancel; Result }.
        Result.Action: '' (decide later) | 'arm' | 'keep'; Result.Trust: the ticked images.
        -Learning: the PC is in learning mode (offers the switch to Armed). -Confirm: asks a yes/no question about
        programs the review would leave out: { param($Text, $Rows) }. -Done: called with the page when the user is finished.
    #>
    param([object[]]$Rows = @(), [switch]$Learning, [string]$Progress = '', [scriptblock]$Confirm, [scriptblock]$Done)
    $page = [Windows.Markup.XamlReader]::Parse([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Review.xaml')))
    $ui = [pscustomobject]@{ Page = $page; List = $page.FindName('List'); Details = $page.FindName('Details'); Read = $page.FindName('Read'); Arm = $page.FindName('Arm'); Keep = $page.FindName('Keep')
                             Cancel = $page.FindName('Cancel'); Rows = @($Rows); Confirm = $Confirm; Done = $Done; Result = [pscustomobject]@{ Action = ''; Trust = @() } }
    $page.FindName('Progress').Text = $Progress
    $page.FindName('Progress').Visibility = if ($Progress) { 'Visible' } else { 'Collapsed' }
    $page.FindName('Intro').Text = if (@($Rows).Count) {
        'These signed programs read your saved passwords or session data while SpyCut was learning. Tick only the ones you know and still use. ' +
        'A ticked program may read the data listed with it and nothing else. Every other program is stopped once full protection (Armed) is on.'
    } else { 'No unknown signed program read your saved passwords or session data while SpyCut was learning. There is nothing to decide.' }
    if (-not @($Rows).Count) { $page.FindName('DetailsBox').Visibility = 'Collapsed' }

    $items = New-Object Collections.Generic.List[object]
    for ($i = 0; $i -lt $ui.Rows.Count; $i++) {
        $r = $ui.Rows[$i]
        $leaf = @(([string]$r.Image) -split '\\')[-1]          # not Path.GetFileName: it throws on odd characters
        $v = New-Object STReviewRow
        $v.Index = $i; $v.Exists = [bool]$r.Exists; $v.Checked = [bool]$r.Checked -and $v.Exists
        $v.Title = ConvertTo-STDisplayText $(if ($r.Name -and $r.Name -ne $leaf) { "$($r.Name) ($leaf)" } else { $leaf }) 160
        $v.SignedBy = "Signed by $(ConvertTo-STDisplayText $r.Signer 120)"
        $v.Reads = "Reads $(ConvertTo-STDisplayText $r.AppText 300)"
        $v.Times = "$($r.Count)x"
        $v.Warning = if (-not $r.Exists) { 'The file is gone: nothing to trust' } elseif ($r.Windows) { 'Part of Windows: works for whoever uses it' } elseif ($r.UserWritable) { 'In a folder any program can write to' } else { '' }
        $items.Add($v)
    }
    $ui.List.ItemsSource = $items
    $ui.Details.Text = 'Select a program to see where it lives and what it read.'
    if (-not $Learning) { $ui.Arm.Visibility = 'Collapsed'; $ui.Keep.Content = 'Trust ticked programs' }
    elseif (@($Rows).Count) { $ui.Keep.Content = 'Trust ticked, keep learning' }
    else { $ui.Keep.Content = 'Keep learning'; $ui.Arm.Content = 'Switch to full protection' }

    foreach ($c in $ui.List, $ui.Read, $ui.Arm, $ui.Keep, $ui.Cancel) { $c.Tag = $ui }          # event handlers find their data here
    $ui.List.add_SelectionChanged({ param($s, $e) if ($s.SelectedItem) { $s.Tag.Details.Text = Format-STReviewDetails $s.Tag.Rows[$s.SelectedItem.Index]; $s.Tag.Details.ScrollToHome() } })
    # The boxes are not tab stops of their own: Space ticks the selected line.
    $ui.List.add_PreviewKeyDown({ param($s, $e) if ($e.Key -eq 'Space' -and $s.SelectedItem) { Set-STReviewTick $s.Tag $s.SelectedItem.Index (-not $s.SelectedItem.Checked); $e.Handled = $true } })
    $ui.Read.add_Checked({ param($s, $e) Update-STReviewButtons $s.Tag }); $ui.Read.add_Unchecked({ param($s, $e) Update-STReviewButtons $s.Tag })
    $ui.Arm.add_Click({ param($s, $e) Submit-STReview $s.Tag 'arm' })
    $ui.Keep.add_Click({ param($s, $e) Submit-STReview $s.Tag 'keep' })
    $ui.Cancel.add_Click({ param($s, $e) Close-STReview $s.Tag })
    Update-STReviewButtons $ui
    return $ui
}

function Set-STReviewTick {
    <# Ticks or unticks a line; a program whose file is gone cannot be ticked. #>
    param([Parameter(Mandatory)]$Ui, [int]$Index, [bool]$Value)
    $v = $Ui.List.ItemsSource[$Index]
    # Through the property descriptor, so that the box on the screen follows.
    [ComponentModel.TypeDescriptor]::GetProperties($v)['Checked'].SetValue($v, ($Value -and $v.Exists))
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
    $Ui.Arm.IsEnabled = [bool]$Ui.Read.IsChecked; $Ui.Keep.IsEnabled = [bool]$Ui.Read.IsChecked
}

function Submit-STReview {
    <# Collects the ticked rows; asks once more about those only a signature speaks for. #>
    param([Parameter(Mandatory)]$Ui, [Parameter(Mandatory)][ValidateSet('arm', 'keep')][string]$Action)
    if (-not $Ui.Read.IsChecked) { return }
    $picked = @($Ui.List.ItemsSource | Where-Object { $_.Checked } | ForEach-Object { $Ui.Rows[$_.Index] } | Where-Object { $_.Exists })
    $risky = @($picked | Where-Object { $_.UserWritable -or $_.Windows })
    if ($risky.Count) {
        $q = "You are about to trust $($risky.Count) program(s) that SpyCut would leave out. Trust them anyway?"
        if (-not $Ui.Confirm -or -not (& $Ui.Confirm $q $risky)) { return }
    }
    $Ui.Result.Action = $Action; $Ui.Result.Trust = @($picked | ForEach-Object { [string]$_.Image })
    if ($Ui.Done) { & $Ui.Done $Ui }
}

function Close-STReview {
    <# "Decide later": nothing is changed. #>
    param([Parameter(Mandatory)]$Ui)
    $Ui.Result.Action = ''; $Ui.Result.Trust = @()
    if ($Ui.Done) { & $Ui.Done $Ui }
}

Export-ModuleMember -Function New-STReviewDialog, Set-STReviewTick, Format-STReviewDetails, Submit-STReview, Close-STReview, Update-STReviewButtons
