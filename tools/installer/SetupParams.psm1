#Requires -Version 5.1
<#
    SpyCut setup window - turns the choices of the window (settings.json) into install.ps1 parameters.
    Only known names with checked values get through; the result is splatted, never put into a command line.
#>
Set-StrictMode -Version 2.0

function ConvertTo-SetupParameters {
    <# Settings that are absent are not passed: a reinstall then keeps what is there. Throws on anything unexpected. #>
    param([Parameter(Mandatory)]$Settings)
    $p = @{ NonInteractive = $true; SecurityLogSizeMB = -1 }
    foreach ($x in $Settings.PSObject.Properties) {
        $v = $x.Value
        switch -CaseSensitive ($x.Name) {
            'mode' { if ($v -cnotin 'Learn', 'Armed', 'Test') { throw "unknown mode '$v'" }; $p.Mode = [string]$v }
            'learnDays' { if ($v -isnot [int] -or $v -lt 0 -or $v -gt 60) { throw "learnDays must be 0 to 60, not '$v'" }; $p.LearnDays = $v }
            'acceptReaders' { foreach ($r in @($v)) { if ($r -isnot [string] -or $r -notmatch '^[A-Za-z0-9_.-]{1,64}$') { throw "bad reader id '$r'" } }; if (@($v).Count) { $p.AcceptReaders = [string[]]@($v) } }
            'raiseSecurityLog' { if ($v -isnot [bool]) { throw 'raiseSecurityLog must be true or false' }; if ($v) { $p.SecurityLogSizeMB = 256 } }
            'keepRdpFromLan' { if ($v -isnot [bool]) { throw 'keepRdpFromLan must be true or false' }; $p.KeepRdpFromLan = $v }
            'quarantine' { if ($v -isnot [bool]) { throw 'quarantine must be true or false' }; $p.NoQuarantine = -not $v }
            'randomShortcut' { if ($v -isnot [bool]) { throw 'randomShortcut must be true or false' }; if ($v) { $p.RandomRestoreShortcut = $true } }
            default { throw "unknown setting '$($x.Name)'" }
        }
    }
    if ($p.ContainsKey('LearnDays') -and $p.ContainsKey('Mode') -and $p.Mode -ne 'Learn') { throw 'learnDays needs mode Learn' }
    return $p
}

Export-ModuleMember -Function ConvertTo-SetupParameters
