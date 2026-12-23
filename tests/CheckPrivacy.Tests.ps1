# Pester 3/4 syntax. Runs tools\check-privacy.ps1 against a throw-away git repository
# in $TestDrive with synthetic content only.

$script:Checker = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\check-privacy.ps1'

function Invoke-Checker([string]$Repo, [string[]]$Arguments) {
    Push-Location $Repo
    try {
        $out = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $script:Checker @Arguments 2>&1 | Out-String
        return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $out }
    } finally { Pop-Location }
}

function Invoke-Git([string]$Repo) {
    Push-Location $Repo
    try { & git -c user.name=test -c user.email=test@example.com @args 2>&1 | Out-Null }
    finally { Pop-Location }
}

Describe 'check-privacy -Staged' {
    $repo = Join-Path $TestDrive 'repo'
    New-Item -ItemType Directory -Path $repo | Out-Null
    Invoke-Git $repo init -q
    Set-Content -LiteralPath (Join-Path $repo 'a.txt') -Value 'placeholder content' -Encoding UTF8
    Set-Content -LiteralPath (Join-Path $repo 'b.txt') -Value 'more placeholder content' -Encoding UTF8
    Invoke-Git $repo add a.txt b.txt
    Invoke-Git $repo commit -q -m init

    It 'passes when nothing is staged' {
        $r = Invoke-Checker $repo @('-Staged', '-NoMachineValues')
        $r.ExitCode | Should Be 0
        $r.Output | Should Match 'OK \(Staged, 0 file'
    }

    It 'passes when only a deletion is staged' {
        Invoke-Git $repo rm -q b.txt
        $r = Invoke-Checker $repo @('-Staged', '-NoMachineValues')
        $r.ExitCode | Should Be 0
        $r.Output | Should Match 'OK \(Staged, 0 file'
    }

    It 'passes for a staged empty file' {
        New-Item -ItemType File -Path (Join-Path $repo 'empty.txt') | Out-Null
        Invoke-Git $repo add empty.txt
        $r = Invoke-Checker $repo @('-Staged', '-NoMachineValues')
        $r.ExitCode | Should Be 0
    }

    It 'blocks a staged real-looking user path' {
        # synthetic leak, split so this source file itself stays clean
        $leak = 'log at C:\Users\' + 'mallory\AppData'
        Set-Content -LiteralPath (Join-Path $repo 'leak.txt') -Value $leak -Encoding UTF8
        Invoke-Git $repo add leak.txt
        $r = Invoke-Checker $repo @('-Staged', '-NoMachineValues')
        $r.ExitCode | Should Be 1
        $r.Output | Should Match 'real user path'
    }
}

Describe 'check-privacy -Path' {
    $repo = Join-Path $TestDrive 'repo2'
    New-Item -ItemType Directory -Path $repo | Out-Null
    Invoke-Git $repo init -q
    # Everything is put together here, so that this source file itself stays clean.
    $shared = '100.' + '101.102.103'; $ula = 'fd12:' + '3456::9'; $link = 'fe80:' + ':1a2b:3c4d'; $entra = 'S-1-12-1-' + '1234567890-1234567891-1234567892-1234567893'
    $cases = @(
        @{ Kind = 'private IPv4'; Text = "sent to $shared" }, @{ Kind = 'private IPv6'; Text = "at [$ula]:443" }, @{ Kind = 'private IPv6'; Text = "$link%7" }, @{ Kind = 'Entra ID SID'; Text = "user $entra" })
    It 'finds <Kind> in <Text>' -TestCases $cases {
        param($Kind, $Text)
        $f = 'x.txt'; [IO.File]::WriteAllText((Join-Path $repo $f), $Text)
        $r = Invoke-Checker $repo @('-Path', $f, '-NoMachineValues'); $r.ExitCode | Should Be 1; $r.Output | Should Match $Kind
        [IO.File]::WriteAllText((Join-Path $repo $f), "$Text   # privacy-ok"); (Invoke-Checker $repo @('-Path', $f, '-NoMachineValues')).ExitCode | Should Be 0
    }
    It 'lets ranges, public addresses and code through' {
        $f = 'y.txt'; [IO.File]::WriteAllText((Join-Path $repo $f), "fe80::/10,fc00::/7`r`n100.200.1.2 and 203.0.113.5`r`nfd: 12, feed::Name")
        $r = Invoke-Checker $repo @('-Path', $f, '-NoMachineValues'); $r.Output | Should Match 'OK'; $r.ExitCode | Should Be 0
    }
    It 'reads both kinds of UTF-16' {
        foreach ($enc in [Text.Encoding]::Unicode, [Text.Encoding]::BigEndianUnicode) {
            $f = 'u.txt'; [IO.File]::WriteAllText((Join-Path $repo $f), "sent to $shared", $enc)
            (Invoke-Checker $repo @('-Path', $f, '-NoMachineValues')).ExitCode | Should Be 1
        }
    }
    It 'never lets a value of this PC through, marker or not' {
        $f = 'z.txt'; [IO.File]::WriteAllText((Join-Path $repo $f), 'on SYNTHETIC-PC-77   # privacy-ok')
        $old = $env:COMPUTERNAME; $env:COMPUTERNAME = 'SYNTHETIC-PC-77'
        try { $r = Invoke-Checker $repo @('-Path', $f) } finally { $env:COMPUTERNAME = $old }
        $r.ExitCode | Should Be 1; $r.Output | Should Match 'computer name'
    }
}
