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
