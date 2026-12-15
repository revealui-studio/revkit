BeforeAll {
    $script:doctor = (Resolve-Path (Join-Path $PSScriptRoot '../../shell/bin/rf-doctor.sh')).Path
    $script:bash = Get-Command bash -ErrorAction SilentlyContinue
    $script:dir = Join-Path ([IO.Path]::GetTempPath()) ('wb-doc-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $script:dir
    $stub = Join-Path $script:dir 'testvault'
    Set-Content -LiteralPath $stub -Value ("#!/bin/sh" + [string][char]10 + "exit 0" + [string][char]10)
    if ($script:bash) { & chmod +x $stub }
}

AfterAll {
    Remove-Item -LiteralPath $script:dir -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'rf-doctor.sh (Linux half of rf-wsl-status)' -Skip:($IsWindows) {
    It 'reports a vault program that is on PATH and answers' {
        $json = & bash -c ('PATH="' + $script:dir + ':$PATH" "$0" --json --vault-command testvault --mount /nonexistent-mount-x' ) $script:doctor | ConvertFrom-Json
        $json.schema | Should -Be 1
        $json.vault.found | Should -BeTrue
        $json.vault.responds | Should -BeTrue
        $json.mounts[0].path | Should -Be '/nonexistent-mount-x'
        $json.mounts[0].mounted | Should -BeFalse
    }

    It 'reports a missing vault program without failing' {
        $json = & bash $script:doctor --json --vault-command no-such-program-xyz | ConvertFrom-Json
        $LASTEXITCODE | Should -Be 0
        $json.vault.found | Should -BeFalse
        $json.vault.responds | Should -BeFalse
        @($json.mounts).Count | Should -Be 0
    }

    It 'sees a real mount point' {
        $json = & bash $script:doctor --json --mount /proc | ConvertFrom-Json
        $json.mounts[0].mounted | Should -BeTrue
    }

    It 'refuses a vault command that is a path or an option' {
        foreach ($bad in '/bin/ls', '-x', 'a b') {
            $null = & bash $script:doctor --json --vault-command $bad 2>&1
            $LASTEXITCODE | Should -Be 2
        }
    }

    It 'refuses a relative mount path and unknown arguments' {
        $null = & bash $script:doctor --json --mount relative/path 2>&1
        $LASTEXITCODE | Should -Be 2
        $null = & bash $script:doctor --bogus 2>&1
        $LASTEXITCODE | Should -Be 2
    }
}
