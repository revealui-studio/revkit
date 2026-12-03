#Requires -Version 7.0
#Requires -PSEdition Core

Describe 'Get-RevkitWslDistro' {
    BeforeAll {
        $moduleRoot = Join-Path $PSScriptRoot '..' '..' 'powershell' 'Modules' 'RevealUI.RevStation'
        $moduleRoot = [IO.Path]::GetFullPath($moduleRoot)
        . (Join-Path $moduleRoot 'Private' 'Get-RevkitWslDistro.ps1')
        $script:Prior = $env:REVEALUI_WSL_DISTRO
        $script:EmptyConfig = Join-Path $TestDrive 'missing-wsl-distro.local'
    }

    AfterAll {
        if ($null -eq $script:Prior) {
            Remove-Item Env:REVEALUI_WSL_DISTRO -ErrorAction SilentlyContinue
        } else {
            $env:REVEALUI_WSL_DISTRO = $script:Prior
        }
    }

    AfterEach {
        Remove-Item Env:REVEALUI_WSL_DISTRO -ErrorAction SilentlyContinue
    }

    It 'returns the env value when it is set and present in the installed list' {
        $env:REVEALUI_WSL_DISTRO = 'Ubuntu-26.04-C'
        $got = Get-RevkitWslDistro -ConfigPath $script:EmptyConfig -AvailableDistributions @('Ubuntu-26.04-C', 'Ubuntu')
        $got | Should -Be 'Ubuntu-26.04-C'
    }

    It 'throws an actionable message when the env and local config are unset' {
        Remove-Item Env:REVEALUI_WSL_DISTRO -ErrorAction SilentlyContinue
        { Get-RevkitWslDistro -ConfigPath $script:EmptyConfig -AvailableDistributions @('Ubuntu-26.04-C') } |
            Should -Throw -ExpectedMessage '*REVEALUI_WSL_DISTRO*'
        { Get-RevkitWslDistro -ConfigPath $script:EmptyConfig -AvailableDistributions @('Ubuntu-26.04-C') } |
            Should -Throw -ExpectedMessage '*wsl-distro.local*'
    }

    It 'throws when the configured name is not in the installed list' {
        $env:REVEALUI_WSL_DISTRO = 'MissingDistro'
        { Get-RevkitWslDistro -ConfigPath $script:EmptyConfig -AvailableDistributions @('Ubuntu-26.04-C') } |
            Should -Throw -ExpectedMessage '*MissingDistro*'
        { Get-RevkitWslDistro -ConfigPath $script:EmptyConfig -AvailableDistributions @('Ubuntu-26.04-C') } |
            Should -Throw -ExpectedMessage '*REVEALUI_WSL_DISTRO*'
    }

    It 'reads a gitignored local config file when the env is unset' {
        $cfg = Join-Path $TestDrive 'wsl-distro.local'
        Set-Content -LiteralPath $cfg -Value "# comment`nUbuntu-26.04-C`n" -Encoding utf8
        Remove-Item Env:REVEALUI_WSL_DISTRO -ErrorAction SilentlyContinue
        Get-RevkitWslDistro -ConfigPath $cfg -AvailableDistributions @('Ubuntu-26.04-C') |
            Should -Be 'Ubuntu-26.04-C'
    }

    It 'strips NULs from UTF-16 style wsl --list output' {
        $utf16ish = "U$([char]0)b$([char]0)u$([char]0)n$([char]0)t$([char]0)u$([char]0)-$([char]0)2$([char]0)6$([char]0).$([char]0)0$([char]0)4$([char]0)-$([char]0)C$([char]0)"
        Get-RevkitWslDistributionNames -RawOutput @($utf16ish) | Should -Be 'Ubuntu-26.04-C'
    }
}
