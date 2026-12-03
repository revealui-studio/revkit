#Requires -Version 7.0
#Requires -PSEdition Core

Describe 'Get-RevkitWslDistro' {
    BeforeAll {
        $moduleRoot = Join-Path $PSScriptRoot '..' '..' 'powershell' 'Modules' 'RevealUI.RevStation'
        $moduleRoot = [IO.Path]::GetFullPath($moduleRoot)
        . (Join-Path $moduleRoot 'Private' 'Get-RevkitWslDistro.ps1')
        $script:Prior = $env:REVEALUI_WSL_DISTRO
    }

    AfterAll {
        if ($null -eq $script:Prior) {
            Remove-Item Env:REVEALUI_WSL_DISTRO -ErrorAction SilentlyContinue
        } else {
            $env:REVEALUI_WSL_DISTRO = $script:Prior
        }
    }

    It 'defaults to Ubuntu-26.04-C when the override is unset' {
        Remove-Item Env:REVEALUI_WSL_DISTRO -ErrorAction SilentlyContinue
        Get-RevkitWslDistro | Should -Be 'Ubuntu-26.04-C'
    }

    It 'uses REVEALUI_WSL_DISTRO when set' {
        $env:REVEALUI_WSL_DISTRO = 'Ubuntu-26.04'
        Get-RevkitWslDistro | Should -Be 'Ubuntu-26.04'
    }
}
