BeforeAll {
    . (Join-Path $PSScriptRoot 'WorkbenchTestHelpers.ps1')
    $script:installer = (Resolve-Path (Join-Path $PSScriptRoot '../../powershell/Install-Workbench.ps1')).Path
    $script:version = (Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot '../../powershell/Modules/RevealUI.Workbench/RevealUI.Workbench.psd1')).ModuleVersion
}

Describe 'Install-Workbench.ps1' {
    BeforeEach {
        $script:root = New-WbTestDir
        $script:mods = Join-Path $script:root 'Modules'
        $script:bak = Join-Path $script:root 'backups'
        $script:conf = Join-Path $script:root 'cfg/workbench.json'
        $null = New-Item -ItemType Directory -Path (Join-Path $script:mods 'RevealUI.RevStation')
        Set-Content -LiteralPath (Join-Path $script:mods 'RevealUI.RevStation/old.psm1') -Value 'old'
    }
    AfterEach {
        Remove-Item -LiteralPath $script:root -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'installs a versioned copy, backs up the old module and leaves the config alone' {
        $r = & $script:installer -ModulesPath $script:mods -BackupPath $script:bak -ConfigPath $script:conf 6>$null 3>$null
        $r.Installed | Should -BeTrue
        Test-Path (Join-Path $script:mods "RevealUI.Workbench/$($script:version)/RevealUI.Workbench.psd1") | Should -BeTrue
        Test-Path (Join-Path $script:mods "RevealUI.Workbench/$($script:version)/Public/Get-RfSecret.ps1") | Should -BeTrue
        Test-Path (Join-Path $script:mods 'RevealUI.RevStation') | Should -BeFalse
        $moved = @(Get-ChildItem -LiteralPath $script:bak -Directory)
        $moved.Count | Should -Be 1
        $moved[0].Name | Should -BeLike 'RevealUI.RevStation-*'
        Test-Path (Join-Path $moved[0].FullName 'old.psm1') | Should -BeTrue
        Test-Path $script:conf | Should -BeFalse
    }

    It 'does not copy local config files into the install' {
        $src = Join-Path $PSScriptRoot '../../powershell/Modules/RevealUI.Workbench/workbench.local.json'
        Set-Content -LiteralPath $src -Value '{}'
        try {
            $null = & $script:installer -ModulesPath $script:mods -BackupPath $script:bak -ConfigPath $script:conf 6>$null 3>$null
            Test-Path (Join-Path $script:mods "RevealUI.Workbench/$($script:version)/workbench.local.json") | Should -BeFalse
            Test-Path (Join-Path $script:mods "RevealUI.Workbench/$($script:version)/workbench.example.json") | Should -BeTrue
        } finally { Remove-Item -LiteralPath $src -Force -ErrorAction SilentlyContinue }
    }

    It 'changes nothing under -WhatIf' {
        $null = & $script:installer -ModulesPath $script:mods -BackupPath $script:bak -ConfigPath $script:conf -InitConfig -WhatIf 6>$null 3>$null
        Test-Path (Join-Path $script:mods 'RevealUI.RevStation/old.psm1') | Should -BeTrue
        Test-Path (Join-Path $script:mods 'RevealUI.Workbench') | Should -BeFalse
        Test-Path $script:bak | Should -BeFalse
        Test-Path $script:conf | Should -BeFalse
    }

    It 'refuses to replace the same version without -Force, and does not move the old module first' {
        $null = & $script:installer -ModulesPath $script:mods -BackupPath $script:bak -ConfigPath $script:conf 6>$null 3>$null
        $null = New-Item -ItemType Directory -Path (Join-Path $script:mods 'RevealUI.RevStation')
        { & $script:installer -ModulesPath $script:mods -BackupPath $script:bak -ConfigPath $script:conf 6>$null 3>$null } | Should -Throw '*already installed*'
        Test-Path (Join-Path $script:mods 'RevealUI.RevStation') | Should -BeTrue
        $r = & $script:installer -ModulesPath $script:mods -BackupPath $script:bak -ConfigPath $script:conf -Force 6>$null 3>$null
        $r.Installed | Should -BeTrue
    }

    It 'creates the config from the example only with -InitConfig and never overwrites one' {
        $null = & $script:installer -ModulesPath $script:mods -BackupPath $script:bak -ConfigPath $script:conf -InitConfig 6>$null 3>$null
        Test-Path $script:conf | Should -BeTrue
        Set-Content -LiteralPath $script:conf -Value 'my local values'
        $null = & $script:installer -ModulesPath $script:mods -BackupPath $script:bak -ConfigPath $script:conf -InitConfig -Force 6>$null 3>$null
        (Get-Content -LiteralPath $script:conf -Raw).Trim() | Should -Be 'my local values'
    }

    It 'prints the profile lines to add and does not edit a profile' {
        $out = & $script:installer -ModulesPath $script:mods -BackupPath $script:bak -ConfigPath $script:conf 6>&1 3>$null | ForEach-Object { [string]$_ }
        ($out -join ' ') | Should -BeLike '*Import-Module RevealUI.Workbench -RequiredVersion*'
        ($out -join ' ') | Should -BeLike '*Show-RfBanner*'
    }
}
