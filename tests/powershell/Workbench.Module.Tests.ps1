BeforeAll {
    . (Join-Path $PSScriptRoot 'WorkbenchTestHelpers.ps1')
    $script:dir = New-WbTestDir
    $script:cfg = New-WbTestConfig -Dir $script:dir
    $script:prevCfg = $env:REVEALUI_WORKBENCH_CONFIG
    $env:REVEALUI_WORKBENCH_CONFIG = $script:cfg
    Import-WbModule
}

AfterAll {
    $env:REVEALUI_WORKBENCH_CONFIG = $script:prevCfg
    Remove-Module RevealUI.Workbench -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $script:dir -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'RevealUI.Workbench manifest and exports' {
    It 'has a valid manifest' {
        $path = Join-Path $PSScriptRoot '../../powershell/Modules/RevealUI.Workbench/RevealUI.Workbench.psd1'
        { Test-ModuleManifest -Path $path -ErrorAction Stop } | Should -Not -Throw
    }

    It 'exports exactly the nine functions' {
        $names = @((Get-Module RevealUI.Workbench).ExportedFunctions.Keys | Sort-Object)
        $names | Should -Be @('Dismount-RfDrive', 'Get-RfDrive', 'Get-RfSecret', 'Get-RfWslStatus', 'Mount-RfDrive', 'Restart-RfWsl', 'Show-RfBanner', 'Show-RfHelp', 'Start-RfWsl')
    }

    It 'exports the rf- object-verb aliases and no legacy alias by default' {
        $names = @((Get-Module RevealUI.Workbench).ExportedAliases.Keys | Sort-Object)
        $names | Should -Be @('rf-drive-eject', 'rf-drive-list', 'rf-drive-mount', 'rf-help', 'rf-secret-get', 'rf-wsl-restart', 'rf-wsl-start', 'rf-wsl-status')
    }

    It 'points every alias at a function that exists' {
        foreach ($a in (Get-Module RevealUI.Workbench).ExportedAliases.Values) {
            Get-Command -Name $a.Definition -Module RevealUI.Workbench -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }
    }

    It 'has no sync-out-of-WSL command' {
        $all = @((Get-Module RevealUI.Workbench).ExportedFunctions.Keys) + @((Get-Module RevealUI.Workbench).ExportedAliases.Keys)
        ($all | Where-Object { $_ -like '*sync*' }) | Should -BeNullOrEmpty
    }

    It 'does not collide with the SecretManagement Get-Secret name' {
        (Get-Module RevealUI.Workbench).ExportedFunctions.ContainsKey('Get-Secret') | Should -BeFalse
    }
}

Describe 'Show-RfBanner and Show-RfHelp are generated from the real exports' {
    It 'lists only commands that exist' {
        $lines = @(Show-RfBanner -Force -ConfigPath $script:cfg 6>&1 | ForEach-Object { [string]$_ })
        $text = $lines -join ' '
        $text | Should -BeLike '*RevealUI Workbench*'
        $text | Should -BeLike '*test-distro*'
        $exports = @((Get-Module RevealUI.Workbench).ExportedAliases.Keys)
        foreach ($a in $exports) { $text | Should -BeLike "*$a*" }
        $text | Should -Not -BeLike '*wslsync*'
    }

    It 'never throws when the config is missing and says so' {
        $missing = Join-Path $script:dir 'nope.json'
        $lines = @(Show-RfBanner -Force -ConfigPath $missing 6>&1 | ForEach-Object { [string]$_ })
        ($lines -join ' ') | Should -BeLike '*Config:*not found*'
    }

    It 'stays silent when output is redirected unless -Force is given' -Skip:(-not [Console]::IsOutputRedirected) {
        $lines = @(Show-RfBanner -ConfigPath $script:cfg 6>&1)
        $lines.Count | Should -Be 0
    }

    It 'Show-RfHelp has one row per alias with a description' {
        $rows = @(Show-RfHelp)
        $rows.Count | Should -Be (@((Get-Module RevealUI.Workbench).ExportedAliases.Keys).Count)
        foreach ($r in $rows) { $r.Description | Should -Not -BeNullOrEmpty }
    }
}

Describe 'Legacy short aliases are opt-in through the local config' {
    It 'exports them only when legacyAliases is true' {
        $d2 = New-WbTestDir
        try {
            $path = New-WbTestConfig -Dir $d2 -Override @{ legacyAliases = $true }
            $env:REVEALUI_WORKBENCH_CONFIG = $path
            Import-WbModule
            $names = @((Get-Module RevealUI.Workbench).ExportedAliases.Keys)
            foreach ($n in 'wsls', 'wslr', 'wslstat', 'wslmount', 'wslunmount', 'secret', 'wslhelp') { $names | Should -Contain $n }
            $names | Should -Not -Contain 'wslsync'
        } finally {
            $env:REVEALUI_WORKBENCH_CONFIG = $script:cfg
            Import-WbModule
            Remove-Item -LiteralPath $d2 -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
