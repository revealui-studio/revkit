BeforeAll {
    . (Join-Path $PSScriptRoot 'WorkbenchTestHelpers.ps1')
    Import-WbModule
    $script:dir = New-WbTestDir
}

AfterAll {
    Remove-Module RevealUI.Workbench -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $script:dir -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'Workbench config' {
    It 'fails clearly when the config file is missing' {
        $missing = Join-Path $script:dir 'absent.json'
        $err = $null
        try { InModuleScope RevealUI.Workbench -Parameters @{ p = $missing } { param($p) Get-WorkbenchConfig -ConfigPath $p } } catch { $err = $_.Exception.Message }
        $err | Should -BeLike '*Workbench config not found*'
        $err | Should -BeLike '*workbench.example.json*'
    }

    It 'loads a valid config' {
        $p = New-WbTestConfig -Dir $script:dir
        $c = InModuleScope RevealUI.Workbench -Parameters @{ p = $p } { param($p) Get-WorkbenchConfig -ConfigPath $p }
        $c.Distro | Should -Be 'test-distro'
        $c.Drives.Count | Should -Be 1
        $c.Drives[0].MountPoint | Should -Be '/mnt/test-drive'
        $c.VaultCommand | Should -Be 'testvault'
    }

    It 'takes the path from REVEALUI_WORKBENCH_CONFIG' {
        $p = New-WbTestConfig -Dir $script:dir
        $prev = $env:REVEALUI_WORKBENCH_CONFIG
        try {
            $env:REVEALUI_WORKBENCH_CONFIG = $p
            $got = InModuleScope RevealUI.Workbench { Get-WorkbenchConfigPath }
            $got | Should -Be $p
        } finally { $env:REVEALUI_WORKBENCH_CONFIG = $prev }
    }

    It 'refuses a configured distro that the same file forbids' {
        $p = New-WbTestConfig -Dir $script:dir -Override @{ distro = 'test-forbidden' }
        { InModuleScope RevealUI.Workbench -Parameters @{ p = $p } { param($p) Get-WorkbenchConfig -ConfigPath $p } } | Should -Throw '*forbiddenDistros*'
    }

    It 'refuses a forbidden distro regardless of letter case' {
        $p = New-WbTestConfig -Dir $script:dir -Override @{ distro = 'TEST-FORBIDDEN' }
        { InModuleScope RevealUI.Workbench -Parameters @{ p = $p } { param($p) Get-WorkbenchConfig -ConfigPath $p } } | Should -Throw '*forbiddenDistros*'
    }

    It 'rejects a distro name with shell or path characters' {
        foreach ($bad in 'a b', 'a;b', 'a/b', 'a$b', '') {
            $p = New-WbTestConfig -Dir $script:dir -Override @{ distro = $bad }
            { InModuleScope RevealUI.Workbench -Parameters @{ p = $p } { param($p) Get-WorkbenchConfig -ConfigPath $p } } | Should -Throw '*distro*'
        }
    }

    It 'rejects a mount point outside /mnt or with dot segments' {
        foreach ($bad in '/etc', '/mnt', '/mnt/../etc', '/mnt/a b', 'mnt/x', '/mnt/x/', '/mnt//x') {
            $drive = [ordered]@{ name = 'd1'; serial = 'S1'; filesystemUuid = '22222222-2222-2222-2222-222222222222'; mountPoint = $bad }
            $p = New-WbTestConfig -Dir $script:dir -Override @{ drives = @($drive) }
            { InModuleScope RevealUI.Workbench -Parameters @{ p = $p } { param($p) Get-WorkbenchConfig -ConfigPath $p } } | Should -Throw '*mountPoint*'
        }
    }

    It 'rejects a drive without a serial or a bad filesystem UUID' {
        $a = [ordered]@{ name = 'd1'; serial = ''; filesystemUuid = '22222222-2222-2222-2222-222222222222'; mountPoint = '/mnt/d1' }
        $p = New-WbTestConfig -Dir $script:dir -Override @{ drives = @($a) }
        { InModuleScope RevealUI.Workbench -Parameters @{ p = $p } { param($p) Get-WorkbenchConfig -ConfigPath $p } } | Should -Throw '*serial*'
        $b = [ordered]@{ name = 'd1'; serial = 'S1'; filesystemUuid = 'not a uuid'; mountPoint = '/mnt/d1' }
        $p2 = New-WbTestConfig -Dir $script:dir -Override @{ drives = @($b) }
        { InModuleScope RevealUI.Workbench -Parameters @{ p = $p2 } { param($p) Get-WorkbenchConfig -ConfigPath $p } } | Should -Throw '*filesystemUuid*'
    }

    It 'rejects two drives with the same name or serial' {
        $a = [ordered]@{ name = 'd1'; serial = 'S1'; filesystemUuid = '22222222-2222-2222-2222-222222222222'; mountPoint = '/mnt/d1' }
        $b = [ordered]@{ name = 'd2'; serial = 's1'; filesystemUuid = '33333333-3333-3333-3333-333333333333'; mountPoint = '/mnt/d2' }
        $p = New-WbTestConfig -Dir $script:dir -Override @{ drives = @($a, $b) }
        { InModuleScope RevealUI.Workbench -Parameters @{ p = $p } { param($p) Get-WorkbenchConfig -ConfigPath $p } } | Should -Throw '*serial*'
    }

    It 'rejects a vault command with a path in it' {
        $p = New-WbTestConfig -Dir $script:dir -Override @{ vault = @{ command = '/usr/bin/vault' } }
        { InModuleScope RevealUI.Workbench -Parameters @{ p = $p } { param($p) Get-WorkbenchConfig -ConfigPath $p } } | Should -Throw '*vault.command*'
    }

    It 'rejects invalid JSON and a wrong schema version' {
        $bad = Join-Path $script:dir 'bad.json'
        Set-Content -LiteralPath $bad -Value '{ not json'
        { InModuleScope RevealUI.Workbench -Parameters @{ p = $bad } { param($p) Get-WorkbenchConfig -ConfigPath $p } } | Should -Throw '*not valid JSON*'
        $p = New-WbTestConfig -Dir $script:dir -Override @{ schemaVersion = 2 }
        { InModuleScope RevealUI.Workbench -Parameters @{ p = $p } { param($p) Get-WorkbenchConfig -ConfigPath $p } } | Should -Throw '*schemaVersion*'
    }

    It 'the shipped example config loads once its placeholders are valid values' {
        $example = Join-Path $PSScriptRoot '../../powershell/Modules/RevealUI.Workbench/workbench.example.json'
        $c = InModuleScope RevealUI.Workbench -Parameters @{ p = (Resolve-Path $example).Path } { param($p) Get-WorkbenchConfig -ConfigPath $p }
        $c.Distro | Should -BeLike 'example-*'
        $c.LegacyAliases | Should -BeFalse
    }
}

Describe 'Get-WorkbenchTarget' {
    It 'throws when the configured distro is not installed' {
        $p = New-WbTestConfig -Dir $script:dir
        Mock Get-WorkbenchDistroList -ModuleName RevealUI.Workbench { @('other-distro') }
        { InModuleScope RevealUI.Workbench -Parameters @{ p = $p } { param($p) Get-WorkbenchTarget -ConfigPath $p } } | Should -Throw '*not installed*'
    }

    It 'matches the distro name exactly, case sensitive' {
        $p = New-WbTestConfig -Dir $script:dir
        Mock Get-WorkbenchDistroList -ModuleName RevealUI.Workbench { @('TEST-DISTRO') }
        { InModuleScope RevealUI.Workbench -Parameters @{ p = $p } { param($p) Get-WorkbenchTarget -ConfigPath $p } } | Should -Throw '*not installed*'
    }

    It 'returns the config when the distro is installed' {
        $p = New-WbTestConfig -Dir $script:dir
        Mock Get-WorkbenchDistroList -ModuleName RevealUI.Workbench { @('other-distro', 'test-distro') }
        $c = InModuleScope RevealUI.Workbench -Parameters @{ p = $p } { param($p) Get-WorkbenchTarget -ConfigPath $p }
        $c.Distro | Should -Be 'test-distro'
    }
}
