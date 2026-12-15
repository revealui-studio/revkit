BeforeAll {
    . (Join-Path $PSScriptRoot 'WorkbenchTestHelpers.ps1')
    Import-WbModule
    $script:dir = New-WbTestDir
    $script:cfg = New-WbTestConfig -Dir $script:dir
    $global:WbNative = [System.Collections.Generic.List[object]]::new()
}

AfterAll {
    Remove-Module RevealUI.Workbench -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $script:dir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Variable -Name WbNative -Scope Global -ErrorAction SilentlyContinue
}

Describe 'Every distro call is pinned with -d' {
    BeforeEach {
        $global:WbNative.Clear()
        Mock Invoke-WslNative -ModuleName RevealUI.Workbench {
            $global:WbNative.Add(@($ArgumentList))
            [pscustomobject]@{ ExitCode = 0; Output = @('test-distro') }
        }
    }

    It 'Invoke-WslDistro puts -d <distro> first and --exec before the program' {
        InModuleScope RevealUI.Workbench { $null = Invoke-WslDistro -Distro 'test-distro' -Command @('true') }
        $a = $global:WbNative[0]
        $a[0] | Should -Be '-d'
        $a[1] | Should -Be 'test-distro'
        $a | Should -Contain '--exec'
    }

    It 'Invoke-WslDistro refuses an invalid distro name and does not call wsl' {
        { InModuleScope RevealUI.Workbench { Invoke-WslDistro -Distro 'a b' -Command @('true') } } | Should -Throw '*valid distro*'
        { InModuleScope RevealUI.Workbench { Invoke-WslDistro -Distro '' -Command @('true') } } | Should -Throw
        $global:WbNative.Count | Should -Be 0
    }

    It 'Invoke-WslHost accepts only host verbs' {
        { InModuleScope RevealUI.Workbench { Invoke-WslHost -ArgumentList @('-e', 'bash') } } | Should -Throw '*host level*'
        { InModuleScope RevealUI.Workbench { Invoke-WslHost -ArgumentList @('--import', 'x', 'y', 'z') } } | Should -Throw '*host level*'
        { InModuleScope RevealUI.Workbench { Invoke-WslHost -ArgumentList @('--unregister', 'test-distro') } } | Should -Throw '*host level*'
        $global:WbNative.Count | Should -Be 0
    }

    It 'Start-RfWsl runs only through -d <distro>' {
        $null = Start-RfWsl -ConfigPath $script:cfg -Confirm:$false
        $distroCalls = @($global:WbNative | Where-Object { $_[0] -eq '-d' })
        $distroCalls.Count | Should -Be 1
        $distroCalls[0][1] | Should -Be 'test-distro'
    }

    It 'Restart-RfWsl terminates only the configured distro by default' {
        $null = Restart-RfWsl -ConfigPath $script:cfg -Confirm:$false
        $term = @($global:WbNative | Where-Object { $_[0] -eq '--terminate' })
        $term.Count | Should -Be 1
        $term[0][1] | Should -Be 'test-distro'
        @($global:WbNative | Where-Object { $_[0] -eq '--shutdown' }).Count | Should -Be 0
    }

    It 'Restart-RfWsl -Full is the only path to wsl --shutdown' {
        $null = Restart-RfWsl -Full -ConfigPath $script:cfg -Confirm:$false
        @($global:WbNative | Where-Object { $_[0] -eq '--shutdown' }).Count | Should -Be 1
    }

    It 'Restart-RfWsl honors -WhatIf' {
        $null = Restart-RfWsl -ConfigPath $script:cfg -WhatIf
        @($global:WbNative | Where-Object { $_[0] -eq '--terminate' }).Count | Should -Be 0
    }
}

Describe 'A forbidden distro never reaches wsl' {
    It 'refuses to run any command when the config names a forbidden distro' {
        $p = New-WbTestConfig -Dir $script:dir -Override @{ distro = 'test-forbidden' }
        $global:WbNative.Clear()
        Mock Invoke-WslNative -ModuleName RevealUI.Workbench { $global:WbNative.Add(@($ArgumentList)); [pscustomobject]@{ ExitCode = 0; Output = @() } }
        { Start-RfWsl -ConfigPath $p -Confirm:$false } | Should -Throw '*forbiddenDistros*'
        { Get-RfSecret -Path 'a/b' -ConfigPath $p } | Should -Throw '*forbiddenDistros*'
        { Mount-RfDrive -Name 'test-drive' -ConfigPath $p -Confirm:$false } | Should -Throw '*forbiddenDistros*'
        $global:WbNative.Count | Should -Be 0
    }
}

Describe 'wsl.exe is started from one place only' {
    It 'only Invoke-Wsl.ps1 calls wsl.exe' {
        $root = Join-Path $PSScriptRoot '../../powershell/Modules/RevealUI.Workbench'
        $callers = foreach ($f in (Get-ChildItem -LiteralPath $root -Recurse -Filter '*.ps1' -File)) {
            if ((Get-Content -LiteralPath $f.FullName -Raw).Contains('& wsl.exe')) { $f.Name }
        }
        @($callers) | Should -Be @('Invoke-Wsl.ps1')
    }
}
