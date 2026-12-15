BeforeAll {
    . (Join-Path $PSScriptRoot 'WorkbenchTestHelpers.ps1')
    Import-WbModule
    $script:dir = New-WbTestDir
    $script:cfg = New-WbTestConfig -Dir $script:dir
    $global:WbHost = @{ Running = @('test-distro'); Doctor = $null; DoctorExit = 0 }
    $global:WbDoctorArgs = $null
}

AfterAll {
    Remove-Module RevealUI.Workbench -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $script:dir -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($v in 'WbHost', 'WbDoctorArgs') { Remove-Variable -Name $v -Scope Global -ErrorAction SilentlyContinue }
}

Describe 'Get-RfWslStatus (the doctor)' {
    BeforeEach {
        $global:WbHost = @{
            Running    = @('test-distro')
            Doctor     = '{"schema":1,"vault":{"command":"testvault","found":true,"responds":true},"mounts":[{"path":"/mnt/test-drive","mounted":true}]}'
            DoctorExit = 0
        }
        $global:WbDoctorArgs = $null
        Mock Get-WorkbenchDistroList -ModuleName RevealUI.Workbench { @('test-distro') }
        Mock Get-WorkbenchDisk -ModuleName RevealUI.Workbench { @(New-WbFakeDisk -Number 7 -Offline $true) }
        Mock Invoke-WslHost -ModuleName RevealUI.Workbench {
            [pscustomobject]@{ ExitCode = 0; Output = @($global:WbHost.Running) }
        }
        Mock Invoke-WslDistro -ModuleName RevealUI.Workbench {
            $global:WbDoctorArgs = @($Command)
            [pscustomobject]@{ ExitCode = $global:WbHost.DoctorExit; Output = @($global:WbHost.Doctor) }
        }
    }

    It 'is healthy when the distro runs, the vault answers and the drive is mounted' {
        $s = Get-RfWslStatus -ConfigPath $script:cfg
        $s.Healthy | Should -BeTrue
        $s.Running | Should -BeTrue
        $s.VaultOk | Should -BeTrue
        $s.Drives[0].Name | Should -Be 'test-drive'
        $s.Drives[0].Connected | Should -BeTrue
        $s.Drives[0].Mounted | Should -BeTrue
        $s.ModuleCurrent | Should -BeTrue
        $s.Issues.Count | Should -Be 0
    }

    It 'asks the Linux doctor for the configured vault command and mount points' {
        $null = Get-RfWslStatus -ConfigPath $script:cfg
        $global:WbDoctorArgs | Should -Be @('rf-doctor.sh', '--json', '--vault-command', 'testvault', '--mount', '/mnt/test-drive')
    }

    It 'reports a stopped distro without starting it' {
        $global:WbHost.Running = @()
        $s = Get-RfWslStatus -ConfigPath $script:cfg
        $s.Running | Should -BeFalse
        $s.Healthy | Should -BeFalse
        $s.Issues[0] | Should -BeLike '*not running*'
        $global:WbDoctorArgs | Should -BeNullOrEmpty
    }

    It 'reports a vault that is missing' {
        $global:WbHost.Doctor = '{"schema":1,"vault":{"command":"testvault","found":false,"responds":false},"mounts":[]}'
        $s = Get-RfWslStatus -ConfigPath $script:cfg
        $s.VaultOk | Should -BeFalse
        ($s.Issues -join ' ') | Should -BeLike '*vault command*'
    }

    It 'reports a missing Linux doctor as an issue, not a crash' {
        $global:WbHost.DoctorExit = 1
        $global:WbHost.Doctor = 'not found'
        $s = Get-RfWslStatus -ConfigPath $script:cfg
        ($s.Issues -join ' ') | Should -BeLike '*Linux doctor*'
    }

    It 'shows a drive that is not connected' {
        Mock Get-WorkbenchDisk -ModuleName RevealUI.Workbench { @() }
        $s = Get-RfWslStatus -ConfigPath $script:cfg
        $s.Drives[0].Connected | Should -BeFalse
    }

    It 'flags an ambiguous drive' {
        Mock Get-WorkbenchDisk -ModuleName RevealUI.Workbench { @((New-WbFakeDisk -Number 1), (New-WbFakeDisk -Number 2)) }
        $s = Get-RfWslStatus -ConfigPath $script:cfg
        ($s.Issues -join ' ') | Should -BeLike '*ambiguous*'
    }

    It 'fails clearly when the config is missing' {
        { Get-RfWslStatus -ConfigPath (Join-Path $script:dir 'absent.json') } | Should -Throw '*Workbench config not found*'
    }
}
