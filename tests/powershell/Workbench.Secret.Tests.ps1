BeforeAll {
    . (Join-Path $PSScriptRoot 'WorkbenchTestHelpers.ps1')
    Import-WbModule
    $script:dir = New-WbTestDir
    $script:cfg = New-WbTestConfig -Dir $script:dir
    $global:WbNative = [System.Collections.Generic.List[object]]::new()
    $global:WbSeen = @{}
    $global:WbAnswer = '{"value":"fake-secret-value-123"}'
}

AfterAll {
    Remove-Module RevealUI.Workbench -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $script:dir -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($v in 'WbNative', 'WbSeen', 'WbAnswer') { Remove-Variable -Name $v -Scope Global -ErrorAction SilentlyContinue }
}

Describe 'Get-RfSecret' {
    BeforeEach {
        $global:WbNative.Clear()
        $global:WbSeen = @{}
        $global:WbAnswer = '{"value":"fake-secret-value-123"}'
        Mock Get-WorkbenchDistroList -ModuleName RevealUI.Workbench { @('test-distro') }
        Mock Invoke-WslNative -ModuleName RevealUI.Workbench {
            $global:WbNative.Add(@($ArgumentList))
            $global:WbSeen['path'] = [Environment]::GetEnvironmentVariable('RF_SECRET_PATH')
            $global:WbSeen['cmd'] = [Environment]::GetEnvironmentVariable('RF_VAULT_CMD')
            $global:WbSeen['wslenv'] = [Environment]::GetEnvironmentVariable('WSLENV')
            [pscustomobject]@{ ExitCode = 0; Output = @($global:WbAnswer) }
        }
    }

    It 'returns a SecureString by default' {
        $v = Get-RfSecret -Path 'example/one' -ConfigPath $script:cfg
        $v | Should -BeOfType [securestring]
        [System.Net.NetworkCredential]::new('', $v).Password | Should -Be 'fake-secret-value-123'
    }

    It 'returns plain text only with -AsPlainText' {
        Get-RfSecret -Path 'example/one' -AsPlainText -ConfigPath $script:cfg | Should -Be 'fake-secret-value-123'
    }

    It 'prints the value nowhere: no output, warning, information or verbose stream' {
        $streams = & { $null = Get-RfSecret -Path 'example/one' -ConfigPath $script:cfg -Verbose } *>&1
        (@($streams) | ForEach-Object { [string]$_ }) -join ' ' | Should -Not -BeLike '*fake-secret-value*'
    }

    It 'passes the path through the environment, never in the argument list' {
        $null = Get-RfSecret -Path 'example/path with spaces' -ConfigPath $script:cfg
        $args1 = $global:WbNative[0]
        ($args1 -join ' ') | Should -Not -BeLike '*example/path*'
        $args1[0] | Should -Be '-d'
        $args1[1] | Should -Be 'test-distro'
        $global:WbSeen['path'] | Should -Be 'example/path with spaces'
        $global:WbSeen['cmd'] | Should -Be 'testvault'
        $global:WbSeen['wslenv'] | Should -BeLike '*RF_SECRET_PATH*'
    }

    It 'uses one fixed script that contains no caller text' {
        $null = Get-RfSecret -Path 'example/one' -ConfigPath $script:cfg
        $script1 = $global:WbNative[0][-1]
        $script1 | Should -Be '"$RF_VAULT_CMD" get --json "$RF_SECRET_PATH"'
    }

    It 'leaves no secret related variable in the process environment afterwards' {
        $before = [Environment]::GetEnvironmentVariable('WSLENV')
        $null = Get-RfSecret -Path 'example/one' -ConfigPath $script:cfg
        [Environment]::GetEnvironmentVariable('RF_SECRET_PATH') | Should -BeNullOrEmpty
        [Environment]::GetEnvironmentVariable('RF_VAULT_CMD') | Should -BeNullOrEmpty
        [Environment]::GetEnvironmentVariable('WSLENV') | Should -Be $before
        (Get-ChildItem Env: | Where-Object { $_.Value -like '*fake-secret-value*' }) | Should -BeNullOrEmpty
    }

    It 'restores the environment even when the call fails' {
        Mock Invoke-WslNative -ModuleName RevealUI.Workbench { throw 'boom' }
        { Get-RfSecret -Path 'example/one' -ConfigPath $script:cfg } | Should -Throw
        [Environment]::GetEnvironmentVariable('RF_SECRET_PATH') | Should -BeNullOrEmpty
    }

    It 'refuses a folder, wildcard, dot segment, option-like, absolute, empty or multi-line path' {
        foreach ($bad in 'example/', 'example/*', 'example/?', 'example/../x', './x', '-x', '/abs/x', '   ', ('a' + [char]10 + 'b'), 'a//b', 'a/[b]') {
            { Get-RfSecret -Path $bad -ConfigPath $script:cfg } | Should -Throw '*Refusing the secret path*'
        }
        $global:WbNative.Count | Should -Be 0
    }

    It 'refuses an empty path at parameter binding' {
        { Get-RfSecret -Path '' -ConfigPath $script:cfg } | Should -Throw
        $global:WbNative.Count | Should -Be 0
    }

    It 'has no mode that exports to the environment or clipboard' {
        $params = (Get-Command Get-RfSecret).Parameters.Keys
        foreach ($p in 'Export', 'AsEnv', 'EnvPrefix', 'Clipboard', 'Copy') { $params | Should -Not -Contain $p }
        $root = Join-Path $PSScriptRoot '../../powershell/Modules/RevealUI.Workbench'
        $text = Get-Content -LiteralPath (Join-Path $root 'Public/Get-RfSecret.ps1') -Raw
        foreach ($b in 'Set-Clipboard', 'clip.exe', 'Write-Host', 'Write-Output', 'Out-Host', 'Set-Item Env', 'SetEnvironmentVariable', '$env:') {
            $text.Contains($b) | Should -BeFalse -Because "Get-RfSecret must not use $b"
        }
    }

    It 'enforces vault.allowedPathPrefixes when configured' {
        $p = New-WbTestConfig -Dir $script:dir -Override @{ vault = @{ command = 'testvault'; allowedPathPrefixes = @('example/') } }
        { Get-RfSecret -Path 'other/one' -ConfigPath $p } | Should -Throw '*allowedPathPrefixes*'
        { Get-RfSecret -Path 'example/one' -ConfigPath $p } | Should -Not -Throw
    }

    It 'does not echo vault output in errors' {
        $global:WbAnswer = '{"value":"fake-secret-value-123"'
        $msg = ''
        try { Get-RfSecret -Path 'example/one' -ConfigPath $script:cfg } catch { $msg = $_.Exception.Message }
        $msg | Should -BeLike '*usable answer*'
        $msg | Should -Not -BeLike '*fake-secret-value*'
    }

    It 'reports a vault error without the vault text' {
        $global:WbAnswer = '{"error":"entry fake-secret-value-123 not found"}'
        $msg = ''
        try { Get-RfSecret -Path 'example/one' -ConfigPath $script:cfg } catch { $msg = $_.Exception.Message }
        $msg | Should -BeLike '*vault reported an error*'
        $msg | Should -Not -BeLike '*fake-secret-value*'
    }

    It 'refuses an empty or non-string value' {
        foreach ($a in '{"value":""}', '{"value":5}', '{}', '[]') {
            $global:WbAnswer = $a
            { Get-RfSecret -Path 'example/one' -ConfigPath $script:cfg } | Should -Throw
        }
    }
}
