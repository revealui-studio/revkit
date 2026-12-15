BeforeAll {
    . (Join-Path $PSScriptRoot 'WorkbenchTestHelpers.ps1')
    Import-WbModule
    $script:dir = New-WbTestDir
    $script:cfg = New-WbTestConfig -Dir $script:dir
    $global:WbCalls = [System.Collections.Generic.List[string]]::new()
}

AfterAll {
    Remove-Module RevealUI.Workbench -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $script:dir -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($v in 'WbCalls', 'WbDisks', 'WbLsblk', 'WbFail') { Remove-Variable -Name $v -Scope Global -ErrorAction SilentlyContinue }
}

Describe 'Drive commands resolve by identity and act safely' {
    BeforeEach {
        $global:WbCalls.Clear()
        $global:WbDisks = @(New-WbFakeDisk -Number 7)
        $global:WbLsblk = New-WbLsblk
        $global:WbFail = @{}
        Mock Get-WorkbenchDistroList -ModuleName RevealUI.Workbench { @('test-distro') }
        Mock Get-WorkbenchDisk -ModuleName RevealUI.Workbench { $global:WbDisks }
        Mock Set-WorkbenchDiskOffline -ModuleName RevealUI.Workbench {
            $global:WbCalls.Add("disk:$($Number):offline=$($Offline)")
        }
        Mock Invoke-WslHost -ModuleName RevealUI.Workbench {
            $global:WbCalls.Add('host:' + ($ArgumentList -join ' '))
            if ($ArgumentList[0] -eq '--mount' -and -not $global:WbFail.ContainsKey('--mount')) { $global:WbLsblk = New-WbLsblk -WithDevice }
            if ($ArgumentList[0] -eq '--unmount') { $global:WbLsblk = New-WbLsblk }
            $code = 0
            if ($global:WbFail.ContainsKey($ArgumentList[0])) { $code = 1 }
            [pscustomobject]@{ ExitCode = $code; Output = @('fake output') }
        }
        Mock Invoke-WslDistro -ModuleName RevealUI.Workbench {
            $global:WbCalls.Add('distro:' + ($Command -join ' '))
            $code = 0
            if ($Command[0] -eq 'mount') {
                if ($global:WbFail.ContainsKey('mount')) { $code = 32 } else { $global:WbLsblk = New-WbLsblk -WithDevice -Mount '/mnt/test-drive' }
            }
            if ($Command[0] -eq 'umount') {
                if ($global:WbFail.ContainsKey('umount')) { $code = 32 } else { $global:WbLsblk = New-WbLsblk -WithDevice }
            }
            if ($Command[0] -eq 'lsblk') { return [pscustomobject]@{ ExitCode = 0; Output = @($global:WbLsblk) } }
            [pscustomobject]@{ ExitCode = $code; Output = @('fake output') }
        }
    }

    Context 'identity resolution' {
        It 'requires a drive name' {
            (Get-Command Mount-RfDrive).Parameters['Name'].Attributes.Mandatory | Should -Contain $true
            (Get-Command Dismount-RfDrive).Parameters['Name'].Attributes.Mandatory | Should -Contain $true
        }

        It 'has no disk number parameter' {
            (Get-Command Mount-RfDrive).Parameters.ContainsKey('DiskNumber') | Should -BeFalse
            (Get-Command Dismount-RfDrive).Parameters.ContainsKey('DiskNumber') | Should -BeFalse
        }

        It 'refuses an unknown drive name before touching anything' {
            { Mount-RfDrive -Name 'nope' -ConfigPath $script:cfg -Confirm:$false } | Should -Throw '*No drive named*'
            $global:WbCalls.Count | Should -Be 0
        }

        It 'refuses when no disk has the configured serial' {
            $global:WbDisks = @(New-WbFakeDisk -Number 3 -Serial 'OTHER')
            { Mount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false } | Should -Throw '*not connected*'
            $global:WbCalls.Count | Should -Be 0
        }

        It 'refuses when two disks have the configured serial' {
            $global:WbDisks = @((New-WbFakeDisk -Number 3), (New-WbFakeDisk -Number 4))
            { Mount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false } | Should -Throw '*ambiguous*'
            { Dismount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false } | Should -Throw '*ambiguous*'
            $global:WbCalls.Count | Should -Be 0
        }

        It 'refuses a system disk' {
            $global:WbDisks = @(New-WbFakeDisk -Number 0 -System $true)
            { Mount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false } | Should -Throw '*system or boot*'
            $global:WbCalls.Count | Should -Be 0
        }

        It 'refuses when a visible partition GUID does not match' {
            $global:WbDisks = @(New-WbFakeDisk -Guids @('99999999-9999-9999-9999-999999999999'))
            { Mount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false } | Should -Throw '*partitionGuid*'
            $global:WbCalls.Count | Should -Be 0
        }

        It 'accepts a disk whose partitions are not visible (offline disks)' {
            $global:WbDisks = @(New-WbFakeDisk -Offline $true -Guids @())
            { Dismount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false } | Should -Not -Throw
        }

        It 'uses the disk number found at run time' {
            $global:WbDisks = @(New-WbFakeDisk -Number 12)
            $null = Mount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false
            $global:WbCalls | Should -Contain 'disk:12:offline=True'
            $global:WbCalls | Should -Contain 'host:--mount \\.\PHYSICALDRIVE12 --bare'
        }

        It 'matches the serial ignoring case and padding' {
            $global:WbDisks = @(New-WbFakeDisk -Serial '  testserial001 ')
            { Mount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false } | Should -Not -Throw
        }
    }

    Context 'mount' {
        It 'does nothing under -WhatIf' {
            $null = Mount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -WhatIf
            $global:WbCalls.Count | Should -Be 0
        }

        It 'runs offline, attach, verify, mount in that order' {
            $r = Mount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false
            $r.MountPoint | Should -Be '/mnt/test-drive'
            $order = @($global:WbCalls | Where-Object { $_ -ne 'distro:lsblk -J -o NAME,UUID,LABEL,FSTYPE,MOUNTPOINT' })
            $order | Should -Be @(
                'disk:7:offline=True'
                'host:--mount \\.\PHYSICALDRIVE7 --bare'
                'distro:mkdir -p /mnt/test-drive'
                'distro:mount -t ext4 -U 22222222-2222-2222-2222-222222222222 /mnt/test-drive'
            )
        }

        It 'puts the disk back online when wsl --mount fails' {
            $global:WbFail['--mount'] = $true
            { Mount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false } | Should -Throw '*wsl --mount failed*'
            $global:WbCalls | Should -Contain 'disk:7:offline=False'
        }

        It 'undoes the attach when the device identity does not match' {
            Mock Invoke-WslHost -ModuleName RevealUI.Workbench {
                $global:WbCalls.Add('host:' + ($ArgumentList -join ' '))
                if ($ArgumentList[0] -eq '--mount') { $global:WbLsblk = New-WbLsblk }
                [pscustomobject]@{ ExitCode = 0; Output = @() }
            }
            { Mount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false } | Should -Throw '*found 0*'
            $global:WbCalls | Should -Contain 'host:--unmount \\.\PHYSICALDRIVE7'
            $global:WbCalls | Should -Contain 'disk:7:offline=False'
            @($global:WbCalls | Where-Object { $_ -like 'distro:mount*' }).Count | Should -Be 0
        }

        It 'does not mount over a different label' {
            $drive = [ordered]@{ name = 'test-drive'; serial = 'TESTSERIAL001'; filesystemUuid = '22222222-2222-2222-2222-222222222222'; label = 'another-label'; mountPoint = '/mnt/test-drive' }
            $p = New-WbTestConfig -Dir $script:dir -Override @{ drives = @($drive) }
            { Mount-RfDrive -Name 'test-drive' -ConfigPath $p -Confirm:$false } | Should -Throw '*label*'
            @($global:WbCalls | Where-Object { $_ -like 'distro:mount*' }).Count | Should -Be 0
        }

        It 'skips attach when the drive is already attached and only mounts' {
            $global:WbLsblk = New-WbLsblk -WithDevice
            $null = Mount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false
            @($global:WbCalls | Where-Object { $_ -like 'host:--mount*' }).Count | Should -Be 0
            @($global:WbCalls | Where-Object { $_ -like 'disk:*' }).Count | Should -Be 0
        }

        It 'refuses when the drive is mounted somewhere else' {
            $global:WbLsblk = New-WbLsblk -WithDevice -Mount '/mnt/elsewhere'
            { Mount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false } | Should -Throw '*already mounted*'
        }
    }

    Context 'eject' {
        It 'does nothing under -WhatIf' {
            $null = Dismount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -WhatIf
            $global:WbCalls.Count | Should -Be 0
        }

        It 'runs sync, umount, wsl --unmount, then online' {
            $global:WbDisks = @(New-WbFakeDisk -Number 7 -Offline $true)
            $global:WbLsblk = New-WbLsblk -WithDevice -Mount '/mnt/test-drive'
            $r = Dismount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false
            $r.Detached | Should -BeTrue
            $order = @($global:WbCalls | Where-Object { $_ -ne 'distro:lsblk -J -o NAME,UUID,LABEL,FSTYPE,MOUNTPOINT' })
            $order | Should -Be @(
                'distro:sync'
                'distro:umount /mnt/test-drive'
                'host:--unmount \\.\PHYSICALDRIVE7'
                'disk:7:offline=False'
            )
        }

        It 'stops before detaching when umount fails' {
            $global:WbDisks = @(New-WbFakeDisk -Number 7 -Offline $true)
            $global:WbLsblk = New-WbLsblk -WithDevice -Mount '/mnt/test-drive'
            $global:WbFail['umount'] = $true
            { Dismount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false } | Should -Throw '*umount failed*'
            @($global:WbCalls | Where-Object { $_ -like 'host:*' }).Count | Should -Be 0
            @($global:WbCalls | Where-Object { $_ -like 'disk:*' }).Count | Should -Be 0
        }

        It 'refuses when the configured UUID is mounted at a different place' {
            $global:WbLsblk = New-WbLsblk -WithDevice -Mount '/mnt/elsewhere'
            { Dismount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false } | Should -Throw '*not at the configured mount point*'
            @($global:WbCalls | Where-Object { $_ -like 'distro:umount*' -or $_ -like 'host:*' }).Count | Should -Be 0
        }

        It 'never touches a disk it did not resolve by serial' {
            $global:WbDisks = @((New-WbFakeDisk -Number 1 -Serial 'OTHERA'), (New-WbFakeDisk -Number 2 -Serial 'OTHERB'))
            { Dismount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false } | Should -Throw '*not connected*'
            $global:WbCalls.Count | Should -Be 0
        }

        It 'only restores the online state when the drive is not attached to WSL' {
            $global:WbDisks = @(New-WbFakeDisk -Number 7 -Offline $true)
            $null = Dismount-RfDrive -Name 'test-drive' -ConfigPath $script:cfg -Confirm:$false 3>$null
            @($global:WbCalls | Where-Object { $_ -like 'host:*' }).Count | Should -Be 0
            $global:WbCalls | Should -Contain 'disk:7:offline=False'
        }
    }

    Context 'safety of the source' {
        It 'never runs fsck, format, repair or partition changes' {
            $root = Join-Path $PSScriptRoot '../../powershell/Modules/RevealUI.Workbench'
            $banned = @('fsck', 'mkfs', 'Format-Volume', 'Clear-Disk', 'Initialize-Disk', 'Remove-Partition', 'New-Partition', 'Repair-Volume', 'diskpart', 'dd if', 'wipefs')
            foreach ($f in (Get-ChildItem -LiteralPath $root -Recurse -Filter '*.ps1' -File)) {
                $text = Get-Content -LiteralPath $f.FullName -Raw
                foreach ($b in $banned) {
                    $text.IndexOf($b, [StringComparison]::OrdinalIgnoreCase) | Should -Be -1 -Because "$($f.Name) must not contain '$b'"
                }
            }
        }

        It 'only Disk.ps1 calls the Storage cmdlets' {
            $root = Join-Path $PSScriptRoot '../../powershell/Modules/RevealUI.Workbench'
            $callers = foreach ($f in (Get-ChildItem -LiteralPath $root -Recurse -Filter '*.ps1' -File)) {
                $text = Get-Content -LiteralPath $f.FullName -Raw
                if ($text.Contains('Set-Disk ') -or $text.Contains('Get-Disk')) { $f.Name }
            }
            @($callers) | Should -Be @('Disk.ps1')
        }
    }
}

Describe 'Get-RfDrive lists disks without changing anything' {
    It 'marks the configured disk and returns serials for the config' {
        Mock Get-WorkbenchDisk -ModuleName RevealUI.Workbench { @((New-WbFakeDisk -Number 7), (New-WbFakeDisk -Number 2 -Serial 'OTHER')) }
        $rows = @(Get-RfDrive -ConfigPath $script:cfg)
        $rows.Count | Should -Be 2
        ($rows | Where-Object { $_.Number -eq 7 }).Configured | Should -Be 'test-drive'
        ($rows | Where-Object { $_.Number -eq 2 }).Configured | Should -Be ''
        ($rows | Where-Object { $_.Number -eq 7 }).SerialNumber | Should -Be 'TESTSERIAL001'
    }

    It 'works without any config' {
        Mock Get-WorkbenchDisk -ModuleName RevealUI.Workbench { @(New-WbFakeDisk -Number 7) }
        $rows = @(Get-RfDrive -ConfigPath (Join-Path $script:dir 'absent.json'))
        $rows.Count | Should -Be 1
    }
}
