# Shared helpers for the Workbench tests. Every value here is made up.

function New-WbTestDir {
    $d = Join-Path ([IO.Path]::GetTempPath()) ('wb-test-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $d
    return $d
}

function New-WbTestConfig {
    param([string]$Dir, [hashtable]$Override = @{})
    $cfg = [ordered]@{
        schemaVersion    = 1
        distro           = 'test-distro'
        forbiddenDistros = @('test-forbidden')
        drives           = @(
            [ordered]@{
                name           = 'test-drive'
                serial         = 'TESTSERIAL001'
                partitionGuid  = '11111111-1111-1111-1111-111111111111'
                filesystemUuid = '22222222-2222-2222-2222-222222222222'
                label          = 'test-label'
                mountPoint     = '/mnt/test-drive'
            }
        )
        vault            = [ordered]@{ command = 'testvault'; allowedPathPrefixes = @() }
        doctorCommand    = 'rf-doctor.sh'
        legacyAliases    = $false
    }
    foreach ($k in $Override.Keys) { $cfg[$k] = $Override[$k] }
    $path = Join-Path $Dir ('workbench-' + [guid]::NewGuid().ToString('N') + '.json')
    ($cfg | ConvertTo-Json -Depth 8) | Set-Content -LiteralPath $path -Encoding utf8
    return $path
}

function New-WbFakeDisk {
    param(
        [int]$Number = 7,
        [string]$Serial = 'TESTSERIAL001',
        [bool]$Offline = $false,
        [bool]$System = $false,
        [string[]]$Guids = @('11111111-1111-1111-1111-111111111111')
    )
    [pscustomobject]@{
        Number = $Number; SerialNumber = $Serial; FriendlyName = 'Test Portable Disk'
        SizeBytes = [int64]1000000000000; BusType = 'USB'; IsOffline = $Offline
        IsSystem = $System; IsBoot = $false; PartitionGuids = $Guids
    }
}

function New-WbLsblk {
    param([switch]$WithDevice, [string]$Mount = '')
    $children = @()
    if ($WithDevice) {
        $mp = $null
        if ($Mount.Length -gt 0) { $mp = $Mount }
        $children = @(@{ name = 'sdz1'; uuid = '22222222-2222-2222-2222-222222222222'; label = 'test-label'; fstype = 'ext4'; mountpoint = $mp })
    }
    $top = @{ name = 'sdz'; uuid = $null; label = $null; fstype = $null; mountpoint = $null; children = $children }
    return (@{ blockdevices = @($top) } | ConvertTo-Json -Depth 8 -Compress)
}

function Import-WbModule {
    Import-Module (Join-Path $PSScriptRoot '../../powershell/Modules/RevealUI.Workbench/RevealUI.Workbench.psd1') -Force
}
