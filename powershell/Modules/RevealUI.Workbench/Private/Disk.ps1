#Requires -Version 7.0

# Windows only work. These two wrappers are the only code that touches the
# Storage cmdlets, so tests replace them with mocks and CI can run on Linux.

function Get-WorkbenchDisk {
    [CmdletBinding()]
    param()
    if (-not $IsWindows) { throw 'Drive commands only work on Windows (they use the Windows disk cmdlets).' }
    foreach ($d in @(Get-Disk)) {
        $guids = @()
        try {
            $guids = @(Get-Partition -DiskNumber $d.Number -ErrorAction Stop | ForEach-Object { ([string]$_.Guid).Trim('{', '}') })
        } catch {
            $guids = @()
        }
        [pscustomobject]@{
            Number         = [int]$d.Number
            SerialNumber   = [string]$d.SerialNumber
            FriendlyName   = [string]$d.FriendlyName
            SizeBytes      = [int64]$d.Size
            BusType        = [string]$d.BusType
            IsOffline      = [bool]$d.IsOffline
            IsSystem       = [bool]$d.IsSystem
            IsBoot         = [bool]$d.IsBoot
            PartitionGuids = $guids
        }
    }
}

function Set-WorkbenchDiskOffline {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int]$Number,
        [Parameter(Mandatory)][bool]$Offline
    )
    Set-Disk -Number $Number -IsOffline $Offline -ErrorAction Stop
}

function Get-WorkbenchDiskPath {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][int]$Number)
    if ($Number -lt 0) { throw 'Disk number must not be negative.' }
    return ('\\.\PHYSICALDRIVE' + $Number.ToString([System.Globalization.CultureInfo]::InvariantCulture))
}

function Resolve-WorkbenchDrive {
    <#
    .SYNOPSIS
        Find the one disk that is the configured drive, by identity, at run time.
    .DESCRIPTION
        Matches the disk serial number from the config. Refuses when zero or more
        than one disk match, when the disk is a system or boot disk, and when the
        partition GUID is visible and does not match the config. A disk number is
        never read from config or from the caller.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Config,
        [Parameter(Mandatory)][string]$Name
    )

    $drive = $null
    foreach ($d in $Config.Drives) {
        if ([string]::Equals($d.Name, $Name, [StringComparison]::OrdinalIgnoreCase)) { $drive = $d; break }
    }
    if ($null -eq $drive) {
        $known = if ($Config.Drives.Count -eq 0) { '(none configured)' } else { ($Config.Drives | ForEach-Object { $_.Name }) -join ', ' }
        throw "No drive named '$Name' in the workbench config. Configured drives: $known."
    }

    $hits = @(Get-WorkbenchDisk | Where-Object { Test-WorkbenchTextEqual -Left $_.SerialNumber -Right $drive.Serial })
    if ($hits.Count -eq 0) {
        throw "Drive '$($drive.Name)' is not connected: no disk reports the serial number in the config. Run Get-RfDrive to see the disks Windows can see."
    }
    if ($hits.Count -gt 1) {
        throw "Drive '$($drive.Name)' is ambiguous: $($hits.Count) disks report the same serial number. Refusing to pick one."
    }
    $disk = $hits[0]
    if ($disk.IsSystem -or $disk.IsBoot) {
        throw "Drive '$($drive.Name)' resolves to a system or boot disk. Refusing."
    }

    if (-not [string]::IsNullOrEmpty($drive.PartitionGuid) -and @($disk.PartitionGuids).Count -gt 0) {
        $seen = $false
        foreach ($g in @($disk.PartitionGuids)) {
            if ([string]::Equals(([string]$g).Trim('{', '}'), $drive.PartitionGuid, [StringComparison]::OrdinalIgnoreCase)) { $seen = $true; break }
        }
        if (-not $seen) {
            throw "Drive '$($drive.Name)': the disk serial matches but none of its partitions has the configured partitionGuid. Refusing."
        }
    }

    return [pscustomobject]@{ Drive = $drive; Disk = $disk }
}

function Format-WorkbenchDisk {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)]$Drive, [Parameter(Mandatory)]$Disk)
    $gb = [math]::Round($Disk.SizeBytes / 1GB, 1).ToString([System.Globalization.CultureInfo]::InvariantCulture)
    return "$($Drive.Name): $($Disk.FriendlyName), $gb GB, disk $($Disk.Number)"
}

function ConvertFrom-LsblkJson {
    <#
    .SYNOPSIS
        Flatten lsblk -J output into one object per block device.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Lines)

    $text = ($Lines -join [string][char]10)
    $doc = $null
    try { $doc = $text | ConvertFrom-Json -ErrorAction Stop } catch { throw 'lsblk did not return JSON.' }
    $list = [System.Collections.Generic.List[object]]::new()
    $walk = {
        param($node)
        $mp = Get-WorkbenchProperty $node 'mountpoint'
        if ([string]::IsNullOrEmpty([string]$mp)) {
            $many = @(Get-WorkbenchProperty $node 'mountpoints' | Where-Object { -not [string]::IsNullOrEmpty([string]$_) })
            if ($many.Count -gt 0) { $mp = [string]$many[0] }
        }
        $list.Add([pscustomobject]@{
            Name       = [string](Get-WorkbenchProperty $node 'name')
            Uuid       = [string](Get-WorkbenchProperty $node 'uuid')
            Label      = [string](Get-WorkbenchProperty $node 'label')
            FsType     = [string](Get-WorkbenchProperty $node 'fstype')
            MountPoint = [string]$mp
        })
        foreach ($child in @(Get-WorkbenchProperty $node 'children')) {
            if ($null -ne $child) { & $walk $child }
        }
    }
    foreach ($top in @(Get-WorkbenchProperty $doc 'blockdevices')) {
        if ($null -ne $top) { & $walk $top }
    }
    return $list.ToArray()
}

function Find-WorkbenchDistroDevice {
    <#
    .SYNOPSIS
        List the block devices inside the distro that carry the given filesystem UUID.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Distro,
        [Parameter(Mandatory)][string]$Uuid
    )
    $res = Invoke-WslDistro -Distro $Distro -Command @('lsblk', '-J', '-o', 'NAME,UUID,LABEL,FSTYPE,MOUNTPOINT')
    if ($res.ExitCode -ne 0) { throw "lsblk failed inside the distro (exit $($res.ExitCode))." }
    $all = @(ConvertFrom-LsblkJson -Lines $res.Output)
    return @($all | Where-Object { Test-WorkbenchTextEqual -Left $_.Uuid -Right $Uuid })
}
