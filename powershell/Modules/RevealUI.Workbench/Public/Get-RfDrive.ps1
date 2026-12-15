#Requires -Version 7.0

function Get-RfDrive {
    <#
    .SYNOPSIS
        List the disks Windows can see, to find the values for the drives section of the config (rf-drive-list).
    .DESCRIPTION
        Read only. Marks the disks that match a drive in the local config. It
        never changes a disk.
    #>
    [CmdletBinding()]
    param([string]$ConfigPath)

    $cfg = $null
    try { $cfg = Get-WorkbenchConfig -ConfigPath $ConfigPath } catch { $cfg = $null }
    foreach ($d in @(Get-WorkbenchDisk)) {
        $configured = ''
        if ($null -ne $cfg) {
            foreach ($drive in $cfg.Drives) {
                if (Test-WorkbenchTextEqual -Left $d.SerialNumber -Right $drive.Serial) { $configured = $drive.Name; break }
            }
        }
        [pscustomobject]@{
            Number       = $d.Number
            FriendlyName = $d.FriendlyName
            SizeGB       = [math]::Round($d.SizeBytes / 1GB, 1)
            BusType      = $d.BusType
            SerialNumber = $d.SerialNumber
            IsOffline    = $d.IsOffline
            IsSystem     = ($d.IsSystem -or $d.IsBoot)
            Configured   = $configured
        }
    }
}
