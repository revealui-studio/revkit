#Requires -Version 7.0

function Dismount-RfDrive {
    <#
    .SYNOPSIS
        Safely eject a configured external drive from WSL (rf-drive-eject).
    .DESCRIPTION
        Resolves the drive by its configured serial, then checks inside the
        distro that the device mounted at the configured mount point carries the
        configured filesystem UUID. Only then: sync, umount, wsl --unmount, and
        bring the disk back online in Windows. A busy mount stops the command
        before anything is detached. It never guesses a disk and never runs a
        repair or format step. Needs an elevated PowerShell.
    .PARAMETER Name
        The drive name from the local config.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Name,
        [string]$ConfigPath
    )

    $cfg = Get-WorkbenchTarget -ConfigPath $ConfigPath
    $resolved = Resolve-WorkbenchDrive -Config $cfg -Name $Name
    $drive = $resolved.Drive
    $disk = $resolved.Disk
    $diskPath = Get-WorkbenchDiskPath -Number $disk.Number
    $what = Format-WorkbenchDisk -Drive $drive -Disk $disk

    if (-not $PSCmdlet.ShouldProcess($what, 'Sync, unmount in the distro, detach from WSL and bring the disk back online')) { return }

    $devices = @(Find-WorkbenchDistroDevice -Distro $cfg.Distro -Uuid $drive.FilesystemUuid)
    if ($devices.Count -gt 1) {
        throw "More than one device inside the distro carries the configured filesystem UUID. Refusing to eject."
    }

    if ($devices.Count -eq 1) {
        $dev = $devices[0]
        if (-not [string]::IsNullOrEmpty($dev.MountPoint)) {
            if (-not [string]::Equals($dev.MountPoint, $drive.MountPoint, [StringComparison]::Ordinal)) {
                throw "The drive is mounted at '$($dev.MountPoint)', not at the configured mount point. Not touching it."
            }
            $sync = Invoke-WslDistro -Distro $cfg.Distro -User 'root' -Command @('sync')
            if ($sync.ExitCode -ne 0) { throw "sync failed inside the distro (exit $($sync.ExitCode)). Nothing was detached." }
            $um = Invoke-WslDistro -Distro $cfg.Distro -User 'root' -Command @('umount', $drive.MountPoint)
            if ($um.ExitCode -ne 0) { throw "umount failed (exit $($um.ExitCode)): $($um.Output -join ' '). The drive is busy or in use; nothing was detached." }
        }
        $detach = Invoke-WslHost -ArgumentList @('--unmount', $diskPath)
        if ($detach.ExitCode -ne 0) { throw "wsl --unmount failed (exit $($detach.ExitCode)): $($detach.Output -join ' ')" }
    } else {
        Write-Warning "The drive is not attached to WSL; only the Windows online state will be restored."
    }

    if ($disk.IsOffline) {
        Set-WorkbenchDiskOffline -Number $disk.Number -Offline $false
    }

    [pscustomobject]@{
        Name       = $drive.Name
        DiskNumber = $disk.Number
        Detached   = ($devices.Count -eq 1)
        Online     = $true
    }
}
