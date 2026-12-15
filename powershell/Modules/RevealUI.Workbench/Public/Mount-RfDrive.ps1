#Requires -Version 7.0

function Mount-RfDrive {
    <#
    .SYNOPSIS
        Attach a configured external drive to WSL and mount it in the distro (rf-drive-mount).
    .DESCRIPTION
        The drive is named, never numbered. The current disk number is looked up
        at run time from the disk serial in the local config, and the command
        refuses unless exactly one disk matches. After attach it checks the
        ext4 UUID inside the distro before it mounts anything. Sequence: take
        the disk offline in Windows, wsl --mount --bare, verify identity in the
        distro, mount. If the identity check fails the attach is undone. It
        never runs a format or repair step.
        Needs an elevated PowerShell (Set-Disk).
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

    if (-not $PSCmdlet.ShouldProcess($what, 'Take the disk offline in Windows, attach it to WSL and mount it')) { return }

    $existing = @(Find-WorkbenchDistroDevice -Distro $cfg.Distro -Uuid $drive.FilesystemUuid)
    $attachedNow = $false
    $tookOffline = $false
    $undo = {
        $un = Invoke-WslHost -ArgumentList @('--unmount', $diskPath)
        if ($un.ExitCode -ne 0) { throw "wsl --unmount exited $($un.ExitCode)" }
        if ($tookOffline) { Set-WorkbenchDiskOffline -Number $disk.Number -Offline $false }
    }

    if ($existing.Count -eq 0) {
        if (-not $disk.IsOffline) {
            Set-WorkbenchDiskOffline -Number $disk.Number -Offline $true
            $tookOffline = $true
        }
        $attach = Invoke-WslHost -ArgumentList @('--mount', $diskPath, '--bare')
        if ($attach.ExitCode -ne 0) {
            if ($tookOffline) {
                try { Set-WorkbenchDiskOffline -Number $disk.Number -Offline $false } catch { Write-Warning "Could not put disk $($disk.Number) back online: $($_.Exception.Message)" }
            }
            throw "wsl --mount failed for $what (exit $($attach.ExitCode)): $($attach.Output -join ' ')"
        }
        $attachedNow = $true
        $existing = @(Find-WorkbenchDistroDevice -Distro $cfg.Distro -Uuid $drive.FilesystemUuid)
    }

    try {
        if ($existing.Count -ne 1) {
            throw "Expected exactly one device with the configured filesystem UUID inside the distro, found $($existing.Count). Nothing was mounted."
        }
        $dev = $existing[0]
        if (-not [string]::Equals($dev.FsType, 'ext4', [StringComparison]::Ordinal)) {
            throw "The device with the configured UUID is '$($dev.FsType)', not ext4. Nothing was mounted."
        }
        if (-not [string]::IsNullOrEmpty($drive.Label) -and -not [string]::Equals($dev.Label, $drive.Label, [StringComparison]::Ordinal)) {
            throw "The device with the configured UUID has a different label than the config. Nothing was mounted."
        }
        if (-not [string]::IsNullOrEmpty($dev.MountPoint)) {
            if (-not [string]::Equals($dev.MountPoint, $drive.MountPoint, [StringComparison]::Ordinal)) {
                throw "The drive is already mounted at '$($dev.MountPoint)', not at the configured mount point. Not touching it."
            }
        } else {
            $mk = Invoke-WslDistro -Distro $cfg.Distro -User 'root' -Command @('mkdir', '-p', $drive.MountPoint)
            if ($mk.ExitCode -ne 0) { throw "Could not create '$($drive.MountPoint)' in the distro (exit $($mk.ExitCode))." }
            $mt = Invoke-WslDistro -Distro $cfg.Distro -User 'root' -Command @('mount', '-t', 'ext4', '-U', $drive.FilesystemUuid, $drive.MountPoint)
            if ($mt.ExitCode -ne 0) { throw "mount failed inside the distro (exit $($mt.ExitCode)): $($mt.Output -join ' ')" }
        }
    } catch {
        $problem = $_.Exception.Message
        if (-not $attachedNow) { throw $problem }
        $undoError = $null
        try { & $undo } catch { $undoError = $_.Exception.Message }
        if ($null -eq $undoError) {
            $tail = if ($tookOffline) { " The attach was undone and the disk is back online." } else { " The attach was undone." }
            throw ($problem + $tail)
        }
        throw "$problem The automatic undo also failed ($undoError). Run Dismount-RfDrive $($drive.Name) or wsl --unmount, then bring the disk back online in Windows."
    }

    [pscustomobject]@{
        Name       = $drive.Name
        DiskNumber = $disk.Number
        MountPoint = $drive.MountPoint
        Distro     = $cfg.Distro
    }
}
