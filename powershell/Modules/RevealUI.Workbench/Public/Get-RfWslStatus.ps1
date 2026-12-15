#Requires -Version 7.0

function Get-RfWslStatus {
    <#
    .SYNOPSIS
        The workbench doctor (rf-wsl-status): distro, drives, vault and module version.
    .DESCRIPTION
        Read only. It never starts the distro. The Linux half is the
        rf-doctor.sh script that revkit installs inside the distro; this command
        only adds what Linux cannot see (Windows disks, module versions). The
        result has an Issues list; Healthy is true when it is empty.
    #>
    [CmdletBinding()]
    param([string]$ConfigPath)

    $cfg = Get-WorkbenchTarget -ConfigPath $ConfigPath
    $issues = [System.Collections.Generic.List[string]]::new()

    $running = $false
    $ls = Invoke-WslHost -ArgumentList @('--list', '--running', '--quiet')
    if ($ls.ExitCode -eq 0) {
        foreach ($line in $ls.Output) {
            if ([string]::Equals(([string]$line).Trim(), $cfg.Distro, [StringComparison]::Ordinal)) { $running = $true }
        }
    }
    if (-not $running) { $issues.Add("Distro '$($cfg.Distro)' is not running. Run Start-RfWsl (rf-wsl-start).") }

    $doctor = $null
    if ($running) {
        $cmd = @($cfg.DoctorCommand, '--json', '--vault-command', $cfg.VaultCommand)
        foreach ($d in $cfg.Drives) { $cmd += @('--mount', $d.MountPoint) }
        $res = Invoke-WslDistro -Distro $cfg.Distro -Command $cmd
        if ($res.ExitCode -ne 0) {
            $issues.Add("The Linux doctor '$($cfg.DoctorCommand)' is not available in the distro (exit $($res.ExitCode)). Re-run the revkit bootstrap inside the distro.")
        } else {
            try { $doctor = (($res.Output -join [string][char]10) | ConvertFrom-Json -ErrorAction Stop) } catch { $issues.Add('The Linux doctor did not return JSON.') }
        }
    }

    $vaultOk = $false
    $mountedPaths = @{}
    if ($null -ne $doctor) {
        $vault = Get-WorkbenchProperty $doctor 'vault'
        $vaultOk = ((Get-WorkbenchProperty $vault 'found') -eq $true) -and ((Get-WorkbenchProperty $vault 'responds') -eq $true)
        if (-not $vaultOk) { $issues.Add("The vault command '$($cfg.VaultCommand)' is not found or does not respond inside the distro.") }
        foreach ($m in @(Get-WorkbenchProperty $doctor 'mounts')) {
            if ($null -ne $m) { $mountedPaths[[string](Get-WorkbenchProperty $m 'path')] = ((Get-WorkbenchProperty $m 'mounted') -eq $true) }
        }
    }

    $disks = @()
    try { $disks = @(Get-WorkbenchDisk) } catch { $issues.Add("Windows disks could not be read: $($_.Exception.Message)") }
    $driveRows = foreach ($d in $cfg.Drives) {
        $hits = @($disks | Where-Object { Test-WorkbenchTextEqual -Left $_.SerialNumber -Right $d.Serial })
        $mounted = $false
        if ($mountedPaths.ContainsKey($d.MountPoint)) { $mounted = $mountedPaths[$d.MountPoint] }
        if ($hits.Count -gt 1) { $issues.Add("Drive '$($d.Name)' is ambiguous: $($hits.Count) disks report its serial number.") }
        [pscustomobject]@{
            Name       = $d.Name
            Connected  = ($hits.Count -ge 1)
            Offline    = ($hits.Count -eq 1 -and $hits[0].IsOffline)
            Mounted    = $mounted
            MountPoint = $d.MountPoint
        }
    }

    $loaded = $MyInvocation.MyCommand.Module.Version
    $newest = $loaded
    foreach ($m in @(Get-Module -Name RevealUI.Workbench -ListAvailable)) {
        if ($m.Version -gt $newest) { $newest = $m.Version }
    }
    $current = ($loaded -ge $newest)
    if (-not $current) { $issues.Add("A newer RevealUI.Workbench ($newest) is installed than the one loaded ($loaded). Start a new shell.") }

    $status = [pscustomobject]@{
        Distro        = $cfg.Distro
        Running       = $running
        VaultOk       = $vaultOk
        Drives        = @($driveRows)
        ModuleVersion = [string]$loaded
        ModuleCurrent = $current
        Issues        = $issues.ToArray()
        Healthy       = ($issues.Count -eq 0)
    }
    $status.PSObject.TypeNames.Insert(0, 'RevealUI.Workbench.Status')
    return $status
}
