#Requires -Version 7.0

function Restart-RfWsl {
    <#
    .SYNOPSIS
        Stop and start the configured WSL distro (rf-wsl-restart).
    .DESCRIPTION
        Default: terminate only the configured distro, then start it again.
        -Full runs wsl --shutdown instead, which stops every distro and the
        whole WSL VM and detaches any attached drive. Run Dismount-RfDrive
        first if a drive is attached.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [switch]$Full,
        [string]$ConfigPath
    )

    $cfg = Get-WorkbenchTarget -ConfigPath $ConfigPath
    $action = if ($Full) { 'Shut down all of WSL (every distro, detaches attached drives) and start the configured distro' } else { 'Terminate and start the WSL distro' }
    if (-not $PSCmdlet.ShouldProcess($cfg.Distro, $action)) { return }

    if ($Full) {
        $stop = Invoke-WslHost -ArgumentList @('--shutdown')
    } else {
        $stop = Invoke-WslHost -ArgumentList @('--terminate', $cfg.Distro)
    }
    if ($stop.ExitCode -ne 0) { throw "Stopping WSL failed (exit $($stop.ExitCode)): $($stop.Output -join ' ')" }

    $start = Invoke-WslDistro -Distro $cfg.Distro -Command @('true')
    if ($start.ExitCode -ne 0) { throw "Starting '$($cfg.Distro)' failed (exit $($start.ExitCode)): $($start.Output -join ' ')" }
    [pscustomobject]@{ Distro = $cfg.Distro; Running = $true; Full = [bool]$Full }
}
