#Requires -Version 7.0

function Start-RfWsl {
    <#
    .SYNOPSIS
        Start the configured WSL distro (rf-wsl-start).
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$ConfigPath)

    $cfg = Get-WorkbenchTarget -ConfigPath $ConfigPath
    if (-not $PSCmdlet.ShouldProcess($cfg.Distro, 'Start the WSL distro')) { return }
    $res = Invoke-WslDistro -Distro $cfg.Distro -Command @('true')
    if ($res.ExitCode -ne 0) { throw "Starting '$($cfg.Distro)' failed (exit $($res.ExitCode)): $($res.Output -join ' ')" }
    [pscustomobject]@{ Distro = $cfg.Distro; Running = $true }
}
