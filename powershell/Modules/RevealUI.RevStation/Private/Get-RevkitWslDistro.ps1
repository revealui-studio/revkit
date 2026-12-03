#Requires -Version 7.0
#Requires -PSEdition Core

function Get-RevkitWslDistro {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $fromEnv = [Environment]::GetEnvironmentVariable('REVEALUI_WSL_DISTRO')
    if (-not [string]::IsNullOrWhiteSpace($fromEnv)) {
        return $fromEnv.Trim()
    }
    return 'Ubuntu-26.04-C'
}
