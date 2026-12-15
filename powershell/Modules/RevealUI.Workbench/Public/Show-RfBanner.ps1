#Requires -Version 7.0

function Show-RfBanner {
    <#
    .SYNOPSIS
        Print the workbench banner for a shell profile.
    .DESCRIPTION
        The command list comes from the module's real exports. It never calls
        wsl.exe, so it is fast, and it never throws: a missing config is
        reported on one line. It stays silent when output is redirected or the
        session is not interactive, unless -Force is given.
    #>
    [CmdletBinding()]
    param(
        [switch]$Force,
        [string]$ConfigPath
    )

    if (-not $Force) {
        if ([Console]::IsOutputRedirected -or -not [Environment]::UserInteractive) { return }
    }

    $version = [string]$MyInvocation.MyCommand.Module.Version
    $line2 = ''
    try {
        $cfg = Get-WorkbenchConfig -ConfigPath $ConfigPath
        $line2 = "WSL: $($cfg.Distro). Run rf-wsl-status for health."
    } catch {
        $line2 = "Config: $($_.Exception.Message)"
    }
    Write-Host ''
    Write-Host 'RevealUI Workbench ' -ForegroundColor Green -NoNewline
    Write-Host $version -ForegroundColor DarkGray
    Write-Host $line2
    Write-Host 'Commands: ' -NoNewline
    $names = @($script:ExportedAliases.Keys)
    for ($i = 0; $i -lt $names.Count; $i++) {
        Write-Host $names[$i] -ForegroundColor Yellow -NoNewline
        if ($i -lt ($names.Count - 1)) { Write-Host ' | ' -NoNewline }
    }
    Write-Host ''
    Write-Host ''
}
