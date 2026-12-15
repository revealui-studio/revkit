#Requires -Version 7.0

function Show-RfHelp {
    <#
    .SYNOPSIS
        List the workbench commands that exist, with their aliases (rf-help).
    .DESCRIPTION
        Generated from the module's real exports, so it can never list a command
        that is missing.
    #>
    [CmdletBinding()]
    param()

    foreach ($alias in $script:ExportedAliases.Keys) {
        $target = $script:ExportedAliases[$alias]
        $synopsis = ''
        try { $synopsis = [string](Get-Help -Name $target -ErrorAction Stop).Synopsis } catch { $synopsis = '' }
        [pscustomobject]@{
            Alias       = $alias
            Command     = $target
            Description = $synopsis.Trim()
        }
    }
}
