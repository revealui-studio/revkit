#Requires -Version 7.0
Set-StrictMode -Version Latest

foreach ($dir in 'Private', 'Public') {
    $folder = Join-Path $PSScriptRoot $dir
    foreach ($file in (Get-ChildItem -LiteralPath $folder -Filter '*.ps1' -File | Sort-Object Name)) {
        . $file.FullName
    }
}

# rf-object-verb names. The functions use approved PowerShell verbs; the
# rf- names are the commands people type.
$script:ExportedAliases = [ordered]@{
    'rf-wsl-start'   = 'Start-RfWsl'
    'rf-wsl-restart' = 'Restart-RfWsl'
    'rf-wsl-status'  = 'Get-RfWslStatus'
    'rf-drive-list'  = 'Get-RfDrive'
    'rf-drive-mount' = 'Mount-RfDrive'
    'rf-drive-eject' = 'Dismount-RfDrive'
    'rf-secret-get'  = 'Get-RfSecret'
    'rf-help'        = 'Show-RfHelp'
}

# Short legacy names exist only when the local config opts in.
$script:LegacyAliases = [ordered]@{
    'wsls'       = 'Start-RfWsl'
    'wslr'       = 'Restart-RfWsl'
    'wslstat'    = 'Get-RfWslStatus'
    'wslmount'   = 'Mount-RfDrive'
    'wslunmount' = 'Dismount-RfDrive'
    'secret'     = 'Get-RfSecret'
    'wslhelp'    = 'Show-RfHelp'
}
if (Test-WorkbenchLegacyAliasesEnabled) {
    foreach ($k in $script:LegacyAliases.Keys) { $script:ExportedAliases[$k] = $script:LegacyAliases[$k] }
}

foreach ($k in $script:ExportedAliases.Keys) {
    Set-Alias -Name $k -Value $script:ExportedAliases[$k] -Scope Script
}

Export-ModuleMember -Function @(
    'Start-RfWsl'
    'Restart-RfWsl'
    'Get-RfWslStatus'
    'Get-RfDrive'
    'Mount-RfDrive'
    'Dismount-RfDrive'
    'Get-RfSecret'
    'Show-RfHelp'
    'Show-RfBanner'
) -Alias @($script:ExportedAliases.Keys)
