@{
    RootModule           = 'RevealUI.Workbench.psm1'
    ModuleVersion        = '0.1.0'
    GUID                 = '54c4372a-aae2-4ab8-bab8-9b5f8496ba89'
    Author               = 'RevealUI Studio'
    CompanyName          = 'RevealUI'
    Copyright            = '(c) RevealUI Studio. All rights reserved.'
    Description          = 'Thin Windows layer for a WSL dev workstation: pinned distro, drives by identity, narrow secret reads. Generic; every machine value lives in a local config file.'
    PowerShellVersion    = '7.0'
    CompatiblePSEditions = @('Core')

    FunctionsToExport = @(
        'Start-RfWsl'
        'Restart-RfWsl'
        'Get-RfWslStatus'
        'Get-RfDrive'
        'Mount-RfDrive'
        'Dismount-RfDrive'
        'Get-RfSecret'
        'Show-RfHelp'
        'Show-RfBanner'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = '*'

    PrivateData = @{
        PSData = @{
            Tags = @('WSL', 'RevealUI', 'Workbench')
        }
    }
}
