#Requires -Version 7.0
<#
.SYNOPSIS
    Install the RevealUI.Workbench module for the current user (run it yourself, in PowerShell 7).
.DESCRIPTION
    - Copies the module to <ModulesPath>\RevealUI.Workbench\<version>, a versioned
      folder, so a profile can import one pinned version.
    - Moves an old RevealUI.RevStation folder found in <ModulesPath> into a dated
      backup folder under <BackupPath> (it is moved, never deleted).
    - Never overwrites your local config. With -InitConfig it copies the example
      config to the config path only when no config exists yet.
    - Does not edit your profile. It prints the two lines to put in it.
    Supports -WhatIf. Needs no administrator rights.
.PARAMETER ModulesPath
    Defaults to the user PowerShell modules folder under Documents.
.PARAMETER BackupPath
    Defaults to a backups folder under the .revealui folder in your home.
.PARAMETER ConfigPath
    Defaults to REVEALUI_WORKBENCH_CONFIG, else workbench.json under the .revealui folder in your home.
.PARAMETER InitConfig
    Copy the example config to the config path if there is no config yet.
.PARAMETER Force
    Replace an already installed copy of the same version.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [string]$ModulesPath,
    [string]$BackupPath,
    [string]$ConfigPath,
    [switch]$InitConfig,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

$source = Join-Path (Join-Path $PSScriptRoot 'Modules') 'RevealUI.Workbench'
$manifestPath = Join-Path $source 'RevealUI.Workbench.psd1'
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw "Module source not found at '$source'. Run this script from a revkit checkout." }
$manifest = Import-PowerShellDataFile -LiteralPath $manifestPath
$version = [string]$manifest.ModuleVersion

if ([string]::IsNullOrWhiteSpace($ModulesPath)) {
    $ModulesPath = Join-Path (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PowerShell') 'Modules'
}
if ([string]::IsNullOrWhiteSpace($BackupPath)) {
    $BackupPath = Join-Path (Join-Path $HOME '.revealui') 'backups'
}
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $fromEnv = [Environment]::GetEnvironmentVariable('REVEALUI_WORKBENCH_CONFIG')
    $ConfigPath = if (-not [string]::IsNullOrWhiteSpace($fromEnv)) { $fromEnv } else { Join-Path (Join-Path $HOME '.revealui') 'workbench.json' }
}

$moduleRoot = Join-Path $ModulesPath 'RevealUI.Workbench'
$target = Join-Path $moduleRoot $version
if ((Test-Path -LiteralPath $target) -and -not $Force) {
    throw "RevealUI.Workbench $version is already installed at '$target'. Re-run with -Force to replace it."
}

$legacy = Join-Path $ModulesPath 'RevealUI.RevStation'
$backupDir = $null
if (Test-Path -LiteralPath $legacy) {
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $backupDir = Join-Path $BackupPath ('RevealUI.RevStation-' + $stamp)
    if ($PSCmdlet.ShouldProcess($legacy, "Move the old module to '$backupDir'")) {
        $null = New-Item -ItemType Directory -Path $BackupPath -Force
        Move-Item -LiteralPath $legacy -Destination $backupDir
        Write-Host "Old RevealUI.RevStation moved to $backupDir"
    }
}

$installed = $false
if ($PSCmdlet.ShouldProcess($target, "Install RevealUI.Workbench $version")) {
    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Recurse -Force }
    $skip = @('workbench.json', 'workbench.local.json', '.gitignore')
    foreach ($file in (Get-ChildItem -LiteralPath $source -Recurse -File -Force)) {
        if ($skip -contains $file.Name) { continue }
        if ($file.Name.EndsWith('.local.json', [StringComparison]::Ordinal)) { continue }
        $relative = [IO.Path]::GetRelativePath($source, $file.FullName)
        $dest = Join-Path $target $relative
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $dest) -Force
        Copy-Item -LiteralPath $file.FullName -Destination $dest
    }
    $installed = $true
    Write-Host "Installed RevealUI.Workbench $version to $target"
}

$configExists = Test-Path -LiteralPath $ConfigPath -PathType Leaf
if (-not $configExists) {
    if ($InitConfig) {
        if ($PSCmdlet.ShouldProcess($ConfigPath, 'Create the local config from the example')) {
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $ConfigPath) -Force
            Copy-Item -LiteralPath (Join-Path $source 'workbench.example.json') -Destination $ConfigPath
            Write-Host "Created $ConfigPath from the example. Edit it for this machine before use."
        }
    } else {
        Write-Warning "No local config at '$ConfigPath'. Re-run with -InitConfig or copy workbench.example.json there, then edit it. The commands refuse to run without it."
    }
}

Write-Host ''
Write-Host 'Add these lines to your PowerShell profile (replace any old banner lines):'
Write-Host "    Import-Module RevealUI.Workbench -RequiredVersion $version"
Write-Host '    Show-RfBanner'
Write-Host 'Then open a new PowerShell window.'

[pscustomobject]@{
    Version     = $version
    Target      = $target
    Installed   = $installed
    LegacyBackup = $backupDir
    ConfigPath  = $ConfigPath
    ConfigFound = (Test-Path -LiteralPath $ConfigPath -PathType Leaf)
}
