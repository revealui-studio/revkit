#Requires -Version 7.0
#Requires -PSEdition Core

function Get-RevkitWslDistributionNames {
    <#
    .SYNOPSIS
        Return installed WSL distro names from wsl.exe --list --quiet.
    .DESCRIPTION
        wsl.exe often writes UTF-16LE to stdout. When that stream is decoded as
        a narrow string, each name arrives with a NUL after every character.
        This helper strips NULs and blank lines. Tests may pass -RawOutput
        instead of calling wsl.exe.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [string[]]$RawOutput
    )

    $lines = @()
    if ($PSBoundParameters.ContainsKey('RawOutput')) {
        $lines = @($RawOutput)
    } else {
        $wsl = Get-Command -Name wsl.exe -ErrorAction SilentlyContinue
        if ($null -eq $wsl) {
            throw 'wsl.exe was not found on PATH. Install WSL, or set REVEALUI_WSL_DISTRO after wsl.exe is available.'
        }
        $lines = @(& wsl.exe --list --quiet 2>&1)
    }

    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($line in $lines) {
        $s = [string]$line
        if ($s.IndexOf([char]0) -ge 0) {
            $s = $s.Replace([string][char]0, '')
        }
        $s = $s.Trim()
        if ($s.Length -eq 0) { continue }
        $names.Add($s)
    }
    return $names.ToArray()
}

function Get-RevkitWslDistro {
    <#
    .SYNOPSIS
        Resolve the WSL distro for wsls, wslr, secret, and related commands.
    .DESCRIPTION
        Uses REVEALUI_WSL_DISTRO if set, otherwise the first non-comment line of
        wsl-distro.local next to the RevealUI.RevStation module (gitignored).
        The name must match `wsl --list --quiet`. There is no default distro
        and no silent fallback. Tests may pass -Name, -ConfigPath, and
        -AvailableDistributions to avoid calling wsl.exe.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [string]$Name,
        [string]$ConfigPath,
        [string[]]$AvailableDistributions
    )

    $how = 'Set REVEALUI_WSL_DISTRO to a name from "wsl --list --quiet", or write that name as a single line in wsl-distro.local next to the RevealUI.RevStation module (that file is gitignored).'

    if (-not $PSBoundParameters.ContainsKey('ConfigPath')) {
        $ConfigPath = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..' 'wsl-distro.local'))
    }

    if (-not $PSBoundParameters.ContainsKey('Name')) {
        $Name = [Environment]::GetEnvironmentVariable('REVEALUI_WSL_DISTRO')
        if ([string]::IsNullOrWhiteSpace($Name) -and -not [string]::IsNullOrWhiteSpace($ConfigPath) -and (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
            $fromFile = Get-Content -LiteralPath $ConfigPath -ErrorAction Stop |
                ForEach-Object { $_.Trim() } |
                Where-Object { $_.Length -gt 0 -and $_ -notmatch '^\s*#' } |
                Select-Object -First 1
            if (-not [string]::IsNullOrWhiteSpace($fromFile)) {
                $Name = $fromFile
            }
        }
    }

    if ($null -eq $Name) { $Name = '' }
    $Name = $Name.Trim()
    if ([string]::IsNullOrWhiteSpace($Name)) {
        throw "No WSL distro is configured. $how"
    }
    if ($Name.IndexOfAny([char[]]@([char]0, "`r", "`n", '/', '\')) -ge 0) {
        throw "The configured WSL distro name is invalid. $how"
    }

    if (-not $PSBoundParameters.ContainsKey('AvailableDistributions')) {
        $AvailableDistributions = @(Get-RevkitWslDistributionNames)
    }

    $matched = $null
    foreach ($listed in @($AvailableDistributions)) {
        if ([string]$listed -ceq $Name) {
            $matched = [string]$listed
            break
        }
    }
    if ($null -eq $matched) {
        $shown = @($AvailableDistributions | ForEach-Object { [string]$_ } | Where-Object { $_.Length -gt 0 })
        $listText = if ($shown.Count -eq 0) { '(none listed by wsl --list --quiet)' } else { $shown -join ', ' }
        throw "WSL distro '$Name' was not found among installed distros: $listText. $how"
    }
    return $matched
}
