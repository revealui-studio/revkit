#Requires -Version 7.0

# The only place in the module that starts wsl.exe. Two doors:
#   Invoke-WslDistro  distro level commands, always pinned with -d <distro>
#   Invoke-WslHost    host level wsl.exe verbs (attach, detach, list, terminate)
# Both go through Invoke-WslNative, which tests replace with a mock.

$script:AllowedHostVerbs = @('--mount', '--unmount', '--terminate', '--shutdown', '--list')

function Invoke-WslNative {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$ArgumentList)

    $lines = @(& wsl.exe @ArgumentList 2>&1)
    $code = $LASTEXITCODE
    $clean = [System.Collections.Generic.List[string]]::new()
    foreach ($line in $lines) {
        # wsl.exe can write UTF-16, which arrives with a NUL after every character.
        $s = [string]$line
        if ($s.IndexOf([char]0) -ge 0) { $s = $s.Replace([string][char]0, '') }
        $clean.Add($s.TrimEnd([char]13, [char]10))
    }
    return [pscustomobject]@{ ExitCode = $code; Output = $clean.ToArray() }
}

function Invoke-WslHost {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$ArgumentList)

    if ($ArgumentList.Count -eq 0 -or ($script:AllowedHostVerbs -cnotcontains $ArgumentList[0])) {
        throw "Invoke-WslHost refuses '$($ArgumentList -join ' ')': only $($script:AllowedHostVerbs -join ', ') are host level verbs. Distro commands go through Invoke-WslDistro."
    }
    return Invoke-WslNative -ArgumentList $ArgumentList
}

function Invoke-WslDistro {
    <#
    .SYNOPSIS
        Run one program inside the named distro, never through a shell, always with -d.
    .DESCRIPTION
        -Environment hands values to the program through WSLENV for this one
        call only and restores the process environment afterwards. Values never
        appear in the argument list.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Distro,
        [Parameter(Mandatory)][string[]]$Command,
        [string]$User,
        [hashtable]$Environment
    )

    if (-not (Test-WorkbenchToken -Value $Distro -ExtraAllowed '._-' -MaxLength 64)) {
        throw 'Invoke-WslDistro needs a valid distro name; refusing to call wsl.exe without one.'
    }
    $wslArgs = @('-d', $Distro)
    if (-not [string]::IsNullOrEmpty($User)) {
        if (-not (Test-WorkbenchToken -Value $User -ExtraAllowed '._-' -MaxLength 32)) { throw 'Invoke-WslDistro got an invalid user name.' }
        $wslArgs += @('-u', $User)
    }
    $wslArgs += '--exec'
    $wslArgs += $Command

    if ($null -eq $Environment -or $Environment.Count -eq 0) {
        return Invoke-WslNative -ArgumentList $wslArgs
    }

    $names = @($Environment.Keys | ForEach-Object { [string]$_ })
    foreach ($n in $names) {
        if (-not (Test-WorkbenchToken -Value $n -ExtraAllowed '_' -MaxLength 40)) { throw "Invalid environment variable name '$n'." }
    }
    $saved = @{}
    foreach ($n in ($names + 'WSLENV')) { $saved[$n] = [Environment]::GetEnvironmentVariable($n) }
    try {
        foreach ($n in $names) { [Environment]::SetEnvironmentVariable($n, [string]$Environment[$n]) }
        $forward = $names -join ':'
        $prior = $saved['WSLENV']
        $combined = if ([string]::IsNullOrEmpty($prior)) { $forward } else { $prior + ':' + $forward }
        [Environment]::SetEnvironmentVariable('WSLENV', $combined)
        return Invoke-WslNative -ArgumentList $wslArgs
    } finally {
        foreach ($n in $saved.Keys) { [Environment]::SetEnvironmentVariable($n, $saved[$n]) }
    }
}

function Get-WorkbenchDistroList {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    $res = Invoke-WslHost -ArgumentList @('--list', '--quiet')
    if ($res.ExitCode -ne 0) { throw "wsl.exe --list failed (exit $($res.ExitCode)). Is WSL installed?" }
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($line in $res.Output) {
        $t = ([string]$line).Trim()
        if ($t.Length -gt 0) { $names.Add($t) }
    }
    return $names.ToArray()
}
