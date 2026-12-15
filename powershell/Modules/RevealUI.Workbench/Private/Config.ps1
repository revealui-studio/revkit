#Requires -Version 7.0

# Local, untracked configuration. Nothing personal is stored in this repo: the
# distro, the refusal list, the drives and the vault settings all come from a
# JSON file the operator keeps outside the checkout.

function Get-WorkbenchConfigPath {
    [CmdletBinding()]
    [OutputType([string])]
    param([string]$ConfigPath)

    if (-not [string]::IsNullOrWhiteSpace($ConfigPath)) { return $ConfigPath }
    $fromEnv = [Environment]::GetEnvironmentVariable('REVEALUI_WORKBENCH_CONFIG')
    if (-not [string]::IsNullOrWhiteSpace($fromEnv)) { return $fromEnv }
    return (Join-Path (Join-Path $HOME '.revealui') 'workbench.json')
}

function Get-WorkbenchProperty {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Get-WorkbenchConfig {
    <#
    .SYNOPSIS
        Load and validate the local workbench config. Fails clearly when it is missing or wrong.
    #>
    [CmdletBinding()]
    param([string]$ConfigPath)

    $path = Get-WorkbenchConfigPath -ConfigPath $ConfigPath
    $fix = "Copy workbench.example.json from the RevealUI.Workbench module folder to that path, edit the values for this machine, and keep the file out of git."
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Workbench config not found at '$path'. $fix"
    }
    try {
        $raw = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "Workbench config at '$path' is not valid JSON: $($_.Exception.Message)"
    }

    $version = Get-WorkbenchProperty $raw 'schemaVersion'
    if ($version -ne 1) { throw "Workbench config at '$path' needs schemaVersion 1. $fix" }

    $distro = [string](Get-WorkbenchProperty $raw 'distro')
    if (-not (Test-WorkbenchToken -Value $distro -ExtraAllowed '._-' -MaxLength 64)) {
        throw "Workbench config 'distro' must be one WSL distro name (letters, digits, dot, dash, underscore). Set it in '$path'."
    }

    $forbidden = [System.Collections.Generic.List[string]]::new()
    foreach ($f in @(Get-WorkbenchProperty $raw 'forbiddenDistros')) {
        if ($null -eq $f) { continue }
        if ([string]::IsNullOrWhiteSpace([string]$f)) { throw "Workbench config 'forbiddenDistros' holds an empty name." }
        $forbidden.Add([string]$f)
    }
    foreach ($f in $forbidden) {
        if ([string]::Equals($f, $distro, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Workbench config 'distro' is '$distro', which the same file lists in 'forbiddenDistros'. Refusing to continue."
        }
    }

    $drives = [System.Collections.Generic.List[object]]::new()
    $seenNames = @{}
    $seenSerials = @{}
    foreach ($d in @(Get-WorkbenchProperty $raw 'drives')) {
        if ($null -eq $d) { continue }
        $name = [string](Get-WorkbenchProperty $d 'name')
        if (-not (Test-WorkbenchToken -Value $name -ExtraAllowed '._-' -MaxLength 40)) {
            throw "Workbench config: every drive needs a 'name' of letters, digits, dot, dash or underscore."
        }
        $serial = ([string](Get-WorkbenchProperty $d 'serial')).Trim()
        if ($serial.Length -eq 0) { throw "Workbench config: drive '$name' needs a 'serial' (the disk serial number Windows reports)." }
        $uuid = [string](Get-WorkbenchProperty $d 'filesystemUuid')
        if (-not (Test-WorkbenchUuid -Value $uuid)) { throw "Workbench config: drive '$name' needs 'filesystemUuid' (the ext4 UUID, hex digits and dashes)." }
        $mountPoint = [string](Get-WorkbenchProperty $d 'mountPoint')
        if (-not (Test-WorkbenchMountPoint -Value $mountPoint)) { throw "Workbench config: drive '$name' needs 'mountPoint' as an absolute path under /mnt/ (letters, digits, dot, dash, underscore)." }
        $guid = [string](Get-WorkbenchProperty $d 'partitionGuid')
        if (-not [string]::IsNullOrEmpty($guid) -and -not (Test-WorkbenchUuid -Value $guid.Trim('{', '}'))) {
            throw "Workbench config: drive '$name' has a 'partitionGuid' that is not a GUID."
        }
        $label = [string](Get-WorkbenchProperty $d 'label')
        $lname = $name.ToLowerInvariant()
        if ($seenNames.ContainsKey($lname)) { throw "Workbench config: drive name '$name' is listed twice." }
        $lserial = $serial.ToLowerInvariant()
        if ($seenSerials.ContainsKey($lserial)) { throw "Workbench config: drive serial for '$name' is already used by another drive." }
        $seenNames[$lname] = $true
        $seenSerials[$lserial] = $true
        $drives.Add([pscustomobject]@{
            Name           = $name
            Serial         = $serial
            PartitionGuid  = $guid.Trim('{', '}')
            FilesystemUuid = $uuid
            Label          = $label
            MountPoint     = $mountPoint
        })
    }

    $vault = Get-WorkbenchProperty $raw 'vault'
    $vaultCommand = [string](Get-WorkbenchProperty $vault 'command')
    if ([string]::IsNullOrEmpty($vaultCommand)) { $vaultCommand = 'revvault' }
    if (-not (Test-WorkbenchToken -Value $vaultCommand -ExtraAllowed '._-' -MaxLength 40)) {
        throw "Workbench config: vault.command must be one program name with no path."
    }
    $prefixes = [System.Collections.Generic.List[string]]::new()
    foreach ($p in @(Get-WorkbenchProperty $vault 'allowedPathPrefixes')) {
        if ($null -eq $p) { continue }
        if ([string]::IsNullOrWhiteSpace([string]$p)) { throw "Workbench config: vault.allowedPathPrefixes holds an empty prefix." }
        $prefixes.Add([string]$p)
    }

    $doctor = [string](Get-WorkbenchProperty $raw 'doctorCommand')
    if ([string]::IsNullOrEmpty($doctor)) { $doctor = 'rf-doctor.sh' }
    if (-not (Test-WorkbenchToken -Value $doctor -ExtraAllowed '._-' -MaxLength 40)) {
        throw "Workbench config: doctorCommand must be one program name with no path."
    }

    return [pscustomobject]@{
        ConfigPath          = $path
        Distro              = $distro
        ForbiddenDistros    = $forbidden.ToArray()
        Drives              = $drives.ToArray()
        VaultCommand        = $vaultCommand
        VaultPathPrefixes   = $prefixes.ToArray()
        DoctorCommand       = $doctor
        LegacyAliases       = ((Get-WorkbenchProperty $raw 'legacyAliases') -eq $true)
    }
}

function Get-WorkbenchTarget {
    <#
    .SYNOPSIS
        Load the config and confirm the configured distro is installed. Every command starts here.
    #>
    [CmdletBinding()]
    param([string]$ConfigPath)

    $cfg = Get-WorkbenchConfig -ConfigPath $ConfigPath
    $installed = @(Get-WorkbenchDistroList)
    $found = $false
    foreach ($n in $installed) {
        if ([string]::Equals($n, $cfg.Distro, [StringComparison]::Ordinal)) { $found = $true; break }
    }
    if (-not $found) {
        $shown = if ($installed.Count -eq 0) { '(none)' } else { $installed -join ', ' }
        throw "WSL distro '$($cfg.Distro)' from the workbench config is not installed. Installed: $shown."
    }
    return $cfg
}

function Test-WorkbenchLegacyAliasesEnabled {
    [CmdletBinding()]
    [OutputType([bool])]
    param([string]$ConfigPath)
    try {
        $path = Get-WorkbenchConfigPath -ConfigPath $ConfigPath
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $false }
        $raw = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        return ((Get-WorkbenchProperty $raw 'legacyAliases') -eq $true)
    } catch {
        return $false
    }
}
