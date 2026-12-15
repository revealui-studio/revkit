#Requires -Version 7.0

# Plain string checks used to validate config values and arguments before they
# reach a native command. No pattern matching: characters are tested one by one.

function Test-WorkbenchToken {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [string]$Value,
        [string]$ExtraAllowed = '',
        [int]$MaxLength = 64
    )
    if ([string]::IsNullOrEmpty($Value) -or $Value.Length -gt $MaxLength) { return $false }
    foreach ($ch in $Value.ToCharArray()) {
        if ([int]$ch -gt 127) { return $false }
        if ([char]::IsLetterOrDigit($ch)) { continue }
        if ($ExtraAllowed.IndexOf($ch) -ge 0) { continue }
        return $false
    }
    return $true
}

function Test-WorkbenchUuid {
    [CmdletBinding()]
    [OutputType([bool])]
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value) -or $Value.Length -lt 8 -or $Value.Length -gt 40) { return $false }
    foreach ($ch in $Value.ToCharArray()) {
        if ($ch -eq '-') { continue }
        if (-not [Uri]::IsHexDigit($ch)) { return $false }
    }
    return $true
}

function Test-WorkbenchMountPoint {
    [CmdletBinding()]
    [OutputType([bool])]
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return $false }
    if (-not $Value.StartsWith('/mnt/', [StringComparison]::Ordinal)) { return $false }
    $rest = $Value.Substring(5)
    if ($rest.Length -eq 0) { return $false }
    foreach ($segment in $rest.Split('/')) {
        if ($segment -ceq '.' -or $segment -ceq '..') { return $false }
        if (-not (Test-WorkbenchToken -Value $segment -ExtraAllowed '._-' -MaxLength 64)) { return $false }
    }
    return $true
}

function Test-WorkbenchSecretPath {
    <#
    .SYNOPSIS
        Return $null when the path names exactly one vault entry, else the reason it does not.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return 'the path is empty' }
    if ($Path.Length -gt 256) { return 'the path is longer than 256 characters' }
    foreach ($ch in $Path.ToCharArray()) {
        if ([int]$ch -lt 32 -or [int]$ch -eq 127) { return 'the path contains a control character' }
    }
    if ($Path.StartsWith('-', [StringComparison]::Ordinal)) { return 'the path starts with a dash and could be read as an option' }
    if ($Path.StartsWith('/', [StringComparison]::Ordinal)) { return 'the path must be relative to the vault store' }
    if ($Path.EndsWith('/', [StringComparison]::Ordinal)) { return 'the path names a folder; name one secret' }
    if ($Path.IndexOfAny([char[]]@('*', '?', '[', ']')) -ge 0) { return 'the path contains a wildcard character; name one secret' }
    foreach ($segment in $Path.Split('/')) {
        if ($segment.Length -eq 0) { return 'the path contains an empty segment' }
        if ($segment -ceq '.' -or $segment -ceq '..') { return 'the path contains a dot segment' }
    }
    return $null
}

function Test-WorkbenchTextEqual {
    [CmdletBinding()]
    [OutputType([bool])]
    param([string]$Left, [string]$Right)
    if ($null -eq $Left -or $null -eq $Right) { return $false }
    return [string]::Equals($Left.Trim(), $Right.Trim(), [StringComparison]::OrdinalIgnoreCase)
}
