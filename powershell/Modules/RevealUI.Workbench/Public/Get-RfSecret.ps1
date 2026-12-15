#Requires -Version 7.0

function Get-RfSecret {
    <#
    .SYNOPSIS
        Read one named secret from the vault inside the distro (rf-secret-get).
    .DESCRIPTION
        Returns exactly one value, as a SecureString unless -AsPlainText is
        given. The path names one entry: folders, wildcards, dot segments and
        control characters are refused. The path reaches the vault through the
        environment of one wsl.exe call, never inside a command string, and the
        value is never printed, copied to the clipboard or exported as an
        environment variable. To give a secret to a program, use the Linux side
        tools (with-secrets or the vault run command) inside the distro.
    .PARAMETER Path
        The vault entry, relative to the store. Passed by the caller; the module
        ships no vault paths.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Path,
        [switch]$AsPlainText,
        [string]$ConfigPath
    )

    $why = Test-WorkbenchSecretPath -Path $Path
    if ($null -ne $why) { throw "Refusing the secret path: $why." }

    $cfg = Get-WorkbenchTarget -ConfigPath $ConfigPath
    if ($cfg.VaultPathPrefixes.Count -gt 0) {
        $ok = $false
        foreach ($p in $cfg.VaultPathPrefixes) {
            if ($Path.StartsWith($p, [StringComparison]::Ordinal)) { $ok = $true; break }
        }
        if (-not $ok) { throw 'Refusing the secret path: it is outside vault.allowedPathPrefixes in the workbench config.' }
    }

    # One fixed script. The vault program and the path arrive as environment
    # variables, so nothing a caller types is ever parsed as shell text.
    $script = '"$RF_VAULT_CMD" get --json "$RF_SECRET_PATH"'
    $res = Invoke-WslDistro -Distro $cfg.Distro -Command @('bash', '-lc', $script) -Environment @{ RF_VAULT_CMD = $cfg.VaultCommand; RF_SECRET_PATH = $Path }

    $doc = $null
    try { $doc = (($res.Output -join [string][char]10).Trim() | ConvertFrom-Json -ErrorAction Stop) } catch { $doc = $null }
    if ($null -eq $doc) { throw "The vault did not return a usable answer for that path (exit $($res.ExitCode))." }
    $err = Get-WorkbenchProperty $doc 'error'
    if (-not [string]::IsNullOrEmpty([string]$err)) { throw "The vault reported an error for that path (exit $($res.ExitCode))." }
    $value = Get-WorkbenchProperty $doc 'value'
    if ($value -isnot [string] -or $value.Length -eq 0) { throw "The vault returned no single value for that path (exit $($res.ExitCode))." }

    if ($AsPlainText) { return $value }
    return (ConvertTo-SecureString -String $value -AsPlainText -Force)
}
