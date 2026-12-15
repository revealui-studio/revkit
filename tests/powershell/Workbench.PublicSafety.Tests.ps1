# The workbench lives in a public repository. These checks keep machine and
# person specific values out of it. They only test generic properties; they do
# not embed any private value themselves.

BeforeAll {
    $script:repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
    $roots = @(
        (Join-Path $script:repo 'powershell/Modules/RevealUI.Workbench'),
        (Join-Path $script:repo 'powershell/Install-Workbench.ps1'),
        (Join-Path $script:repo 'shell/bin/rf-doctor.sh')
    )
    $files = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $roots) {
        if (Test-Path -LiteralPath $r -PathType Container) {
            foreach ($f in (Get-ChildItem -LiteralPath $r -Recurse -File -Force)) { $files.Add($f.FullName) }
        } else { $files.Add($r) }
    }
    foreach ($f in (Get-ChildItem -LiteralPath $PSScriptRoot -Filter 'Workbench*' -File)) {
        # This file lists the strings it looks for, so it cannot scan itself.
        if ($f.Name -ne 'Workbench.PublicSafety.Tests.ps1') { $files.Add($f.FullName) }
    }
    $script:files = $files.ToArray()
}

Describe 'Workbench public repo safety' {
    It 'finds the files to check' {
        $script:files.Count | Should -BeGreaterThan 15
    }

    It 'has only ASCII text, so no em dash, en dash or other special dash' {
        foreach ($f in $script:files) {
            $bytes = [IO.File]::ReadAllBytes($f)
            foreach ($b in $bytes) { if ($b -gt 127) { throw "Non ASCII byte in $f" } }
        }
    }

    It 'contains no Windows user profile path or home directory path' {
        foreach ($f in $script:files) {
            $text = Get-Content -LiteralPath $f -Raw
            foreach ($needle in 'C:\Users', 'c:\users', '/home/', '/Users/', '%USERPROFILE%', 'E:\') {
                $text.IndexOf($needle, [StringComparison]::Ordinal) | Should -Be -1 -Because "$f must not contain $needle"
            }
        }
    }

    It 'uses no regular expressions in module code' {
        $root = Join-Path $script:repo 'powershell/Modules/RevealUI.Workbench'
        foreach ($f in (Get-ChildItem -LiteralPath $root -Recurse -Filter '*.ps1' -File)) {
            $text = Get-Content -LiteralPath $f.FullName -Raw
            foreach ($needle in '-match', '-notmatch', '-replace', '-split', '[regex]', 'Select-String', '-like', '-notlike') {
                $text.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) | Should -Be -1 -Because "$($f.Name) must not use $needle"
            }
        }
    }

    It 'uses neither npm nor npx' {
        foreach ($f in $script:files) {
            $text = (Get-Content -LiteralPath $f -Raw).ToLowerInvariant()
            $text.Contains('npm ') | Should -BeFalse -Because $f
            $text.Contains('npx ') | Should -BeFalse -Because $f
        }
    }

    It 'ships an example config that holds placeholders only' {
        $ex = Get-Content -LiteralPath (Join-Path $script:repo 'powershell/Modules/RevealUI.Workbench/workbench.example.json') -Raw | ConvertFrom-Json
        $ex.distro | Should -BeLike 'example-*'
        foreach ($d in $ex.forbiddenDistros) { $d | Should -BeLike 'example-*' }
        foreach ($d in $ex.drives) {
            $d.name | Should -BeLike 'example-*'
            $d.serial | Should -BeLike 'EXAMPLE-*'
            $d.label | Should -BeLike 'example-*'
            $d.mountPoint | Should -BeLike '/mnt/example-*'
            $d.partitionGuid.Replace('0', '').Replace('-', '') | Should -BeNullOrEmpty
            $d.filesystemUuid.Replace('0', '').Replace('-', '').Replace('1', '') | Should -BeNullOrEmpty
        }
        foreach ($p in $ex.vault.allowedPathPrefixes) { $p | Should -BeLike 'example/*' }
    }

    It 'git-ignores the real config file names inside the module folder' {
        $text = Get-Content -LiteralPath (Join-Path $script:repo 'powershell/Modules/RevealUI.Workbench/.gitignore') -Raw
        $text | Should -BeLike '*workbench.json*'
        $text | Should -BeLike '*workbench.local.json*'
    }

    It 'documents that the old copy-out command was retired on purpose' {
        $readme = Get-Content -LiteralPath (Join-Path $script:repo 'powershell/Modules/RevealUI.Workbench/README.md') -Raw
        $readme | Should -BeLike '*wslsync*retired on purpose*'
    }
}
