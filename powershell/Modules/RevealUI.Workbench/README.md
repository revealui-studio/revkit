# RevealUI.Workbench

A thin Windows PowerShell layer for a WSL development workstation. PowerShell does
only the work that has to happen on Windows: attaching and detaching external
drives and starting or stopping the distro. Everything else (vault reads,
service checks, health) runs as Linux commands inside the pinned distro, shared
with the rest of the fleet tooling, so no logic is written twice.

This repository is public. The module is generic. Every value that belongs to one
machine lives in a local config file that is never committed.

## Commands

| Command | Alias | What it does |
| --- | --- | --- |
| Start-RfWsl | rf-wsl-start | Start the configured distro |
| Restart-RfWsl | rf-wsl-restart | Terminate and start the configured distro (-Full runs wsl --shutdown) |
| Get-RfWslStatus | rf-wsl-status | The doctor: distro, drives, vault, module version |
| Get-RfDrive | rf-drive-list | List the disks Windows sees (use it to fill in the config) |
| Mount-RfDrive | rf-drive-mount | Attach a named drive to WSL and mount it |
| Dismount-RfDrive | rf-drive-eject | Sync, unmount, detach and bring the disk back online |
| Get-RfSecret | rf-secret-get | Read one named secret; returns a SecureString |
| Show-RfHelp | rf-help | List the commands that exist |
| Show-RfBanner | | Profile banner, generated from the real exports |

The old short names (wsls, wslr, wslstat, wslmount, wslunmount, secret, wslhelp)
exist only when the local config sets legacyAliases to true.

The old wslsync command was retired on purpose. Nothing in the Workbench copies
out of WSL onto C:, and there is no stub for it.

## Local config

Default path: the workbench.json file in the .revealui folder of your home
directory. Override with the REVEALUI_WORKBENCH_CONFIG environment variable or
the -ConfigPath parameter on any command. Start from workbench.example.json
(placeholders only). The commands fail with a clear message if the file is missing.

| Key | Meaning |
| --- | --- |
| schemaVersion | Always 1 |
| distro | The one WSL distro every command is pinned to with wsl.exe -d |
| forbiddenDistros | Distro names the module must never run against; the config is refused if distro is on this list |
| drives | One entry per external drive, see below |
| vault.command | The vault program inside the distro (default revvault) |
| vault.allowedPathPrefixes | Optional. When set, secret paths must start with one of them |
| doctorCommand | The Linux doctor inside the distro (default rf-doctor.sh) |
| legacyAliases | true to also export the old short names |

A drive entry has name, serial, filesystemUuid, mountPoint (under /mnt/), and
optionally partitionGuid and label. Run Get-RfDrive to read the serial number
Windows reports. Find the filesystem UUID with lsblk -f inside the distro.

## Safety model

- Every distro command goes through one function that always passes -d <distro>
  and starts the program directly, never through a shell. The distro must be
  installed and must not be on the forbidden list.
- Drives are named, never numbered. The disk number is looked up at run time by
  serial number. The command refuses when zero or more than one disk match, when
  the disk is a system or boot disk, or when a visible partition GUID does not
  match. After attach, the ext4 UUID is verified inside the distro before any
  mount. A failed verification undoes the attach.
- Eject first checks that the device at the configured mount point has the
  configured UUID, and stops before detaching when the mount is busy.
- Mount and eject ask for confirmation and support -WhatIf. They run no repair
  or format step of any kind.
- Secrets: one entry per call, no folders or wildcards, no environment export,
  no clipboard, nothing printed. The path reaches the vault through the
  environment of a single call, never inside a command string. To give a secret
  to a program, use the Linux side tools inside the distro.

## Install

Run the installer yourself from a revkit checkout in PowerShell 7:

    pwsh -File ./powershell/Install-Workbench.ps1 -InitConfig -WhatIf
    pwsh -File ./powershell/Install-Workbench.ps1 -InitConfig

It installs to a versioned folder, moves an old RevealUI.RevStation folder from
the same modules folder into a dated backup folder (never deletes it), never
overwrites an existing config, and prints the two profile lines to add:

    Import-Module RevealUI.Workbench -RequiredVersion <version>
    Show-RfBanner

The Linux doctor is shell/bin/rf-doctor.sh. The revkit bootstrap installs it into
the distro as rf-doctor.sh.

## Tests

    Invoke-Pester ./tests/powershell/Workbench*.Tests.ps1

Tests mock every call to wsl.exe and to the Windows disk cmdlets, and use made-up
distros, disks and drives.
