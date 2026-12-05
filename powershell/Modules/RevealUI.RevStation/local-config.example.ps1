# Copy this file to local-config.ps1 (gitignored) and fill in your values.
# local-config.ps1 is dot-sourced by Mount-WSLDev at runtime.

# Your Sandbox SSD serial number — find it with: Get-Disk | Select-Object Number, SerialNumber
$DevDriveSerial = 'YOUR-SSD-SERIAL-HERE'

# WSL distro used by wsls, wslr, secret, wslstat, wslmounts, and Mount-WSLDev:
# set the REVEALUI_WSL_DISTRO environment variable, or write the distro name
# as a single line in wsl-distro.local (gitignored) next to this module.
# There is no built-in default. List installed names with: wsl --list --quiet
