# Optional WSL DNS drop-in for systemd-resolved
#
# Default: OFF. RevKit does not install this drop-in unless you opt in.
# The shipped wsl.conf template sets generateResolvConf=true so a fresh
# setup uses Windows-provided DNS (WSL writes /etc/resolv.conf from the
# Windows resolver). That default avoids changing VPN or split-DNS
# behavior. The previous wording that "leaving the drop-in off keeps the
# DNS that Windows already provides" was only true once generateResolvConf
# is true; with generateResolvConf=false and no drop-in, the distro can
# have no working DNS.
#
# If you opt in (REVKIT_WSL_DNS=1, or y at the interactive prompt),
# setup-wsl-boot.sh sets generateResolvConf=false in /etc/wsl.conf,
# installs this drop-in, and points /etc/resolv.conf at the
# systemd-resolved stub (/run/systemd/resolve/stub-resolv.conf).
# systemd-resolved is then configured to query 1.1.1.1 and 9.9.9.9,
# with 8.8.8.8 as fallback. Those are public resolvers. Queries may
# leave your network path, which can break split-DNS / corporate VPN
# name resolution and has a privacy impact (resolver operators can
# see queried names).
#
# Changes to wsl.conf take effect only after `wsl --shutdown` from
# Windows (restarting a single distro is not enough for that file).
#
# Opt in:
#   REVKIT_WSL_DNS=1 sudo bash shell/setup-wsl-boot.sh
#   REVKIT_WSL_DNS=1 bash bootstrap.sh
#   Or answer y to the prompt when those scripts are run interactively.
#   Then run `wsl --shutdown` from Windows.
#
# Remove:
#   bash bootstrap.sh --revert
#     (removes /etc/systemd/resolved.conf.d/10-wsl-dns.conf even if
#     you created that file yourself, and reloads systemd-resolved)
#   sudo bash shell/setup-wsl-boot.sh --revert
#     (full WSL boot revert, including the DNS drop-in, restoring
#     generateResolvConf=true and default resolv.conf behavior)
#   Then run `wsl --shutdown` from Windows.
#   Or delete /etc/systemd/resolved.conf.d/10-wsl-dns.conf and run
#   systemctl try-reload-or-restart systemd-resolved
