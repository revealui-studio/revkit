# Optional WSL DNS drop-in for systemd-resolved
#
# Default: OFF. RevKit does not install this file unless you opt in.
# Leaving it off keeps the DNS that Windows already provides to the distro
# (and avoids changing VPN or split-DNS behavior).
#
# If you opt in, systemd-resolved is configured to query 1.1.1.1 and 9.9.9.9,
# with 8.8.8.8 as fallback. Those are public resolvers. Queries may leave your
# network path, which can break split-DNS / corporate VPN name resolution and
# has a privacy impact (resolver operators can see queried names).
#
# This is useful when /etc/wsl.conf sets generateResolvConf=false and the
# distro has no resolver of its own.
#
# Opt in:
#   REVKIT_WSL_DNS=1 sudo bash shell/setup-wsl-boot.sh
#   REVKIT_WSL_DNS=1 bash bootstrap.sh
#   Or answer y to the prompt when those scripts are run interactively.
#
# Remove:
#   bash bootstrap.sh --revert
#     (removes the DNS drop-in only and reloads systemd-resolved)
#   sudo bash shell/setup-wsl-boot.sh --revert
#     (full WSL boot revert, including the DNS drop-in)
#   Or delete /etc/systemd/resolved.conf.d/10-wsl-dns.conf and run
#   systemctl try-reload-or-restart systemd-resolved
