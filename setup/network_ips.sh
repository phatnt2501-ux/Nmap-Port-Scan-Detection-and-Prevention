#!/usr/bin/env bash
# Chuan bi mang cho may IPS/router: bat IP forwarding va tat offload tren cac NIC.
# Cach dung: sudo ./setup/network_ips.sh eth1 eth2
# (Tat offload KHONG ben vung qua khoi dong lai; chay lai script sau khi reboot.)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Chay bang sudo." >&2; exit 1; }
[ "$#" -ge 1 ] || { echo "Cach dung: $0 <nic1> [nic2 ...]" >&2; exit 2; }

echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-nmap-ids-forward.conf
sysctl --system >/dev/null
echo "[+] ip_forward = $(sysctl -n net.ipv4.ip_forward)"

for nic in "$@"; do
  ip link show "$nic" >/dev/null 2>&1 || { echo "[!] Khong thay NIC $nic" >&2; continue; }
  ethtool -K "$nic" rx off tx off sg off tso off gso off gro off lro off 2>/dev/null || true
  echo "[+] Da tat offload tren $nic"
done
