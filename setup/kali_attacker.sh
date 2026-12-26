#!/usr/bin/env bash
# Chuan bi may Kali (attacker). Chay: sudo ./setup/kali_attacker.sh
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Chay bang sudo." >&2; exit 1; }
apt-get update -y
apt-get install -y nmap hping3 python3-scapy tcpdump chrony curl netcat-traditional openssh-client
systemctl enable --now chrony 2>/dev/null || true
echo "[OK] Da cai nmap, hping3, scapy, tcpdump, chrony."
echo "     Dong bo gio voi may IPS: dat chung 1 nguon NTP, hoac chinh --offset khi chay analyze.py"
