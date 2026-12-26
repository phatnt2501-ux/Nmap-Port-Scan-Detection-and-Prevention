#!/usr/bin/env bash
# Cai dat may IDS/IPS (Ubuntu Server 22.04/24.04). Chay: sudo ./setup/install_ids.sh
# Bien moi truong tuy chon:
#   HOME_NET=10.0.2.0/24    dai mang can bao ve
#   USE_OISF_PPA=1          dung PPA ppa:oisf/suricata-stable (ban moi hon repo Ubuntu)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Chay bang sudo." >&2; exit 1; }

REPO="$(cd "$(dirname "$0")/.." && pwd)"
HOME_NET="${HOME_NET:-10.0.2.0/24}"

echo "[1/6] Cai goi"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
if [ "${USE_OISF_PPA:-0}" = "1" ]; then
  apt-get install -y software-properties-common
  add-apt-repository -y ppa:oisf/suricata-stable
  apt-get update -y
fi
apt-get install -y suricata jq nftables python3 ethtool tcpdump chrony

echo "[2/6] Tat service suricata mac dinh (se chay bang lab-mode.sh)"
systemctl disable --now suricata 2>/dev/null || true

echo "[3/6] Chep rule + cau hinh"
install -d /etc/nmap-ids /opt/nmap-ids /etc/suricata/rules
install -m 0644 "$REPO"/config/suricata/*.rules /etc/suricata/rules/
install -m 0644 "$REPO"/config/ids-blacklist.nft "$REPO"/config/nfqueue.nft /etc/nmap-ids/
[ -f /etc/nmap-ids/autoblock.json ] || install -m 0644 "$REPO"/config/autoblock.json /etc/nmap-ids/
[ -f /etc/nmap-ids/lab.env ]        || install -m 0644 "$REPO"/config/lab.env /etc/nmap-ids/
install -m 0755 "$REPO"/scripts/autoblock.py "$REPO"/scripts/lab-mode.sh /opt/nmap-ids/
ln -sf /opt/nmap-ids/lab-mode.sh /usr/local/bin/lab-mode

echo "[4/6] Dat HOME_NET=$HOME_NET trong suricata.yaml (co sao luu)"
YAML=/etc/suricata/suricata.yaml
[ -f "$YAML.orig" ] || cp "$YAML" "$YAML.orig"
sed -i -E "s|^(\s*)HOME_NET:.*|\1HOME_NET: \"[${HOME_NET}]\"|" "$YAML"
sed -i -E "s|^(\s*)EXTERNAL_NET:.*|\1EXTERNAL_NET: \"!\$HOME_NET\"|" "$YAML"
grep -nE "^\s*(HOME_NET|EXTERNAL_NET):" "$YAML"

echo "[5/6] Dang ky service autoblock"
install -m 0644 "$REPO"/config/systemd/autoblock.service /etc/systemd/system/autoblock.service
systemctl daemon-reload
echo "    (chua bat: sua /etc/nmap-ids/autoblock.json roi 'systemctl enable --now autoblock')"

echo "[6/6] Kiem tra cau hinh Suricata voi rule cua du an"
suricata -T -c "$YAML" -S /etc/suricata/rules/local.rules -v || {
  echo "[!] Suricata bao loi - xem docs/01-dung-lab.md muc Xu ly loi" >&2; exit 1; }
suricata -T -c "$YAML" -S /etc/suricata/rules/local-ips.rules -v

cat <<EOF

[OK] Xong. Buoc tiep theo:
  1. sudo ./setup/network_ips.sh eth1 eth2      (bat forwarding, tat offload)
  2. sua /etc/nmap-ids/autoblock.json (whitelist, protected_networks) va /etc/nmap-ids/lab.env (IDS_IFACE)
  3. sudo lab-mode ids   hoac   sudo lab-mode ips
  4. sudo systemctl enable --now autoblock
EOF
