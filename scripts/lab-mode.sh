#!/usr/bin/env bash
# lab-mode.sh - chuyen nhanh giua cac che do cua may IDS/IPS
#   sudo lab-mode.sh ids      Suricata sniff thu dong tren IDS_IFACE, rule canh bao
#   sudo lab-mode.sh ips      Suricata inline (NFQUEUE), rule drop
#   sudo lab-mode.sh off      dung Suricata va go hang doi NFQUEUE (giu blacklist)
#   sudo lab-mode.sh status   xem trang thai
#   sudo lab-mode.sh flush    xoa blacklist (dung giua cac luot thu nghiem)
set -euo pipefail

ENVF="${LAB_ENV:-/etc/nmap-ids/lab.env}"
[ -f "$ENVF" ] || ENVF="$(cd "$(dirname "$0")/.." && pwd)/config/lab.env"
# shellcheck disable=SC1090
source "$ENVF"

CONF_DIR="/etc/nmap-ids"
[ -d "$CONF_DIR" ] || CONF_DIR="$(cd "$(dirname "$0")/.." && pwd)/config"
PIDFILE=/run/suricata-lab.pid

need_root() { [ "$(id -u)" -eq 0 ] || { echo "Can chay bang root (sudo)." >&2; exit 1; }; }

stop_suricata() {
  if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
    kill "$(cat "$PIDFILE")"
    for _ in $(seq 1 20); do kill -0 "$(cat "$PIDFILE")" 2>/dev/null || break; sleep 0.5; done
  fi
  rm -f "$PIDFILE"
}

ensure_blacklist() {
  nft list table inet ids >/dev/null 2>&1 || nft -f "$CONF_DIR/ids-blacklist.nft"
}

wait_ready() {
  for _ in $(seq 1 60); do
    if grep -q "engine started" "$LOG_DIR/suricata.log" 2>/dev/null &&
       [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
      echo "[+] Suricata san sang."; return 0
    fi
    sleep 1
  done
  echo "[!] Suricata chua bao 'engine started' sau 60s. Xem $LOG_DIR/suricata.log" >&2
  return 1
}

start_suricata() {  # $1 = file rule, $2.. = tham so them
  local rules="$1"; shift
  : > "$LOG_DIR/suricata.log" 2>/dev/null || true
  # -k none: bo qua kiem tra checksum (card ao hay bat checksum offload)
  # -S: chi nap file rule nay, bo qua rule-files trong suricata.yaml
  suricata -c "$SURICATA_CONF" -S "$RULES_DIR/$rules" -k none \
           -l "$LOG_DIR" --pidfile "$PIDFILE" -D "$@"
  wait_ready
}

case "${1:-status}" in
  ids)
    need_root; stop_suricata; ensure_blacklist
    nft delete table inet ipsq 2>/dev/null || true
    start_suricata local.rules -i "$IDS_IFACE"
    echo "[+] Che do IDS (sniff $IDS_IFACE, chi canh bao)."
    ;;
  ips)
    need_root; stop_suricata; ensure_blacklist
    sed "s/__QUEUE__/$QUEUE_NUM/g" "$CONF_DIR/nfqueue.nft" | nft -f -
    start_suricata local-ips.rules -q "$QUEUE_NUM"
    echo "[+] Che do IPS inline (NFQUEUE $QUEUE_NUM, drop)."
    ;;
  off)
    need_root; stop_suricata
    nft delete table inet ipsq 2>/dev/null || true
    echo "[+] Da dung Suricata va go NFQUEUE."
    ;;
  flush)
    need_root
    nft flush set inet ids blacklist4 2>/dev/null || true
    nft flush set inet ids blacklist6 2>/dev/null || true
    echo "[+] Da xoa blacklist."
    ;;
  status)
    if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
      echo "Suricata: dang chay (pid $(cat "$PIDFILE"))"
    else
      echo "Suricata: khong chay"
    fi
    nft list table inet ipsq >/dev/null 2>&1 && echo "NFQUEUE : dang bat" || echo "NFQUEUE : tat"
    echo "--- blacklist4 ---"; nft list set inet ids blacklist4 2>/dev/null || echo "(chua co bang ids)"
    ;;
  *) echo "Cach dung: $0 {ids|ips|off|flush|status}" >&2; exit 2 ;;
esac
