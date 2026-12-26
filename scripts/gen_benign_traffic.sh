#!/usr/bin/env bash
# gen_benign_traffic.sh - CHAY TREN KALI. Tao luu luong HOP LE de do false positive.
# Ghi moc thoi gian vao CUNG experiment_log.csv voi kind=benign.
#
#   export TARGET=10.0.2.10 IPS_SSH=ips@10.0.1.1 TAG=ids
#   ./scripts/gen_benign_traffic.sh
# Mac dinh ghi vao thu muc ket qua MOI NHAT cua cung TAG (do run_experiments.sh tao,
# doc tu results/latest-<TAG>), nen chay ngay sau run_experiments.sh voi cung TAG.
# Muon chi dinh thu cong: RUN_DIR=results/ids-<...> ./scripts/gen_benign_traffic.sh
#
# Victim nen co dich vu: HTTP (80), SSH (22). Metasploitable2 co san.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib_lab.sh
source "$HERE/lib_lab.sh"

TARGET="${TARGET:?Dat TARGET=<ip victim>}"
IPS_SSH="${IPS_SSH:-}"
TAG="${TAG:-run}"
ROUNDS="${ROUNDS:-3}"
COOLDOWN="${COOLDOWN:-12}"
require_private_target
if [ -z "${RUN_DIR:-}" ] && [ -f "${OUTDIR:-results}/latest-$TAG" ]; then
  RUN_DIR="$(cat "${OUTDIR:-results}/latest-$TAG")"
fi
init_run_dir
N=0

# benign <ten> <lenh...>  : chay lenh, ghi cua so thoi gian
benign() {
  local name="$1"; shift
  N=$((N + 1))
  local id; id="${TAG}-B$(printf '%03d' "$N")"
  local start end
  start=$(date +%s.%N)
  "$@" >/dev/null 2>&1 || true
  end=$(date +%s.%N)
  echo "$id,$TAG,benign,$name,-,-,$TARGET,$start,$end,0,0,0," >> "$CSV"
  printf '  %-8s %-16s %5.1fs\n' "$id" "$name" "$(awk -v s="$start" -v e="$end" 'BEGIN{print e-s}')"
  reset_between
}

http_browse()  { for _ in $(seq 1 30); do curl -s -m 3 -o /dev/null "http://$TARGET/"; sleep 0.2; done; }
http_parallel(){ seq 1 40 | xargs -P 10 -I{} curl -s -m 3 -o /dev/null "http://$TARGET/?i={}"; }
ssh_banner()   { for _ in $(seq 1 10); do nc -w 2 "$TARGET" 22 </dev/null; done; }
ping_burst()   { ping -c 20 -i 0.2 -W 1 "$TARGET"; }
small_scan()   { nmap -sT -n -Pn -p 21,22,23,25,80,139,445,3306 "$TARGET"; }
admin_check()  { nmap -sV -n -Pn -p 22,80 "$TARGET"; }

echo "[*] Luu luong hop le -> $CSV"
reset_between
for _ in $(seq 1 "$ROUNDS"); do
  benign http_browse   http_browse
  benign http_parallel http_parallel
  benign ssh_banner    ssh_banner
  benign ping_burst    ping_burst
  benign small_scan_8p small_scan
  benign admin_sV_2p   admin_check
done
echo "[OK] Xong $N cua so luu luong hop le."
