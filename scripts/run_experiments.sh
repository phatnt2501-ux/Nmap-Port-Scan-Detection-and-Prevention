#!/usr/bin/env bash
# run_experiments.sh - CHAY TREN KALI. Tu dong chay ma tran thuc nghiem Nmap
# va ghi moc thoi gian tung luot vao experiment_log.csv de analyze.py doi chieu.
#
# Vi du:
#   export TARGET=10.0.2.10 IPS_SSH=ips@10.0.1.1 TAG=ids
#   sudo -E ./scripts/run_experiments.sh
#
# Bien moi truong (co gia tri mac dinh):
#   TARGET        (bat buoc) IP victim, phai la dai IP rieng
#   IPS_SSH       user@host may IPS: de flush blacklist giua cac luot + do lech dong ho
#                 (can ssh key khong mat khau va sudo khong hoi mat khau tren may do)
#   TAG           nhan thuc nghiem: baseline | ids | ips ...        (mac dinh: run)
#   SCANS         kieu quet, bo dau '-'                    (mac dinh: "sS sF sN sX sA sM sT")
#   TIMINGS       muc -T                                        (mac dinh: "3 4")
#   PORTS         dai cong                                      (mac dinh: 1-1000)
#   SLOW_TIMINGS  muc -T cham, vi du "0 1" (chay voi SLOW_PORTS, rat lau)
#   SLOW_PORTS    dai cong cho quet cham                        (mac dinh: 1-30)
#   REPEAT        so lan lap moi to hop                         (mac dinh: 3)
#   EVASION       1 = chay them cac bien the ne tranh           (mac dinh: 1)
#   COOLDOWN      giay nghi giua cac luot                       (mac dinh: 12)
#   NMAP_TIMEOUT  gioi han giay moi luot                        (mac dinh: 600)
#   OUTDIR        thu muc ket qua                               (mac dinh: results)
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib_lab.sh
source "$HERE/lib_lab.sh"

TARGET="${TARGET:?Dat TARGET=<ip victim>}"
IPS_SSH="${IPS_SSH:-}"
TAG="${TAG:-run}"
SCANS="${SCANS:-sS sF sN sX sA sM sT}"
TIMINGS="${TIMINGS:-3 4}"
PORTS="${PORTS:-1-1000}"
SLOW_TIMINGS="${SLOW_TIMINGS:-}"
SLOW_PORTS="${SLOW_PORTS:-1-30}"
REPEAT="${REPEAT:-3}"
EVASION="${EVASION:-1}"
COOLDOWN="${COOLDOWN:-12}"
NMAP_TIMEOUT="${NMAP_TIMEOUT:-600}"

require_private_target
command -v nmap >/dev/null || { echo "[!] Chua cai nmap" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "[!] Chay bang sudo -E (nmap -sS/-sF/... can root)" >&2; exit 1; }

init_run_dir
RUN_N=0
OFFSET=$(measure_offset)
echo "$OFFSET" > "$RUN_DIR/clock_offset.txt"
echo "[*] Thu muc ket qua: $RUN_DIR   (lech dong ho IPS-Kali = ${OFFSET}s)"
reset_between

# run_one <nhan> <kieu-quet> <T> <cong> [tham-so-nmap-them...]
run_one() {
  local label="$1" sopt="$2" t="$3" ports="$4"; shift 4
  local extra=("$@")
  RUN_N=$((RUN_N + 1))
  local id; id="${TAG}-$(printf '%03d' "$RUN_N")"
  local gnmap="$RUN_DIR/nmap/${id}.gnmap"
  local start end rc open listed timed=0

  start=$(date +%s.%N)
  timeout "$NMAP_TIMEOUT" nmap "-$sopt" "-T$t" -p "$ports" -n -Pn \
      ${extra[@]+"${extra[@]}"} -oG "$gnmap" "$TARGET" >/dev/null 2>&1
  rc=$?
  end=$(date +%s.%N)
  [ "$rc" -eq 124 ] && timed=1

  open=$(grep -o '/open/' "$gnmap" 2>/dev/null | wc -l)
  listed=$(grep '^Host:' "$gnmap" 2>/dev/null | sed 's/.*Ports: //; s/\tIgnored.*//' | tr ',' '\n' | grep -c '/' || true)
  echo "$id,$TAG,attack,$label,T$t,$ports,$TARGET,$start,$end,$open,$listed,$timed," >> "$CSV"
  awk -v id="$id" -v l="$label" -v t="$t" -v o="$open" -v li="$listed" -v s="$start" -v e="$end" -v to="$timed" \
      'BEGIN{printf "  %-8s %-14s -T%s  open=%-3s listed=%-4s %6.1fs%s\n", id, l, t, o, li, e-s, (to? "  (HET GIO)":"")}'
  reset_between
}

echo "[*] === Ma tran chinh ==="
for _ in $(seq 1 "$REPEAT"); do
  for t in $TIMINGS; do
    for s in $SCANS; do
      run_one "$s" "$s" "$t" "$PORTS"
    done
  done
done

if [ -n "$SLOW_TIMINGS" ]; then
  echo "[*] === Quet cham (cong $SLOW_PORTS) ==="
  for t in $SLOW_TIMINGS; do
    for s in $SCANS; do
      run_one "$s" "$s" "$t" "$SLOW_PORTS"
    done
  done
fi

if [ "$EVASION" = "1" ]; then
  echo "[*] === Bien the ne tranh ==="
  # dinh dang: nhan | kieu-quet | tham-so-them | dai-cong (rong = PORTS)
  EVASION_CASES=(
    "sF+frag|sF|-f|"
    "sS+mtu16|sS|--mtu 16|"
    "sS+decoy5|sS|-D RND:5|"
    "sX+datalen25|sX|--data-length 25|"
    "sS+srcport53|sS|-g 53|"
    "sS+delay2s|sS|--scan-delay 2s|1-100"
    "sF+delay2s|sF|--scan-delay 2s|1-100"
  )
  for case_ in "${EVASION_CASES[@]}"; do
    IFS='|' read -r label sopt extra eports <<< "$case_"
    read -ra extra_arr <<< "$extra"
    run_one "$label" "$sopt" 3 "${eports:-$PORTS}" "${extra_arr[@]}"
  done
fi

echo "[OK] Xong $RUN_N luot. Nhat ky: $CSV"
echo "     Chep $CSV va $RUN_DIR/clock_offset.txt sang may IPS roi chay scripts/analyze.py"
