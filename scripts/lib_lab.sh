#!/usr/bin/env bash
# Ham dung chung cho run_experiments.sh va gen_benign_traffic.sh (chay tren may Kali).
# Duoc "source", khong chay truc tiep.

CSV_HEADER="run_id,tag,kind,scan,timing,ports,target,start,end,open_ports,listed_ports,timed_out,note"

# Chi cho phep muc tieu thuoc dai IP rieng (RFC 1918): tranh quet nham ra Internet.
is_private() {
  [[ "$1" =~ ^10\. || "$1" =~ ^192\.168\. || "$1" =~ ^172\.(1[6-9]|2[0-9]|3[01])\. ]]
}

require_private_target() {
  if ! is_private "$TARGET"; then
    echo "[!] Tu choi: TARGET=$TARGET khong thuoc dai IP rieng. Chi chay trong lab cua ban." >&2
    exit 1
  fi
}

ssh_ips() { ssh -o BatchMode=yes -o ConnectTimeout=5 "$IPS_SSH" "$@"; }

# Do lech dong ho: offset = gio_may_IPS - gio_Kali (giay). 0 neu khong co IPS_SSH.
measure_offset() {
  [ -n "${IPS_SSH:-}" ] || { echo 0; return; }
  local t0 t1 ts
  t0=$(date +%s.%N); ts=$(ssh_ips 'date +%s.%N' 2>/dev/null || true); t1=$(date +%s.%N)
  if [ -z "$ts" ]; then echo 0; return; fi
  awk -v a="$t0" -v b="$t1" -v s="$ts" 'BEGIN{printf "%.3f", s-(a+b)/2}'
}

# Xoa blacklist tren may IPS + cho cac cua so threshold het han
reset_between() {
  if [ -n "${IPS_SSH:-}" ]; then
    ssh_ips 'sudo lab-mode flush' >/dev/null 2>&1 || echo "[!] Khong flush duoc blacklist qua ssh" >&2
  fi
  sleep "${COOLDOWN:-12}"
}

init_run_dir() {  # $1 = thu muc co san (tuy chon). Tao RUN_DIR va CSV
  RUN_DIR="${RUN_DIR:-${OUTDIR:-results}/${TAG:-run}-$(date +%Y%m%d-%H%M%S)}"
  mkdir -p "$RUN_DIR/nmap"
  CSV="$RUN_DIR/experiment_log.csv"
  [ -f "$CSV" ] || echo "$CSV_HEADER" > "$CSV"
  # Con tro toi thu muc moi nhat cua TAG nay, de gen_benign_traffic.sh ghi chung 1 file CSV
  echo "$RUN_DIR" > "${OUTDIR:-results}/latest-${TAG:-run}" 2>/dev/null || true
}
