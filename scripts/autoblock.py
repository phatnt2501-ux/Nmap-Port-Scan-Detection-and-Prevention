#!/usr/bin/env python3
"""autoblock.py - tu dong chan IP quet cong dua tren canh bao cua Suricata/Snort.

Luong xu ly:  Suricata (eve.json) --> autoblock.py --> nftables set co timeout

Tinh nang an toan:
  * whitelist + protected_networks: khong bao gio chan IP trong danh sach nay
  * cooldown: khong chan lap lai cung 1 IP trong thoi gian ngan
  * max_blocks_per_minute: gioi han toc do chan, phong truong hop gia mao IP nguon
    hoac decoy (nmap -D) khien he thong chan hang loat IP vo toi
  * moi phan tu blacklist co timeout -> tu go sau block_seconds
  * dry-run: chi ghi log, khong goi nft

Vi du:
  sudo ./autoblock.py --config /etc/nmap-ids/autoblock.json          # chay that
  ./autoblock.py --config c.json --replay eve.json --dry-run         # thu voi file mau
  ./autoblock.py --config c.json --format fast --eve /var/log/snort/alert_fast.txt
"""
import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from collections import deque

DEFAULTS = {
    "eve_path": "/var/log/suricata/eve.json",
    "sid_ranges": [[1000001, 1000099], [2000001, 2000099]],
    "block_seconds": 600,
    "cooldown_seconds": 60,
    "max_blocks_per_minute": 20,
    "whitelist": ["127.0.0.0/8", "::1/128"],
    "protected_networks": [],
    "nft_family": "inet",
    "nft_table": "ids",
    "nft_set4": "blacklist4",
    "nft_set6": "blacklist6",
    "action_log": "/var/log/autoblock.jsonl",
}

# Dong alert dang "fast" (Suricata fast.log / Snort alert_fast), vi du:
# 10/23/2026-12:00:00.1  [**] [1:1000001:2] LOCAL NMAP FIN scan [**] [Classification: ...] [Priority: 2] {TCP} 10.0.1.10:44144 -> 10.0.2.10:80
FAST_RE = re.compile(
    r"\[\*\*\]\s*\[\d+:(?P<sid>\d+):\d+\]\s*\"?(?P<msg>.*?)\"?\s*\[\*\*\].*?"
    r"\{\w+\}\s*(?P<src>[0-9A-Fa-f:.]+?):\d+\s*->"
)


def load_config(path):
    cfg = dict(DEFAULTS)
    if path:
        with open(path, encoding="utf-8") as f:
            cfg.update({k: v for k, v in json.load(f).items() if not k.startswith("_")})
    cfg["_whitelist"] = [ipaddress.ip_network(x, strict=False) for x in cfg["whitelist"]]
    cfg["_protected"] = [ipaddress.ip_network(x, strict=False) for x in cfg["protected_networks"]]
    return cfg


def in_nets(ip, nets):
    return any(ip.version == n.version and ip in n for n in nets)


def sid_wanted(sid, ranges):
    return any(lo <= sid <= hi for lo, hi in ranges)


def parse_line(line, fmt):
    """Tra ve dict(src, sid, signature) hoac None neu dong khong phai alert phu hop."""
    if fmt == "eve":
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            return None
        if ev.get("event_type") != "alert":
            return None
        alert = ev.get("alert", {})
        return {
            "src": ev.get("src_ip"),
            "sid": int(alert.get("signature_id", 0)),
            "signature": alert.get("signature", ""),
            "event_ts": ev.get("timestamp"),
        }
    m = FAST_RE.search(line)
    if not m:
        return None
    return {"src": m.group("src"), "sid": int(m.group("sid")),
            "signature": m.group("msg"), "event_ts": None}


class Blocker:
    def __init__(self, cfg, dry_run=False):
        self.cfg = cfg
        self.dry_run = dry_run
        self.last_block = {}              # ip(str) -> epoch lan chan gan nhat
        self.recent = deque()             # epoch cac lan chan trong 60s gan day
        self.log_fp = None
        if cfg.get("action_log"):
            try:
                os.makedirs(os.path.dirname(cfg["action_log"]) or ".", exist_ok=True)
                self.log_fp = open(cfg["action_log"], "a", buffering=1, encoding="utf-8")
            except OSError as e:
                print(f"[!] Khong mo duoc action_log: {e}", file=sys.stderr)

    def _log(self, **rec):
        rec["ts"] = round(time.time(), 6)
        rec["dry_run"] = self.dry_run
        line = json.dumps(rec, ensure_ascii=False)
        print(line, flush=True)
        if self.log_fp:
            self.log_fp.write(line + "\n")

    def _nft_add(self, ip):
        c = self.cfg
        setname = c["nft_set4"] if ip.version == 4 else c["nft_set6"]
        elem = "{ %s timeout %ds }" % (ip, int(c["block_seconds"]))
        cmd = ["nft", "add", "element", c["nft_family"], c["nft_table"], setname, elem]
        if self.dry_run:
            return True, "dry-run: " + " ".join(cmd)
        r = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return r.returncode == 0, (r.stderr or r.stdout).strip()

    def handle(self, info, now=None):
        """Xu ly 1 canh bao. Tra ve ten hanh dong (de test)."""
        now = now if now is not None else time.time()
        c = self.cfg
        if not info or not sid_wanted(info["sid"], c["sid_ranges"]):
            return "ignore"
        try:
            ip = ipaddress.ip_address(info["src"])
        except (ValueError, TypeError):
            return "bad_ip"
        key = str(ip)
        if in_nets(ip, c["_whitelist"]):
            self._log(action="skip_whitelist", ip=key, sid=info["sid"])
            return "skip_whitelist"
        if in_nets(ip, c["_protected"]):
            self._log(action="skip_protected", ip=key, sid=info["sid"])
            return "skip_protected"
        if now - self.last_block.get(key, 0) < c["cooldown_seconds"]:
            return "cooldown"
        while self.recent and now - self.recent[0] > 60:
            self.recent.popleft()
        if len(self.recent) >= c["max_blocks_per_minute"]:
            self._log(action="skip_ratelimit", ip=key, sid=info["sid"])
            return "skip_ratelimit"
        ok, msg = self._nft_add(ip)
        self.last_block[key] = now
        self.recent.append(now)
        self._log(action="block" if ok else "block_failed", ip=key, sid=info["sid"],
                  signature=info["signature"], event_ts=info.get("event_ts"),
                  block_seconds=c["block_seconds"], detail=msg)
        return "block" if ok else "block_failed"


def follow(path, poll=0.2):
    """tail -F: tu mo lai neu file bi xoay vong (logrotate) hoac bi cat ngan."""
    f = None
    inode = None
    while True:
        if f is None:
            try:
                f = open(path, encoding="utf-8", errors="replace")
                f.seek(0, os.SEEK_END)
                inode = os.fstat(f.fileno()).st_ino
            except FileNotFoundError:
                time.sleep(1)
                continue
        line = f.readline()
        if line:
            yield line
            continue
        time.sleep(poll)
        try:
            st = os.stat(path)
            if st.st_ino != inode or st.st_size < f.tell():
                f.close()
                f = None
        except FileNotFoundError:
            f.close()
            f = None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", help="duong dan file JSON cau hinh")
    ap.add_argument("--eve", help="ghi de eve_path (hoac file fast log neu --format fast)")
    ap.add_argument("--format", choices=["eve", "fast"], default="eve")
    ap.add_argument("--replay", metavar="FILE", help="doc file tu dau roi thoat (de test)")
    ap.add_argument("--dry-run", action="store_true", help="khong goi nft, chi ghi log")
    args = ap.parse_args()

    cfg = load_config(args.config)
    if args.eve:
        cfg["eve_path"] = args.eve
    b = Blocker(cfg, dry_run=args.dry_run)

    if args.replay:
        with open(args.replay, encoding="utf-8", errors="replace") as f:
            for line in f:
                b.handle(parse_line(line, args.format))
        return 0

    if os.geteuid() != 0 and not args.dry_run:
        print("[!] Can chay bang root (hoac them --dry-run).", file=sys.stderr)
        return 1
    print(f"[*] autoblock dang theo doi {cfg['eve_path']} (format={args.format}, "
          f"dry_run={args.dry_run})", file=sys.stderr)
    try:
        for line in follow(cfg["eve_path"]):
            b.handle(parse_line(line, args.format))
    except KeyboardInterrupt:
        print("\n[*] Dung.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
