#!/usr/bin/env python3
"""selftest.py - kiem tra logic autoblock.py va analyze.py bang du lieu gia.
Khong can Suricata/nft/Kali: chay duoc tren bat ky may nao co python3.
  python3 tests/selftest.py
"""
import csv
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
AUTOBLOCK = os.path.join(ROOT, "scripts", "autoblock.py")
ANALYZE = os.path.join(ROOT, "scripts", "analyze.py")
T0 = 1_800_000_000.0
TZ = timezone(timedelta(hours=7))
ATTACKER = "10.0.1.10"


def iso(t):
    return datetime.fromtimestamp(t, tz=TZ).strftime("%Y-%m-%dT%H:%M:%S.%f%z")


def alert(t, src, sid, sig="LOCAL NMAP test"):
    return json.dumps({"timestamp": iso(t), "event_type": "alert", "src_ip": src,
                       "dest_ip": "10.0.2.10", "alert": {"signature_id": sid, "signature": sig,
                                                         "action": "allowed"}})


def check(cond, msg):
    if not cond:
        print(f"FAIL: {msg}")
        sys.exit(1)
    print(f"ok   : {msg}")


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stdout, r.stderr)
        sys.exit(f"lenh loi: {' '.join(cmd)}")
    return r


def read_jsonl(p):
    with open(p, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def main():
    tmp = tempfile.mkdtemp(prefix="nmap-ids-test-")
    alog = os.path.join(tmp, "actions.jsonl")
    cfg = {"sid_ranges": [[1000001, 1000099], [2000001, 2000099]], "block_seconds": 600,
           "cooldown_seconds": 60, "max_blocks_per_minute": 20,
           "whitelist": ["127.0.0.0/8", "10.0.1.1/32"], "protected_networks": ["10.0.2.0/24"],
           "action_log": alog}
    cfg_path = os.path.join(tmp, "cfg.json")
    json.dump(cfg, open(cfg_path, "w"))

    # ---------------- autoblock.py ----------------
    eve = os.path.join(tmp, "eve.json")
    lines = [
        alert(T0 + 11.5, ATTACKER, 1000001),
        alert(T0 + 12.0, ATTACKER, 1000001),          # trung -> cooldown
        json.dumps({"timestamp": iso(T0 + 12), "event_type": "flow", "src_ip": ATTACKER}),
        alert(T0 + 13, "10.0.1.1", 1000001),           # whitelist
        alert(T0 + 13, "10.0.2.99", 1000001),          # protected
        alert(T0 + 13, "203.0.113.7", 2000005),        # decoy/IP khac -> chan
        alert(T0 + 13, "203.0.113.8", 9999),           # sid ngoai dai
        alert(T0 + 13, "not-an-ip", 1000001),          # IP hong
        alert(T0 + 14, "2001:db8::5", 1000003),        # IPv6 -> chan
        "day khong phai json",
    ]
    open(eve, "w").write("\n".join(lines) + "\n")
    run([PY, AUTOBLOCK, "--config", cfg_path, "--replay", eve, "--dry-run"])
    acts = read_jsonl(alog)
    blocks = [a for a in acts if a["action"] == "block"]
    check(sorted(b["ip"] for b in blocks) == sorted(["2001:db8::5", "203.0.113.7", ATTACKER]),
          "autoblock chan dung 3 IP (attacker, decoy, IPv6), khong chan trung")
    check(any(a["action"] == "skip_whitelist" and a["ip"] == "10.0.1.1" for a in acts),
          "autoblock bo qua IP whitelist")
    check(any(a["action"] == "skip_protected" and a["ip"] == "10.0.2.99" for a in acts),
          "autoblock bo qua IP thuoc protected_networks")
    check(all(a["dry_run"] for a in acts), "che do dry-run duoc ghi trong log")
    check("203.0.113.8" not in {a["ip"] for a in acts}, "sid ngoai dai bi bo qua")
    check("nft add element inet ids blacklist4" in blocks[0]["detail"] or
          "nft add element inet ids blacklist6" in blocks[0]["detail"], "lenh nft dung dinh dang")

    # gioi han toc do
    os.remove(alog)
    cfg2 = dict(cfg, max_blocks_per_minute=2)
    cfg2_path = os.path.join(tmp, "cfg2.json")
    json.dump(cfg2, open(cfg2_path, "w"))
    eve2 = os.path.join(tmp, "eve2.json")
    open(eve2, "w").write("\n".join(alert(T0, f"198.51.100.{i}", 1000001) for i in range(1, 6)) + "\n")
    run([PY, AUTOBLOCK, "--config", cfg2_path, "--replay", eve2, "--dry-run"])
    acts = read_jsonl(alog)
    check(sum(a["action"] == "block" for a in acts) == 2 and
          sum(a["action"] == "skip_ratelimit" for a in acts) == 3,
          "gioi han toc do: 2 lan chan, 3 lan bi tu choi")

    # dinh dang fast.log
    os.remove(alog)
    fast = os.path.join(tmp, "fast.log")
    open(fast, "w").write(
        '10/23/2026-12:00:00.123456  [**] [1:1000002:2] LOCAL NMAP NULL scan (-sN) [**] '
        '[Classification: Attempted Information Leak] [Priority: 2] {TCP} 192.0.2.50:44144 -> 10.0.2.10:80\n'
        '10/23-12:00:01.000000 [**] [1:1000011:2] "LOCAL NMAP FIN scan" [**] '
        '[Classification: Attempted Information Leak] [Priority: 2] {TCP} 192.0.2.51:1 -> 10.0.2.10:2\n')
    run([PY, AUTOBLOCK, "--config", cfg_path, "--replay", fast, "--format", "fast", "--dry-run"])
    ips = sorted(a["ip"] for a in read_jsonl(alog) if a["action"] == "block")
    check(ips == ["192.0.2.50", "192.0.2.51"], "doc duoc dinh dang fast log (Suricata va Snort)")

    # ---------------- analyze.py ----------------
    eve3 = os.path.join(tmp, "eve3.json")
    ev = [
        alert(T0 + 11.5, ATTACKER, 1000001),            # run 1: phat hien sau 1.5s
        alert(T0 + 12.0, ATTACKER, 1000001),
        alert(T0 + 41.0, ATTACKER, 1000003),            # run 2: phat hien sau 1.0s
        alert(T0 + 41.0, "203.0.113.7", 1000003),       # decoy -> other_src_alerts
        alert(T0 + 125.0, ATTACKER, 1000005),           # benign #2 -> false positive
        alert(T0 + 300.0, ATTACKER, 7777777),           # sid ngoai dai -> bo qua
    ]
    open(eve3, "w").write("\n".join(ev) + "\n")
    blocks_log = os.path.join(tmp, "blocks.jsonl")
    open(blocks_log, "w").write(json.dumps({"ts": T0 + 12.0, "ip": ATTACKER, "action": "block",
                                            "dry_run": False}) + "\n")

    def write_csv(path, shift=0.0):
        hdr = "run_id,tag,kind,scan,timing,ports,target,start,end,open_ports,listed_ports,timed_out,note".split(",")
        rows = [
            ["ids-001", "ids", "attack", "sF", "T3", "1-1000", "10.0.2.10", T0 + 10, T0 + 20, 0, 5, 0, ""],
            ["ids-002", "ids", "attack", "sX", "T3", "1-1000", "10.0.2.10", T0 + 40, T0 + 50, 0, 5, 0, ""],
            ["ids-003", "ids", "attack", "sS+delay2s", "T3", "1-100", "10.0.2.10", T0 + 70, T0 + 90, 8, 8, 0, ""],
            ["ids-B001", "ids", "benign", "http_browse", "-", "-", "10.0.2.10", T0 + 100, T0 + 110, 0, 0, 0, ""],
            ["ids-B002", "ids", "benign", "http_parallel", "-", "-", "10.0.2.10", T0 + 120, T0 + 130, 0, 0, 0, ""],
        ]
        with open(path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(hdr)
            for r in rows:
                r[7] = r[7] + shift
                r[8] = r[8] + shift
                w.writerow(r)

    log = os.path.join(tmp, "experiment_log.csv")
    write_csv(log)
    out = os.path.join(tmp, "out")
    run([PY, ANALYZE, "--log", log, "--eve", eve3, "--blocks", blocks_log,
         "--attacker-ip", ATTACKER, "--out", out])
    detail = {r["run_id"]: r for r in csv.DictReader(open(os.path.join(out, "runs_detail.csv")))}
    check(detail["ids-001"]["detected"] == "1" and abs(float(detail["ids-001"]["time_to_detect"]) - 1.5) < 1e-3,
          "run 1: phat hien, TTD = 1.5s")
    check(detail["ids-001"]["blocked"] == "1" and abs(float(detail["ids-001"]["time_to_block"]) - 2.0) < 1e-3,
          "run 1: bi chan, TTB = 2.0s")
    check(detail["ids-002"]["detected"] == "1" and detail["ids-002"]["blocked"] == "0",
          "run 2: phat hien nhung chua co ban ghi chan")
    check(detail["ids-002"]["other_src_alerts"] == "1", "run 2: dem canh bao tu IP decoy rieng")
    check(detail["ids-003"]["detected"] == "0", "run 3 (ne tranh delay): bi bo lot")
    check(detail["ids-B001"]["detected"] == "0" and detail["ids-B002"]["detected"] == "1",
          "luu luong hop le: 1 false positive dung cua so")
    summ = open(os.path.join(out, "summary.md"), encoding="utf-8").read()
    check("| ids | 2 | 1 | 1 | 1 |" in summ, "ma tran nham lan TP=2 FN=1 FP=1 TN=1")

    # bu tru lech dong ho: Kali cham hon IPS 5 giay
    log_shift = os.path.join(tmp, "log_shift.csv")
    write_csv(log_shift, shift=-5.0)
    out2 = os.path.join(tmp, "out2")
    run([PY, ANALYZE, "--log", log_shift, "--eve", eve3, "--blocks", blocks_log,
         "--attacker-ip", ATTACKER, "--offset", "5", "--out", out2])
    d2 = {r["run_id"]: r for r in csv.DictReader(open(os.path.join(out2, "runs_detail.csv")))}
    check(all(d2[k]["detected"] == detail[k]["detected"] for k in detail), "--offset bu tru dung do lech dong ho")

    print("\nTAT CA KIEM TRA DEU DAT")


if __name__ == "__main__":
    main()
