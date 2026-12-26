#!/usr/bin/env python3
"""analyze.py - doi chieu nhat ky thuc nghiem (Kali) voi canh bao Suricata + nhat ky autoblock.

Dau vao:
  --log      experiment_log.csv (1 hoac nhieu file) do run_experiments.sh / gen_benign_traffic.sh tao
  --eve      eve.json cua Suricata
  --blocks   autoblock.jsonl (tuy chon; de tinh thoi gian tu luc quet den luc bi chan)
Dau ra (trong --out): runs_detail.csv, summary.csv, summary.md, (tuy chon) chart.png

Cac chi so:
  detected        co it nhat 1 canh bao thuoc rule du an, tu IP attacker, trong cua so cua luot
  time_to_detect  giay tu luc bat dau luot den canh bao dau tien
  blocked         IP attacker vao blacklist trong cua so luot
  time_to_block   giay tu luc bat dau luot den luc autoblock ghi nhan chan
  false positive  luot kind=benign co canh bao bat ky
Dong ho: gio may IPS = gio Kali + offset (xem clock_offset.txt do run_experiments.sh tao).
"""
import argparse
import csv
import json
import os
import statistics
import sys
from collections import defaultdict
from datetime import datetime


def parse_ts(s):
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(s, fmt).timestamp()
        except ValueError:
            continue
    raise ValueError(f"khong doc duoc timestamp: {s}")


def parse_ranges(items):
    out = []
    for it in items:
        lo, _, hi = it.partition("-")
        out.append((int(lo), int(hi or lo)))
    return out


def sid_ok(sid, ranges):
    return any(lo <= sid <= hi for lo, hi in ranges)


def load_alerts(path, ranges, all_alerts):
    alerts = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("event_type") != "alert":
                continue
            a = ev.get("alert", {})
            sid = int(a.get("signature_id", 0))
            if not all_alerts and not sid_ok(sid, ranges):
                continue
            alerts.append({"ts": parse_ts(ev["timestamp"]), "src": ev.get("src_ip"),
                           "sid": sid, "sig": a.get("signature", ""), "action": a.get("action", "")})
    alerts.sort(key=lambda x: x["ts"])
    return alerts


def load_blocks(path, include_dry):
    blocks = []
    if not path or not os.path.exists(path):
        return blocks
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if r.get("action") != "block":
                continue
            if r.get("dry_run") and not include_dry:
                continue
            blocks.append({"ts": float(r["ts"]), "ip": r["ip"]})
    blocks.sort(key=lambda x: x["ts"])
    return blocks


def load_runs(paths):
    runs = []
    for p in paths:
        with open(p, newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                r["start"] = float(r["start"])
                r["end"] = float(r["end"])
                r["open_ports"] = int(r.get("open_ports") or 0)
                r["listed_ports"] = int(r.get("listed_ports") or 0)
                r["timed_out"] = int(r.get("timed_out") or 0)
                runs.append(r)
    return runs


def med(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def fmt(v, nd=1):
    return "-" if v is None else f"{v:.{nd}f}"


def assign_owner(events, runs, offset, pre, grace):
    """Moi su kien (canh bao/chan) chi thuoc 1 luot: luot bat dau muon nhat ma cua so con chua no.
    Tranh tinh 1 canh bao cho 2 luot lien tiep khi cua so an han (grace) chong nhau."""
    owners = defaultdict(list)
    for ev in events:
        best = None
        for idx, r in enumerate(runs):
            ws = r["start"] + offset - pre
            we = r["end"] + offset + grace
            if ws <= ev["ts"] <= we and (best is None or r["start"] > runs[best]["start"]):
                best = idx
        if best is not None:
            owners[best].append(ev)
    return owners


def evaluate(runs, alerts, blocks, attacker, offset, pre, grace):
    rows = []
    alert_owner = assign_owner(alerts, runs, offset, pre, grace)
    block_owner = assign_owner(blocks, runs, offset, pre, grace)
    for idx, r in enumerate(runs):
        in_win = alert_owner.get(idx, [])
        if r["kind"] == "benign":
            rows.append({**r, "detected": int(bool(in_win)), "n_alerts": len(in_win),
                         "sids": sorted({a["sid"] for a in in_win}),
                         "time_to_detect": None, "blocked": 0, "time_to_block": None,
                         "other_src_alerts": 0})
            continue
        mine = [a for a in in_win if not attacker or a["src"] == attacker]
        other = [a for a in in_win if attacker and a["src"] != attacker]
        t0 = r["start"] + offset
        ttd = (mine[0]["ts"] - t0) if mine else None
        bl = [b for b in block_owner.get(idx, []) if not attacker or b["ip"] == attacker]
        ttb = (bl[0]["ts"] - t0) if bl else None
        rows.append({**r, "detected": int(bool(mine)), "n_alerts": len(mine),
                     "sids": sorted({a["sid"] for a in mine}),
                     "time_to_detect": ttd, "blocked": int(bool(bl)), "time_to_block": ttb,
                     "other_src_alerts": len(other)})
    return rows


def summarize(rows):
    groups = defaultdict(list)
    for r in rows:
        groups[(r["tag"], r["kind"], r["scan"], r["timing"])].append(r)
    out = []
    for (tag, kind, scan, timing), rs in sorted(groups.items()):
        n = len(rs)
        det = sum(r["detected"] for r in rs)
        out.append({
            "tag": tag, "kind": kind, "scan": scan, "timing": timing, "runs": n,
            "detected": det, "detect_rate": det / n,
            "median_ttd_s": med([r["time_to_detect"] for r in rs]),
            "blocked": sum(r["blocked"] for r in rs),
            "median_ttb_s": med([r["time_to_block"] for r in rs]),
            "median_open": med([r["open_ports"] for r in rs]),
            "median_listed": med([r["listed_ports"] for r in rs]),
            "sids": sorted({s for r in rs for s in r["sids"]}),
        })
    return out


def confusion(rows):
    per_tag = defaultdict(lambda: {"tp": 0, "fn": 0, "fp": 0, "tn": 0})
    for r in rows:
        c = per_tag[r["tag"]]
        if r["kind"] == "attack":
            c["tp" if r["detected"] else "fn"] += 1
        else:
            c["fp" if r["detected"] else "tn"] += 1
    res = {}
    for tag, c in per_tag.items():
        p = c["tp"] / (c["tp"] + c["fp"]) if (c["tp"] + c["fp"]) else None
        rc = c["tp"] / (c["tp"] + c["fn"]) if (c["tp"] + c["fn"]) else None
        f1 = 2 * p * rc / (p + rc) if p and rc else None
        res[tag] = {**c, "precision": p, "recall": rc, "f1": f1}
    return res


def write_outputs(out, rows, summ, conf):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "runs_detail.csv"), "w", newline="", encoding="utf-8") as f:
        cols = ["run_id", "tag", "kind", "scan", "timing", "ports", "start", "end", "open_ports",
                "listed_ports", "timed_out", "detected", "n_alerts", "sids", "time_to_detect",
                "blocked", "time_to_block", "other_src_alerts"]
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({**r, "sids": " ".join(map(str, r["sids"]))})
    with open(os.path.join(out, "summary.csv"), "w", newline="", encoding="utf-8") as f:
        cols = ["tag", "kind", "scan", "timing", "runs", "detected", "detect_rate", "median_ttd_s",
                "blocked", "median_ttb_s", "median_open", "median_listed", "sids"]
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for s in summ:
            w.writerow({**s, "sids": " ".join(map(str, s["sids"]))})

    md = ["# Ket qua thuc nghiem", ""]
    md += ["## Tom tat theo nhan (muc luot)", "",
           "| Tag | TP | FN | FP | TN | Precision | Recall | F1 |", "|---|---|---|---|---|---|---|---|"]
    for tag, c in sorted(conf.items()):
        md.append(f"| {tag} | {c['tp']} | {c['fn']} | {c['fp']} | {c['tn']} | "
                  f"{fmt(c['precision'], 2)} | {fmt(c['recall'], 2)} | {fmt(c['f1'], 2)} |")
    md += ["", "## Quet tan cong", "",
           "| Tag | Kieu quet | -T | Luot | Phat hien | Ti le | TTD(s) | Bi chan | TTB(s) | Cong open | Cong liet ke | SID |",
           "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for s in summ:
        if s["kind"] != "attack":
            continue
        md.append(f"| {s['tag']} | {s['scan']} | {s['timing']} | {s['runs']} | {s['detected']} | "
                  f"{s['detect_rate']*100:.0f}% | {fmt(s['median_ttd_s'])} | {s['blocked']} | "
                  f"{fmt(s['median_ttb_s'])} | {fmt(s['median_open'], 0)} | {fmt(s['median_listed'], 0)} | "
                  f"{' '.join(map(str, s['sids'])) or '-'} |")
    md += ["", "## Luu luong hop le (false positive)", "",
           "| Tag | Hoat dong | Luot | Luot co canh bao | Ti le FP | SID |", "|---|---|---|---|---|---|"]
    for s in summ:
        if s["kind"] != "benign":
            continue
        md.append(f"| {s['tag']} | {s['scan']} | {s['runs']} | {s['detected']} | "
                  f"{s['detect_rate']*100:.0f}% | {' '.join(map(str, s['sids'])) or '-'} |")
    md += ["", "_TTD = thoi gian tu luc bat dau luot den canh bao dau tien; TTB = den luc IP bi them vao "
           "blacklist; gia tri la trung vi. 'Cong liet ke' = so cong nmap bao co trang thai khac closed/filtered "
           "mac dinh (so sanh giua tag ids va ips de thay IPS giau duoc bao nhieu cong)._", ""]
    with open(os.path.join(out, "summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(md))
    return "\n".join(md)


def make_chart(out, summ):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("[!] Khong co matplotlib, bo qua bieu do.", file=sys.stderr)
        return
    atk = [s for s in summ if s["kind"] == "attack"]
    if not atk:
        return
    tags = sorted({s["tag"] for s in atk})
    scans = sorted({s["scan"] for s in atk})
    palette = ["#0072B2", "#E69F00", "#009E73", "#CC79A7", "#D55E00"]  # Okabe-Ito
    fig, ax = plt.subplots(figsize=(max(7, len(scans) * 0.9), 4.2))
    width = 0.8 / len(tags)
    for i, tag in enumerate(tags):
        vals = []
        for sc in scans:
            rs = [s for s in atk if s["tag"] == tag and s["scan"] == sc]
            n = sum(s["runs"] for s in rs)
            vals.append(100 * sum(s["detected"] for s in rs) / n if n else 0)
        ax.bar([x + i * width for x in range(len(scans))], vals, width, label=tag,
               color=palette[i % len(palette)])
    ax.set_xticks([x + width * (len(tags) - 1) / 2 for x in range(len(scans))])
    ax.set_xticklabels(scans, rotation=30, ha="right")
    ax.set_ylabel("Ti le phat hien (%)")
    ax.set_ylim(0, 105)
    ax.set_title("Ti le phat hien theo kieu quet")
    ax.legend(title="Tag")
    fig.tight_layout()
    fig.savefig(os.path.join(out, "chart.png"), dpi=150)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", nargs="+", required=True, help="experiment_log.csv")
    ap.add_argument("--eve", required=True, help="eve.json")
    ap.add_argument("--blocks", help="autoblock.jsonl")
    ap.add_argument("--attacker-ip", help="IP Kali; neu bo trong, moi canh bao trong cua so deu tinh")
    ap.add_argument("--offset", type=float, default=None, help="gio_IPS - gio_Kali (giay)")
    ap.add_argument("--offset-file", help="file clock_offset.txt")
    ap.add_argument("--pre", type=float, default=1.0, help="giay mo rong cua so ve phia truoc")
    ap.add_argument("--grace", type=float, default=15.0, help="giay mo rong cua so ve phia sau")
    ap.add_argument("--sid-range", nargs="+", default=["1000001-1000099", "2000001-2000099"])
    ap.add_argument("--all-alerts", action="store_true", help="tinh moi sid, khong loc theo sid-range")
    ap.add_argument("--include-dry-run", action="store_true")
    ap.add_argument("--out", default="results/analysis")
    ap.add_argument("--chart", action="store_true")
    args = ap.parse_args()

    offset = args.offset
    if offset is None and args.offset_file and os.path.exists(args.offset_file):
        offset = float(open(args.offset_file).read().strip() or 0)
    offset = offset or 0.0

    runs = load_runs(args.log)
    alerts = load_alerts(args.eve, parse_ranges(args.sid_range), args.all_alerts)
    blocks = load_blocks(args.blocks, args.include_dry_run)
    print(f"[*] {len(runs)} luot, {len(alerts)} canh bao, {len(blocks)} lan chan, offset={offset}s",
          file=sys.stderr)

    rows = evaluate(runs, alerts, blocks, args.attacker_ip, offset, args.pre, args.grace)
    summ = summarize(rows)
    conf = confusion(rows)
    print(write_outputs(args.out, rows, summ, conf))
    if args.chart:
        make_chart(args.out, summ)
    print(f"[OK] Da ghi ket qua vao {args.out}/", file=sys.stderr)


if __name__ == "__main__":
    main()
