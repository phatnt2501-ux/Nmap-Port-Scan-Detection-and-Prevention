#!/usr/bin/env python3
"""train_portscan.py - (TUY CHON) Random Forest phan biet PortScan / BENIGN tren dataset CIC-IDS2017.

Vi du:
  python3 ml/train_portscan.py --csv Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv
  python3 ml/train_portscan.py --synthetic        # du lieu gia, chi de kiem tra script chay duoc

Luu y khi viet bao cao:
  * Ten cot trong CSV cua CIC co dau cach o dau -> script tu strip.
  * Cot "Destination Port" bi loai mac dinh (--keep-port de giu): mo hinh de hoc thuoc long
    dai cong ma attacker dung trong dataset thay vi hanh vi quet.
  * Chia train/test ngau nhien lam ro ri thong tin vi cac flow PortScan gan nhu trung lap;
    ket qua cao (>99%) tren dataset nay KHONG co nghia se tot trong lab cua ban.
  * Dac trung dang flow (CICFlowMeter) khac voi dac trung goi tin cua rule Suricata, nen day
    la ban so sanh phuong phap, khong phai thay the.
"""
import argparse
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split


def load_csv(paths):
    df = pd.concat([pd.read_csv(p, low_memory=False) for p in paths], ignore_index=True)
    df.columns = [c.strip() for c in df.columns]
    return df


def synthetic(n=4000, seed=0):
    rng = np.random.default_rng(seed)
    half = n // 2
    benign = pd.DataFrame({
        "Destination Port": rng.choice([80, 443, 22, 53, 8080], half),
        "Flow Duration": rng.exponential(2e6, half),
        "Total Fwd Packets": rng.poisson(12, half) + 1,
        "Total Backward Packets": rng.poisson(10, half) + 1,
        "Total Length of Fwd Packets": rng.exponential(900, half),
        "Flow Packets/s": rng.exponential(60, half),
        "SYN Flag Count": rng.integers(0, 2, half),
        "RST Flag Count": rng.integers(0, 2, half),
        "Label": "BENIGN",
    })
    scan = pd.DataFrame({
        "Destination Port": rng.integers(1, 65535, half),
        "Flow Duration": rng.exponential(2e3, half),
        "Total Fwd Packets": rng.integers(1, 3, half),
        "Total Backward Packets": rng.integers(0, 2, half),
        "Total Length of Fwd Packets": rng.integers(0, 12, half).astype(float),
        "Flow Packets/s": rng.exponential(5e4, half),
        "SYN Flag Count": 1,
        "RST Flag Count": rng.integers(0, 2, half),
        "Label": "PortScan",
    })
    return pd.concat([benign, scan], ignore_index=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", nargs="+", help="CSV CIC-IDS2017 (nen gom ngay co PortScan va 1 file BENIGN)")
    ap.add_argument("--synthetic", action="store_true")
    ap.add_argument("--keep-port", action="store_true")
    ap.add_argument("--test-size", type=float, default=0.3)
    args = ap.parse_args()
    if not args.csv and not args.synthetic:
        ap.error("can --csv hoac --synthetic")

    df = synthetic() if args.synthetic else load_csv(args.csv)
    if "Label" not in df.columns:
        sys.exit("Khong tim thay cot Label")
    df = df[df["Label"].isin(["BENIGN", "PortScan"])].copy()
    df["y"] = (df["Label"] == "PortScan").astype(int)
    X = df.drop(columns=["Label", "y"]).select_dtypes(include=[np.number])
    if not args.keep_port and "Destination Port" in X.columns:
        X = X.drop(columns=["Destination Port"])
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0)
    print(f"[*] {len(X)} mau ({int(df['y'].sum())} PortScan), {X.shape[1]} dac trung")

    Xtr, Xte, ytr, yte = train_test_split(X, df["y"], test_size=args.test_size,
                                          stratify=df["y"], random_state=42)
    clf = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=42, class_weight="balanced")
    clf.fit(Xtr, ytr)
    pred = clf.predict(Xte)
    print(confusion_matrix(yte, pred))
    print(classification_report(yte, pred, target_names=["BENIGN", "PortScan"], digits=4))
    imp = sorted(zip(clf.feature_importances_, X.columns), reverse=True)[:10]
    print("Top 10 dac trung quan trong:")
    for v, name in imp:
        print(f"  {v:.3f}  {name}")


if __name__ == "__main__":
    main()
