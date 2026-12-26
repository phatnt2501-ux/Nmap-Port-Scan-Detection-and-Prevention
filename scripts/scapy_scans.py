#!/usr/bin/env python3
"""scapy_scans.py - gui CHINH XAC N goi TCP co co dac biet toi victim trong lab.

Muc dich: kiem tra DUONG BIEN cua nguong. Vi du gui 9 goi FIN (nguong = 10) -> khong
duoc co canh bao; gui 10-12 goi -> phai co canh bao. Nmap khong cho kiem soat chinh xac
so goi nhu vay.

Chay tren Kali:  sudo ./scapy_scans.py --target 10.0.2.10 --kind fin --count 12 --rate 20
Chi chap nhan muc tieu thuoc dai IP rieng (RFC 1918).
"""
import argparse
import ipaddress
import sys
import time

KINDS = {
    "fin": "F",        # -sF
    "null": "",        # -sN
    "xmas": "FPU",     # -sX
    "maimon": "FA",    # -sM
    "ack": "A",        # -sA
    "syn": "S",        # -sS
}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", required=True)
    ap.add_argument("--kind", choices=sorted(KINDS), required=True)
    ap.add_argument("--count", type=int, default=12, help="so goi can gui")
    ap.add_argument("--rate", type=float, default=20, help="goi moi giay")
    ap.add_argument("--start-port", type=int, default=1)
    ap.add_argument("--same-port", action="store_true", help="gui tat ca toi 1 cong (khong phai quet)")
    ap.add_argument("--window", type=int, default=1024)
    args = ap.parse_args()

    ip = ipaddress.ip_address(args.target)
    if not ip.is_private:
        print("[!] Tu choi: muc tieu khong thuoc dai IP rieng.", file=sys.stderr)
        return 1
    try:
        from scapy.all import IP, TCP, send
    except ImportError:
        print("[!] Can scapy: sudo apt install python3-scapy", file=sys.stderr)
        return 1

    flags = KINDS[args.kind]
    interval = 1.0 / args.rate if args.rate > 0 else 0
    t0 = time.time()
    for i in range(args.count):
        dport = args.start_port if args.same_port else args.start_port + i
        pkt = IP(dst=args.target) / TCP(sport=40000 + i, dport=dport, flags=flags, window=args.window)
        send(pkt, verbose=0)
        time.sleep(interval)
    print(f"[+] Da gui {args.count} goi {args.kind.upper()} (flags='{flags or 'none'}') "
          f"toi {args.target} trong {time.time() - t0:.1f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
