# Phát hiện và ngăn chặn quét cổng Nmap bằng Suricata/Snort + nftables

Dự án demo trên máy ảo (Kali làm attacker): nhận diện các kiểu quét **SYN, Connect, FIN, NULL, Xmas, Maimon, ACK, UDP** của Nmap, tự động **chặn IP tấn công** bằng tường lửa nftables, và đo hiệu quả bằng thực nghiệm có hệ thống.

> **Chỉ chạy trong lab của bạn.** Các script từ chối mục tiêu ngoài dải IP riêng (10/8, 172.16/12, 192.168/16). Không quét hệ thống không thuộc quyền quản lý của bạn.

## Kiến trúc

```
 Kali (attacker)            Ubuntu Server: IDS/IPS + router                  Victim
 10.0.1.10      ──────►  eth1 10.0.1.1 │ Suricata │ 10.0.2.1 eth2  ──────►  10.0.2.10
                                       │   │                              (Metasploitable2)
                                       │   └─ eve.json ─► autoblock.py ─► nftables blacklist (timeout)
                                       └─ IPS inline: NFQUEUE + rule "drop"
```

Hai lớp phòng thủ, nên làm cả hai để so sánh:

| Lớp | Cơ chế | Chặn được gì |
|---|---|---|
| IPS inline | Suricata nhận gói qua NFQUEUE, rule `drop` + `detection_filter` | Gói quét *sau khi* đạt ngưỡng |
| Phản ứng tự động | `autoblock.py` đọc `eve.json` → thêm IP vào set nftables có `timeout` | **Mọi** gói từ IP đó, ngay ở `prerouting` |

## Cấu trúc thư mục

```
config/
  suricata/local.rules                    rule IDS (alert, threshold both)
  suricata/local-ips.rules                rule IPS (drop, detection_filter)
  suricata/local-suricata8-unique.rules   tùy chọn Suricata 8+: đếm cổng đích KHÁC NHAU
  snort3/local.rules, snort-lab.lua       bản Snort 3 để so sánh + inspector port_scan
  ids-blacklist.nft, nfqueue.nft          cấu hình nftables
  autoblock.json, lab.env                 cấu hình script
  systemd/autoblock.service
setup/        install_ids.sh, network_ips.sh, kali_attacker.sh
scripts/
  lab-mode.sh            chuyển ids | ips | off | flush | status
  autoblock.py           tự động chặn (eve.json hoặc fast log; dry-run; replay)
  run_experiments.sh     (Kali) ma trận thực nghiệm: kiểu quét × -T × biến thể né tránh
  gen_benign_traffic.sh  (Kali) lưu lượng hợp lệ để đo false positive
  analyze.py             đối chiếu nhật ký ↔ cảnh báo → bảng TP/FN/FP, TTD, TTB, biểu đồ
  scapy_scans.py         gửi CHÍNH XÁC N gói để kiểm tra biên ngưỡng
ml/train_portscan.py     (tùy chọn) Random Forest trên CIC-IDS2017
tests/selftest.py        kiểm tra logic autoblock/analyze bằng dữ liệu giả
docs/
  01-dung-lab.md  02-kich-ban-demo.md  03-bao-cao-mau.md  04-lo-trinh-nghien-cuu.md
```

## Bắt đầu nhanh (mô hình 3 máy)

1. Dựng lab theo [docs/01-dung-lab.md](docs/01-dung-lab.md).
2. Trên máy IPS:
   ```bash
   sudo HOME_NET=10.0.2.0/24 ./setup/install_ids.sh
   sudo ./setup/network_ips.sh eth1 eth2
   sudo nano /etc/nmap-ids/lab.env /etc/nmap-ids/autoblock.json   # sửa IDS_IFACE, whitelist
   sudo lab-mode ips                    # hoặc: sudo lab-mode ids
   sudo systemctl enable --now autoblock
   ```
3. Trên Kali: `nmap -sF -p 1-1000 -Pn 10.0.2.10` rồi xem `nft list set inet ids blacklist4` trên máy IPS.
4. Chạy demo đầy đủ: [docs/02-kich-ban-demo.md](docs/02-kich-ban-demo.md). Chạy thực nghiệm và viết báo cáo: [docs/03-bao-cao-mau.md](docs/03-bao-cao-mau.md).

Kiểm tra nhanh phần logic không cần lab: `python3 tests/selftest.py`.

## Trạng thái kiểm thử — đọc trước khi dùng

| Thành phần | Đã kiểm tra | Cách |
|---|---|---|
| `autoblock.py` (whitelist, cooldown, giới hạn tốc độ, IPv6, đọc fast log) | ✅ | `tests/selftest.py` |
| `analyze.py` (TTD/TTB, ma trận nhầm lẫn, bù lệch đồng hồ) | ✅ | `tests/selftest.py` |
| `run_experiments.sh` (ghi CSV, đếm cổng, chặn IP công khai) | ✅ | chạy với `nmap` giả |
| `ids-blacklist.nft` | ✅ | `nft -c` |
| Cú pháp các script shell/Python | ✅ | `bash -n`, `py_compile` |
| **Rule Suricata/Snort trên engine thật** | ⚠️ chưa | chưa có Suricata/Snort trong môi trường soạn |
| **NFQUEUE inline, `nfqueue.nft`** | ⚠️ chưa | kernel môi trường soạn thiếu module |
| Số liệu thực nghiệm, ngưỡng tối ưu | ⚠️ chưa | phải đo trên lab của bạn |

Việc đầu tiên trên lab: `suricata -T -c /etc/suricata/suricata.yaml -S /etc/suricata/rules/local.rules -v` (do `install_ids.sh` tự chạy). Nếu báo lỗi cú pháp hoặc rule không bắn cảnh báo, xem mục *Xử lý lỗi* trong [docs/01-dung-lab.md](docs/01-dung-lab.md) và bước *kiểm chứng rule* trong [docs/02-kich-ban-demo.md](docs/02-kich-ban-demo.md).

## Giới hạn cần nêu trong báo cáo

- Ngưỡng theo số **gói**, không phải số **cổng khác nhau** (trừ bộ rule tùy chọn Suricata 8): retransmit làm tăng đếm.
- Các gói dưới ngưỡng vẫn lọt; quét chậm (`-T0/-T1`, `--scan-delay`) có thể né ngưỡng 10 giây.
- Nmap `-D` và giả mạo IP nguồn có thể khiến IP vô tội bị chặn → whitelist, `timeout`, giới hạn tốc độ chặn.
- Windows và một số thiết bị không tuân RFC 793 với FIN/NULL/Xmas nên kết quả quét khác nhau theo hệ điều hành đích.
- `bypass` trong NFQUEUE: IPS dừng thì mạng vẫn thông nhưng không còn chặn (fail-open).
