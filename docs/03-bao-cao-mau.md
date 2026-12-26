# 3. Khung báo cáo (điền số liệu từ thực nghiệm của bạn)

> Các mục có dấu `[...]` là chỗ bạn điền. **Không điền số liệu mẫu**; mọi con số phải lấy từ `results/analysis/summary.md` của lab bạn.

---

## Chương 1. Giới thiệu

- Bối cảnh: quét cổng là bước trinh sát đầu tiên (MITRE ATT&CK T1046 – Network Service Discovery). Nmap là công cụ phổ biến nhất.
- Vấn đề: các kiểu quét "ẩn mật" (FIN/NULL/Xmas) gửi gói bất thường để qua mặt tường lửa không trạng thái và không để lại kết nối hoàn chỉnh trong log ứng dụng.
- Mục tiêu: (1) nhận diện các kiểu quét bằng IDS; (2) tự động chặn IP; (3) đánh giá định lượng; (4) nêu giới hạn.
- Phạm vi: Nmap trên IPv4/TCP/UDP trong lab ảo; Suricata là hệ chính, Snort 3 để so sánh; nftables là tường lửa.

## Chương 2. Cơ sở lý thuyết

1. **TCP và cờ điều khiển** (RFC 793/9293). Quy tắc then chốt: gói không thuộc kết nối nào gửi tới cổng *đóng* sẽ nhận RST; tới cổng *mở*, gói FIN/NULL/Xmas bị bỏ im lặng. Từ đó Nmap suy ra trạng thái cổng.
2. **Bảng các kiểu quét**

   | Kiểu | Cờ gửi đi | Cổng mở | Cổng đóng | Rule của dự án |
   |---|---|---|---|---|
   | SYN `-sS` | S | SYN/ACK | RST | 1000005 / 2000005 |
   | Connect `-sT` | S (bắt tay đủ) | hoàn tất kết nối | RST | 1000005 / 2000005 |
   | FIN `-sF` | F | im lặng | RST | 1000001 / 2000001 |
   | NULL `-sN` | không | im lặng | RST | 1000002 / 2000002 |
   | Xmas `-sX` | F+P+U | im lặng | RST | 1000003 / 2000003 |
   | Maimon `-sM` | F+A | tùy hệ điều hành | RST | 1000004 / 2000004 |
   | ACK `-sA` | A | RST (unfiltered) | RST | 1000006 / 2000006 |
   | UDP `-sU` | UDP rỗng | im lặng | ICMP port unreachable | 1000007 / 2000007 |

3. **IDS và IPS**: chế độ thụ động (sniff), chế độ inline (NFQUEUE/AF_PACKET), hành động `alert`/`drop`; phát hiện theo chữ ký và theo ngưỡng.
4. **Suricata và Snort 3**: đa luồng, định dạng log (EVE JSON ↔ alert_fast), cú pháp ngưỡng (`threshold`/`detection_filter`).
5. **nftables**: set có `timeout`, hook `prerouting`, thứ tự `priority`.
6. **Kỹ thuật né tránh** (Ptacek & Newsham, 1998): phân mảnh, quét chậm, decoy, giả mạo nguồn.

## Chương 3. Thiết kế hệ thống

- Sơ đồ lab (lấy từ README) + bảng IP.
- Luồng xử lý: Nmap → NIC → Suricata → `eve.json` → `autoblock.py` → nftables set → drop ở `prerouting`.
- Quyết định thiết kế cần giải thích:
  - Vì sao hai bộ rule (`threshold both` cho log gọn; `detection_filter` cho drop liên tục).
  - Vì sao chặn ở `prerouting` priority −300 (trước conntrack và trước hàng đợi Suricata).
  - Vì sao set có `timeout`, whitelist, `protected_networks`, giới hạn tốc độ chặn.
  - Vì sao ACK/Maimon cần `flow:not_established`.

## Chương 4. Triển khai

Trích dẫn (không dán nguyên file): rule của từng kiểu quét, `nfqueue.nft`, `ids-blacklist.nft`, hàm `Blocker.handle` trong `autoblock.py`. Ảnh chụp: `suricata -T` thành công, `lab-mode status`, `systemctl status autoblock`.

## Chương 5. Thực nghiệm và kết quả

### 5.1 Kiểm chứng rule (docs/02, Bước 0)

| Kiểm tra | Kỳ vọng | Kết quả |
|---|---|---|
| 9 gói FIN | không cảnh báo | [ ] |
| 12 gói FIN | cảnh báo sid 1000001 | [ ] |
| 40 lần `curl` bình thường | không có sid 1000004/1000006 | [ ] |
| NULL / Xmas / ACK 25 gói | có cảnh báo tương ứng | [ ] |

### 5.2 Phương pháp
- Máy, phiên bản (`suricata --build-info`, `nmap --version`, kernel), cấu hình VM.
- Ma trận: kiểu quét × `-T3/-T4` (+ `-T0/-T1` giới hạn cổng) × `REPEAT=[3]` lần; biến thể né tránh; ba chế độ `baseline`, `ids`, `ips`; lưu lượng hợp lệ.
- Chỉ số: tỷ lệ phát hiện, TTD, TTB, "cổng liệt kê" (số cổng Nmap thấy), TP/FN/FP/TN, precision/recall/F1.
- Xử lý lệch đồng hồ: `[offset đo được]` giây.

### 5.3 Kết quả
Chèn `results/analysis/summary.md` và `chart.png`. Gợi ý trình bày:

| Bảng | Nội dung |
|---|---|
| 5.3.1 | Tỷ lệ phát hiện theo kiểu quét × `-T` (tag `ids`) |
| 5.3.2 | Baseline vs IDS vs IPS: "cổng liệt kê" và thời gian quét |
| 5.3.3 | TTD và TTB (trung vị) |
| 5.3.4 | Biến thể né tránh: cái nào lọt, vì sao |
| 5.3.5 | False positive theo hoạt động hợp lệ |
| 5.3.6 | So sánh Suricata vs Snort 3 (rule tự viết) vs inspector `port_scan` |

### 5.4 Hiệu chỉnh ngưỡng
Chạy lại `run_experiments.sh` + `gen_benign_traffic.sh` với các cặp `count/seconds` khác nhau (ví dụ 5/10, 10/10, 20/10, 10/30). Vẽ đường đánh đổi: tỷ lệ phát hiện quét chậm ↔ false positive. Chọn ngưỡng và biện luận.

## Chương 6. Thảo luận

1. **Quét chậm lọt ngưỡng** (`--scan-delay 2s` ≈ 5 gói/10 giây < 10). Giải pháp: cửa sổ dài hơn (có đánh đổi bộ nhớ và FP), phát hiện theo cổng đích khác nhau (`unique_on dst_port` ở Suricata 8), hoặc mô hình thống kê (xem Staniford 2002; Jung 2004).
2. **Ngưỡng đếm gói, không đếm cổng**: retransmit làm tăng đếm; một client hợp lệ mở nhiều kết nối nhanh có thể chạm ngưỡng SYN.
3. **Gói dưới ngưỡng vẫn lọt trong IPS**; đo `[N]` cổng đã lộ trước khi chặn.
4. **Decoy và giả mạo IP nguồn**: IDS thấy IP giả; autoblock có thể chặn nhầm IP vô tội. Biện pháp: whitelist, timeout, giới hạn tốc độ, xác thực hai chiều (không chặn dựa trên một cảnh báo nếu hệ thống quan trọng).
5. **Hệ điều hành đích**: Windows không theo RFC 793 với FIN/NULL/Xmas → kết quả quét khác Linux. Rule vẫn bắt được vì dựa trên gói *gửi đi*, không phụ thuộc phản hồi.
6. **Fail-open (`bypass`)**: IPS chết thì không còn chặn. Trade-off giữa sẵn sàng và an toàn.
7. **Tự gây DoS**: kẻ tấn công có thể giả IP nguồn của máy hợp lệ để buộc hệ thống chặn nó. `protected_networks` và `whitelist` giảm rủi ro này.
8. **Hạn chế của lab**: lưu lượng nền nghèo nàn, một victim, VM chia sẻ CPU nên thời gian đo có nhiễu; kết quả không suy rộng cho mạng sản xuất.

## Chương 7. Kết luận và hướng phát triển

- Tóm tắt kết quả chính bằng số liệu thật.
- Hướng phát triển: đếm cổng đích khác nhau; kết hợp ML (xem `ml/train_portscan.py` và các lưu ý về rò rỉ dữ liệu trong CIC-IDS2017); đẩy cảnh báo vào ELK/Grafana; chặn qua `fail2ban`/ipset; thử Snort 3 inline; phát hiện từ nhiều cảm biến.

## Phụ lục
A. Toàn bộ file cấu hình và rule. B. `runs_detail.csv`. C. Hướng dẫn tái lập (README). D. Nhật ký `autoblock.jsonl`.

## Danh sách tài liệu tham khảo
Xem [04-lo-trinh-nghien-cuu.md](04-lo-trinh-nghien-cuu.md#tài-liệu-đọc).
