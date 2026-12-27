# Phát hiện và ngăn chặn quét cổng Nmap bằng Suricata và nftables

> **Bản sơ bộ.** Trong lần đo này không có dấu hiệu nào cho thấy victim đã trả lời (xem 5.4). Kết quả chỉ xác nhận rule kích hoạt trên gói gửi đi, chưa đánh giá được khả năng ngăn chặn.

## Chương 1. Giới thiệu

Quét cổng là bước trinh sát phổ biến trước khi tấn công (MITRE ATT&CK T1046, Network Service Discovery). Các kiểu quét FIN, NULL, Xmas gửi gói bất thường để qua mặt tường lửa không trạng thái và không để lại kết nối hoàn chỉnh trong log ứng dụng.

Mục tiêu: nhận diện các kiểu quét bằng IDS, tự động chặn IP nguồn, đánh giá định lượng và nêu giới hạn. Phạm vi: Nmap trên IPv4 trong lab ảo, Suricata là hệ phát hiện, nftables là tường lửa.

## Chương 2. Cơ sở lý thuyết

Gói không thuộc kết nối nào gửi tới cổng đóng sẽ nhận RST. Tới cổng mở, gói FIN/NULL/Xmas bị bỏ qua im lặng. Nmap dựa vào khác biệt này để suy ra trạng thái cổng.

| Kiểu quét | Cờ gửi đi | Cổng mở | Cổng đóng | Rule IDS |
|---|---|---|---|---|
| SYN `-sS` | SYN | SYN/ACK | RST | 1000005 |
| Connect `-sT` | SYN (bắt tay đủ) | Hoàn tất kết nối | RST | 1000005 |
| FIN `-sF` | FIN | Im lặng | RST | 1000001 |
| NULL `-sN` | Không | Im lặng | RST | 1000002 |
| Xmas `-sX` | FIN, PSH, URG | Im lặng | RST | 1000003 |
| Maimon `-sM` | FIN, ACK | Tùy hệ điều hành | RST | 1000004 |
| ACK `-sA` | ACK | RST | RST | 1000006 |

IDS chỉ quan sát và cảnh báo. IPS nằm trên đường đi của gói và có thể drop. Dự án dùng phát hiện theo chữ ký kết hợp ngưỡng số gói theo IP nguồn. Kỹ thuật né tránh thường gặp gồm phân mảnh, quét chậm, decoy và giả mạo nguồn (Ptacek & Newsham, 1998).

## Chương 3. Thiết kế hệ thống

```
Kali 10.0.1.10  -->  Ubuntu (Suricata + nftables)  -->  Metasploitable2 10.0.2.10
                     10.0.1.1 | 10.0.2.1
```

Luồng xử lý của chế độ tự chặn: Nmap → Suricata → `eve.json` → `autoblock.py` → set trong nftables → drop ở `prerouting`.

- Có hai bộ rule: bộ IDS dùng `threshold both` để log gọn, bộ IPS dùng `detection_filter` để drop liên tục khi vượt ngưỡng.
- Chặn ở `prerouting` priority -300 để loại gói sớm, trước conntrack.
- Set có `timeout`, kèm whitelist, `protected_networks` và giới hạn tốc độ chặn để giảm rủi ro chặn nhầm.
- Rule ACK và Maimon cần `flow:not_established` vì ACK và FIN/ACK xuất hiện trong kết nối bình thường.

## Chương 4. Triển khai

Ví dụ rule phát hiện FIN scan:

```
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"LOCAL NMAP FIN scan (-sF)";
  flags:F,12; threshold:type both, track by_src, count 10, seconds 10;
  classtype:attempted-recon; sid:1000001; rev:2;)
```

Ngưỡng các rule: FIN, NULL, Xmas, Maimon là 10 gói/10 giây; ACK 20/10; SYN 30/5.

Ảnh minh chứng: [chèn ảnh `suricata -T`, `lab-mode status`, `systemctl status autoblock`]

## Chương 5. Thực nghiệm và kết quả

### 5.1 Kiểm chứng rule

| Kiểm tra | Kỳ vọng | Kết quả |
|---|---|---|
| 9 gói FIN | Không cảnh báo | [chưa có số liệu] |
| 12 gói FIN | Cảnh báo sid 1000001 | [chưa có số liệu] |
| 40 lần `curl` | Không có sid 1000004/1000006 | [chưa có số liệu] |
| NULL/Xmas/ACK 25 gói | Có cảnh báo tương ứng | [chưa có số liệu] |

### 5.2 Phương pháp

- Phiên bản Suricata, Nmap, kernel và cấu hình VM: [điền]
- Bảy kiểu quét, `-T4`, cổng 1-1000, mỗi tổ hợp **một lần**, ở hai chế độ `ids` và `ips`.
- Lưu lượng hợp lệ: 6 loại, mỗi loại 3 lần cho mỗi chế độ.
- Chưa chạy: `baseline`, `-T3`, quét chậm, biến thể né tránh.

### 5.3 Kết quả

| Chế độ | TP | FN | FP | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| ids | 7 | 0 | 5 | 13 | 0,58 | 1,00 | 0,74 |
| ips | 7 | 0 | 3 | 15 | 0,70 | 1,00 | 0,82 |

![Tỷ lệ phát hiện theo kiểu quét](chart.png)

| Kiểu quét | SID | TTD ids (s) | TTD ips (s) |
|---|---|---|---|
| SYN | 1000005 | 1,94 | 2,00 |
| Connect | 1000005 | 1,97 | 1,98 |
| ACK | 1000006 | 1,46 | 1,40 |
| FIN | 1000001 | ≈ 0 | ≈ 0 |
| NULL | 1000002 | ≈ 0 | ≈ 0 |
| Xmas | 1000003 | ≈ 0 | ≈ 0 |
| Maimon | 1000004 | ≈ 0 | ≈ 0 |

TTD đo được từ -0,10 đến -0,06 giây ở bốn kiểu cuối được ghi là ≈ 0: giá trị âm cho thấy đồng hồ hai máy còn lệch cỡ 0,1 giây.

Cảnh báo trên lưu lượng hợp lệ (đều là sid 1000005):

| Hoạt động | ids | ips |
|---|---|---|
| `http_parallel` | 3/3 | 3/3 |
| `small_scan_8p` | 2/3 | 0/3 |
| `http_browse`, `ssh_banner`, `ping_burst`, `admin_sV_2p` | 0/3 | 0/3 |

Không có lượt nào bị thêm vào blacklist, nên không có TTB.

### 5.4 Tính hợp lệ của số liệu

- Cả 14 lượt quét đều có 0 cổng mở, kể cả SYN và Connect, trong khi Metasploitable2 có nhiều dịch vụ mở.
- Thời gian các lệnh hợp lệ khớp với việc hết timeout: `http_browse` khoảng 97 giây cho 30 request (timeout 3 giây, nghỉ 0,2 giây), `ssh_banner` khoảng 20 giây cho 10 lần (timeout 2 giây).

Vì vậy:
- Số cổng liệt kê **không** chứng minh IPS đã che được cổng.
- Tỷ lệ false positive chưa đáng tin, vì gói SYN gửi lại có thể làm tăng số đếm.
- Kết quả phát hiện chỉ cho thấy rule khớp với gói thăm dò đi qua cảm biến.

## Chương 6. Thảo luận

- Ngưỡng đếm gói, không đếm số cổng khác nhau, nên client mở nhiều kết nối nhanh có thể bị cảnh báo nhầm.
- Theo thiết kế, quét chậm dưới ngưỡng sẽ lọt, và vài gói đầu vẫn đi qua IPS. Cả hai chưa được đo trong lần này.
- Decoy hoặc giả mạo IP nguồn có thể khiến hệ thống chặn nhầm máy vô tội.
- Hạn chế: một victim, một lần lặp, lưu lượng nền nghèo nàn, victim không phản hồi.

## Chương 7. Kết luận và hướng phát triển

Trong lần đo sơ bộ, cả bảy kiểu quét đều sinh cảnh báo ở hai chế độ `ids` và `ips`. Khả năng tự động chặn, hiệu quả che giấu cổng và tỷ lệ false positive cần được đo lại khi victim phản hồi bình thường.

Hướng phát triển: đếm số cổng đích khác nhau, đo quét chậm và né tránh, hiệu chỉnh ngưỡng, đẩy cảnh báo lên SIEM.

## Tài liệu tham khảo

- MITRE ATT&CK, T1046 Network Service Discovery.
- T. Ptacek, T. Newsham (1998). Insertion, Evasion, and Denial of Service: Eluding Network Intrusion Detection.
- RFC 9293, Transmission Control Protocol.
