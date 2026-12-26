# 4. Lộ trình nghiên cứu (6 tuần)

| Tuần | Mục tiêu | Việc cụ thể | Sản phẩm |
|---|---|---|---|
| 1 | Nền tảng TCP và Nmap | Đọc về bắt tay 3 bước, cờ TCP, phản hồi cổng đóng/mở; chạy từng kiểu quét trên máy trong lab, bắt bằng Wireshark | Bảng đặc trưng gói của từng kiểu quét (Chương 2) |
| 2 | Dựng lab | `docs/01-dung-lab.md`; kiểm tra thông mạng; cài Suricata | Lab chạy, `suricata -T` đạt |
| 3 | Phát hiện (IDS) | Chạy `lab-mode ids`; kiểm chứng rule (Bước 0); đọc `eve.json` bằng `jq`; cài Snort 3 và so sánh | Bảng kiểm chứng rule; so sánh Suricata/Snort |
| 4 | Ngăn chặn (IPS + autoblock) | `lab-mode ips`; `autoblock`; thử biến thể né tránh | Demo chạy; ghi nhận giới hạn |
| 5 | Thực nghiệm | `run_experiments.sh` ba chế độ; `gen_benign_traffic.sh`; `analyze.py`; hiệu chỉnh ngưỡng | `results/analysis/*`, biểu đồ |
| 6 | Báo cáo và bảo vệ | Điền `03-bao-cao-mau.md`; làm slide; luyện demo | Báo cáo, slide, video demo dự phòng |

Quay video demo dự phòng ở tuần 4: demo trực tiếp dễ hỏng vì VM, mạng hoặc `-T` quá chậm.

## Tài liệu đọc

Hãy tự kiểm tra thông tin xuất bản và liên kết trước khi đưa vào báo cáo.

**Giao thức và Nmap**
- RFC 793 (TCP, 1981) và RFC 9293 (TCP, 2022, thay thế 793): mục về xử lý gói không thuộc kết nối nào.
- Gordon "Fyodor" Lyon, *Nmap Network Scanning*, miễn phí tại nmap.org/book: chương "Port Scanning Techniques and Algorithms" và chương "Detecting and Subverting Firewalls and Intrusion Detection Systems".
- Trang man của Nmap: các mục `-sS -sT -sF -sN -sX -sA -sM -sU`, `-T`, `-f`, `-D`, `--scan-delay`, `--mtu`.

**IDS/IPS**
- Tài liệu Suricata (docs.suricata.io): rule format, `threshold`, `detection_filter`, từ khóa `flags`/`tcp.flags`, `flow`, chế độ NFQUEUE.
- Tài liệu Snort 3 (docs.snort.org): rule, inspector `port_scan`, DAQ, chế độ inline.
- Wiki nftables (wiki.nftables.org): sets với timeout, hook và priority, `queue`.

**Phát hiện quét cổng và né tránh (cho phần thảo luận)**
- T. Ptacek, T. Newsham, *Insertion, Evasion, and Denial of Service: Eluding Network Intrusion Detection* (1998).
- S. Staniford, J. Hoagland, J. McAlerney, *Practical Automated Detection of Stealthy Portscans*, Journal of Computer Security (2002).
- J. Jung, V. Paxson, A. Berger, H. Balakrishnan, *Fast Portscan Detection Using Sequential Hypothesis Testing*, IEEE S&P (2004).
- MITRE ATT&CK: T1046 Network Service Discovery.

**Dataset**
- I. Sharafaldin, A. Lashkari, A. Ghorbani, *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*, ICISSP 2018 (CIC-IDS2017).
- CSE-CIC-IDS2018 (Canadian Institute for Cybersecurity + AWS).
- N. Moustafa, J. Slay, *UNSW-NB15: a comprehensive data set for network intrusion detection systems*, MilCIS 2015.

## Dùng dataset thế nào

| Dataset | Dùng cho | Cách dùng | Lưu ý |
|---|---|---|---|
| **Pcap tự tạo** (khuyến nghị) | Đánh giá chính của đề tài | `run_experiments.sh` + `tcpdump -w`; replay: `suricata -r x.pcap -S /etc/suricata/rules/local.rules -l out/` | Ground truth chính xác vì bạn biết lúc nào quét |
| **CIC-IDS2017** | Kiểm tra rule trên lưu lượng thật; làm nền cho phần ML | Tải PCAP ngày có PortScan (thứ Sáu, buổi chiều) và file CSV tương ứng; replay bằng Suricata với `HOME_NET` đúng dải victim của dataset; ML: `ml/train_portscan.py` | PCAP rất lớn; đối chiếu IP attacker/victim và các kiểu Nmap tác giả dùng trong paper và trang dataset trước khi tính tỷ lệ |
| **UNSW-NB15** | Bổ sung nhãn Reconnaissance | Dùng CSV cho ML | Reconnaissance gộp nhiều kỹ thuật, không chỉ quét cổng |
| **Lưu lượng bình thường** | Đo false positive | `gen_benign_traffic.sh`; pcap sạch từ CIC (BENIGN) | Lưu lượng lab nghèo hơn mạng thật: nêu hạn chế |

Replay pcap qua Suricata với rule `drop` không cho biết thời gian chặn thực; dùng rule `alert` (`local.rules`) khi replay, rồi đối chiếu cảnh báo với nhãn.

## Hướng ML (tùy chọn, không bắt buộc với đề tài)

`python3 ml/train_portscan.py --csv <file CIC PortScan> <file CIC BENIGN>` (hoặc `--synthetic` để kiểm tra script chạy). Cần nêu rõ trong báo cáo: loại cột `Destination Port`, nguy cơ rò rỉ do chia ngẫu nhiên các flow gần như trùng nhau, và việc đặc trưng flow khác với đặc trưng gói của rule Suricata.
