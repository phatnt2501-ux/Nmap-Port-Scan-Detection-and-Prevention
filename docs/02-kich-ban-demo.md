# 2. Kịch bản demo (≈ 15 phút)

Chuẩn bị 3 cửa sổ trên máy IPS (hoặc dùng tmux) để khán giả thấy phản ứng theo thời gian thực:

```bash
# Cửa sổ A: cảnh báo
sudo tail -f /var/log/suricata/fast.log
# Cửa sổ B: blacklist
watch -n1 'sudo nft list set inet ids blacklist4'
# Cửa sổ C: quyết định của autoblock
sudo journalctl -u autoblock -f
```

## Bước 0 — Kiểm chứng rule (làm một lần, trước khi demo)

Mục đích: chắc chắn rule hoạt động đúng như thiết kế, đặc biệt ngưỡng và hai rule dễ false positive.

```bash
sudo lab-mode ids
# (a) Biên ngưỡng — trên Kali. Ngưỡng FIN là 10 gói / 10 giây:
sudo ./scripts/scapy_scans.py --target 10.0.2.10 --kind fin --count 9  --rate 20   # KHÔNG được có cảnh báo
sleep 15
sudo ./scripts/scapy_scans.py --target 10.0.2.10 --kind fin --count 12 --rate 20   # PHẢI có cảnh báo sid 1000001
# (b) Lưu lượng bình thường không được kích Maimon/ACK:
for i in $(seq 1 40); do curl -s -o /dev/null http://10.0.2.10/; done              # không có sid 1000004/1000006
# (c) Xmas, NULL, ACK, SYN:
for k in null xmas ack; do sudo ./scripts/scapy_scans.py --target 10.0.2.10 --kind $k --count 25 --rate 30; sleep 15; done
```
Ghi lại kết quả (đạt/không đạt) vào báo cáo mục "Kiểm chứng rule". Nếu (a) hoặc (c) không có cảnh báo, xem bảng lỗi trong [01-dung-lab.md](01-dung-lab.md#16-xử-lý-lỗi-thường-gặp).

## Bước 1 — Đường cơ sở: chưa có IDS/IPS

```bash
# IPS:  sudo lab-mode off && sudo lab-mode flush
# Kali:
nmap -sS -Pn -n -p 1-1000 10.0.2.10      # liệt kê các cổng mở của Metasploitable
nmap -sF -Pn -n -p 1-1000 10.0.2.10      # FIN scan: các cổng mở hiện "open|filtered"
```
Thông điệp: không có phòng thủ thì Nmap thấy toàn bộ dịch vụ.

## Bước 2 — Chỉ phát hiện (IDS)

```bash
# IPS:  sudo lab-mode ids   (autoblock tạm dừng để thấy cảnh báo thuần: sudo systemctl stop autoblock)
# Kali:
nmap -sF -Pn -n -p 1-1000 10.0.2.10
nmap -sN -Pn -n -p 1-1000 10.0.2.10
nmap -sX -Pn -n -p 1-1000 10.0.2.10
```
Cửa sổ A hiện `LOCAL NMAP FIN scan (-sF)`, `... NULL ...`, `... Xmas ...`. Nmap vẫn trả kết quả đầy đủ — IDS chỉ *báo*, không *chặn*. Xem thống kê:

```bash
jq -r 'select(.event_type=="alert") | [.timestamp,.src_ip,.alert.signature] | @tsv' /var/log/suricata/eve.json | tail
```

## Bước 3 — Phản ứng tự động (IDS + autoblock)

```bash
# IPS:  sudo systemctl start autoblock ; sudo lab-mode flush
# Kali:
nmap -sX -Pn -n -p 1-1000 10.0.2.10          # lần 1: bị phát hiện, vài giây sau IP bị chặn
nmap -sS -Pn -n -p 1-1000 10.0.2.10          # lần 2: toàn bộ cổng "filtered", host như biến mất
ping -c3 10.0.2.10                           # ping cũng không thông: chặn ở mức IP
```
Cửa sổ B hiện `10.0.1.10 timeout 9m…`. Sau 10 phút (hoặc `sudo lab-mode flush`) Kali truy cập lại được — giải thích vì sao phải có `timeout`.

## Bước 4 — IPS inline

```bash
# IPS:  sudo lab-mode ips ; sudo lab-mode flush
# Kali:
nmap -sF -Pn -n -p 1-1000 10.0.2.10
```
Quan sát: một số cổng đầu có thể lộ (gói dưới ngưỡng lọt qua), sau đó gói bị `drop` và IP vào blacklist. So sánh "số cổng liệt kê" giữa bước 2 và bước 4 — đó là lợi ích định lượng của IPS. Xem các gói bị drop:

```bash
jq -c 'select(.event_type=="alert" and .alert.action=="blocked") | [.timestamp,.src_ip,.alert.signature]' /var/log/suricata/eve.json | tail
```

## Bước 5 — Né tránh và giới hạn

```bash
# IPS: sudo lab-mode flush (lặp lại giữa mỗi lệnh)
nmap -sS -Pn -n -p 1-100 --scan-delay 2s 10.0.2.10      # chậm: dưới ngưỡng -> không bị phát hiện
nmap -sF -Pn -n -f 10.0.2.10                            # phân mảnh: kiểm tra Suricata ráp lại gói
nmap -sS -Pn -n -D RND:5 10.0.2.10                      # decoy: xem autoblock chặn IP nào
```
Với `-D`, xem cửa sổ C: IP giả cũng có thể bị chặn. Đây là lý do có `whitelist`, `protected_networks`, `max_blocks_per_minute`, `timeout`. Dùng làm ví dụ cho phần thảo luận.

## Bước 6 — False positive

```bash
# Kali:
export TARGET=10.0.2.10 TAG=demo
./scripts/gen_benign_traffic.sh
```
Không được có IP Kali vào blacklist. Nếu có, ghi lại rule nào kích (sid) và hiệu chỉnh ngưỡng.

## Bước 7 — Thực nghiệm đầy đủ (chạy qua đêm)

```bash
# Kali — mỗi chế độ một TAG, trước đó đặt chế độ tương ứng trên máy IPS
export TARGET=10.0.2.10 IPS_SSH=ips@10.0.1.1
for mode in off ids ips; do
  ssh $IPS_SSH "sudo lab-mode $mode"
  [ "$mode" = "off" ] && tag=baseline || tag=$mode
  TAG=$tag sudo -E ./scripts/run_experiments.sh      # ma trận quét tấn công
  TAG=$tag sudo -E ./scripts/gen_benign_traffic.sh   # lưu lượng hợp lệ, ghi chung file CSV của TAG đó
done
# Chép results/*/experiment_log.csv + clock_offset.txt sang máy IPS, rồi:
python3 scripts/analyze.py --log results/ids-*/experiment_log.csv results/ips-*/experiment_log.csv \
     --eve /var/log/suricata/eve.json --blocks /var/log/autoblock.jsonl \
     --attacker-ip 10.0.1.10 --offset-file results/ids-*/clock_offset.txt --out results/analysis --chart
```
Lưu ý: `--offset-file` nhận một file. Nếu hai lần chạy có lệch khác nhau, chạy `analyze.py` riêng cho từng lần.
