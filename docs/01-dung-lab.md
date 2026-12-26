# 1. Dựng lab

## 1.1 Máy ảo cần có

| Máy | Hệ điều hành | RAM / CPU gợi ý | Vai trò |
|---|---|---|---|
| Kali | Kali Linux | 2 GB / 2 | attacker (Nmap, Scapy) |
| IPS | Ubuntu Server 22.04/24.04 | 2–4 GB / 2 | Suricata + nftables + router |
| Victim | Metasploitable2 (hoặc Ubuntu Server) | 512 MB–1 GB / 1 | mục tiêu có dịch vụ mở |

Metasploitable2 đăng nhập `msfadmin / msfadmin`, có sẵn FTP, SSH, HTTP, SMB, MySQL… giúp kết quả quét có nhiều cổng mở để so sánh.

## 1.2 Mạng (VirtualBox hoặc VMware)

Dùng **Internal Network** (VirtualBox) hoặc **LAN Segment** (VMware), không bridge ra mạng thật.

| Máy | Adapter | Mạng | IP |
|---|---|---|---|
| Kali | 1 | `net-att` | 10.0.1.10/24, gateway 10.0.1.1 |
| IPS | 1 | NAT (chỉ để cài gói, cài xong có thể tắt) | DHCP |
| IPS | 2 | `net-att` | 10.0.1.1/24 |
| IPS | 3 | `net-vic` | 10.0.2.1/24 |
| Victim | 1 | `net-vic` | 10.0.2.10/24, gateway 10.0.2.1 |

**IPS (Ubuntu, netplan)** — `/etc/netplan/50-lab.yaml` (tên NIC xem bằng `ip -br link`, ví dụ `enp0s3/8/9`):

```yaml
network:
  version: 2
  ethernets:
    enp0s3: { dhcp4: true }
    enp0s8: { addresses: [10.0.1.1/24] }
    enp0s9: { addresses: [10.0.2.1/24] }
```
`sudo netplan apply`

**Kali:**
```bash
nmcli con show                      # lấy tên kết nối, ví dụ "Wired connection 1"
sudo nmcli con mod "Wired connection 1" ipv4.method manual \
     ipv4.addresses 10.0.1.10/24 ipv4.gateway 10.0.1.1
sudo nmcli con up "Wired connection 1"
```

**Metasploitable2** — `/etc/network/interfaces`:
```
auto eth0
iface eth0 inet static
address 10.0.2.10
netmask 255.255.255.0
gateway 10.0.2.1
```
`sudo /etc/init.d/networking restart`

**Kiểm tra đường đi:** từ Kali `ping 10.0.2.10`, `curl -I http://10.0.2.10/`. Nếu không thông: kiểm tra `sysctl net.ipv4.ip_forward` trên máy IPS (phải bằng 1) và gateway của hai đầu.

**Sơ đồ rút gọn 2 máy:** nếu máy yếu, bỏ máy IPS, cài Suricata ngay trên Victim (Ubuntu). Đặt `HOME_NET=<IP victim>/32`, `IDS_IFACE=<NIC victim>`. `lab-mode ips` vẫn dùng được vì `nfqueue.nft` có chain `input`/`output`. Mô hình 3 máy sát thực tế hơn nên ưu tiên khi đủ tài nguyên.

## 1.3 Đồng hồ

Các chỉ số thời gian (TTD/TTB) cần hai máy cùng giờ. Cách rẻ nhất: `run_experiments.sh` tự đo lệch đồng hồ qua SSH (`clock_offset.txt`) và `analyze.py --offset-file` bù lại. Muốn chính xác hơn: để cả hai máy đồng bộ chung một nguồn NTP.

## 1.4 SSH không mật khẩu Kali → IPS

`run_experiments.sh` cần xóa blacklist giữa các lượt:

```bash
# trên Kali
ssh-keygen -t ed25519
ssh-copy-id ips@10.0.1.1
# trên IPS: cho phép sudo lab-mode không hỏi mật khẩu (chỉ lệnh này)
echo 'ips ALL=(root) NOPASSWD: /usr/local/bin/lab-mode, /opt/nmap-ids/lab-mode.sh' | sudo tee /etc/sudoers.d/lab-mode
sudo chmod 440 /etc/sudoers.d/lab-mode
```
Thử: `ssh ips@10.0.1.1 'sudo lab-mode status'` phải chạy không hỏi gì.

## 1.5 Cài đặt

```bash
# IPS
sudo HOME_NET=10.0.2.0/24 ./setup/install_ids.sh      # thêm USE_OISF_PPA=1 nếu muốn Suricata mới hơn
sudo ./setup/network_ips.sh enp0s8 enp0s9
sudoedit /etc/nmap-ids/lab.env                          # IDS_IFACE=enp0s8
sudoedit /etc/nmap-ids/autoblock.json                   # whitelist, protected_networks
# Kali
sudo ./setup/kali_attacker.sh
```

`install_ids.sh` cuối cùng chạy `suricata -T` với cả hai file rule; **bước này phải qua** trước khi làm tiếp.

## 1.6 Xử lý lỗi thường gặp

| Triệu chứng | Nguyên nhân / cách xử lý |
|---|---|
| `suricata -T` báo lỗi ở `flags`, `unknown keyword` | Suricata 8 đổi tên thành `tcp.flags`. Chạy `sed -i 's/ flags:/ tcp.flags:/; s/,12;/,CE;/' /etc/suricata/rules/local*.rules` rồi `-T` lại. |
| `flow:not_established` không bắn (ACK/Maimon) | Thử bỏ `flow:not_established;` trong sid 1000004/1000006 để kiểm tra; ghi lại hành vi vào báo cáo. Bỏ keyword này sẽ tăng false positive. |
| Không có cảnh báo | `HOME_NET` sai dải; `IDS_IFACE` sai NIC; kiểm tra `tail /var/log/suricata/suricata.log`; chạy `ethtool -k <nic>` xem offload đã tắt chưa. |
| Quét xong mà không bị chặn | `systemctl status autoblock`; `journalctl -u autoblock -f`; kiểm tra `eve.json` có dòng `"event_type":"alert"` (`jq -c 'select(.event_type=="alert")' /var/log/suricata/eve.json \| tail`). |
| Autoblock chạy nhưng IP không vào set | `nft list ruleset \| grep -A3 "table inet ids"`; bảng có tồn tại không? chạy `sudo lab-mode ids` để nạp. |
| Mất kết nối khi bật IPS | Suricata chưa chạy hoặc NFQUEUE sai số. `sudo lab-mode off` rồi bật lại. `bypass` đã bật nên bình thường gói vẫn đi qua. |
| Kali vẫn quét được sau khi chặn | Chain blacklist phải có `priority -300` (nhỏ hơn chain queue). Xem `nft list table inet ids`. |
| `nmap -sF` trên Metasploitable thấy mọi cổng `open\|filtered` | Bình thường: FIN/NULL/Xmas không phân biệt được open với filtered trên Linux. Cổng đóng trả RST. |
| Nmap `-T0/-T1` chạy rất lâu | Dùng `SLOW_TIMINGS="0 1" SLOW_PORTS=1-20`, giới hạn thời gian bằng `NMAP_TIMEOUT`. |

## 1.7 Dọn dẹp

```bash
sudo lab-mode off && sudo lab-mode flush
sudo systemctl disable --now autoblock
sudo nft delete table inet ids 2>/dev/null
```
