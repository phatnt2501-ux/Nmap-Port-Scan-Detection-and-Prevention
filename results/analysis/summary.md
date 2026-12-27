# Ket qua thuc nghiem

## Tom tat theo nhan (muc luot)

| Tag | TP | FN | FP | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| ids | 7 | 0 | 5 | 13 | 0.58 | 1.00 | 0.74 |
| ips | 7 | 0 | 3 | 15 | 0.70 | 1.00 | 0.82 |

## Quet tan cong

| Tag | Kieu quet | -T | Luot | Phat hien | Ti le | TTD(s) | Bi chan | TTB(s) | Cong open | Cong liet ke | SID |
|---|---|---|---|---|---|---|---|---|---|---|---|
| ids | sA | T4 | 1 | 1 | 100% | 1.5 | 0 | - | 0 | 0 | 1000006 |
| ids | sF | T4 | 1 | 1 | 100% | -0.1 | 0 | - | 0 | 0 | 1000001 |
| ids | sM | T4 | 1 | 1 | 100% | -0.1 | 0 | - | 0 | 0 | 1000004 |
| ids | sN | T4 | 1 | 1 | 100% | -0.1 | 0 | - | 0 | 0 | 1000002 |
| ids | sS | T4 | 1 | 1 | 100% | 1.9 | 0 | - | 0 | 0 | 1000005 |
| ids | sT | T4 | 1 | 1 | 100% | 2.0 | 0 | - | 0 | 0 | 1000005 |
| ids | sX | T4 | 1 | 1 | 100% | -0.1 | 0 | - | 0 | 0 | 1000003 |
| ips | sA | T4 | 1 | 1 | 100% | 1.4 | 0 | - | 0 | 0 | 1000006 |
| ips | sF | T4 | 1 | 1 | 100% | -0.1 | 0 | - | 0 | 0 | 1000001 |
| ips | sM | T4 | 1 | 1 | 100% | -0.1 | 0 | - | 0 | 0 | 1000004 |
| ips | sN | T4 | 1 | 1 | 100% | -0.1 | 0 | - | 0 | 0 | 1000002 |
| ips | sS | T4 | 1 | 1 | 100% | 2.0 | 0 | - | 0 | 0 | 1000005 |
| ips | sT | T4 | 1 | 1 | 100% | 2.0 | 0 | - | 0 | 0 | 1000005 |
| ips | sX | T4 | 1 | 1 | 100% | -0.1 | 0 | - | 0 | 0 | 1000003 |

## Luu luong hop le (false positive)

| Tag | Hoat dong | Luot | Luot co canh bao | Ti le FP | SID |
|---|---|---|---|---|---|
| ids | admin_sV_2p | 3 | 0 | 0% | - |
| ids | http_browse | 3 | 0 | 0% | - |
| ids | http_parallel | 3 | 3 | 100% | 1000005 |
| ids | ping_burst | 3 | 0 | 0% | - |
| ids | small_scan_8p | 3 | 2 | 67% | 1000005 |
| ids | ssh_banner | 3 | 0 | 0% | - |
| ips | admin_sV_2p | 3 | 0 | 0% | - |
| ips | http_browse | 3 | 0 | 0% | - |
| ips | http_parallel | 3 | 3 | 100% | 1000005 |
| ips | ping_burst | 3 | 0 | 0% | - |
| ips | small_scan_8p | 3 | 0 | 0% | - |
| ips | ssh_banner | 3 | 0 | 0% | - |

_TTD = thoi gian tu luc bat dau luot den canh bao dau tien; TTB = den luc IP bi them vao blacklist; gia tri la trung vi. 'Cong liet ke' = so cong nmap bao co trang thai khac closed/filtered mac dinh (so sanh giua tag ids va ips de thay IPS giau duoc bao nhieu cong)._
