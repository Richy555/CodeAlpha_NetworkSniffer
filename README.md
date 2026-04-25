# Task 1 — Basic Network Sniffer

## What it does
Captures live network packets and displays:
- Source / Destination IP & Port
- Protocol (TCP, UDP, ICMP, ARP, DNS)
- TCP flags (SYN, ACK, FIN, RST, PSH)
- Payload preview
- End-of-session statistics chart

## Requirements
- Python 3.8+
- scapy library

## How to Run in VS Code

### Step 1 — Install dependency
Open VS Code Terminal (`Ctrl + ~`) and run:
```
pip install scapy
```

### Step 2 — Run (Administrator required)
**Windows** — open VS Code as Administrator, then:
```
python sniffer.py
```
With specific interface and packet count:
```
python sniffer.py Wi-Fi 100
```

**Linux / macOS:**
```
sudo python sniffer.py
```

### Demo mode (no admin / no scapy)
Just run normally without scapy installed — it will simulate packets automatically.

## Arguments
| Argument | Description | Default |
|---|---|---|
| `iface` | Network interface name | system default |
| `count` | Number of packets to capture (0 = unlimited) | 50 |

## Output Example
```
[14:32:01.123] [TCP] 192.168.1.5:52341 → 142.250.80.46:443  Flags=SYN  TTL=64  Len=60
[14:32:01.456] [UDP] 192.168.1.5:1024  → 8.8.8.8:53         TTL=64  Len=40  DNS-QUERY=google.com
[14:32:01.789] [ICMP] 192.168.1.5 → 8.8.8.8  Type=Echo-Request  TTL=64
```
