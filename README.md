# Network Packet Analyzer

A Python-based network packet analyzer built with Scapy that captures and inspects live network traffic in real time. Designed to demonstrate core network security monitoring concepts including protocol analysis, suspicious activity detection, and traffic logging.

---

## Features

- **Live packet capture** — Monitors all incoming and outgoing traffic on your network interface
- **Protocol filtering** — Capture only TCP, UDP, or ICMP traffic using command-line flags
- **Suspicious activity detection** — Flags access to sensitive ports (SSH, Telnet, RDP, FTP, Metasploit default) and detects potential port scan behavior
- **IP tracking** — Tracks the most active IPs and which IPs are hitting the most unique ports
- **Timestamped logging** — All packets and alerts are written to `packet_log.txt` for later review
- **Session summary** — Prints a clean summary report at the end of every capture session

---

## Why I Built This

Understanding how traffic moves across a network is foundational to cybersecurity. This project was built to learn how packet capture tools like Wireshark work under the hood, and to apply that knowledge by building detection logic for common suspicious behaviors like port scanning and sensitive port access.

---

## Tech Stack

- Python 3.13
- [Scapy](https://scapy.net/) — packet capture and inspection
- Npcap — Windows low-level packet capture driver

---

## Requirements

- Python 3.8+
- Npcap (Windows only) — [Download here](https://npcap.com/#download)
  - During install, check **"Install Npcap in WinPcap API-compatible mode"**
- Scapy
```bash
pip install scapy
```

> **Important:** Must be run with administrator privileges for packet capture to work.

---

## Usage

**Capture all traffic (unlimited):**
```bash
python analyzer.py
```

**Filter by protocol:**
```bash
python analyzer.py --filter TCP
python analyzer.py --filter UDP
python analyzer.py --filter ICMP
```

**Limit packet count:**
```bash
python analyzer.py --count 100
```

**Combine flags:**
```bash
python analyzer.py --filter TCP --count 200
```

---

## Example Output
```
=== Network Packet Analyzer ===
Protocol filter : All
Packet limit    : 100
Logging to      : C:\...\packet_log.txt
Press Ctrl+C to stop.

[2026-02-24 16:12:00] [INFO]  TCP | 192.168.1.77 -> 20.50.80.212 | Port: 443
[2026-02-24 16:12:00] [INFO]  UDP | 192.168.1.98 -> 192.168.1.255 | Port: 54915
[2026-02-24 16:12:05] [ALERT] Sensitive port accessed: SSH (port 22) from 192.168.1.45

==================================================
           CAPTURE SUMMARY
==================================================
  Total packets captured : 84
  TCP                    : 74
  UDP                    : 10
  ICMP                   : 0
  Other                  : 0
  Alerts triggered       : 1

  Top 5 most active IPs:
    192.168.1.77              40 packets
    13.68.233.9               16 packets

  IPs with most unique ports accessed:
    192.168.1.77              3 unique ports
==================================================
```

---

## Suspicious Activity Detection

The analyzer watches for two categories of suspicious behavior:

**Sensitive port access** — Alerts when any IP communicates on ports commonly associated with remote access or attack tools:

| Port | Service |
|------|---------|
| 21   | FTP |
| 22   | SSH |
| 23   | Telnet |
| 3389 | RDP |
| 4444 | Metasploit default |
| 8080 | Alternative HTTP |

**Port scan detection** — Alerts when a single source IP hits 10 or more unique destination ports, which is a common indicator of reconnaissance activity.

---

## Ethical Use

This tool is intended for use only on networks you own or have explicit permission to monitor. Running packet analyzers on networks without authorization is illegal. All testing was performed on a local home network in a controlled environment.

---

## Future Improvements

- DNS query logging
- GeoIP lookup to map external IPs to countries
- Real-time dashboard using a web interface
- PCAP file export for analysis in Wireshark