# -*- coding: utf-8 -*-
import sys
sys.stdout.reconfigure(encoding='utf-8')

from scapy.all import sniff, IP, TCP, UDP, ICMP
import datetime
import os
import argparse
import signal
from collections import defaultdict

# ── Log file setup ──────────────────────────────────────────────
LOG_FILE = "packet_log.txt"

def log(message, alert=False):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    prefix = "[ALERT]" if alert else "[INFO] "
    entry = f"[{timestamp}] {prefix} {message}"
    print(entry)
    with open(LOG_FILE, "a") as f:
        f.write(entry + "\n")

# ── Stats tracking ───────────────────────────────────────────────
stats = {
    "total": 0,
    "TCP": 0,
    "UDP": 0,
    "ICMP": 0,
    "OTHER": 0,
    "alerts": 0
}
port_tracker = defaultdict(set)
top_ips = defaultdict(int)

PORT_SCAN_THRESHOLD = 10
SUSPICIOUS_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP",
    4444: "Metasploit", 8080: "Alt-HTTP", 1337: "Hacker port"
}

# ── Suspicious activity detection ───────────────────────────────
def check_suspicious(src, dst, port, proto):
    alerts = []

    if isinstance(port, int) and port in SUSPICIOUS_PORTS:
        alerts.append(f"Sensitive port accessed: {SUSPICIOUS_PORTS[port]} (port {port}) from {src}")

    if isinstance(port, int):
        port_tracker[src].add(port)
        if len(port_tracker[src]) == PORT_SCAN_THRESHOLD:
            alerts.append(f"Possible port scan detected from {src} ({len(port_tracker[src])} unique ports hit)")

    return alerts

# ── Summary report ───────────────────────────────────────────────
def print_summary(signum=None, frame=None):
    print("\n")
    print("=" * 50)
    print("           CAPTURE SUMMARY")
    print("=" * 50)
    print(f"  Total packets captured : {stats['total']}")
    print(f"  TCP                    : {stats['TCP']}")
    print(f"  UDP                    : {stats['UDP']}")
    print(f"  ICMP                   : {stats['ICMP']}")
    print(f"  Other                  : {stats['OTHER']}")
    print(f"  Alerts triggered       : {stats['alerts']}")

    if top_ips:
        print("\n  Top 5 most active IPs:")
        sorted_ips = sorted(top_ips.items(), key=lambda x: x[1], reverse=True)[:5]
        for ip, count in sorted_ips:
            print(f"    {ip:<25} {count} packets")

    if port_tracker:
        print("\n  IPs with most unique ports accessed:")
        sorted_scanners = sorted(port_tracker.items(), key=lambda x: len(x[1]), reverse=True)[:3]
        for ip, ports in sorted_scanners:
            print(f"    {ip:<25} {len(ports)} unique ports")

    print("=" * 50)
    print(f"  Full log saved to: {os.path.abspath(LOG_FILE)}")
    print("=" * 50)

    with open(LOG_FILE, "a") as f:
        f.write("\n[SUMMARY] Total packets: {}, TCP: {}, UDP: {}, ICMP: {}, Alerts: {}\n".format(
            stats['total'], stats['TCP'], stats['UDP'], stats['ICMP'], stats['alerts']
        ))

    sys.exit(0)

# ── Packet analysis ──────────────────────────────────────────────
def analyze_packet(packet, filter_proto=None):
    if not packet.haslayer(IP):
        return

    src = packet[IP].src
    dst = packet[IP].dst

    if packet.haslayer(TCP):
        proto = "TCP"
        port = packet[TCP].dport
    elif packet.haslayer(UDP):
        proto = "UDP"
        port = packet[UDP].dport
    elif packet.haslayer(ICMP):
        proto = "ICMP"
        port = "N/A"
    else:
        proto = "OTHER"
        port = "N/A"

    if filter_proto and proto != filter_proto.upper():
        return

    stats["total"] += 1
    stats[proto] = stats.get(proto, 0) + 1
    top_ips[src] += 1

    log(f"{proto} | {src} -> {dst} | Port: {port}")

    alerts = check_suspicious(src, dst, port, proto)
    for alert in alerts:
        stats["alerts"] += 1
        log(alert, alert=True)

# ── Argument parsing ─────────────────────────────────────────────
def parse_args():
    parser = argparse.ArgumentParser(description="Network Packet Analyzer")
    parser.add_argument("--filter", "-f", choices=["TCP", "UDP", "ICMP"],
                        help="Filter by protocol. Default: all.", default=None)
    parser.add_argument("--count", "-c", type=int,
                        help="Number of packets to capture. Default: unlimited.", default=0)
    return parser.parse_args()

# ── Entry point ──────────────────────────────────────────────────
if __name__ == "__main__":
    args = parse_args()

    signal.signal(signal.SIGINT, print_summary)

    print("=== Network Packet Analyzer ===")
    print(f"Protocol filter : {args.filter if args.filter else 'All'}")
    print(f"Packet limit    : {args.count if args.count else 'Unlimited'}")
    print(f"Logging to      : {os.path.abspath(LOG_FILE)}")
    print("Press Ctrl+C to stop.\n")

    sniff(
        prn=lambda pkt: analyze_packet(pkt, filter_proto=args.filter),
        store=False,
        count=args.count
    )

    print_summary()