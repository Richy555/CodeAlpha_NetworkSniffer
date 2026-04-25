"""
Task 1: Basic Network Sniffer
CodeAlpha Cybersecurity Internship
Requires: scapy  ->  pip install scapy
Run as Administrator / root for raw packet capture.
"""

import sys
import time
from datetime import datetime
from collections import defaultdict

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw, ARP, Ether
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

# ─── Stats tracker ────────────────────────────────────────────────────────────
stats = defaultdict(int)
packet_log = []

BANNER = r"""
╔═══════════════════════════════════════════════════════╗
║          CodeAlpha — Basic Network Sniffer            ║
║              Task 1 | Cybersecurity Intern            ║
╚═══════════════════════════════════════════════════════╝
"""

PROTO_MAP = {6: "TCP", 17: "UDP", 1: "ICMP"}


def format_payload(payload: bytes, max_len: int = 80) -> str:
    """Return a printable representation of raw payload bytes."""
    try:
        text = payload.decode("utf-8", errors="replace")
        text = "".join(c if c.isprintable() else "." for c in text)
        return text[:max_len] + ("…" if len(text) > max_len else "")
    except Exception:
        return payload.hex()[:max_len]


def handle_packet(pkt):
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]

    # ── ARP ────────────────────────────────────────────────────────────────────
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        op = "REQUEST" if arp.op == 1 else "REPLY"
        print(f"[{ts}] [ARP {op}] {arp.psrc} ({arp.hwsrc})  →  {arp.pdst}")
        stats["ARP"] += 1
        return

    if not pkt.haslayer(IP):
        return

    ip = pkt[IP]
    proto_name = PROTO_MAP.get(ip.proto, f"Proto-{ip.proto}")
    stats[proto_name] += 1
    stats["Total"] += 1

    # ── TCP ────────────────────────────────────────────────────────────────────
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        flags = []
        flag_map = {"S": "SYN", "A": "ACK", "F": "FIN", "R": "RST", "P": "PSH"}
        for f, name in flag_map.items():
            if f in str(tcp.flags):
                flags.append(name)
        flag_str = "|".join(flags) if flags else "—"

        payload_info = ""
        if pkt.haslayer(Raw):
            raw = bytes(pkt[Raw])
            payload_info = f"\n          └─ Payload ({len(raw)}B): {format_payload(raw)}"

        print(
            f"[{ts}] [TCP] {ip.src}:{tcp.sport}  →  {ip.dst}:{tcp.dport}  "
            f"Flags={flag_str}  TTL={ip.ttl}  Len={ip.len}{payload_info}"
        )

    # ── UDP / DNS ──────────────────────────────────────────────────────────────
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        dns_info = ""
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            query = pkt[DNSQR].qname.decode(errors="replace").rstrip(".")
            dns_info = f"  DNS-QUERY={query}"
            stats["DNS"] += 1

        payload_info = ""
        if pkt.haslayer(Raw) and not dns_info:
            raw = bytes(pkt[Raw])
            payload_info = f"\n          └─ Payload ({len(raw)}B): {format_payload(raw)}"

        print(
            f"[{ts}] [UDP] {ip.src}:{udp.sport}  →  {ip.dst}:{udp.dport}  "
            f"TTL={ip.ttl}  Len={ip.len}{dns_info}{payload_info}"
        )

    # ── ICMP ───────────────────────────────────────────────────────────────────
    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        icmp_types = {0: "Echo-Reply", 8: "Echo-Request", 3: "Dest-Unreachable",
                      11: "TTL-Exceeded"}
        icmp_type = icmp_types.get(icmp.type, f"Type-{icmp.type}")
        print(
            f"[{ts}] [ICMP] {ip.src}  →  {ip.dst}  "
            f"Type={icmp_type}  TTL={ip.ttl}"
        )

    # Record
    packet_log.append({
        "time": ts, "src": ip.src, "dst": ip.dst,
        "proto": proto_name, "len": ip.len
    })


def print_summary():
    print("\n" + "═" * 55)
    print("  CAPTURE SUMMARY")
    print("═" * 55)
    for proto, count in sorted(stats.items(), key=lambda x: -x[1]):
        bar = "█" * min(count, 30)
        print(f"  {proto:<10} {count:>5}  {bar}")
    print("═" * 55)


def demo_mode():
    """Run a demo without real packet capture (for testing/demo purposes)."""
    import random, socket
    print("[DEMO MODE] Simulating packet capture — install scapy for real capture.\n")
    sample = [
        ("192.168.1.10", "142.250.80.46",  "TCP",  443, 80,  "SYN"),
        ("10.0.0.5",     "8.8.8.8",        "UDP",  53,  1234, "DNS"),
        ("192.168.1.20", "192.168.1.1",    "ICMP", 0,   0,    "Echo-Request"),
        ("172.16.0.3",   "104.16.133.229", "TCP",  80,  52000, "PSH|ACK"),
    ]
    try:
        for i in range(20):
            src, dst, proto, dport, sport, flags = random.choice(sample)
            ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
            if proto == "TCP":
                print(f"[{ts}] [TCP] {src}:{sport}  →  {dst}:{dport}  Flags={flags}  TTL=64  Len=60")
            elif proto == "UDP":
                query = random.choice(["google.com", "github.com", "openai.com"])
                print(f"[{ts}] [UDP] {src}:{sport}  →  {dst}:{dport}  TTL=64  Len=40  DNS-QUERY={query}")
            else:
                print(f"[{ts}] [ICMP] {src}  →  {dst}  Type=Echo-Request  TTL=64")
            stats[proto] += 1
            stats["Total"] += 1
            time.sleep(0.4)
    except KeyboardInterrupt:
        pass
    print_summary()


def main():
    print(BANNER)

    if not SCAPY_AVAILABLE:
        print("  [!] scapy not installed. Running in DEMO mode.")
        print("  [!] To enable real capture: pip install scapy\n")
        demo_mode()
        return

    # Choose interface
    iface = None
    if len(sys.argv) > 1:
        iface = sys.argv[1]

    count = 50  # packets to capture (0 = unlimited)
    if len(sys.argv) > 2:
        try:
            count = int(sys.argv[2])
        except ValueError:
            pass

    print(f"  Interface : {iface or 'default'}")
    print(f"  Capture   : {count if count else 'unlimited'} packets")
    print(f"  Started   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("  Press Ctrl+C to stop\n")
    print("─" * 55)

    try:
        sniff(
            iface=iface,
            prn=handle_packet,
            count=count,
            store=False,
            filter="ip or arp",
        )
    except PermissionError:
        print("\n[ERROR] Run as Administrator/root for raw packet capture.")
        print("        Windows: right-click → Run as Administrator")
        print("        Linux/Mac: sudo python sniffer.py")
    except KeyboardInterrupt:
        pass

    print_summary()


if __name__ == "__main__":
    main()
