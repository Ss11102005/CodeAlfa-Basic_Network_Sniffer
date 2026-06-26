#!/usr/bin/env python3
"""Basic Network Sniffer — captures and displays packet info in real time."""

import argparse
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw


def format_payload(payload: bytes, max_len: int = 64) -> str:
    text = payload[:max_len].decode("utf-8", errors="replace").replace("\n", "\\n")
    return f"{text!r}{'...' if len(payload) > max_len else ''}"


def process_packet(pkt) -> None:
    if not pkt.haslayer(IP):
        return

    ip = pkt[IP]
    proto = ip.proto

    # Protocol label and port info
    if pkt.haslayer(TCP):
        layer = pkt[TCP]
        proto_name = "TCP"
        ports = f"{layer.sport} → {layer.dport}  flags={layer.flags}"
    elif pkt.haslayer(UDP):
        layer = pkt[UDP]
        proto_name = "UDP"
        ports = f"{layer.sport} → {layer.dport}"
    elif pkt.haslayer(ICMP):
        layer = pkt[ICMP]
        proto_name = "ICMP"
        ports = f"type={layer.type} code={layer.code}"
    else:
        proto_name = f"PROTO({proto})"
        ports = ""

    payload_info = ""
    if pkt.haslayer(Raw):
        payload_info = f"  payload={format_payload(bytes(pkt[Raw]))}"

    print(f"[{proto_name}]  {ip.src} → {ip.dst}  {ports}{payload_info}")


def main():
    parser = argparse.ArgumentParser(description="Basic Network Sniffer")
    parser.add_argument("-i", "--iface", default=None, help="Network interface (default: all)")
    parser.add_argument("-c", "--count", type=int, default=0, help="Packets to capture (0 = infinite)")
    parser.add_argument("-f", "--filter", default="ip", help="BPF filter string (default: 'ip')")
    args = parser.parse_args()

    iface_info = args.iface or "all interfaces"
    print(f"Sniffing on {iface_info}  filter='{args.filter}'  count={args.count or '∞'}")
    print("-" * 60)

    sniff(
        iface=args.iface,
        filter=args.filter,
        prn=process_packet,
        count=args.count,
        store=False,
    )


if __name__ == "__main__":
    main()
