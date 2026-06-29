#!/usr/bin/env python3
"""
Basic Network Sniffer — Windows Version (uses Scapy + Npcap)
=============================================================
Requirements:
    1. Install Npcap from https://npcap.com
    2. pip install scapy

Run (as Administrator in VS Code):
    python network_sniffer_windows.py
    python network_sniffer_windows.py -c 20        # stop after 20 packets
    python network_sniffer_windows.py -f tcp        # filter: tcp/udp/icmp
    python network_sniffer_windows.py -o log.txt    # save to file
"""

import argparse
import datetime
import sys

# ── Try importing Scapy ──────────────────────────────────────────────────────
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, Ether
except ImportError:
    sys.exit(
        "\n[!] Scapy not found.\n"
        "    Run:  pip install scapy\n"
        "    Also install Npcap from https://npcap.com\n"
    )

# ── ANSI colors (work in Windows Terminal / VS Code terminal) ────────────────
RESET   = "\033[0m"
BOLD    = "\033[1m"
CYAN    = "\033[96m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
RED     = "\033[91m"
MAGENTA = "\033[95m"
DIM     = "\033[2m"

# Enable ANSI on Windows
import os
os.system("")

PORT_SERVICES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    143: "IMAP", 443: "HTTPS", 3306: "MySQL", 8080: "HTTP-alt",
}

packet_count = 0
log_file = None


def port_label(port):
    svc = PORT_SERVICES.get(port, "")
    return f"{port} ({svc})" if svc else str(port)


def format_payload(data, max_bytes=64):
    if not data:
        return DIM + "  (no payload)" + RESET
    chunk = bytes(data)[:max_bytes]
    hex_part  = " ".join(f"{b:02x}" for b in chunk)
    ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    truncated = f" … (+{len(data)-max_bytes} more bytes)" if len(data) > max_bytes else ""
    result = []
    for i in range(0, len(hex_part.split()), 16):
        h = " ".join(hex_part.split()[i:i+16])
        a = ascii_part[i:i+16]
        result.append(f"  {DIM}{h:<47}  {a}{RESET}")
    return "\n".join(result) + (DIM + truncated + RESET if truncated else "")


def process_packet(pkt):
    global packet_count, log_file

    # We only care about IP packets
    if not pkt.haslayer(IP):
        return

    packet_count += 1
    timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
    ip = pkt[IP]
    src_ip = ip.src
    dst_ip = ip.dst

    # ── Ethernet MACs (if available) ─────────────────────────────────────────
    mac_line = ""
    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        mac_line = f"\n  {DIM}ETH  {eth.src.upper()} → {eth.dst.upper()}{RESET}"

    # ── Transport layer ───────────────────────────────────────────────────────
    transport_line = ""
    payload = b""

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        # Build active flags string
        flag_map = {"F":"FIN","S":"SYN","R":"RST","P":"PSH","A":"ACK","U":"URG"}
        flags_str = pkt.sprintf("%TCP.flags%")
        active = [flag_map.get(c, c) for c in flags_str]
        flag_display = " ".join(f"{MAGENTA}{f}{RESET}" for f in active) or DIM+"(none)"+RESET
        transport_line = (
            f"\n  {BOLD}TCP{RESET}  {port_label(tcp.sport)} → {port_label(tcp.dport)}"
            f"   SEQ={tcp.seq}  ACK={tcp.ack}"
            f"\n  FLAGS: {flag_display}"
        )
        proto_name = "TCP"
        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)

    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        transport_line = (
            f"\n  {BOLD}UDP{RESET}  {port_label(udp.sport)} → {port_label(udp.dport)}"
            f"   LEN={udp.len}"
        )
        proto_name = "UDP"
        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)

    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        transport_line = (
            f"\n  {BOLD}ICMP{RESET}  Type={icmp.type}  Code={icmp.code}"
        )
        proto_name = "ICMP"

    else:
        proto_name = f"PROTO-{ip.proto}"

    # ── Build output ──────────────────────────────────────────────────────────
    line = (
        f"\n{BOLD}{CYAN}{'─'*70}{RESET}\n"
        f"{BOLD}[#{packet_count}] {timestamp}  {YELLOW}{proto_name}{RESET}\n"
        f"  {GREEN}SRC:{RESET} {src_ip:<18}  "
        f"{RED}DST:{RESET} {dst_ip}"
        f"{mac_line}"
        f"{transport_line}"
    )

    if payload:
        line += f"\n  {BOLD}PAYLOAD ({len(payload)} bytes):{RESET}\n"
        line += format_payload(payload)

    print(line)

    # ── Log to file (plain text) ──────────────────────────────────────────────
    if log_file:
        clean = line
        for code in [RESET, BOLD, CYAN, GREEN, YELLOW, RED, MAGENTA, DIM]:
            clean = clean.replace(code, "")
        log_file.write(clean + "\n")
        log_file.flush()

    # Stop condition handled by scapy's count parameter


def main():
    parser = argparse.ArgumentParser(description="Network Sniffer (Windows/Scapy)")
    parser.add_argument("-f", "--filter", help="Protocol: tcp | udp | icmp", default=None)
    parser.add_argument("-c", "--count",  help="Stop after N packets", type=int, default=0)
    parser.add_argument("-o", "--output", help="Log file path", default=None)
    args = parser.parse_args()

    global log_file
    if args.output:
        log_file = open(args.output, "w")

    # Build BPF filter string for Scapy
    bpf = args.filter.lower() if args.filter else None

    print(f"{BOLD}{CYAN}{'═'*70}")
    print(" 🔍  NETWORK SNIFFER (Windows)  —  press Ctrl+C to stop")
    print(f"{'═'*70}{RESET}")
    if bpf:
        print(f"  Filter : {YELLOW}{bpf.upper()}{RESET}")
    if args.count:
        print(f"  Limit  : {args.count} packets")
    if args.output:
        print(f"  Log    : {args.output}")
    print()

    try:
        sniff(
            prn=process_packet,
            filter=bpf,          # BPF filter (same syntax as Wireshark display filters)
            count=args.count,    # 0 = unlimited
            store=False          # don't keep packets in RAM
        )
    except KeyboardInterrupt:
        print(f"\n\n{YELLOW}[!] Stopped.  Total packets captured: {packet_count}{RESET}")
    except Exception as e:
        print(f"\n{RED}[!] Error: {e}{RESET}")
        print("    → Make sure Npcap is installed and you ran VS Code as Administrator")
    finally:
        if log_file:
            log_file.close()
            print(f"{GREEN}[✓] Log saved to: {args.output}{RESET}")


if __name__ == "__main__":
    main()
