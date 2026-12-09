"""
Synthetic Network Traffic & Attack Simulator (PCAP Generator) for Task 4: NIDS.
Creates a realistic PCAP file mixing benign network sessions with simulated
attack traffic (port scan, ICMP flood, SSH brute force, SQLi, XSS, path
traversal, sqlmap/Nikto scans, Telnet, and C2 DNS lookup).
"""

from __future__ import annotations

import os
from typing import List

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap


def build_sample_packets(base_ts: float = 1700000000.0) -> List[Packet]:
    packets: List[Packet] = []
    t = base_ts

    def add(pkt: Packet, step: float = 0.05) -> None:
        nonlocal t
        pkt.time = t
        packets.append(pkt)
        t += step

    target_server = "192.168.1.10"

    # 1. Benign HTTP & DNS traffic
    add(IP(src="192.168.1.50", dst=target_server) / TCP(sport=51001, dport=80, flags="PA") / Raw(b"GET /index.html HTTP/1.1\r\nHost: intranet.local\r\nUser-Agent: Mozilla/5.0\r\n\r\n"))
    add(IP(src="192.168.1.51", dst="8.8.8.8") / UDP(sport=53012, dport=53) / DNS(rd=1, qd=DNSQR(qname="docs.python.org")))
    add(IP(src="192.168.1.52", dst=target_server) / TCP(sport=51002, dport=443, flags="S"))

    # 2. ICMP Echo Request Flood from 203.0.113.10 (triggers SID 1000001)
    for seq in range(1, 8):
        add(IP(src="203.0.113.10", dst=target_server) / ICMP(type=8, seq=seq), step=0.1)

    # 3. TCP SYN Port Scan from 203.0.113.20 (triggers SID 1000002)
    for port in [21, 22, 23, 25, 80, 110, 139, 443, 445, 3306, 8080]:
        add(IP(src="203.0.113.20", dst=target_server) / TCP(sport=44000 + port, dport=port, flags="S"), step=0.05)

    # 4. SSH Brute Force from 198.51.100.45 (triggers SID 1000003)
    for i in range(6):
        add(IP(src="198.51.100.45", dst=target_server) / TCP(sport=45000 + i, dport=22, flags="S"), step=0.2)

    # 5. HTTP SQL Injection (UNION SELECT & OR 1=1) from 198.51.100.77 (SID 1000004, 1000005)
    add(IP(src="198.51.100.77", dst=target_server) / TCP(sport=55001, dport=80, flags="PA") / Raw(b"GET /users?id=1 UNION SELECT username,password FROM users HTTP/1.1\r\nHost: target\r\n\r\n"))
    add(IP(src="198.51.100.77", dst=target_server) / TCP(sport=55002, dport=80, flags="PA") / Raw(b"POST /login HTTP/1.1\r\nHost: target\r\n\r\nusername=admin' OR 1=1--"))

    # 6. HTTP XSS & Directory Traversal + /etc/passwd from 198.51.100.88 (SID 1000006, 1000007, 1000012)
    add(IP(src="198.51.100.88", dst=target_server) / TCP(sport=55100, dport=80, flags="PA") / Raw(b"GET /search?q=<script>alert(1)</script> HTTP/1.1\r\nHost: target\r\n\r\n"))
    add(IP(src="198.51.100.88", dst=target_server) / TCP(sport=55101, dport=80, flags="PA") / Raw(b"GET /download?file=../../../../etc/passwd HTTP/1.1\r\nHost: target\r\n\r\n"))

    # 7. Automated Scanners (sqlmap, Nikto) from 203.0.113.99 (SID 1000008, 1000009)
    add(IP(src="203.0.113.99", dst=target_server) / TCP(sport=56001, dport=80, flags="PA") / Raw(b"GET /items?id=2 HTTP/1.1\r\nUser-Agent: sqlmap/1.7\r\n\r\n"))
    add(IP(src="203.0.113.99", dst=target_server) / TCP(sport=56002, dport=80, flags="PA") / Raw(b"GET /admin HTTP/1.1\r\nUser-Agent: Nikto/2.1.6\r\n\r\n"))

    # 8. Cleartext Telnet & C2 DNS lookup (SID 1000010, 1000011)
    add(IP(src="192.168.1.90", dst=target_server) / TCP(sport=57001, dport=23, flags="S"))
    add(IP(src="192.168.1.95", dst="8.8.8.8") / UDP(sport=58001, dport=53) / DNS(rd=1, qd=DNSQR(qname="beacon.evil-c2.attacker.test")))

    return packets


def generate_pcap(output_path: str) -> int:
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    packets = build_sample_packets()
    wrpcap(output_path, packets)
    return len(packets)
