"""
CLI Entrypoint for Task 4: Network Intrusion Detection System (NIDS).
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_RULES = os.path.join(BASE_DIR, "snort_suricata", "rules", "local.rules")
DEFAULT_PCAP = os.path.join(BASE_DIR, "data", "sample_traffic.pcap")
DEFAULT_LOGS = os.path.join(BASE_DIR, "logs")


def main() -> int:
    parser = argparse.ArgumentParser(description="Task 4: Python/Scapy + Snort-Rules NIDS")
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate-pcap", help="Generate synthetic benign + attack PCAP")
    gen.add_argument("--out", default=DEFAULT_PCAP)

    scan = sub.add_parser("scan-pcap", help="Inspect a PCAP file with NIDS rules")
    scan.add_argument("--pcap", default=DEFAULT_PCAP)
    scan.add_argument("--rules", default=DEFAULT_RULES)
    scan.add_argument("--logs", default=DEFAULT_LOGS)
    scan.add_argument("--active-firewall", action="store_true")

    live = sub.add_parser("live", help="Sniff live network traffic")
    live.add_argument("--iface", default=None)
    live.add_argument("--count", type=int, default=100, help="Packets to inspect (0 = unlimited)")
    live.add_argument("--timeout", type=int, default=30, help="Capture timeout in seconds (0 = unlimited)")
    live.add_argument("--rules", default=DEFAULT_RULES)
    live.add_argument("--logs", default=DEFAULT_LOGS)
    live.add_argument("--active-firewall", action="store_true")

    sub.add_parser("list-ifaces", help="List available network interfaces for live NIDS monitoring")

    dash = sub.add_parser("dashboard", help="Launch the Streamlit SOC dashboard")
    dash.add_argument("--port", type=int, default=8501)

    args = parser.parse_args()

    if args.command == "generate-pcap":
        from nids.traffic_generator import generate_pcap

        count = generate_pcap(args.out)
        print(f"Generated {count} packets -> {args.out}")
        return 0

    if args.command == "scan-pcap":
        from nids.detector import NIDSEngine

        if not os.path.exists(args.pcap):
            from nids.traffic_generator import generate_pcap

            generate_pcap(args.pcap)

        engine = NIDSEngine(
            rules_path=args.rules,
            logs_dir=args.logs,
            active_firewall=args.active_firewall,
        )
        stats = engine.scan_pcap(args.pcap)
        print(
            f"Scan complete | Packets: {stats['total_packets']} | "
            f"Alerts: {stats['total_alerts']} | Blocked IPs: {stats['blocked_ips_count']}"
        )
        for alert in engine.alerts_recorded:
            print(
                f"[{alert['severity']}] SID:{alert['sid']} {alert['protocol']} "
                f"{alert['src_ip']}:{alert['src_port']} -> {alert['dst_ip']}:{alert['dst_port']} "
                f"| {alert['msg']} | Action: {alert['response_action']}"
            )
        return 0

    if args.command == "list-ifaces":
        from scapy.all import get_if_list

        print("Available capture interfaces:")
        for idx, name in enumerate(get_if_list(), start=1):
            print(f"  {idx}. {name}")
        return 0

    if args.command == "live":
        from nids.detector import NIDSEngine

        def _print_live_alert(alert: dict) -> None:
            print(
                f"[ALERT][{alert['severity']}] SID:{alert['sid']} {alert['protocol']} "
                f"{alert['src_ip']}:{alert['src_port']} -> {alert['dst_ip']}:{alert['dst_port']} "
                f"| {alert['msg']} | Action: {alert['response_action']}",
                flush=True,
            )

        engine = NIDSEngine(
            rules_path=args.rules,
            logs_dir=args.logs,
            active_firewall=args.active_firewall,
            on_alert=_print_live_alert,
        )
        print(
            f"Starting live NIDS monitor (iface={args.iface or 'default'}, "
            f"count={args.count}, timeout={args.timeout}s)... Press Ctrl+C to stop.",
            flush=True,
        )
        stats = engine.sniff_live(iface=args.iface, count=args.count, timeout=args.timeout)
        print(f"Live capture finished: {stats}")
        return 0

    if args.command == "dashboard":
        dash_path = os.path.join(BASE_DIR, "dashboard", "app.py")
        return subprocess.call(
            [
                sys.executable,
                "-m",
                "streamlit",
                "run",
                dash_path,
                "--server.address",
                "127.0.0.1",
                "--server.port",
                str(args.port),
            ]
        )

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
