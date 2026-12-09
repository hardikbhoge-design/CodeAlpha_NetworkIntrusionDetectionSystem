"""
Automated Tests for Task 4: Network Intrusion Detection System (NIDS).
Verifies Snort/Suricata rule parsing, PCAP generation, intrusion detection
across all 12 rules, benign traffic non-alerting, and automated response
blocking/unblocking.
"""

import os
import sys
from pathlib import Path

TASK4_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TASK4_ROOT))

from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from nids.detector import NIDSEngine
from nids.responder import ResponseEngine
from nids.rule_engine import AlertMatch, IDSRule, RuleEngine, parse_rules_file
from nids.traffic_generator import generate_pcap


RULES_PATH = str(TASK4_ROOT / "snort_suricata" / "rules" / "local.rules")


def test_parse_snort_suricata_rules():
    rules = parse_rules_file(RULES_PATH)
    sids = {r.sid for r in rules}
    assert len(rules) == 12
    assert set(range(1000001, 1000013)) == sids


def test_pcap_generation_and_full_intrusion_detection(tmp_path):
    pcap_path = str(tmp_path / "sample.pcap")
    logs_dir = str(tmp_path / "logs")

    pkt_count = generate_pcap(pcap_path)
    assert pkt_count >= 30
    assert os.path.exists(pcap_path)

    engine = NIDSEngine(rules_path=RULES_PATH, logs_dir=logs_dir, active_firewall=False)
    stats = engine.scan_pcap(pcap_path, reset_logs=True)

    assert stats["total_packets"] == pkt_count
    detected_sids = {a["sid"] for a in engine.alerts_recorded}

    # Verify all 12 custom rules triggered on the attack traffic
    assert set(range(1000001, 1000013)).issubset(detected_sids)

    # Benign clients must NOT trigger alerts or be blocked
    alert_src_ips = {a["src_ip"] for a in engine.alerts_recorded}
    assert "192.168.1.50" not in alert_src_ips
    assert "192.168.1.51" not in alert_src_ips
    assert "192.168.1.52" not in alert_src_ips

    # Automated response engine blocked high/critical attackers
    blocked = engine.responder.blocked_ips
    assert "198.51.100.77" in blocked  # SQLi attacker
    assert "198.51.100.88" in blocked  # XSS / traversal attacker
    assert "198.51.100.45" in blocked  # SSH brute force
    assert "192.168.1.95" in blocked   # C2 DNS lookup

    # Test unblock
    assert engine.responder.unblock_ip("198.51.100.77") is True
    assert "198.51.100.77" not in engine.responder.blocked_ips


def test_medium_escalation_and_protected_ip_guard(tmp_path):
    blocklist_path = str(tmp_path / "blocked.json")
    responder = ResponseEngine(blocklist_path=blocklist_path, escalation_threshold=3)

    loopback_alert = AlertMatch(
        sid=1000004,
        msg="Test Loopback",
        severity="CRITICAL",
        classtype="web-application-attack",
        protocol="TCP",
        src_ip="127.0.0.1",
        src_port=12345,
        dst_ip="127.0.0.1",
        dst_port=80,
        timestamp=1.0,
        summary="test",
    )
    assert responder.handle_alert(loopback_alert) == "PROTECTED_IP_LOG_ONLY (127.0.0.1)"
    assert "127.0.0.1" not in responder.blocked_ips

    med_alert = AlertMatch(
        sid=1000008,
        msg="Scanner Probe",
        severity="MEDIUM",
        classtype="attempted-recon",
        protocol="TCP",
        src_ip="203.0.113.55",
        src_port=50000,
        dst_ip="192.168.1.10",
        dst_port=80,
        timestamp=2.0,
        summary="test",
    )
    assert responder.handle_alert(med_alert) == "WATCHLIST (1/3)"
    assert responder.handle_alert(med_alert) == "WATCHLIST (2/3)"
    assert responder.handle_alert(med_alert).startswith("BLOCKED_IP")
    assert "203.0.113.55" in responder.blocked_ips


def test_multi_flag_tcp_rule_and_on_alert_callback(tmp_path):
    rule = IDSRule(
        sid=1999999,
        rev=1,
        action="alert",
        proto="tcp",
        src_ip="any",
        src_port="any",
        dst_ip="any",
        dst_port="80",
        msg="Multi-flag HTTP test",
        classtype="web-application-attack",
        severity="HIGH",
        contents=["UNION SELECT"],
        nocase=True,
        flags="AP",
    )
    engine = RuleEngine([rule])
    pkt = IP(src="198.51.100.10", dst="192.168.1.10") / TCP(sport=50001, dport=80, flags="PA") / Raw(b"UNION SELECT 1")
    matches = engine.evaluate_packet(pkt)
    assert len(matches) == 1
    assert matches[0].sid == 1999999

    seen = []
    nids = NIDSEngine(
        rules_path=RULES_PATH,
        logs_dir=str(tmp_path / "logs"),
        on_alert=seen.append,
    )
    nids.process_packet(pkt)
    assert len(seen) >= 1
    assert seen[0]["src_ip"] == "198.51.100.10"
