"""
NIDS Packet Inspection Engine (Task 4).
Supports offline PCAP inspection and live interface sniffing via Scapy,
logging structured alerts to JSONL and scan summaries for the SOC dashboard.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

from scapy.all import rdpcap, sniff

from nids.responder import ResponseEngine
from nids.rule_engine import RuleEngine, parse_rules_file


class NIDSEngine:
    def __init__(
        self,
        rules_path: str,
        logs_dir: str,
        active_firewall: bool = False,
        on_alert: Optional[Callable[[dict], None]] = None,
    ) -> None:
        self.rules_path = rules_path
        self.logs_dir = logs_dir
        self.on_alert = on_alert
        os.makedirs(self.logs_dir, exist_ok=True)

        self.alerts_log_path = os.path.join(self.logs_dir, "alerts.jsonl")
        self.stats_path = os.path.join(self.logs_dir, "nids_stats.json")
        self.blocklist_path = os.path.join(self.logs_dir, "blocked_ips.json")

        self.rules = parse_rules_file(self.rules_path)
        self.rule_engine = RuleEngine(self.rules)
        self.responder = ResponseEngine(
            blocklist_path=self.blocklist_path,
            active_firewall=active_firewall,
        )
        self.total_packets = 0
        self.alerts_recorded: List[dict] = []

    def process_packet(self, pkt) -> List[dict]:
        self.total_packets += 1
        matches = self.rule_engine.evaluate_packet(pkt)
        recorded_now: List[dict] = []

        for m in matches:
            response_action = self.responder.handle_alert(m)
            record = asdict(m)
            record["response_action"] = response_action
            record["detected_at"] = datetime.now(timezone.utc).isoformat()
            self.alerts_recorded.append(record)
            recorded_now.append(record)
            with open(self.alerts_log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")
            if self.on_alert is not None:
                self.on_alert(record)

        return recorded_now

    def _save_stats(self, source: str) -> Dict[str, object]:
        stats = {
            "source": source,
            "rules_loaded": len(self.rules),
            "total_packets": self.total_packets,
            "total_alerts": len(self.alerts_recorded),
            "blocked_ips_count": len(self.responder.blocked_ips),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        with open(self.stats_path, "w", encoding="utf-8") as fh:
            json.dump(stats, fh, indent=2)
        return stats

    def scan_pcap(self, pcap_path: str, reset_logs: bool = True) -> Dict[str, object]:
        if reset_logs:
            for p in (self.alerts_log_path, self.blocklist_path):
                if os.path.exists(p):
                    os.remove(p)
            self.responder = ResponseEngine(
                blocklist_path=self.blocklist_path,
                active_firewall=self.responder.active_firewall,
            )
            self.rule_engine = RuleEngine(self.rules)
            self.total_packets = 0
            self.alerts_recorded = []

        packets = rdpcap(pcap_path)
        for pkt in packets:
            self.process_packet(pkt)

        return self._save_stats(source=f"pcap:{os.path.basename(pcap_path)}")

    def sniff_live(
        self,
        iface: Optional[str] = None,
        count: int = 100,
        timeout: int = 30,
    ) -> Dict[str, object]:
        try:
            sniff(
                iface=iface,
                prn=self.process_packet,
                count=count if count > 0 else 0,
                timeout=timeout if timeout > 0 else None,
                store=False,
            )
        except KeyboardInterrupt:
            pass
        except OSError as exc:
            raise RuntimeError(
                "Live packet capture failed. On Windows, ensure Npcap is installed "
                "and run from an elevated terminal, or use 'scan-pcap' for offline analysis."
            ) from exc
        return self._save_stats(source=f"live:{iface or 'default'}")
