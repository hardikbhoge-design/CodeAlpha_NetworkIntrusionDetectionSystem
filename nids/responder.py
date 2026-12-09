"""
Automated Intrusion Response Engine (Task 4: NIDS).
Applies severity-based response policies:
  - CRITICAL / HIGH: Automated IP blocklist + incident log (+ optional Windows netsh firewall block)
  - MEDIUM: Rate-limit watch; escalates to IP block after repeated offenses (>= 3)
  - LOW: Log and monitor
"""

from __future__ import annotations

import json
import os
import subprocess
from collections import Counter
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Set

from nids.rule_engine import AlertMatch

DEFAULT_PROTECTED_IPS: Set[str] = {"127.0.0.1", "::1", "0.0.0.0"}


class ResponseEngine:
    def __init__(
        self,
        blocklist_path: str,
        active_firewall: bool = False,
        escalation_threshold: int = 3,
        protected_ips: Optional[Iterable[str]] = None,
    ) -> None:
        self.blocklist_path = blocklist_path
        self.active_firewall = active_firewall
        self.escalation_threshold = escalation_threshold
        self.protected_ips: Set[str] = set(DEFAULT_PROTECTED_IPS)
        if protected_ips:
            self.protected_ips.update(protected_ips)
        self.medium_offenses: Counter[str] = Counter()
        self.blocked_ips: Dict[str, dict] = self._load_blocklist()

    def _load_blocklist(self) -> Dict[str, dict]:
        if os.path.exists(self.blocklist_path):
            try:
                with open(self.blocklist_path, "r", encoding="utf-8") as fh:
                    return json.load(fh)
            except (json.JSONDecodeError, OSError):
                return {}
        return {}

    def _save_blocklist(self) -> None:
        os.makedirs(os.path.dirname(self.blocklist_path), exist_ok=True)
        with open(self.blocklist_path, "w", encoding="utf-8") as fh:
            json.dump(self.blocked_ips, fh, indent=2)

    def _apply_os_firewall_block(self, ip: str, sid: int) -> str:
        if not self.active_firewall:
            return "SIMULATED_FIREWALL_BLOCK"
        if os.name == "nt":
            rule_name = f"NIDS_Block_{ip}_{sid}"
            cmd = [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={rule_name}",
                "dir=in",
                "action=block",
                f"remoteip={ip}",
            ]
            res = subprocess.run(cmd, shell=False, capture_output=True, text=True)
            return "ACTIVE_NETSH_BLOCKED" if res.returncode == 0 else f"NETSH_FAILED: {res.stderr.strip()}"
        return "ACTIVE_BLOCK_UNSUPPORTED_OS"

    def _remove_os_firewall_block(self, ip: str, sid: int) -> None:
        if not self.active_firewall or os.name != "nt":
            return
        rule_name = f"NIDS_Block_{ip}_{sid}"
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
            shell=False,
            capture_output=True,
            text=True,
        )

    def handle_alert(self, alert: AlertMatch) -> str:
        src = alert.src_ip
        now_iso = datetime.now(timezone.utc).isoformat()

        if src in self.protected_ips:
            return f"PROTECTED_IP_LOG_ONLY ({src})"

        if src in self.blocked_ips:
            self.blocked_ips[src]["hits"] += 1
            self.blocked_ips[src]["last_seen"] = now_iso
            self._save_blocklist()
            return f"ALREADY_BLOCKED ({src})"

        should_block = False
        action = "LOG_ONLY"

        if alert.severity in {"CRITICAL", "HIGH"}:
            should_block = True
        elif alert.severity == "MEDIUM":
            self.medium_offenses[src] += 1
            if self.medium_offenses[src] >= self.escalation_threshold:
                should_block = True
            else:
                action = f"WATCHLIST ({self.medium_offenses[src]}/{self.escalation_threshold})"

        if should_block:
            fw_status = self._apply_os_firewall_block(src, alert.sid)
            self.blocked_ips[src] = {
                "ip": src,
                "reason": alert.msg,
                "sid": alert.sid,
                "severity": alert.severity,
                "mode": fw_status,
                "blocked_at": now_iso,
                "last_seen": now_iso,
                "hits": 1,
            }
            self._save_blocklist()
            action = f"BLOCKED_IP [{fw_status}]"

        return action

    def unblock_ip(self, ip: str) -> bool:
        if ip in self.blocked_ips:
            entry = self.blocked_ips[ip]
            if entry.get("mode") == "ACTIVE_NETSH_BLOCKED":
                self._remove_os_firewall_block(ip, int(entry.get("sid", 0)))
            del self.blocked_ips[ip]
            self._save_blocklist()
            return True
        return False

    def list_blocked(self) -> List[dict]:
        return list(self.blocked_ips.values())
