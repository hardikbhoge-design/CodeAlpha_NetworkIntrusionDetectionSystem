"""
Snort / Suricata Rule Parser and Stateful Packet Matching Engine.
Parses standard Snort/Suricata rules (like snort_suricata/rules/local.rules)
and evaluates Scapy packets against protocol, ports, TCP flags, ICMP type,
payload content, and sliding-window threshold rules.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Deque, Dict, List, Optional, Tuple

if TYPE_CHECKING:
    from scapy.packet import Packet

RULE_HEADER_RE = re.compile(
    r"^(?P<action>\w+)\s+(?P<proto>\w+)\s+(?P<src_ip>\S+)\s+(?P<src_port>\S+)\s+"
    r"(?P<dir>->|<>)\s+(?P<dst_ip>\S+)\s+(?P<dst_port>\S+)\s+\((?P<opts>.*)\)\s*$"
)
OPT_PAIR_RE = re.compile(r'(\w+)\s*:\s*("([^"]*)"|[^;]+);')

CLASSTYPE_SEVERITY = {
    "trojan-activity": "CRITICAL",
    "web-application-attack": "HIGH",
    "attempted-admin": "HIGH",
    "attempted-user": "HIGH",
    "attempted-recon": "MEDIUM",
    "policy-violation": "MEDIUM",
}


@dataclass
class ThresholdSpec:
    track_by: str  # "by_src" or "by_dst"
    count: int
    seconds: int


@dataclass
class IDSRule:
    sid: int
    rev: int
    action: str
    proto: str
    src_ip: str
    src_port: str
    dst_ip: str
    dst_port: str
    msg: str
    classtype: str = "misc-activity"
    severity: str = "LOW"
    contents: List[str] = field(default_factory=list)
    nocase: bool = False
    flags: Optional[str] = None
    itype: Optional[int] = None
    threshold: Optional[ThresholdSpec] = None


@dataclass
class AlertMatch:
    sid: int
    msg: str
    severity: str
    classtype: str
    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    timestamp: float
    summary: str


def _parse_threshold(raw_val: str) -> Optional[ThresholdSpec]:
    count_m = re.search(r"count\s+(\d+)", raw_val)
    sec_m = re.search(r"seconds\s+(\d+)", raw_val)
    track_m = re.search(r"track\s+(by_src|by_dst)", raw_val)
    if count_m and sec_m:
        return ThresholdSpec(
            track_by=track_m.group(1) if track_m else "by_src",
            count=int(count_m.group(1)),
            seconds=int(sec_m.group(1)),
        )
    return None


def parse_rules_file(path: str) -> List[IDSRule]:
    rules: List[IDSRule] = []
    with open(path, "r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            m = RULE_HEADER_RE.match(line)
            if not m:
                continue

            opts_str = m.group("opts")
            contents: List[str] = []
            nocase = False
            msg = "NIDS Rule Match"
            classtype = "misc-activity"
            sid = 0
            rev = 1
            flags: Optional[str] = None
            itype: Optional[int] = None
            threshold: Optional[ThresholdSpec] = None

            for opt_m in OPT_PAIR_RE.finditer(opts_str):
                key = opt_m.group(1).lower()
                val = opt_m.group(3) if opt_m.group(3) is not None else opt_m.group(2).strip()
                if key == "msg":
                    msg = val
                elif key == "content":
                    contents.append(val)
                elif key == "classtype":
                    classtype = val.lower()
                elif key == "sid":
                    sid = int(val)
                elif key == "rev":
                    rev = int(val)
                elif key == "flags":
                    flags = val.upper()
                elif key == "itype":
                    itype = int(val)
                elif key == "threshold":
                    threshold = _parse_threshold(val)

            if re.search(r"\bnocase\s*;", opts_str):
                nocase = True

            severity = CLASSTYPE_SEVERITY.get(classtype, "LOW")
            if sid in (1000004, 1000005, 1000011, 1000012):
                severity = "CRITICAL"

            rules.append(
                IDSRule(
                    sid=sid,
                    rev=rev,
                    action=m.group("action").lower(),
                    proto=m.group("proto").lower(),
                    src_ip=m.group("src_ip"),
                    src_port=m.group("src_port"),
                    dst_ip=m.group("dst_ip"),
                    dst_port=m.group("dst_port"),
                    msg=msg,
                    classtype=classtype,
                    severity=severity,
                    contents=contents,
                    nocase=nocase,
                    flags=flags,
                    itype=itype,
                    threshold=threshold,
                )
            )
    return rules


def _port_matches(rule_port: str, pkt_port: int) -> bool:
    if rule_port.lower() == "any":
        return True
    if rule_port.startswith("[") and rule_port.endswith("]"):
        candidates = [p.strip() for p in rule_port[1:-1].split(",")]
        return str(pkt_port) in candidates
    return str(pkt_port) == rule_port


def _extract_payload_bytes(pkt: Packet) -> bytes:
    from scapy.packet import Raw

    if pkt.haslayer(Raw):
        return bytes(pkt[Raw].load)
    # Also inspect DNS query name bytes if UDP/53 without Raw
    if pkt.haslayer("DNS"):
        qd = getattr(pkt["DNS"], "qd", None)
        if isinstance(qd, list) and qd:
            qname = getattr(qd[0], "qname", b"")
        elif qd is not None:
            qname = getattr(qd, "qname", b"")
        else:
            qname = b""
        if qname:
            if isinstance(qname, bytes):
                return qname
            return str(qname).encode("utf-8", errors="ignore")
    return b""


class RuleEngine:
    def __init__(self, rules: List[IDSRule]) -> None:
        self.rules = rules
        # (sid, tracked_ip) -> deque of timestamps
        self._windows: Dict[Tuple[int, str], Deque[float]] = defaultdict(deque)
        self._triggered_window: Dict[Tuple[int, str], float] = {}

    def evaluate_packet(self, pkt: Packet) -> List[AlertMatch]:
        from scapy.layers.inet import ICMP, IP, TCP, UDP

        if not pkt.haslayer(IP):
            return []

        ip_layer = pkt[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        pkt_time = float(getattr(pkt, "time", 0.0))

        proto = "ip"
        src_port = 0
        dst_port = 0
        tcp_flags = ""
        icmp_type: Optional[int] = None

        if pkt.haslayer(TCP):
            proto = "tcp"
            src_port = int(pkt[TCP].sport)
            dst_port = int(pkt[TCP].dport)
            tcp_flags = str(pkt[TCP].flags)
        elif pkt.haslayer(UDP):
            proto = "udp"
            src_port = int(pkt[UDP].sport)
            dst_port = int(pkt[UDP].dport)
        elif pkt.haslayer(ICMP):
            proto = "icmp"
            icmp_type = int(pkt[ICMP].type)

        payload_bytes = _extract_payload_bytes(pkt)
        payload_text = payload_bytes.decode("utf-8", errors="ignore")
        payload_lower = payload_text.lower()

        matches: List[AlertMatch] = []
        for rule in self.rules:
            if rule.proto != "ip" and rule.proto != proto:
                continue
            if not _port_matches(rule.src_port, src_port):
                continue
            if not _port_matches(rule.dst_port, dst_port):
                continue
            if rule.flags and not all(flag in tcp_flags for flag in rule.flags):
                continue
            if rule.itype is not None and rule.itype != icmp_type:
                continue

            if rule.contents:
                content_ok = True
                for pattern in rule.contents:
                    if rule.nocase:
                        if pattern.lower() not in payload_lower:
                            content_ok = False
                            break
                    else:
                        if pattern not in payload_text:
                            content_ok = False
                            break
                if not content_ok:
                    continue

            # Threshold / rate tracking
            if rule.threshold is not None:
                tracked_ip = src_ip if rule.threshold.track_by == "by_src" else dst_ip
                key = (rule.sid, tracked_ip)
                dq = self._windows[key]
                dq.append(pkt_time)
                cutoff = pkt_time - rule.threshold.seconds
                while dq and dq[0] < cutoff:
                    dq.popleft()
                if len(dq) < rule.threshold.count:
                    continue
                last_alert_ts = self._triggered_window.get(key, -1e18)
                if pkt_time - last_alert_ts < rule.threshold.seconds:
                    continue
                self._triggered_window[key] = pkt_time

            matches.append(
                AlertMatch(
                    sid=rule.sid,
                    msg=rule.msg,
                    severity=rule.severity,
                    classtype=rule.classtype,
                    protocol=proto.upper(),
                    src_ip=src_ip,
                    src_port=src_port,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    timestamp=pkt_time,
                    summary=pkt.summary(),
                )
            )
        return matches
