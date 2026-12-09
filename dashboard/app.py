"""
Interactive NIDS SOC Dashboard (Streamlit) for Task 4.
Visualizes detected intrusions, attack categories, severity breakdown,
top offending IPs, automated firewall blocks, and Snort/Suricata rules.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

st.set_page_config(page_title="NIDS Security Operations Dashboard", layout="wide")

TASK4_ROOT = Path(__file__).resolve().parent.parent
if str(TASK4_ROOT) not in sys.path:
    sys.path.insert(0, str(TASK4_ROOT))

from nids.responder import ResponseEngine
from nids.rule_engine import parse_rules_file

RULES_PATH = str(TASK4_ROOT / "snort_suricata" / "rules" / "local.rules")
PCAP_PATH = str(TASK4_ROOT / "data" / "sample_traffic.pcap")
LOGS_DIR = str(TASK4_ROOT / "logs")
ALERTS_FILE = os.path.join(LOGS_DIR, "alerts.jsonl")
STATS_FILE = os.path.join(LOGS_DIR, "nids_stats.json")
BLOCKLIST_FILE = os.path.join(LOGS_DIR, "blocked_ips.json")


def load_alerts() -> pd.DataFrame:
    if not os.path.exists(ALERTS_FILE):
        return pd.DataFrame()
    records = []
    with open(ALERTS_FILE, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return pd.DataFrame(records)


def load_json(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


st.title("Network Intrusion Detection System (NIDS) — SOC Dashboard")
st.caption("Snort/Suricata Rule Engine + Scapy Packet Inspector + Automated Response")

with st.sidebar:
    st.header("Controls")
    if st.button("Generate & Scan Demo PCAP", type="primary", width="stretch"):
        with st.spinner("Generating traffic and scanning packets..."):
            from nids.detector import NIDSEngine
            from nids.traffic_generator import generate_pcap

            generate_pcap(PCAP_PATH)
            engine = NIDSEngine(rules_path=RULES_PATH, logs_dir=LOGS_DIR)
            stats = engine.scan_pcap(PCAP_PATH, reset_logs=True)
        st.success(f"Scanned {stats['total_packets']} packets — {stats['total_alerts']} alerts!")

    uploaded = st.file_uploader("Or upload a .pcap file", type=["pcap", "pcapng"])
    if uploaded is not None:
        with st.spinner("Scanning uploaded PCAP..."):
            from nids.detector import NIDSEngine

            upload_dest = os.path.join(str(TASK4_ROOT / "data"), "uploaded_capture.pcap")
            os.makedirs(os.path.dirname(upload_dest), exist_ok=True)
            with open(upload_dest, "wb") as fh:
                fh.write(uploaded.getbuffer())
            engine = NIDSEngine(rules_path=RULES_PATH, logs_dir=LOGS_DIR)
            stats = engine.scan_pcap(upload_dest, reset_logs=True)
        st.success(f"Scanned uploaded PCAP: {stats['total_alerts']} alerts found.")

    st.divider()
    st.markdown("**Rule Source**: `snort_suricata/rules/local.rules`")
    rules = parse_rules_file(RULES_PATH)
    st.metric("Loaded IDS Rules", len(rules))

stats = load_json(STATS_FILE)
df = load_alerts()
blocked = load_json(BLOCKLIST_FILE)

col1, col2, col3, col4 = st.columns(4)
col1.metric("Packets Inspected", stats.get("total_packets", 0))
col2.metric("Total Alerts", len(df))
crit_high = int(df["severity"].isin(["CRITICAL", "HIGH"]).sum()) if not df.empty else 0
col3.metric("Critical / High Alerts", crit_high)
col4.metric("Blocked Source IPs", len(blocked))

if df.empty:
    st.info("No alerts logged yet. Click **Generate & Scan Demo PCAP** in the sidebar to run an end-to-end simulation.")
else:
    c1, c2 = st.columns(2)
    with c1:
        st.subheader("Alerts by Severity")
        sev_counts = df["severity"].value_counts()
        st.bar_chart(sev_counts)
    with c2:
        st.subheader("Alerts by Attack Category (Classtype)")
        cat_counts = df["classtype"].value_counts()
        st.bar_chart(cat_counts)

    c3, c4 = st.columns(2)
    with c3:
        st.subheader("Top Offending Source IPs")
        src_counts = df["src_ip"].value_counts().head(10)
        st.bar_chart(src_counts)
    with c4:
        st.subheader("Alerts by Protocol")
        proto_counts = df["protocol"].value_counts()
        st.bar_chart(proto_counts)

    st.subheader("Detected Intrusion Alerts")
    severities = st.multiselect(
        "Filter by Severity",
        options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
    )
    filtered = df[df["severity"].isin(severities)]
    display_cols = [
        "severity",
        "sid",
        "protocol",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "msg",
        "classtype",
        "response_action",
    ]
    st.dataframe(filtered[display_cols], width="stretch", hide_index=True)

st.subheader("Automated Response — Blocked IPs")
if blocked:
    blocked_df = pd.DataFrame(list(blocked.values()))
    st.dataframe(blocked_df, width="stretch", hide_index=True)
    ip_to_unblock = st.selectbox("Unblock IP", options=list(blocked.keys()))
    if st.button("Unblock Selected IP"):
        responder = ResponseEngine(blocklist_path=BLOCKLIST_FILE)
        if responder.unblock_ip(ip_to_unblock):
            st.success(f"Unblocked {ip_to_unblock}")
            st.rerun()
else:
    st.write("No IPs currently blocked.")

with st.expander("Inspect Loaded Snort / Suricata Rules (local.rules)"):
    rules_df = pd.DataFrame(
        [
            {
                "SID": r.sid,
                "Severity": r.severity,
                "Proto": r.proto.upper(),
                "Dst Port": r.dst_port,
                "Classtype": r.classtype,
                "Message": r.msg,
            }
            for r in rules
        ]
    )
    st.dataframe(rules_df, width="stretch", hide_index=True)
