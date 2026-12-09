# Task 4: Network Intrusion Detection System (NIDS)

This directory implements a complete **Network Intrusion Detection System (NIDS)** combining industry-standard **Snort & Suricata configurations and custom rules** with a native Windows-ready **Python/Scapy NIDS Engine**, **Automated Response Engine**, **Synthetic Attack Traffic Generator**, and an interactive **Streamlit SOC Dashboard**.

## Folder Structure

```text
Task4_Network_Intrusion_Detection_System/
├── snort_suricata/
│   ├── snort.conf             # Snort preprocessor & output configuration
│   ├── suricata.yaml          # Suricata configuration (eve-log + af-packet)
│   ├── docker-compose.yml     # Optional Docker setup to run Suricata on PCAP/live
│   └── rules/
│       └── local.rules        # 12 custom Snort/Suricata IDS rules (SID 1000001–1000012)
├── nids/
│   ├── rule_engine.py         # Parses local.rules & performs stateful/signature packet matching
│   ├── detector.py            # Scapy PCAP & live traffic inspection engine
│   ├── responder.py           # Automated response (blocklist, watchlist, optional netsh block)
│   └── traffic_generator.py   # Builds sample_traffic.pcap with benign + attack traffic
├── dashboard/
│   └── app.py                 # Streamlit SOC visualization dashboard
├── run_nids.py                # Unified CLI entrypoint
└── tests/
    └── test_nids.py           # Automated pytest verification suite
```

## Quick Start (Windows / Python)

1. **Generate synthetic traffic & scan it with the NIDS**:
   ```powershell
   python Task4_Network_Intrusion_Detection_System/run_nids.py generate-pcap
   python Task4_Network_Intrusion_Detection_System/run_nids.py scan-pcap
   ```
2. **Launch the Streamlit SOC Visualization Dashboard**:
   ```powershell
   python Task4_Network_Intrusion_Detection_System/run_nids.py dashboard
   ```
3. **Run live packet sniffing** *(requires Npcap + elevated terminal on Windows)*:
   ```powershell
   python Task4_Network_Intrusion_Detection_System/run_nids.py list-ifaces
   python Task4_Network_Intrusion_Detection_System/run_nids.py live --count 100 --timeout 30
   ```
   Use `--count 0 --timeout 0` to monitor traffic continuously until `Ctrl+C`.
   Pass `--active-firewall` to enforce real Windows `netsh advfirewall` blocks on HIGH/CRITICAL attackers (disabled by default for safe testing).
4. **Run automated tests**:
   ```powershell
   pytest Task4_Network_Intrusion_Detection_System/tests/test_nids.py -v
   ```

## Running with Snort / Suricata (Linux / WSL2 / Docker)

- **Suricata (Docker)**:
  ```bash
  cd Task4_Network_Intrusion_Detection_System/snort_suricata
  docker compose up
  ```
- **Snort (Linux/WSL2)**:
  ```bash
  sudo snort -A console -q -c snort_suricata/snort.conf -r data/sample_traffic.pcap
  ```
