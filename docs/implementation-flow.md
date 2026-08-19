# Implementation flow

How a GridWatch run moves from simulated process to ATT&CK-mapped alerts.

```mermaid
flowchart TD
  HMI["HMI · 127.0.0.1<br/>baseline reads + in-band setpoint"] -->|"legitimate Modbus"| A
  ATK["Attacker · 127.0.0.2<br/>overfill · scan · replay"] -->|"malicious Modbus"| A

  subgraph S1["1 · Process &amp; controller"]
    A["pymodbus PLC<br/>hysteresis control + tank physics<br/>Modbus/TCP :5020"]
  end

  A --> CAP{"2 · Capture"}
  CAP -->|"offline · scapy, no root"| P1["make_pcap.py<br/>crafted TCP flows"]
  CAP -->|"live · sudo tcpdump"| P2["run_lab.sh<br/>real sim + attacks"]
  P1 --> PCAP[("capture/*.pcap")]
  P2 --> PCAP

  subgraph S3["3 · Detection"]
    SUR["Suricata<br/>base rules + PR #15977 enhanced"]
    ZEEK["Zeek policy<br/>stateful notices"]
  end
  PCAP --> SUR
  PCAP --> ZEEK

  SUR --> OUT["4 · Alerts → MITRE ATT&amp;CK for ICS"]
  ZEEK --> OUT
  OUT --> SUM["6 signatures fire<br/>100% attacker-attributed<br/>0 HMI false positives"]
```

Build targets: `make setup` → `make pcap` (stage 2 offline) → `make detect` (stages 3–4).
The live path is `make live` (stage 2 live, needs sudo). See `docs/architecture.md` for the
unit breakdown.
