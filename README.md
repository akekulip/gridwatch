# GridWatch — a simulated OT/ICS detection lab

![GridWatch: a simulated Modbus process monitored by a network-detection layer](docs/assets/gridwatch-banner.png)

GridWatch is a self-contained lab that simulates an industrial process, attacks it over
Modbus, and detects the attacks with Suricata and Zeek — every alert mapped to
MITRE ATT&CK for ICS. It runs end to end on a laptop with **no physical hardware and no
root** (a deterministic scenario pcap stands in for live capture), and it also ships a
live path that runs the real soft-PLC and captures traffic off the wire.

It exists to exercise the OT-security skill set on one artifact: PLC control logic,
industrial protocols, network detection engineering, and the ATT&CK for ICS taxonomy.

```
  ┌──────────┐   Modbus/TCP    ┌──────────────┐        ┌─────────────────────┐
  │  HMI     │ ───────────────▶│  PLC (sim)   │        │  Suricata + Zeek    │
  │ 127.0.0.1│   reads, in-    │  tank/pump   │──pcap──▶│  Modbus detections  │
  └──────────┘   band setpoint │  control loop│        │  → ATT&CK for ICS   │
  ┌──────────┐   overfill,     └──────────────┘        └─────────────────────┘
  │ Attacker │   scan, replay        ▲
  │ 127.0.0.2│ ──────────────────────┘
  └──────────┘
```

## Quick start (offline, no root)

```bash
make setup      # uv venv + pymodbus
make pcap       # craft the scenario traffic (baseline + 3 attacks)
make detect     # run Suricata, summarize alerts by ATT&CK technique
# or just:  make all
```

Expected: six signatures fire, every alert attributed to the attacker (127.0.0.2), and
zero alerts on the legitimate HMI traffic.

```bash
make sim-test   # smoke-test the live pymodbus PLC (control loop reaches setpoint)
make live       # real sim + attacks + tcpdump capture (needs sudo), then make detect
```

## The process

A water tank with a supply pump, controlled by hysteresis around an operator setpoint. The
PLC is a Modbus TCP server (`plc/tank_plc.py`); the same logic is provided as OpenPLC
Structured Text (`plc/ladder_logic.st`) for anyone who wants to drive a real soft-PLC.
Register/coil map: [`plc/register_map.md`](plc/register_map.md).

## The attacks (`attacker/`)

| Scenario | What it does | ATT&CK for ICS |
|----------|--------------|----------------|
| Unauthorized write | Forces setpoint to 100% + bypasses control logic to seize the pump → overfill | T0836, T0855, T0831 |
| Recon scan | Sweeps registers/coils, probes diagnostics and unit ids | T0846, T0888 |
| Replay flood | Replays a pump-ON write at high rate to pin the actuator | T0831, T0856 |

Full mapping and detection strategy: [`detection/attack-mapping.md`](detection/attack-mapping.md).

## The detection (`detection/`)

- **Suricata**, two tiers. `gridwatch.rules` runs on stock Suricata 8.0.x using the classic
  `modbus` keyword. `gridwatch-enhanced.rules` matches on decoded Modbus field *values*
  (e.g. "setpoint driven above the safe band") using the per-value Modbus keywords added
  in [Suricata PR #15977](https://github.com/OISF/suricata/pull/15977).
- **Zeek** (`detection/zeek/modbus-detect.zeek`): stateful notices for the same three
  classes, complementing the signatures. Runs offline with
  `zeek -C -r capture/gridwatch.pcap detection/zeek/modbus-detect.zeek`.

The design deliberately shows two detection philosophies side by side — source-based
(cheap, broad) and content/value-based (precise, spoof-resistant). See the mapping doc.

## Layout

```
plc/         simulated PLC (Modbus server) + control logic + register map + OpenPLC ST
hmi/         legitimate operator baseline traffic
attacker/    the three attack scenarios
detection/   suricata/ (rules + config)  zeek/ (policy)  attack-mapping.md
scripts/     make_pcap.py, run_detection.sh, run_lab.sh (live), sim_smoketest.py
docs/        architecture.md
```

## Requirements

Python 3.10+, [uv](https://docs.astral.sh/uv/), Suricata 8.0+. Optional: Zeek (detection
policy), scapy (pcap generation — used by `make pcap`), tcpdump (live capture). See
[`docs/architecture.md`](docs/architecture.md) for how the pieces fit and how to extend it
(AWS forwarding, BACnet).

## Status

MVP. Roadmap: forward alerts to AWS Security Hub via IoT Core; add a BACnet building-controls
module; publish the enhanced-rule detections once PR #15977 lands upstream.
