# Architecture

GridWatch has four units, each independently understandable and testable.

## 1. Process + controller — `plc/tank_plc.py`

A pymodbus TCP server holding the register map, plus a background scan thread that runs the
control logic and steps the tank physics. This is both the "PLC" and the "plant": a supply
pump fills the tank, downstream demand drains it, and hysteresis around the operator
setpoint decides the pump state. A `remote_lock` coil models a maintenance bypass — and a
logic-bomb target. The identical logic exists as OpenPLC Structured Text (`ladder_logic.st`)
so the lab can drive a real soft-PLC instead of the Python model without changing anything
downstream.

Interface: Modbus TCP on 127.0.0.1:5020, unit id 1, the map in `register_map.md`.

## 2. Traffic sources — `hmi/` and `attacker/`

- The HMI (`hmi/hmi_poller.py`) is the known-good baseline: periodic reads and occasional
  in-band (30–80%) setpoint changes. Detections must never fire on it.
- The attacker scripts source from **127.0.0.2** (`attacker/_client.py` binds that loopback
  address) so capture can separate malicious from legitimate traffic on the same host. Each
  script is one ATT&CK-mapped scenario.

Interface: both speak Modbus to the PLC; the only thing distinguishing them at the network
layer is source address and behaviour — which is the detection problem.

## 3. Capture — two interchangeable paths

- **Offline / deterministic** (`scripts/make_pcap.py`): scapy crafts the exact scenario
  frames as proper TCP flows (handshake + tracked sequence numbers) so Suricata reassembles
  the stream and runs its app-layer Modbus parser. No root, fully reproducible, CI-friendly.
- **Live** (`scripts/run_lab.sh`): runs the real simulator + HMI + attacks and captures with
  `tcpdump` on loopback (needs sudo). Produces a real pcap of the pymodbus traffic.

Both produce a pcap in `capture/`; everything downstream is identical.

## 4. Detection — `detection/`

Suricata (offline, `-r pcap`) with the Modbus parser bound to port 5020, plus a Zeek policy.
Two rule tiers (source-based on stock Suricata; value-based using the PR #15977 keywords) and
Zeek notices give three independent looks at the same traffic. `scripts/run_detection.sh`
runs Suricata and summarizes alerts by signature and by source, so a run both proves the
attacks are caught and proves the baseline is clean.

## Data flow

```
process state ─▶ Modbus registers ─▶ [HMI reads / attacker writes] ─▶ pcap ─▶ Suricata/Zeek ─▶ alerts (ATT&CK for ICS)
```

## Extending it

- **AWS forwarding:** tail `detection/suricata/output/eve.json` and ship alerts to AWS
  Security Hub (or an SNS topic) via a small Python forwarder; publish process telemetry to
  AWS IoT Core over MQTT for a cloud-side view. Adds the cloud-security keywords without
  touching the detection core.
- **BACnet module:** add a simulated BACnet building controller (e.g. BACpypes) and a
  matching detection, extending the lab from process control to building automation — and
  hardening the "BACnet ramp" claim on the résumé.
- **More scenarios:** function-code fuzzing, illegal address ranges, and false data
  injection on the level reading each add an ATT&CK technique and a detection.
