# Attack scenarios → MITRE ATT&CK for ICS

Each lab scenario, the register/coil it abuses, the physical consequence, and the
detections that catch it. Technique IDs are from the ATT&CK for ICS matrix.

| # | Scenario | Modbus action | ATT&CK for ICS | Physical effect | Suricata sid | Zeek notice |
|---|----------|---------------|----------------|-----------------|--------------|-------------|
| 1 | Unauthorized command / parameter manipulation | FC6 write HR1 = 1000; FC5 write coils 3 & 0 | T0836 Modify Parameter, T0855 Unauthorized Command Message, T0831 Manipulation of Control | Setpoint forced to 100%, control logic bypassed, pump held on → tank overfills to the high alarm | 1000001, 1000002, 1000003 (+ enhanced 1000101, 1000103) | `Unauthorized_Write`, `Setpoint_Out_Of_Band` |
| 2 | Reconnaissance / point enumeration | FC3/FC1 range sweep; FC8 diagnostics; unit-id probe | T0846 Remote System Discovery, T0888 Remote System Information Discovery | None yet — maps the outstation before acting | 1000010, 1000011 | `Recon_Sweep` |
| 3 | Replay / manipulation of control | FC5 coil write replayed at high rate | T0831 Manipulation of Control, T0856 Spoof Reporting Message | Pump pinned in the attacker's state, controller output overridden | 1000020 (+ enhanced 1000103) | `Unauthorized_Write` |

## Detection strategy — two layers, on purpose

- **Source-based** (base rules): the HMI lives at 127.0.0.1; any Modbus write from another
  host (127.0.0.2) is unauthorized. Cheap and catches everything the attacker does, but
  depends on knowing the HMI's address.
- **Content-based** (enhanced rules + Zeek): the alert is tied to the actual field value —
  "the setpoint was driven above the safe band", "the remote-lock coil was written". This
  survives source spoofing and is the actionable, low-false-positive signal. It relies on
  decoding Modbus field values, which is exactly what the per-value keywords from Suricata
  PR #15977 add.

The legitimate HMI baseline (in-band reads and 30-80% setpoint changes) triggers **no**
alerts — verified by the source-attribution line in `scripts/run_detection.sh`.
