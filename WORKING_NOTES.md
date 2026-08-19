# GridWatch — working notes

## Status: MVP working end-to-end (2026-08-19)
- `make all` (setup → pcap → detect) is green: 6 Suricata signatures fire on the crafted
  scenario pcap, 100% attributed to the attacker (127.0.0.2), 0 alerts on HMI baseline.
- `make sim-test` green: live pymodbus PLC serves Modbus and closed-loop-controls the tank.

## Key facts / gotchas
- pymodbus pinned <3.9 (3.15 is a datastore rewrite; 3.8.6 has the classic ModbusSlaveContext
  + getValues/setValues API). `ModbusSlaveContext` has NO `zero_mode` kwarg in 3.8; the
  datastore is 1-based, so getValues(addr) returns values[addr+1] → a leading pad element in
  build_context() absorbs the offset (wire addr 0 = tank_level).
- Crafted pcap MUST use real TCP flows (handshake + tracked seq/ack) or Suricata sees
  retransmissions and won't reassemble → app-layer modbus parser never runs. See Flow class
  in scripts/make_pcap.py.
- Suricata modbus parser bound to port 5020 (not default 502) in suricata.yaml.
- Sandbox has no passwordless sudo → live tcpdump path (run_lab.sh) unverified here; the
  crafted-pcap path is the verified one.
- Local classification.config + reference.config shipped (system /etc/suricata ones are
  permission-blocked; also makes the repo self-contained).

## Next (roadmap)
- Enhanced rules (gridwatch-enhanced.rules) use Philip's PR #15977 per-value keywords —
  need a Suricata build with that PR to run; verify keyword names with --list-keywords.
- AWS forwarder (eve.json → Security Hub) + BACnet module (phase 2).
- Zeek policy written but Zeek not installed in this env — verify when available.
