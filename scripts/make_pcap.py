"""Craft a deterministic Modbus TCP pcap for the GridWatch scenarios.

Produces the same traffic the live lab generates (HMI baseline + three attacks) as
crafted frames, so the whole lab runs with no root and no live capture: clone the repo
and reproduce the exact dataset the detections run against. For a real capture instead,
use scripts/run_lab.sh (live sim + sudo tcpdump).

Each Modbus session is a proper TCP flow (handshake + tracked sequence numbers) so
Suricata's stream engine reassembles it and the app-layer Modbus parser runs - that is
what the modbus keyword rules match on.

Requires scapy. Run with any env that has it:
    python scripts/make_pcap.py capture/gridwatch.pcap
"""
from __future__ import annotations

import sys

from scapy.all import IP, TCP, wrpcap
from scapy.contrib.modbus import (
    ModbusADURequest,
    ModbusADUResponse,
    ModbusPDU01ReadCoilsRequest,
    ModbusPDU01ReadCoilsResponse,
    ModbusPDU03ReadHoldingRegistersRequest,
    ModbusPDU03ReadHoldingRegistersResponse,
    ModbusPDU05WriteSingleCoilRequest,
    ModbusPDU06WriteSingleRegisterRequest,
    ModbusPDU08DiagnosticsRequest,
)

HMI = "127.0.0.1"
ATTACKER = "127.0.0.2"
PLC = "127.0.0.1"
PORT = 5020

CO_PUMP_RUN = 0
CO_REMOTE_LOCK = 3
HR_SETPOINT = 1

_clock = [1_600_000_000.0]


def _tick() -> float:
    _clock[0] += 0.02
    return _clock[0]


class Flow:
    """One client<->PLC TCP session with a handshake and tracked sequence numbers."""

    def __init__(self, client_ip: str, sport: int, packets: list) -> None:
        self.cip = client_ip
        self.sport = sport
        self.packets = packets
        self.cseq = 1000
        self.sseq = 5000
        self.tid = 0
        self._handshake()

    def _emit(self, pkt) -> None:
        pkt.time = _tick()
        self.packets.append(pkt)

    def _handshake(self) -> None:
        self._emit(IP(src=self.cip, dst=PLC) / TCP(sport=self.sport, dport=PORT, flags="S", seq=self.cseq))
        self._emit(IP(src=PLC, dst=self.cip) / TCP(sport=PORT, dport=self.sport, flags="SA", seq=self.sseq, ack=self.cseq + 1))
        self.cseq += 1
        self.sseq += 1
        self._emit(IP(src=self.cip, dst=PLC) / TCP(sport=self.sport, dport=PORT, flags="A", seq=self.cseq, ack=self.sseq))

    def request(self, pdu, response=None) -> None:
        self.tid += 1
        adu = ModbusADURequest(transId=self.tid, unitId=1) / pdu
        payload = bytes(adu)
        self._emit(IP(src=self.cip, dst=PLC) / TCP(sport=self.sport, dport=PORT, flags="PA", seq=self.cseq, ack=self.sseq) / adu)
        self.cseq += len(payload)
        if response is not None:
            radu = ModbusADUResponse(transId=self.tid, unitId=1) / response
            rpayload = bytes(radu)
            self._emit(IP(src=PLC, dst=self.cip) / TCP(sport=PORT, dport=self.sport, flags="PA", seq=self.sseq, ack=self.cseq) / radu)
            self.sseq += len(rpayload)

    def close(self) -> None:
        self._emit(IP(src=self.cip, dst=PLC) / TCP(sport=self.sport, dport=PORT, flags="FA", seq=self.cseq, ack=self.sseq))
        self._emit(IP(src=PLC, dst=self.cip) / TCP(sport=PORT, dport=self.sport, flags="FA", seq=self.sseq, ack=self.cseq + 1))


def baseline(packets: list) -> None:
    """Legitimate HMI: monitoring reads + one in-range (30-80%) setpoint change."""
    f = Flow(HMI, 40001, packets)
    for _ in range(6):
        f.request(ModbusPDU03ReadHoldingRegistersRequest(startAddr=0, quantity=4),
                  ModbusPDU03ReadHoldingRegistersResponse(registerVal=[600, 650, 80, 20]))
        f.request(ModbusPDU01ReadCoilsRequest(startAddr=0, quantity=4),
                  ModbusPDU01ReadCoilsResponse(coilStatus=[1, 0, 0, 0]))
    f.request(ModbusPDU06WriteSingleRegisterRequest(registerAddr=HR_SETPOINT, registerValue=650),
              ModbusPDU06WriteSingleRegisterRequest(registerAddr=HR_SETPOINT, registerValue=650))
    f.close()


def attack_scan(packets: list) -> None:
    """Register/coil sweep + diagnostics probe (T0846/T0888)."""
    f = Flow(ATTACKER, 50001, packets)
    for addr in range(0, 50, 5):
        f.request(ModbusPDU03ReadHoldingRegistersRequest(startAddr=addr, quantity=5),
                  ModbusPDU03ReadHoldingRegistersResponse(registerVal=[0, 0, 0, 0, 0]))
    for addr in range(0, 50, 8):
        f.request(ModbusPDU01ReadCoilsRequest(startAddr=addr, quantity=8),
                  ModbusPDU01ReadCoilsResponse(coilStatus=[0] * 8))
    f.request(ModbusPDU08DiagnosticsRequest(subFunc=0x000B))
    f.close()


def attack_write(packets: list) -> None:
    """Out-of-range setpoint + remote-lock pump seizure (T0836/T0855/T0831)."""
    f = Flow(ATTACKER, 50002, packets)
    f.request(ModbusPDU06WriteSingleRegisterRequest(registerAddr=HR_SETPOINT, registerValue=1000),
              ModbusPDU06WriteSingleRegisterRequest(registerAddr=HR_SETPOINT, registerValue=1000))
    f.request(ModbusPDU05WriteSingleCoilRequest(outputAddr=CO_REMOTE_LOCK, outputValue=0xFF00),
              ModbusPDU05WriteSingleCoilRequest(outputAddr=CO_REMOTE_LOCK, outputValue=0xFF00))
    f.request(ModbusPDU05WriteSingleCoilRequest(outputAddr=CO_PUMP_RUN, outputValue=0xFF00),
              ModbusPDU05WriteSingleCoilRequest(outputAddr=CO_PUMP_RUN, outputValue=0xFF00))
    f.close()


def attack_replay(packets: list) -> None:
    """High-rate replay of a pump-ON write to pin the actuator (T0831)."""
    f = Flow(ATTACKER, 50003, packets)
    f.request(ModbusPDU05WriteSingleCoilRequest(outputAddr=CO_REMOTE_LOCK, outputValue=0xFF00),
              ModbusPDU05WriteSingleCoilRequest(outputAddr=CO_REMOTE_LOCK, outputValue=0xFF00))
    for _ in range(40):
        f.request(ModbusPDU05WriteSingleCoilRequest(outputAddr=CO_PUMP_RUN, outputValue=0xFF00),
                  ModbusPDU05WriteSingleCoilRequest(outputAddr=CO_PUMP_RUN, outputValue=0xFF00))
    f.close()


def main() -> None:
    out = sys.argv[1] if len(sys.argv) > 1 else "capture/gridwatch.pcap"
    packets: list = []
    baseline(packets)
    attack_scan(packets)
    attack_write(packets)
    attack_replay(packets)
    wrpcap(out, packets)
    print(f"wrote {len(packets)} packets to {out}")


if __name__ == "__main__":
    main()
