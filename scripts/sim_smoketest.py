"""Smoke test: start the PLC simulator, poll it, and assert the process behaves.

Verifies the Modbus server answers and that the pump control drives the tank level
toward the setpoint. Exits non-zero on failure so it can gate CI or `make sim-test`.
"""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

from pymodbus.client import ModbusTcpClient

REPO = Path(__file__).resolve().parent.parent
PORT = 5099  # unusual port so a smoke test never collides with a running lab


def main() -> int:
    plc = subprocess.Popen(
        [sys.executable, str(REPO / "plc" / "tank_plc.py"), "--port", str(PORT)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(2)
        c = ModbusTcpClient("127.0.0.1", port=PORT)
        if not c.connect():
            print("FAIL: could not connect to PLC")
            return 1

        levels = []
        for _ in range(10):
            hr = c.read_holding_registers(address=0, count=2, slave=1)
            if hr.isError():
                print("FAIL: read error", hr)
                return 1
            levels.append(hr.registers[0])
            time.sleep(0.4)
        c.close()

        setpoint = 600
        moved = len(set(levels)) > 1
        near_setpoint = any(abs(v - setpoint) <= 60 for v in levels)
        print(f"levels sampled: {levels}")
        if not moved:
            print("FAIL: tank level never changed (control loop not running)")
            return 1
        if not near_setpoint:
            print(f"FAIL: level never approached setpoint {setpoint}")
            return 1
        print("PASS: PLC serves Modbus and controls the tank toward setpoint")
        return 0
    finally:
        plc.terminate()
        try:
            plc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            plc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
