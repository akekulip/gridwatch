"""Legitimate HMI / operator workstation traffic.

Polls the process values a real HMI would show and occasionally nudges the setpoint
within its sanctioned operating range. This is the baseline "known good" traffic that
detection rules must NOT alert on.
"""
from __future__ import annotations

import argparse
import logging
import random
import time

from pymodbus.client import ModbusTcpClient

logger = logging.getLogger("gridwatch.hmi")

LEGIT_SETPOINT_MIN = 300  # 30.0%
LEGIT_SETPOINT_MAX = 800  # 80.0%

HR_TANK_LEVEL = 0
HR_SETPOINT = 1


def run(host: str, port: int, seconds: float) -> None:
    client = ModbusTcpClient(host, port=port)
    if not client.connect():
        raise SystemExit(f"HMI could not connect to PLC at {host}:{port}")
    logger.info("HMI connected to PLC %s:%s", host, port)

    deadline = time.time() + seconds
    while time.time() < deadline:
        # Routine monitoring poll (FC3 read holding, FC1 read coils).
        hr = client.read_holding_registers(address=0, count=4, slave=1)
        co = client.read_coils(address=0, count=4, slave=1)
        if not hr.isError():
            logger.info(
                "poll level=%.1f%% setpoint=%.1f%% pump=%s",
                hr.registers[HR_TANK_LEVEL] / 10,
                hr.registers[HR_SETPOINT] / 10,
                int(co.bits[0]) if not co.isError() else "?",
            )
        # Occasionally an operator retunes the setpoint, always within range.
        if random.random() < 0.15:
            new_sp = random.randint(LEGIT_SETPOINT_MIN, LEGIT_SETPOINT_MAX)
            client.write_register(address=HR_SETPOINT, value=new_sp, slave=1)
            logger.info("operator set setpoint -> %.1f%%", new_sp / 10)
        time.sleep(1.0)

    client.close()
    logger.info("HMI session ended")


def main() -> None:
    p = argparse.ArgumentParser(description="Legitimate HMI baseline traffic")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5020)
    p.add_argument("--seconds", type=float, default=30)
    args = p.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    run(args.host, args.port, args.seconds)


if __name__ == "__main__":
    main()
