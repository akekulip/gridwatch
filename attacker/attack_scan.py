"""Attack 2 - Reconnaissance / point enumeration.

Sweeps register and coil ranges and probes a spread of function codes (including
diagnostics FC8 and unassigned codes) to map the device - the classic pre-attack
fingerprinting of an unfamiliar outstation.

MITRE ATT&CK for ICS:
  T0846 Remote System Discovery
  T0888 Remote System Information Discovery
"""
from __future__ import annotations

import argparse
import logging

from _client import attacker_client
from pymodbus.pdu import ExceptionResponse

logger = logging.getLogger("gridwatch.attack.scan")


def run(host: str, port: int) -> None:
    c = attacker_client(host, port)
    logger.warning("enumerating holding registers 0-49")
    for addr in range(0, 50, 5):
        c.read_holding_registers(address=addr, count=5, slave=1)
    logger.warning("enumerating coils 0-49")
    for addr in range(0, 50, 8):
        c.read_coils(address=addr, count=8, slave=1)
    logger.warning("probing diagnostics (FC8) and input registers (FC4)")
    c.read_input_registers(address=0, count=4, slave=1)
    try:
        c.diag_read_bus_message_count(slave=1)
    except Exception:  # noqa: BLE001 - some servers reject diagnostics; the probe is the point
        pass
    logger.warning("sweeping unit ids 1-5 (unit-id discovery)")
    for uid in range(1, 6):
        resp = c.read_holding_registers(address=0, count=1, slave=uid)
        if isinstance(resp, ExceptionResponse):
            logger.info("unit %s -> exception (not present)", uid)
    c.close()
    logger.warning("scan complete")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5020)
    args = p.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    run(args.host, args.port)


if __name__ == "__main__":
    main()
