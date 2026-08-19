"""Shared helper: a Modbus client that sources from a distinct loopback IP.

Sourcing the attacker from 127.0.0.2 lets the capture separate malicious traffic from
the HMI (127.0.0.1) on the same loopback, so source-based detection rules can be shown
alongside content-based ones.
"""
from __future__ import annotations

import logging

from pymodbus.client import ModbusTcpClient

ATTACKER_SRC = "127.0.0.2"


def attacker_client(host: str = "127.0.0.1", port: int = 5020) -> ModbusTcpClient:
    client = ModbusTcpClient(host, port=port, source_address=(ATTACKER_SRC, 0))
    if not client.connect():
        raise SystemExit(f"attacker could not reach PLC at {host}:{port}")
    logging.getLogger("gridwatch.attack").info("connected from %s -> %s:%s", ATTACKER_SRC, host, port)
    return client
