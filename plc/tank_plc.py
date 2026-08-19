"""Simulated PLC for a water tank / pump station, exposed over Modbus TCP.

The process physics and the control logic both run here: this stands in for a PLC
running ladder logic (see ladder_logic.st for the OpenPLC equivalent) wired to a tank.
A background thread runs the scan cycle; pymodbus serves the register map to any Modbus
client (HMI, engineering workstation, or attacker).

Register map: plc/register_map.md
"""
from __future__ import annotations

import argparse
import logging
import threading
import time

from pymodbus.datastore import (
    ModbusSequentialDataBlock,
    ModbusServerContext,
    ModbusSlaveContext,
)
from pymodbus.server import StartTcpServer

logger = logging.getLogger("gridwatch.plc")

# --- Register addresses (see register_map.md) ---
HR_TANK_LEVEL = 0
HR_SETPOINT = 1
HR_PUMP_SPEED = 2
HR_INFLOW = 3

CO_PUMP_RUN = 0
CO_ALARM_HIGH = 1
CO_ALARM_LOW = 2
CO_REMOTE_LOCK = 3

# --- Process constants ---
SCAN_INTERVAL_S = 0.2
DEADBAND = 30  # 3.0%
HIGH_LIMIT = 900
LOW_LIMIT = 100
PUMP_FILL_PER_SCAN = 10.0  # supply pump raises the level when energized
DEMAND_PER_SCAN = 4.0  # constant downstream demand drains the tank

# Function-code families used with pymodbus getValues/setValues:
#   coils -> 1 (read) / 5 (write) ; holding registers -> 3 (read) / 16 (write)
FC_COIL = 1
FC_COIL_WRITE = 5
FC_HOLDING = 3
FC_HOLDING_WRITE = 16


def build_context() -> ModbusServerContext:
    """Create the Modbus datastore, pre-seeded with a steady-state process.

    A leading pad element absorbs pymodbus's 1-based data-model offset so that
    wire address 0 maps to the first real register (tank_level).
    """
    holding = ModbusSequentialDataBlock(0, [0, 500, 600, 80, 20] + [0] * 60)
    coils = ModbusSequentialDataBlock(0, [0, 0, 0, 0, 0] + [0] * 60)
    slave = ModbusSlaveContext(hr=holding, co=coils)
    return ModbusServerContext(slaves={1: slave}, single=False)


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def control_loop(context: ModbusServerContext, stop: threading.Event) -> None:
    """PLC scan cycle: read inputs, run control logic, step physics, write outputs."""
    slave = context[1]
    while not stop.is_set():
        level = slave.getValues(FC_HOLDING, HR_TANK_LEVEL, 1)[0]
        setpoint = _clamp(slave.getValues(FC_HOLDING, HR_SETPOINT, 1)[0], 0, 1000)
        inflow = slave.getValues(FC_HOLDING, HR_INFLOW, 1)[0]
        remote_lock = slave.getValues(FC_COIL, CO_REMOTE_LOCK, 1)[0]
        pump = slave.getValues(FC_COIL, CO_PUMP_RUN, 1)[0]

        # Control logic (hysteresis), unless an operator/attacker holds remote_lock.
        if not remote_lock:
            if level < setpoint - DEADBAND:
                pump = 1
            elif level > setpoint + DEADBAND:
                pump = 0

        # Physics: an energized supply pump fills, downstream demand drains,
        # inflow_rate is a small upstream disturbance.
        delta = (PUMP_FILL_PER_SCAN if pump else 0) + inflow * 0.1 - DEMAND_PER_SCAN
        level = _clamp(level + delta, 0, 1000)

        alarm_high = 1 if level > HIGH_LIMIT else 0
        alarm_low = 1 if level < LOW_LIMIT else 0

        slave.setValues(FC_HOLDING_WRITE, HR_TANK_LEVEL, [int(level)])
        slave.setValues(FC_COIL_WRITE, CO_PUMP_RUN, [int(pump)])
        slave.setValues(FC_COIL_WRITE, CO_ALARM_HIGH, [alarm_high])
        slave.setValues(FC_COIL_WRITE, CO_ALARM_LOW, [alarm_low])

        if alarm_high or alarm_low:
            logger.warning(
                "ALARM level=%.1f%% setpoint=%.1f%% pump=%s high=%s low=%s",
                level / 10, setpoint / 10, pump, alarm_high, alarm_low,
            )
        else:
            logger.debug("level=%.1f%% setpoint=%.1f%% pump=%s", level / 10, setpoint / 10, pump)

        stop.wait(SCAN_INTERVAL_S)


def main() -> None:
    parser = argparse.ArgumentParser(description="Simulated water-tank PLC (Modbus TCP)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5020)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )

    context = build_context()
    stop = threading.Event()
    worker = threading.Thread(target=control_loop, args=(context, stop), daemon=True)
    worker.start()
    logger.info("PLC online: Modbus TCP %s:%s (unit id 1)", args.host, args.port)
    try:
        StartTcpServer(context=context, address=(args.host, args.port))
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        logger.info("PLC stopped")


if __name__ == "__main__":
    main()
