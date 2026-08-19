# Modbus register map — simulated water tank / pump station

The simulated PLC is a Modbus TCP server (unit id 1, port 5020). Addresses are
zero-based as they appear on the wire.

## Holding registers (read: FC3, write: FC6/FC16)

| Addr | Name           | Units          | Notes |
|------|----------------|----------------|-------|
| 0    | tank_level     | 0–1000 = 0–100.0% | Process value, updated by the physics loop. Read-only in practice; writing it is tampering. |
| 1    | level_setpoint | 0–1000 = 0–100.0% | Control target. Legitimate range 300–800. **Operator-writable.** |
| 2    | pump_speed_cmd | 0–100 %        | Commanded pump speed when running. |
| 3    | inflow_rate    | 0–100          | Simulated upstream inflow (disturbance). |

## Coils (read: FC1, write: FC5/FC15)

| Addr | Name         | Notes |
|------|--------------|-------|
| 0    | pump_run     | Controller output. 1 = pump energized. |
| 1    | alarm_high   | Set by the PLC when tank_level > HIGH_LIMIT. |
| 2    | alarm_low    | Set by the PLC when tank_level < LOW_LIMIT. |
| 3    | remote_lock  | When 1, the PLC honors an externally forced pump state (maintenance bypass). A logic-bomb target. |

## Control logic (one scan ≈ 200 ms)

1. Read `level_setpoint`, clamp to [0, 1000].
2. Hysteresis: pump ON if `tank_level < setpoint - DEADBAND`; OFF if `tank_level > setpoint + DEADBAND`.
3. If `remote_lock` is set, skip step 2 and keep the externally written `pump_run`.
4. Physics: `tank_level += inflow_rate*dt - (pump_run ? outflow*dt : 0)`, clamp [0, 1000].
5. Alarms: `alarm_high = level > 900`; `alarm_low = level < 100`.

The same logic is provided as OpenPLC Structured Text in `ladder_logic.st` for anyone who
wants to run it on the OpenPLC Runtime instead of the Python model.
