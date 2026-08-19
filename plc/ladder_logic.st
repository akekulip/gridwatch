(*
  GridWatch tank/pump controller - OpenPLC Structured Text.

  This is the same control logic the Python simulator runs, in a form the OpenPLC Runtime
  can execute so the lab can drive a "real" soft-PLC instead of the Python model. Map the
  variables below to Modbus registers in OpenPLC's slave devices / %QW %IW addressing, then
  point the HMI and attacker scripts at OpenPLC's Modbus port.

  Register map: plc/register_map.md
*)
PROGRAM tank_control
  VAR
    tank_level     : INT := 500;   (* 0-1000 = 0-100.0%, process value *)
    level_setpoint : INT := 600;   (* operator target, legit 300-800 *)
    inflow_rate    : INT := 20;    (* disturbance inflow *)
    pump_run       : BOOL := FALSE;
    remote_lock    : BOOL := FALSE;
    alarm_high     : BOOL := FALSE;
    alarm_low      : BOOL := FALSE;
  END_VAR

  VAR CONSTANT
    DEADBAND   : INT := 30;
    HIGH_LIMIT : INT := 900;
    LOW_LIMIT  : INT := 100;
    PUMP_FILL  : INT := 10;
    DEMAND     : INT := 4;
  END_VAR

  (* Control: hysteresis around the setpoint, unless remote_lock holds an external state *)
  IF NOT remote_lock THEN
    IF tank_level < (level_setpoint - DEADBAND) THEN
      pump_run := TRUE;
    ELSIF tank_level > (level_setpoint + DEADBAND) THEN
      pump_run := FALSE;
    END_IF;
  END_IF;

  (* Process model: supply pump fills, downstream demand drains *)
  IF pump_run THEN
    tank_level := tank_level + PUMP_FILL + (inflow_rate / 10) - DEMAND;
  ELSE
    tank_level := tank_level + (inflow_rate / 10) - DEMAND;
  END_IF;

  IF tank_level > 1000 THEN tank_level := 1000; END_IF;
  IF tank_level < 0    THEN tank_level := 0;    END_IF;

  alarm_high := tank_level > HIGH_LIMIT;
  alarm_low  := tank_level < LOW_LIMIT;
END_PROGRAM
