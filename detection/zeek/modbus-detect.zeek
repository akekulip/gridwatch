##! GridWatch Modbus detection policy for Zeek.
##!
##! Zeek's built-in Modbus analyzer already logs every request/response to modbus.log.
##! This policy adds behavioural notices for the three lab attack classes, keyed on the
##! same register/coil map the PLC uses (plc/register_map.md). It complements the
##! Suricata signatures with stateful, per-source logic.
##!
##! Run offline:  zeek -C -r capture/gridwatch.pcap detection/zeek/modbus-detect.zeek
##! (add `Site::local_nets` or `redef` the HMI address to tune source attribution)

@load base/protocols/modbus

module GridWatch;

export {
    redef enum Notice::Type += {
        Unauthorized_Write,     ## a Modbus write from a host that is not the HMI
        Setpoint_Out_Of_Band,   ## setpoint (HR 1) written outside 30-80%
        Recon_Sweep,            ## many reads from one source in a short window
    };

    ## The sanctioned operator workstation. Writes from anywhere else are suspect.
    const hmi_host: addr = 127.0.0.1 &redef;

    ## Safe setpoint band (tenths of a percent).
    const setpoint_min: count = 300 &redef;
    const setpoint_max: count = 800 &redef;

    ## Read-rate threshold for the recon heuristic.
    const read_sweep_threshold: count = 12 &redef;
    const read_sweep_window: interval = 5sec &redef;
}

global read_counts: table[addr] of count &default=0 &create_expire=5sec;

const SETPOINT_ADDR = 1;

event modbus_write_single_register_request(c: connection, headers: ModbusHeaders,
                                           address: count, value: count)
{
    local src = c$id$orig_h;
    if ( src != hmi_host )
        NOTICE([$note=Unauthorized_Write, $conn=c,
                $msg=fmt("Modbus write to HR %d = %d from non-HMI host %s", address, value, src)]);

    if ( address == SETPOINT_ADDR && (value > setpoint_max || value < setpoint_min) )
        NOTICE([$note=Setpoint_Out_Of_Band, $conn=c,
                $msg=fmt("Setpoint driven to %.1f%% (safe band %.1f-%.1f%%)",
                         value/10.0, setpoint_min/10.0, setpoint_max/10.0)]);
}

event modbus_write_single_coil_request(c: connection, headers: ModbusHeaders,
                                       address: count, value: bool)
{
    if ( c$id$orig_h != hmi_host )
        NOTICE([$note=Unauthorized_Write, $conn=c,
                $msg=fmt("Modbus coil %d write from non-HMI host %s", address, c$id$orig_h)]);
}

event modbus_read_holding_registers_request(c: connection, headers: ModbusHeaders,
                                            start_address: count, quantity: count)
{
    local src = c$id$orig_h;
    read_counts[src] += 1;
    if ( read_counts[src] == read_sweep_threshold )
        NOTICE([$note=Recon_Sweep, $conn=c,
                $msg=fmt("%d Modbus reads from %s within %s (point enumeration)",
                         read_counts[src], src, read_sweep_window)]);
}
