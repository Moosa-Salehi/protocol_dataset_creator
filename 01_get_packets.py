import subprocess, os, json, concurrent.futures, multiprocessing

INPUT_DIR = "../pcaps/" # change this to the folder that contains pcaps.
PACKETS_DIR = "./packets/"
COUNTS_FILE = "01_protocol_counts.json"
MAX_PACKETS_PER_PROTOCOL = 400000

# these must match the filter_name of protocols in tshark.
# these are industrial protocols:
TARGET_PROTOCOLS = (
    "bacnet",         # Building Automation and Control Network NPDU
    "mstp",           # BACnet MS/TP
    "can",            # Controller Area Network
    "canopen",        # CANopen
    "cip",            # Common Industrial Protocol
    "cipsafety",      # CIP Safety
    "devicenet",      # DeviceNet
    "dnp3",           # Distributed Network Protocol 3.0
    "enip",           # EtherNet/IP (Industrial Protocol)
    "epl",            # Ethernet POWERLINK
    "epl_v1",         # ETHERNET Powerlink V1.0
    "ecatf",          # EtherCAT frame header
    "ecat_mailbox",   # EtherCAT Mailbox
    "hart_ip",        # HART_IP Protocol
    "iec60870_101",   # IEC 60870-5-101
    "iec60870_104",   # IEC 60870-5-104
    "mms",            # IEC 61850-8-1 MMS
    "sv",             # IEC 61850-9-2 Sampled Values
    "goose",          # GOOSE (Generic Object Oriented Substation Events)
    "mbtcp",          # Modbus/TCP
    "mbrtu",          # Modbus RTU
    "opcua",          # OPC UA Service Protocol
    "pn_rt",          # PROFINET
    "pn_io",          # PROFINET IO
    "pn_dcp",         # PROFINET DCP
    "s7comm",         # S7 Communication
    "zbee_zcl",       # ZigBee ZCL
)

GLOBAL_PROTOCOL_COUNTS = None
GLOBAL_PROTOCOL_LOCK = None

def first(val):
    if isinstance(val, list):
        return val[0] if val else None
    return val

def get_nested_field(layers, section, field):
    """
    Prefer nested EK style:
      layers["frame"]["frame_frame_number"]
    Then fallback to flat EK style:
      layers["frame_frame_number"]
    """
    section_obj = layers.get(section)
    if isinstance(section_obj, dict) and field in section_obj:
        return first(section_obj[field])

    if field in layers:
        return first(layers[field])

    return None

def has_nested_field(layers, section, field):
    section_obj = layers.get(section)
    if isinstance(section_obj, dict) and field in section_obj:
        return True
    if field in layers:
        return True
    return False

def _all_protocols_capped(protos):
    for p in protos:
        if GLOBAL_PROTOCOL_COUNTS.get(p, 0) < MAX_PACKETS_PER_PROTOCOL: # type: ignore
            return False
    return True

def extract_with_metadata(pcap_path, protos):
    protos = [p.lower() for p in protos]
    display_filter = " or ".join(protos)

    cmd = [
        "tshark", "-r", pcap_path,
        "-o", "tcp.desegment_tcp_streams:true",
        "-o", "tcp.reassemble_out_of_order:true",
        "-o", "ip.defragment:true",
        "-x",
        "-Y", f"({display_filter})",
        "-T", "ek"
    ]

    # print(f"Executing: {' '.join(cmd)}")

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True
    )

    out = []

    for line in proc.stdout: # type: ignore
        line = line.strip()
        if not line:
            continue

        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue

        # Skip index lines
        if "layers" not in obj:
            continue

        layers = obj["layers"]
        if not isinstance(layers, dict):
            continue

        # Detect protocol
        found_proto = "unknown"
        for p in protos:
            if p in layers:
                found_proto = p
                break

        frame_raw = first(layers.get("frame_raw"))
        if frame_raw is None:
            frame_raw = get_nested_field(layers, "frame", "frame_raw")

        metadata = {
            "frame": {
                "number": get_nested_field(layers, "frame", "frame_frame_number"),
                "time_epoch": get_nested_field(layers, "frame", "frame_frame_time_epoch"),
                "raw": frame_raw,
            },
            "eth": {
                "src": get_nested_field(layers, "eth", "eth_eth_src"),
                "dst": get_nested_field(layers, "eth", "eth_eth_dst"),
                "type": get_nested_field(layers, "eth", "eth_eth_type"),
            },
            "ip": {
                "src": get_nested_field(layers, "ip", "ip_ip_src"),
                "dst": get_nested_field(layers, "ip", "ip_ip_dst"),
                "id": get_nested_field(layers, "ip", "ip_ip_id"),
                "proto": get_nested_field(layers, "ip", "ip_ip_proto"),
                "flags": get_nested_field(layers, "ip", "ip_ip_flags"),
                "frag_offset": get_nested_field(layers, "ip", "ip_ip_frag_offset"),
            },
            "tcp": {
                "stream": get_nested_field(layers, "tcp", "tcp_tcp_stream"),
                "seq": get_nested_field(layers, "tcp", "tcp_tcp_seq"),
                "ack": get_nested_field(layers, "tcp", "tcp_tcp_ack"),
                "len": get_nested_field(layers, "tcp", "tcp_tcp_len"),
                "flags": get_nested_field(layers, "tcp", "tcp_tcp_flags"),
                "window_size": get_nested_field(layers, "tcp", "tcp_tcp_window_size"),
                "analysis": {
                    "retransmission": (
                        has_nested_field(layers, "tcp", "tcp_analysis_retransmission") or
                        has_nested_field(layers, "tcp", "tcp_tcp_analysis_retransmission")
                    ),
                    "out_of_order": (
                        has_nested_field(layers, "tcp", "tcp_analysis_out_of_order") or
                        has_nested_field(layers, "tcp", "tcp_tcp_analysis_out_of_order")
                    ),
                    "lost_segment": (
                        has_nested_field(layers, "tcp", "tcp_analysis_lost_segment") or
                        has_nested_field(layers, "tcp", "tcp_tcp_analysis_lost_segment")
                    ),
                },
                "payload": str(get_nested_field(layers, "tcp", "tcp_tcp_payload")).replace(":", ""),
                
            },
            "udp": {
                "srcport": get_nested_field(layers, "udp", "udp_udp_srcport"),
                "dstport": get_nested_field(layers, "udp", "udp_udp_dstport"),
                "length": get_nested_field(layers, "udp", "udp_udp_length"),
                "checksum": get_nested_field(layers, "udp", "udp_udp_checksum"),
                "payload": str(get_nested_field(layers, "udp", "udp_udp_payload")).replace(":", ""),
            }
        }

        if found_proto != "unknown" and frame_raw:
            allowed = False
            if GLOBAL_PROTOCOL_COUNTS is not None and GLOBAL_PROTOCOL_LOCK is not None:
                with GLOBAL_PROTOCOL_LOCK:
                    if GLOBAL_PROTOCOL_COUNTS.get(found_proto, 0) < MAX_PACKETS_PER_PROTOCOL:
                        GLOBAL_PROTOCOL_COUNTS[found_proto] = GLOBAL_PROTOCOL_COUNTS.get(found_proto, 0) + 1
                        allowed = True
            if allowed:
                out.append({
                    "protocol": found_proto,
                    "metadata": metadata,
                })

        if GLOBAL_PROTOCOL_COUNTS is not None and GLOBAL_PROTOCOL_LOCK is not None:
            stop_now = False
            with GLOBAL_PROTOCOL_LOCK:
                stop_now = _all_protocols_capped(protos)
            if stop_now:
                break

    # stderr = proc.stderr.read() # type: ignore
    proc.wait()

    # if stderr.strip():
    #     print("[!] TShark stderr:", flush=True)
    #     print(stderr, flush=True)

    return out

def process_pcap(filename):
    input_path = os.path.join(INPUT_DIR, filename)
    packets_path = os.path.join(PACKETS_DIR, f"{filename}.json")
    if os.path.exists(packets_path):
        print(f"[!] Skipped: {filename} (packets already exists)", flush=True)
        return
    try:
        # print(f"[+] Extracted Started: {filename}", flush=True)
        data = extract_with_metadata(input_path, TARGET_PROTOCOLS)
        with open(packets_path, "w") as f:
            json.dump(data, f, indent=4)
        print(f"[+] Extracted {len(data)} packets from {filename}", flush=True)
    except subprocess.CalledProcessError as e:
        print(f"[-] Error processing {filename}: {e}", flush=True)

def _init_globals_for_pool(shared_counts, shared_lock):
    global GLOBAL_PROTOCOL_COUNTS, GLOBAL_PROTOCOL_LOCK
    GLOBAL_PROTOCOL_COUNTS = shared_counts
    GLOBAL_PROTOCOL_LOCK = shared_lock

def main():
    if not os.path.exists(PACKETS_DIR):
        os.makedirs(PACKETS_DIR)

    pcaps = [f for f in os.listdir(INPUT_DIR) if f.endswith(('.pcap', '.pcapng'))]
    
    print(f"[*] Starting extraction for {len(pcaps)} files...")

    # Load initial counts if file exists
    initial_counts = {proto: 0 for proto in TARGET_PROTOCOLS}
    if os.path.exists(COUNTS_FILE):
        try:
            with open(COUNTS_FILE, "r") as f:
                loaded = json.load(f)
                # update initial counts with loaded data if proto exists in TARGET_PROTOCOLS
                for p, c in loaded.items():
                    if p in initial_counts:
                        initial_counts[p] = c
            print(f"[*] Loaded existing counts from {COUNTS_FILE}")
        except Exception as e:
            print(f"[!] Warning: Could not load {COUNTS_FILE}: {e}")

    with multiprocessing.Manager() as manager:
        shared_counts = manager.dict(initial_counts)
        shared_lock = manager.RLock()

        with concurrent.futures.ProcessPoolExecutor(
            max_workers=min(4, os.cpu_count() or 1),
            initializer=_init_globals_for_pool,
            initargs=(shared_counts, shared_lock),
        ) as executor:
            futures = {executor.submit(process_pcap, pcap): pcap for pcap in pcaps}

            for future in concurrent.futures.as_completed(futures):
                try:
                    future.result()
                    # print(f"[+] Done: {pcap}")
                except Exception as e:
                    pass
                    # print(f"[!] Failed: {pcap}: {e}")

        final_counts = dict(shared_counts)
        print("[*] Final per-protocol counts:", flush=True)
        print(json.dumps(final_counts, indent=4), flush=True)

        # Save final counts to JSON file
        try:
            with open(COUNTS_FILE, "w") as f:
                json.dump(final_counts, f, indent=4)
            print(f"[*] Saved counts to {COUNTS_FILE}")
        except Exception as e:
            print(f"[-] Error saving {COUNTS_FILE}: {e}")
    
    print("[+] All Done.")

if __name__ == "__main__":
    main()
