import json, os
from concurrent.futures import ProcessPoolExecutor

PACKETS_DIR = "./packets/"
PAYLOADS_DIR = "./payloads/"

# Map Ethernet-based L2 protocols to their hex EtherTypes
L2_ETHERTYPES = {
    "goose": "88b8",    # IEC 61850 GOOSE
    "sv": "88ba",       # IEC 61850 Sampled Values
    "pn_rt": "8892",    # PROFINET RT / DCP / IO over raw Ethernet
    "pn_dcp": "8892",
    "pn_io": "8892",
    "ecatf": "88a4",    # EtherCAT
}

def clean_hex(hex_str):
    """Normalize hex formatting by stripping delimiters and casing."""
    if not hex_str:
        return ""
    return str(hex_str).replace(":", "").replace(" ", "").lower()

def slice_l2_payload(frame_raw, protocol_name):
    """
    Carves any L2 protocol payload directly from the raw Ethernet frame
    by locating its specific EtherType and slicing everything after it.
    Handles both standard and 802.1Q VLAN-tagged frames.
    """
    ethertype = L2_ETHERTYPES.get(protocol_name.lower())
    if not ethertype:
        return None  # Not a registered L2 protocol

    hex_str = clean_hex(frame_raw)
    
    # Search starts at byte 12 (index 24) to skip DST and SRC MACs
    for i in range(24, len(hex_str) - 4, 2):
        if hex_str[i:i+4] == ethertype:
            return hex_str[i+4:]  # Return everything after the EtherType
            
    return None

def slice_l7_payload_fallback(frame_raw):
    """
    Dissects the Ethernet frame manually to extract TCP/UDP payloads.
    Provides a fallback if TShark's JSON export didn't explicitly map the payload.
    """
    hex_str = clean_hex(frame_raw)
    if len(hex_str) < 28:
        return None

    # Handle Ethernet / 802.1Q VLAN
    ethertype = hex_str[24:28]
    ip_start_byte = 14
    if ethertype == "8100":  # VLAN Tagged (TPID)
        ethertype = hex_str[32:36]
        ip_start_byte = 18

    # Support IPv4 (0x0800)
    if ethertype == "0800":
        ip_start_hex = ip_start_byte * 2
        try:
            ihl = int(hex_str[ip_start_hex + 1], 16)  # Lower 4 bits of first IP byte
            ip_proto = int(hex_str[ip_start_hex + 18 : ip_start_hex + 20], 16)
        except (ValueError, IndexError):
            return None

        ip_header_len = ihl * 4
        l4_start_byte = ip_start_byte + ip_header_len
        l4_start_hex = l4_start_byte * 2

        if ip_proto == 6:  # TCP
            try:
                # TCP Data Offset is at byte offset 12 in TCP header
                data_offset = int(hex_str[l4_start_hex + 24], 16)
            except (ValueError, IndexError):
                return None
            tcp_header_len = data_offset * 4
            payload_start = l4_start_byte + tcp_header_len
            return hex_str[payload_start * 2 :]

        elif ip_proto == 17:  # UDP
            payload_start = l4_start_byte + 8  # UDP header is fixed at 8 bytes
            return hex_str[payload_start * 2 :]

    return None

def extract_actual_payload(packet):
    """
    Extracts the true protocol message depending on the protocol layer.
    """
    protocol = packet.get("protocol", "unknown").lower()
    metadata = packet.get("metadata", {})
    frame_raw = metadata.get("frame").get("raw", "")

    # --- Layer 2 Protocols ---
    if protocol in L2_ETHERTYPES:
        return slice_l2_payload(frame_raw, protocol)

    # --- Layer 7 Protocols ---
    # Try metadata TCP payload first
    tcp_meta = metadata.get("tcp")
    if isinstance(tcp_meta, dict):
        payload = tcp_meta.get("payload")
        if payload and payload != "None":
            return clean_hex(payload)

    # Try metadata UDP payload next
    udp_meta = metadata.get("udp")
    if isinstance(udp_meta, dict):
        payload = udp_meta.get("payload")
        if payload and payload != "None":
            return clean_hex(payload)

    # Fallback to direct raw frame slicing
    return slice_l7_payload_fallback(frame_raw)

def process_layered_file(input_path, output_path):
    if not os.path.exists(input_path):
        print(f"Error: {input_path} not found.")
        return

    with open(input_path, "r") as f:
        try:
            packets = json.load(f)
        except json.JSONDecodeError as e:
            print(f"JSON Decode Error parsing {input_path}: {e}")
            return

    results = []
    skipped_retransmissions = 0

    print(f"Processing {len(packets)} metadata entries...")

    for pkt in packets:
        # Check TCP Analysis flags to skip retransmissions (avoids duplicate messages)
        tcp_meta = pkt.get("metadata", {}).get("tcp")
        if isinstance(tcp_meta, dict):
            analysis = tcp_meta.get("analysis", {})
            if analysis.get("retransmission") is True:
                skipped_retransmissions += 1
                continue

        # Extract the stripped/carved protocol message
        payload_hex = extract_actual_payload(pkt)

        # We only record packets that yielded a valid protocol message
        if payload_hex:
            results.append({
                "timestamp": pkt.get("metadata").get("frame").get("time_epoch", ""), 
                "protocol": pkt.get("protocol"),
                "payload_hex": payload_hex
            })

    # Save output
    with open(output_path, "w") as f:
        json.dump(results, f, indent=4)

    print(f"Extraction Completed!")
    print(f" -> Output saved to: {output_path}")
    print(f" -> Successfully carved: {len(results)} application-payload messages.")
    if skipped_retransmissions > 0:
        print(f" -> Safely filtered out: {skipped_retransmissions} duplicate TCP retransmissions.")

def process_single_json(filename):
    input_path = os.path.join(PACKETS_DIR, filename)
    output_path = os.path.join(PAYLOADS_DIR, filename)
    if os.path.exists(output_path):
        return # already exists.
    process_layered_file(input_path, output_path)

def main():
    if not os.path.exists(PAYLOADS_DIR): os.makedirs(PAYLOADS_DIR)
    
    jsons = sorted([f for f in os.listdir(PACKETS_DIR) if f.endswith(('.json'))])
    if not jsons: 
        print(f"No files in {PACKETS_DIR}")
        return
    
    with ProcessPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as executor:
        futures = [executor.submit(process_single_json, f) for f in jsons]
        for future in futures:
            try:
                future.result()
            except Exception as e:
                print(f"[CRASH] Worker failed: {e}")
    print("[+] All Done.")

if __name__ == "__main__":
    main()
