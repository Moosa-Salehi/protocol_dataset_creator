# Protocol Dataset Creator

Utilities for building an industrial-protocol payload dataset from PCAP captures.

The project processes packet captures in stages:

1. optionally flatten, deduplicate, and validate PCAP files.
2. extract protocol-matching packets and metadata with TShark.
3. carve application/protocol payload bytes from packet metadata or raw frames.
4. deduplicate, filter, balance, and export a final JSON dataset.

## Repository Layout

```text
.
├── 00_manage_pcaps.py        # Optional PCAP cleanup/deduplication helper
├── 01_get_packets.py         # Extracts protocol packet metadata from PCAPs
├── 02_get_payloads.py        # Extracts/carves protocol payload hex strings
├── 03_integrate_payloads.py  # Builds the final balanced dataset
├── packets/                  # Intermediate packet metadata JSON files
└── payloads/                 # Intermediate payload JSON files
```

## Requirements

- Python 3.10+
- Wireshark/TShark installed and available as `tshark`
- Python package:
  - `scapy` for `00_manage_pcaps.py`

Install the Python dependency with:

```bash
pip install scapy
```

Verify TShark is available:

```bash
tshark --version
```

This project used `TShark 4.2.2` and Python 3.12.

## Supported Protocols

`01_get_packets.py` searches for packets matching these TShark display-filter names:

- BACnet / MS/TP: `bacnet`, `mstp`
- CAN family: `can`, `canopen`
- CIP family: `cip`, `cipsafety`, `devicenet`, `enip`
- Power/industrial Ethernet: `epl`, `epl_v1`, `ecatf`, `ecat_mailbox`
- IEC protocols: `iec60870_101`, `iec60870_104`, `mms`, `sv`, `goose`
- Modbus: `mbtcp`, `mbrtu`
- OPC UA: `opcua`
- PROFINET: `pn_rt`, `pn_io`, `pn_dcp`
- Siemens S7: `s7comm`
- Other: `dnp3`, `hart_ip`, `zbee_zcl`

## Usage

### 1. Optional: Prepare PCAPs

```bash
python 00_manage_pcaps.py
```

This script reads PCAP's from `SOURCE` folder and compares against `REFERENCE` folder. Usefull when more pcaps are added to pipeline over time. The `REFERENCE` folder is the folder containing the existing pcaps in pipeline, and the `SOURCE` folder contains the new pcaps. After setting the `SOURCE` and `REFERENCE` folders and running the script, the remaining pcaps in `SOURCE` folder can be added to `REFERENCE` folder as the new pcaps.

It performs:

- recursive flattening of PCAP files in `SOURCE`.
- empty-folder cleanup.
- SHA-256 deduplication against `REFERENCE`.
- internal deduplication inside `SOURCE`.
- basic corruption validation with Scapy.

### 2. Extract Packet Metadata

```bash
python 01_get_packets.py
```

You can chenge selected protocols in `01_get_packets.py`. But they must match the filter_name of protocols in tshark. Run this in ubuntu to see filter names:
```
echo "Protocol_Name,Short_Name,Filter_Name" > protocols.csv && tshark -G protocols | awk -F'\t' '{print "\""$1"\",\""$2"\",\""$3"\""}' >> protocols.csv
```

This script:

- reads `.pcap` and `.pcapng` files from `INPUT_DIR`.
- runs TShark with TCP stream reassembly and IP defragmentation enabled.
- filters packets by the supported protocol list.
- writes one JSON file per capture into `packets/`.
- it extracts packets up to specified packet number per protocol.

Output files are named like:

```text
packets/example.pcap.json
```

Each entry has this high-level shape:

```json
{
  "protocol": "s7comm",
  "metadata": {
    "frame": {
      "number": "1",
      "time_epoch": "1710000000.000000000",
      "raw": "..."
    },
    "eth": {},
    "ip": {},
    "tcp": {},
    "udp": {}
  }
}
```

### 3. Extract Payloads

```bash
python 02_get_payloads.py
```

This stage reads packet metadata JSON files from `packets/` and write payload JSON files into `payloads/`.

For each packet, it:

- skips TCP retransmissions.
- extracts Layer 2 protocol payloads by EtherType for GOOSE, SV, PROFINET, and EtherCAT.
- prefers TShark TCP/UDP payload fields when available.
- falls back to manual Ethernet/IP/TCP/UDP frame slicing.
- writes entries containing `timestamp`, `protocol`, and `payload_hex`.

Output shape:

```json
{
  "timestamp": "1710000000.000000000",
  "protocol": "s7comm",
  "payload_hex": "030000..."
}
```

### 4. Integrate Final Dataset

```bash
python 03_integrate_payloads.py
```

This script reads all JSON files from `payloads/` and creates:

```text
03_dataset.json       # Final shuffled dataset
03_dataset_info.txt   # Dataset statistics report
```

Integration rules:

- payloads shorter than 4 bytes are removed.
- duplicate payloads are removed per protocol.
- protocols with fewer than 100 unique samples are pruned.
- protocols are capped at 200,000 samples for balancing.
- final samples are shuffled.

Final dataset entry shape:

```json
{
  "protocol": "s7comm",
  "payload_hex": "030000..."
}
```

## Configuration

The scripts use module-level constants near the top of each file.

Common settings:

- `00_manage_pcaps.py`
  - `SOURCE = "../pcaps2"`
  - `REFERENCE = "../pcaps"`
- `01_get_packets.py`
  - `INPUT_DIR = "../pcaps/"`
  - `PACKETS_DIR = "./packets/"`
  - `MAX_PACKETS_PER_PROTOCOL = 400000`
  - `TARGET_PROTOCOLS = (...)`
- `02_get_payloads.py`
  - `PACKETS_DIR = "./packets/"`
  - `PAYLOADS_DIR = "./payloads/"`
- `03_integrate_payloads.py`
  - `PAYLOADS_DIR = "./payloads/"`
  - `OUTPUT_FILE = "03_dataset.json"`
  - `STATS_FILE = "03_dataset_info.txt"`
  - `MIN_PAYLOAD_LEN = 4`
  - `MIN_PER_PROTOCOL = 100`
  - `MAX_PER_PROTOCOL = 200000`

Edit these constants if your directory layout or balancing thresholds differ.

## TShark Installation

### Ubuntu / Debian
```
sudo apt update
sudo apt install tshark
```

### Fedora
```
sudo dnf install wireshark-cli
```

### Arch Linux
```
sudo pacman -S wireshark-cli
```

### macOS
```
brew install wireshark
```

### Windows
```
Install Wireshark from:
https://www.wireshark.org/download.html
Ensure `tshark.exe` is available in your system `PATH`. Its here: `C:\Program Files\Wireshark\tshark.exe`
```

## Notes

- `packets/` and `payloads/` are intermediate generated directories and can become large.
- TShark protocol field names can vary by Wireshark version; if extraction returns unexpectedly low counts, confirm the display-filter names with your local TShark install.
- `00_manage_pcaps.py` deletes duplicates and corrupt captures from `SOURCE` folder; back up important captures before running it.

