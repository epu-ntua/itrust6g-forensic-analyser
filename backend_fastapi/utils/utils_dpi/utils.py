import subprocess
import pandas as pd
import json
import binascii
import os
import sys


def extract_pcap_data(pcap_file, filter_expr, fields):
    """
    Runs TShark to extract specific fields and returns a Clean Pandas DataFrame.
    """
    # 1. Setup the TShark command
    cmd = ["tshark", "-r", pcap_file, "-Y", filter_expr, "-T", "json"]
    for f in fields:
        cmd.extend(["-e", f])

    print(f"[-] Running TShark extraction...")

    # 2. Run the command safely
    try:
        # We use encoding='utf-8' to handle text output
        result = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', check=True)
    except subprocess.CalledProcessError as e:
        print(f"[!] TShark Error: {e.stderr}")
        return pd.DataFrame()  # Return empty if it fails

    if not result.stdout:
        print("[!] No packets matched the filter.")
        return pd.DataFrame()

    # 3. Parse JSON
    try:
        packets = json.loads(result.stdout)
    except json.JSONDecodeError:
        print("[!] TShark returned invalid JSON.")
        return pd.DataFrame()

    # 4. Flatten the Data
    # TShark returns values as lists (e.g. "tcp.len": [0]). We want "tcp.len": 0.
    data = []
    for p in packets:
        layers = p['_source']['layers']
        flat = {k: v[0] if isinstance(v, list) else v for k, v in layers.items()}
        data.append(flat)

    df = pd.DataFrame(data)

    # --- THE FIX IS HERE ---
    # Ensure all requested fields exist as columns (fill with None if missing)
    # This prevents KeyError if TShark didn't find a specific field in any packet.
    for f in fields:
        if f not in df.columns:
            df[f] = None
    # -----------------------

    return df


def decode_hex_payload(hex_string):
    """
    Helper for DPI: Converts Raw Hex (from TShark) to ASCII String.
    """
    if pd.isna(hex_string): return ""
    try:
        # Remove colons if present (wireshark sometimes adds them like aa:bb:cc)
        clean_hex = hex_string.replace(':', '')
        # Unhexlify converts hex to bytes, decode turns bytes to string
        return binascii.unhexlify(clean_hex).decode('utf-8', errors='ignore')
    except Exception:
        return ""
