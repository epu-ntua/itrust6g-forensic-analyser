import pandas as pd
import binascii
import re

from utils.utils_dpi.utils import extract_pcap_data


def analyze_sqli_pcap(pcap_file):
    print(f"[*] Analyzing SQL Injection in PCAP: {pcap_file}")
    fields = ["frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport", "tcp.payload"]
    df = extract_pcap_data(pcap_file, "tcp", fields)
    if df.empty: return []

    dpi_events = []
    sqli_regex = re.compile(
        r"(UNION\s+SELECT|EXTRACTVALUE|OR\s+\d+=\d+|OR\s+'\w+'='\w+|SLEEP\(\d+\))",
        re.IGNORECASE
    )

    # --- NOVELTY: PROXY UNMASKING REGEX ---
    # We explicitly search the payload for headers that reveal the true client behind an Ingress/Proxy
    xff_regex = re.compile(r"X-Forwarded-For:\s*([0-9\.]+)", re.IGNORECASE)
    xreal_regex = re.compile(r"X-Real-IP:\s*([0-9\.]+)", re.IGNORECASE)

    for index, row in df.iterrows():
        payload_hex = row.get("tcp.payload")
        if pd.isna(payload_hex) or payload_hex == '': continue

        try:
            clean_hex = str(payload_hex).replace(':', '')
            payload_bytes = binascii.unhexlify(clean_hex)
            payload_str = payload_bytes.decode('utf-8', errors='ignore')

            match = sqli_regex.search(payload_str)
            if match:
                snippet = match.group(0)

                # Default to the raw packet IP
                actual_ip = row["ip.src"]

                # Check Layer 7 for true identity
                xff_match = xff_regex.search(payload_str)
                if xff_match:
                    actual_ip = xff_match.group(1)
                else:
                    xreal_match = xreal_regex.search(payload_str)
                    if xreal_match:
                        actual_ip = xreal_match.group(1)

                dpi_events.append({
                    "timestamp": pd.to_datetime(float(row["frame.time_epoch"]), unit='s', utc=True).isoformat(),
                    "src_ip": actual_ip,  # The UNMASKED IP is sent to the Correlator
                    "dest_port": int(row["tcp.dstport"]) if pd.notna(row["tcp.dstport"]) else 0,
                    "attack_type": "DPI: SQL Injection Payload",
                    "source": "DPI_Pcap",
                    "confidence": "High",
                    "dpi_evidence": {
                        "target_ip": row["ip.dst"],
                        "payload_snippet": snippet,
                        "full_payload": payload_str[:200]
                    }
                })
        except Exception:
            continue

    print(f"   > DPI Analysis Complete. Found {len(dpi_events)} payloads.")
    return dpi_events