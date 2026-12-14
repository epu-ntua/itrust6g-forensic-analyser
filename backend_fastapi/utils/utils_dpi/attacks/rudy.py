import pandas as pd
import binascii
import re

from utils.utils_dpi.utils import extract_pcap_data


def analyze_rudy_pcap(pcap_file):
    print(f"[*] Analyzing R.U.D.Y. (Payload Exhaustion) in PCAP: {pcap_file}")
    fields = [
        "frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport",
        "tcp.stream", "tcp.payload", "tcp.len"
    ]
    df = extract_pcap_data(pcap_file, "tcp", fields)
    if df.empty: return []

    dpi_events = []

    # Regex to detect POST requests and extract the declared Content-Length
    post_regex = re.compile(r"POST\s+\S+", re.IGNORECASE)
    content_length_regex = re.compile(r"Content-Length:\s*(\d+)", re.IGNORECASE)

    # --- NOVELTY: PROXY UNMASKING REGEX ---
    xff_regex = re.compile(r"X-Forwarded-For:\s*([0-9\.]+)", re.IGNORECASE)
    xreal_regex = re.compile(r"X-Real-IP:\s*([0-9\.]+)", re.IGNORECASE)

    numeric_cols = ["frame.time_epoch", "tcp.dstport", "tcp.stream", "tcp.len"]
    for col in numeric_cols:
        df[col] = pd.to_numeric(df[col], errors='coerce')
    df["tcp.len"] = df["tcp.len"].fillna(0)

    # First pass: identify POST streams declaring an artificially inflated Content-Length (> 10,000 bytes)
    post_streams = {}

    for index, row in df.iterrows():
        payload_hex = row.get("tcp.payload")
        if pd.isna(payload_hex) or payload_hex == '': continue
        stream_id = row.get("tcp.stream")
        if pd.isna(stream_id): continue

        try:
            clean_hex = str(payload_hex).replace(':', '')
            payload_bytes = binascii.unhexlify(clean_hex)
            payload_str = payload_bytes.decode('utf-8', errors='ignore')

            if not post_regex.search(payload_str):
                continue

            cl_match = content_length_regex.search(payload_str)
            if not cl_match:
                continue

            declared_length = int(cl_match.group(1))
            # RUDY hallmark: Content-Length is artificially inflated (> 10,000 bytes per description)
            if declared_length <= 10000:
                continue

            actual_ip = row["ip.src"]
            xff_match = xff_regex.search(payload_str)
            if xff_match:
                actual_ip = xff_match.group(1)
            else:
                xreal_match = xreal_regex.search(payload_str)
                if xreal_match:
                    actual_ip = xreal_match.group(1)

            if stream_id not in post_streams:
                post_streams[stream_id] = {
                    "declared_content_length": declared_length,
                    "attacker_ip": actual_ip,
                    "target_ip": row["ip.dst"],
                    "dest_port": int(row["tcp.dstport"]) if pd.notna(row["tcp.dstport"]) else 0,
                    "start_timestamp": float(row["frame.time_epoch"])
                }

        except Exception:
            continue

    # Second pass: evaluate actual payload delivery for flagged streams
    # RUDY signature: 1-byte increments arriving across multiple highly delayed packets
    for stream_id, meta in post_streams.items():
        stream_packets = df[df["tcp.stream"] == stream_id]
        attacker_packets = stream_packets[stream_packets["ip.src"] == meta["attacker_ip"]]
        data_packets = attacker_packets[attacker_packets["tcp.len"] > 0]

        if len(data_packets) < 2:
            continue

        avg_chunk_size = data_packets["tcp.len"].mean()
        timestamps = data_packets["frame.time_epoch"].sort_values()
        duration = float(timestamps.iloc[-1]) - float(timestamps.iloc[0])

        # Inter-arrival time between consecutive payload chunks
        iat = timestamps.diff().dropna()
        avg_iat = float(iat.mean()) if len(iat) > 0 else 0

        # RUDY requires: tiny chunk size (≈1 byte) AND slow inter-arrival (delayed delivery)
        is_tiny_chunks = avg_chunk_size < 10
        is_slow_delivery = avg_iat > 1.0

        if not (is_tiny_chunks or is_slow_delivery):
            continue

        confidence = "High" if (is_tiny_chunks and is_slow_delivery) else "Medium"

        dpi_events.append({
            "timestamp": pd.to_datetime(meta["start_timestamp"], unit='s', utc=True).isoformat(),
            "src_ip": meta["attacker_ip"],  # UNMASKED IP sent to Correlator
            "dest_port": meta["dest_port"],
            "attack_type": "DPI: R.U.D.Y. Payload Exhaustion",
            "source": "DPI_Pcap",
            "confidence": confidence,
            "dpi_evidence": {
                "target_ip": meta["target_ip"],
                "declared_content_length": meta["declared_content_length"],
                "actual_payload_packets": len(data_packets),
                "avg_chunk_size_bytes": round(avg_chunk_size, 2),
                "avg_inter_arrival_time_sec": round(avg_iat, 2),
                "delivery_duration_seconds": round(duration, 2)
            }
        })

    print(f"   > DPI Analysis Complete. Found {len(dpi_events)} R.U.D.Y. streams.")
    return dpi_events
