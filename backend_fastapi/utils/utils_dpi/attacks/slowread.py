import pandas as pd
import binascii
import re

from utils.utils_dpi.utils import extract_pcap_data


def analyze_slowread_pcap(pcap_file):
    print(f"[*] Analyzing Slow Read (Window Exhaustion) in PCAP: {pcap_file}")
    fields = [
        "frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport",
        "tcp.stream", "tcp.payload", "tcp.window_size", "tcp.len"
    ]
    df = extract_pcap_data(pcap_file, "tcp", fields)
    if df.empty: return []

    dpi_events = []

    # Regex to detect valid, fully formed HTTP GET requests in the L7 stream
    get_request_regex = re.compile(r"GET\s+\S+\s+HTTP/[\d\.]+\r\n", re.IGNORECASE)

    # --- NOVELTY: PROXY UNMASKING REGEX ---
    xff_regex = re.compile(r"X-Forwarded-For:\s*([0-9\.]+)", re.IGNORECASE)
    xreal_regex = re.compile(r"X-Real-IP:\s*([0-9\.]+)", re.IGNORECASE)

    numeric_cols = ["frame.time_epoch", "tcp.dstport", "tcp.stream", "tcp.window_size", "tcp.len"]
    for col in numeric_cols:
        df[col] = pd.to_numeric(df[col], errors='coerce')
    df["tcp.window_size"] = df["tcp.window_size"].fillna(65535)
    df["tcp.len"] = df["tcp.len"].fillna(0)

    # First pass: identify streams containing a valid HTTP GET request
    # stream_id -> {attacker_ip, target_ip, dest_port, get_timestamp}
    get_streams = {}

    for index, row in df.iterrows():
        payload_hex = row.get("tcp.payload")
        if pd.isna(payload_hex) or payload_hex == '': continue
        stream_id = row.get("tcp.stream")
        if pd.isna(stream_id): continue

        try:
            clean_hex = str(payload_hex).replace(':', '')
            payload_bytes = binascii.unhexlify(clean_hex)
            payload_str = payload_bytes.decode('utf-8', errors='ignore')

            if not get_request_regex.search(payload_str):
                continue

            actual_ip = row["ip.src"]
            xff_match = xff_regex.search(payload_str)
            if xff_match:
                actual_ip = xff_match.group(1)
            else:
                xreal_match = xreal_regex.search(payload_str)
                if xreal_match:
                    actual_ip = xreal_match.group(1)

            if stream_id not in get_streams:
                get_streams[stream_id] = {
                    "attacker_ip": actual_ip,
                    "target_ip": row["ip.dst"],
                    "dest_port": int(row["tcp.dstport"]) if pd.notna(row["tcp.dstport"]) else 0,
                    "get_timestamp": float(row["frame.time_epoch"])
                }

        except Exception:
            continue

    # Second pass: for each GET stream, check if the client subsequently shrinks its TCP window
    # to 0 or near-zero in ACK packets — mechanically forcing the server's send buffer open.
    NEAR_ZERO_WINDOW_THRESHOLD = 512  # bytes; values at or below this are flagged

    for stream_id, meta in get_streams.items():
        stream_df = df[df["tcp.stream"] == stream_id]

        # Only examine attacker packets AFTER the GET was sent
        attacker_after_get = stream_df[
            (stream_df["ip.src"] == meta["attacker_ip"]) &
            (stream_df["frame.time_epoch"] > meta["get_timestamp"])
        ]
        if attacker_after_get.empty:
            continue

        # Identify ACK packets advertising zero or near-zero window size
        low_window_packets = attacker_after_get[
            attacker_after_get["tcp.window_size"] <= NEAR_ZERO_WINDOW_THRESHOLD
        ]
        if low_window_packets.empty:
            continue

        all_timestamps = stream_df["frame.time_epoch"].dropna()
        duration = float(all_timestamps.max()) - float(all_timestamps.min())
        if duration < 5:
            continue

        low_window_pct = len(low_window_packets) / len(attacker_after_get)
        # Require a significant portion of the attacker's post-GET packets to have low windows
        if low_window_pct < 0.3:
            continue

        min_window = int(low_window_packets["tcp.window_size"].min())
        avg_window = float(attacker_after_get["tcp.window_size"].mean())

        dpi_events.append({
            "timestamp": pd.to_datetime(meta["get_timestamp"], unit='s', utc=True).isoformat(),
            "src_ip": meta["attacker_ip"],  # UNMASKED IP sent to Correlator
            "dest_port": meta["dest_port"],
            "attack_type": "DPI: Slow Read Window Exhaustion",
            "source": "DPI_Pcap",
            "confidence": "High" if low_window_pct > 0.6 else "Medium",
            "dpi_evidence": {
                "target_ip": meta["target_ip"],
                "min_window_size_advertised": min_window,
                "avg_window_size_post_get": round(avg_window, 2),
                "low_window_packet_ratio": round(low_window_pct, 2),
                "near_zero_threshold_bytes": NEAR_ZERO_WINDOW_THRESHOLD,
                "connection_duration_seconds": round(duration, 2)
            }
        })

    print(f"   > DPI Analysis Complete. Found {len(dpi_events)} Slow Read streams.")
    return dpi_events
