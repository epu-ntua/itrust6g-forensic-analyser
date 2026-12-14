import pandas as pd
import binascii
import re

from utils.utils_dpi.utils import extract_pcap_data


def analyze_slowloris_pcap(pcap_file):
    print(f"[*] Analyzing Slowloris (Header Exhaustion) in PCAP: {pcap_file}")
    fields = ["frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport", "tcp.stream", "tcp.payload"]
    df = extract_pcap_data(pcap_file, "tcp", fields)
    if df.empty: return []

    dpi_events = []

    # Detects partial HTTP header fields (e.g. "X-a: b\r\n") that intentionally
    # omit the double CRLF (\r\n\r\n) required to close the header block.
    partial_header_regex = re.compile(r"[\w\-]+:\s*\S+\r\n", re.IGNORECASE)
    header_terminator = "\r\n\r\n"
    # Classic Slowloris keepalive header (e.g. "X-a: b\r\n")
    slowloris_keepalive_regex = re.compile(r"X-[a-z]-[a-z]:\s*\S+\r\n", re.IGNORECASE)

    # --- NOVELTY: PROXY UNMASKING REGEX ---
    xff_regex = re.compile(r"X-Forwarded-For:\s*([0-9\.]+)", re.IGNORECASE)
    xreal_regex = re.compile(r"X-Real-IP:\s*([0-9\.]+)", re.IGNORECASE)

    # Accumulate partial-header packets per (stream, src_ip) pair
    stream_data = {}

    for index, row in df.iterrows():
        payload_hex = row.get("tcp.payload")
        if pd.isna(payload_hex) or payload_hex == '': continue

        try:
            clean_hex = str(payload_hex).replace(':', '')
            payload_bytes = binascii.unhexlify(clean_hex)
            payload_str = payload_bytes.decode('utf-8', errors='ignore')

            # Key detection: packet contains header-like fragments but NO terminating \r\n\r\n
            has_partial = (
                partial_header_regex.search(payload_str) or
                slowloris_keepalive_regex.search(payload_str)
            )
            has_terminator = header_terminator in payload_str

            if not has_partial or has_terminator:
                continue

            actual_ip = row["ip.src"]
            xff_match = xff_regex.search(payload_str)
            if xff_match:
                actual_ip = xff_match.group(1)
            else:
                xreal_match = xreal_regex.search(payload_str)
                if xreal_match:
                    actual_ip = xreal_match.group(1)

            stream_id = row.get("tcp.stream")
            ts = float(row["frame.time_epoch"])

            key = (stream_id, actual_ip)
            if key not in stream_data:
                stream_data[key] = {
                    "src_ip": actual_ip,
                    "dst_ip": row["ip.dst"],
                    "dst_port": int(row["tcp.dstport"]) if pd.notna(row["tcp.dstport"]) else 0,
                    "timestamps": [],
                    "partial_header_count": 0,
                    "sample_partial_header": payload_str[:100]
                }
            stream_data[key]["timestamps"].append(ts)
            stream_data[key]["partial_header_count"] += 1

        except Exception:
            continue

    # Emit events for streams with sustained partial-header transmission over prolonged durations
    MIN_PARTIAL_PACKETS = 5
    MIN_DURATION = 10.0  # seconds — confirms thread-exhaustion intent

    for (stream_id, attacker_ip), data in stream_data.items():
        if data["partial_header_count"] < MIN_PARTIAL_PACKETS:
            continue

        timestamps = sorted(data["timestamps"])
        duration = timestamps[-1] - timestamps[0]
        if duration < MIN_DURATION:
            continue

        dpi_events.append({
            "timestamp": pd.to_datetime(timestamps[0], unit='s', utc=True).isoformat(),
            "src_ip": attacker_ip,  # UNMASKED IP sent to Correlator
            "dest_port": data["dst_port"],
            "attack_type": "DPI: Slowloris Header Exhaustion",
            "source": "DPI_Pcap",
            "confidence": "High",
            "dpi_evidence": {
                "stream_id": int(stream_id) if stream_id is not None else -1,
                "target_ip": data["dst_ip"],
                "partial_header_packets": data["partial_header_count"],
                "connection_duration_seconds": round(duration, 2),
                "missing_terminator": True,
                "sample_partial_header": data["sample_partial_header"]
            }
        })

    print(f"   > DPI Analysis Complete. Found {len(dpi_events)} Slowloris streams.")
    return dpi_events
