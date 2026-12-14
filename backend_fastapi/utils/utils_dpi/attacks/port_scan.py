import pandas as pd

from utils.utils_dpi.utils import extract_pcap_data


def analyze_port_scan_pcap(pcap_file):
    print(f"[*] Analyzing Port Scan Behavior in PCAP: {pcap_file}")

    # Port scans produce zero-byte L7 payloads, so we inspect Layer 4 headers directly.
    # Filter strictly for SYN-only packets: tcp.flags == 0x002 (SYN=1, ACK=0).
    fields = ["frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport", "tcp.flags"]
    df = extract_pcap_data(pcap_file, "tcp.flags == 0x002", fields)
    if df.empty: return []

    dpi_events = []

    numeric_cols = ["frame.time_epoch", "tcp.dstport"]
    for col in numeric_cols:
        df[col] = pd.to_numeric(df[col], errors='coerce')
    df = df.dropna(subset=["frame.time_epoch", "tcp.dstport"])

    # Group by source IP — each group is a potential scanner
    for src_ip, group in df.groupby("ip.src"):
        unique_ports = sorted(group["tcp.dstport"].dropna().unique().astype(int).tolist())
        port_count = len(unique_ports)

        # Ignore noise: a legitimate host rarely contacts more than 15 distinct ports
        if port_count < 15:
            continue

        # Microsecond-level time window to distinguish sweep from standard connection behavior
        time_min = group["frame.time_epoch"].min()
        time_max = group["frame.time_epoch"].max()
        duration = time_max - time_min
        scan_rate = port_count / (duration if duration > 0 else 1e-6)

        # Determine primary target (most contacted destination IP)
        target_ip = group["ip.dst"].mode()[0] if not group["ip.dst"].empty else "Unknown"
        unique_targets = group["ip.dst"].nunique()

        dpi_events.append({
            "timestamp": pd.to_datetime(time_min, unit='s', utc=True).isoformat(),
            "src_ip": src_ip,
            "dest_port": unique_ports[0] if unique_ports else 0,
            "attack_type": "DPI: Port Scan",
            "source": "DPI_Pcap",
            "confidence": "High" if scan_rate > 10 else "Medium",
            "dpi_evidence": {
                "primary_target_ip": target_ip,
                "unique_targets_hit": unique_targets,
                "unique_ports_scanned": port_count,
                "port_list": unique_ports[:100],  # primary forensic artifact — array of targeted ports
                "port_range": [unique_ports[0], unique_ports[-1]],
                "duration_seconds": round(duration, 6),
                "scan_rate_ports_per_sec": round(scan_rate, 2)
            }
        })

    print(f"   > DPI Analysis Complete. Found {len(dpi_events)} scanning sources.")
    return dpi_events
