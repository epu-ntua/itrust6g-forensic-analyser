import re
import os
from collections import defaultdict


def analyze_port_scan_logs(log_path):
    """
    Parses Frigate application logs to surface host-layer evidence of port scanning.
    Detects IPs that probe many distinct endpoints in rapid succession, generating
    high volumes of 404/400/403 responses (service probing behavior).
    """
    print(f"[*] Analyzing Host Logs: {log_path}")

    events = []

    # IP from HTTP access line: "METHOD /path ..." "ip"
    access_pattern = re.compile(
        r'"(GET|POST|HEAD|OPTIONS) ([^\s"]+).*?".*?"(\d+\.\d+\.\d+\.\d+)"\s*$'
    )
    # HTTP status code on access lines
    status_pattern = re.compile(r'" (\d{3}) ')

    if not os.path.exists(log_path):
        print(f"   ! Error: Log file {log_path} not found.")
        return []

    # Accumulate per-IP: {ip: {timestamp_sec: [endpoints]}}
    ip_activity = defaultdict(lambda: defaultdict(set))
    ip_status_counts = defaultdict(lambda: defaultdict(int))

    with open(log_path, 'r', encoding='utf-8') as f:
        for line in f:
            try:
                if len(line) < 19: continue
                timestamp_sec = line[:19]

                access_match = access_pattern.search(line)
                if not access_match: continue

                endpoint = access_match.group(2)
                src_ip = access_match.group(3)

                ip_activity[src_ip][timestamp_sec].add(endpoint)

                status_match = status_pattern.search(line)
                if status_match:
                    code = int(status_match.group(1))
                    if code in (400, 403, 404, 405):
                        ip_status_counts[src_ip][code] += 1

            except Exception:
                continue

    # Emit events for IPs that probed many unique endpoints
    MIN_UNIQUE_ENDPOINTS = 10

    for src_ip, time_buckets in ip_activity.items():
        all_endpoints = set()
        for endpoints in time_buckets.values():
            all_endpoints.update(endpoints)

        if len(all_endpoints) < MIN_UNIQUE_ENDPOINTS:
            continue

        first_ts = sorted(time_buckets.keys())[0]
        error_counts = dict(ip_status_counts[src_ip])

        events.append({
            "timestamp": f"{first_ts}.000Z",
            "src_ip": src_ip,
            "attack_type": "Host: Port/Endpoint Scan Detected",
            "source": "Host_Logs",
            "confidence": "High",
            "evidence": {
                "unique_endpoints_probed": len(all_endpoints),
                "endpoint_sample": sorted(all_endpoints)[:10],
                "error_response_counts": error_counts,
                "log_type": "HTTP Access Log"
            }
        })

    print(f"   > Log Analysis Complete. Found {len(events)} scanning sources.")
    return events
