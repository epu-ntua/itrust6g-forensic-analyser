import re
import os


def analyze_slowread_logs(log_path):
    """
    Parses Frigate application logs to surface host-layer evidence of Slow Read attacks.
    Detects GET requests where the server logs indicate an abnormally long response delivery
    — e.g., send timeout, write timeout, or client stalling the TCP receive window.
    """
    print(f"[*] Analyzing Host Logs: {log_path}")

    events = []
    correlation_buffer = {}

    # IP from HTTP access line (focus on GET)
    ip_pattern = re.compile(r'"GET .*?".*?"(\d+\.\d+\.\d+\.\d+)"\s*$')
    # Server-side indicators of stalled response delivery
    stall_pattern = re.compile(
        r'(send timeout|write timeout|response timeout|client stall|'
        r'connection (?:stall|reset|aborted)|broken pipe|send buffer|'
        r'slow read|window size)',
        re.IGNORECASE
    )

    if not os.path.exists(log_path):
        print(f"   ! Error: Log file {log_path} not found.")
        return []

    with open(log_path, 'r', encoding='utf-8') as f:
        for line in f:
            try:
                if len(line) < 19: continue
                timestamp_sec = line[:19]

                if timestamp_sec not in correlation_buffer:
                    correlation_buffer[timestamp_sec] = {'ip': None, 'stall_event': None}

                ip_match = ip_pattern.search(line)
                if ip_match:
                    correlation_buffer[timestamp_sec]['ip'] = ip_match.group(1)

                if stall_pattern.search(line):
                    correlation_buffer[timestamp_sec]['stall_event'] = line.strip()[-120:]

            except Exception:
                continue

    for ts, data in correlation_buffer.items():
        if data['ip'] and data['stall_event']:
            events.append({
                "timestamp": f"{ts}.000Z",
                "src_ip": data['ip'],
                "attack_type": "Host: Slow Read Window Exhaustion",
                "source": "Host_Logs",
                "confidence": "High",
                "evidence": {
                    "stall_log": data['stall_event'],
                    "log_type": "Response Delivery Stall"
                }
            })

    print(f"   > Log Analysis Complete. Found {len(events)} Slow Read connection events.")
    return events
