import re
import os


def analyze_slowloris_logs(log_path):
    """
    Parses Frigate application logs to surface host-layer evidence of Slowloris attacks.
    Detects IPs whose connections stall — visible as timeout errors, keep-alive abuse,
    or incomplete request warnings in the application/server logs.
    """
    print(f"[*] Analyzing Host Logs: {log_path}")

    events = []
    correlation_buffer = {}

    # IP from HTTP access line
    ip_pattern = re.compile(r'"(POST|GET) .*?".*?"(\d+\.\d+\.\d+\.\d+)"\s*$')
    # Server-side indicators of hanging/incomplete connections
    timeout_pattern = re.compile(
        r'(timed? ?out|keep.?alive|incomplete (?:request|header)|connection (?:closed|reset|aborted)|'
        r'client disconnected|header timeout|request timeout)',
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
                    correlation_buffer[timestamp_sec] = {'ip': None, 'timeout_event': None}

                ip_match = ip_pattern.search(line)
                if ip_match:
                    correlation_buffer[timestamp_sec]['ip'] = ip_match.group(2)

                if timeout_pattern.search(line):
                    correlation_buffer[timestamp_sec]['timeout_event'] = line.strip()[-120:]

            except Exception:
                continue

    for ts, data in correlation_buffer.items():
        if data['ip'] and data['timeout_event']:
            events.append({
                "timestamp": f"{ts}.000Z",
                "src_ip": data['ip'],
                "attack_type": "Host: Slowloris Header Exhaustion",
                "source": "Host_Logs",
                "confidence": "High",
                "evidence": {
                    "timeout_log": data['timeout_event'],
                    "log_type": "Connection Timeout / Incomplete Header"
                }
            })

    print(f"   > Log Analysis Complete. Found {len(events)} Slowloris connection events.")
    return events
