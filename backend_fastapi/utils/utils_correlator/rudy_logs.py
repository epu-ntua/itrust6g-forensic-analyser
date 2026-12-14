import re
import os


def analyze_rudy_logs(log_path):
    """
    Parses Frigate application logs to surface host-layer evidence of R.U.D.Y. attacks.
    Detects POST requests where the server logs indicate an abnormally slow or stalled
    body upload — e.g., request body timeout, slow client, or partial content warnings.
    """
    print(f"[*] Analyzing Host Logs: {log_path}")

    events = []
    correlation_buffer = {}

    # IP from HTTP access line (focus on POST)
    ip_pattern = re.compile(r'"POST .*?".*?"(\d+\.\d+\.\d+\.\d+)"\s*$')
    # Server-side indicators of slow/stalled POST body delivery
    slow_body_pattern = re.compile(
        r'(slow client|body timeout|request body timeout|partial (?:upload|body|content)|'
        r'client body timeout|413|content.?length|upload (?:stall|timeout|slow))',
        re.IGNORECASE
    )
    # Content-Length value from debug lines, if logged
    content_length_pattern = re.compile(r'[Cc]ontent.?[Ll]ength[:\s]+(\d+)')

    if not os.path.exists(log_path):
        print(f"   ! Error: Log file {log_path} not found.")
        return []

    with open(log_path, 'r', encoding='utf-8') as f:
        for line in f:
            try:
                if len(line) < 19: continue
                timestamp_sec = line[:19]

                if timestamp_sec not in correlation_buffer:
                    correlation_buffer[timestamp_sec] = {
                        'ip': None, 'slow_event': None, 'declared_length': None
                    }

                ip_match = ip_pattern.search(line)
                if ip_match:
                    correlation_buffer[timestamp_sec]['ip'] = ip_match.group(1)

                if slow_body_pattern.search(line):
                    correlation_buffer[timestamp_sec]['slow_event'] = line.strip()[-120:]
                    cl_match = content_length_pattern.search(line)
                    if cl_match:
                        correlation_buffer[timestamp_sec]['declared_length'] = int(cl_match.group(1))

            except Exception:
                continue

    for ts, data in correlation_buffer.items():
        if data['ip'] and data['slow_event']:
            events.append({
                "timestamp": f"{ts}.000Z",
                "src_ip": data['ip'],
                "attack_type": "Host: R.U.D.Y. Payload Exhaustion",
                "source": "Host_Logs",
                "confidence": "High",
                "evidence": {
                    "slow_upload_log": data['slow_event'],
                    "declared_content_length": data['declared_length'],
                    "log_type": "Slow POST Body Delivery"
                }
            })

    print(f"   > Log Analysis Complete. Found {len(events)} R.U.D.Y. connection events.")
    return events
