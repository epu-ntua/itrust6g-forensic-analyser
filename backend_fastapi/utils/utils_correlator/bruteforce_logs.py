import re
import os


def analyze_bruteforce_logs(log_path):
    """
    Parses Frigate application logs to correlate the Attacker's IP (Access Log)
    with failed authentication attempts (Debug/Error Log) at the same second.
    Captures the credential (username) submitted during each attempt.
    """
    print(f"[*] Analyzing Host Logs: {log_path}")

    events = []
    correlation_buffer = {}

    # IP from HTTP access line: "POST /login ..." "ip"
    ip_pattern = re.compile(r'"(POST|GET) .*?".*?"(\d+\.\d+\.\d+\.\d+)"\s*$')
    # Auth failure indicators in application/debug logs
    failure_pattern = re.compile(
        r'(Invalid password|Authentication failed|Login failed|Unauthorized|401|incorrect password)',
        re.IGNORECASE
    )
    # Username extraction from debug lines
    username_pattern = re.compile(r'(?:user(?:name)?)[=:\s]+["\']?(\w[\w@.\-]+)', re.IGNORECASE)

    if not os.path.exists(log_path):
        print(f"   ! Error: Log file {log_path} not found.")
        return []

    with open(log_path, 'r', encoding='utf-8') as f:
        for line in f:
            try:
                if len(line) < 19: continue
                timestamp_sec = line[:19]

                if timestamp_sec not in correlation_buffer:
                    correlation_buffer[timestamp_sec] = {'ip': None, 'failure': None, 'username': None}

                ip_match = ip_pattern.search(line)
                if ip_match:
                    correlation_buffer[timestamp_sec]['ip'] = ip_match.group(2)

                if failure_pattern.search(line):
                    u_match = username_pattern.search(line)
                    correlation_buffer[timestamp_sec]['username'] = u_match.group(1) if u_match else "unknown"
                    correlation_buffer[timestamp_sec]['failure'] = line.strip()[-120:]

            except Exception:
                continue

    for ts, data in correlation_buffer.items():
        if data['ip'] and data['failure']:
            events.append({
                "timestamp": f"{ts}.000Z",
                "src_ip": data['ip'],
                "attack_type": "Host: Brute Force Authentication Attempt",
                "source": "Host_Logs",
                "confidence": "Certain",
                "evidence": {
                    "username_attempted": data['username'],
                    "failure_log": data['failure'],
                    "log_type": "Authentication Failure"
                }
            })

    print(f"   > Log Analysis Complete. Found {len(events)} confirmed auth failures.")
    return events
