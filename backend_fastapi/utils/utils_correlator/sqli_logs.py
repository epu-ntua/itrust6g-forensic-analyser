import re
import json
import os

def analyze_sqli_logs(log_path):
    """
    Parses Application Logs to correlate the Attacker's IP (Access Log)
    with the Malicious SQL Query (Debug Log) occurring at the same second.
    """
    print(f"[*] Analyzing Host Logs: {log_path}")

    events = []
    correlation_buffer = {}

    # Regex patterns
    ip_pattern = re.compile(r'"(POST|GET) .*?".*?"(\d+\.\d+\.\d+\.\d+)"\s*$')
    query_pattern = re.compile(r'peewee\s+DEBUG\s+:\s+(.*)')

    if not os.path.exists(log_path):
        print(f"   ! Error: Log file {log_path} not found.")
        return []

    with open(log_path, 'r', encoding='utf-8') as f:
        for line in f:
            try:
                if len(line) < 19: continue
                timestamp_sec = line[:19]

                if timestamp_sec not in correlation_buffer:
                    correlation_buffer[timestamp_sec] = {'ip': None, 'query': None}

                # Find IP
                ip_match = ip_pattern.search(line)
                if ip_match:
                    correlation_buffer[timestamp_sec]['ip'] = ip_match.group(2)

                # Find Query
                query_match = query_pattern.search(line)
                if query_match:
                    raw_query = query_match.group(1)
                    if "EXTRACTVALUE" in raw_query or "UNION" in raw_query or "OR" in raw_query:
                        correlation_buffer[timestamp_sec]['query'] = raw_query

            except Exception:
                continue

    # Generate Events
    for ts, data in correlation_buffer.items():
        if data['ip'] and data['query']:
            events.append({
                "timestamp": f"{ts}.000Z",
                "src_ip": data['ip'],
                "attack_type": "Host: SQL Injection Executed",
                "source": "Host_Logs",
                "confidence": "Certain",
                "evidence": {
                    "executed_query": data['query'][:150] + "...",
                    "log_type": "Database Execution"
                }
            })

    print(f"   > Log Analysis Complete. Found {len(events)} confirmed executions.")
    return events