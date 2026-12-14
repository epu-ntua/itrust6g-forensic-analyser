import pandas as pd
import binascii
import re
import base64

from utils.utils_dpi.utils import extract_pcap_data


def analyze_bruteforce_pcap(pcap_file):
    print(f"[*] Analyzing Brute Force Authentication in PCAP: {pcap_file}")
    fields = ["frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport", "tcp.payload"]
    df = extract_pcap_data(pcap_file, "tcp", fields)
    if df.empty: return []

    dpi_events = []

    # Regex to detect POST requests to common auth endpoints
    post_auth_regex = re.compile(
        r"POST\s+(/login|/api/login|/api/auth|/auth|/signin|/wp-login\.php)[^\r\n]*",
        re.IGNORECASE
    )
    # Form-encoded credential extraction
    form_user_regex = re.compile(r"username=([^&\r\n\s]+)", re.IGNORECASE)
    form_pass_regex = re.compile(r"password=([^&\r\n\s]+)", re.IGNORECASE)
    # JSON credential extraction
    json_user_regex = re.compile(r'"username"\s*:\s*"([^"]+)"', re.IGNORECASE)
    json_pass_regex = re.compile(r'"password"\s*:\s*"([^"]+)"', re.IGNORECASE)
    # Basic Auth header
    basic_auth_regex = re.compile(r"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", re.IGNORECASE)

    # --- NOVELTY: PROXY UNMASKING REGEX ---
    xff_regex = re.compile(r"X-Forwarded-For:\s*([0-9\.]+)", re.IGNORECASE)
    xreal_regex = re.compile(r"X-Real-IP:\s*([0-9\.]+)", re.IGNORECASE)

    # Per-IP credential accumulation: {ip: [{"timestamp", "username", "password", "dest_port"}, ...]}
    ip_attempts = {}

    for index, row in df.iterrows():
        payload_hex = row.get("tcp.payload")
        if pd.isna(payload_hex) or payload_hex == '': continue

        try:
            clean_hex = str(payload_hex).replace(':', '')
            payload_bytes = binascii.unhexlify(clean_hex)
            payload_str = payload_bytes.decode('utf-8', errors='ignore')

            # Must be a POST to a recognized auth endpoint
            if not post_auth_regex.search(payload_str):
                continue

            actual_ip = row["ip.src"]
            # Check L7 for true client identity behind a proxy
            xff_match = xff_regex.search(payload_str)
            if xff_match:
                actual_ip = xff_match.group(1)
            else:
                xreal_match = xreal_regex.search(payload_str)
                if xreal_match:
                    actual_ip = xreal_match.group(1)

            timestamp = pd.to_datetime(float(row["frame.time_epoch"]), unit='s', utc=True).isoformat()
            username = None
            password = None

            # Try form-encoded body
            u_match = form_user_regex.search(payload_str)
            p_match = form_pass_regex.search(payload_str)
            if u_match: username = u_match.group(1)
            if p_match: password = p_match.group(1)

            # Try JSON body
            if not username:
                u_match = json_user_regex.search(payload_str)
                if u_match: username = u_match.group(1)
            if not password:
                p_match = json_pass_regex.search(payload_str)
                if p_match: password = p_match.group(1)

            # Try Authorization: Basic header — base64-decode to recover credentials
            basic_match = basic_auth_regex.search(payload_str)
            if basic_match:
                try:
                    decoded = base64.b64decode(basic_match.group(1)).decode('utf-8', errors='ignore')
                    if ':' in decoded:
                        username, password = decoded.split(':', 1)
                except Exception:
                    pass

            if actual_ip not in ip_attempts:
                ip_attempts[actual_ip] = []
            ip_attempts[actual_ip].append({
                "timestamp": timestamp,
                "username": username,
                "password": password,
                "dest_port": int(row["tcp.dstport"]) if pd.notna(row["tcp.dstport"]) else 0
            })

        except Exception:
            continue

    # Emit one aggregated event per attacker IP that exceeded the attempt threshold
    MIN_ATTEMPTS = 3
    for attacker_ip, attempts in ip_attempts.items():
        if len(attempts) < MIN_ATTEMPTS:
            continue

        dest_port = attempts[0]["dest_port"]

        # Build deduplicated credential list — the primary forensic artifact
        seen = set()
        unique_creds = []
        for a in attempts:
            key = (a["username"], a["password"])
            if key not in seen:
                seen.add(key)
                unique_creds.append({"username": a["username"], "password": a["password"]})

        dpi_events.append({
            "timestamp": attempts[0]["timestamp"],
            "src_ip": attacker_ip,  # UNMASKED IP sent to Correlator
            "dest_port": dest_port,
            "attack_type": "DPI: Brute Force Authentication",
            "source": "DPI_Pcap",
            "confidence": "High",
            "dpi_evidence": {
                "total_attempts": len(attempts),
                "unique_credentials_tried": len(unique_creds),
                "credential_list": unique_creds[:20],  # capped for report size
                "first_seen": attempts[0]["timestamp"],
                "last_seen": attempts[-1]["timestamp"]
            }
        })

    print(f"   > DPI Analysis Complete. Found {len(dpi_events)} brute force sources.")
    return dpi_events
