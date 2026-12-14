import sys
import os
import json
import argparse

# --- 1. SETUP ENVIRONMENT ---
current_dir = os.path.dirname(os.path.abspath(__file__))

paths_to_add = [
    current_dir,
    os.path.join(current_dir, 'utils_dpi'),
    os.path.join(current_dir, 'utils_dpi/attacks'),
    os.path.join(current_dir, 'utils_correlator')
]
for p in paths_to_add:
    if p not in sys.path:
        sys.path.insert(0, p)

# --- 2. IMPORTS ---
try:
    from attacks import (
        analyze_sqli_pcap,
        analyze_bruteforce_pcap,
        analyze_port_scan_pcap,
        analyze_slowloris_pcap,
        analyze_slowread_pcap,
        analyze_rudy_pcap,
    )
    from sqli_logs       import analyze_sqli_logs
    from bruteforce_logs import analyze_bruteforce_logs
    from port_scan_logs  import analyze_port_scan_logs
    from slowloris_logs  import analyze_slowloris_logs
    from rudy_logs       import analyze_rudy_logs
    from slowread_logs   import analyze_slowread_logs
    import forensic_engine
except ImportError as e:
    print(f"[CRITICAL] Import failed: {e}")
    sys.exit(1)

# --- 3. ATTACK CONFIGURATION ---
ATTACK_CONFIG = {
    "sqli":       {"dpi_func": analyze_sqli_pcap,       "host_func": analyze_sqli_logs},
    "bruteforce": {"dpi_func": analyze_bruteforce_pcap,  "host_func": analyze_bruteforce_logs},
    "port_scan":  {"dpi_func": analyze_port_scan_pcap,   "host_func": analyze_port_scan_logs},
    "slowloris":  {"dpi_func": analyze_slowloris_pcap,   "host_func": analyze_slowloris_logs},
    "rudy":       {"dpi_func": analyze_rudy_pcap,        "host_func": analyze_rudy_logs},
    "slowread":   {"dpi_func": analyze_slowread_pcap,    "host_func": analyze_slowread_logs},
}

# --- 4. CONFIGURATION ---
project_root = os.path.dirname(os.path.dirname(current_dir))
data_dir     = os.path.join(project_root, "stef_data")
output_dir   = os.path.join(project_root, "DataStatic")

dpi_output   = os.path.join(output_dir, "dpi_events.json")
host_output  = os.path.join(data_dir,   "host_events.json")
final_output = os.path.join(output_dir, "correlator_output.json")


# --- 5. EXECUTION ---
def main(attack_type="sqli", use_elastic=False):
    if attack_type not in ATTACK_CONFIG:
        print(f"[!] Unknown attack type: '{attack_type}'. "
              f"Choose from: {list(ATTACK_CONFIG.keys())}")
        sys.exit(1)

    cfg = ATTACK_CONFIG[attack_type]

    # Derive input file paths
    pcap_file = os.path.join(data_dir, f"capture-{attack_type}.pcap")
    log_file  = os.path.join(data_dir, f"capture-pod-frigate-log-{attack_type}.log")
    eve_file  = os.path.join(data_dir, f"{attack_type}_eve.json")

    # --- NEW: Optionally connect to Elasticsearch ---
    elastic_client = None
    if use_elastic:
        try:
            from elastic_client import ElasticClient
            elastic_client = ElasticClient()
            alert_count = elastic_client.count_suricata_alerts()
            print(f"[Elastic] Connected. Index '{ElasticClient.INDEX_SURICATA}' has {alert_count} alerts.")
        except Exception as e:
            print(f"[!] Elasticsearch connection failed: {e}")
            print(f"[!] Falling back to file-based mode.")
            elastic_client = None

    print(f"\n[*] Starting Forensic Pipeline — Attack: {attack_type.upper()}")
    print(f"[*] Mode: {'ELASTICSEARCH' if elastic_client else 'FILE-BASED'}")
    print(f"[*] Input Dir : {data_dir}")
    print(f"[*] Output Dir: {output_dir}")

    if not os.path.exists(data_dir):
        print(f"[!] Error: Data directory not found: {data_dir}")
        sys.exit(1)

    # 1. DPI Analysis (always from PCAP file — this doesn't change)
    print(f"\n>>> Step 1: DPI Analysis (PCAP: {os.path.basename(pcap_file)})")
    if os.path.exists(pcap_file):
        dpi_events = cfg["dpi_func"](pcap_file)
        with open(dpi_output, 'w') as f:
            for event in dpi_events:
                f.write(json.dumps(event) + "\n")
        print(f"    > Written {len(dpi_events)} DPI events → {os.path.basename(dpi_output)}")
    else:
        open(dpi_output, 'w').close()
        print(f"[!] PCAP not found ({os.path.basename(pcap_file)}) — DPI layer skipped.")

    # 2. Host Analysis (always from log file — this doesn't change)
    print(f"\n>>> Step 2: Host Analysis (Log: {os.path.basename(log_file)})")
    if os.path.exists(log_file):
        host_events = cfg["host_func"](log_file)
        with open(host_output, 'w') as f:
            for event in host_events:
                f.write(json.dumps(event) + "\n")
        print(f"    > Written {len(host_events)} host events → {os.path.basename(host_output)}")
    else:
        open(host_output, 'w').close()
        print(f"[!] Log file not found ({os.path.basename(log_file)}) — Host layer skipped.")

    # 3. Correlation → STIX
    print("\n>>> Step 3: Correlation")

    # When using Elastic, we don't need eve_filename (Suricata data comes from Elastic)
    # When using files, we still pass it
    eve_filename = None
    if not elastic_client:
        eve_filename = os.path.basename(eve_file) if os.path.exists(eve_file) else None
        if not eve_filename:
            print(f"[!] Eve file not found ({os.path.basename(eve_file)}) — Suricata layer skipped.")

    engine = forensic_engine.ForensicSTIXGenerator(
        data_dir=data_dir,
        dpi_dir=output_dir,
        eve_filename=eve_filename or "",
        elastic_client=elastic_client        # NEW: pass the client (or None)
    )
    engine.load_data()
    engine.aggregate_evidence()
    stix = engine.generate_stix()

    # Always write to file too (as backup / for Grafana)
    with open(final_output, 'w') as f:
        json.dump(stix, f, indent=2)

    print(f"\n[SUCCESS] Final Forensic Output: {final_output}")
    if elastic_client:
        print(f"[SUCCESS] STIX bundle also pushed to Elasticsearch index '{ElasticClient.INDEX_STIX_OUTPUT}'")


if __name__ == "__main__":
    # Usage:
    #   python simple_runner.py sqli                  ← file-based (original behavior)
    #   python simple_runner.py sqli --elastic        ← reads Suricata from Elastic, writes STIX to Elastic
    parser = argparse.ArgumentParser(description="Forensic Pipeline Runner")
    parser.add_argument("attack", nargs="?", default="sqli",
                        choices=list(ATTACK_CONFIG.keys()),
                        help="Attack type to analyze")
    parser.add_argument("--elastic", action="store_true",
                        help="Use Elasticsearch for Suricata data and STIX output")
    args = parser.parse_args()

    main(attack_type=args.attack, use_elastic=args.elastic)