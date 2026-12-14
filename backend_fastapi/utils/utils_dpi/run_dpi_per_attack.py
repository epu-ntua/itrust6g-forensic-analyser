"""
Run a single DPI attack analyzer across every pcap of a case.

Given an attack type and a case, this reads the case's pcap files from
case_info.json (INPUTS below), runs the matching analyzer from utils_dpi/attacks
over each, and writes one findings file per source pcap (the original file name
with the attack type appended) to
    {case_folder}/output/dpi/{pcap_stem}_{attack_type}.json

Next to each findings file it also writes a JSONL copy (one event per line)
in a folder of the same name, which is what the correlator consumes:
    {case_folder}/output/dpi/{pcap_stem}_{attack_type}/dpi_events.json
Both are recorded under "dpi_output" (keyed by the JSON file, with "jsonl_path").
"""

import json
import os

from utils.utils_dpi.attacks.sqli import analyze_sqli_pcap
from utils.utils_dpi.attacks.bruteforce import analyze_bruteforce_pcap
from utils.utils_dpi.attacks.port_scan import analyze_port_scan_pcap
from utils.utils_dpi.attacks.slowloris import analyze_slowloris_pcap
from utils.utils_dpi.attacks.slowread import analyze_slowread_pcap
from utils.utils_dpi.attacks.rudy import analyze_rudy_pcap
from utils.utils_general.case_management import (
    case_rel_path, get_case_dir, read_case_info, record_case_output, resolve_inputs,
)

# =============================================================================
# STAGE INPUTS: read from case_info.json via resolve_inputs()
# =============================================================================
INPUTS = (
    ("downloaded_data", "pcap"),   # packet captures; kept if the extension is in _PCAP_EXTENSIONS
)

# Map the selected attack type to its analyzer function.
ANALYZERS = {
    "sqli": analyze_sqli_pcap,
    "bruteforce": analyze_bruteforce_pcap,
    "port_scan": analyze_port_scan_pcap,
    "slowloris": analyze_slowloris_pcap,
    "slowread": analyze_slowread_pcap,
    "rudy": analyze_rudy_pcap,
}

# Extensions treated as pcap captures.
_PCAP_EXTENSIONS = (".pcap", ".pcapng", ".cap")


def run_dpi_per_attack(attack_type, origin="test", selection="latest", timestamp=None):
    """
    Run the selected DPI analyzer over all pcap files in a case folder.

    Parameters
    ----------
    attack_type  Key into ANALYZERS (e.g. "sqli", "bruteforce", "rudy").
    origin       Case origin ("trust", "cti", "test"); selects which case
                 family to resolve. Passed through to ``get_case_dir``.
    selection    "latest" (default) uses the most recent case for the origin;
                 "specific" resolves the case named by ``timestamp``.
    timestamp    Required when ``selection == "specific"``; the %Y%m%d_%H%M%S_<id>
                 stamp identifying the exact case.

    Returns
    -------
    dict with the attack type, the pcaps processed, the total number of
    events found, and the path to the saved report.
    """
    analyzer = ANALYZERS.get(attack_type)
    if analyzer is None:
        raise ValueError(
            f"Unknown attack_type '{attack_type}'. "
            f"Valid options: {sorted(ANALYZERS)}"
        )

    case_dir = get_case_dir(origin, selection, timestamp)
    case_name = os.path.basename(case_dir)
    case_data = read_case_info(case_name)

    pcap_files = [str(p) for p in resolve_inputs(case_dir, case_data, INPUTS)
                  if p.suffix.lower() in _PCAP_EXTENSIONS]

    if not pcap_files:
        print(f"[!] No pcap files in the case inputs {INPUTS}")

    # Output folder: {case_folder}/output/dpi
    output_dir = os.path.join(case_dir, "output", "dpi")
    os.makedirs(output_dir, exist_ok=True)

    total_events = 0
    processed = []
    output_paths = []
    jsonl_paths = []
    for pcap_file in pcap_files:
        print(f"[*] Running '{attack_type}' analyzer on {pcap_file}")
        try:
            events = analyzer(pcap_file) or []
        except Exception as e:
            print(f"[!] Analyzer failed on {pcap_file}: {e}")
            continue
        # Tag each event with its source capture for traceability.
        for event in events:
            event.setdefault("source_pcap", os.path.basename(pcap_file))

        # One output per source pcap: the original file name with the attack
        # type appended, e.g. capture-bruteforce_bruteforce.json.
        stem = os.path.splitext(os.path.basename(pcap_file))[0]
        output_path = os.path.join(output_dir, f"{stem}_{attack_type}.json")
        with open(output_path, "w") as f:
            json.dump(events, f, indent=4)

        # JSONL copy for the correlator, which reads {dpi_dir}/dpi_events.json
        # line by line. One folder per output so each feeds its own correlation.
        jsonl_dir = os.path.join(output_dir, f"{stem}_{attack_type}")
        os.makedirs(jsonl_dir, exist_ok=True)
        jsonl_path = os.path.join(jsonl_dir, "dpi_events.json")
        with open(jsonl_path, "w") as f:
            for event in events:
                f.write(json.dumps(event) + "\n")

        total_events += len(events)
        processed.append(os.path.basename(pcap_file))
        output_paths.append(output_path)
        jsonl_paths.append(jsonl_path)

        # Record each output in the case JSON, keyed by its case-relative path.
        record_case_output(
            case_name=case_name,
            section="dpi_output",
            key=case_rel_path(case_dir, output_path),
            entry={
                "inputs": [case_rel_path(case_dir, pcap_file)],
                "jsonl_path": case_rel_path(case_dir, jsonl_path),
                "attack_type": attack_type,
                "total_events": len(events),
            },
        )

    print(
        f"[✔] '{attack_type}' analysis complete: {total_events} event(s) "
        f"from {len(processed)} pcap(s). Reports saved to {output_dir}"
    )

    return {
        "attack_type": attack_type,
        "case_name": case_name,
        "pcaps_processed": processed,
        "total_events": total_events,
        "output_paths": output_paths,
        "jsonl_paths": jsonl_paths,
    }
