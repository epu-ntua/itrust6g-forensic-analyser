import json
import csv
from pathlib import Path
from typing import List, Dict, Any


# --------------------------
# Config
# --------------------------

# Root folder where your per-scenario folders live
DATA_ROOT = Path("../../../DataUnprocessed/attack_filter_data")

# Scenario -> label
# You can rename keys to match your folder names exactly.
SCENARIO_LABELS = {
    "benign": 0,
    "brute_force": 1,
    "netscan": 1,
    "sqli": 1,
    "rudy": 1,
    "slowris": 1,
    "slowread": 1,
}

# Output CSV (same name as before so your train script can reuse it)
OUTPUT_CSV = DATA_ROOT / "alerts_dataset.csv"


# --------------------------
# Helpers: text builders
# --------------------------

def build_eve_text(event: Dict[str, Any], scenario: str) -> str:
    """Build a normalized text string from one eve.json event."""
    parts: List[str] = []
    parts.append(f"[SCENARIO={scenario}]")
    parts.append("[LOG=EVE]")

    event_type = event.get("event_type", "")
    proto = event.get("proto", "")

    src_ip = event.get("src_ip", "")
    src_port = event.get("src_port", "")
    dst_ip = event.get("dest_ip", "")
    dst_port = event.get("dest_port", "")

    parts.append(f"event_type={event_type}")
    if proto:
        parts.append(f"proto={proto}")
    if src_ip:
        parts.append(f"src={src_ip}")
    if src_port != "":
        parts.append(f"sport={src_port}")
    if dst_ip:
        parts.append(f"dst={dst_ip}")
    if dst_port != "":
        parts.append(f"dport={dst_port}")

    # Alert info if present
    alert = event.get("alert")
    if isinstance(alert, dict):
        sig = alert.get("signature", "")
        cat = alert.get("category", "")
        sev = alert.get("severity", "")
        if sig:
            parts.append(f"signature='{sig}'")
        if cat:
            parts.append(f"category='{cat}'")
        if sev != "":
            parts.append(f"severity={sev}")

    # DNS info if present
    dns = event.get("dns")
    if isinstance(dns, dict):
        q_list = dns.get("queries") or []
        for q in q_list:
            rrname = q.get("rrname")
            rrtype = q.get("rrtype")
            if rrname:
                parts.append(f"dns_rrname={rrname}")
            if rrtype:
                parts.append(f"dns_rrtype={rrtype}")

    # Flow info if present
    flow = event.get("flow")
    if isinstance(flow, dict):
        pkts_ts = flow.get("pkts_toserver")
        pkts_tc = flow.get("pkts_toclient")
        bytes_ts = flow.get("bytes_toserver")
        bytes_tc = flow.get("bytes_toclient")
        if pkts_ts is not None:
            parts.append(f"pkts_toserver={pkts_ts}")
        if pkts_tc is not None:
            parts.append(f"pkts_toclient={pkts_tc}")
        if bytes_ts is not None:
            parts.append(f"bytes_toserver={bytes_ts}")
        if bytes_tc is not None:
            parts.append(f"bytes_toclient={bytes_tc}")

    return " ".join(str(p) for p in parts)


def build_fast_text(line: str, scenario: str) -> str:
    """Normalized text for one fast.log line."""
    line = line.strip()
    if not line:
        return ""
    return f"[SCENARIO={scenario}] [LOG=FAST] {line}"


def build_argus_text(row: Dict[str, str], scenario: str) -> str:
    """
    Build a compact text string from one Argus CSV row.
    We focus on the most informative columns.
    """
    # Column names taken from your capture-benign and capture-bruteforce-argus CSVs
    field_map = [
        ("proto", "Proto"),
        ("src", "SrcAddr"),
        ("sport", "Sport"),
        ("dir", "Dir"),
        ("dst", "DstAddr"),
        ("dport", "Dport"),
        ("totpkts", "TotPkts"),
        ("totbytes", "TotBytes"),
        ("state", "State"),
        ("dur", "Dur"),
        ("srcbytes", "SrcBytes"),
        ("dstbytes", "DstBytes"),
        ("rate", "Rate"),
        ("srcrate", "SrcRate"),
        ("dstrate", "DstRate"),
    ]

    parts: List[str] = [f"[SCENARIO={scenario}]", "[LOG=ARGUS]"]
    for name, col in field_map:
        if col in row and row[col] not in (None, "", "NaN"):
            parts.append(f"{name}={row[col]}")

    return " ".join(parts)


# --------------------------
# Parsers for each log type
# --------------------------

def parse_eve_file(path: Path, scenario: str, label: int, rows: List[Dict[str, Any]]) -> None:
    if not path.exists():
        return
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            text = build_eve_text(event, scenario)
            if text:
                rows.append({"text": text, "label": label})


def parse_fast_file(path: Path, scenario: str, label: int, rows: List[Dict[str, Any]]) -> None:
    if not path.exists():
        return
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            text = build_fast_text(line, scenario)
            if text:
                rows.append({"text": text, "label": label})


def parse_argus_csv(path: Path, scenario: str, label: int, rows: List[Dict[str, Any]]) -> None:
    if not path.exists():
        return
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            text = build_argus_text(row, scenario)
            if text:
                rows.append({"text": text, "label": label})


# --------------------------
# Main dataset builder
# --------------------------

def build_dataset():
    rows: List[Dict[str, Any]] = []

    for scenario, label in SCENARIO_LABELS.items():
        scenario_dir = DATA_ROOT / scenario
        if not scenario_dir.exists():
            print(f"[WARN] Scenario folder not found: {scenario_dir}")
            continue

        print(f"[INFO] Processing scenario '{scenario}' (label={label}) in {scenario_dir}")

        # eve.json (Suricata JSON logs)
        eve_path = scenario_dir / "eve.json"
        if eve_path.exists():
            print(f"  - Parsing eve.json: {eve_path}")
            parse_eve_file(eve_path, scenario, label, rows)
        else:
            print(f"  - No eve.json in {scenario_dir}")

        # fast.log (Suricata fast log)
        fast_path = scenario_dir / "fast.log"
        if fast_path.exists():
            print(f"  - Parsing fast.log: {fast_path}")
            parse_fast_file(fast_path, scenario, label, rows)
        else:
            print(f"  - No fast.log in {scenario_dir}")

        # Argus CSV: try typical file names
        # e.g. capture-benign.csv, capture-bruteforce-argus.csv, etc.
        # We simply take ANY *.csv in the folder.
        csv_files = list(scenario_dir.glob("*.csv"))
        if csv_files:
            for csv_path in csv_files:
                print(f"  - Parsing Argus CSV: {csv_path}")
                parse_argus_csv(csv_path, scenario, label, rows)
        else:
            print(f"  - No CSV files in {scenario_dir}")

    print(f"[INFO] Total examples collected: {len(rows)}")

    OUTPUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT_CSV.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["text", "label"])
        writer.writeheader()
        for row in rows:
            writer.writerow(row)

    print(f"[INFO] Wrote dataset to {OUTPUT_CSV}")


if __name__ == "__main__":
    build_dataset()
