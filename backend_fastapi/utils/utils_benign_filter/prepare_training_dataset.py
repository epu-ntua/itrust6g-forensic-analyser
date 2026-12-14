import csv
import re
from pathlib import Path
from typing import List, Dict, Any

import numpy as np

# --------------------------
# Config
# --------------------------

INPUT_CSV = Path("../../../DataUnprocessed/attack_filter_data/alerts_dataset.csv")
OUTPUT_CSV = Path("../../../DataUnprocessed/attack_filter_data/training_dataset_balanced.csv")

RANDOM_SEED = 42


# --------------------------
# Regex helpers
# --------------------------

SCENARIO_RE = re.compile(r"\[SCENARIO=([^\]]+)\]")
SCENARIO_TAG_RE = re.compile(r"\[SCENARIO=[^\]]+\]\s*")
LOG_RE = re.compile(r"\[LOG=([^\]]+)\]")


def parse_row(raw: Dict[str, str]) -> Dict[str, Any]:
    """Parse one row from alerts_dataset.csv and extract scenario/log_type and cleaned text."""
    text_raw = (raw.get("text") or "").strip()
    if not text_raw:
        return None

    # Extract scenario from [SCENARIO=...]
    m_scen = SCENARIO_RE.search(text_raw)
    scenario = m_scen.group(1) if m_scen else "unknown"

    # Extract log type from [LOG=...]
    m_log = LOG_RE.search(text_raw)
    log_type = m_log.group(1) if m_log else "unknown"

    # Remove the [SCENARIO=...] tag from text to avoid label leakage
    text_clean = SCENARIO_TAG_RE.sub("", text_raw).strip()

    try:
        label = int(raw["label"])
    except Exception:
        return None

    return {
        "text": text_clean,
        "label": label,
        "scenario": scenario,
        "log_type": log_type,
    }


def load_all_rows(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for raw in reader:
            parsed = parse_row(raw)
            if parsed is not None:
                rows.append(parsed)
    return rows


def build_balanced_subset(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Build a 50-50 benign/attack subset, where the attack half is
    evenly composed from each attack scenario.

    Assumptions:
    - benign rows have label=0 (usually scenario='benign')
    - attack rows have label=1 and scenario in {bruteforce, netscan, sqli, rudy, slowris, slowread, ...}
    """
    labels = np.array([r["label"] for r in rows])
    scenarios = np.array([r["scenario"] for r in rows])

    benign_idx = np.where(labels == 0)[0]
    attack_idx = np.where(labels == 1)[0]

    print(f"Total rows: {len(rows)}")
    print(f"  Benign rows (label=0): {len(benign_idx)}")
    print(f"  Attack rows (label=1): {len(attack_idx)}")

    # Group attack indices by scenario
    attack_scenarios = sorted({scenarios[i] for i in attack_idx})
    print("Attack scenarios found:", attack_scenarios)

    scenario_to_idx: Dict[str, np.ndarray] = {}
    for scen in attack_scenarios:
        scen_idx = attack_idx[scenarios[attack_idx] == scen]
        scenario_to_idx[scen] = scen_idx
        print(f"  Scenario '{scen}': {len(scen_idx)} attack rows")

    if len(attack_scenarios) == 0:
        raise RuntimeError("No attack scenarios found (no label=1 rows).")

    # How many attack samples can we take per scenario?
    # 1) Limited by the smallest attack scenario
    min_attack_per_scenario = min(len(v) for v in scenario_to_idx.values())
    # 2) Limited by total benign rows (we want 50-50 overall)
    benign_count = len(benign_idx)
    max_attack_per_scenario_from_benign = benign_count // len(attack_scenarios)

    n_per_attack_scenario = min(min_attack_per_scenario, max_attack_per_scenario_from_benign)

    if n_per_attack_scenario <= 0:
        raise RuntimeError(
            f"Cannot build a balanced dataset: "
            f"benign={benign_count}, attack_scenarios={len(attack_scenarios)}"
        )

    print(f"\nSampling {n_per_attack_scenario} attack rows per scenario.")

    rng = np.random.default_rng(RANDOM_SEED)

    selected_attack_indices: List[int] = []
    for scen in attack_scenarios:
        candidates = scenario_to_idx[scen]
        chosen = rng.choice(candidates, size=n_per_attack_scenario, replace=False)
        selected_attack_indices.extend(chosen.tolist())

    total_attack = n_per_attack_scenario * len(attack_scenarios)

    print(f"Total attack rows selected: {total_attack}")

    # Now pick the same number of benign rows
    if benign_count < total_attack:
        raise RuntimeError(
            f"Not enough benign rows ({benign_count}) to match attack rows ({total_attack})."
        )

    chosen_benign = rng.choice(benign_idx, size=total_attack, replace=False)
    total_benign = len(chosen_benign)
    print(f"Total benign rows selected: {total_benign}")

    # Combine and shuffle
    all_selected = np.concatenate([chosen_benign, np.array(selected_attack_indices)])
    rng.shuffle(all_selected)

    balanced_rows = [rows[i] for i in all_selected]
    print(f"\nFinal balanced dataset size: {len(balanced_rows)}")
    print(f"  Benign: {sum(1 for r in balanced_rows if r['label'] == 0)}")
    print(f"  Attack: {sum(1 for r in balanced_rows if r['label'] == 1)}")

    return balanced_rows


def write_balanced_csv(rows: List[Dict[str, Any]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        fieldnames = ["text", "label", "scenario", "log_type"]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            writer.writerow(r)
    print(f"\nBalanced training dataset written to: {path}")


def main():
    if not INPUT_CSV.exists():
        raise FileNotFoundError(f"Input CSV not found: {INPUT_CSV}")

    print(f"Loading original dataset from: {INPUT_CSV}")
    rows = load_all_rows(INPUT_CSV)
    print(f"Loaded {len(rows)} rows.")

    balanced_rows = build_balanced_subset(rows)
    write_balanced_csv(balanced_rows, OUTPUT_CSV)


# if __name__ == "__main__":
#     main()
