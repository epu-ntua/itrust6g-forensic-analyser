"""
Run SCOIndicatorClassifier against DataOutputTesting/example_ict_1.json.

Usage (from project root):
    python backend_fastapi/utils/utils_cysecbert/run_example.py
"""

import json
import sys
from pathlib import Path

# Allow running from the project root without installing the package
PROJECT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PROJECT_ROOT / "backend_fastapi"))

from utils.utils_cysecbert.sco_indicator_classifier import (
    SCOIndicatorClassifier,
    sco_to_text,
)

# STIX 2.1 SCO types — everything else is an SDO or SRO
SCO_TYPES = {
    "artifact", "autonomous-system", "directory", "domain-name",
    "email-addr", "email-message", "file", "ipv4-addr", "ipv6-addr",
    "mac-addr", "mutex", "network-traffic", "process", "software",
    "url", "user-account", "windows-registry-key", "x509-certificate",
}

BUNDLE_PATH = PROJECT_ROOT / "DataOutputTesting" / "example_ict_1.json"


def load_scos(bundle_path: Path) -> list[dict]:
    """Extract top-level SCO objects from a STIX bundle file."""
    with open(bundle_path, "r", encoding="utf-8") as f:
        bundle = json.load(f)
    return [obj for obj in bundle.get("objects", []) if obj.get("type") in SCO_TYPES]


def main() -> None:
    print(f"Loading bundle: {BUNDLE_PATH}\n")
    scos = load_scos(BUNDLE_PATH)

    if not scos:
        print("No SCO objects found in bundle.")
        return

    print(f"Found {len(scos)} SCO(s):\n")
    for sco in scos:
        print(f"  [{sco['type']}]  id={sco['id']}")
        print(f"  Text: \"{sco_to_text(sco)}\"\n")

    print("Loading CySecBERT model (first run downloads ~440 MB) ...\n")
    classifier = SCOIndicatorClassifier(confidence_threshold=0.72)

    print("Classifying SCOs (batched — single forward pass) ...\n")
    results = classifier.classify_scos_with_scores_batch(scos)

    sep = "-" * 70
    for sco_id, result in results.items():
        print(sep)
        print(f"SCO  : {sco_id}")
        print(f"Text : {result['text']}")
        print(f"Label: {result['indicator_type'] or '(none — below threshold)'}")
        print("Scores:")
        sorted_scores = sorted(result["scores"].items(), key=lambda x: x[1], reverse=True)
        for label, score in sorted_scores:
            bar = "#" * int(score * 40)
            print(f"  {label:<22}  {score:.4f}  {bar}")
    print(sep)

#
# if __name__ == "__main__":
#     main()
