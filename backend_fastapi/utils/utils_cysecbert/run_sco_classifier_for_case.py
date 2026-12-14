"""
Run the CySecBERT SCO indicator classifier over every viable file in a case.

Given a case, this reads its STIX files from case_info.json (INPUTS below), keeps
those that contain STIX Cyber Observable objects (SCOs) — the "appropriate input"
for the classifier — classifies the SCOs in each, converts the result to a STIX
2.1 Indicator + Relationship bundle, and writes one bundle per source file to
    {case_folder}/output/sco/{stem}_sco_indicators.json

Each output is recorded in the case JSON under "sco_classifier_output" (mirroring
how the DPI and benign-filter runners track their outputs). The heavy CySecBERT
model is loaded once, and only when at least one file actually yields SCOs.
"""

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from utils.utils_communication.stix_run_ids import stamp_x_run_ids
from utils.utils_cysecbert.sco_indicator_classifier import SCOIndicatorClassifier
from utils.utils_cysecbert.stix_converter import classifications_to_stix_bundle
from utils.utils_general.case_management import (
    case_rel_path,
    get_case_dir,
    read_case_info,
    record_case_output,
    resolve_inputs,
)

log = logging.getLogger(__name__)

# =============================================================================
# STAGE INPUTS: read from case_info.json via resolve_inputs()
# =============================================================================
INPUTS = (
    ("downloaded_data", "stix"),   # STIX bundles (test data, RabbitMQ doa_fa message); kept if they hold SCOs
)

# STIX 2.1 Cyber Observable types the classifier / STIX converter understand.
# A JSON file is "appropriate input" only if it contains objects of these types.
SCO_TYPES = {
    "ipv4-addr", "ipv6-addr", "mac-addr", "domain-name", "url", "email-addr",
    "email-message", "autonomous-system", "network-traffic", "file", "directory",
    "process", "user-account", "windows-registry-key", "software", "mutex",
    "x509-certificate", "artifact",
}


def _extract_scos(path: Path) -> List[Dict[str, Any]]:
    """
    Load a JSON file and return any STIX SCO dicts it contains.

    Handles both a STIX bundle ({"objects": [...]}) and a bare list of STIX
    objects. Objects are kept only if their "type" is a known SCO type and they
    carry an "id" (required to key classification results). Returns [] for files
    that are not JSON, not STIX-shaped, or contain no SCOs.
    """
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError):
        return []

    if isinstance(data, dict) and isinstance(data.get("objects"), list):
        objects = data["objects"]
    elif isinstance(data, list):
        objects = data
    else:
        return []

    scos = [
        obj for obj in objects
        if isinstance(obj, dict)
        and obj.get("type") in SCO_TYPES
        and obj.get("id")
    ]
    return scos


def run_sco_classifier_for_case(origin: str = "test",
                                selection: str = "latest",
                                timestamp: Optional[str] = None,
                                confidence_threshold: float = 0.72) -> dict:
    """
    Run the CySecBERT SCO indicator classifier over every viable file in a case.

    Resolves the case via ``get_case_dir`` (origin + latest/specific), reads the
    INPUTS files from case_info.json, keeps those containing STIX SCOs, classifies
    each file's SCOs,
    writes a STIX 2.1 Indicator bundle per file to {case_folder}/output/sco/, and
    records each output in the case JSON under "sco_classifier_output".

    Parameters
    ----------
    origin               Case origin ("trust", "cti", "test"); selects the case
                         family.
    selection            "latest" (default) uses the most recent case for the
                         origin; "specific" resolves the case named by ``timestamp``.
    timestamp            Required when ``selection == "specific"``; the
                         %Y%m%d_%H%M%S_<id> stamp identifying the exact case.
    confidence_threshold Minimum cosine similarity for a label to be assigned.

    Returns a summary dict describing what was processed.

    Raises
    ------
    FileNotFoundError  If the case folder or case JSON is missing.
    """
    case_dir = get_case_dir(origin, selection, timestamp)
    case_name = os.path.basename(case_dir)
    case_data = read_case_info(case_name)
    x_run_ids = (case_data.get("trigger") or {}).get("x_run_ids") or []

    candidates = []
    for path in resolve_inputs(case_dir, case_data, INPUTS):
        scos = _extract_scos(path)
        if scos:
            candidates.append((path, scos))
    if not candidates:
        log.warning("[SCOClassifier] No files with SCOs found for case %s", case_name)
        return {
            "case_name": case_name,
            "files_processed": [],
            "total_indicators": 0,
        }

    # Load the model once, only now that there is something to classify.
    classifier = SCOIndicatorClassifier(confidence_threshold=confidence_threshold)

    output_dir = os.path.join(case_dir, "output", "sco")
    os.makedirs(output_dir, exist_ok=True)

    processed = []
    total_indicators = 0
    for input_path, scos in candidates:
        print(f"[*] Classifying {len(scos)} SCO(s) from {input_path}")
        classifications = classifier.classify_scos_batch(scos)
        rel_input = case_rel_path(case_dir, input_path)
        bundle = classifications_to_stix_bundle(scos, classifications,
                                                valid_from=case_data.get("created_at"),
                                                id_seed=f"{case_name}|{rel_input}")
        for obj in bundle["objects"]:
            if obj.get("type") == "indicator":
                stamp_x_run_ids(obj, x_run_ids)

        indicators = sum(1 for v in classifications.values() if v is not None)
        total_indicators += indicators

        stem = input_path.stem
        output_path = os.path.join(output_dir, f"{stem}_sco_indicators.json")
        with open(output_path, "w") as f:
            json.dump(bundle, f, indent=2)

        rel_output = case_rel_path(case_dir, output_path)
        processed.append({
            "input": rel_input,
            "output": rel_output,
            "scos_classified": len(scos),
            "indicators_created": indicators,
        })

        # Record each output in the case JSON, keyed by its case-relative path.
        record_case_output(
            case_name=case_name,
            section="sco_classifier_output",
            key=rel_output,
            entry={
                "inputs": [rel_input],
                "scos_classified": len(scos),
                "indicators_created": indicators,
                "model": classifier.model_name,
                "model_revision": classifier.model_revision,
            },
        )

    print(
        f"[✔] SCO classification complete for case '{case_name}': "
        f"{len(processed)} file(s), {total_indicators} indicator(s) created."
    )

    return {
        "case_name": case_name,
        "files_processed": processed,
        "total_indicators": total_indicators,
    }
