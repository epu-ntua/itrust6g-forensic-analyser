"""
Run the multi-layer forensic correlator over a case's Suricata EVE evidence.

Given a case, this reads its inputs from case_info.json (INPUTS below): the EVE
file(s) to correlate — preferring the benign filter's attack-only output, falling
back to the downloaded EVE file(s) — and the DPI outputs of run_dpi_per_attack
(their JSONL ``dpi_events.json`` copies). ``ForensicSTIXGenerator`` runs once per
EVE × DPI pair and writes one STIX bundle per pair to
    {case_folder}/output/correlator/{eve_stem}__{dpi_name}_correlation.json
When the case has no DPI output, it runs once per EVE without the DPI layer to
    {case_folder}/output/correlator/{eve_stem}_correlation.json

Each output is recorded in the case JSON under "correlator_output" with the EVE
and DPI files it was made from as "inputs".
"""

import json
import os
from pathlib import Path
from typing import List, Optional, Tuple

from utils.utils_communication.stix_run_ids import stamp_x_run_ids
from utils.utils_correlator.forensic_engine import ForensicSTIXGenerator
from utils.utils_general.case_management import (
    case_rel_path,
    get_case_dir,
    read_case_info,
    record_case_output,
    resolve_inputs,
)

# =============================================================================
# STAGE INPUTS: read from case_info.json via resolve_inputs()
# =============================================================================
# EVE to correlate: the benign filter's attack-only EVE output (entries with
# log_type "eve") ...
EVE_INPUTS = (
    ("benign_filter_output", None),
)
# ... or, only when the benign filter produced none, the downloaded EVE file(s)
# (files with "eve" in their name).
EVE_FALLBACK_INPUTS = (
    ("downloaded_data", "suricata"),
)
# DPI events: the JSONL copy of every DPI output (one correlation per file).
DPI_INPUTS = (
    ("dpi_output", "jsonl_path"),
)


def _is_eve_file(path: Path) -> bool:
    return "eve" in path.name.lower()


def _resolve_eve_inputs(case_dir: str, case_data: dict) -> List[Tuple[Path, str]]:
    """
    The EVE file(s) to correlate, as (absolute_path, source_label) tuples:
    EVE_INPUTS when the benign filter wrote an EVE output, else EVE_FALLBACK_INPUTS.
    """
    benign = case_data.get("benign_filter_output") or {}
    filtered = [
        p for p in resolve_inputs(case_dir, case_data, EVE_INPUTS)
        if benign.get(case_rel_path(case_dir, p), {}).get("log_type") == "eve"
    ]
    if filtered:
        return [(p, "benign_filtered") for p in filtered]
    return [(p, "original") for p in resolve_inputs(case_dir, case_data, EVE_FALLBACK_INPUTS)
            if _is_eve_file(p)]


def run_correlator_for_case(origin: str = "test",
                            selection: str = "latest",
                            timestamp: Optional[str] = None,
                            session_threshold: float = 60.0) -> dict:
    """
    Run the forensic correlator over a case's EVE evidence.

    Resolves the case via ``get_case_dir`` (origin + latest/specific), selects the
    EVE input(s) — benign-filtered when available, else the original download —
    and the DPI outputs (all from case_info.json, see the INPUTS blocks), runs
    ``ForensicSTIXGenerator`` once per EVE × DPI pair (once per EVE when there is
    no DPI output), writes one
    STIX bundle per run to {case_folder}/output/correlator/, and records each
    output in the case JSON under "correlator_output".

    Parameters
    ----------
    origin            Case origin ("trust", "cti", "test"); selects the case family.
    selection         "latest" (default) uses the most recent case for the origin;
                      "specific" resolves the case named by ``timestamp``.
    timestamp         Required when ``selection == "specific"``; the %Y%m%d_%H%M%S_<id>
                      stamp identifying the exact case.
    session_threshold Gap in seconds used to split sessions in the DFG.

    Returns a summary dict describing what was processed.

    Raises
    ------
    FileNotFoundError  If the case folder or case JSON is missing.
    """
    case_dir = get_case_dir(origin, selection, timestamp)
    case_name = os.path.basename(case_dir)
    case_data = read_case_info(case_name)
    x_run_ids = (case_data.get("trigger") or {}).get("x_run_ids") or []

    eve_inputs = _resolve_eve_inputs(case_dir, case_data)
    if not eve_inputs:
        print(f"[!] No EVE input found to correlate for case {case_name}")
        return {
            "case_name": case_name,
            "files_processed": [],
            "total_objects": 0,
        }

    # Output folder: {case_folder}/output/correlator
    output_dir = os.path.join(case_dir, "output", "correlator")
    os.makedirs(output_dir, exist_ok=True)

    # One correlation per DPI file; [None] keeps the EVE-only run when there is no DPI.
    # ForensicSTIXGenerator reads {dpi_dir}/dpi_events.json, so it gets the file's folder.
    dpi_dirs = [p.parent for p in resolve_inputs(case_dir, case_data, DPI_INPUTS)] or [None]

    processed = []
    total_objects = 0
    for eve_path, source in eve_inputs:
        for dpi_dir in dpi_dirs:
            print(f"[*] Correlating EVE ({source}): {eve_path} | DPI: {dpi_dir or 'none'}")
            # ForensicSTIXGenerator reads eve_filename (and any host_events.json)
            # from data_dir, so point it at the EVE file's folder. It reads
            # dpi_events.json from dpi_dir, which defaults to data_dir when None.
            generator = ForensicSTIXGenerator(
                str(eve_path.parent),
                dpi_dir=str(dpi_dir) if dpi_dir else None,
                eve_filename=eve_path.name,
                session_threshold=session_threshold,
            )
            stem = eve_path.stem
            name = f"{stem}__{dpi_dir.name}" if dpi_dir else stem
            generator.load_data()
            generator.aggregate_evidence()
            # Deterministic ids per case and output; created = the case's creation time.
            bundle = generator.generate_stix(id_seed=f"{case_name}|{name}",
                                             created=case_data.get("created_at"))
            # Traceability to the upstream run: the trigger message's x_run_ids.
            for obj in bundle.get("objects", []):
                if obj.get("type") in ("indicator", "sighting"):
                    stamp_x_run_ids(obj, x_run_ids)

            output_path = os.path.join(output_dir, f"{name}_correlation.json")
            with open(output_path, "w") as f:
                json.dump(bundle, f, indent=2)

            object_count = len(bundle.get("objects", []))
            total_objects += object_count

            rel_output = case_rel_path(case_dir, output_path)
            rel_eve = case_rel_path(case_dir, eve_path)
            rel_dpi = case_rel_path(case_dir, dpi_dir / "dpi_events.json") if dpi_dir else None
            processed.append({
                "input": rel_eve,
                "source": source,
                "dpi_input": rel_dpi,
                "output": rel_output,
                "object_count": object_count,
            })

            # Record each output in the case JSON, keyed by its case-relative path.
            record_case_output(
                case_name=case_name,
                section="correlator_output",
                key=rel_output,
                entry={
                    "inputs": [rel_eve] + ([rel_dpi] if rel_dpi else []),
                    "eve_source": source,
                    "object_count": object_count,
                },
            )

    print(
        f"[✔] Correlation complete for case '{case_name}': "
        f"{len(processed)} file(s), {total_objects} STIX object(s)."
    )

    return {
        "case_name": case_name,
        "files_processed": processed,
        "total_objects": total_objects,
    }
