"""
STIX Builder: the case's STIX for CTI, built in three steps (pipeline stage
"stix_builder", after publish_rules and before publish_cti):

  1. frigate_objects  STIX objects from the case's Frigate logs (frigate_objects.py)
                      -> output/stix/frigate_objects.json, "frigate_stix_output"
  2. sco_classifier   the CySecBERT SCO classifier over the case's incoming STIX
                      (run_sco_classifier_for_case) -> output/sco/, "sco_classifier_output"
  3. merge            the correlator, SCO classifier and Frigate bundles (MERGE_INPUTS)
                      as ONE bundle, objects de-duplicated by id and sorted by id
                      -> output/stix/case_bundle.json, "stix_builder_output"

publish_cti sends that one bundle (with the case's report); it reads nothing else.

Each step is "done", "skipped" (nothing to work on: no Frigate log, no incoming
STIX with SCOs, nothing to merge) or "failed" (it raised). One step failing does not
stop the others. The steps' states are returned under "steps" (the pipeline keeps
them in pipeline_status["stix_builder"]["steps"]); a failed step is also listed in
"errors". The stage fails (raises) only when a step failed and none was done.
"""

import json
import logging
import os
import time
from typing import Callable, Optional

from utils.utils_communication.stix_run_ids import stamp_x_run_ids
from utils.utils_cysecbert.run_sco_classifier_for_case import run_sco_classifier_for_case
from utils.utils_general.case_management import (
    case_rel_path,
    get_case_dir,
    read_case_info,
    record_case_output,
    resolve_inputs,
)
from utils.utils_general.stix_common import sdo_id
from utils.utils_stix_builder.frigate_objects import FRIGATE_STIX_FILE, run_frigate_objects

log = logging.getLogger(__name__)

# =============================================================================
# STAGE INPUTS: read from case_info.json via resolve_inputs()
# =============================================================================
# The bundles merged into the case bundle, in this order (the first copy of an id wins).
MERGE_INPUTS = (
    ("correlator_output", None),      # indicator + sighting per attacker session
    ("sco_classifier_output", None),  # incoming SCOs + CySecBERT indicators / relationships
    ("frigate_stix_output", None),    # Frigate log observables + observed-data
)
CASE_BUNDLE_FILE = "output/stix/case_bundle.json"
OUTPUT_SECTION = "stix_builder_output"

STEPS = ("frigate_objects", "sco_classifier", "merge")


def _step(name: str, fn: Callable[[], dict], no_input: str) -> dict:
    """Run one step: {"state", "duration_seconds", "summary" | "error", "reason" when
    skipped}. Never raises. ``no_input`` is the reason of a skip the step does not name."""
    start = time.perf_counter()
    try:
        summary = fn()
    except Exception as e:
        log.exception("[STIX Builder] %s failed", name)
        return {"state": "failed", "error": f"{type(e).__name__}: {e}",
                "duration_seconds": round(time.perf_counter() - start, 2)}
    state = "done" if summary.get("files_processed") else "skipped"
    out = {"state": state, "duration_seconds": round(time.perf_counter() - start, 2), "summary": summary}
    if state == "skipped":
        out["reason"] = summary.get("reason") or no_input
    return out


def merge_case_bundle(case_dir: str) -> dict:
    """
    Step 3: every object of the MERGE_INPUTS bundles, de-duplicated by id (first copy
    wins) and sorted by id, written as one bundle to CASE_BUNDLE_FILE and recorded
    under "stix_builder_output". Nothing is written when there is nothing to merge.
    """
    case_name = os.path.basename(case_dir)
    case_data = read_case_info(case_name)
    objects, sources, inputs = {}, {}, []
    for section, _field in MERGE_INPUTS:
        added = 0
        for path in resolve_inputs(case_dir, case_data, [(section, None)]):
            with open(path, encoding="utf-8") as f:
                bundle = json.load(f)
            found = [o for o in (bundle.get("objects") or []) if isinstance(o, dict) and o.get("id")]
            if not found:
                continue
            inputs.append(case_rel_path(case_dir, path))
            for obj in found:
                if obj["id"] not in objects:
                    objects[obj["id"]] = obj
                    added += 1
        sources[section] = added
    if not objects:
        return {"files_processed": [], "reason": "no correlator, SCO classifier or Frigate objects"}

    merged = [objects[i] for i in sorted(objects)]
    bundle = {"type": "bundle", "id": sdo_id("bundle", case_name, "case"), "objects": merged}
    out_path = os.path.join(case_dir, CASE_BUNDLE_FILE)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2, ensure_ascii=False)

    types = {}
    for obj in merged:
        types[obj["type"]] = types.get(obj["type"], 0) + 1
    entry = {"inputs": inputs, "objects": len(merged), "objects_by_source": sources,
             "objects_by_type": dict(sorted(types.items()))}
    record_case_output(case_name, OUTPUT_SECTION, CASE_BUNDLE_FILE, entry)
    return {"files_processed": inputs, "output": CASE_BUNDLE_FILE, **entry}


def _frigate_step(case_dir: str) -> dict:
    case_data = read_case_info(os.path.basename(case_dir))
    summary = run_frigate_objects(case_dir, case_data)
    x_run_ids = (case_data.get("trigger") or {}).get("x_run_ids") or []
    if summary.get("files_processed") and x_run_ids:
        # Traceability to the upstream run, as the other FA outputs (stix_run_ids).
        path = os.path.join(case_dir, FRIGATE_STIX_FILE)
        with open(path, encoding="utf-8") as f:
            bundle = json.load(f)
        for obj in bundle["objects"]:
            if obj["type"] == "observed-data":
                stamp_x_run_ids(obj, x_run_ids)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(bundle, f, indent=2, ensure_ascii=False)
    return summary


def run_stix_builder_for_case(origin: str = "test", selection: str = "latest",
                              timestamp: Optional[str] = None) -> dict:
    """
    Run the three steps over a case (resolved like the other runners: origin +
    latest / specific timestamp). Returns {"case_name", "steps", "errors",
    "files_processed" (the merged bundle's inputs), "output"}. Raises RuntimeError
    when a step failed and none was done.
    """
    case_dir = get_case_dir(origin, selection, timestamp)
    case_name = os.path.basename(case_dir)
    stamp = case_name[len(f"Case_{origin}_"):]

    steps = {
        "frigate_objects": _step("frigate_objects", lambda: _frigate_step(case_dir),
                                 "no Frigate log in downloaded_data"),
        "sco_classifier": _step("sco_classifier",
                                lambda: run_sco_classifier_for_case(origin, "specific", stamp),
                                'no file with STIX observables in downloaded_data["stix"]'),
    }
    steps["merge"] = _step("merge", lambda: merge_case_bundle(case_dir), "nothing to merge")

    errors = {name: s["error"] for name, s in steps.items() if s["state"] == "failed"}
    states = {name: s["state"] for name, s in steps.items()}
    log.info("[STIX Builder][%s] %s", case_name, states)
    if errors and "done" not in states.values():
        raise RuntimeError(f"Every STIX Builder step failed or had nothing to do: {errors}")

    merge = steps["merge"].get("summary") or {}
    return {"case_name": case_name,
            "steps": {name: {k: v for k, v in s.items() if k != "summary"} for name, s in steps.items()},
            "errors": errors,
            "files_processed": merge.get("files_processed", []),
            "output": merge.get("output"),
            "objects": merge.get("objects", 0)}
