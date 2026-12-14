"""
Send a case's STIX to OpenCTI (FA → CTI Platform), as one STIX bundle.

The STIX Builder's case bundle (case_info "stix_builder_output", CTI_INPUTS: the
correlator, SCO classifier and Frigate objects merged into one) is sent as it is,
plus three objects added here so OpenCTI knows where they come from, whatever the
bundle contains:

    identity            the author, "Forensic Analyser" (fixed id: one author in OpenCTI)
    marking-definition  TLP:AMBER (the standard STIX marking)
    report              named after the case, with the case name as external
                        reference; created by the identity, marked TLP:AMBER,
                        object_refs = every object of the case bundle

The report id is derived from the case name, so sending a case again updates its
report instead of adding one. The bundle sent is saved to
{case_folder}/output/cti/opencti_bundle.json and recorded under
"publish_cti_output" with the outcome. A failure (OpenCTI not configured or not
reachable, an import error) is recorded there and never raised: the pipeline goes on.
A case with nothing to send is recorded there too ("sent": false, "reason"), with no
bundle file.

Configuration (environment):
    OPENCTI_URL    OpenCTI base URL, e.g. http://opencti.k8s.itrust6g.pdmfc.com (no /graphql)
    OPENCTI_TOKEN  API token of the OpenCTI user the objects are created as
"""

import json
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Optional

import requests

from utils.utils_communication.stix_run_ids import stamp_x_run_ids
from utils.utils_general.stix_common import ID_NAMESPACE, TLP_MARKING, author, stix_time
from utils.utils_general.case_management import (
    case_rel_path,
    get_case_dir,
    read_case_info,
    record_case_output,
    resolve_inputs,
)

logger = logging.getLogger(__name__)

OPENCTI_URL = os.getenv("OPENCTI_URL", "").rstrip("/")
OPENCTI_TOKEN = os.getenv("OPENCTI_TOKEN", "")
_TIMEOUT = 15

# =============================================================================
# STAGE INPUTS: read from case_info.json via resolve_inputs()
# =============================================================================
CTI_INPUTS = (
    ("stix_builder_output", None),     # the STIX Builder's merged case bundle
)
CTI_FOLDER = "output/cti"
BUNDLE_FILE = "opencti_bundle.json"

REPORT_LABELS = ["forensic-analyser"]
REPORT_CONFIDENCE = 50
EXTERNAL_SOURCE = "forensic-analyser"


def build_cti_bundle(case_name: str, objects: list, x_run_ids: Optional[list] = None,
                     input_report_ids: Optional[list] = None) -> dict:
    """The bundle sent to OpenCTI: ``objects`` (the case bundle's objects, unchanged)
    plus the author identity, the TLP:AMBER marking and the case's report. The report
    carries the trigger's x_run_ids and, as x_input_report_ids, the report(s) of the
    message the case was opened for."""
    now = stix_time(datetime.now(timezone.utc))
    identity = author(now)
    report = {
        "type": "report", "spec_version": "2.1",
        "id": f"report--{uuid.uuid5(ID_NAMESPACE, case_name)}",
        "created": now, "modified": now, "published": now,
        "name": case_name,
        "description": (f"Forensic Analyser results of case {case_name}: the correlator's attacker "
                        f"indicators and sightings, the SCO classifier's output and the observables "
                        f"of the Frigate logs."),
        "report_types": ["threat-report"],
        "labels": REPORT_LABELS,
        "confidence": REPORT_CONFIDENCE,
        "created_by_ref": identity["id"],
        "object_marking_refs": [TLP_MARKING["id"]],
        "external_references": [{"source_name": EXTERNAL_SOURCE, "external_id": case_name}],
        "object_refs": [o["id"] for o in objects],
    }
    stamp_x_run_ids(report, x_run_ids or [])
    if input_report_ids:
        report["x_input_report_ids"] = list(input_report_ids)
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": [identity, TLP_MARKING, *objects, report],
    }


def opencti_status() -> dict:
    """Whether OpenCTI is configured and answers, its version and the token's user."""
    status = {"configured": bool(OPENCTI_URL and OPENCTI_TOKEN), "url": OPENCTI_URL or None}
    if not status["configured"]:
        return {**status, "reachable": False, "error": "OPENCTI_URL / OPENCTI_TOKEN not set"}
    try:
        resp = requests.post(f"{OPENCTI_URL}/graphql", timeout=_TIMEOUT,
                             headers={"Authorization": f"Bearer {OPENCTI_TOKEN}"},
                             json={"query": "query { about { version } me { name } }"})
        data = resp.json()
    except (requests.RequestException, ValueError) as e:
        return {**status, "reachable": False, "error": str(e)}
    if resp.status_code != 200 or data.get("errors"):
        return {**status, "reachable": False, "status_code": resp.status_code,
                "error": str(data.get("errors") or resp.text[:300])}
    return {**status, "reachable": True, "version": data["data"]["about"]["version"],
            "user": data["data"]["me"]["name"]}


def _send(bundle: dict) -> list:
    """Import the bundle into OpenCTI; returns what it imported, as [{stix_id, type}]."""
    from pycti import OpenCTIApiClient  # imported here: heavy, and only needed to send

    client = OpenCTIApiClient(OPENCTI_URL, OPENCTI_TOKEN, log_level="error")
    imported = client.stix2.import_bundle_from_json(json.dumps(bundle), update=True)
    # pycti returns the imported elements (dicts with the STIX id and type) or their ids,
    # flat or as one list per import batch: [[{...}, ...], []].
    elements = []
    for e in imported or []:
        elements.extend(e if isinstance(e, list) else [e])
    return [{"stix_id": e.get("id"), "type": e.get("type")} if isinstance(e, dict)
            else {"stix_id": str(e), "type": None} for e in elements]


def lookup_stix_ids(stix_ids: list, timeout: float = 5) -> dict:
    """
    OpenCTI's view of STIX ids (read-only GraphQL): {stix_id: {internal_id,
    entity_type, created_at} or None when OpenCTI does not know it}. Raises when
    OpenCTI is not configured or does not answer.
    """
    if not (OPENCTI_URL and OPENCTI_TOKEN):
        raise RuntimeError("OPENCTI_URL / OPENCTI_TOKEN not set")
    query = ("query($id: String!) { stixObjectOrStixRelationship(id: $id) { "
             "... on BasicObject { id entity_type } "
             "... on StixObject { created_at } "
             "... on StixRelationship { created_at } } }")
    found = {}
    with requests.Session() as session:
        session.headers["Authorization"] = f"Bearer {OPENCTI_TOKEN}"
        for stix_id in stix_ids:
            resp = session.post(f"{OPENCTI_URL}/graphql", timeout=timeout,
                                json={"query": query, "variables": {"id": stix_id}})
            resp.raise_for_status()
            data = resp.json()
            if data.get("errors"):
                raise RuntimeError(str(data["errors"])[:300])
            obj = (data.get("data") or {}).get("stixObjectOrStixRelationship")
            found[stix_id] = ({"internal_id": obj.get("id"), "entity_type": obj.get("entity_type"),
                               "created_at": obj.get("created_at")} if obj else None)
    return found


def publish_case_cti(origin: str, selection: str = "latest", timestamp: Optional[str] = None) -> dict:
    """
    Send the case bundle (CTI_INPUTS) to OpenCTI with its report (see the module
    docstring). The outcome is recorded under "publish_cti_output" (keyed by the
    bundle path) and returned, also when there was nothing to send; a CTI failure
    is part of that outcome, not an exception.
    """
    case_dir = get_case_dir(origin, selection, timestamp)
    case_name = os.path.basename(case_dir)
    case_data = read_case_info(case_name)

    inputs, objects, seen = [], [], set()
    for path in resolve_inputs(case_dir, case_data, CTI_INPUTS):
        with open(path, encoding="utf-8") as f:
            bundle = json.load(f)
        found = [o for o in (bundle.get("objects") or []) if isinstance(o, dict) and o.get("id")]
        if found:
            inputs.append(case_rel_path(case_dir, path))
        for obj in found:
            if obj["id"] not in seen:
                seen.add(obj["id"])
                objects.append(obj)
    if not objects:
        reason = "no STIX Builder output"
        logger.info("[CTI] Case %s has %s: nothing sent to OpenCTI", case_name, reason)
        rel_out = f"{CTI_FOLDER}/{BUNDLE_FILE}"
        record_case_output(case_name, "publish_cti_output", rel_out,
                           {"inputs": [], "sent": False, "reason": reason, "bundle_written": False})
        return {"case_name": case_name, "files_processed": [], "sent": False, "reason": reason}

    trigger = case_data.get("trigger") or {}
    x_run_ids = trigger.get("x_run_ids") or []
    bundle = build_cti_bundle(case_name, objects, x_run_ids, trigger.get("report_ids"))
    out_path = os.path.join(case_dir, CTI_FOLDER, BUNDLE_FILE)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2)

    report = bundle["objects"][-1]
    result = {"inputs": inputs, "opencti_url": OPENCTI_URL or None, "bundle_id": bundle["id"],
              "report_id": report["id"], "report_name": report["name"], "objects": len(objects),
              "x_run_ids": x_run_ids, "input_report_ids": report.get("x_input_report_ids", []),
              "sent": False, "imported": 0, "imported_ids": [], "imported_at": None, "error": None}
    if not (OPENCTI_URL and OPENCTI_TOKEN):
        result["error"] = "OPENCTI_URL / OPENCTI_TOKEN not set"
    else:
        try:
            result["imported_ids"] = _send(bundle)
            result["imported"] = len(result["imported_ids"])
            result["imported_at"] = datetime.now(timezone.utc).isoformat()
            result["sent"] = True
        except Exception as e:  # recorded, never raised: the pipeline goes on
            logger.exception("[CTI] Sending case %s to OpenCTI failed", case_name)
            result["error"] = f"{type(e).__name__}: {e}"

    rel_out = case_rel_path(case_dir, out_path)
    record_case_output(case_name, "publish_cti_output", rel_out, result)
    logger.info("[CTI] Case %s: %d object(s) %s OpenCTI%s", case_name, len(objects),
                "sent to" if result["sent"] else "not sent to",
                f" ({result['error']})" if result["error"] else "")
    return {"case_name": case_name, "files_processed": inputs, "output": rel_out, **result}
