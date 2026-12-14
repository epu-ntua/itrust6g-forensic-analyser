"""
x_run_id: the run identifier the upstream components (DOA / inference client, AITE)
put on the STIX they send, as a custom property. It ties a case to the run of the
D6.2 KPI tables, so it is taken only from the message's STIX, never made up:

    bundle level   {"type": "bundle", "x_run_id": ...}
    object level   any object of the bundle (report, incident, observed-data,
                   indicator, ...) with an "x_run_id"
    AITE           the message {status, query, report, ...}: its own "x_run_id"
                   and the objects of its "report" bundle (a JSON string or a dict)

One message can hold several values (attacks run at the same time), so every
distinct value is kept, in the order found, with where each one came from.

The FA's own outputs carry them on (stamp_x_run_ids): "x_run_ids" (list) on every
object it stamps, and "x_run_id" too when there is exactly one, as upstream does.
Light module (no pipeline imports) so the verification endpoint can use it.
"""

import json
from typing import Any, List, Optional

X_RUN_ID = "x_run_id"


def _source(value: Any, object_type: Optional[str], object_id: Optional[str], where: str) -> dict:
    return {"x_run_id": str(value), "object_type": object_type, "object_id": object_id, "where": where}


def _scan_bundle(bundle: Any, where: str, sources: List[dict]) -> None:
    """The bundle's own x_run_id and those of its objects (a bare list: just the objects)."""
    objects = bundle
    if isinstance(bundle, dict):
        if bundle.get(X_RUN_ID):
            sources.append(_source(bundle[X_RUN_ID], bundle.get("type"), bundle.get("id"), where))
        objects = bundle.get("objects")
    if not isinstance(objects, list):
        return
    for obj in objects:
        if isinstance(obj, dict) and obj.get(X_RUN_ID):
            sources.append(_source(obj[X_RUN_ID], obj.get("type"), obj.get("id"), where))


def extract_x_run_ids(payload: Any) -> dict:
    """
    Every distinct x_run_id in a message: a STIX bundle, an {"objects": [...]}
    wrapper, a bare list of objects, or an AITE message whose "report" is a bundle.

    Returns {"x_run_ids": [distinct values, in order found],
             "x_run_id_source": [{x_run_id, object_type, object_id, where}, ...]}
    (one source per object carrying a value, so a value found on the bundle and
    on its report is listed twice in the sources, once in x_run_ids).
    """
    sources: List[dict] = []
    if isinstance(payload, dict) and "report" in payload and payload.get("type") != "bundle":
        if payload.get(X_RUN_ID):
            sources.append(_source(payload[X_RUN_ID], None, None, "message"))
        report = payload.get("report")
        if isinstance(report, str):
            try:
                report = json.loads(report)
            except json.JSONDecodeError:
                report = None
        _scan_bundle(report, "message.report", sources)
    else:
        _scan_bundle(payload, "message", sources)
    return {"x_run_ids": list(dict.fromkeys(s["x_run_id"] for s in sources)),
            "x_run_id_source": sources}


def stamp_x_run_ids(obj: dict, x_run_ids: List[str]) -> dict:
    """Put the case's x_run_ids on an object the FA creates (in place); nothing when there are none."""
    if x_run_ids:
        obj["x_run_ids"] = list(x_run_ids)
        if len(x_run_ids) == 1:
            obj[X_RUN_ID] = x_run_ids[0]
    return obj


def rule_run_headers(x_run_ids: List[str]) -> dict:
    """fa-rules message headers for the case's x_run_ids (same convention as stamp_x_run_ids)."""
    headers = {"x_run_ids": list(x_run_ids)}
    if len(x_run_ids) == 1:
        headers[X_RUN_ID] = x_run_ids[0]
    return headers
