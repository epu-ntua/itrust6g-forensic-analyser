"""
Providers of a new case's data: each one fetches one kind of data into the case
folder and returns what it wrote. Which providers a case uses, and in which order,
is decided by its source's plan (utils_case_acquisition/plans.py); the orchestrator
(utils_case_acquisition/acquire.py) runs them and writes case_info.json once.

Providers never write case_info.json. Each returns a ProviderResult:
    {"groups": {group: [case-relative paths]},   # recorded in downloaded_data
     "note": str,                                 # for pipeline_status.acquisition.details
     "trigger": {...}}                            # fields added to case_info["trigger"]
and raises when it cannot do its job.
"""

import json
import os
import shutil
import uuid
from datetime import datetime, timedelta, timezone
from typing import Iterable, List, Optional

from utils.utils_communication import siem_calls
from utils.utils_communication.data_download import DATA_UNPROCESSED
from utils.utils_communication.siem_queries import SIEM_DATA_FOLDER, SIEM_QUERIES, _run_siem_query

STIX_FOLDER = "stix"
AITE_FOLDER = "aite"


def _result(groups: dict, note: str, trigger: Optional[dict] = None) -> dict:
    return {"groups": groups, "note": note, "trigger": trigger or {}}


def copy_test_set(case_dir: str, data_folder: str, exclude: Iterable[str] = ()) -> dict:
    """
    Copy every file of each data-type folder (group) of the test set
    DATA_UNPROCESSED/<data_folder> into the same group folder of the case, except
    the groups in ``exclude``. Raises if the set is missing or nothing was copied.
    """
    source = os.path.join(DATA_UNPROCESSED, data_folder)
    if not os.path.isdir(source):
        raise FileNotFoundError(f"Test data folder not found: {source}")
    exclude = set(exclude)
    copied = {}
    for group in sorted(os.listdir(source)):
        src_group = os.path.join(source, group)
        if group in exclude or not os.path.isdir(src_group):
            continue
        files = []
        for file_name in sorted(os.listdir(src_group)):
            src = os.path.join(src_group, file_name)
            if not os.path.isfile(src) or file_name.startswith("."):
                continue
            os.makedirs(os.path.join(case_dir, group), exist_ok=True)
            shutil.copy2(src, os.path.join(case_dir, group, file_name))
            files.append(f"{group}/{file_name}")
        if files:
            copied[group] = files
    if not copied:
        raise FileNotFoundError(f"No files to copy in {source}")
    return _result(copied, data_folder)


def fetch_siem(case_dir: str, minutes: int = 1, optional_if_unconfigured: bool = False) -> dict:
    """
    Run every query in SIEM_QUERIES over the last ``minutes`` minutes and save its
    rows to siem/<name>.json. A query that fails raises; one with no rows saves an
    empty list. With ``optional_if_unconfigured`` and no SIEM_API_URL it does nothing.
    The result also has "query": endpoint, window, when the queries were issued and
    the rows per query (pipeline_status.acquisition.details.siem_query).
    """
    if optional_if_unconfigured and not siem_calls.SIEM_API_URL:
        return _result({}, "skipped: SIEM not configured (SIEM_API_URL)")
    end_dt = datetime.now(timezone.utc)
    start, end = (end_dt - timedelta(minutes=minutes)).isoformat(), end_dt.isoformat()
    folder = os.path.join(case_dir, SIEM_DATA_FOLDER)
    paths, counts, records = [], [], {}
    for name, query in SIEM_QUERIES.items():
        rows = _run_siem_query(name, query, start, end)  # raises if the query failed
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, f"{name}.json"), "w") as f:
            json.dump(rows, f, indent=4)
        paths.append(f"{SIEM_DATA_FOLDER}/{name}.json")
        counts.append(f"{name}: {len(rows)} rows")
        records[name] = len(rows)
    result = _result({SIEM_DATA_FOLDER: paths}, f"{', '.join(counts)} (window {start} to {end})")
    result["query"] = {"endpoint": siem_calls.SIEM_API_URL or None, "queries": dict(SIEM_QUERIES),
                       "window_start": start, "window_end": end,
                       "issued_at": end_dt.isoformat(), "records": records}
    return result


def _safe_name(value: str) -> str:
    """Keep a run id usable as a file name."""
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in value)[:64]


def write_message_stix(case_dir: str, objects: List[dict], run_id: str, queue: str) -> dict:
    """
    Write the STIX objects of a queue message as a bundle to
    stix/<queue>_<run_id>.json; the trigger gets the file and what it holds.
    """
    stix_dir = os.path.join(case_dir, STIX_FOLDER)
    os.makedirs(stix_dir, exist_ok=True)
    file_name = f"{queue}_{_safe_name(run_id)}.json"
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
    with open(os.path.join(stix_dir, file_name), "w") as f:
        json.dump(bundle, f, indent=4)
    rel_path = f"{STIX_FOLDER}/{file_name}"
    return _result({STIX_FOLDER: [rel_path]}, "from the message", trigger={
        "stix_path": rel_path,
        "object_count": len(objects),
        "types": sorted({o["type"] for o in objects}),
    })


def write_message_raw(case_dir: str, body: bytes, run_id: str, queue: str) -> dict:
    """
    Save a queue message as it is to aite/<queue>_<run_id>.json (indented), or
    .txt if it is not JSON; the trigger gets the file and its size.
    """
    folder = os.path.join(case_dir, AITE_FOLDER)
    os.makedirs(folder, exist_ok=True)
    stem = f"{_safe_name(queue)}_{_safe_name(run_id)}"
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        file_name = f"{stem}.txt"
        with open(os.path.join(folder, file_name), "wb") as f:
            f.write(body)
    else:
        file_name = f"{stem}.json"
        with open(os.path.join(folder, file_name), "w") as f:
            json.dump(payload, f, indent=4)
    rel_path = f"{AITE_FOLDER}/{file_name}"
    return _result({AITE_FOLDER: [rel_path]}, "from the message", trigger={
        "message_path": rel_path,
        "size_bytes": len(body),
    })
