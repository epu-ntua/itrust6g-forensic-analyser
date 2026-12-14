"""
Reusable helpers for reading and updating a forensic case's JSON metadata.

A case lives at DataProcessing/{case_name}/case_info.json. Its shape is fixed by
CASE_INFO_TEMPLATE: every top-level section exists from the moment the case is
created, and code only fills sections — it never adds new top-level keys. All
writes go through ``update_case_info`` (locked, atomic), usually via
``record_case_output``. Stages find their input files in it with
``resolve_inputs``.
"""

import copy
import glob
import json
import logging
import os
import shutil
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple

log = logging.getLogger(__name__)

DATA_PROCESSING = os.environ.get("DATA_PROCESSING_PATH", "/app/DataProcessing")

# Version of this service: FA_VERSION if set, else the image it runs (FA_IMAGE, set by
# the k8s deployment to the image with its commit tag). None when neither is set.
# Recorded in each new case's trigger ("fa_version").
FA_VERSION = os.environ.get("FA_VERSION") or os.environ.get("FA_IMAGE") or None

# Recognised case origins. Every case folder is named Case_{origin}_{timestamp}.
# "doa" marks cases started by a message on the doa_fa RabbitMQ queue, "aite" by a
# message on aite.forensics_analyser.response.
CASE_ORIGINS = ("trust", "cti", "test", "doa", "aite")

# Where a case's data comes from (the ``source`` of /func/trigger_case).
SOURCE_MANUAL = "manual"          # local test data (TEST_DATA_FOLDER under DataUnprocessed)
SOURCE_SIEM = "future-proper"     # SIEM download
SOURCE_USE_CASE_1_V1 = "use-case-1-v1"  # SIEM download + a test data set (utils_case_acquisition/plans.py)
SOURCE_AITE = "aite"              # SIEM download + a test data set + the AITE queue message
# Timestamp format used in the case folder name (sorts chronologically as text).
_TIMESTAMP_FMT = "%Y%m%d_%H%M%S"
# Hex characters of a random id appended to the timestamp, so cases created in the
# same second get different names: Case_{origin}_{%Y%m%d_%H%M%S}_{id}.
_CASE_ID_LENGTH = 6

CASE_INFO_FILE = "case_info.json"

# delete_old_cases never deletes a case with a "running" pipeline status created less
# than this many hours ago: its run may still be going. Older "running" cases are runs
# that died without updating their status.
RUNNING_GRACE_HOURS = 6

# Keys of "pipeline_status": data acquisition, every pipeline stage, and the run
# as a whole. All start as {"state": "pending"}. "stix_builder" also gets "steps":
# {frigate_objects | sco_classifier | merge: {"state", ...}} (utils_stix_builder).
# Cases created before the STIX Builder have "sco_classifier" instead.
PIPELINE_STATUS_KEYS = (
    "acquisition", "benign_filter", "dpi", "correlator", "sigmagen", "publish_rules",
    "stix_builder", "publish_cti", "overall",
)

# Sections holding each stage's outputs: {case-relative output path: entry}.
# Every entry has "inputs" (case-relative paths it was made from), the stage's
# counts, and "generated_at". Emptied when the pipeline (re)starts.
STAGE_OUTPUT_SECTIONS = (
    "benign_filter_output", "dpi_output", "correlator_output",
    "sigmagen_output", "publish_rules_output",
    # STIX Builder: its Frigate objects, the SCO classifier's bundles, the merged case bundle
    "frigate_stix_output", "sco_classifier_output", "stix_builder_output",
    "publish_cti_output",
)

# =============================================================================
# CASE_INFO_TEMPLATE: the complete case_info.json. Every top-level section
# exists from case creation; nothing adds a top-level key later. A new section
# must be added HERE first (update_case_info refuses unknown keys).
# =============================================================================
CASE_INFO_TEMPLATE = {
    "case_name": None,
    "origin": None,                 # CASE_ORIGINS
    "source": None,                 # SOURCE_MANUAL / SOURCE_SIEM
    "created_at": None,
    # Filled in the background after creation (utils_grafana/case_dashboards.py):
    # dashboard uid and url, or "error" if Grafana could not create it.
    "grafana": {"dashboard_uid": None, "url": None, "error": None, "datasource_uids": {}},
    # How the case started: {"type": "api"} or {"type": "rabbitmq", "queue",
    # "run_id" (message key for file names), "message_id", "x_run_ids",
    # "x_run_id_source", "received_at", doa: "bundle_id", "report_ids", "stix_path",
    # "object_count", "types"}; plus "fa_version" (FA_VERSION at creation).
    "trigger": {},
    # Acquired files: {group (= case subfolder): [case-relative paths]}.
    "downloaded_data": {},
    # {PIPELINE_STATUS_KEYS item: {"state", "error"?, "duration_seconds"?, "generated_at"}}
    "pipeline_status": {key: {"state": "pending"} for key in PIPELINE_STATUS_KEYS},
    **{section: {} for section in STAGE_OUTPUT_SECTIONS},
    # Elasticsearch DPI counts written by /func/dpi_analysis.
    "dpi_analysis": {},
}

# One writer at a time for every case_info.json in this process.
_case_info_lock = threading.Lock()


def _validate_origin(origin):
    if origin not in CASE_ORIGINS:
        raise ValueError(
            f"Unknown origin '{origin}'. Valid options: {CASE_ORIGINS}"
        )


def create_case_dir(origin="test"):
    """
    Create and return a new case folder for the given origin.

    The folder is named ``Case_{origin}_{timestamp}`` where the timestamp is
    generated here (callers never build the name themselves) and the case is
    created under the DATA_PROCESSING_PATH directory. This is the single place
    that decides where a case lives on disk, so the folder created here is the
    same one later resolved by ``get_case_dir`` / ``get_case_file``.

    Parameters
    ----------
    origin  One of "trust", "cti", "test" (default). Selects the case-name
            prefix so cases can later be discovered per origin.

    Returns
    -------
    The absolute path to the newly created case folder.
    """
    _validate_origin(origin)
    timestamp = f"{datetime.now().strftime(_TIMESTAMP_FMT)}_{uuid.uuid4().hex[:_CASE_ID_LENGTH]}"
    case_name = f"Case_{origin}_{timestamp}"
    case_dir = os.path.join(DATA_PROCESSING, case_name)
    # Never reuse a folder: two cases must not share one.
    os.makedirs(case_dir, exist_ok=False)
    return case_dir


def get_case_dir(origin="test", selection="latest", timestamp=None):
    """
    Resolve an existing case folder for a given origin (does not create it).

    Parameters
    ----------
    origin     One of "trust", "cti", "test" (default).
    selection  "latest" (default) returns the most recent case for the origin;
               "specific" builds the path directly from ``timestamp``.
    timestamp  Required when ``selection == "specific"``; everything after
               Case_{origin}_ in the case name, e.g. 20261019_150939_3f9a1c
               (cases created before the id was added: 20261019_150939).

    Returns
    -------
    The absolute path to the resolved case folder.
    """
    _validate_origin(origin)

    if selection == "specific":
        if not timestamp:
            raise ValueError("A timestamp is required when selection='specific'.")
        return os.path.join(DATA_PROCESSING, f"Case_{origin}_{timestamp}")

    if selection == "latest":
        pattern = os.path.join(DATA_PROCESSING, f"Case_{origin}_*")
        candidates = [p for p in glob.glob(pattern) if os.path.isdir(p)]
        if not candidates:
            raise FileNotFoundError(
                f"No case folder found for origin '{origin}' in {DATA_PROCESSING}."
            )
        # The timestamp suffix sorts chronologically as text, so max() is newest.
        return max(candidates)

    raise ValueError(
        f"Unknown selection '{selection}'. Valid options: 'latest', 'specific'."
    )


def get_case_file(origin="test", selection="latest", timestamp=None):
    """Return the case JSON path for the resolved case (see ``get_case_dir``)."""
    case_dir = get_case_dir(origin, selection, timestamp)
    case_name = os.path.basename(case_dir)
    return os.path.join(case_dir, f"case_info.json")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def case_info_path(case_name: str) -> str:
    return os.path.join(DATA_PROCESSING, case_name, CASE_INFO_FILE)


def _write_json_atomic(path: str, data: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=4)
    os.replace(tmp, path)


def write_case_info(case_dir: str, **fields) -> dict:
    """
    Create case_info.json for a new case: CASE_INFO_TEMPLATE filled with
    ``fields`` (top-level keys only). Used by case creation only.
    """
    unknown = set(fields) - set(CASE_INFO_TEMPLATE)
    if unknown:
        raise KeyError(f"Not case_info.json sections: {sorted(unknown)}")
    case_data = copy.deepcopy(CASE_INFO_TEMPLATE)
    case_data.update(fields)
    with _case_info_lock:
        _write_json_atomic(os.path.join(case_dir, CASE_INFO_FILE), case_data)
    return case_data


def read_case_info(case_name: str) -> dict:
    path = case_info_path(case_name)
    if not os.path.exists(path):
        raise FileNotFoundError(f"Case file not found: {path}")
    with open(path) as f:
        return json.load(f)


def update_case_info(case_name: str, fn: Callable[[dict], None]) -> dict:
    """
    The single way to change an existing case_info.json: read it, let ``fn``
    modify the dict in place, write it back atomically — all under one lock so
    concurrent writers in this process cannot lose each other's updates.

    Raises FileNotFoundError if the case has no case_info.json, and KeyError if
    ``fn`` added a top-level key that is not in CASE_INFO_TEMPLATE.
    """
    path = case_info_path(case_name)
    with _case_info_lock:
        if not os.path.exists(path):
            raise FileNotFoundError(f"Case file not found: {path}")
        with open(path) as f:
            case_data = json.load(f)
        fn(case_data)
        unknown = set(case_data) - set(CASE_INFO_TEMPLATE)
        if unknown:
            raise KeyError(f"Not case_info.json sections: {sorted(unknown)} "
                           f"(add them to CASE_INFO_TEMPLATE)")
        _write_json_atomic(path, case_data)
    return case_data


def record_case_output(case_name, section, key, entry):
    """
    Store ``entry`` under ``case_info[section][key]``, stamped with
    ``generated_at``. ``section`` must be a CASE_INFO_TEMPLATE section; in the
    stage output sections ``key`` is the case-relative output path.
    """
    if section not in CASE_INFO_TEMPLATE:
        raise KeyError(f"'{section}' is not a case_info.json section")

    def _set(case_data):
        block = case_data.get(section)
        if not isinstance(block, dict):
            block = {}
        block[key] = {**entry, "generated_at": utc_now()}
        case_data[section] = block

    update_case_info(case_name, _set)


def reset_case_outputs(case_name: str) -> None:
    """
    Put a case back to how it was before its first pipeline stage ran: delete
    {case}/output/, empty every stage output section and set every pipeline
    status except "acquisition" back to pending. Statuses of stages that no longer
    exist (e.g. "sco_classifier", now a STIX Builder step) are dropped. Acquired
    data and the trigger are left as they are.
    """
    shutil.rmtree(os.path.join(DATA_PROCESSING, case_name, "output"), ignore_errors=True)

    def _reset(case_data):
        for section in STAGE_OUTPUT_SECTIONS:
            case_data[section] = {}
        old = case_data.get("pipeline_status") or {}
        case_data["pipeline_status"] = {
            key: old.get("acquisition", {"state": "pending"}) if key == "acquisition" else {"state": "pending"}
            for key in PIPELINE_STATUS_KEYS}

    update_case_info(case_name, _reset)


def case_rel_path(case_dir, path) -> str:
    """``path`` relative to the case folder with forward slashes, as stored in case_info."""
    return Path(os.path.relpath(path, case_dir)).as_posix()


# A stage input declaration: (section, group_or_field). See resolve_inputs.
InputSpec = Tuple[str, Optional[str]]


def resolve_inputs(case_dir: str, case_data: dict, specs: Sequence[InputSpec]) -> List[Path]:
    """
    The input files a stage declared, looked up in case_info.json.

        ("downloaded_data", "<group>")  files acquired into that group (case subfolder)
        ("<stage>_output", None)        output files recorded by that stage (the keys)
        ("<stage>_output", "<field>")   a path field of those entries, e.g. dpi "jsonl_path"

    Returns absolute paths of the files that exist, sorted, without duplicates.
    Backslashes from paths recorded on Windows are normalised.
    """
    rels: List[str] = []
    for section, sub in specs:
        block = case_data.get(section) or {}
        if section == "downloaded_data":
            group = block.get(sub) or []
            rels.extend(group if isinstance(group, list) else [group])
        elif sub is None:
            rels.extend(block.keys())
        else:
            rels.extend(e.get(sub) for e in block.values() if isinstance(e, dict))

    paths: List[Path] = []
    for rel in rels:
        if not rel:
            continue
        path = Path(str(rel).replace("\\", "/"))
        path = path if path.is_absolute() else Path(case_dir) / path
        if path.is_file() and path not in paths:
            paths.append(path)
    return sorted(paths)


def _folder_size(path: str) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return total


def _case_folders() -> List[dict]:
    """
    Every Case_{origin}_{timestamp} folder under DATA_PROCESSING, newest first by the
    timestamp in its name (all origins together), with ``created_at`` and whether a
    pipeline status is "running" from its case_info.json. Other folders are ignored.
    """
    cases = []
    for path in glob.glob(os.path.join(DATA_PROCESSING, "Case_*")):
        name = os.path.basename(path)
        origin, sep, stamp = name[len("Case_"):].partition("_")
        if not os.path.isdir(path) or origin not in CASE_ORIGINS or not sep:
            continue
        try:
            info = read_case_info(name)
        except (OSError, ValueError):
            info = {}
        status = info.get("pipeline_status") or {}
        running = any(isinstance(s, dict) and s.get("state") == "running" for s in status.values())
        cases.append({"case_name": name, "origin": origin, "stamp": stamp, "path": path,
                      "created_at": info.get("created_at"), "running": running})
    # The timestamp suffix sorts chronologically as text.
    cases.sort(key=lambda c: c["stamp"], reverse=True)
    return cases


def _created(case: dict) -> datetime:
    """When the case was created: case_info ``created_at``, else the folder's mtime."""
    try:
        created = datetime.fromisoformat(case["created_at"])
        return created if created.tzinfo else created.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return datetime.fromtimestamp(os.path.getmtime(case["path"]), timezone.utc)


def delete_old_cases(keep: int = 10, dry_run: bool = True,
                     running_grace_hours: float = RUNNING_GRACE_HOURS,
                     origin: Optional[str] = None) -> dict:
    """
    Delete every case folder except the ``keep`` newest, to free space on
    DATA_PROCESSING. With ``origin`` only cases of that origin are considered and
    ``keep`` counts within it; without it, all origins together. A case with a
    "running" pipeline status created less than ``running_grace_hours`` ago is
    skipped. Only Case_{origin}_* folders are touched. With ``dry_run`` nothing is
    deleted: "deleted" lists what would be.

    Returns {root, dry_run, keep, origin, total, kept, deleted [{case_name,
    created_at, size_bytes}], skipped [{case_name, reason}], failed [{case_name,
    error}], freed_bytes, freed_gb}.
    """
    if keep < 0:
        raise ValueError("keep must be 0 or more")
    if origin is not None:
        _validate_origin(origin)
    cases = [c for c in _case_folders() if origin is None or c["origin"] == origin]
    now = datetime.now(timezone.utc)
    deleted, skipped, failed = [], [], []
    for case in cases[keep:]:
        if case["running"] and now - _created(case) < timedelta(hours=running_grace_hours):
            skipped.append({"case_name": case["case_name"],
                            "reason": f"running, created less than {running_grace_hours} h ago"})
            continue
        size = _folder_size(case["path"])
        if not dry_run:
            try:
                shutil.rmtree(case["path"])
            except OSError as exc:
                log.warning("[Cleanup] Could not delete %s: %s", case["path"], exc)
                failed.append({"case_name": case["case_name"], "error": str(exc)})
                continue
            log.info("[Cleanup] Deleted %s (%d bytes)", case["case_name"], size)
        deleted.append({"case_name": case["case_name"], "created_at": case["created_at"],
                        "size_bytes": size})
    freed = sum(d["size_bytes"] for d in deleted)
    return {
        "root": DATA_PROCESSING,
        "dry_run": dry_run,
        "keep": keep,
        "origin": origin,
        "total": len(cases),
        "kept": [c["case_name"] for c in cases[:keep]],
        "deleted": deleted,
        "skipped": skipped,
        "failed": failed,
        "freed_bytes": freed,
        "freed_gb": round(freed / 1024 ** 3, 2),
    }
