"""
Single entry point for filling a new case with its data: run the source's plan
(plans.py), step by step with the providers in
utils_communication/case_data_providers.py, then write case_info.json once:
"downloaded_data" (every group the steps produced, replacing that block), the
"trigger" fields a step returned (the queue message's STIX), and, for plans that
ask for it, the details of where each part came from (returned, recorded by
case_creation.acquire_case_data in pipeline_status["acquisition"]).

If a step fails nothing is written to case_info.json (files a previous step
already copied stay in the case folder) and the error propagates.
"""

import logging
import os
from typing import List, Optional, Union

from utils.utils_case_acquisition.plans import MESSAGE_RAW, MESSAGE_STIX, PLANS, SIEM, TEST_SET
from utils.utils_communication import case_data_providers as providers
from utils.utils_communication.data_download import resolve_local_data_folder
from utils.utils_general.case_management import get_case_dir, update_case_info

logger = logging.getLogger(__name__)


def acquire_case(origin: str, source: str, case_timestamp: str,
                 local_data_folder: Optional[str] = None,
                 message_objects: Optional[List[dict]] = None,
                 run_id: Optional[str] = None,
                 message_queue: str = "doa_fa",
                 siem_minutes: int = 1,
                 message_body: Optional[Union[bytes, str]] = None) -> Optional[dict]:
    """
    Acquire the data of Case_{origin}_{case_timestamp} with the plan of ``source``.
    ``local_data_folder`` picks the test data set (default TEST_DATA_FOLDER);
    ``message_objects`` / ``run_id`` / ``message_queue`` are the queue message
    whose STIX the case carries; ``message_body`` is a queue message saved as it
    is (aite). Returns the plan's details, or None.
    """
    plan = PLANS.get(source)
    if plan is None:
        raise ValueError(f"Unknown data source '{source}'. Valid options: {tuple(PLANS)}")

    for step in plan.steps:
        if step.origins is not None and origin not in step.origins:
            raise ValueError(f"No local test data for origin '{origin}' "
                             f"(only {', '.join(repr(o) for o in step.origins)} has it)")
    uses_test_set = any(s.provider == TEST_SET for s in plan.steps)
    data_folder = resolve_local_data_folder(local_data_folder) if uses_test_set else None

    case_dir = get_case_dir(origin, "specific", case_timestamp)
    case_name = os.path.basename(case_dir)

    groups: dict = {}
    trigger: dict = {}
    notes: dict = {}
    excluded: tuple = ()
    if isinstance(message_body, str):
        message_body = message_body.encode("utf-8")
    has_message = message_objects is not None or message_body is not None
    for step in plan.steps:
        if step.only_with_message and not has_message:
            continue
        if step.provider == SIEM:
            result = providers.fetch_siem(case_dir, siem_minutes, step.optional_if_unconfigured)
        elif step.provider == TEST_SET:
            excluded = tuple(step.exclude_for_origins.get(origin, ()))
            result = providers.copy_test_set(case_dir, data_folder, exclude=excluded)
        elif step.provider == MESSAGE_STIX:
            result = providers.write_message_stix(case_dir, message_objects, run_id or "", message_queue)
        elif step.provider == MESSAGE_RAW:
            result = providers.write_message_raw(case_dir, message_body, run_id or "", message_queue)
        else:
            raise ValueError(f"Unknown provider '{step.provider}' in the plan of '{source}'")
        for group, paths in result["groups"].items():
            groups.setdefault(group, []).extend(paths)
        trigger.update(result["trigger"])
        notes[step.provider] = result

    def _write(case_data):
        case_data["downloaded_data"] = groups
        if trigger:
            case_data["trigger"].update(trigger)

    update_case_info(case_name, _write)

    if not plan.details:
        return None
    details = {}
    if SIEM in notes:
        details["siem"] = notes[SIEM]["note"]
        if notes[SIEM].get("query"):
            details["siem_query"] = notes[SIEM]["query"]
    if TEST_SET in notes:
        details.update(test_data=data_folder, groups=sorted(notes[TEST_SET]["groups"]),
                       stix="from the message" if "stix" in excluded else f"from {data_folder}")
    if MESSAGE_RAW in notes:
        details["message"] = notes[MESSAGE_RAW]["trigger"]["message_path"]
    logger.info("[Acquisition] %s (%s): %s", case_name, source, details)
    return details
