"""
Create a new forensic case and fill it with its source data.

Case creation is split into separate steps so every entry point can run them in
order and add its own work in between:

    create_case(origin, source, trigger)    case folder + case_info.json, then the Grafana
                                            dashboard in the background (not waited for)
    acquire_case_data(origin, source, ...)  the source's plan (utils_case_acquisition):
                                            test data set / SIEM / queue message STIX
    start_case_pipeline_thread(...)         (case_pipeline) run the analysis stages

``/func/trigger_case`` runs the three back to back. The RabbitMQ consumer
(utils_communication/rabbitmq_communication.py) passes the message's STIX objects
to acquire_case_data, so they are written as part of acquisition, before the
pipeline can start.

If any part of acquisition fails, acquire_case_data records it in
pipeline_status ("acquisition" and "overall" failed) and raises: the caller must
not start the pipeline.

Kept apart from case_management.py because data_download / siem_queries import
case_management, which would make this a circular import.
"""

import os
import time
from typing import List, Optional

from utils.utils_grafana.case_dashboards import start_case_dashboard_thread
from utils.utils_case_acquisition.acquire import acquire_case
from utils.utils_general.case_management import (
    FA_VERSION, create_case_dir, record_case_output, utc_now, write_case_info,
)


def create_case(origin: str, source: str, trigger: dict) -> dict:
    """
    Create a new case: its folder and case_info.json (CASE_INFO_TEMPLATE filled
    with origin, source and trigger), and start creating its Grafana dashboard in
    the background. Does not acquire data or start the pipeline.

    Returns {case_name, case_timestamp, case_dir, case_file, case_data}.
    """
    # Create a dedicated folder for this case. create_case_dir names it
    # Case_{origin}_{timestamp} and generates the timestamp itself.
    output_dir = create_case_dir(origin)
    case_name = os.path.basename(output_dir)

    case_data = write_case_info(
        output_dir,
        case_name=case_name,
        origin=origin,
        source=source,
        created_at=utc_now(),
        trigger={**trigger, "fa_version": FA_VERSION},
    )

    # The case's Grafana dashboard is created in the background once case_info.json
    # exists; the thread fills the "grafana" section (dashboard uid/url, or the error).
    # Nothing waits for it, so Grafana can never delay or fail the case.
    start_case_dashboard_thread(case_name, origin)

    # Timestamp suffix of the just-created case (Case_{origin}_{timestamp}),
    # used to target this exact case downstream rather than "latest".
    case_timestamp = case_name[len(f"Case_{origin}_"):]

    return {
        "case_name": case_name,
        "case_timestamp": case_timestamp,
        "case_dir": output_dir,
        "case_file": os.path.join(output_dir, "case_info.json"),
        "case_data": case_data,
    }


def acquire_case_data(origin: str, source: str, case_timestamp: str,
                      local_data_folder: Optional[str] = None,
                      message_objects: Optional[List[dict]] = None,
                      run_id: Optional[str] = None,
                      message_queue: str = "doa_fa",
                      message_body: Optional[bytes] = None) -> None:
    """
    Fill the case Case_{origin}_{case_timestamp} with its source data: runs the
    source's plan (utils_case_acquisition: plans.py says which folder comes from
    where, acquire.acquire_case runs it and writes downloaded_data once).
    ``local_data_folder`` picks the test data set (default TEST_DATA_FOLDER);
    ``message_objects`` / ``run_id`` / ``message_queue`` are the RabbitMQ message
    whose STIX a doa case carries; ``message_body`` is the message an aite case
    saves as it is.

    The outcome is recorded in pipeline_status["acquisition"] (with the plan's
    details, if any). On any failure "overall" is set to failed too and the
    exception is re-raised, so the caller does not start the pipeline.
    """
    case_name = f"Case_{origin}_{case_timestamp}"
    start = time.perf_counter()
    try:
        details = acquire_case(origin, source, case_timestamp,
                               local_data_folder=local_data_folder,
                               message_objects=message_objects, run_id=run_id,
                               message_queue=message_queue, message_body=message_body)
    except Exception as e:
        duration = round(time.perf_counter() - start, 2)
        record_case_output(case_name, "pipeline_status", "acquisition",
                           {"state": "failed", "error": str(e), "duration_seconds": duration})
        record_case_output(case_name, "pipeline_status", "overall",
                           {"state": "failed", "failed_stages": ["acquisition"]})
        raise

    entry = {"state": "done", "duration_seconds": round(time.perf_counter() - start, 2)}
    if details:
        entry["details"] = details
    record_case_output(case_name, "pipeline_status", "acquisition", entry)
