import logging
import os
from typing import List, Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from utils.utils_communication import rabbitmq_communication, siem_calls, test_data_fetch
from utils.utils_communication.data_download import DATA_UNPROCESSED, TEST_DATA_FOLDER
from utils.utils_general import case_management

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/testing")


@router.get("/siem/indexes")
def siem_indexes():
    """List the indexes available on the SIEM."""
    try:
        return siem_calls.list_indexes()
    except Exception as exc:
        logger.exception("SIEM list indexes failed")
        raise HTTPException(status_code=502, detail=str(exc))


@router.get("/siem/fields/{index}")
def siem_fields(index: str):
    """List the field names of a SIEM index."""
    try:
        return siem_calls.get_index_fields(index)
    except Exception as exc:
        logger.exception("SIEM get fields failed")
        raise HTTPException(status_code=502, detail=str(exc))


@router.get("/siem/query")
def siem_query(
    index: str = Query(..., description="Index to query, e.g. it6_k8s_process"),
    field: Optional[str] = Query(None, description="Field to filter on (leave empty for no filter)"),
    value: Optional[str] = Query(None, description="Value the field must equal"),
    limit: int = Query(10, ge=1, le=1000),
    hours: int = Query(24, ge=1, description="Look back this many hours"),
):
    """Query a SIEM index, optionally filtering rows where field == value."""
    try:
        if field and value is not None:
            rows = siem_calls.query_index_by_field(index, field, value, limit=limit, hours=hours)
        else:
            rows = siem_calls.query_index(index, limit=limit, hours=hours)
    except Exception as exc:
        logger.exception("SIEM query failed")
        raise HTTPException(status_code=502, detail=str(exc))
    return {"count": len(rows), "rows": rows}


@router.get("/siem/raw-query")
def siem_raw_query(
    query: str = Query(..., description="SQL or Collector query, e.g. SELECT * FROM it6_k8s_process LIMIT 5"),
    hours: int = Query(24, ge=1, description="Look back this many hours"),
):
    """Run a query exactly as written and return the raw SIEM response."""
    start, end = siem_calls.iso_window(hours)
    try:
        data, meta = siem_calls.run_query(query, start=start, end=end)
    except Exception as exc:
        logger.exception("SIEM raw query failed")
        raise HTTPException(status_code=502, detail=str(exc))
    return {"meta": meta, "data": data}


# --- RabbitMQ case queues (doa: doa_fa, aite: aite.forensics_analyser.response) ---
# Show what a queue holds and what its consumer did, for environments where
# the cluster and its logs are not accessible.

CHANNEL_QUERY = Query("doa", description="Case queue channel: doa (doa_fa) or aite "
                                         "(aite.forensics_analyser.response)")


def _channel_or_400(channel: str) -> str:
    try:
        return rabbitmq_communication.get_channel(channel).name
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/opencti/status")
def opencti_status_endpoint():
    """OpenCTI: configured (OPENCTI_URL / OPENCTI_TOKEN), reachable, its version and the token's user."""
    from utils.utils_communication.opencti import opencti_status
    return opencti_status()


@router.get("/rabbitmq/status")
def rabbitmq_status(channel: str = CHANNEL_QUERY):
    """
    Case-queue consumer status: whether it is enabled and running, its counters
    (messages received / dropped, cases created, waiting messages skipped at start,
    last error) and the broker's view of the queue (message_count, consumer_count;
    null if the broker is unreachable or the queue does not exist).
    """
    return rabbitmq_communication.get_consumer_status(_channel_or_400(channel))


@router.get("/rabbitmq/peek")
def rabbitmq_peek(
    channel: str = CHANNEL_QUERY,
    queue: Optional[str] = Query(None, description="Queue to inspect (default: the channel's queue)"),
    include_body: bool = Query(True, description="Include the message body"),
):
    """
    Show the first message waiting on the queue without consuming it (it is put
    back, marked redelivered), with a dry run of the channel's parsing: whether it
    would create a case and the run id (doa: also the STIX object types). Usually
    empty while the consumer is running — use /rabbitmq/last-received then.
    """
    channel = _channel_or_400(channel)
    try:
        return rabbitmq_communication.peek_case_queue(queue, include_body, channel)
    except Exception as exc:
        logger.exception("RabbitMQ peek failed")
        raise HTTPException(status_code=502, detail=f"{type(exc).__name__}: {exc}")


@router.get("/rabbitmq/sample")
def rabbitmq_sample(
    channel: str = Query("aite", description="Case queue channel: aite (default) or doa"),
    count: int = Query(200, ge=1, le=2000, description="Messages to read from the head of the queue"),
    examples: bool = Query(True, description="Include one example per (status, evidence kind)"),
):
    """
    Read up to ``count`` messages without removing them (all are put back, marked
    redelivered) and summarise the results they carry: status, query, the report's
    STIX object types, evidence kinds, severities, pattern fields, hosts and how
    often the same finding repeats, plus one example per (status, kind). Run it
    with the consumer off: while the messages are held, no consumer gets them.
    """
    channel = _channel_or_400(channel)
    try:
        return rabbitmq_communication.survey_queue(count, channel, examples)
    except Exception as exc:
        logger.exception("RabbitMQ sample failed")
        raise HTTPException(status_code=502, detail=f"{type(exc).__name__}: {exc}")


@router.get("/rabbitmq/last-received")
def rabbitmq_last_received(
    channel: str = CHANNEL_QUERY,
    include_body: bool = Query(True, description="Include the message body"),
):
    """
    The last message the channel's consumer took from the queue: when it arrived,
    the parsing result, the outcome (case created / dropped and why) and the body.
    """
    record = rabbitmq_communication.read_last_message(include_body, _channel_or_400(channel))
    if record is None:
        raise HTTPException(status_code=404, detail="The consumer has not received any message yet")
    return record


@router.post("/rabbitmq/send-example-rule")
def rabbitmq_send_example_rule():
    """
    Send the example Sigma rule ({DATA_UNPROCESSED_PATH}/{TEST_DATA_FOLDER}/rules/
    rule_example.yaml) to the rules queue (fa-rules), exactly as the end of a doa
    case sends its rules: the YAML text as the body, one rule per message.
    The response includes the rule text that was sent.
    """
    path = os.path.join(DATA_UNPROCESSED, TEST_DATA_FOLDER, "rules", "rule_example.yaml")
    if not os.path.isfile(path):
        raise HTTPException(status_code=404, detail=f"Example rule not found: {path}")
    with open(path, encoding="utf-8") as f:
        rule_yaml = f.read()
    try:
        rabbitmq_communication.publish_rule(rule_yaml, headers={"x_source_file": "rule_example.yaml"})
    except Exception as exc:
        logger.exception("Sending the example rule failed")
        raise HTTPException(status_code=502, detail=f"{type(exc).__name__}: {exc}")
    return {"status": "sent", "queue": rabbitmq_communication.RULES_QUEUE,
            "file": path, "bytes": len(rule_yaml.encode("utf-8")), "rule": rule_yaml}


# ---------------------------------------------------------------------------
# Test data sets (DataUnprocessed/wp4_grafana_data/<set>) from the package
# registry. Open like the rest of the API (see pipeline_known_issues.md).
# ---------------------------------------------------------------------------


class TestDataDownloadRequest(BaseModel):
    sets: List[str] = Field(..., description='Set names, e.g. ["use_case_1_sqli"], or ["all"] '
                                             'for every set in TEST_DATA_SETS')
    version: Optional[str] = Field(default=None, description="Package version; default TEST_DATA_VERSION")
    force: bool = Field(default=False, description="Download even if the set is present "
                                                   "(also replaces a local folder without marker)")


@router.get("/test-data")
def test_data_status():
    """Installed test data sets (version, or "local" without marker) and the current/last download job."""
    return {
        "root": str(test_data_fetch.data_root()),
        "registry_configured": test_data_fetch.registry_configured(),
        "configured_sets": test_data_fetch.TEST_DATA_SETS,
        "version": test_data_fetch.TEST_DATA_VERSION,
        "installed": test_data_fetch.installed_sets(),
        "job": test_data_fetch.job_status(),
        "attack_filter_model": {"version": test_data_fetch.ATTACK_FILTER_MODEL_VERSION,
                                "download": test_data_fetch.model_status()},
    }


@router.post("/test-data/download", status_code=202)
def test_data_download(req: TestDataDownloadRequest):
    """
    Start downloading test data sets from the package registry in the background
    (one job at a time; follow it with GET /testing/test-data). A set already at the
    requested version, or a local folder without marker, is skipped unless ``force``.
    """
    if not test_data_fetch.registry_configured():
        raise HTTPException(status_code=503, detail="Registry credentials not configured "
                                                    "(TEST_DATA_DEPLOY_USER / TEST_DATA_DEPLOY_TOKEN)")
    sets = test_data_fetch.TEST_DATA_SETS if req.sets == ["all"] else req.sets
    try:
        return test_data_fetch.start_job(sets, req.version or test_data_fetch.TEST_DATA_VERSION,
                                         req.force, on_fetched=after_test_data_fetched)
    except test_data_fetch.JobRunning as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


def after_test_data_fetched(name: str) -> None:
    """After a set is downloaded: the default set also feeds the Elasticsearch sample data."""
    folder = os.path.join(DATA_UNPROCESSED, TEST_DATA_FOLDER)
    if os.path.basename(TEST_DATA_FOLDER) == name and os.path.isdir(folder):
        from utils.utils_elastic.data_uploader import upload_folder_data_to_elasticsearch
        logger.info("[TestData] Uploading %s to Elasticsearch", folder)
        upload_folder_data_to_elasticsearch(folder)


@router.post("/cases/cleanup")
def cases_cleanup(
    keep: int = Query(10, ge=0, description="Number of newest cases to keep (within origin if given, "
                                            "else all origins together)"),
    dry_run: bool = Query(True, description="Only list what would be deleted; set false to delete"),
    origin: Optional[str] = Query(None, description="Only cases of this origin (trust, cti, test, doa, "
                                                    "aite); keep counts within it"),
):
    """
    Free space on the case volume (DATA_PROCESSING_PATH): delete every Case_* folder
    except the ``keep`` newest. With ``origin`` only that origin's cases are
    considered (others are never touched); without it, all origins together. A case
    marked "running" that was created in the last RUNNING_GRACE_HOURS (6) hours is
    skipped; other folders (Frigate_test_*, _experiments, reports, ...) are never
    touched. With the default ``dry_run=true`` nothing is deleted and "deleted" lists
    what would be. An unknown origin is a 400.
    """
    try:
        return case_management.delete_old_cases(keep=keep, dry_run=dry_run, origin=origin)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
