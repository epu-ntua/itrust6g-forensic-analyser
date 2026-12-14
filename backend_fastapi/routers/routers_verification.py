"""
/verification: the values of the integration validation table (D6.2 §3.3.5.2,
Table 3-11, FA-01 … FA-06) for forensic cases, read from what each case recorded.
Read-only; see utils/utils_general/verification.py for where every field comes from.
"""

from typing import List, Literal, Optional, Union

from fastapi import APIRouter, HTTPException, Path, Query

from utils.utils_general import verification as ve
from utils.utils_general.verification import (
    CaseListItem, VerificationRecord, VerificationRow, build_record, find_cases_by_run, list_cases, to_rows,
)

router = APIRouter(prefix="/verification")

FORMAT_QUERY = Query("json", description="json: the nested record(s); rows: flat rows, one per "
                                         "(x_run_id, case_id, test_id), columns = verification.ROW_COLUMNS")
LIVE_QUERY = Query(True, description="Run the live checks (RabbitMQ queue counts, OpenCTI lookups), each "
                                     f"bounded by {ve.LIVE_TIMEOUT:g}s; false: only what the case recorded")

_RUN = "16fbd483-ef19-4934-8535-f2550103b52d"
_CASE = "Case_doa_20261019_170902_0d5d81"
_T = "2026-10-19T17:09:02.114233Z"

EXAMPLE_RECORD = {
    "meta": {"fa_version": "registry.pdmfc.com/it6/ntua/forensic-analyser-apps/app:ea118ce0f1",
             "generated_at_utc": "2026-10-26T09:00:00.000000Z", "case_id": _CASE,
             "case_created_at_utc": _T, "trigger_type": "doa", "x_run_ids": [_RUN],
             "x_run_id_source": [
                 {"x_run_id": _RUN, "object_type": "bundle",
                  "object_id": "bundle--54a0c51c-b305-5056-8eb6-37e03d4ff1b5", "where": "message"},
                 {"x_run_id": _RUN, "object_type": "report",
                  "object_id": "report--da1b6f06-d068-5f80-9f8b-34be7c8d4a4a", "where": "message"}]},
    "fa_01_doa_trigger": {"status": "exercised", "queue": "doa_fa",
                          "input_bundle_id": "bundle--54a0c51c-b305-5056-8eb6-37e03d4ff1b5",
                          "consumed_at_utc": _T, "case_opened": True, "baseline_object_count": 62,
                          "input_report_ids": ["report--da1b6f06-d068-5f80-9f8b-34be7c8d4a4a"]},
    "fa_02_aite_trigger": {"status": "not_exercised", "queue": "aite.forensics_analyser.response"},
    "fa_03_siem_evidence": {
        "status": "exercised", "siem_endpoint": "https://siem.example/api", "index": "it6_k8s",
        "window_start_utc": "2026-10-19T17:08:02.500000Z", "window_end_utc": "2026-10-19T17:09:02.500000Z",
        "query_issued_at_utc": "2026-10-19T17:09:02.500000Z", "records_total": 412,
        "records_by_source": {"frigate-6d9f7c9b8-x2kq4": 412},
        "artifact_files": [{"path_in_case": "siem/frigate.json", "type": "app_log", "records": 412,
                            "records_note": None, "sha256": "9f2c…(64 hex)"},
                           {"path_in_case": "pcap/capture-sqli.pcap", "type": "pcap", "records": 18233,
                            "records_note": None, "sha256": "41ab…(64 hex)"}]},
    "fa_04_analysis": {
        "status": "exercised", "dpi_analyzers": ["sqli"], "attack_types": ["DPI: SQL Injection Payload"],
        "dpi_payload_events": 1358, "attacker_ips": ["10.5.16.100"], "attacker_ip_count": 1,
        "targets": ["10.244.52.87"], "target_count": 1,
        "indicators": [{"stix_id": "indicator--0c7e…", "pattern_type": "stix", "attacker_ip": "10.5.16.100"}],
        "sightings": [{"stix_id": "sighting--5d1a…", "sighting_of_ref": "indicator--0c7e…"}],
        "enrichment_model": "markusbayer/CySecBERT", "enrichment_model_version": "a1b2c3d4…"},
    "fa_05_sigma": {
        "status": "exercised", "queue": "fa-rules",
        "rules": [{"sigma_rule_id": "0d898dc2-a9c7-4932-b95c-1cd495d6f3fe", "title": "SQL Injection Login Attempt",
                   "rule_source": "dpi", "source_indicator_id": "indicator--0c7e…", "valid": True,
                   "validation_error": None, "rule_file": "output/rules/eve.attacks__capture-sqli_sqli__rule01.yml",
                   "published": True, "published_at_utc": "2026-10-19T17:41:12.020000Z",
                   "amqp_message_id": "3b0e5a52-9d5f-4b1e-8d55-0f2b2a7c9e11"}],
        "rules_generated": 1, "rules_valid": 1, "rules_published": 1,
        "validator": ve.SIGMA_VALIDATOR, "validator_version": None, "rules_queue_consumers": 0,
        "siem_ingestion": "not_exercised",
        "siem_ingestion_note": "0 consumer(s) on fa-rules now; the FA cannot see whether the SIEM loaded the "
                               "rules: needs confirmation from the SIEM side"},
    "fa_06_cti": {"status": "not_exercised", "import_status": "not_sent"},
    "status_summary": {
        "FA-01": {"test_id": "FA-01", "status": "Functionally validated",
                  "observed": f"Bundle bundle--54a0c51c-b305-5056-8eb6-37e03d4ff1b5 consumed from doa_fa at {_T}; "
                              f"case {_CASE} opened with 62 STIX objects; acquisition done, pipeline done",
                  "interface": ve.TESTS["FA-01"][0], "expected_outcome": ve.TESTS["FA-01"][1],
                  "input_ref": "bundle--54a0c51c-b305-5056-8eb6-37e03d4ff1b5",
                  "evidence_ref": f"stix/doa_fa_{_RUN}.json", "timestamp_utc": _T}},
    "warnings": [],
}

EXAMPLE_ROWS = [{
    "x_run_id": _RUN, "case_id": _CASE, "test_id": "FA-01", "interface": ve.TESTS["FA-01"][0],
    "input_ref": "bundle--54a0c51c-b305-5056-8eb6-37e03d4ff1b5", "expected_outcome": ve.TESTS["FA-01"][1],
    "observed_outcome": EXAMPLE_RECORD["status_summary"]["FA-01"]["observed"],
    "evidence_ref": f"stix/doa_fa_{_RUN}.json", "status": "Functionally validated", "timestamp_utc": _T,
    "fa_version": EXAMPLE_RECORD["meta"]["fa_version"],
}]


def _examples(record_example, rows_example) -> dict:
    return {200: {"content": {"application/json": {"examples": {
        "json": {"summary": "format=json", "value": record_example},
        "rows": {"summary": "format=rows", "value": rows_example},
    }}}}, 404: {"description": "Unknown case / no case with that x_run_id"}}


@router.get("/cases", response_model=List[CaseListItem])
def verification_cases(
    limit: int = Query(50, ge=1, le=1000, description="Newest cases to list"),
    origin: Optional[str] = Query(None, description="Only this origin (doa, aite, test, trust, cti)"),
):
    """The newest cases, to pick one: case_id, origin, trigger type, x_run_ids, created_at."""
    return list_cases(limit, origin)


@router.get("/cases/{case_id}", response_model=Union[VerificationRecord, List[VerificationRow]],
            responses=_examples(EXAMPLE_RECORD, EXAMPLE_ROWS))
def verification_case(
    case_id: str = Path(..., description="Full case folder name, e.g. Case_doa_20261019_170902_0d5d81"),
    format: Literal["json", "rows"] = FORMAT_QUERY,
    live: bool = LIVE_QUERY,
):
    """
    The verification record of one case for tests FA-01 … FA-06: identifiers, values,
    a status per test and a one-line observed outcome. Unavailable values are null;
    fallbacks for older cases are in warnings.
    """
    try:
        record = build_record(case_id, live)
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return to_rows(record) if format == "rows" else record


@router.get("/runs/{x_run_id}", response_model=Union[List[VerificationRecord], List[VerificationRow]],
            responses=_examples([EXAMPLE_RECORD], EXAMPLE_ROWS))
def verification_run(
    x_run_id: str = Path(..., description="Upstream run id (STIX x_run_id), e.g. "
                                          "16fbd483-ef19-4934-8535-f2550103b52d or 15567262"),
    format: Literal["json", "rows"] = FORMAT_QUERY,
    live: bool = LIVE_QUERY,
):
    """
    The verification records of every case whose trigger message carried this x_run_id
    (newest first). With format=rows, only the rows of this x_run_id.
    """
    cases = find_cases_by_run(x_run_id)
    if not cases:
        raise HTTPException(status_code=404, detail=f"No case with x_run_id {x_run_id!r}")
    records = [build_record(c, live) for c in cases]
    if format == "rows":
        return [row for r in records for row in to_rows(r) if row.x_run_id == x_run_id]
    return records
