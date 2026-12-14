"""Tests for the verification record (/verification, FA-01 … FA-06) and x_run_id handling.

Cases are written to a temp DATA_PROCESSING; the broker and OpenCTI are mocked.
Run from backend_fastapi/:  python -m pytest -q tests/test_verification.py
"""
import json
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from routers import routers_verification
from utils.utils_communication import rabbitmq as rmq
from utils.utils_communication import rabbitmq_communication as rc
from utils.utils_communication.stix_run_ids import extract_x_run_ids, rule_run_headers, stamp_x_run_ids
from utils.utils_general import case_management as cm
from utils.utils_general import verification as ve

DOA_CASE = "Case_doa_20261019_170902_0d5d81"
RUN_A = "16fbd483-ef19-4934-8535-f2550103b52d"
RUN_B = "15567262"
RULE_YAML = "title: SQLi\nid: 0d898dc2-a9c7-4932-b95c-1cd495d6f3fe\nstatus: experimental\n"


# --- x_run_id extraction -------------------------------------------------------------

def test_one_x_run_id_on_bundle_and_report_is_one_value():
    bundle = {"type": "bundle", "id": "bundle--1", "x_run_id": RUN_A,
              "objects": [{"type": "report", "id": "report--1", "x_run_id": RUN_A},
                          {"type": "ipv4-addr", "id": "ipv4-addr--1"}]}
    found = extract_x_run_ids(bundle)
    assert found["x_run_ids"] == [RUN_A]
    assert [(s["object_type"], s["object_id"]) for s in found["x_run_id_source"]] == [
        ("bundle", "bundle--1"), ("report", "report--1")]


def test_several_x_run_ids_from_objects():
    bundle = {"type": "bundle", "id": "bundle--1", "objects": [
        {"type": "incident", "id": "incident--1", "x_run_id": RUN_A},
        {"type": "observed-data", "id": "observed-data--1", "x_run_id": RUN_B},
        {"type": "indicator", "id": "indicator--1", "x_run_id": RUN_A}]}
    found = extract_x_run_ids(bundle)
    assert found["x_run_ids"] == [RUN_A, RUN_B] and len(found["x_run_id_source"]) == 3


def test_missing_x_run_id_gives_nothing():
    assert extract_x_run_ids({"type": "bundle", "id": "bundle--1",
                              "objects": [{"type": "report", "id": "report--1"}]}) == {
        "x_run_ids": [], "x_run_id_source": []}
    assert extract_x_run_ids(None)["x_run_ids"] == [] and extract_x_run_ids([])["x_run_ids"] == []


def test_aite_message_report_string_is_scanned():
    report = {"type": "bundle", "id": "bundle--r", "objects": [
        {"type": "x-trust-score", "id": "x-trust-score--1", "score": 50, "x_run_id": RUN_B}]}
    found = extract_x_run_ids({"status": "success", "report": json.dumps(report)})
    assert found["x_run_ids"] == [RUN_B] and found["x_run_id_source"][0]["where"] == "message.report"


def test_stamp_and_headers():
    assert stamp_x_run_ids({}, [RUN_A]) == {"x_run_ids": [RUN_A], "x_run_id": RUN_A}
    assert stamp_x_run_ids({}, [RUN_A, RUN_B]) == {"x_run_ids": [RUN_A, RUN_B]}
    assert stamp_x_run_ids({}, []) == {}
    assert rule_run_headers([]) == {"x_run_ids": []}


# --- cases -----------------------------------------------------------------------------

def write_case(root, name, info, files=None):
    case = root / name
    case.mkdir()
    base = json.loads(json.dumps(cm.CASE_INFO_TEMPLATE))
    (case / "case_info.json").write_text(json.dumps({**base, "case_name": name, **info}))
    for rel, content in (files or {}).items():
        (case / rel).parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            (case / rel).write_bytes(content)
        else:
            (case / rel).write_text(content if isinstance(content, str) else json.dumps(content))


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setattr(cm, "DATA_PROCESSING", str(tmp_path))
    monkeypatch.setattr(rmq, "get_queue_status",
                        lambda q: {"queue": q, "message_count": 3, "consumer_count": 1})
    return tmp_path


def _pcap(packets: int) -> bytes:
    header = b"\xd4\xc3\xb2\xa1" + b"\x02\x00\x04\x00" + b"\x00" * 16
    record = (b"\x00" * 8) + (4).to_bytes(4, "little") + (4).to_bytes(4, "little") + b"abcd"
    return header + record * packets


def doa_case(root, name=DOA_CASE, x_run_ids=(RUN_A,), sigma=True, cti=True):
    """A finished doa case: recorded trigger, SIEM query, DPI, correlator, rules and CTI."""
    corr = {"type": "bundle", "id": "bundle--c", "objects": [
        {"type": "indicator", "id": "indicator--1", "pattern": "[ipv4-addr:value = '10.0.0.1']",
         "pattern_type": "stix"},
        {"type": "sighting", "id": "sighting--1", "sighting_of_ref": "indicator--1", "count": 3}]}
    events = "\n".join(json.dumps({"src_ip": ip, "attack_type": "DPI: SQL Injection Payload",
                                   "dpi_evidence": {"target_ip": "10.244.52.87"}})
                       for ip in ("10.0.0.1", "10.0.0.1", "10.0.0.2"))
    sources = [{"x_run_id": r, "object_type": "report", "object_id": "report--1", "where": "message"}
               for r in x_run_ids]
    info = {
        "origin": "doa", "source": "use-case-1-v1", "created_at": "2026-10-19T17:09:02.114233+00:00",
        "trigger": {"type": "rabbitmq", "queue": "doa_fa", "run_id": RUN_A, "message_id": "amqp-in-1",
                    "x_run_ids": list(x_run_ids), "x_run_id_source": sources, "bundle_id": "bundle--doa",
                    "report_ids": ["report--1"], "received_at": "2026-10-19T17:09:02.114233+00:00",
                    "stix_path": "stix/doa_fa_x.json", "object_count": 2, "types": ["report"],
                    "fa_version": "app:abc123"},
        "downloaded_data": {"siem": ["siem/frigate.json"], "pcap": ["pcap/capture-sqli.pcap"],
                            "suricata": ["suricata/eve.json", "suricata/fast.log"]},
        "pipeline_status": {**cm.CASE_INFO_TEMPLATE["pipeline_status"],
                            "acquisition": {"state": "done", "details": {
                                "siem": "frigate: 3 rows (window ...)",
                                "siem_query": {"endpoint": "https://siem.test", "queries": {"frigate": "FROM it6_k8s | x"},
                                               "window_start": "2026-10-19T17:08:02+00:00",
                                               "window_end": "2026-10-19T17:09:02+00:00",
                                               "issued_at": "2026-10-19T17:09:02+00:00", "records": {"frigate": 3}}}},
                            "correlator": {"state": "done", "generated_at": "2026-10-19T17:20:00+00:00"},
                            "overall": {"state": "done", "failed_stages": []}},
        "dpi_output": {"output/dpi/c_sqli.json": {"attack_type": "sqli", "jsonl_path": "output/dpi/c/dpi_events.json"}},
        "correlator_output": {"output/correlator/c.json": {"inputs": []}},
    }
    files = {
        "stix/doa_fa_x.json": {"type": "bundle", "id": "bundle--fa", "objects": [
            {"type": "report", "id": "report--1", "x_run_id": RUN_A}]},
        "siem/frigate.json": [{"_time": "t", "pod_name": "frigate-0"}, {"_time": "t", "pod_name": "frigate-0"},
                              {"_time": "t", "pod_name": "frigate-1"}],
        "pcap/capture-sqli.pcap": _pcap(5),
        "suricata/eve.json": '{"a": 1}\n{"a": 2}\n',
        "suricata/fast.log": "line\n",
        "output/dpi/c/dpi_events.json": events,
        "output/correlator/c.json": corr,
    }
    if sigma:
        info["sigmagen_output"] = {"output/sigma/c_sigma.json": {"rules_generated": 2, "valid_rules": 1}}
        files["output/sigma/c_sigma.json"] = [{"indicator_id": "indicator--1", "rules": [
            {"yaml": RULE_YAML, "title": "SQLi", "valid": True, "validation_errors": []},
            {"yaml": "title: bad\n", "title": "bad", "valid": False,
             "validation_errors": ["missing logsource", "missing detection"]}]}]
        info["publish_rules_output"] = {"output/rules/c__rule01.yml": {
            "sent": True, "sigma_rule_id": "0d898dc2-a9c7-4932-b95c-1cd495d6f3fe",
            "published_at": "2026-10-19T17:41:12+00:00", "amqp_message_id": "amqp-out-1"}}
    if cti:
        info["sco_classifier_output"] = {"output/sco/x.json": {"model": "markusbayer/CySecBERT",
                                                               "model_revision": "rev1"}}
        info["publish_cti_output"] = {"output/cti/opencti_bundle.json": {
            "opencti_url": "http://opencti.test", "bundle_id": "bundle--cti", "report_id": "report--fa",
            "sent": True, "imported_at": "2026-10-19T17:42:00+00:00", "error": None,
            "input_report_ids": ["report--1"],
            "imported_ids": [{"stix_id": "indicator--9", "type": "indicator"}]}}
        files["output/cti/opencti_bundle.json"] = {"type": "bundle", "id": "bundle--cti", "objects": []}
    write_case(root, name, info, files)
    return name


def test_full_doa_case(root):
    record = ve.build_record(doa_case(root), live=True)
    assert record.meta.case_id == DOA_CASE and record.meta.trigger_type == "doa"
    assert record.meta.x_run_ids == [RUN_A] and record.meta.fa_version == "app:abc123"
    assert record.meta.case_created_at_utc == "2026-10-19T17:09:02.114233Z"
    f1 = record.fa_01_doa_trigger
    assert (f1.input_bundle_id, f1.baseline_object_count, f1.input_report_ids) == ("bundle--doa", 2, ["report--1"])
    assert record.fa_02_aite_trigger.status == "not_exercised"
    f3 = record.fa_03_siem_evidence
    assert (f3.index, f3.records_total, f3.records_by_source) == ("it6_k8s", 3, {"frigate-0": 2, "frigate-1": 1})
    assert f3.window_end_utc == "2026-10-19T17:09:02Z"
    files = {a.path_in_case: a for a in f3.artifact_files}
    assert files["pcap/capture-sqli.pcap"].records == 5 and files["suricata/eve.json"].type == "eve"
    assert len(files["siem/frigate.json"].sha256) == 64
    f4 = record.fa_04_analysis
    assert (f4.dpi_payload_events, f4.attacker_ip_count, f4.targets) == (3, 2, ["10.244.52.87"])
    assert f4.indicators[0].attacker_ip == "10.0.0.1" and f4.sightings[0].sighting_of_ref == "indicator--1"
    assert (f4.enrichment_model, f4.enrichment_model_version) == ("markusbayer/CySecBERT", "rev1")
    f5 = record.fa_05_sigma
    assert (f5.rules_generated, f5.rules_valid, f5.rules_published) == (2, 1, 1)
    valid, invalid = f5.rules
    assert valid.amqp_message_id == "amqp-out-1" and valid.published_at_utc == "2026-10-19T17:41:12Z"
    assert valid.sigma_rule_id == "0d898dc2-a9c7-4932-b95c-1cd495d6f3fe"
    assert invalid.validation_error == "missing logsource; missing detection" and not invalid.published
    assert f5.siem_ingestion == "not_exercised" and f5.rules_queue_consumers == 1
    f6 = record.fa_06_cti
    assert (f6.forensic_bundle_id, f6.linked_incident_id, f6.import_status) == ("bundle--cti", "report--1", "imported")
    summary = {k: v.status for k, v in record.status_summary.items()}
    assert summary == {"FA-01": "Functionally validated", "FA-02": "Not exercised",
                       "FA-03": "Functionally validated", "FA-04": "Functionally validated",
                       "FA-05": "Publication tested", "FA-06": "Publication tested"}
    assert record.warnings == []


def test_case_without_sigma_or_cti(root):
    record = ve.build_record(doa_case(root, sigma=False, cti=False), live=False)
    f5, f6 = record.fa_05_sigma, record.fa_06_cti
    assert f5.status == "not_exercised" and f5.rules == [] and "rules" in f5.null_reasons
    assert f6.status == "not_exercised" and f6.forensic_bundle_id is None and "all" in f6.null_reasons
    assert record.fa_04_analysis.enrichment_model is None
    assert "enrichment_model" in record.fa_04_analysis.null_reasons
    assert record.status_summary["FA-05"].status == "Not exercised"
    assert record.status_summary["FA-06"].status == "Not exercised"


def test_case_with_nothing_to_send_to_cti(root):
    name = doa_case(root, sigma=False, cti=False)
    cm.record_case_output(name, "publish_cti_output", "output/cti/opencti_bundle.json",
                          {"inputs": [], "sent": False, "reason": "no STIX Builder output",
                           "bundle_written": False})
    f6 = ve.build_record(name, live=False).fa_06_cti
    assert f6.status == "not_exercised" and "no STIX Builder output" in f6.null_reasons["all"]


def test_sco_state_is_read_from_the_stix_builder_steps():
    info = {"pipeline_status": {"stix_builder": {"state": "done",
                                                 "steps": {"sco_classifier": {"state": "skipped"}}}}}
    assert ve._sco_state(info) == "skipped"
    assert ve._sco_state({"pipeline_status": {"sco_classifier": {"state": "failed"}}}) == "failed"


def test_api_case_has_no_x_run_id_and_never_the_case_id(root):
    name = "Case_test_20261022_151229_281278"
    write_case(root, name, {"origin": "test", "source": "manual", "trigger": {"type": "api"}})
    record = ve.build_record(name, live=False)
    assert record.meta.x_run_ids == [] and record.meta.trigger_type is None
    assert any("x_run_ids empty" in w for w in record.warnings)
    assert all(s.status == "Not exercised" for s in record.status_summary.values())
    assert [r.x_run_id for r in ve.to_rows(record)] == [None] * 6


def test_legacy_case_reads_x_run_ids_from_saved_bundle(root):
    name = doa_case(root)
    info = json.loads((root / name / "case_info.json").read_text())
    for key in ("x_run_ids", "x_run_id_source", "report_ids"):
        info["trigger"].pop(key)
    (root / name / "case_info.json").write_text(json.dumps(info))
    record = ve.build_record(name, live=False)
    assert record.meta.x_run_ids == [RUN_A]
    assert record.meta.x_run_id_source[0].object_id == "report--1"
    assert any("predates x_run_id recording" in w for w in record.warnings)


def test_rows_format(root):
    record = ve.build_record(doa_case(root, x_run_ids=(RUN_A, RUN_B)), live=False)
    rows = ve.to_rows(record)
    assert len(rows) == 12 and [r.x_run_id for r in rows[::6]] == [RUN_A, RUN_B]
    for row in rows:
        data = row.model_dump()
        assert tuple(data) == ve.ROW_COLUMNS
        assert all(v is None or isinstance(v, str) for v in data.values())
        if data["timestamp_utc"]:
            assert data["timestamp_utc"].endswith("Z")
    assert rows[0].case_id == DOA_CASE and rows[0].test_id == "FA-01"


def test_live_check_times_out_to_null(root, monkeypatch):
    monkeypatch.setattr(ve, "LIVE_TIMEOUT", 0.1)
    monkeypatch.setattr(rmq, "get_queue_status", lambda q: time.sleep(1))
    f5 = ve.build_record(doa_case(root), live=True).fa_05_sigma
    assert f5.rules_queue_consumers is None and "no answer within" in f5.null_reasons["rules_queue_consumers"]


def test_find_and_list_by_run(root):
    doa_case(root)
    doa_case(root, "Case_doa_20261020_100000_aaaaaa", x_run_ids=(RUN_B,))
    assert ve.find_cases_by_run(RUN_B) == ["Case_doa_20261020_100000_aaaaaa"]
    assert [c.case_id for c in ve.list_cases()] == ["Case_doa_20261020_100000_aaaaaa", DOA_CASE]


def test_unknown_or_bad_case_id(root):
    for bad in ("Case_doa_nope", "../etc", "Case_doa_1/../../x"):
        with pytest.raises(FileNotFoundError):
            ve.build_record(bad)


# --- endpoints ---------------------------------------------------------------------------

@pytest.fixture
def client(root):
    app = FastAPI()
    app.include_router(routers_verification.router)
    return TestClient(app)


def test_endpoints(client, root):
    doa_case(root)
    record = client.get(f"/verification/cases/{DOA_CASE}?live=false").json()
    assert record["meta"]["x_run_ids"] == [RUN_A]
    assert all("null_reasons" not in section for section in record.values() if isinstance(section, dict))
    assert "null_reasons" not in client.get(f"/verification/runs/{RUN_A}?live=false").json()[0]["fa_05_sigma"]
    rows = client.get(f"/verification/cases/{DOA_CASE}?format=rows&live=false").json()
    assert len(rows) == 6 and list(rows[0]) == list(ve.ROW_COLUMNS)
    assert len(client.get(f"/verification/runs/{RUN_A}?live=false").json()) == 1
    assert client.get("/verification/runs/nope").status_code == 404
    assert client.get("/verification/cases/Case_doa_nope").status_code == 404
    assert client.get("/verification/cases").json()[0]["case_id"] == DOA_CASE
    paths = client.get("/openapi.json").json()["paths"]
    assert {"/verification/cases", "/verification/cases/{case_id}", "/verification/runs/{x_run_id}"} <= set(paths)


def test_docs_examples_match_the_models():
    ve.VerificationRecord.model_validate(routers_verification.EXAMPLE_RECORD)
    for row in routers_verification.EXAMPLE_ROWS:
        ve.VerificationRow.model_validate(row)


# --- what the pipeline now records -------------------------------------------------------

def test_published_rules_carry_x_run_ids_and_message_ids(root, monkeypatch):
    sent = []
    monkeypatch.setattr(rc, "publish_message", lambda q, body, properties=None, **kw: sent.append(properties))
    name = doa_case(root, x_run_ids=(RUN_A,))
    rc.publish_case_rules("doa", "specific", name[len("Case_doa_"):], send=True)
    headers = sent[0]["headers"]
    assert headers["x_run_id"] == RUN_A and headers["x_run_ids"] == [RUN_A]
    assert headers["x_sigma_rule_id"] == "0d898dc2-a9c7-4932-b95c-1cd495d6f3fe"
    entry = cm.read_case_info(name)["publish_rules_output"]["output/rules/c__rule01.yml"]
    assert entry["amqp_message_id"] == sent[0]["message_id"] and entry["published_at"]


def test_api_case_rules_do_not_use_the_case_name_as_run_id(root, monkeypatch):
    sent = []
    monkeypatch.setattr(rc, "publish_message", lambda q, body, properties=None, **kw: sent.append(properties))
    name = doa_case(root, x_run_ids=())
    rc.publish_case_rules("doa", "specific", name[len("Case_doa_"):], send=True)
    assert "x_run_id" not in sent[0]["headers"] and sent[0]["headers"]["x_run_ids"] == []
