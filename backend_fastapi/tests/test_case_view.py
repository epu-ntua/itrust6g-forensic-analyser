"""Tests for the read-only case views behind the Grafana dashboards, and for the
background creation of a case's dashboard.

Run from backend_fastapi/:  python -m pytest -q tests/test_case_view.py
"""
import json
import threading
import time

import pytest

from utils.utils_general import case_management as cm
from utils.utils_grafana import case_dashboards as cd
from utils.utils_grafana import case_view as cv

CASE = "Case_test_20261101_100000_abcdef"

EVE = [
    {"timestamp": "2026-09-25T12:00:00+0100", "event_type": "alert", "src_ip": "10.0.0.1",
     "dest_ip": "10.0.0.9", "dest_port": 80, "proto": "TCP",
     "alert": {"signature": "SQLi attempt", "category": "Web Attack", "severity": 1}},
    {"timestamp": "2026-09-25T12:00:01+0100", "event_type": "flow", "src_ip": "10.0.0.2",
     "dest_ip": "10.0.0.8", "dest_port": 22, "proto": "TCP"},
    {"timestamp": "2026-09-25T12:00:02+0100", "event_type": "stats", "stats": {"uptime": 3}},
]
FAST = ("09/25/2026-12:23:39.750418  [**] [1:2200074:2] SURICATA TCPv4 invalid checksum [**] "
        "[Classification: Generic Protocol Command Decode] [Priority: 3] {TCP} 10.0.0.1:48024 -> 10.0.0.9:6379\n"
        "09/25/2026-12:23:40.000000  [**] [1:2000001:1] SQLi attempt [**] "
        "[Classification: Web Application Attack] [Priority: 1] {TCP} 10.0.0.1:5000 -> 10.0.0.9:80\n")
ARGUS_ROW = "09/25.12:23:39.772029,  ,tcp,10.0.0.1,35389,<?>,10.0.0.9,https,9,5535,RST,,0.29" + ",0" * 13 + ",Start" + ",0" * 24
CORRELATOR_BUNDLE = {"type": "bundle", "objects": [
    {"type": "indicator", "id": "indicator--1", "name": "Forensic Trace: SQLi",
     "description": "- Attacker IP: 10.0.0.1\n- Process Graph (DFG Edges): a -> b\n"
                    "- Telemetry Penetration: 2/3 Layers (DPI, Eve)\n- Total Trace Events: 7\n",
     "pattern": "[ipv4-addr:value = '10.0.0.1']", "labels": ["evidence-depth: 2-layers"],
     "valid_from": "2026-09-25T11:23:40Z"},
    {"type": "sighting", "id": "sighting--1", "sighting_of_ref": "indicator--1", "count": 7},
]}


def _write(case_dir, rel, content):
    path = case_dir / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")


@pytest.fixture
def case(tmp_path, monkeypatch):
    """A finished case with one small file per stage output."""
    monkeypatch.setattr(cm, "DATA_PROCESSING", str(tmp_path))
    case_dir = tmp_path / CASE
    _write(case_dir, "suricata/eve.json", "\n".join(json.dumps(e) for e in EVE))
    _write(case_dir, "suricata/fast.log", FAST)
    _write(case_dir, "suricata/capture-argus.csv", ",".join(cv.ARGUS_COLUMNS) + "\n" + ARGUS_ROW + "\n")
    _write(case_dir, "output/benign/eve/eve.attacks.json", json.dumps(EVE[0]) + "\n")
    _write(case_dir, "output/benign/argus/capture-argus.attacks.csv", ARGUS_ROW + "\n")  # no header
    _write(case_dir, "correlation/table.csv",
           "Source_Step,Target_Step,Transition_Count,Probability,Est_Raw_Packets,Top_Attackers,Target_Ports\n"
           'flow,alert,7,0.4,100,"10.0.0.1; 10.0.0.2","80.0"\nalert,flow,3,0.9,50,"10.0.0.1","22.0"\n')
    _write(case_dir, "output/dpi/cap_sqli.json", [
        {"timestamp": "t", "src_ip": "10.0.0.1", "attack_type": "DPI: SQL Injection",
         "dpi_evidence": {"stream_id": 3, "payload": "x" * 1000}}])
    _write(case_dir, "output/correlator/corr.json", CORRELATOR_BUNDLE)
    _write(case_dir, "output/sco/sco.json", {"type": "bundle", "objects": [
        {"type": "file", "id": "file--1", "name": "resume.pdf", "hashes": {"MD5": "abc"}}]})
    _write(case_dir, "output/rules/corr__rule01.yml", "title: SQLi Rule\nid: r1\nstatus: experimental\nlevel: high\n")
    _write(case_dir, "output/rules_invalid/frigate_llm/attempt_1/x__rule01.yml", "title: Bad Rule\nlevel: low\n")
    _write(case_dir, "output/weblog/events.jsonl", json.dumps({"c-ip": "10.0.0.1", "_raw": "line"}) + "\n")
    info = json.loads(json.dumps(cm.CASE_INFO_TEMPLATE))
    info.update(
        case_name=CASE, origin="test", source="manual", created_at="2026-11-01T10:00:00+00:00",
        downloaded_data={"suricata": ["suricata/eve.json", "suricata/fast.log", "suricata/capture-argus.csv"],
                         "correlation": ["correlation/table.csv"], "pcap": ["pcap/missing.pcap"]},
        benign_filter_output={
            "output/benign/eve/eve.attacks.json": {"log_type": "eve", "attacks_kept": 1, "benign_dropped": 2},
            "output/benign/argus/capture-argus.attacks.csv": {"log_type": "argus", "attacks_kept": 1,
                                                              "benign_dropped": 0}},
        dpi_output={"output/dpi/cap_sqli.json": {"total_events": 1}},
        correlator_output={"output/correlator/corr.json": {"object_count": 2}},
        sco_classifier_output={"output/sco/sco.json": {"scos_classified": 1, "indicators_created": 0}},
        sigmagen_output={"output/sigma/corr_sigma.json": {"valid_rules": 1, "invalid_saved": 1}},
        publish_rules_output={"output/rules/corr__rule01.yml": {"rule_source": "dpi", "sent": True,
                                                                 "queue": "fa-rules"}},
    )
    info["pipeline_status"]["dpi"] = {"state": "done", "duration_seconds": 1.5}
    info["pipeline_status"]["correlator"] = {"state": "running"}
    _write(case_dir, "case_info.json", info)
    return case_dir


def test_unknown_or_invalid_case_gives_empty(case):
    assert cv.dpi("Case_test_missing") == []
    assert cv.dpi("../etc") == []
    assert cv.suricata("Case_x/../../etc", "eve", False, {}) == []
    assert cv.stix_bundle("nope") == {"type": "bundle", "objects": []}


def test_list_cases_and_status(case):
    [row] = cv.list_cases()
    assert row["case_name"] == CASE and row["status"] == "running" and row["current_stage"] == "correlator"
    status = {r["stage"]: r["state"] for r in cv.pipeline_status(CASE)}
    assert status["dpi"] == "done" and status["sigmagen"] == "pending"


def test_counts_come_from_case_info(case):
    [row] = cv.counts(CASE)
    assert row["eve_attacks_kept"] == 1 and row["eve_benign_dropped"] == 2
    assert row["dpi_findings"] == 1 and row["correlated_traces"] == 1
    assert row["rules_valid"] == 1 and row["rules_invalid"] == 1 and row["rules_sent"] == 1


def test_case_files_flags_missing(case):
    files = {r["file"]: r["exists"] for r in cv.case_files(CASE)}
    assert files["suricata/eve.json"] is True and files["pcap/missing.pcap"] is False


def test_dpi_flattened_and_filtered(case):
    [row] = cv.dpi(CASE)
    assert row["dpi_evidence.stream_id"] == 3 and len(row["dpi_evidence.payload"]) <= cv.MAX_TEXT + 1
    assert cv.dpi(CASE, "sql") and cv.dpi(CASE, "slowloris") == []


def test_suricata_raw_filtered_and_capped(case):
    raw = cv.suricata(CASE, "eve", False, {})
    assert [r["event_type"] for r in raw] == ["alert", "flow", "stats"]
    assert raw[0]["alert.signature"] == "SQLi attempt" and "stats.uptime" not in raw[2]
    assert len(cv.suricata(CASE, "eve", True, {})) == 1  # benign-filtered output
    assert [r["dest_ip"] for r in cv.suricata(CASE, "eve", False, {"dest_ip": "10.0.0.8"})] == ["10.0.0.8"]
    assert len(cv.suricata(CASE, "eve", False, {}, limit=2)) == 2
    assert len(cv.suricata(CASE, "eve", False, {"event_type": "["})) == 0  # bad regex taken literally


def test_fast_and_argus_parsing(case):
    fast = cv.suricata(CASE, "fast", False, {})
    assert fast[0]["signature_id"] == 2200074 and fast[0]["log_level"] == "low" and fast[0]["dest"] == "10.0.0.9:6379"
    assert [r["signature"] for r in cv.suricata(CASE, "fast", False, {"log_level": "high"})] == ["SQLi attempt"]
    [raw] = cv.suricata(CASE, "argus", False, {})
    [filtered] = cv.suricata(CASE, "argus", True, {"Cause": "Start"})  # header-less file
    assert raw["SrcAddr"] == filtered["SrcAddr"] == "10.0.0.1" and filtered["Cause"] == "Start"


def test_correlation_table_and_summary(case):
    assert len(cv.correlation_table(CASE, {"Source_Step": "flow"})) == 1
    [summary] = cv.correlation_summary(CASE)
    assert summary["transitions"] == 2 and summary["max_probability"] == 0.9
    assert summary["top_attackers"].startswith("10.0.0.1")


def test_correlator_sco_stix_rules_weblog(case):
    [trace] = cv.correlator(CASE)
    assert trace["attacker_ip"] == "10.0.0.1" and trace["trace_events"] == 7 and trace["sightings"] == 7
    assert cv.sco(CASE)[0]["hashes"] == "MD5=abc"
    rules = {r["title"]: r for r in cv.rules(CASE)}
    assert rules["SQLi Rule"]["validity"] == "valid" and rules["SQLi Rule"]["sent"] is True
    assert rules["Bad Rule"]["validity"] == "invalid" and rules["Bad Rule"]["source"] == "frigate_llm/attempt_1"
    assert cv.stix_bundle(CASE)["objects"][0]["id"] == "indicator--1"
    [event] = cv.weblog(CASE)
    assert event["c-ip"] == "10.0.0.1" and "_raw" not in event


def test_case_dashboard_reads_only_this_case(case):
    dash = cd.build_case_dashboard(CASE, "test", "ds-uid")["dashboard"]
    assert dash["uid"] == CASE
    urls = [p["targets"][0]["url"] for p in dash["panels"] if p.get("targets")]
    assert urls and all(f"/grafana/view/{CASE}/" in u for u in urls)
    titles = {p["title"] for p in dash["panels"]}
    # The panels the old Security Analysis dashboard showed are all still there.
    assert {"DPI Results", "Suricata Argus Flows", "Suricata Fast", "Suricata Eve", "Correlator Results",
            "Correlation Analysis Summary", "STIX Output"} <= titles


def test_dashboard_failure_is_recorded_not_raised(case, monkeypatch):
    def unreachable(*a, **k):
        raise ConnectionError("grafana down")
    monkeypatch.setattr(cd.requests, "get", unreachable)
    fields = cd.record_case_dashboard(CASE, "test")
    assert "grafana down" in fields["error"]
    assert "grafana down" in json.loads((case / "case_info.json").read_text())["grafana"]["error"]


def test_create_case_does_not_wait_for_grafana(tmp_path, monkeypatch):
    from utils.utils_general import case_creation
    monkeypatch.setattr(cm, "DATA_PROCESSING", str(tmp_path))
    release = threading.Event()

    def slow_grafana(*a):
        release.wait(5)
        return {"dashboard_uid": "uid", "url": "http://grafana/d/uid", "error": None}

    monkeypatch.setattr(cd, "create_case_dashboard", slow_grafana)
    start = time.time()
    case_data = case_creation.create_case("test", "manual", {"type": "api"})
    assert time.time() - start < 1  # returned while Grafana is still "working"
    info_file = tmp_path / case_data["case_name"] / "case_info.json"
    assert json.loads(info_file.read_text())["grafana"]["dashboard_uid"] is None

    release.set()
    for t in threading.enumerate():
        if t.name == f"grafana-dashboard-{case_data['case_name']}":
            t.join(5)
    assert json.loads(info_file.read_text())["grafana"]["url"] == "http://grafana/d/uid"


def test_uniform_gives_one_type_per_column():
    rows = cv.uniform([{"Dport": 80, "Dur": 1}, {"Dport": "https", "Dur": 0.5, "extra": True}])
    assert [r["Dport"] for r in rows] == ["80", "https"]          # mixed → text
    assert [r["Dur"] for r in rows] == [1.0, 0.5]                # int + float → float
    assert rows[0]["extra"] is None and list(rows[0]) == list(rows[1])  # same keys everywhere
