"""Tests for case data acquisition: the providers and every source's plan.

The case folder, the test sets and case_info are in a temp folder; the SIEM is mocked.
Run from backend_fastapi/:  python -m pytest -q tests/test_case_acquisition.py
"""
import json

import pytest

from utils.utils_case_acquisition import acquire
from utils.utils_communication import case_data_providers as providers

ROWS = [{"_time": "t", "_raw": "r"}]
MESSAGE = [{"type": "ipv4-addr", "id": "ipv4-addr--1", "value": "10.0.0.5"},
           {"type": "indicator", "id": "indicator--1", "pattern": "[x:y = 1]"}]


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Two test sets, an empty case folder, a fake case_info, SIEM not configured."""
    data = tmp_path / "DataUnprocessed"
    for set_name in ("based_test_data", "use_case_1_x"):
        for group, name in (("pcap", "c.pcap"), ("suricata", "eve.json"), ("stix", "b.json"),
                            ("extra_files", "notes.txt")):
            (data / "wp4_grafana_data" / set_name / group).mkdir(parents=True)
            (data / "wp4_grafana_data" / set_name / group / name).write_text(group)
        (data / "wp4_grafana_data" / set_name / "rules").mkdir()  # empty group: not recorded
    case_dir = tmp_path / "Case_x_1"
    case_dir.mkdir()
    info = {"downloaded_data": {"old": ["x"]}, "trigger": {"type": "test"}}

    monkeypatch.setattr(providers, "DATA_UNPROCESSED", str(data))
    monkeypatch.setattr(acquire, "resolve_local_data_folder",
                        lambda name=None: f"wp4_grafana_data/{name or 'based_test_data'}")
    monkeypatch.setattr(acquire, "get_case_dir", lambda origin, sel, ts: str(case_dir))
    monkeypatch.setattr(acquire, "update_case_info", lambda name, fn: fn(info))
    monkeypatch.setattr(providers.siem_calls, "SIEM_API_URL", "")
    calls = []

    def siem_ok(name, query, start, end):
        calls.append(name)
        return ROWS

    monkeypatch.setattr(providers, "_run_siem_query", siem_ok)
    return {"case_dir": case_dir, "info": info, "siem_calls": calls, "mp": monkeypatch}


def configure_siem(env, failing=False):
    env["mp"].setattr(providers.siem_calls, "SIEM_API_URL", "https://siem.test")
    if failing:
        def boom(*a):
            raise RuntimeError("SIEM query 'frigate' failed (status 500)")
        env["mp"].setattr(providers, "_run_siem_query", boom)


GROUPS = {"extra_files": ["extra_files/notes.txt"], "pcap": ["pcap/c.pcap"],
          "stix": ["stix/b.json"], "suricata": ["suricata/eve.json"]}


# --- manual -----------------------------------------------------------------

def test_manual_copies_the_set_and_replaces_downloaded_data(env):
    assert acquire.acquire_case("test", "manual", "1", "use_case_1_x") is None
    assert env["info"]["downloaded_data"] == GROUPS
    assert (env["case_dir"] / "pcap" / "c.pcap").read_text() == "pcap"
    assert env["siem_calls"] == []


def test_manual_only_for_test_origin(env):
    with pytest.raises(ValueError, match="No local test data for origin 'trust'"):
        acquire.acquire_case("trust", "manual", "1")
    assert env["info"]["downloaded_data"] == {"old": ["x"]}


# --- future-proper ------------------------------------------------------------

def test_future_proper_is_siem_only(env):
    configure_siem(env)
    assert acquire.acquire_case("test", "future-proper", "1") is None
    assert env["info"]["downloaded_data"] == {"siem": ["siem/frigate.json"]}
    assert json.loads((env["case_dir"] / "siem" / "frigate.json").read_text()) == ROWS


def test_future_proper_siem_failure_stops(env):
    configure_siem(env, failing=True)
    with pytest.raises(RuntimeError, match="status 500"):
        acquire.acquire_case("test", "future-proper", "1")
    assert env["info"]["downloaded_data"] == {"old": ["x"]}


# --- use-case-1-v1 (test) -------------------------------------------------------

def test_use_case_siem_not_configured_is_skipped(env):
    details = acquire.acquire_case("test", "use-case-1-v1", "1", "use_case_1_x")
    assert env["info"]["downloaded_data"] == GROUPS
    assert details == {"siem": "skipped: SIEM not configured (SIEM_API_URL)",
                       "test_data": "wp4_grafana_data/use_case_1_x",
                       "groups": ["extra_files", "pcap", "stix", "suricata"],
                       "stix": "from wp4_grafana_data/use_case_1_x"}


def test_use_case_siem_rows_saved_with_the_set(env):
    configure_siem(env)
    details = acquire.acquire_case("test", "use-case-1-v1", "1", "use_case_1_x")
    assert env["info"]["downloaded_data"] == {**GROUPS, "siem": ["siem/frigate.json"]}
    assert details["siem"].startswith("frigate: 1 rows (window ")


def test_use_case_siem_failure_stops_before_copying(env):
    configure_siem(env, failing=True)
    with pytest.raises(RuntimeError, match="status 500"):
        acquire.acquire_case("test", "use-case-1-v1", "1", "use_case_1_x")
    assert env["info"]["downloaded_data"] == {"old": ["x"]}
    assert not (env["case_dir"] / "pcap").exists()


def test_use_case_missing_set(env):
    with pytest.raises(FileNotFoundError):
        acquire.acquire_case("test", "use-case-1-v1", "1", "nope")


# --- use-case-1-v1 (doa, with the queue message) ---------------------------------

def test_doa_message_stix_replaces_the_sets(env):
    details = acquire.acquire_case("doa", "use-case-1-v1", "1", "use_case_1_x",
                                   message_objects=MESSAGE, run_id="run/1", message_queue="doa_fa")
    data = env["info"]["downloaded_data"]
    assert data["stix"] == ["stix/doa_fa_run_1.json"]
    assert not (env["case_dir"] / "stix" / "b.json").exists()
    bundle = json.loads((env["case_dir"] / "stix" / "doa_fa_run_1.json").read_text())
    assert bundle["type"] == "bundle" and bundle["objects"] == MESSAGE
    assert env["info"]["trigger"] == {"type": "test", "stix_path": "stix/doa_fa_run_1.json",
                                      "object_count": 2, "types": ["indicator", "ipv4-addr"]}
    assert details["stix"] == "from the message"
    assert details["groups"] == ["extra_files", "pcap", "suricata"]


# --- aite --------------------------------------------------------------------------

AITE_QUEUE = "aite.forensics_analyser.response"


def test_aite_json_message_saved_with_the_whole_set(env):
    body = json.dumps({"run_id": "r1", "result": {"k": 1}}).encode()
    details = acquire.acquire_case("aite", "aite", "1", "use_case_1_x",
                                   message_body=body, run_id="r1", message_queue=AITE_QUEUE)
    rel = f"aite/{AITE_QUEUE}_r1.json"
    assert env["info"]["downloaded_data"] == {**GROUPS, "aite": [rel]}
    assert json.loads((env["case_dir"] / rel).read_text()) == {"run_id": "r1", "result": {"k": 1}}
    assert env["info"]["trigger"] == {"type": "test", "message_path": rel, "size_bytes": len(body)}
    assert details["stix"] == "from wp4_grafana_data/use_case_1_x"
    assert details["message"] == rel


def test_aite_text_message_saved_as_txt(env):
    acquire.acquire_case("aite", "aite", "1", message_body=b"not json", run_id="r2",
                         message_queue=AITE_QUEUE)
    rel = f"aite/{AITE_QUEUE}_r2.txt"
    assert env["info"]["downloaded_data"]["aite"] == [rel]
    assert (env["case_dir"] / rel).read_bytes() == b"not json"


def test_aite_without_message_is_the_set_only(env):
    """trigger_case?origin=aite&source=aite: no message, so no aite/ folder."""
    acquire.acquire_case("aite", "aite", "1", "use_case_1_x")
    assert env["info"]["downloaded_data"] == GROUPS
    assert not (env["case_dir"] / "aite").exists()


def test_unknown_source(env):
    with pytest.raises(ValueError, match="Unknown data source 'nope'"):
        acquire.acquire_case("test", "nope", "1")
