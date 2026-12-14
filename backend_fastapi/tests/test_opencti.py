"""Tests for sending a case's STIX Builder bundle to OpenCTI (the client is mocked; no OpenCTI needed).

Run from backend_fastapi/:  python -m pytest -q tests/test_opencti.py
"""
import json
import sys
import types

import pytest

from utils.utils_communication import opencti
from utils.utils_general import case_management as cm

CASE = "Case_doa_20261021_100000_abc123"
STAMP = CASE.removeprefix("Case_doa_")
SCO = "output/stix/case_bundle.json"
OBJECTS = [
    {"type": "file", "id": "file--364fe3e5-b1f4-5ba3-b951-ee5983b3538d", "spec_version": "2.1",
     "hashes": {"MD5": "1717b7fff97d37a1e1a0029d83492de1"}, "name": "resume.pdf"},
    {"type": "windows-registry-key", "id": "windows-registry-key--16b80d14-d574-5620-abad-10ff304b1c26",
     "spec_version": "2.1", "key": "HKEY_LOCAL_MACHINE\\SYSTEM\\ControlSet001\\Services\\WSALG2"},
]


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setattr(cm, "DATA_PROCESSING", str(tmp_path))
    monkeypatch.setattr(opencti, "OPENCTI_URL", "http://opencti.test")
    monkeypatch.setattr(opencti, "OPENCTI_TOKEN", "token")
    case_dir = tmp_path / CASE
    info = {k: (v.copy() if isinstance(v, dict) else v) for k, v in cm.CASE_INFO_TEMPLATE.items()}
    info.update(case_name=CASE, origin="doa", stix_builder_output={SCO: {"inputs": []}})
    (case_dir / SCO).parent.mkdir(parents=True)
    (case_dir / SCO).write_text(json.dumps({"type": "bundle", "id": "bundle--1", "objects": OBJECTS}))
    (case_dir / "case_info.json").write_text(json.dumps(info))
    return case_dir


@pytest.fixture
def sent(monkeypatch):
    bundles = []

    def fake_send(bundle):
        bundles.append(bundle)
        return [{"stix_id": o["id"], "type": o["type"]} for o in bundle["objects"]]

    monkeypatch.setattr(opencti, "_send", fake_send)
    return bundles


def test_bundle_has_the_objects_unchanged_plus_author_marking_and_report(case, sent):
    result = opencti.publish_case_cti("doa", "specific", STAMP)

    assert result["sent"] and result["error"] is None and result["objects"] == 2
    (bundle,) = sent
    types = [o["type"] for o in bundle["objects"]]
    assert types == ["identity", "marking-definition", "file", "windows-registry-key", "report"]
    assert bundle["objects"][2:4] == OBJECTS                               # SCO objects as they were
    author, marking, report = bundle["objects"][0], bundle["objects"][1], bundle["objects"][-1]
    assert marking["name"] == "TLP:AMBER"
    assert report["name"] == CASE
    assert report["external_references"] == [{"source_name": "forensic-analyser", "external_id": CASE}]
    assert report["created_by_ref"] == author["id"]
    assert report["object_marking_refs"] == [marking["id"]]
    assert report["object_refs"] == [o["id"] for o in OBJECTS]


def test_outcome_recorded_and_bundle_saved(case, sent):
    opencti.publish_case_cti("doa", "specific", STAMP)
    record = cm.read_case_info(CASE)["publish_cti_output"]["output/cti/opencti_bundle.json"]
    assert record["sent"] and record["inputs"] == [SCO] and record["report_name"] == CASE
    assert record["imported"] == 5 and record["imported_ids"][0]["type"] == "identity"
    assert record["imported_at"] and record["bundle_id"].startswith("bundle--")
    saved = json.loads((case / "output/cti/opencti_bundle.json").read_text())
    assert saved["objects"][-1]["id"] == record["report_id"]


@pytest.mark.parametrize("returned", [
    [{"id": "file--1", "type": "file"}, {"id": "report--1", "type": "report"}],      # flat
    [[{"id": "file--1", "type": "file"}, {"id": "report--1", "type": "report"}], []],  # one list per batch
])
def test_send_lists_each_imported_element(monkeypatch, returned):
    client = types.SimpleNamespace(stix2=types.SimpleNamespace(
        import_bundle_from_json=lambda *args, **kwargs: returned))
    monkeypatch.setitem(sys.modules, "pycti", types.SimpleNamespace(OpenCTIApiClient=lambda *a, **k: client))
    assert opencti._send({"type": "bundle", "objects": []}) == [
        {"stix_id": "file--1", "type": "file"}, {"stix_id": "report--1", "type": "report"}]


def test_report_id_is_the_same_for_the_same_case(case, sent):
    opencti.publish_case_cti("doa", "specific", STAMP)
    opencti.publish_case_cti("doa", "specific", STAMP)
    assert sent[0]["objects"][-1]["id"] == sent[1]["objects"][-1]["id"]
    assert sent[0]["objects"][0]["id"] == sent[1]["objects"][0]["id"]   # one author


def test_failure_is_recorded_not_raised(case, monkeypatch):
    def boom(bundle):
        raise ConnectionError("OpenCTI down")

    monkeypatch.setattr(opencti, "_send", boom)
    result = opencti.publish_case_cti("doa", "specific", STAMP)
    assert not result["sent"] and result["error"] == "ConnectionError: OpenCTI down"
    record = cm.read_case_info(CASE)["publish_cti_output"]["output/cti/opencti_bundle.json"]
    assert record["error"] == "ConnectionError: OpenCTI down"


def test_not_configured_is_recorded(case, sent, monkeypatch):
    monkeypatch.setattr(opencti, "OPENCTI_TOKEN", "")
    result = opencti.publish_case_cti("doa", "specific", STAMP)
    assert not result["sent"] and "not set" in result["error"] and sent == []


def test_nothing_to_send_is_recorded(case, sent):
    (case / SCO).write_text(json.dumps({"type": "bundle", "id": "bundle--1", "objects": []}))
    result = opencti.publish_case_cti("doa", "specific", STAMP)
    assert result == {"case_name": CASE, "files_processed": [], "sent": False,
                      "reason": "no STIX Builder output"}
    record = cm.read_case_info(CASE)["publish_cti_output"]["output/cti/opencti_bundle.json"]
    assert sent == [] and record["sent"] is False and record["reason"] == "no STIX Builder output"
    assert record["bundle_written"] is False and not (case / "output/cti/opencti_bundle.json").exists()
