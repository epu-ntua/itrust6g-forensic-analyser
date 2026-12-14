"""The STIX Builder (utils/utils_stix_builder): Frigate objects, the merge, the runner.
Run from backend_fastapi/: python -m pytest -q tests/test_stix_builder.py"""
import base64

import stix2

from utils.utils_frigate_logs import parse_line
from utils.utils_stix_builder import frigate_objects as fo

CREATED = "2026-12-14T10:00:00.000Z"
K8S = "2026-09-25T13:43:{s:02d}.000000000Z "


def access(second, client="10.244.52.64", proxy="10.244.71.100", method="POST", uri="/api/login",
           status=422, agent="Mozilla/5.0 (Hydra)"):
    request = f"{method} {uri} HTTP/1.1" if method else ""
    return parse_line(f'{K8S.format(s=second)}{proxy} - - [25/Sep/2026:13:43:{second:02d} +0000] '
                      f'"{request}" {status} 46 "-" "{agent}" "{client}"')


def app(second, message):
    return parse_line(f"{K8S.format(s=second)}[2026-09-25 13:43:{second:02d}] peewee  DEBUG   : {message}")


def lookup(second, username):
    return app(second, f"('SELECT \"t1\".\"username\" FROM \"user\" AS \"t1\" WHERE (\"t1\".\"username\" = ?) "
                       f"LIMIT ? OFFSET ?', [{username!r}, 1, 0])")


def build(events):
    return fo.build_frigate_objects(events, "Case_test_x", CREATED)


def by_type(objects, t):
    return [o for o in objects if o["type"] == t]


def test_brute_force_client_gives_ip_proxy_traffic_and_one_observed_data():
    events = [access(s) for s in range(0, 6)] + [access(s, method="GET", status=404) for s in range(6, 9)]
    objects = build(events)["objects"]
    for obj in objects:
        stix2.parse(obj, allow_custom=True)
    ips = sorted(o["value"] for o in by_type(objects, "ipv4-addr"))
    assert ips == ["10.244.52.64", "10.244.71.100"]
    traffic = by_type(objects, "network-traffic")
    assert len(traffic) == 2
    post = next(t for t in traffic if t["extensions"]["http-request-ext"]["request_method"] == "post")
    assert post["extensions"]["http-request-ext"] == {
        "request_method": "post", "request_value": "/api/login", "request_version": "http/1.1",
        "request_header": {"User-Agent": "Mozilla/5.0 (Hydra)"}}            # Referer "-" left out
    assert post["protocols"] == ["tcp", "http"] and "dst_ref" not in post
    (obs,) = by_type(objects, "observed-data")
    assert obs["number_observed"] == 9
    assert obs["first_observed"] == "2026-09-25T13:43:00.000Z" and obs["last_observed"] == "2026-09-25T13:43:08.000Z"
    assert obs["created"] == obs["modified"] == CREATED
    assert obs["x_http_status_counts"] == {"422": 6, "404": 3}
    assert len(obs["object_refs"]) == 4 and obs["object_refs"][0] == post["src_ref"]


def test_same_events_same_objects_and_other_case_other_observed_data():
    events = [access(s) for s in range(3)]
    assert build(events) == build(list(events))
    other = fo.build_frigate_objects(events, "Case_test_y", CREATED)["objects"]
    assert by_type(other, "ipv4-addr") == by_type(build(events)["objects"], "ipv4-addr")   # SCOs shared
    assert by_type(other, "observed-data")[0]["id"] != by_type(build(events)["objects"], "observed-data")[0]["id"]


def test_loopback_clients_are_dropped_and_empty_requests_have_no_http_extension():
    result = build([access(1, client="127.0.0.1"), access(2, method=None, status=400)])
    assert result["summary"]["loopback_dropped"] == 1
    (traffic,) = by_type(result["objects"], "network-traffic")
    assert traffic["protocols"] == ["tcp"] and "extensions" not in traffic


def test_at_most_max_signatures_per_client_most_frequent_first():
    events = [access(0, uri="/a")] * 3 + [access(s, uri=f"/p{s:02d}") for s in range(1, 13)]
    objects = build(events)["objects"]
    values = sorted(t["extensions"]["http-request-ext"]["request_value"] for t in by_type(objects, "network-traffic"))
    assert len(values) == fo.MAX_SIGNATURES and "/a" in values
    assert values == sorted(["/a"] + [f"/p{s:02d}" for s in range(1, 10)])   # ties by value
    (obs,) = by_type(objects, "observed-data")
    assert obs["x_signatures_omitted"] == 3 and obs["x_signature_lines_omitted"] == 3


def test_one_artifact_the_most_frequent_injected_login_value_and_no_accounts():
    events = ([lookup(s, "admin") for s in range(5)]
              + [lookup(10, "admin' OR 1=1--"), lookup(11, "admin' OR 1=1--"), lookup(12, "x) AND 1=2")]
              + [app(20, "Clearing the birdseye frame")])
    result = build(events)
    objects = result["objects"]
    assert not by_type(objects, "user-account")
    (artifact,) = by_type(objects, "artifact")
    assert base64.b64decode(artifact["payload_bin"]).decode() == "admin' OR 1=1--"
    assert artifact["mime_type"] == "text/plain"
    (obs,) = by_type(objects, "observed-data")
    assert obs["object_refs"] == [artifact["id"]] and obs["number_observed"] == 3
    assert obs["x_payload_lines"] == 2 and obs["x_payloads_omitted"] == 1 and obs["x_payload_lines_omitted"] == 1
    assert result["summary"]["usernames_plain_not_mapped"] == 5


def test_only_plain_usernames_give_no_artifact_and_no_observed_data():
    result = build([lookup(1, "admin"), lookup(2, "3693")])
    assert result["objects"] == []
    assert result["summary"]["frigate_app_without_observable"] == 2


def test_frigate_and_go2rtc_versions_are_software():
    events = [parse_line("2026-10-21T11:06:17.000Z [2026-10-21 11:06:17] frigate.app  INFO    : "
                         "Starting Frigate (0.16.1-e664cb2)"),
              parse_line("2026-10-21T11:06:17.000Z 11:06:17.637 INF go2rtc platform=linux/amd64 version=1.9.9")]
    software = sorted((o["name"], o["version"]) for o in by_type(build(events)["objects"], "software"))
    assert software == [("Frigate", "0.16.1-e664cb2"), ("go2rtc", "1.9.9")]


# --- the runner: three steps, one merged bundle, case_info -----------------------------

import json  # noqa: E402

import pytest  # noqa: E402

from utils.utils_general import case_management as cm  # noqa: E402
from utils.utils_stix_builder import run_stix_builder_for_case as rb  # noqa: E402

CASE = "Case_test_20261214_100000_abc123"
STAMP = CASE.removeprefix("Case_test_")
CORRELATOR = "output/correlator/eve__dpi_correlation.json"
INDICATOR = {"type": "indicator", "spec_version": "2.1", "id": "indicator--00000000-0000-5000-8000-000000000001",
             "created": CREATED, "modified": CREATED, "pattern": "[ipv4-addr:value = '10.244.52.64']",
             "pattern_type": "stix", "valid_from": CREATED}
LOG_LINES = [
    '2026-09-25T13:43:01.000000000Z 10.244.71.100 - - [25/Sep/2026:13:43:01 +0000] "POST /api/login HTTP/1.1" '
    '422 46 "-" "Mozilla/5.0 (Hydra)" "10.244.52.64"',
    '2026-09-25T13:43:02.000000000Z 10.244.71.100 - - [25/Sep/2026:13:43:02 +0000] "GET /api/login HTTP/1.1" '
    '404 46 "-" "Mozilla/5.0 (Hydra)" "10.244.52.64"',
]


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setattr(cm, "DATA_PROCESSING", str(tmp_path))
    case_dir = tmp_path / CASE
    (case_dir / "extra_files").mkdir(parents=True)
    (case_dir / "extra_files" / "bruteforce-logs.txt").write_text("\n".join(LOG_LINES) + "\n")
    (case_dir / CORRELATOR).parent.mkdir(parents=True)
    (case_dir / CORRELATOR).write_text(json.dumps({"type": "bundle", "id": "bundle--c", "objects": [INDICATOR]}))
    info = json.loads(json.dumps(cm.CASE_INFO_TEMPLATE))
    info.update(case_name=CASE, origin="test", created_at="2026-12-14T10:00:00+00:00",
                trigger={"type": "rabbitmq", "x_run_ids": ["run-1"]},
                downloaded_data={"extra_files": ["extra_files/bruteforce-logs.txt"]},
                correlator_output={CORRELATOR: {"inputs": []}})
    (case_dir / "case_info.json").write_text(json.dumps(info))
    monkeypatch.setattr(rb, "run_sco_classifier_for_case",
                        lambda *a, **k: {"case_name": CASE, "files_processed": [], "total_indicators": 0})
    return case_dir


def test_runner_builds_one_bundle_from_correlator_and_frigate(case):
    result = rb.run_stix_builder_for_case("test", "specific", STAMP)
    steps = {name: s["state"] for name, s in result["steps"].items()}
    assert steps == {"frigate_objects": "done", "sco_classifier": "skipped", "merge": "done"}
    assert "observables" in result["steps"]["sco_classifier"]["reason"] and result["errors"] == {}

    bundle = json.loads((case / rb.CASE_BUNDLE_FILE).read_text())
    types = sorted(o["type"] for o in bundle["objects"])
    assert types == ["indicator", "ipv4-addr", "ipv4-addr", "network-traffic", "network-traffic", "observed-data"]
    assert [o["id"] for o in bundle["objects"]] == sorted(o["id"] for o in bundle["objects"])
    obs = next(o for o in bundle["objects"] if o["type"] == "observed-data")
    assert obs["x_run_ids"] == ["run-1"] and obs["created"] == "2026-12-14T10:00:00.000Z"

    info = cm.read_case_info(CASE)
    assert info["stix_builder_output"][rb.CASE_BUNDLE_FILE]["objects_by_source"] == {
        "correlator_output": 1, "sco_classifier_output": 0, "frigate_stix_output": 5}
    assert info["frigate_stix_output"]["output/stix/frigate_objects.json"]["inputs"] == [
        "extra_files/bruteforce-logs.txt"]


def test_rerun_gives_the_same_bundle(case):
    rb.run_stix_builder_for_case("test", "specific", STAMP)
    first = (case / rb.CASE_BUNDLE_FILE).read_text()
    rb.run_stix_builder_for_case("test", "specific", STAMP)
    assert (case / rb.CASE_BUNDLE_FILE).read_text() == first


def test_a_failing_step_does_not_stop_the_others(case, monkeypatch):
    def boom(*a, **k):
        raise OSError("model download failed")
    monkeypatch.setattr(rb, "run_sco_classifier_for_case", boom)
    result = rb.run_stix_builder_for_case("test", "specific", STAMP)
    assert result["steps"]["sco_classifier"]["state"] == "failed"
    assert "model download failed" in result["errors"]["sco_classifier"]
    assert result["steps"]["merge"]["state"] == "done"


def test_only_failures_fail_the_stage(case, monkeypatch):
    def boom(*a, **k):
        raise OSError("broken")
    monkeypatch.setattr(rb, "run_sco_classifier_for_case", boom)
    monkeypatch.setattr(rb, "run_frigate_objects", boom)
    monkeypatch.setattr(rb, "merge_case_bundle", boom)
    with pytest.raises(RuntimeError, match="Every STIX Builder step failed"):
        rb.run_stix_builder_for_case("test", "specific", STAMP)


def test_nothing_to_build_is_skipped_not_failed(case):
    (case / "extra_files" / "bruteforce-logs.txt").unlink()
    info = cm.read_case_info(CASE)
    info.update(downloaded_data={}, correlator_output={})
    (case / "case_info.json").write_text(json.dumps(info))
    result = rb.run_stix_builder_for_case("test", "specific", STAMP)
    assert {s["state"] for s in result["steps"].values()} == {"skipped"}
    assert result["files_processed"] == [] and not (case / rb.CASE_BUNDLE_FILE).exists()


# --- SCO classifier STIX: deterministic ids ---------------------------------------------

def test_sco_classifier_bundle_ids_are_deterministic():
    import stix2
    from utils.utils_cysecbert.stix_converter import classifications_to_stix_bundle
    sco = {"type": "ipv4-addr", "spec_version": "2.1", "id": "ipv4-addr--ff26c055-6336-5bc5-b98d-13d6226742dd",
           "value": "198.51.100.3"}
    make = lambda seed: classifications_to_stix_bundle(  # noqa: E731
        [sco], {sco["id"]: "malicious-activity"}, valid_from="2026-12-14T10:00:00+00:00", id_seed=seed)
    first, again, other = make("Case_a|stix/x.json"), make("Case_a|stix/x.json"), make("Case_b|stix/x.json")
    assert first == again
    assert {o["id"] for o in first["objects"][1:]}.isdisjoint(o["id"] for o in other["objects"][1:])
    indicator = first["objects"][1]
    assert indicator["created"] == indicator["valid_from"] == "2026-12-14T10:00:00.000Z"
    for obj in first["objects"]:
        stix2.parse(obj, allow_custom=True)


def test_reset_drops_the_old_sco_classifier_status(case):
    info = cm.read_case_info(CASE)
    info["pipeline_status"] = {"acquisition": {"state": "done"}, "sco_classifier": {"state": "done"}}
    (case / "case_info.json").write_text(json.dumps(info))
    cm.reset_case_outputs(CASE)
    status = cm.read_case_info(CASE)["pipeline_status"]
    assert list(status) == list(cm.PIPELINE_STATUS_KEYS) and "sco_classifier" not in status
    assert status["acquisition"] == {"state": "done"} and status["stix_builder"] == {"state": "pending"}
