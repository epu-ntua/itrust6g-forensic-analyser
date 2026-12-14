"""Tests for the Frigate weblog rules (api/weblog.py and POST /generate/weblog; no model needed).

The parsers are tested in test_frigate_parsers.py, the targets in test_frigate_targets.py.
"""
from __future__ import annotations

import json

import pytest
import yaml
from fastapi.testclient import TestClient

from sigmagen.api import app as app_module
from sigmagen.api import weblog
from sigmagen.generation.generator import SigmaGenGenerator
from sigmagen.logs.common import fields_of

_K8S = "2026-09-25T12:11:{s:02d}.274156813Z 2026-09-25 12:11:{s:02d}.274121763  "
ATTACKER = "10.244.52.64"


def _access(second: int = 0, ip: str = ATTACKER, status: int = 401, agent: str = "curl/8.18.0") -> str:
    return (f'{_K8S.format(s=second)}{ip} - - [25/Sep/2026:12:11:{second:02d} +0000] "POST /api/login HTTP/1.1" '
            f'{status} 26 "-" "{agent}" "-"')


def _target(log_type: str = "nginx_access") -> dict:
    from sigmagen.logs.common import PARSER_BY_TYPE
    return {"id": f"indicator--1#{log_type}", "attack": "Brute Force Authentication",
            "techniques": [{"id": "T1110", "name": "Brute Force", "tactic": "credential-access"}],
            "log_type": log_type, "logsource": dict(PARSER_BY_TYPE[log_type].logsource),
            "fields": fields_of(log_type)}


# ---------------------------------------------------------------------------
# Constraints on LLM rules
# ---------------------------------------------------------------------------

def test_constrain_sets_logsource_and_renames_aliases():
    rule = {"title": "t", "logsource": {"category": "proxy", "product": "windows"},
            "detection": {"selection": {"c-useragent|contains": "Hydra", "cs-uri|endswith": "/login"},
                          "keywords": ["Hydra"], "condition": "selection or keywords"}}
    out, changed, errors = weblog.constrain_llm_rule(rule, _target())
    assert out["logsource"] == {"category": "webserver", "product": "frigate"}
    assert out["detection"]["selection"] == {"cs-user-agent|contains": "Hydra", "c-uri|endswith": "/login"}
    assert out["detection"]["keywords"] == ["Hydra"]
    assert errors == [] and "logsource" in changed


def test_constrain_rejects_fields_not_in_the_log_type():
    rule = {"logsource": {"category": "webserver", "product": "frigate"},
            "detection": {"selection": [{"Image|endswith": "\\hydra.exe"}, {"sc-status": 401}],
                          "condition": "selection"}}
    _, changed, errors = weblog.constrain_llm_rule(rule, _target())
    assert errors == ["field 'Image' is not in the Frigate nginx_access events"]
    assert changed == []
    # An alias only applies to a field the log type has: no db_username in nginx access.
    _, _, errors = weblog.constrain_llm_rule({"detection": {"s": {"username": "x"}}}, _target())
    assert errors == ["field 'username' is not in the Frigate nginx_access events"]
    out, _, errors = weblog.constrain_llm_rule({"detection": {"s": {"username": "x"}}}, _target("frigate_app"))
    assert out["detection"]["s"] == {"db_username": "x"} and errors == []


def test_constrain_turns_field_condition_strings_into_field_items():
    # kpi netscan run 2026-10-22 (catalogue #22): the accepted rule matched nothing.
    rule = {"detection": {"selection_img": ['cs-method|contains: "GET"', "sc-status|contains: 200",
                                            "Nmap Scripting Engine", "Image: x.exe"],
                          "condition": "all of selection_*"}}
    out, changed, errors = weblog.constrain_llm_rule(rule, _target())
    assert out["detection"]["selection_img"] == [{"cs-method|contains": "GET"}, {"sc-status|contains": 200},
                                                 "Nmap Scripting Engine", "Image: x.exe"]
    assert errors == [] and sum(c.startswith("keyword") for c in changed) == 2   # not our field: kept


def test_constrain_drops_all_on_one_value():
    # catalogue #19: rsigma refuses |all with one value (and then compiles no rule).
    rule = {"detection": {"s": {"cs-user-agent|contains|all": ["Nmap"], "c-uri|contains|all": ["a", "b"]},
                          "condition": "s"}}
    out, changed, _ = weblog.constrain_llm_rule(rule, _target())
    assert out["detection"]["s"] == {"cs-user-agent|contains": ["Nmap"], "c-uri|contains|all": ["a", "b"]}
    assert "field cs-user-agent: |all on one value dropped" in changed


def test_repair_rule_text_rewrites_sql_like_items():
    # kpi netscan run 2026-10-22, attempt 1 (catalogue #22): a YAML parse error.
    text = "detection:\n    selection:\n        - 'cs-method' = 'GET'\n        - sc-status = 200\n    condition: selection\n"
    fixed, changed = weblog.repair_rule_text(text)
    assert len(changed) == 2
    assert yaml.safe_load(fixed)["detection"]["selection"] == [{"cs-method": "GET"}, {"sc-status": 200}]
    assert weblog.repair_rule_text("detection:\n  s:\n    cs-method: GET\n") == (
        "detection:\n  s:\n    cs-method: GET\n", [])


# ---------------------------------------------------------------------------
# POST /generate/weblog
# ---------------------------------------------------------------------------

_LLM_RULE = """title: Brute Force Against Frigate Login
description: Detects many failed logins from one client.
logsource:
  category: webserver
detection:
  selection:
    cs-uri-stem: /api/login
    sc-status: 401
  condition: selection
level: high
"""
_PROCESS_RULE = """title: Hydra Execution
description: Detects hydra.exe brute force.
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\hydra.exe'
  condition: selection
level: high
"""


class _FakeGenerator:
    """Returns canned model output, parsed and validated like the real generator."""

    calls: list[str] = []
    outputs: list[str] = []
    fail = False

    def __init__(self, *args, **kwargs) -> None:
        if _FakeGenerator.fail:
            raise RuntimeError("model down")

    def generate(self, text, n_rules=1, prompt_variant=None, techniques=None):
        _FakeGenerator.calls.append(text)
        out = _FakeGenerator.outputs[(len(_FakeGenerator.calls) - 1) % len(_FakeGenerator.outputs)]
        return [SigmaGenGenerator._parse_and_validate(out, techniques)]

    resolve_variant = staticmethod(SigmaGenGenerator.resolve_variant)

    def build_prompt(self, text, variant=None):
        return "system", f"Write a Sigma rule that detects: {text}"


def _indicator(n: int, ip: str) -> dict:
    return {"type": "indicator", "id": f"indicator--{n}", "pattern": f"[ipv4-addr:value = '{ip}']",
            "name": "Forensic Trace via DPI: Brute Force Authentication", "description": "d"}


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setattr(app_module, "CASES_DIR", tmp_path)
    monkeypatch.setattr(app_module, "SigmaGenGenerator", _FakeGenerator)
    _FakeGenerator.calls, _FakeGenerator.outputs, _FakeGenerator.fail = [], [_LLM_RULE], False
    case_dir = tmp_path / "Case_test_20261020_100000_abc123"
    (case_dir / "extra_files").mkdir(parents=True)
    lines = [_access(second=i) for i in range(25)] + [_access(ip="10.244.9.9", status=200)]
    (case_dir / "extra_files" / "bruteforce-logs.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (case_dir / "extra_files" / "stats.log").write_text("nothing frigate here\n", encoding="utf-8")
    bundle = {"type": "bundle", "objects": [_indicator(1, ATTACKER), _indicator(2, "10.244.7.7")]}
    (case_dir / "output" / "correlator").mkdir(parents=True)
    (case_dir / "output" / "correlator" / "b.json").write_text(json.dumps(bundle))
    dpi = [{"timestamp": "2026-09-25T12:11:00.000000001+00:00", "src_ip": ATTACKER,
            "attack_type": "DPI: Brute Force Authentication", "dpi_evidence": {"total_attempts": 25}}]
    (case_dir / "output" / "dpi").mkdir(parents=True)
    (case_dir / "output" / "dpi" / "dpi_events.json").write_text("\n".join(json.dumps(e) for e in dpi))
    return case_dir


_INPUTS = [{"bundle": "output/correlator/b.json", "dpi": "output/dpi/dpi_events.json"}]


def _post(case_dir, **body):
    client = TestClient(app_module.app)
    resp = client.post("/generate/weblog", json={"case_name": case_dir.name, "inputs": _INPUTS, **body})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_generate_weblog_llm_rules_per_indicator_and_log_type(case):
    result = _post(case, logs=["extra_files/bruteforce-logs.txt", "extra_files/stats.log"], sources=["llm"])
    reasons = {(s.get("input"), s.get("source"), s.get("indicator_id"), s.get("log_type")): s["reason"]
               for s in result["skipped"]}
    assert reasons[("extra_files/stats.log", None, None, None)] == "no Frigate line"
    log = "extra_files/bruteforce-logs.txt"
    assert reasons[(log, None, "indicator--1", "frigate_app")] == "no frigate_app events in the log"
    assert reasons[(log, None, "indicator--2", "nginx_access")] == "no nginx_access events of 10.244.7.7"

    (file,) = result["files"]
    assert (file["source"], file["log_type"], file["signals_found"]) == ("frigate_llm", "nginx_access", 1)
    assert file["output"] == "output/sigma/frigate_llm/extra_files_bruteforce-logs_nginx_access_sigma.json"
    assert file["events_parsed"] == 26 and file["valid_rules"] == 1
    assert (case / "output/weblog/extra_files_bruteforce-logs_nginx_access_events.jsonl").is_file()

    (entry,) = json.loads((case / file["output"]).read_text())
    assert entry["indicator_id"] is None and entry["signal_id"] == "indicator--1#nginx_access"
    assert entry["source_indicator_id"] == "indicator--1" and entry["events_matched"] == 25
    assert entry["correlation"]["type"] == "event_count" and entry["correlation"]["observed_max"] == 25
    assert ATTACKER not in entry["model_input"]                      # the IP selects, it is not described
    assert _FakeGenerator.calls == [entry["model_input"]]
    rule = entry["rules"][0]
    assert rule["valid"], rule["validation_errors"]
    assert "product: frigate" in rule["yaml"]                         # logsource forced


def test_llm_rule_with_process_fields_is_invalid(case):
    _FakeGenerator.outputs = [_PROCESS_RULE]
    result = _post(case, logs=["extra_files/bruteforce-logs.txt"], sources=["llm"])
    (entry,) = json.loads((case / result["files"][0]["output"]).read_text())
    rule = entry["rules"][0]
    assert not rule["valid"]
    assert "field 'Image' is not in the Frigate nginx_access events" in rule["validation_errors"]
    assert result["files"][0]["valid_rules"] == 0


def test_model_failure_is_recorded(case):
    _FakeGenerator.fail = True
    result = _post(case, logs=["extra_files/bruteforce-logs.txt"], sources=["llm"])
    assert result["files"][0]["failed"] == 1 and result["files"][0]["valid_rules"] == 0


def test_no_bundle_no_targets(case):
    client = TestClient(app_module.app)
    (case / "output" / "correlator" / "b.json").unlink()
    resp = client.post("/generate/weblog", json={"case_name": case.name, "logs": ["extra_files/bruteforce-logs.txt"]})
    assert resp.status_code == 200, resp.text
    assert resp.json()["files"] == []
    assert {"input": "extra_files/bruteforce-logs.txt",
            "reason": "no correlator bundle: no attack to describe"} in resp.json()["skipped"]


def test_dry_run_writes_nothing(case):
    result = _post(case, logs=["extra_files/bruteforce-logs.txt"], dry_run=True)
    llm, template = result["previews"]
    assert template["template_detection"]["selection"]["sc-status"] == 401
    preview = llm
    assert preview["user_prompt"] == f"Write a Sigma rule that detects: {preview['model_input']}"
    assert preview["stats"]["cs-uri-stem"]["top"] == [["/api/login", 25]]
    assert _FakeGenerator.calls == []
    assert not (case / "output" / "sigma").exists() and not (case / "output" / "weblog").exists()


def test_rejects_paths_outside_the_case(case):
    client = TestClient(app_module.app)
    resp = client.post("/generate/weblog", json={"case_name": case.name, "logs": ["../x.txt"]})
    assert resp.status_code == 422


def test_template_rule_detection_from_code_text_from_the_llm(case):
    result = _post(case, logs=["extra_files/bruteforce-logs.txt"], sources=["template"])
    (file,) = result["files"]
    assert file["output"] == "output/sigma/frigate_template/extra_files_bruteforce-logs_nginx_access_sigma.json"
    (entry,) = json.loads((case / file["output"]).read_text())
    (rule,) = entry["rules"]
    assert rule["valid"], rule["validation_errors"]
    parsed = yaml.safe_load(rule["yaml"])
    assert parsed["detection"] == {"selection": {"cs-method": "POST", "cs-uri-stem|endswith": "/login",
                                                 "sc-status": 401}, "condition": "selection"}
    assert parsed["title"] == "Brute Force Against Frigate Login"          # the LLM's
    assert rule["field_sources"] == {"title": "llm", "description": "llm", "level": "llm",
                                     "falsepositives": "code", "detection": "code"}
    assert "POST /login answered 401 in 25 of 25 events" in parsed["description"]
    assert entry["template_facts"] and entry["rule_source"] == "template"


def test_template_rule_is_built_when_the_model_fails(case):
    _FakeGenerator.fail = True
    result = _post(case, logs=["extra_files/bruteforce-logs.txt"], sources=["template"])
    (entry,) = json.loads((case / result["files"][0]["output"]).read_text())
    (rule,) = entry["rules"]
    assert rule["valid"] and rule["field_sources"]["title"] == "code" and entry["error"] is None
    assert rule["llm_notes"][0].startswith("RuntimeError: model down")


# ---------------------------------------------------------------------------
# Retries: only the named targets / indicators are generated again
# ---------------------------------------------------------------------------

def test_weblog_retry_regenerates_only_the_named_target(case):
    log = "extra_files/bruteforce-logs.txt"
    # Events of the second indicator's IP too, so the output file has two targets.
    lines = (case / log).read_text().splitlines() + [_access(second=i, ip="10.244.7.7", status=403)
                                                      for i in range(5)]
    (case / log).write_text("\n".join(lines) + "\n")
    _FakeGenerator.outputs = [_PROCESS_RULE]
    first = _post(case, logs=[log], sources=["llm"])
    out = case / first["files"][0]["output"]
    before = {e["signal_id"]: e for e in json.loads(out.read_text())}
    assert set(before) == {"indicator--1#nginx_access", "indicator--2#nginx_access"}
    assert first["files"][0]["valid_rules"] == 0

    _FakeGenerator.calls, _FakeGenerator.outputs = [], [_LLM_RULE]
    key = f"{log}#indicator--1#nginx_access"
    result = _post(case, logs=[log], sources=["llm"], signal_keys=[key])
    after = {e["signal_id"]: e for e in json.loads(out.read_text())}

    assert len(_FakeGenerator.calls) == 1 and result["files"][0]["signals_sent"] == 1
    assert after["indicator--1#nginx_access"]["rules"][0]["valid"]
    assert after["indicator--2#nginx_access"] == before["indicator--2#nginx_access"]   # kept as it was
    assert result["files"][0]["valid_rules"] == 1                                      # the whole file's


def _bundle_case(case_dir):
    pattern = "[ipv4-addr:value = '{}']"
    bundle = {"type": "bundle", "objects": [
        {"type": "indicator", "id": f"indicator--{n}", "pattern": pattern.format(ip),
         "name": f"x via DPI: {name}", "description": "d"}
        for n, ip, name in ((1, "10.0.0.1", "Port Scan"), (2, "10.0.0.2", "Port Scan"),
                            (3, "10.0.0.3", "Brute Force Authentication"))]}
    path = case_dir / "output" / "correlator" / "c.json"
    path.write_text(json.dumps(bundle))
    return "output/correlator/c.json"


def test_case_retry_regenerates_only_named_indicators_and_refreshes_duplicates(case):
    bundle = _bundle_case(case)
    _FakeGenerator.outputs = [_PROCESS_RULE]
    client = TestClient(app_module.app)
    resp = client.post("/generate/case", json={"case_name": case.name, "inputs": [bundle], "prompt_variant": "v0"})
    assert resp.status_code == 200, resp.text
    out = case / "output" / "sigma" / "c_sigma.json"
    before = {e["indicator_id"]: e for e in json.loads(out.read_text())}
    assert before["indicator--2"]["duplicate_of"] == "indicator--1"

    _FakeGenerator.calls, _FakeGenerator.outputs = [], [_LLM_RULE]
    resp = client.post("/generate/case", json={"case_name": case.name, "inputs": [bundle],
                                               "prompt_variant": "v0", "indicator_ids": ["indicator--1"]})
    assert resp.status_code == 200, resp.text
    after = {e["indicator_id"]: e for e in json.loads(out.read_text())}

    assert _FakeGenerator.calls == ["Port Scan"]
    assert resp.json()["files"][0]["indicators_sent"] == 1
    assert after["indicator--1"]["rules"][0]["title"] == "Brute Force Against Frigate Login"
    assert after["indicator--2"]["rules"] == after["indicator--1"]["rules"]       # duplicate refreshed
    assert after["indicator--3"] == before["indicator--3"]                        # kept as it was
