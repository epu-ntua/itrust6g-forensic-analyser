"""Tests for the SigmaGen stage's rule sources (correlator + Frigate logs) and rule publishing.

SigmaGen is mocked: the fake POST writes the result files SigmaGen would write, and
answers a retry (indicator_ids / signal_keys) by regenerating only those entries.
Run from backend_fastapi/:  python -m pytest -q tests/test_sigmagen_sources.py
"""
import json

import pytest

from utils.utils_communication import rabbitmq_communication as rc
from utils.utils_communication import sigma_rules_api
from utils.utils_general import case_management as cm
from utils.utils_sigmagen import run_sigmagen_for_case as rs

CASE = "Case_test_20261020_100000_abc123"
STAMP = CASE.removeprefix("Case_test_")
LOG = "extra_files/sqli-logs.txt"
BUNDLE = "output/correlator/eve__cap_sqli_correlation.json"
DPI_SIGMA = "output/sigma/eve__cap_sqli_correlation_sigma.json"
LLM_SIGMA = "output/sigma/frigate_llm/extra_files_sqli-logs_sigma.json"
TEMPLATE_SIGMA = "output/sigma/frigate_template/extra_files_sqli-logs_sigma.json"
INDICATORS = ("indicator--1", "indicator--2")
SIGNALS = ("frigate-login-failures", "frigate-sqli-db-username")


def _rule(title, valid=True):
    return {"yaml": f"title: {title}\n", "title": title, "valid": valid, "validation_errors": []}


class _Resp:
    def __init__(self, payload, status=200):
        self.status_code, self.ok, self._payload, self.text = status, status < 400, payload, ""

    def json(self):
        return self._payload

    def raise_for_status(self):
        pass


@pytest.fixture(autouse=True)
def no_sigma_api(monkeypatch):
    """The Sigma Rules API is not configured unless a test says so: no network calls."""
    monkeypatch.setattr(sigma_rules_api, "SIGMA_API_URL", "")
    monkeypatch.setattr(sigma_rules_api, "SIGMA_API_TOKEN", "")


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setattr(cm, "DATA_PROCESSING", str(tmp_path))
    case_dir = tmp_path / CASE
    info = {k: (v.copy() if isinstance(v, dict) else v) for k, v in cm.CASE_INFO_TEMPLATE.items()}
    info.update(case_name=CASE, origin="test", trigger={"run_id": "run-1", "x_run_ids": ["run-1"]},
                downloaded_data={"extra_files": [LOG, "extra_files/stats.log", "extra_files/frigate-request.txt"]},
                correlator_output={BUNDLE: {"inputs": []}})
    for rel in (LOG, "extra_files/stats.log", "extra_files/frigate-request.txt", BUNDLE):
        (case_dir / rel).parent.mkdir(parents=True, exist_ok=True)
        (case_dir / rel).write_text("x")
    (case_dir / "case_info.json").write_text(json.dumps(info))
    return case_dir


class _SigmaGen:
    """Fake SigmaGen. ``valid_after[key]`` = the attempt (generation of that entry) from which
    its rule is valid; 0 = never. The template rules are always valid."""

    def __init__(self, case_dir, valid_after=None, weblog_status=200):
        self.case_dir, self.calls, self.weblog_status = case_dir, [], weblog_status
        self.valid_after = valid_after or {}
        self.generations = {}

    def _gen(self, key):
        self.generations[key] = self.generations.get(key, 0) + 1
        after = self.valid_after.get(key, 1)
        return _rule(key, after != 0 and self.generations[key] >= after)

    def _write(self, rel, entries):
        (self.case_dir / rel).parent.mkdir(parents=True, exist_ok=True)
        (self.case_dir / rel).write_text(json.dumps(entries))

    def _read(self, rel):
        path = self.case_dir / rel
        return {e.get("indicator_id") or e["signal_id"]: e for e in json.loads(path.read_text())} if path.exists() else {}

    def post(self, url, json=None, timeout=None):
        self.calls.append((url.rsplit("/", 1)[-1], json))
        if url.endswith("/generate/case"):
            retry, old, entries, sent = json.get("indicator_ids"), self._read(DPI_SIGMA), [], 0
            for ind in INDICATORS:
                if retry is not None and ind not in retry:
                    entries.append(old[ind])
                else:
                    sent += 1
                    entries.append({"indicator_id": ind, "model_input": ind, "rules": [self._gen(ind)]})
            self._write(DPI_SIGMA, entries)
            valid = sum(r["valid"] for e in entries for r in e["rules"])
            return _Resp({"prompt_variant": "v1", "total_rules": len(entries), "files": [{
                "input": BUNDLE, "output": DPI_SIGMA, "indicators_found": 2, "indicators_sent": sent,
                "rules_generated": len(entries), "valid_rules": valid, "failed": 0}]})
        if self.weblog_status != 200:
            return _Resp({"detail": "boom"}, self.weblog_status)
        (source,) = json["sources"]
        out, retry = (LLM_SIGMA if source == "llm" else TEMPLATE_SIGMA), json.get("signal_keys")
        old, entries, sent = self._read(out), [], 0
        for sig in SIGNALS:
            if retry is not None and f"{LOG}#{sig}" not in retry:
                entries.append(old[sig])
            else:
                sent += 1
                rule = self._gen(f"{LOG}#{sig}") if source == "llm" else _rule(f"template {sig}")
                entries.append({"indicator_id": None, "signal_id": sig, "model_input": sig, "rules": [rule]})
        self._write(out, entries)
        return _Resp({"files": [{
            "input": LOG, "source": f"frigate_{source}", "output": out,
            "events": "output/weblog/extra_files_sqli-logs_events.jsonl", "events_parsed": 10,
            "signals_found": 2, "signals_sent": sent, "rules_generated": len(entries),
            "valid_rules": sum(r["valid"] for e in entries for r in e["rules"]), "failed": 0}],
            "skipped": [], "total_rules": len(entries)})


@pytest.fixture
def sigmagen(case, monkeypatch):
    def make(**kwargs):
        fake = _SigmaGen(case, **kwargs)
        monkeypatch.setattr(rs.requests, "get", lambda url, timeout=None: _Resp({"status": "ok"}))
        monkeypatch.setattr(rs.requests, "post", fake.post)
        return fake
    return make


def test_all_sources_recorded(case, sigmagen):
    fake = sigmagen()
    summary = rs.run_sigmagen_for_case("test", "specific", STAMP)

    assert [c[0] for c in fake.calls] == ["case", "weblog", "weblog"]   # no retries needed
    template_body, llm_body = fake.calls[1][1], fake.calls[2][1]
    assert template_body["sources"] == ["template"] and llm_body["sources"] == ["llm"]
    assert llm_body["logs"] == [LOG]                                      # stats.log, frigate-request.txt left out
    assert llm_body["inputs"] == [{"bundle": BUNDLE, "dpi": None}]        # the attacks: the correlator's
    assert summary["valid_rules"] == 2
    assert summary["frigate"]["by_source"] == {"frigate_template": {"total_rules": 2, "valid_rules": 2},
                                               "frigate_llm": {"total_rules": 2, "valid_rules": 2}}
    info = cm.read_case_info(CASE)
    assert set(info["sigmagen_output"]) == {DPI_SIGMA, LLM_SIGMA, TEMPLATE_SIGMA}
    assert info["sigmagen_output"][LLM_SIGMA]["attempts"] == 1


def test_dpi_retries_only_the_indicator_without_a_valid_rule(case, sigmagen):
    fake = sigmagen(valid_after={"indicator--2": 3})
    rs.run_sigmagen_for_case("test", "specific", STAMP)

    case_calls = [body for name, body in fake.calls if name == "case"]
    assert [b.get("indicator_ids") for b in case_calls] == [None, ["indicator--2"], ["indicator--2"]]
    assert fake.generations["indicator--1"] == 1
    record = cm.read_case_info(CASE)["sigmagen_output"][DPI_SIGMA]
    assert record["attempts"] == 3 and record["valid_rules"] == 2
    assert record["retried"] == ["indicator--2"] and record["unresolved"] == []
    assert record["indicators_sent"] == 2                                 # the first call's
    assert len(list((case / "output/rules_invalid/attempt_1").iterdir())) == 1
    assert len(list((case / "output/rules_invalid/attempt_2").iterdir())) == 1


def test_frigate_llm_retries_per_signal(case, sigmagen):
    key = f"{LOG}#frigate-sqli-db-username"
    fake = sigmagen(valid_after={key: 2})
    summary = rs.run_sigmagen_for_case("test", "specific", STAMP)

    llm_calls = [b for name, b in fake.calls if name == "weblog" and b["sources"] == ["llm"]]
    assert [b.get("signal_keys") for b in llm_calls] == [None, [key]]
    assert len([b for name, b in fake.calls if name == "weblog" and b["sources"] == ["template"]]) == 1
    record = cm.read_case_info(CASE)["sigmagen_output"][LLM_SIGMA]
    assert record["attempts"] == 2 and record["valid_rules"] == 2 and record["retried"] == [key]
    assert summary["frigate"]["llm_unresolved"] == 0
    assert (case / "output/rules_invalid/frigate_llm/attempt_1/extra_files_sqli-logs__rule01.yml").is_file()


def test_unresolved_signal_is_recorded_when_another_is_valid(case, sigmagen):
    key = f"{LOG}#frigate-sqli-db-username"
    sigmagen(valid_after={key: 0})
    summary = rs.run_sigmagen_for_case("test", "specific", STAMP, max_attempts=2)
    assert summary["frigate"]["llm_unresolved"] == 1                     # stage done: one LLM rule is valid
    assert cm.read_case_info(CASE)["sigmagen_output"][LLM_SIGMA]["unresolved"] == [key]


def test_stage_fails_when_frigate_llm_has_no_valid_rule_despite_templates(case, sigmagen):
    sigmagen(valid_after={f"{LOG}#{s}": 0 for s in SIGNALS})
    with pytest.raises(RuntimeError, match="Frigate LLM rules: no valid LLM rule .* after 2 attempt"):
        rs.run_sigmagen_for_case("test", "specific", STAMP, max_attempts=2)
    info = cm.read_case_info(CASE)
    assert info["sigmagen_output"][LLM_SIGMA]["valid_rules"] == 0
    assert info["sigmagen_output"][TEMPLATE_SIGMA]["valid_rules"] == 2   # still recorded


def test_stage_fails_when_dpi_has_no_valid_rule_and_frigate_still_runs(case, sigmagen):
    fake = sigmagen(valid_after={i: 0 for i in INDICATORS})
    with pytest.raises(RuntimeError, match="correlator rules: No valid Sigma rule"):
        rs.run_sigmagen_for_case("test", "specific", STAMP, max_attempts=2)
    assert "weblog" in [c[0] for c in fake.calls]
    assert LLM_SIGMA in cm.read_case_info(CASE)["sigmagen_output"]


def test_stage_fails_when_the_frigate_call_fails(case, sigmagen):
    sigmagen(weblog_status=500)
    with pytest.raises(RuntimeError, match="Frigate LLM rules: SigmaGen returned 500"):
        rs.run_sigmagen_for_case("test", "specific", STAMP)


def test_frigate_sources_off(case, sigmagen, monkeypatch):
    fake = sigmagen()
    monkeypatch.setattr(rs, "SIGMAGEN_FRIGATE_SOURCES", [])
    summary = rs.run_sigmagen_for_case("test", "specific", STAMP)
    assert [c[0] for c in fake.calls] == ["case"]
    assert summary["frigate"]["valid_rules"] == 0


def test_publish_sends_rules_of_every_subfolder(case, sigmagen, monkeypatch):
    sigmagen()
    rs.run_sigmagen_for_case("test", "specific", STAMP)
    sent = []
    monkeypatch.setattr(rc, "publish_rule", lambda body, headers=None: sent.append(headers))
    result = rc.publish_case_rules("test", "specific", STAMP, send=True)

    assert result["rules"] == 6
    assert sorted({h["x_rule_source"] for h in sent}) == ["dpi", "frigate_llm", "frigate_template"]
    assert "output/rules/frigate_llm/extra_files_sqli-logs__rule02.yml" in {h["x_rule_file"] for h in sent}
    for header in sent:
        assert (case / header["x_rule_file"]).is_file()
        assert header["x_run_id"] == "run-1"


def test_published_rules_of_an_api_case_carry_no_run_id(case, sigmagen, monkeypatch):
    info = cm.read_case_info(CASE)
    (case / "case_info.json").write_text(json.dumps({**info, "trigger": {"type": "api"}}))
    sigmagen()
    rs.run_sigmagen_for_case("test", "specific", STAMP)
    sent = []
    monkeypatch.setattr(rc, "publish_rule", lambda body, headers=None: sent.append(headers))
    rc.publish_case_rules("test", "specific", STAMP, send=True)
    # no x_run_id is made up (it used to be the case name): the case name has its own header
    assert sent and all("x_run_id" not in h and h["x_run_ids"] == [] for h in sent)
    assert {h["x_case_name"] for h in sent} == {CASE}


@pytest.fixture
def api_on(monkeypatch):
    """Sigma Rules API configured, every rule given an id (the fake rules carry none)."""
    monkeypatch.setattr(sigma_rules_api, "SIGMA_API_URL", "http://sigma.test")
    monkeypatch.setattr(sigma_rules_api, "SIGMA_API_TOKEN", "tok")
    ids = iter(f"00000000-0000-0000-0000-{n:012d}" for n in range(1, 100))
    monkeypatch.setattr(rc, "sigma_rule_id", lambda yaml: next(ids))
    monkeypatch.setattr(rc, "publish_rule", lambda body, headers=None: "msg-1")


def _published():
    return cm.read_case_info(CASE)["publish_rules_output"]


def test_published_rules_are_also_pushed_to_the_sigma_api(case, sigmagen, api_on, monkeypatch):
    sigmagen()
    rs.run_sigmagen_for_case("test", "specific", STAMP)
    pushed = []
    monkeypatch.setattr(sigma_rules_api, "push_rule", lambda yaml, rule_id: pushed.append(rule_id) or
                        {"action": "created", "repo_id": "repo-1", "status_code": 201})
    result = rc.publish_case_rules("test", "specific", STAMP, send=True)

    assert (result["api_pushed"], result["api_failed"]) == (6, 0) and len(pushed) == 6
    for entry in _published().values():
        assert entry["sent"] and entry["amqp_message_id"] == "msg-1"
        assert entry["sigma_api"]["pushed"] and entry["sigma_api"]["action"] == "created"
        assert entry["sigma_api"]["repo_id"] == "repo-1" and entry["sigma_api"]["pushed_at"]


def test_a_sigma_api_failure_is_recorded_and_the_queue_still_gets_the_rules(case, sigmagen, api_on, monkeypatch):
    sigmagen()
    rs.run_sigmagen_for_case("test", "specific", STAMP)
    sent = []
    monkeypatch.setattr(rc, "publish_rule", lambda body, headers=None: sent.append(headers) or "msg-1")

    def refuse(yaml, rule_id):
        raise sigma_rules_api.SigmaApiError("POST /sigma/repositories/r/rules: 422 invalid YAML")
    monkeypatch.setattr(sigma_rules_api, "push_rule", refuse)
    result = rc.publish_case_rules("test", "specific", STAMP, send=True)

    assert len(sent) == 6 and (result["api_pushed"], result["api_failed"]) == (0, 6)
    for entry in _published().values():
        assert entry["sent"] and not entry["sigma_api"]["pushed"]
        assert "422 invalid YAML" in entry["sigma_api"]["error"]


def test_sigma_api_not_configured_is_recorded_without_a_push(case, sigmagen, monkeypatch):
    sigmagen()
    rs.run_sigmagen_for_case("test", "specific", STAMP)
    monkeypatch.setattr(rc, "publish_rule", lambda body, headers=None: "msg-1")
    monkeypatch.setattr(sigma_rules_api, "push_rule", lambda *a: pytest.fail("pushed while not configured"))
    result = rc.publish_case_rules("test", "specific", STAMP, send=True)

    assert result["api_failed"] == 6
    assert {e["sigma_api"]["error"] for e in _published().values()} == {"SIGMA_API_URL / SIGMA_API_TOKEN not set"}


def test_rules_not_sent_are_not_pushed(case, sigmagen, api_on, monkeypatch):
    sigmagen()
    rs.run_sigmagen_for_case("test", "specific", STAMP)
    monkeypatch.setattr(sigma_rules_api, "push_rule", lambda *a: pytest.fail("pushed with send=False"))
    result = rc.publish_case_rules("test", "specific", STAMP, send=False)
    assert result["api_pushed"] == result["api_failed"] == 0
    assert all(e["sigma_api"] is None for e in _published().values())
