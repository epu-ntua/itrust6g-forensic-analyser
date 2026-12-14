"""Tests for the Sigma Rules API client (sigma_rules_api). No network: requests.Session is faked.

Run from backend_fastapi/:  python -m pytest -q tests/test_sigma_rules_api.py
"""
import pytest

from utils.utils_communication import sigma_rules_api as api

RULE_ID = "7d57e70d-9ca9-4f4f-8d68-7b0c8f5d9f01"
RULE = f"title: Bash Executing Exploit Script\nid: {RULE_ID}\n"
OURS = {"id": "repo-1", "name": "forensic-analyser", "url": "local://forensic-analyser"}


class _Resp:
    def __init__(self, status, payload=None, text=""):
        self.status_code, self._payload, self.text = status, payload, text

    def json(self):
        return self._payload


class _Session:
    """Answers each (method, path) from a list of responses, in order; records every call."""

    def __init__(self, answers):
        self.answers = {k: list(v) for k, v in answers.items()}
        self.calls = []
        self.headers = {}

    def request(self, method, url, timeout=None, json=None):
        path = url[len(api.SIGMA_API_URL):]
        self.calls.append((method, path, json))
        return self.answers[(method, path)].pop(0)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture(autouse=True)
def configured(monkeypatch):
    monkeypatch.setattr(api, "SIGMA_API_URL", "http://sigma.test")
    monkeypatch.setattr(api, "SIGMA_API_TOKEN", "tok")
    monkeypatch.setattr(api, "SIGMA_API_REPO_NAME", "forensic-analyser")
    monkeypatch.setattr(api, "_repo_id", None)


@pytest.fixture
def session(monkeypatch):
    """Install a fake session with the given answers; returns it."""
    def install(answers):
        fake = _Session(answers)
        monkeypatch.setattr(api.requests, "Session", lambda: fake)
        return fake
    return install


def test_existing_repository_is_found_by_its_url(session):
    fake = session({("GET", "/sigma/repositories"): [_Resp(200, [
        {"id": "other", "name": "x", "url": "https://github.com/x"}, OURS])]})
    assert api.get_repository_id(fake) == "repo-1"
    assert [c[0] for c in fake.calls] == ["GET"]


def test_missing_repository_is_created_and_cached(session):
    fake = session({("GET", "/sigma/repositories"): [_Resp(200, [])],
                    ("POST", "/sigma/repositories"): [_Resp(201, OURS)]})
    assert api.get_repository_id(fake) == "repo-1"
    assert fake.calls[1] == ("POST", "/sigma/repositories",
                             {"name": "forensic-analyser", "url": "local://forensic-analyser"})
    assert api.get_repository_id(fake) == "repo-1"
    assert len(fake.calls) == 2


def test_repository_created_meanwhile_is_listed_again(session):
    fake = session({("GET", "/sigma/repositories"): [_Resp(200, []), _Resp(200, [OURS])],
                    ("POST", "/sigma/repositories"): [_Resp(409, text="duplicate")]})
    assert api.get_repository_id(fake) == "repo-1"
    assert [c[0] for c in fake.calls] == ["GET", "POST", "GET"]


def test_repository_with_our_name_but_not_local_is_refused(session):
    fake = session({("GET", "/sigma/repositories"): [_Resp(200, [
        {"id": "r", "name": "forensic-analyser", "url": "https://github.com/x"}])]})
    with pytest.raises(api.SigmaApiError, match="rules cannot be written"):
        api.get_repository_id(fake)


def test_new_rule_is_created(session):
    fake = session({("GET", "/sigma/repositories"): [_Resp(200, [OURS])],
                    ("POST", "/sigma/repositories/repo-1/rules"): [_Resp(201, {})]})
    assert api.push_rule(RULE, RULE_ID) == {"action": "created", "repo_id": "repo-1", "status_code": 201}
    assert fake.calls[-1] == ("POST", "/sigma/repositories/repo-1/rules", {"content": RULE})
    assert fake.headers["Authorization"] == "Bearer tok"


def test_existing_rule_is_replaced(session):
    fake = session({("GET", "/sigma/repositories"): [_Resp(200, [OURS])],
                    ("POST", "/sigma/repositories/repo-1/rules"): [_Resp(409)],
                    ("PUT", f"/sigma/repositories/repo-1/rules/{RULE_ID}"): [_Resp(200, {})]})
    assert api.push_rule(RULE, RULE_ID)["action"] == "updated"
    assert fake.calls[-1] == ("PUT", f"/sigma/repositories/repo-1/rules/{RULE_ID}", {"content": RULE})


def test_deleted_repository_is_found_again_and_the_rule_retried(session, monkeypatch):
    monkeypatch.setattr(api, "_repo_id", "gone")
    new = {**OURS, "id": "repo-2"}
    fake = session({("POST", "/sigma/repositories/gone/rules"): [_Resp(404)],
                    ("GET", "/sigma/repositories"): [_Resp(200, [])],
                    ("POST", "/sigma/repositories"): [_Resp(201, new)],
                    ("POST", "/sigma/repositories/repo-2/rules"): [_Resp(201, {})]})
    assert api.push_rule(RULE, RULE_ID) == {"action": "created", "repo_id": "repo-2", "status_code": 201}
    assert api._repo_id == "repo-2"


def test_invalid_rule_raises_with_the_status(session, monkeypatch):
    monkeypatch.setattr(api, "_repo_id", "repo-1")
    session({("POST", "/sigma/repositories/repo-1/rules"): [_Resp(422, text="invalid YAML")]})
    with pytest.raises(api.SigmaApiError, match="422 invalid YAML"):
        api.push_rule(RULE, RULE_ID)


def test_rule_id_of_another_repository_raises(session, monkeypatch):
    monkeypatch.setattr(api, "_repo_id", "repo-1")
    session({("POST", "/sigma/repositories/repo-1/rules"): [_Resp(409)],
             ("PUT", f"/sigma/repositories/repo-1/rules/{RULE_ID}"): [_Resp(404)]})
    with pytest.raises(api.SigmaApiError, match="another repository"):
        api.push_rule(RULE, RULE_ID)


def test_connection_error_raises_sigma_api_error(session, monkeypatch):
    fake = session({})

    def down(*args, **kwargs):
        raise api.requests.ConnectionError("refused")
    fake.request = down
    with pytest.raises(api.SigmaApiError, match="ConnectionError"):
        api.push_rule(RULE, RULE_ID)


@pytest.mark.parametrize("missing", ["SIGMA_API_URL", "SIGMA_API_TOKEN"])
def test_not_configured_raises_without_a_request(session, monkeypatch, missing):
    fake = session({})
    monkeypatch.setattr(api, missing, "")
    with pytest.raises(api.SigmaApiError, match="not set"):
        api.push_rule(RULE, RULE_ID)
    assert fake.calls == []
