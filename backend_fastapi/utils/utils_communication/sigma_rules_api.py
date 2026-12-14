"""
Send Sigma rules to the Sigma Rules API (FA → rules repository), next to the
fa-rules queue: publish_case_rules pushes every rule it sends to the queue here too.

The API keeps rules in repositories, and only a "local" repository (url
local://...) accepts rule writes. The FA writes into one local repository of its
own, local://{SIGMA_API_REPO_NAME}, found by its url and created on first use;
its id is cached for the process.

A rule is created with POST .../rules {"content": <YAML>}; when its id already
exists (the case was published again) it is replaced with PUT .../rules/{id},
a full replacement with the same YAML. A failure (not configured, unreachable,
a refused rule) raises SigmaApiError; publish_case_rules records it per rule and
the pipeline goes on.

Configuration (environment):
    SIGMA_API_URL        base URL of the API (the /sigma/... paths are added to it)
    SIGMA_API_TOKEN      Bearer token (route:sigma_repositories:create,
                         route:sigma_rules:create, route:sigma_rules:update)
    SIGMA_API_REPO_NAME  name of the FA's local repository (default forensic-analyser)
"""

import logging
import os
from typing import Optional

import requests

logger = logging.getLogger(__name__)

SIGMA_API_URL = os.getenv("SIGMA_API_URL", "").rstrip("/")
SIGMA_API_TOKEN = os.getenv("SIGMA_API_TOKEN", "")
# "or": an empty value (e.g. an unset CI variable in the k8s secret) means the default
SIGMA_API_REPO_NAME = os.getenv("SIGMA_API_REPO_NAME") or "forensic-analyser"
_TIMEOUT = 15

# Id of the FA's repository, found or created on first use.
_repo_id: Optional[str] = None


class SigmaApiError(Exception):
    """The Sigma Rules API is not configured, not reachable, or refused a request."""


def sigma_api_configured() -> bool:
    return bool(SIGMA_API_URL and SIGMA_API_TOKEN)


def _repo_url() -> str:
    return f"local://{SIGMA_API_REPO_NAME}"


def _request(session: requests.Session, method: str, path: str, **kwargs) -> requests.Response:
    """One API call; a connection error becomes SigmaApiError."""
    try:
        return session.request(method, f"{SIGMA_API_URL}{path}", timeout=_TIMEOUT, **kwargs)
    except requests.RequestException as e:
        raise SigmaApiError(f"{method} {path}: {type(e).__name__}: {e}") from e


def _refused(method: str, path: str, resp: requests.Response) -> SigmaApiError:
    return SigmaApiError(f"{method} {path}: {resp.status_code} {(resp.text or '')[:300]}")


def _find_repository(session: requests.Session) -> Optional[str]:
    """The id of the FA's repository, or None if it does not exist."""
    resp = _request(session, "GET", "/sigma/repositories")
    if resp.status_code != 200:
        raise _refused("GET", "/sigma/repositories", resp)
    repos = resp.json()
    if isinstance(repos, dict):  # tolerate a wrapped list
        repos = repos.get("items") or repos.get("repositories") or []
    for repo in repos:
        if repo.get("url") == _repo_url():
            return str(repo["id"])
    for repo in repos:
        if repo.get("name") == SIGMA_API_REPO_NAME:
            raise SigmaApiError(f"repository '{SIGMA_API_REPO_NAME}' exists with url "
                                f"{repo.get('url')!r}, not {_repo_url()!r}: rules cannot be written to it")
    return None


def get_repository_id(session: requests.Session, refresh: bool = False) -> str:
    """
    The id of the Forensic Analyser's local repository (local://{SIGMA_API_REPO_NAME}),
    created on first use and cached for the process; ``refresh`` looks it up again.
    Raises SigmaApiError when the API refuses.
    """
    global _repo_id
    if _repo_id and not refresh:
        return _repo_id
    repo_id = _find_repository(session)
    if repo_id is None:
        resp = _request(session, "POST", "/sigma/repositories",
                        json={"name": SIGMA_API_REPO_NAME, "url": _repo_url()})
        if resp.status_code == 201:
            repo_id = str(resp.json()["id"])
            logger.info("[Sigma API] Created repository %s (%s)", SIGMA_API_REPO_NAME, repo_id)
        elif resp.status_code == 409:  # created in the meantime
            repo_id = _find_repository(session)
            if repo_id is None:
                raise _refused("POST", "/sigma/repositories", resp)
        else:
            raise _refused("POST", "/sigma/repositories", resp)
    _repo_id = repo_id
    return repo_id


def push_rule(rule_yaml: str, rule_id: str) -> dict:
    """
    Create a Sigma rule in the Forensic Analyser's local repository of the Sigma
    Rules API, or replace it (PUT, full YAML) when its id already exists. Returns
    {action: created|updated, repo_id, status_code}; raises SigmaApiError on any
    refusal or connection error.
    """
    if not sigma_api_configured():
        raise SigmaApiError("SIGMA_API_URL / SIGMA_API_TOKEN not set")
    body = {"content": rule_yaml}
    with requests.Session() as session:
        session.headers["Authorization"] = f"Bearer {SIGMA_API_TOKEN}"
        repo_id = get_repository_id(session)
        path = f"/sigma/repositories/{repo_id}/rules"
        resp = _request(session, "POST", path, json=body)
        if resp.status_code == 404:  # our repository was deleted: find or create it again
            repo_id = get_repository_id(session, refresh=True)
            path = f"/sigma/repositories/{repo_id}/rules"
            resp = _request(session, "POST", path, json=body)
        if resp.status_code == 201:
            return {"action": "created", "repo_id": repo_id, "status_code": 201}
        if resp.status_code != 409:
            raise _refused("POST", path, resp)

        put_path = f"{path}/{rule_id}"
        resp = _request(session, "PUT", put_path, json=body)
        if resp.status_code == 200:
            return {"action": "updated", "repo_id": repo_id, "status_code": 200}
        if resp.status_code == 404:
            raise SigmaApiError(f"rule id {rule_id} already exists in another repository "
                                f"(POST answered 409, PUT {put_path} answered 404)")
        raise _refused("PUT", put_path, resp)
