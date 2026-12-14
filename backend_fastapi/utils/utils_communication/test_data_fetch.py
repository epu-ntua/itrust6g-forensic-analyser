"""
Download the test data sets from the GitLab generic package registry into
DATA_UNPROCESSED/wp4_grafana_data/<set>/ (prod: the unprocessed-data volume).

Each set is one package, published by scripts/publish_test_data.sh:
    package  {TEST_DATA_PACKAGE_PREFIX}<set>   e.g. test-data-use_case_1_sqli
    files    <set>.tar.gz (unpacks to <set>/...) and <set>.tar.gz.sha256

A set is downloaded once per version: its folder gets a ".package-version" marker.
A folder without a marker (local or hand-placed data) is never overwritten unless
``force``. The archive is unpacked into a staging folder on the same volume while
it is hashed, checked against the published sha256, and only then swapped in, so a
failed or interrupted download never leaves a broken set behind.

Downloads run one at a time in a background job (start_job / job_status), started by
POST /testing/test-data/download or, for the sets in TEST_DATA_SETS that are missing,
at backend startup (app.py).

The benign filter's DistilBERT model comes from the same registry, the same way
(fetch_model / start_model_fetch, at startup when ATTACK_FILTER_MODEL_VERSION is set):
    package  {MODEL_PACKAGE_PREFIX}<folder>   e.g. model-distilbert_attack_filter_prepared
    files    <folder>.tar.gz and <folder>.tar.gz.sha256 (same publish script)
unpacked to ATTACK_FILTER_MODEL_DIR (prod: on the unprocessed-data volume, so a new
pod finds it there and skips the download).

Configuration (environment):
    GITLAB_URL                 default https://gitlab.pdmfc.com
    GITLAB_PROJECT             default it6/ntua/forensic-analyser-apps
    TEST_DATA_PACKAGE_PREFIX   default test-data-
    TEST_DATA_VERSION          default 1.1.0
    TEST_DATA_SETS             comma-separated sets fetched at startup; empty: none (local)
    TEST_DATA_DEPLOY_USER      deploy token (scope read_package_registry): user name
    TEST_DATA_DEPLOY_TOKEN     deploy token: the token
    ATTACK_FILTER_MODEL_VERSION  model package version fetched at startup; empty: none (local)
    MODEL_PACKAGE_PREFIX       default model-
"""

import hashlib
import logging
import os
import re
import shutil
import tarfile
import threading
import time
from pathlib import Path
from typing import Callable, List, Optional
from urllib.parse import quote

import requests

from utils.utils_communication.data_download import DATA_UNPROCESSED, LOCAL_DATA_ROOT

logger = logging.getLogger(__name__)

GITLAB_URL = os.environ.get("GITLAB_URL", "https://gitlab.pdmfc.com").rstrip("/")
GITLAB_PROJECT = os.environ.get("GITLAB_PROJECT", "it6/ntua/forensic-analyser-apps")
PACKAGE_PREFIX = os.environ.get("TEST_DATA_PACKAGE_PREFIX", "test-data-")
TEST_DATA_VERSION = os.environ.get("TEST_DATA_VERSION", "1.1.0")
TEST_DATA_SETS = [s.strip() for s in os.environ.get("TEST_DATA_SETS", "").split(",") if s.strip()]
DEPLOY_USER = os.environ.get("TEST_DATA_DEPLOY_USER", "")
DEPLOY_TOKEN = os.environ.get("TEST_DATA_DEPLOY_TOKEN", "")
MODEL_PACKAGE_PREFIX = os.environ.get("MODEL_PACKAGE_PREFIX", "model-")
ATTACK_FILTER_MODEL_VERSION = os.environ.get("ATTACK_FILTER_MODEL_VERSION", "")

MARKER = ".package-version"
_SET_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_CHUNK = 1024 * 1024


class JobRunning(RuntimeError):
    """A download job is already running."""


def data_root() -> Path:
    """Folder holding the sets: DATA_UNPROCESSED/wp4_grafana_data."""
    return Path(DATA_UNPROCESSED) / LOCAL_DATA_ROOT


def registry_configured() -> bool:
    return bool(DEPLOY_USER and DEPLOY_TOKEN)


def check_set_name(name: str) -> str:
    """A plain folder name (no path, no leading dot); raises ValueError otherwise."""
    if not _SET_NAME.match(name or "") or name in (".", ".."):
        raise ValueError(f"invalid test data set name '{name}'")
    return name


def _package_url(name: str, version: str, file_name: str, prefix: Optional[str] = None) -> str:
    project = quote(GITLAB_PROJECT, safe="")
    return (f"{GITLAB_URL}/api/v4/projects/{project}/packages/generic/"
            f"{PACKAGE_PREFIX if prefix is None else prefix}{name}/{version}/{file_name}")


def _get(url: str, stream: bool = False) -> requests.Response:
    resp = requests.get(url, auth=(DEPLOY_USER, DEPLOY_TOKEN), stream=stream, timeout=(10, 300))
    if resp.status_code != 200:
        detail = "" if stream else resp.text[:200]
        resp.close()
        raise RuntimeError(f"registry returned {resp.status_code} for {url} {detail}".strip())
    return resp


class _HashingReader:
    """File-like wrapper that hashes and counts everything read through it."""

    def __init__(self, raw) -> None:
        self._raw = raw
        self.sha256 = hashlib.sha256()
        self.bytes = 0

    def read(self, size: int = -1) -> bytes:
        chunk = self._raw.read(size)
        self.sha256.update(chunk)
        self.bytes += len(chunk)
        return chunk

    def drain(self) -> None:
        """Read (and hash) whatever the tar reader left, e.g. end-of-archive padding."""
        while self.read(_CHUNK):
            pass


def installed_version(name: str, root: Optional[Path] = None) -> Optional[str]:
    """The set's marker version, "local" for a folder without marker, None if absent."""
    folder = (root or data_root()) / name
    if not folder.is_dir():
        return None
    marker = folder / MARKER
    return marker.read_text(encoding="utf-8").strip() if marker.is_file() else "local"


def installed_sets() -> List[dict]:
    """The sets present on disk, with their version (or "local") and size."""
    root = data_root()
    if not root.is_dir():
        return []
    result = []
    for folder in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")):
        size = sum(f.stat().st_size for f in folder.rglob("*") if f.is_file())
        result.append({"set": folder.name, "version": installed_version(folder.name),
                       "size_mb": round(size / 1_048_576, 1)})
    return result


def fetch_set(name: str, version: str = TEST_DATA_VERSION, force: bool = False,
              root: Optional[Path] = None, prefix: Optional[str] = None) -> dict:
    """
    Download one set into data_root()/<name> (or ``root``/<name>, from package
    ``prefix``<name>; default PACKAGE_PREFIX). Returns {"set", "result", ...} where
    result is "fetched", "skipped (present)" or "skipped (local)". Raises on failure,
    leaving any existing copy of the set untouched.
    """
    check_set_name(name)
    current = installed_version(name, root)
    if not force and current == version:
        return {"set": name, "result": "skipped (present)", "version": version}
    if not force and current == "local":
        return {"set": name, "result": "skipped (local)"}
    if not registry_configured():
        raise RuntimeError("registry credentials not configured "
                           "(TEST_DATA_DEPLOY_USER / TEST_DATA_DEPLOY_TOKEN)")

    root = root or data_root()
    root.mkdir(parents=True, exist_ok=True)
    tar_name = f"{name}.tar.gz"
    expected = _get(_package_url(name, version, f"{tar_name}.sha256", prefix)).text.split()[0].lower()

    staging = root / f".staging-{name}"
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir()
    try:
        start = time.perf_counter()
        with _get(_package_url(name, version, tar_name, prefix), stream=True) as resp:
            resp.raw.decode_content = False  # hash the bytes exactly as published
            reader = _HashingReader(resp.raw)
            with tarfile.open(fileobj=reader, mode="r|gz") as tar:
                # "data" filter: no absolute paths, no "..", no links leaving the folder
                tar.extractall(staging, filter="data")
            reader.drain()
        actual = reader.sha256.hexdigest()
        if actual != expected:
            raise RuntimeError(f"sha256 mismatch for {tar_name}: expected {expected}, got {actual}")
        entries = [p.name for p in staging.iterdir()]
        if entries != [name] or not (staging / name).is_dir():
            raise RuntimeError(f"{tar_name} must contain only the folder '{name}/', found {entries}")

        target = root / name
        old = root / f".old-{name}"
        shutil.rmtree(old, ignore_errors=True)
        if target.exists():
            target.rename(old)
        (staging / name).rename(target)
        shutil.rmtree(old, ignore_errors=True)
        (target / MARKER).write_text(version, encoding="utf-8")
    finally:
        shutil.rmtree(staging, ignore_errors=True)

    return {"set": name, "result": "fetched", "version": version,
            "size_mb": round(reader.bytes / 1_048_576, 1),
            "duration_seconds": round(time.perf_counter() - start, 1)}


# ---------------------------------------------------------------------------
# Background job: one download job at a time
# ---------------------------------------------------------------------------

_job_lock = threading.Lock()
_job: dict = {"state": "idle"}


def job_status() -> dict:
    with _job_lock:
        return {k: (list(v) if isinstance(v, list) else v) for k, v in _job.items()}


def _run_job(sets: List[str], version: str, force: bool,
             on_fetched: Optional[Callable[[str], None]]) -> None:
    failed = False
    for name in sets:
        with _job_lock:
            _job["current"] = name
        try:
            result = fetch_set(name, version, force)
            logger.info("[TestData] %s: %s", name, result["result"])
        except Exception as e:
            logger.exception("[TestData] %s: failed", name)
            result = {"set": name, "result": f"failed: {e}"}
            failed = True
        with _job_lock:
            _job["results"].append(result)
        if result["result"] == "fetched" and on_fetched is not None:
            try:
                on_fetched(name)
            except Exception:
                logger.exception("[TestData] after-fetch step for %s failed", name)
    with _job_lock:
        _job.update(state="failed" if failed else "done", current=None,
                    finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))


def start_job(sets: List[str], version: str = TEST_DATA_VERSION, force: bool = False,
              on_fetched: Optional[Callable[[str], None]] = None) -> dict:
    """
    Start downloading ``sets`` in a background thread and return the job status.
    Raises JobRunning if a job is running, ValueError for an invalid set name.
    ``on_fetched(name)`` runs after each set that was actually downloaded.
    """
    sets = [check_set_name(s) for s in dict.fromkeys(sets)]
    if not sets:
        raise ValueError("no test data sets given")
    with _job_lock:
        if _job.get("state") == "running":
            raise JobRunning(f"a download job is already running ({_job.get('sets')})")
        _job.clear()
        _job.update(state="running", sets=sets, version=version, force=force, current=None,
                    results=[], finished_at=None,
                    started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    threading.Thread(target=_run_job, args=(sets, version, force, on_fetched),
                     name="test-data-fetch", daemon=True).start()
    return job_status()


# ---------------------------------------------------------------------------
# Benign-filter model: one package, downloaded once per version
# ---------------------------------------------------------------------------

_model_lock = threading.Lock()
_model_job: dict = {"state": "idle"}


def fetch_model(model_dir: Path, version: str = ATTACK_FILTER_MODEL_VERSION,
                force: bool = False) -> dict:
    """
    Download the model folder ``model_dir`` from package MODEL_PACKAGE_PREFIX<folder name>
    (fetch_set with root = its parent). A folder without marker (a local copy) is kept.
    """
    model_dir = Path(model_dir)
    return fetch_set(check_set_name(model_dir.name), version, force,
                     root=model_dir.parent, prefix=MODEL_PACKAGE_PREFIX)


def model_status() -> dict:
    with _model_lock:
        return dict(_model_job)


def start_model_fetch(model_dir: Path, version: str = ATTACK_FILTER_MODEL_VERSION) -> dict:
    """Run fetch_model in a background thread (its own job, next to the test data's)."""
    with _model_lock:
        if _model_job.get("state") == "running":
            return dict(_model_job)
        _model_job.clear()
        _model_job.update(state="running", model_dir=str(model_dir), version=version,
                          result=None, finished_at=None,
                          started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))

    def run() -> None:
        try:
            result = fetch_model(model_dir, version)
            logger.info("[Model] %s: %s", model_dir, result["result"])
            state, outcome = "done", result
        except Exception as e:
            logger.exception("[Model] %s: failed", model_dir)
            state, outcome = "failed", {"result": f"failed: {e}"}
        with _model_lock:
            _model_job.update(state=state, result=outcome,
                              finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))

    threading.Thread(target=run, name="model-fetch", daemon=True).start()
    return model_status()
