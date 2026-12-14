"""Tests for the test-data download (registry mocked; archives built in a temp folder).

Run from backend_fastapi/:  python -m pytest -q tests/test_test_data_fetch.py
"""
import hashlib
import io
import tarfile
import threading
import time

import pytest

from utils.utils_communication import test_data_fetch as tdf


def _tar_gz(members: dict) -> bytes:
    """A .tar.gz with {path: bytes} files."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path, data in members.items():
            info = tarfile.TarInfo(path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class _Resp:
    def __init__(self, status=200, body=b""):
        self.status_code = status
        self.text = body.decode("utf-8", "ignore")
        self.raw = io.BytesIO(body)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def registry(tmp_path, monkeypatch):
    """Point the module at a temp folder and a fake registry: {set: (tar bytes, sha256)}."""
    monkeypatch.setattr(tdf, "DATA_UNPROCESSED", str(tmp_path))
    monkeypatch.setattr(tdf, "DEPLOY_USER", "user")
    monkeypatch.setattr(tdf, "DEPLOY_TOKEN", "token")
    packages = {}
    calls = []

    def fake_get(url, auth=None, stream=False, timeout=None):
        calls.append(url)
        for name, (data, sha) in packages.items():
            if url.endswith(f"/{name}.tar.gz.sha256"):
                return _Resp(body=f"{sha}  {name}.tar.gz\n".encode())
            if url.endswith(f"/{name}.tar.gz"):
                return _Resp(body=data)
        return _Resp(404, b'{"message":"404 Package Not Found"}')

    monkeypatch.setattr(tdf.requests, "get", fake_get)

    def publish(name, members, sha=None):
        data = _tar_gz(members)
        packages[name] = (data, sha or hashlib.sha256(data).hexdigest())

    return {"root": tmp_path / "wp4_grafana_data", "publish": publish, "calls": calls}


def test_fetch_writes_set_and_marker(registry):
    registry["publish"]("set_a", {"set_a/pcap/a.pcap": b"PCAP", "set_a/suricata/eve.json": b"{}"})
    result = tdf.fetch_set("set_a", "1.0.0")
    assert result["result"] == "fetched"
    assert (registry["root"] / "set_a/pcap/a.pcap").read_bytes() == b"PCAP"
    assert tdf.installed_version("set_a") == "1.0.0"
    assert not any(p.name.startswith(".") for p in registry["root"].iterdir())  # no staging left


def test_same_version_is_skipped(registry):
    registry["publish"]("set_a", {"set_a/x.txt": b"x"})
    tdf.fetch_set("set_a", "1.0.0")
    calls_before = len(registry["calls"])
    assert tdf.fetch_set("set_a", "1.0.0")["result"] == "skipped (present)"
    assert len(registry["calls"]) == calls_before  # no request at all


def test_local_folder_without_marker_is_kept(registry):
    local = registry["root"] / "set_a"
    local.mkdir(parents=True)
    (local / "mine.txt").write_text("local data")
    registry["publish"]("set_a", {"set_a/x.txt": b"x"})
    assert tdf.fetch_set("set_a", "1.0.0")["result"] == "skipped (local)"
    assert (local / "mine.txt").read_text() == "local data"


def test_force_replaces_the_set(registry):
    local = registry["root"] / "set_a"
    local.mkdir(parents=True)
    (local / "old.txt").write_text("old")
    registry["publish"]("set_a", {"set_a/new.txt": b"new"})
    assert tdf.fetch_set("set_a", "1.0.0", force=True)["result"] == "fetched"
    assert (local / "new.txt").read_bytes() == b"new"
    assert not (local / "old.txt").exists()


def test_sha_mismatch_keeps_existing_set(registry):
    registry["publish"]("set_a", {"set_a/v1.txt": b"1"})
    tdf.fetch_set("set_a", "1.0.0")
    registry["publish"]("set_a", {"set_a/v2.txt": b"2"}, sha="0" * 64)
    with pytest.raises(RuntimeError, match="sha256 mismatch"):
        tdf.fetch_set("set_a", "2.0.0")
    assert (registry["root"] / "set_a/v1.txt").exists()
    assert tdf.installed_version("set_a") == "1.0.0"
    assert sorted(p.name for p in registry["root"].iterdir()) == ["set_a"]


def test_wrong_top_folder_is_rejected(registry):
    registry["publish"]("set_a", {"other/x.txt": b"x"})
    with pytest.raises(RuntimeError, match="only the folder 'set_a/'"):
        tdf.fetch_set("set_a", "1.0.0")
    assert not (registry["root"] / "set_a").exists()


def test_path_traversal_is_rejected(registry):
    registry["publish"]("set_a", {"set_a/ok.txt": b"x", "../escape.txt": b"x"})
    with pytest.raises(Exception):
        tdf.fetch_set("set_a", "1.0.0")
    assert not (registry["root"].parent / "escape.txt").exists()


def test_missing_package_reports_status(registry):
    with pytest.raises(RuntimeError, match="404"):
        tdf.fetch_set("nope", "1.0.0")


@pytest.mark.parametrize("name", ["../x", "a/b", ".hidden", "", ".."])
def test_invalid_names(name):
    with pytest.raises(ValueError):
        tdf.check_set_name(name)


def test_job_runs_in_background_and_rejects_a_second_one(registry, monkeypatch):
    registry["publish"]("set_a", {"set_a/x.txt": b"x"})
    release = threading.Event()
    real_fetch = tdf.fetch_set

    def slow_fetch(*args, **kwargs):
        release.wait(5)
        return real_fetch(*args, **kwargs)

    monkeypatch.setattr(tdf, "fetch_set", slow_fetch)
    fetched = []
    assert tdf.start_job(["set_a", "missing"], "1.0.0", on_fetched=fetched.append)["state"] == "running"
    with pytest.raises(tdf.JobRunning):
        tdf.start_job(["set_a"], "1.0.0")
    release.set()
    for _ in range(50):
        if tdf.job_status()["state"] != "running":
            break
        time.sleep(0.1)
    status = tdf.job_status()
    assert status["state"] == "failed"  # "missing" has no package
    assert [r["result"] for r in status["results"]][0] == "fetched"
    assert status["results"][1]["result"].startswith("failed:")
    assert fetched == ["set_a"]


# ---------------------------------------------------------------------------
# Benign-filter model
# ---------------------------------------------------------------------------

MODEL = "distilbert_attack_filter_prepared"


def test_model_fetch_uses_model_package_and_folder(registry, tmp_path):
    registry["publish"](MODEL, {f"{MODEL}/config.json": b"{}", f"{MODEL}/model.safetensors": b"W"})
    model_dir = tmp_path / "models" / MODEL
    assert tdf.fetch_model(model_dir, "1.0.0")["result"] == "fetched"
    assert (model_dir / "model.safetensors").read_bytes() == b"W"
    assert tdf.installed_version(MODEL, model_dir.parent) == "1.0.0"
    assert all(f"/packages/generic/model-{MODEL}/1.0.0/" in url for url in registry["calls"])
    # A new pod finds it on the volume: nothing downloaded again.
    registry["calls"].clear()
    assert tdf.fetch_model(model_dir, "1.0.0")["result"] == "skipped (present)"
    assert registry["calls"] == []


def test_local_model_folder_is_kept(registry, tmp_path):
    registry["publish"](MODEL, {f"{MODEL}/config.json": b"{}"})
    model_dir = tmp_path / "models" / MODEL
    model_dir.mkdir(parents=True)
    (model_dir / "config.json").write_text("local")
    assert tdf.fetch_model(model_dir, "1.0.0")["result"] == "skipped (local)"
    assert (model_dir / "config.json").read_text() == "local"


def test_model_fetch_runs_in_background(registry, tmp_path):
    registry["publish"](MODEL, {f"{MODEL}/config.json": b"{}"})
    model_dir = tmp_path / "models" / MODEL
    assert tdf.start_model_fetch(model_dir, "1.0.0")["state"] == "running"
    for _ in range(50):
        if tdf.model_status()["state"] != "running":
            break
        time.sleep(0.1)
    status = tdf.model_status()
    assert status["state"] == "done" and status["result"]["result"] == "fetched"
    assert (model_dir / "config.json").is_file()


def test_missing_model_gives_a_clear_error(tmp_path):
    from utils.utils_benign_filter.benign_filter_management import load_model
    with pytest.raises(FileNotFoundError, match="Benign-filter model not found"):
        load_model(tmp_path / "nothing", None)
