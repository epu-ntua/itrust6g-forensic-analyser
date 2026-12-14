#!/usr/bin/env python
"""Fetch the local LLM weights from the GitLab generic package registry.

Counterpart of ``publish_model.sh``. Downloads ``<MODEL_NAME>.tar`` for
``MODEL_VERSION``, checks it against the published ``.sha256`` and extracts it
to ``MODEL_TARGET_DIR/<MODEL_NAME>``. The tar is streamed straight into the
extractor, so only the extracted size is needed on disk.

Idempotent — a ``.package-version`` marker records what is installed; a run
with the same version is a no-op, a new version replaces the folder.

Env:
  GITLAB_URL          default https://gitlab.epu.ntua.gr
  GITLAB_PROJECT      default itrust6g/forensics-backend (path or numeric id)
  MODEL_PACKAGE       default sigmagen-model
  MODEL_NAME          default Qwen3-1.7B-SigmaRL
  MODEL_VERSION       required, e.g. 1.0.0
  MODEL_TARGET_DIR    default /models
  GITLAB_DEPLOY_USER  + GITLAB_DEPLOY_TOKEN   deploy token (read_package_registry), or
  GITLAB_TOKEN        personal/project access token
"""
from __future__ import annotations

import base64
import hashlib
import os
import shutil
import sys
import tarfile
import urllib.parse
import urllib.request
from pathlib import Path

MARKER = ".package-version"


def _env(name: str, default: str | None = None) -> str:
    value = os.getenv(name, default)
    if not value:
        sys.exit(f"x {name} is not set")
    return value


def _request(url: str) -> urllib.request.Request:
    req = urllib.request.Request(url)
    if os.getenv("GITLAB_DEPLOY_TOKEN"):
        creds = f"{_env('GITLAB_DEPLOY_USER')}:{os.environ['GITLAB_DEPLOY_TOKEN']}"
        req.add_header("Authorization", "Basic " + base64.b64encode(creds.encode()).decode())
    elif os.getenv("GITLAB_TOKEN"):
        req.add_header("PRIVATE-TOKEN", os.environ["GITLAB_TOKEN"])
    else:
        sys.exit("x set GITLAB_DEPLOY_USER + GITLAB_DEPLOY_TOKEN, or GITLAB_TOKEN")
    return req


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


def main() -> None:
    gitlab_url = os.getenv("GITLAB_URL", "https://gitlab.epu.ntua.gr").rstrip("/")
    project = urllib.parse.quote(os.getenv("GITLAB_PROJECT", "itrust6g/forensics-backend"), safe="")
    package = os.getenv("MODEL_PACKAGE", "sigmagen-model")
    name = os.getenv("MODEL_NAME", "Qwen3-1.7B-SigmaRL")
    version = _env("MODEL_VERSION")
    target_root = Path(os.getenv("MODEL_TARGET_DIR", "/models"))

    target = target_root / name
    marker = target / MARKER
    if marker.is_file() and marker.read_text().strip() == version and (target / "config.json").is_file():
        print(f"Model {name} {version} already present at {target}")
        return

    base = f"{gitlab_url}/api/v4/projects/{project}/packages/generic/{package}/{version}"
    tar_name = f"{name}.tar"

    with urllib.request.urlopen(_request(f"{base}/{tar_name}.sha256"), timeout=60) as resp:
        sha_fields = resp.read().decode().split()
    if not sha_fields:
        sys.exit(f"x {tar_name}.sha256 is empty")
    expected = sha_fields[0].lower()

    target_root.mkdir(parents=True, exist_ok=True)
    staging = target_root / f".staging-{name}"
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir()

    print(f"Downloading {package} {version} ({tar_name}) -> {target}")
    try:
        with urllib.request.urlopen(_request(f"{base}/{tar_name}"), timeout=60) as resp:
            reader = _HashingReader(resp)
            with tarfile.open(fileobj=reader, mode="r|") as tar:
                tar.extractall(staging, filter="data")
            # Drain any tar padding so the hash covers the whole file.
            while reader.read(1 << 20):
                pass
        actual = reader.sha256.hexdigest()
        if actual != expected:
            raise RuntimeError(f"sha256 mismatch: expected {expected}, got {actual}")

        extracted = staging / name
        if not (extracted / "config.json").is_file():
            raise RuntimeError(f"archive does not contain {name}/config.json")
        (extracted / MARKER).write_text(version)

        shutil.rmtree(target, ignore_errors=True)
        extracted.rename(target)
    finally:
        shutil.rmtree(staging, ignore_errors=True)

    print(f"Done: {target} ({reader.bytes / 1_073_741_824:.2f} GiB, sha256 OK)")


if __name__ == "__main__":
    main()
