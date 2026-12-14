#!/usr/bin/env python
"""Fetch the local LLM weights from the source selected by MODEL_SOURCE.

Entry point of the k8s init container. Switching source is a one-line change in
the deployment manifest; both downloaders stay in the image.

  MODEL_SOURCE=huggingface  (default)  -> download_model.py  (public HF repo)
  MODEL_SOURCE=registry                -> fetch_model.py     (GitLab generic package registry)

See MODEL_DOWNLOAD.md at the repo root for the env each source needs.
"""
import os
import runpy
import sys
from pathlib import Path

SOURCES = {
    "huggingface": "download_model.py",
    "registry": "fetch_model.py",
}

source = os.getenv("MODEL_SOURCE", "huggingface").strip().lower()
script = SOURCES.get(source)
if script is None:
    sys.exit(f"x unknown MODEL_SOURCE '{source}' - valid values: {', '.join(SOURCES)}")

print(f"MODEL_SOURCE={source} -> {script}")
runpy.run_path(str(Path(__file__).with_name(script)), run_name="__main__")
