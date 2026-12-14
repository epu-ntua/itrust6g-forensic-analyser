#!/usr/bin/env python
"""Download the local LLM weights from Hugging Face so the app can run offline.

Used by the k8s init container (through ``get_model.py`` with
``MODEL_SOURCE=huggingface``) and for local setup.

Idempotent — a ``.hf-revision`` marker records what is installed; a run with the
same revision is a no-op, a different revision downloads again into the folder.

Env:
  HF_MODEL_REPO       default LOCAL_MODEL from sigmagen.config (e12ex2/Qwen3-1.7B-SigmaRL)
  HF_MODEL_REVISION   default main (branch, tag or commit sha — pin a sha for reproducible deploys)
  MODEL_TARGET_DIR    if set, weights go to MODEL_TARGET_DIR/MODEL_NAME (e.g. /models in k8s);
                      otherwise to {SIGMAGEN_DATA_DIR}/models/<repo name>
  MODEL_NAME          default the repo name (Qwen3-1.7B-SigmaRL)
  HF_TOKEN            optional, only needed if the repo is private
"""
import os

# The image sets HF_HUB_OFFLINE=1 for the app; this script is the one place that
# must reach Hugging Face, so force online mode before huggingface_hub is imported.
os.environ["HF_HUB_OFFLINE"] = "0"
os.environ["TRANSFORMERS_OFFLINE"] = "0"

import sys
from pathlib import Path

from huggingface_hub import snapshot_download

# Importable without `pip install -e .` too (the image installs it; a checkout may not).
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sigmagen.config import DATA_DIR, LOCAL_MODEL

MARKER = ".hf-revision"

repo = os.getenv("HF_MODEL_REPO") or LOCAL_MODEL
revision = os.getenv("HF_MODEL_REVISION") or "main"
name = os.getenv("MODEL_NAME") or repo.split("/")[-1]
target_root = os.getenv("MODEL_TARGET_DIR")
target = Path(target_root) / name if target_root else DATA_DIR / "models" / name

marker = target / MARKER
installed = marker.read_text().strip() if marker.is_file() else None

if installed == f"{repo}@{revision}" and (target / "config.json").is_file():
    print(f"Model {repo}@{revision} already present at {target}")
else:
    print(f"Downloading '{repo}' (revision {revision}) -> {target}")
    snapshot_download(
        repo_id=repo,
        revision=revision,
        local_dir=str(target),
        # Skip the duplicate checkpoint formats some repos also ship.
        ignore_patterns=["*.h5", "*.msgpack", "*.onnx", "*.gguf"],
    )
    if not (target / "config.json").is_file():
        raise SystemExit(f"x download finished but {target}/config.json is missing")
    marker.write_text(f"{repo}@{revision}")
    print(f"Done: {target}")
