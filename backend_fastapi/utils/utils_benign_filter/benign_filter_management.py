"""
Run the DistilBERT benign/attack filter over a forensic case's files.

Given a case, this reads its input files from case_info.json (INPUTS below),
keeps only the ones this filter knows how to handle (Suricata eve / fast / argus
logs, picked by file name), classifies each line, and writes the attack-only
lines to
    {case_folder}/output/benign/{log_type}/{stem}.attacks{suffix}
recorded under "benign_filter_output".

The model/text-building logic is copied here (adapted from attack_filter_pipeline)
so this module is self-contained and does not depend on the CLI pipeline.
"""

import json
import logging
import os
from pathlib import Path
from typing import List, Optional

import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification

from utils.utils_general.case_management import (
    case_rel_path,
    get_case_dir,
    read_case_info,
    record_case_output,
    resolve_inputs,
)

log = logging.getLogger(__name__)

# =============================================================================
# STAGE INPUTS: read from case_info.json via resolve_inputs()
# =============================================================================
INPUTS = (
    ("downloaded_data", "suricata"),   # eve / fast / argus logs; type picked from the file name
)

DATA_PROCESSING = os.environ.get("DATA_PROCESSING_PATH", "/app/DataProcessing")
MODEL_DIR = Path(
    os.environ.get("ATTACK_FILTER_MODEL_DIR", "/app/DataOutputTesting/attack_filter_models/distilbert_attack_filter_prepared")
)
MAX_LENGTH = 128
BATCH_SIZE = 32


# ---------------------------------------------------------------------------
# Model loading & inference
# ---------------------------------------------------------------------------

def load_model(model_dir: Path, device: torch.device):
    """Load the fine-tuned DistilBERT model and tokenizer."""
    if not (Path(model_dir) / "config.json").is_file():
        # Prod downloads the model at startup (test_data_fetch.start_model_fetch).
        from utils.utils_communication import test_data_fetch
        download = test_data_fetch.model_status()
        state = download.get("state")
        hint = ("still downloading, retry in a few minutes" if state == "running"
                else f"download failed: {download.get('result', {}).get('result')}" if state == "failed"
                else "not downloaded: set ATTACK_FILTER_MODEL_VERSION and the registry credentials, "
                     "or put the model folder there")
        raise FileNotFoundError(f"Benign-filter model not found at {model_dir} ({hint})")
    print(f"Loading model from {model_dir} ...")
    tokenizer = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir)
    model.to(device)
    model.eval()
    return tokenizer, model


def predict_labels(texts, tokenizer, model, device,
                   max_length=MAX_LENGTH, batch_size=BATCH_SIZE) -> List[int]:
    """
    Given a list of strings, return predicted labels (0=benign, 1=attack).

    Identical texts are classified once (EVE lines differ only in fields the
    text leaves out, e.g. timestamps), and texts are batched shortest-first so
    each batch is padded to a similar length. Neither changes the predictions.
    """
    if not texts:
        return []

    unique = sorted(set(texts), key=len)
    label_of = {}

    with torch.inference_mode():
        for start in range(0, len(unique), batch_size):
            batch_texts = unique[start:start + batch_size]
            encoding = tokenizer(
                batch_texts,
                truncation=True,
                padding=True,
                max_length=max_length,
                return_tensors="pt",
            )
            encoding = {k: v.to(device) for k, v in encoding.items()}
            outputs = model(**encoding)
            logits = outputs.logits           # shape [batch, 2]
            batch_preds = torch.argmax(logits, dim=-1).cpu().tolist()
            label_of.update(zip(batch_texts, batch_preds))

    return [label_of[t] for t in texts]


# ---------------------------------------------------------------------------
# Log text builders (must match the representation the model was trained on)
# ---------------------------------------------------------------------------

def build_eve_text(event: dict) -> str:
    """Build an EVE-style text string from a parsed eve.json event."""
    parts = ["[LOG=EVE]"]

    etype = event.get("event_type")
    if etype:
        parts.append(f"event_type={etype}")

    proto = event.get("proto")
    if proto:
        parts.append(f"proto={proto}")

    src_ip = event.get("src_ip")
    if src_ip:
        parts.append(f"src={src_ip}")

    sport = event.get("src_port")
    if sport is not None:
        parts.append(f"sport={sport}")

    dst_ip = event.get("dest_ip") or event.get("dst_ip")
    if dst_ip:
        parts.append(f"dst={dst_ip}")

    dport = event.get("dest_port") or event.get("dport")
    if dport is not None:
        parts.append(f"dport={dport}")

    alert = event.get("alert", {})
    sig = alert.get("signature")
    if sig:
        parts.append(f"signature='{sig}'")
    cat = alert.get("category")
    if cat:
        parts.append(f"category='{cat}'")

    http = event.get("http", {})
    http_host = http.get("hostname") or http.get("http_host")
    uri = http.get("url") or http.get("uri")
    method = http.get("http_method") or http.get("method")
    if method:
        parts.append(f"method={method}")
    if http_host:
        parts.append(f"host={http_host}")
    if uri:
        parts.append(f"url={uri}")

    return " ".join(parts)


def build_fast_text(raw_line: str) -> str:
    """FAST log line → tagged training text."""
    return f"[LOG=FAST] {raw_line.strip()}"


def build_argus_text(raw_line: str) -> str:
    """ARGUS flow line → tagged training text."""
    return f"[LOG=ARGUS] {raw_line.strip()}"


# Log types this filter can handle, in priority order of filename matching.
SUPPORTED_LOG_TYPES = ("eve", "fast", "argus")


def detect_log_type(path: Path) -> Optional[str]:
    """
    Determine the log type from the filename, or None if this filter does not
    handle the file (so pcaps, correlation tables, DPI results, etc. are skipped).
    """
    name = path.name.lower()
    if "eve" in name:
        return "eve"
    if "fast" in name:
        return "fast"
    if "argus" in name:
        return "argus"
    return None


# ---------------------------------------------------------------------------
# Per-file filtering
# ---------------------------------------------------------------------------

def _build_texts(raw_lines: List[str], log_type: str):
    """Turn raw file lines into (texts, valid_line_indices) for the model."""
    texts: List[str] = []
    valid_indices: List[int] = []

    for idx, line in enumerate(raw_lines):
        stripped = line.strip()
        if not stripped:
            continue
        if log_type == "eve":
            try:
                event = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            texts.append(build_eve_text(event))
        elif log_type == "fast":
            texts.append(build_fast_text(stripped))
        else:  # argus
            texts.append(build_argus_text(stripped))
        valid_indices.append(idx)

    return texts, valid_indices


def filter_file(input_path: Path, out_path: Path, log_type: str,
                tokenizer, model, device,
                max_length=MAX_LENGTH, batch_size=BATCH_SIZE) -> Optional[dict]:
    """
    Classify a single log file line-by-line and write only the lines predicted
    as attacks (label=1) to out_path. Returns per-file stats, or None if the
    file was empty / unusable.
    """
    print(f"\nProcessing file: {input_path} (log_type={log_type})")

    with input_path.open("r", encoding="utf-8", errors="ignore") as f:
        raw_lines = f.readlines()

    if not raw_lines:
        print("  (File is empty, skipping.)")
        return None

    texts, valid_indices = _build_texts(raw_lines, log_type)
    if not texts:
        print("  No usable lines after parsing, skipping.")
        return None

    # TEMP BYPASS benign filter: every line kept. Revert after testing.
    preds = [1] * len(texts)
    # was:
    # preds = predict_labels(
    #     texts, tokenizer, model, device,
    #     max_length=max_length, batch_size=batch_size,
    # )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    kept = 0
    with out_path.open("w", encoding="utf-8") as out_f:
        for idx_in_list, line_idx in enumerate(valid_indices):
            if preds[idx_in_list] == 1:      # keep attack, drop benign
                out_f.write(raw_lines[line_idx])
                kept += 1

    total_used = len(valid_indices)
    print(
        f"  Total lines: {len(raw_lines)}, used by classifier: {total_used}, "
        f"kept as attacks: {kept}, dropped as benign: {total_used - kept}"
    )
    print(f"  Output written to: {out_path}")

    return {
        "total_lines": len(raw_lines),
        "lines_classified": total_used,
        "attacks_kept": kept,
        "benign_dropped": total_used - kept,
    }


# ---------------------------------------------------------------------------
# Case-level entry point
# ---------------------------------------------------------------------------

def run_benign_filter_for_case(origin: str = "test",
                               selection: str = "latest",
                               timestamp: Optional[str] = None,
                               model_dir: Path = MODEL_DIR,
                               max_length: int = MAX_LENGTH,
                               batch_size: int = BATCH_SIZE) -> dict:
    """
    Run the benign/attack filter over all viable files in a case.

    Resolves the case via ``get_case_dir`` (origin + latest/specific), reads the
    INPUTS files from case_info.json, keeps only files this filter handles
    (eve / fast / argus), writes attack-only outputs to
    {case_folder}/output/benign/{log_type}/, and records each output in the
    case JSON under "benign_filter_output".

    Parameters
    ----------
    origin     Case origin ("trust", "cti", "test"); selects the case family.
    selection  "latest" (default) uses the most recent case for the origin;
               "specific" resolves the case named by ``timestamp``.
    timestamp  Required when ``selection == "specific"``; the %Y%m%d_%H%M%S_<id>
               stamp identifying the exact case.

    Returns a summary dict describing what was processed.
    """
    case_dir = get_case_dir(origin, selection, timestamp)
    case_name = os.path.basename(case_dir)
    case_data = read_case_info(case_name)

    # Select only the files this filter knows how to handle.
    candidates = []
    for file_path in resolve_inputs(case_dir, case_data, INPUTS):
        log_type = detect_log_type(file_path)
        if log_type:
            candidates.append((file_path, log_type))

    if not candidates:
        log.warning("[BenignFilter] No viable files found for case %s", case_name)
        return {
            "case_name": case_name,
            "files_processed": [],
            "total_attacks_kept": 0,
        }

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print("Using device:", device)
    # TEMP BYPASS benign filter: no model, every line kept. Revert after testing.
    tokenizer, model = None, None  # was: load_model(model_dir, device)

    output_base = Path(case_dir) / "output" / "benign"
    processed = []
    total_kept = 0

    for file_path, log_type in candidates:
        # Split outputs per file type: output/benign/{log_type}/
        out_dir = output_base / log_type
        out_path = out_dir / f"{file_path.stem}.attacks{file_path.suffix}"

        stats = filter_file(
            file_path, out_path, log_type,
            tokenizer, model, device,
            max_length=max_length, batch_size=batch_size,
        )
        if stats is None:
            continue

        rel_input = case_rel_path(case_dir, file_path)
        rel_output = case_rel_path(case_dir, out_path)
        total_kept += stats["attacks_kept"]
        processed.append({
            "input": rel_input,
            "log_type": log_type,
            "output": rel_output,
            **stats,
        })

        # Record each output in the case JSON, keyed by its case-relative path.
        record_case_output(
            case_name=case_name,
            section="benign_filter_output",
            key=rel_output,
            entry={
                "inputs": [rel_input],
                "log_type": log_type,
                "attacks_kept": stats["attacks_kept"],
                "benign_dropped": stats["benign_dropped"],
            },
        )

    print(
        f"[✔] Benign filter complete for case '{case_name}': "
        f"{len(processed)} file(s), {total_kept} attack line(s) kept."
    )

    return {
        "case_name": case_name,
        "files_processed": processed,
        "total_attacks_kept": total_kept,
    }