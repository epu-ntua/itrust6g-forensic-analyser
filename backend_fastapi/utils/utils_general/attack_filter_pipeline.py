import argparse
import json
from pathlib import Path

import torch
import torch.nn.functional as F
from transformers import AutoTokenizer, AutoModelForSequenceClassification


MODEL_DIR = Path("models/distilbert_attack_filter_prepared")
MAX_LENGTH = 128
BATCH_SIZE = 32


# --------------------------
# Model loading
# --------------------------

def load_model(model_dir: Path, device: torch.device):
    """
    Load the fine-tuned DistilBERT model and tokenizer.
    """
    print(f"Loading model from {model_dir} ...")
    tokenizer = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir)
    model.to(device)
    model.eval()
    return tokenizer, model


def predict_labels(texts, tokenizer, model, device, max_length=MAX_LENGTH, batch_size=BATCH_SIZE):
    """
    Given a list of strings, return a list of predicted labels (0 or 1).
    Uses argmax over logits (standard classifier behaviour).
    """
    preds = []
    n = len(texts)
    if n == 0:
        return preds

    with torch.no_grad():
        for start in range(0, n, batch_size):
            batch_texts = texts[start:start+batch_size]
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
            preds.extend(batch_preds)

    return preds


# --------------------------
# Log text builders
# --------------------------

def build_eve_text(event: dict) -> str:
    """
    Build an EVE-style text similar to your training 'text' column.
    Adjust/extend fields if needed to exactly match your dataset builder.
    """
    parts = ["[LOG=EVE]"]

    # Core EVE fields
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

    dport = event.get("dest_port") or event.get("dest_port") or event.get("dest_port")
    # In many EVE logs it's "dest_port" or "dest_port"; in your dataset it appears as "dport"
    # If your raw logs use "dest_port", change accordingly.
    if dport is None:
        dport = event.get("dest_port") or event.get("dport")
    if dport is not None:
        parts.append(f"dport={dport}")

    # Alert-specific info (if present)
    alert = event.get("alert", {})
    sig = alert.get("signature")
    if sig:
        parts.append(f"signature='{sig}'")

    cat = alert.get("category")
    if cat:
        parts.append(f"category='{cat}'")

    # HTTP info (if exists)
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
    """
    FAST logs in your dataset look like:
    [LOG=FAST] <original fast.log line...>
    So we just prepend the tag.
    """
    return f"[LOG=FAST] {raw_line.strip()}"


def build_argus_text(raw_line: str) -> str:
    """
    ARGUS flows in your dataset look like:
    [LOG=ARGUS] proto=... src=... sport=... dst=... etc.
    If your raw argus logs are already 'ra' output, this is fine.
    """
    return f"[LOG=ARGUS] {raw_line.strip()}"


def build_webapp_text(raw_line: str) -> str:
    """
    Generic webapp logs. You can refine this to extract method, path, status, etc.
    For now, we just tag them:
    [LOG=WEBAPP] <original line>
    """
    return f"[LOG=WEBAPP] {raw_line.strip()}"


def detect_log_type(path: Path, cli_log_type: str | None) -> str:
    """
    Determine log type either from CLI or from filename.
    Returns one of: 'eve', 'fast', 'argus', 'webapp'.
    """
    if cli_log_type and cli_log_type != "auto":
        return cli_log_type.lower()

    name = path.name.lower()
    suffix = path.suffix.lower()

    if "eve" in name or suffix == ".json":
        return "eve"
    if "fast" in name:
        return "fast"
    if "argus" in name:
        return "argus"
    # Fallback
    return "webapp"


# --------------------------
# File processing
# --------------------------

def process_file(
    input_path: Path,
    output_dir: Path,
    log_type: str,
    tokenizer,
    model,
    device: torch.device,
    max_length: int = MAX_LENGTH,
    batch_size: int = BATCH_SIZE,
):
    """
    Read a single log file, line-by-line, normalise each line to the 'text'
    representation, classify, and write only lines predicted as attacks (label=1).
    """
    print(f"\nProcessing file: {input_path} (log_type={log_type})")

    with input_path.open("r", encoding="utf-8", errors="ignore") as f:
        raw_lines = f.readlines()

    if not raw_lines:
        print("  (File is empty, skipping.)")
        return

    # 1) Build the "text" strings that the model was trained on
    texts = []
    valid_indices = []   # indices of lines we could parse/use

    if log_type == "eve":
        for idx, line in enumerate(raw_lines):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                # If it's not valid JSON, skip this line for safety
                continue
            text = build_eve_text(event)
            texts.append(text)
            valid_indices.append(idx)
    elif log_type == "fast":
        for idx, line in enumerate(raw_lines):
            if not line.strip():
                continue
            text = build_fast_text(line)
            texts.append(text)
            valid_indices.append(idx)
    elif log_type == "argus":
        for idx, line in enumerate(raw_lines):
            if not line.strip():
                continue
            text = build_argus_text(line)
            texts.append(text)
            valid_indices.append(idx)
    else:  # webapp or unknown
        for idx, line in enumerate(raw_lines):
            if not line.strip():
                continue
            text = build_webapp_text(line)
            texts.append(text)
            valid_indices.append(idx)

    if not texts:
        print("  No usable lines after parsing, skipping.")
        return

    # 2) Predict labels for those texts
    preds = predict_labels(
        texts,
        tokenizer,
        model,
        device,
        max_length=max_length,
        batch_size=batch_size,
    )

    # 3) Output: keep only lines predicted as attack (label 1)
    output_dir.mkdir(parents=True, exist_ok=True)
    out_name = f"{input_path.stem}.attacks{input_path.suffix}"
    out_path = output_dir / out_name

    kept = 0
    total_used = len(valid_indices)
    with out_path.open("w", encoding="utf-8") as out_f:
        for idx_in_list, line_idx in enumerate(valid_indices):
            label = preds[idx_in_list]
            if label == 1:              # <-- this is "drop benign=0 / keep attack=1"
                out_f.write(raw_lines[line_idx])
                kept += 1

    print(
        f"  Total lines in file: {len(raw_lines)}, "
        f"lines used by classifier: {total_used}, "
        f"kept as attacks (pred=1): {kept}, "
        f"dropped as benign (pred=0): {total_used - kept}"
    )
    print(f"  Output written to: {out_path}")


# --------------------------
# CLI entrypoint
# --------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Drop benign traffic lines using the DistilBERT attack filter."
    )
    parser.add_argument(
        "--input", "-i", required=True,
        help="Path to a log file OR a directory containing logs."
    )
    parser.add_argument(
        "--output-dir", "-o", default="filtered_logs",
        help="Directory to write filtered files."
    )
    parser.add_argument(
        "--model-dir", "-m", default=str(MODEL_DIR),
        help="Path to the fine-tuned DistilBERT model directory."
    )
    parser.add_argument(
        "--log-type", "-t", default="auto",
        help="Log type: eve | fast | argus | webapp | auto (default: auto)"
    )
    parser.add_argument(
        "--max-length", type=int, default=MAX_LENGTH,
        help="Max token length for the tokenizer."
    )
    parser.add_argument(
        "--batch-size", type=int, default=BATCH_SIZE,
        help="Batch size for inference."
    )

    args = parser.parse_args()

    input_path = Path(args.input)
    output_dir = Path(args.output_dir)
    model_dir = Path(args.model_dir)

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print("Using device:", device)

    tokenizer, model = load_model(model_dir, device)

    # Collect files to process
    files = []
    if input_path.is_file():
        files.append(input_path)
    elif input_path.is_dir():
        for p in input_path.iterdir():
            if p.is_file():
                files.append(p)
    else:
        raise FileNotFoundError(f"Input path not found: {input_path}")

    if not files:
        print("No files to process.")
        return

    for fp in files:
        log_type = detect_log_type(fp, args.log_type)
        process_file(
            fp,
            output_dir,
            log_type,
            tokenizer,
            model,
            device,
            max_length=args.max_length,
            batch_size=args.batch_size,
        )

#
# if __name__ == "__main__":
#     main()
