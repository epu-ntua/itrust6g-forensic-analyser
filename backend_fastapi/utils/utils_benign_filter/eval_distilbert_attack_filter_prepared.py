import csv
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import torch
from torch.utils.data import Dataset, DataLoader
from transformers import AutoTokenizer, AutoModelForSequenceClassification
from sklearn.metrics import classification_report, confusion_matrix

# --------------------------
# Defaults (used by the __main__ block)
# --------------------------

_DEFAULT_DATASET_CSV = Path("../../../DataUnprocessed/attack_filter_data/training_dataset_balanced.csv")
_DEFAULT_MODEL_DIR = Path("../../../DataOutputTesting/attack_filter_models/distilbert_attack_filter_prepared")

DATA_PROCESSING = os.environ.get("DATA_PROCESSING_PATH", "/app/DataProcessing")

_DEFAULT_BATCH_SIZE = 64
_DEFAULT_MAX_LENGTH = 128

if torch.backends.mps.is_available():
    DEVICE = torch.device("mps")
elif torch.cuda.is_available():
    DEVICE = torch.device("cuda")
else:
    DEVICE = torch.device("cpu")


# --------------------------
# Dataset
# --------------------------

class AlertsDataset(Dataset):
    def __init__(self, texts, labels, tokenizer, max_length=128):
        self.texts = texts
        self.labels = labels
        self.tokenizer = tokenizer
        self.max_length = max_length

    def __len__(self):
        return len(self.texts)

    def __getitem__(self, idx):
        text = str(self.texts[idx])
        label = int(self.labels[idx])

        encoding = self.tokenizer(
            text,
            truncation=True,
            padding="max_length",
            max_length=self.max_length,
            return_tensors="pt",
        )

        item = {key: val.squeeze(0) for key, val in encoding.items()}
        item["labels"] = torch.tensor(label, dtype=torch.long)
        return item


def load_dataset(path: Path):
    texts, labels, scenarios, log_types = [], [], [], []
    with path.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            text = (row.get("text") or "").strip()
            if not text:
                continue
            texts.append(text)
            labels.append(int(row["label"]))
            scenarios.append(row.get("scenario", ""))
            log_types.append(row.get("log_type", ""))
    return texts, labels, scenarios, log_types


# --------------------------
# Core evaluation function
# --------------------------

def run_eval(
    dataset_csv,
    model_dir,
    batch_size: int = _DEFAULT_BATCH_SIZE,
    max_length: int = _DEFAULT_MAX_LENGTH,
    case_name: str = None,
) -> dict:
    """
    Evaluate the DistilBERT attack filter model against a labelled CSV dataset.

    Parameters
    ----------
    dataset_csv  Path to the evaluation CSV (columns: text, label, scenario, log_type).
    model_dir    Directory containing the saved DistilBERT model and tokenizer.
    batch_size   Inference batch size.
    max_length   Tokeniser max sequence length.
    case_name    Optional case name.  When provided, saves the results JSON to
                 DataProcessing/{case_name}/filter_eval.json and records the path
                 in the case JSON under the key "filter_eval".

    Returns
    -------
    dict with keys:
        total_samples         int
        confusion_matrix      list[list[int]]
        classification_report dict  (sklearn output_dict=True format)
        per_scenario_accuracy dict  scenario → float accuracy
        per_log_type_accuracy dict  log_type  → float accuracy
    """
    dataset_csv = Path(dataset_csv)
    model_dir = Path(model_dir)

    if not dataset_csv.exists():
        raise FileNotFoundError(f"Dataset not found: {dataset_csv}")
    if not model_dir.exists():
        raise FileNotFoundError(f"Model directory not found: {model_dir}")

    print(f"Loading dataset from {dataset_csv}")
    texts, labels, scenarios, log_types = load_dataset(dataset_csv)
    print(f"Total samples: {len(texts)}")

    tokenizer = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir)
    model.to(DEVICE)
    model.eval()

    dataset = AlertsDataset(texts, labels, tokenizer, max_length=max_length)
    loader = DataLoader(dataset, batch_size=batch_size)

    all_preds = []
    all_labels = []

    with torch.no_grad():
        for batch in loader:
            labels_batch = batch["labels"].to(DEVICE)
            inputs = {k: v.to(DEVICE) for k, v in batch.items() if k != "labels"}
            outputs = model(**inputs)
            preds = torch.argmax(outputs.logits, dim=-1)
            all_preds.extend(preds.cpu().numpy())
            all_labels.extend(labels_batch.cpu().numpy())

    all_preds = np.array(all_preds)
    all_labels = np.array(all_labels)
    scenarios_arr = np.array(scenarios)
    log_types_arr = np.array(log_types)

    per_scenario = {
        scen: float((all_labels[scenarios_arr == scen] == all_preds[scenarios_arr == scen]).mean())
        for scen in sorted(set(scenarios))
    }
    per_log_type = {
        lt: float((all_labels[log_types_arr == lt] == all_preds[log_types_arr == lt]).mean())
        for lt in sorted(set(log_types))
    }

    results = {
        "total_samples": len(texts),
        "confusion_matrix": confusion_matrix(all_labels, all_preds).tolist(),
        "classification_report": classification_report(
            all_labels, all_preds, digits=4, output_dict=True
        ),
        "per_scenario_accuracy": per_scenario,
        "per_log_type_accuracy": per_log_type,
    }

    if case_name:
        case_dir = os.path.join(DATA_PROCESSING, case_name)
        os.makedirs(case_dir, exist_ok=True)
        report_file = "filter_eval.json"
        output_path = os.path.join(case_dir, report_file)
        with open(output_path, "w") as f:
            json.dump(results, f, indent=4)
        print(f"[✔] Eval results saved to: {output_path}")

        case_file = os.path.join(case_dir, f"{case_name}.json")
        if os.path.exists(case_file):
            with open(case_file) as f:
                case_data = json.load(f)
            case_data["filter_eval"] = {
                "file": report_file,
                "path": output_path,
                "saved_at": datetime.now(timezone.utc).isoformat(),
            }
            with open(case_file, "w") as f:
                json.dump(case_data, f, indent=4)

    return results


# # --------------------------
# # Script entry point
# # --------------------------
#
# def main():
#     results = run_eval(_DEFAULT_DATASET_CSV, _DEFAULT_MODEL_DIR)
#
#     print("\n=== Global metrics on balanced dataset ===")
#     print("Confusion matrix (rows = true, cols = pred):")
#     print(np.array(results["confusion_matrix"]))
#     print("\nClassification report:")
#     print(json.dumps(results["classification_report"], indent=2))
#     print("\n=== Per-scenario accuracy ===")
#     for scen, acc in results["per_scenario_accuracy"].items():
#         print(f"  {scen:10s}: {acc:.4f}")
#     print("\n=== Per-log_type accuracy ===")
#     for lt, acc in results["per_log_type_accuracy"].items():
#         print(f"  {lt:10s}: {acc:.4f}")
#
#
# if __name__ == "__main__":
#     main()
