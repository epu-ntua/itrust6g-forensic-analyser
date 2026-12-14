import csv
from pathlib import Path

import numpy as np
import torch
from torch.utils.data import Dataset, DataLoader, random_split
from torch.optim import AdamW
from transformers import (
    AutoTokenizer,
    AutoModelForSequenceClassification,
    # AdamW,
    get_linear_schedule_with_warmup,
)

# --------------------------
# Config
# --------------------------

# Prepared, balanced dataset
DATASET_CSV = Path("../../../DataUnprocessed/attack_filter_data/training_dataset_balanced.csv")

MODEL_NAME = "distilbert-base-uncased"

# New output dir so we don't overwrite older experiments
OUTPUT_DIR = Path("../../../DataOutputTesting/attack_filter_models/distilbert_attack_filter_prepared")

BATCH_SIZE = 16
EPOCHS = 3
MAX_LENGTH = 128
LR = 2e-5
RANDOM_SEED = 42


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


# --------------------------
# Data loading
# --------------------------

def load_csv_dataset(path: Path):
    texts = []
    labels = []
    scenarios = []
    log_types = []

    with path.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            text = (row.get("text") or "").strip()
            if not text:
                continue
            label = int(row["label"])
            texts.append(text)
            labels.append(label)

            # Optional extra info (for logging/analysis only)
            scenarios.append(row.get("scenario", ""))
            log_types.append(row.get("log_type", ""))

    return texts, labels, scenarios, log_types


# --------------------------
# Training
# --------------------------

def main():
    torch.manual_seed(RANDOM_SEED)
    np.random.seed(RANDOM_SEED)

    # Check for device: prioritize MPS (Apple Silicon), then CUDA, then CPU
    if torch.backends.mps.is_available():
        device = torch.device("mps")
        print("Using device: MPS (Apple Silicon GPU)")
    elif torch.cuda.is_available():
        device = torch.device("cuda")
        print("Using device: CUDA")
    else:
        device = torch.device("cpu")
        print("Using device: CPU")

    if not DATASET_CSV.exists():
        raise FileNotFoundError(f"Dataset not found: {DATASET_CSV}")

    texts, labels, scenarios, log_types = load_csv_dataset(DATASET_CSV)
    print(f"Loaded {len(texts)} samples from {DATASET_CSV}")

    labels_arr = np.array(labels)
    benign_count = int((labels_arr == 0).sum())
    attack_count = int((labels_arr == 1).sum())
    print(f"Label distribution in prepared dataset:")
    print(f"  Benign (0): {benign_count}")
    print(f"  Attack (1): {attack_count}")

    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
    dataset = AlertsDataset(texts, labels, tokenizer, max_length=MAX_LENGTH)

    # 80/20 train/val split
    val_size = max(1, int(0.2 * len(dataset)))
    train_size = len(dataset) - val_size
    print(f"Train size: {train_size}, Val size: {val_size}")

    train_dataset, val_dataset = random_split(
        dataset,
        [train_size, val_size],
        generator=torch.Generator().manual_seed(RANDOM_SEED),
    )

    train_loader = DataLoader(train_dataset, batch_size=BATCH_SIZE, shuffle=True)
    val_loader = DataLoader(val_dataset, batch_size=BATCH_SIZE)

    model = AutoModelForSequenceClassification.from_pretrained(
        MODEL_NAME,
        num_labels=2,  # 0 = benign, 1 = attack
    )
    model.to(device)

    optimizer = AdamW(model.parameters(), lr=LR)
    total_steps = len(train_loader) * EPOCHS
    scheduler = get_linear_schedule_with_warmup(
        optimizer,
        num_warmup_steps=0,
        num_training_steps=total_steps,
    )

    best_val_acc = 0.0

    for epoch in range(EPOCHS):
        print(f"\nEpoch {epoch + 1}/{EPOCHS}")
        model.train()
        total_loss = 0.0

        for batch in train_loader:
            optimizer.zero_grad()

            batch = {k: v.to(device) for k, v in batch.items()}
            outputs = model(**batch)
            loss = outputs.loss

            loss.backward()
            optimizer.step()
            scheduler.step()

            total_loss += loss.item()
            # if step % 100 == 0:
            #     avg_loss_so_far = total_loss / step
            #     print(f"  [epoch {epoch+1}] step {step}/{len(train_loader)} "
            #         f"loss={avg_loss_so_far:.4f}")

        avg_train_loss = total_loss / len(train_loader)
        print(f"  Train loss: {avg_train_loss:.4f}")

        # Validation
        model.eval()
        correct = 0
        total = 0
        with torch.no_grad():
            for batch in val_loader:
                labels_batch = batch["labels"].to(device)
                inputs = {k: v.to(device) for k, v in batch.items() if k != "labels"}

                outputs = model(**inputs)
                logits = outputs.logits
                preds = torch.argmax(logits, dim=-1)

                correct += (preds == labels_batch).sum().item()
                total += labels_batch.size(0)

        val_acc = correct / total if total > 0 else 0.0
        print(f"  Val accuracy: {val_acc:.4f}")

        if val_acc > best_val_acc:
            best_val_acc = val_acc
            OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
            print(f"  New best model, saving to {OUTPUT_DIR}")
            model.save_pretrained(OUTPUT_DIR)
            tokenizer.save_pretrained(OUTPUT_DIR)

    print(f"\nTraining complete. Best val acc = {best_val_acc:.4f}")


if __name__ == "__main__":
    main()
