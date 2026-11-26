
from pathlib import Path
import math
import json
import joblib
import pandas as pd

from collections import Counter
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder
from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data" / "training_samples"
MODEL_PATH = Path(__file__).resolve().parent / "artifact_model.joblib"
METRICS_PATH = BASE_DIR / "data" / "model_metrics.json"

SIGNATURES = [
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"%PDF", "PDF"),
    (b"PK\x03\x04", "ZIP"),
]


def extract_sample_features(file_path):
    data = file_path.read_bytes()
    size = len(data)

    if size:
        counts = Counter(data)
        entropy = -sum(
            (count / size) * math.log2(count / size)
            for count in counts.values()
        )
        printable = sum(
            32 <= byte <= 126 or byte in (9, 10, 13)
            for byte in data
        ) / size
    else:
        entropy = 0.0
        printable = 0.0

    signature = "Unknown"

    for magic, name in SIGNATURES:
        if data.startswith(magic):
            signature = name
            break

    return {
        "file_size": size,
        "entropy": entropy,
        "printable_ratio": printable,
        "extension": file_path.suffix.lower(),
        "signature": signature,
    }


features = []
labels_list = []

for category_dir in sorted(DATA_DIR.iterdir()):
    if not category_dir.is_dir():
        continue

    for file_path in category_dir.iterdir():
        if file_path.is_file():
            features.append(extract_sample_features(file_path))
            labels_list.append(category_dir.name)

if not features:
    raise RuntimeError("No training samples found.")

if len(set(labels_list)) < 2:
    raise RuntimeError("At least two categories are required.")

# Convert feature dictionaries into a DataFrame
X = pd.DataFrame(features)
y = labels_list

print("Total samples:", len(X))
print("Categories:", sorted(set(y)))

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.25,
    random_state=42,
    stratify=y
)

numeric_features = [
    "file_size",
    "entropy",
    "printable_ratio"
]

categorical_features = [
    "extension",
    "signature"
]

preprocessor = ColumnTransformer(
    transformers=[
        ("numeric", "passthrough", numeric_features),
        (
            "categorical",
            OneHotEncoder(handle_unknown="ignore"),
            categorical_features
        )
    ]
)

model = Pipeline([
    ("preprocessor", preprocessor),
    (
        "classifier",
        RandomForestClassifier(
            n_estimators=300,
            random_state=42,
            class_weight="balanced"
        )
    )
])

print("\nTraining Random Forest model...")

model.fit(X_train, y_train)

predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)
category_names = sorted(set(y))

report = classification_report(
    y_test,
    predictions,
    labels=category_names,
    output_dict=True,
    zero_division=0
)

matrix = confusion_matrix(
    y_test,
    predictions,
    labels=category_names
)

MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
joblib.dump(model, MODEL_PATH)

metrics = {
    "dataset": "Synthetic labelled prototype samples",
    "total_samples": len(X),
    "training_samples": len(X_train),
    "testing_samples": len(X_test),
    "categories": category_names,
    "accuracy": accuracy,
    "classification_report": report,
    "confusion_matrix": matrix.tolist(),
    "confusion_matrix_labels": category_names,
    "random_state": 42
}

METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
METRICS_PATH.write_text(
    json.dumps(metrics, indent=4),
    encoding="utf-8"
)

print("\nMODEL TRAINING COMPLETED")
print("------------------------")
print("Training samples:", len(X_train))
print("Testing samples:", len(X_test))
print("Accuracy: {:.2f}%".format(accuracy * 100))

print("\nClassification Report:")
print(classification_report(
    y_test,
    predictions,
    labels=category_names,
    zero_division=0
))

print("Confusion Matrix:")
print(matrix)

print("\nSaved model:", MODEL_PATH)
print("Saved metrics:", METRICS_PATH)
print("\nNOTE: Results apply only to this synthetic prototype dataset.")

