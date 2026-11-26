
from pathlib import Path
from collections import Counter
import math
import joblib
import pandas as pd

MODEL_PATH = Path(__file__).resolve().parent / "artifact_model.joblib"

SIGNATURES = [
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"%PDF", "PDF"),
    (b"PK\x03\x04", "ZIP"),
]


def extract_ml_features(file_path):
    path = Path(file_path)
    data = path.read_bytes()
    size = len(data)

    if size:
        counts = Counter(data)
        entropy = -sum(
            (count / size) * math.log2(count / size)
            for count in counts.values()
        )
        printable_ratio = sum(
            32 <= byte <= 126 or byte in (9, 10, 13)
            for byte in data
        ) / size
    else:
        entropy = 0.0
        printable_ratio = 0.0

    signature = "Unknown"

    for magic, name in SIGNATURES:
        if data.startswith(magic):
            signature = name
            break

    return {
        "file_size": size,
        "entropy": entropy,
        "printable_ratio": printable_ratio,
        "extension": path.suffix.lower(),
        "signature": signature
    }


def classify_file(file_path):
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "Trained Random Forest model not found. "
            "Run python models/train_model.py first."
        )

    features = extract_ml_features(file_path)

    input_data = pd.DataFrame([features])

    model = joblib.load(MODEL_PATH)

    prediction = model.predict(input_data)[0]

    confidence = None

    if hasattr(model, "predict_proba"):
        probabilities = model.predict_proba(input_data)[0]
        confidence = float(max(probabilities))

    return {
        "category": prediction,
        "confidence": confidence,
        "features": features,
        "method": "Random Forest (trained on synthetic prototype dataset)"
    }
