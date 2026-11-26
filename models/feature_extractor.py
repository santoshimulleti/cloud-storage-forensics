
import hashlib
import math
from collections import Counter
from pathlib import Path


def extract_features(file_path):
    """
    Extract forensic features from an evidence file.
    """

    file_path = Path(file_path)

    # Check whether the evidence file exists
    if not file_path.exists() or not file_path.is_file():
        raise FileNotFoundError(
            f"Evidence file not found: {file_path}"
        )

    # Read evidence file
    data = file_path.read_bytes()

    # 1. Calculate SHA-256 hash
    sha256 = hashlib.sha256(data).hexdigest()

    # 2. Calculate file size
    file_size = len(data)

    # 3. Calculate Shannon entropy
    if data:
        counts = Counter(data)

        entropy = -sum(
            (count / file_size) * math.log2(count / file_size)
            for count in counts.values()
        )
    else:
        entropy = 0.0

    # 4. Calculate printable character percentage
    if data:
        printable_count = sum(
            32 <= byte <= 126 or byte in (9, 10, 13)
            for byte in data
        )

        printable_percentage = (
            printable_count / file_size
        ) * 100
    else:
        printable_percentage = 0.0

    # 5. Detect file extension
    extension = file_path.suffix.lower()

    # 6. Detect file signature (magic bytes)
    signatures = {
        b"\x89PNG\r\n\x1a\n": "PNG",
        b"\xff\xd8\xff": "JPEG",
        b"%PDF": "PDF",
        b"PK\x03\x04": "ZIP",
    }

    detected_signature = "Unknown"

    for signature, file_type in signatures.items():
        if data.startswith(signature):
            detected_signature = file_type
            break

    # Return extracted forensic features
    return {
        "file_name": file_path.name,
        "file_size": file_size,
        "sha256": sha256,
        "entropy": round(entropy, 4),
        "printable_percentage": round(
            printable_percentage, 2
        ),
        "extension": extension,
        "detected_signature": detected_signature,
    }
