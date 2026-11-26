
import shutil
from pathlib import Path
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent

# Local folder representing a simulated cloud storage bucket
CLOUD_SOURCE_DIR = BASE_DIR / "simulated_cloud_storage"

# Destination for acquired forensic evidence
EVIDENCE_DIR = BASE_DIR / "evidence"


def list_cloud_files():
    """List files available in the simulated cloud storage."""

    CLOUD_SOURCE_DIR.mkdir(parents=True, exist_ok=True)

    return [
        file for file in CLOUD_SOURCE_DIR.rglob("*")
        if file.is_file()
    ]


def acquire_cloud_evidence(file_path):
    """Copy a selected cloud-source file into the evidence folder."""

    source = Path(file_path).resolve()
    cloud_root = CLOUD_SOURCE_DIR.resolve()

    # Ensure the selected file belongs to the simulated cloud folder
    if not source.is_relative_to(cloud_root):
        raise ValueError("Selected file is outside the cloud storage folder.")

    if not source.is_file():
        raise FileNotFoundError("Selected cloud file does not exist.")

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    destination_name = f"cloud_{timestamp}_{source.name}"
    destination = EVIDENCE_DIR / destination_name

    shutil.copy2(source, destination)

    return {
        "source": str(source),
        "destination": str(destination),
        "filename": destination.name,
        "size": destination.stat().st_size,
        "acquired_at": datetime.now().astimezone().isoformat(
            timespec="seconds"
        )
    }
