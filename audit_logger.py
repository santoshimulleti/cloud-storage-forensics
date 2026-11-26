
import csv
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATABASE_DIR = BASE_DIR / "database"
AUDIT_FILE = DATABASE_DIR / "evidence_audit_log.csv"

DATABASE_DIR.mkdir(exist_ok=True)


def log_audit_event(
    action,
    evidence_path=None,
    sha256=None,
    details=""
):
    """Append an event to the persistent evidence audit log."""

    evidence_name = (
        Path(evidence_path).name
        if evidence_path
        else "Not available"
    )

    record = {
        "Timestamp": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "Action": str(action),
        "Evidence File": evidence_name,
        "SHA-256": sha256 or "Not available",
        "Details": str(details)
    }

    file_exists = AUDIT_FILE.exists()

    with open(
        AUDIT_FILE,
        "a",
        newline="",
        encoding="utf-8"
    ) as csv_file:

        writer = csv.DictWriter(
            csv_file,
            fieldnames=[
                "Timestamp",
                "Action",
                "Evidence File",
                "SHA-256",
                "Details"
            ]
        )

        if not file_exists or AUDIT_FILE.stat().st_size == 0:
            writer.writeheader()

        writer.writerow(record)
