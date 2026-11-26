
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "forensics.db"


def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_name TEXT NOT NULL,
            file_type TEXT,
            file_size INTEGER,
            sha256 TEXT,
            integrity_status TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS recovered_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            evidence_id INTEGER,
            file_name TEXT NOT NULL,
            file_type TEXT,
            file_path TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (evidence_id) REFERENCES evidence(id)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS classifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            evidence_id INTEGER,
            category TEXT,
            method TEXT,
            confidence REAL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (evidence_id) REFERENCES evidence(id)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS investigation_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            evidence_id INTEGER,
            finding TEXT,
            severity TEXT,
            details TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (evidence_id) REFERENCES evidence(id)
        )
    """)

    # CHAIN OF CUSTODY TABLE
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS chain_of_custody (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            evidence_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            performed_by TEXT NOT NULL,
            details TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (evidence_id) REFERENCES evidence(id)
        )
    """)

    connection.commit()
    connection.close()


def insert_evidence(file_name, file_type, file_size, sha256, integrity_status):
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO evidence
        (file_name, file_type, file_size, sha256, integrity_status)
        VALUES (?, ?, ?, ?, ?)
    """, (file_name, file_type, file_size, sha256, integrity_status))

    evidence_id = cursor.lastrowid

    connection.commit()
    connection.close()

    return evidence_id


def get_all_evidence():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id, file_name, file_type, file_size,
               sha256, integrity_status, created_at
        FROM evidence
        ORDER BY id DESC
    """)

    records = cursor.fetchall()
    connection.close()

    return records


# ADD A CHAIN OF CUSTODY RECORD
def add_custody_record(evidence_id, action, performed_by, details=""):
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO chain_of_custody
        (evidence_id, action, performed_by, details)
        VALUES (?, ?, ?, ?)
    """, (evidence_id, action, performed_by, details))

    record_id = cursor.lastrowid

    connection.commit()
    connection.close()

    return record_id


# GET CHAIN OF CUSTODY HISTORY
def get_custody_records(evidence_id=None):
    connection = get_connection()
    cursor = connection.cursor()

    if evidence_id is None:
        cursor.execute("""
            SELECT id, evidence_id, action, performed_by,
                   details, created_at
            FROM chain_of_custody
            ORDER BY id DESC
        """)
    else:
        cursor.execute("""
            SELECT id, evidence_id, action, performed_by,
                   details, created_at
            FROM chain_of_custody
            WHERE evidence_id = ?
            ORDER BY id DESC
        """, (evidence_id,))

    records = cursor.fetchall()
    connection.close()

    return records


if __name__ == "__main__":
    initialize_database()
    print("Forensic database initialized successfully!")
