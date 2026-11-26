
import sqlite3

DB_PATH = "database/forensics.db"

try:
    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    # Insert a test evidence record
    cursor.execute("""
        INSERT INTO evidence
        (file_name, file_type, file_size, sha256, integrity_status)
        VALUES (?, ?, ?, ?, ?)
    """, (
        "database_test.txt",
        "Text",
        100,
        "test_sha256_hash",
        "VERIFIED"
    ))

    connection.commit()

    print("Test evidence inserted successfully!")

    # Retrieve the test record
    cursor.execute("""
        SELECT file_name, file_type, file_size, integrity_status
        FROM evidence
        WHERE file_name = ?
    """, ("database_test.txt",))

    print("Retrieved record:", cursor.fetchone())

    connection.close()

except sqlite3.Error as error:
    print("Database error:", error)
