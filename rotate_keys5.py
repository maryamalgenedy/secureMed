import sqlite3
import secrets
import sys
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Project paths
BASE_DIR = Path(__file__).parent
KEYS_DIR = BASE_DIR / "backup" / "keys"
DB_FILE = BASE_DIR / "backup" / "version_test.db"

# Defaults: the test database and its backup keys.
TABLE = "test_records"

# Optional arguments:
#   python rotate_keys.py                                  -> test database
#   python rotate_keys.py <db_file>                        -> another database
#   python rotate_keys.py data/medical_system.db medical_records keys
#                                                          -> the real records
if len(sys.argv) > 1:
    DB_FILE = Path(sys.argv[1])

if len(sys.argv) > 2:
    TABLE = sys.argv[2]

if len(sys.argv) > 3:
    KEYS_DIR = Path(sys.argv[3])

# Only these tables may be migrated (the name is used inside the SQL text)
if TABLE not in ("test_records", "medical_records"):
    raise ValueError("Unknown table: " + TABLE)

# The AAD uses the record format version. The key version is a separate column.
FORMAT_VERSION = 1

# Load old and new keys
with open(KEYS_DIR / "key_v1.bin", "rb") as file:
    key_v1 = file.read()

with open(KEYS_DIR / "key_v2.bin", "rb") as file:
    key_v2 = file.read()

# Check AES-256 key lengths
if len(key_v1) != 32 or len(key_v2) != 32:
    raise ValueError("Both keys must be 32 bytes.")

aes_v1 = AESGCM(key_v1)
aes_v2 = AESGCM(key_v2)

connection = sqlite3.connect(DB_FILE)

try:
    cursor = connection.cursor()

    # Start one transaction for the whole migration
    cursor.execute("BEGIN IMMEDIATE")

    # Get records encrypted with Version 1
    cursor.execute(f"""
    SELECT record_id, patient_id, record_content, nonce
    FROM {TABLE}
    WHERE key_version = 1
    """)

    records = cursor.fetchall()

    for record_id, patient_id, ciphertext, old_nonce in records:

        # Decrypt using Version 1
        old_aad = f"{record_id}|{patient_id}|{FORMAT_VERSION}".encode("utf-8")

        plaintext = aes_v1.decrypt(
            old_nonce,
            ciphertext,
            old_aad
        )

        # Encrypt using Version 2 with a new nonce
        new_nonce = secrets.token_bytes(12)
        new_aad = f"{record_id}|{patient_id}|{FORMAT_VERSION}".encode("utf-8")

        new_ciphertext = aes_v2.encrypt(
            new_nonce,
            plaintext,
            new_aad
        )

        # Update the record
        cursor.execute(f"""
        UPDATE {TABLE}
        SET record_content = ?, nonce = ?, key_version = 2
        WHERE record_id = ? AND key_version = 1
        """, (new_ciphertext, new_nonce, record_id))

        if cursor.rowcount != 1:
            raise RuntimeError("Record migration failed.")

    connection.commit()

    print(f"Successfully migrated {len(records)} records.")

except Exception:
    connection.rollback()
    print("Migration failed. All changes were rolled back.")
    raise

finally:
    connection.close()