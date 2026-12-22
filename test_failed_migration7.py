from pathlib import Path
import sqlite3
import secrets
import subprocess
import sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = Path(__file__).parent
KEYS_DIR = BASE_DIR / "backup" / "keys"
TEST_DB = BASE_DIR / "backup" / "failed_migration_test.db"

FORMAT_VERSION = 1

with open(KEYS_DIR / "key_v1.bin", "rb") as file:
    aes_v1 = AESGCM(file.read())

# Start from a clean test database
if TEST_DB.exists():
    TEST_DB.unlink()

connection = sqlite3.connect(TEST_DB)

connection.execute("""
CREATE TABLE test_records (
    record_id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL,
    record_content BLOB NOT NULL,
    nonce BLOB NOT NULL,
    key_version INTEGER NOT NULL
)
""")

# Two Version 1 records: T001 is valid, T002 has a damaged tag
for record_id in ["T001", "T002"]:

    nonce = secrets.token_bytes(12)
    aad = f"{record_id}|P001|{FORMAT_VERSION}".encode("utf-8")
    ciphertext = bytearray(aes_v1.encrypt(nonce, b"test content", aad))

    if record_id == "T002":
        ciphertext[-1] = ciphertext[-1] ^ 1

    connection.execute("""
    INSERT INTO test_records
    VALUES (?, ?, ?, ?, 1)
    """, (record_id, "P001", bytes(ciphertext), nonce))

connection.commit()

before = connection.execute(
    "SELECT * FROM test_records ORDER BY record_id"
).fetchall()

connection.close()

# Run the real migration script on this test database
result = subprocess.run(
    [sys.executable, str(BASE_DIR / "rotate_keys.py"), str(TEST_DB)],
    capture_output=True,
    text=True
)

connection = sqlite3.connect(TEST_DB)

after = connection.execute(
    "SELECT * FROM test_records ORDER BY record_id"
).fetchall()

connection.close()
TEST_DB.unlink()

# The migration must fail, and nothing must change
assert result.returncode != 0, "Migration should have failed!"
assert after == before, "Database changed after a failed migration!"

# The old copy of the valid record can still be decrypted
record_id, patient_id, ciphertext, nonce, key_version = after[0]
aad = f"{record_id}|{patient_id}|{FORMAT_VERSION}".encode("utf-8")

assert key_version == 1
assert aes_v1.decrypt(nonce, ciphertext, aad) == b"test content"

print("PASS - migration failed as expected")
print("PASS - rollback left all records unchanged (Version 1)")
print("PASS - the old copy can still be decrypted")