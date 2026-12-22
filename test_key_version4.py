from pathlib import Path
import sqlite3
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


BASE_DIR = Path(__file__).parent

# Record format version bound into the AAD (the key version is a separate column)
FORMAT_VERSION = 1
KEYS_DIR = BASE_DIR / "backup" / "keys"
DB_FILE = BASE_DIR / "backup" / "version_test.db"


# Load Version 1 key
with open(KEYS_DIR / "key_v1.bin", "rb") as file:
    key_v1 = file.read()

# Load Version 2 key
with open(KEYS_DIR / "key_v2.bin", "rb") as file:
    key_v2 = file.read()


# Create AES objects
keys = {
    1: AESGCM(key_v1),
    2: AESGCM(key_v2)
}


# Create a separate test database
connection = sqlite3.connect(DB_FILE)
cursor = connection.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS test_records (
    record_id TEXT PRIMARY KEY,
    patient_id TEXT,
    record_content BLOB,
    nonce BLOB,
    key_version INTEGER
)
""")

# Start with a clean test table
cursor.execute("DELETE FROM test_records")


# Create two synthetic records
records = [
    ("TEST001", "PATIENT001", "Test record using Version 1", 1),
    ("TEST002", "PATIENT002", "Test record using Version 2", 2)
]


# Encrypt and save both records
for record_id, patient_id, content, version in records:

    nonce = secrets.token_bytes(12)

    aad = f"{record_id}|{patient_id}|{FORMAT_VERSION}".encode("utf-8")

    ciphertext = keys[version].encrypt(
        nonce,
        content.encode("utf-8"),
        aad
    )

    cursor.execute("""
    INSERT INTO test_records
    VALUES (?, ?, ?, ?, ?)
    """, (
        record_id,
        patient_id,
        ciphertext,
        nonce,
        version
    ))

connection.commit()


# Expected content for each record
expected = {record[0]: record[2] for record in records}


# Read and decrypt both records
cursor.execute("""
SELECT record_id, patient_id, record_content, nonce, key_version
FROM test_records
""")

saved_records = cursor.fetchall()

for record_id, patient_id, ciphertext, nonce, version in saved_records:

    aad = f"{record_id}|{patient_id}|{FORMAT_VERSION}".encode("utf-8")

    aesgcm = keys[version]

    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        aad
    )

    # The record must come back identical
    assert plaintext.decode("utf-8") == expected[record_id]

    print("Record:", record_id)
    print("Key Version:", version)
    print("Content:", plaintext.decode("utf-8"))
    print("PASS - decrypted with key version", version)
    print("------------------------")


# Changing the record ID, the patient ID, the content or the tag must be rejected
record_id, patient_id, ciphertext, nonce, version = saved_records[0]
aesgcm = keys[version]
good_aad = f"{record_id}|{patient_id}|{FORMAT_VERSION}".encode("utf-8")


def flip(data, position):
    changed = bytearray(data)
    changed[position] ^= 1
    return bytes(changed)


def must_be_rejected(label, ct, aad):
    try:
        aesgcm.decrypt(nonce, ct, aad)
    except InvalidTag:
        print("PASS - rejected:", label)
        return
    raise AssertionError(label + " was accepted!")


must_be_rejected("changed record ID", ciphertext,
                 f"OTHER001|{patient_id}|{FORMAT_VERSION}".encode("utf-8"))
must_be_rejected("changed patient ID", ciphertext,
                 f"{record_id}|OTHER|{FORMAT_VERSION}".encode("utf-8"))
must_be_rejected("changed content", flip(ciphertext, 0), good_aad)
must_be_rejected("changed authentication tag", flip(ciphertext, -1), good_aad)


connection.close()

print("Both key versions were read successfully!")