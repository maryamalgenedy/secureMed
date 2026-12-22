import sqlite3
import secrets
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Project paths
BASE_DIR = Path(__file__).parent
DB_FILE = BASE_DIR / "data" / "medical_system.db"
# Key version used for new records, and the record format version bound into the AAD
ACTIVE_KEY_VERSION = 2
FORMAT_VERSION = 1
KEY_FILE = BASE_DIR / "keys" / f"key_v{ACTIVE_KEY_VERSION}.bin"

# Load encryption key
with open(KEY_FILE, "rb") as file:
    key = file.read()

aesgcm = AESGCM(key)

# Connect to database
connection = sqlite3.connect(DB_FILE)
cursor = connection.cursor()

# Get records that are not encrypted yet
cursor.execute("""
SELECT record_id, patient_id, record_content
FROM medical_records
WHERE key_version IS NULL OR nonce IS NULL
""")

records = cursor.fetchall()

# Encrypt each record
for record_id, patient_id, content in records:

    # Convert record content to bytes
    plaintext = content.encode("utf-8")

    # Generate a unique nonce
    nonce = secrets.token_bytes(12)

    # Create Additional Authenticated Data
    aad = f"{record_id}|{patient_id}|{FORMAT_VERSION}".encode("utf-8")

    # Encrypt the record
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)

    # Save encrypted data
    cursor.execute("""
    UPDATE medical_records
    SET record_content = ?, nonce = ?, key_version = ?
    WHERE record_id = ?
    """, (ciphertext, nonce, ACTIVE_KEY_VERSION, record_id))

# Save changes
connection.commit()

# Display result
cursor.execute("""
SELECT record_id, key_version, nonce
FROM medical_records
""")

for record in cursor.fetchall():
    print("Record:", record[0])
    print("Key version:", record[1])
    print("Nonce:", record[2].hex())
    print("--------------------")

connection.close()

print("All new records encrypted successfully!")